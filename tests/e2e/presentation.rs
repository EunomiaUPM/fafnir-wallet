/*
 * Copyright (C) 2026 - Universidad Politécnica de Madrid - UPM
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

//! OpenID4VP: who asks, and what the verifier gets.

use axum::http::StatusCode;
use ymir_core::errors::Errors;
use ymir_crypto::capabilities::Verifier;
use ymir_crypto::jwt::JwtCheck;
use ymir_oid4vc::verification::VerifierProof;
use ymir_vc::vps::VpClaimsExt;
use ymir_wallet_client::WalletTrait;

use super::support::counterpart::Counterpart;
use super::support::reason;
use super::support::requests::{offer, query, request_for, signed_request};
use super::support::wallet::Wallet;

/// A wallet with a `LegalPerson`, and the verifier that asks for it.
async fn holder_and_verifier(test: &str) -> (Wallet, Counterpart) {
    let (wallet, verifier) = (Wallet::start(test).await, Counterpart::start().await);
    let offer = offer(&verifier, &[]);
    wallet.agent.process_oid4vci(&offer).await.unwrap();
    (wallet, verifier)
}

#[tokio::test]
async fn a_request_says_who_signed_it() {
    let (wallet, verifier) = holder_and_verifier("who_asks").await;
    let signed = signed_request(&verifier, verifier.id());
    let resolved = wallet.agent.resolve_oid4vp(&signed).await.unwrap();
    let did = verifier.id().to_string();
    assert_eq!(resolved.verifier, VerifierProof::SignedBy { did });

    let unsigned = request_for(&verifier, &[query("q", "LegalPerson")]);
    let resolved = wallet.agent.resolve_oid4vp(&unsigned).await.unwrap();
    assert_eq!(resolved.verifier, VerifierProof::Unsigned);
}

#[tokio::test]
async fn a_request_signed_by_someone_else_is_a_security_error() {
    let (wallet, verifier) = holder_and_verifier("asks_as_another").await;
    let request = signed_request(&verifier, &wallet.did());
    let resolved = wallet.agent.resolve_oid4vp(&request).await;
    assert!(matches!(resolved, Err(Errors::SecurityError { .. })));
}

#[tokio::test]
async fn the_presentation_is_signed_by_the_holder_for_that_verifier() {
    let (wallet, verifier) = holder_and_verifier("presented").await;
    let request = signed_request(&verifier, verifier.id());
    let next = wallet.agent.process_oid4vp(&request).await.unwrap();
    assert_eq!(next.as_deref(), Some("https://next.example"));
    assert_eq!(verifier.last_answer()["state"], "st");

    let audience = format!("decentralized_identifier:{}", verifier.id());
    let check = JwtCheck::did(Some(audience));
    let presentation = Verifier::verify_enveloped(verifier.presentation("q"), check)
        .await
        .unwrap();
    assert_eq!(presentation.signer_did().unwrap().id(), wallet.did());
    assert_eq!(presentation.claims().nonce(), Some("vn"));
    let credentials = presentation.claims().vp_doc().credential_jwts().unwrap();
    assert_eq!(credentials.len(), 1);
}

#[tokio::test]
async fn the_verifier_is_told_when_nothing_is_presented() {
    let (wallet, verifier) = holder_and_verifier("nothing_presented").await;
    let request = request_for(&verifier, &[query("q", "Nothing")]);
    assert!(wallet.agent.process_oid4vp(&request).await.is_err());
    assert_eq!(verifier.last_answer()["error"], "access_denied");

    let request = signed_request(&verifier, verifier.id());
    wallet.agent.refuse_oid4vp(&request).await.unwrap();
    assert_eq!(verifier.exchange().answers.len(), 2);
    assert_eq!(verifier.last_answer()["error"], "access_denied");
}

#[tokio::test]
async fn a_refusal_of_the_verifier_keeps_its_reason() {
    let (wallet, verifier) = holder_and_verifier("refused").await;
    let request = signed_request(&verifier, verifier.id());
    verifier.exchange().refusal = Some(StatusCode::FORBIDDEN);
    let refused = wallet.agent.process_oid4vp(&request).await;
    assert!(reason(refused).contains("Verification failed: policy not met"));

    // A failure of the verifier is told as one of a third party.
    verifier.exchange().refusal = Some(StatusCode::INTERNAL_SERVER_ERROR);
    let failed = wallet.agent.process_oid4vp(&request).await.unwrap_err();
    assert_eq!(failed.info().error_code, 1600);
    assert!(failed.reason().contains("policy not met"));
}
