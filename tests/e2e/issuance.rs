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

//! OpenID4VCI: from an offer to a stored credential.

use ymir_wallet_client::WalletTrait;

use super::support::counterpart::Counterpart;
use super::support::reason;
use super::support::requests::offer;
use super::support::wallet::Wallet;

#[tokio::test]
async fn an_offer_ends_in_a_stored_credential() {
    let (wallet, issuer) = (Wallet::start("issued").await, Counterpart::start().await);
    let offer = offer(&issuer, &[]);
    wallet.agent.process_oid4vci(&offer).await.unwrap();

    let stored = wallet.agent.retrieve_all_vcs().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].holder_did, wallet.did());
    let exchange = issuer.exchange();
    assert_eq!(exchange.proofs, ["n1"]);
    // OpenID4VCI 1.0 has `proofs`; `proof` was of its drafts.
    assert!(exchange.credential_requests[0].get("proof").is_none());
}

/// The issuer says it is at a host that only the wallet's config knows.
#[tokio::test]
async fn an_issuer_behind_a_host_alias_is_reached() {
    let alias = "host_aliases: { 'agents.test': '127.0.0.1' }";
    let wallet = Wallet::start_with("issued_by_alias", alias).await;
    let issuer = Counterpart::start_as("agents.test").await;
    let offer = offer(&issuer, &[]);
    wallet.agent.process_oid4vci(&offer).await.unwrap();
    assert_eq!(wallet.agent.retrieve_all_vcs().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_refused_nonce_is_tried_again_once() {
    let (wallet, issuer) = (
        Wallet::start("nonce_retry").await,
        Counterpart::start().await,
    );
    let offer = offer(&issuer, &[]);
    issuer.exchange().nonces_to_refuse = 1;
    wallet.agent.process_oid4vci(&offer).await.unwrap();
    assert_eq!(issuer.exchange().proofs, ["n2"]);

    issuer.exchange().nonces_to_refuse = 2;
    let refused = wallet.agent.process_oid4vci(&offer).await;
    assert!(reason(refused).contains("Issuer refused the credential: stale"));
}

/// The code is good for once: it is not spent in an offer that cannot be completed.
#[tokio::test]
async fn an_offer_of_something_unpublished_fails_before_using_its_code() {
    let (wallet, issuer) = (
        Wallet::start("unpublished").await,
        Counterpart::start().await,
    );
    let offer = offer(&issuer, &["Ghost_jwt_vc_json"]);
    let failed = wallet.agent.process_oid4vci(&offer).await;
    assert!(reason(failed).contains("Ghost"));
    assert_eq!(issuer.exchange().tokens, 0);
    assert!(wallet.agent.retrieve_all_vcs().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_credential_with_a_wrong_signature_is_not_stored() {
    let (wallet, issuer) = (
        Wallet::start("issued_forged").await,
        Counterpart::start().await,
    );
    issuer.exchange().forges = true;
    let offer = offer(&issuer, &[]);
    assert!(wallet.agent.process_oid4vci(&offer).await.is_err());
    assert!(wallet.agent.retrieve_all_vcs().await.unwrap().is_empty());
}
