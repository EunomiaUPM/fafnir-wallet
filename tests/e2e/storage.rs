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

//! Credentials the agent stores itself: only those its issuer signed.

use serde_json::json;
use ymir_core::errors::Outcome;
use ymir_vc::entities::vc;
use ymir_vc::vcs::EncodedVc;
use ymir_wallet_client::WalletTrait;

use super::support::credentials::{credential, forged};
use super::support::party::Party;
use super::support::wallet::Wallet;

async fn store(wallet: &Wallet, vc_body: EncodedVc) -> Outcome<vc::Model> {
    wallet.agent.store_vc(vc::Plan { vc_body }).await
}

async fn is_empty(wallet: &Wallet) -> bool {
    wallet.agent.retrieve_all_vcs().await.unwrap().is_empty()
}

#[tokio::test]
async fn a_signed_credential_is_stored_and_deleted() {
    let (wallet, issuer) = (Wallet::start("stored").await, Party::new());
    let jwt = credential(&issuer, "A", &wallet.did(), "urn:a", json!({}));
    let stored = store(&wallet, EncodedVc::jwt(jwt)).await.unwrap();
    assert_eq!(stored.id, "urn:a");

    wallet.agent.delete_vc("urn:a").await.unwrap();
    assert!(is_empty(&wallet).await);
}

#[tokio::test]
async fn what_its_issuer_did_not_sign_is_refused() {
    let (wallet, issuer) = (Wallet::start("stored_forged").await, Party::new());
    let good = credential(&issuer, "A", &wallet.did(), "urn:a", json!({}));
    let impostor = Party::new().posing_as(&issuer);
    let posed = credential(&impostor, "A", &wallet.did(), "urn:a", json!({}));

    for jwt in [forged(&good), posed] {
        assert!(store(&wallet, EncodedVc::jwt(jwt)).await.is_err());
    }
    assert!(is_empty(&wallet).await);
}

/// The wallet has no way of checking it.
#[tokio::test]
async fn json_ld_is_refused() {
    let wallet = Wallet::start("stored_json_ld").await;
    let doc = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:ld",
        "type": ["VerifiableCredential"],
        "issuer": "did:web:issuer.test",
        "credentialSubject": { "id": wallet.did() },
    });
    assert!(store(&wallet, EncodedVc::JsonLd(doc)).await.is_err());
    assert!(is_empty(&wallet).await);
}
