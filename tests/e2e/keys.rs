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

//! Keys: none is overwritten, and none goes while a DID uses it.

use ymir_crypto::dids::DidBuilder;
use ymir_crypto::entities::{did, key};
use ymir_wallet_client::WalletTrait;
use ymir_wallet_client::types::DidSearch;

use super::support::party::Party;
use super::support::reason;
use super::support::wallet::Wallet;

fn plan(id: &str, owner: &Party) -> key::Plan {
    key::Plan {
        id: id.to_string(),
        alias: "test".to_string(),
        pem: owner.pem.clone(),
    }
}

/// The DID of what the wallet keeps under `key`.
async fn did_of_key(wallet: &Wallet, key: &str) -> String {
    let plan = did::Plan {
        alias: "probe".to_string(),
        builder: DidBuilder::new_jwk(""),
        keys: vec![key.to_string()],
        service: None,
        cert: None,
    };
    let did = wallet.agent.register_did(plan).await.unwrap();
    let search = DidSearch::Id(did.id);
    wallet.agent.delete_did(search).await.unwrap();
    did.did
}

#[tokio::test]
async fn an_id_can_have_slashes() {
    let wallet = Wallet::start("key_with_slash").await;
    let key = wallet.agent.register_key(plan("a/b", &Party::new())).await;
    assert_eq!(key.unwrap().id, "a/b");
    assert_eq!(wallet.agent.retrieve_key("a/b").await.unwrap().id, "a/b");
}

#[tokio::test]
async fn an_id_in_use_keeps_its_key() {
    let wallet = Wallet::start("key_in_use").await;
    let owner = Party::new();
    wallet.agent.register_key(plan("k", &owner)).await.unwrap();

    let other = wallet.agent.register_key(plan("k", &Party::new())).await;
    assert!(reason(other).contains("already"));
    assert_eq!(did_of_key(&wallet, "k").await, owner.id());
}

#[tokio::test]
async fn the_same_key_again_is_fine() {
    let wallet = Wallet::start("key_again").await;
    let owner = Party::new();
    for _ in 0..2 {
        wallet.agent.register_key(plan("k", &owner)).await.unwrap();
    }
    // The one of the identity, and this one.
    assert_eq!(wallet.agent.retrieve_all_keys().await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_key_that_a_did_uses_is_not_deleted() {
    let wallet = Wallet::start("key_of_a_did").await;
    let deleted = wallet.agent.delete_key("identity").await;
    assert!(reason(deleted).contains("in use"));
    assert!(wallet.agent.retrieve_key("identity").await.is_ok());
}

#[tokio::test]
async fn deleting_a_key_takes_its_pem_out_of_the_vault() {
    let wallet = Wallet::start("key_deleted").await;
    let key = plan("tmp", &Party::new());
    wallet.agent.register_key(key).await.unwrap();
    let pem = wallet.installation.dir.join("store/keys/tmp.json");
    assert!(pem.exists());

    wallet.agent.delete_key("tmp").await.unwrap();
    assert!(!pem.exists());
}
