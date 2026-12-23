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

//! DIDs: which one is the default, and the keys of a `did:web`.

use std::collections::BTreeSet;

use ymir_crypto::dids::DidBuilder;
use ymir_crypto::entities::{did, key};
use ymir_wallet_client::WalletTrait;
use ymir_wallet_client::types::DidSearch;

use super::support::party::Party;
use super::support::reason;
use super::support::wallet::Wallet;

const WEB: &str = "did:web:wallet.test";

fn web() -> DidSearch {
    DidSearch::Did(WEB.to_string())
}

/// A wallet with a `did:web` over the key of the agent, and two more keys: `second` and `third`.
async fn wallet_with_did_web(test: &str) -> Wallet {
    let wallet = Wallet::start(test).await;
    let plan = did::Plan {
        alias: "web".to_string(),
        builder: DidBuilder::new_web("wallet.test", None, None),
        keys: vec!["identity".to_string()],
        service: None,
        cert: None,
    };
    wallet.agent.register_did(plan).await.unwrap();
    for id in ["second", "third"] {
        let plan = key::Plan {
            id: id.to_string(),
            alias: id.to_string(),
            pem: Party::new().pem,
        };
        wallet.agent.register_key(plan).await.unwrap();
    }
    wallet
}

#[tokio::test]
async fn the_first_one_is_the_default_until_changed() {
    let wallet = wallet_with_did_web("default_did").await;
    let agent = &wallet.agent;
    let default = agent.retrieve_default_did().await.unwrap();
    assert_eq!(default.did, wallet.did());

    assert!(agent.set_default_did(web()).await.unwrap().r#default);
    assert_eq!(agent.retrieve_default_did().await.unwrap().did, WEB);
}

#[tokio::test]
async fn the_agent_does_not_delete_the_did_it_uses() {
    let wallet = wallet_with_did_web("did_in_use").await;
    let agent = &wallet.agent;
    let first = DidSearch::Did(wallet.did());
    agent.set_default_did(web()).await.unwrap();
    let deleted = agent.delete_did(web()).await;
    assert!(reason(deleted).contains("active identity"));

    agent.set_default_did(first).await.unwrap();
    agent.delete_did(web()).await.unwrap();
    assert_eq!(agent.retrieve_all_dids().await.unwrap().len(), 1);
}

/// Asked to the API itself, because the agent refuses.
#[tokio::test]
async fn deleting_the_default_one_leaves_another_as_default() {
    let wallet = wallet_with_did_web("default_deleted").await;
    let default = wallet.agent.set_default_did(web()).await.unwrap();
    let url = format!("{}/api/v1/dids/{}", wallet.installation.url(), default.id);
    let deleted = reqwest::Client::new().delete(url).send().await.unwrap();
    assert!(deleted.status().is_success());

    let left = wallet.agent.retrieve_all_dids().await.unwrap();
    assert_eq!(left.len(), 1);
    assert!(left[0].r#default && left[0].did != WEB);
}

#[tokio::test]
async fn a_did_web_changes_its_keys() {
    let wallet = wallet_with_did_web("did_web_keys").await;
    let agent = &wallet.agent;
    let second = || "second".to_string();

    let did = agent.add_key_to_did(web(), second()).await.unwrap();
    assert_eq!(did.keys.len(), 2);
    let did = agent.set_default_key(web(), second()).await.unwrap();
    assert_eq!(did.default_key.internal(), "second");
    let did = agent.remove_key_from_did(web(), second()).await.unwrap();
    assert_eq!(did.keys.len(), 1);
    assert_eq!(did.default_key.internal(), "identity");
}

/// A fragment that was free after taking a key out must not be given to two.
#[tokio::test]
async fn no_two_keys_share_a_fragment() {
    let wallet = wallet_with_did_web("did_web_fragments").await;
    let agent = &wallet.agent;
    for key in ["second", "third"] {
        agent.add_key_to_did(web(), key.to_string()).await.unwrap();
    }
    let second = || "second".to_string();
    agent.remove_key_from_did(web(), second()).await.unwrap();
    let did = agent.add_key_to_did(web(), second()).await.unwrap();

    let fragments: BTreeSet<_> = did.keys.iter().map(|k| k.fragment()).collect();
    let methods = &did.did_document.verification_method;
    let methods: BTreeSet<_> = methods.iter().map(|vm| &vm.id).collect();
    assert_eq!((fragments.len(), methods.len()), (3, 3));
}

#[tokio::test]
async fn a_key_is_added_once_and_has_to_exist() {
    let wallet = wallet_with_did_web("did_web_wrong_keys").await;
    let agent = &wallet.agent;
    let again = agent.add_key_to_did(web(), "identity".to_string()).await;
    assert!(again.is_err());
    let missing = agent.add_key_to_did(web(), "nope".to_string()).await;
    assert!(reason(missing).contains("nope"));
}
