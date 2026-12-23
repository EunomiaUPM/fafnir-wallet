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

//! Which credentials answer a request, and which DID presents them.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use ymir_crypto::capabilities::Verifier;
use ymir_crypto::dids::DidBuilder;
use ymir_crypto::entities::{did, key};
use ymir_crypto::jwt::{JwtCheck, JwtHeaderTrait};
use ymir_vc::entities::vc;
use ymir_vc::status::{BitstringStatusListEntry, StatusPurpose};
use ymir_vc::vcs::EncodedVc;
use ymir_wallet_client::WalletTrait;
use ymir_wallet_client::types::DidSearch;

use super::support::counterpart::{Counterpart, REVOKED};
use super::support::credentials::{credential, credential_v1};
use super::support::party::Party;
use super::support::reason;
use super::support::requests::{query, request, request_for};
use super::support::wallet::Wallet;

/// A wallet, and the verifier whose credentials it holds.
struct Scene {
    wallet: Wallet,
    verifier: Counterpart,
}

impl Scene {
    async fn new(test: &str) -> Self {
        Self {
            wallet: Wallet::start(test).await,
            verifier: Counterpart::start().await,
        }
    }

    /// Stores a credential of the agent.
    async fn hold(&self, vc_type: &str, id: &str, extra: Value) {
        self.hold_for(&self.wallet.did(), vc_type, id, extra).await;
    }

    async fn hold_for(&self, holder: &str, vc_type: &str, id: &str, extra: Value) {
        let jwt = credential(&self.verifier.party, vc_type, holder, id, extra);
        self.store(jwt).await;
    }

    async fn store(&self, jwt: String) {
        let vc_body = EncodedVc::jwt(jwt);
        let plan = vc::Plan { vc_body };
        self.wallet.agent.store_vc(plan).await.unwrap();
        // So that the next one is newer.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    /// A place in the status list of the verifier.
    fn status(&self, place: u64) -> Value {
        let list = format!("{}/status", self.verifier.url);
        let entry = BitstringStatusListEntry::new(&list, StatusPurpose::Revocation, place);
        json!({ "credentialStatus": entry })
    }

    /// What is presented for `dcql`, chosen by the wallet.
    async fn present(&self, dcql: Value) -> BTreeMap<String, Vec<String>> {
        let request = request(&self.verifier, dcql);
        self.wallet.agent.process_oid4vp(&request).await.unwrap();
        self.verifier.presented()
    }

    /// Why nothing is presented for `dcql`.
    async fn refusal(&self, dcql: Value) -> String {
        let request = request(&self.verifier, dcql);
        reason(self.wallet.agent.process_oid4vp(&request).await)
    }
}

fn chosen(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    let ids = |ids: &[&str]| ids.iter().map(ToString::to_string).collect();
    pairs
        .iter()
        .map(|(query, vcs)| (query.to_string(), ids(vcs)))
        .collect()
}

#[tokio::test]
async fn the_newest_one_goes_and_the_preview_shows_all() {
    let scene = Scene::new("newest").await;
    scene.hold("B", "urn:b1", json!({})).await;
    scene.hold("B", "urn:b2", json!({})).await;
    let dcql = json!({ "credentials": [query("b", "B")] });

    let request = request(&scene.verifier, dcql.clone());
    let preview = scene.wallet.agent.preview_oid4vp(&request).await.unwrap();
    let held: Vec<_> = preview.available["b"].iter().map(|vc| &vc.id).collect();
    assert_eq!(held, ["urn:b2", "urn:b1"]);
    let newest = chosen(&[("b", &["urn:b2"])]);
    assert_eq!(preview.default, Some(newest.clone()));
    assert_eq!(scene.present(dcql).await, newest);
}

#[tokio::test]
async fn a_revoked_one_does_not_go() {
    let scene = Scene::new("revoked").await;
    scene.hold("R", "urn:good", scene.status(3)).await;
    scene.hold("R", "urn:bad", scene.status(REVOKED)).await;
    let only = scene.status(REVOKED);
    scene.hold("OnlyRevoked", "urn:only", only).await;

    let presented = scene
        .present(json!({ "credentials": [query("r", "R")] }))
        .await;
    assert_eq!(presented, chosen(&[("r", &["urn:good"])]));

    let dcql = json!({ "credentials": [query("r", "OnlyRevoked")] });
    let expected = "Every vc that matches credential query 'r' is revoked or suspended";
    assert!(scene.refusal(dcql.clone()).await.contains(expected));
    let request = request(&scene.verifier, dcql);
    let preview = scene.wallet.agent.preview_oid4vp(&request).await.unwrap();
    assert!(preview.default.is_none() && preview.available["r"].is_empty());
    assert!(preview.missing.unwrap().contains("revoked"));
}

#[tokio::test]
async fn an_expired_one_is_as_if_it_were_not_there() {
    let scene = Scene::new("expired").await;
    let expired = json!({ "validUntil": "2020-01-01T00:00:00Z" });
    scene.hold("Old", "urn:old", expired).await;
    let refusal = scene
        .refusal(json!({ "credentials": [query("o", "Old")] }))
        .await;
    assert!(refusal.contains("Missing vc that matches credential query 'o'"));
}

#[tokio::test]
async fn sets_are_met_by_the_first_option_held() {
    let scene = Scene::new("sets").await;
    scene.hold("A", "urn:a", json!({})).await;
    scene.hold("B", "urn:b", json!({})).await;
    let queries = json!([query("a", "A"), query("b", "B"), query("none", "None")]);

    let presented = scene
        .present(json!({ "credentials": queries, "credential_sets": [
            { "options": [["none"], ["a", "b"]] },
            { "options": [["a"]] },
            { "options": [["none"]], "required": false },
        ]}))
        .await;
    assert_eq!(presented, chosen(&[("a", &["urn:a"]), ("b", &["urn:b"])]));

    for (option, expected) in [
        ("none", "No option of a required credential set is met"),
        ("zzz", "names an unknown credential query 'zzz'"),
    ] {
        let sets = json!([{ "options": [[option]] }]);
        let dcql = json!({ "credentials": queries, "credential_sets": sets });
        let refusal = scene.refusal(dcql).await;
        assert!(refusal.contains(expected), "{refusal}");
    }
}

#[tokio::test]
async fn several_go_together_if_they_share_the_data_model() {
    let scene = Scene::new("multiple").await;
    scene.hold("B", "urn:b1", json!({})).await;
    scene.hold("B", "urn:b2", json!({})).await;
    let mut all = query("b", "B");
    all["multiple"] = json!(true);
    let dcql = json!({ "credentials": [all] });
    let presented = scene.present(dcql.clone()).await;
    assert_eq!(presented, chosen(&[("b", &["urn:b2", "urn:b1"])]));

    let holder = scene.wallet.did();
    let v1 = credential_v1(&scene.verifier.party, "B", &holder, "urn:b-v1");
    scene.store(v1).await;
    let refusal = scene.refusal(dcql).await;
    assert!(refusal.contains("different data model versions"));
}

#[tokio::test]
async fn the_holder_chooses() {
    let scene = Scene::new("choice").await;
    scene.hold("A", "urn:a", json!({})).await;
    scene.hold("B", "urn:b1", json!({})).await;
    scene.hold("B", "urn:b2", json!({})).await;
    let request = request_for(&scene.verifier, &[query("a", "A"), query("b", "B")]);

    let older = chosen(&[("a", &["urn:a"]), ("b", &["urn:b1"])]);
    let choice = Some(older.clone());
    let agent = &scene.wallet.agent;
    agent.present_oid4vp(&request, choice).await.unwrap();
    assert_eq!(scene.verifier.presented(), older);
}

#[tokio::test]
async fn a_choice_that_does_not_answer_is_refused() {
    let scene = Scene::new("wrong_choice").await;
    scene.hold("A", "urn:a", json!({})).await;
    scene.hold("B", "urn:b1", json!({})).await;
    scene.hold("B", "urn:b2", json!({})).await;
    let both = json!([query("a", "A"), query("b", "B")]);
    let sets = json!([{ "options": [["a", "b"]] }]);
    let plain = request(&scene.verifier, json!({ "credentials": both }));
    let with_set = json!({ "credentials": both, "credential_sets": sets });
    let with_set = request(&scene.verifier, with_set);

    let a: (&str, &[&str]) = ("a", &["urn:a"]);
    for (request, choice, expected) in [
        (
            &plain,
            chosen(&[("zzz", &["urn:a"])]),
            "The request has no credential query 'zzz'",
        ),
        (
            &plain,
            chosen(&[a, ("b", &["urn:b1", "urn:b2"])]),
            "Credential query 'b' takes one credential",
        ),
        (
            &plain,
            chosen(&[("a", &["urn:b1"]), ("b", &["urn:b1"])]),
            "vc urn:b1 does not answer credential query 'a'",
        ),
        (
            &plain,
            chosen(&[a]),
            "The choice leaves credential query 'b' unanswered",
        ),
        (
            &with_set,
            chosen(&[a]),
            "The choice meets no option of a required credential set",
        ),
    ] {
        let agent = &scene.wallet.agent;
        let refusal = reason(agent.present_oid4vp(request, Some(choice)).await);
        assert!(refusal.contains(expected), "{refusal}");
        assert_eq!(scene.verifier.last_answer()["error"], "access_denied");
    }
}

#[tokio::test]
async fn it_is_signed_by_the_did_the_credential_names() {
    let scene = Scene::new("holder_did").await;
    let other = register_other_did(&scene.wallet, DidBuilder::new_jwk("")).await;
    scene.hold("A", "urn:a", json!({})).await;
    scene.hold_for(&other.did, "C", "urn:c", json!({})).await;

    let c = query("c", "C");
    scene.present(json!({ "credentials": [c] })).await;
    let signed = scene.verifier.presentation("c");
    let signed = Verifier::verify_enveloped(signed, JwtCheck::did(None))
        .await
        .unwrap();
    assert_eq!(signed.signer_did().unwrap().id(), other.did);

    let both = json!({ "credentials": [query("a", "A"), c] });
    let refusal = scene.refusal(both).await;
    assert!(refusal.contains("The credentials belong to two DIDs"));
}

/// What happens when the agent changes its key: the same `did:web`, registered again.
#[tokio::test]
async fn a_did_registered_again_signs_with_its_new_key() {
    let scene = Scene::new("replaced_key").await;
    let agent = &scene.wallet.agent;
    let web = || DidBuilder::new_web("rebind.test", None, None);
    let plan = did::Plan {
        alias: "old".to_string(),
        builder: web(),
        keys: vec!["identity".to_string()],
        service: None,
        cert: None,
    };
    agent.register_did(plan).await.unwrap();
    let new_key = Party::new();
    let new = register_did_with(&scene.wallet, web(), &new_key).await;
    let search = DidSearch::Id(new.id);
    agent.set_default_did(search).await.unwrap();
    scene
        .hold_for("did:web:rebind.test", "Bound", "urn:bound", json!({}))
        .await;

    let dcql = json!({ "credentials": [query("x", "Bound")] });
    scene.present(dcql).await;
    let signed = scene.verifier.presentation("x");
    let key = new_key.ctx.key().public_key();
    key.verify_bytes(signed.signing_input(), signed.signature(), signed.alg())
        .unwrap();
}

async fn register_other_did(wallet: &Wallet, builder: DidBuilder) -> did::Model {
    register_did_with(wallet, builder, &Party::new()).await
}

/// A DID over the key of `owner`.
async fn register_did_with(wallet: &Wallet, builder: DidBuilder, owner: &Party) -> did::Model {
    let key = key::Plan {
        id: "other".to_string(),
        alias: "other".to_string(),
        pem: owner.pem.clone(),
    };
    wallet.agent.register_key(key).await.unwrap();
    let plan = did::Plan {
        alias: "other".to_string(),
        builder,
        keys: vec!["other".to_string()],
        service: None,
        cert: None,
    };
    wallet.agent.register_did(plan).await.unwrap()
}
