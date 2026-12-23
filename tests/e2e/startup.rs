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

//! How the wallet starts, and who can call it.

use std::time::Duration;

use ymir_wallet_client::WalletTrait;

use super::support::wallet::{Installation, Wallet};

/// Starting as if the wallet were empty would hide that its database cannot be read.
#[tokio::test]
async fn does_not_start_without_its_tables() {
    let installation = Installation::new("no_tables", "").await;
    let mut process = installation.spawn("start");
    let mut ended = None;
    for _ in 0..300 {
        ended = process.try_wait().unwrap();
        if ended.is_some() || installation.is_ready().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = process.kill();
    let _ = process.wait();
    assert!(ended.is_some_and(|status| !status.success()));
}

#[tokio::test]
async fn setup_can_run_again() {
    let installation = Installation::new("setup_twice", "").await;
    for _ in 0..2 {
        assert!(
            installation.run("setup").success(),
            "{}",
            installation.log("setup")
        );
    }
}

#[tokio::test]
async fn an_agent_that_starts_again_keeps_its_identity() {
    let wallet = Wallet::start("same_identity").await;
    assert!(wallet.did().starts_with("did:jwk:"));

    let agent = wallet.restarted_agent().await;
    assert_eq!(agent.get_identity().get().did().id(), wallet.did());
    assert_eq!(agent.retrieve_all_keys().await.unwrap().len(), 1);
    assert_eq!(agent.retrieve_all_dids().await.unwrap().len(), 1);
}

/// The API has no login: a web open in the same machine must not read it.
#[tokio::test]
async fn other_webs_cannot_read_the_api() {
    let wallet = Wallet::start("no_cors").await;
    let answer = reqwest::Client::new()
        .get(format!("{}/api/v1/dids/all", wallet.installation.url()))
        .header("origin", "http://other.example")
        .send()
        .await
        .unwrap();
    assert!(answer.status().is_success());
    assert!(!answer.headers().contains_key("access-control-allow-origin"));
}
