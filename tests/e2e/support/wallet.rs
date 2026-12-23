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

use std::fs::File;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use ymir_core::config::address::{ApiAddress, HostConfig, HostSetConfig};
use ymir_core::types::TextSecret;
use ymir_crypto::dids::{IDENTITY_CERT, IDENTITY_PRIVATE_KEY};
use ymir_crypto::keys::KeyPem;
use ymir_vault::{FileVault, VaultTrait};
use ymir_wallet_client::WalletTrait;
use ymir_wallet_client::config::{DidConfig, WalletConfig};
use ymir_wallet_client::services::fafnir::{FafnirConfig, FafnirService};

use super::database::empty_database;

const AGENT_KEY: &str = include_str!("../identity/private_key.pem");
const AGENT_CERT: &str = include_str!("../identity/cert.pem");

const FIRST_PORT: u16 = 21000;

/// The binary with a config of its own, set up or not.
pub struct Installation {
    pub dir: PathBuf,
    port: u16,
}

impl Installation {
    /// An empty folder for `test`, with the config of its wallet and `extra` lines in it.
    pub async fn new(test: &str, extra: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();

        let port = free_port();
        let db = empty_database(test, &dir).await;
        let vault = dir.join("store");
        let config = format!(
            "address: {{ http: {{ protocol: http, host: 127.0.0.1, port: {port} }} }}\n\
             db: {db}\n\
             vault: {{ backend: file, dir: '{}', seed_dir: '{}' }}\n\
             {extra}\n",
            vault.display(),
            dir.display(),
        );
        std::fs::write(dir.join("wallet.yaml"), config).unwrap();
        Self { dir, port }
    }

    /// Runs `command` to its end.
    pub fn run(&self, command: &str) -> ExitStatus {
        self.command(command).status().unwrap()
    }

    pub fn spawn(&self, command: &str) -> Child {
        self.command(command).spawn().unwrap()
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub async fn is_ready(&self) -> bool {
        let answer = reqwest::get(format!("{}/readiness", self.url())).await;
        answer.is_ok_and(|res| res.status().is_success())
    }

    /// The log of `command`.
    pub fn log(&self, command: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{command}.log"))).unwrap_or_default()
    }

    fn command(&self, command: &str) -> Command {
        let log = File::create(self.dir.join(format!("{command}.log"))).unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_fafnir-wallet"));
        process
            .args([command, "--env-file"])
            .arg(self.dir.join("wallet.yaml"))
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        process
    }
}

/// A wallet in use by its agent. It stops with the test.
pub struct Wallet {
    pub installation: Installation,
    /// The agent's client, already with its identity in the wallet.
    pub agent: FafnirService,
    process: Child,
}

impl Wallet {
    pub async fn start(test: &str) -> Self {
        Self::start_with(test, "").await
    }

    /// With `extra` lines in its config.
    pub async fn start_with(test: &str, extra: &str) -> Self {
        let installation = Installation::new(test, extra).await;
        assert!(
            installation.run("setup").success(),
            "{}",
            installation.log("setup")
        );
        let mut process = installation.spawn("start");
        wait_until_ready(&installation, &mut process).await;
        let agent = connect(&installation).await;
        Self {
            installation,
            agent,
            process,
        }
    }

    /// The DID that the agent uses now: the default one.
    pub fn did(&self) -> String {
        self.agent.get_identity().get().did().id().to_string()
    }

    /// The agent, started again with the same key and certificate.
    pub async fn restarted_agent(&self) -> FafnirService {
        connect(&self.installation).await
    }
}

impl Drop for Wallet {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

async fn wait_until_ready(installation: &Installation, process: &mut Child) {
    for _ in 0..600 {
        if process.try_wait().unwrap().is_some() {
            break;
        }
        if installation.is_ready().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = process.kill();
    panic!("the wallet does not start: {}", installation.log("start"));
}

async fn connect(installation: &Installation) -> FafnirService {
    let vault: Arc<dyn VaultTrait> = Arc::new(FileVault::new(installation.dir.join("agent")));
    let key = KeyPem::priv_from_pem(AGENT_KEY.trim()).unwrap();
    vault.write(&IDENTITY_PRIVATE_KEY, &key).await.unwrap();
    let cert = TextSecret::new(AGENT_CERT.to_string());
    vault.write(&IDENTITY_CERT, &cert).await.unwrap();

    let http = HostConfig {
        protocol: "http".to_string(),
        host: "127.0.0.1".to_string(),
        port: Some(installation.port),
        internal_port: None,
    };
    let config = WalletConfig {
        api: ApiAddress::new(HostSetConfig { http, grpc: None }, "v1"),
        ..Default::default()
    };
    let config = FafnirConfig::new(config, DidConfig::Jwk);
    FafnirService::new(config, vault, vec![]).await.unwrap()
}

/// A port that no other test has. They are below the ones the system gives to outgoing connections.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(FIRST_PORT);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}
