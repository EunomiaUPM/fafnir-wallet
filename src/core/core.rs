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

use super::OrchestratorTrait;
use crate::config::CoreWalletConfig;
use crate::modules::{
    ComplianceModule, DidManagerModule, KeyManagerModule, Oid4VcModule, VcManagerModule,
};
use crate::services::oid4vci::Oid4vciTrait;
use crate::services::oid4vp::Oid4vpTrait;
use crate::services::repo::RepoTrait;
use crate::services::{HasOid4Vci, HasOid4Vp, HasRepo};
use std::sync::Arc;
use ymir_core::errors::{BadFormat, Errors, Outcome};
use ymir_wallet_client::identity::{IdentityManager, IdentityTrait};
use ymir_vault::VaultService;
use ymir_wallet_client::HasIdentity;
use ymir_vault::HasVault;

pub struct CoreWallet {
    identity: Arc<IdentityManager>,
    repo: Arc<dyn RepoTrait>,
    oid4vci: Arc<dyn Oid4vciTrait>,
    oid4vp_draft20: Arc<dyn Oid4vpTrait>,
    oid4vp_v1_0: Arc<dyn Oid4vpTrait>,
    vault: Arc<VaultService>,
    config: CoreWalletConfig,
}

impl CoreWallet {
    pub fn new(
        identity: Arc<IdentityManager>,
        repo: Arc<dyn RepoTrait>,
        oid4vci: Arc<dyn Oid4vciTrait>,
        oid4vp_draft20: Arc<dyn Oid4vpTrait>,
        oid4vp_v1_0: Arc<dyn Oid4vpTrait>,
        vault: Arc<VaultService>,
        config: CoreWalletConfig,
    ) -> Self {
        Self {
            identity,
            repo,
            oid4vci,
            oid4vp_draft20,
            oid4vp_v1_0,
            vault,
            config,
        }
    }
}

impl HasVault for CoreWallet {
    fn vault(&self) -> Arc<VaultService> {
        self.vault.clone()
    }
}

impl HasRepo for CoreWallet {
    fn repo(&self) -> Arc<dyn RepoTrait> {
        self.repo.clone()
    }
}

impl HasOid4Vp for CoreWallet {
    /// 1.0 first, then draft 20: the first version that handles `uri`.
    fn oid4vp(&self, uri: &str) -> Outcome<Arc<dyn Oid4vpTrait>> {
        [&self.oid4vp_v1_0, &self.oid4vp_draft20]
            .into_iter()
            .find(|version| version.handles(uri))
            .cloned()
            .ok_or_else(|| {
                Errors::format(
                    BadFormat::Received,
                    "No supported OpenID4VP version handles this request",
                    None,
                )
            })
    }
}

impl HasOid4Vci for CoreWallet {
    fn oid4vci(&self) -> Arc<dyn Oid4vciTrait> {
        self.oid4vci.clone()
    }
}

impl HasIdentity for CoreWallet {
    fn identity(&self) -> Arc<dyn IdentityTrait> {
        self.identity.clone()
    }
}

impl KeyManagerModule for CoreWallet {}

impl DidManagerModule for CoreWallet {}

impl VcManagerModule for CoreWallet {}

impl Oid4VcModule for CoreWallet {}

impl ComplianceModule for CoreWallet {
    fn is_docker(&self) -> bool {
        self.config.is_docker()
    }
}

impl OrchestratorTrait for CoreWallet {
    fn config(&self) -> &CoreWalletConfig {
        &self.config
    }
}
