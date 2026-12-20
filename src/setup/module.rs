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

use std::sync::Arc;

use axum::Router;
use ymir_core::config::address::AddressConfigTrait;
use ymir_core::errors::Outcome;
use ymir_core::types::Live;
use ymir_module_loader::{AgentModuleTrait, RootContext};

use crate::config::CoreWalletConfig;
use crate::core::CoreWallet;
use crate::http::WalletRouter;
use crate::services::WalletKeys;
use crate::services::compliance::ComplianceService;
use crate::services::oid4vci::Oid4vciService;
use crate::services::oid4vp::Oid4vpService;
use crate::services::repo::{RepoTrait, WalletRepo};

/// The whole wallet, served under its API path.
pub struct WalletModule {
    core: Arc<CoreWallet>,
    api_path: String,
}

impl WalletModule {
    /// Builds the wallet, with its default DID as the identity when it has one.
    pub async fn compose(config: &CoreWalletConfig, root: &RootContext) -> Outcome<Self> {
        let repo: Arc<dyn RepoTrait> = Arc::new(WalletRepo::new(root.db.clone()));
        let identity = Live::new(match repo.dids().get_default().await {
            Ok(model) => Some(model.identity()?),
            Err(_) => None,
        });

        let keys = WalletKeys::new(root.vault.clone());
        let oid4vci = Oid4vciService::new(identity.clone(), keys.clone());
        let oid4vp = Oid4vpService::new(keys.clone());
        let compliance = ComplianceService::new(keys.clone());
        let core = CoreWallet::new(
            identity,
            repo,
            Arc::new(oid4vci),
            Arc::new(oid4vp),
            Arc::new(compliance),
            keys,
        );
        Ok(Self {
            core: Arc::new(core),
            api_path: config.api_path(),
        })
    }
}

impl AgentModuleTrait for WalletModule {
    fn name(&self) -> &'static str {
        "wallet"
    }

    fn http(&self) -> Option<(String, Router)> {
        Some((
            self.api_path.clone(),
            WalletRouter::new(self.core.clone()).router(),
        ))
    }
}
