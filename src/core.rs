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

use ymir_core::types::Live;
use ymir_crypto::dids::Identity;

use crate::modules::{
    ComplianceModule, DidModule, KeyModule, Oid4vciModule, Oid4vpModule, VcModule,
};
use crate::services::compliance::ComplianceTrait;
use crate::services::oid4vci::Oid4vciTrait;
use crate::services::oid4vp::Oid4vpTrait;
use crate::services::repo::RepoTrait;
use crate::services::{
    HasCompliance, HasIdentity, HasKeys, HasOid4vci, HasOid4vp, HasRepo, WalletKeys,
};

pub struct CoreWallet {
    identity: Live<Option<Identity>>,
    repo: Arc<dyn RepoTrait>,
    oid4vci: Arc<dyn Oid4vciTrait>,
    oid4vp: Arc<dyn Oid4vpTrait>,
    compliance: Arc<dyn ComplianceTrait>,
    keys: WalletKeys,
}

impl CoreWallet {
    pub fn new(
        identity: Live<Option<Identity>>,
        repo: Arc<dyn RepoTrait>,
        oid4vci: Arc<dyn Oid4vciTrait>,
        oid4vp: Arc<dyn Oid4vpTrait>,
        compliance: Arc<dyn ComplianceTrait>,
        keys: WalletKeys,
    ) -> Self {
        Self {
            identity,
            repo,
            oid4vci,
            oid4vp,
            compliance,
            keys,
        }
    }
}

impl HasKeys for CoreWallet {
    fn keys(&self) -> &WalletKeys {
        &self.keys
    }
}

impl HasRepo for CoreWallet {
    fn repo(&self) -> Arc<dyn RepoTrait> {
        self.repo.clone()
    }
}

impl HasOid4vp for CoreWallet {
    fn oid4vp(&self) -> Arc<dyn Oid4vpTrait> {
        self.oid4vp.clone()
    }
}

impl HasOid4vci for CoreWallet {
    fn oid4vci(&self) -> Arc<dyn Oid4vciTrait> {
        self.oid4vci.clone()
    }
}

impl HasCompliance for CoreWallet {
    fn compliance(&self) -> Arc<dyn ComplianceTrait> {
        self.compliance.clone()
    }
}

impl HasIdentity for CoreWallet {
    fn identity(&self) -> Live<Option<Identity>> {
        self.identity.clone()
    }
}

impl KeyModule for CoreWallet {}

impl DidModule for CoreWallet {}

impl VcModule for CoreWallet {}

impl Oid4vciModule for CoreWallet {}

impl Oid4vpModule for CoreWallet {}

impl ComplianceModule for CoreWallet {}
