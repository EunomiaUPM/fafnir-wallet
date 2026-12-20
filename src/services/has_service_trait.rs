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

use super::WalletKeys;
use super::repo::RepoTrait;
use crate::services::compliance::ComplianceTrait;
use crate::services::oid4vci::Oid4vciTrait;
use crate::services::oid4vp::Oid4vpTrait;

pub trait HasRepo {
    fn repo(&self) -> Arc<dyn RepoTrait>;
}

pub trait HasKeys {
    fn keys(&self) -> &WalletKeys;
}

pub trait HasOid4vci {
    fn oid4vci(&self) -> Arc<dyn Oid4vciTrait>;
}

pub trait HasOid4vp {
    fn oid4vp(&self) -> Arc<dyn Oid4vpTrait>;
}

pub trait HasCompliance {
    fn compliance(&self) -> Arc<dyn ComplianceTrait>;
}

/// The default DID with its document and key; none while the wallet has no DID.
pub trait HasIdentity {
    fn identity(&self) -> Live<Option<Identity>>;
}
