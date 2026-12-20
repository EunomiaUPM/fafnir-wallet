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

use async_trait::async_trait;
use ymir_core::errors::Outcome;
use ymir_oid4vc::issuance::CredentialOffer;

use crate::modules::VcModule;
use crate::services::HasOid4vci;

#[async_trait]
pub trait Oid4vciModule: VcModule + HasOid4vci + Send + Sync + 'static {
    async fn vci_resolve_offer(&self, uri: &str) -> Outcome<CredentialOffer> {
        self.oid4vci().resolve_offer(uri).await
    }

    /// Asks for the credentials of `offer` and stores them.
    async fn vci_accept_offer(&self, offer: CredentialOffer) -> Outcome<()> {
        for plan in self.oid4vci().accept_offer(&offer).await? {
            self.store(plan).await?;
        }
        Ok(())
    }
}
