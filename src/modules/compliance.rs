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
use ymir_gaiax::ComplianceRequest;
use ymir_oid4vc::verification::{CredentialQuery, DcqlQuery};
use ymir_vc::entities::vc;

use crate::modules::{Oid4vpModule, VcModule};
use crate::services::HasCompliance;

#[async_trait]
pub trait ComplianceModule:
    Oid4vpModule + VcModule + HasCompliance + Send + Sync + 'static
{
    /// Asks a Gaia-X compliance service for a credential over the newest usable one of each type,
    /// and stores it.
    async fn request_compliance(&self, request: &ComplianceRequest) -> Outcome<vc::Model> {
        let types = request.types.iter();
        let query = DcqlQuery {
            credentials: types.map(CredentialQuery::for_type).collect(),
            credential_sets: None,
        };
        let selection = self.vp_select(&query, None).await?;
        let plan = self.compliance().request(request, &selection).await?;
        self.store(plan).await
    }
}
