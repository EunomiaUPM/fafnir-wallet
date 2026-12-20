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
use ymir_vc::entities::vc;

use crate::selection::Selection;

/// Gaia-X compliance on the wallet's side.
#[async_trait]
pub trait ComplianceTrait: Send + Sync + 'static {
    /// Presents the selected credentials to the service of `request`; the credential it answers,
    /// with its signature checked.
    async fn request(
        &self,
        request: &ComplianceRequest,
        selection: &Selection,
    ) -> Outcome<vc::Plan>;
}
