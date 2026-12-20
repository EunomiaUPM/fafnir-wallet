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
use ymir_oid4vc::verification::{AuthorizationRequest, ResolvedRequest};

use crate::selection::Selection;

/// OpenID4VP on the wallet's side.
#[async_trait]
pub trait Oid4vpTrait: Send + Sync + 'static {
    /// Reads the request of an `openid4vp://` URI.
    async fn resolve_request(&self, uri: &str) -> Outcome<ResolvedRequest>;

    /// Presents the selected credentials, signed by their holder. Returns where the verifier sends the user next.
    async fn present(
        &self,
        request: &AuthorizationRequest,
        selection: &Selection,
    ) -> Outcome<Option<String>>;

    /// Tells the verifier this wallet will not present (`error`, e.g. `access_denied`), so it
    /// closes the request instead of waiting.
    async fn refuse(
        &self,
        request: &AuthorizationRequest,
        error: &str,
        description: &str,
    ) -> Outcome<()>;
}
