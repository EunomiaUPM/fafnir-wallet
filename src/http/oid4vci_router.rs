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

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use ymir_core::errors::AppResult;
use ymir_oid4vc::issuance::CredentialOffer;
use ymir_wallet_client::services::fafnir::FafnirRoutes;
use ymir_wallet_client::types::Oid4vcUri;

use crate::modules::Oid4vciModule;

/// Taking a credential offer, step by step.
pub struct Oid4vciRouter {
    core: Arc<dyn Oid4vciModule>,
}

impl Oid4vciRouter {
    pub fn new(core: Arc<dyn Oid4vciModule>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(
                FafnirRoutes::VCI_RESOLVE_OFFER,
                post(Self::vci_resolve_offer),
            )
            .route(FafnirRoutes::VCI_ACCEPT_OFFER, post(Self::vci_accept_offer))
            .with_state(self.core)
    }

    async fn vci_resolve_offer(
        State(core): State<Arc<dyn Oid4vciModule>>,
        Json(payload): Json<Oid4vcUri>,
    ) -> AppResult<Json<CredentialOffer>> {
        Ok(Json(core.vci_resolve_offer(&payload.uri).await?))
    }

    async fn vci_accept_offer(
        State(core): State<Arc<dyn Oid4vciModule>>,
        Json(offer): Json<CredentialOffer>,
    ) -> AppResult<StatusCode> {
        core.vci_accept_offer(offer).await?;
        Ok(StatusCode::CREATED)
    }
}
