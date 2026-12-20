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
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use ymir_core::errors::AppResult;
use ymir_oid4vc::verification::ResolvedRequest;
use ymir_wallet_client::services::fafnir::FafnirRoutes;
use ymir_wallet_client::types::{Oid4vcUri, PresentRequest, PresentationPreview};

use crate::modules::Oid4vpModule;

/// Answering a presentation request, step by step.
pub struct Oid4vpRouter {
    core: Arc<dyn Oid4vpModule>,
}

impl Oid4vpRouter {
    pub fn new(core: Arc<dyn Oid4vpModule>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(
                FafnirRoutes::VP_RESOLVE_REQUEST,
                post(Self::vp_resolve_request),
            )
            .route(FafnirRoutes::VP_PREVIEW, post(Self::vp_preview))
            .route(FafnirRoutes::VP_PRESENT, post(Self::vp_present))
            .route(FafnirRoutes::VP_REFUSE, post(Self::vp_refuse))
            .with_state(self.core)
    }

    /// POST /vp/resolve_request  body: `{ "uri": "..." }`
    async fn vp_resolve_request(
        State(core): State<Arc<dyn Oid4vpModule>>,
        Json(payload): Json<Oid4vcUri>,
    ) -> AppResult<Json<ResolvedRequest>> {
        Ok(Json(core.vp_resolve_request(&payload.uri).await?))
    }

    async fn vp_refuse(
        State(core): State<Arc<dyn Oid4vpModule>>,
        Json(payload): Json<Oid4vcUri>,
    ) -> AppResult<StatusCode> {
        core.vp_refuse(&payload.uri).await?;
        Ok(StatusCode::OK)
    }

    /// POST /vp/preview  body: `{ "uri": "..." }`
    /// What the wallet holds for the request and what it presents by default.
    async fn vp_preview(
        State(core): State<Arc<dyn Oid4vpModule>>,
        Json(payload): Json<Oid4vcUri>,
    ) -> AppResult<Json<PresentationPreview>> {
        Ok(Json(core.vp_preview(&payload.uri).await?))
    }

    /// POST /vp/present  body: `{ "uri": "...", "choice"?: { query id: [vc id] } }`
    /// Presents the chosen credentials, or the wallet's own. Answers the redirect URI, if any (200
    /// with a JSON string), or an empty 200.
    async fn vp_present(
        State(core): State<Arc<dyn Oid4vpModule>>,
        Json(payload): Json<PresentRequest>,
    ) -> AppResult {
        let res = core
            .vp_present(&payload.uri, payload.choice.as_ref())
            .await?;
        Ok(match res {
            Some(url) => Json(url).into_response(),
            None => StatusCode::OK.into_response(),
        })
    }
}
