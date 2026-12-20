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

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ymir_core::errors::AppResult;
use ymir_http::extract::Extract;
use ymir_vc::entities::vc;
use ymir_wallet_client::services::fafnir::FafnirRoutes;

use crate::modules::VcModule;

pub struct VcRouter {
    core: Arc<dyn VcModule>,
}

impl VcRouter {
    pub fn new(core: Arc<dyn VcModule>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(FafnirRoutes::VCS, get(Self::list))
            .route(FafnirRoutes::VC_STORE, post(Self::store))
            .route(
                FafnirRoutes::VC_BY_ID,
                get(Self::get_by_id).delete(Self::delete),
            )
            .with_state(self.core)
    }

    async fn list(State(core): State<Arc<dyn VcModule>>) -> AppResult<Json<Vec<vc::Model>>> {
        Ok(Json(core.get_all().await?))
    }
    async fn store(
        State(core): State<Arc<dyn VcModule>>,
        payload: Result<Json<vc::Plan>, JsonRejection>,
    ) -> AppResult<Json<vc::Model>> {
        let payload = Extract::payload(payload)?;
        Ok(Json(core.store(payload).await?))
    }

    async fn get_by_id(
        State(core): State<Arc<dyn VcModule>>,
        Path(id): Path<String>,
    ) -> AppResult<Json<vc::Model>> {
        Ok(Json(core.get_by_id(&id).await?))
    }

    async fn delete(
        State(core): State<Arc<dyn VcModule>>,
        Path(id): Path<String>,
    ) -> AppResult<StatusCode> {
        core.delete(&id).await?;
        Ok(StatusCode::OK)
    }
}
