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
use ymir_crypto::entities::key;
use ymir_http::extract::Extract;
use ymir_wallet_client::services::fafnir::FafnirRoutes;

use crate::modules::KeyModule;

pub struct KeyRouter {
    core: Arc<dyn KeyModule>,
}

impl KeyRouter {
    pub fn new(core: Arc<dyn KeyModule>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(FafnirRoutes::KEYS, get(Self::get_all))
            .route(FafnirRoutes::KEY_NEW, post(Self::create))
            .route(
                FafnirRoutes::KEY_BY_ID,
                get(Self::get_by_id).delete(Self::delete),
            )
            .with_state(self.core)
    }

    async fn get_all(State(core): State<Arc<dyn KeyModule>>) -> AppResult<Json<Vec<key::Model>>> {
        Ok(Json(core.get_all().await?))
    }

    async fn create(
        State(core): State<Arc<dyn KeyModule>>,
        payload: Result<Json<key::Plan>, JsonRejection>,
    ) -> AppResult<(StatusCode, Json<key::Model>)> {
        let payload = Extract::payload(payload)?;
        Ok((StatusCode::CREATED, Json(core.create(payload).await?)))
    }

    async fn get_by_id(
        State(core): State<Arc<dyn KeyModule>>,
        Path(id): Path<String>,
    ) -> AppResult<Json<key::Model>> {
        Ok(Json(core.get_by_id(&id).await?))
    }

    async fn delete(
        State(core): State<Arc<dyn KeyModule>>,
        Path(id): Path<String>,
    ) -> AppResult<StatusCode> {
        core.delete(&id).await?;
        Ok(StatusCode::OK)
    }
}
