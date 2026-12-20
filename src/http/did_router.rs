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
use ymir_crypto::entities::did;
use ymir_http::extract::Extract;
use ymir_wallet_client::services::fafnir::FafnirRoutes;

use crate::modules::DidModule;

pub struct DidRouter {
    core: Arc<dyn DidModule>,
}

impl DidRouter {
    pub fn new(core: Arc<dyn DidModule>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(FafnirRoutes::DIDS, get(Self::get_all))
            .route(FafnirRoutes::DID_NEW, post(Self::create))
            .route(FafnirRoutes::DID_DEFAULT, get(Self::get_default))
            .route(FafnirRoutes::DID_SET_DEFAULT, post(Self::set_default))
            .route(
                FafnirRoutes::DID_KEY,
                post(Self::add_key).delete(Self::delete_key),
            )
            .route(FafnirRoutes::DID_DEFAULT_KEY, post(Self::default_key))
            .route(
                FafnirRoutes::DID_BY_ID,
                get(Self::get_by_id).delete(Self::delete),
            )
            .with_state(self.core)
    }

    async fn get_all(State(core): State<Arc<dyn DidModule>>) -> AppResult<Json<Vec<did::Model>>> {
        Ok(Json(core.get_all().await?))
    }

    async fn create(
        State(core): State<Arc<dyn DidModule>>,
        payload: Result<Json<did::Plan>, JsonRejection>,
    ) -> AppResult<(StatusCode, Json<did::Model>)> {
        let payload = Extract::payload(payload)?;
        Ok((StatusCode::CREATED, Json(core.create(payload).await?)))
    }

    async fn get_default(State(core): State<Arc<dyn DidModule>>) -> AppResult<Json<did::Model>> {
        Ok(Json(core.get_default().await?))
    }

    async fn set_default(
        State(core): State<Arc<dyn DidModule>>,
        Path(id): Path<String>,
    ) -> AppResult<Json<did::Model>> {
        Ok(Json(core.set_default(&id).await?))
    }

    async fn add_key(
        State(core): State<Arc<dyn DidModule>>,
        Path((id, key_id)): Path<(String, String)>,
    ) -> AppResult<Json<did::Model>> {
        Ok(Json(core.add_key(&id, key_id).await?))
    }

    async fn delete_key(
        State(core): State<Arc<dyn DidModule>>,
        Path((id, key_id)): Path<(String, String)>,
    ) -> AppResult<Json<did::Model>> {
        Ok(Json(core.delete_key(&id, key_id).await?))
    }

    async fn default_key(
        State(core): State<Arc<dyn DidModule>>,
        Path((id, key_id)): Path<(String, String)>,
    ) -> AppResult<Json<did::Model>> {
        Ok(Json(core.set_default_key(&id, key_id).await?))
    }

    async fn get_by_id(
        State(core): State<Arc<dyn DidModule>>,
        Path(id): Path<String>,
    ) -> AppResult<Json<did::Model>> {
        Ok(Json(core.get_by_id(&id).await?))
    }

    async fn delete(
        State(core): State<Arc<dyn DidModule>>,
        Path(id): Path<String>,
    ) -> AppResult<StatusCode> {
        core.delete(&id).await?;
        Ok(StatusCode::OK)
    }
}
