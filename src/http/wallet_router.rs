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

use axum::Router;
use tower_http::cors::CorsLayer;

use crate::core::CoreWallet;
use crate::http::{ComplianceRouter, DidRouter, KeyRouter, Oid4vciRouter, Oid4vpRouter, VcRouter};

pub struct WalletRouter {
    core: Arc<CoreWallet>,
}

impl WalletRouter {
    pub fn new(core: Arc<CoreWallet>) -> Self {
        Self { core }
    }

    pub fn router(self) -> Router {
        Router::new()
            .merge(DidRouter::new(self.core.clone()).router())
            .merge(KeyRouter::new(self.core.clone()).router())
            .merge(VcRouter::new(self.core.clone()).router())
            .merge(Oid4vciRouter::new(self.core.clone()).router())
            .merge(Oid4vpRouter::new(self.core.clone()).router())
            .merge(ComplianceRouter::new(self.core.clone()).router())
            .layer(CorsLayer::permissive())
    }
}
