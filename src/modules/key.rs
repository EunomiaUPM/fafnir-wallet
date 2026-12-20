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
use chrono::Utc;
use ymir_core::errors::{Errors, OrNoneExt, Outcome};
use ymir_crypto::entities::key;
use ymir_crypto::keys::KeyPem;

use crate::errors::KeyErrors;
use crate::services::{HasKeys, HasRepo};

#[async_trait]
pub trait KeyModule: HasKeys + HasRepo + Send + Sync + 'static {
    async fn get_all(&self) -> Outcome<Vec<key::Model>> {
        self.repo().keys().get_all(None, None).await
    }

    async fn get_by_id(&self, id: &str) -> Outcome<key::Model> {
        self.repo().keys().get_by_id(id).await
    }

    /// Registers a key. The same key under the same id again is fine; another one is refused.
    async fn create(&self, plan: key::Plan) -> Outcome<key::Model> {
        let key = KeyPem::priv_from_pem(&plan.pem)?;
        if let Some(model) = self.get_by_id(&plan.id).await.or_none()? {
            return match self.keys().pem(&plan.id).await?.pem() == key.pem() {
                true => Ok(model),
                false => Err(Errors::key_exists(plan.id)),
            };
        }

        // The row goes first: of two at once with the same id, only one gets to write its PEM.
        let model = self
            .repo()
            .keys()
            .create(key::Model {
                id: plan.id,
                alias: plan.alias,
                kty: key.kty().clone(),
                crv: key.crv().cloned(),
                created_at: Utc::now(),
            })
            .await?;
        if let Err(e) = self.keys().save(&model.id, &key).await {
            self.repo().keys().delete(&model.id).await?;
            return Err(e);
        }
        Ok(model)
    }

    /// Deletes a key and its PEM, unless a DID uses it.
    async fn delete(&self, id: &str) -> Outcome<()> {
        self.get_by_id(id).await?;
        let dids = self.repo().dids().get_all(None, None).await?;
        let user = dids
            .iter()
            .find(|did| did.keys.iter().any(|key| key.internal() == id));
        if let Some(user) = user {
            return Err(Errors::key_in_use(id, &user.did));
        }
        self.repo().keys().delete(id).await?;
        self.keys().delete(id).await
    }
}
