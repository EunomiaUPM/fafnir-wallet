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
use ymir_core::errors::{BadFormat, Errors, Outcome};
use ymir_crypto::certs::Certificate;
use ymir_crypto::dids::{DidBuilder, DidDocument, DidType};
use ymir_crypto::entities::{did, key};
use ymir_crypto::keys::KeyRef;

use crate::services::{HasIdentity, HasKeys, HasRepo};

#[async_trait]
pub trait DidModule: HasIdentity + HasKeys + HasRepo + Send + Sync + 'static {
    async fn get_all(&self) -> Outcome<Vec<did::Model>> {
        self.repo().dids().get_all(None, None).await
    }

    async fn create(&self, mut entry: did::Plan) -> Outcome<did::Model> {
        if entry.keys.is_empty() {
            return Err(Errors::format(
                BadFormat::Received,
                "Missing keys to associate did",
            ));
        }

        let mut key_models = Vec::with_capacity(entry.keys.len());

        for id in &entry.keys {
            let model = self.repo().keys().get_by_id(id).await?;
            key_models.push(model)
        }

        // For did:jwk the PEM is part of the identifier. If the caller did not embed
        // the PEM in the builder (e.g. the admin UI, which only knows the key id),
        // derive it from the first key referenced in the plan.
        entry.builder = match entry.builder {
            DidBuilder::Jwk(_) => {
                let first = key_models.first().ok_or_else(|| {
                    Errors::format(BadFormat::Received, "did:jwk requires a key reference")
                })?;
                DidBuilder::new_jwk(self.keys().pem(&first.id).await?.pem())
            }
            other => other,
        };

        let did = entry.builder.build()?;

        let matched = match_keys_to_fragments(did.r#type(), key_models);

        let mut keys_ref = Vec::with_capacity(matched.len());
        let mut mapa = Vec::with_capacity(matched.len());

        for (key_model, frag) in matched {
            keys_ref.push(KeyRef::new(key_model.id.clone(), frag.clone()));
            mapa.push((self.keys().private_key(&key_model.id).await?, frag));
        }

        let first_frag = mapa.first().map(|(_, frag)| frag.clone());
        let mut did_document = DidDocument::base(&did, mapa);
        if let Some(services) = &entry.service {
            did_document.add_services(services.clone());
        };
        if let (Some(pem), Some(frag)) = (&entry.cert, first_frag) {
            did_document.add_cert(&frag, &Certificate::try_from_pem(pem)?);
        }

        let is_first = self.repo().dids().get_all(None, None).await?.is_empty();

        let model = did::Model {
            id: uuid::Uuid::new_v4().to_string(),
            did: did.id().to_string(),
            alias: entry.alias,
            r#default: is_first,
            r#type: did.r#type(),
            default_key: keys_ref.first().unwrap().clone(),
            keys: keys_ref,
            did_document,
            service: entry.service,
        };

        let model = self.repo().dids().create(model).await?;

        if is_first {
            self.identity().set(Some(model.identity()?));
        }
        Ok(model)
    }

    async fn get_default(&self) -> Outcome<did::Model> {
        self.repo().dids().get_default().await
    }

    async fn set_default(&self, id: &str) -> Outcome<did::Model> {
        let model = self.repo().dids().set_default_id(id).await?;
        self.identity().set(Some(model.identity()?));
        Ok(model)
    }

    async fn add_key(&self, id: &str, key_id: String) -> Outcome<did::Model> {
        let mut did_model = self.get_by_id(id).await?;

        match &did_model.r#type {
            DidType::Jwk => {
                return Err(Errors::format(
                    BadFormat::Received,
                    "Unable to add a new key to a did:jwk, just create a new one",
                ));
            }
            DidType::Web => {}
        }
        self.repo().keys().get_by_id(&key_id).await?;
        if did_model.keys.iter().any(|key| key.internal() == key_id) {
            return Err(Errors::format(
                BadFormat::Received,
                "The DID already has this key",
            ));
        }
        let frag = next_fragment(&did_model.keys);

        let pkey = self.keys().private_key(&key_id).await?;
        did_model.did_document.add_key(&pkey, Some(&frag));

        let key_ref = KeyRef::new(&key_id, frag);
        did_model.keys.push(key_ref);

        self.update(did_model).await
    }

    async fn delete_key(&self, id: &str, key_id: String) -> Outcome<did::Model> {
        let mut did_model = self.get_by_id(id).await?;

        match &did_model.r#type {
            DidType::Jwk => {
                return Err(Errors::format(
                    BadFormat::Received,
                    "Unable to delete a key to a did:jwk, just delete it completely",
                ));
            }
            DidType::Web => {}
        }

        let size = did_model.keys.len();

        if size == 1 {
            return Err(Errors::format(
                BadFormat::Received,
                "Cannot delete a key from a did that only has 1",
            ));
        };

        let mut removed_frags = Vec::new();

        did_model.keys.retain(|key_ref| {
            if key_ref.internal() == key_id {
                removed_frags.push(key_ref.fragment().to_string());
                false
            } else {
                true
            }
        });

        let vm_frag = removed_frags.first().ok_or_else(|| {
            Errors::format(
                BadFormat::Received,
                "Did does not contain the key to delete",
            )
        })?;

        did_model.did_document.delete_key(vm_frag);

        if key_id == did_model.default_key.internal() {
            did_model.default_key = did_model.keys.first().unwrap().clone();
        }

        self.update(did_model).await
    }

    async fn set_default_key(&self, id: &str, key: String) -> Outcome<did::Model> {
        let mut did_model = self.get_by_id(id).await?;

        let selected_key = did_model
            .keys
            .iter()
            .find(|key_ref| key_ref.internal() == key)
            .cloned()
            .ok_or_else(|| {
                Errors::format(
                    BadFormat::Received,
                    "Missing key inside did, associate it first to the did",
                )
            })?;

        did_model.default_key = selected_key;

        self.update(did_model).await
    }

    async fn get_by_id(&self, id: &str) -> Outcome<did::Model> {
        self.repo().dids().get_by_id(id).await
    }

    async fn delete(&self, id: &str) -> Outcome<()> {
        let target = self.get_by_id(id).await?;
        self.repo().dids().delete(id).await?;

        if target.default {
            match self.repo().dids().get_all(None, None).await?.first() {
                Some(next) => {
                    self.set_default(&next.id).await?;
                }
                None => self.identity().set(None),
            }
        }
        Ok(())
    }

    /// Writes `model`; if it is the default DID, the identity is taken from it again.
    async fn update(&self, model: did::Model) -> Outcome<did::Model> {
        let model = self.repo().dids().update(model).await?;
        if model.r#default {
            self.identity().set(Some(model.identity()?));
        }
        Ok(model)
    }
}

fn match_keys_to_fragments(did_type: DidType, keys: Vec<key::Model>) -> Vec<(key::Model, String)> {
    match did_type {
        DidType::Jwk => keys
            .into_iter()
            .take(1)
            .map(|k| (k, "0".to_string()))
            .collect(),
        DidType::Web => keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k, format!("key-{i}")))
            .collect(),
    }
}

/// The fragment of one more key: after the highest of `keys`, so none is repeated.
fn next_fragment(keys: &[KeyRef]) -> String {
    let highest = keys
        .iter()
        .filter_map(|key| key.fragment().strip_prefix("key-")?.parse::<usize>().ok())
        .max();
    format!("key-{}", highest.map_or(0, |n| n + 1))
}
