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

use ymir_core::errors::Outcome;
use ymir_core::types::SecretPath;
use ymir_crypto::dids::Did;
use ymir_crypto::keys::{KeyPem, KeyRef, PrivateKey, SigningCtx};
use ymir_vault::VaultTrait;

/// The private keys of the wallet, kept in the vault by their id.
#[derive(Clone)]
pub struct WalletKeys {
    vault: Arc<dyn VaultTrait>,
}

impl WalletKeys {
    pub fn new(vault: Arc<dyn VaultTrait>) -> Self {
        Self { vault }
    }

    pub async fn save(&self, id: &str, key: &KeyPem) -> Outcome<()> {
        self.vault.write(&Self::secret(id), key).await
    }

    pub async fn delete(&self, id: &str) -> Outcome<()> {
        self.vault.delete_value(Self::secret(id).as_str()).await
    }

    pub async fn pem(&self, id: &str) -> Outcome<KeyPem> {
        self.vault.read(&Self::secret(id)).await
    }

    pub async fn private_key(&self, id: &str) -> Outcome<PrivateKey> {
        let key = self.pem(id).await?;
        PrivateKey::from_safe_pem(key.pem(), key.kty(), key.crv())
    }

    /// What signs as `did` with its key `key_ref`.
    pub async fn signing_ctx(&self, did: &Did, key_ref: &KeyRef) -> Outcome<SigningCtx> {
        let key = self.private_key(key_ref.internal()).await?;
        Ok(SigningCtx::new(
            did.clone(),
            key,
            key_ref.fragment().to_string(),
        ))
    }

    /// Where the PEM of the key `id` is kept in the vault.
    fn secret(id: &str) -> SecretPath<KeyPem> {
        SecretPath::owned(format!("keys/{id}"))
    }
}
