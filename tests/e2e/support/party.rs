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

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ymir_crypto::dids::{Did, DidBuilder};
use ymir_crypto::keys::{PrivateKey, SigningCtx};

/// What goes before the 32 bytes of an Ed25519 key in its PKCS#8 (RFC 8410).
const PKCS8_ED25519: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Someone with a new key and its `did:jwk`.
pub struct Party {
    pub pem: String,
    pub did: Did,
    pub ctx: SigningCtx,
}

impl Party {
    pub fn new() -> Self {
        let pem = new_key_pem();
        let did = DidBuilder::new_jwk(&pem).build().unwrap();
        let key = PrivateKey::try_from_pkcs8_pem(&pem).unwrap();
        let ctx = SigningCtx::new(did.clone(), key, "0".to_string());
        Self { pem, did, ctx }
    }

    pub fn id(&self) -> &str {
        self.did.id()
    }

    /// The same key, signing as `other`.
    pub fn posing_as(self, other: &Party) -> Self {
        Self {
            did: other.did.clone(),
            ..self
        }
    }
}

fn new_key_pem() -> String {
    let PrivateKey::Ed25519 { sk } = PrivateKey::generate_ed25519() else {
        unreachable!("an Ed25519 key was asked for")
    };
    let der = [&PKCS8_ED25519[..], &sk.to_bytes()].concat();
    let body = STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}
