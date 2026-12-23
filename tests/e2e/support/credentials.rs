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

use chrono::Utc;
use serde_json::{Value, json};
use ymir_crypto::capabilities::Signer;
use ymir_crypto::jwt::JwtClaims;
use ymir_vc::vcs::VcPayload;

use super::party::Party;

/// A credential of the data model 2.0; `extra` replaces or adds members.
pub fn credential(issuer: &Party, vc_type: &str, holder: &str, id: &str, extra: Value) -> String {
    let mut doc = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": id,
        "type": ["VerifiableCredential", vc_type],
        "issuer": issuer.id(),
        "credentialSubject": { "id": holder },
    });
    for (member, value) in extra.as_object().unwrap() {
        doc[member] = value.clone();
    }
    signed(issuer, doc)
}

/// A credential of the data model 1.1, inside the `vc` claim.
pub fn credential_v1(issuer: &Party, vc_type: &str, holder: &str, id: &str) -> String {
    let doc = json!({ "vc": {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": id,
        "type": ["VerifiableCredential", vc_type],
        "issuer": issuer.id(),
        "credentialSubject": { "id": holder },
    }});
    signed(issuer, doc)
}

/// The same token with another signature.
pub fn forged(jwt: &str) -> String {
    let (signed, signature) = jwt.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { 'B' } else { 'A' };
    format!("{signed}.{first}{}", &signature[1..])
}

fn signed(issuer: &Party, doc: Value) -> String {
    let payload: VcPayload = serde_json::from_value(doc).unwrap();
    let claims = JwtClaims::new(payload)
        .with_iss(issuer.id())
        .with_iat(Utc::now());
    let jwt = Signer::sign_enveloped(&issuer.ctx, &claims).unwrap();
    jwt.as_str().to_string()
}
