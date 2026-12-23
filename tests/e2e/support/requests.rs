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

//! The URIs an issuer or a verifier gives to the wallet.

use serde_json::{Value, json};
use url::Url;
use ymir_vc::types::{VcFormat, VcType, VcTypeConfig};

use super::counterpart::Counterpart;

/// A DCQL query for one credential of `vc_type`.
pub fn query(id: &str, vc_type: &str) -> Value {
    json!({ "id": id, "format": "jwt_vc_json", "meta": { "type_values": [[vc_type]] } })
}

/// An offer of what the issuer publishes, a `LegalPerson`, and of `others`.
pub fn offer(issuer: &Counterpart, others: &[&str]) -> String {
    let published = VcTypeConfig::new(VcType::from_static("LegalPerson"), VcFormat::JwtVcJson);
    let mut configurations = vec![published.to_string()];
    configurations.extend(others.iter().map(ToString::to_string));
    let offer = json!({
        "credential_issuer": issuer.url,
        "credential_configuration_ids": configurations,
        "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code" } },
    });
    uri(
        "openid-credential-offer://",
        &[("credential_offer", offer.to_string())],
    )
}

/// A presentation request by reference, signed by the verifier, that says it is of `client`.
pub fn signed_request(verifier: &Counterpart, client: &str) -> String {
    let client_id = format!("decentralized_identifier:{client}");
    let request_uri = format!("{}/request", verifier.url);
    uri(
        "openid4vp://",
        &[("client_id", client_id), ("request_uri", request_uri)],
    )
}

/// A presentation request by value, unsigned, with its `dcql`.
pub fn request(verifier: &Counterpart, dcql: Value) -> String {
    let response_uri = format!("{}/verify", verifier.url);
    uri(
        "openid4vp://",
        &[
            ("response_type", "vp_token".to_string()),
            ("response_mode", "direct_post".to_string()),
            ("client_id", format!("redirect_uri:{response_uri}")),
            ("response_uri", response_uri),
            ("nonce", "vn".to_string()),
            ("state", "st".to_string()),
            ("dcql_query", dcql.to_string()),
        ],
    )
}

/// The same, for these queries and no sets.
pub fn request_for(verifier: &Counterpart, queries: &[Value]) -> String {
    request(verifier, json!({ "credentials": queries }))
}

fn uri(scheme: &str, params: &[(&str, String)]) -> String {
    Url::parse_with_params(scheme, params).unwrap().to_string()
}
