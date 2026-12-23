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

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use ymir_crypto::capabilities::{Signer, Verifier};
use ymir_crypto::jwt::{Jwt, JwtCheck, JwtClaims};
use ymir_oid4vc::issuance::DidPossession;
use ymir_oid4vc::issuance::metadata::IssuerMetadata;
use ymir_oid4vc::verification::RequestObjectPayload;
use ymir_vc::status::Bitstring;
use ymir_vc::types::VcType;
use ymir_vc::vcs::{VcClaimsExt, VcPayload};
use ymir_vc::vps::{VpClaimsExt, VpPayload};

use super::credentials::{credential, credential_v1, forged};
use super::party::Party;
use super::requests::query;

/// The place in the status list that is revoked.
pub const REVOKED: u64 = 7;

/// An issuer, a verifier and a compliance service, all in one, with the same key.
#[derive(Clone)]
pub struct Counterpart {
    /// Where it says it is.
    pub url: String,
    pub party: Arc<Party>,
    state: Arc<Mutex<Exchange>>,
}

/// How it has to answer, and what it has been sent.
#[derive(Default)]
pub struct Exchange {
    /// How many more nonces it will refuse.
    pub nonces_to_refuse: u32,
    /// It issues credentials with a wrong signature.
    pub forges: bool,
    /// The status with which it refuses the presentations.
    pub refusal: Option<StatusCode>,

    /// Access tokens given.
    pub tokens: u32,
    nonces: u32,
    /// The nonces of the proofs taken as good.
    pub proofs: Vec<String>,
    pub credential_requests: Vec<Value>,
    /// The answers to its presentation requests.
    pub answers: Vec<HashMap<String, String>>,
    /// The content type of the compliance requests.
    pub compliance: Vec<String>,
}

impl Counterpart {
    pub async fn start() -> Self {
        Self::start_as("127.0.0.1").await
    }

    /// Listening in this machine, but saying that it is at `host`.
    pub async fn start_as(host: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counterpart = Self {
            url: format!("http://{host}:{port}"),
            party: Arc::new(Party::new()),
            state: Default::default(),
        };
        let router = counterpart.router();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        counterpart
    }

    fn router(&self) -> Router {
        Router::new()
            .route("/.well-known/openid-credential-issuer", get(metadata))
            .route("/.well-known/oauth-authorization-server", get(oauth))
            .route("/token", post(token))
            .route("/nonce", post(nonce))
            .route("/credential", post(issue))
            .route("/status", get(status_list))
            .route("/request", get(request_object))
            .route("/verify", post(verify))
            .route("/compliance", post(compliance))
            .with_state(self.clone())
    }

    pub fn id(&self) -> &str {
        self.party.id()
    }

    pub fn exchange(&self) -> MutexGuard<'_, Exchange> {
        self.state.lock().unwrap()
    }

    /// The last answer to a presentation request.
    pub fn last_answer(&self) -> HashMap<String, String> {
        self.exchange().answers.last().cloned().unwrap_or_default()
    }

    /// The first presentation of the last answer to `query`.
    pub fn presentation(&self, query: &str) -> Jwt<VpPayload> {
        Jwt::parse(&self.presentations()[query][0]).unwrap()
    }

    /// The ids of the credentials in the last answer, by query.
    pub fn presented(&self) -> BTreeMap<String, Vec<String>> {
        let ids = |vps: Vec<String>| vps.iter().flat_map(|vp| credential_ids(vp)).collect();
        self.presentations()
            .into_iter()
            .map(|(query, vps)| (query, ids(vps)))
            .collect()
    }

    fn presentations(&self) -> BTreeMap<String, Vec<String>> {
        let answer = self.last_answer();
        serde_json::from_str(answer.get("vp_token").expect("a presentation")).unwrap()
    }
}

fn credential_ids(presentation: &str) -> Vec<String> {
    let presentation = Jwt::<VpPayload>::parse(presentation).unwrap();
    let credentials = presentation.unverified_claims().vp_doc().credential_jwts();
    let id = |jwt: String| {
        let credential = Jwt::<VcPayload>::parse(&jwt).unwrap();
        credential.unverified_claims().vc_doc().id().to_string()
    };
    credentials.unwrap().into_iter().map(id).collect()
}

// ===== ISSUER ====================================================================================

async fn metadata(State(me): State<Counterpart>) -> Json<IssuerMetadata> {
    let credential = format!("{}/credential", me.url);
    let nonce = format!("{}/nonce", me.url);
    let published = [VcType::from_static("LegalPerson")];
    Json(IssuerMetadata::new(
        &me.url,
        &credential,
        &nonce,
        &published,
    ))
}

async fn oauth(State(me): State<Counterpart>) -> Json<Value> {
    Json(json!({ "issuer": me.url, "token_endpoint": format!("{}/token", me.url) }))
}

async fn token(State(me): State<Counterpart>) -> Json<Value> {
    me.exchange().tokens += 1;
    Json(json!({ "access_token": "tok", "token_type": "Bearer", "expires_in": 60 }))
}

async fn nonce(State(me): State<Counterpart>) -> Json<Value> {
    let mut exchange = me.exchange();
    exchange.nonces += 1;
    Json(json!({ "c_nonce": format!("n{}", exchange.nonces) }))
}

/// Issues a `LegalPerson` with the id `urn:vc:<nonce>` to whoever signs the proof.
async fn issue(State(me): State<Counterpart>, Json(body): Json<Value>) -> Response {
    let proof = body["proofs"]["jwt"][0].as_str().unwrap().to_string();
    {
        let mut exchange = me.exchange();
        exchange.credential_requests.push(body);
        if exchange.nonces_to_refuse > 0 {
            exchange.nonces_to_refuse -= 1;
            let error = json!({ "error": "invalid_nonce", "error_description": "stale" });
            return (StatusCode::BAD_REQUEST, Json(error)).into_response();
        }
    }

    let proof = Jwt::<DidPossession>::parse(&proof).unwrap();
    let proof = Verifier::verify_enveloped(proof, JwtCheck::did(Some(me.url.clone())))
        .await
        .unwrap();
    let nonce = proof.claims().nonce().unwrap().to_string();
    let holder = proof.signer_did().unwrap().id();
    let mut jwt = credential_v1(&me.party, "LegalPerson", holder, &format!("urn:vc:{nonce}"));

    let mut exchange = me.exchange();
    exchange.proofs.push(nonce);
    if exchange.forges {
        jwt = forged(&jwt);
    }
    Json(json!({ "credentials": [{ "credential": jwt }] })).into_response()
}

async fn status_list(State(me): State<Counterpart>) -> String {
    let mut places = Bitstring::new(131_072);
    places.set(REVOKED as usize, true).unwrap();
    let url = format!("{}/status", me.url);
    let subject = json!({ "credentialSubject": {
        "id": format!("{url}#list"),
        "type": "BitstringStatusList",
        "statusPurpose": "revocation",
        "encodedList": places.encode().unwrap(),
    }});
    credential(
        &me.party,
        "BitstringStatusListCredential",
        "urn:list",
        &url,
        subject,
    )
}

// ===== VERIFIER ==================================================================================

/// Its signed request, for a `LegalPerson`.
async fn request_object(State(me): State<Counterpart>) -> Response {
    let request: RequestObjectPayload = serde_json::from_value(json!({
        "client_id": format!("decentralized_identifier:{}", me.id()),
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "response_uri": format!("{}/verify", me.url),
        "state": "st",
        "dcql_query": { "credentials": [query("q", "LegalPerson")] },
    }))
    .unwrap();
    let claims = JwtClaims::new(request)
        .with_aud("https://self-issued.me/v2")
        .with_nonce("vn")
        .with_exp(Utc::now() + Duration::seconds(60));
    let jwt = Signer::sign_enveloped(&me.party.ctx, &claims).unwrap();
    let content_type = (header::CONTENT_TYPE, "application/oauth-authz-req+jwt");
    ([content_type], jwt.as_str().to_string()).into_response()
}

async fn verify(
    State(me): State<Counterpart>,
    Form(answer): Form<HashMap<String, String>>,
) -> Response {
    let mut exchange = me.exchange();
    exchange.answers.push(answer);
    match exchange.refusal {
        Some(status) => (status, Json(json!({ "details": "policy not met" }))).into_response(),
        None => Json(json!({ "redirect_uri": "https://next.example" })).into_response(),
    }
}

// ===== COMPLIANCE ================================================================================

async fn compliance(State(me): State<Counterpart>, headers: HeaderMap) -> String {
    let content_type = headers[header::CONTENT_TYPE].to_str().unwrap().to_string();
    me.exchange().compliance.push(content_type);
    credential_v1(
        &me.party,
        "Compliance",
        "did:web:someone",
        "urn:vc:compliance",
    )
}
