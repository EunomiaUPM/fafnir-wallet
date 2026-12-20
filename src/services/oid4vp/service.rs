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

use std::collections::HashMap;

use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use chrono::{Duration, Utc};
use tracing::{debug, info, warn};
use uuid::Uuid;
use ymir_client::{ClientTrait, HttpBody, ResponseExt, http_client, protocol_client};
use ymir_core::errors::{ErrorReason, Errors, Outcome};
use ymir_core::utils::ParseHeaderExt;
use ymir_crypto::Verified;
use ymir_crypto::capabilities::{Signer, Verifier};
use ymir_crypto::dids::Did;
use ymir_crypto::jwt::{Jwt, JwtCheck, JwtClaims, JwtHeaderTrait};
use ymir_oid4vc::verification::{
    AuthorizationRequest, DirectPostResponse, REQUEST_OBJECT_MEDIA_TYPE, RequestObjectPayload,
    RequestReference, ResolvedRequest, SELF_ISSUED_AUDIENCE, UNTRUSTED_REQUEST,
};
use ymir_vc::entities::vc;
use ymir_vc::vps::{VpJwtClaimsBuilder, VpPayload};

use crate::selection::{Presented, Selected, Selection};
use crate::services::WalletKeys;
use crate::services::oid4vp::Oid4vpTrait;

pub struct Oid4vpService {
    keys: WalletKeys,
}

impl Oid4vpService {
    pub fn new(keys: WalletKeys) -> Self {
        Self { keys }
    }
}

#[async_trait]
impl Oid4vpTrait for Oid4vpService {
    async fn resolve_request(&self, uri: &str) -> Outcome<ResolvedRequest> {
        match RequestReference::parse(uri)? {
            Some(reference) => {
                let object = self.fetch_request_object(&reference).await?;
                ResolvedRequest::signed(&object, &reference)
            }
            None => ResolvedRequest::by_value(uri),
        }
    }

    async fn present(
        &self,
        request: &AuthorizationRequest,
        selection: &Selection,
    ) -> Outcome<Option<String>> {
        let holder = &selection.holder;
        let sig_ctx = self.keys.signing_ctx(&holder.did, &holder.key).await?;

        // §8.1: query id -> array of presentations answering it.
        let mut vp_token: HashMap<&str, Vec<String>> = HashMap::new();
        for Selected { query_id, vcs } in &selection.selected {
            let claims = presentation_claims(request, vcs, &holder.did)?;
            let vp_jwt = Signer::sign_enveloped(&sig_ctx, &claims)?;
            vp_token.insert(query_id, vec![vp_jwt.as_str().to_string()]);
        }

        let mut form = HashMap::new();
        form.insert("vp_token".to_string(), serde_json::to_string(&vp_token)?);
        if let Some(state) = &request.state {
            form.insert("state".to_string(), state.clone());
        }

        // The verifier may run its checks before answering (a Dispatcher calls its engine).
        let resp = protocol_client()
            .post(
                &request.response_uri,
                Some(form_headers()?),
                HttpBody::form(&form)?,
            )
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let reason = resp
                .refusal()
                .await
                .unwrap_or_else(|| format!("the verifier answered {status}"));
            return Err(Errors::forbidden(format!("Verification failed: {reason}")));
        }

        // §8.2: a JSON object, maybe with where to send the user next.
        let body = resp.parse_text().await.unwrap_or_default();
        info!("Verifier answered {status}: {body}");
        if body.trim().is_empty() {
            return Ok(None);
        }
        match serde_json::from_str::<DirectPostResponse>(&body) {
            Ok(answer) => Ok(answer.redirect_uri),
            Err(_) => {
                warn!("Verifier response was not a JSON object: {}", body);
                Ok(None)
            }
        }
    }

    async fn refuse(
        &self,
        request: &AuthorizationRequest,
        error: &str,
        description: &str,
    ) -> Outcome<()> {
        let mut form = HashMap::new();
        form.insert("error".to_string(), error.to_string());
        form.insert("error_description".to_string(), description.to_string());
        if let Some(state) = &request.state {
            form.insert("state".to_string(), state.clone());
        }

        // Any answer will do: the verifier closes the request with a failure on its side.
        let resp = http_client()
            .post(
                &request.response_uri,
                Some(form_headers()?),
                HttpBody::form(&form)?,
            )
            .await?;
        debug!(
            "Refusal sent to {}: {}",
            request.response_uri,
            resp.status()
        );
        Ok(())
    }
}

impl Oid4vpService {
    /// Fetches the Request Object of a request by reference (§5.10) and checks it: `typ`,
    /// signed by the DID of the Client Identifier for any wallet (`aud`), not expired, and
    /// echoing the `wallet_nonce` sent with a POST.
    async fn fetch_request_object(
        &self,
        reference: &RequestReference,
    ) -> Outcome<Verified<Jwt<RequestObjectPayload>>> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, REQUEST_OBJECT_MEDIA_TYPE.parse_header()?);

        let wallet_nonce = reference.post.then(|| Uuid::new_v4().simple().to_string());
        let resp = match &wallet_nonce {
            Some(nonce) => {
                let mut form = HashMap::new();
                form.insert("wallet_nonce".to_string(), nonce.clone());
                let headers = form_headers_accepting(REQUEST_OBJECT_MEDIA_TYPE)?;
                http_client()
                    .post(
                        &reference.request_uri,
                        Some(headers),
                        HttpBody::form(&form)?,
                    )
                    .await?
            }
            None => {
                http_client()
                    .get(&reference.request_uri, Some(headers))
                    .await?
            }
        };
        if !resp.status().is_success() {
            return Err(Errors::forbidden(format!(
                "The verifier did not serve its Request Object: {}",
                resp.status()
            )));
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        if !content_type.starts_with(REQUEST_OBJECT_MEDIA_TYPE)
            && !content_type.starts_with("application/jwt")
        {
            warn!("Request Object served as '{content_type}'");
        }

        let request = Jwt::<RequestObjectPayload>::parse(resp.parse_text().await?.trim())?;
        let check = JwtCheck::did(Some(SELF_ISSUED_AUDIENCE.to_string()));
        // `verify_enveloped` checks the `typ` (oauth-authz-req+jwt) and the `aud`.
        let request = Verifier::verify_enveloped(request, check)
            .await
            .map_err(|e| untrusted(format!("Invalid Request Object signature: {}", e.reason())))?;
        let kid = request
            .kid()
            .map_err(|e| untrusted(e.reason().to_string()))?;
        if kid.did().id() != reference.did() {
            return Err(untrusted(
                "The Request Object is not signed by the DID of its client_id",
            ));
        }
        match request.claims().exp() {
            Some(exp) if exp >= Utc::now().timestamp() => {}
            _ => return Err(untrusted("The Request Object has expired")),
        }
        if wallet_nonce.is_some() && request.body().wallet_nonce != wallet_nonce {
            return Err(untrusted(
                "The Request Object does not echo the wallet_nonce",
            ));
        }

        debug!("Request Object of {} verified", reference.client_id);
        Ok(request)
    }
}

/// The request is not authentic: the caller tells it apart by its code.
fn untrusted(message: impl Into<String>) -> Errors {
    Errors::validation_with(vec![ErrorReason {
        path: "request_object".to_string(),
        code: UNTRUSTED_REQUEST,
        message: message.into(),
    }])
}

/// The claims of one presentation: the credentials, bound to the request by `aud` (the full
/// Client Identifier, prefix included) and `nonce` (B.1.3.1.2).
fn presentation_claims(
    request: &AuthorizationRequest,
    vcs: &[vc::Model],
    holder_did: &Did,
) -> Outcome<JwtClaims<VpPayload>> {
    let Presented { jwts, version } = Presented::new(vcs)?;
    let now = Utc::now();
    Ok(VpJwtClaimsBuilder::new(version)
        .presentation(
            format!("urn:uuid:{}", Uuid::new_v4()),
            holder_did.id(),
            jwts,
        )
        .aud(request.client_id.clone())
        .nonce(request.nonce.clone())
        .iat(now)
        .exp(now + Duration::seconds(300))
        .build())
}

/// §8.2: the answer goes as a form; the verifier replies JSON.
fn form_headers() -> Outcome<HeaderMap> {
    form_headers_accepting("application/json")
}

/// A form post accepting `accept` back.
fn form_headers_accepting(accept: &str) -> Outcome<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse_header()?,
    );
    headers.insert(ACCEPT, accept.parse_header()?);
    Ok(headers)
}
