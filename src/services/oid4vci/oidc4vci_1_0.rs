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

use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use chrono::Utc;
use serde_json::Value;
use tokio::sync::RwLock;
use tracing::{debug, info};
use url::Url;
use ymir_crypto::capabilities::Signer;
use ymir_data::entities::wallet::vc;
use ymir_core::errors::{BadFormat, Errors, MissingAction, Outcome, PetitionFailure};
use ymir_oid4vc::errors::CredentialErrorCode::InvalidNonce;
use ymir_oid4vc::errors::{CredentialError, CredentialErrors};
use ymir_core::client::ClientTrait;
use ymir_vault::{VaultService, VaultTrait};
use ymir_core::types::http::HttpBody;
use ymir_oid4vc::issuance::{
    AuthServerMetadata, CredReqProof, CredReqProofs, CredentialRequest, DidPossession, GiveVC,
    IssuerMetadata, IssuingToken, NonceResponse, OidcGrantType, PreAuthorizedCodeGrant,
    TokenRequest, VcCredOffer,
};
use ymir_crypto::jwt::JwtClaims;
use ymir_crypto::keys::{PrivateKey, SigningCtx};
use ymir_crypto::PemHelper;
use ymir_vc::VcTypeConfig;
use ymir_wallet_client::types::Identity;
use ymir_core::utils::{
    ParseHeaderExt, ResponseExt, get_query_param, http_client, json_headers, protocol_client,
};

use crate::services::oid4vci::Oid4vciTrait;
use crate::utils::{normalize_host, parse_or_fail, refusal_text};

pub struct Oid4vciService {
    identity: Arc<RwLock<Option<Identity>>>,
    vault: Arc<VaultService>,
    is_docker: bool,
}

impl Oid4vciService {
    pub fn new(
        identity: Arc<RwLock<Option<Identity>>>,
        vault: Arc<VaultService>,
        is_docker: bool,
    ) -> Self {
        Self {
            identity,
            vault,
            is_docker,
        }
    }
}

#[async_trait]
impl Oid4vciTrait for Oid4vciService {
    async fn resolve_offer(&self, uri: &str) -> Outcome<VcCredOffer> {
        let parsed = Url::parse(uri)
            .map_err(|e| Errors::parse(format!("Invalid offer URI: {uri}"), Some(Box::new(e))))?;

        if let Ok(json) = get_query_param(&parsed, "credential_offer") {
            debug!("OID4VCI: offer by value");
            return serde_json::from_str(&json).map_err(|e| {
                Errors::parse(
                    "credential_offer payload is not valid JSON",
                    Some(Box::new(e)),
                )
            });
        }

        if let Ok(uri) = get_query_param(&parsed, "credential_offer_uri") {
            debug!("OID4VCI: offer by reference → {}", uri);
            let uri = normalize_host(uri, self.is_docker);
            let res = http_client().get(&uri, Some(json_headers())).await?;
            return parse_or_fail(res, &uri, "GET").await;
        }

        Err(Errors::format(
            BadFormat::Received,
            "URI lacks both credential_offer and credential_offer_uri",
            None,
        ))
    }

    async fn accept_offer(&self, offer: &VcCredOffer) -> Outcome<Vec<vc::Plan>> {
        let pre_auth = self.extract_pre_auth_grant(offer)?;

        let issuer_meta = self.resolve_issuer(offer).await?;
        let auth_meta = self
            .resolve_auth(&issuer_meta, pre_auth.authorization_server.clone())
            .await?;

        let token = self.request_token(&auth_meta, &pre_auth).await?;

        // 1.0 issuers publish a Nonce Endpoint; the drafts gave the nonce with the token.
        let one_zero = issuer_meta.nonce_endpoint.is_some();
        let mut plans = Vec::with_capacity(offer.credential_configuration_ids.len());
        for conf_id in &offer.credential_configuration_ids {
            let Some(conf) = issuer_meta.credential_configurations_supported.get(conf_id) else {
                continue;
            };

            let mut retried = false;
            let plan = loop {
                // A proof only where the configuration asks for one (1.0 §8.2), with its nonce.
                let proof = match conf.proof_types_supported {
                    Some(_) => {
                        let nonce = match &issuer_meta.nonce_endpoint {
                            Some(endpoint) => Some(self.request_nonce(endpoint).await?),
                            None => token.c_nonce.clone(),
                        };
                        Some(self.build_proof(&offer.credential_issuer, nonce.as_deref()).await?)
                    }
                    None => None,
                };

                let answer = self
                    .request_credential(
                        &issuer_meta.credential_endpoint,
                        conf_id,
                        proof,
                        one_zero,
                        &token.access_token,
                    )
                    .await;
                match answer {
                    // A nonce refused (expired, or lost by the issuer) is asked for again, once.
                    Err(e)
                        if one_zero
                            && !retried
                            && e.downcast::<CredentialError>()
                                .is_some_and(|c| c.code == InvalidNonce) =>
                    {
                        retried = true;
                    }
                    // Told in the wallet's own error shape, not the issuer's.
                    answer => {
                        break answer.map_err(|e| match e.downcast::<CredentialError>() {
                            Some(c) => Errors::forbidden(
                                format!("Issuer refused the credential: {}", c.reason),
                                None,
                            ),
                            None => e,
                        })?;
                    }
                }
            };
            plans.push(plan);
        }

        info!("received VC(s) {} ", plans.len());
        Ok(plans)
    }
}

impl Oid4vciService {
    fn extract_pre_auth_grant(&self, offer: &VcCredOffer) -> Outcome<PreAuthorizedCodeGrant> {
        if offer.credential_configuration_ids.is_empty() {
            return Err(Errors::format(
                BadFormat::Received,
                "credential offer has no credential_configuration_ids",
                None,
            ));
        }

        let grants = offer
            .grants
            .as_ref()
            .ok_or_else(|| Errors::not_impl("An empty grant is not supported", None))?;

        grants.pre_authorized_code.clone().ok_or_else(|| {
            Errors::not_impl(
                "Missing pre-authorized_code grant — only this grant type is supported",
                None,
            )
        })
    }

    async fn resolve_issuer(&self, offer: &VcCredOffer) -> Outcome<IssuerMetadata> {
        let host = normalize_host(&offer.credential_issuer, self.is_docker);
        let url = format!("{}/.well-known/openid-credential-issuer", host);
        let res = http_client().get(&url, Some(json_headers())).await?;
        parse_or_fail(res, &url, "GET").await
    }

    async fn resolve_auth(
        &self,
        issuer_metadata: &IssuerMetadata,
        specific_one: Option<String>,
    ) -> Outcome<AuthServerMetadata> {
        let auth_url = specific_one.unwrap_or_else(|| {
            issuer_metadata
                .authorization_servers
                .as_ref()
                .and_then(|s| s.first().cloned())
                .unwrap_or_else(|| issuer_metadata.credential_issuer.clone())
        });

        let auth_url = normalize_host(&auth_url, self.is_docker);
        let url = format!("{}/.well-known/oauth-authorization-server", auth_url);
        let res = http_client().get(&url, Some(json_headers())).await?;
        parse_or_fail(res, &url, "GET").await
    }

    async fn request_token(
        &self,
        auth_meta: &AuthServerMetadata,
        pre_auth: &PreAuthorizedCodeGrant,
    ) -> Outcome<IssuingToken> {
        let token_req = TokenRequest {
            grant_type: OidcGrantType::PreAuthorizedCode,
            pre_authorized_code: pre_auth.pre_authorized_code.clone(),
            tx_code: None,
            client_id: None,
        };

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse_header()?,
        );
        headers.insert(ACCEPT, "application/json".parse_header()?);

        let token_endpoint = normalize_host(&auth_meta.token_endpoint, self.is_docker);
        let res = http_client()
            .post(
                &token_endpoint,
                Some(headers),
                HttpBody::form(&token_req)?,
            )
            .await?;

        parse_or_fail(res, &token_endpoint, "POST").await
    }

    async fn build_proof(&self, credential_issuer: &str, c_nonce: Option<&str>) -> Outcome<String> {
        let identity = self.identity.read().await;

        let identity = identity.as_ref().ok_or_else(|| {
            Errors::missing_action(
                MissingAction::Did,
                "There is not a default did stored",
                None,
            )
        })?;

        let key: PemHelper = self.vault.read(None, identity.key_ref().internal()).await?;
        let private_key = PrivateKey::from_safe_pem(key.pem(), key.kty(), key.crv())?;

        let sig_ctx = SigningCtx::new(
            identity.did().clone(),
            private_key,
            identity.key_ref().fragment().to_string(),
        );

        // Without a nonce the issuer does not ask for one (1.0 §12.2.4, no Nonce Endpoint).
        let mut possession = JwtClaims::new(DidPossession {})
            .with_iss(identity.did().id())
            .with_aud(credential_issuer)
            .with_iat(Utc::now());
        if let Some(c_nonce) = c_nonce {
            possession = possession.with_nonce(c_nonce);
        }

        let jwt = Signer::sign_enveloped(&sig_ctx, &possession)?;
        Ok(jwt.as_str().to_string())
    }

    /// A fresh `c_nonce` from the issuer's Nonce Endpoint (OID4VCI 1.0 §7).
    async fn request_nonce(&self, endpoint: &str) -> Outcome<String> {
        let endpoint = normalize_host(endpoint, self.is_docker);
        let res = http_client()
            .post(&endpoint, Some(json_headers()), HttpBody::None)
            .await?;
        let nonce: NonceResponse = parse_or_fail(res, &endpoint, "POST").await?;
        Ok(nonce.c_nonce)
    }

    async fn request_credential(
        &self,
        credential_endpoint: &str,
        conf_id: &VcTypeConfig,
        proof: Option<String>,
        one_zero: bool,
        access_token: &str,
    ) -> Outcome<vc::Plan> {
        // 1.0 takes `proofs`; the drafts, `proof`.
        let (proof, proofs) = match proof {
            Some(jwt) if one_zero => {
                (None, Some(CredReqProofs { jwt: Some(vec![jwt]), ..Default::default() }))
            }
            Some(jwt) => (Some(CredReqProof::Jwt { jwt }), None),
            None => (None, None),
        };
        let req = CredentialRequest {
            credential_configuration_id: Some(conf_id.clone()),
            credential_identifier: None,
            proof,
            proofs,
            credential_response_encryption: None,
        };

        let mut headers = json_headers();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", access_token).parse_header()?,
        );
        let credential_endpoint = normalize_host(credential_endpoint, self.is_docker);
        // An issuer may check compliance before answering (a Dispatcher calls its engine).
        let res = protocol_client()
            .post(&credential_endpoint, Some(headers), HttpBody::json(&req)?)
            .await?;

        // The 1.0 refusal (§8.3.1.2) keeps its code, so a stale nonce can be retried.
        let status = res.status();
        if status == StatusCode::BAD_REQUEST {
            let body = res.parse_text().await.unwrap_or_default();
            let refusal: Value = serde_json::from_str(&body).unwrap_or_default();
            let reason =
                refusal_text(&body).unwrap_or_else(|| format!("the issuer answered {status}"));
            return Err(match refusal["error"].as_str() {
                Some("invalid_nonce") => Errors::credential_request(InvalidNonce, reason),
                _ => Errors::petition(
                    &credential_endpoint,
                    "POST",
                    Some(status),
                    PetitionFailure::HttpStatus(status),
                    reason,
                    None,
                ),
            });
        }
        let give_vc: GiveVC = parse_or_fail(res, &credential_endpoint, "POST").await?;

        let body = give_vc
            .credentials
            .and_then(|mut v| v.pop().map(|item| item.credential))
            .ok_or_else(|| {
                Errors::format(
                    BadFormat::Received,
                    "Issuer returned no credentials in response",
                    None,
                )
            })?;

        Ok(vc::Plan { vc_body: body })
    }
}
