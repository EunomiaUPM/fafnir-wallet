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
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::{debug, info};
use url::Url;
use ymir_client::{
    ClientTrait, HttpBody, Response, ResponseExt, http_client, protocol_client, refusal_text,
};
use ymir_core::errors::{BadFormat, Errors, MissingAction, Outcome, PetitionFailure};
use ymir_core::types::Live;
use ymir_core::utils::{ParseHeaderExt, get_query_param, json_headers};
use ymir_crypto::capabilities::Signer;
use ymir_crypto::dids::Identity;
use ymir_crypto::jwt::JwtClaims;
use ymir_oid4vc::errors::CredentialErrorCode::InvalidNonce;
use ymir_oid4vc::errors::{CredentialError, CredentialErrors};
use ymir_oid4vc::issuance::metadata::{AuthServerMetadata, IssuerMetadata, OidcGrantType};
use ymir_oid4vc::issuance::{
    CredentialOffer, CredentialProofs, CredentialRequest, CredentialResponse, DidPossession,
    NonceResponse, PreAuthorizedCodeGrant, TokenRequest, TokenResponse,
};
use ymir_vc::entities::vc;
use ymir_vc::types::VcTypeConfig;

use crate::services::WalletKeys;
use crate::services::oid4vci::Oid4vciTrait;

pub struct Oid4vciService {
    identity: Live<Option<Identity>>,
    keys: WalletKeys,
}

impl Oid4vciService {
    pub fn new(identity: Live<Option<Identity>>, keys: WalletKeys) -> Self {
        Self { identity, keys }
    }
}

#[async_trait]
impl Oid4vciTrait for Oid4vciService {
    async fn resolve_offer(&self, uri: &str) -> Outcome<CredentialOffer> {
        let parsed = Url::parse(uri)
            .map_err(|e| Errors::parse(format!("Invalid offer URI: {uri}")).with_source(e))?;

        if let Ok(json) = get_query_param(&parsed, "credential_offer") {
            debug!("OID4VCI: offer by value");
            return serde_json::from_str(&json).map_err(|e| {
                Errors::parse("credential_offer payload is not valid JSON").with_source(e)
            });
        }

        if let Ok(uri) = get_query_param(&parsed, "credential_offer_uri") {
            debug!("OID4VCI: offer by reference → {}", uri);
            let res = http_client().get(&uri, Some(json_headers())).await?;
            return Self::parse_or_fail(res, &uri, "GET").await;
        }

        Err(Errors::format(
            BadFormat::Received,
            "URI lacks both credential_offer and credential_offer_uri",
        ))
    }

    async fn accept_offer(&self, offer: &CredentialOffer) -> Outcome<Vec<vc::Plan>> {
        let pre_auth = self.extract_pre_auth_grant(offer)?;

        let issuer_meta = self.resolve_issuer(offer).await?;
        // Checked before the token: asking for it spends the code of the offer.
        let published = &issuer_meta.credential_configurations_supported;
        let configs = offer
            .credential_configuration_ids
            .iter()
            .map(|id| {
                published.get_key_value(id).ok_or_else(|| {
                    Errors::format(
                        BadFormat::Received,
                        format!("The issuer offers '{id}' but does not publish it"),
                    )
                })
            })
            .collect::<Outcome<Vec<_>>>()?;
        let auth_meta = self
            .resolve_auth(&issuer_meta, pre_auth.authorization_server.clone())
            .await?;

        let token = self.request_token(&auth_meta, &pre_auth).await?;

        let mut plans = Vec::with_capacity(offer.credential_configuration_ids.len());
        for (conf_id, conf) in configs {
            let mut retried = false;
            let plan = loop {
                // A proof only where the configuration asks for one (1.0 §8.2), with its nonce.
                let proof = match conf.proof_types_supported {
                    Some(_) => {
                        let nonce = match &issuer_meta.nonce_endpoint {
                            Some(endpoint) => Some(self.request_nonce(endpoint).await?),
                            None => None,
                        };
                        Some(
                            self.build_proof(&offer.credential_issuer, nonce.as_deref())
                                .await?,
                        )
                    }
                    None => None,
                };

                let answer = self
                    .request_credential(
                        &issuer_meta.credential_endpoint,
                        conf_id,
                        proof,
                        &token.access_token,
                    )
                    .await;
                match answer {
                    // A nonce refused (expired, or lost by the issuer) is asked for again, once.
                    Err(e)
                        if !retried
                            && e.downcast::<CredentialError>()
                                .is_some_and(|c| c.code == InvalidNonce) =>
                    {
                        retried = true;
                    }
                    // Told in the wallet's own error shape, not the issuer's.
                    answer => {
                        break answer.map_err(|e| match e.downcast::<CredentialError>() {
                            Some(c) => Errors::forbidden(format!(
                                "Issuer refused the credential: {}",
                                c.reason
                            )),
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
    fn extract_pre_auth_grant(&self, offer: &CredentialOffer) -> Outcome<PreAuthorizedCodeGrant> {
        if offer.credential_configuration_ids.is_empty() {
            return Err(Errors::format(
                BadFormat::Received,
                "credential offer has no credential_configuration_ids",
            ));
        }

        let grants = offer
            .grants
            .as_ref()
            .ok_or_else(|| Errors::not_impl("An empty grant is not supported"))?;

        grants.pre_authorized_code.clone().ok_or_else(|| {
            Errors::not_impl(
                "Missing pre-authorized_code grant — only this grant type is supported",
            )
        })
    }

    async fn resolve_issuer(&self, offer: &CredentialOffer) -> Outcome<IssuerMetadata> {
        let url = format!(
            "{}/.well-known/openid-credential-issuer",
            offer.credential_issuer
        );
        let res = http_client().get(&url, Some(json_headers())).await?;
        Self::parse_or_fail(res, &url, "GET").await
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

        let url = format!("{}/.well-known/oauth-authorization-server", auth_url);
        let res = http_client().get(&url, Some(json_headers())).await?;
        Self::parse_or_fail(res, &url, "GET").await
    }

    async fn request_token(
        &self,
        auth_meta: &AuthServerMetadata,
        pre_auth: &PreAuthorizedCodeGrant,
    ) -> Outcome<TokenResponse> {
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

        let token_endpoint = &auth_meta.token_endpoint;
        let res = http_client()
            .post(token_endpoint, Some(headers), HttpBody::form(&token_req)?)
            .await?;

        Self::parse_or_fail(res, token_endpoint, "POST").await
    }

    async fn build_proof(&self, credential_issuer: &str, c_nonce: Option<&str>) -> Outcome<String> {
        let identity = self.identity.get();
        let identity = identity.as_ref().as_ref().ok_or_else(|| {
            Errors::missing_action(MissingAction::Did, "There is not a default did stored")
        })?;

        let sig_ctx = self
            .keys
            .signing_ctx(identity.did(), identity.key_ref())
            .await?;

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
        let res = http_client()
            .post(endpoint, Some(json_headers()), HttpBody::None)
            .await?;
        let nonce: NonceResponse = Self::parse_or_fail(res, endpoint, "POST").await?;
        Ok(nonce.c_nonce)
    }

    async fn request_credential(
        &self,
        credential_endpoint: &str,
        conf_id: &VcTypeConfig,
        proof: Option<String>,
        access_token: &str,
    ) -> Outcome<vc::Plan> {
        let proofs = proof.map(|jwt| CredentialProofs {
            jwt: Some(vec![jwt]),
            ..Default::default()
        });
        let req = CredentialRequest {
            credential_configuration_id: Some(conf_id.clone()),
            credential_identifier: None,
            proofs,
            credential_response_encryption: None,
        };

        let mut headers = json_headers();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", access_token).parse_header()?,
        );
        // An issuer may check compliance before answering (a Dispatcher calls its engine).
        let res = protocol_client()
            .post(credential_endpoint, Some(headers), HttpBody::json(&req)?)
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
                    credential_endpoint,
                    "POST",
                    PetitionFailure::HttpStatus(status),
                    reason,
                )
                .with_http_code(status),
            });
        }
        let give_vc: CredentialResponse =
            Self::parse_or_fail(res, credential_endpoint, "POST").await?;

        let body = give_vc
            .credentials
            .and_then(|mut v| v.pop().map(|item| item.credential))
            .ok_or_else(|| {
                Errors::format(
                    BadFormat::Received,
                    "Issuer returned no credentials in response",
                )
            })?;

        Ok(vc::Plan { vc_body: body })
    }

    /// The JSON of a 2xx answer; otherwise an error with the reason the other side gave.
    async fn parse_or_fail<T: DeserializeOwned>(
        res: Response,
        url: &str,
        method: &str,
    ) -> Outcome<T> {
        let status = res.status();
        if status.is_success() {
            return res.parse_json().await;
        }
        let reason = res
            .refusal()
            .await
            .unwrap_or_else(|| format!("unexpected http status {status}"));
        let failure = PetitionFailure::HttpStatus(status);
        Err(Errors::petition(url, method, failure, reason).with_http_code(status))
    }
}
