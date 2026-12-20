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
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use chrono::{Duration, Utc};
use tracing::info;
use uuid::Uuid;
use ymir_client::{ClientTrait, HttpBody, ResponseExt, protocol_client};
use ymir_core::errors::{BadFormat, Errors, Outcome};
use ymir_core::utils::ParseHeaderExt;
use ymir_crypto::capabilities::{Signer, Verifier};
use ymir_crypto::jwt::{Jwt, JwtCheck};
use ymir_gaiax::ComplianceRequest;
use ymir_vc::entities::vc;
use ymir_vc::vcs::{EncodedVc, VcPayload};
use ymir_vc::vps::VpJwtClaimsBuilder;

use crate::selection::{Presented, Selection};
use crate::services::WalletKeys;
use crate::services::compliance::ComplianceTrait;

pub struct ComplianceService {
    keys: WalletKeys,
}

impl ComplianceService {
    pub fn new(keys: WalletKeys) -> Self {
        Self { keys }
    }
}

#[async_trait]
impl ComplianceTrait for ComplianceService {
    async fn request(
        &self,
        request: &ComplianceRequest,
        selection: &Selection,
    ) -> Outcome<vc::Plan> {
        let Presented { jwts, version } = Presented::new(&selection.all())?;

        let sig_ctx = self
            .keys
            .signing_ctx(&selection.holder.did, &selection.holder.key)
            .await?;
        let now = Utc::now();
        let claims = VpJwtClaimsBuilder::new(version)
            .presentation(
                format!("urn:uuid:{}", Uuid::new_v4()),
                selection.holder.did.id(),
                jwts,
            )
            .unbound()
            .iat(now)
            .exp(now + Duration::seconds(300))
            .build();
        let vp = Signer::sign_enveloped(&sig_ctx, &claims)?;

        let vcid = request
            .vcid
            .clone()
            .unwrap_or_else(|| format!("urn:uuid:{}", Uuid::new_v4()));
        let mut url = url::Url::parse(&request.url).map_err(|e| {
            Errors::format(BadFormat::Received, "Invalid compliance service URL").with_source(e)
        })?;
        url.query_pairs_mut().append_pair("vcid", &vcid);
        let url = url.to_string();
        info!("Requesting Gaia-X compliance at {url}");

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/vp+jwt".parse_header()?);
        headers.insert(ACCEPT, "application/vc+jwt".parse_header()?);
        // The service resolves DIDs and chains and checks shapes first: Loire takes ~20 s.
        let res = protocol_client()
            .post(&url, Some(headers), HttpBody::Raw(vp.as_str().to_string()))
            .await?;
        let status = res.status();
        if !status.is_success() {
            let reason = res
                .refusal()
                .await
                .unwrap_or_else(|| format!("the service answered {status}"));
            return Err(Errors::forbidden(format!("Compliance refused: {reason}")));
        }

        let body = res.parse_text().await?;
        let issued = Jwt::<VcPayload>::parse(body.trim())?;
        Verifier::verify_enveloped(issued, JwtCheck::did(None)).await?;
        Ok(vc::Plan {
            vc_body: EncodedVc::Jwt(body.trim().to_string()),
        })
    }
}
