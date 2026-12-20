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
use chrono::Utc;
use ymir_core::errors::{Errors, Outcome};
use ymir_crypto::capabilities::Verifier;
use ymir_crypto::jwt::{Jwt, JwtCheck};
use ymir_vc::entities::vc;
use ymir_vc::types::{VcFormat, VcType};
use ymir_vc::vcs::{EncodedVc, VcClaimsExt, VcPayload};

use crate::services::HasRepo;

#[async_trait]
pub trait VcModule: HasRepo + Send + Sync + 'static {
    async fn get_all(&self) -> Outcome<Vec<vc::Model>> {
        self.repo().vcs().get_all(None, None).await
    }

    async fn get_by_id(&self, id: &str) -> Outcome<vc::Model> {
        self.repo().vcs().get_by_id(id).await
    }

    /// Stores a credential once its signature is checked, and that its issuer is who signed it.
    /// Dates and status are left to whoever it is presented to.
    async fn store(&self, plan: vc::Plan) -> Outcome<vc::Model> {
        let EncodedVc::Jwt(token) = &plan.vc_body else {
            return Err(Errors::not_impl(
                "Only JWT credentials can be stored: the signature of a JSON-LD one cannot be checked",
            ));
        };
        let jwt = Jwt::<VcPayload>::parse(token)?;
        let jwt = Verifier::verify_enveloped(jwt, JwtCheck::did(None)).await?;
        let doc = jwt.claims().vc_doc();
        if jwt.signer_did()?.id() != doc.issuer_did() {
            return Err(Errors::security(
                "The credential is not signed by its issuer",
            ));
        }

        let model = vc::Model {
            id: doc.id().to_string(),
            vc_type: doc
                .specialized_type()
                .unwrap_or(VcType::from_static("Unknown")),
            vc_format: VcFormat::JwtVcJson,
            holder_did: doc.holder_did().unwrap_or("Unknown").to_string(),
            issuer_did: doc.issuer_did().to_string(),
            parsed_document: serde_json::to_value(doc)?,
            valid_until: doc.valid_until,
            added_on: Utc::now(),
            vc_body: plan.vc_body,
        };

        self.repo().vcs().create(model).await
    }

    async fn delete(&self, id: &str) -> Outcome<()> {
        self.repo().vcs().delete(id).await
    }
}
