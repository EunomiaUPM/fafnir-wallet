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

use ymir::types::verification::{PresentationRequest, Requested};
use crate::services::oid4vp::selection::{answers, choice_of, chosen, default_choice, held, is_withdrawn, usable};
use crate::services::{HasOid4Vci, HasOid4Vp, HasRepo};
use crate::types::Answers;
use async_trait::async_trait;
use tracing::{info, warn};
use chrono::Utc;
use ymir::data::entities::wallet::vc;
use ymir::errors::{Errors, Outcome};
use ymir::types::dids::Did;
use ymir::types::issuance::VcBody;
use ymir::types::issuance::VcCredOffer;
use ymir::types::jwt::Jwt;
use ymir::types::vcs::VcPayload;
use ymir::types::vcs::VPDef;
use ymir::types::vcs::{VcFormat, VcType};
use ymir::types::verification::DcqlQuery;
use ymir::types::wallet::{
    KeyRef, PresentationChoice, PresentationPreview,
};
use std::collections::HashMap;

#[async_trait]
pub trait Oid4VcModule: HasRepo + HasOid4Vp + HasOid4Vci + Send + Sync + 'static {
    // ===== OID4VCI ===============================================================================

    async fn process_oid4vci(&self, uri: &str) -> Outcome<()> {
        let offer = self.oid4vci().resolve_offer(uri).await?;
        self.vci_accept_offer(offer).await
    }

    async fn vci_resolve_offer(&self, uri: &str) -> Outcome<VcCredOffer> {
        self.oid4vci().resolve_offer(uri).await
    }

    async fn vci_accept_offer(&self, offer: VcCredOffer) -> Outcome<()> {
        let plans = self.oid4vci().accept_offer(&offer).await?;
        for plan in plans {
            let doc = match &plan.vc_body {
                VcBody::Jwt(jwt) => {
                    let claims = Jwt::<VcPayload>::parse(jwt)?;
                    claims.unverified_claims().vc_doc().clone()
                }
                VcBody::JsonLd(value) => serde_json::from_value(value.clone())?,
            };

            let vc_format = match &plan.vc_body {
                VcBody::Jwt(_) => VcFormat::JwtVcJson,
                VcBody::JsonLd(_) => VcFormat::LdpVc,
            };

            let model = vc::Model {
                id: doc.id().to_string(),
                vc_body: plan.vc_body,
                vc_type: doc
                    .specialized_type()
                    .unwrap_or(VcType::Other("Unknown".to_string())),
                vc_format,
                holder_did: doc.holder_did().unwrap_or("Unknown").to_string(),
                issuer_did: doc.issuer.id().to_string(),
                parsed_document: serde_json::to_value(&doc)?,
                valid_until: doc.valid_until,
                added_on: Utc::now(),
            };

            self.repo().vcs().create(model).await?;
        }
        Ok(())
    }

    // ===== OID4VP ================================================================================
    async fn process_oid4vp(&self, uri: &str) -> Outcome<Option<String>> {
        self.vp_present(uri, None).await
    }

    async fn vp_resolve_request(&self, uri: &str) -> Outcome<PresentationRequest> {
        self.oid4vp(uri)?.resolve_request(uri).await
    }

    async fn vp_refuse(&self, uri: &str) -> Outcome<()> {
        let oid4vp = self.oid4vp(uri)?;
        let request = oid4vp.resolve_request(uri).await?;
        oid4vp.refuse(&request, "access_denied", "The holder declined to present").await
    }

    /// What the wallet holds for the DCQL request at `uri`, and what it presents by default.
    async fn vp_preview(&self, uri: &str) -> Outcome<PresentationPreview> {
        let request = self.oid4vp(uri)?.resolve_request(uri).await?;
        let Requested::Dcql(query) = &request.requested else {
            return Err(Errors::not_impl("Only an OpenID4VP 1.0 request has a preview", None));
        };
        let available = self.vp_available(query).await?;
        let (default, missing) = match default_choice(query, &available) {
            Ok(selected) => (Some(choice_of(&selected)), None),
            Err(e) => (None, Some(e.reason().to_string())),
        };
        Ok(PresentationPreview {
            available: available
                .iter()
                .map(|(id, answers)| (id.clone(), answers.usable.iter().map(held).collect()))
                .collect(),
            default,
            missing,
        })
    }

    /// Presents to the verifier of `uri`, with the OpenID4VP version that handles it, the
    /// credentials of `choice` or, without it, the wallet's own. When the wallet cannot (no
    /// credential matches, a choice that does not answer the request, no holder DID or key), it
    /// tells the verifier so (`refuse`) before failing, so the verifier does not wait for a
    /// presentation.
    async fn vp_present(&self, uri: &str, choice: Option<&PresentationChoice>) -> Outcome<Option<String>> {
        let oid4vp = self.oid4vp(uri)?;
        let request = oid4vp.resolve_request(uri).await?;
        let selected = match choice {
            Some(choice) => self.vp_chosen(&request.requested, choice).await,
            None => self.vp_select(&request.requested).await,
        };
        match selected {
            Ok((selected_vcs, did, key_ref)) => {
                oid4vp.present(&request, &selected_vcs, &did, &key_ref).await
            }
            Err(e) => {
                if let Err(refusal) = oid4vp.refuse(&request, "access_denied", e.reason()).await {
                    warn!("Could not tell the verifier this wallet will not present: {refusal}");
                }
                Err(e)
            }
        }
    }

    /// The holder's `choice` for `requested`, if it answers it, with the holder DID and its
    /// default key.
    async fn vp_chosen(
        &self,
        requested: &Requested,
        choice: &PresentationChoice,
    ) -> Outcome<(Vec<(String, Vec<vc::Model>)>, Did, KeyRef)> {
        let Requested::Dcql(query) = requested else {
            return Err(Errors::not_impl("Only an OpenID4VP 1.0 request can be chosen for", None));
        };
        let selected = chosen(query, &self.vp_available(query).await?, choice)?;
        let (did, key_ref) = self.vp_holder(&selected).await?;
        Ok((selected, did, key_ref))
    }

    /// The credentials for each requested item (by id), with the holder DID and its default key.
    async fn vp_select(
        &self,
        requested: &Requested,
    ) -> Outcome<(Vec<(String, Vec<vc::Model>)>, Did, KeyRef)> {
        let selected = match requested {
            Requested::Definition(vpd) => self.vp_select_definition(vpd).await?,
            Requested::Dcql(query) => self.vp_select_dcql(query).await?,
        };
        let (did, key_ref) = self.vp_holder(&selected).await?;
        Ok((selected, did, key_ref))
    }

    /// The wallet's own answer: for each credential query, the newest usable credential (all with
    /// `multiple`); with `credential_sets` (§6.4.2), the queries of the first option of each set it
    /// meets, and a required set with none fails.
    async fn vp_select_dcql(&self, query: &DcqlQuery) -> Outcome<Vec<(String, Vec<vc::Model>)>> {
        default_choice(query, &self.vp_available(query).await?)
    }

    /// For each credential query, the stored credentials that answer it (same format, all the
    /// types of one of its `type_values` sets, not expired, nor revoked or suspended), newest first.
    async fn vp_available(&self, query: &DcqlQuery) -> Outcome<HashMap<String, Answers>> {
        let mut stored = self.repo().vcs().get_all(None, None).await?;
        // TODO: with a label in the request, present the LegalPerson it lists, not the newest (plan row 24).
        stored.sort_by(|a, b| b.added_on.cmp(&a.added_on));
        let now = Utc::now();
        let mut available = HashMap::new();
        for credential in &query.credentials {
            let matching: Vec<&vc::Model> = stored
                .iter()
                .filter(|vc| answers(credential, vc) && vc.valid_until.map_or(true, |exp| now < exp))
                .collect();
            let mut usable = Vec::new();
            for vc in &matching {
                if is_withdrawn(vc).await {
                    info!("Skipping vc {}: its issuer revoked or suspended it", vc.id);
                    continue;
                }
                usable.push((*vc).clone());
            }
            available.insert(credential.id.clone(), Answers { usable, matched: matching.len() });
        }
        Ok(available)
    }

    /// For each input descriptor, the newest stored credential that matches it and is not
    /// expired, revoked or suspended.
    async fn vp_select_definition(&self, vpd: &VPDef) -> Outcome<Vec<(String, Vec<vc::Model>)>> {
        let now = Utc::now();
        let mut selected = Vec::new();
        for desc in &vpd.input_descriptors {
            let mut matching: Vec<vc::Model> = self
                .repo()
                .vcs()
                .filter_by_desc(desc)
                .await?
                .into_iter()
                .filter(|vc| vc.valid_until.map_or(true, |exp| now < exp))
                .collect();
            matching.sort_by(|a, b| b.added_on.cmp(&a.added_on));
            let what = format!("input descriptor '{}'", desc.id);
            let chosen = usable(matching, false, &what).await?;
            selected.push((desc.id.clone(), chosen));
        }
        Ok(selected)
    }

    /// Our DID the selected credentials name, as subject or as issuer of their own (CD 4.0.0 PA1.1),
    /// with its default key; the default DID when none does (numbers and labels are `#cs`). Two of
    /// our DIDs cannot share one presentation.
    async fn vp_holder(&self, selected: &[(String, Vec<vc::Model>)]) -> Outcome<(Did, KeyRef)> {
        let vcs: Vec<&vc::Model> = selected.iter().flat_map(|(_, vcs)| vcs).collect();
        if vcs.is_empty() {
            return Err(Errors::missing_resource("vc", "The request asks for no credential", None));
        }
        let mut holder: Option<(Did, KeyRef)> = None;
        for vc in vcs {
            for candidate in [&vc.holder_did, &vc.issuer_did] {
                let Ok(did) = Did::parse(candidate) else { continue };
                let Ok(did_model) = self.repo().dids().get_by_did(did.id()).await else { continue };
                match &holder {
                    Some((chosen, _)) if chosen.id() != did.id() => {
                        return Err(Errors::forbidden(
                            format!("The credentials belong to two DIDs ({} and {}): one presentation has one holder", chosen.id(), did.id()),
                            None,
                        ));
                    }
                    Some(_) => {}
                    None => holder = Some((did, did_model.default_key)),
                }
                break;
            }
        }
        if let Some(holder) = holder {
            return Ok(holder);
        }
        let did_model = self.repo().dids().get_default().await?;
        Ok((Did::parse(&did_model.did)?, did_model.default_key))
    }
}
