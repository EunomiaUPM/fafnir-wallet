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
use tracing::warn;
use ymir_core::errors::Outcome;
use ymir_oid4vc::verification::{DcqlQuery, ResolvedRequest};
use ymir_wallet_client::types::{PresentationChoice, PresentationPreview};

use crate::selection::{Candidates, Holder, Selection};
use crate::services::{HasOid4vp, HasRepo};

#[async_trait]
pub trait Oid4vpModule: HasRepo + HasOid4vp + Send + Sync + 'static {
    async fn vp_resolve_request(&self, uri: &str) -> Outcome<ResolvedRequest> {
        self.oid4vp().resolve_request(uri).await
    }

    async fn vp_refuse(&self, uri: &str) -> Outcome<()> {
        let request = self.oid4vp().resolve_request(uri).await?.request;
        self.oid4vp()
            .refuse(&request, "access_denied", "The holder declined to present")
            .await
    }

    /// What the wallet holds for the request at `uri`, and what it presents by default.
    async fn vp_preview(&self, uri: &str) -> Outcome<PresentationPreview> {
        let query = self.oid4vp().resolve_request(uri).await?.request.dcql_query;
        Ok(self.vp_candidates(&query).await?.preview())
    }

    /// Presents to the verifier of `uri` the credentials of `choice` or, without it, the wallet's
    /// own. When the wallet cannot (no credential matches, a choice that does not answer the
    /// request, no holder DID or key), it tells the verifier so (`refuse`) before failing, so the
    /// verifier does not wait for a presentation.
    async fn vp_present(
        &self,
        uri: &str,
        choice: Option<&PresentationChoice>,
    ) -> Outcome<Option<String>> {
        let oid4vp = self.oid4vp();
        let request = oid4vp.resolve_request(uri).await?.request;
        match self.vp_select(&request.dcql_query, choice).await {
            Ok(selection) => oid4vp.present(&request, &selection).await,
            Err(e) => {
                if let Err(refusal) = oid4vp.refuse(&request, "access_denied", e.reason()).await {
                    warn!("Could not tell the verifier this wallet will not present: {refusal}");
                }
                Err(e)
            }
        }
    }

    /// The credentials of `choice` or, without it, the wallet's own, with the DID that presents
    /// them.
    async fn vp_select(
        &self,
        query: &DcqlQuery,
        choice: Option<&PresentationChoice>,
    ) -> Outcome<Selection> {
        let candidates = self.vp_candidates(query).await?;
        let selected = match choice {
            Some(choice) => candidates.chosen(choice)?,
            None => candidates.by_default()?,
        };
        let holder = Holder::of(&selected, &*self.repo().dids()).await?;
        Ok(Selection { selected, holder })
    }

    async fn vp_candidates<'a>(&self, query: &'a DcqlQuery) -> Outcome<Candidates<'a>> {
        let stored = self.repo().vcs().get_all(None, None).await?;
        Ok(Candidates::find(query, stored).await)
    }
}
