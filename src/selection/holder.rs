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

use ymir_core::errors::{Errors, Outcome};
use ymir_crypto::dids::Did;
use ymir_crypto::keys::KeyRef;
use ymir_data::repo::traits::wallet::DidRepoTrait;
use ymir_vc::entities::vc;

use super::Selected;

/// Who presents: one of the wallet's DIDs, with its default key.
pub struct Holder {
    pub did: Did,
    pub key: KeyRef,
}

impl Holder {
    /// Our DID the selected credentials name; the default DID when none does (numbers and labels
    /// are `#cs`). Two of our DIDs cannot share one presentation.
    pub async fn of(selected: &[Selected], dids: &dyn DidRepoTrait) -> Outcome<Self> {
        let vcs: Vec<&vc::Model> = selected.iter().flat_map(|s| &s.vcs).collect();
        if vcs.is_empty() {
            return Err(Errors::missing_resource(
                "vc",
                "The request asks for no credential",
            ));
        }
        let mut holder: Option<Self> = None;
        for vc in vcs {
            let Some(named) = Self::named_by(vc, dids).await else {
                continue;
            };
            match &holder {
                Some(holder) if holder.did.id() != named.did.id() => {
                    return Err(Errors::forbidden(format!(
                        "The credentials belong to two DIDs ({} and {}): one presentation has one holder",
                        holder.did.id(),
                        named.did.id()
                    )));
                }
                Some(_) => {}
                None => holder = Some(named),
            }
        }
        match holder {
            Some(holder) => Ok(holder),
            None => {
                let default = dids.get_default().await?;
                Ok(Self {
                    did: Did::parse(&default.did)?,
                    key: default.default_key,
                })
            }
        }
    }

    /// Our DID that `vc` names, as subject or as issuer of its own (CD 4.0.0 PA1.1).
    async fn named_by(vc: &vc::Model, dids: &dyn DidRepoTrait) -> Option<Self> {
        for candidate in [&vc.holder_did, &vc.issuer_did] {
            let Ok(did) = Did::parse(candidate) else {
                continue;
            };
            if let Ok(model) = dids.get_by_did(did.id()).await {
                return Some(Self {
                    did,
                    key: model.default_key,
                });
            }
        }
        None
    }
}
