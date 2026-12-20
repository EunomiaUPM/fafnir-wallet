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

use ymir_core::errors::{Errors, MissingAction, OrNoneExt, Outcome};
use ymir_crypto::dids::Did;
use ymir_crypto::entities::did;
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
        let default = dids.get_default().await.or_none()?;
        let mut holder: Option<Self> = None;
        for vc in vcs {
            let Some(named) = Self::named_by(vc, default.as_ref(), dids).await? else {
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
        match (holder, default) {
            (Some(holder), _) => Ok(holder),
            (None, Some(default)) => Self::from_row(default),
            (None, None) => Err(Errors::missing_action(
                MissingAction::Did,
                "There is not a default did stored",
            )),
        }
    }

    /// Our DID that `vc` names, as subject or as issuer of its own (CD 4.0.0 PA1.1). The default
    /// one goes first: a `did:web` whose key was replaced is stored twice, and that is the current.
    async fn named_by(
        vc: &vc::Model,
        default: Option<&did::Model>,
        dids: &dyn DidRepoTrait,
    ) -> Outcome<Option<Self>> {
        for candidate in [&vc.holder_did, &vc.issuer_did] {
            let Ok(did) = Did::parse(candidate) else {
                continue;
            };
            let row = match default {
                Some(default) if default.did == did.id() => Some(default.clone()),
                _ => dids.get_by_did(did.id()).await.or_none()?,
            };
            if let Some(row) = row {
                return Self::from_row(row).map(Some);
            }
        }
        Ok(None)
    }

    fn from_row(row: did::Model) -> Outcome<Self> {
        Ok(Self {
            did: Did::parse(&row.did)?,
            key: row.default_key,
        })
    }
}
