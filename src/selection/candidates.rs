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

use std::cmp::Reverse;
use std::collections::HashMap;

use chrono::Utc;
use tracing::info;
use ymir_core::errors::{BadFormat, Errors, Outcome};
use ymir_crypto::capabilities::Verifier;
use ymir_crypto::jwt::{Jwt, JwtCheck};
use ymir_oid4vc::verification::{CredentialQuery, DcqlQuery};
use ymir_vc::entities::vc;
use ymir_vc::status::VcStatusCheck;
use ymir_vc::vcs::{EncodedVc, VcPayload};
use ymir_wallet_client::types::{HeldCredential, PresentationChoice, PresentationPreview};

use super::Selected;

/// The stored credentials that answer each credential query of a request, newest first.
pub struct Candidates<'a> {
    query: &'a DcqlQuery,
    answers: HashMap<String, Answers>,
}

/// The usable credentials that answer a credential query, and how many matched before the
/// revoked or suspended ones were left out.
struct Answers {
    usable: Vec<vc::Model>,
    matched: usize,
}

impl<'a> Candidates<'a> {
    /// Among `stored`, per credential query: same format, all the types of one of its
    /// `type_values` sets, not expired, nor revoked or suspended.
    pub async fn find(query: &'a DcqlQuery, mut stored: Vec<vc::Model>) -> Self {
        // TODO: with a label in the request, present the LegalPerson it lists, not the newest (plan row 24).
        stored.sort_by_key(|vc| Reverse(vc.added_on));
        let now = Utc::now();
        let mut answers = HashMap::new();
        for credential in &query.credentials {
            let matching: Vec<&vc::Model> = stored
                .iter()
                .filter(|vc| {
                    matches_query(credential, vc) && vc.valid_until.is_none_or(|exp| now < exp)
                })
                .collect();
            let mut usable = Vec::new();
            for vc in &matching {
                if is_withdrawn(vc).await {
                    info!("Skipping vc {}: its issuer revoked or suspended it", vc.id);
                    continue;
                }
                usable.push((*vc).clone());
            }
            let matched = matching.len();
            answers.insert(credential.id.clone(), Answers { usable, matched });
        }
        Self { query, answers }
    }

    /// The wallet's own answer: for each credential query, the newest usable credential (all with
    /// `multiple`); with `credential_sets` (§6.4.2), the queries of the first option of each set it
    /// meets, and a required set with none fails.
    pub fn by_default(&self) -> Outcome<Vec<Selected>> {
        let Some(sets) = &self.query.credential_sets else {
            return self
                .query
                .credentials
                .iter()
                .map(|credential| self.pick(credential))
                .collect();
        };

        let mut selected: Vec<Selected> = Vec::new();
        for set in sets {
            let mut reasons = Vec::new();
            let mut met = None;
            for option in &set.options {
                match self.pick_option(option) {
                    Ok(answers) => {
                        met = Some(answers);
                        break;
                    }
                    Err(e) => reasons.push(e.reason().to_string()),
                }
            }
            match met {
                Some(answers) => {
                    for answer in answers {
                        if !selected.iter().any(|s| s.query_id == answer.query_id) {
                            selected.push(answer);
                        }
                    }
                }
                None if set.required => {
                    return Err(Errors::missing_resource(
                        "vc",
                        format!(
                            "No option of a required credential set is met: {}",
                            reasons.join("; ")
                        ),
                    ));
                }
                None => {}
            }
        }
        Ok(selected)
    }

    /// The holder's `choice`, if it answers the request: each credential usable for its query, one
    /// per query unless `multiple`, and every query answered or, with `credential_sets`, an option
    /// of each required set.
    pub fn chosen(&self, choice: &PresentationChoice) -> Outcome<Vec<Selected>> {
        let selected = choice
            .iter()
            .map(|(id, vc_ids)| self.take(id, vc_ids))
            .collect::<Outcome<Vec<_>>>()?;

        let answered = |id: &String| choice.contains_key(id);
        match &self.query.credential_sets {
            None => {
                let left = self.query.credentials.iter().find(|c| !answered(&c.id));
                if let Some(left) = left {
                    return Err(refused(format!(
                        "The choice leaves credential query '{}' unanswered",
                        left.id
                    )));
                }
            }
            Some(sets) => {
                if sets
                    .iter()
                    .any(|set| set.required && !set.options.iter().any(|o| o.iter().all(answered)))
                {
                    return Err(refused(
                        "The choice meets no option of a required credential set",
                    ));
                }
            }
        }
        Ok(selected)
    }

    /// What there is to choose from, and what the wallet presents if nobody does.
    pub fn preview(&self) -> PresentationPreview {
        let held = |answers: &Answers| answers.usable.iter().map(held).collect();
        let mut preview = PresentationPreview {
            available: self
                .answers
                .iter()
                .map(|(id, answers)| (id.clone(), held(answers)))
                .collect(),
            default: None,
            missing: None,
        };
        match self.by_default() {
            Ok(selected) => preview.default = Some(choice_of(selected)),
            Err(e) => preview.missing = Some(e.reason().to_string()),
        }
        preview
    }

    /// The wallet's own answer to one credential query.
    fn pick(&self, credential: &CredentialQuery) -> Outcome<Selected> {
        let usable = self.usable(&credential.id);
        if usable.is_empty() {
            let what = format!("credential query '{}'", credential.id);
            let matched = self.answers.get(&credential.id).map_or(0, |a| a.matched);
            let reason = match matched {
                0 => format!("Missing vc that matches {what}"),
                _ => format!("Every vc that matches {what} is revoked or suspended"),
            };
            return Err(Errors::missing_resource("vc", reason));
        }
        let take = if credential.multiple { usable.len() } else { 1 };
        Ok(Selected {
            query_id: credential.id.clone(),
            vcs: usable[..take].to_vec(),
        })
    }

    /// The wallet's own answer to every credential query of one `credential_sets` option.
    fn pick_option(&self, option: &[String]) -> Outcome<Vec<Selected>> {
        option
            .iter()
            .map(|id| {
                let credential = self.query.query(id).ok_or_else(|| {
                    Errors::format(
                        BadFormat::Received,
                        format!("credential_sets names an unknown credential query '{id}'"),
                    )
                })?;
                self.pick(credential)
            })
            .collect()
    }

    /// The credentials `vc_ids`, if they answer the credential query `id`.
    fn take(&self, id: &str, vc_ids: &[String]) -> Outcome<Selected> {
        let credential = self
            .query
            .query(id)
            .ok_or_else(|| refused(format!("The request has no credential query '{id}'")))?;
        if vc_ids.is_empty() || (!credential.multiple && vc_ids.len() > 1) {
            return Err(refused(format!(
                "Credential query '{id}' takes one credential"
            )));
        }
        let usable = self.usable(id);
        let vcs = vc_ids
            .iter()
            .map(|vc_id| {
                let vc = usable.iter().find(|vc| vc.id == *vc_id).cloned();
                vc.ok_or_else(|| {
                    refused(format!(
                        "vc {vc_id} does not answer credential query '{id}'"
                    ))
                })
            })
            .collect::<Outcome<Vec<_>>>()?;
        Ok(Selected {
            query_id: id.to_string(),
            vcs,
        })
    }

    fn usable(&self, id: &str) -> &[vc::Model] {
        self.answers
            .get(id)
            .map(|a| a.usable.as_slice())
            .unwrap_or_default()
    }
}

/// A choice of the holder that does not answer the request.
fn refused(reason: impl Into<String>) -> Errors {
    Errors::format(BadFormat::Received, reason)
}

/// The credential ids of an answer, by credential query.
fn choice_of(selected: Vec<Selected>) -> PresentationChoice {
    selected
        .into_iter()
        .map(|s| (s.query_id, s.vcs.into_iter().map(|vc| vc.id).collect()))
        .collect()
}

fn held(vc: &vc::Model) -> HeldCredential {
    HeldCredential {
        id: vc.id.clone(),
        types: document_types(vc),
    }
}

/// Whether the issuer has revoked or suspended `vc`. One whose status cannot be told counts as
/// usable: the verifier has the last word.
async fn is_withdrawn(vc: &vc::Model) -> bool {
    let EncodedVc::Jwt(token) = &vc.vc_body else {
        return false;
    };
    let Ok(jwt) = Jwt::<VcPayload>::parse(token) else {
        return false;
    };
    match Verifier::verify_enveloped(jwt, JwtCheck::did(None)).await {
        Ok(verified) => VcStatusCheck::is_withdrawn(&verified).await,
        Err(_) => false,
    }
}

/// Whether a stored credential answers a credential query: its format and, from the `type` of
/// its document, one of the query's type sets (DCQL `meta.type_values`).
fn matches_query(credential: &CredentialQuery, vc: &vc::Model) -> bool {
    vc.vc_format == credential.format && credential.matches_types(&document_types(vc))
}

/// The `type` of a stored credential's document.
fn document_types(vc: &vc::Model) -> Vec<String> {
    match vc.parsed_document.get("type") {
        Some(serde_json::Value::Array(types)) => types
            .iter()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect(),
        Some(serde_json::Value::String(t)) => vec![t.clone()],
        _ => Vec::new(),
    }
}
