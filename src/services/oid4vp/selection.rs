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

//! How the wallet picks the stored credentials that answer a request: its own answer, the
//! holder's choice checked against the request, and what it can present.

use crate::types::Answers;
use std::collections::HashMap;
use tracing::info;
use ymir_vc::VcStatusCheck;
use ymir_crypto::capabilities::Verifier;
use ymir_data::entities::wallet::vc;
use ymir_core::errors::{BadFormat, Errors, Outcome};
use ymir_oid4vc::issuance::VcBody;
use ymir_crypto::jwt::Jwt;
use ymir_vc::VcPayload;
use ymir_oid4vc::verification::{CredentialQuery, DcqlQuery};
use ymir_wallet_client::types::{HeldCredential, PresentationChoice};

/// The wallet's own answer to `credential`: its newest usable credential, or all with `multiple`.
fn pick(credential: &CredentialQuery, available: &HashMap<String, Answers>) -> Outcome<Vec<vc::Model>> {
    let answers = available.get(&credential.id);
    let usable = answers.map(|a| a.usable.as_slice()).unwrap_or_default();
    if usable.is_empty() {
        let what = format!("credential query '{}'", credential.id);
        let reason = match answers.map_or(0, |a| a.matched) {
            0 => format!("Missing vc that matches {what}"),
            _ => format!("Every vc that matches {what} is revoked or suspended"),
        };
        return Err(Errors::missing_resource("vc", reason, None));
    }
    let take = if credential.multiple { usable.len() } else { 1 };
    Ok(usable[..take].to_vec())
}

/// The wallet's own answer to `query` (see `vp_select_dcql`).
pub(crate) fn default_choice(
    query: &DcqlQuery,
    available: &HashMap<String, Answers>,
) -> Outcome<Vec<(String, Vec<vc::Model>)>> {
    let Some(sets) = &query.credential_sets else {
        return query
            .credentials
            .iter()
            .map(|credential| Ok((credential.id.clone(), pick(credential, available)?)))
            .collect();
    };

    let mut selected: Vec<(String, Vec<vc::Model>)> = Vec::new();
    for set in sets {
        let mut reasons = Vec::new();
        let mut met = None;
        for option in &set.options {
            match answer_option(query, option, available) {
                Ok(answers) => {
                    met = Some(answers);
                    break;
                }
                Err(e) => reasons.push(e.reason().to_string()),
            }
        }
        match met {
            Some(answers) => {
                for (id, vcs) in answers {
                    if !selected.iter().any(|(chosen, _)| *chosen == id) {
                        selected.push((id, vcs));
                    }
                }
            }
            None if set.required => {
                return Err(Errors::missing_resource(
                    "vc",
                    format!("No option of a required credential set is met: {}", reasons.join("; ")),
                    None,
                ));
            }
            None => {}
        }
    }
    Ok(selected)
}

/// The wallet's own answer to every credential query of one `credential_sets` option.
fn answer_option(
    query: &DcqlQuery,
    option: &[String],
    available: &HashMap<String, Answers>,
) -> Outcome<Vec<(String, Vec<vc::Model>)>> {
    option
        .iter()
        .map(|id| {
            let credential = query.query(id).ok_or_else(|| {
                Errors::format(
                    BadFormat::Received,
                    format!("credential_sets names an unknown credential query '{id}'"),
                    None,
                )
            })?;
            Ok((id.clone(), pick(credential, available)?))
        })
        .collect()
}

/// The holder's `choice`, if it answers `query`: each credential usable for its query, one per
/// query unless `multiple`, and every query answered or, with `credential_sets`, an option of
/// each required set.
pub(crate) fn chosen(
    query: &DcqlQuery,
    available: &HashMap<String, Answers>,
    choice: &PresentationChoice,
) -> Outcome<Vec<(String, Vec<vc::Model>)>> {
    let refused = |reason: String| Errors::format(BadFormat::Received, reason, None);
    let mut selected = Vec::new();
    for (id, vc_ids) in choice {
        let credential = query
            .query(id)
            .ok_or_else(|| refused(format!("The request has no credential query '{id}'")))?;
        if vc_ids.is_empty() || (!credential.multiple && vc_ids.len() > 1) {
            return Err(refused(format!("Credential query '{id}' takes one credential")));
        }
        let usable = available.get(id).map(|a| a.usable.as_slice()).unwrap_or_default();
        let vcs = vc_ids
            .iter()
            .map(|vc_id| {
                usable.iter().find(|vc| vc.id == *vc_id).cloned().ok_or_else(|| {
                    refused(format!("vc {vc_id} does not answer credential query '{id}'"))
                })
            })
            .collect::<Outcome<Vec<_>>>()?;
        selected.push((id.clone(), vcs));
    }

    let answered = |id: &String| choice.contains_key(id);
    match &query.credential_sets {
        None => {
            if let Some(left) = query.credentials.iter().find(|c| !answered(&c.id)) {
                return Err(refused(format!("The choice leaves credential query '{}' unanswered", left.id)));
            }
        }
        Some(sets) => {
            if sets.iter().any(|set| set.required && !set.options.iter().any(|o| o.iter().all(answered))) {
                return Err(refused("The choice meets no option of a required credential set".to_string()));
            }
        }
    }
    Ok(selected)
}

/// The credential ids of an answer, by credential query.
pub(crate) fn choice_of(selected: &[(String, Vec<vc::Model>)]) -> PresentationChoice {
    selected
        .iter()
        .map(|(id, vcs)| (id.clone(), vcs.iter().map(|vc| vc.id.clone()).collect()))
        .collect()
}

pub(crate) fn held(vc: &vc::Model) -> HeldCredential {
    HeldCredential {
        id: vc.id.clone(),
        types: document_types(vc),
    }
}

/// The credentials of `matching`, in order, that the issuer has not revoked or suspended: the
/// first, or all of them with `multiple`.
pub(crate) async fn usable(matching: Vec<vc::Model>, multiple: bool, what: &str) -> Outcome<Vec<vc::Model>> {
    let found = matching.len();
    let mut chosen = Vec::new();
    for vc in matching {
        if is_withdrawn(&vc).await {
            info!("Skipping vc {}: its issuer revoked or suspended it", vc.id);
            continue;
        }
        chosen.push(vc);
        if !multiple {
            break;
        }
    }
    if chosen.is_empty() {
        let reason = match found {
            0 => format!("Missing vc that matches {what}"),
            _ => format!("Every vc that matches {what} is revoked or suspended"),
        };
        return Err(Errors::missing_resource("vc", reason, None));
    }
    Ok(chosen)
}

/// Whether the issuer has revoked or suspended `vc`. One whose status cannot be told counts as
/// usable: the verifier has the last word.
pub(crate) async fn is_withdrawn(vc: &vc::Model) -> bool {
    let VcBody::Jwt(token) = &vc.vc_body else {
        return false;
    };
    let Ok(jwt) = Jwt::<VcPayload>::parse(token) else {
        return false;
    };
    match Verifier::verify_enveloped(jwt, None).await {
        Ok(verified) => VcStatusCheck::is_withdrawn(&verified).await,
        Err(_) => false,
    }
}

/// Whether a stored credential answers a credential query: its format and, from the `type` of
/// its document, one of the query's type sets (DCQL `meta.type_values`).
pub(crate) fn answers(credential: &CredentialQuery, vc: &vc::Model) -> bool {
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
