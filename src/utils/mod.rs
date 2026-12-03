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
use reqwest::Response;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;
use ymir_core::errors::{Errors, Outcome, PetitionFailure};
use ymir_core::utils::ResponseExt;

/// Swaps the URL's host when it is exactly a loopback (in Docker) or `host.docker.internal`
/// (outside), so names like `provider.localhost` stay as they are.
pub fn normalize_host(host: impl Into<String>, is_docker: bool) -> String {
    let host = host.into();
    let Some(current) = Url::parse(&host)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
    else {
        return host;
    };
    let swapped = match (is_docker, current.as_str()) {
        (true, "localhost" | "127.0.0.1") => "host.docker.internal",
        (false, "host.docker.internal") => "localhost",
        _ => return host,
    };
    // Only the host changes; the rest of the URL is kept as written (no trailing `/` added).
    host.replacen(&format!("://{current}"), &format!("://{swapped}"), 1)
}

pub async fn parse_or_fail<T: DeserializeOwned>(
    res: Response,
    url: &str,
    method: &str,
) -> Outcome<T> {
    if res.status().is_success() {
        res.parse_json().await
    } else {
        let status = res.status();
        let body = res.parse_text().await.unwrap_or_default();
        let reason = refusal_text(&body).unwrap_or_else(|| format!("unexpected http status {status}"));
        Err(Errors::petition(url, method, Some(status), PetitionFailure::HttpStatus(status), reason, None))
    }
}

/// Why a verifier rejected a presentation, or its status.
pub async fn rejection_reason(res: Response) -> String {
    let status = res.status();
    let body = res.parse_text().await.unwrap_or_default();
    refusal_text(&body).unwrap_or_else(|| format!("the verifier answered {status}"))
}

/// A 5xx that the client raised before we could read it, told like a 4xx refusal: what failed and
/// the reason in its body.
pub fn failed_with(error: Errors, what: &str) -> Errors {
    match &error {
        Errors::PetitionError { failure: PetitionFailure::HttpStatus(status), reason, .. } => {
            let text = refusal_text(reason).unwrap_or_else(|| format!("the service answered {status}"));
            Errors::forbidden(format!("{what}: {text} ({status})"), None)
        }
        _ => error,
    }
}

/// The reason in a refusal body: the first of `details` (ymir), `error_description` (OpenID4VP),
/// `message` (NestJS, Loire) or `error`, then each entry of `errors` (Loire's SHACL violations).
pub fn refusal_text(body: &str) -> Option<String> {
    let body = serde_json::from_str::<Value>(body).ok()?;
    let summary = ["details", "error_description", "message", "error"]
        .into_iter()
        .find_map(|key| body.get(key).map(text_of));
    let errors: Vec<String> = body.get("errors").and_then(Value::as_array).into_iter().flatten().map(text_of).collect();
    match (summary, errors.is_empty()) {
        (summary, true) => summary,
        (Some(summary), false) => Some(format!("{summary}: {}", errors.join("; "))),
        (None, false) => Some(errors.join("; ")),
    }
}

/// A string as it is; an object by its `message`, else as JSON.
fn text_of(value: &Value) -> String {
    match value.get("message").unwrap_or(value) {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}
