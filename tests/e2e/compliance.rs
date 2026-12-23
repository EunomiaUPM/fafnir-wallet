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

//! A Gaia-X label asked for with a presentation.

use ymir_gaiax::ComplianceRequest;
use ymir_vc::types::VcType;
use ymir_wallet_client::WalletTrait;

use super::support::counterpart::Counterpart;
use super::support::requests::offer;
use super::support::wallet::Wallet;

#[tokio::test]
async fn the_label_is_stored() {
    let (wallet, service) = (
        Wallet::start("compliance").await,
        Counterpart::start().await,
    );
    let offer = offer(&service, &[]);
    wallet.agent.process_oid4vci(&offer).await.unwrap();

    let request = ComplianceRequest {
        url: format!("{}/compliance", service.url),
        vcid: Some("urn:x".to_string()),
        types: vec![VcType::from_static("LegalPerson")],
    };
    let label = wallet.agent.request_compliance(&request).await.unwrap();
    assert_eq!(label.id, "urn:vc:compliance");
    assert_eq!(service.exchange().compliance, ["application/vp+jwt"]);
}
