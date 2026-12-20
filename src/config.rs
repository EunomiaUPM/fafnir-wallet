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

use serde::{Deserialize, Serialize};
use ymir_client::config::{HostAliases, HostAliasesConfigTrait};
use ymir_core::config::address::{AddressConfigTrait, ApiAddress, HostConfig, HostSetConfig};
use ymir_core::config::loader::ConfigLoader;
use ymir_data::config::{DatabaseConfig, DatabaseConfigTrait};
use ymir_module_loader::config::{ConnectionConfig, ConnectionConfigTrait};
use ymir_oauth::config::{OauthConfig, OauthConfigTrait};
use ymir_vault::config::{VaultConfig, VaultConfigTrait};

/// The wallet's config: defaults, then its YAML file, then the `EUNOMIA_FAFNIR__…` variables.
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct CoreWalletConfig {
    address: ApiAddress,
    connection: ConnectionConfig,
    db: DatabaseConfig,
    vault: VaultConfig,
    /// Hosts the wallet reaches by another name; only in development, empty by default.
    host_aliases: HostAliases,
    /// The boot asks for one, but the wallet has no users: always the default, never in the YAML.
    #[serde(skip)]
    oauth: OauthConfig,
}

impl Default for CoreWalletConfig {
    fn default() -> Self {
        let hosts = HostSetConfig {
            http: HostConfig::local("7001"),
            grpc: None,
        };
        Self {
            address: ApiAddress::new(hosts, "v1"),
            connection: ConnectionConfig::default(),
            db: DatabaseConfig::default(),
            vault: VaultConfig::default(),
            host_aliases: HostAliases::default(),
            oauth: OauthConfig::default(),
        }
    }
}

impl ConfigLoader for CoreWalletConfig {
    const ENV_PREFIX: &'static str = "EUNOMIA_FAFNIR";
}

impl AddressConfigTrait for CoreWalletConfig {
    fn address(&self) -> &ApiAddress {
        &self.address
    }
}

impl ConnectionConfigTrait for CoreWalletConfig {
    fn connection(&self) -> &ConnectionConfig {
        &self.connection
    }
}

impl DatabaseConfigTrait for CoreWalletConfig {
    fn db(&self) -> &DatabaseConfig {
        &self.db
    }
}

impl VaultConfigTrait for CoreWalletConfig {
    fn vault(&self) -> &VaultConfig {
        &self.vault
    }
}

impl OauthConfigTrait for CoreWalletConfig {
    fn oauth(&self) -> &OauthConfig {
        &self.oauth
    }
}

impl HostAliasesConfigTrait for CoreWalletConfig {
    fn host_aliases(&self) -> &HostAliases {
        &self.host_aliases
    }
}
