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
use sea_orm_migration::MigrationTrait;
use ymir_boot::BootstrapServiceTrait;
use ymir_core::errors::Outcome;
use ymir_data::config::{DB_CREDENTIALS, DatabaseConfig, DatabaseConfigTrait};
use ymir_data::migrations::wallet;
use ymir_module_loader::{AgentComposer, RootContext};
use ymir_vault::SeedFile;

use super::WalletModule;
use crate::config::CoreWalletConfig;

const LOGO: &str = r"
______ ___  ______ _   _ ___________
|  ___/ _ \ |  ___| \ | |_   _| ___ \
| |_ / /_\ \| |_  |  \| | | | | |_/ /
|  _||  _  ||  _| | . ` | | | |    /
| |  | | | || |   | |\  |_| |_| |\ \
\_|  \_| |_/\_|   \_| \_/\___/\_| \_|
";

/// The wallet as a ymir agent: its config, tables, seeds and its only module.
pub struct WalletBoot;

#[async_trait]
impl BootstrapServiceTrait for WalletBoot {
    type Config = CoreWalletConfig;

    const MIGRATION_TABLE: &'static str = "seaql_fafnir_wallet_migrations";

    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        wallet::migrations()
    }

    async fn compose(config: &Self::Config, root: &RootContext) -> Outcome<AgentComposer> {
        Ok(AgentComposer::new().register(WalletModule::compose(config, root).await?))
    }

    /// Only the database credentials: the keys come later, from the agent.
    fn seeds(config: &Self::Config) -> Vec<SeedFile> {
        match config.db() {
            DatabaseConfig::Postgres(_) => {
                vec![SeedFile::json("secrets/db.json", &DB_CREDENTIALS)]
            }
            DatabaseConfig::Sqlite(_) => vec![],
        }
    }

    fn banner(big_name: &str) -> String {
        format!("{LOGO}\nStarting {big_name}\nUPM Dataspace multistack wallet")
    }
}
