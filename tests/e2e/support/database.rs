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

use std::path::Path;

use sea_orm::{ConnectionTrait, Database};
use serde_json::json;
use url::Url;

/// The `db` section of the config of the wallet in `dir`: a new SQLite file or, with
/// `E2E_POSTGRES=postgres://user:password@host:port`, a new database called `name` there.
pub async fn empty_database(name: &str, dir: &Path) -> String {
    let Ok(server) = std::env::var("E2E_POSTGRES") else {
        return format!(
            "{{ engine: sqlite, path: '{}' }}",
            dir.join("wallet.db").display()
        );
    };

    let admin = Database::connect(format!("{server}/postgres"))
        .await
        .unwrap();
    for sql in [
        format!("DROP DATABASE IF EXISTS {name}"),
        format!("CREATE DATABASE {name}"),
    ] {
        admin.execute_unprepared(&sql).await.unwrap();
    }

    let server = Url::parse(&server).unwrap();
    let credentials = json!({
        "user": server.username(),
        "password": server.password().unwrap_or_default(),
    });
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("secrets/db.json"), credentials.to_string()).unwrap();

    let host = server.host_str().unwrap();
    let port = server.port().unwrap_or(5432);
    format!("{{ engine: postgres, host: '{host}', port: {port}, name: {name} }}")
}
