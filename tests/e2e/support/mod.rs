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

//! What the tests share: the wallet, the services it talks to and what they exchange.

pub mod counterpart;
pub mod credentials;
pub mod database;
pub mod party;
pub mod requests;
pub mod wallet;

use std::fmt::Debug;

use ymir_core::errors::Outcome;

/// Why `result` failed.
pub fn reason<T: Debug>(result: Outcome<T>) -> String {
    result
        .expect_err("it should have failed")
        .reason()
        .to_string()
}
