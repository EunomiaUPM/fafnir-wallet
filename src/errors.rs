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

use std::fmt::{Display, Formatter};

use ymir_core::errors::{DomainError, ErrorClass, Errors};

/// A key that cannot be created or deleted because of what the wallet already has.
#[derive(Debug)]
pub enum KeyConflict {
    AlreadyExists { id: String },
    InUse { id: String, did: String },
}

impl Display for KeyConflict {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExists { id } => write!(f, "There is already another key with id {id}"),
            Self::InUse { id, did } => write!(f, "Key {id} is in use by {did}"),
        }
    }
}

impl std::error::Error for KeyConflict {}

impl DomainError for KeyConflict {
    fn class(&self) -> ErrorClass {
        ErrorClass::Conflict
    }

    fn code(&self) -> u16 {
        match self {
            Self::AlreadyExists { .. } => 4950,
            Self::InUse { .. } => 4960,
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::AlreadyExists { .. } => "Key already exists",
            Self::InUse { .. } => "Key in use",
        }
    }
}

/// `Errors::key_exists(...)` and `Errors::key_in_use(...)`, available with this trait in scope.
pub trait KeyErrors {
    fn key_exists(id: impl Into<String>) -> Errors;
    fn key_in_use(id: impl Into<String>, did: impl Into<String>) -> Errors;
}

impl KeyErrors for Errors {
    fn key_exists(id: impl Into<String>) -> Errors {
        Errors::domain(KeyConflict::AlreadyExists { id: id.into() })
    }

    fn key_in_use(id: impl Into<String>, did: impl Into<String>) -> Errors {
        Errors::domain(KeyConflict::InUse {
            id: id.into(),
            did: did.into(),
        })
    }
}
