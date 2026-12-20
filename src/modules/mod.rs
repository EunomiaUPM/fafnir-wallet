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

mod compliance;
mod did;
mod key;
mod oid4vci;
mod oid4vp;
mod vc;

pub use compliance::ComplianceModule;
pub use did::DidModule;
pub use key::KeyModule;
pub use oid4vci::Oid4vciModule;
pub use oid4vp::Oid4vpModule;
pub use vc::VcModule;
