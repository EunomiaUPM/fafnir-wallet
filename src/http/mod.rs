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

mod compliance_router;
mod did_router;
mod key_router;
mod oid4vci_router;
mod oid4vp_router;
mod vc_router;
mod wallet_router;

pub use compliance_router::ComplianceRouter;
pub use did_router::DidRouter;
pub use key_router::KeyRouter;
pub use oid4vci_router::Oid4vciRouter;
pub use oid4vp_router::Oid4vpRouter;
pub use vc_router::VcRouter;
pub use wallet_router::WalletRouter;
