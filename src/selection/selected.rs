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

use ymir_vc::entities::vc;

use super::Holder;

/// The credentials that answer a credential query, by its id.
pub struct Selected {
    pub query_id: String,
    pub vcs: Vec<vc::Model>,
}

/// The whole answer to a request, and who presents it.
pub struct Selection {
    pub selected: Vec<Selected>,
    pub holder: Holder,
}

impl Selection {
    /// Every credential, whatever the query it answers.
    pub fn all(&self) -> Vec<vc::Model> {
        self.selected.iter().flat_map(|s| s.vcs.clone()).collect()
    }
}
