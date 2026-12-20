// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qui s'est déjà dit récemment, pour ne pas le redire à chaque connexion.

use std::collections::HashMap;
use std::string::String;
use std::sync::Mutex;

/// Combien d'entrées se retiennent au plus.
///
/// **LA TABLE EST BORNÉE** : ses clefs portent l'adresse du pair, et un
/// attaquant qui dispose d'un `/64` en fabriquerait autant qu'il veut. Pleine,
/// elle oublie d'abord ce qui a plus d'une heure, puis tout : on écrit alors
/// une entrée de trop, jamais une de moins.
pub const RECENTES_MAX: usize = 4096;

/// Quand chaque chose s'est dite pour la dernière fois.
#[derive(Debug, Default)]
pub struct Recentes(Mutex<HashMap<String, u64>>);

impl Recentes {
    /// Faut-il dire ceci maintenant, ou l'a-t-on dit il y a moins
    /// d'`intervalle` secondes ?
    pub fn a_dire(&self, clef: String, quand: u64, intervalle: u64) -> bool {
        let mut recentes = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if recentes
            .get(&clef)
            .is_some_and(|derniere| derniere.saturating_add(intervalle) > quand)
        {
            return false;
        }
        if recentes.len() >= RECENTES_MAX {
            recentes.retain(|_, derniere| derniere.saturating_add(3600) > quand);
            if recentes.len() >= RECENTES_MAX {
                recentes.clear();
            }
        }
        recentes.insert(clef, quand);
        true
    }

    /// Combien d'entrées elle retient.
    #[cfg(test)]
    pub fn combien(&self) -> usize {
        self.0.lock().expect("verrou").len()
    }
}
