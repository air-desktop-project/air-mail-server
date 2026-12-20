// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les adresses permises : **d'où un compte peut s'authentifier.**
//!
//! Voir `schema/ams-access.capnp` pour ce que ce fichier porte, et pourquoi il
//! n'est pas dans celui des comptes.

use alloc::string::String;
use alloc::vec::Vec;

use ams_auth::check_login;
use ams_guard::{Network, Source};
use capnp::message::ReaderOptions;
use capnp::serialize;

use crate::ams_access_capnp::{Mode, access};
use crate::codec::{Error, texte};

/// Combien de règles un fichier porte au plus.
pub const ACCESS_RULES_MAX: usize = 256;
/// Combien de réseaux une règle porte au plus.
pub const ACCESS_NETWORKS_MAX: usize = 64;

/// Le nombre de mots que ce fichier peut faire parcourir : un mébioctet.
///
/// La borne commune (64 Kio) ne contiendrait pas un fichier plein — 256 règles
/// de 64 réseaux en occupent plus de 500 Kio —, et l'outil refuserait alors une
/// règle qu'il annonce permise.
const TRAVERSAL_MAX: u64 = 131_072;

/// Ce que vaut une règle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    /// La décision se calcule et se journalise ; rien n'est refusé.
    Observe,
    /// Hors des réseaux permis, l'authentification est refusée.
    Enforce,
}

/// Les réseaux d'où un compte peut s'authentifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRule {
    /// Le compte — son nom, jamais une de ses adresses.
    pub login: String,
    /// Observer, ou refuser.
    pub mode: AccessMode,
    /// Les réseaux permis.
    pub networks: Vec<Network>,
}

impl AccessRule {
    /// Cette source est-elle dans un des réseaux permis ?
    #[must_use]
    pub fn allows(&self, source: Source) -> bool {
        self.networks.iter().any(|reseau| reseau.contains(source))
    }
}

/// Lit le fichier des adresses permises.
///
/// # Ce qui est REFUSÉ au chargement
///
/// - un nom que [`ams_auth::check_login`] refuse, ou deux règles pour le même
///   compte : laquelle vaudrait ?
/// - un mode absent ou inconnu : ne pas savoir si une règle refuse n'autorise
///   pas à supposer qu'elle observe ;
/// - une règle sans réseau, ou avec deux fois le même ;
/// - un réseau que [`Network::new`] refuse, ou qui n'est pas sous sa forme
///   canonique ;
/// - plus de [`ACCESS_RULES_MAX`] règles, ou de [`ACCESS_NETWORKS_MAX`] réseaux
///   dans une règle.
///
/// # Errors
///
/// [`Error`].
pub fn decode_access(octets: &[u8]) -> Result<Vec<AccessRule>, Error> {
    let mut reste = octets;
    let message = serialize::read_message_from_flat_slice(
        &mut reste,
        ReaderOptions {
            traversal_limit_in_words: Some(usize::try_from(TRAVERSAL_MAX).unwrap_or(usize::MAX)),
            nesting_limit: 8,
        },
    )?;
    let lu: access::Reader<'_> = message.get_root()?;
    let lues = lu.get_rules()?;
    if lues.iter().len() > ACCESS_RULES_MAX {
        return Err(Error::TooLong("rules"));
    }

    let mut regles: Vec<AccessRule> = Vec::new();
    for lue in lues.iter() {
        let login = texte(lue.get_login()?)?;
        check_login(&login).map_err(|cause| Error::WeakAccount {
            login: login.clone(),
            cause,
        })?;
        if regles.iter().any(|regle| regle.login == login) {
            return Err(Error::BadAccess(login, "deux règles pour ce compte"));
        }
        let mode = match lue.get_mode() {
            Ok(Mode::Observe) => AccessMode::Observe,
            Ok(Mode::Enforce) => AccessMode::Enforce,
            Ok(Mode::Unset) | Err(_) => {
                return Err(Error::BadAccess(login, "un mode absent ou inconnu"));
            }
        };
        let ecrits = lue.get_networks()?;
        if ecrits.iter().len() > ACCESS_NETWORKS_MAX {
            return Err(Error::TooLong("networks"));
        }
        let mut networks: Vec<Network> = Vec::new();
        for ecrit in ecrits.iter() {
            let Some(reseau) = reseau(ecrit.get_address()?, ecrit.get_prefix()) else {
                return Err(Error::BadAccess(login, "un réseau mal formé"));
            };
            if networks.contains(&reseau) {
                return Err(Error::BadAccess(login, "deux fois le même réseau"));
            }
            networks.push(reseau);
        }
        if networks.is_empty() {
            return Err(Error::BadAccess(login, "aucun réseau permis"));
        }
        regles.push(AccessRule {
            login,
            mode,
            networks,
        });
    }
    Ok(regles)
}

/// Un réseau tel que le fichier l'écrit — **sous sa forme canonique**, ou rien.
fn reseau(adresse: &[u8], prefixe: u8) -> Option<Network> {
    let base = match (<[u8; 4]>::try_from(adresse), <[u8; 16]>::try_from(adresse)) {
        (Ok(quatre), _) => Source::V4(quatre),
        (_, Ok(seize)) => Source::V6(seize),
        _ => return None,
    };
    Network::new(base, prefixe)
        .ok()
        .filter(|reseau| reseau.base() == base)
}

/// Écrit le fichier des adresses permises.
///
/// # Errors
///
/// [`Error`] si ce qui en résulte ne se relirait pas : **ce qu'on refuse
/// d'écrire est exactement ce que le serveur refuserait de lire.**
pub fn encode_access(regles: &[AccessRule]) -> Result<Vec<u8>, Error> {
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<access::Builder<'_>>();
        let mut liste = ecrit.init_rules(u32::try_from(regles.len()).unwrap_or(u32::MAX));
        for (rang, regle) in (0_u32..).zip(regles) {
            let mut case = liste.reborrow().get(rang);
            case.set_login(&regle.login);
            case.set_mode(match regle.mode {
                AccessMode::Observe => Mode::Observe,
                AccessMode::Enforce => Mode::Enforce,
            });
            let mut reseaux =
                case.init_networks(u32::try_from(regle.networks.len()).unwrap_or(u32::MAX));
            for (rang, reseau) in (0_u32..).zip(&regle.networks) {
                let mut place = reseaux.reborrow().get(rang);
                match reseau.base() {
                    Source::V4(octets) => place.set_address(&octets),
                    Source::V6(octets) => place.set_address(&octets),
                }
                place.set_prefix(reseau.bits());
            }
        }
    }
    let octets = serialize::write_message_to_words(&message);
    decode_access(&octets)?;
    Ok(octets)
}

#[cfg(test)]
mod tests;
