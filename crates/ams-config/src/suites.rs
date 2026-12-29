// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le magasin des suites — répondeurs et renvois — et la mémoire du
//! répondeur.
//!
//! # LA VALIDATION EST CELLE DE L'API
//!
//! Chaque règle relue passe par `ams_suites::regles::valider_*`, la fonction
//! même que l'API appelle avant d'écrire. Une règle posée à la main dans le
//! fichier — sans copie gardée, avec dix destinations, avec une période
//! inversée — fait refuser le fichier entier, comme partout ailleurs dans ce
//! dépôt : on ne démarre pas sur une configuration qu'on ne comprend pas.
//!
//! **CE QUE LA VALIDATION NE VOIT PAS** : qu'une destination soit hors des
//! domaines hébergés, ou soit le compte lui-même. Cela dépend des comptes, que
//! ce magasin ne connaît pas ; le serveur le vérifie à l'écriture, et le
//! revérifie à chaque renvoi.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use ams_auth::check_login;
use ams_suites::adresse::adresse_valide;
use ams_suites::regles::{
    MEMOIRE_PAR_COMPTE, Periode, Regles, Renvoi, Repondeur, Texte, valider_renvoi,
    valider_repondeur,
};
use capnp::message::ReaderOptions;
use capnp::serialize;

use crate::ams_suites_capnp::{memoire, renvoi, repondeur, suites};
use crate::codec::{Error, texte};

/// Une entrée de la mémoire du répondeur : ce compte a répondu à ce
/// correspondant à cet instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Souvenir {
    /// Le compte qui a répondu.
    pub login: String,
    /// Le correspondant, en minuscules.
    pub correspondant: String,
    /// Quand, en secondes depuis l'époque.
    pub quand: u64,
}

/// Les options de lecture de ces deux fichiers.
///
/// # LA BORNE DE PARCOURS SUIT LA TAILLE DU FICHIER
///
/// Comme pour le registre : un répondeur porte jusqu'à huit kilo-octets de
/// texte, et la mémoire jusqu'à mille correspondants par compte. La borne
/// commune de huit mille mots refuserait un magasin légitime de quelques
/// comptes. Ce qu'elle protège — un fichier corrompu dont les pointeurs se
/// recoupent et font parcourir les mêmes octets indéfiniment — l'est aussi par
/// une borne d'**une fois le fichier**, plus une marge pour l'en-tête.
fn options(octets: &[u8]) -> ReaderOptions {
    ReaderOptions {
        traversal_limit_in_words: Some(octets.len().saturating_div(8).saturating_add(64)),
        nesting_limit: 8,
    }
}

/// Une période lue.
const fn periode(a_debut: bool, debut: u64, a_fin: bool, fin: u64) -> Periode {
    Periode {
        debut: if a_debut { Some(debut) } else { None },
        fin: if a_fin { Some(fin) } else { None },
    }
}

/// Un répondeur lu.
fn lire_repondeur(lu: repondeur::Reader<'_>) -> Result<Repondeur, Error> {
    let second = if lu.get_a_second() {
        Some(Texte {
            langue: texte(lu.get_langue_seconde()?)?,
            sujet: texte(lu.get_sujet_second()?)?,
            corps: texte(lu.get_texte_second()?)?,
        })
    } else {
        None
    };
    Ok(Repondeur {
        actif: lu.get_actif(),
        periode: periode(
            lu.get_a_debut(),
            lu.get_debut(),
            lu.get_a_fin(),
            lu.get_fin(),
        ),
        premier: Texte {
            langue: texte(lu.get_langue()?)?,
            sujet: texte(lu.get_sujet()?)?,
            corps: texte(lu.get_texte()?)?,
        },
        second,
        intervalle_jours: lu.get_intervalle_jours(),
        direct_seulement: lu.get_direct_seulement(),
        modifie: lu.get_modifie(),
    })
}

/// Un renvoi lu.
fn lire_renvoi(lu: renvoi::Reader<'_>) -> Result<Renvoi, Error> {
    let mut destinations = Vec::new();
    for destination in lu.get_destinations()?.iter() {
        destinations.push(texte(destination?)?);
    }
    Ok(Renvoi {
        actif: lu.get_actif(),
        periode: periode(
            lu.get_a_debut(),
            lu.get_debut(),
            lu.get_a_fin(),
            lu.get_fin(),
        ),
        destinations,
        garder_copie: lu.get_garder_copie(),
        exclure_listes: lu.get_exclure_listes(),
        modifie: lu.get_modifie(),
    })
}

/// Lit le magasin des suites.
///
/// # Errors
///
/// Un fichier illisible, un compte irrecevable ou en double, une règle que
/// l'API refuserait d'écrire ([`Error::BadFollowup`]), ou un compte sans rien
/// à garder.
pub fn decode_suites(octets: &[u8]) -> Result<Vec<Regles>, Error> {
    let mut reste = octets;
    let message = serialize::read_message_from_flat_slice(&mut reste, options(octets))?;
    let lu: suites::Reader<'_> = message.get_root()?;
    let mut comptes: Vec<Regles> = Vec::new();
    for entree in lu.get_comptes()?.iter() {
        let login = texte(entree.get_login()?)?;
        check_login(&login).map_err(|cause| Error::WeakAccount {
            login: login.clone(),
            cause,
        })?;
        if comptes.iter().any(|connu| connu.login == login) {
            return Err(Error::DuplicateLogin(login));
        }
        let repondeur = if entree.has_repondeur() {
            let r = lire_repondeur(entree.get_repondeur()?)?;
            valider_repondeur(&r)
                .map_err(|faute| Error::BadFollowup(login.clone(), faute.nom()))?;
            Some(r)
        } else {
            None
        };
        let renvoi = if entree.has_renvoi() {
            let r = lire_renvoi(entree.get_renvoi()?)?;
            valider_renvoi(&r).map_err(|faute| Error::BadFollowup(login.clone(), faute.nom()))?;
            Some(r)
        } else {
            None
        };
        let regles = Regles {
            login,
            repondeur,
            renvoi,
            renvoi_externe_permis: entree.get_renvoi_externe_permis(),
        };
        // **UN COMPTE SANS RIEN N'A PAS DE LIGNE** : l'encodeur ne l'écrit pas,
        // et une ligne vide relue serait une seconde façon de dire « rien ».
        if regles.est_vide() {
            return Err(Error::Empty("followup rules"));
        }
        comptes.push(regles);
    }
    Ok(comptes)
}

/// Écrit le magasin des suites. Un compte sans rien à garder n'est pas écrit.
///
/// # Errors
///
/// Aucune aujourd'hui ; le type est celui des autres encodeurs.
pub fn encode_suites(comptes: &[Regles]) -> Result<Vec<u8>, Error> {
    let gardes: Vec<&Regles> = comptes.iter().filter(|r| !r.est_vide()).collect();
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<suites::Builder<'_>>();
        let mut liste = ecrit.init_comptes(u32::try_from(gardes.len()).unwrap_or(u32::MAX));
        for (rang, regles) in gardes.iter().enumerate() {
            let mut case = liste
                .reborrow()
                .get(u32::try_from(rang).unwrap_or(u32::MAX));
            case.set_login(&regles.login);
            case.set_renvoi_externe_permis(regles.renvoi_externe_permis);
            if let Some(r) = &regles.repondeur {
                let mut ecrit = case.reborrow().init_repondeur();
                ecrit.set_actif(r.actif);
                ecrit.set_a_debut(r.periode.debut.is_some());
                ecrit.set_debut(r.periode.debut.unwrap_or_default());
                ecrit.set_a_fin(r.periode.fin.is_some());
                ecrit.set_fin(r.periode.fin.unwrap_or_default());
                ecrit.set_langue(&r.premier.langue);
                ecrit.set_sujet(&r.premier.sujet);
                ecrit.set_texte(&r.premier.corps);
                if let Some(second) = &r.second {
                    ecrit.set_a_second(true);
                    ecrit.set_langue_seconde(&second.langue);
                    ecrit.set_sujet_second(&second.sujet);
                    ecrit.set_texte_second(&second.corps);
                }
                ecrit.set_intervalle_jours(r.intervalle_jours);
                ecrit.set_direct_seulement(r.direct_seulement);
                ecrit.set_modifie(r.modifie);
            }
            if let Some(r) = &regles.renvoi {
                let mut ecrit = case.reborrow().init_renvoi();
                ecrit.set_actif(r.actif);
                ecrit.set_a_debut(r.periode.debut.is_some());
                ecrit.set_debut(r.periode.debut.unwrap_or_default());
                ecrit.set_a_fin(r.periode.fin.is_some());
                ecrit.set_fin(r.periode.fin.unwrap_or_default());
                let mut destinations = ecrit
                    .reborrow()
                    .init_destinations(u32::try_from(r.destinations.len()).unwrap_or(u32::MAX));
                for (rang, destination) in r.destinations.iter().enumerate() {
                    destinations.set(u32::try_from(rang).unwrap_or(u32::MAX), destination);
                }
                ecrit.set_garder_copie(r.garder_copie);
                ecrit.set_exclure_listes(r.exclure_listes);
                ecrit.set_modifie(r.modifie);
            }
        }
    }
    Ok(serialize::write_message_to_words(&message))
}

/// Lit la mémoire du répondeur.
///
/// # Errors
///
/// Un fichier illisible, un compte irrecevable, un correspondant qui n'est pas
/// une adresse, ou plus de [`MEMOIRE_PAR_COMPTE`] souvenirs pour un compte.
pub fn decode_memoire(octets: &[u8]) -> Result<Vec<Souvenir>, Error> {
    let mut reste = octets;
    let message = serialize::read_message_from_flat_slice(&mut reste, options(octets))?;
    let lu: memoire::Reader<'_> = message.get_root()?;
    let mut souvenirs: Vec<Souvenir> = Vec::new();
    let mut par_compte: BTreeMap<String, usize> = BTreeMap::new();
    for entree in lu.get_souvenirs()?.iter() {
        let login = texte(entree.get_login()?)?;
        check_login(&login).map_err(|cause| Error::WeakAccount {
            login: login.clone(),
            cause,
        })?;
        let correspondant = texte(entree.get_correspondant()?)?;
        if !adresse_valide(&correspondant) {
            return Err(Error::BadFollowup(login, "correspondant"));
        }
        let combien = par_compte.entry(login.clone()).or_insert(0_usize);
        if *combien >= MEMOIRE_PAR_COMPTE {
            return Err(Error::TooLong("followup memory"));
        }
        *combien = combien.saturating_add(1);
        souvenirs.push(Souvenir {
            login,
            correspondant,
            quand: entree.get_quand(),
        });
    }
    Ok(souvenirs)
}

/// Écrit la mémoire du répondeur.
///
/// # Errors
///
/// Aucune aujourd'hui ; le type est celui des autres encodeurs.
pub fn encode_memoire(souvenirs: &[Souvenir]) -> Result<Vec<u8>, Error> {
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<memoire::Builder<'_>>();
        let mut liste = ecrit.init_souvenirs(u32::try_from(souvenirs.len()).unwrap_or(u32::MAX));
        for (rang, souvenir) in souvenirs.iter().enumerate() {
            let mut case = liste
                .reborrow()
                .get(u32::try_from(rang).unwrap_or(u32::MAX));
            case.set_login(&souvenir.login);
            case.set_correspondant(&souvenir.correspondant);
            case.set_quand(souvenir.quand);
        }
    }
    Ok(serialize::write_message_to_words(&message))
}

#[cfg(test)]
mod tests;
