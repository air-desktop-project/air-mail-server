// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les représentations de l'API : lire ce qu'un `PUT` envoie, écrire ce qu'un
//! `GET` rend.
//!
//! # LIRE N'EST PAS VALIDER
//!
//! La lecture refuse ce qui n'est pas du JSON de la forme attendue — un champ
//! inconnu, un type faux, une imbrication de trop — et c'est un `400`. Ce
//! qu'elle rend n'est pas encore une règle permise : c'est
//! [`crate::regles::valider_repondeur`] et [`crate::regles::valider_renvoi`]
//! qui le diront, et ce sera un `422`. Les deux refus ne disent pas la même
//! chose au client, et ne se confondent pas ici.
//!
//! # LES CHAMPS QUE `GET` ÉCRIT SONT ADMIS ET IGNORÉS
//!
//! `active` et `updatedAt` sont calculés par le serveur. Un client qui renvoie
//! ce qu'il a lu, modifié d'un champ, ne doit pas se voir refuser son corps
//! pour eux.

use alloc::string::String;
use alloc::vec::Vec;

use ams_api::{Event, Json, Reader, Str};

use crate::adresse::normaliser;
use crate::regles::{INTERVALLE_JOURS_DEFAUT, Renvoi, Repondeur, Texte};

/// Le corps n'est pas un JSON de la forme attendue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpsIllisible;

/// Ce qu'un `PUT` du renvoi a demandé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandeDeRenvoi {
    /// Le renvoi lu.
    pub renvoi: Renvoi,
    /// `externalAllowed`, s'il était dans le corps. Seule l'administration en
    /// tient compte.
    pub externe: Option<bool>,
}

/// Les champs d'un répondeur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChampRepondeur {
    /// `enabled`
    Actif,
    /// `start`
    Debut,
    /// `end`
    Fin,
    /// `language`
    Langue,
    /// `subject`
    Sujet,
    /// `text`
    Texte,
    /// `secondLanguage`
    LangueSeconde,
    /// `secondSubject`
    SujetSecond,
    /// `secondText`
    TexteSecond,
    /// `intervalDays`
    Intervalle,
    /// `onlyDirect`
    Direct,
    /// `active`, `updatedAt` : admis, ignorés.
    Ignore,
}

impl ChampRepondeur {
    /// Le champ que cette clé nomme.
    fn de(clef: &Str<'_>) -> Option<Self> {
        [
            ("enabled", Self::Actif),
            ("start", Self::Debut),
            ("end", Self::Fin),
            ("language", Self::Langue),
            ("subject", Self::Sujet),
            ("text", Self::Texte),
            ("secondLanguage", Self::LangueSeconde),
            ("secondSubject", Self::SujetSecond),
            ("secondText", Self::TexteSecond),
            ("intervalDays", Self::Intervalle),
            ("onlyDirect", Self::Direct),
            ("active", Self::Ignore),
            ("updatedAt", Self::Ignore),
        ]
        .into_iter()
        .find_map(|(nom, champ)| clef.is(nom).then_some(champ))
    }
}

/// Les champs d'un renvoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChampRenvoi {
    /// `enabled`
    Actif,
    /// `start`
    Debut,
    /// `end`
    Fin,
    /// `destinations`
    Destinations,
    /// `keepCopy`
    Copie,
    /// `excludeLists`
    Listes,
    /// `externalAllowed`
    Externe,
    /// `active`, `updatedAt` : admis, ignorés.
    Ignore,
}

impl ChampRenvoi {
    /// Le champ que cette clé nomme.
    fn de(clef: &Str<'_>) -> Option<Self> {
        [
            ("enabled", Self::Actif),
            ("start", Self::Debut),
            ("end", Self::Fin),
            ("destinations", Self::Destinations),
            ("keepCopy", Self::Copie),
            ("excludeLists", Self::Listes),
            ("externalAllowed", Self::Externe),
            ("active", Self::Ignore),
            ("updatedAt", Self::Ignore),
        ]
        .into_iter()
        .find_map(|(nom, champ)| clef.is(nom).then_some(champ))
    }
}

/// Une chaîne, décodée.
fn texte(valeur: &Str<'_>) -> String {
    // Décodée, une chaîne n'est jamais plus longue qu'écrite : un échappement
    // de deux à douze caractères rend un à quatre octets.
    let mut place = alloc::vec![0_u8; valeur.raw().len()];
    valeur
        .unescape(&mut place)
        .map(String::from)
        .unwrap_or_default()
}

/// Les événements d'un corps, un objet à la racine, rien après.
///
/// Rend les paires clé-valeur du premier niveau à `traiter`, qui rend `false`
/// pour refuser. Un tableau ne contient que des chaînes ; c'est `traiter` qui
/// dit quelle clé peut en porter un.
fn parcourir<'c>(
    corps: &'c [u8],
    mut traiter: impl FnMut(&Str<'c>, Valeur<'c>) -> bool,
) -> Result<(), CorpsIllisible> {
    let mut lecteur = Reader::new(corps);
    if lecteur.read() != Ok(Some(Event::ObjectStart)) {
        return Err(CorpsIllisible);
    }
    loop {
        let clef = match lecteur.read() {
            Ok(Some(Event::ObjectEnd)) => break,
            Ok(Some(Event::Key(clef))) => clef,
            _ => return Err(CorpsIllisible),
        };
        let valeur = match lecteur.read() {
            Ok(Some(Event::Text(texte))) => Valeur::Texte(texte),
            Ok(Some(Event::Number(nombre))) => {
                Valeur::Nombre(nombre.as_u64().ok_or(CorpsIllisible)?)
            }
            Ok(Some(Event::Bool(oui))) => Valeur::Booleen(oui),
            Ok(Some(Event::Null)) => Valeur::Nul,
            Ok(Some(Event::ArrayStart)) => {
                let mut elements = Vec::new();
                loop {
                    match lecteur.read() {
                        Ok(Some(Event::ArrayEnd)) => break,
                        Ok(Some(Event::Text(texte))) => elements.push(texte),
                        _ => return Err(CorpsIllisible),
                    }
                }
                Valeur::Tableau(elements)
            }
            _ => return Err(CorpsIllisible),
        };
        if !traiter(&clef, valeur) {
            return Err(CorpsIllisible);
        }
    }
    // Rien après l'objet racine : le lecteur le refuserait, on le vérifie.
    match lecteur.read() {
        Ok(None) => Ok(()),
        _ => Err(CorpsIllisible),
    }
}

/// Une valeur du premier niveau.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Valeur<'c> {
    /// Une chaîne.
    Texte(Str<'c>),
    /// Un entier positif.
    Nombre(u64),
    /// Un booléen.
    Booleen(bool),
    /// `null`.
    Nul,
    /// Un tableau de chaînes.
    Tableau(Vec<Str<'c>>),
}

/// Un instant : un entier, ou `null` pour « aucun ».
fn instant(valeur: &Valeur<'_>, ou: &mut Option<u64>) -> bool {
    match valeur {
        Valeur::Nombre(n) => {
            *ou = Some(*n);
            true
        }
        Valeur::Nul => {
            *ou = None;
            true
        }
        _ => false,
    }
}

/// Un booléen.
fn booleen(valeur: &Valeur<'_>, ou: &mut bool) -> bool {
    match valeur {
        Valeur::Booleen(oui) => {
            *ou = *oui;
            true
        }
        _ => false,
    }
}

/// Une chaîne, ou `null` pour la chaîne vide.
fn chaine(valeur: &Valeur<'_>, ou: &mut String) -> bool {
    match valeur {
        Valeur::Texte(lu) => {
            *ou = texte(lu);
            true
        }
        Valeur::Nul => {
            ou.clear();
            true
        }
        _ => false,
    }
}

/// Lit le corps d'un `PUT /v1/…/vacation`.
///
/// Un champ absent prend sa valeur par défaut : `PUT` remplace la règle
/// entière. `modifie` reste à zéro, que le serveur posera.
///
/// # Errors
///
/// [`CorpsIllisible`] pour un JSON qui n'a pas la forme attendue.
pub fn lire_repondeur(corps: &[u8]) -> Result<Repondeur, CorpsIllisible> {
    let mut repondeur = Repondeur::eteint();
    let mut second = Texte::default();
    let mut intervalle = u64::from(INTERVALLE_JOURS_DEFAUT);
    parcourir(corps, |clef, valeur| match ChampRepondeur::de(clef) {
        Some(ChampRepondeur::Actif) => booleen(&valeur, &mut repondeur.actif),
        Some(ChampRepondeur::Debut) => instant(&valeur, &mut repondeur.periode.debut),
        Some(ChampRepondeur::Fin) => instant(&valeur, &mut repondeur.periode.fin),
        Some(ChampRepondeur::Langue) => chaine(&valeur, &mut repondeur.premier.langue),
        Some(ChampRepondeur::Sujet) => chaine(&valeur, &mut repondeur.premier.sujet),
        Some(ChampRepondeur::Texte) => chaine(&valeur, &mut repondeur.premier.corps),
        Some(ChampRepondeur::LangueSeconde) => chaine(&valeur, &mut second.langue),
        Some(ChampRepondeur::SujetSecond) => chaine(&valeur, &mut second.sujet),
        Some(ChampRepondeur::TexteSecond) => chaine(&valeur, &mut second.corps),
        Some(ChampRepondeur::Intervalle) => match valeur {
            Valeur::Nombre(n) => {
                intervalle = n;
                true
            }
            _ => false,
        },
        Some(ChampRepondeur::Direct) => booleen(&valeur, &mut repondeur.direct_seulement),
        Some(ChampRepondeur::Ignore) => !matches!(valeur, Valeur::Tableau(_)),
        None => false,
    })?;
    // **UN INTERVALLE DÉMESURÉ EST UNE VALEUR HORS BORNE, PAS UN CORPS
    // ILLISIBLE** : il devient le plus grand `u16`, que la validation refuse.
    repondeur.intervalle_jours = u16::try_from(intervalle).unwrap_or(u16::MAX);
    if second != Texte::default() {
        repondeur.second = Some(second);
    }
    Ok(repondeur)
}

/// Lit le corps d'un `PUT /v1/…/forwarding`.
///
/// Les destinations sont ramenées en minuscules.
///
/// # Errors
///
/// [`CorpsIllisible`] pour un JSON qui n'a pas la forme attendue.
pub fn lire_renvoi(corps: &[u8]) -> Result<DemandeDeRenvoi, CorpsIllisible> {
    let mut renvoi = Renvoi::eteint();
    let mut externe = None;
    parcourir(corps, |clef, valeur| match ChampRenvoi::de(clef) {
        Some(ChampRenvoi::Actif) => booleen(&valeur, &mut renvoi.actif),
        Some(ChampRenvoi::Debut) => instant(&valeur, &mut renvoi.periode.debut),
        Some(ChampRenvoi::Fin) => instant(&valeur, &mut renvoi.periode.fin),
        Some(ChampRenvoi::Destinations) => match valeur {
            Valeur::Tableau(elements) => {
                renvoi.destinations = elements
                    .iter()
                    .map(|element| normaliser(&texte(element)))
                    .collect();
                true
            }
            _ => false,
        },
        Some(ChampRenvoi::Copie) => booleen(&valeur, &mut renvoi.garder_copie),
        Some(ChampRenvoi::Listes) => booleen(&valeur, &mut renvoi.exclure_listes),
        Some(ChampRenvoi::Externe) => {
            let mut oui = false;
            let lu = booleen(&valeur, &mut oui);
            externe = Some(oui);
            lu
        }
        Some(ChampRenvoi::Ignore) => !matches!(valeur, Valeur::Tableau(_)),
        None => false,
    })?;
    Ok(DemandeDeRenvoi { renvoi, externe })
}

/// Ce qu'il faut au plus pour écrire une chaîne de `octets` octets : six par
/// octet (`\u00XX`) et ses guillemets.
fn place_chaine(octets: usize) -> usize {
    octets.saturating_mul(6).saturating_add(2)
}

/// Ce qu'il faut au plus pour écrire ce répondeur.
#[must_use]
pub fn taille_repondeur(repondeur: Option<&Repondeur>) -> usize {
    let textes = repondeur.map_or(0, |r| {
        let second = r.second.as_ref().map_or(0, |s| {
            s.langue
                .len()
                .saturating_add(s.sujet.len())
                .saturating_add(s.corps.len())
        });
        r.premier
            .langue
            .len()
            .saturating_add(r.premier.sujet.len())
            .saturating_add(r.premier.corps.len())
            .saturating_add(second)
    });
    // Les clés, les nombres, les booléens et la ponctuation tiennent dans
    // cinq cents octets ; chaque chaîne compte ses guillemets.
    place_chaine(textes).saturating_add(512)
}

/// Écrit un instant, ou `null`.
fn ecrire_instant(
    json: &mut Json<'_>,
    nom: &str,
    valeur: Option<u64>,
) -> Result<(), ams_api::Error> {
    json.key(nom)?;
    match valeur {
        Some(n) => json.number(n),
        None => json.null(),
    }
}

/// Écrit une chaîne, ou `null` si elle est vide.
fn ecrire_chaine(json: &mut Json<'_>, nom: &str, valeur: &str) -> Result<(), ams_api::Error> {
    json.key(nom)?;
    if valeur.is_empty() {
        json.null()
    } else {
        json.string(valeur)
    }
}

/// Écrit la représentation d'un répondeur — ou celle du défaut, s'il n'y en a
/// pas.
///
/// # Errors
///
/// [`ams_api::Reason::BufferTooSmall`] si `sortie` ne suffit pas ; voir
/// [`taille_repondeur`].
pub fn ecrire_repondeur<'o>(
    repondeur: Option<&Repondeur>,
    instant: u64,
    sortie: &'o mut [u8],
) -> Result<&'o [u8], ams_api::Error> {
    let defaut = Repondeur::eteint();
    let r = repondeur.unwrap_or(&defaut);
    let vide = Texte::default();
    let second = r.second.as_ref().unwrap_or(&vide);
    let mut json = Json::new(sortie);
    json.begin_object()?;
    json.field_bool("enabled", r.actif)?;
    ecrire_instant(&mut json, "start", r.periode.debut)?;
    ecrire_instant(&mut json, "end", r.periode.fin)?;
    ecrire_chaine(&mut json, "language", &r.premier.langue)?;
    ecrire_chaine(&mut json, "subject", &r.premier.sujet)?;
    ecrire_chaine(&mut json, "text", &r.premier.corps)?;
    ecrire_chaine(&mut json, "secondLanguage", &second.langue)?;
    ecrire_chaine(&mut json, "secondSubject", &second.sujet)?;
    ecrire_chaine(&mut json, "secondText", &second.corps)?;
    json.field_u64("intervalDays", u64::from(r.intervalle_jours))?;
    json.field_bool("onlyDirect", r.direct_seulement)?;
    json.field_bool("active", r.en_vigueur(instant))?;
    ecrire_instant(&mut json, "updatedAt", repondeur.map(|r| r.modifie))?;
    json.end_object()?;
    json.finish()
}

/// Ce qu'il faut au plus pour écrire ce renvoi.
#[must_use]
pub fn taille_renvoi(renvoi: Option<&Renvoi>) -> usize {
    let adresses = renvoi.map_or(0, |r| {
        r.destinations.iter().fold(0_usize, |total, d| {
            total
                .saturating_add(place_chaine(d.len()))
                .saturating_add(1)
        })
    });
    adresses.saturating_add(512)
}

/// Écrit la représentation d'un renvoi — ou celle du défaut, s'il n'y en a pas.
///
/// # Errors
///
/// [`ams_api::Reason::BufferTooSmall`] si `sortie` ne suffit pas ; voir
/// [`taille_renvoi`].
pub fn ecrire_renvoi<'o>(
    renvoi: Option<&Renvoi>,
    externe_permis: bool,
    instant: u64,
    sortie: &'o mut [u8],
) -> Result<&'o [u8], ams_api::Error> {
    let defaut = Renvoi::eteint();
    let r = renvoi.unwrap_or(&defaut);
    let mut json = Json::new(sortie);
    json.begin_object()?;
    json.field_bool("enabled", r.actif)?;
    ecrire_instant(&mut json, "start", r.periode.debut)?;
    ecrire_instant(&mut json, "end", r.periode.fin)?;
    json.key("destinations")?;
    json.begin_array()?;
    for destination in &r.destinations {
        json.string(destination)?;
    }
    json.end_array()?;
    json.field_bool("keepCopy", r.garder_copie)?;
    json.field_bool("excludeLists", r.exclure_listes)?;
    json.field_bool("externalAllowed", externe_permis)?;
    json.field_bool("active", r.en_vigueur(instant))?;
    ecrire_instant(&mut json, "updatedAt", renvoi.map(|r| r.modifie))?;
    json.end_object()?;
    json.finish()
}

#[cfg(test)]
mod tests;
