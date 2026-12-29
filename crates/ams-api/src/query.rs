// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! La chaîne de requête : ce qu'elle a le droit de dire, et rien d'autre.
//!
//! # POURQUOI ELLE SE LIT ICI, ET NON DANS LE SERVEUR
//!
//! Jusqu'en 0.2.17, elle était **jetée** : le curseur `next` que rendait la
//! liste des messages ne pouvait pas être renvoyé, et seuls les cinquante plus
//! anciens étaient atteignables. La lire dans le code sans entrée-sortie, et
//! rendre au serveur une structure déjà typée, garde la grammaire là où elle
//! est éprouvée à cent pour cent.
//!
//! # CE QUI EST REFUSÉ, PLUTÔT QU'IGNORÉ
//!
//! Un paramètre inconnu, en double, vide, sans `=`, ou dont la valeur n'est pas
//! un entier décimal écrit d'une seule façon. **Ignorer ce qu'on ne comprend
//! pas** ferait croire au client qu'il a été entendu : un `limt=10` rendrait
//! cinquante messages, et personne ne saurait pourquoi.

use ams_proto_imap::Flags;

use crate::error::{Error, Reason};

/// Ce qu'une requête peut dire. Tout est facultatif.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query {
    /// `before=<uid>` : les messages d'UID STRICTEMENT inférieur — le curseur
    /// pour remonter dans le temps.
    pub before: Option<u32>,
    /// `limit=<n>` : combien au plus. Zéro est refusé : ne rien demander n'est
    /// pas une requête.
    pub limit: Option<u16>,
    /// `since=<modseq>` : les changements postérieurs à ce point du journal.
    pub since: Option<u64>,
    /// `uidValidity=<n>` : l'`UIDVALIDITY` sous laquelle le client a lu les UID
    /// qu'il désigne (§2.3.1.1 de RFC 9051). Une action qui la porte n'agit que
    /// si la boîte l'a encore. Zéro est refusé : aucune boîte ne la porte.
    pub uid_validity: Option<u32>,
    /// `received=<secondes>` : la date d'arrivée d'un message déposé, en
    /// secondes depuis l'époque — l'`INTERNALDATE` de l'`APPEND` d'IMAP.
    pub received: Option<u64>,
    /// `flags=<noms>` : les drapeaux d'un message déposé, séparés par des
    /// virgules, sous leurs noms d'IMAP (voir [`parse_query`]).
    pub flags: Option<Flags>,
}

impl Query {
    /// Aucun paramètre n'a été donné.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.before.is_none()
            && self.limit.is_none()
            && self.since.is_none()
            && self.uid_validity.is_none()
            && self.received.is_none()
            && self.flags.is_none()
    }
}

/// La plus grande date d'arrivée admise : le 31 décembre 9999 à 23:59:59 UTC.
///
/// **UNE BORNE, ET NON UNE DATE PLAUSIBLE** : au-delà, l'heure ne s'écrit plus
/// en quatre chiffres d'année, et un système de fichiers peut refuser de la
/// poser. La refuser ici dit au client ce qui ne va pas, au lieu d'un `500`.
pub const RECEIVED_MAX: u64 = 253_402_300_799;

/// Lit une chaîne de requête — ce qui suit le `?`, sans lui.
///
/// # LES DRAPEAUX, SOUS LEURS NOMS D'IMAP
///
/// `flags` porte les noms que rend `"flags"` dans un message — `\Seen`,
/// `$Junk` —, séparés par des virgules. La barre oblique inverse n'a pas le
/// droit de figurer nue dans une URI (§2 de RFC 3986) : elle s'écrit `%5C`.
/// `flags=%5CSeen,%5CDraft` ; un nom inconnu, en double, une liste vide ou un
/// élément vide sont refusés.
///
/// # Errors
///
/// [`Reason::BadQuery`] pour tout ce qui n'est pas `nom=valeur` séparés par
/// `&`, avec un nom connu, une seule fois chacun, et une valeur écrite d'une
/// seule façon.
pub fn parse_query(brut: &[u8]) -> Result<Query, Error> {
    let mauvaise = Error::new(Reason::BadQuery);
    let mut lue = Query::default();
    if brut.is_empty() {
        return Ok(lue);
    }
    for paire in brut.split(|octet| *octet == b'&') {
        let rang = paire
            .iter()
            .position(|octet| *octet == b'=')
            .ok_or(mauvaise)?;
        let (nom, valeur) = paire.split_at(rang);
        let valeur = valeur.get(1..).unwrap_or_default();
        if nom == b"flags" && lue.flags.is_none() {
            lue.flags = Some(drapeaux(valeur).ok_or(mauvaise)?);
            continue;
        }
        let valeur = entier(valeur).ok_or(mauvaise)?;
        match nom {
            b"before" if lue.before.is_none() => {
                lue.before = Some(u32::try_from(valeur).map_err(|_| mauvaise)?);
            }
            b"limit" if lue.limit.is_none() && valeur > 0 => {
                lue.limit = Some(u16::try_from(valeur).map_err(|_| mauvaise)?);
            }
            b"since" if lue.since.is_none() => lue.since = Some(valeur),
            b"uidValidity" if lue.uid_validity.is_none() && valeur > 0 => {
                lue.uid_validity = Some(u32::try_from(valeur).map_err(|_| mauvaise)?);
            }
            b"received" if lue.received.is_none() && valeur <= RECEIVED_MAX => {
                lue.received = Some(valeur);
            }
            _ => return Err(mauvaise),
        }
    }
    Ok(lue)
}

/// Une liste de drapeaux : `%5CSeen,$Junk`.
///
/// **LE VOCABULAIRE EST CELUI D'`ams-proto-imap`**, et non une table de plus :
/// deux listes de noms finiraient par diverger, et le dépôt accepterait un
/// drapeau que le `PATCH` refuse.
///
/// # LE CODAGE-POURCENT SE DÉFAIT, LA BARRE OBLIQUE NUE SE REFUSE
///
/// Un client qui écrit sa chaîne avec la bibliothèque de son langage code
/// `\` en `%5C`, mais aussi souvent `$` en `%24` et `,` en `%2C` : les trois
/// écritures sont admises, puisque §2.1 de RFC 3986 les tient pour égales.
/// Ce qui n'est admis nulle part, c'est la barre oblique inverse **nue**,
/// qu'une URI n'a pas le droit de porter (§2) : un intermédiaire la
/// réécrirait, ou la refuserait, sans le dire.
fn drapeaux(valeur: &[u8]) -> Option<Flags> {
    let mut place = [0_u8; DRAPEAUX_OCTETS_MAX];
    let mut long = 0_usize;
    let mut reste = valeur;
    while let Some((octet, suite)) = reste.split_first() {
        let (lu, apres) = match *octet {
            b'%' => {
                let (&[fort, faible], apres) = suite.split_first_chunk::<2>()?;
                let valeur = chiffre_hexa(fort)?
                    .saturating_mul(16)
                    .saturating_add(chiffre_hexa(faible)?);
                (valeur, apres)
            }
            autre if autre == b'$' || autre == b',' || autre.is_ascii_alphabetic() => {
                (autre, suite)
            }
            _ => return None,
        };
        *place.get_mut(long)? = lu;
        long = long.saturating_add(1);
        reste = apres;
    }
    let mut lus = Flags::NONE;
    for nom in place
        .get(..long)
        .unwrap_or_default()
        .split(|octet| *octet == b',')
    {
        // Un nom d'IMAP commence par `\` (un drapeau système) ou par `$` (un
        // mot-clef) : le reste n'en est aucun des dix.
        if !matches!(nom.first(), Some(b'\\' | b'$')) {
            return None;
        }
        let un = Flags::parse_one(nom)?;
        if lus.contains(un) {
            return None;
        }
        lus = lus.with(un);
    }
    Some(lus)
}

/// La valeur d'un chiffre hexadécimal, en majuscule ou en minuscule (§2.1 de
/// RFC 3986 les tient pour égales).
fn chiffre_hexa(octet: u8) -> Option<u8> {
    let valeur = char::from(octet).to_digit(16)?;
    u8::try_from(valeur).ok()
}

/// La plus longue liste de drapeaux qu'on ait à lire, une fois décodée : les
/// dix noms et leurs neuf virgules tiennent en quatre-vingt-dix octets.
const DRAPEAUX_OCTETS_MAX: usize = 128;

/// Un entier décimal écrit d'UNE seule façon : des chiffres, sans zéro de tête
/// (sauf `0` lui-même), et qui tient dans un `u64`.
///
/// **UNE SEULE ÉCRITURE PAR VALEUR** : `before=007` et `before=7` désignant la
/// même chose, deux caches les verraient comme deux requêtes.
fn entier(chiffres: &[u8]) -> Option<u64> {
    if chiffres.is_empty() || (chiffres.len() > 1 && chiffres.first() == Some(&b'0')) {
        return None;
    }
    let mut valeur = 0_u64;
    for chiffre in chiffres {
        if !chiffre.is_ascii_digit() {
            return None;
        }
        valeur = valeur
            .checked_mul(10)?
            .checked_add(u64::from(chiffre.saturating_sub(b'0')))?;
    }
    Some(valeur)
}

#[cfg(test)]
mod tests;
