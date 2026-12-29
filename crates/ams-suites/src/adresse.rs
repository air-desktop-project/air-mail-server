// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les adresses qu'une règle nomme, et celles qu'un message porte.
//!
//! # UNE SEULE FORME, ÉTROITE
//!
//! Une destination de renvoi s'écrit dans une enveloppe SMTP : `local@domaine`,
//! en ASCII, le local en `dot-atom` (§3.2.3 de RFC 5322), le domaine en
//! étiquettes de lettres, de chiffres et de tirets. Les guillemets, les
//! littéraux d'adresse et l'UTF-8 sont refusés : rien de ce qu'une personne
//! écrit pour se renvoyer son courrier n'en a besoin, et chacun est une façon
//! de plus d'écrire la même adresse — donc de contourner un doublon ou une
//! exclusion.

use alloc::string::String;

/// Ce qu'une adresse peut faire de long : la borne d'un chemin SMTP (§4.5.3.1.3
/// de RFC 5321, 256 octets chevrons compris).
pub const ADRESSE_OCTETS_MAX: usize = 254;

/// Ce qu'une partie locale peut faire de long (§4.5.3.1.1 de RFC 5321).
const LOCAL_OCTETS_MAX: usize = 64;

/// Ce qu'une étiquette de domaine peut faire de long (§2.3.4 de RFC 1035).
const ETIQUETTE_OCTETS_MAX: usize = 63;

/// Cette adresse a-t-elle la forme qu'une règle accepte ?
#[must_use]
pub fn adresse_valide(adresse: &str) -> bool {
    if adresse.len() > ADRESSE_OCTETS_MAX {
        return false;
    }
    let Some((local, domaine)) = adresse.rsplit_once('@') else {
        return false;
    };
    local_valide(local) && domaine_valide(domaine)
}

/// Une partie locale en `dot-atom` : des `atext` séparés par des points, sans
/// point au bord ni deux points de suite.
fn local_valide(local: &str) -> bool {
    let atext =
        |octet: u8| octet.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&octet);
    !local.is_empty()
        && local.len() <= LOCAL_OCTETS_MAX
        && local
            .split('.')
            .all(|morceau| !morceau.is_empty() && morceau.bytes().all(atext))
}

/// Un nom de domaine d'au moins deux étiquettes, chacune de lettres, de
/// chiffres et de tirets, sans tiret au bord.
///
/// **AU MOINS DEUX** : `localhost` ou `intranet` ne désignent rien hors de la
/// machine qui les résout, et une règle qui les nomme se tromperait.
fn domaine_valide(domaine: &str) -> bool {
    let etiquette = |morceau: &str| {
        !morceau.is_empty()
            && morceau.len() <= ETIQUETTE_OCTETS_MAX
            && !morceau.starts_with('-')
            && !morceau.ends_with('-')
            && morceau
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-')
    };
    domaine.contains('.') && domaine.split('.').all(etiquette)
}

/// L'adresse telle qu'on la range et qu'on la compare : en minuscules.
///
/// **LA PARTIE LOCALE AUSSI**, bien que §2.4 de RFC 5321 la dise sensible à la
/// casse : ce serveur route ses propres adresses sans casse
/// (`ams_auth::route`), et aucun fournisseur répandu ne distingue
/// `Alice@` de `alice@`. Comparer avec la casse laisserait poser deux fois la
/// même destination.
#[must_use]
pub fn normaliser(adresse: &str) -> String {
    adresse.to_ascii_lowercase()
}

/// Le domaine d'une adresse : ce qui suit la dernière arobase, ou rien.
#[must_use]
pub fn domaine(adresse: &str) -> &str {
    adresse.rsplit_once('@').map_or("", |(_, domaine)| domaine)
}

/// La partie locale d'une adresse : ce qui précède la dernière arobase.
#[must_use]
pub fn partie_locale(adresse: &str) -> &str {
    adresse.rsplit_once('@').map_or(adresse, |(local, _)| local)
}

/// Ces deux adresses sont-elles la même, à la casse près ?
#[must_use]
pub fn meme_adresse(une: &str, autre: &str) -> bool {
    une.eq_ignore_ascii_case(autre)
}

/// Ce domaine est-il `parent`, ou l'un de ses sous-domaines ?
///
/// `mail.example.org` relève d'`example.org` ; `badexample.org` non : la
/// comparaison se fait sur une frontière d'étiquette.
#[must_use]
pub fn releve_de(domaine: &str, parent: &str) -> bool {
    if parent.is_empty() {
        return false;
    }
    if domaine.eq_ignore_ascii_case(parent) {
        return true;
    }
    let Some(debut) = domaine.len().checked_sub(parent.len()) else {
        return false;
    };
    let (devant, fin) = domaine.split_at_checked(debut).unwrap_or_default();
    devant.ends_with('.') && fin.eq_ignore_ascii_case(parent)
}

#[cfg(test)]
mod tests;
