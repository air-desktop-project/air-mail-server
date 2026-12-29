// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les règles d'un compte : son répondeur, son renvoi, et ce qu'elles ont le
//! droit d'être.
//!
//! # UNE SEULE VALIDATION, POUR LES DEUX PORTES
//!
//! Une règle entre par l'API, et elle se relit du disque au démarrage. Les deux
//! passent par [`valider_repondeur`] et [`valider_renvoi`] : ce que l'API refuse
//! d'écrire est exactement ce que le magasin refuserait de relire, et une règle
//! posée à la main dans le fichier ne contourne rien.

use alloc::string::String;
use alloc::vec::Vec;

use crate::adresse::{adresse_valide, meme_adresse};

/// Ce qu'un sujet de réponse peut faire de long, en octets UTF-8.
pub const SUJET_OCTETS_MAX: usize = 200;

/// Ce qu'un texte de réponse peut faire de long, en octets UTF-8.
pub const TEXTE_OCTETS_MAX: usize = 4_096;

/// Ce qu'une étiquette de langue peut faire de long (§4.4.1 de RFC 5646).
pub const LANGUE_OCTETS_MAX: usize = 35;

/// Combien de destinations un renvoi peut nommer.
pub const DESTINATIONS_MAX: usize = 3;

/// L'intervalle par défaut entre deux réponses au même correspondant
/// (§4.1 de RFC 5230).
pub const INTERVALLE_JOURS_DEFAUT: u16 = 7;

/// L'intervalle le plus long qu'on accepte.
pub const INTERVALLE_JOURS_MAX: u16 = 30;

/// Combien de réponses un compte peut émettre par heure.
pub const REPONSES_PAR_HEURE: usize = 20;

/// Combien de messages un compte peut renvoyer par heure.
pub const RENVOIS_PAR_HEURE: usize = 50;

/// Combien de correspondants la mémoire du répondeur retient par compte.
pub const MEMOIRE_PAR_COMPTE: usize = 1_000;

/// Une période : un début et une fin, chacun facultatif, en secondes depuis
/// l'époque. **La fin est exclue.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Periode {
    /// Le premier instant couvert, ou aucun : depuis toujours.
    pub debut: Option<u64>,
    /// Le premier instant qui ne l'est plus, ou aucun : sans fin.
    pub fin: Option<u64>,
}

impl Periode {
    /// Cet instant est-il dans la période ?
    #[must_use]
    pub fn contient(self, instant: u64) -> bool {
        self.debut.is_none_or(|debut| instant >= debut) && self.fin.is_none_or(|fin| instant < fin)
    }
}

/// Un texte de réponse, dans une langue.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Texte {
    /// L'étiquette de langue (`fr`, `en-GB`), ou vide.
    pub langue: String,
    /// Le sujet, ou vide : `Auto: ` suivi du sujet reçu.
    pub sujet: String,
    /// Le texte.
    pub corps: String,
}

/// Le répondeur d'un compte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repondeur {
    /// L'interrupteur du titulaire.
    pub actif: bool,
    /// Quand il répond.
    pub periode: Periode,
    /// Le texte, dans la première langue.
    pub premier: Texte,
    /// Le texte dans une seconde langue, s'il y en a une.
    pub second: Option<Texte>,
    /// Une réponse par correspondant et par tant de jours.
    pub intervalle_jours: u16,
    /// Ne répondre que si une adresse du compte est nommée dans `To`, `Cc` ou
    /// `Bcc` (§4.5 de RFC 5230).
    pub direct_seulement: bool,
    /// Sa dernière écriture, en secondes depuis l'époque.
    pub modifie: u64,
}

impl Repondeur {
    /// Le répondeur de défaut : éteint, sans texte.
    #[must_use]
    pub fn eteint() -> Self {
        Self {
            actif: false,
            periode: Periode::default(),
            premier: Texte::default(),
            second: None,
            intervalle_jours: INTERVALLE_JOURS_DEFAUT,
            direct_seulement: true,
            modifie: 0,
        }
    }

    /// Répond-il à cet instant ?
    #[must_use]
    pub fn en_vigueur(&self, instant: u64) -> bool {
        self.actif && self.periode.contient(instant)
    }

    /// L'intervalle entre deux réponses, en secondes.
    #[must_use]
    pub fn intervalle_secondes(&self) -> u64 {
        u64::from(self.intervalle_jours).saturating_mul(86_400)
    }
}

/// Le renvoi d'un compte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renvoi {
    /// L'interrupteur du titulaire.
    pub actif: bool,
    /// Quand il renvoie.
    pub periode: Periode,
    /// Où, en minuscules.
    pub destinations: Vec<String>,
    /// La boîte garde-t-elle sa copie ? **Toujours vrai en v1.**
    pub garder_copie: bool,
    /// Écarter les listes et les envois en masse.
    pub exclure_listes: bool,
    /// Sa dernière écriture, en secondes depuis l'époque.
    pub modifie: u64,
}

impl Renvoi {
    /// Le renvoi de défaut : éteint, sans destination.
    #[must_use]
    pub const fn eteint() -> Self {
        Self {
            actif: false,
            periode: Periode {
                debut: None,
                fin: None,
            },
            destinations: Vec::new(),
            garder_copie: true,
            exclure_listes: true,
            modifie: 0,
        }
    }

    /// Renvoie-t-il à cet instant ?
    #[must_use]
    pub fn en_vigueur(&self, instant: u64) -> bool {
        self.actif && self.periode.contient(instant)
    }
}

/// Les règles d'un compte.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Regles {
    /// Le compte.
    pub login: String,
    /// Son répondeur, s'il en a posé un.
    pub repondeur: Option<Repondeur>,
    /// Son renvoi, s'il en a posé un.
    pub renvoi: Option<Renvoi>,
    /// L'exploitant a-t-il ouvert le renvoi vers l'extérieur pour ce compte ?
    ///
    /// **IL SURVIT AU RETRAIT DU RENVOI** : c'est une décision de l'exploitant,
    /// et le titulaire qui retire puis repose son renvoi ne la défait pas.
    pub renvoi_externe_permis: bool,
}

impl Regles {
    /// N'y a-t-il plus rien à garder ?
    #[must_use]
    pub const fn est_vide(&self) -> bool {
        self.repondeur.is_none() && self.renvoi.is_none() && !self.renvoi_externe_permis
    }
}

/// Ce qu'une règle ne peut pas être.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Faute {
    /// Un sujet trop long, ou qui porte un caractère de contrôle.
    Sujet,
    /// Un texte trop long, ou qui porte un caractère de contrôle autre qu'une
    /// fin de ligne ou une tabulation.
    Texte,
    /// Un répondeur actif sans texte.
    TexteVide,
    /// Une étiquette de langue qui n'en est pas une.
    Langue,
    /// Une période dont le début n'est pas avant la fin.
    Periode,
    /// Un intervalle hors de `1..=30` jours.
    Intervalle,
    /// Un renvoi actif sans destination, ou plus de trois.
    Destinations,
    /// Une destination qui n'a pas la forme d'une adresse.
    Adresse,
    /// La même destination deux fois.
    Doublon,
    /// Un renvoi qui ne garderait pas de copie dans la boîte.
    Copie,
}

impl Faute {
    /// Son nom, pour le journal du serveur.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Sujet => "sujet",
            Self::Texte => "texte",
            Self::TexteVide => "texte vide",
            Self::Langue => "langue",
            Self::Periode => "période",
            Self::Intervalle => "intervalle",
            Self::Destinations => "destinations",
            Self::Adresse => "adresse",
            Self::Doublon => "doublon",
            Self::Copie => "copie",
        }
    }
}

impl core::fmt::Display for Faute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.nom())
    }
}

/// Le répondeur a-t-il le droit d'être ainsi ?
///
/// # Errors
///
/// La première [`Faute`] trouvée.
pub fn valider_repondeur(repondeur: &Repondeur) -> Result<(), Faute> {
    valider_periode(repondeur.periode)?;
    if !(1..=INTERVALLE_JOURS_MAX).contains(&repondeur.intervalle_jours) {
        return Err(Faute::Intervalle);
    }
    valider_texte(&repondeur.premier, repondeur.actif)?;
    if let Some(second) = &repondeur.second {
        // **UNE SECONDE LANGUE A TOUJOURS UN TEXTE** : sans lui, elle n'ajouterait
        // à la réponse qu'une ligne de séparation.
        valider_texte(second, true)?;
    }
    Ok(())
}

/// Le renvoi a-t-il le droit d'être ainsi ?
///
/// **CE QUE CETTE FONCTION NE SAIT PAS** : si une destination est une adresse
/// du compte lui-même, ou hors des domaines hébergés. C'est au serveur, qui
/// tient les comptes, de le dire.
///
/// # Errors
///
/// La première [`Faute`] trouvée.
pub fn valider_renvoi(renvoi: &Renvoi) -> Result<(), Faute> {
    valider_periode(renvoi.periode)?;
    if !renvoi.garder_copie {
        return Err(Faute::Copie);
    }
    let combien = renvoi.destinations.len();
    if combien > DESTINATIONS_MAX || (renvoi.actif && combien == 0) {
        return Err(Faute::Destinations);
    }
    for (rang, destination) in renvoi.destinations.iter().enumerate() {
        if !adresse_valide(destination) {
            return Err(Faute::Adresse);
        }
        if renvoi
            .destinations
            .iter()
            .take(rang)
            .any(|avant| meme_adresse(avant, destination))
        {
            return Err(Faute::Doublon);
        }
    }
    Ok(())
}

/// Une période se lit dans l'ordre.
fn valider_periode(periode: Periode) -> Result<(), Faute> {
    match (periode.debut, periode.fin) {
        (Some(debut), Some(fin)) if debut >= fin => Err(Faute::Periode),
        _ => Ok(()),
    }
}

/// Un texte, et la langue qui le nomme.
fn valider_texte(texte: &Texte, exige: bool) -> Result<(), Faute> {
    if !langue_valide(&texte.langue) {
        return Err(Faute::Langue);
    }
    if texte.sujet.len() > SUJET_OCTETS_MAX || texte.sujet.chars().any(char::is_control) {
        return Err(Faute::Sujet);
    }
    let permis = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    if texte.corps.len() > TEXTE_OCTETS_MAX || !texte.corps.chars().all(permis) {
        return Err(Faute::Texte);
    }
    if exige && texte.corps.trim().is_empty() {
        return Err(Faute::TexteVide);
    }
    Ok(())
}

/// Vide, ou une étiquette de lettres, de chiffres et de tirets, sans tiret au
/// bord ni deux de suite.
fn langue_valide(langue: &str) -> bool {
    langue.is_empty()
        || (langue.len() <= LANGUE_OCTETS_MAX
            && langue.split('-').all(|sous| {
                !sous.is_empty() && sous.bytes().all(|octet| octet.is_ascii_alphanumeric())
            }))
}

#[cfg(test)]
mod tests;
