// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Une ligne du journal des suites : ce qui a été répondu, renvoyé, ou écarté,
//! et pourquoi.
//!
//! # UNE LIGNE PAR DÉCISION, ET CHAQUE DÉCISION A SA LIGNE
//!
//! Une suite donnée et une suite écartée s'écrivent de la même façon : quand,
//! pour quel correspondant, vers qui, et le code de l'exclusion. C'est ce qui
//! permet de répondre, après coup, à « mon répondeur a-t-il écrit à cette
//! adresse ? » comme à « pourquoi ce message n'a-t-il pas été renvoyé ? ».
//!
//! **CE QUI N'Y EST PAS** : le sujet, le texte, le contenu. Le journal dit ce
//! que le serveur a fait, pas ce que les messages disaient.
//!
//! La ligne commence par `{"at":`, comme celles du journal d'audit, et se lit
//! avec lui par la même machinerie.

use alloc::string::String;

use ams_api::Json;

use crate::decision::Exclusion;

/// Ce que la ligne consigne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evenement {
    /// Le répondeur a répondu.
    Repondu,
    /// Le répondeur n'a pas répondu.
    PasRepondu,
    /// Le message a été renvoyé.
    Renvoye,
    /// Le message n'a pas été renvoyé.
    PasRenvoye,
}

impl Evenement {
    /// Son nom stable.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Repondu => "vacation.replied",
            Self::PasRepondu => "vacation.skipped",
            Self::Renvoye => "forwarding.forwarded",
            Self::PasRenvoye => "forwarding.skipped",
        }
    }
}

/// Une ligne du journal des suites.
#[derive(Debug, Clone, Copy)]
pub struct Ligne<'a> {
    /// Quand, en secondes depuis l'époque.
    pub quand: u64,
    /// Ce qui s'est passé.
    pub evenement: Evenement,
    /// Le chemin de retour du message reçu, ou vide pour `<>`.
    pub correspondant: &'a str,
    /// Vers qui la suite est partie, ou serait partie.
    pub vers: &'a [String],
    /// Pourquoi elle n'est pas partie.
    pub exclusion: Option<Exclusion>,
    /// Le `Message-ID` du message reçu, s'il en avait un.
    pub message_id: Option<&'a str>,
}

/// Ce qu'il faut au plus pour écrire cette ligne.
#[must_use]
pub fn taille(ligne: &Ligne<'_>) -> usize {
    let textes = ligne
        .vers
        .iter()
        .fold(ligne.correspondant.len(), |total, vers| {
            total.saturating_add(vers.len()).saturating_add(3)
        })
        .saturating_add(ligne.message_id.map_or(0, str::len));
    textes.saturating_mul(6).saturating_add(256)
}

/// Écrit la ligne, sans sa fin de ligne.
///
/// # Errors
///
/// [`ams_api::Reason::BufferTooSmall`] si `sortie` ne suffit pas ; voir
/// [`taille`].
pub fn ecrire<'o>(ligne: &Ligne<'_>, sortie: &'o mut [u8]) -> Result<&'o [u8], ams_api::Error> {
    let mut json = Json::new(sortie);
    json.begin_object()?;
    json.field_u64("at", ligne.quand)?;
    json.field_str("event", ligne.evenement.nom())?;
    json.field_str("correspondent", ligne.correspondant)?;
    json.key("to")?;
    json.begin_array()?;
    for vers in ligne.vers {
        json.string(vers)?;
    }
    json.end_array()?;
    json.key("reason")?;
    match ligne.exclusion {
        Some(exclusion) => json.string(exclusion.code())?,
        None => json.null()?,
    }
    json.key("messageId")?;
    match ligne.message_id {
        Some(id) => json.string(id)?,
        None => json.null()?,
    }
    json.end_object()?;
    json.finish()
}

#[cfg(test)]
mod tests;
