// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Une ligne du journal des exécutions des règles de tri : quelle règle, dans
//! quelle version, a fait quoi, à quel message, quand, et avec quelle issue.
//!
//! # UNE LIGNE PAR ACTION, ET CHAQUE ACTION A SA LIGNE
//!
//! Une règle porte plusieurs actions, et elles ne réussissent pas forcément
//! ensemble : un déplacement peut échouer quand la marque a été posée. Une
//! ligne par action dit exactement ce qui a été fait. Une action faite, retenue,
//! suspendue ou en échec s'écrit de la même façon : c'est ce qui permet de
//! répondre, après coup, à « quelle règle a rangé ce message ? » comme à
//! « pourquoi cette règle n'a-t-elle pas agi ? » (ADR-281 du projet Air, D8 et
//! QRS-13).
//!
//! # LA VERSION, ET PAS SEULEMENT LA RÈGLE
//!
//! Une règle change ; une ligne qui ne citerait que son identifiant se
//! relirait contre un texte qui n'est plus celui qui a agi. Chaque ligne porte
//! donc la version de la règle (QRS-14). C'est la version qui dit **qui** l'a
//! écrite — l'origine et l'appareil sont enregistrés avec elle (QRS-10).
//!
//! **CE QUI N'Y EST PAS** : l'objet, l'expéditeur, le contenu. Le journal dit ce
//! que le serveur a fait, pas ce que les messages disaient — la règle que tient
//! déjà le registre de réception.
//!
//! La ligne commence par `{"at":`, comme celles du journal d'audit et du
//! journal des suites, et se lit avec eux par la même machinerie.

use core::num::{NonZeroU32, NonZeroU64};

use ams_api::Json;

/// Ce que l'action a fait, ou aurait fait.
///
/// Les quatre actions d'une règle (ADR-281, D5). Le détail — quelle marque,
/// quelle priorité — appartient au modèle partagé et n'est pas répété ici : la
/// version de la règle le dit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Ranger le message dans une autre boîte.
    Deplacer,
    /// Poser une marque.
    Marquer,
    /// Poser une étiquette.
    Etiqueter,
    /// Produire un événement de notification, sans contenu.
    Notifier,
}

impl Action {
    /// Toutes, dans l'ordre de leur déclaration.
    pub const TOUTES: [Self; 4] = [
        Self::Deplacer,
        Self::Marquer,
        Self::Etiqueter,
        Self::Notifier,
    ];

    /// Son nom stable.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Deplacer => "move",
            Self::Marquer => "mark",
            Self::Etiqueter => "label",
            Self::Notifier => "notify",
        }
    }
}

/// Ce qu'il est advenu de l'action.
///
/// Les quatre issues de QRS-13, sous les noms que la décision leur donne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// L'action a été faite.
    Fait,
    /// L'action n'a pas été faite, et c'est voulu : le message est en
    /// quarantaine, par exemple (D4).
    Retenu,
    /// La règle est suspendue : sa cible a été renommée ou supprimée (QRS-5).
    Suspendu,
    /// L'action a été tentée et n'a pas abouti. Le message, lui, est remis :
    /// un échec de règle n'est jamais un refus du message (QRS-3).
    Echec,
}

impl Issue {
    /// Toutes, dans l'ordre de leur déclaration.
    pub const TOUTES: [Self; 4] = [Self::Fait, Self::Retenu, Self::Suspendu, Self::Echec];

    /// Son nom stable.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Fait => "fait",
            Self::Retenu => "retenu",
            Self::Suspendu => "suspendu",
            Self::Echec => "echec",
        }
    }
}

/// La règle qui a agi : son identifiant, et la version qui a agi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Regle<'a> {
    /// Son identifiant, jamais vide.
    id: &'a str,
    /// Sa version : la première est 1.
    version: NonZeroU64,
}

impl<'a> Regle<'a> {
    /// Cette règle, dans cette version.
    ///
    /// **UN IDENTIFIANT VIDE N'EN EST PAS UN** : la ligne ne saurait plus dire
    /// quelle règle a agi. `None` alors.
    #[must_use]
    pub const fn nouvelle(id: &'a str, version: NonZeroU64) -> Option<Self> {
        if id.is_empty() {
            return None;
        }
        Some(Self { id, version })
    }

    /// Son identifiant.
    #[must_use]
    pub const fn id(&self) -> &'a str {
        self.id
    }

    /// Sa version.
    #[must_use]
    pub const fn version(&self) -> NonZeroU64 {
        self.version
    }
}

/// Le message visé : sa boîte, et ce qui l'y désigne.
///
/// Au dépôt, un message n'a que la partie unique de son nom de fichier Maildir ;
/// son UID n'existe qu'une fois la boîte indexée. La ligne écrit celui qu'on a.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cible<'a> {
    /// La boîte, jamais vide.
    boite: &'a str,
    /// Ce qui désigne le message dans cette boîte.
    message: Message<'a>,
}

/// Ce qui désigne un message dans sa boîte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Message<'a> {
    /// Son UID, avec la validité qui lui donne un sens.
    ///
    /// **UN UID SEUL NE DÉSIGNE RIEN** : la même valeur, après un changement de
    /// validité, est un autre message (RFC 9051 § 2.3.1.1).
    Uid {
        /// La validité des UID de la boîte.
        validite: NonZeroU32,
        /// L'UID.
        uid: NonZeroU32,
    },
    /// La partie unique de son nom de fichier Maildir.
    Unique(&'a str),
}

impl<'a> Cible<'a> {
    /// Le message de cet UID, dans cette boîte.
    ///
    /// `None` si la boîte est vide de nom.
    #[must_use]
    pub const fn par_uid(boite: &'a str, validite: NonZeroU32, uid: NonZeroU32) -> Option<Self> {
        if boite.is_empty() {
            return None;
        }
        Some(Self {
            boite,
            message: Message::Uid { validite, uid },
        })
    }

    /// Le message de ce nom unique Maildir, dans cette boîte.
    ///
    /// `None` si la boîte ou le nom sont vides.
    #[must_use]
    pub const fn par_nom_unique(boite: &'a str, unique: &'a str) -> Option<Self> {
        if boite.is_empty() || unique.is_empty() {
            return None;
        }
        Some(Self {
            boite,
            message: Message::Unique(unique),
        })
    }

    /// La boîte.
    #[must_use]
    pub const fn boite(&self) -> &'a str {
        self.boite
    }
}

/// Une ligne du journal des exécutions.
#[derive(Debug, Clone, Copy)]
pub struct Ligne<'a> {
    /// Quand, en secondes depuis l'époque.
    pub quand: u64,
    /// La règle, et sa version.
    pub regle: Regle<'a>,
    /// Le message.
    pub cible: Cible<'a>,
    /// Le `Message-ID` du message, s'il en avait un.
    ///
    /// **IL VIENT DE L'EXPÉDITEUR** : il est écrit échappé, comme toute chaîne,
    /// et ne sert qu'à recouper ; c'est la cible qui désigne le message.
    pub message_id: Option<&'a str>,
    /// L'action.
    pub action: Action,
    /// Son issue.
    pub issue: Issue,
}

/// Ce qu'il faut au plus pour écrire cette ligne.
///
/// Chaque octet d'une chaîne s'écrit au pire en six (`\u001f`) ; le reste —
/// noms de champs, nombres, ponctuation — tient largement dans 256.
#[must_use]
pub fn taille(ligne: &Ligne<'_>) -> usize {
    let unique = match ligne.cible.message {
        Message::Unique(unique) => unique.len(),
        Message::Uid { .. } => 0,
    };
    ligne
        .regle
        .id
        .len()
        .saturating_add(ligne.cible.boite.len())
        .saturating_add(unique)
        .saturating_add(ligne.message_id.map_or(0, str::len))
        .saturating_mul(6)
        .saturating_add(256)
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
    json.field_str("rule", ligne.regle.id)?;
    json.field_u64("version", ligne.regle.version.get())?;
    json.field_str("mailbox", ligne.cible.boite)?;
    match ligne.cible.message {
        Message::Uid { validite, uid } => {
            json.field_u64("uidValidity", u64::from(validite.get()))?;
            json.field_u64("uid", u64::from(uid.get()))?;
            json.key("unique")?;
            json.null()?;
        }
        Message::Unique(unique) => {
            json.key("uidValidity")?;
            json.null()?;
            json.key("uid")?;
            json.null()?;
            json.field_str("unique", unique)?;
        }
    }
    json.key("messageId")?;
    match ligne.message_id {
        Some(id) => json.string(id)?,
        None => json.null()?,
    }
    json.field_str("action", ligne.action.nom())?;
    json.field_str("outcome", ligne.issue.nom())?;
    json.end_object()?;
    json.finish()
}

#[cfg(test)]
mod tests;
