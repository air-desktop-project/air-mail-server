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
//! donc la version de la règle (QRS-14). C'est la version qui dira **qui** l'a
//! écrite : QRS-10 décide que l'origine et l'appareil seront enregistrés avec
//! elle, dans le magasin des règles — qui n'est pas encore écrit (lot R2).
//!
//! **CE QUI N'Y EST PAS** : l'objet, l'adresse de l'expéditeur, le contenu. Le
//! journal dit ce que le serveur a fait, pas ce que les messages disaient — la
//! règle que tient déjà le registre de réception. **UNE DONNÉE DE L'EXPÉDITEUR
//! Y EST** : le `Message-ID`, qu'il choisit librement ; c'est pourquoi il
//! n'entre qu'au travers de [`MessageId`], borné et en ASCII imprimable.
//!
//! # CE QU'UN TERMINAL MONTRERAIT
//!
//! Un exploitant lit ce journal avec `tail`. Les chaînes y sont écrites par
//! [`ams_api::Json::string_strict`] : les contrôles C0 et C1, DEL, les
//! invisibles et les contrôles de sens s'écrivent `\uXXXX`, et une ligne ne
//! contient ni fin de ligne ni caractère qui change ce que l'œil lit. Le texte
//! relu est le même.
//!
//! La ligne commence par `{"at":`, comme celles du journal d'audit et du
//! journal des suites, et se lit avec eux par la même machinerie.

use core::num::{NonZeroU32, NonZeroU64};

use ams_api::Json;

/// La longueur au plus d'un `Message-ID` et d'un nom unique Maildir, en octets.
///
/// **256** : la borne que le répondeur d'AMS applique déjà au `Message-ID` qu'il
/// relève (`ams-suites`, `indices.rs`). Un identifiant plus long n'en est pas un
/// qu'un serveur honnête produit, et il n'a pas à grossir le journal.
pub const IDENTIFIANT_OCTETS_MAX: usize = 256;

/// Un `Message-ID` tel que le journal l'écrit : non vide, d'au plus
/// [`IDENTIFIANT_OCTETS_MAX`] octets, en ASCII imprimable sans espace
/// (`!` à `~`), comme le relève `ams_mime::message_ids`.
///
/// **IL EST CHOISI PAR L'EXPÉDITEUR** : ce type est la seule porte par laquelle il
/// entre dans la ligne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageId<'a>(&'a str);

impl<'a> MessageId<'a> {
    /// Ce `Message-ID`, s'il en est un que le journal accepte.
    ///
    /// `None` s'il est vide, trop long, ou s'il porte un octet hors de `!` à `~`
    /// (espace, contrôle, UTF-8).
    #[must_use]
    pub fn nouveau(id: &'a str) -> Option<Self> {
        let licite = !id.is_empty()
            && id.len() <= IDENTIFIANT_OCTETS_MAX
            && id.bytes().all(|octet| octet.is_ascii_graphic());
        licite.then_some(Self(id))
    }

    /// Le texte.
    #[must_use]
    pub const fn texte(&self) -> &'a str {
        self.0
    }
}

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
    /// `None` si la boîte ou le nom sont vides, ou si le nom dépasse
    /// [`IDENTIFIANT_OCTETS_MAX`].
    #[must_use]
    pub const fn par_nom_unique(boite: &'a str, unique: &'a str) -> Option<Self> {
        if boite.is_empty() || unique.is_empty() || unique.len() > IDENTIFIANT_OCTETS_MAX {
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
    /// Le `Message-ID` du message, s'il en avait un que [`MessageId`] accepte.
    ///
    /// **IL VIENT DE L'EXPÉDITEUR** : il ne sert qu'à recouper ; c'est la cible
    /// qui désigne le message.
    pub message_id: Option<MessageId<'a>>,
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
        .saturating_add(ligne.message_id.map_or(0, |id| id.0.len()))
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
    json.field_str_strict("rule", ligne.regle.id)?;
    json.field_u64("version", ligne.regle.version.get())?;
    json.field_str_strict("mailbox", ligne.cible.boite)?;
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
            json.field_str_strict("unique", unique)?;
        }
    }
    json.key("messageId")?;
    match ligne.message_id {
        Some(id) => json.string_strict(id.0)?,
        None => json.null()?,
    }
    json.field_str("action", ligne.action.nom())?;
    json.field_str("outcome", ligne.issue.nom())?;
    json.end_object()?;
    json.finish()
}

#[cfg(test)]
mod tests;
