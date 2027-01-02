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
//! # LA VERSION, ET QUI L'A ÉCRITE
//!
//! Une règle change ; une ligne qui ne citerait que son identifiant se
//! relirait contre un texte qui n'est plus celui qui a agi. Chaque ligne porte
//! donc la version de la règle (QRS-14).
//!
//! **ELLE PORTE AUSSI QUI A ÉCRIT CETTE VERSION** ([`Auteur`]) : l'origine
//! (`user`, ou l'agent nommé) et l'identifiant de l'appareil. QRS-10 les
//! enregistre avec la version, dans le magasin des règles (lot R2, non écrit) ;
//! mais QRS-14 borne les versions en nombre et en âge, et le journal se garde
//! aussi longtemps que le journal d'audit : une ligne peut survivre à la
//! version qu'elle cite. La copie dans la ligne permet de remonter à
//! l'appareil fautif et de le révoquer sans dépendre d'un second magasin.
//!
//! > **Ratifié le 2027-01-02** (QRL1-6 (a)) : deux identifiants copiés dans
//! > chaque ligne, aucun contenu.
//!
//! # L'ISSUE, ET POURQUOI
//!
//! Quatre issues, aux codes anglais comme le reste des journaux et de l'API
//! d'AMS : `done`, `held`, `suspended`, `failed` ([`Issue`]). Une action
//! `held` ou `failed` dit **pourquoi**, par un code d'une liste fermée
//! ([`Motif`]) : « pourquoi cette règle n'a-t-elle pas agi ? » est la question
//! forensique courante.
//!
//! > **Ratifié le 2027-01-02** (QRL1-4 (b)) : les codes de l'issue sont
//! > anglais ; QRS-13 d'ADR-281 les nommait `fait`, `retenu`, `suspendu`,
//! > `echec`. (QRL1-8 (a)) : le champ `reason`, en liste fermée, pour `held` et
//! > `failed` ; `null` pour `done` et `suspended`. **La liste s'étendra avec les
//! > lots R1 et R2**, quand le modèle et l'évaluation au dépôt diront ce qui
//! > retient ou fait échouer une action ; elle reste fermée à chaque étape.
//!
//! # CE QUI N'Y EST PAS, ET LA SEULE DONNÉE DE L'EXPÉDITEUR
//!
//! L'objet, l'adresse de l'expéditeur, le contenu n'y sont pas. Le journal dit
//! ce que le serveur a fait, pas ce que les messages disaient — la règle que
//! tient déjà le registre de réception. **UNE DONNÉE DE L'EXPÉDITEUR Y EST** :
//! le `Message-ID`, qu'il choisit librement ; c'est pourquoi il n'entre qu'au
//! travers de [`MessageId`], en ASCII imprimable et **borné à
//! [`MESSAGE_ID_OCTETS_MAX`] octets** : au-delà, la ligne en garde le début et
//! écrit `"messageIdTruncated":true`. Une rafale de messages aux `Message-ID`
//! démesurés ne grossit donc pas le journal au-delà de cette borne par ligne.
//!
//! > **Ratifié le 2027-01-02** (QRL1-11 (a)) : 998 octets, la longueur d'une
//! > ligne de RFC 5322 ; la même borne vaut pour le journal des suites
//! > (`ams-suites`, `journal.rs`).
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
//! journal des suites, et se lit avec eux par la même machinerie. Elle porte
//! quinze champs, sous les seize que lit [`ams_api::Reader`].
//!
//! # CE QUI RESTE DÛ, RATIFIÉ LE 2027-01-02 ET NON ÉCRIT ICI
//!
//! - **QRL1-9 (a)** : le magasin de ce journal tourne **par âge**, avec un
//!   plafond qui alerte au lieu d'effacer (ADR-276 D11) — une seule rotation,
//!   pour l'audit et pour les règles, écrite au lot P5 d'ADR-276, avant R2.
//!   Elle n'existe pas dans AMS : `audit.rs` tourne par taille.
//! - **QRL1-10** : « authentifié » au dépôt = DMARC `pass` aligné seulement ;
//!   un message rattrapé par ARC ne l'est pas ; une soumission authentifiée d'un
//!   compte de ce serveur l'est. Le bit s'ajoute à `Provenance` au lot R2.
//! - **QRL1-12** : les garde-fous des règles serveur, ratifiés,
//!   à écrire avant d'ouvrir R2 (dépôt) et R3 (routes).
//! - **QRL1-7 (a)** : au dépôt d'un message en quarantaine, une ligne `held`
//!   (motif `quarantine`) par action de la première règle qui aurait agi, et
//!   aucune ligne si aucune règle ne correspond. C'est l'évaluation (R2) qui
//!   l'écrira ; la ligne exige déjà une règle.

use core::num::{NonZeroU32, NonZeroU64};

use ams_api::Json;

/// La longueur au plus d'un nom unique Maildir, en octets.
///
/// **256** : un nom unique est produit par ce serveur, jamais par l'expéditeur ;
/// un nom plus long n'en est pas un qu'il écrit, et il n'a pas à grossir le
/// journal.
pub const IDENTIFIANT_OCTETS_MAX: usize = 256;

/// La longueur au plus du `Message-ID` **écrit** dans la ligne, en octets.
///
/// **998** : la longueur d'une ligne de RFC 5322 (§ 2.1.1). Un `Message-ID` plus
/// long est accepté, mais n'en est écrit que le début, avec
/// `"messageIdTruncated":true` (QRL1-11 (a), ratifié le 2027-01-02).
pub const MESSAGE_ID_OCTETS_MAX: usize = 998;

/// La longueur au plus du nom d'un agent, en octets.
///
/// **64**, la borne de l'identifiant d'appareil du jeton : **PROVISOIRE**. Le
/// modèle partagé (lot R1) nommera l'agent et fixera sa borne ; celle-ci s'y
/// alignera.
pub const AGENT_OCTETS_MAX: usize = 64;

/// Un `Message-ID` tel que le journal l'écrit : non vide, en ASCII imprimable
/// sans espace (`!` à `~`), comme le relève `ams_mime::message_ids`, et borné à
/// [`MESSAGE_ID_OCTETS_MAX`] octets.
///
/// **IL EST CHOISI PAR L'EXPÉDITEUR** : ce type est la seule porte par laquelle il
/// entre dans la ligne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageId<'a> {
    /// Ce qui en sera écrit : au plus [`MESSAGE_ID_OCTETS_MAX`] octets.
    texte: &'a str,
    /// Le `Message-ID` donné était-il plus long ?
    tronque: bool,
}

impl<'a> MessageId<'a> {
    /// Ce `Message-ID`, s'il en est un que le journal accepte, borné à
    /// [`MESSAGE_ID_OCTETS_MAX`] octets.
    ///
    /// `None` s'il est vide, ou s'il porte un octet hors de `!` à `~` (espace,
    /// contrôle, UTF-8) — **sur toute sa longueur**, même la part qui ne sera
    /// pas écrite.
    #[must_use]
    pub fn nouveau(id: &'a str) -> Option<Self> {
        if id.is_empty() || !id.bytes().all(|octet| octet.is_ascii_graphic()) {
            return None;
        }
        // Que de l'ASCII : toute coupure tombe entre deux caractères.
        let texte = id.get(..MESSAGE_ID_OCTETS_MAX).unwrap_or(id);
        Some(Self {
            texte,
            tronque: texte.len() < id.len(),
        })
    }

    /// Ce qui en sera écrit.
    #[must_use]
    pub const fn texte(&self) -> &'a str {
        self.texte
    }

    /// Le `Message-ID` donné dépassait-il [`MESSAGE_ID_OCTETS_MAX`] ?
    #[must_use]
    pub const fn tronque(&self) -> bool {
        self.tronque
    }
}

/// Qui a écrit la version de la règle qui a agi : son origine, et l'appareil.
///
/// Copié de la version dans chaque ligne (QRL1-6 (a), ratifié le 2027-01-02) :
/// la version peut être purgée avant la ligne (QRS-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auteur<'a> {
    /// L'agent qui l'a écrite, ou `None` pour le titulaire lui-même.
    agent: Option<&'a str>,
    /// L'identifiant de l'appareil dont la clef a écrit la version.
    appareil: &'a str,
}

impl<'a> Auteur<'a> {
    /// Le titulaire, depuis cet appareil.
    ///
    /// `None` si l'identifiant d'appareil est vide ou dépasse la borne du jeton
    /// ([`ams_api::TOKEN_DEVICE_OCTETS_MAX`]).
    #[must_use]
    pub const fn utilisateur(appareil: &'a str) -> Option<Self> {
        if !appareil_licite(appareil) {
            return None;
        }
        Some(Self {
            agent: None,
            appareil,
        })
    }

    /// Cet agent, depuis cet appareil.
    ///
    /// `None` si le nom de l'agent est vide ou dépasse [`AGENT_OCTETS_MAX`], ou si
    /// l'identifiant d'appareil est vide ou dépasse la borne du jeton.
    #[must_use]
    pub const fn agent(nom: &'a str, appareil: &'a str) -> Option<Self> {
        if nom.is_empty() || nom.len() > AGENT_OCTETS_MAX || !appareil_licite(appareil) {
            return None;
        }
        Some(Self {
            agent: Some(nom),
            appareil,
        })
    }

    /// Le nom de l'agent, ou `None` pour le titulaire.
    #[must_use]
    pub const fn nom_de_l_agent(&self) -> Option<&'a str> {
        self.agent
    }

    /// L'identifiant de l'appareil.
    #[must_use]
    pub const fn appareil(&self) -> &'a str {
        self.appareil
    }

    /// Le code de l'origine : `user` ou `agent`.
    #[must_use]
    pub const fn origine(&self) -> &'static str {
        match self.agent {
            None => "user",
            Some(_) => "agent",
        }
    }
}

/// Un identifiant d'appareil non vide, sous la borne du jeton.
const fn appareil_licite(appareil: &str) -> bool {
    !appareil.is_empty() && appareil.len() <= ams_api::TOKEN_DEVICE_OCTETS_MAX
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

/// Pourquoi une action a été retenue ou a échoué : une liste **fermée**.
///
/// La liste de QRL1-8 (a), ratifiée le 2027-01-02. **ELLE S'ÉTENDRA AVEC R1 ET
/// R2**, par l'ajout d'un code, jamais par un texte libre. La décision ne
/// répartit pas ces codes entre `held` et `failed` ; ce type ne les répartit
/// pas non plus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motif {
    /// Le message est en quarantaine (D4).
    Quarantaine,
    /// Le message est sensible, au repérage du serveur (`ams-suites`,
    /// `sensible.rs`, que QRS-10 ajoute aux exclusions d'une règle d'agent).
    Sensible,
    /// Le débit des notifications est atteint.
    DebitDeNotification,
    /// La cible de l'action n'existe pas.
    CibleAbsente,
    /// Le magasin n'a pas pu faire l'action.
    Stockage,
}

impl Motif {
    /// Tous, dans l'ordre de leur déclaration.
    pub const TOUS: [Self; 5] = [
        Self::Quarantaine,
        Self::Sensible,
        Self::DebitDeNotification,
        Self::CibleAbsente,
        Self::Stockage,
    ];

    /// Son code stable.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Quarantaine => "quarantine",
            Self::Sensible => "sensitive",
            Self::DebitDeNotification => "notify_rate",
            Self::CibleAbsente => "target_missing",
            Self::Stockage => "storage",
        }
    }
}

/// Ce qu'il est advenu de l'action.
///
/// Les quatre issues de QRS-13, sous des codes anglais (QRL1-4 (b), ratifié le
/// 2027-01-02). Une issue `held` ou `failed` porte son motif.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// L'action a été faite : `done`.
    Fait,
    /// L'action n'a pas été faite, et c'est voulu : le message est en
    /// quarantaine, par exemple (D4). `held`.
    Retenu(Motif),
    /// La règle est suspendue : sa cible a été renommée ou supprimée (QRS-5).
    /// `suspended`.
    Suspendu,
    /// L'action a été tentée et n'a pas abouti. Le message, lui, est remis :
    /// un échec de règle n'est jamais un refus du message (QRS-3). `failed`.
    Echec(Motif),
}

impl Issue {
    /// Son nom stable.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Fait => "done",
            Self::Retenu(_) => "held",
            Self::Suspendu => "suspended",
            Self::Echec(_) => "failed",
        }
    }

    /// Son motif, pour `held` et `failed` ; `None` pour les deux autres.
    #[must_use]
    pub const fn motif(self) -> Option<Motif> {
        match self {
            Self::Retenu(motif) | Self::Echec(motif) => Some(motif),
            Self::Fait | Self::Suspendu => None,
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
    /// Qui a écrit cette version.
    pub auteur: Auteur<'a>,
    /// Le message.
    pub cible: Cible<'a>,
    /// Le `Message-ID` du message, s'il en avait un que [`MessageId`] accepte.
    ///
    /// **IL VIENT DE L'EXPÉDITEUR** : il ne sert qu'à recouper ; c'est la cible
    /// qui désigne le message.
    pub message_id: Option<MessageId<'a>>,
    /// L'action.
    pub action: Action,
    /// Son issue, et son motif s'il y en a un.
    pub issue: Issue,
}

/// Ce qu'il faut au plus pour écrire cette ligne.
///
/// Chaque octet d'une chaîne s'écrit au pire en six (`\u001f`) ; le reste —
/// noms de champs, nombres, codes, ponctuation — tient largement dans 384.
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
        .saturating_add(ligne.auteur.agent.map_or(0, str::len))
        .saturating_add(ligne.auteur.appareil.len())
        .saturating_add(ligne.cible.boite.len())
        .saturating_add(unique)
        .saturating_add(ligne.message_id.map_or(0, |id| id.texte.len()))
        .saturating_mul(6)
        .saturating_add(384)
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
    json.field_str("origin", ligne.auteur.origine())?;
    json.key("agent")?;
    match ligne.auteur.agent {
        Some(nom) => json.string_strict(nom)?,
        None => json.null()?,
    }
    json.field_str_strict("device", ligne.auteur.appareil)?;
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
        Some(id) => json.string_strict(id.texte)?,
        None => json.null()?,
    }
    json.field_bool(
        "messageIdTruncated",
        ligne.message_id.is_some_and(|id| id.tronque),
    )?;
    json.field_str("action", ligne.action.nom())?;
    json.field_str("outcome", ligne.issue.nom())?;
    json.key("reason")?;
    match ligne.issue.motif() {
        Some(motif) => json.string(motif.code())?,
        None => json.null()?,
    }
    json.end_object()?;
    json.finish()
}

#[cfg(test)]
mod tests;
