// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Répondre, renvoyer, ou y renoncer — et pourquoi.
//!
//! # L'ORDRE DES EXCLUSIONS EST CELUI DE LA SPÉCIFICATION
//!
//! `docs/repondeur-renvoi/specification.md`, §5 et §6. La première qui tient
//! est celle que le journal écrit : l'ordre décide donc de ce que le titulaire
//! lira, et il va du plus grave au plus ordinaire. Un message en quarantaine
//! qui vient aussi d'une liste se dit « en quarantaine ».
//!
//! # CE QUI N'EST PAS DÉCIDÉ ICI
//!
//! La mémoire du répondeur (`already-replied`), les débits (`rate`),
//! l'ouverture du renvoi externe (`external-closed`) et l'émission elle-même
//! (`undeliverable`) dépendent d'un état que le serveur tient. Leurs codes
//! vivent ici, avec les autres ; leur décision, chez lui.

use alloc::string::String;

use crate::adresse::{adresse_valide, meme_adresse, normaliser, partie_locale};
use crate::indices::Indices;
use crate::regles::{Renvoi, Repondeur};
use crate::sensible::est_sensible;

/// Au-delà de tant de `Received:`, un message ne se renvoie plus.
pub const SAUTS_MAX: usize = 30;

/// À partir de tant de traces de renvoi, un message ne se renvoie plus.
pub const TRACES_MAX: usize = 3;

/// Ce que l'authentification a établi de l'expéditeur.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Provenance {
    /// Le chemin de retour est authentifié : SPF `pass` sur `MAIL FROM`, une
    /// signature DKIM `pass` de son domaine ou d'un parent, ou une soumission
    /// authentifiée d'un compte d'ici.
    pub retour_authentifie: bool,
    /// DMARC a condamné le message, et aucune chaîne ARC ne l'a rattrapé.
    pub usurpation: bool,
}

/// Ce que la remise sait du message, pour un compte destinataire.
#[derive(Debug, Clone, Copy)]
pub struct Contexte<'a> {
    /// Le chemin de retour, ou `None` pour `<>`.
    pub retour: Option<&'a str>,
    /// Les adresses du compte.
    pub adresses: &'a [String],
    /// Le message est allé en quarantaine chez ce compte.
    pub ecarte: bool,
    /// Ce que l'authentification a établi.
    pub provenance: Provenance,
    /// Le message entier n'a pas tenu dans ce que la remise retient.
    pub trop_grand: bool,
}

/// Pourquoi une suite n'a pas été donnée. Chaque variante a un code stable,
/// celui que le journal des suites écrit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// L'en-tête ne s'est pas lu, ou le chemin de retour n'est pas une adresse.
    Illisible,
    /// Le message est allé en quarantaine.
    Quarantaine,
    /// DMARC a condamné le message sans rattrapage.
    Suspect,
    /// Le chemin de retour est nul.
    CheminNul,
    /// `Auto-Submitted` autre que `no`.
    AutoSoumis,
    /// `Precedence: bulk`, `list` ou `junk`.
    EnMasse,
    /// Un en-tête de liste de diffusion.
    Liste,
    /// Un `multipart/report`.
    Rapport,
    /// `X-Auto-Response-Suppress` demande le silence.
    Silence,
    /// Une adresse de robot.
    Robot,
    /// Le chemin de retour est une adresse du compte lui-même.
    SoiMeme,
    /// Rien n'authentifie le chemin de retour.
    NonAuthentifie,
    /// Aucune adresse du compte n'est nommée parmi les destinataires.
    NonDestinataire,
    /// Ce correspondant a déjà reçu une réponse dans l'intervalle.
    DejaRepondu,
    /// Le compte a atteint son débit.
    Debit,
    /// Un message sensible.
    Sensible,
    /// Le message est déjà passé par ici, ou par trop de renvois.
    Boucle,
    /// Le message dépasse ce que la remise retient.
    TropGrand,
    /// La destination est au-dehors, et le renvoi externe n'est pas ouvert.
    ExterneFerme,
    /// La suite était due, et n'a pas pu partir : rien pour émettre au-dehors,
    /// une boîte qui ne s'ouvre pas, une écriture qui échoue.
    Injoignable,
}

impl Exclusion {
    /// Toutes, pour les énumérer.
    pub const TOUTES: [Self; 20] = [
        Self::Illisible,
        Self::Quarantaine,
        Self::Suspect,
        Self::CheminNul,
        Self::AutoSoumis,
        Self::EnMasse,
        Self::Liste,
        Self::Rapport,
        Self::Silence,
        Self::Robot,
        Self::SoiMeme,
        Self::NonAuthentifie,
        Self::NonDestinataire,
        Self::DejaRepondu,
        Self::Debit,
        Self::Sensible,
        Self::Boucle,
        Self::TropGrand,
        Self::ExterneFerme,
        Self::Injoignable,
    ];

    /// Son code stable.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Illisible => "unreadable",
            Self::Quarantaine => "quarantined",
            Self::Suspect => "suspicious",
            Self::CheminNul => "null-sender",
            Self::AutoSoumis => "auto-submitted",
            Self::EnMasse => "precedence",
            Self::Liste => "list",
            Self::Rapport => "report",
            Self::Silence => "suppressed",
            Self::Robot => "robot-address",
            Self::SoiMeme => "own-address",
            Self::NonAuthentifie => "unauthenticated-sender",
            Self::NonDestinataire => "not-addressed",
            Self::DejaRepondu => "already-replied",
            Self::Debit => "rate",
            Self::Sensible => "sensitive",
            Self::Boucle => "loop",
            Self::TropGrand => "too-large",
            Self::ExterneFerme => "external-closed",
            Self::Injoignable => "undeliverable",
        }
    }
}

/// Les parties locales des robots, entières (§4.6 de RFC 5230, et l'usage).
const ROBOTS: &[&str] = &[
    "mailer-daemon",
    "postmaster",
    "listserv",
    "majordomo",
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "nobody",
];

/// Les débuts de parties locales des robots.
const ROBOTS_DEBUT: &[&str] = &["owner-", "bounce", "noreply", "no-reply"];

/// Les fins de parties locales des robots.
const ROBOTS_FIN: &[&str] = &["-request", "-owner", "-bounces", "-bounce"];

/// Cette adresse est-elle celle d'un robot ?
#[must_use]
pub fn est_un_robot(adresse: &str) -> bool {
    let local = partie_locale(adresse).to_ascii_lowercase();
    ROBOTS.contains(&local.as_str())
        || ROBOTS_DEBUT.iter().any(|debut| local.starts_with(debut))
        || ROBOTS_FIN.iter().any(|fin| local.ends_with(fin))
}

/// Cette adresse est-elle l'une de celles-ci ?
#[must_use]
pub fn est_l_une_de(adresse: &str, adresses: &[String]) -> bool {
    adresses.iter().any(|connue| meme_adresse(connue, adresse))
}

/// Le répondeur répond-il à ce message ? Rend le correspondant — le chemin de
/// retour, en minuscules — à qui répondre.
///
/// La mémoire et le débit restent à vérifier par l'appelant.
///
/// # Errors
///
/// La première [`Exclusion`] qui tient.
pub fn repondre(
    repondeur: &Repondeur,
    indices: &Indices,
    contexte: &Contexte<'_>,
) -> Result<String, Exclusion> {
    if indices.illisible {
        return Err(Exclusion::Illisible);
    }
    if contexte.ecarte {
        return Err(Exclusion::Quarantaine);
    }
    if contexte.provenance.usurpation {
        return Err(Exclusion::Suspect);
    }
    let Some(retour) = contexte.retour else {
        return Err(Exclusion::CheminNul);
    };
    if indices.auto_soumis {
        return Err(Exclusion::AutoSoumis);
    }
    if indices.en_masse {
        return Err(Exclusion::EnMasse);
    }
    if indices.liste {
        return Err(Exclusion::Liste);
    }
    if indices.rapport {
        return Err(Exclusion::Rapport);
    }
    if indices.silence_demande {
        return Err(Exclusion::Silence);
    }
    if !adresse_valide(retour) {
        return Err(Exclusion::Illisible);
    }
    if est_un_robot(retour) || indices.auteur.as_deref().is_some_and(est_un_robot) {
        return Err(Exclusion::Robot);
    }
    if est_l_une_de(retour, contexte.adresses) {
        return Err(Exclusion::SoiMeme);
    }
    if !contexte.provenance.retour_authentifie {
        return Err(Exclusion::NonAuthentifie);
    }
    if repondeur.direct_seulement
        && !indices
            .destinataires
            .iter()
            .any(|nomme| est_l_une_de(nomme, contexte.adresses))
    {
        return Err(Exclusion::NonDestinataire);
    }
    Ok(normaliser(retour))
}

/// Le renvoi fait-il suivre ce message ?
///
/// Le débit et l'ouverture du renvoi externe restent à vérifier par
/// l'appelant, destination par destination.
///
/// # Errors
///
/// La première [`Exclusion`] qui tient.
pub fn renvoyer(
    renvoi: &Renvoi,
    indices: &Indices,
    contexte: &Contexte<'_>,
) -> Result<(), Exclusion> {
    if indices.illisible {
        return Err(Exclusion::Illisible);
    }
    if contexte.ecarte {
        return Err(Exclusion::Quarantaine);
    }
    if contexte.provenance.usurpation {
        return Err(Exclusion::Suspect);
    }
    if est_sensible(&indices.sujet) {
        return Err(Exclusion::Sensible);
    }
    if indices.nombre_de_traces >= TRACES_MAX
        || indices.sauts > SAUTS_MAX
        || indices
            .traces
            .iter()
            .any(|trace| est_l_une_de(trace, contexte.adresses))
    {
        return Err(Exclusion::Boucle);
    }
    if renvoi.exclure_listes && (indices.liste || indices.en_masse) {
        return Err(Exclusion::Liste);
    }
    if contexte.trop_grand {
        return Err(Exclusion::TropGrand);
    }
    Ok(())
}

/// L'adresse sous laquelle répondre : celle du compte que le message nommait,
/// sinon celle par laquelle il est arrivé, sinon la première du compte.
#[must_use]
pub fn adresse_de_reponse(indices: &Indices, arrivee: &str, adresses: &[String]) -> Option<String> {
    indices
        .destinataires
        .iter()
        .find_map(|nomme| adresses.iter().find(|connue| meme_adresse(connue, nomme)))
        .or_else(|| adresses.iter().find(|connue| meme_adresse(connue, arrivee)))
        .or_else(|| adresses.first())
        .cloned()
}

#[cfg(test)]
mod tests;
