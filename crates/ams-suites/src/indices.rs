// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que l'en-tête d'un message reçu dit de lui, pour décider d'une suite.
//!
//! # DES INDICES, ET RIEN DE PLUS
//!
//! Rien de ce qui est lu ici n'est authentifié : un expéditeur écrit les
//! en-têtes qu'il veut. Ces indices ne servent donc qu'à **renoncer** — ne pas
//! répondre à une liste, ne pas renvoyer une boucle. Aucun ne sert à accorder
//! quoi que ce soit : ce qui authentifie vient de SPF et de DKIM, par
//! [`crate::Provenance`].
//!
//! # TOUT EST BORNÉ
//!
//! L'en-tête vient d'un inconnu (C3). On en lit au plus [`ENTETE_OCTETS_MAX`],
//! chaque liste retenue a sa borne, et ce qui dépasse est ignoré — jamais
//! alloué.

use alloc::string::String;
use alloc::vec::Vec;

use crate::adresse::normaliser;

/// Ce qu'on lit au plus de l'en-tête d'un message.
pub const ENTETE_OCTETS_MAX: usize = 64 * 1024;

/// Le nom de l'en-tête que le renvoi pose, et que la garde de boucle lit.
pub const TRACE_DE_RENVOI: &str = "X-AMS-Forwarded";

/// Combien d'adresses de destinataires on retient.
const DESTINATAIRES_MAX: usize = 100;

/// Combien d'identifiants de `References:` on retient — les derniers.
pub const REFERENCES_MAX: usize = 10;

/// Combien de traces de renvoi on retient.
const TRACES_MAX: usize = 8;

/// Ce qu'un sujet retenu peut faire de long, une fois décodé.
pub const SUJET_LU_OCTETS_MAX: usize = 512;

/// Ce qu'un identifiant de message retenu peut faire de long.
const IDENTIFIANT_OCTETS_MAX: usize = 256;

/// Ce que l'en-tête d'un message dit de lui.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Indices {
    /// L'en-tête ne s'est pas lu : aucune suite ne se donne à un message dont
    /// on ne sait rien.
    pub illisible: bool,
    /// `Auto-Submitted:` avec une valeur autre que `no` (§5 de RFC 3834).
    pub auto_soumis: bool,
    /// `Precedence: bulk`, `list` ou `junk`.
    pub en_masse: bool,
    /// `List-Id`, `List-Unsubscribe`, `List-Post` ou `List-Help`.
    pub liste: bool,
    /// Un `multipart/report` : un avis de remise ou de lecture.
    pub rapport: bool,
    /// `X-Auto-Response-Suppress:` qui demande le silence des répondeurs.
    pub silence_demande: bool,
    /// Le `Message-ID`, sans ses chevrons.
    pub message_id: Option<String>,
    /// Les derniers identifiants de `References:`, sans chevrons, dans l'ordre.
    pub references: Vec<String>,
    /// Le sujet, décodé (RFC 2047) quand il se décode, borné.
    pub sujet: String,
    /// Les adresses de `To`, `Cc`, `Bcc`, `Resent-To`, `Resent-Cc` et
    /// `Resent-Bcc`, en minuscules.
    pub destinataires: Vec<String>,
    /// L'adresse du premier `From:`, en minuscules.
    pub auteur: Option<String>,
    /// Les adresses des traces de renvoi déjà posées, en minuscules.
    pub traces: Vec<String>,
    /// Combien de traces de renvoi le message porte, retenues ou non.
    pub nombre_de_traces: usize,
    /// Combien de `Received:` le message porte.
    pub sauts: usize,
}

/// Lit ce que l'en-tête de ce message dit de lui.
///
/// `message` est le message tel qu'il a été remis, ou son début : seul ce qui
/// précède la première ligne vide compte, et seulement ses
/// [`ENTETE_OCTETS_MAX`] premiers octets.
#[must_use]
pub fn lire(message: &[u8]) -> Indices {
    let mut indices = Indices::default();
    let tete = message.get(..ENTETE_OCTETS_MAX).unwrap_or(message);
    // **L'EN-TÊTE SEUL, TERMINÉ PAR SA LIGNE VIDE** : ce qui a été retenu peut
    // s'arrêter au milieu du corps, et le corps n'a rien à dire ici.
    let Some(fin) = tete.windows(4).position(|w| w == b"\r\n\r\n") else {
        indices.illisible = true;
        return indices;
    };
    let entete = tete.get(..fin.saturating_add(4)).unwrap_or(tete);
    let Ok(lu) = ams_mime::Message::parse(entete, &ams_mime::Limits::DEFAULT) else {
        indices.illisible = true;
        return indices;
    };
    for champ in lu.fields() {
        let valeur = deplier(&champ);
        let nom = champ.name();
        if nom.eq_ignore_ascii_case(b"auto-submitted") {
            indices.auto_soumis |= !premier_mot(&valeur).eq_ignore_ascii_case(b"no");
        } else if nom.eq_ignore_ascii_case(b"precedence") {
            let mot = premier_mot(&valeur);
            indices.en_masse |= [&b"bulk"[..], b"list", b"junk"]
                .iter()
                .any(|masse| mot.eq_ignore_ascii_case(masse));
        } else if [
            &b"list-id"[..],
            b"list-unsubscribe",
            b"list-post",
            b"list-help",
        ]
        .iter()
        .any(|liste| nom.eq_ignore_ascii_case(liste))
        {
            indices.liste = true;
        } else if nom.eq_ignore_ascii_case(b"content-type") {
            indices.rapport |= premier_mot(&valeur).eq_ignore_ascii_case(b"multipart/report");
        } else if nom.eq_ignore_ascii_case(b"x-auto-response-suppress") {
            indices.silence_demande |= demande_le_silence(&valeur);
        } else if nom.eq_ignore_ascii_case(b"message-id") {
            if indices.message_id.is_none() {
                indices.message_id = ams_mime::message_ids(&valeur).next().and_then(identifiant);
            }
        } else if nom.eq_ignore_ascii_case(b"references") {
            for id in ams_mime::message_ids(&valeur).filter_map(identifiant) {
                if indices.references.len() == REFERENCES_MAX {
                    indices.references.remove(0);
                }
                indices.references.push(id);
            }
        } else if nom.eq_ignore_ascii_case(b"subject") {
            if indices.sujet.is_empty() {
                indices.sujet = decoder_le_sujet(&valeur);
            }
        } else if [
            &b"to"[..],
            b"cc",
            b"bcc",
            b"resent-to",
            b"resent-cc",
            b"resent-bcc",
        ]
        .iter()
        .any(|liste| nom.eq_ignore_ascii_case(liste))
        {
            for adresse in adresses(&valeur) {
                if indices.destinataires.len() < DESTINATAIRES_MAX {
                    indices.destinataires.push(adresse);
                }
            }
        } else if nom.eq_ignore_ascii_case(b"from") {
            if indices.auteur.is_none() {
                indices.auteur = adresses(&valeur).next();
            }
        } else if nom.eq_ignore_ascii_case(TRACE_DE_RENVOI.as_bytes()) {
            indices.nombre_de_traces = indices.nombre_de_traces.saturating_add(1);
            if let Some(adresse) = adresses(&valeur).next()
                && indices.traces.len() < TRACES_MAX
            {
                indices.traces.push(adresse);
            }
        } else if nom.eq_ignore_ascii_case(b"received") {
            indices.sauts = indices.sauts.saturating_add(1);
        }
    }
    indices
}

/// La valeur d'un champ, dépliée.
fn deplier(champ: &ams_mime::Field<'_>) -> Vec<u8> {
    let mut valeur = Vec::with_capacity(champ.raw_value().len());
    for morceau in champ.unfolded() {
        valeur.extend_from_slice(morceau);
    }
    valeur
}

/// Le premier mot d'une valeur : jusqu'au premier blanc, `;` ou `(`.
fn premier_mot(valeur: &[u8]) -> &[u8] {
    let nu = valeur.trim_ascii_start();
    let fin = nu
        .iter()
        .position(|octet| octet.is_ascii_whitespace() || matches!(*octet, b';' | b'('))
        .unwrap_or(nu.len());
    nu.get(..fin).unwrap_or(nu)
}

/// `X-Auto-Response-Suppress` demande-t-il le silence d'un répondeur ?
///
/// La valeur est une liste séparée par des virgules ; `OOF`, `AutoReply` et
/// `All` font taire un répondeur d'absence.
fn demande_le_silence(valeur: &[u8]) -> bool {
    valeur.split(|octet| *octet == b',').any(|mot| {
        let mot = mot.trim_ascii();
        [&b"oof"[..], b"autoreply", b"all"]
            .iter()
            .any(|silence| mot.eq_ignore_ascii_case(silence))
    })
}

/// Un identifiant de message retenu, s'il n'est pas trop long.
///
/// `ams_mime::message_ids` ne rend que de l'ASCII imprimable : il n'y a rien
/// d'autre à vérifier.
fn identifiant(id: &[u8]) -> Option<String> {
    (id.len() <= IDENTIFIANT_OCTETS_MAX).then(|| String::from_utf8_lossy(id).into_owned())
}

/// Le sujet, décodé quand il se décode, borné à [`SUJET_LU_OCTETS_MAX`].
fn decoder_le_sujet(valeur: &[u8]) -> String {
    let valeur = valeur.trim_ascii();
    let mut decode = alloc::vec![0_u8; ams_mime::decoded_max(valeur.len())];
    // Le tampon est à la taille que `decoded_max` dit suffire : le décodage ne
    // peut pas manquer de place, et la valeur brute ne sert que par principe.
    let octets = ams_mime::decode_encoded_words(valeur, &mut decode)
        .ok()
        .and_then(|ecrits| decode.get(..ecrits))
        .unwrap_or(valeur);
    let texte = String::from_utf8_lossy(octets);
    let mut fin = texte.len().min(SUJET_LU_OCTETS_MAX);
    while !texte.is_char_boundary(fin) {
        fin = fin.saturating_sub(1);
    }
    String::from(texte.get(..fin).unwrap_or_default())
}

/// Les adresses d'une liste d'adresses, nues et en minuscules. Ce qui n'a pas
/// d'arobase n'en est pas une, et ne se rend pas.
fn adresses(valeur: &[u8]) -> impl Iterator<Item = String> + '_ {
    ams_mime::named_addresses(valeur).filter_map(|element| {
        let nu = element.address.trim_ascii();
        let texte = core::str::from_utf8(nu).ok()?;
        (texte.contains('@') && !texte.bytes().any(|octet| octet.is_ascii_whitespace()))
            .then(|| normaliser(texte))
    })
}

#[cfg(test)]
mod tests;
