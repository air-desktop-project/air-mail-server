// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que le serveur écrit au nom d'un compte : la réponse d'absence, l'avis
//! de renvoi, et l'en-tête qui précède un message renvoyé.
//!
//! # CE QU'ON ÉCRIT VIENT EN PARTIE D'AILLEURS
//!
//! Le texte de la réponse vient du titulaire ; le sujet repris, l'identifiant
//! et les références viennent de l'expéditeur. Rien n'entre dans un en-tête
//! sans y être rendu inoffensif : un sujet passe par RFC 2047 dès qu'il sort
//! de l'ASCII imprimable, un identifiant n'est repris que s'il est de l'ASCII
//! imprimable sans chevron, une adresse n'est écrite que si elle a la forme
//! d'une adresse. Un `CRLF` glissé dans l'un d'eux ne peut donc pas écrire un
//! en-tête à notre place.
//!
//! # LE CORPS EST EN BASE64
//!
//! Le texte est en UTF-8, et le relais vers lequel la file émet n'annonce pas
//! forcément `8BITMIME`. Le base64 passe partout, coûte un tiers de plus sur
//! quelques centaines d'octets, et ne laisse aucune ligne trop longue.

use alloc::string::String;
use alloc::vec::Vec;

use crate::adresse::adresse_valide;
use crate::indices::{Indices, TRACE_DE_RENVOI};
use crate::regles::Repondeur;

/// Ce qu'une réponse d'absence doit savoir.
#[derive(Debug, Clone, Copy)]
pub struct Reponse<'a> {
    /// L'adresse du compte qui répond.
    pub de: &'a str,
    /// Le correspondant : le chemin de retour du message reçu.
    pub a: &'a str,
    /// Le répondeur, et ses textes.
    pub repondeur: &'a Repondeur,
    /// Ce que le message reçu disait de lui.
    pub recu: &'a Indices,
    /// La date, en secondes depuis l'époque.
    pub date: u64,
    /// L'identifiant de la réponse, sans chevrons — tiré par l'appelant.
    pub message_id: &'a str,
}

/// Compose la réponse d'absence, en-têtes compris, lignes en `CRLF`.
///
/// `None` si l'une des adresses ou l'identifiant n'a pas la forme voulue : on
/// ne compose pas un message dont un en-tête serait douteux.
#[must_use]
pub fn composer_reponse(reponse: &Reponse<'_>) -> Option<Vec<u8>> {
    if !adresse_valide(reponse.de)
        || !adresse_valide(reponse.a)
        || !identifiant_sur(reponse.message_id)
    {
        return None;
    }
    let repondeur = reponse.repondeur;
    let mut sortie = Vec::new();
    champ(&mut sortie, "From", &alloc::format!("<{}>", reponse.de));
    champ(&mut sortie, "To", &alloc::format!("<{}>", reponse.a));
    let sujet = sujet_de_reponse(repondeur, &reponse.recu.sujet);
    champ(&mut sortie, "Subject", &encoder_le_sujet(&sujet));
    champ(&mut sortie, "Date", &date(reponse.date));
    champ(
        &mut sortie,
        "Message-ID",
        &alloc::format!("<{}>", reponse.message_id),
    );
    // §3.1.5 de RFC 3834 : la réponse se rattache au message auquel elle répond.
    if let Some(id) = reponse
        .recu
        .message_id
        .as_deref()
        .filter(|id| identifiant_sur(id))
    {
        champ(&mut sortie, "In-Reply-To", &alloc::format!("<{id}>"));
        let mut references: Vec<&str> = reponse
            .recu
            .references
            .iter()
            .map(String::as_str)
            .filter(|reference| identifiant_sur(reference))
            .collect();
        references.push(id);
        let debut = references
            .len()
            .saturating_sub(crate::indices::REFERENCES_MAX);
        let liste: Vec<String> = references
            .iter()
            .skip(debut)
            .map(|reference| alloc::format!("<{reference}>"))
            .collect();
        champ(&mut sortie, "References", &liste.join("\r\n "));
    }
    champ(&mut sortie, "Auto-Submitted", "auto-replied");
    champ(&mut sortie, "X-Auto-Response-Suppress", "All");
    champ(&mut sortie, "MIME-Version", "1.0");
    champ(&mut sortie, "Content-Type", "text/plain; charset=utf-8");
    champ(&mut sortie, "Content-Transfer-Encoding", "base64");
    let langues: Vec<&str> = core::iter::once(repondeur.premier.langue.as_str())
        .chain(
            repondeur
                .second
                .as_ref()
                .map(|second| second.langue.as_str()),
        )
        .filter(|langue| !langue.is_empty())
        .collect();
    if !langues.is_empty() {
        champ(&mut sortie, "Content-Language", &langues.join(", "));
    }
    sortie.extend_from_slice(b"\r\n");
    let mut texte = repondeur.premier.corps.clone();
    if let Some(second) = &repondeur.second {
        texte.push_str("\n\n--\n\n");
        texte.push_str(&second.corps);
    }
    sortie.extend_from_slice(&base64_en_lignes(&en_crlf(&texte)));
    Some(sortie)
}

/// Ce qu'un avis de renvoi doit dire.
#[derive(Debug, Clone, Copy)]
pub struct Avis<'a> {
    /// L'adresse qui écrit — celle du serveur.
    pub de: &'a str,
    /// L'adresse du titulaire.
    pub a: &'a str,
    /// Les destinations désormais en vigueur ; vide pour un renvoi retiré.
    pub destinations: &'a [String],
    /// Le renvoi est-il actif ?
    pub actif: bool,
    /// Qui l'a écrit : `self` ou `admin`.
    pub par: &'a str,
    /// D'où, tel que le journal d'audit l'écrit.
    pub source: &'a str,
    /// Quand, en secondes depuis l'époque.
    pub date: u64,
    /// L'identifiant de l'avis, sans chevrons.
    pub message_id: &'a str,
}

/// Compose l'avis déposé dans la boîte du titulaire quand son renvoi change.
///
/// `None` dans les mêmes cas que [`composer_reponse`].
#[must_use]
pub fn composer_avis(avis: &Avis<'_>) -> Option<Vec<u8>> {
    if !adresse_valide(avis.de) || !adresse_valide(avis.a) || !identifiant_sur(avis.message_id) {
        return None;
    }
    let mut sortie = Vec::new();
    champ(&mut sortie, "From", &alloc::format!("<{}>", avis.de));
    champ(&mut sortie, "To", &alloc::format!("<{}>", avis.a));
    champ(
        &mut sortie,
        "Subject",
        &encoder_le_sujet("Renvoi de votre courrier modifié / Mail forwarding changed"),
    );
    champ(&mut sortie, "Date", &date(avis.date));
    champ(
        &mut sortie,
        "Message-ID",
        &alloc::format!("<{}>", avis.message_id),
    );
    champ(&mut sortie, "Auto-Submitted", "auto-generated");
    champ(&mut sortie, "MIME-Version", "1.0");
    champ(&mut sortie, "Content-Type", "text/plain; charset=utf-8");
    champ(&mut sortie, "Content-Transfer-Encoding", "base64");
    sortie.extend_from_slice(b"\r\n");
    let par = if avis.par == "admin" {
        ("l'administration", "the administrator")
    } else {
        ("vous-même", "yourself")
    };
    let liste = if avis.destinations.is_empty() {
        String::from("—")
    } else {
        avis.destinations.join(", ")
    };
    let (etat_fr, etat_en) = match (avis.destinations.is_empty(), avis.actif) {
        (true, _) => ("retiré", "removed"),
        (false, true) => ("actif", "active"),
        (false, false) => ("posé, inactif", "set, inactive"),
    };
    let horodatage = date(avis.date);
    let texte = alloc::format!(
        "Le renvoi de votre courrier a été modifié.\n\n\
         État : {etat_fr}\nDestinations : {liste}\nPar : {}\nDepuis : {}\nLe : {horodatage}\n\n\
         Si ce n'est pas vous, retirez ce renvoi et changez votre mot de passe.\n\n--\n\n\
         The forwarding of your mail has changed.\n\n\
         State: {etat_en}\nDestinations: {liste}\nBy: {}\nFrom: {}\nOn: {horodatage}\n\n\
         If this was not you, remove this forwarding and change your password.\n",
        par.0,
        avis.source,
        par.1,
        avis.source
    );
    sortie.extend_from_slice(&base64_en_lignes(&en_crlf(&texte)));
    Some(sortie)
}

/// L'en-tête qui précède un message renvoyé : notre trace, que la garde de
/// boucle lit.
///
/// `None` si l'adresse n'a pas la forme d'une adresse.
#[must_use]
pub fn trace_de_renvoi(compte: &str) -> Option<Vec<u8>> {
    adresse_valide(compte).then(|| alloc::format!("{TRACE_DE_RENVOI}: <{compte}>\r\n").into_bytes())
}

/// Le sujet de la réponse : ceux que le titulaire a écrits, ou `Auto: ` suivi
/// du sujet reçu (§4.1 de RFC 5230 en fait le défaut).
#[must_use]
pub fn sujet_de_reponse(repondeur: &Repondeur, recu: &str) -> String {
    let ecrits: Vec<&str> = core::iter::once(repondeur.premier.sujet.as_str())
        .chain(
            repondeur
                .second
                .as_ref()
                .map(|second| second.sujet.as_str()),
        )
        .filter(|sujet| !sujet.trim().is_empty())
        .collect();
    if ecrits.is_empty() {
        let recu: String = recu.chars().filter(|c| !c.is_control()).collect();
        let recu = recu.trim();
        if recu.is_empty() {
            return String::from("Auto");
        }
        return alloc::format!("Auto: {recu}");
    }
    ecrits.join(" / ")
}

/// Un sujet prêt à écrire : tel quel s'il est d'ASCII imprimable, en mots
/// encodés de RFC 2047 sinon.
///
/// # LES MOTS SONT COUPÉS SUR DES CARACTÈRES ENTIERS
///
/// §5 de RFC 2047 : « Each 'encoded-word' MUST represent an integral number
/// of characters ». Quarante-cinq octets au plus par mot font soixante
/// caractères de base64, soit soixante-douze avec l'enveloppe du mot : sous la
/// borne de soixante-quinze de §2.
#[must_use]
pub fn encoder_le_sujet(sujet: &str) -> String {
    const MORCEAU: usize = 45;
    if sujet.bytes().all(|octet| (0x20..0x7f).contains(&octet)) && !sujet.contains("=?") {
        return String::from(sujet);
    }
    let mut mots: Vec<String> = Vec::new();
    let mut courant = String::new();
    for c in sujet.chars().filter(|c| !c.is_control()) {
        if courant.len().saturating_add(c.len_utf8()) > MORCEAU {
            mots.push(mot_encode(&courant));
            courant.clear();
        }
        courant.push(c);
    }
    // Le dernier morceau n'est jamais vide, sauf pour un sujet vide : il fait
    // alors le seul mot, vide lui aussi.
    mots.push(mot_encode(&courant));
    mots.join("\r\n ")
}

/// Un mot encodé, `=?UTF-8?B?…?=`.
fn mot_encode(texte: &str) -> String {
    let mut place = alloc::vec![0_u8; texte.len().div_ceil(3).saturating_mul(4)];
    let encode = ams_mime::encode_base64_line(texte.as_bytes(), &mut place).unwrap_or_default();
    alloc::format!("=?UTF-8?B?{}?=", String::from_utf8_lossy(encode))
}

/// Un identifiant qu'on peut écrire entre chevrons : de l'ASCII imprimable,
/// sans chevron ni blanc, et une arobase.
fn identifiant_sur(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id.contains('@')
        && id
            .bytes()
            .all(|octet| octet.is_ascii_graphic() && !matches!(octet, b'<' | b'>'))
}

/// Écrit un champ et sa fin de ligne.
fn champ(sortie: &mut Vec<u8>, nom: &str, valeur: &str) {
    sortie.extend_from_slice(nom.as_bytes());
    sortie.extend_from_slice(b": ");
    sortie.extend_from_slice(valeur.as_bytes());
    sortie.extend_from_slice(b"\r\n");
}

/// La date RFC 5322 de cet instant.
fn date(secondes: u64) -> String {
    let mut place = [0_u8; ams_mime::DATE_MAX];
    String::from_utf8_lossy(ams_mime::write_date(secondes, &mut place).unwrap_or_default())
        .into_owned()
}

/// Le texte en fins de ligne `CRLF` : un `CR` ou un `LF` isolé, ou un `CRLF`,
/// en devient un, et la dernière ligne a la sienne.
fn en_crlf(texte: &str) -> Vec<u8> {
    let mut sortie = Vec::with_capacity(texte.len().saturating_add(texte.len() / 8));
    let mut octets = texte.bytes().peekable();
    while let Some(octet) = octets.next() {
        match octet {
            b'\r' => {
                octets.next_if_eq(&b'\n');
                sortie.extend_from_slice(b"\r\n");
            }
            b'\n' => sortie.extend_from_slice(b"\r\n"),
            autre => sortie.push(autre),
        }
    }
    // La dernière ligne se termine, comme toutes les autres.
    if !sortie.ends_with(b"\r\n") {
        sortie.extend_from_slice(b"\r\n");
    }
    sortie
}

/// Du base64 en lignes de soixante-seize caractères, chacune terminée.
fn base64_en_lignes(octets: &[u8]) -> Vec<u8> {
    let mut place = alloc::vec![0_u8; ams_mime::base64_max(octets.len())];
    ams_mime::encode_base64(octets, &mut place)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
