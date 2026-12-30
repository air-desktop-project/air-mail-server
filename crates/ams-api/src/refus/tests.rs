// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que la ligne d'un refus porte, et ce qu'elle ne peut pas porter.

use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ams_proto_http::Method;

use super::{
    APPAREIL_HEX, Appareil, Compte, Echec, HORS_CATALOGUE, Motif, PREFIXE, Refus, Tus, gabarit,
    gabarit_de, ressource,
};
use crate::catalogue::CATALOGUE;
use crate::error::Reason;
use crate::route::Resource;

const ICI: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
const IDENTIFIANT: &str = "3fa2b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081";

/// **LA FORME EXACTE**, celle que l'exploitant cherchera avec `journalctl -g`.
#[test]
fn la_ligne_a_la_forme_annoncee() {
    let refus = Refus {
        method: Method::Post,
        gabarit: "/v1/sessions",
        compte: Compte::Inconnu,
        appareil: Appareil::lire(IDENTIFIANT),
        motif: Motif::CompteInconnu,
    };
    assert_eq!(
        refus.ligne(ICI).to_string(),
        "air-mail-server : API refus d'authentification — POST /v1/sessions, compte inconnu, \
         appareil 3fa2b4c5d6e7, motif compte-inconnu, source 203.0.113.9"
    );
    let jeton = Refus {
        method: Method::Get,
        gabarit: "/v1/me/devices/{id}",
        compte: Compte::NonVerifie,
        appareil: Appareil::AUCUN,
        motif: Motif::JetonExpire,
    };
    assert_eq!(
        jeton.ligne(IpAddr::V6(Ipv6Addr::LOCALHOST)).to_string(),
        "air-mail-server : API refus d'authentification — GET /v1/me/devices/{id}, compte non \
         vérifié, appareil aucun, motif jeton-expire, source ::1"
    );
    assert_eq!(Compte::Connu.nom(), "connu");
}

/// **CHAQUE MOTIF A SON NOM, ET DEUX MOTIFS N'EN PARTAGENT PAS** : sinon, la
/// ligne dirait moins que le code ne distingue.
#[test]
fn chaque_motif_a_un_nom_propre_en_ascii() {
    let noms: Vec<&str> = Motif::TOUS.iter().map(|motif| motif.nom()).collect();
    for (rang, nom) in noms.iter().enumerate() {
        assert!(!nom.is_empty());
        assert!(
            nom.bytes()
                .all(|octet| octet.is_ascii_lowercase() || octet == b'-'),
            "{nom}"
        );
        assert!(!noms[..rang].contains(nom), "{nom} pris deux fois");
    }
    // Et l'échec est une simple paire.
    let echec = Echec {
        motif: Motif::Rejeu,
        compte: Compte::Connu,
    };
    assert_eq!(echec.motif.nom(), "rejeu");
}

/// **L'APPAREIL NE GARDE QUE DOUZE CHIFFRES HEXADÉCIMAUX**, et rien de ce qui
/// n'en est pas.
#[test]
fn l_appareil_ne_garde_que_douze_chiffres() {
    assert_eq!(Appareil::lire(IDENTIFIANT).to_string(), "3fa2b4c5d6e7");
    assert_eq!(Appareil::lire(IDENTIFIANT).to_string().len(), APPAREIL_HEX);
    assert_eq!(Appareil::lire("0123456789ab").to_string(), "0123456789ab");
    // Trop court, majuscules, hors alphabet, retour à la ligne, multi-octet
    // coupé au milieu : illisible, et rien n'en sort.
    for hostile in [
        "",
        "abc",
        "3FA2B4C5D6E7F809",
        "3fa2b4c5d6eg0000",
        "3fa2b4\nc5d6e7f8",
        "3fa2b4c5d6é70000",
        "\u{1b}[31m3fa2b4c5d6e7",
    ] {
        assert_eq!(
            Appareil::lire(hostile).to_string(),
            "illisible",
            "{hostile:?}"
        );
    }
    assert_eq!(Appareil::AUCUN.to_string(), "aucun");
}

/// **LA SESSION DIT LE MOTIF PAR SA RAISON ET SA RESSOURCE**, et seulement pour
/// un `401`.
#[test]
fn le_motif_de_la_session_suit_la_ressource() {
    let cas = [
        (
            Reason::BadToken,
            Resource::Tokens,
            Motif::IdentifiantsIllisibles,
        ),
        (
            Reason::TokenExpired,
            Resource::Tokens,
            Motif::IdentifiantsIllisibles,
        ),
        (Reason::BadToken, Resource::Sessions, Motif::DefiRefuse),
        (Reason::TokenExpired, Resource::Sessions, Motif::DefiExpire),
        (Reason::BadToken, Resource::Devices, Motif::EnrolementRefuse),
        (
            Reason::TokenExpired,
            Resource::Devices,
            Motif::EnrolementRefuse,
        ),
        (Reason::BadToken, Resource::OwnDevices, Motif::JetonRefuse),
        (
            Reason::TokenExpired,
            Resource::OwnDevices,
            Motif::JetonExpire,
        ),
        (
            Reason::SessionClosed,
            Resource::OwnDevices,
            Motif::SessionFermee,
        ),
    ];
    for (raison, resource, attendu) in cas {
        assert_eq!(
            Motif::de_la_session(raison, resource),
            Some(attendu),
            "{raison:?} {resource:?}"
        );
    }
    assert_eq!(
        Motif::de_la_session(Reason::BadPath, Resource::Tokens),
        None
    );
}

/// **LE GABARIT VIENT DU CATALOGUE**, jamais du chemin reçu.
#[test]
fn le_gabarit_ne_recopie_pas_le_chemin() {
    assert_eq!(gabarit(Method::Post, b"/v1/sessions"), "/v1/sessions");
    assert_eq!(
        gabarit(Method::Delete, b"/v1/me/devices/secret-id?x=y"),
        "/v1/me/devices/{id}"
    );
    assert_eq!(gabarit(Method::Get, b"/v1/inexistant"), HORS_CATALOGUE);
    assert_eq!(gabarit(Method::Get, b"/v2/tokens"), HORS_CATALOGUE);
    assert!(ressource(Method::Get, b"/rien").is_none());
    // Toutes les entrées du catalogue se retrouvent par leur variante.
    for entree in CATALOGUE {
        assert_eq!(gabarit_de(entree.exemplaire), entree.gabarit);
    }
}

/// **LA LIGNE DES TUS DIT COMBIEN, ET DE QUI QUAND ON LE SAIT.**
#[test]
fn la_ligne_des_tus() {
    let une = Tus {
        nombre: 7,
        source: Some(ICI),
    };
    assert_eq!(
        une.to_string(),
        format!("{PREFIXE}7 refus de plus tus pour la source 203.0.113.9")
    );
    let toutes = Tus {
        nombre: 3,
        source: None,
    };
    assert!(toutes.to_string().starts_with(PREFIXE));
    assert!(
        toutes
            .to_string()
            .contains("3 refus de plus tus (plafond global")
    );
}

/// Un générateur déterministe : les essais de propriété de ce dépôt n'ont pas
/// de dépendance, et leur graine est fixe pour qu'un échec se rejoue.
struct Alea(u64);

impl Alea {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn texte(&mut self) -> String {
        const ALPHABET: &[char] = &[
            'a', 'f', '0', '9', 'Z', '.', '@', '\n', '\r', '\u{1b}', '"', '\\', 'é', '\u{202e}',
            '\u{200b}', ' ', '%', '{', '}', '/',
        ];
        let longueur = usize::try_from(self.suivant() % 80).unwrap_or(0);
        (0..longueur)
            .map(|_| {
                let rang = usize::try_from(self.suivant() % 20).unwrap_or(0);
                ALPHABET[rang]
            })
            .collect()
    }
}

/// **PROPRIÉTÉ : AUCUNE LIGNE NE PORTE CE QUE LE PAIR A ÉCRIT**, hormis douze
/// chiffres hexadécimaux de l'identifiant d'appareil.
///
/// Le nom de compte, le défi et la signature ne PEUVENT pas y entrer — le type
/// n'a pas de place pour eux. Cet essai le vérifie sur la seule valeur hostile
/// que la ligne reçoive : l'identifiant d'appareil, et sur les seuls octets
/// qu'elle écrit.
#[test]
fn propriete_la_ligne_ne_porte_rien_d_hostile() {
    let mut alea = Alea(0x9E37_79B9_7F4A_7C15);
    for tour in 0..20_000_u32 {
        let hostile = alea.texte();
        let motif = Motif::TOUS[usize::try_from(alea.suivant() % 19).unwrap_or(0)];
        let refus = Refus {
            method: Method::Post,
            gabarit: gabarit(Method::Post, hostile.as_bytes()),
            compte: Compte::Inconnu,
            appareil: Appareil::lire(&hostile),
            motif,
        };
        let ligne = refus.ligne(ICI).to_string();
        let reste = ligne
            .strip_prefix(PREFIXE)
            .unwrap_or_else(|| panic!("{ligne}"));
        assert!(
            reste
                .chars()
                .all(|signe| signe.is_ascii_graphic() || signe == ' ' || signe == 'é'),
            "tour {tour} : {ligne:?}"
        );
        assert!(!ligne.contains('\n') && !ligne.contains('\u{1b}'));
        // Un texte hostile de plus de douze signes ne s'y retrouve jamais
        // entier.
        if hostile.chars().count() > APPAREIL_HEX {
            assert!(
                !ligne.contains(hostile.as_str()),
                "tour {tour} : {hostile:?}"
            );
        }
    }
}
