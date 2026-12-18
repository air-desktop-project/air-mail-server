//! **UN `From:`, UNE ADRESSE — LA MÊME POUR TOUS SES LECTEURS** (0.2.78).
//!
//! Revue de sécurité du 2026-12-17, défaut M1 : sur
//! `<victime@banque.test>pirate@attaquant.test>`, `author_domain` (DMARC) rendait
//! `attaquant.test` pendant que `named_addresses` (le JSON des clients) et
//! l'`ENVELOPE` d'IMAP rendaient `victime@banque.test`.
//!
//! La propriété éprouvée ici : **quand `author_domain` rend un domaine, c'est
//! celui de l'adresse que `named_addresses` et l'`ENVELOPE` montrent.**
//!
//! # CE QUE CES TESTS NE PROUVENT PAS
//!
//! Quand `author_domain` refuse, l'affichage peut encore montrer une adresse
//! nette : `amis: victime@banque.test;`, `victime@banque.test, x@y.test`,
//! `victime@banque.test (`, `Banque <victime@banque(x).test>`, un domaine plié,
//! une U+00A0 après le domaine, deux champs `From:` — la revue de `799ad9c5`
//! les a relevés, et la première rédaction de ce fichier affirmait le
//! contraire. Ce qui les couvre n'est pas dans cette crate : le vérificateur
//! DMARC d'`ams-loop-tokio` juge alors chaque domaine lisible et retient le
//! plus sévère (`crates/ams-loop-tokio/tests/dmarc_from_ambigu.rs`).
//! [`refuse`] ne vérifie l'absence d'adresse nette que pour les formes qu'il
//! reçoit — des pièges dont l'élément est rendu entier.

use super::{author_domain, bare_address, named_addresses, sole_address, write_addr_spec};
use crate::{Error, Limits, write_envelope};

/// Les adresses que `named_addresses` rend, telles qu'un client les montre.
fn affichees(valeur: &str) -> std::vec::Vec<std::string::String> {
    named_addresses(valeur.as_bytes())
        .map(|une| {
            let mut sortie = std::vec![0_u8; une.address.len()];
            let ecrits = write_addr_spec(une.address, &mut sortie).expect("tient");
            std::string::String::from_utf8_lossy(&sortie[..ecrits]).into_owned()
        })
        .collect()
}

/// L'`ENVELOPE` d'un message dont le `From:` porte `valeur`.
fn enveloppe(valeur: &str) -> std::string::String {
    let entete = std::format!("From: {valeur}\r\n\r\n");
    let mut sortie = [0_u8; 4096];
    let ecrits =
        write_envelope(entete.as_bytes(), &mut sortie, &Limits::DEFAULT).expect("composable");
    std::string::String::from_utf8_lossy(&sortie[..ecrits]).into_owned()
}

fn domaine(valeur: &str) -> Result<&str, Error> {
    author_domain(valeur.as_bytes()).map(|octets| core::str::from_utf8(octets).expect("ASCII"))
}

/// Les trois lecteurs désignent `locale@domaine`.
///
/// `boite` est la partie locale telle que l'`ENVELOPE` la cite — guillemets de
/// la RFC 5322 défaits, ce qui la distingue de `locale` quand elle en porte.
fn concordent_cite(valeur: &str, locale: &str, boite: &str, domaine_attendu: &str) {
    assert_eq!(domaine(valeur), Ok(domaine_attendu), "DMARC, « {valeur} »");
    assert_eq!(
        affichees(valeur),
        [std::format!("{locale}@{domaine_attendu}")],
        "JSON, « {valeur} »"
    );
    let compose = enveloppe(valeur);
    assert!(
        compose.contains(&std::format!(" NIL {boite} \"{domaine_attendu}\")")),
        "ENVELOPE, « {valeur} » : {compose}"
    );
}

/// Les trois lecteurs désignent `locale@domaine`, sans guillemets.
fn concordent(valeur: &str, locale: &str, domaine_attendu: &str) {
    concordent_cite(
        valeur,
        locale,
        &std::format!("\"{locale}\""),
        domaine_attendu,
    );
}

/// `author_domain` refuse, et — pour CETTE forme — ni le JSON ni l'`ENVELOPE`
/// ne montrent une adresse nette de la banque ou de l'attaquant.
fn refuse(valeur: &str, erreur: Error) {
    assert_eq!(domaine(valeur), Err(erreur), "DMARC, « {valeur} »");
    assert_eq!(sole_address(valeur.as_bytes()), Err(erreur), "« {valeur} »");
    assert_eq!(bare_address(valeur.as_bytes()), None, "« {valeur} »");
    for nette in ["victime@banque.test", "pirate@attaquant.test"] {
        assert!(
            !affichees(valeur).iter().any(|vue| vue == nette),
            "JSON, « {valeur} » montre {nette}"
        );
    }
    let compose = enveloppe(valeur);
    for nette in [
        "\"victime\" \"banque.test\"",
        "\"pirate\" \"attaquant.test\"",
    ] {
        assert!(
            !compose.contains(nette),
            "ENVELOPE, « {valeur} » montre {nette} : {compose}"
        );
    }
}

/// **LE CAS REPRODUIT** : refusé par DMARC, et rendu ENTIER par l'affichage.
#[test]
fn le_from_de_la_revue_est_refuse_et_ne_s_affiche_pas_comme_la_banque() {
    let piege = "<victime@banque.test>pirate@attaquant.test>";
    refuse(piege, Error::NoAddress);
    // L'affichage rend l'élément tel qu'il est écrit : c'est ce que le message
    // nomme, et non une adresse qu'on en aurait tirée.
    assert_eq!(affichees(piege), [piege]);
    assert!(
        enveloppe(piege)
            .contains("((NIL NIL \"<victime@banque.test>pirate\" \"attaquant.test>\"))"),
        "{}",
        enveloppe(piege)
    );
}

/// Les variantes du piège : ce qui suit le `>`, deux chevrons, l'imbrication.
#[test]
fn ce_qui_suit_le_chevron_fermant_fait_refuser() {
    refuse(
        "<victime@banque.test> pirate@attaquant.test",
        Error::NoAddress,
    );
    refuse("<victime@banque.test>)", Error::NoAddress);
    refuse(
        "<victime@banque.test><pirate@attaquant.test>",
        Error::MultipleAddresses,
    );
    refuse(
        "<victime@banque.test> (et) <pirate@attaquant.test>",
        Error::MultipleAddresses,
    );
    refuse("<<victime@banque.test>>", Error::NoAddress);
    refuse(
        "<pirate@attaquant.test<victime@banque.test>",
        Error::NoAddress,
    );
    refuse("<victime@banque.test)>", Error::NoAddress);
}

/// Un chevron jamais fermé, un `>` ou une `)` égarés devant l'adresse.
#[test]
fn un_chevron_egare_ou_jamais_ferme_fait_refuser() {
    refuse("Banque <victime@banque.test", Error::NoAddress);
    refuse("victime@banque.test>", Error::NoAddress);
    refuse(
        "\"Banque <victime@banque.test>\" pirate@attaquant.test>",
        Error::NoAddress,
    );
    refuse("Banque) <victime@banque.test>", Error::NoAddress);
    refuse("Banque > <victime@banque.test>", Error::NoAddress);
}

/// **DEUX AROBASES HORS CHAÎNE** : le domaine serait celui de la dernière, et
/// ce qu'un client affiche commencerait par la première.
#[test]
fn deux_arobases_font_refuser() {
    refuse(
        "pirate@attaquant.test victime@banque.test",
        Error::NoAddress,
    );
    refuse(
        "<pirate@attaquant.test(>)victime@banque.test>",
        Error::NoAddress,
    );
    // Entre guillemets ou dans un commentaire, une arobase n'en est pas une.
    concordent_cite("\"a@b\"@banque.test", "\"a@b\"", "\"a@b\"", "banque.test");
    concordent("<victime(x@y)@banque.test>", "victime", "banque.test");
}

/// Une chaîne ou un commentaire jamais fermés, avant, dans ou après l'adresse.
#[test]
fn une_chaine_ou_un_commentaire_jamais_fermes_font_refuser() {
    refuse("\"Banque <victime@banque.test>", Error::NoAddress);
    refuse("(Banque <victime@banque.test>", Error::NoAddress);
    refuse("<\"victime@banque.test>", Error::NoAddress);
    refuse("<victime@banque.test> (pirate", Error::NoAddress);
}

/// **UN `>` OU UN `<` ENTRE GUILLEMETS OU DANS UN COMMENTAIRE N'EN EST PAS UN**
/// — pour aucun des trois lecteurs. Jusqu'à 0.2.77, un `>` dans un commentaire
/// fermait l'adresse pour l'affichage, pas pour DMARC.
#[test]
fn un_chevron_protege_ne_compte_pour_aucun_lecteur() {
    concordent("<victime@banque.test(>)>", "victime", "banque.test");
    concordent(
        "<victime@banque.test> (pirate@attaquant.test>)",
        "victime",
        "banque.test",
    );
    concordent(
        "\"pirate>\" <victime@banque.test>",
        "victime",
        "banque.test",
    );
    concordent(
        "\"<victime@banque.test>\" <pirate@attaquant.test>",
        "pirate",
        "attaquant.test",
    );
    concordent_cite("<\"a>b\"@banque.test>", "\"a>b\"", "\"a>b\"", "banque.test");
}

/// **LES MOTS ENCODÉS DU NOM** : ce qu'ils DÉCODENT ne change pas l'adresse ;
/// un vrai chevron écrit dans un mot encodé est un chevron.
#[test]
fn un_mot_encode_dans_le_nom_ne_deplace_pas_l_adresse() {
    // Le nom décodé dit `<victime@banque.test>` : l'adresse reste celle de
    // l'attaquant, pour les trois lecteurs.
    concordent(
        "=?utf-8?B?PHZpY3RpbWVAYmFucXVlLnRlc3Q+?= <pirate@attaquant.test>",
        "pirate",
        "attaquant.test",
    );
    // Un chevron NU dans un mot encodé ouvre l'adresse, et ce qui suit fait
    // alors refuser.
    refuse(
        "=?utf-8?Q?<victime@banque.test>?= <pirate@attaquant.test>",
        Error::NoAddress,
    );
}

/// Plusieurs adresses, un groupe, un groupe vide, une adresse sans arobase :
/// DMARC refuse. L'affichage montre alors ce que le champ porte — c'est un
/// champ À PLUSIEURS AUTEURS, et non une adresse tirée d'un piège.
#[test]
fn plusieurs_auteurs_un_groupe_ou_pas_d_arobase_font_refuser() {
    for (valeur, erreur) in [
        (
            "victime@banque.test, pirate@attaquant.test",
            Error::MultipleAddresses,
        ),
        ("amis: victime@banque.test;", Error::NoAddress),
        ("amis: victime@banque.test", Error::NoAddress),
        ("undisclosed-recipients:;", Error::NoAddress),
        ("victime@banque.test;", Error::NoAddress),
        ("Banque", Error::NoAddress),
        ("Banque <>", Error::NoAddress),
    ] {
        assert_eq!(domaine(valeur), Err(erreur), "« {valeur} »");
    }
    assert!(affichees("undisclosed-recipients:;").is_empty());
}

/// Les formes ordinaires se lisent toujours, et pareil pour les trois.
#[test]
fn les_formes_ordinaires_concordent() {
    concordent("victime@banque.test", "victime", "banque.test");
    concordent(" Banque <victime@banque.test> ", "victime", "banque.test");
    concordent(
        "\"Banque, service client\" <victime@banque.test>",
        "victime",
        "banque.test",
    );
    concordent(
        "(la vraie) Banque <victime@banque.test> (siège)",
        "victime",
        "banque.test",
    );
    concordent("Banque\r\n <victime@banque.test>", "victime", "banque.test");
}

/// **UN GUILLEMET OU UNE CONTRE-OBLIQUE DANS LE DOMAINE FONT REFUSER** (revue
/// de `799ad9c5`, M-a). Un client qui défait les guillemets montre
/// `banque.test` ; DMARC aurait cherché la politique de `ban"q"ue.test`, que
/// personne ne publie.
#[test]
fn un_guillemet_dans_le_domaine_fait_refuser() {
    for valeur in [
        "Banque <victime@ban\"q\"ue.test>",
        "victime@\"banque.test\"",
        "Banque <victime@banque.test\"\">",
        "Banque <victime@ban\\que.test>",
    ] {
        assert_eq!(domaine(valeur), Err(Error::NoAddress), "« {valeur} »");
    }
    // L'`ENVELOPE` ne défait plus les guillemets de l'hôte : elle montre ce
    // qui est écrit, et non le `banque.test` que DMARC n'a pas lu.
    let compose = enveloppe("Banque <victime@ban\"q\"ue.test>");
    assert!(
        compose.contains("\"victime\" \"ban\\\"q\\\"ue.test\""),
        "{compose}"
    );
    assert!(!compose.contains("\"banque.test\""), "{compose}");
}
