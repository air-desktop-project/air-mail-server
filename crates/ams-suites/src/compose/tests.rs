//! Ce que la réponse, l'avis et la trace écrivent.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    Avis, Reponse, composer_avis, composer_reponse, encoder_le_sujet, sujet_de_reponse,
    trace_de_renvoi,
};
use crate::indices::{Indices, lire};
use crate::regles::{Repondeur, Texte};

fn repondeur() -> Repondeur {
    Repondeur {
        actif: true,
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from("Absent"),
            corps: String::from("Je suis absent.\nRetour le 8."),
        },
        ..Repondeur::eteint()
    }
}

fn recu() -> Indices {
    Indices {
        message_id: Some(String::from("m1@example.net")),
        references: vec![String::from("r0@example.net"), String::from("mauvais<>@x")],
        sujet: String::from("Question"),
        ..Indices::default()
    }
}

/// Le texte d'un message composé : en-tête, puis corps décodé.
fn lire_compose(octets: &[u8]) -> (String, String) {
    let message = ams_mime::Message::parse(octets, &ams_mime::Limits::DEFAULT).expect("lisible");
    let entete = String::from_utf8_lossy(message.header_block()).into_owned();
    let mut place = vec![0_u8; message.body().len()];
    let n = ams_mime::decode_transfer(b"base64", message.body(), &mut place).expect("base64");
    let corps = String::from_utf8_lossy(place.get(..n).unwrap_or_default()).into_owned();
    (entete, corps)
}

fn reponse<'a>(r: &'a Repondeur, i: &'a Indices) -> Reponse<'a> {
    Reponse {
        de: "alice@example.org",
        a: "bob@example.net",
        repondeur: r,
        recu: i,
        date: 1_798_675_200,
        message_id: "rep1@example.org",
    }
}

#[test]
fn la_reponse_porte_ce_que_rfc_3834_demande() {
    let r = repondeur();
    let i = recu();
    let octets = composer_reponse(&reponse(&r, &i)).expect("composée");
    let (entete, corps) = lire_compose(&octets);
    for attendu in [
        "From: <alice@example.org>\r\n",
        "To: <bob@example.net>\r\n",
        "Subject: Absent\r\n",
        "Message-ID: <rep1@example.org>\r\n",
        "In-Reply-To: <m1@example.net>\r\n",
        "References: <r0@example.net>\r\n <m1@example.net>\r\n",
        "Auto-Submitted: auto-replied\r\n",
        "X-Auto-Response-Suppress: All\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "Content-Language: fr\r\n",
    ] {
        assert!(entete.contains(attendu), "{attendu} manque dans {entete}");
    }
    assert!(entete.contains("Date: "));
    assert_eq!(corps, "Je suis absent.\r\nRetour le 8.\r\n");
    // L'en-tête se relit, et ce n'est plus qu'une réponse automatique.
    assert!(lire(&octets).auto_soumis);
}

#[test]
fn deux_langues() {
    let mut r = repondeur();
    r.second = Some(Texte {
        langue: String::from("en"),
        sujet: String::from("Away"),
        corps: String::from("I am away.\r\nBack on the 8th."),
    });
    let i = recu();
    let (entete, corps) = lire_compose(&composer_reponse(&reponse(&r, &i)).expect("composée"));
    assert!(entete.contains("Subject: Absent / Away\r\n"));
    assert!(entete.contains("Content-Language: fr, en\r\n"));
    assert_eq!(
        corps,
        "Je suis absent.\r\nRetour le 8.\r\n\r\n--\r\n\r\nI am away.\r\nBack on the 8th.\r\n"
    );
}

#[test]
fn sans_langue_ni_identifiant_recu() {
    let mut r = repondeur();
    r.premier.langue.clear();
    let i = Indices::default();
    let (entete, _) = lire_compose(&composer_reponse(&reponse(&r, &i)).expect("composée"));
    assert!(!entete.contains("Content-Language"));
    assert!(!entete.contains("In-Reply-To"));
    assert!(!entete.contains("References"));
}

#[test]
fn les_references_sont_bornees() {
    let r = repondeur();
    let mut i = recu();
    i.references = (0..10).map(|n| format!("r{n}@example.net")).collect();
    let (entete, _) = lire_compose(&composer_reponse(&reponse(&r, &i)).expect("composée"));
    assert!(!entete.contains("<r0@example.net>"));
    assert!(entete.contains("<r1@example.net>"));
}

#[test]
fn une_adresse_ou_un_identifiant_douteux_ne_compose_rien() {
    let r = repondeur();
    let i = recu();
    for abimer in [
        |x: &mut Reponse<'_>| x.de = "pas une adresse",
        |x: &mut Reponse<'_>| x.a = "bob@example.net\r\nBcc: x@example.net",
        |x: &mut Reponse<'_>| x.message_id = "sans-arobase",
        |x: &mut Reponse<'_>| x.message_id = "a b@example.org",
        |x: &mut Reponse<'_>| x.message_id = "",
    ] {
        let mut x = reponse(&r, &i);
        abimer(&mut x);
        assert!(composer_reponse(&x).is_none());
    }
    let long = format!("{}@example.org", "x".repeat(300));
    let mut x = reponse(&r, &i);
    x.message_id = &long;
    assert!(composer_reponse(&x).is_none());
}

#[test]
fn le_sujet_de_reponse() {
    let mut r = repondeur();
    r.premier.sujet.clear();
    assert_eq!(sujet_de_reponse(&r, "Question\u{7}"), "Auto: Question");
    assert_eq!(sujet_de_reponse(&r, "  "), "Auto");
    r.second = Some(Texte {
        langue: String::new(),
        sujet: String::from("Away"),
        corps: String::from("x"),
    });
    assert_eq!(sujet_de_reponse(&r, "Q"), "Away");
}

#[test]
fn le_sujet_s_encode_hors_de_l_ascii() {
    assert_eq!(encoder_le_sujet("Absent"), "Absent");
    assert_eq!(encoder_le_sujet("Été"), "=?UTF-8?B?w4l0w6k=?=");
    // `=?` dans un sujet d'ASCII s'encode aussi : il serait lu comme un mot.
    assert!(encoder_le_sujet("a =?b").starts_with("=?UTF-8?B?"));
    assert_eq!(encoder_le_sujet("\u{7}"), "=?UTF-8?B??=");
    // Un sujet long se coupe en mots, sur des caractères entiers.
    let long = "é".repeat(40);
    let encode = encoder_le_sujet(&long);
    let mots: Vec<&str> = encode.split("\r\n ").collect();
    assert_eq!(mots.len(), 2);
    for mot in &mots {
        assert!(mot.len() <= 75, "{mot}");
    }
    let mut place = vec![0_u8; 200];
    let n = ams_mime::decode_encoded_words(encode.replace("\r\n", "").as_bytes(), &mut place)
        .expect("décodable");
    assert_eq!(
        core::str::from_utf8(place.get(..n).unwrap_or_default()),
        Ok(long.as_str())
    );
}

fn avis<'a>(destinations: &'a [String], actif: bool, par: &'a str) -> Avis<'a> {
    Avis {
        de: "postmaster@example.org",
        a: "alice@example.org",
        destinations,
        actif,
        par,
        source: "192.0.2.7",
        date: 1_798_675_200,
        message_id: "avis1@example.org",
    }
}

#[test]
fn l_avis_dit_quoi_par_qui_et_d_ou() {
    let destinations = vec![String::from("alice@example.net")];
    let (entete, corps) =
        lire_compose(&composer_avis(&avis(&destinations, true, "self")).expect("composé"));
    assert!(entete.contains("Auto-Submitted: auto-generated\r\n"));
    assert!(entete.contains("Subject: =?UTF-8?B?"));
    assert!(corps.contains("État : actif"));
    assert!(corps.contains("Destinations : alice@example.net"));
    assert!(corps.contains("Par : vous-même"));
    assert!(corps.contains("Depuis : 192.0.2.7"));
    assert!(corps.contains("By: yourself"));
    let (_, corps) =
        lire_compose(&composer_avis(&avis(&destinations, false, "admin")).expect("composé"));
    assert!(corps.contains("posé, inactif"));
    assert!(corps.contains("Par : l'administration"));
    let (_, corps) = lire_compose(&composer_avis(&avis(&[], false, "self")).expect("composé"));
    assert!(corps.contains("État : retiré"));
    assert!(corps.contains("Destinations : —"));
}

#[test]
fn un_avis_douteux_ne_compose_rien() {
    let mut x = avis(&[], true, "self");
    x.de = "postmaster";
    assert!(composer_avis(&x).is_none());
    let mut x = avis(&[], true, "self");
    x.a = "x";
    assert!(composer_avis(&x).is_none());
    let mut x = avis(&[], true, "self");
    x.message_id = "x";
    assert!(composer_avis(&x).is_none());
}

#[test]
fn la_trace_de_renvoi() {
    assert_eq!(
        trace_de_renvoi("alice@example.org").as_deref(),
        Some(&b"X-AMS-Forwarded: <alice@example.org>\r\n"[..])
    );
    assert_eq!(trace_de_renvoi("alice@example.org\r\nX: y"), None);
    // Elle se relit comme une trace de ce compte.
    let mut message = trace_de_renvoi("alice@example.org").unwrap_or_default();
    message.extend_from_slice(b"Subject: s\r\n\r\ncorps");
    assert_eq!(lire(&message).traces, ["alice@example.org"]);
}

#[test]
fn les_fins_de_ligne_se_normalisent() {
    let mut r = repondeur();
    r.premier.corps = String::from("a\rb\r\nc\nd");
    let i = recu();
    let (_, corps) = lire_compose(&composer_reponse(&reponse(&r, &i)).expect("composée"));
    assert_eq!(corps, "a\r\nb\r\nc\r\nd\r\n");
}
