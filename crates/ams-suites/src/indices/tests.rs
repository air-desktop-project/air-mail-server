//! Ce que l'en-tête dit, champ par champ.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::{ENTETE_OCTETS_MAX, REFERENCES_MAX, SUJET_LU_OCTETS_MAX, lire};

fn message(entete: &str) -> Vec<u8> {
    let mut octets = Vec::from(entete.replace('\n', "\r\n").as_bytes());
    octets.extend_from_slice(b"\r\ncorps\r\n");
    octets
}

#[test]
fn un_message_ordinaire_ne_dit_rien_de_particulier() {
    let lu = lire(&message(
        "From: Bob <Bob@Example.org>\nTo: alice@example.org\nSubject: Bonjour\nMessage-ID: <a1@example.org>\n",
    ));
    assert!(!lu.illisible);
    assert!(!lu.auto_soumis && !lu.en_masse && !lu.liste && !lu.rapport && !lu.silence_demande);
    assert_eq!(lu.auteur.as_deref(), Some("bob@example.org"));
    assert_eq!(lu.destinataires, ["alice@example.org"]);
    assert_eq!(lu.sujet, "Bonjour");
    assert_eq!(lu.message_id.as_deref(), Some("a1@example.org"));
    assert_eq!(lu.sauts, 0);
}

#[test]
fn auto_submitted_no_ne_compte_pas() {
    assert!(!lire(&message("Auto-Submitted: no\n")).auto_soumis);
    assert!(!lire(&message("Auto-Submitted: No (manuel)\n")).auto_soumis);
    assert!(lire(&message("Auto-Submitted: auto-replied\n")).auto_soumis);
    assert!(
        lire(&message(
            "Auto-Submitted: auto-generated; owner-email=x@example.org\n"
        ))
        .auto_soumis
    );
}

#[test]
fn precedence_de_masse() {
    for masse in ["bulk", "List", "junk"] {
        assert!(lire(&message(&format!("Precedence: {masse}\n"))).en_masse);
    }
    assert!(!lire(&message("Precedence: first-class\n")).en_masse);
}

#[test]
fn les_en_tetes_de_liste() {
    for champ in [
        "List-Id: <l.example.org>",
        "List-Unsubscribe: <mailto:u@example.org>",
        "List-Post: NO",
        "List-Help: <mailto:h@example.org>",
    ] {
        assert!(lire(&message(&format!("{champ}\n"))).liste, "{champ}");
    }
}

#[test]
fn un_rapport_se_reconnait_a_son_type() {
    assert!(
        lire(&message(
            "Content-Type: multipart/report; report-type=delivery-status\n"
        ))
        .rapport
    );
    assert!(!lire(&message("Content-Type: text/plain\n")).rapport);
}

#[test]
fn le_silence_demande() {
    for valeur in ["OOF", "DR, AutoReply", "All", " oof , rn"] {
        assert!(
            lire(&message(&format!("X-Auto-Response-Suppress: {valeur}\n"))).silence_demande,
            "{valeur}"
        );
    }
    assert!(!lire(&message("X-Auto-Response-Suppress: DR, RN\n")).silence_demande);
}

#[test]
fn le_premier_message_id_et_les_dernieres_references() {
    let mut refs = String::new();
    for rang in 0..(REFERENCES_MAX + 3) {
        refs.push_str(&format!(" <r{rang}@example.org>"));
    }
    let lu = lire(&message(&format!(
        "Message-ID: <premier@example.org>\nMessage-ID: <second@example.org>\nReferences:{refs}\n"
    )));
    assert_eq!(lu.message_id.as_deref(), Some("premier@example.org"));
    assert_eq!(lu.references.len(), REFERENCES_MAX);
    assert_eq!(
        lu.references.first().map(String::as_str),
        Some("r3@example.org")
    );
    assert_eq!(
        lu.references.last().map(String::as_str),
        Some("r12@example.org")
    );
    // Un identifiant démesuré n'est pas retenu.
    let long = "x".repeat(300);
    assert_eq!(
        lire(&message(&format!("Message-ID: <{long}@example.org>\n"))).message_id,
        None
    );
}

#[test]
fn le_sujet_se_decode_et_se_borne() {
    let lu = lire(&message(
        "Subject: =?utf-8?q?Caf=C3=A9?= ouvert\nSubject: second\n",
    ));
    assert_eq!(lu.sujet, "Café ouvert");
    // Borné sur une frontière de caractère.
    let long = format!("a{}", "é".repeat(300));
    let lu = lire(&message(&format!("Subject: {long}\n")));
    assert!(lu.sujet.len() <= SUJET_LU_OCTETS_MAX);
    assert!(lu.sujet.len() >= SUJET_LU_OCTETS_MAX - 1);
}

#[test]
fn les_destinataires_de_toutes_les_listes() {
    let lu = lire(&message(
        "To: a@example.org, \"B\" <B@example.org>\nCc: c@example.org\nBcc: d@example.org\nResent-To: e@example.org\nResent-Cc: f@example.org\nResent-Bcc: g@example.org\nTo: groupe:;\nCc: sans-arobase\n",
    ));
    assert_eq!(
        lu.destinataires,
        [
            "a@example.org",
            "b@example.org",
            "c@example.org",
            "d@example.org",
            "e@example.org",
            "f@example.org",
            "g@example.org"
        ]
    );
}

#[test]
fn les_destinataires_sont_bornes() {
    let mut to = String::from("To: ");
    for rang in 0..150 {
        to.push_str(&format!("u{rang}@example.org,\n "));
    }
    to.push_str("fin@example.org\n");
    assert_eq!(lire(&message(&to)).destinataires.len(), 100);
}

#[test]
fn le_premier_from_seul() {
    let lu = lire(&message("From: un@example.org\nFrom: deux@example.org\n"));
    assert_eq!(lu.auteur.as_deref(), Some("un@example.org"));
}

#[test]
fn une_adresse_qui_n_est_pas_de_l_utf8_ne_se_rend_pas() {
    let mut octets = Vec::from(&b"From: <\xff@example.org>\r\nTo: x y@example.org\r\n\r\n"[..]);
    octets.extend_from_slice(b"corps");
    let lu = lire(&octets);
    assert_eq!(lu.auteur, None);
    assert!(lu.destinataires.is_empty());
}

#[test]
fn les_traces_de_renvoi_et_les_sauts() {
    let mut entete = String::new();
    for rang in 0..10 {
        entete.push_str(&format!("X-AMS-Forwarded: <c{rang}@example.org>\n"));
    }
    entete.push_str("x-ams-forwarded: illisible\n");
    entete.push_str("Received: from a\nReceived: from b\n");
    let lu = lire(&message(&entete));
    assert_eq!(lu.nombre_de_traces, 11);
    assert_eq!(lu.traces.len(), 8);
    assert_eq!(
        lu.traces.first().map(String::as_str),
        Some("c0@example.org")
    );
    assert_eq!(lu.sauts, 2);
}

#[test]
fn sans_ligne_vide_ou_mal_forme_il_est_illisible() {
    assert!(lire(b"From: a@example.org\r\n").illisible);
    assert!(lire(b"From a@example.org\r\n\r\ncorps").illisible);
    // Une ligne vide au-delà de ce qu'on lit ne compte pas.
    let mut long = Vec::from(&b"X-Long: "[..]);
    long.resize(ENTETE_OCTETS_MAX + 10, b'a');
    long.extend_from_slice(b"\r\n\r\n");
    assert!(lire(&long).illisible);
}

#[test]
fn le_corps_ne_compte_pas() {
    let lu = lire(b"Subject: s\r\n\r\nList-Id: <dans le corps>\r\n");
    assert!(!lu.liste);
}
