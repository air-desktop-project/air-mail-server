//! Ce qu'une ligne du journal des suites écrit.

use alloc::string::String;
use alloc::vec;

use super::{Evenement, Ligne, MESSAGE_ID_OCTETS_MAX, ecrire, taille};
use crate::decision::Exclusion;

fn ecrite(ligne: &Ligne<'_>) -> String {
    let mut place = vec![0_u8; taille(ligne)];
    String::from_utf8(ecrire(ligne, &mut place).expect("assez de place").to_vec()).expect("utf-8")
}

#[test]
fn une_reponse_donnee() {
    let vers = [String::from("bob@example.net")];
    let ligne = Ligne {
        quand: 1_798_675_200,
        evenement: Evenement::Repondu,
        correspondant: "bob@example.net",
        vers: &vers,
        exclusion: None,
        message_id: Some("m1@example.net"),
    };
    assert_eq!(
        ecrite(&ligne),
        r#"{"at":1798675200,"event":"vacation.replied","correspondent":"bob@example.net","to":["bob@example.net"],"reason":null,"messageId":"m1@example.net","messageIdTruncated":false}"#
    );
}

#[test]
fn un_renvoi_ecarte() {
    let vers = [String::from("a@example.net"), String::from("b@example.net")];
    let ligne = Ligne {
        quand: 5,
        evenement: Evenement::PasRenvoye,
        correspondant: "",
        vers: &vers,
        exclusion: Some(Exclusion::Sensible),
        message_id: None,
    };
    let texte = ecrite(&ligne);
    assert!(texte.starts_with(r#"{"at":5,"#));
    assert!(texte.contains(r#""event":"forwarding.skipped""#));
    assert!(texte.contains(r#""correspondent":"""#));
    assert!(texte.contains(r#""reason":"sensitive""#));
    assert!(texte.contains(r#""messageId":null"#));
}

#[test]
fn chaque_evenement_a_son_nom() {
    assert_eq!(Evenement::Repondu.nom(), "vacation.replied");
    assert_eq!(Evenement::PasRepondu.nom(), "vacation.skipped");
    assert_eq!(Evenement::Renvoye.nom(), "forwarding.forwarded");
    assert_eq!(Evenement::PasRenvoye.nom(), "forwarding.skipped");
}

#[test]
fn un_tampon_trop_petit_se_refuse_a_chaque_etape() {
    let vers = [String::from("a@example.net")];
    for (exclusion, message_id) in [
        (Some(Exclusion::Debit), None),
        (None, Some("m@example.net")),
    ] {
        let ligne = Ligne {
            quand: 5,
            evenement: Evenement::Renvoye,
            correspondant: "c@example.net",
            vers: &vers,
            exclusion,
            message_id,
        };
        let entier = ecrite(&ligne).len();
        for longueur in 0..entier {
            let mut place = vec![0_u8; longueur];
            assert!(ecrire(&ligne, &mut place).is_err(), "{longueur}");
        }
    }
}

/// QRL1-11 (a) : au-delà de 998 octets, la ligne coupe le `Message-ID` à une
/// limite de caractère et le dit ; à 998 exactement, il s'écrit entier.
#[test]
fn un_message_id_trop_long_est_coupe_et_la_ligne_le_dit() {
    let au_plus: String = core::iter::repeat_n('a', MESSAGE_ID_OCTETS_MAX).collect();
    // 997 octets puis un caractère de deux : la borne tombe en son milieu.
    let a_cheval: String = core::iter::repeat_n('b', MESSAGE_ID_OCTETS_MAX - 1)
        .chain(core::iter::once('é'))
        .collect();
    for (id, tronque, ecrit) in [
        (au_plus.as_str(), false, MESSAGE_ID_OCTETS_MAX),
        (a_cheval.as_str(), true, MESSAGE_ID_OCTETS_MAX - 1),
    ] {
        let ligne = Ligne {
            quand: 5,
            evenement: Evenement::Repondu,
            correspondant: "c@example.net",
            vers: &[],
            exclusion: None,
            message_id: Some(id),
        };
        let attendu = alloc::format!(
            r#","messageId":"{}","messageIdTruncated":{tronque}}}"#,
            id.get(..ecrit).expect("limite de caractère")
        );
        let texte = ecrite(&ligne);
        assert!(texte.ends_with(&attendu), "{texte}");
    }
}
