// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que les représentations de l'API ont le droit de rendre.

use std::string::{String, ToString};

use ams_api::{Error, Reason};
use ams_proto_imap::Flags;

use super::{
    AttachmentRow, read_attachment_request, read_store_request, write_attachment, write_draft,
};

use super::{
    AccountRow, AppPasswordRow, BanRow, DelegationRow, DeviceRow, FlagPatch, MailboxRow,
    MessageRow, TRANSFER_UIDS_MAX, read_account_body, read_app_password_request,
    read_challenge_request, read_flag_patch, read_invitation_request, read_own_password_body,
    read_pairing_request, read_rights_request, read_search_criteria, read_session_request,
    read_transfer_request, write_account, write_accounts, write_app_password_created,
    write_app_passwords, write_bans, write_challenge, write_changes, write_delegations,
    write_devices, write_domains, write_enrolled, write_health, write_invitation, write_mailbox,
    write_mailboxes, write_message, write_messages, write_metrics, write_search, write_transfer,
};

/// Un appareil d'essai.
fn appareil() -> DeviceRow<'static> {
    DeviceRow {
        id: "a1b2c3",
        name: "iPhone de Marie",
        enrolled: 1_790_000_000,
        last_seen: 1_790_003_600,
        push: Some("apns"),
        attestation: Some("strongbox"),
    }
}

/// Un appareil qui n'a jamais ouvert de session.
fn appareil_neuf() -> DeviceRow<'static> {
    DeviceRow {
        id: "d4e5f6",
        name: "",
        enrolled: 1_790_000_000,
        last_seen: 0,
        push: None,
        attestation: None,
    }
}

/// Un mot de passe applicatif d'essai.
fn applicatif() -> AppPasswordRow<'static> {
    AppPasswordRow {
        id: "0123456789abcdef",
        name: "Thunderbird du bureau",
        created: 1_790_000_000,
        last_used: 0,
    }
}

/// Le secret qui va avec — un secret d'ESSAI, qui n'ouvre rien nulle part.
const MOT_APPLICATIF: &str = "amsp-0123456789abcdef-fedcba98765432100011223344556677";

/// Un tampon confortable.
const PLACE: usize = 4_096;

/// Une boîte d'essai.
fn boite() -> MailboxRow<'static> {
    MailboxRow {
        name: "INBOX",
        messages: 12,
        unseen: 3,
        uid_next: 42,
        uid_validity: 1_700_000_000,
        highest_modseq: 1_790_000_000_001,
    }
}

/// Un message d'essai.
fn message() -> MessageRow<'static> {
    MessageRow {
        uid: 41,
        size: 2_048,
        flags: Flags::SEEN.with(Flags::FLAGGED),
        received: 1_699_999_000,
        subject: Some("Bonjour"),
        from: Some("Anne <anne@exemple.fr>"),
    }
}

/// Un compte d'essai.
fn compte() -> AccountRow<'static> {
    AccountRow {
        login: "marc",
        addresses: &["marc@exemple.test", "postmaster@exemple.test"],
    }
}

/// Un compte qui ne reçoit rien.
fn sans_adresse() -> AccountRow<'static> {
    AccountRow {
        login: "depot",
        addresses: &[],
    }
}

/// Un bannissement d'essai.
fn bannissement() -> BanRow<'static> {
    BanRow {
        source: "192.0.2.1",
        prefix: 32,
        seconds: 3_540,
    }
}

/// Le texte d'une écriture.
fn texte(ecrit: &[u8]) -> String {
    core::str::from_utf8(ecrit).expect("de l'UTF-8").to_string()
}

/// La liste des boîtes se rend.
#[test]
fn la_liste_des_boites_se_rend() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_mailboxes(&[boite()], &mut place).expect("écrivable");
    assert_eq!(
        texte(ecrit),
        concat!(
            r#"{"mailboxes":[{"name":"INBOX","messages":12,"unseen":3,"#,
            r#""uidNext":42,"uidValidity":1700000000,"highestModseq":1790000000001}]}"#
        )
    );
}

/// Une liste vide reste une liste.
#[test]
fn une_liste_vide_reste_une_liste() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_mailboxes(&[], &mut place).expect("écrivable");
    assert_eq!(texte(ecrit), r#"{"mailboxes":[]}"#);
}

/// Une boîte seule se rend.
#[test]
fn une_boite_seule_se_rend() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_mailbox(&boite(), &mut place).expect("écrivable");
    assert_eq!(
        texte(ecrit),
        r#"{"name":"INBOX","messages":12,"unseen":3,"uidNext":42,"uidValidity":1700000000,"highestModseq":1790000000001}"#
    );
}

/// **L'`uidvalidity` ACCOMPAGNE TOUT CE QUI PORTE UN UID** (§2.3.1.1 de
/// RFC 9051) : sans lui, un client agirait sur des identifiants qui ne désignent
/// plus rien.
#[test]
fn l_uid_validity_accompagne_tout_uid() {
    let mut place = [0_u8; PLACE];
    for ecrit in [
        texte(write_mailboxes(&[boite()], &mut place).expect("écrivable")),
        texte(write_mailbox(&boite(), &mut [0_u8; PLACE]).expect("écrivable")),
        texte(write_messages(&[message()], 7, None, &mut [0_u8; PLACE]).expect("écrivable")),
        texte(write_message(&message(), None, None, 7, &mut [0_u8; PLACE]).expect("écrivable")),
    ] {
        assert!(ecrit.contains("uidValidity"), "{ecrit}");
    }
}

/// Une page de messages se rend, avec son curseur.
#[test]
fn une_page_de_messages_se_rend() {
    let mut place = [0_u8; PLACE];
    let ecrit =
        write_messages(&[message()], 1_700_000_000, Some(40), &mut place).expect("écrivable");
    assert_eq!(
        texte(ecrit),
        concat!(
            r#"{"uidValidity":1700000000,"messages":[{"uid":41,"size":2048,"#,
            r#""received":1699999000,"subject":"Bonjour","#,
            r#""from":"Anne <anne@exemple.fr>","#,
            r#""flags":["\\Seen","\\Flagged"]}],"next":40}"#
        )
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    );
}

/// **`null` PLUTÔT QUE L'ABSENCE DU CHAMP** : un client qui cherche `next` doit
/// trouver une réponse.
#[test]
fn la_fin_d_une_pagination_se_dit() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_messages(&[], 7, None, &mut place).expect("écrivable");
    assert_eq!(
        texte(ecrit),
        r#"{"uidValidity":7,"messages":[],"next":null}"#
    );
}

/// **LE VIDE ET L'ABSENCE NE SONT PAS LA MÊME CHOSE.**
#[test]
fn le_vide_et_l_absence_se_distinguent() {
    let mut sans = message();
    sans.subject = None;
    sans.from = None;
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_message(&sans, None, None, 7, &mut place).expect("écrivable"));
    assert!(ecrit.contains(r#""subject":null"#), "{ecrit}");
    assert!(ecrit.contains(r#""from":null"#), "{ecrit}");

    let mut vide = message();
    vide.subject = Some("");
    vide.from = Some("");
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_message(&vide, None, None, 7, &mut place).expect("écrivable"));
    assert!(ecrit.contains(r#""subject":"""#), "{ecrit}");
    assert!(ecrit.contains(r#""from":"""#), "{ecrit}");
}

/// **CE SONT LES NOMS D'IMAP**, et non des noms inventés : deux vocabulaires
/// pour la même chose finiraient par diverger.
#[test]
fn les_drapeaux_portent_leurs_noms_d_imap() {
    let tous = [
        (Flags::SEEN, "\\\\Seen"),
        (Flags::ANSWERED, "\\\\Answered"),
        (Flags::FLAGGED, "\\\\Flagged"),
        (Flags::DELETED, "\\\\Deleted"),
        (Flags::DRAFT, "\\\\Draft"),
        (Flags::MDN_SENT, "$MDNSent"),
        (Flags::FORWARDED, "$Forwarded"),
        (Flags::JUNK, "$Junk"),
        (Flags::NON_JUNK, "$NonJunk"),
        (Flags::PHISHING, "$Phishing"),
    ];
    for (drapeau, nom) in tous {
        let mut seul = message();
        seul.flags = drapeau;
        let mut place = [0_u8; PLACE];
        let ecrit = texte(write_message(&seul, None, None, 7, &mut place).expect("écrivable"));
        assert!(
            ecrit.contains(&std::format!("\"flags\":[\"{nom}\"]")),
            "{drapeau:?} : {ecrit}"
        );
    }
}

/// Un message sans drapeau rend un tableau vide, et non l'absence du champ.
#[test]
fn un_message_sans_drapeau_rend_un_tableau_vide() {
    let mut nu = message();
    nu.flags = Flags::NONE;
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_message(&nu, None, None, 7, &mut place).expect("écrivable"));
    assert!(ecrit.contains(r#""flags":[]"#), "{ecrit}");
}

/// **UN SUJET VIENT D'UN INCONNU**, et c'est l'écrivain JSON qui l'échappe.
#[test]
fn un_sujet_hostile_ne_casse_rien() {
    let mut hostile = message();
    hostile.subject = Some(r#"a","admin":true,"x":"b"#);
    hostile.from = Some("<script>alert(1)</script>");
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_message(&hostile, None, None, 7, &mut place).expect("écrivable"));
    assert!(!ecrit.contains(r#""admin":true"#), "{ecrit}");
    assert!(!ecrit.contains('<'), "{ecrit}");
    // Et le document reste lisible : un seul objet, bien clos.
    assert!(ecrit.starts_with('{') && ecrit.ends_with('}'), "{ecrit}");
}

/// **LA SANTÉ NE DIT QUE « OUI »** : pas de version, pas de nom de machine.
#[test]
fn la_sante_ne_dit_que_oui() {
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_health(&mut place).expect("écrivable"));
    assert_eq!(ecrit, r#"{"status":"ok"}"#);
    for indice in ["version", "air-mail", "rust", "build"] {
        assert!(!ecrit.contains(indice), "{ecrit} nomme « {indice} »");
    }
}

/// Des compteurs se rendent.
#[test]
fn les_compteurs_se_rendent() {
    let mut place = [0_u8; PLACE];
    let ecrit =
        write_metrics(&[("connexions", 12), ("messages", 340)], &mut place).expect("écrivable");
    assert_eq!(texte(ecrit), r#"{"connexions":12,"messages":340}"#);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_metrics(&[], &mut place).expect("écrivable")),
        "{}"
    );
}

/// Une modification de drapeaux se lit.
#[test]
fn une_modification_de_drapeaux_se_lit() {
    assert_eq!(
        read_flag_patch(br#"{"add":["\\Seen"],"remove":["\\Flagged"]}"#),
        Ok(FlagPatch {
            add: Flags::SEEN,
            remove: Flags::FLAGGED,
        })
    );
    // Un seul des deux champs suffit.
    assert_eq!(
        read_flag_patch(br#"{"add":["\\Seen","$Junk"]}"#),
        Ok(FlagPatch {
            add: Flags::SEEN.with(Flags::JUNK),
            remove: Flags::NONE,
        })
    );
    assert_eq!(
        read_flag_patch(br#"{"remove":["\\Deleted"]}"#),
        Ok(FlagPatch {
            add: Flags::NONE,
            remove: Flags::DELETED,
        })
    );
}

/// **UN CHAMP QU'ON NE CONNAÎT PAS SE REFUSE**, et ne s'ignore pas : sur une
/// modification, l'ignorer ferait croire au client qu'on a fait ce qu'il
/// demandait.
#[test]
fn un_champ_inconnu_se_refuse() {
    for corps in [
        &br#"{"set":["\\Seen"]}"#[..],
        br#"{"add":["\\Seen"],"autre":1}"#,
        br#"{"flags":["\\Seen"]}"#,
    ] {
        assert!(read_flag_patch(corps).is_err(), "{corps:?}");
    }
}

/// **POSER ET ÔTER LE MÊME DRAPEAU N'A PAS DE SENS**, et choisir lequel l'emporte
/// serait inventer une règle que le client ne connaît pas.
#[test]
fn poser_et_oter_le_meme_drapeau_se_refuse() {
    assert!(read_flag_patch(br#"{"add":["\\Seen"],"remove":["\\Seen"]}"#).is_err());
    assert!(
        read_flag_patch(br#"{"add":["\\Seen","$Junk"],"remove":["$Junk"]}"#).is_err(),
        "un seul en commun suffit"
    );
    // **LE RECOUVREMENT PARTIEL AUSSI** (0.2.90) : les ôtés ne sont pas tous
    // parmi les posés, et un seul en commun suffit quand même à refuser.
    for corps in [
        &br#"{"add":["\\Seen"],"remove":["\\Seen","$Junk"]}"#[..],
        br#"{"add":["\\Seen","\\Flagged"],"remove":["\\Seen","$Junk"]}"#,
        br#"{"remove":["$Junk","\\Draft"],"add":["\\Draft"]}"#,
    ] {
        assert_eq!(
            read_flag_patch(corps).map_err(|e| e.reason()),
            Err(Reason::BadJsonBody),
            "{}",
            std::string::String::from_utf8_lossy(corps)
        );
    }
    // Sans rien en commun, les deux côtés passent ensemble.
    assert!(read_flag_patch(br#"{"add":["\\Seen","$Junk"],"remove":["\\Flagged"]}"#).is_ok());
}

/// Une modification vide ne demande rien, et se refuse.
#[test]
fn une_modification_vide_se_refuse() {
    for corps in [&b"{}"[..], br#"{"add":[]}"#, br#"{"add":[],"remove":[]}"#] {
        assert!(read_flag_patch(corps).is_err(), "{corps:?}");
    }
}

/// Un drapeau qu'on ne sait pas écrire ne se lit pas.
#[test]
fn un_drapeau_inconnu_se_refuse() {
    for corps in [
        &br#"{"add":["\\Inconnu"]}"#[..],
        br#"{"add":["$Autre"]}"#,
        br#"{"add":["Seen"]}"#,
        br#"{"add":[""]}"#,
    ] {
        assert_eq!(
            read_flag_patch(corps).map_err(|e| e.reason()),
            Err(Reason::BadJsonBody),
            "{corps:?}"
        );
    }
}

/// Un corps qui n'est pas ce qu'on attend se refuse.
#[test]
fn un_corps_qui_n_est_pas_une_modification_se_refuse() {
    for corps in [
        &b""[..],
        b"[]",
        b"null",
        b"pas du json",
        br#"{"add":1}"#,
        br#"{"add":[1]}"#,
        br#"{"add":[true]}"#,
        // Une valeur avant toute clé.
        br#"["\\Seen"]"#,
    ] {
        assert!(read_flag_patch(corps).is_err(), "{corps:?}");
    }
}

/// **NOTRE TAMPON, NOTRE FAUTE**, et à chaque étape de chaque écriture.
///
/// Toutes les tailles jusqu'à la bonne, pour chaque représentation : c'est ce
/// qui met en jeu chacune des écritures, plutôt que la première qui échoue.
#[test]
fn chaque_tampon_insuffisant_se_dit() {
    type Ecrivain = fn(&mut [u8]) -> Result<&[u8], ams_api::Error>;
    let ecrivains: [(&str, Ecrivain); 39] = [
        ("draft", |place| write_draft("0a1b", 99, &[piece()], place)),
        ("draft-vide", |place| write_draft("0a1b", 99, &[], place)),
        ("attachment", |place| write_attachment(&piece(), place)),
        ("transfer", |place| {
            write_transfer(7, &[(1, 57), (2, 58)], &[4], None, place)
        }),
        ("transfer-vide", |place| {
            write_transfer(7, &[], &[], None, place)
        }),
        ("deplacement", |place| {
            write_transfer(7, &[(1, 57), (2, 58)], &[4], Some(&[2]), place)
        }),
        ("mailboxes", |place| write_mailboxes(&[boite()], place)),
        ("mailbox", |place| write_mailbox(&boite(), place)),
        ("messages", |place| {
            write_messages(&[message()], 7, Some(3), place)
        }),
        // La fin d'une pagination écrit `null` là où l'autre écrit un nombre :
        // c'est une écriture de plus, donc une place de plus à manquer.
        ("messages-fin", |place| {
            write_messages(&[message()], 7, None, place)
        }),
        ("message", |place| {
            write_message(&message(), None, None, 7, place)
        }),
        ("push", |place| {
            write_push(Some(("webpush", 1_790_000_000)), Some("BCN0"), place)
        }),
        ("push-absent", |place| write_push(None, None, place)),
        ("message-enveloppe", |place| {
            write_message(&message(), Some(ENTETE_COMPLET), None, 7, place)
        }),
        ("message-structure", |place| {
            let balayeur = balayer(TIROIRS);
            write_message(&message(), None, Some(&balayeur), 7, place)
        }),
        // Une enveloppe où tout manque écrit `null` à chaque place : d'autres
        // écritures, donc d'autres places à manquer.
        ("message-enveloppe-vide", |place| {
            write_message(&message(), Some(b"Subject: x\r\n\r\n"), None, 7, place)
        }),
        ("health", write_health),
        ("metrics", |place| {
            write_metrics(&[("connexions", 12)], place)
        }),
        ("accounts", |place| write_accounts(&[compte()], place)),
        // Un compte SANS adresse écrit un tableau vide : c'est une suite
        // d'écritures différente, donc d'autres places à manquer.
        ("accounts-vide", |place| {
            write_accounts(&[sans_adresse()], place)
        }),
        ("account", |place| write_account(&compte(), place)),
        // Une boîte qui porte le point du journal écrit un champ de plus :
        // une place de plus à manquer.
        ("mailbox-modseq", |place| {
            write_mailbox(
                &MailboxRow {
                    highest_modseq: u64::MAX,
                    ..boite()
                },
                place,
            )
        }),
        ("domains", |place| {
            write_domains(&["exemple.test", "autre.test"], place)
        }),
        ("bans", |place| write_bans(&[bannissement()], place)),
        ("devices", |place| write_devices(&[appareil()], place)),
        // Un compte SANS appareil écrit un tableau vide : une autre suite
        // d'écritures, donc d'autres places à manquer.
        ("devices-vide", |place| write_devices(&[], place)),
        ("app-passwords", |place| {
            write_app_passwords(&[applicatif()], place)
        }),
        ("app-passwords-vide", |place| {
            write_app_passwords(&[], place)
        }),
        ("changes", |place| {
            write_changes(
                &[message()],
                &[7, 9],
                1_756_900_000,
                1_790_000_000_042,
                true,
                place,
            )
        }),
        ("changes-vide", |place| {
            write_changes(&[], &[], 1_756_900_000, 1_790_000_000_000, false, place)
        }),
        ("delegations", |place| {
            write_delegations(
                "delegates",
                "login",
                &[DelegationRow {
                    login: "thierry",
                    rights: &["read", "send"],
                }],
                place,
            )
        }),
        ("delegations-vide", |place| {
            write_delegations("delegations", "account", &[], place)
        }),
        ("app-password-created", |place| {
            write_app_password_created(&applicatif(), MOT_APPLICATIF, place)
        }),
        ("challenge", |place| {
            write_challenge("AwAAaN1", "ams-session", "mail.exemple.fr", 60, place)
        }),
        ("invitation", |place| {
            write_invitation("AbCd", "marie", 1_790_086_400, place)
        }),
        ("enrolled", |place| {
            write_enrolled("a1b2", "marie", &["marie@exemple.test"], place)
        }),
        // Un compte SANS adresse écrit un tableau vide : une autre suite
        // d'écritures, donc d'autres places à manquer.
        ("enrolled-sans-adresse", |place| {
            write_enrolled("a1b2", "marie", &[], place)
        }),
        ("search", |place| write_search(&[3, 41], 7, true, place)),
        // `complete: false` écrit un mot de plus : c'est une place de plus à
        // manquer.
        ("search-tronquee", |place| {
            write_search(&[3], 7, false, place)
        }),
    ];
    for (nom, ecrire) in ecrivains {
        let mut place = [0_u8; PLACE];
        let entier = ecrire(&mut place).expect("écrivable").len();
        assert!(entier > 0, "{nom} n'écrit rien");
        for taille in 0..entier {
            let mut petit = std::vec![0_u8; taille];
            let faute = ecrire(&mut petit).expect_err("trop court");
            assert_eq!(faute.reason(), Reason::BufferTooSmall, "{nom} à {taille}");
        }
    }
}

/// **UN NOM DE DRAPEAU PLUS LONG QUE CE QU'ON RETIENT SE REFUSE** : le décoder
/// demanderait une place qu'on ne prend pas pour un nom qu'on ne connaît pas.
#[test]
fn un_nom_de_drapeau_demesure_se_refuse() {
    // La séquence est écrite telle quelle : c'est du JSON, pas du Rust.
    let long = r"\u0041".repeat(40);
    let corps = std::format!("{{\"add\":[\"{long}\"]}}");
    assert_eq!(
        read_flag_patch(corps.as_bytes()).map_err(|e| e.reason()),
        Err(Reason::BadJsonBody)
    );
}

/// **UNE REPRÉSENTATION DE COMPTE NE PORTE AUCUN SECRET.**
///
/// §3.2 de RFC 9110 : elle dit l'état d'une ressource. Le mot de passe est une
/// ressource à part, qui ne se lit pas — et la séparation n'est pas une question
/// de présentation : c'est ce qui rend impossible de fuir une empreinte en lisant
/// un compte.
#[test]
fn un_compte_se_rend_sans_son_empreinte() {
    let mut place = [0_u8; PLACE];
    let compte = AccountRow {
        login: "marc",
        addresses: &["marc@exemple.test", "postmaster@exemple.test"],
    };
    let dit = texte(write_account(&compte, &mut place).expect("écrivable"));
    assert_eq!(
        dit,
        r#"{"login":"marc","addresses":["marc@exemple.test","postmaster@exemple.test"]}"#
    );
    assert!(!dit.contains("argon2") && !dit.contains("hash"), "{dit}");
}

/// **VIDE EST LICITE**, et ce n'est pas la même chose qu'absent.
///
/// Un compte qui peut se connecter sans rien recevoir est un compte de
/// soumission, et c'est une situation réelle.
#[test]
fn un_compte_sans_adresse_se_rend_quand_meme() {
    let mut place = [0_u8; PLACE];
    let compte = AccountRow {
        login: "depot",
        addresses: &[],
    };
    assert_eq!(
        texte(write_account(&compte, &mut place).expect("écrivable")),
        r#"{"login":"depot","addresses":[]}"#
    );
}

/// La liste des comptes se rend, vide comme pleine.
#[test]
fn la_liste_des_comptes_se_rend() {
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_accounts(&[], &mut place).expect("écrivable")),
        r#"{"accounts":[]}"#
    );
    let comptes = [
        AccountRow {
            login: "marc",
            addresses: &["marc@exemple.test"],
        },
        AccountRow {
            login: "jeanne",
            addresses: &[],
        },
    ];
    assert_eq!(
        texte(write_accounts(&comptes, &mut place).expect("écrivable")),
        r#"{"accounts":[{"login":"marc","addresses":["marc@exemple.test"]},{"login":"jeanne","addresses":[]}]}"#
    );
}

/// Les domaines hébergés se rendent.
#[test]
fn les_domaines_se_rendent() {
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_domains(&[], &mut place).expect("écrivable")),
        r#"{"domains":[]}"#
    );
    assert_eq!(
        texte(write_domains(&["exemple.test", "autre.test"], &mut place).expect("écrivable")),
        r#"{"domains":["exemple.test","autre.test"]}"#
    );
}

/// **UN BANNISSEMENT SE DIT EN TEMPS RESTANT, ET NON EN DATE.**
///
/// L'horloge du garde compte depuis l'ouverture du serveur et n'a de sens que
/// pour lui ; un exploitant veut savoir combien de temps il reste.
#[test]
fn les_bannissements_se_rendent_en_temps_restant() {
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_bans(&[], &mut place).expect("écrivable")),
        r#"{"bans":[]}"#
    );
    let bans = [
        BanRow {
            source: "192.0.2.1",
            prefix: 32,
            seconds: 3_540,
        },
        BanRow {
            source: "2001:db8::",
            prefix: 64,
            seconds: 12,
        },
    ];
    assert_eq!(
        texte(write_bans(&bans, &mut place).expect("écrivable")),
        r#"{"bans":[{"source":"192.0.2.1","prefixBits":32,"secondsRemaining":3540},{"source":"2001:db8::","prefixBits":64,"secondsRemaining":12}]}"#
    );
}

/// Ce qu'un essai lit d'un corps de compte.
type CorpsLu = (
    Option<String>,
    Option<String>,
    Option<std::vec::Vec<String>>,
);

/// Lit un corps de compte, sous une forme qu'un essai lit.
fn corps_de_compte(json: &str) -> Result<CorpsLu, Reason> {
    let mut secret = [0_u8; 128];
    let mut adresses = [""; 8];
    let lu = read_account_body(json.as_bytes(), &mut secret, &mut adresses)
        .map_err(|faute| faute.reason())?;
    Ok((
        lu.login.map(ToString::to_string),
        lu.password.map(ToString::to_string),
        lu.addresses.map(|combien| {
            adresses
                .get(..combien)
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect()
        }),
    ))
}

/// **LES TROIS CHAMPS SE LISENT**, et un secret échappé se déséchappe.
///
/// Un mot de passe a le droit de porter un guillemet ou une barre oblique
/// inverse — c'est même souhaitable —, et JSON les écrit alors échappés.
#[test]
fn un_corps_de_compte_se_lit() {
    let lu = corps_de_compte(
        r#"{"login":"marc","password":"a\"b\\c","addresses":["marc@exemple.test","m@exemple.test"]}"#,
    )
    .expect("lisible");
    assert_eq!(lu.0.as_deref(), Some("marc"));
    assert_eq!(lu.1.as_deref(), Some("a\"b\\c"));
    assert_eq!(
        lu.2,
        Some(std::vec![
            "marc@exemple.test".to_string(),
            "m@exemple.test".to_string()
        ])
    );
}

/// **L'ABSENCE D'UN CHAMP ET UNE LISTE VIDE NE SONT PAS LA MÊME CHOSE.**
///
/// L'un ne touche pas aux adresses, l'autre les efface toutes. Les confondre
/// ferait perdre à un compte ses adresses parce qu'on changeait son mot de passe.
#[test]
fn l_absence_d_un_champ_n_est_pas_une_liste_vide() {
    let lu = corps_de_compte(r#"{"password":"x"}"#).expect("lisible");
    assert_eq!(lu.2, None, "on ne touche pas aux adresses");

    let lu = corps_de_compte(r#"{"addresses":[]}"#).expect("lisible");
    assert_eq!(lu.2, Some(std::vec![]), "on les efface toutes");
    assert_eq!(lu.1, None, "et on ne touche pas au secret");
}

/// **UN CHAMP QU'ON NE CONNAÎT PAS, OU RÉPÉTÉ, SE REFUSE.**
///
/// Sur une modification, ignorer un champ ferait croire au client qu'on a fait ce
/// qu'il demandait. Répété est aussi grave : rien ne dit lequel des deux il
/// voulait — et c'est `Reader` qui l'écarte, une couche plus bas.
#[test]
fn un_champ_inconnu_ou_repete_se_refuse() {
    for json in [
        r#"{"login":"marc","admin":true}"#,
        r#"{"login":"marc","login":"jeanne"}"#,
        r#"{"password":"a","password":"b"}"#,
        r#"{"addresses":[],"addresses":[]}"#,
    ] {
        assert_eq!(corps_de_compte(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// **UNE ADRESSE OU UN NOM QUI A BESOIN D'ÊTRE ÉCHAPPÉ N'EN EST PAS UN.**
///
/// Les refuser ici est plus honnête que de les déséchapper pour les refuser deux
/// lignes plus loin. `r` est un `r` ordinaire, écrit de la façon qu'un JSON
/// permet et qu'un nom de compte n'a aucune raison d'employer.
#[test]
fn un_nom_ou_une_adresse_echappee_se_refuse() {
    for json in [
        r#"{"login":"ma\u0072c"}"#,
        r#"{"addresses":["m\u0040e.test"]}"#,
    ] {
        assert_eq!(corps_de_compte(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// **PLUS D'ADRESSES QUE LA TRANCHE N'EN TIENT SE REFUSE**, et ne se tronque pas.
///
/// Tronquer ferait perdre au compte des adresses que le client croyait avoir
/// posées, et rien dans la réponse ne le dirait.
#[test]
fn trop_d_adresses_se_refuse_plutot_que_de_tronquer() {
    let liste: std::vec::Vec<String> = (0..9)
        .map(|rang| std::format!("\"a{rang}@exemple.test\""))
        .collect();
    let json = std::format!(r#"{{"addresses":[{}]}}"#, liste.join(","));
    assert_eq!(corps_de_compte(&json), Err(Reason::BadJsonBody));
}

/// **UNE VALEUR DU MAUVAIS TYPE SE REFUSE**, et un corps qui n'est pas du JSON
/// aussi.
#[test]
fn une_valeur_du_mauvais_type_se_refuse() {
    for json in [
        r#"{"login":3}"#,
        r#"{"password":true}"#,
        r#"{"addresses":"marc@exemple.test"}"#,
        r#"{"login":null}"#,
        // Une chaîne AVANT toute clef : elle ne répond à aucune question.
        r#""marc""#,
        "pas du json",
    ] {
        assert_eq!(corps_de_compte(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// **UN CORPS VIDE NE DIT RIEN, ET CE N'EST PAS UNE FAUTE ICI.**
///
/// C'est l'appelant qui exige : lui seul sait quel champ sa ressource demande.
#[test]
fn un_corps_sans_champ_ne_dit_rien() {
    let lu = corps_de_compte("{}").expect("lisible");
    assert_eq!((lu.0, lu.1, lu.2), (None, None, None));
}

/// **UN SECRET PLUS LONG QUE LE TAMPON SE REFUSE**, et ne se tronque pas.
///
/// Tronquer un mot de passe le rendrait vérifiable par un préfixe : le compte
/// s'ouvrirait avec moins que ce que son propriétaire a choisi, sans que rien ne
/// le dise.
#[test]
fn un_secret_trop_long_se_refuse() {
    let mut secret = [0_u8; 8];
    let mut adresses = [""; 4];
    let json = br#"{"password":"beaucoup trop long pour huit octets"}"#;
    let faute = read_account_body(json, &mut secret, &mut adresses).expect_err("trop long");
    assert_eq!(faute.reason(), Reason::BadJsonBody);
}

/// **LES CRITÈRES SE LISENT, DRAPEAUX ET TEXTES.**
#[test]
fn des_criteres_de_recherche_se_lisent() {
    let lu =
        read_search_criteria(br#"{"seen":false,"flagged":true,"subject":"facture","from":"marc"}"#)
            .expect("lisible");
    assert_eq!(lu.seen, Some(false));
    assert_eq!(lu.flagged, Some(true));
    assert_eq!(lu.subject, Some("facture"));
    assert_eq!(lu.from, Some("marc"));
    assert_eq!(lu.to, None, "ce qu'on n'a pas demandé reste indifférent");
    assert!(!lu.is_empty());
}

/// **UNE RECHERCHE SANS CRITÈRE SE RECONNAÎT**, et c'est l'appelant qui décide
/// quoi en faire.
#[test]
fn une_recherche_sans_critere_se_reconnait() {
    let lu = read_search_criteria(b"{}").expect("lisible");
    assert!(lu.is_empty());
}

/// **UN CHAMP INCONNU, RÉPÉTÉ, OU DU MAUVAIS TYPE SE REFUSE.**
///
/// Ignorer un critère rendrait au client d'autres messages que ceux qu'il a
/// demandés, et rien dans la réponse ne le dirait.
#[test]
fn un_critere_inconnu_ou_repete_se_refuse() {
    for json in [
        &br#"{"urgent":true}"#[..],
        br#"{"seen":true,"seen":false}"#,
        br#"{"subject":"a","subject":"b"}"#,
        br#"{"seen":"oui"}"#,
        br#"{"subject":true}"#,
        br#"{"subject":["a"]}"#,
        b"pas du json",
    ] {
        assert!(
            read_search_criteria(json).is_err(),
            "{}",
            std::string::String::from_utf8_lossy(json)
        );
    }
}

/// **UN TEXTE ÉCHAPPÉ SE REFUSE** : il porte un guillemet, une barre oblique
/// inverse ou une commande, et ce serveur ne les cherche pas.
#[test]
fn un_critere_echappe_se_refuse() {
    assert!(read_search_criteria(br#"{"subject":"fa\u0063ture"}"#).is_err());
    assert!(read_search_criteria(br#"{"from":"dit \\"oui\\""}"#).is_err());
}

/// **DES UID, ET NON DES RANGS** (§2.3.1.1 de RFC 9051).
///
/// Un rang change dès qu'un message disparaît ; rendre des rangs ferait désigner
/// au client, une seconde plus tard, d'autres messages que ceux qu'il a trouvés.
///
/// **ET L'ON DIT SI LA LISTE EST COMPLÈTE** : un client qui croirait avoir tous
/// les résultats agirait sur une moitié.
#[test]
fn un_resultat_de_recherche_se_rend() {
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_search(&[], 7, true, &mut place).expect("écrivable")),
        r#"{"uids":[],"uidValidity":7,"complete":true}"#
    );
    assert_eq!(
        texte(write_search(&[3, 41], 7, false, &mut place).expect("écrivable")),
        r#"{"uids":[3,41],"uidValidity":7,"complete":false}"#
    );
}

/// **LES DIX CRITÈRES SE LISENT, ET CHACUN SE REFUSE S'IL EST RÉPÉTÉ.**
///
/// Les éprouver un par un n'est pas du zèle : chaque clef a son bras, et un bras
/// qui rangerait la valeur dans le mauvais champ ferait chercher autre chose que
/// ce qu'on a demandé — sans jamais échouer.
///
/// La répétition, elle, est écartée par `Reader` une couche plus bas ; on
/// l'éprouve ici parce que c'est ici qu'on en dépend.
#[test]
fn les_dix_criteres_se_lisent_et_ne_se_repetent_pas() {
    let lu = read_search_criteria(
        br#"{"seen":true,"answered":false,"flagged":true,"deleted":false,"draft":true,
             "from":"a","to":"b","subject":"c","body":"d","text":"e"}"#,
    )
    .expect("lisible");
    assert_eq!(
        (lu.seen, lu.answered, lu.flagged, lu.deleted, lu.draft),
        (Some(true), Some(false), Some(true), Some(false), Some(true))
    );
    assert_eq!(
        (lu.from, lu.to, lu.subject, lu.body, lu.text),
        (Some("a"), Some("b"), Some("c"), Some("d"), Some("e"))
    );

    for (nom, valeur) in [
        ("seen", "true"),
        ("answered", "true"),
        ("flagged", "true"),
        ("deleted", "true"),
        ("draft", "true"),
        ("from", "\"a\""),
        ("to", "\"a\""),
        ("subject", "\"a\""),
        ("body", "\"a\""),
        ("text", "\"a\""),
    ] {
        let json = std::format!(r#"{{"{nom}":{valeur},"{nom}":{valeur}}}"#);
        assert!(
            read_search_criteria(json.as_bytes()).is_err(),
            "« {nom} » répété devait être refusé"
        );
    }
}

/// **UN DRAPEAU N'EST PAS UN TEXTE, ET RÉCIPROQUEMENT.**
///
/// Les deux se refusent, et pour la même raison : ranger la valeur ailleurs
/// ferait chercher autre chose que ce qu'on a demandé.
#[test]
fn un_drapeau_et_un_texte_ne_se_confondent_pas() {
    for json in [
        &br#"{"subject":true}"#[..],
        br#"{"from":false}"#,
        br#"{"seen":"oui"}"#,
        br#"{"draft":"non"}"#,
    ] {
        assert!(
            read_search_criteria(json).is_err(),
            "{}",
            std::string::String::from_utf8_lossy(json)
        );
    }
}

// ── Le corps d'un changement de son propre secret ───────────────────────────

/// Lit un corps de changement de secret, sous une forme qu'un essai lit.
fn mon_secret(json: &str) -> Result<(String, String), Reason> {
    let mut actuel = [0_u8; 128];
    let mut neuf = [0_u8; 128];
    let lu = read_own_password_body(json.as_bytes(), &mut actuel, &mut neuf)
        .map_err(|faute| faute.reason())?;
    Ok((lu.current.to_string(), lu.new.to_string()))
}

/// **LES DEUX SE LISENT, ET S'ILS SONT ÉCHAPPÉS ILS SE DÉSÉCHAPPENT.**
///
/// Un mot de passe a le droit de porter un guillemet ou une barre oblique
/// inverse — c'est même souhaitable. Les rendre échappés ferait comparer le
/// secret à sa graphie JSON, et l'utilisateur qui a choisi `a"b` ne pourrait
/// plus jamais entrer.
#[test]
fn les_deux_secrets_se_lisent_et_se_desechappent() {
    assert_eq!(
        mon_secret(r#"{"current_password":"ancien","password":"neuf"}"#),
        Ok((String::from("ancien"), String::from("neuf")))
    );
    assert_eq!(
        mon_secret(r#"{"current_password":"a\"b","password":"c\\d"}"#),
        Ok((String::from("a\"b"), String::from("c\\d")))
    );
    // L'ordre des deux champs n'est pas imposé : §7 de RFC 8259 n'en donne
    // aucun, et l'imposer refuserait un client parfaitement correct.
    assert_eq!(
        mon_secret(r#"{"password":"neuf","current_password":"ancien"}"#),
        Ok((String::from("ancien"), String::from("neuf")))
    );
}

/// **L'ABSENCE DE L'UN OU DE L'AUTRE EST UN REFUS.**
///
/// Il n'y a pas de « changer le secret sans dire lequel », et surtout pas de
/// « changer le secret sans prouver qu'on tient l'ancien » : ce second cas
/// ferait d'un jeton volé un vol de compte.
#[test]
fn il_faut_les_deux_secrets() {
    for json in [
        r#"{"password":"neuf"}"#,
        r#"{"current_password":"ancien"}"#,
        r#"{}"#,
    ] {
        assert_eq!(mon_secret(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// **CE QU'ON N'EMPLOIE PAS, ON LE REFUSE.**
///
/// `login` surtout : l'accepter en silence ferait croire au client qu'il peut
/// désigner un autre compte, alors que le porteur vient du jeton et de nulle
/// part ailleurs. Un refus est plus honnête qu'un champ ignoré.
#[test]
fn un_champ_de_trop_fait_refuser() {
    for json in [
        r#"{"current_password":"a","password":"b","login":"marc"}"#,
        r#"{"current_password":"a","password":"b","addresses":[]}"#,
        r#"{"current_password":"a","password":"b","inconnu":1}"#,
        // Une valeur du mauvais type, aussi : un nombre n'est pas un secret.
        r#"{"current_password":1,"password":"b"}"#,
        r#"{"current_password":"a","password":["b"]}"#,
    ] {
        assert_eq!(mon_secret(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// Un secret plus long que le tampon fait REFUSER, et non tronquer.
///
/// Tronquer poserait un secret que l'utilisateur ne connaît pas — plus court
/// que celui qu'il a tapé, et donc plus faible.
#[test]
fn un_secret_trop_long_fait_refuser() {
    let long = "x".repeat(200);
    let json = std::format!(r#"{{"current_password":"a","password":"{long}"}}"#);
    assert_eq!(mon_secret(&json), Err(Reason::BadJsonBody));
    let json = std::format!(r#"{{"current_password":"{long}","password":"b"}}"#);
    assert_eq!(mon_secret(&json), Err(Reason::BadJsonBody));
}

/// Un corps qui n'est pas un objet JSON fait refuser.
#[test]
fn un_corps_qui_n_est_pas_un_objet_fait_refuser() {
    for json in [r#"["a","b"]"#, r#""ancien""#, "12", "", "{"] {
        assert_eq!(mon_secret(json), Err(Reason::BadJsonBody), "{json}");
    }
}

/// **UN `201` DIT CE QU'IL A CRÉÉ.**
///
/// Sans l'UID, un client qui vient de ranger un message devrait relire la boîte
/// entière pour le retrouver — et le deviner, si deux autres sont arrivés
/// entre-temps.
#[test]
fn un_message_range_rend_son_uid() {
    let mut place = [0_u8; 64];
    let ecrit = super::write_uid_cree(1792, 1_756_900_000, &mut place).expect("composable");
    assert_eq!(
        std::str::from_utf8(ecrit),
        Ok(r#"{"uid":1792,"uidValidity":1756900000}"#)
    );
}

/// Et un tampon trop court est une erreur, pas un document tronqué.
#[test]
fn un_uid_qui_ne_tient_pas_est_refuse() {
    for taille in 0..37 {
        let mut place = std::vec![0_u8; taille];
        assert!(
            super::write_uid_cree(1792, 1_756_900_000, &mut place).is_err(),
            "{taille}"
        );
    }
}

/// **LA LISTE DES APPAREILS DIT CE QU'IL FAUT POUR EN RÉVOQUER UN**, et rien de
/// plus : pas de clef publique, pas d'identifiant matériel.
#[test]
fn la_liste_des_appareils_rend_ce_qu_il_faut() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_devices(&[appareil(), appareil_neuf()], &mut place).expect("écrivable");
    let rendu = std::str::from_utf8(ecrit).expect("utf8");

    assert!(rendu.contains("\"id\":\"a1b2c3\""), "{rendu}");
    assert!(rendu.contains("\"name\":\"iPhone de Marie\""), "{rendu}");
    assert!(rendu.contains("\"enrolledAt\":1790000000"), "{rendu}");
    assert!(rendu.contains("\"lastSeenAt\":1790003600"), "{rendu}");
    // Le canal de l'abonnement, et `null` pour qui n'en a pas.
    assert!(rendu.contains("\"push\":\"apns\""), "{rendu}");
    assert!(rendu.contains("\"push\":null"), "{rendu}");
    // Où vit la clef, et `null` pour qui n'a pas été attesté.
    assert!(rendu.contains("\"attestation\":\"strongbox\""), "{rendu}");
    assert!(rendu.contains("\"attestation\":null"), "{rendu}");

    // **ZÉRO S'ÉCRIT, IL NE S'OMET PAS** : un client qui doit distinguer
    // « absent » de « zéro » finit par traiter les deux différemment.
    assert!(rendu.contains("\"lastSeenAt\":0"), "{rendu}");
    assert!(
        rendu.contains("\"name\":\"\""),
        "un nom vide s'écrit : {rendu}"
    );

    // ET CE QUI N'Y EST PAS N'Y EST PAS.
    assert!(!rendu.contains("publicKey"), "{rendu}");
    assert!(!rendu.contains("login"), "{rendu}");
}

/// **UN COMPTE SANS APPAREIL REND UN TABLEAU VIDE**, et non une absence : c'est
/// l'état de tout compte avant son premier enrôlement.
#[test]
fn un_compte_sans_appareil_rend_un_tableau_vide() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_devices(&[], &mut place).expect("écrivable");
    assert_eq!(
        std::str::from_utf8(ecrit).expect("utf8"),
        "{\"devices\":[]}"
    );
}

/// **UNE INVITATION SE REND AVEC SON COMPTE ET SON HEURE.**
///
/// L'exploitant relaie souvent les deux à son utilisateur ; les rendre ensemble
/// lui évite de les rapprocher lui-même, et de se tromper le jour où il en
/// frappe trois d'affilée.
#[test]
fn une_invitation_se_rend_avec_son_compte() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_invitation("AbCdEf", "marie", 1_790_086_400, &mut place).expect("écrivable");
    assert_eq!(
        std::str::from_utf8(ecrit).expect("utf8"),
        "{\"invitation\":\"AbCdEf\",\"login\":\"marie\",\"expiresAt\":1790086400}"
    );
}

/// **UN ENRÔLEMENT REND DE QUOI SE CONFIGURER**, et rien de plus.
///
/// C'est la seule réponse que reçoit un client qui n'a encore aucun jeton : sans
/// les adresses, il lui faudrait un second appel qu'il ne peut pas faire.
#[test]
fn un_enrolement_rend_de_quoi_se_configurer() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_enrolled(
        "a1b2c3",
        "marie",
        &["marie@exemple.test", "m.dupont@exemple.test"],
        &mut place,
    )
    .expect("écrivable");
    let rendu = std::str::from_utf8(ecrit).expect("utf8");
    assert_eq!(
        rendu,
        "{\"id\":\"a1b2c3\",\"login\":\"marie\",\"addresses\":\
         [\"marie@exemple.test\",\"m.dupont@exemple.test\"]}"
    );
    // **LA CLEF N'Y EST PAS** : le client vient de l'envoyer, la lui rendre
    // n'apprendrait rien et grossirait la réponse.
    assert!(!rendu.contains("publicKey"), "{rendu}");
}

/// **UNE DEMANDE D'INVITATION SE LIT, AVEC OU SANS DURÉE.**
#[test]
fn une_demande_d_invitation_se_lit() {
    let lue = read_invitation_request(br#"{"login":"marie"}"#).expect("lisible");
    assert_eq!(lue.login, "marie");
    assert_eq!(lue.minutes, None, "l'absence laisse choisir l'appelant");

    let lue = read_invitation_request(br#"{"login":"marie","minutes":60}"#).expect("lisible");
    assert_eq!(lue.login, "marie");
    assert_eq!(lue.minutes, Some(60));
}

/// **CE QU'UNE DEMANDE D'INVITATION NE PEUT PAS ÊTRE.**
///
/// Un champ inconnu se refuse plutôt que de s'ignorer : un client qui écrirait
/// `minute` au lieu de `minutes` obtiendrait sinon la durée par défaut sans
/// jamais apprendre qu'on ne l'a pas écouté.
#[test]
fn une_demande_d_invitation_irrecevable_se_refuse() {
    for corps in [
        &b"{}"[..],
        br#"{"minutes":60}"#,
        br#"{"login":"marie","inconnu":1}"#,
        br#"{"login":"marie","minutes":-1}"#,
        br#"{"login":"marie","minutes":"soixante"}"#,
        br#"{"login":123}"#,
        // **UNE VALEUR D'UN AUTRE TYPE QUE TEXTE OU NOMBRE** : un tableau, un
        // booléen, un nul. Le lecteur les nomme séparément, et les laisser
        // passer ferait lire une demande dont un champ n'a pas été compris.
        br#"{"login":["marie"]}"#,
        br#"{"login":true}"#,
        br#"{"login":null}"#,
        br#"{"minutes":[60]}"#,
        // Un nom ÉCHAPPÉ se refuse : `check_login` n'accepte de toute façon
        // rien qu'un échappement puisse porter, et le déséchapper demanderait
        // un tampon que cette lecture n'a pas.
        br#"{"login":"ma\u0072ie"}"#,
        b"pas du json",
    ] {
        assert_eq!(
            read_invitation_request(corps).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            std::string::String::from_utf8_lossy(corps)
        );
    }
}

/// **UN DÉFI SE REND AVEC CE QU'IL FAUT POUR LE SIGNER.**
///
/// Le client doit connaître le rôle et l'identité du serveur : les lui faire
/// deviner ferait deviner différemment à cinq applications natives.
#[test]
fn un_defi_se_rend_avec_ce_qu_il_faut_pour_le_signer() {
    let mut place = [0_u8; PLACE];
    let ecrit = write_challenge("AwAAaN1", "ams-session", "mail.exemple.fr", 60, &mut place)
        .expect("écrivable");
    assert_eq!(
        std::str::from_utf8(ecrit).expect("utf8"),
        "{\"challenge\":\"AwAAaN1\",\"role\":\"ams-session\",\
         \"serverIdentity\":\"mail.exemple.fr\",\"expiresInSeconds\":60}"
    );
}

/// **UNE DEMANDE DE DÉFI SE LIT.**
#[test]
fn une_demande_de_defi_se_lit() {
    let lue = read_challenge_request(br#"{"login":"marie","deviceId":"a1b2"}"#).expect("lisible");
    assert_eq!(lue.login, "marie");
    assert_eq!(lue.device, "a1b2");
}

/// **CE QU'UNE DEMANDE DE DÉFI NE PEUT PAS ÊTRE.**
#[test]
fn une_demande_de_defi_irrecevable_se_refuse() {
    for corps in [
        &b"{}"[..],
        br#"{"login":"marie"}"#,
        br#"{"deviceId":"a1"}"#,
        br#"{"login":"marie","inconnu":"x"}"#,
        // Une valeur d'un autre type que du texte.
        br#"{"login":["marie"],"deviceId":"a1"}"#,
        br#"{"login":42,"deviceId":"a1"}"#,
        br#"{"login":true,"deviceId":"a1"}"#,
        // Une chaîne ÉCHAPPÉE : la déséchapper demanderait un tampon que cette
        // lecture n'a pas.
        br#"{"login":"ma\u0072ie","deviceId":"a1"}"#,
        // Un texte hors de toute clef.
        br#""juste une chaine""#,
        b"pas du json",
    ] {
        assert_eq!(
            read_challenge_request(corps).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            std::string::String::from_utf8_lossy(corps)
        );
    }
}

/// **UNE RÉPONSE À UN DÉFI SE LIT.**
#[test]
fn une_reponse_a_un_defi_se_lit() {
    let lue = read_session_request(br#"{"challenge":"AwAA","signature":"MEUC"}"#).expect("lisible");
    assert_eq!(lue.challenge, "AwAA");
    assert_eq!(lue.signature, "MEUC");
}

/// **CE QU'UNE RÉPONSE À UN DÉFI NE PEUT PAS ÊTRE.**
#[test]
fn une_reponse_a_un_defi_irrecevable_se_refuse() {
    for corps in [
        &b"{}"[..],
        br#"{"challenge":"AwAA"}"#,
        br#"{"signature":"MEUC"}"#,
        br#"{"challenge":"AwAA","inconnu":1}"#,
        br#"{"challenge":["AwAA"],"signature":"MEUC"}"#,
        br#"{"challenge":42,"signature":"MEUC"}"#,
        br#"{"challenge":"Aw\u0041A","signature":"MEUC"}"#,
        br#""juste une chaine""#,
        b"pas du json",
    ] {
        assert_eq!(
            read_session_request(corps).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            std::string::String::from_utf8_lossy(corps)
        );
    }
}

/// **UN USAGE CHOISIT LE RÔLE, ET UN USAGE INCONNU SE REFUSE.**
///
/// Un client qui écrirait `pair` au lieu de `pairing` obtiendrait sinon un défi
/// de SESSION, signerait le mauvais condensat, et chercherait sa faute dans la
/// cryptographie.
#[test]
fn l_usage_d_un_defi_choisit_le_role() {
    let lue = read_challenge_request(br#"{"login":"marie","deviceId":"a1"}"#).expect("lisible");
    assert!(!lue.appairage, "l'absence vaut session");

    let lue = read_challenge_request(br#"{"login":"marie","deviceId":"a1","purpose":"session"}"#)
        .expect("lisible");
    assert!(!lue.appairage);

    let lue = read_challenge_request(br#"{"login":"marie","deviceId":"a1","purpose":"pairing"}"#)
        .expect("lisible");
    assert!(lue.appairage);

    for mot in ["pair", "PAIRING", "", "appairage", "1"] {
        let corps = std::format!(r#"{{"login":"marie","deviceId":"a1","purpose":"{mot}"}}"#);
        assert_eq!(
            read_challenge_request(corps.as_bytes())
                .err()
                .map(Error::reason),
            Some(Reason::BadJsonBody),
            "« {mot} » a été accepté"
        );
    }
}

/// **UNE DEMANDE D'APPAIRAGE SE LIT**, et son nom est facultatif.
#[test]
fn une_demande_d_appairage_se_lit() {
    let lue = read_pairing_request(
        br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB4Y","name":"la tablette"}"#,
    )
    .expect("lisible");
    assert_eq!(lue.challenge, "AwAA");
    assert_eq!(lue.signature, "MEUC");
    assert_eq!(lue.public_key, "BB4Y");
    assert_eq!(lue.name, "la tablette");

    let lue =
        read_pairing_request(br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB4Y"}"#)
            .expect("lisible");
    assert_eq!(
        lue.name, "",
        "un appareil qu'on n'a pas nommé reste un appareil"
    );
    assert_eq!(lue.attestation, None);

    // L'attestation de la clef nouvelle, quand l'appareil en présente une.
    let lue = read_pairing_request(
        br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB4Y","attestation":"MIIB"}"#,
    )
    .expect("lisible");
    assert_eq!(lue.attestation, Some("MIIB"));
}

/// **CE QU'UNE DEMANDE D'APPAIRAGE NE PEUT PAS ÊTRE.**
///
/// Les trois premiers champs sont exigés : sans défi il n'y a rien à vérifier,
/// sans signature rien à prouver, sans clef rien à enrôler.
#[test]
fn une_demande_d_appairage_irrecevable_se_refuse() {
    for corps in [
        &b"{}"[..],
        br#"{"signature":"MEUC","publicKey":"BB4Y"}"#,
        br#"{"challenge":"AwAA","publicKey":"BB4Y"}"#,
        br#"{"challenge":"AwAA","signature":"MEUC"}"#,
        br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB4Y","inconnu":1}"#,
        br#"{"challenge":["AwAA"],"signature":"MEUC","publicKey":"BB4Y"}"#,
        br#"{"challenge":42,"signature":"MEUC","publicKey":"BB4Y"}"#,
        br#""juste une chaine""#,
        b"pas du json",
        // **AUCUN CHAMP D'APPAIRAGE NE S'ACCEPTE ÉCHAPPÉ.** Le défi, la
        // signature et la clef ont l'alphabet de §5 de RFC 4648, qui ne
        // contient rien qu'un encodeur JSON échapperait ; et le nom est rangé
        // tel quel par l'appelant, qui verrait donc les échappements.
        br#"{"challenge":"Aw\u0041A","signature":"MEUC","publicKey":"BB4Y"}"#,
        br#"{"challenge":"AwAA","signature":"ME\u0055C","publicKey":"BB4Y"}"#,
        br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB\u0034Y"}"#,
        br#"{"challenge":"AwAA","signature":"MEUC","publicKey":"BB4Y","name":"T\u00e9l"}"#,
    ] {
        assert_eq!(
            read_pairing_request(corps).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            std::string::String::from_utf8_lossy(corps)
        );
    }
}

/// **LA LISTE NE PORTE AUCUN SECRET**, et la création le porte UNE fois.
#[test]
fn les_mots_de_passe_applicatifs_s_ecrivent() {
    let mut place = [0_u8; PLACE];
    let liste = String::from_utf8(
        write_app_passwords(&[applicatif()], &mut place)
            .expect("écrivable")
            .to_vec(),
    )
    .expect("utf-8");
    assert_eq!(
        liste,
        r#"{"appPasswords":[{"id":"0123456789abcdef","name":"Thunderbird du bureau","createdAt":1790000000,"lastUsedAt":0}]}"#
    );
    assert!(!liste.contains("amsp-"), "{liste}");

    let mut place = [0_u8; PLACE];
    let cree = String::from_utf8(
        write_app_password_created(&applicatif(), MOT_APPLICATIF, &mut place)
            .expect("écrivable")
            .to_vec(),
    )
    .expect("utf-8");
    assert!(
        cree.contains(&std::format!(r#""password":"{MOT_APPLICATIF}""#)),
        "{cree}"
    );
    assert!(cree.contains(r#""id":"0123456789abcdef""#), "{cree}");
}

/// **LE NOM SE LIT, ÉCHAPPÉ OU NON** — et rien d'autre ne passe.
#[test]
fn le_corps_de_creation_ne_porte_qu_un_nom() {
    let mut place = [0_u8; 128];
    assert_eq!(
        read_app_password_request(br#"{"name":"Thunderbird"}"#, &mut place),
        Ok("Thunderbird")
    );
    let mut place = [0_u8; 128];
    assert_eq!(
        read_app_password_request(br#"{"name":"Thunderbird \u2014 bureau"}"#, &mut place),
        Ok("Thunderbird \u{2014} bureau")
    );
    for corps in [
        &br#"{}"#[..],
        br#"{"name":""}"#,
        br#"{"nom":"x"}"#,
        br#"{"name":3}"#,
        br#"{"name":"a","name":"b"}"#,
        br#"{"name":"a","autre":"b"}"#,
        br#"{"#,
    ] {
        let mut place = [0_u8; 128];
        assert_eq!(
            read_app_password_request(corps, &mut place)
                .err()
                .map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
    // Un nom qui ne tient pas dans la place se refuse.
    let mut petite = [0_u8; 4];
    assert_eq!(
        read_app_password_request(br#"{"name":"Thunderbird"}"#, &mut petite)
            .err()
            .map(Error::reason),
        Some(Reason::BadJsonBody)
    );
}

/// **LE DELTA DIT TOUT CE QU'UN CLIENT DOIT FAIRE** : les messages à poser ou
/// à mettre à jour, les UID à retirer, le curseur, et s'il faut revenir.
#[test]
fn le_delta_s_ecrit() {
    let mut place = [0_u8; PLACE];
    let ecrit = String::from_utf8(
        write_changes(
            &[],
            &[7, 9],
            1_756_900_000,
            1_790_000_000_042,
            true,
            &mut place,
        )
        .expect("écrivable")
        .to_vec(),
    )
    .expect("utf-8");
    assert_eq!(
        ecrit,
        r#"{"uidValidity":1756900000,"modseq":1790000000042,"more":true,"changed":[],"vanished":[7,9]}"#
    );
}

/// **`highestModseq` S'ÉCRIT DANS CHAQUE BOÎTE**, seule ou dans la liste
/// (0.2.88) : c'est le point de départ des deltas, et un client ne doit pas
/// avoir à demander les boîtes une à une pour le connaître.
#[test]
fn le_point_du_journal_s_ecrit_dans_chaque_boite() {
    let une = MailboxRow {
        highest_modseq: 1_790_000_000_007,
        ..boite()
    };
    let autre = MailboxRow {
        name: "Archives",
        highest_modseq: 1_790_000_000_009,
        ..boite()
    };
    let mut place = [0_u8; PLACE];
    let seule = String::from_utf8(write_mailbox(&une, &mut place).expect("écrivable").to_vec())
        .expect("utf-8");
    assert!(
        seule.contains(r#""highestModseq":1790000000007"#),
        "{seule}"
    );
    let mut place = [0_u8; PLACE];
    let liste = String::from_utf8(
        write_mailboxes(&[une, autre], &mut place)
            .expect("écrivable")
            .to_vec(),
    )
    .expect("utf-8");
    assert_eq!(liste.matches("\"highestModseq\":").count(), 2, "{liste}");
    assert!(
        liste.contains(r#""highestModseq":1790000000009"#),
        "{liste}"
    );
}

/// **UNE DÉLÉGATION SE LIT ET S'ÉCRIT PAR LE NOM DE SES DROITS.**
#[test]
fn les_delegations_s_ecrivent() {
    let mut place = [0_u8; PLACE];
    let ecrit = String::from_utf8(
        write_delegations(
            "delegates",
            "login",
            &[DelegationRow {
                login: "thierry",
                rights: &["read", "write", "send"],
            }],
            &mut place,
        )
        .expect("écrivable")
        .to_vec(),
    )
    .expect("utf-8");
    assert_eq!(
        ecrit,
        r#"{"delegates":[{"login":"thierry","rights":["read","write","send"]}]}"#
    );
}

#[test]
fn le_corps_d_une_delegation_ne_porte_que_des_droits() {
    let (noms, combien) = read_rights_request(br#"{"rights":["read","send"]}"#).expect("lisible");
    assert_eq!(noms.get(..combien), Some(&["read", "send"][..]));
    for corps in [
        &br#"{}"#[..],
        br#"{"rights":[]}"#,
        br#"{"rights":["read","read"]}"#,
        br#"{"rights":["read","write","send","admin"]}"#,
        br#"{"rights":"read"}"#,
        br#"{"droits":["read"]}"#,
        br#"{"rights":["read"],"rights":["write"]}"#,
        br#"{"rights":[["read"]]}"#,
        br#"{"rights":[1]}"#,
        br#"{"rights":["r\u0065ad"]}"#,
        br#"{"#,
    ] {
        assert_eq!(
            read_rights_request(corps).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
}

// ── Copier et déplacer ──────────────────────────────────────────────────────

/// **LA DESTINATION SE DÉSÉCHAPPE** : `json.dumps` de Python écrit
/// `Envoy\u00e9s`, et c'est « Envoyés » qu'il désigne.
#[test]
fn une_demande_de_transfert_se_lit_et_se_desechappe() {
    let mut nom = [0_u8; 64];
    let lue = read_transfer_request(br#"{"to":"Envoy\u00e9s","uids":[3,1,2]}"#, &mut nom)
        .expect("lisible");
    assert_eq!(lue.to, "Envoyés");
    assert_eq!(lue.uids(), &[3, 1, 2]);
    let mut nom = [0_u8; 64];
    let lue = read_transfer_request(br#"{"uids":[9],"to":"Archives"}"#, &mut nom).expect("lisible");
    assert_eq!((lue.to, lue.uids()), ("Archives", &[9_u32][..]));
}

/// Ce qu'une demande de transfert n'a pas le droit d'être.
#[test]
fn une_demande_de_transfert_mal_dite_se_refuse() {
    let trop: String = std::format!(
        r#"{{"to":"A","uids":[{}]}}"#,
        (1..=TRANSFER_UIDS_MAX + 1)
            .map(|uid| uid.to_string())
            .collect::<std::vec::Vec<_>>()
            .join(",")
    );
    for corps in [
        &br#"{"to":"A","uids":[]}"#[..],
        br#"{"to":"","uids":[1]}"#,
        br#"{"uids":[1]}"#,
        br#"{"to":"A"}"#,
        br#"{"to":"A","uids":[0]}"#,
        br#"{"to":"A","uids":[-1]}"#,
        br#"{"to":"A","uids":[4294967296]}"#,
        br#"{"to":"A","uids":[1,1]}"#,
        br#"{"to":"A","to":"B","uids":[1]}"#,
        br#"{"to":"A","uids":[1],"uids":[2]}"#,
        br#"{"to":"A","uids":[1],"autre":1}"#,
        br#"{"to":["A"],"uids":[1]}"#,
        br#"{"to":"A","uids":[[1]]}"#,
        br#"{"to":"A","uids":["1"]}"#,
        br#"{"to":"A","uids":1}"#,
        br#"{"to":true,"uids":[1]}"#,
        br#"{"to":"A","uids":[1]"#,
        trop.as_bytes(),
    ] {
        let mut nom = [0_u8; 64];
        assert_eq!(
            read_transfer_request(corps, &mut nom)
                .err()
                .map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
    // Une destination trop longue pour la place qu'on lui donne.
    let mut nom = [0_u8; 2];
    assert_eq!(
        read_transfer_request(br#"{"to":"Archives","uids":[1]}"#, &mut nom)
            .err()
            .map(Error::reason),
        Some(Reason::BadJsonBody)
    );
}

#[test]
fn l_issue_d_un_transfert_s_ecrit() {
    let mut place = [0_u8; 256];
    let ecrit = write_transfer(7, &[(1, 57), (2, 58)], &[4], None, &mut place).expect("écrit");
    assert_eq!(
        core::str::from_utf8(ecrit).expect("utf-8"),
        r#"{"uidValidity":7,"uids":[{"from":1,"to":57},{"from":2,"to":58}],"missing":[4]}"#
    );
}

/// **UN DÉPLACEMENT DIT LES ORIGINAUX QU'IL N'A PAS RETIRÉS** (0.2.90) : la
/// liste est toujours là — vide quand tout est parti —, et une copie ne la
/// porte jamais.
#[test]
fn un_deplacement_dit_ce_qu_il_n_a_pas_retire() {
    let mut place = [0_u8; 256];
    let ecrit =
        write_transfer(7, &[(1, 57), (2, 58)], &[4], Some(&[2]), &mut place).expect("écrit");
    assert_eq!(
        core::str::from_utf8(ecrit).expect("utf-8"),
        r#"{"uidValidity":7,"uids":[{"from":1,"to":57},{"from":2,"to":58}],"missing":[4],"notRemoved":[2]}"#
    );
    let ecrit = write_transfer(7, &[(1, 57)], &[], Some(&[]), &mut place).expect("écrit");
    assert_eq!(
        core::str::from_utf8(ecrit).expect("utf-8"),
        r#"{"uidValidity":7,"uids":[{"from":1,"to":57}],"missing":[],"notRemoved":[]}"#
    );
}

// ── Brouillons ──────────────────────────────────────────────────────────────

fn piece() -> AttachmentRow<'static> {
    AttachmentRow {
        piece: 1,
        name: "facture.pdf",
        media: "application/pdf",
        size: 300,
        received: &[(0, 99), (200, 299)],
    }
}

#[test]
fn l_etat_d_un_brouillon_s_ecrit() {
    let mut place = [0_u8; 512];
    let ecrit = write_draft("0a1b", 99, &[piece()], &mut place).expect("écrit");
    assert_eq!(
        core::str::from_utf8(ecrit).expect("utf-8"),
        r#"{"id":"0a1b","expiresAt":99,"attachments":[{"attachment":1,"name":"facture.pdf","type":"application/pdf","size":300,"received":[[0,99],[200,299]],"complete":false}]}"#
    );
    let complete = AttachmentRow {
        received: &[(0, 299)],
        ..piece()
    };
    let ecrit = write_attachment(&complete, &mut place).expect("écrit");
    assert!(
        core::str::from_utf8(ecrit)
            .expect("utf-8")
            .ends_with(r#""complete":true}"#)
    );
}

/// **LE NOM SE DÉSÉCHAPPE, LE TYPE EST UN JETON** : il finira dans un en-tête
/// MIME, où un guillemet ou un point-virgule ouvrirait un paramètre.
#[test]
fn une_piece_jointe_se_declare() {
    let mut nom = [0_u8; 64];
    let lue = read_attachment_request(
        br#"{"name":"re\u00e7u.pdf","type":"application/pdf","size":12}"#,
        &mut nom,
    )
    .expect("lisible");
    assert_eq!(
        (lue.name, lue.media, lue.size),
        ("reçu.pdf", "application/pdf", 12)
    );
    for corps in [
        &br#"{"name":"a","type":"application/pdf"}"#[..],
        br#"{"name":"a","size":1}"#,
        br#"{"type":"text/plain","size":1}"#,
        br#"{"name":"","type":"text/plain","size":1}"#,
        br#"{"name":"a\nb","type":"text/plain","size":1}"#,
        br#"{"name":"a","type":"text/plain","size":0}"#,
        br#"{"name":"a","type":"text/plain","size":-1}"#,
        br#"{"name":"a","type":"textplain","size":1}"#,
        br#"{"name":"a","type":"text/","size":1}"#,
        br#"{"name":"a","type":"/plain","size":1}"#,
        br#"{"name":"a","type":"text/plain; x=1","size":1}"#,
        br#"{"name":"a","type":"text/pl\u0022ain","size":1}"#,
        br#"{"name":"a","name":"b","type":"text/plain","size":1}"#,
        br#"{"name":"a","type":"text/plain","type":"text/html","size":1}"#,
        br#"{"name":"a","type":"text/plain","size":1,"size":2}"#,
        br#"{"name":"a","type":"text/plain","size":1,"autre":1}"#,
        br#"{"name":1,"type":"text/plain","size":1}"#,
        br#"{"name":"a","type":"text/plain","size":"1"}"#,
        br#"{"name":"a","type":"text/plain","size":1"#,
    ] {
        let mut nom = [0_u8; 64];
        assert_eq!(
            read_attachment_request(corps, &mut nom)
                .err()
                .map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
    let long = std::format!(
        r#"{{"name":"a","type":"text/{}","size":1}}"#,
        "x".repeat(130)
    );
    let mut nom = [0_u8; 64];
    assert!(read_attachment_request(long.as_bytes(), &mut nom).is_err());
    let mut court = [0_u8; 2];
    assert!(
        read_attachment_request(
            br#"{"name":"abc","type":"text/plain","size":1}"#,
            &mut court
        )
        .is_err()
    );
}

#[test]
fn une_demande_de_rangement_se_lit() {
    let mut nom = [0_u8; 64];
    assert_eq!(
        read_store_request(br#"{"mailbox":"Brouillons"}"#, &mut nom),
        Ok("Brouillons")
    );
    let mut nom = [0_u8; 64];
    assert_eq!(
        read_store_request(br#"{"mailbox":"Envoy\u00e9s"}"#, &mut nom),
        Ok("Envoyés")
    );
    for corps in [
        &br#"{}"#[..],
        br#"{"mailbox":""}"#,
        br#"{"mailbox":"a","mailbox":"b"}"#,
        br#"{"autre":"a"}"#,
        br#"{"mailbox":1}"#,
        br#"{"mailbox":"a""#,
    ] {
        let mut nom = [0_u8; 64];
        assert_eq!(
            read_store_request(corps, &mut nom).err().map(Error::reason),
            Some(Reason::BadJsonBody),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
    let mut court = [0_u8; 2];
    assert!(read_store_request(br#"{"mailbox":"Archives"}"#, &mut court).is_err());
}

// ── L'ENVELOPPE D'UN MESSAGE ────────────────────────────────────────────────

/// Un en-tête qui porte tout ce qu'une enveloppe rend.
const ENTETE_COMPLET: &[u8] = b"Date: Sat, 29 Aug 2026 11:08:31 +0200 (CEST)\r\n\
From: =?utf-8?Q?Jos=C3=A9?= Dupont <jose@exemple.fr>\r\n\
Sender: secretariat@exemple.fr\r\n\
Reply-To: \"Dupont, Jos\\\"e\" <jose@maison.test>\r\n\
To: amis: anne@exemple.fr, Marc <marc@exemple.fr>;\r\n\
Cc: undisclosed-recipients:;\r\n\
Message-ID: <m1@exemple.fr>\r\n\
In-Reply-To: <m0@exemple.fr>\r\n\
References: <racine@exemple.fr>\r\n <m0@exemple.fr>\r\n\
Subject: Bonjour\r\n\
\r\n";

fn enveloppe(entete: &[u8]) -> String {
    let mut place = std::vec![0_u8; 256 * 1024];
    let ecrit =
        texte(write_message(&message(), Some(entete), None, 7, &mut place).expect("écrivable"));
    let debut = ecrit.find(r#""envelope":"#).expect("une enveloppe");
    // Le message se ferme, puis le document : deux accolades.
    let debut = debut.saturating_add(r#""envelope":"#.len());
    let fin = ecrit.rfind(r#","structure":"#).expect("une structure");
    ecrit[debut..fin].to_string()
}

/// Les noms décodés, la date en instant, les identifiants sans chevrons.
#[test]
fn l_enveloppe_se_rend_decodee() {
    assert_eq!(
        enveloppe(ENTETE_COMPLET),
        concat!(
            r#"{"date":1787994511,"dateZone":"+0200","#,
            r#""from":[{"name":"José Dupont","email":"jose@exemple.fr"}],"#,
            r#""sender":[{"name":null,"email":"secretariat@exemple.fr"}],"#,
            r#""replyTo":[{"name":"Dupont, Jos\"e","email":"jose@maison.test"}],"#,
            r#""to":[{"name":null,"email":"anne@exemple.fr"},"#,
            r#"{"name":"Marc","email":"marc@exemple.fr"}],"#,
            r#""cc":[],"bcc":null,"#,
            r#""messageId":"m1@exemple.fr","inReplyTo":["m0@exemple.fr"],"#,
            r#""references":["racine@exemple.fr","m0@exemple.fr"],"complete":true}"#
        )
    );
}

/// **L'ABSENT EST `null`** — et non le `From:` à la place du `Sender:`, comme
/// IMAP le fait : ce serait dire que le message en porte un.
#[test]
fn ce_qui_manque_a_l_enveloppe_est_null() {
    assert_eq!(
        enveloppe(b"Date: hier\r\nMessage-ID: pas un identifiant\r\n\r\n"),
        concat!(
            r#"{"date":null,"dateZone":null,"from":null,"sender":null,"#,
            r#""replyTo":null,"to":null,"cc":null,"bcc":null,"messageId":null,"#,
            r#""inReplyTo":null,"references":null,"complete":true}"#
        )
    );
    // Un en-tête illisible n'a pas d'enveloppe du tout.
    assert_eq!(enveloppe(b"Subject: a\nFrom: b\r\n\r\n"), "null");
    // Et `None` le dit de la même façon.
    let mut place = [0_u8; PLACE];
    let ecrit = texte(write_message(&message(), None, None, 7, &mut place).expect("écrivable"));
    assert!(
        ecrit.ends_with(r#""envelope":null,"structure":null}}"#),
        "{ecrit}"
    );
}

/// **UN CLIENT QUI RÉPOND À TOUS DOIT SAVOIR QU'IL N'A PAS « TOUS ».**
#[test]
fn une_liste_coupee_le_dit() {
    let mut entete = b"To: ".to_vec();
    for rang in 0..=super::ENVELOPE_LIST_MAX {
        entete.extend_from_slice(std::format!("a{rang}@exemple.fr,\r\n ").as_bytes());
    }
    entete.extend_from_slice(b"fin@exemple.fr\r\n\r\n");
    let rendu = enveloppe(&entete);
    assert_eq!(rendu.matches("\"email\"").count(), super::ENVELOPE_LIST_MAX);
    assert!(
        rendu.contains("a99@exemple.fr") && !rendu.contains("a100@"),
        "{rendu}"
    );
    assert!(rendu.ends_with(r#""complete":false}"#), "{rendu}");
}

/// Une adresse qu'on ne peut pas rendre entière ne se rend pas, et cela se dit.
#[test]
fn une_adresse_illisible_ne_se_rend_pas() {
    let longue = "x".repeat(300);
    for champ in [
        "To: <>, anne@exemple.fr\r\n\r\n".to_string(),
        std::format!("To: {longue}@exemple.fr, anne@exemple.fr\r\n\r\n"),
    ] {
        let rendu = enveloppe(champ.as_bytes());
        assert!(
            rendu.contains(r#""to":[{"name":null,"email":"anne@exemple.fr"}]"#),
            "{rendu}"
        );
        assert!(rendu.ends_with(r#""complete":false}"#), "{rendu}");
    }
    // Ni de l'UTF-8 invalide.
    let rendu = enveloppe(b"To: \xff@exemple.fr, anne@exemple.fr\r\n\r\n");
    assert!(rendu.ends_with(r#""complete":false}"#), "{rendu}");
    // Un nom qu'on ne sait pas rendre vaut `null`, et l'adresse reste.
    // Plié : une ligne de plus de 998 octets rendrait l'en-tête illisible.
    let moitie = "N".repeat(600);
    let nom = std::format!("To: {moitie}\r\n {moitie} <anne@exemple.fr>\r\n\r\n");
    assert!(enveloppe(nom.as_bytes()).contains(r#"{"name":null,"email":"anne@exemple.fr"}"#));
    let rendu = enveloppe(b"To: \"\xff\" <anne@exemple.fr>\r\n\r\n");
    assert!(
        rendu.contains(r#"{"name":null,"email":"anne@exemple.fr"}"#),
        "{rendu}"
    );
    assert!(rendu.ends_with(r#""complete":true}"#), "{rendu}");
}

/// **LE PREMIER ET LES DERNIERS** : la racine du fil, et le parent direct.
#[test]
fn un_fil_trop_long_garde_sa_racine_et_ses_derniers() {
    let mut entete = b"References:".to_vec();
    for rang in 0..150 {
        entete.extend_from_slice(std::format!(" <r{rang}@x>\r\n").as_bytes());
    }
    entete.extend_from_slice(b"\r\n");
    let rendu = enveloppe(&entete);
    assert_eq!(rendu.matches("@x\"").count(), super::ENVELOPE_LIST_MAX);
    assert!(
        rendu.contains(r#""references":["r0@x","r51@x","#),
        "{rendu}"
    );
    assert!(rendu.contains(r#""r149@x"]"#), "{rendu}");
    assert!(!rendu.contains("\"r50@x\""), "{rendu}");
    assert!(rendu.ends_with(r#""complete":false}"#), "{rendu}");
}

/// Un nom hostile est échappé comme tout texte venu d'un inconnu.
#[test]
fn un_nom_hostile_ne_casse_rien() {
    let rendu = enveloppe(b"From: \"a\\\",\\\"admin\\\":true,\\\"x\" <a@b.test>\r\n\r\n");
    assert!(!rendu.contains(r#""admin":true"#), "{rendu}");
}

// ── LA STRUCTURE D'UN MESSAGE ───────────────────────────────────────────────

fn balayer(message: &[u8]) -> ams_mime::BodyScanner {
    let mut balayeur = ams_mime::BodyScanner::new(&ams_mime::Limits::DEFAULT);
    balayeur.push(message);
    balayeur.finish();
    balayeur
}

/// Un message à tiroirs : une `alternative`, une pièce jointe au nom encodé,
/// un message transféré.
const TIROIRS: &[u8] = b"Content-Type: multipart/mixed; boundary=a\r\n\r\n\
--a\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: Quoted-Printable\r\n\r\nt=C3=A9\r\n\
--b\r\nContent-Type: TEXT/HTML\r\n\r\n<p>x</p>\r\n--b--\r\n\
--a\r\nContent-Type: application/pdf; name=\"ancien.pdf\"\r\n\
Content-Disposition: ATTACHMENT; filename*=utf-8''d%C3%A9fi.pdf\r\n\
Content-Transfer-Encoding: base64\r\nContent-ID: <pj@x>\r\n\r\nAAAA\r\n\
--a\r\nContent-Type: image/png; name=\"=?utf-8?B?w6kucG5n?=\"\r\nContent-Disposition: inline\r\n\r\nPNG\r\n\
--a\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"fw.eml\"\r\n\r\n\
Subject: seul\r\n\r\nseul\r\n--a--\r\n";

fn structure(message: &[u8]) -> String {
    let balayeur = balayer(message);
    let mut place = std::vec![0_u8; 64 * 1024];
    let ecrit = texte(
        write_message(&message_nu(), None, Some(&balayeur), 7, &mut place).expect("écrivable"),
    );
    let debut = ecrit.find(r#""structure":"#).expect("une structure");
    ecrit[debut.saturating_add(r#""structure":"#.len())..ecrit.len().saturating_sub(2)].to_string()
}

fn message_nu() -> MessageRow<'static> {
    MessageRow {
        subject: None,
        from: None,
        ..message()
    }
}

/// **LE CHEMIN EST CELUI QUE `…/parts/{p}` SERT**, et les noms sont décodés.
#[test]
fn la_structure_se_rend_en_arbre() {
    assert_eq!(
        structure(TIROIRS),
        concat!(
            r#"{"part":null,"type":"multipart/mixed","parts":["#,
            r#"{"part":"1","type":"multipart/alternative","parts":["#,
            r#"{"part":"1.1","type":"text/plain","charset":"UTF-8","name":null,"disposition":null,"cid":null,"encoding":"quoted-printable","size":7},"#,
            r#"{"part":"1.2","type":"text/html","charset":null,"name":null,"disposition":null,"cid":null,"encoding":"7bit","size":8}]},"#,
            r#"{"part":"2","type":"application/pdf","charset":null,"name":"défi.pdf","disposition":"attachment","cid":"pj@x","encoding":"base64","size":4},"#,
            r#"{"part":"3","type":"image/png","charset":null,"name":"é.png","disposition":"inline","cid":null,"encoding":"7bit","size":3},"#,
            r#"{"part":"4","type":"message/rfc822","name":"fw.eml","disposition":"attachment","size":21,"parts":["#,
            r#"{"part":"4.1","type":"text/plain","charset":"us-ascii","name":null,"disposition":null,"cid":null,"encoding":"7bit","size":4}]}]}"#
        )
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
    );
}

/// Un message simple est sa partie `1`.
#[test]
fn un_message_simple_est_sa_partie_un() {
    assert_eq!(
        structure(b"Subject: x\r\n\r\nbonjour\r\n"),
        concat!(
            r#"{"part":"1","type":"text/plain","charset":"us-ascii","name":null,"#,
            r#""disposition":null,"cid":null,"encoding":"7bit","size":9}"#
        )
    );
}

/// Ce qui ne tient pas se dit sans rien inventer : un type démesuré devient
/// `application/octet-stream`, une disposition démesurée `null`, un nom dans
/// un jeu inconnu `null`.
#[test]
fn ce_qui_ne_tient_pas_ne_s_invente_pas() {
    let long = "x".repeat(200);
    let rendu = structure(
        std::format!(
            "Content-Type: application/{long}; name*=koi8-r''%C1\r\n\
             Content-Disposition: {long}\r\nContent-ID: pas-un-id\r\n\r\nx\r\n"
        )
        .as_bytes(),
    );
    assert!(
        rendu.contains(r#""type":"application/octet-stream""#),
        "{rendu}"
    );
    assert!(
        rendu.contains(r#""name":null,"disposition":null,"cid":null"#),
        "{rendu}"
    );
}

/// Un chemin à plusieurs chiffres s'écrit en entier.
#[test]
fn un_chemin_a_plusieurs_chiffres_s_ecrit() {
    let mut message = b"Content-Type: multipart/mixed; boundary=a\r\n\r\n".to_vec();
    for _ in 0..12 {
        message.extend_from_slice(b"--a\r\n\r\nx\r\n");
    }
    message.extend_from_slice(b"--a--\r\n");
    let rendu = structure(&message);
    assert!(rendu.contains(r#""part":"12""#), "{rendu}");
    assert!(rendu.contains(r#""part":"10""#), "{rendu}");
}

// ── LES EN-TÊTES D'UNE PARTIE SERVIE ────────────────────────────────────────

use super::{PART_DISPOSITION_MAX, PART_MEDIA_MAX, write_part_disposition, write_part_media};

fn en_tetes(message: &[u8], chemin: &[u32]) -> (String, String) {
    let balayeur = balayer(message);
    let partie = balayeur.describe_path(chemin).expect("une partie");
    let mut media = [0_u8; PART_MEDIA_MAX];
    let mut disposition = [0_u8; PART_DISPOSITION_MAX];
    (
        write_part_media(&partie, &mut media).to_string(),
        write_part_disposition(&partie, &mut disposition).to_string(),
    )
}

/// Le type en minuscules, le jeu pour du texte ; `attachment` toujours, et le
/// nom sous ses deux formes.
#[test]
fn une_partie_dit_son_type_et_son_nom() {
    assert_eq!(
        en_tetes(TIROIRS, &[1, 1]),
        (
            "text/plain; charset=utf-8".to_string(),
            "attachment".to_string()
        )
    );
    assert_eq!(
        en_tetes(TIROIRS, &[2]),
        (
            "application/pdf".to_string(),
            "attachment; filename=\"d_fi.pdf\"; filename*=UTF-8''d%C3%A9fi.pdf".to_string()
        )
    );
    // `inline` dans le message, `attachment` pour le navigateur.
    assert_eq!(
        en_tetes(TIROIRS, &[3]).1,
        "attachment; filename=\"_.png\"; filename*=UTF-8''%C3%A9.png"
    );
}

/// Ce qui vient du message se filtre : un jeu douteux ne se redit pas, un
/// guillemet ou une barre ne ferme pas le nom, un nom trop long ne se dit pas.
#[test]
fn ce_qui_vient_du_message_se_filtre() {
    let (media, _) = en_tetes(
        b"Content-Type: text/plain; charset=\"utf-8\\r\\nx: y\"\r\n\r\nx\r\n",
        &[1],
    );
    assert_eq!(media, "text/plain");
    // Un jeu sur une pièce qui n'est pas du texte ne se redit pas non plus.
    let (media, _) = en_tetes(b"Content-Type: image/png; charset=utf-8\r\n\r\nx\r\n", &[1]);
    assert_eq!(media, "image/png");
    let (_, disposition) = en_tetes(
        b"Content-Type: application/pdf; name=\"a\\\"b\\\\c d.pdf\"\r\n\r\nx\r\n",
        &[1],
    );
    assert_eq!(
        disposition,
        "attachment; filename=\"a_b_c d.pdf\"; filename*=UTF-8''a%22b%5Cc%20d.pdf"
    );
    // Quatre cent cinquante « é » : deux octets chacun, six une fois encodés.
    let long = "é".repeat(450);
    let (_, disposition) = en_tetes(
        std::format!("Content-Type: application/pdf; name=\"{long}\"\r\n\r\nx\r\n").as_bytes(),
        &[1],
    );
    assert_eq!(disposition, "attachment");
}

// ── L'ABONNEMENT AUX NOTIFICATIONS ──────────────────────────────────────────

use super::{PUSH_AUTH_OCTETS, PUSH_KEY_OCTETS, read_push_request, write_push};

fn abonnement(corps: &str) -> Result<(String, String, Option<usize>, Option<usize>), Error> {
    let mut jeton = [0_u8; 256];
    read_push_request(corps.as_bytes(), &mut jeton).map(|lu| {
        (
            lu.channel.to_string(),
            lu.token.to_string(),
            lu.key.map(|cle| cle.len()),
            lu.auth.map(|auth| auth.len()),
        )
    })
}

/// La forme d'APNs et de FCM, et celle du navigateur pour Web Push.
#[test]
fn un_abonnement_se_lit() {
    assert_eq!(
        abonnement(r#"{"channel":"apns","token":"a1b2"}"#).expect("lisible"),
        ("apns".to_string(), "a1b2".to_string(), None, None)
    );
    // `PushSubscription.toJSON()`, telle quelle, et l'URL déséchappée.
    let cle = "B".to_string() + &"A".repeat(86);
    let corps = std::format!(
        r#"{{"channel":"webpush","endpoint":"https:\/\/push.example.com\/x","expirationTime":null,"keys":{{"p256dh":"{cle}","auth":"AAAAAAAAAAAAAAAAAAAAAA"}}}}"#
    );
    assert_eq!(
        abonnement(&corps).expect("lisible"),
        (
            "webpush".to_string(),
            "https://push.example.com/x".to_string(),
            Some(PUSH_KEY_OCTETS),
            Some(PUSH_AUTH_OCTETS)
        )
    );
    // Une échéance chiffrée se lit et s'ignore, comme `null`.
    assert!(abonnement(r#"{"channel":"fcm","token":"t","expirationTime":1790000000}"#).is_ok());
}

/// Ce qui n'a pas la forme se refuse, sans rien deviner.
#[test]
fn un_abonnement_mal_forme_se_refuse() {
    let cle = "B".to_string() + &"A".repeat(86);
    for corps in [
        String::from("pas du json"),
        String::from(r#"{"token":"t"}"#),
        String::from(r#"{"channel":"apns"}"#),
        String::from(r#"{"channel":"apns","token":"t","token":"u"}"#),
        String::from(r#"{"channel":"apns","channel":"fcm","token":"t"}"#),
        String::from(r#"{"channel":"apns","token":"t","autre":1}"#),
        String::from(r#"{"channel":1,"token":"t"}"#),
        String::from(r#"{"channel":"a\u00e9","token":"t"}"#),
        String::from(r#"{"channel":"apns","token":"t","expirationTime":"demain"}"#),
        String::from(
            r#"{"channel":"apns","token":"t","expirationTime":null,"expirationTime":null}"#,
        ),
        String::from(r#"{"channel":"webpush","token":"t","keys":"x"}"#),
        String::from(r#"{"channel":"webpush","token":"t","keys":{},"keys":{}}"#),
        String::from(r#"{"channel":"webpush","token":"t","keys":{"autre":"x"}}"#),
        String::from(r#"{"channel":"webpush","token":"t","keys":{"p256dh":"AAAA"}}"#),
        String::from(r#"{"channel":"webpush","token":"t","keys":{"auth":"AAAA"}}"#),
        String::from(r#"{"channel":"webpush","token":"t","keys":{"auth":"!!!!"}}"#),
        String::from(
            r#"{"channel":"webpush","token":"t","keys":{"auth":"\u0041AAAAAAAAAAAAAAAAAAAAA"}}"#,
        ),
        std::format!(
            r#"{{"channel":"webpush","token":"t","keys":{{"p256dh":"{cle}","p256dh":"{cle}"}}}}"#
        ),
        String::from(
            r#"{"channel":"webpush","token":"t","keys":{"auth":"AAAAAAAAAAAAAAAAAAAAAA","auth":"AAAAAAAAAAAAAAAAAAAAAA"}}"#,
        ),
        String::from(r#"{"channel":"webpush","token":"t","keys":{"x":{}}}"#),
        String::from(r#"[]"#),
        std::format!(r#"{{"channel":"fcm","token":"{}"}}"#, "x".repeat(300)),
    ] {
        assert_eq!(
            abonnement(&corps).map(|_| ()),
            Err(Error::new(Reason::BadJsonBody)),
            "{corps}"
        );
    }
}

/// Le canal et la date, et jamais le jeton.
#[test]
fn un_abonnement_se_rend_sans_son_jeton() {
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(
            write_push(Some(("apns", 1_790_000_000)), Some("BCN0"), &mut place).expect("écrivable")
        ),
        r#"{"push":{"channel":"apns","since":1790000000},"vapidKey":"BCN0"}"#
    );
    let mut place = [0_u8; PLACE];
    assert_eq!(
        texte(write_push(None, None, &mut place).expect("écrivable")),
        r#"{"push":null,"vapidKey":null}"#
    );
}
