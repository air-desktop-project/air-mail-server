//! Ce qu'un `PUT` peut envoyer, et ce qu'un `GET` rend.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    CorpsIllisible, DemandeDeRenvoi, ecrire_renvoi, ecrire_repondeur, lire_renvoi, lire_repondeur,
    taille_renvoi, taille_repondeur,
};
use crate::regles::{Periode, Renvoi, Repondeur, Texte};

fn repondeur_ecrit(r: Option<&Repondeur>, instant: u64) -> String {
    let mut place = vec![0_u8; taille_repondeur(r)];
    let octets = ecrire_repondeur(r, instant, &mut place).expect("assez de place");
    String::from_utf8(octets.to_vec()).expect("utf-8")
}

fn renvoi_ecrit(r: Option<&Renvoi>, externe: bool, instant: u64) -> String {
    let mut place = vec![0_u8; taille_renvoi(r)];
    let octets = ecrire_renvoi(r, externe, instant, &mut place).expect("assez de place");
    String::from_utf8(octets.to_vec()).expect("utf-8")
}

#[test]
fn un_repondeur_complet_se_lit() {
    let corps = br#"{"enabled":true,"start":10,"end":20,"language":"fr","subject":"Absent","text":"Je suis absent.\nRetour le 8.","secondLanguage":"en","secondSubject":"Away","secondText":"I am away.","intervalDays":3,"onlyDirect":false,"active":false,"updatedAt":5}"#;
    let r = lire_repondeur(corps).expect("lisible");
    assert!(r.actif);
    assert_eq!(
        r.periode,
        Periode {
            debut: Some(10),
            fin: Some(20)
        }
    );
    assert_eq!(r.premier.langue, "fr");
    assert_eq!(r.premier.corps, "Je suis absent.\nRetour le 8.");
    assert_eq!(
        r.second,
        Some(Texte {
            langue: String::from("en"),
            sujet: String::from("Away"),
            corps: String::from("I am away."),
        })
    );
    assert_eq!(r.intervalle_jours, 3);
    assert!(!r.direct_seulement);
    assert_eq!(r.modifie, 0);
}

#[test]
fn un_repondeur_vide_prend_les_defauts() {
    assert_eq!(lire_repondeur(b"{}"), Ok(Repondeur::eteint()));
    let r = lire_repondeur(
        br#"{"start":null,"end":null,"subject":null,"secondText":null,"updatedAt":null}"#,
    )
    .expect("lisible");
    assert_eq!(r, Repondeur::eteint());
}

#[test]
fn un_intervalle_demesure_devient_une_valeur_hors_borne() {
    let r = lire_repondeur(br#"{"intervalDays":100000}"#).expect("lisible");
    assert_eq!(r.intervalle_jours, u16::MAX);
}

#[test]
fn ce_qui_n_a_pas_la_forme_attendue_est_illisible() {
    for corps in [
        &b""[..],
        b"[]",
        b"{",
        b"{\"enabled\":true}x",
        b"{\"inconnu\":1}",
        b"{\"enabled\":1}",
        b"{\"start\":\"demain\"}",
        b"{\"start\":-1}",
        b"{\"start\":1.5}",
        b"{\"subject\":true}",
        b"{\"intervalDays\":\"7\"}",
        b"{\"onlyDirect\":null}",
        b"{\"active\":[\"x\"]}",
        b"{\"text\":{\"a\":1}}",
        b"{\"text\":[1]}",
        b"{\"text\":[\"a\"}",
        b"{\"enabled\":true,\"enabled\":false}",
        b"{1:2}",
    ] {
        assert_eq!(
            lire_repondeur(corps),
            Err(CorpsIllisible),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
}

#[test]
fn les_echappements_se_decodent() {
    let r = lire_repondeur(br#"{"text":"caf\u00e9 \"ouvert\" \ud83d\ude00"}"#).expect("lisible");
    assert_eq!(r.premier.corps, "café \"ouvert\" \u{1f600}");
}

#[test]
fn un_renvoi_se_lit() {
    let corps = br#"{"enabled":true,"start":null,"end":99,"destinations":["Alice@Example.NET","b@example.org"],"keepCopy":true,"excludeLists":false,"externalAllowed":true,"active":true,"updatedAt":1}"#;
    let DemandeDeRenvoi { renvoi, externe } = lire_renvoi(corps).expect("lisible");
    assert!(renvoi.actif);
    assert_eq!(
        renvoi.periode,
        Periode {
            debut: None,
            fin: Some(99)
        }
    );
    assert_eq!(renvoi.destinations, ["alice@example.net", "b@example.org"]);
    assert!(renvoi.garder_copie);
    assert!(!renvoi.exclure_listes);
    assert_eq!(externe, Some(true));
    let vide = lire_renvoi(b"{}").expect("lisible");
    assert_eq!(vide.renvoi, Renvoi::eteint());
    assert_eq!(vide.externe, None);
}

#[test]
fn un_renvoi_mal_forme_est_illisible() {
    for corps in [
        &b"{\"destinations\":\"a@example.org\"}"[..],
        b"{\"destinations\":[1]}",
        b"{\"keepCopy\":\"oui\"}",
        b"{\"excludeLists\":0}",
        b"{\"externalAllowed\":null}",
        b"{\"updatedAt\":[]}",
        b"{\"autre\":true}",
        b"{\"end\":true}",
    ] {
        assert_eq!(
            lire_renvoi(corps),
            Err(CorpsIllisible),
            "{}",
            String::from_utf8_lossy(corps)
        );
    }
}

#[test]
fn le_repondeur_de_defaut_s_ecrit() {
    assert_eq!(
        repondeur_ecrit(None, 0),
        r#"{"enabled":false,"start":null,"end":null,"language":null,"subject":null,"text":null,"secondLanguage":null,"secondSubject":null,"secondText":null,"intervalDays":7,"onlyDirect":true,"active":false,"updatedAt":null}"#
    );
}

#[test]
fn un_repondeur_s_ecrit_et_se_relit() {
    let r = Repondeur {
        actif: true,
        periode: Periode {
            debut: Some(10),
            fin: None,
        },
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from("Absent"),
            corps: String::from("Ligne \"un\"\n\u{1}deux"),
        },
        second: Some(Texte {
            langue: String::from("en"),
            sujet: String::new(),
            corps: String::from("Away"),
        }),
        intervalle_jours: 2,
        direct_seulement: false,
        modifie: 42,
    };
    let ecrit = repondeur_ecrit(Some(&r), 15);
    assert!(ecrit.contains("\"active\":true"));
    assert!(ecrit.contains("\"updatedAt\":42"));
    assert!(ecrit.contains("\"secondSubject\":null"));
    let relu = lire_repondeur(ecrit.as_bytes()).expect("relisible");
    assert_eq!(
        relu,
        Repondeur {
            modifie: 0,
            ..r.clone()
        }
    );
    // Hors période, il n'est pas actif.
    assert!(repondeur_ecrit(Some(&r), 5).contains("\"active\":false"));
}

#[test]
fn un_renvoi_s_ecrit_et_se_relit() {
    assert_eq!(
        renvoi_ecrit(None, false, 0),
        r#"{"enabled":false,"start":null,"end":null,"destinations":[],"keepCopy":true,"excludeLists":true,"externalAllowed":false,"active":false,"updatedAt":null}"#
    );
    let r = Renvoi {
        actif: true,
        periode: Periode {
            debut: Some(1),
            fin: Some(100),
        },
        destinations: vec![String::from("a@example.net"), String::from("b@example.org")],
        garder_copie: true,
        exclure_listes: false,
        modifie: 7,
    };
    let ecrit = renvoi_ecrit(Some(&r), true, 50);
    assert!(ecrit.contains(r#""destinations":["a@example.net","b@example.org"]"#));
    assert!(ecrit.contains("\"externalAllowed\":true"));
    assert!(ecrit.contains("\"active\":true"));
    let relu = lire_renvoi(ecrit.as_bytes()).expect("relisible");
    assert_eq!(relu.renvoi, Renvoi { modifie: 0, ..r });
}

/// Chaque `?` de l'écriture a sa région : un tampon de chaque taille, de zéro à
/// la bonne, les traverse toutes.
#[test]
fn un_tampon_trop_petit_se_refuse_a_chaque_etape() {
    let r = Repondeur {
        actif: true,
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from("s"),
            corps: String::from("t"),
        },
        second: Some(Texte {
            langue: String::from("en"),
            sujet: String::from("s"),
            corps: String::from("t"),
        }),
        periode: Periode {
            debut: Some(1),
            fin: Some(2),
        },
        ..Repondeur::eteint()
    };
    let entier = repondeur_ecrit(Some(&r), 0).len();
    for taille in 0..entier {
        let mut place = vec![0_u8; taille];
        assert!(
            ecrire_repondeur(Some(&r), 0, &mut place).is_err(),
            "{taille}"
        );
    }
    let n = Renvoi {
        destinations: vec![String::from("a@example.net")],
        periode: Periode {
            debut: Some(1),
            fin: Some(2),
        },
        ..Renvoi::eteint()
    };
    let entier = renvoi_ecrit(Some(&n), false, 0).len();
    for taille in 0..entier {
        let mut place = vec![0_u8; taille];
        assert!(
            ecrire_renvoi(Some(&n), false, 0, &mut place).is_err(),
            "{taille}"
        );
    }
}

#[test]
fn la_taille_annoncee_suffit_au_pire() {
    // Des caractères de contrôle partout : six octets chacun une fois écrits.
    let pire: String = core::iter::repeat_n('\u{1}', 4096).collect();
    let r = Repondeur {
        premier: Texte {
            langue: String::from("fr"),
            sujet: "\u{2}".repeat(200),
            corps: pire.clone(),
        },
        second: Some(Texte {
            langue: String::from("en"),
            sujet: String::new(),
            corps: pire,
        }),
        ..Repondeur::eteint()
    };
    let _ = repondeur_ecrit(Some(&r), 0);
    let longues: Vec<String> = (0..3)
        .map(|n| format!("{}{n}@example.org", "\u{1}".repeat(60)))
        .collect();
    let n = Renvoi {
        destinations: longues,
        ..Renvoi::eteint()
    };
    let _ = renvoi_ecrit(Some(&n), false, 0);
}
