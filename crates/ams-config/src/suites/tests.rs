// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que le magasin des suites et la mémoire du répondeur acceptent, et ce
//! qu'ils refusent au chargement.

use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;

use ams_suites::regles::{MEMOIRE_PAR_COMPTE, Periode, Regles, Renvoi, Repondeur, Texte};

use super::{Souvenir, decode_memoire, decode_suites, encode_memoire, encode_suites};
use crate::ams_suites_capnp::{memoire, suites};
use crate::codec::Error;

fn repondeur() -> Repondeur {
    Repondeur {
        actif: true,
        periode: Periode {
            debut: Some(0),
            fin: Some(100),
        },
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from("Absent"),
            corps: String::from("Je suis absent."),
        },
        second: Some(Texte {
            langue: String::from("en"),
            sujet: String::new(),
            corps: String::from("I am away."),
        }),
        intervalle_jours: 3,
        direct_seulement: false,
        modifie: 42,
    }
}

fn renvoi() -> Renvoi {
    Renvoi {
        actif: true,
        periode: Periode {
            debut: None,
            fin: Some(9),
        },
        destinations: vec![String::from("a@example.net"), String::from("b@example.org")],
        garder_copie: true,
        exclure_listes: false,
        modifie: 7,
    }
}

fn complet() -> Vec<Regles> {
    vec![
        Regles {
            login: String::from("alice"),
            repondeur: Some(repondeur()),
            renvoi: Some(renvoi()),
            renvoi_externe_permis: true,
        },
        Regles {
            login: String::from("bob"),
            repondeur: Some(Repondeur {
                second: None,
                periode: Periode::default(),
                ..repondeur()
            }),
            renvoi: None,
            renvoi_externe_permis: false,
        },
        Regles {
            login: String::from("carole"),
            repondeur: None,
            renvoi: None,
            renvoi_externe_permis: true,
        },
    ]
}

#[test]
fn un_magasin_ecrit_se_relit_a_l_identique() {
    let comptes = complet();
    let octets = encode_suites(&comptes).expect("encodable");
    assert_eq!(decode_suites(&octets), Ok(comptes));
}

#[test]
fn une_fin_a_zero_n_est_pas_une_absence_de_fin() {
    let comptes = vec![Regles {
        login: String::from("alice"),
        repondeur: Some(Repondeur {
            actif: false,
            periode: Periode {
                debut: None,
                fin: Some(0),
            },
            ..Repondeur::eteint()
        }),
        renvoi: None,
        renvoi_externe_permis: false,
    }];
    let relu = decode_suites(&encode_suites(&comptes).expect("encodable")).expect("relisible");
    assert_eq!(relu, comptes);
}

#[test]
fn un_compte_sans_rien_n_est_pas_ecrit() {
    let comptes = vec![Regles {
        login: String::from("alice"),
        ..Regles::default()
    }];
    assert_eq!(
        decode_suites(&encode_suites(&comptes).expect("encodable")),
        Ok(Vec::new())
    );
}

/// Écrit un magasin **brut**, sans passer par l'encodeur.
fn brut(logins: &[&str], vide: bool) -> Vec<u8> {
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<suites::Builder<'_>>();
        let mut liste = ecrit.init_comptes(u32::try_from(logins.len()).unwrap_or(u32::MAX));
        for (rang, login) in logins.iter().enumerate() {
            let mut case = liste
                .reborrow()
                .get(u32::try_from(rang).unwrap_or(u32::MAX));
            case.set_login(*login);
            case.set_renvoi_externe_permis(!vide);
        }
    }
    capnp::serialize::write_message_to_words(&message)
}

#[test]
fn un_compte_en_double_vide_ou_irrecevable_est_refuse() {
    assert_eq!(
        decode_suites(&brut(&["alice", "alice"], false)),
        Err(Error::DuplicateLogin(String::from("alice")))
    );
    assert_eq!(
        decode_suites(&brut(&["alice"], true)),
        Err(Error::Empty("followup rules"))
    );
    assert!(matches!(
        decode_suites(&brut(&[".cache"], false)),
        Err(Error::WeakAccount { .. })
    ));
}

#[test]
fn une_regle_que_l_api_refuserait_fait_refuser_le_fichier() {
    let mut sans_copie = renvoi();
    sans_copie.garder_copie = false;
    let comptes = vec![Regles {
        login: String::from("alice"),
        repondeur: None,
        renvoi: Some(sans_copie),
        renvoi_externe_permis: false,
    }];
    assert_eq!(
        decode_suites(&encode_suites(&comptes).expect("encodable")),
        Err(Error::BadFollowup(String::from("alice"), "copie"))
    );
    let mut sans_texte = repondeur();
    sans_texte.premier.corps.clear();
    let comptes = vec![Regles {
        login: String::from("alice"),
        repondeur: Some(sans_texte),
        renvoi: None,
        renvoi_externe_permis: false,
    }];
    assert_eq!(
        decode_suites(&encode_suites(&comptes).expect("encodable")),
        Err(Error::BadFollowup(String::from("alice"), "texte vide"))
    );
}

#[test]
fn des_octets_quelconques_sont_refuses() {
    assert!(decode_suites(b"ceci n'est pas un message Cap'n Proto").is_err());
    assert!(decode_suites(&[]).is_err());
    assert!(decode_memoire(b"pas davantage").is_err());
    assert!(decode_memoire(&[]).is_err());
}

#[test]
fn le_refus_se_lit() {
    let texte = Error::BadFollowup(String::from("alice"), "copie").to_string();
    assert!(
        texte.contains("alice") && texte.contains("copie"),
        "{texte}"
    );
}

fn souvenir(login: &str, correspondant: &str) -> Souvenir {
    Souvenir {
        login: login.to_string(),
        correspondant: correspondant.to_string(),
        quand: 1_798_675_200,
    }
}

#[test]
fn la_memoire_ecrite_se_relit() {
    let souvenirs = vec![
        souvenir("alice", "bob@example.net"),
        souvenir("bob", "carole@example.org"),
    ];
    let octets = encode_memoire(&souvenirs).expect("encodable");
    assert_eq!(decode_memoire(&octets), Ok(souvenirs));
    assert_eq!(
        decode_memoire(&encode_memoire(&[]).expect("encodable")),
        Ok(Vec::new())
    );
}

#[test]
fn la_memoire_refuse_ce_qu_elle_n_a_pas_pu_ecrire() {
    let octets = encode_memoire(&[souvenir("alice", "pas une adresse")]).expect("encodable");
    assert_eq!(
        decode_memoire(&octets),
        Err(Error::BadFollowup(String::from("alice"), "correspondant"))
    );
    let octets = encode_memoire(&[souvenir(".x", "bob@example.net")]).expect("encodable");
    assert!(matches!(
        decode_memoire(&octets),
        Err(Error::WeakAccount { .. })
    ));
    let trop: Vec<Souvenir> = (0..=MEMOIRE_PAR_COMPTE)
        .map(|n| souvenir("alice", &alloc::format!("c{n}@example.net")))
        .collect();
    let octets = encode_memoire(&trop).expect("encodable");
    assert_eq!(
        decode_memoire(&octets),
        Err(Error::TooLong("followup memory"))
    );
}

#[test]
fn un_texte_hors_utf8_fait_refuser() {
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<memoire::Builder<'_>>();
        let mut liste = ecrit.init_souvenirs(1);
        let mut case = liste.reborrow().get(0);
        case.set_login("alice");
        case.set_correspondant(capnp::text::Reader(b"b\xffb@example.net"));
    }
    let octets = capnp::serialize::write_message_to_words(&message);
    assert_eq!(decode_memoire(&octets).err(), Some(Error::NotUtf8));
}

/// **LES DEUX COMPTES IMPORTENT** : zéro refus dirait que la corruption passe
/// inaperçue, zéro acceptation que le balayage n'atteint pas le chemin nominal.
#[test]
fn un_fichier_corrompu_ne_fait_jamais_paniquer_le_serveur() {
    for sain in [
        encode_suites(&complet()).expect("encodable"),
        encode_memoire(&[souvenir("alice", "bob@example.net")]).expect("encodable"),
    ] {
        let mut refuses = 0_u32;
        let mut acceptes = 0_u32;
        for position in 0..sain.len() {
            for masque in [0xFF_u8, 0x01, 0x80, 0x04, 0x40] {
                let mut corrompu = sain.clone();
                corrompu[position] ^= masque;
                let lu = decode_suites(&corrompu).is_ok() || decode_memoire(&corrompu).is_ok();
                if lu {
                    acceptes = acceptes.saturating_add(1);
                } else {
                    refuses = refuses.saturating_add(1);
                }
            }
        }
        assert!(refuses > 0, "aucune corruption n'a été détectée");
        assert!(
            acceptes > 0,
            "le balayage ne traverse pas le chemin nominal"
        );
    }
}

#[test]
fn chaque_texte_d_un_repondeur_hors_utf8_fait_refuser() {
    for champ in 0..7_u8 {
        let mut message = capnp::message::Builder::new_default();
        {
            let ecrit = message.init_root::<suites::Builder<'_>>();
            let mut liste = ecrit.init_comptes(1);
            let mut case = liste.reborrow().get(0);
            case.set_login("alice");
            let mut r = case.reborrow().init_repondeur();
            r.set_a_second(true);
            r.set_intervalle_jours(7);
            let mauvais = capnp::text::Reader(b"\xff");
            let bon = capnp::text::Reader(b"x");
            let choisir = |rang: u8| if rang == champ { mauvais } else { bon };
            r.set_langue(choisir(0));
            r.set_sujet(choisir(1));
            r.set_texte(choisir(2));
            r.set_langue_seconde(choisir(3));
            r.set_sujet_second(choisir(4));
            r.set_texte_second(choisir(5));
            let mut renvoi = case.reborrow().init_renvoi();
            renvoi.set_garder_copie(true);
            let mut destinations = renvoi.init_destinations(1);
            destinations.set(0, choisir(6));
        }
        let octets = capnp::serialize::write_message_to_words(&message);
        assert_eq!(
            decode_suites(&octets).err(),
            Some(Error::NotUtf8),
            "champ {champ}"
        );
    }
}
