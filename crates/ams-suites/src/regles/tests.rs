//! Ce qu'une règle a le droit d'être.

use alloc::string::String;
use alloc::vec;

use super::{
    DESTINATIONS_MAX, Faute, Periode, Regles, Renvoi, Repondeur, SUJET_OCTETS_MAX,
    TEXTE_OCTETS_MAX, Texte, valider_renvoi, valider_repondeur,
};

fn texte(corps: &str) -> Texte {
    Texte {
        langue: String::from("fr"),
        sujet: String::from("Absent"),
        corps: String::from(corps),
    }
}

fn repondeur() -> Repondeur {
    Repondeur {
        actif: true,
        premier: texte("Je suis absent."),
        ..Repondeur::eteint()
    }
}

fn renvoi(destinations: &[&str]) -> Renvoi {
    Renvoi {
        actif: true,
        destinations: destinations.iter().map(|d| String::from(*d)).collect(),
        ..Renvoi::eteint()
    }
}

#[test]
fn une_periode_contient_son_debut_et_pas_sa_fin() {
    let periode = Periode {
        debut: Some(10),
        fin: Some(20),
    };
    assert!(!periode.contient(9));
    assert!(periode.contient(10));
    assert!(periode.contient(19));
    assert!(!periode.contient(20));
    assert!(Periode::default().contient(0));
    assert!(Periode::default().contient(u64::MAX));
}

#[test]
fn un_repondeur_en_vigueur_est_actif_et_dans_sa_periode() {
    let mut r = repondeur();
    assert!(r.en_vigueur(5));
    r.periode.debut = Some(10);
    assert!(!r.en_vigueur(5));
    r.actif = false;
    assert!(!r.en_vigueur(15));
    assert_eq!(r.intervalle_secondes(), 7 * 86_400);
}

#[test]
fn un_renvoi_en_vigueur_est_actif_et_dans_sa_periode() {
    let mut r = renvoi(&["a@example.net"]);
    assert!(r.en_vigueur(5));
    r.periode.fin = Some(5);
    assert!(!r.en_vigueur(5));
    r.periode.fin = None;
    r.actif = false;
    assert!(!r.en_vigueur(5));
}

#[test]
fn des_regles_vides_n_ont_rien_a_garder() {
    let mut regles = Regles::default();
    assert!(regles.est_vide());
    regles.renvoi_externe_permis = true;
    assert!(!regles.est_vide());
    regles.renvoi_externe_permis = false;
    regles.repondeur = Some(repondeur());
    assert!(!regles.est_vide());
    regles.repondeur = None;
    regles.renvoi = Some(Renvoi::eteint());
    assert!(!regles.est_vide());
}

#[test]
fn un_repondeur_ordinaire_passe() {
    assert_eq!(valider_repondeur(&repondeur()), Ok(()));
    let mut deux = repondeur();
    deux.second = Some(texte("I am away."));
    assert_eq!(valider_repondeur(&deux), Ok(()));
    // Éteint, il peut ne rien dire.
    assert_eq!(valider_repondeur(&Repondeur::eteint()), Ok(()));
}

#[test]
fn chaque_faute_d_un_repondeur_se_nomme() {
    type Abimer = fn(&mut Repondeur);
    let cas: [(Abimer, Faute); 9] = [
        (
            |r| {
                r.periode = Periode {
                    debut: Some(5),
                    fin: Some(5),
                }
            },
            Faute::Periode,
        ),
        (|r| r.intervalle_jours = 0, Faute::Intervalle),
        (|r| r.intervalle_jours = 31, Faute::Intervalle),
        (|r| r.premier.langue = String::from("f r"), Faute::Langue),
        (
            |r| r.premier.sujet = "s".repeat(SUJET_OCTETS_MAX + 1),
            Faute::Sujet,
        ),
        (|r| r.premier.sujet = String::from("a\nb"), Faute::Sujet),
        (
            |r| r.premier.corps = "t".repeat(TEXTE_OCTETS_MAX + 1),
            Faute::Texte,
        ),
        (|r| r.premier.corps = String::from("a\u{7}b"), Faute::Texte),
        (
            |r| r.premier.corps = String::from("  \n "),
            Faute::TexteVide,
        ),
    ];
    for (abimer, faute) in cas {
        let mut r = repondeur();
        abimer(&mut r);
        assert_eq!(valider_repondeur(&r), Err(faute), "{faute}");
    }
    let mut second_vide = repondeur();
    second_vide.second = Some(texte(""));
    assert_eq!(valider_repondeur(&second_vide), Err(Faute::TexteVide));
}

#[test]
fn les_langues_se_lisent_par_sous_etiquettes() {
    for bonne in ["", "fr", "en-GB", "zh-Hant-TW"] {
        let mut r = repondeur();
        r.premier.langue = String::from(bonne);
        assert_eq!(valider_repondeur(&r), Ok(()), "{bonne}");
    }
    for mauvaise in ["-fr", "fr-", "fr--ch", "f_r", &"a".repeat(36)] {
        let mut r = repondeur();
        r.premier.langue = String::from(mauvaise);
        assert_eq!(valider_repondeur(&r), Err(Faute::Langue), "{mauvaise}");
    }
}

#[test]
fn les_fins_de_ligne_et_les_tabulations_sont_permises() {
    let mut r = repondeur();
    r.premier.corps = String::from("Ligne\r\n\tsuite\n");
    assert_eq!(valider_repondeur(&r), Ok(()));
}

#[test]
fn un_renvoi_ordinaire_passe() {
    assert_eq!(valider_renvoi(&renvoi(&["a@example.net"])), Ok(()));
    assert_eq!(
        valider_renvoi(&renvoi(&[
            "a@example.net",
            "b@example.net",
            "c@example.org"
        ])),
        Ok(())
    );
    assert_eq!(valider_renvoi(&Renvoi::eteint()), Ok(()));
}

#[test]
fn chaque_faute_d_un_renvoi_se_nomme() {
    assert_eq!(valider_renvoi(&renvoi(&[])), Err(Faute::Destinations));
    let trop: alloc::vec::Vec<&str> = vec!["a@example.net"; DESTINATIONS_MAX + 1];
    assert_eq!(valider_renvoi(&renvoi(&trop)), Err(Faute::Destinations));
    assert_eq!(
        valider_renvoi(&renvoi(&["pas une adresse"])),
        Err(Faute::Adresse)
    );
    assert_eq!(
        valider_renvoi(&renvoi(&["a@example.net", "A@Example.net"])),
        Err(Faute::Doublon)
    );
    let mut sans_copie = renvoi(&["a@example.net"]);
    sans_copie.garder_copie = false;
    assert_eq!(valider_renvoi(&sans_copie), Err(Faute::Copie));
    let mut inverse = renvoi(&["a@example.net"]);
    inverse.periode = Periode {
        debut: Some(9),
        fin: Some(3),
    };
    assert_eq!(valider_renvoi(&inverse), Err(Faute::Periode));
}

#[test]
fn chaque_faute_porte_un_nom() {
    for faute in [
        Faute::Sujet,
        Faute::Texte,
        Faute::TexteVide,
        Faute::Langue,
        Faute::Periode,
        Faute::Intervalle,
        Faute::Destinations,
        Faute::Adresse,
        Faute::Doublon,
        Faute::Copie,
    ] {
        assert!(!faute.nom().is_empty());
        assert_eq!(alloc::format!("{faute}"), faute.nom());
    }
}
