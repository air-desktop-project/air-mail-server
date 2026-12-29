//! Chaque exclusion, seule, suffit ; et l'ordre décide de ce qui se dit.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    Contexte, Exclusion, Provenance, SAUTS_MAX, TRACES_MAX, adresse_de_reponse, est_un_robot,
    renvoyer, repondre,
};
use crate::indices::Indices;
use crate::regles::{Renvoi, Repondeur};

fn adresses() -> Vec<String> {
    vec![
        String::from("alice@example.org"),
        String::from("a.martin@example.org"),
    ]
}

fn indices() -> Indices {
    Indices {
        destinataires: vec![String::from("alice@example.org")],
        auteur: Some(String::from("bob@example.net")),
        sujet: String::from("Bonjour"),
        ..Indices::default()
    }
}

fn contexte(adresses: &[String]) -> Contexte<'_> {
    Contexte {
        retour: Some("Bob@Example.net"),
        adresses,
        ecarte: false,
        provenance: Provenance {
            retour_authentifie: true,
            usurpation: false,
        },
        trop_grand: false,
    }
}

fn repondeur() -> Repondeur {
    Repondeur {
        actif: true,
        ..Repondeur::eteint()
    }
}

fn renvoi() -> Renvoi {
    Renvoi {
        actif: true,
        destinations: vec![String::from("alice@example.net")],
        ..Renvoi::eteint()
    }
}

#[test]
fn un_message_ordinaire_recoit_une_reponse() {
    let a = adresses();
    assert_eq!(
        repondre(&repondeur(), &indices(), &contexte(&a)),
        Ok(String::from("bob@example.net"))
    );
}

#[test]
fn chaque_exclusion_du_repondeur() {
    let a = adresses();
    type Abimer = fn(&mut Indices, &mut Contexte<'_>, &mut Repondeur);
    let cas: [(Abimer, Exclusion); 16] = [
        (|i, _, _| i.illisible = true, Exclusion::Illisible),
        (|_, c, _| c.ecarte = true, Exclusion::Quarantaine),
        (|_, c, _| c.provenance.usurpation = true, Exclusion::Suspect),
        (|_, c, _| c.retour = None, Exclusion::CheminNul),
        (|i, _, _| i.auto_soumis = true, Exclusion::AutoSoumis),
        (|i, _, _| i.en_masse = true, Exclusion::EnMasse),
        (|i, _, _| i.liste = true, Exclusion::Liste),
        (|i, _, _| i.rapport = true, Exclusion::Rapport),
        (|i, _, _| i.silence_demande = true, Exclusion::Silence),
        (
            |_, c, _| c.retour = Some("pas une adresse"),
            Exclusion::Illisible,
        ),
        (
            |_, c, _| c.retour = Some("MAILER-DAEMON@example.net"),
            Exclusion::Robot,
        ),
        (
            |i, _, _| i.auteur = Some(String::from("no-reply@example.net")),
            Exclusion::Robot,
        ),
        (
            |_, c, _| c.retour = Some("Alice@example.org"),
            Exclusion::SoiMeme,
        ),
        (
            |_, c, _| c.provenance.retour_authentifie = false,
            Exclusion::NonAuthentifie,
        ),
        (
            |i, _, _| i.destinataires = vec![String::from("autre@example.org")],
            Exclusion::NonDestinataire,
        ),
        (
            |i, _, _| i.destinataires.clear(),
            Exclusion::NonDestinataire,
        ),
    ];
    for (abimer, exclusion) in cas {
        let mut i = indices();
        let mut c = contexte(&a);
        let mut r = repondeur();
        abimer(&mut i, &mut c, &mut r);
        assert_eq!(repondre(&r, &i, &c), Err(exclusion), "{}", exclusion.code());
    }
}

#[test]
fn sans_direct_seulement_un_destinataire_absent_suffit() {
    let a = adresses();
    let mut i = indices();
    i.destinataires.clear();
    let mut r = repondeur();
    r.direct_seulement = false;
    assert!(repondre(&r, &i, &contexte(&a)).is_ok());
}

#[test]
fn la_quarantaine_l_emporte_sur_la_liste() {
    let a = adresses();
    let mut i = indices();
    i.liste = true;
    let mut c = contexte(&a);
    c.ecarte = true;
    assert_eq!(repondre(&repondeur(), &i, &c), Err(Exclusion::Quarantaine));
    assert_eq!(renvoyer(&renvoi(), &i, &c), Err(Exclusion::Quarantaine));
}

#[test]
fn les_robots_se_reconnaissent() {
    for robot in [
        "postmaster@example.net",
        "owner-liste@example.net",
        "liste-request@example.net",
        "liste-bounces@example.net",
        "bounces+abc@example.net",
        "noreply-alertes@example.net",
        "Do-Not-Reply@example.net",
    ] {
        assert!(est_un_robot(robot), "{robot}");
    }
    for humain in [
        "bob@example.net",
        "requester@example.net",
        "jean-owner.x@example.net",
    ] {
        assert!(!est_un_robot(humain), "{humain}");
    }
}

#[test]
fn un_message_ordinaire_se_renvoie() {
    let a = adresses();
    assert_eq!(renvoyer(&renvoi(), &indices(), &contexte(&a)), Ok(()));
}

#[test]
fn chaque_exclusion_du_renvoi() {
    let a = adresses();
    type Abimer = fn(&mut Indices, &mut Contexte<'_>);
    let cas: [(Abimer, Exclusion); 10] = [
        (|i, _| i.illisible = true, Exclusion::Illisible),
        (|_, c| c.ecarte = true, Exclusion::Quarantaine),
        (|_, c| c.provenance.usurpation = true, Exclusion::Suspect),
        (
            |i, _| i.sujet = String::from("Votre code de vérification"),
            Exclusion::Sensible,
        ),
        (|i, _| i.nombre_de_traces = TRACES_MAX, Exclusion::Boucle),
        (|i, _| i.sauts = SAUTS_MAX + 1, Exclusion::Boucle),
        (
            |i, _| i.traces = vec![String::from("a.martin@example.org")],
            Exclusion::Boucle,
        ),
        (|i, _| i.liste = true, Exclusion::Liste),
        (|i, _| i.en_masse = true, Exclusion::Liste),
        (|_, c| c.trop_grand = true, Exclusion::TropGrand),
    ];
    for (abimer, exclusion) in cas {
        let mut i = indices();
        let mut c = contexte(&a);
        abimer(&mut i, &mut c);
        assert_eq!(
            renvoyer(&renvoi(), &i, &c),
            Err(exclusion),
            "{}",
            exclusion.code()
        );
    }
}

#[test]
fn un_renvoi_qui_garde_les_listes_les_fait_suivre() {
    let a = adresses();
    let mut i = indices();
    i.liste = true;
    i.en_masse = true;
    // Une trace d'un autre compte, et peu de sauts : ce n'est pas une boucle.
    i.traces = vec![String::from("autre@example.net")];
    i.nombre_de_traces = 1;
    i.sauts = SAUTS_MAX;
    let mut r = renvoi();
    r.exclure_listes = false;
    assert_eq!(renvoyer(&r, &i, &contexte(&a)), Ok(()));
}

#[test]
fn l_adresse_de_reponse() {
    let a = adresses();
    let mut i = indices();
    i.destinataires = vec![
        String::from("x@example.net"),
        String::from("A.Martin@example.org"),
    ];
    assert_eq!(
        adresse_de_reponse(&i, "alice@example.org", &a).as_deref(),
        Some("a.martin@example.org")
    );
    i.destinataires.clear();
    assert_eq!(
        adresse_de_reponse(&i, "A.MARTIN@example.org", &a).as_deref(),
        Some("a.martin@example.org")
    );
    assert_eq!(
        adresse_de_reponse(&i, "alias@example.org", &a).as_deref(),
        Some("alice@example.org")
    );
    assert_eq!(adresse_de_reponse(&i, "alias@example.org", &[]), None);
}

#[test]
fn chaque_exclusion_a_un_code_distinct() {
    for (rang, une) in Exclusion::TOUTES.iter().enumerate() {
        assert!(!une.code().is_empty());
        for autre in Exclusion::TOUTES.iter().skip(rang.saturating_add(1)) {
            assert_ne!(une.code(), autre.code());
        }
    }
}
