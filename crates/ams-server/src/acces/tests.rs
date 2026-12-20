// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::path::PathBuf;
use std::string::String;
use std::time::Duration;
use std::vec::Vec;

use ams_auth::{Account, DUMMY_HASH};
use ams_config::{AccessMode, AccessRule, encode_access};
use ams_guard::{Network, Source};

use super::{Acces, Issue, Jugement, juger, ligne};
use crate::magasin::REGARD;

const DEDANS: Source = Source::V4([192, 0, 2, 9]);
const DEHORS: Source = Source::V4([198, 51, 100, 9]);

fn compte(login: &str, adresses: &[&str]) -> Account {
    Account {
        login: String::from(login),
        hash: String::from(DUMMY_HASH),
        addresses: adresses.iter().map(|une| String::from(*une)).collect(),
    }
}

fn comptes() -> Vec<Account> {
    vec![
        compte("sonde", &["Alertes@example.com", "sonde@example.com"]),
        compte("jean", &["jean@example.com"]),
    ]
}

fn regle(login: &str, mode: AccessMode) -> AccessRule {
    AccessRule {
        login: String::from(login),
        mode,
        networks: vec![Network::parse("192.0.2.0/24").expect("un réseau")],
    }
}

struct Atelier(PathBuf);

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Atelier {
    fn nouveau(nom: &str) -> Self {
        let racine = std::env::temp_dir().join(format!("ams-regles-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&racine).expect("un répertoire d'essai");
        Self(racine)
    }

    fn fichier(&self) -> PathBuf {
        self.0.join("acces.bin")
    }

    /// Pose ces octets comme l'outil le fait, et laisse passer le temps qu'il
    /// faut pour que le serveur regarde à nouveau.
    fn poser(&self, octets: &[u8]) {
        ams_fichier::poser(&self.fichier(), octets).expect("posé");
        attendre();
    }
}

fn attendre() {
    std::thread::sleep(REGARD.saturating_add(Duration::from_millis(50)));
}

fn essayer(acces: &Acces, login: &str, source: Source) -> Issue {
    acces.decider(None, &comptes(), login.as_bytes(), Some(source), "imap")
}

/// **NI L'ALIAS, NI LA CASSE, NI L'ADRESSE COMPLÈTE NE CONTOURNENT LA RÈGLE.**
#[test]
fn la_regle_suit_le_compte_et_non_le_nom_tape() {
    let regles = [regle("sonde", AccessMode::Enforce)];
    let dehors = Jugement::Dehors(String::from("sonde"), AccessMode::Enforce);
    for nom in [
        "sonde",
        "sonde@example.com",
        "SONDE@EXAMPLE.COM",
        "alertes@example.com",
        "ALERTES@example.com",
    ] {
        let juge = |source| juger(Some(&regles), &comptes(), nom.as_bytes(), source);
        assert_eq!(juge(Some(DEHORS)), dehors, "{nom}");
        assert_eq!(juge(Some(DEDANS)), Jugement::Permise, "{nom}");
        // La même IPv4, telle qu'une écoute en `[::]` la voit.
        let mappee = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 9];
        assert_eq!(juge(Some(Source::V6(mappee))), Jugement::Permise, "{nom}");
        // SANS SOURCE CONNUE, UN COMPTE RESTREINT SE REFUSE.
        assert_eq!(juge(None), dehors, "{nom}");
    }
    // Un autre compte n'est pas concerné, même sans source.
    for source in [Some(DEHORS), None] {
        assert_eq!(
            juger(Some(&regles), &comptes(), b"jean", source),
            Jugement::Permise
        );
    }
    // Une règle vaut encore pour un jeton dont le compte vient de disparaître.
    assert_eq!(juger(Some(&regles), &[], b"sonde", Some(DEHORS)), dehors);
}

/// Deux comptes qui répondent au même nom : la règle qui refuse l'emporte, d'où
/// qu'elle vienne dans le fichier.
#[test]
fn la_plus_stricte_des_regles_vaut() {
    let ambigus = [
        compte("jean", &["sonde"]),
        compte("sonde", &["sonde@example.com"]),
    ];
    for regles in [
        [
            regle("jean", AccessMode::Observe),
            regle("sonde", AccessMode::Enforce),
        ],
        [
            regle("sonde", AccessMode::Enforce),
            regle("jean", AccessMode::Observe),
        ],
    ] {
        assert_eq!(
            juger(Some(&regles), &ambigus, b"sonde", Some(DEHORS)),
            Jugement::Dehors(String::from("sonde"), AccessMode::Enforce)
        );
    }
}

/// La forme qu'un exploitant filtre. La changer casse ses alertes.
#[test]
fn la_ligne_du_journal_a_une_forme_stable() {
    let refus = ligne("sonde", "198.51.100.9", "imap", true);
    assert!(
        refus.contains(
            "ALERTE adresse-non-permise compte=\"sonde\" source=198.51.100.9 preuve=imap \
             suite=refusee"
        ),
        "{refus}"
    );
    let vue = ligne("so\nnde", "2001:db8::7", "session", false);
    assert!(
        vue.contains(
            "AVERTISSEMENT adresse-non-permise compte=\"so\\nnde\" source=2001:db8::7 \
             preuve=session suite=observee"
        ),
        "{vue}"
    );
    assert!(!vue.contains('\n'), "un nom a fabriqué une ligne : {vue}");
}

/// Tout ce qui arrive au fichier pendant que le serveur sert.
#[test]
fn le_fichier_se_suit_en_marche_et_ne_rouvre_rien_en_s_abimant() {
    let atelier = Atelier::nouveau("marche");
    // SANS RÈGLE, personne n'est restreint.
    atelier.poser(&encode_access(&[]).expect("encodable"));
    let acces = Acces::ouvrir(atelier.fichier()).expect("ouvert");
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Passe);

    // Une règle posée prend effet sans redémarrage — d'abord sans refuser.
    let observe = encode_access(&[regle("sonde", AccessMode::Observe)]).expect("encodable");
    atelier.poser(&observe);
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Passe);
    let refuse = encode_access(&[regle("sonde", AccessMode::Enforce)]).expect("encodable");
    atelier.poser(&refuse);
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Adresse);
    assert_eq!(essayer(&acces, "sonde", DEDANS), Issue::Passe);

    // CORROMPU, PUIS DISPARU : les dernières règles lues tiennent.
    atelier.poser(b"n'importe quoi");
    assert!(acces.disponible());
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Adresse);
    assert_eq!(essayer(&acces, "jean", DEHORS), Issue::Passe);
    std::fs::remove_file(atelier.fichier()).expect("effacé");
    attendre();
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Adresse);

    // Relu, il fait de nouveau foi.
    atelier.poser(&encode_access(&[]).expect("encodable"));
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Passe);
}

/// **ILLISIBLE AU DÉMARRAGE, PLUS AUCUN COMPTE N'ENTRE** — on ne sait plus
/// lesquels sont restreints —, et un fichier sain rouvre sans redémarrage.
#[test]
fn illisible_au_demarrage_il_ferme_les_comptes_jusqu_a_se_relire() {
    let atelier = Atelier::nouveau("demarrage");
    // ABSENT, OU LIEN BRISÉ : la configuration le nomme, il devrait être là.
    assert!(
        !Acces::ouvrir(atelier.fichier())
            .expect("ouvert")
            .disponible()
    );
    std::os::unix::fs::symlink(atelier.0.join("ailleurs"), atelier.fichier()).expect("lié");
    assert!(
        !Acces::ouvrir(atelier.fichier())
            .expect("ouvert")
            .disponible()
    );
    std::fs::remove_file(atelier.fichier()).expect("délié");

    std::fs::write(atelier.fichier(), b"n'importe quoi").expect("écrit");
    let acces = Acces::ouvrir(atelier.fichier()).expect("ouvert");
    assert!(!acces.disponible());
    for nom in ["sonde", "jean"] {
        assert_eq!(essayer(&acces, nom, DEDANS), Issue::Illisible);
    }
    // L'effacer ne suffit pas : ce n'est pas un ordre.
    std::fs::remove_file(atelier.fichier()).expect("effacé");
    attendre();
    assert_eq!(essayer(&acces, "jean", DEDANS), Issue::Illisible);

    atelier.poser(&encode_access(&[regle("sonde", AccessMode::Enforce)]).expect("encodable"));
    assert!(acces.disponible());
    assert_eq!(essayer(&acces, "jean", DEHORS), Issue::Passe);
    assert_eq!(essayer(&acces, "sonde", DEDANS), Issue::Passe);
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Adresse);
}

/// **UN `chmod` SUFFIT À RÉPARER**, alors qu'il ne change ni la date, ni la
/// taille, ni le numéro du fichier : tant qu'une panne dure, on relit même un
/// fichier qui n'a pas l'air d'avoir bougé.
#[test]
fn un_droit_de_lecture_rendu_se_voit_sans_que_le_fichier_change() {
    use std::os::unix::fs::PermissionsExt as _;
    let atelier = Atelier::nouveau("droits");
    let octets = encode_access(&[regle("sonde", AccessMode::Enforce)]).expect("encodable");
    ams_fichier::poser(&atelier.fichier(), &octets).expect("posé");
    let permettre = |mode| {
        std::fs::set_permissions(atelier.fichier(), std::fs::Permissions::from_mode(mode))
            .expect("permissions");
    };
    permettre(0o000);
    if std::fs::read(atelier.fichier()).is_ok() {
        eprintln!("SAUTÉ : rien n'est illisible pour le superutilisateur.");
        return;
    }
    let acces = Acces::ouvrir(atelier.fichier()).expect("ouvert");
    assert!(!acces.disponible());
    permettre(0o600);
    attendre();
    assert!(acces.disponible());
    assert_eq!(essayer(&acces, "sonde", DEHORS), Issue::Adresse);
}

#[test]
fn une_regle_sans_compte_se_signale() {
    let atelier = Atelier::nouveau("orpheline");
    let regles = [
        regle("sonde", AccessMode::Observe),
        regle("parti", AccessMode::Enforce),
    ];
    std::fs::write(
        atelier.fichier(),
        encode_access(&regles).expect("encodable"),
    )
    .expect("écrit");
    let acces = Acces::ouvrir(atelier.fichier()).expect("ouvert");
    assert_eq!(acces.sans_compte(&comptes()), ["parti"]);
}
