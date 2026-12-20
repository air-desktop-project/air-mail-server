// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que les commandes `access` font vraiment, contre le binaire.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ams_config::{AccessMode, AccessRule, Delegation, Rights};

struct Atelier {
    racine: PathBuf,
    comptes: String,
    acces: String,
}

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.racine);
    }
}

/// Deux comptes, `sonde` — qui a une adresse — et `jean`.
fn atelier(nom: &str) -> Atelier {
    let racine = std::env::temp_dir().join(format!("ams-acces-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&racine);
    std::fs::create_dir_all(&racine).expect("un répertoire d'essai");
    let atelier = Atelier {
        comptes: racine.join("comptes.bin").display().to_string(),
        acces: racine.join("acces.bin").display().to_string(),
        racine,
    };
    for (login, adresse) in [
        ("sonde", "Alertes@example.com"),
        ("jean", "jean@example.com"),
    ] {
        let arguments = [
            "account",
            "add",
            &atelier.comptes,
            "--login",
            login,
            "--address",
            adresse,
        ];
        outil(&arguments).expect("compte créé");
    }
    atelier
}

/// Lance l'outil : ce qu'il écrit s'il réussit, ce dont il se plaint sinon.
fn outil(arguments: &[&str]) -> Result<String, String> {
    let mut enfant = Command::new(env!("CARGO_BIN_EXE_air-mail-admin"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("l'outil se lance");
    if let Some(flux) = enfant.stdin.as_mut() {
        let _ = flux.write_all(b"secret");
    }
    let fini = enfant.wait_with_output().expect("l'outil finit");
    match fini.status.success() {
        true => Ok(String::from_utf8_lossy(&fini.stdout).into_owned()),
        false => Err(String::from_utf8_lossy(&fini.stderr).into_owned()),
    }
}

impl Atelier {
    /// `access <quoi> <fichier> <reste>` ; `add` reçoit aussi les comptes.
    fn acces(&self, quoi: &str, reste: &[&str]) -> Result<String, String> {
        let mut arguments = vec!["access", quoi, &self.acces];
        if quoi == "add" {
            arguments.extend(["--accounts", &self.comptes]);
        }
        arguments.extend_from_slice(reste);
        outil(&arguments)
    }

    fn regles(&self) -> Vec<AccessRule> {
        ams_config::decode_access(&std::fs::read(&self.acces).expect("lisible")).expect("relu")
    }

    /// Le mode et les réseaux de `sonde`, tels que le fichier les porte.
    fn sonde(&self) -> (AccessMode, Vec<String>) {
        let regles = self.regles();
        let regle = regles
            .iter()
            .find(|regle| regle.login == "sonde")
            .expect("une règle");
        (
            regle.mode,
            regle.networks.iter().map(ToString::to_string).collect(),
        )
    }
}

/// Tout ce qu'un exploitant fait à une règle, dans l'ordre où il le fait.
#[test]
fn une_regle_nait_en_observation_et_se_suit() {
    let atelier = atelier("cycle");
    // Désigné par une de ses adresses, dans une autre casse : la règle porte le
    // NOM du compte.
    let dit = atelier
        .acces(
            "add",
            &[
                "--login",
                "alertes@EXAMPLE.com",
                "--network",
                "192.0.2.0/24",
                "--network",
                "2001:db8::7",
            ],
        )
        .expect("posée");
    assert!(dit.contains("EN OBSERVATION"), "{dit}");
    // UNE ADRESSE SANS PRÉFIXE NE VAUT QUE POUR ELLE-MÊME, en IPv6 aussi.
    assert_eq!(
        atelier.sonde(),
        (
            AccessMode::Observe,
            vec![
                String::from("192.0.2.0/24"),
                String::from("2001:db8::7/128")
            ]
        )
    );
    let mode = std::fs::metadata(&atelier.acces).expect("posé");
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        mode.uid(),
        std::fs::metadata(&atelier.racine).expect("là").uid()
    );

    let dit = atelier.acces("enforce", &["--login", "sonde"]).expect("ok");
    for attendu in ["REFUSE", "SANS `--audit`", "systemctl restart"] {
        assert!(dit.contains(attendu), "{attendu} : {dit}");
    }

    // L'adresse domestique a changé : le mode, lui, ne bouge pas.
    atelier
        .acces(
            "replace",
            &[
                "--login",
                "sonde",
                "--old",
                "2001:db8::7",
                "--new",
                "198.51.100.9",
            ],
        )
        .expect("remplacé");
    atelier
        .acces(
            "add",
            &[
                "--login",
                "sonde",
                "--network",
                "203.0.113.0/24",
                "--network",
                "192.0.2.0/24",
            ],
        )
        .expect("ajouté");
    assert_eq!(
        atelier.sonde(),
        (
            AccessMode::Enforce,
            ["192.0.2.0/24", "198.51.100.9/32", "203.0.113.0/24"]
                .map(String::from)
                .to_vec()
        )
    );
    atelier
        .acces(
            "remove",
            &["--login", "sonde", "--network", "203.0.113.0/24"],
        )
        .expect("retiré");
    atelier.acces("observe", &["--login", "sonde"]).expect("ok");
    assert_eq!(atelier.sonde().0, AccessMode::Observe);

    let dit = atelier.acces("remove", &["--login", "sonde"]).expect("ok");
    assert!(dit.contains("PLUS RESTREINT"), "{dit}");
    assert!(atelier.regles().is_empty());
    let dit = atelier.acces("list", &[]).expect("ok");
    assert!(dit.contains("aucune règle"), "{dit}");
}

/// **UN REFUS N'ÉCRIT RIEN**, et il dit ce qui manque.
#[test]
fn ce_qui_est_mal_dit_se_refuse_sans_toucher_au_fichier() {
    let atelier = atelier("refus");
    atelier
        .acces("add", &["--login", "sonde", "--network", "192.0.2.0/24"])
        .expect("posée");
    let avant = std::fs::read(&atelier.acces).expect("lisible");
    for (quoi, reste, attendu) in [
        (
            "add",
            &["--login", "personne", "--network", "192.0.2.1"][..],
            "aucun compte",
        ),
        ("add", &["--login", "jean"], "--network"),
        ("add", &["--network", "192.0.2.1"], "--login"),
        (
            "add",
            &["--login", "jean", "--network", "192.0.2.7/24"],
            "bits hors",
        ),
        (
            "add",
            &["--login", "jean", "--network", "0.0.0.0/0"],
            "trop court",
        ),
        (
            "add",
            &["--login", "jean", "--network", "chez-moi"],
            "ni une adresse",
        ),
        (
            "add",
            &["--login", "jean", "--network"],
            "attend une valeur",
        ),
        ("add", &["--login", "jean", "--login", "jean"], "deux fois"),
        ("enforce", &["--login", "jean"], "aucune règle"),
        (
            "enforce",
            &["--login", "sonde", "--network", "192.0.2.1"],
            "pas de sens",
        ),
        (
            "replace",
            &["--login", "sonde", "--old", "192.0.2.0/24"],
            "--new",
        ),
        (
            "replace",
            &[
                "--login",
                "sonde",
                "--old",
                "192.0.2.9",
                "--new",
                "192.0.2.8",
            ],
            "pas un réseau",
        ),
        (
            "remove",
            &["--login", "sonde", "--network", "192.0.2.9"],
            "pas un réseau",
        ),
        (
            "remove",
            &["--login", "sonde", "--network", "192.0.2.0/24"],
            "dernier réseau",
        ),
        (
            "add",
            &["--login", "jean", "--network", "2002::/16"],
            "toute l'IPv4",
        ),
        (
            "observe",
            &["--login", "sonde", "--cut-recent"],
            "pas de sens",
        ),
        (
            "enforce",
            &["--login", "sonde", "--audit", "/nulle/part"],
            "/nulle/part",
        ),
        ("init", &[], "existe déjà"),
        ("set", &["--login", "sonde"], "n'existe pas"),
    ] {
        let plainte = atelier.acces(quoi, reste).expect_err("refusé");
        assert!(plainte.contains(attendu), "{quoi} {reste:?} : {plainte}");
    }
    assert_eq!(std::fs::read(&atelier.acces).expect("lisible"), avant);

    // Un fichier qu'on ne sait pas lire ne s'écrase pas.
    std::fs::write(&atelier.acces, b"autre chose").expect("écrit");
    let commande = ["--login", "sonde", "--network", "192.0.2.1"];
    let plainte = atelier.acces("add", &commande).expect_err("refusé");
    assert_eq!(std::fs::read(&atelier.acces).expect("là"), b"autre chose");
    // Il dit comment s'en sortir, et ce qu'il dit marche.
    assert!(plainte.contains("access init") && plainte.contains("mv "));
    assert!(atelier.acces("init", &[]).is_err());
    let neuf = atelier.racine.join("neuf.bin").display().to_string();
    let a_cote = |quoi: &str, reste: &[&str]| {
        outil(&[&["access", quoi, &neuf][..], reste].concat()).expect("fait")
    };
    a_cote("init", &[]);
    a_cote(
        "add",
        &[&["--accounts", atelier.comptes.as_str()][..], &commande].concat(),
    );
    a_cote("enforce", &["--login", "sonde"]);
    std::fs::rename(&neuf, &atelier.acces).expect("posé");
    assert_eq!(atelier.sonde().0, AccessMode::Enforce);
}

/// Le serveur veut ce fichier dès que la configuration le nomme : `init` le
/// crée sans règle, et `config write` prévient s'il manque.
#[test]
fn un_fichier_sans_regle_se_cree_avant_d_etre_nomme() {
    let atelier = atelier("init");
    let configuration = atelier.racine.join("ams.conf").display().to_string();
    let ecrire = || {
        let fini = Command::new(env!("CARGO_BIN_EXE_air-mail-admin"))
            .args(["config", "write", &configuration, "--domain"])
            .args(["mx.example.com", "--access", &atelier.acces])
            .output()
            .expect("l'outil se lance");
        let dit = String::from_utf8_lossy(&fini.stderr).into_owned();
        assert!(fini.status.success(), "{dit}");
        dit
    };
    assert!(ecrire().contains("access init"));
    let dit = outil(&["config", "show", &configuration]).expect("ok");
    assert!(dit.contains("INTROUVABLE"), "{dit}");

    // Un lien brisé n'est pas une absence.
    let ailleurs = atelier.racine.join("ailleurs");
    std::os::unix::fs::symlink(&ailleurs, &atelier.acces).expect("lié");
    let reseau = ["--login", "sonde", "--network", "192.0.2.1"];
    assert!(atelier.acces("init", &[]).is_err());
    assert!(atelier.acces("add", &reseau).is_err());
    std::fs::remove_file(&atelier.acces).expect("délié");

    atelier.acces("init", &[]).expect("créé");
    assert!(atelier.regles().is_empty());
    assert!(!ecrire().contains("access init"));
    let dit = outil(&["config", "show", &configuration]).expect("ok");
    assert!(!dit.contains("INTROUVABLE"), "{dit}");
}

/// Un journal d'audit : une ligne par source, la plus récente en dernier.
fn journal(atelier: &Atelier, login: &str, lignes: &[(u64, &str, &str)]) -> String {
    let audit = atelier.racine.join("audit");
    std::fs::create_dir_all(&audit).expect("créé");
    let texte: String = lignes
        .iter()
        .map(|(quand, evenement, source)| {
            format!(
                "{{\"at\":{quand},\"event\":\"{evenement}\",\"source\":\"{source}\",\
                 \"device\":null,\"detail\":\"imap\"}}\n"
            )
        })
        .collect();
    std::fs::write(audit.join(format!("{login}.jsonl")), texte).expect("écrit");
    audit.display().to_string()
}

/// Maintenant, et il y a quarante jours.
fn dates() -> (u64, u64) {
    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("après 1970")
        .as_secs();
    (maintenant, maintenant.saturating_sub(40 * 24 * 3_600))
}

/// **`enforce` REGARDE AVANT D'AGIR** : une machine vue ce mois-ci et qu'on
/// couperait arrête tout, à moins de dire qu'on le sait.
#[test]
fn enforce_ne_coupe_pas_une_source_recente_sans_qu_on_le_dise() {
    let atelier = atelier("couper");
    atelier
        .acces("add", &["--login", "sonde", "--network", "192.0.2.0/24"])
        .expect("posée");
    let (maintenant, ancien) = dates();
    let enforce = |audit: &str, reste: &[&str]| {
        let debut = ["--login", "sonde", "--audit", audit];
        atelier.acces("enforce", &[&debut[..], reste].concat())
    };

    // Vue en observation seulement : c'est bien une machine qui entre.
    let audit = journal(
        &atelier,
        "sonde",
        &[
            (maintenant, "session.opened", "192.0.2.5"),
            (maintenant, "address.observed", "198.51.100.9"),
        ],
    );
    let plainte = enforce(&audit, &[]).expect_err("refusé");
    assert!(
        plainte.contains("198.51.100.9") && plainte.contains("--cut-recent"),
        "{plainte}"
    );
    assert!(!plainte.contains("192.0.2.5"), "{plainte}");
    assert_eq!(atelier.sonde().0, AccessMode::Observe);
    let dit = enforce(&audit, &["--cut-recent"]).expect("voulu");
    assert!(dit.contains("198.51.100.9  NON PERMISE"), "{dit}");
    assert_eq!(atelier.sonde().0, AccessMode::Enforce);
    atelier.acces("observe", &["--login", "sonde"]).expect("ok");

    // Au-delà de dix, on dit combien on en tait.
    let sources: Vec<String> = (1..=13).map(|n| format!("198.51.100.{n}")).collect();
    let mut lignes: Vec<_> = sources
        .iter()
        .map(|source| (maintenant, "session.opened", source.as_str()))
        .collect();
    let audit = journal(&atelier, "sonde", &lignes);
    let plainte = enforce(&audit, &[]).expect_err("refusé");
    assert!(plainte.contains("et 3 autre(s)"), "{plainte}");

    // Vieille de quarante jours, ou refusée : elle se montre ou se tait, et
    // n'arrête rien.
    for ligne in &mut lignes {
        ligne.0 = ancien;
    }
    lignes.push((maintenant, "address.refused", "203.0.113.6"));
    let audit = journal(&atelier, "sonde", &lignes);
    let dit = enforce(&audit, &[]).expect("rien de récent");
    assert!(dit.contains("et 3 autre(s), dont 3 NON"), "{dit}");
    assert!(!dit.contains("203.0.113.6"), "{dit}");
}

/// Remplacer la seule adresse d'où le compte se connecte se dit.
#[test]
fn replace_previent_quand_plus_rien_de_recent_n_entre() {
    let atelier = atelier("remplacer");
    let reseaux = ["--network", "192.0.2.5", "--network", "192.0.2.6"];
    atelier
        .acces("add", &[&["--login", "sonde"][..], &reseaux].concat())
        .expect("posée");
    let (maintenant, _) = dates();
    let mut lignes = vec![
        (maintenant, "session.opened", "192.0.2.5"),
        (maintenant, "session.opened", "192.0.2.6"),
    ];
    let remplacer = |audit: &str, ancien: &str, nouveau: &str| {
        let debut = ["--login", "sonde", "--audit", audit, "--old", ancien];
        atelier
            .acces("replace", &[&debut[..], &["--new", nouveau]].concat())
            .expect("remplacé")
    };
    let audit = journal(&atelier, "sonde", &lignes);
    let dit = remplacer(&audit, "192.0.2.5", "198.51.100.9");
    assert!(!dit.contains("ATTENTION"), "{dit}");
    let dit = remplacer(&audit, "192.0.2.6", "198.51.100.8");
    assert!(dit.contains("ATTENTION"), "{dit}");
    // La machine a déjà été vue à sa nouvelle adresse : rien à dire.
    lignes.push((maintenant, "address.observed", "198.51.100.7"));
    let audit = journal(&atelier, "sonde", &lignes);
    remplacer(&audit, "198.51.100.8", "192.0.2.6");
    let dit = remplacer(&audit, "192.0.2.6", "198.51.100.7");
    assert!(!dit.contains("ATTENTION"), "{dit}");
}

/// Ce qui empêche de passer à `enforce` en oubliant une machine : d'où le
/// compte s'est déjà connecté. Les refus, eux, ne sont pas des connexions.
#[test]
fn les_sources_passees_se_confrontent_a_la_regle() {
    let atelier = atelier("sources");
    let audit = atelier.racine.join("audit");
    std::fs::create_dir(&audit).expect("créé");
    let ligne = |evenement: &str, source: &str| {
        format!("{{\"at\":1,\"event\":\"{evenement}\",\"source\":{source},\"detail\":\"imap\"}}\n")
    };
    let journal = [
        ligne("session.opened", r#""198.51.100.9""#),
        ligne("session.opened", r#""192.0.2.5""#),
        ligne("auth.refused", r#""203.0.113.6""#),
        ligne("session.opened", "null"),
        ligne("session.opened", r#""192.0.2.5""#),
    ]
    .concat();
    std::fs::write(audit.join("sonde.jsonl"), journal).expect("écrit");
    let audit = audit.display().to_string();
    let dit = atelier
        .acces(
            "add",
            &[
                "--login",
                "sonde",
                "--network",
                "192.0.2.0/24",
                "--audit",
                &audit,
            ],
        )
        .expect("posée");
    let sources: Vec<&str> = dit
        .lines()
        .filter_map(|ligne| ligne.strip_prefix("    "))
        .collect();
    assert_eq!(sources, ["192.0.2.5  permise", "198.51.100.9  NON PERMISE"]);
    let dit = atelier
        .acces(
            "add",
            &[
                "--login",
                "jean",
                "--network",
                "192.0.2.0/24",
                "--audit",
                &audit,
            ],
        )
        .expect("posée");
    assert!(dit.contains("aucune connexion"), "{dit}");
}

/// Une boîte restreinte reste atteignable par ses délégués, et `list` le dit ;
/// un compte retiré emporte sa règle.
#[test]
fn les_delegues_se_nomment_et_la_regle_part_avec_son_compte() {
    let atelier = atelier("delegues");
    let delegations = atelier.racine.join("delegations.bin");
    let tenues = [Delegation {
        delegate: String::from("jean"),
        owner: String::from("sonde"),
        rights: Rights::READ,
    }];
    let octets = ams_config::encode_delegations(&tenues).expect("encodable");
    std::fs::write(&delegations, octets).expect("écrit");
    let delegations = delegations.display().to_string();
    let reseau = ["--network", "192.0.2.0/24"];
    atelier
        .acces("add", &[&["--login", "sonde"][..], &reseau].concat())
        .expect("posée");
    let dit = atelier
        .acces("list", &["--delegations", &delegations])
        .expect("ok");
    assert!(dit.contains("`jean` (SANS RESTRICTION)"), "{dit}");
    atelier
        .acces("add", &[&["--login", "jean"][..], &reseau].concat())
        .expect("posée");
    let dit = atelier
        .acces("list", &["--login", "sonde", "--delegations", &delegations])
        .expect("ok");
    assert!(dit.contains("`jean` (observe)"), "{dit}");

    let retirer = |nom: &str| {
        outil(&[
            "account",
            "remove",
            &atelier.comptes,
            "--login",
            nom,
            "--access",
            &atelier.acces,
        ])
    };
    assert!(
        retirer("sonde")
            .expect("ok")
            .contains("règle de `sonde` retirée")
    );
    let noms: Vec<String> = atelier
        .regles()
        .into_iter()
        .map(|regle| regle.login)
        .collect();
    assert_eq!(noms, ["jean"]);
}

/// **UN JOURNAL AU NOM D'UNE ADRESSE NE SE TAIT PAS** : attribué, il compte ;
/// sinon, il arrête `enforce` s'il porte une source qu'on couperait.
#[test]
fn un_journal_au_nom_d_une_adresse_compte_ou_se_signale() {
    let atelier = atelier("adresse");
    atelier
        .acces("add", &["--login", "sonde", "--network", "192.0.2.0/24"])
        .expect("posée");
    let (maintenant, _) = dates();
    let ailleurs = [(maintenant, "session.opened", "198.51.100.9")];
    let permise = [(maintenant, "session.opened", "192.0.2.5")];
    let audit = journal(&atelier, "ALERTES@example.com.1", &ailleurs);
    let comptes = atelier.comptes.clone();
    let enforce = |reste: &[&str]| {
        let debut = ["--login", "sonde", "--audit", &audit];
        atelier.acces("enforce", &[&debut[..], reste].concat())
    };

    // Sans les comptes, on ne sait pas de qui il est ; avec eux, si.
    let plainte = enforce(&[]).expect_err("refusé");
    assert!(
        plainte.contains("ALERTES@example.com.1.jsonl") && plainte.contains("--accounts"),
        "{plainte}"
    );
    let plainte = enforce(&["--accounts", &comptes]).expect_err("refusé");
    assert!(plainte.contains("198.51.100.9"), "{plainte}");
    assert_eq!(atelier.sonde().0, AccessMode::Observe);
    let dit = enforce(&["--cut-recent"]).expect("voulu");
    assert!(dit.contains("NON ATTRIBUÉS"), "{dit}");
    let dit = atelier
        .acces(
            "observe",
            &[
                "--login",
                "sonde",
                "--audit",
                &audit,
                "--accounts",
                &comptes,
            ],
        )
        .expect("ok");
    assert!(dit.contains("198.51.100.9  NON PERMISE"), "{dit}");

    // Celui d'un autre compte ne regarde pas celui-ci ; celui d'une adresse que
    // plus personne ne porte, peut-être.
    journal(&atelier, "ALERTES@example.com.1", &permise);
    journal(&atelier, "jean@example.com", &ailleurs);
    enforce(&["--accounts", &comptes]).expect("rien à couper");
    journal(&atelier, "ancienne@example.com", &ailleurs);
    let plainte = enforce(&["--accounts", &comptes]).expect_err("refusé");
    assert!(
        plainte.contains("ancienne@example.com.jsonl") && !plainte.contains("jean@"),
        "{plainte}"
    );
    // Sans rien à couper, il se signale et n'arrête rien.
    journal(&atelier, "ancienne@example.com", &permise);
    let dit = enforce(&["--accounts", &comptes]).expect("rien à couper");
    assert!(dit.contains("ancienne@example.com.jsonl"), "{dit}");
}

/// **UN NOM DE COMPTE N'EST PAS L'ADRESSE D'UN AUTRE**, dans les deux sens, et
/// un refus ne change rien.
#[test]
fn un_nom_de_compte_n_est_pas_l_adresse_d_un_autre() {
    let atelier = atelier("homonyme");
    let ajouter = |login: &str, adresse: &str| {
        let compte = ["account", "add", &atelier.comptes, "--login", login];
        outil(&[&compte[..], &["--address", adresse]].concat())
    };
    ajouter("paul@example.com", "paul@example.com").expect("son propre nom");
    let avant = std::fs::read(&atelier.comptes).expect("lisible");
    for (login, adresse) in [
        ("Jean@example.com", "autre@example.com"),
        ("sonde", "PAUL@example.com"),
    ] {
        let plainte = ajouter(login, adresse).expect_err("refusé");
        assert!(plainte.contains("RIEN N'EST CHANGÉ"), "{plainte}");
    }
    assert_eq!(std::fs::read(&atelier.comptes).expect("lisible"), avant);
}
