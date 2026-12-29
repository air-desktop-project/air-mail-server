// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les essais des suites, du magasin jusqu'à la remise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ams_auth::Account;
use ams_loop_tokio::{Delivery as _, Origin, Provenance};
use ams_suites::regles::{Periode, Renvoi, Repondeur, Texte};

use super::{Genre, Suites, sans_return_path};
use crate::delivery::{Boites, MaildirDelivery};

/// Un répertoire qui s'efface quand l'essai finit.
struct Ephemere(PathBuf);

impl Ephemere {
    fn neuf() -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| depuis.as_nanos());
        let chemin = std::env::temp_dir().join(format!(
            "ams-suites-{unique}-{:?}",
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&chemin).expect("créable");
        Self(chemin)
    }
}

impl Drop for Ephemere {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Des suites vides, sur des fichiers de ce répertoire, avec leur journal.
fn suites(racine: &Path) -> Arc<Suites> {
    let journal = crate::audit::Audit::ouvrir(racine.join("suites-journal")).expect("ouvrable");
    Arc::new(
        Suites::ouvrir(racine.join("regles"), racine.join("memoire"))
            .expect("absents : vides")
            .avec_journal(journal),
    )
}

/// Un répondeur actif, sans période.
fn repondeur() -> Repondeur {
    Repondeur {
        actif: true,
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from("Absente"),
            corps: String::from("Je reviens lundi."),
        },
        ..Repondeur::eteint()
    }
}

/// Un renvoi actif vers ces destinations.
fn renvoi(destinations: &[&str]) -> Renvoi {
    Renvoi {
        actif: true,
        destinations: destinations.iter().map(|d| (*d).to_string()).collect(),
        ..Renvoi::eteint()
    }
}

/// Deux comptes d'ici, `marie` et `jean`, leurs boîtes, et une file.
struct Serveur {
    boites: Arc<Boites>,
    comptes: Arc<crate::comptes::Comptes>,
    suites: Arc<Suites>,
    racine: PathBuf,
}

impl Serveur {
    fn monter(racine: &Path) -> Self {
        let mut carte = BTreeMap::new();
        for login in ["marie", "jean"] {
            let boite = ams_store::Maildir::open(
                racine.join(login),
                b"mail.example.com",
                ams_store::fresh_uid_validity(),
            )
            .expect("ouvrable");
            carte.insert(String::from(login), Arc::new(boite));
        }
        let comptes = Arc::new(crate::comptes::Comptes::new(
            racine.join("comptes.bin"),
            ["marie", "jean"]
                .iter()
                .map(|login| Account {
                    login: (*login).to_string(),
                    hash: String::new(),
                    addresses: vec![format!("{login}@example.com")],
                })
                .collect(),
        ));
        let boites = Arc::new(Boites::new(
            carte,
            racine.to_path_buf(),
            b"mail.example.com".to_vec(),
            Arc::clone(&comptes),
        ));
        std::fs::create_dir_all(racine.join("file")).expect("dossier");
        Self {
            boites,
            comptes,
            suites: suites(racine),
            racine: racine.to_path_buf(),
        }
    }

    /// Une remise de ce serveur, avec ses suites et sa file.
    fn remise(&self) -> MaildirDelivery {
        MaildirDelivery::new(
            Arc::clone(&self.boites),
            Arc::clone(&self.comptes),
            Arc::new(crate::incidents::Incidents::new()),
        )
        .avec_domaines(Arc::new(vec![String::from("example.com")]))
        .avec_file(
            ams_loop_tokio::Spool::new(
                self.racine.join("file"),
                ams_queue::Backoff::DEFAULT,
                String::from("mail.example.com"),
                String::from("postmaster@example.com"),
            ),
            1_048_576,
        )
        .avec_suites(Arc::clone(&self.suites), 1_048_576)
    }

    /// Remet ce message du dehors, de ce chemin de retour, à ce destinataire.
    fn recevoir(&self, retour: Option<&str>, vers: &str, message: &str, authentifie: bool) {
        let mut remise = self.remise();
        remise.begin(retour.map(str::as_bytes), Origin::Transit);
        remise.provenance(Provenance {
            authenticated_return_path: authentifie,
            dmarc_spoofed: false,
        });
        remise.add_recipient(vers.as_bytes()).expect("d'ici");
        remise.append(message.as_bytes()).expect("écrit");
        remise.finish().expect("remis");
    }

    /// Les messages de la boîte de réception de ce compte, lus sur le disque.
    fn boite(&self, login: &str) -> Vec<String> {
        let mut chemins = Vec::new();
        for sous in ["new", "cur"] {
            if let Ok(entrees) = std::fs::read_dir(self.racine.join(login).join(sous)) {
                chemins.extend(entrees.filter_map(Result::ok).map(|entree| entree.path()));
            }
        }
        chemins.sort();
        chemins
            .iter()
            .map(|chemin| std::fs::read_to_string(chemin).expect("lisible"))
            .collect()
    }

    /// Les messages en file sortante.
    fn en_file(&self) -> Vec<String> {
        let mut noms: Vec<_> = std::fs::read_dir(self.racine.join("file"))
            .expect("lisible")
            .filter_map(Result::ok)
            .map(|entree| entree.path())
            .filter(|chemin| chemin.extension().is_some_and(|ext| ext == "eml"))
            .collect();
        noms.sort();
        noms.iter()
            .map(|chemin| std::fs::read_to_string(chemin).expect("lisible"))
            .collect()
    }

    /// Le journal des suites de ce compte, attendu jusqu'à ce qu'il ait
    /// `combien` lignes.
    fn journal(&self, login: &str, combien: usize) -> Vec<String> {
        let journal = self.suites.journal().expect("tenu");
        for _ in 0..200 {
            let lignes = journal.lire(login, 100);
            if lignes.len() >= combien {
                return lignes
                    .iter()
                    .map(|ligne| String::from_utf8_lossy(ligne).into_owned())
                    .collect();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("le journal de `{login}` n'a pas atteint {combien} lignes");
    }
}

/// Un message ordinaire de ce correspondant.
fn message(de: &str, a: &str, sujet: &str) -> String {
    format!(
        "From: {de}\r\nTo: {a}\r\nSubject: {sujet}\r\nMessage-ID: <m1@example.org>\r\n\r\nBonjour.\r\n"
    )
}

// ── LE MAGASIN ─────────────────────────────────────────────────────────────

/// **UNE RÈGLE POSÉE SE RELIT APRÈS UN REDÉMARRAGE**, et un compte qui n'a
/// plus rien perd son enregistrement.
#[test]
fn les_regles_survivent_au_redemarrage() {
    let temporaire = Ephemere::neuf();
    let premieres = suites(&temporaire.0);
    let posees = premieres
        .modifier("marie", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");
    assert!(posees.repondeur.is_some());
    assert_eq!(premieres.combien(), 1);

    let relues = Suites::ouvrir(temporaire.0.join("regles"), temporaire.0.join("memoire"))
        .expect("relisible");
    assert_eq!(relues.regles("marie").repondeur, Some(repondeur()));
    assert!(relues.en_vigueur("marie", 10).is_some());
    assert!(relues.en_vigueur("jean", 10).is_none(), "jean n'a rien");

    relues
        .modifier("marie", |regles| regles.repondeur = None)
        .expect("retiré");
    assert_eq!(
        relues.combien(),
        0,
        "un compte sans règle n'a pas d'enregistrement"
    );
}

/// **UN MAGASIN ILLISIBLE EMPÊCHE DE DÉMARRER**, plutôt que de faire croire
/// qu'aucun renvoi n'est posé.
#[test]
fn un_magasin_illisible_est_refuse() {
    let temporaire = Ephemere::neuf();
    std::fs::write(temporaire.0.join("regles"), b"pas du capnp").expect("écrit");
    let erreur = Suites::ouvrir(temporaire.0.join("regles"), temporaire.0.join("memoire"))
        .expect_err("refusé");
    assert!(erreur.contains("regles"), "{erreur}");

    // Un chemin qui n'est pas un fichier ne se lit pas non plus.
    std::fs::create_dir_all(temporaire.0.join("dossier")).expect("créé");
    assert!(Suites::ouvrir(temporaire.0.join("dossier"), temporaire.0.join("memoire")).is_err());
}

/// Une règle hors période n'est pas en vigueur.
#[test]
fn une_regle_hors_periode_ne_vaut_pas() {
    let temporaire = Ephemere::neuf();
    let suites = suites(&temporaire.0);
    suites
        .modifier("marie", |regles| {
            regles.renvoi = Some(Renvoi {
                periode: Periode {
                    debut: Some(100),
                    fin: Some(200),
                },
                ..renvoi(&["jean@example.com"])
            });
        })
        .expect("posé");
    assert!(suites.en_vigueur("marie", 50).is_none());
    assert!(suites.en_vigueur("marie", 150).is_some());
    assert!(
        suites.en_vigueur("marie", 200).is_none(),
        "la fin est exclue"
    );
}

// ── LA MÉMOIRE ET LES DÉBITS ───────────────────────────────────────────────

/// **UN CORRESPONDANT SERVI L'EST UNE FOIS PAR INTERVALLE**, et la mémoire
/// garde au plus ses mille plus récents.
#[test]
fn la_memoire_se_souvient_et_s_oublie() {
    let temporaire = Ephemere::neuf();
    let suites = suites(&temporaire.0);
    suites.se_souvenir("marie", "bob@example.org", 1_000);
    assert!(suites.deja_repondu("marie", "bob@example.org", 500));
    assert!(!suites.deja_repondu("marie", "bob@example.org", 1_001));
    assert!(!suites.deja_repondu("jean", "bob@example.org", 0));

    for rang in 0..ams_suites::regles::MEMOIRE_PAR_COMPTE {
        let quand = u64::try_from(rang).expect("tient").saturating_add(2_000);
        suites.se_souvenir("marie", &format!("c{rang}@example.org"), quand);
    }
    assert!(
        !suites.deja_repondu("marie", "bob@example.org", 0),
        "le plus ancien est chassé"
    );
    assert!(suites.deja_repondu("marie", "c999@example.org", 0));

    // Un souvenir plus vieux que le plus long intervalle part de lui-même.
    let loin = 2_000_u64.saturating_add(40 * 86_400);
    suites.se_souvenir("jean", "eve@example.org", loin);
    assert!(!suites.deja_repondu("marie", "c999@example.org", 0));

    suites.oublier_les_correspondants("jean");
    assert!(!suites.deja_repondu("jean", "eve@example.org", 0));
    // Oublier qui n'a rien ne change rien.
    suites.oublier_les_correspondants("personne");
}

/// **UN DÉBIT SE COMPTE PAR HEURE, PAR COMPTE ET PAR GENRE.**
#[test]
fn le_debit_se_tient_a_l_heure() {
    let temporaire = Ephemere::neuf();
    let suites = suites(&temporaire.0);
    for _ in 0..ams_suites::regles::REPONSES_PAR_HEURE {
        assert!(suites.prendre("marie", Genre::Reponse, 10));
    }
    assert!(
        !suites.prendre("marie", Genre::Reponse, 10),
        "plafond atteint"
    );
    assert!(
        suites.prendre("marie", Genre::Renvoi, 10),
        "l'autre genre a son propre seau"
    );
    assert!(
        suites.prendre("jean", Genre::Reponse, 10),
        "l'autre compte aussi"
    );
    assert!(
        suites.prendre("marie", Genre::Reponse, 3_610),
        "une heure plus tard, ça repart"
    );
}

/// Le `Return-Path:` de tête se retire d'un message renvoyé, et rien d'autre.
#[test]
fn le_return_path_se_retire() {
    assert_eq!(
        sans_return_path(b"Return-Path: <a@b>\r\nX: 1\r\n"),
        b"X: 1\r\n"
    );
    assert_eq!(sans_return_path(b"X: 1\r\n"), b"X: 1\r\n");
    assert_eq!(
        sans_return_path(b"Return-Path: <a@b>"),
        b"Return-Path: <a@b>"
    );
}

// ── LA REMISE ──────────────────────────────────────────────────────────────

/// **UN CORRESPONDANT D'ICI REÇOIT LA RÉPONSE, UNE SEULE FOIS**, dans sa
/// boîte, et le journal des suites le dit.
#[tokio::test(flavor = "multi_thread")]
async fn le_repondeur_repond_une_fois_a_un_collegue() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");

    let recu = message("jean@example.com", "marie@example.com", "Question");
    serveur.recevoir(Some("jean@example.com"), "marie@example.com", &recu, true);
    serveur.recevoir(Some("jean@example.com"), "marie@example.com", &recu, true);

    let chez_jean = serveur.boite("jean");
    assert_eq!(
        chez_jean.len(),
        1,
        "une réponse par correspondant : {chez_jean:?}"
    );
    let reponse = &chez_jean[0];
    assert!(
        reponse.contains("Auto-Submitted: auto-replied\r\n"),
        "{reponse}"
    );
    assert!(
        reponse.contains("In-Reply-To: <m1@example.org>\r\n"),
        "{reponse}"
    );
    assert!(
        reponse.contains("From: <marie@example.com>\r\n"),
        "{reponse}"
    );
    assert_eq!(
        serveur.boite("marie").len(),
        2,
        "les deux messages sont remis"
    );
    assert!(
        serveur.en_file().is_empty(),
        "rien ne sort pour un collègue"
    );

    let lignes = serveur.journal("marie", 2);
    assert!(
        lignes.iter().any(|l| l.contains("\"vacation.replied\"")),
        "{lignes:?}"
    );
    assert!(
        lignes
            .iter()
            .any(|l| l.contains("\"vacation.skipped\"") && l.contains("\"already-replied\"")),
        "{lignes:?}"
    );

    // **LA RÉPONSE NE DÉCLENCHE PAS LE RÉPONDEUR DE JEAN** : elle n'est pas
    // passée par la remise.
    serveur
        .suites
        .modifier("jean", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");
    serveur.recevoir(
        Some("bob@example.org"),
        "marie@example.com",
        &message("bob@example.org", "marie@example.com", "Autre"),
        true,
    );
    assert_eq!(serveur.boite("jean").len(), 1);
}

/// **UN CORRESPONDANT DU DEHORS REÇOIT LA RÉPONSE PAR LA FILE**, sous
/// l'enveloppe du compte.
#[tokio::test(flavor = "multi_thread")]
async fn le_repondeur_repond_au_dehors_par_la_file() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");
    let recu = message("bob@example.org", "marie@example.com", "Bonjour");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &recu, true);

    let partis = serveur.en_file();
    assert_eq!(partis.len(), 1, "{partis:?}");
    assert!(
        partis[0].contains("To: <bob@example.org>\r\n"),
        "{}",
        partis[0]
    );
    let enveloppes: Vec<String> = std::fs::read_dir(temporaire.0.join("file"))
        .expect("lisible")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "enveloppe"))
        .map(|e| std::fs::read_to_string(e.path()).expect("lisible"))
        .collect();
    assert!(
        enveloppes.iter().any(|e| e.contains("marie@example.com")),
        "le chemin de retour est le compte : {enveloppes:?}"
    );
}

/// **UN CHEMIN DE RETOUR NON AUTHENTIFIÉ NE REÇOIT RIEN**, ni une liste, ni
/// l'enveloppe vide.
#[tokio::test(flavor = "multi_thread")]
async fn le_repondeur_se_tait_quand_il_le_doit() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");
    let recu = message("bob@example.org", "marie@example.com", "Bonjour");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &recu, false);
    serveur.recevoir(None, "marie@example.com", &recu, true);
    let liste = format!("List-Id: <liste.example.org>\r\n{recu}");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &liste, true);

    assert!(serveur.en_file().is_empty(), "rien ne doit partir");
    let lignes = serveur.journal("marie", 3);
    for code in ["unauthenticated-sender", "null-sender", "list"] {
        assert!(
            lignes.iter().any(|l| l.contains(&format!("\"{code}\""))),
            "{code} : {lignes:?}"
        );
    }
}

/// **LE RENVOI FAIT SUIVRE CHEZ UN COLLÈGUE**, garde la copie, porte la trace,
/// et laisse de côté ce qui est sensible.
#[tokio::test(flavor = "multi_thread")]
async fn le_renvoi_fait_suivre_et_garde_la_copie() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| {
            regles.renvoi = Some(renvoi(&["jean@example.com"]))
        })
        .expect("posé");
    let recu = message("bob@example.org", "marie@example.com", "Devis");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &recu, false);

    let chez_jean = serveur.boite("jean");
    assert_eq!(chez_jean.len(), 1);
    assert!(
        chez_jean[0].starts_with("X-AMS-Forwarded: <marie@example.com>\r\n"),
        "{}",
        chez_jean[0]
    );
    assert!(chez_jean[0].contains("Subject: Devis\r\n"));
    assert!(!chez_jean[0].contains("Return-Path:"), "{}", chez_jean[0]);
    assert_eq!(serveur.boite("marie").len(), 1, "la copie reste");

    let sensible = message(
        "bob@example.org",
        "marie@example.com",
        "Votre code de connexion",
    );
    serveur.recevoir(
        Some("bob@example.org"),
        "marie@example.com",
        &sensible,
        false,
    );
    assert_eq!(serveur.boite("jean").len(), 1, "un code ne se renvoie pas");
    let lignes = serveur.journal("marie", 2);
    assert!(
        lignes
            .iter()
            .any(|l| l.contains("\"forwarding.forwarded\"")),
        "{lignes:?}"
    );
    assert!(
        lignes.iter().any(|l| l.contains("\"sensitive\"")),
        "{lignes:?}"
    );
}

/// **LE RENVOI AU-DEHORS ATTEND L'OUVERTURE DE L'ADMINISTRATION.**
#[tokio::test(flavor = "multi_thread")]
async fn le_renvoi_externe_attend_qu_on_l_ouvre() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| {
            regles.renvoi = Some(renvoi(&["alice@example.net"]))
        })
        .expect("posé");
    let recu = message("bob@example.org", "marie@example.com", "Devis");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &recu, false);
    assert!(serveur.en_file().is_empty());
    let lignes = serveur.journal("marie", 1);
    assert!(
        lignes.iter().any(|l| l.contains("\"external-closed\"")),
        "{lignes:?}"
    );

    serveur
        .suites
        .modifier("marie", |regles| regles.renvoi_externe_permis = true)
        .expect("ouvert");
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &recu, false);
    let partis = serveur.en_file();
    assert_eq!(partis.len(), 1);
    assert!(partis[0].starts_with("X-AMS-Forwarded: <marie@example.com>\r\n"));
}

/// **UN MESSAGE QUI A DÉJÀ ÉTÉ RENVOYÉ PAR CE COMPTE NE REPART PAS.**
#[tokio::test(flavor = "multi_thread")]
async fn un_renvoi_ne_boucle_pas() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| {
            regles.renvoi = Some(renvoi(&["jean@example.com"]))
        })
        .expect("posé");
    let revenu = format!(
        "X-AMS-Forwarded: <marie@example.com>\r\n{}",
        message("bob@example.org", "marie@example.com", "Retour")
    );
    serveur.recevoir(Some("bob@example.org"), "marie@example.com", &revenu, false);
    assert!(serveur.boite("jean").is_empty());
    let lignes = serveur.journal("marie", 1);
    assert!(lignes.iter().any(|l| l.contains("\"loop\"")), "{lignes:?}");
}

/// **RETIRER UN COMPTE OUBLIE SES RÈGLES, SA MÉMOIRE ET SON JOURNAL.**
#[tokio::test(flavor = "multi_thread")]
async fn retirer_un_compte_oublie_tout() {
    let temporaire = Ephemere::neuf();
    let serveur = Serveur::monter(&temporaire.0);
    serveur
        .suites
        .modifier("marie", |regles| regles.repondeur = Some(repondeur()))
        .expect("posé");
    let recu = message("jean@example.com", "marie@example.com", "Question");
    serveur.recevoir(Some("jean@example.com"), "marie@example.com", &recu, true);
    let _ = serveur.journal("marie", 1);

    serveur.suites.retirer("marie");
    assert_eq!(serveur.suites.combien(), 0);
    assert!(!serveur.suites.deja_repondu("marie", "jean@example.com", 0));
    let journal = serveur.suites.journal().expect("tenu");
    for _ in 0..200 {
        if journal.lire("marie", 10).is_empty() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("le journal de marie aurait dû s'effacer");
}
