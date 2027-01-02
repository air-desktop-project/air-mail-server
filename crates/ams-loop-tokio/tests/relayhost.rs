// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Le relais de sortie** : tout ce qui part passe par lui (RFC 4954).
//!
//! # Ce que ces épreuves gardent
//!
//! Beaucoup de machines n'émettent pas en direct — parce que leur adresse n'a
//! pas d'histoire, ou parce que la délivrabilité se loue. Elles confient alors
//! leur courrier à un service qui l'expédie sous SA réputation, et
//! s'authentifient auprès de lui. C'est le `relayhost` de Postfix.
//!
//! Trois choses ne doivent JAMAIS arriver, et chacune a son épreuve :
//!
//! - que le mot de passe sorte en clair ;
//! - qu'on remette à un relais dont on n'a pas vérifié le certificat ;
//! - qu'un refus d'authentification RENDE les messages à leurs expéditeurs,
//!   qui n'y sont pour rien.

mod commun;

use ams_loop_tokio::{Outgoing, Relay, RelayOutcome, Relayhost, Resolver};
use commun::{Enregistrement, resolveur_courrier_signe};
use core::time::Duration;
use std::process::Command;
use std::string::String;
use std::sync::Arc;

const CORPS: &[u8] = b"From: jean@nous.test\r\n\
                       To: marie@ailleurs.test\r\n\
                       Subject: par le relais\r\n\
                       \r\n\
                       Bonjour.\r\n";

/// Le certificat du relais, et de quoi le VÉRIFIER.
struct Materiel {
    repertoire: std::path::PathBuf,
    tls: Arc<rustls::ClientConfig>,
}

impl Drop for Materiel {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repertoire);
    }
}

/// Fabrique une AUTORITÉ, un certificat qu'elle signe au nom du relais, et le
/// magasin qui croit cette autorité.
///
/// **Une autorité, et pas un certificat auto-signé.** Un auto-signé sans
/// `basicConstraints CA:TRUE` n'est pas une ancre de confiance recevable, et la
/// poignée de main échoue pour une raison qui n'a rien à voir avec ce qu'on
/// éprouve. C'est le même montage que les épreuves MTA-STS.
fn materiel(cas: &str, nom: &str) -> Option<Materiel> {
    let repertoire = std::env::temp_dir().join(std::format!(
        "ams-relayhost-{cas}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&repertoire);
    std::fs::create_dir_all(&repertoire).ok()?;
    let ca_cle = repertoire.join("ca.key");
    let ca_cert = repertoire.join("ca.pem");
    let ca_der = repertoire.join("ca.der");
    let cle = repertoire.join("k.pem");
    let demande = repertoire.join("d.csr");
    let cert = repertoire.join("c.pem");
    let extensions = repertoire.join("ext.cnf");
    std::fs::write(&extensions, std::format!("subjectAltName=DNS:{nom}\n")).ok()?;

    let ok = |commande: &mut Command| commande.output().ok().is_some_and(|s| s.status.success());

    if !ok(Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-days", "1", "-subj", "/CN=autorite-d-epreuve"])
        .arg("-keyout")
        .arg(&ca_cle)
        .arg("-out")
        .arg(&ca_cert))
    {
        return None;
    }
    if !ok(Command::new("openssl")
        .args(["x509", "-outform", "DER"])
        .arg("-in")
        .arg(&ca_cert)
        .arg("-out")
        .arg(&ca_der))
    {
        return None;
    }
    if !ok(Command::new("openssl")
        .args(["req", "-newkey", "ec"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-subj", &std::format!("/CN={nom}")])
        .arg("-keyout")
        .arg(&cle)
        .arg("-out")
        .arg(&demande))
    {
        return None;
    }
    if !ok(Command::new("openssl")
        .args(["x509", "-req", "-days", "1"])
        .arg("-in")
        .arg(&demande)
        .arg("-CA")
        .arg(&ca_cert)
        .arg("-CAkey")
        .arg(&ca_cle)
        .arg("-extfile")
        .arg(&extensions)
        .arg("-out")
        .arg(&cert))
    {
        return None;
    }

    let mut magasin = rustls::RootCertStore::empty();
    magasin
        .add(rustls::pki_types::CertificateDer::from(
            std::fs::read(&ca_der).ok()?,
        ))
        .ok()?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(air_tls::provider(
        &ams_tls_systeme::CRYPTOGRAPHIE,
    )))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .ok()?
    .with_root_certificates(magasin)
    .with_no_client_auth();
    Some(Materiel {
        repertoire,
        tls: Arc::new(tls),
    })
}

/// Monte le faux relais, et rend son port.
///
/// `mode` vaut `ok`, `refuse` — il rejette les identifiants — ou `sans-auth` :
/// il n'annonce pas `AUTH`.
fn relais(atelier: &Materiel, mode: &str) -> Option<(u16, std::process::Child)> {
    let script = atelier.repertoire.join("relais.py");
    std::fs::write(&script, include_str!("relais.py")).ok()?;
    // Le port est choisi par le noyau, et le script l'imprime.
    let mut enfant = Command::new("python3")
        .arg(&script)
        .arg("0")
        .arg(atelier.repertoire.join("c.pem"))
        .arg(atelier.repertoire.join("k.pem"))
        .arg(mode)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let sortie = enfant.stdout.as_mut()?;
    let mut lue = std::string::String::new();
    {
        use std::io::Read as _;
        let mut octet = [0_u8; 1];
        while sortie.read(&mut octet).ok()? == 1 {
            if octet[0] == b'\n' {
                break;
            }
            lue.push(char::from(octet[0]));
        }
    }
    let port = lue.rsplit(':').next()?.trim().parse().ok()?;
    Some((port, enfant))
}

fn remetteur(dns: std::net::SocketAddr) -> Relay {
    Relay::new(
        Resolver::new(std::vec![dns], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(air_tls::relay_config(
            &ams_tls_systeme::CRYPTOGRAPHIE,
            ams_tls_systeme::horloge(),
        )),
        std::string::String::from("mail.nous.test"),
        false,
        Duration::from_secs(5),
    )
}

fn zone() -> std::vec::Vec<(std::string::String, Enregistrement)> {
    std::vec![(
        std::string::String::from("relais.essai.test"),
        Enregistrement::A([127, 0, 0, 1]),
    )]
}

fn message(destinataires: &[std::string::String]) -> Outgoing<'_> {
    Outgoing {
        sender: "jean@nous.test",
        recipients: destinataires,
        body: CORPS,
        dsn: None,
    }
}

fn hote(atelier: &Materiel, port: u16, mot: &str) -> Arc<Relayhost> {
    Arc::new(Relayhost {
        host: std::string::String::from("relais.essai.test"),
        port,
        implicit_tls: true,
        user: std::string::String::from("jean"),
        password: std::string::String::from(mot),
        tls: Arc::clone(&atelier.tls),
    })
}

/// **LE COURRIER PART PAR LE RELAIS, APRÈS S'ÊTRE AUTHENTIFIÉ.**
#[tokio::test]
async fn le_relais_recoit_le_courrier_apres_authentification() {
    let Some(atelier) = materiel("juste", "relais.essai.test") else {
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let Some((port, mut enfant)) = relais(&atelier, "ok") else {
        eprintln!("SAUTÉ : le relais d'épreuve n'a pas démarré.");
        return;
    };
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));

    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let issue = remetteur
        .send("ailleurs.test", &message(&destinataires))
        .await;
    let _ = enfant.kill();

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                accepted: 1,
                encrypted: true,
                ..
            }
        ),
        "le relais n'a pas pris le message : {issue:?}"
    );
}

/// **UN MOT DE PASSE REFUSÉ AJOURNE, ET NE REND RIEN.**
///
/// Le message n'y est pour rien : c'est notre configuration. Le rendre à son
/// expéditeur ferait payer à un utilisateur une faute qu'il ne peut pas
/// corriger — et une fois rendu, il ne revient pas.
#[tokio::test]
async fn un_mot_de_passe_refuse_ajourne_le_message() {
    let Some(atelier) = materiel("refus", "relais.essai.test") else {
        return;
    };
    let Some((port, mut enfant)) = relais(&atelier, "refuse") else {
        return;
    };
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));

    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let issue = remetteur
        .send("ailleurs.test", &message(&destinataires))
        .await;
    let _ = enfant.kill();

    assert_eq!(
        issue,
        RelayOutcome::RelayAuth,
        "un refus d'authentification doit AJOURNER"
    );
}

/// **UN RELAIS QUI N'OFFRE PAS `AUTH` NE REÇOIT RIEN.**
///
/// On ne se rabat pas sur une remise anonyme : ce serait lui confier du courrier
/// sous une identité que personne n'a vérifiée.
#[tokio::test]
async fn un_relais_sans_auth_ne_recoit_rien() {
    let Some(atelier) = materiel("sans-auth", "relais.essai.test") else {
        return;
    };
    let Some((port, mut enfant)) = relais(&atelier, "sans-auth") else {
        return;
    };
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));

    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let issue = remetteur
        .send("ailleurs.test", &message(&destinataires))
        .await;
    let _ = enfant.kill();

    assert_eq!(issue, RelayOutcome::RelayAuth);
}

/// **UN CERTIFICAT QU'ON NE CROIT PAS ARRÊTE TOUT**, avant le mot de passe.
///
/// C'est l'épreuve qui compte le plus. Postfix expédie par défaut sous
/// `smtp_tls_security_level = encrypt`, qui chiffre SANS vérifier — défendable
/// entre MTA, et pas ici : on présente un secret, et un pair qu'on n'a pas
/// identifié peut être n'importe qui.
#[tokio::test]
async fn un_relais_non_verifie_ne_recoit_pas_le_mot_de_passe() {
    let Some(atelier) = materiel("vrai", "relais.essai.test") else {
        return;
    };
    let Some(usurpateur) = materiel("faux", "relais.essai.test") else {
        return;
    };
    // Le relais sert le certificat de l'USURPATEUR ; on ne croit que le vrai.
    let Some((port, mut enfant)) = relais(&usurpateur, "ok") else {
        return;
    };
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));

    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let issue = remetteur
        .send("ailleurs.test", &message(&destinataires))
        .await;
    let _ = enfant.kill();

    assert_eq!(
        issue,
        RelayOutcome::NoEncryption,
        "un certificat non vérifié a reçu notre mot de passe"
    );
}

/// **DEUX AIR-MAIL-SERVER SE RECONNAISSENT** (0.2.45) : sous TLS, le remetteur
/// qui se présente dit `XABOUT air-mail-server version x.y.z` à un pair qui
/// l'annonce — et la remise se poursuit, authentification comprise. Celui qui
/// ne se présente pas ne dit rien.
#[tokio::test]
async fn un_remetteur_se_presente_a_qui_l_annonce() {
    use std::io::Read as _;
    for presente in [true, false] {
        let Some(atelier) = materiel("xabout", "relais.essai.test") else {
            eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
            return;
        };
        let Some((port, mut enfant)) = relais(&atelier, "xabout") else {
            eprintln!("SAUTÉ : le relais d'épreuve n'a pas démarré.");
            return;
        };
        let dns = resolveur_courrier_signe(zone(), false).await;
        let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));
        let remetteur = if presente {
            remetteur.with_presentation()
        } else {
            remetteur
        };
        let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
        let issue = remetteur
            .send("ailleurs.test", &message(&destinataires))
            .await;
        let _ = enfant.kill();
        let mut dit = std::string::String::new();
        if let Some(sortie) = enfant.stdout.as_mut() {
            let _ = sortie.read_to_string(&mut dit);
        }
        let _ = enfant.wait();
        assert!(
            matches!(issue, RelayOutcome::Delivered { accepted: 1, .. }),
            "la remise continue : {issue:?}"
        );
        let attendu = format!("XABOUT {}", ams_loop_tokio::PRESENTATION);
        assert_eq!(dit.contains(&attendu), presente, "{dit}");
        if !presente {
            assert!(!dit.contains("XABOUT"), "{dit}");
        }
    }
}

// ── LA LIGNE DE JOURNAL DE LA REMISE (0.2.77) ───────────────────────────────
//
// Sur un MX de production, le 2026-12-17, une remise par `smtp.resend.com:465` n'a laissé que
// la ligne de session « 1 message accepté » : ni succès, ni code. Ces essais
// lisent la ligne que la remise laisse désormais, et vérifient qu'elle ne
// recopie ni l'objet, ni le corps, ni une adresse.

/// La ligne que la file écrirait pour cette remise.
fn ligne_de(issue: &RelayOutcome, tentative: &ams_loop_tokio::journal::Tentative) -> String {
    ams_loop_tokio::journal::RemiseSortante {
        identifiant: "essai",
        essai: 1,
        rang: 1,
        total: 1,
        domaine: "ailleurs.test",
        tentative,
        issue: Some(issue),
        duree: Duration::from_millis(7),
    }
    .to_string()
}

/// Ni l'objet, ni le corps, ni une adresse d'enveloppe.
fn rien_du_message(ligne: &str) {
    // `secret` est le mot de passe au relais, `jean` l'identité du compte.
    for interdit in [
        "par le relais",
        "Bonjour",
        "Subject",
        "marie",
        "jean",
        "secret",
    ] {
        assert!(
            !ligne.contains(interdit),
            "`{interdit}` est au journal : {ligne}"
        );
    }
}

/// Monte le relais, et rend ce qu'en dit la remise.
async fn remettre_par(
    mode: &str,
) -> Option<(RelayOutcome, ams_loop_tokio::journal::Tentative, u16)> {
    // **SOUS LINUX, UN PRÉREQUIS QUI MANQUE FAIT ÉCHOUER** au lieu de sauter
    // l'essai en silence (`commun::prerequis`).
    let atelier = commun::prerequis(
        materiel(&std::format!("ligne-{mode}"), "relais.essai.test"),
        "`openssl` n'a pas su fabriquer le certificat du relais",
    )?;
    let (port, mut enfant) = commun::prerequis(
        relais(&atelier, mode),
        "le relais d'épreuve (`python3`) n'a pas démarré",
    )?;
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));
    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let (issue, tentative) = remetteur
        .send_rapporte("ailleurs.test", &message(&destinataires))
        .await;
    let _ = enfant.kill();
    let _ = enfant.wait();
    Some((issue, tentative, port))
}

#[tokio::test]
async fn une_remise_par_le_relais_dit_son_hote_son_tls_et_son_code() {
    let Some((issue, tentative, port)) = remettre_par("ok").await else {
        eprintln!("SAUTÉ : le relais d'épreuve n'a pas démarré.");
        return;
    };
    assert!(matches!(issue, RelayOutcome::Delivered { .. }), "{issue:?}");
    let ligne = ligne_de(&issue, &tentative);
    let attendu = std::format!(
        "REMISE essai essai 1, destinataire 1/1 @ailleurs.test — relais relais.essai.test \
         [127.0.0.1:{port}], TLS1.3 ("
    );
    assert!(ligne.starts_with(&attendu), "{ligne}");
    assert!(
        ligne.ends_with("DANE et MTA-STS sans objet (relais), code 250, remis, 7 ms"),
        "{ligne}"
    );
    rien_du_message(&ligne);
}

#[tokio::test]
async fn un_destinataire_refuse_par_le_relais_dit_son_code_sans_son_adresse() {
    let Some((issue, tentative, _)) = remettre_par("refuse-rcpt").await else {
        return;
    };
    assert!(matches!(issue, RelayOutcome::Rejected(_)), "{issue:?}");
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.contains(", code 550 5.1.1, refusé (définitif),"),
        "{ligne}"
    );
    assert!(ligne.contains("TLS1.3"), "{ligne}");
    // Le relais a écrit `<marie@ailleurs.test>: Recipient address rejected`.
    assert!(!ligne.contains("Recipient"), "{ligne}");
    rien_du_message(&ligne);
}

#[tokio::test]
async fn un_ajournement_du_relais_dit_son_code() {
    let Some((issue, tentative, _)) = remettre_par("ajourne").await else {
        return;
    };
    assert!(matches!(issue, RelayOutcome::Deferred(_)), "{issue:?}");
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.contains(", code 451 4.3.0, refusé temporairement (ajourné),"),
        "{ligne}"
    );
    rien_du_message(&ligne);
}

#[tokio::test]
async fn un_mot_de_passe_refuse_laisse_le_code_qui_a_tout_arrete() {
    let Some((issue, tentative, _)) = remettre_par("refuse").await else {
        return;
    };
    assert_eq!(issue, RelayOutcome::RelayAuth);
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.contains(", code 535, authentification au relais refusée (ajourné),"),
        "{ligne}"
    );
    rien_du_message(&ligne);
}

/// **UN RELAIS QUI NE RÉPOND PAS EST NOMMÉ** : c'est lui qu'on cherchait.
#[tokio::test]
async fn un_relais_injoignable_laisse_sa_ligne() {
    let Some(atelier) = commun::prerequis(
        materiel("ligne-loin", "relais.essai.test"),
        "`openssl` n'a pas su fabriquer le certificat du relais",
    ) else {
        return;
    };
    // Un port qu'on vient de libérer : personne n'y écoute.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|ecoute| ecoute.local_addr())
        .map(|adresse| adresse.port())
        .expect("port");
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));
    let destinataires = std::vec![std::string::String::from("marie@ailleurs.test")];
    let (issue, tentative) = remetteur
        .send_rapporte("ailleurs.test", &message(&destinataires))
        .await;
    assert_eq!(issue, RelayOutcome::Unreachable);
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.contains(&std::format!(
            "— relais relais.essai.test [127.0.0.1:{port}], sans connexion,"
        )),
        "{ligne}"
    );
    assert!(
        ligne.contains(", sans code, injoignable (ajourné),"),
        "{ligne}"
    );
    rien_du_message(&ligne);
}

/// **LA RÉÉMISSION ÉCRIT LA LIGNE**, et c'est la contre-épreuve : sans
/// l'appel au journal dans `Spool::remettre_a`, rien n'est recueilli et cet
/// essai échoue.
///
/// C'est le chemin de la production — soumis, déposé en file, remis par le relais — en
/// entier, de la file au relais.
#[tokio::test]
async fn la_file_ecrit_une_ligne_par_remise_au_relais() {
    let Some(atelier) = commun::prerequis(
        materiel("ligne-file", "relais.essai.test"),
        "`openssl` n'a pas su fabriquer le certificat du relais",
    ) else {
        return;
    };
    let Some((port, mut enfant)) = commun::prerequis(
        relais(&atelier, "ok"),
        "le relais d'épreuve (`python3`) n'a pas démarré",
    ) else {
        return;
    };
    let dns = resolveur_courrier_signe(zone(), false).await;
    let remetteur = remetteur(dns).with_relayhost(hote(&atelier, port, "secret"));

    let dossier = atelier.repertoire.join("file");
    std::fs::create_dir_all(&dossier).expect("dossier");
    let recueil: Arc<std::sync::Mutex<std::vec::Vec<String>>> = Arc::default();
    let sien = Arc::clone(&recueil);
    let spool = ams_loop_tokio::Spool::new(
        dossier.clone(),
        ams_queue::Backoff::DEFAULT,
        String::from("mail.nous.test"),
        String::from("postmaster@mail.nous.test"),
    )
    .with_journal(ams_loop_tokio::JournalDeRemise::new(move |ligne| {
        sien.lock().expect("verrou").push(String::from(ligne));
    }));
    let destinataires = std::vec![
        String::from("marie@ailleurs.test"),
        String::from("paul@ailleurs.test"),
    ];
    spool
        .deposer("jean@nous.test", &destinataires, &[], "", CORPS, 1_000)
        .expect("dépôt");
    let compte = spool.parcourir(&remetteur, &PasDeRapport, 1_000).await;
    let _ = enfant.kill();
    let _ = enfant.wait();
    assert_eq!(compte.sent, 1, "{compte:?}");

    let lignes = recueil.lock().expect("verrou").clone();
    assert_eq!(lignes.len(), 2, "une ligne par destinataire : {lignes:?}");
    for (rang, ligne) in lignes.iter().enumerate() {
        assert!(ligne.starts_with("REMISE "), "{ligne}");
        assert!(
            ligne.contains(&std::format!(
                " essai 1, destinataire {}/2 @ailleurs.test",
                rang + 1
            )),
            "{ligne}"
        );
        assert!(ligne.contains("relais relais.essai.test"), "{ligne}");
        assert!(ligne.contains("TLS1.3"), "{ligne}");
        assert!(ligne.contains(", code 250, remis, "), "{ligne}");
        assert!(ligne.ends_with(" ms"), "{ligne}");
        rien_du_message(ligne);
        assert!(!ligne.contains("paul"), "{ligne}");
    }
}

/// Un rendu d'avis qui n'en attend aucun : rien n'est demandé ici.
struct PasDeRapport;

impl ams_loop_tokio::Bounced for PasDeRapport {
    fn deliver(&self, _recipient: &str, _message: &[u8]) -> bool {
        true
    }
}
