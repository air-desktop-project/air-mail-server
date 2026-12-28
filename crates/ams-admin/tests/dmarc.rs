// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **`air-mail-admin config set --dmarc` change UN réglage, et rien d'autre**
//! (0.2.86).
//!
//! # POURQUOI CETTE COMMANDE
//!
//! Une configuration écrite avant 0.2.86 sans `--dmarc` est en observation :
//! elle remet une usurpation `dmarc=fail` sous `p=reject`. La basculer par
//! `config write` demandait de retaper toutes les options ET de redonner le
//! mot de passe du relais. Ce qu'on éprouve ici est que la bascule ne touche
//! qu'au mode : le secret de scellement et celui du relais traversent tels
//! quels, et rien n'est lu sur l'entrée standard.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ams_config::{Configuration, Enforcement, Timeouts, Tls};
use ams_guard::Thresholds;
use ams_proto_smtp::Limits;

/// Le secret de scellement d'essai — trente-deux octets, en hexadécimal.
const CLEF: &str = "0000000000000000000000000000000000000000000000000000000000000001";

/// Un répertoire d'essai, effacé quand il tombe.
struct Atelier(PathBuf);

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ouvre un répertoire d'essai à soi.
fn atelier(nom: &str) -> Atelier {
    let chemin = std::env::temp_dir().join(format!("ams-admin-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&chemin);
    std::fs::create_dir_all(&chemin).expect("un répertoire d'essai");
    Atelier(chemin)
}

/// Une configuration qui évalue DMARC, émet par un relais à mot de passe, et
/// porte un secret de scellement : tout ce qu'une réécriture pourrait perdre.
fn configuration(repertoire: &Path, clef: &str) -> Configuration {
    Configuration {
        // Une seule écoute, en `STARTTLS` : la liste vide dirait la même
        // chose, et l'écrire ici la rend lisible.
        smtp_listeners: Vec::new(),
        imap_listeners: Vec::new(),
        pop3_listeners: Vec::new(),
        imap_implicit_tls: false,
        // Cet essai porte sur le scellement du jeton, pas sur l'enveloppe.
        require_fqdn_helo: false,
        // Ce banc ne sert pas SCRAM : les deux chemins restent vides.
        scram_key: String::new(),
        scram_store: String::new(),
        devices: String::new(),
        app_passwords: String::new(),
        delegations: String::new(),
        access: String::new(),
        drafts: String::new(),
        push_vapid_key: String::new(),
        push_contact: String::new(),
        apns_key: String::new(),
        apns_key_id: String::new(),
        apns_team_id: String::new(),
        apns_topic: String::new(),
        apns_sandbox: false,
        fcm_service_account: String::new(),
        audit: String::new(),
        android_attestation: ams_config::AttestationMode::Off,
        android_package: String::new(),
        android_signers: Vec::new(),
        android_roots: String::new(),
        android_revocation: String::new(),
        android_revocation_max_days: 7,
        apple_attestation: ams_config::AttestationMode::Off,
        apple_app_id: String::new(),
        apple_development: false,
        registre: String::new(),
        // **CES BANCS NE S'ANNONCENT PAS** : ils éprouvent le courrier et
        // l'API, pas la découverte de services. Le défaut — un répertoire
        // d'état vide — est exactement ce qu'un fichier écrit avant ce
        // champ décode.
        asl: ams_config::Asl::default(),
        about: true,
        require_fqdn_sender: false,
        require_fqdn_recipient: false,
        require_sender_domain: false,
        domain: String::from("mail.example.com"),
        listen: String::from("127.0.0.1:0"),
        maildir: repertoire.join("boite").display().to_string(),
        hosted: vec![String::from("example.com")],
        max_recipients: 100,
        listen_http: String::new(),
        listen_h3: String::new(),
        token_key: String::from(clef),
        max_message_octets: 10_485_760,
        max_connections: 16,
        limits: Limits::DEFAULT,
        guard: Thresholds::DEFAULT,
        tracked_sources: 64,
        api_rate: ams_guard::Rate::DEFAULT,
        // AUCUNE ÉMISSION : ces essais reçoivent, ils n'émettent pas.
        relay: ams_config::Relay {
            enabled: true,
            relayhost: String::from("smtp.relais.example"),
            relayhost_port: 465,
            relayhost_implicit_tls: true,
            relayhost_user: String::from("compte"),
            relayhost_password: String::from("mot-de-passe-du-relais"),
        },
        // ET AUCUNE FILE : rien ne sort dans ces essais.
        queue: ams_config::Queue::default(),
        // MTA-STS NON ÉVALUÉ : ces essais ne joignent aucun hôte de politique.
        mtasts: ams_config::Mtasts::default(),
        // AUCUN RAPPORT TLS : ces essais n'émettent vers personne.
        tlsrpt: ams_config::Tlsrpt::default(),
        timeouts: Timeouts {
            command_seconds: 10,
            data_seconds: 10,
            quic_idle_seconds: 0,
        },
        tls: Tls {
            certificate_chain_path: String::new(),
            private_key_path: String::new(),
        },
        spf: ams_config::Spf {
            resolvers: vec![String::from("127.0.0.53:53")],
            ..ams_config::Spf::default()
        },
        dmarc: ams_config::Dmarc {
            public_suffix_list: String::from("/usr/share/publicsuffix/public_suffix_list.dat"),
            quarantine_folder: String::from("Junk"),
            arc_trusted_sealers: Vec::new(),
            ..ams_config::Dmarc::default()
        },
        dkim: ams_config::Dkim::default(),
        accounts: String::new(),
        listen_pop3: String::new(),
        listen_imap: String::new(),
    }
}

/// Écrit la configuration, et rend son chemin.
fn ecrire(repertoire: &Path, config: &Configuration) -> PathBuf {
    let chemin = repertoire.join("ams.conf");
    std::fs::write(&chemin, ams_config::encode(config).expect("encodable")).expect("écriture");
    chemin
}

/// Lance `config set` ; l'entrée standard est FERMÉE, pour prouver que rien n'y
/// est lu.
fn regler(chemin: &Path, mode: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_air-mail-admin"))
        .args(["config", "set"])
        .arg(chemin)
        .args(["--dmarc", mode])
        .stdin(Stdio::null())
        .output()
        .expect("lancement")
}

#[test]
fn la_bascule_ne_change_que_le_mode_dmarc() {
    let atelier = atelier("config-set");
    let mut attendu = configuration(&atelier.0, CLEF);
    assert_eq!(attendu.dmarc.enforcement, Enforcement::Observe);
    let chemin = ecrire(&atelier.0, &attendu);

    let sortie = regler(&chemin, "enforce");
    assert!(sortie.status.success(), "{sortie:?}");
    let dit = String::from_utf8_lossy(&sortie.stdout);
    assert!(dit.contains("observe -> enforce"), "{dit}");
    assert!(!dit.contains("ATTENTION"), "{dit}");
    // **LE SECRET NE S'AFFICHE PAS.**
    assert!(!dit.contains("mot-de-passe-du-relais"), "{dit}");

    let relu = ams_config::decode(&std::fs::read(&chemin).expect("relu")).expect("décodable");
    attendu.dmarc.enforcement = Enforcement::Enforce;
    assert_eq!(relu, attendu, "tout le reste doit traverser tel quel");
    assert_eq!(relu.relay.relayhost_password, "mot-de-passe-du-relais");
    assert_eq!(relu.token_key, CLEF);

    // Et le retour se fait par la même porte.
    let sortie = regler(&chemin, "observe");
    assert!(sortie.status.success(), "{sortie:?}");
    let relu = ams_config::decode(&std::fs::read(&chemin).expect("relu")).expect("décodable");
    assert_eq!(relu.dmarc.enforcement, Enforcement::Observe);
}

#[test]
fn un_mode_inconnu_ne_touche_a_rien() {
    let atelier = atelier("config-set-inconnu");
    let config = configuration(&atelier.0, CLEF);
    let chemin = ecrire(&atelier.0, &config);
    let avant = std::fs::read(&chemin).expect("lu");
    let sortie = regler(&chemin, "peut-etre");
    assert_eq!(sortie.status.code(), Some(2), "{sortie:?}");
    assert!(String::from_utf8_lossy(&sortie.stderr).contains("ni `observe` ni `enforce`"));
    assert_eq!(std::fs::read(&chemin).expect("lu"), avant);
}

#[test]
fn un_fichier_absent_ou_illisible_est_refuse() {
    let atelier = atelier("config-set-absent");
    let sortie = regler(&atelier.0.join("absent.conf"), "enforce");
    assert!(!sortie.status.success(), "{sortie:?}");
    let chemin = atelier.0.join("illisible.conf");
    std::fs::write(&chemin, b"ceci n'est pas une configuration").expect("écriture");
    let sortie = regler(&chemin, "enforce");
    assert!(!sortie.status.success(), "{sortie:?}");
    assert_eq!(
        std::fs::read(&chemin).expect("lu"),
        b"ceci n'est pas une configuration"
    );
}

#[test]
fn une_configuration_qui_n_evalue_pas_dmarc_le_dit() {
    let atelier = atelier("config-set-sans-dmarc");
    let mut config = configuration(&atelier.0, CLEF);
    config.dmarc.public_suffix_list = String::new();
    let chemin = ecrire(&atelier.0, &config);
    let sortie = regler(&chemin, "enforce");
    assert!(sortie.status.success(), "{sortie:?}");
    assert!(String::from_utf8_lossy(&sortie.stdout).contains("ATTENTION"));
}

// ── `config set --arc-trusted-sealers` ──────────────────────────────────────

/// Lance `config set --arc-trusted-sealers`, entrée standard fermée.
fn regler_arc(chemin: &Path, liste: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_air-mail-admin"))
        .args(["config", "set"])
        .arg(chemin)
        .args(["--arc-trusted-sealers", liste])
        .stdin(Stdio::null())
        .output()
        .expect("lancement")
}

/// **LA LISTE DES SCELLEURS CHANGE, ET RIEN D'AUTRE** : les secrets
/// traversent, et la liste vide n'en croit plus aucun.
#[test]
fn la_liste_des_scelleurs_arc_ne_change_qu_elle() {
    let atelier = atelier("config-set-arc");
    let mut attendu = configuration(&atelier.0, CLEF);
    let chemin = ecrire(&atelier.0, &attendu);

    let sortie = regler_arc(&chemin, "Google.com, outlook.com,google.com,");
    assert!(sortie.status.success(), "{sortie:?}");
    let dit = String::from_utf8_lossy(&sortie.stdout);
    assert!(dit.contains("aucun -> google.com, outlook.com"), "{dit}");
    assert!(!dit.contains("mot-de-passe-du-relais"), "{dit}");
    let relu = ams_config::decode(&std::fs::read(&chemin).expect("relu")).expect("décodable");
    attendu.dmarc.arc_trusted_sealers =
        vec![String::from("google.com"), String::from("outlook.com")];
    assert_eq!(relu, attendu, "tout le reste doit traverser tel quel");

    let sortie = regler_arc(&chemin, "");
    assert!(sortie.status.success(), "{sortie:?}");
    let relu = ams_config::decode(&std::fs::read(&chemin).expect("relu")).expect("décodable");
    assert!(relu.dmarc.arc_trusted_sealers.is_empty());
}

/// Un suffixe n'est pas un scelleur, et rien n'est posé.
#[test]
fn un_scelleur_irrecevable_ne_touche_a_rien() {
    let atelier = atelier("config-set-arc-refus");
    let config = configuration(&atelier.0, CLEF);
    let chemin = ecrire(&atelier.0, &config);
    let avant = std::fs::read(&chemin).expect("lu");
    let sortie = regler_arc(&chemin, "google.com,com");
    assert_eq!(sortie.status.code(), Some(2), "{sortie:?}");
    assert!(String::from_utf8_lossy(&sortie.stderr).contains("scelleur ARC"));
    assert_eq!(std::fs::read(&chemin).expect("lu"), avant);
}
