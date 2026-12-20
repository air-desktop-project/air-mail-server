// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le BINAIRE LIVRÉ chiffre-t-il ?
//!
//! # Pourquoi ce test-là, et pas un de plus en mémoire
//!
//! `air-tls` prouve que le matériel s'assemble. `ams-loop-tokio` prouve que la
//! boucle conduit `STARTTLS`. Aucun des deux ne prouve que **le programme qu'on
//! installe** lit sa configuration, y trouve un certificat, et l'offre.
//!
//! C'est exactement la marche qui manquait jusqu'ici : la boucle savait chiffrer
//! depuis le commit précédent, et le serveur servait pourtant en clair, faute de
//! pouvoir recevoir un certificat. Un test qui monte tout l'assemblage est le
//! seul qui aurait vu la différence.
//!
//! Il lance donc le vrai exécutable, sur une vraie configuration binaire, et lui
//! envoie un vrai client.

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ams_config::{Configuration, Timeouts, Tls};
use ams_guard::Thresholds;
use ams_proto_smtp::Limits;

const SANS_OPENSSL: &str = "ce test EXIGE `openssl` : il fabrique le certificat du serveur \
                            et joue le client";

/// Un répertoire de travail qui se nettoie tout seul.
struct Atelier(PathBuf);

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Un serveur lancé, tué à la fin quoi qu'il arrive.
///
/// # SON ERREUR STANDARD EST LUE EN CONTINU, PAR UN FIL À PART
///
/// La lire à la demande ne marche pas : `read_to_string` sur le tuyau d'un
/// enfant VIVANT n'atteint jamais la fin de fichier, et l'appel y attend pour
/// toujours. Le tuer d'abord répondait à cela, mais alors le journal n'est
/// disponible qu'une fois — et le démarrage, lui, a besoin de le lire pendant
/// que le serveur tourne.
///
/// Un fil qui recopie le tuyau dans un tampon partagé ferme les deux : le
/// journal est lisible à tout instant, sans jamais bloquer, et le tuyau ne se
/// remplit pas au point d'arrêter l'enfant qui écrit dedans.
struct Serveur {
    enfant: Child,
    journal: Arc<Mutex<String>>,
}

impl Serveur {
    /// Attend que le serveur annonce son écoute sur ce port.
    ///
    /// **`lancer` N'ATTEND QUE SMTP** : POP3 lie son écoute un peu après, et
    /// un client trop pressé trouve porte close — une session vide, qui fait
    /// échouer l'essai une fois sur cent.
    fn attendre_l_ecoute(&self, port: u16) {
        let annonce = format!("écoute sur 127.0.0.1:{port}");
        let depart = Instant::now();
        while depart.elapsed() < Duration::from_secs(10) {
            if self.journal().contains(&annonce) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("rien n'écoute sur le port {port} au bout de dix secondes");
    }

    /// Ce que le serveur a écrit jusqu'ici.
    fn journal(&self) -> String {
        match self.journal.lock() {
            Ok(lu) => lu.clone(),
            // Un fil de lecture qui a paniqué a laissé le verrou empoisonné :
            // ce qu'il avait déjà recopié reste bon à lire, et c'est justement
            // dans ce cas-là qu'on en a besoin.
            Err(empoisonne) => empoisonne.into_inner().clone(),
        }
    }

    /// Ce que le serveur est devenu, et ce qu'il en a dit.
    ///
    /// # UNE CONNEXION REFUSÉE NE DIT PAS POURQUOI
    ///
    /// « Connection refused » ne distingue pas un serveur qui n'a jamais démarré
    /// d'un serveur qui s'est arrêté en chemin. C'est arrivé en intégration
    /// continue, et le journal n'en disait rien de plus : le test échouait sans
    /// que personne ne puisse conclure. On lit donc l'état de l'enfant ET ce
    /// qu'il a écrit sur l'erreur standard, et l'échec porte la raison.
    fn plainte(&mut self) -> String {
        let etat = match self.enfant.try_wait() {
            Ok(Some(code)) => format!("le serveur s'est arrêté ({code})"),
            Ok(None) => String::from("le serveur tourne encore"),
            Err(erreur) => format!("état du serveur illisible : {erreur}"),
        };
        format!("{etat} — il a dit : {}", self.journal())
    }
}

impl Drop for Serveur {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Rend la sortie standard de `curl`, ou **dit tout ce qu'on sait** si elle
/// manque.
///
/// # POURQUOI CE HELPER EXISTE
///
/// Ces essais pilotent le serveur par des séquences d'appels `curl`, et c'est
/// cette famille-là qui fournit presque toutes les chutes sous charge. Le motif
/// qu'ils partageaient — `String::from_utf8_lossy(&sortie.stdout)` sans rien
/// vérifier — a deux trous, et les deux ont coûté des heures d'enquête :
///
///   — **`curl` QUI N'A JOINT PERSONNE REND 0 ET UNE SORTIE VIDE.** Aucun de
///     ces essais ne passe `-f`, donc `curl` ne se plaint pas d'un `4xx` ni
///     d'un `5xx` : un code non nul signifie qu'il n'a pas pu PARLER au
///     serveur. C'est précisément ce qui arrivait quand l'API n'écoutait pas
///     encore.
///   — **UNE SORTIE VIDE SATISFAISAIT LES ASSERTIONS NÉGATIVES.** Un
///     `assert!(!rendu.contains("token"))` était vrai pour une requête qui
///     n'avait pas eu lieu. L'essai se croyait au vert, et le défaut se
///     manifestait ailleurs, plus tard, sous une forme incompréhensible.
///
/// # CE QU'IL DIT, ET POURQUOI CHAQUE PIÈCE COMPTE
///
/// Le code de sortie, la sortie d'erreur de `curl` — qui nomme le refus de
/// connexion —, et ce qui a quand même été rendu. `#[track_caller]` fait
/// pointer la panique sur L'APPEL, pas sur ce helper : l'échec dit donc
/// *laquelle* des requêtes de l'essai a manqué.
///
/// **UN ROUGE DOIT S'EXPLIQUER À SA PREMIÈRE OCCURRENCE.** Sur cette famille
/// d'essais, un défaut se reproduit une fois sur vingt sous charge : rejouer
/// pour comprendre coûte une demi-heure, et trois enquêtes ont été refaites
/// de zéro faute de cette trace.
#[track_caller]
fn reponse_de_curl(sortie: &std::process::Output) -> String {
    let dehors = String::from_utf8_lossy(&sortie.stdout).into_owned();
    assert!(
        sortie.status.success(),
        "`curl` n'a pas pu parler au serveur (code {:?}) — ce n'est PAS un refus \
         applicatif, aucun appel ici ne passe `-f`.\n--- sortie d'erreur de curl ---\n{}\n\
         --- ce qui a quand même été rendu ---\n{dehors}",
        sortie.status.code(),
        String::from_utf8_lossy(&sortie.stderr)
    );
    assert!(
        !dehors.is_empty(),
        "`curl` a rendu une sortie VIDE — une requête qui n'a pas eu lieu ne doit pas \
         passer pour une réponse.\n--- sortie d'erreur de curl ---\n{}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    dehors
}

/// Se connecte au serveur, ou dit ce qu'il est devenu.
fn joindre(serveur: &mut Serveur, port: u16) -> TcpStream {
    match TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))) {
        Ok(flux) => flux,
        Err(erreur) => panic!(
            "connexion au port {port} : {erreur} — {}",
            serveur.plainte()
        ),
    }
}

/// Un répertoire PAR TEST, et pas un par processus : `cargo test` lance les
/// tests d'un même binaire EN PARALLÈLE, et un nom partagé faisait effacer par
/// l'un le répertoire de l'autre. Invisible en les lançant un à un.
fn atelier(nom: &str) -> Atelier {
    let chemin = std::env::temp_dir().join(format!("ams-server-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&chemin);
    std::fs::create_dir_all(&chemin).expect("répertoire temporaire");
    Atelier(chemin)
}

/// Fabrique une paire certificat/clé, la clé en `0600`.
fn paire(repertoire: &Path) -> Option<(PathBuf, PathBuf)> {
    let cert = repertoire.join("chaine.pem");
    let cle = repertoire.join("cle.pem");
    let genere = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-days", "1", "-subj", "/CN=localhost"])
        .arg("-keyout")
        .arg(&cle)
        .arg("-out")
        .arg(&cert)
        .output()
        .ok()?;
    if !genere.status.success() {
        return None;
    }
    // Le serveur refuse une clé lisible par tout le monde, et `openssl` la crée
    // avec le masque de l'utilisateur : on la resserre plutôt que d'espérer.
    std::fs::set_permissions(&cle, std::fs::Permissions::from_mode(0o600)).ok()?;
    Some((cert, cle))
}

/// Un port libre — puis on le rend, et le serveur le reprend.
///
/// La course est réelle et assumée : entre le `drop` et le `bind` du serveur,
/// un autre processus pourrait prendre le port. C'est la façon habituelle de
/// faire, faute de pouvoir demander à un exécutable quel port éphémère il a
/// obtenu, et l'échec serait bruyant plutôt que silencieux.
/// Un port qu'aucun autre test de ce fichier ne demandera.
///
/// # Pourquoi pas `bind(":0")`, qui serait plus court
///
/// Parce qu'il faut RENDRE le port avant que le serveur ne le prenne — la
/// configuration le nomme, et le serveur est un autre processus. Entre les deux,
/// le noyau peut donner le même port à un test voisin qui demande au même
/// instant : deux serveurs se disputent alors une adresse, le second meurt, et
/// le premier voit sa sonde de démarrage réussir sur le serveur de l'autre. On
/// l'a vu — « connexion refusée » sur un serveur que la sonde venait de joindre.
///
/// Un compteur atomique ferme cela : deux appels ne rendent jamais le même
/// nombre. La plage est choisie SOUS les ports éphémères du noyau (32768 et
/// au-delà sous Linux), là où rien d'autre n'écoute.
fn port_libre() -> u16 {
    static SUIVANT: AtomicU16 = AtomicU16::new(0);
    for _ in 0..64_u16 {
        let rang = SUIVANT.fetch_add(1, Ordering::Relaxed);
        // **UNE PLAGE PAR BINAIRE D'ESSAI** : `api.rs` et `chiffrement.rs`
        // partaient tous deux de 24000 avec chacun son compteur, et se
        // tendaient donc les mêmes ports dans le même ordre. Un serveur de
        // l'un encore vivant quand l'autre démarre suffisait : « Address already
        // in use », deux fois dans la barrière, sur des essais sans rapport.
        let candidat = 26_000_u16.saturating_add(rang % 2_000);
        // On éprouve qu'il est libre — que personne n'y répond, et qu'on peut
        // le lier —, et on le rend aussitôt : c'est tout ce qu'on peut faire
        // pour un serveur qui liera lui-même. La connexion voit aussi une
        // écoute sur l'adresse joker, que la liaison seule laisse passer.
        let occupe = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], candidat)),
            Duration::from_millis(50),
        )
        .is_ok();
        if !occupe && TcpListener::bind(("127.0.0.1", candidat)).is_ok() {
            return candidat;
        }
    }
    panic!("aucun port libre dans la plage des tests");
}

fn configuration(atelier: &Atelier, port: u16, tls: Tls, comptes: &str) -> PathBuf {
    configuration_pop3(atelier, port, tls, comptes, "")
}

fn configuration_pop3(
    atelier: &Atelier,
    port: u16,
    tls: Tls,
    comptes: &str,
    pop3: &str,
) -> PathBuf {
    let config = Configuration {
        // Ces essais portent sur le transport, pas sur l'enveloppe.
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
        // Une seule écoute, en `STARTTLS` : la liste vide dirait la même
        // chose, et l'écrire ici la rend lisible.
        smtp_listeners: Vec::new(),
        imap_listeners: Vec::new(),
        pop3_listeners: Vec::new(),
        imap_implicit_tls: false,
        domain: String::from("mail.example.com"),
        listen: format!("127.0.0.1:{port}"),
        maildir: atelier.0.join("boite").display().to_string(),
        hosted: vec![String::from("example.com")],
        max_recipients: 100,
        listen_http: String::new(),
        listen_h3: String::new(),
        token_key: String::new(),
        max_message_octets: 10_485_760,
        max_connections: 16,
        limits: Limits::DEFAULT,
        guard: Thresholds::DEFAULT,
        tracked_sources: 64,
        api_rate: ams_guard::Rate::DEFAULT,
        // AUCUNE ÉMISSION : ces essais reçoivent, ils n'émettent pas.
        relay: ams_config::Relay::default(),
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
        tls,
        spf: ams_config::Spf::default(),
        dmarc: ams_config::Dmarc::default(),
        dkim: ams_config::Dkim::default(),
        accounts: comptes.to_string(),
        listen_pop3: pop3.to_string(),
        listen_imap: String::new(),
    };
    let chemin = atelier.0.join("ams.conf");
    std::fs::write(&chemin, ams_config::encode(&config).expect("encodable")).expect("écriture");
    chemin
}

/// Lance le serveur et attend qu'il écoute, ou explique ce qu'il a dit.
///
/// # ON NE SONDE PLUS LE PORT, ET C'EST UN DÉFAUT RÉEL QUI L'A IMPOSÉ
///
/// Cette fonction ouvrait une connexion d'essai et la fermait aussitôt, sans
/// rien lire. Le serveur y répondait sa bannière ; le pair, déjà fermé, la
/// renvoyait par un `RST` — **et un `RST` détruit la socket cliente sans passer
/// par `TIME-WAIT`**. Le port éphémère redevenait donc libre sur-le-champ, et le
/// `connect` suivant pouvait le reprendre : même quadruplet, à quelques
/// microsecondes de la connexion que le serveur n'avait pas encore effacée de sa
/// table. Le `SYN` tombait alors sur une connexion qu'il croyait établie, et la
/// nouvelle connexion mourait sans qu'un octet ne l'ait traversée.
///
/// C'est ce qui faisait échouer ce fichier une fois sur vingt-cinq — davantage
/// sous charge, la fenêtre s'élargissant avec l'ordonnancement — et ce qui a
/// fini par arrêter l'intégration continue. Le symptôme accusait le serveur, qui
/// n'y était pour rien : il écoutait, il était vivant, il avait tout dit.
///
/// **La sonde était donc la panne qu'elle prétendait mesurer.** On attend
/// maintenant que le serveur ANNONCE son écoute — il l'écrit sur son erreur
/// standard, juste après le `bind` — et l'attente ne touche plus au réseau. Le
/// port n'a pas besoin d'être sondé : entre le `bind` et le premier `accept`,
/// le noyau met les connexions en file, et le client n'y voit rien.
fn lancer(config: &Path, port: u16) -> Serveur {
    let mut enfant = Command::new(env!("CARGO_BIN_EXE_air-mail-server"))
        .arg("--config")
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("le serveur devrait se lancer");
    let journal = Arc::new(Mutex::new(String::new()));
    // ON VIDE LE TUYAU SANS DISCONTINUER : un enfant dont l'erreur standard se
    // remplit s'arrête d'écrire, donc de servir. Le fil s'achève tout seul à la
    // mort de l'enfant, quand le tuyau atteint sa fin de fichier.
    if let Some(sortie) = enfant.stderr.take() {
        let vers = Arc::clone(&journal);
        std::thread::spawn(move || {
            let mut sortie = sortie;
            let mut tampon = [0_u8; 512];
            while let Ok(lus) = std::io::Read::read(&mut sortie, &mut tampon) {
                if lus == 0 {
                    return;
                }
                let morceau = String::from_utf8_lossy(tampon.get(..lus).unwrap_or_default());
                if let Ok(mut journal) = vers.lock() {
                    journal.push_str(&morceau);
                }
            }
        });
    }
    let mut serveur = Serveur { enfant, journal };

    // La ligne que le serveur écrit juste après avoir lié son écoute. La
    // chercher AVEC le port distingue l'annonce SMTP de celles de POP3 et
    // d'IMAP, qui portent le même verbe sur d'autres adresses.
    let annonce = format!("écoute sur 127.0.0.1:{port}");
    let depart = Instant::now();
    while depart.elapsed() < Duration::from_secs(10) {
        if serveur.journal().contains(&annonce) {
            return serveur;
        }
        if let Ok(Some(_)) = serveur.enfant.try_wait() {
            // On lit ce qu'il a dit : un démarrage refusé porte toujours sa
            // raison sur l'erreur standard, et la taire ferait de ce test un
            // « le serveur n'écoute pas » sans plus d'explication.
            panic!("au démarrage : {}", serveur.plainte());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "le serveur n'écoute toujours pas au bout de dix secondes — {}",
        serveur.plainte()
    );
}

#[test]
fn le_binaire_offre_starttls_quand_la_configuration_nomme_un_certificat() {
    let atelier = atelier("chiffrement");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        "",
    );
    let _serveur = lancer(&config, port);

    let mut client = Command::new("openssl")
        .args(["s_client", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-starttls", "smtp", "-ign_eof"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect(SANS_OPENSSL);
    client
        .stdin
        .as_mut()
        .expect("entrée standard")
        .write_all(b"EHLO client.example\r\nQUIT\r\n")
        .expect("écriture");
    let dit = client.wait_with_output().expect("openssl s_client");
    let chiffre = String::from_utf8_lossy(&dit.stdout).into_owned();
    let trace = String::from_utf8_lossy(&dit.stderr).into_owned();
    let tout = format!("--- chiffré ---\n{chiffre}\n--- trace ---\n{trace}");

    assert!(tout.contains("TLSv1.3"), "pas de TLS 1.3 — C4.\n{tout}");
    // Le dialogue chiffré a bien eu lieu : la réponse au second `EHLO` et le
    // congé sont arrivés PAR le tuyau.
    assert!(
        chiffre.contains("250-mail.example.com"),
        "le EHLO chiffré n'a pas reçu de réponse.\n{tout}"
    );
    assert!(chiffre.contains("221 "), "pas de congé.\n{tout}");
}

#[test]
fn sans_certificat_le_binaire_sert_en_clair_et_ne_ment_pas() {
    // L'autre moitié de la propriété, et elle compte autant : un serveur sans
    // certificat ne doit PAS annoncer `STARTTLS`. L'annoncer ferait envoyer à un
    // pair des données qu'il croirait sur le point d'être protégées.
    let atelier = atelier("en-clair");
    let port = port_libre();
    let config = configuration(&atelier, port, Tls::default(), "");
    let mut serveur = lancer(&config, port);

    let mut flux = joindre(&mut serveur, port);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    flux.write_all(b"EHLO client.example\r\nQUIT\r\n")
        .expect("écriture");
    let mut dit = String::new();
    std::io::Read::read_to_string(&mut flux, &mut dit).expect("lecture");

    assert!(dit.contains("250-mail.example.com"), "{dit}");
    assert!(
        !dit.contains("STARTTLS"),
        "le serveur annonce STARTTLS sans savoir chiffrer.\n{dit}"
    );
}

#[test]
fn le_binaire_authentifie_un_compte_ecrit_par_l_administrateur() {
    // LA CHAÎNE ENTIÈRE, ET C'EST LE SEUL TEST QUI LA PARCOURT : une empreinte
    // Argon2id écrite dans un magasin binaire, relue par le serveur, comparée à
    // un mot de passe qui arrive par un `AUTH PLAIN` chiffré. Chaque crate prise
    // séparément est déjà juste ; ce qui se casse, ce sont les jointures.
    let atelier = atelier("authentification");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };

    // Le magasin, écrit comme `air-mail-admin account add` l'écrirait.
    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
    );
    let _serveur = lancer(&config, port);

    let mut client = Command::new("openssl")
        .args(["s_client", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-starttls", "smtp", "-ign_eof"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect(SANS_OPENSSL);
    client
        .stdin
        .as_mut()
        .expect("entrée standard")
        // `AGplYW4Ab3V2cmUtdG9p` est `\0jean\0ouvre-toi` en base64. Une seule
        // chaîne, sans continuation de ligne : une continuation garde son
        // indentation DANS la commande, et le serveur répond alors « 500 » à
        // une ligne qui a l'air juste. C'est arrivé en écrivant ce test.
        .write_all(
            concat!(
                "EHLO client.example\r\n",
                "AUTH PLAIN AGplYW4Ab3V2cmUtdG9p\r\n",
                "QUIT\r\n"
            )
            .as_bytes(),
        )
        .expect("écriture");
    let dit = client.wait_with_output().expect("openssl s_client");
    let chiffre = String::from_utf8_lossy(&dit.stdout).into_owned();

    assert!(
        chiffre.contains("250 AUTH PLAIN"),
        "le serveur n'annonce pas AUTH.\n{chiffre}"
    );
    assert!(
        chiffre.contains("235 2.7.0 Authentication successful"),
        "le compte n'a pas été reconnu.\n{chiffre}"
    );
}

#[test]
fn un_magasin_lisible_par_tous_empeche_le_demarrage() {
    // Ce ne sont que des empreintes — mais un fichier de comptes lisible par
    // tous est un DICTIONNAIRE DE NOMS à essayer, et le matériel d'une attaque
    // hors ligne que nul garde ne compte.
    let atelier = atelier("magasin-ouvert");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let magasin = atelier.0.join("comptes.bin");
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&[]).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o644))
        .expect("permissions");

    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
    );
    let sortie = Command::new(env!("CARGO_BIN_EXE_air-mail-server"))
        .arg("--config")
        .arg(&config)
        .output()
        .expect("lançable");
    assert!(!sortie.status.success(), "le serveur a démarré malgré tout");
    let plainte = String::from_utf8_lossy(&sortie.stderr);
    assert!(plainte.contains("TOUT LE MONDE"), "{plainte}");
    assert!(plainte.contains("magasin de comptes"), "{plainte}");
}

/// **UNE CLÉ DE SIGNATURE LISIBLE PAR TOUS EMPÊCHE LE DÉMARRAGE**, comme celle
/// de TLS et pour la même raison : qui la vole signe en notre nom, et rien ne le
/// distingue de nous.
#[test]
fn une_cle_dkim_lisible_par_tous_empeche_le_demarrage() {
    let atelier = atelier("dkim-ouvert");
    let cle = atelier.0.join("dkim.pem");
    // Une clé Ed25519 jetable : ce qu'on éprouve est le REFUS, pas la clé.
    std::fs::write(
        &cle,
        "-----BEGIN PRIVATE KEY-----\n\
         MC4CAQAwBQYDK2VwBCIEIPycWR71gsJjQjlyixhg1EFwd/RmkyoHfIBubnK3v8rE\n\
         -----END PRIVATE KEY-----\n",
    )
    .expect("écriture");
    std::fs::set_permissions(&cle, std::fs::Permissions::from_mode(0o644)).expect("permissions");

    let port = port_libre();
    let mut config = configuration(&atelier, port, Tls::default(), "");
    reecrire_avec_dkim(&mut config, &cle);
    let sortie = Command::new(env!("CARGO_BIN_EXE_air-mail-server"))
        .arg("--config")
        .arg(&config)
        .output()
        .expect("lançable");
    assert!(!sortie.status.success(), "le serveur a démarré malgré tout");
    let plainte = String::from_utf8_lossy(&sortie.stderr);
    assert!(plainte.contains("TOUT LE MONDE"), "{plainte}");
    assert!(plainte.contains("clé DKIM"), "{plainte}");

    // Resserrée, elle passe : le refus vise les permissions, pas la clé.
    std::fs::set_permissions(&cle, std::fs::Permissions::from_mode(0o600)).expect("permissions");
    let mut serveur = lancer(&config, port);
    let mut flux = joindre(&mut serveur, port);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    flux.write_all(b"QUIT\r\n").expect("écriture");
    let dit = lire_jusqu_au_conge(&mut flux, &mut serveur);
    assert!(dit.contains("220 "), "{dit}");
}

/// Réécrit une configuration en y posant une écoute POP3 en TLS implicite.
fn reecrire_avec_pop3_implicite(config: &PathBuf, port: u16) {
    let brut = std::fs::read(config).expect("lecture");
    let mut lue = ams_config::decode(&brut).expect("configuration lisible");
    lue.pop3_listeners = vec![ams_config::Listener {
        address: format!("127.0.0.1:{port}"),
        implicit_tls: true,
    }];
    std::fs::write(config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
}

/// Réécrit une configuration en y posant une écoute IMAP en TLS implicite.
fn reecrire_avec_imap(config: &PathBuf, port: u16) {
    let brut = std::fs::read(config).expect("lecture");
    let mut lue = ams_config::decode(&brut).expect("configuration lisible");
    lue.imap_listeners = vec![ams_config::Listener {
        address: format!("127.0.0.1:{port}"),
        implicit_tls: true,
    }];
    std::fs::write(config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
}

/// **UN CLIENT QUI NE SAIT RIEN DE NOUS**, et qui n'est pas de notre main.
///
/// # POURQUOI `curl` PLUTÔT QU'UN CLIENT ÉCRIT ICI
///
/// Tous les autres essais IMAP de ce dépôt parlent le protocole tel que NOUS le
/// comprenons : ils sont écrits par la même main que le serveur, et une erreur
/// de lecture de la RFC s'y retrouverait des deux côtés. `libcurl` n'a jamais
/// entendu parler de nous — il a ses propres idées sur ce qu'une réponse doit
/// contenir, et il les a formées contre d'autres serveurs.
///
/// Ce qu'il exerce ici : `LIST` avec ses drapeaux de hiérarchie, `SELECT`,
/// `SEARCH`, `STATUS`, et un `FETCH` par UID qui rend le message ENTIER.
///
/// **Il s'abstient là où `curl` manque**, plutôt que de rendre un vert qui ne
/// prouverait rien.
#[test]
fn un_client_curl_releve_le_courrier() {
    let atelier = atelier("interop-curl");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("IGNORÉ : `curl` est absent — cet essai n'a RIEN éprouvé.");
        return;
    }

    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let port_imap = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        "",
    );
    reecrire_avec_imap(&config, port_imap);
    let mut serveur = lancer(&config, port_smtp);

    // ── Un message arrive par SMTP ──────────────────────────────────────────
    let mut flux = joindre(&mut serveur, port_smtp);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    flux.write_all(
        concat!(
            "EHLO client.example\r\n",
            "MAIL FROM:<expediteur@ailleurs.example>\r\n",
            "RCPT TO:<jean@example.com>\r\n",
            "DATA\r\n",
            "Subject: pour curl\r\n\r\nle corps que curl doit relire\r\n.\r\n",
            "QUIT\r\n"
        )
        .as_bytes(),
    )
    .expect("écriture");
    let dit = lire_jusqu_au_conge(&mut flux, &mut serveur);
    assert!(
        dit.contains("250 2.0.0"),
        "le message doit être accepté : {dit}"
    );

    let appeler = |url: &str, commande: Option<&str>| -> String {
        let mut curl = Command::new("curl");
        curl.arg("-s")
            .arg("--insecure")
            .args(["-u", "jean:ouvre-toi"])
            .arg(url);
        if let Some(brute) = commande {
            curl.args(["-X", brute]);
        }
        let sortie = curl.output().expect("curl s'exécute");
        reponse_de_curl(&sortie)
    };
    let racine = format!("imaps://127.0.0.1:{port_imap}/");

    // ── `LIST`, et ses drapeaux de hiérarchie ───────────────────────────────
    let liste = appeler(&racine, None);
    assert!(
        liste.contains("\"INBOX\""),
        "curl doit voir la boîte : {liste}"
    );

    // ── `STATUS`, qui compte le message qu'on vient de remettre ─────────────
    let etat = appeler(&racine, Some("STATUS INBOX (MESSAGES)"));
    assert!(
        etat.contains("MESSAGES 1"),
        "curl doit compter un message : {etat}"
    );

    // ── `SEARCH`, puis le `FETCH` par UID qui rend le message ENTIER ────────
    let boite = format!("imaps://127.0.0.1:{port_imap}/INBOX");
    let uid = appeler(&boite, Some("FETCH 1 UID"));
    let numero: String = uid
        .split("UID ")
        .nth(1)
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    assert!(!numero.is_empty(), "curl doit lire un UID : {uid}");

    let message = appeler(&format!("{boite};UID={numero}"), None);
    assert!(
        message.contains("Subject: pour curl"),
        "curl doit relire le sujet : {message}"
    );
    assert!(
        message.contains("le corps que curl doit relire"),
        "curl doit relire le corps : {message}"
    );
}

/// **LE MÊME CLIENT TIERS, MAIS QUI ÉMET.**
///
/// # CE QUE LES AUTRES ESSAIS D'INTEROPÉRABILITÉ NE FONT PAS
///
/// `interop.rs` rejoue des conversations ENREGISTRÉES de Postfix, d'Exim et
/// d'OpenSMTPD : d'excellentes données, mais figées. Rien dans ce dépôt ne fait
/// parler un client tiers VIVANT, qui décide lui-même de ce qu'il envoie et
/// quand.
///
/// `curl` le fait, et il ne se contente pas du minimum : il monte `STARTTLS`,
/// s'authentifie, puis écrit `MAIL FROM:<…> SIZE=72` — **il emploie l'extension
/// `SIZE` que nous annonçons**, ce qu'aucun de nos essais ne lui demandait.
/// Annoncer une extension qu'on ne saurait pas lire se paierait ici.
#[test]
fn un_client_curl_soumet_un_message() {
    let atelier = atelier("interop-curl-smtp");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("IGNORÉ : `curl` est absent — cet essai n'a RIEN éprouvé.");
        return;
    }

    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        "",
    );
    let _serveur = lancer(&config, port_smtp);

    let lettre = atelier.0.join("lettre.eml");
    std::fs::write(
        &lettre,
        "From: <jean@example.com>\r\nSubject: envoi par curl\r\n\r\nle corps venu de curl\r\n",
    )
    .expect("écriture");

    // `--ssl-reqd` : `curl` REFUSE de continuer en clair. C'est ce qui fait de
    // cet essai une vérification du `STARTTLS` autant que de la soumission.
    let sortie = Command::new("curl")
        .arg("-s")
        .arg("--insecure")
        .arg("--ssl-reqd")
        .args(["-u", "jean:ouvre-toi"])
        .args(["--mail-from", "jean@example.com"])
        .args(["--mail-rcpt", "jean@example.com"])
        .arg("-T")
        .arg(&lettre)
        .arg(format!("smtp://127.0.0.1:{port_smtp}"))
        .output()
        .expect("curl s'exécute");
    assert!(
        sortie.status.success(),
        "curl doit aboutir : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );

    // ── ET LE MESSAGE EST DANS LA BOÎTE ────────────────────────────────────
    //
    // Un `250` ne prouve rien tout seul : c'est le disque qui dit si le message
    // a été remis.
    let boite = atelier.0.join("boite").join("jean");
    let trouve = ["new", "cur"].iter().any(|dossier| {
        std::fs::read_dir(boite.join(dossier))
            .into_iter()
            .flatten()
            .flatten()
            .any(|entree| {
                std::fs::read_to_string(entree.path())
                    .unwrap_or_default()
                    .contains("le corps venu de curl")
            })
    });
    assert!(trouve, "le message soumis par curl doit être dans la boîte");
}

/// **LE MÊME CLIENT TIERS, SUR L'AUTRE PORTE.**
///
/// `libcurl` parle POP3 comme il parle IMAP, et avec les mêmes idées venues
/// d'ailleurs. Ce qu'il exerce ici : `LIST`, qui rend un numéro et une TAILLE
/// par message, et `RETR`, qui rend le message entier.
///
/// La taille compte : c'est la seule réponse de ce protocole que le client peut
/// confronter à ce qu'il reçoit ensuite. Un serveur qui annoncerait autre chose
/// que ce qu'il livre ferait échouer les clients qui préallouent.
#[test]
fn un_client_curl_releve_le_courrier_en_pop3() {
    let atelier = atelier("interop-curl-pop3");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("IGNORÉ : `curl` est absent — cet essai n'a RIEN éprouvé.");
        return;
    }

    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        &format!("127.0.0.1:{port_pop3}"),
    );
    // Le 995 : la poignée de main AVANT le premier octet, comme `curl` l'attend
    // d'une URL `pop3s`.
    reecrire_avec_pop3_implicite(&config, port_pop3);
    let mut serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);

    let mut flux = joindre(&mut serveur, port_smtp);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    flux.write_all(
        concat!(
            "EHLO client.example\r\n",
            "MAIL FROM:<expediteur@ailleurs.example>\r\n",
            "RCPT TO:<jean@example.com>\r\n",
            "DATA\r\n",
            "Subject: pour curl en pop3\r\n\r\nle corps que curl doit relever\r\n.\r\n",
            "QUIT\r\n"
        )
        .as_bytes(),
    )
    .expect("écriture");
    let dit = lire_jusqu_au_conge(&mut flux, &mut serveur);
    assert!(
        dit.contains("250 2.0.0"),
        "le message doit être accepté : {dit}"
    );

    let appeler = |chemin: &str| -> String {
        let sortie = Command::new("curl")
            .arg("-s")
            .arg("--insecure")
            .args(["-u", "jean:ouvre-toi"])
            .arg(format!("pop3s://127.0.0.1:{port_pop3}/{chemin}"))
            .output()
            .expect("curl s'exécute");
        reponse_de_curl(&sortie)
    };

    // ── `LIST` : un numéro et une taille ────────────────────────────────────
    let liste = appeler("");
    let premiere = liste.lines().next().unwrap_or_default().to_string();
    let taille: usize = premiere
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);
    assert!(
        premiere.starts_with("1 ") && taille > 0,
        "curl doit lire un numéro et une taille : {liste}"
    );

    // ── `RETR` : le message entier, et la taille annoncée était la bonne ────
    let message = appeler("1");
    assert!(
        message.contains("Subject: pour curl en pop3"),
        "curl doit relever le sujet : {message}"
    );
    assert!(
        message.contains("le corps que curl doit relever"),
        "curl doit relever le corps : {message}"
    );
    // **LA TAILLE ANNONCÉE EST CELLE DU MESSAGE**, aux fins de ligne près : un
    // client qui préalloue sur cette valeur ne doit pas se retrouver court.
    assert!(
        message.len() <= taille,
        "`LIST` annonce {taille} octets et `RETR` en rend {} : un client qui \
         préalloue serait pris de court",
        message.len()
    );
}

/// Réécrit une configuration en y posant DEUX écoutes POP3, de modes opposés.
fn reecrire_avec_deux_pop3(config: &mut PathBuf, explicite: u16, implicite: u16) {
    let brut = std::fs::read(&config).expect("lecture");
    let mut lue = ams_config::decode(&brut).expect("configuration lisible");
    lue.pop3_listeners = vec![
        ams_config::Listener {
            address: format!("127.0.0.1:{explicite}"),
            implicit_tls: false,
        },
        ams_config::Listener {
            address: format!("127.0.0.1:{implicite}"),
            implicit_tls: true,
        },
    ];
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
}

/// Réécrit une configuration en y ajoutant un signataire DKIM.
fn reecrire_avec_dkim(config: &mut PathBuf, cle: &Path) {
    let brut = std::fs::read(&config).expect("lecture");
    let mut lue = ams_config::decode(&brut).expect("configuration lisible");
    lue.dkim = ams_config::Dkim {
        selector: String::from("epreuve"),
        private_key_path: cle.display().to_string(),
    };
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
}

/// Lit jusqu'au `221`, ou jusqu'à ce que le pair raccroche.
///
/// `read_to_string` attendrait la fermeture ; or un serveur qui va bien répond
/// `221` **puis** ferme, et une lecture qui expire entre les deux ferait échouer
/// le test pour une raison qui n'est pas celle qu'il éprouve.
fn lire_jusqu_au_conge(flux: &mut TcpStream, serveur: &mut Serveur) -> String {
    use std::io::Read as _;
    let mut tout = String::new();
    let mut tampon = [0_u8; 1024];
    while !tout.contains("221 ") {
        match flux.read(&mut tampon) {
            Ok(0) => break,
            Ok(lus) => tout.push_str(&String::from_utf8_lossy(&tampon[..lus])),
            Err(erreur) => {
                // ON NE TUE PLUS POUR LIRE : le journal est recopié en continu
                // par un fil, et se lit à tout instant. Tuer d'abord, c'était
                // effacer l'état du serveur avant de le rapporter.
                panic!(
                    "lecture ({erreur}) après :\n{tout}\n--- serveur ---\n{}",
                    serveur.plainte()
                )
            }
        }
    }
    tout
}

#[test]
fn chaque_destinataire_recoit_dans_sa_boite() {
    // LA CHAÎNE ENTIÈRE, VUE DU DISQUE : deux comptes, un message adressé aux
    // deux, deux fichiers dans deux répertoires. Chaque pièce prise séparément
    // était déjà juste ; ce qui casse, ce sont les jointures.
    let atelier = atelier("deux-boites");
    let magasin = atelier.0.join("comptes.bin");
    let comptes: Vec<ams_auth::Account> = ["jean", "paul"]
        .iter()
        .map(|nom| ams_auth::Account {
            login: (*nom).to_string(),
            hash: String::from(ams_auth::DUMMY_HASH),
            addresses: vec![format!("{nom}@example.com")],
        })
        .collect();
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls::default(),
        &magasin.display().to_string(),
    );
    let mut serveur = lancer(&config, port);

    let mut flux = joindre(&mut serveur, port);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    // Les `\r\n` sont ÉCHAPPÉS, et il faut y regarder à deux fois : un saut
    // de ligne réel dans ce littéral donnerait un `LF` nu, que le serveur
    // refuse de prendre pour une fin de ligne (contrebandage SMTP). Il
    // attendrait alors le `CRLF` qui ne vient pas, et le test échouerait en
    // accusant le serveur d'être muet. C'est arrivé.
    flux.write_all(
        concat!(
            "EHLO client.example\r\n",
            "MAIL FROM:<expediteur@ailleurs.example>\r\n",
            "RCPT TO:<jean@example.com>\r\n",
            "RCPT TO:<paul@example.com>\r\n",
            "RCPT TO:<personne@example.com>\r\n",
            "DATA\r\n",
            "Subject: pour deux\r\n\r\nbonjour\r\n.\r\n",
            "QUIT\r\n"
        )
        .as_bytes(),
    )
    .expect("écriture");
    let dit = lire_jusqu_au_conge(&mut flux, &mut serveur);

    // Une adresse qu'aucun compte ne déclare est refusée — CE N'EST PLUS UN
    // FOURRE-TOUT, même dans un domaine hébergé.
    //
    // **ET LE REFUS DIT LEQUEL** : `example.com` est un domaine dont ce serveur
    // répond, donc `personne@example.com` est une BOÎTE QUI N'EXISTE PAS
    // (`5.1.1`), et non un relais qu'on nie (`5.7.1`). C'est cet état étendu-là
    // que le rapport de non-remise portera jusqu'à l'expéditeur.
    assert!(dit.contains("550 5.1.1 Mailbox unavailable"), "{dit}");
    assert!(
        !dit.contains("5.7.1"),
        "aucun relais n'est en cause ici : {dit}"
    );
    assert!(dit.contains("250 2.0.0 Message accepted"), "{dit}");

    // Et sur le disque : un message dans chaque boîte, aucun ailleurs.
    for nom in ["jean", "paul"] {
        let recus: Vec<_> = std::fs::read_dir(atelier.0.join("boite").join(nom).join("new"))
            .expect("boîte lisible")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(recus.len(), 1, "boîte de {nom} : {dit}");
        let contenu = std::fs::read_to_string(recus[0].path()).expect("message lisible");
        assert!(contenu.contains("bonjour"), "{contenu}");
    }
    assert!(
        !atelier.0.join("boite").join("personne").exists(),
        "une boîte a été créée pour une adresse refusée"
    );
}

/// Dialogue POP3 chiffré : rend ce que le client a lu dans le tuyau.
fn pop3(port: u16, dialogue: &str) -> String {
    let mut processus = Command::new("openssl")
        .args(["s_client", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-starttls", "pop3", "-ign_eof"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect(SANS_OPENSSL);
    processus
        .stdin
        .as_mut()
        .expect("entrée standard")
        .write_all(dialogue.as_bytes())
        .expect("écriture");
    let sortie = processus.wait_with_output().expect("openssl s_client");
    String::from_utf8_lossy(&sortie.stdout).into_owned()
}

/// Dialogue POP3 sur un port dont le TLS est IMPLICITE : pas de `-starttls`.
fn pop3_implicite(port: u16, dialogue: &str) -> String {
    let mut processus = Command::new("openssl")
        .args(["s_client", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-ign_eof", "-quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect(SANS_OPENSSL);
    processus
        .stdin
        .as_mut()
        .expect("entrée standard")
        .write_all(dialogue.as_bytes())
        .expect("écriture");
    let sortie = processus.wait_with_output().expect("openssl s_client");
    String::from_utf8_lossy(&sortie.stdout).into_owned()
}

/// **LE 110 ET LE 995 SE SERVENT ENSEMBLE**, chacun dans son mode.
///
/// # CE QUI N'ÉTAIT PAS SERVABLE DU TOUT
///
/// `listenPop3` n'avait pas de champ de mode, là où l'IMAP en avait un : le 995
/// ne pouvait donc pas s'ouvrir. Un exploitant qui l'y redirigeait obtenait un
/// port qui répond EN CLAIR à un client ayant déjà commencé sa poignée de main,
/// et le client y lit `WRONG_VERSION_NUMBER`.
#[test]
fn le_pop3_sert_ses_deux_ports_chacun_dans_son_mode() {
    let atelier = atelier("pop3-deux-ports");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };

    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let explicite = port_libre();
    let implicite = port_libre();
    let mut config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        &format!("127.0.0.1:{explicite}"),
    );
    // LES DEUX ÉCOUTES, chacune avec son mode.
    reecrire_avec_deux_pop3(&mut config, explicite, implicite);
    let serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(explicite);
    serveur.attendre_l_ecoute(implicite);

    // Le 110 : `STLS` d'abord, puis la conversation.
    let clair = pop3(explicite, "USER jean\r\nPASS ouvre-toi\r\nSTAT\r\nQUIT\r\n");
    assert!(clair.contains("+OK"), "port explicite : {clair}");

    // **LE 995 : LA POIGNÉE DE MAIN AVANT LE PREMIER OCTET.** `openssl` y va
    // sans `-starttls`, et c'est tout ce qui change.
    let chiffre = pop3_implicite(implicite, "USER jean\r\nPASS ouvre-toi\r\nSTAT\r\nQUIT\r\n");
    assert!(
        chiffre.contains("+OK POP3 server ready"),
        "port implicite : {chiffre}"
    );
    // ET IL N'ANNONCE PAS `STLS` : il est déjà chiffré.
    let capa = pop3_implicite(implicite, "CAPA\r\nQUIT\r\n");
    assert!(
        !capa.contains("STLS"),
        "un port implicite n'offre pas STLS : {capa}"
    );

    let journal = serveur.journal();
    assert!(
        journal.contains(&format!(
            "POP3 écoute sur 127.0.0.1:{explicite} en STARTTLS"
        )),
        "{journal}"
    );
    assert!(
        journal.contains(&format!(
            "POP3 écoute sur 127.0.0.1:{implicite} en TLS implicite"
        )),
        "{journal}"
    );
}

#[test]
fn un_client_pop3_releve_puis_efface_son_courrier() {
    // LA CHAÎNE ENTIÈRE, DANS L'AUTRE SENS : un message remis par SMTP, relevé
    // par POP3 sur un second port, puis effacé — et le disque le confirme.
    let atelier = atelier("pop3");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };

    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let comptes = vec![ams_auth::Account {
        login: String::from("jean"),
        hash: empreinte,
        addresses: vec![String::from("jean@example.com")],
    }];
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&comptes).expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        &format!("127.0.0.1:{port_pop3}"),
    );
    let mut serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);

    // ── 1. Un message arrive par SMTP ───────────────────────────────────────
    let mut flux = joindre(&mut serveur, port_smtp);
    flux.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("délai");
    flux.write_all(
        concat!(
            "EHLO client.example\r\n",
            "MAIL FROM:<expediteur@ailleurs.example>\r\n",
            "RCPT TO:<jean@example.com>\r\n",
            "DATA\r\n",
            "Subject: par la poste\r\n\r\nbonjour jean\r\n.\r\n",
            "QUIT\r\n"
        )
        .as_bytes(),
    )
    .expect("écriture SMTP");
    let mut dit = String::new();
    std::io::Read::read_to_string(&mut flux, &mut dit).expect("lecture SMTP");
    assert!(dit.contains("250 2.0.0 Message accepted"), "{dit}");

    // ── 2. Le client POP3 le relève ─────────────────────────────────────────
    let vu = pop3(
        port_pop3,
        concat!(
            "USER jean\r\n",
            "PASS ouvre-toi\r\n",
            "STAT\r\n",
            "UIDL\r\n",
            "RETR 1\r\n",
            "QUIT\r\n"
        ),
    );
    assert!(vu.contains("+OK Mailbox open"), "connexion refusée.\n{vu}");

    // ── UNE COMMANDE, UNE RÉPONSE (RFC 1939 §3) ─────────────────────────────
    //
    // ON COMPTE, PARCE QUE `contains` NE VOIT PAS UNE RÉPONSE DE TROP. Les
    // assertions de cet essai cherchaient toutes une PRÉSENCE, et le serveur
    // émettait deux réponses au `PASS` — un `+OK` avant d'ouvrir la boîte, puis
    // `+OK Mailbox open`. Tout était présent, rien n'était aligné, et tout
    // client conforme se retrouvait décalé d'un cran dès l'authentification.
    //
    // Six commandes sont envoyées ; `RETR` et `UIDL` sont MULTILIGNES et leur
    // corps ne commence pas par un indicateur d'état en début de ligne, si bien
    // que compter les lignes qui commencent par `+OK` ou `-ERR` compte
    // exactement les réponses. La bannière et le `+OK` du `STLS`, eux, ne sont
    // pas comptés : `openssl s_client -starttls pop3` les consomme lui-même
    // pour monter le chiffrement, et ils n'atteignent pas sa sortie.
    let reponses = vu
        .lines()
        .filter(|ligne| ligne.starts_with("+OK") || ligne.starts_with("-ERR"))
        .count();
    assert_eq!(
        reponses, 6,
        "six réponses attendues, une par commande.\n{vu}"
    );
    assert!(
        vu.contains("+OK 1 "),
        "STAT n'a pas compté le message.\n{vu}"
    );
    assert!(
        vu.contains("bonjour jean"),
        "le message n'est pas venu.\n{vu}"
    );
    assert!(
        vu.contains("Subject: par la poste"),
        "l'en-tête manque.\n{vu}"
    );
    // Le terminateur d'une réponse multiligne, et rien après lui.
    assert!(vu.contains("\r\n.\r\n"), "pas de terminateur.\n{vu}");

    // Le message est TOUJOURS là : `RETR` ne supprime rien.
    let restants = || {
        std::fs::read_dir(atelier.0.join("boite").join("jean").join("new"))
            .expect("boîte lisible")
            .count()
    };
    assert_eq!(restants(), 1, "RETR a effacé quelque chose");

    // ── 3. Une seconde session efface ───────────────────────────────────────
    let vu = pop3(
        port_pop3,
        concat!(
            "USER jean\r\n",
            "PASS ouvre-toi\r\n",
            "DELE 1\r\n",
            "QUIT\r\n"
        ),
    );
    assert!(vu.contains("+OK Message deleted"), "{vu}");
    assert_eq!(restants(), 0, "le QUIT n'a pas appliqué l'effacement");
}

#[test]
fn un_quit_sans_dele_n_efface_rien_et_un_mauvais_mot_de_passe_non_plus() {
    let atelier = atelier("pop3-refus");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&[ams_auth::Account {
            login: String::from("jean"),
            hash: empreinte,
            addresses: vec![String::from("jean@example.com")],
        }])
        .expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        &format!("127.0.0.1:{port_pop3}"),
    );
    let serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);

    // UN MAUVAIS MOT DE PASSE N'OUVRE RIEN, et ne dit pas pourquoi.
    let vu = pop3(port_pop3, "USER jean\r\nPASS autre\r\nSTAT\r\nQUIT\r\n");
    assert!(vu.contains("-ERR Authentication failed"), "{vu}");
    assert!(
        !vu.contains("+OK Mailbox open"),
        "une session s'est ouverte.\n{vu}"
    );

    // Un compte INCONNU obtient exactement la même réponse.
    let autre = pop3(port_pop3, "USER paul\r\nPASS ouvre-toi\r\nQUIT\r\n");
    assert!(autre.contains("-ERR Authentication failed"), "{autre}");
}

/// **POP3 ÉCRIT AU JOURNAL D'AUDIT, ET REGROUPE CE QUI SE RÉPÈTE** (0.2.38).
///
/// Deux refus, puis deux ouvertures, depuis la même adresse : une entrée de
/// chaque, qui dit le protocole et l'adresse. Un compte inconnu n'écrit rien —
/// pas même un fichier à son nom.
#[test]
fn pop3_ecrit_au_journal_d_audit_et_regroupe() {
    let atelier = atelier("pop3-audit");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&[ams_auth::Account {
            login: String::from("jean"),
            hash: empreinte,
            addresses: vec![String::from("jean@example.com")],
        }])
        .expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
        &format!("127.0.0.1:{port_pop3}"),
    );
    let repertoire = atelier.0.join("audit");
    let mut lue =
        ams_config::decode(&std::fs::read(&config).expect("relisible")).expect("décodable");
    lue.audit = repertoire.display().to_string();
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
    let serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);

    for _ in 0..2 {
        let vu = pop3(port_pop3, "USER jean\r\nPASS autre\r\nQUIT\r\n");
        assert!(vu.contains("-ERR Authentication failed"), "{vu}");
    }
    let vu = pop3(port_pop3, "USER paul\r\nPASS ouvre-toi\r\nQUIT\r\n");
    assert!(vu.contains("-ERR Authentication failed"), "{vu}");
    for _ in 0..2 {
        let vu = pop3(
            port_pop3,
            "USER jean@example.com\r\nPASS ouvre-toi\r\nQUIT\r\n",
        );
        assert!(vu.contains("+OK"), "{vu}");
    }

    // L'écriture passe par un fil : on laisse la file se vider.
    let fichier = repertoire.join("jean.jsonl");
    for _ in 0..200 {
        let ecrites = std::fs::read_to_string(&fichier).unwrap_or_default();
        if ecrites.lines().count() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // Un peu plus, pour qu'une entrée de trop ait le temps d'apparaître.
    std::thread::sleep(Duration::from_millis(200));
    let lignes: Vec<String> = std::fs::read_to_string(&fichier)
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lignes.len(), 2, "une entrée par geste répété : {lignes:#?}");
    assert!(
        lignes[0].contains(r#""event":"auth.refused""#),
        "{}",
        lignes[0]
    );
    assert!(
        lignes[1].contains(r#""event":"session.opened""#),
        "{}",
        lignes[1]
    );
    for ligne in &lignes {
        assert!(ligne.contains(r#""detail":"pop3""#), "{ligne}");
        assert!(ligne.contains(r#""source":"127.0.0.1""#), "{ligne}");
        assert!(
            !ligne.contains("ouvre-toi") && !ligne.contains("autre"),
            "{ligne}"
        );
    }
    assert!(
        !repertoire.join("paul.jsonl").exists(),
        "un compte inconnu a laissé un fichier à son nom"
    );
}

/// Un client SCRAM-SHA-256 en SMTP : rend la dernière réponse du serveur.
fn scram_smtp(port: u16, login: &str, mot_de_passe: &[u8]) -> String {
    use std::io::{BufRead as _, BufReader};
    let mut processus = Command::new("openssl")
        .args(["s_client", "-quiet", "-starttls", "smtp", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect(SANS_OPENSSL);
    let mut entree = processus.stdin.take().expect("entrée");
    let mut sortie = BufReader::new(processus.stdout.take().expect("sortie"));
    // Écrit une ligne, et rend la dernière ligne de la réponse.
    let mut dire = |ligne: &str| -> String {
        entree
            .write_all(format!("{ligne}\r\n").as_bytes())
            .expect("écriture");
        loop {
            let mut lue = String::new();
            assert_ne!(sortie.read_line(&mut lue).expect("lecture"), 0, "{ligne}");
            // `-starttls` peut laisser une ligne de son propre échange.
            if lue.as_bytes().get(3) == Some(&b' ') && !lue.starts_with("220 ") {
                return String::from(lue.trim_end());
            }
        }
    };
    assert!(dire("EHLO client.example.com").starts_with("250 "));
    let bare = format!("n={login},r=client");
    let defi = dire(&format!(
        "AUTH SCRAM-SHA-256 {}",
        base64(format!("n,,{bare}").as_bytes())
    ));
    let defi = defi.strip_prefix("334 ").expect("un défi").to_string();
    let mut place = [0_u8; 512];
    let lus = ams_sasl::decode_base64(defi.as_bytes(), &mut place).expect("du base64");
    let premier = String::from_utf8(place[..lus].to_vec()).expect("de l'UTF-8");
    let champ = |nom: &str| {
        premier
            .split(',')
            .find_map(|un| un.strip_prefix(nom))
            .expect("un champ")
            .to_string()
    };
    let mut sel = [0_u8; 64];
    let lus = ams_sasl::decode_base64(champ("s=").as_bytes(), &mut sel).expect("le sel");
    let iterations = champ("i=").parse().expect("des itérations");
    let sale = ams_sasl::derive_salted_password(mot_de_passe, &sel[..lus], iterations);
    let sans_preuve = format!("c=biws,r={}", champ("r="));
    let message = format!("{bare},{premier},{sans_preuve}");
    let preuve = {
        let clef = ams_sasl::client_key(&sale);
        ams_sasl::client_proof(&clef, &ams_sasl::stored_key(&clef), message.as_bytes())
    };
    let fin = dire(&base64(
        format!("{sans_preuve},p={}", base64(&preuve)).as_bytes(),
    ));
    let fin = match fin.starts_with("334 ") {
        true => dire(""),
        false => fin,
    };
    let _ = processus.kill();
    let _ = processus.wait();
    fin
}

/// **QUAND LE SERVEUR NE SAIT PAS LIRE SES RÈGLES, C'EST LUI QUI EST EN PANNE** :
/// aucun compte ne s'ouvre, tous lisent la même erreur temporaire, et nos
/// propres clients ne se font pas bannir — ni la réception avec eux.
#[test]
fn un_fichier_d_acces_illisible_ne_bannit_personne_et_laisse_arriver_le_courrier() {
    let atelier = atelier("acces-panne");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let comptes = atelier.0.join("comptes.bin");
    let jean = ams_auth::Account {
        login: String::from("jean"),
        hash: ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable"),
        addresses: vec![String::from("jean@example.com")],
    };
    let octets = ams_config::encode_accounts(&[jean]).expect("encodable");
    ams_fichier::poser(&comptes, &octets).expect("posé");
    std::fs::set_permissions(&comptes, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");
    let acces = atelier.0.join("acces.bin");
    std::fs::write(&acces, b"ceci n'est pas un fichier d'acces").expect("écrit");
    std::fs::set_permissions(&acces, std::fs::Permissions::from_mode(0o666)).expect("permissions");

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &comptes.display().to_string(),
        &format!("127.0.0.1:{port_pop3}"),
    );
    let mut lue =
        ams_config::decode(&std::fs::read(&config).expect("relisible")).expect("décodable");
    lue.access = acces.display().to_string();
    // La troisième faute bannirait.
    lue.guard.invalid_frames_per_minute = 2;
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
    let mut serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);

    let ouvrir = |secret: &str| {
        pop3(
            port_pop3,
            &format!("USER jean\r\nPASS {secret}\r\nQUIT\r\n"),
        )
    };
    for secret in ["autre", "ouvre-toi", "autre", "autre", "ouvre-toi"] {
        let dit = ouvrir(secret);
        assert!(
            dit.contains("-ERR [SYS/TEMP] Temporary authentication failure"),
            "{dit}"
        );
    }
    let journal = serveur.journal();
    assert!(journal.contains("ALERTE acces-illisible"), "{journal}");
    // Un fichier que tous peuvent écrire se signale.
    assert!(journal.contains("les adresses permises `"), "{journal}");

    let mut flux = joindre(&mut serveur, port_smtp);
    flux.write_all(
        b"EHLO client.example.com\r\nMAIL FROM:<ailleurs@example.net>\r\n\
          RCPT TO:<jean@example.com>\r\nDATA\r\nSubject: essai\r\n\r\nbonjour\r\n.\r\nQUIT\r\n",
    )
    .expect("écriture");
    let dit = lire_jusqu_au_conge(&mut flux, &mut serveur);
    assert!(dit.contains("250 2.0.0 Message accepted"), "{dit}");

    // Réparé, il rouvre sans redémarrage.
    ams_fichier::poser(&acces, &ams_config::encode_access(&[]).expect("encodable")).expect("posé");
    std::thread::sleep(Duration::from_millis(1_200));
    let dit = ouvrir("ouvre-toi");
    assert!(dit.contains("+OK Mailbox open"), "{dit}");
}

/// **LES ADRESSES PERMISES VALENT AU COURRIER**, quelle que soit la forme du nom
/// et le mécanisme, sans redémarrage.
#[test]
fn un_compte_restreint_se_refuse_hors_de_ses_reseaux_comme_un_mauvais_mot_de_passe() {
    const CLEF_SCRAM: [u8; 32] = [5; 32];
    let atelier = atelier("acces-courrier");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    let compte = |login: &str, adresses: &[&str]| ams_auth::Account {
        login: String::from(login),
        hash: empreinte.clone(),
        addresses: adresses.iter().map(|une| String::from(*une)).collect(),
    };
    let verificateur = ams_auth::scram_deriver(
        b"ouvre-toi",
        "jean",
        &empreinte,
        [3; 16],
        4_096,
        [9; 12],
        &CLEF_SCRAM,
    )
    .expect("dérivation");
    let pose = |nom: &str, octets: &[u8]| {
        let chemin = atelier.0.join(nom);
        ams_fichier::poser(&chemin, octets).expect("posé");
        std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(0o600))
            .expect("permissions");
        chemin.display().to_string()
    };
    let comptes = pose(
        "comptes.bin",
        &ams_config::encode_accounts(&[
            compte("jean", &["jean@example.com", "alertes@example.com"]),
            compte("paul", &["paul@example.com"]),
        ])
        .expect("encodable"),
    );
    let clef_scram = pose("scram.key", &CLEF_SCRAM);
    let scram = pose(
        "scram.bin",
        &ams_config::encode_scram(&[verificateur]).expect("encodable"),
    );
    let acces = pose(
        "acces.bin",
        &ams_config::encode_access(&[]).expect("encodable"),
    );

    let port_smtp = port_libre();
    let port_pop3 = port_libre();
    let config = configuration_pop3(
        &atelier,
        port_smtp,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &comptes,
        &format!("127.0.0.1:{port_pop3}"),
    );
    let mut lue =
        ams_config::decode(&std::fs::read(&config).expect("relisible")).expect("décodable");
    lue.access = acces;
    lue.scram_key = clef_scram;
    lue.scram_store = scram;
    lue.guard.invalid_frames_per_minute = 1_000;
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
    let serveur = lancer(&config, port_smtp);
    serveur.attendre_l_ecoute(port_pop3);
    // La seule ligne qui répond à `PASS` ; le reste du tuyau parle de TLS.
    let ouvrir = |nom: &str, secret: &str| {
        let dit = pop3(
            port_pop3,
            &format!("USER {nom}\r\nPASS {secret}\r\nQUIT\r\n"),
        );
        dit.lines()
            .filter(|ligne| ligne.starts_with("-ERR") || ligne.contains("Mailbox open"))
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("|")
    };
    const REFUS: &str = "-ERR Authentication failed";
    let refus = ouvrir("jean", "autre");
    assert!(refus.starts_with(REFUS), "{refus}");
    // ── UNE RÈGLE POSÉE S'APPLIQUE, sans redémarrage ────────────────────────
    let regler = |mode, reseau: &str| {
        let regle = ams_config::AccessRule {
            login: String::from("jean"),
            mode,
            networks: vec![ams_guard::Network::parse(reseau).expect("un réseau")],
        };
        pose(
            "acces.bin",
            &ams_config::encode_access(&[regle]).expect("encodable"),
        );
        std::thread::sleep(Duration::from_millis(1_200));
    };
    regler(ams_config::AccessMode::Enforce, "192.0.2.0/24");
    assert_eq!(ouvrir("paul", "ouvre-toi"), "+OK Mailbox open");
    for nom in [
        "jean",
        "jean@example.com",
        "JEAN@EXAMPLE.COM",
        "Alertes@example.com",
    ] {
        assert_eq!(ouvrir(nom, "ouvre-toi"), refus, "{nom}");
    }
    let refus_scram = scram_smtp(port_smtp, "jean", b"autre");
    assert!(refus_scram.starts_with("535 "), "{refus_scram}");
    for nom in ["jean", "jean@example.com", "Alertes@example.com"] {
        assert_eq!(scram_smtp(port_smtp, nom, b"ouvre-toi"), refus_scram);
    }
    let journal = serveur.journal();
    for preuve in ["pop3", "smtp"] {
        assert!(
            journal.contains(&format!(
                "ALERTE adresse-non-permise compte=\"jean\" source=127.0.0.1 preuve={preuve} \
                 suite=refusee"
            )),
            "{preuve} : {journal}"
        );
    }

    regler(ams_config::AccessMode::Enforce, "127.0.0.1");
    // **SOUS N'IMPORTE LEQUEL DE SES NOMS, LE COMPTE OUVRE** — et lui seul.
    for nom in ["jean", "jean@example.com", "Alertes@example.com"] {
        assert_eq!(ouvrir(nom, "ouvre-toi"), "+OK Mailbox open", "{nom}");
        let ouverte = scram_smtp(port_smtp, nom, b"ouvre-toi");
        assert!(ouverte.starts_with("235 "), "{nom} : {ouverte}");
    }
    // Une adresse que `jean` n'a pas rend le sel de `jean`, et n'ouvre rien.
    assert_eq!(
        scram_smtp(port_smtp, "jean@ailleurs.example", b"ouvre-toi"),
        refus_scram
    );
}

/// **UNE AUTHENTIFICATION REFUSÉE SE DIT AU JOURNAL, SANS RECOPIER CE QU'UN
/// INCONNU A TAPÉ.**
///
/// Le 2026-09-27, Apple Mail n'envoyait plus rien : son mot de passe SMTP était
/// resté celui d'avant la bascule, et le journal du serveur ne disait que « sans
/// authentification, aucun message ». Il faut désormais y lire le refus, et
/// l'identifiant quand il désigne un compte — jamais quand il n'en désigne pas,
/// car c'est là qu'atterrit un mot de passe tapé dans le mauvais champ.
#[test]
fn une_authentification_refusee_se_dit_au_journal() {
    let atelier = atelier("refus-au-journal");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&[ams_auth::Account {
            login: String::from("jean"),
            hash: empreinte,
            addresses: vec![String::from("jean@example.com")],
        }])
        .expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");
    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
    );
    let serveur = lancer(&config, port);

    // Trois refus : par l'adresse, par le nom, et par un « identifiant » qui
    // est en réalité un secret tapé dans le mauvais champ.
    for charge in [
        "AGplYW5AZXhhbXBsZS5jb20AbWF1dmFpcw==",
        "AGplYW4AbWF1dmFpcw==",
        "AG1vbi1zZWNyZXQtdGFwZS1pY2kAeA==",
    ] {
        let mut client = Command::new("openssl")
            .args(["s_client", "-connect"])
            .arg(format!("127.0.0.1:{port}"))
            .args(["-starttls", "smtp", "-ign_eof", "-quiet"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect(SANS_OPENSSL);
        client
            .stdin
            .as_mut()
            .expect("entrée standard")
            .write_all(format!("EHLO client.example\r\nAUTH PLAIN {charge}\r\nQUIT\r\n").as_bytes())
            .expect("écriture");
        let dit = client.wait_with_output().expect("openssl s_client");
        assert!(
            String::from_utf8_lossy(&dit.stdout).contains("535"),
            "le refus doit être dit au client"
        );
    }
    let depart = std::time::Instant::now();
    let journal = loop {
        let journal = serveur.journal();
        if journal.matches("AUTH refusée").count() >= 3 || depart.elapsed().as_secs() > 10 {
            break journal;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(
        journal.contains("AUTH refusée pour `jean@example.com` (compte `jean`)"),
        "{journal}"
    );
    assert!(journal.contains("AUTH refusée pour `jean`\n"), "{journal}");
    assert!(
        journal.contains("AUTH refusée — identifiant inconnu"),
        "{journal}"
    );
    assert!(
        !journal.contains("mon-secret-tape-ici"),
        "ce qu'un inconnu a tapé ne doit pas finir au journal"
    );
    assert!(!journal.contains("mauvais"), "un mot de passe au journal !");
}

/// **UN MESSAGE N'ENTRE QU'UNE FOIS SON CONSTAT ÉCRIT** (0.2.44).
///
/// # CE QUE CET ESSAI ÉPROUVE
///
/// Le registre de réception de bout en bout. Tant que son répertoire refuse
/// l'écriture, le message est refusé TEMPORAIREMENT (`451`) et rien n'arrive
/// dans la boîte. Rendu inscriptible, le même message est accepté, et le
/// registre porte son constat — relié au fichier Maildir par la partie unique
/// de son nom —, puis celui de la session à sa fermeture.
#[test]
fn le_registre_de_reception_consigne_ou_refuse() {
    use ams_config::registre::{Enregistrement, IssueTransaction, lire_trame, verifier};
    let atelier = atelier("registre");
    let Some((cert, cle)) = paire(&atelier.0) else {
        panic!("{SANS_OPENSSL}");
    };
    let magasin = atelier.0.join("comptes.bin");
    let empreinte = ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
    std::fs::write(
        &magasin,
        ams_config::encode_accounts(&[ams_auth::Account {
            login: String::from("jean"),
            hash: empreinte,
            addresses: vec![String::from("jean@example.com")],
        }])
        .expect("encodable"),
    )
    .expect("écriture");
    std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
        .expect("permissions");
    let port = port_libre();
    let config = configuration(
        &atelier,
        port,
        Tls {
            certificate_chain_path: cert.display().to_string(),
            private_key_path: cle.display().to_string(),
        },
        &magasin.display().to_string(),
    );
    let repertoire = atelier.0.join("registre");
    let mut lue =
        ams_config::decode(&std::fs::read(&config).expect("relisible")).expect("décodable");
    lue.registre = repertoire.display().to_string();
    std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
    let mut serveur = lancer(&config, port);

    let envoyer = |serveur: &mut Serveur| -> String {
        let mut flux = joindre(serveur, port);
        flux.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("délai");
        flux.write_all(
            concat!(
                "EHLO client.example\r\n",
                "XABOUT air-mail-server version 9.9.9\r\n",
                "MAIL FROM:<expediteur@ailleurs.example>\r\n",
                "RCPT TO:<jean@example.com>\r\n",
                "DATA\r\n",
                "Message-ID: <essai-registre@ailleurs.example>\r\n",
                "Subject: constat\r\n\r\nle corps\r\n.\r\n",
                "QUIT\r\n"
            )
            .as_bytes(),
        )
        .expect("écriture");
        lire_jusqu_au_conge(&mut flux, serveur)
    };

    // ── LE REGISTRE REFUSE L'ÉCRITURE : 451, ET RIEN N'ENTRE ────────────────
    std::fs::set_permissions(&repertoire, std::fs::Permissions::from_mode(0o500))
        .expect("lecture seule");
    let dit = envoyer(&mut serveur);
    assert!(dit.contains("451"), "sans constat, pas de message : {dit}");
    let boite = atelier.0.join("boite");
    let remis = |boite: &Path| -> Vec<String> {
        let mut noms = Vec::new();
        for sous in ["new", "cur"] {
            if let Ok(entrees) = std::fs::read_dir(boite.join("jean").join(sous)) {
                noms.extend(
                    entrees
                        .filter_map(Result::ok)
                        .map(|entree| entree.file_name().to_string_lossy().into_owned()),
                );
            }
        }
        noms
    };
    assert!(remis(&boite).is_empty(), "rien ne doit être remis");

    // ── INSCRIPTIBLE : ACCEPTÉ, ET CONSIGNÉ ─────────────────────────────────
    std::fs::set_permissions(&repertoire, std::fs::Permissions::from_mode(0o700))
        .expect("inscriptible");
    let dit = envoyer(&mut serveur);
    assert!(
        dit.contains("250 2.0.0"),
        "le message doit être accepté : {dit}"
    );
    // `XABOUT` (0.2.45) : annoncé, et le serveur dit ce qu'il est.
    assert!(dit.contains("250-XABOUT\r\n"), "{dit}");
    assert!(
        dit.contains(&format!(
            "250 2.0.0 air-mail-server version {}\r\n",
            env!("CARGO_PKG_VERSION")
        )),
        "{dit}"
    );
    let noms = remis(&boite);
    assert_eq!(noms.len(), 1, "{noms:?}");

    // La session se consigne à la fermeture : on l'attend.
    let mut enregistrements = Vec::new();
    for _ in 0..50 {
        enregistrements.clear();
        for entree in std::fs::read_dir(&repertoire).expect("lisible").flatten() {
            let octets = std::fs::read(entree.path()).expect("lisible");
            verifier(&octets).expect("un fichier juste");
            let mut debut = 0;
            while let Ok((quoi, apres)) = lire_trame(&octets, debut) {
                enregistrements.push(quoi);
                debut = apres;
            }
        }
        if enregistrements
            .iter()
            .any(|quoi| matches!(quoi, Enregistrement::Session(vue) if vue.messages == 1))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(matches!(
        enregistrements.first(),
        Some(Enregistrement::Entete(_))
    ));
    let transactions: Vec<_> = enregistrements
        .iter()
        .filter_map(|quoi| match quoi {
            Enregistrement::Transaction(vue) => Some(vue),
            _ => None,
        })
        .collect();
    assert_eq!(transactions.len(), 1, "{enregistrements:?}");
    let constat = transactions[0];
    assert_eq!(constat.issue, IssueTransaction::Acceptee);
    assert_eq!(constat.mail_from, "expediteur@ailleurs.example");
    assert_eq!(
        constat.entetes.message_id,
        "<essai-registre@ailleurs.example>"
    );
    assert!(constat.entetes.objet.is_some());
    assert_eq!(constat.salut.nom, "client.example");
    assert_eq!(constat.presentation, "air-mail-server version 9.9.9");
    assert_eq!(constat.pair, std::net::IpAddr::from([127, 0, 0, 1]));
    let destinataire = &constat.destinataires[0];
    assert_eq!(destinataire.adresse, "jean@example.com");
    assert_eq!(destinataire.compte, "jean");
    assert!(
        noms[0].starts_with(&destinataire.unique),
        "le constat désigne le fichier remis : {} / {}",
        destinataire.unique,
        noms[0]
    );
    assert!(
        enregistrements.iter().any(|quoi| matches!(
            quoi,
            Enregistrement::Session(vue)
                if vue.id == constat.session
                    && vue.messages == 1
                    && vue.presentation == "air-mail-server version 9.9.9"
                    && vue.ecoute.starts_with("127.0.0.1:")
                    && vue.port > 0
        )),
        "la session du message se consigne à sa fermeture : {enregistrements:?}"
    );
}

// ── LE `From:` D'UN DÉPOSANT, PAR LE BINAIRE LIVRÉ ──────────────────────────

/// Le base64 de §4 de RFC 4648, pour `AUTH PLAIN`.
fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut sortie = String::new();
    for bloc in octets.chunks(3) {
        let mut trois = [0_u8; 3];
        trois[..bloc.len()].copy_from_slice(bloc);
        let mot = u32::from_be_bytes([0, trois[0], trois[1], trois[2]]);
        for (rang, decalage) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            if rang <= bloc.len() {
                let six = (mot >> decalage) & 0x3f;
                sortie.push(char::from(ALPHABET[six as usize]));
            } else {
                sortie.push('=');
            }
        }
    }
    sortie
}

/// Comment un message arrive au serveur.
#[derive(Debug, Clone, Copy)]
enum Porte {
    /// `DATA`, une ligne `.` au bout.
    Data,
    /// `BDAT`, en morceaux coupés tous les tant d'octets.
    Bdat(usize),
}

/// Un serveur complet : deux comptes, une file, une clé DKIM, un registre.
struct Banc {
    atelier: Atelier,
    /// Tenu pour sa vie : il s'arrête avec le banc.
    serveur: Serveur,
    port: u16,
}

/// Ce qu'un envoi a produit.
#[derive(Debug)]
struct Suite {
    /// Le dialogue, vu du client.
    dit: String,
    /// Ce que la boîte de `marie` a reçu.
    boite: Option<Vec<u8>>,
    /// Ce qui est parti dans la file, vers l'extérieur.
    file: Option<Vec<u8>>,
}

impl Banc {
    fn neuf(nom: &str) -> Self {
        let atelier = atelier(nom);
        let Some((cert, cle)) = paire(&atelier.0) else {
            panic!("{SANS_OPENSSL}");
        };
        let magasin = atelier.0.join("comptes.bin");
        let empreinte =
            ams_auth::hash_password(b"ouvre-toi", b"seize octets ici").expect("hachable");
        let comptes: Vec<_> = ["jean", "marie"]
            .iter()
            .map(|login| ams_auth::Account {
                login: (*login).to_string(),
                hash: empreinte.clone(),
                addresses: match *login {
                    "jean" => vec![
                        String::from("jean@example.com"),
                        String::from("Jean.Dupont@example.com"),
                    ],
                    _ => vec![format!("{login}@example.com")],
                },
            })
            .collect();
        std::fs::write(
            &magasin,
            ams_config::encode_accounts(&comptes).expect("encodable"),
        )
        .expect("écriture");
        std::fs::set_permissions(&magasin, std::fs::Permissions::from_mode(0o600))
            .expect("permissions");
        let port = port_libre();
        let mut config = configuration(
            &atelier,
            port,
            Tls {
                certificate_chain_path: cert.display().to_string(),
                private_key_path: cle.display().to_string(),
            },
            &magasin.display().to_string(),
        );
        // La clé d'épreuve du dépôt : toute soumission acceptée part signée.
        let dkim = atelier.0.join("dkim.pem");
        std::fs::write(
            &dkim,
            "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIPycWR71gsJjQjlyixhg1EFwd/RmkyoHfIBubnK3v8rE\n\
             -----END PRIVATE KEY-----\n",
        )
        .expect("écriture");
        std::fs::set_permissions(&dkim, std::fs::Permissions::from_mode(0o600))
            .expect("permissions");
        reecrire_avec_dkim(&mut config, &dkim);
        let file = atelier.0.join("file");
        std::fs::create_dir_all(&file).expect("dossier");
        let mut lue =
            ams_config::decode(&std::fs::read(&config).expect("relisible")).expect("décodable");
        lue.registre = atelier.0.join("registre").display().to_string();
        // Le relais est une porte close : ce qui sort RESTE en file, où on le
        // lit, et rien ne quitte la machine.
        lue.relay = ams_config::Relay {
            enabled: true,
            relayhost: String::from("127.0.0.1"),
            relayhost_port: 9,
            ..ams_config::Relay::default()
        };
        lue.queue.spool = file.display().to_string();
        // Un résolveur est exigé dès qu'on émet ; celui-ci ne répond à personne.
        lue.spf.resolvers = vec![String::from("127.0.0.1:9")];
        lue.spf.timeout_millis = 100;
        // Ces essais enchaînent les sessions : le garde n'est pas leur sujet.
        lue.guard.connections_per_minute = 10_000;
        lue.guard.commands_per_minute = 10_000;
        lue.guard.invalid_frames_per_minute = 10_000;
        std::fs::write(&config, ams_config::encode(&lue).expect("encodable")).expect("écriture");
        let serveur = lancer(&config, port);
        Self {
            atelier,
            serveur,
            port,
        }
    }

    /// Les messages d'un dossier, retirés à mesure qu'on les lit.
    fn relever(dossier: &Path, extension: Option<&str>) -> Option<Vec<u8>> {
        let mut lu = None;
        for entree in std::fs::read_dir(dossier).into_iter().flatten().flatten() {
            let chemin = entree.path();
            if extension.is_some_and(|voulue| chemin.extension().is_none_or(|ext| ext != voulue)) {
                continue;
            }
            lu = Some(std::fs::read(&chemin).expect("lisible"));
            std::fs::remove_file(&chemin).expect("retirable");
        }
        lu
    }

    /// Envoie ce message, en `jean` authentifié ou en inconnu.
    fn envoyer(&self, authentifie: bool, retour: &str, porte: Porte, message: &[u8]) -> Suite {
        let mut dialogue = Vec::new();
        dialogue.extend_from_slice(b"EHLO client.example\r\n");
        if authentifie {
            let jeton = base64(b"\0jean\0ouvre-toi");
            dialogue.extend_from_slice(format!("AUTH PLAIN {jeton}\r\n").as_bytes());
        }
        dialogue.extend_from_slice(format!("MAIL FROM:<{retour}>\r\n").as_bytes());
        dialogue.extend_from_slice(b"RCPT TO:<marie@example.com>\r\n");
        if authentifie {
            dialogue.extend_from_slice(b"RCPT TO:<tiers@ailleurs.test>\r\n");
        }
        match porte {
            Porte::Data => {
                dialogue.extend_from_slice(b"DATA\r\n");
                dialogue.extend_from_slice(message);
                dialogue.extend_from_slice(b".\r\n");
            }
            Porte::Bdat(taille) => {
                for morceau in message.chunks(taille) {
                    dialogue.extend_from_slice(format!("BDAT {}\r\n", morceau.len()).as_bytes());
                    dialogue.extend_from_slice(morceau);
                }
                dialogue.extend_from_slice(b"BDAT 0 LAST\r\n");
            }
        }
        let suite = self.dialoguer(&dialogue);
        assert!(
            !authentifie || suite.dit.contains("235 "),
            "jean doit s'authentifier : {}",
            suite.dit
        );
        suite
    }

    /// Joue ce dialogue sous TLS, et rend ce qui en résulte.
    fn dialoguer(&self, dialogue: &[u8]) -> Suite {
        let mut client = Command::new("openssl")
            .args(["s_client", "-connect"])
            .arg(format!("127.0.0.1:{}", self.port))
            .args(["-starttls", "smtp", "-ign_eof"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect(SANS_OPENSSL);
        client
            .stdin
            .as_mut()
            .expect("entrée standard")
            .write_all(&[dialogue, b"QUIT\r\n"].concat())
            .expect("écriture");
        let sortie = client.wait_with_output().expect("openssl s_client");
        let dit = String::from_utf8_lossy(&sortie.stdout)
            .lines()
            .filter(|ligne| {
                ligne.len() > 3
                    && ligne.as_bytes()[..3].iter().all(u8::is_ascii_digit)
                    && matches!(ligne.as_bytes()[3], b' ' | b'-')
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            dit.contains("221 "),
            "la session ne s'est pas conclue : {dit}"
        );
        Suite {
            dit,
            boite: Self::relever(
                &self.atelier.0.join("boite").join("marie").join("new"),
                None,
            ),
            file: Self::relever(&self.atelier.0.join("file"), Some("eml")),
        }
    }

    /// Joue ce dialogue EN CLAIR sur le même port, et rend ce qui en résulte.
    fn dialoguer_en_clair(&mut self, dialogue: &[u8]) -> Suite {
        let mut flux = joindre(&mut self.serveur, self.port);
        flux.write_all(&[dialogue, b"QUIT\r\n"].concat())
            .expect("écriture");
        let dit = lire_jusqu_au_conge(&mut flux, &mut self.serveur);
        Suite {
            dit: dit.lines().collect::<Vec<_>>().join("\n"),
            boite: Self::relever(
                &self.atelier.0.join("boite").join("marie").join("new"),
                None,
            ),
            file: Self::relever(&self.atelier.0.join("file"), Some("eml")),
        }
    }

    /// Les transactions que le registre a gardées.
    fn transactions(&self) -> Vec<ams_config::registre::Transaction> {
        let mut vues = Vec::new();
        for entree in std::fs::read_dir(self.atelier.0.join("registre"))
            .expect("lisible")
            .flatten()
        {
            let octets = std::fs::read(entree.path()).expect("lisible");
            let mut debut = 0;
            while let Ok((quoi, apres)) = ams_config::registre::lire_trame(&octets, debut) {
                if let ams_config::registre::Enregistrement::Transaction(vue) = quoi {
                    vues.push(*vue);
                }
                debut = apres;
            }
        }
        vues.sort_by_key(|vue| vue.recue);
        vues
    }
}

impl Suite {
    /// La réponse au message : celle qui précède l'au revoir.
    fn verdict(&self) -> &str {
        self.dit.lines().rev().nth(1).unwrap_or_default()
    }
}

/// Un en-tête de plus de 256 Kio, en lignes ordinaires.
fn remplissage() -> String {
    let mut lignes = String::new();
    for rang in 0..4_500_u32 {
        lignes.push_str(&format!("X-Remplissage-{rang}: {}\r\n", "x".repeat(48)));
    }
    lignes
}

/// Les formes d'en-tête que ces essais passent en revue, avec `auteur` pour
/// auteur affirmé.
fn formes(auteur: &str) -> Vec<(&'static str, String)> {
    let long = remplissage();
    vec![
        (
            "ordinaire",
            format!("From: {auteur}\r\nSubject: a\r\n\r\ncorps\r\n"),
        ),
        ("sans corps", format!("From: {auteur}\r\nSubject: a\r\n")),
        (
            "plus de 256 Kio d'en-tête",
            format!("From: {auteur}\r\n{long}Subject: a\r\n\r\ncorps\r\n"),
        ),
        (
            "deux auteurs, jean d'abord",
            format!("From: jean@example.com\r\nFrom: {auteur}\r\n\r\ncorps\r\n"),
        ),
        (
            "deux auteurs, jean ensuite",
            format!("From: {auteur}\r\nFrom: jean@example.com\r\n\r\ncorps\r\n"),
        ),
        (
            "un blanc avant les deux-points",
            format!("From : {auteur}\r\n\r\ncorps\r\n"),
        ),
        (
            "deux auteurs, un blanc au second",
            format!("From: jean@example.com\r\nFrom : {auteur}\r\n\r\ncorps\r\n"),
        ),
        ("replié", format!("From:\r\n {auteur}\r\n\r\ncorps\r\n")),
        (
            "première ligne malformée",
            format!("nimporte quoi\r\nFrom: {auteur}\r\n\r\ncorps\r\n"),
        ),
        (
            "première ligne repliée",
            format!(" suite\r\nFrom: {auteur}\r\n\r\ncorps\r\n"),
        ),
        ("aucun auteur", "Subject: a\r\n\r\ncorps\r\n".into()),
        ("aucun auteur ni corps", "Subject: a\r\n".into()),
        (
            "en-tête vide",
            format!("\r\nFrom: {auteur}\r\n\r\ncorps\r\n"),
        ),
        (
            "deux adresses",
            format!("From: jean@example.com, {auteur}\r\n\r\ncorps\r\n"),
        ),
    ]
}

/// **RIEN D'UN DÉPOSANT NE S'ÉCRIT SANS QUE SON AUTEUR SOIT CONTRÔLÉ**, quelle
/// que soit la forme du message, la commande qui le porte et son découpage — et
/// le registre inscrit l'issue que le client a reçue.
#[test]
fn l_auteur_d_une_soumission_est_toujours_controle() {
    let banc = Banc::neuf("auteur-controle");
    let mut essais: Vec<(String, &str, Porte, String)> = Vec::new();
    for (nom, message) in formes("marie@example.com") {
        for porte in [Porte::Data, Porte::Bdat(64 * 1024)] {
            essais.push((nom.into(), "jean@example.com", porte, message.clone()));
        }
    }
    for (nom, message) in formes("marie@example.com").into_iter().take(2) {
        // Sept octets, puis un seul : la ligne vide tombe à cheval.
        for taille in [7, 1] {
            essais.push((
                nom.into(),
                "jean@example.com",
                Porte::Bdat(taille),
                message.clone(),
            ));
        }
        for porte in [Porte::Data, Porte::Bdat(4096)] {
            essais.push((
                format!("{nom}, fins de ligne nues"),
                "jean@example.com",
                porte,
                message.replace("\r\n", "\n"),
            ));
        }
    }
    essais.push((
        "sans fin de ligne".into(),
        "jean@example.com",
        Porte::Bdat(4096),
        "From: marie@example.com\r\nSubject: a".into(),
    ));
    essais.push((
        "enveloppe d'un tiers".into(),
        "tiers@ailleurs.test",
        Porte::Data,
        "From: tiers@ailleurs.test\r\nSubject: a\r\n".into(),
    ));

    let mut consignees = 0_usize;
    for (nom, retour, porte, message) in &essais {
        let avant = banc.transactions().len();
        let suite = banc.envoyer(true, retour, *porte, message.as_bytes());
        assert!(
            suite.verdict().starts_with('5'),
            "{nom} par {porte:?} : {}",
            suite.dit
        );
        assert!(suite.boite.is_none(), "{nom} par {porte:?} : remis");
        assert!(suite.file.is_none(), "{nom} par {porte:?} : en file");
        for vue in banc.transactions().iter().skip(avant) {
            consignees += 1;
            assert_eq!(
                vue.issue,
                ams_config::registre::IssueTransaction::RefuseeDefinitive,
                "{nom} par {porte:?} : {}",
                suite.dit
            );
        }
    }
    // Sans ce compte, un registre vide passerait pour un registre juste.
    assert!(consignees > essais.len() / 2, "{consignees} consignées");
}

/// **CHAQUE REFUS DIT SON MOTIF**, au déposant et au journal, sans rien citer du
/// message.
#[test]
fn chaque_refus_d_une_soumission_dit_son_motif() {
    let banc = Banc::neuf("motifs");
    let long = format!("From: jean@example.com\r\n{}\r\ncorps\r\n", remplissage());
    for (message, motif, journal) in [
        (
            "Subject: secret\r\n\r\nx\r\n",
            "no From header field",
            "sans champ `From:`",
        ),
        (
            "From: jean@example.com\r\nFrom: jean@example.com\r\n\r\nx\r\n",
            "more than one From header field",
            "plusieurs champs `From:`",
        ),
        (
            "From: marie@example.com <jean@example.com>\r\n\r\nx\r\n",
            "From must hold exactly one address",
            "ne donne pas une seule adresse",
        ),
        (
            "From: marie@example.com\r\n\r\nx\r\n",
            "sender address not allowed for this account",
            "USURPATION",
        ),
        (long.as_str(), "message header too long", "dépasse la borne"),
        (
            "secret\r\nFrom: jean@example.com\r\n\r\nx\r\n",
            "message header not readable",
            "ne se lit pas",
        ),
    ] {
        assert!(
            !banc.serveur.journal().contains(journal),
            "déjà dit : {journal}"
        );
        let suite = banc.envoyer(true, "jean@example.com", Porte::Data, message.as_bytes());
        assert_eq!(
            suite.verdict(),
            format!("554 5.7.1 Message rejected: {motif}")
        );
        let dit = banc.serveur.journal();
        assert!(dit.contains(journal), "{journal} : {dit}");
        assert!(!dit.contains("secret"), "{dit}");
    }
}

/// **ET CE QUI EST EN RÈGLE PART**, signé, avec ou sans corps.
#[test]
fn une_soumission_en_regle_part_signee() {
    let banc = Banc::neuf("auteur-en-regle");
    for (rang, message) in [
        "From: jean@example.com\r\nSubject: a\r\n\r\ncorps\r\n",
        "From: jean@example.com\r\nSubject: a\r\n",
        "From: jean@example.com\r\nSender: s@ailleurs.test\r\nSubject: a\r\n\r\ncorps\r\n",
    ]
    .iter()
    .enumerate()
    {
        for porte in [Porte::Data, Porte::Bdat(7)] {
            let suite = banc.envoyer(true, "jean@example.com", porte, message.as_bytes());
            assert!(suite.verdict().starts_with("250"), "{rang} : {}", suite.dit);
            for (lieu, recu) in [("boîte", &suite.boite), ("file", &suite.file)] {
                let recu = String::from_utf8_lossy(recu.as_deref().unwrap_or_default());
                assert!(
                    recu.contains("DKIM-Signature:"),
                    "{rang}, {lieu}, {porte:?} : {recu}"
                );
                assert!(recu.contains("From: jean@example.com\r\n"), "{recu}");
            }
        }
    }
    assert!(
        banc.transactions()
            .iter()
            .all(|vue| vue.issue == ams_config::registre::IssueTransaction::Acceptee)
    );
    assert!(
        banc.transactions()
            .iter()
            .all(|vue| vue.deposant == "jean" && vue.entetes.nombre_from == 1)
    );
}

/// Les `Authentication-Results` de ce message, dépliés et sans leur remplissage,
/// du haut vers le bas.
fn resultats(message: &[u8]) -> Vec<String> {
    let bornes = ams_mime::Limits::DEFAULT;
    ams_mime::Message::parse(message, &bornes)
        .expect("lisible")
        .fields()
        .filter(|champ| champ.name_is(b"authentication-results"))
        .map(|champ| {
            String::from_utf8_lossy(champ.raw_value())
                .split("(.")
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// **L'EN-TÊTE DIT SOUS QUELLE ADRESSE LE DÉPOSANT S'EST AUTHENTIFIÉ**, dans la
/// graphie de son compte, et il est le seul du message.
#[test]
fn une_soumission_dit_l_adresse_de_son_deposant() {
    let banc = Banc::neuf("adresse-du-deposant");
    for (message, attendu) in [
        (
            "From: jean@example.com\r\n\r\ncorps\r\n",
            "auth=pass smtp.auth=jean@example.com",
        ),
        (
            "From: Jean <JEAN@Example.COM>\r\n\r\ncorps\r\n",
            "auth=pass smtp.auth=jean@example.com",
        ),
        (
            "From: jean.dupont@example.com\r\n\r\ncorps\r\n",
            "auth=pass smtp.auth=Jean.Dupont@example.com",
        ),
        // Sans ligne vide, l'auteur n'est contrôlé qu'à la fin : on n'affirme
        // pas d'adresse.
        ("From: jean@example.com\r\n", "auth=pass"),
    ] {
        let message = format!(
            "Authentication-Results: mail.example.com; dkim=pass header.d=a.test\r\n{message}"
        );
        for porte in [Porte::Data, Porte::Bdat(11)] {
            let suite = banc.envoyer(true, "jean@example.com", porte, message.as_bytes());
            assert!(suite.verdict().starts_with("250"), "{}", suite.dit);
            let boite = suite.boite.expect("remis");
            let vus = resultats(&boite);
            assert_eq!(vus.len(), 1, "{message} : {vus:?}");
            assert!(vus[0].ends_with(&format!("; {attendu}")), "{vus:?}");
            assert!(!String::from_utf8_lossy(&boite).contains("dkim=pass"));
            assert_eq!(resultats(&suite.file.expect("en file")).len(), 0);
            let transactions = banc.transactions();
            let consigne = &transactions.last().expect("consigné").authentification;
            assert!(
                consigne.ends_with(&format!(";\r\n\t{attendu}")),
                "{consigne:?}"
            );
        }
    }
}

/// **SUR LE COURRIER ENTRANT, LE NÔTRE EST LE PREMIER** ; ceux du pair restent,
/// plus bas, et le message n'est pas touché.
#[test]
fn le_courrier_entrant_garde_ses_resultats_sous_le_notre() {
    let banc = Banc::neuf("resultats-entrants");
    let message = "Authentication-Results: mail.example.com; auth=pass \
                   smtp.auth=marie@example.com\r\n\
                   DKIM-Signature: v=1; a=rsa-sha256; d=x(; s=a b; bh=YQ==; h=from; b=YQ==\r\n\
                   From: marie@example.com\r\n\r\ncorps\r\n";
    let suite = banc.envoyer(false, "a@ailleurs.test", Porte::Data, message.as_bytes());
    assert!(suite.verdict().starts_with("250"), "{}", suite.dit);
    let boite = suite.boite.expect("remis");
    assert!(boite.starts_with(b"Authentication-Results: "));
    assert!(boite.ends_with(message.as_bytes()));
    let vus = resultats(&boite);
    assert_eq!(vus.len(), 2, "{vus:?}");
    assert!(!vus[0].contains("pass"), "{vus:?}");
}

/// **LE COURRIER ENTRANT NE CHANGE PAS D'UN OCTET** : ce qu'un inconnu envoie
/// est remis tel quel sous les traces du serveur, quelle que soit sa forme.
#[test]
fn le_courrier_entrant_arrive_octet_pour_octet() {
    let banc = Banc::neuf("entrant-intact");
    for (nom, message) in formes("a@ailleurs.test") {
        for porte in [Porte::Data, Porte::Bdat(64 * 1024)] {
            let suite = banc.envoyer(false, "a@ailleurs.test", porte, message.as_bytes());
            assert!(
                suite.verdict().starts_with("250"),
                "{nom} par {porte:?} : {}",
                suite.dit
            );
            let recu = suite.boite.expect("remis");
            assert!(
                recu.ends_with(message.as_bytes()),
                "{nom} par {porte:?} : {}",
                String::from_utf8_lossy(&recu)
            );
            let traces = &recu[..recu.len() - message.len()];
            assert!(
                traces.windows(12).any(|f| f == b"Return-Path:"),
                "{nom} : {}",
                String::from_utf8_lossy(traces)
            );
            assert!(
                !traces.windows(7).any(|f| f == b"\r\nFrom:"),
                "{nom} : {}",
                String::from_utf8_lossy(traces)
            );
        }
    }
}

/// **UN MESSAGE ABANDONNÉ N'EN NOURRIT PAS UN AUTRE** : ce qu'un pair commence
/// avant de s'authentifier ne sert pas de passage à ce qu'il soumet ensuite.
#[test]
fn une_soumission_ne_continue_pas_un_message_abandonne() {
    let banc = Banc::neuf("abandon");
    let jeton = base64(b"\0jean\0ouvre-toi");
    let suite = banc.dialoguer(
        format!(
            "EHLO client.example\r\n\
             MAIL FROM:<a@ailleurs.test>\r\n\
             RCPT TO:<marie@example.com>\r\n\
             BDAT 7\r\nA: un\r\n\
             RSET\r\n\
             AUTH PLAIN {jeton}\r\n\
             MAIL FROM:<jean@example.com>\r\n\
             RCPT TO:<marie@example.com>\r\n\
             BDAT 25 LAST\r\nFrom: marie@example.com\r\n"
        )
        .as_bytes(),
    );
    assert!(suite.verdict().starts_with('5'), "{}", suite.dit);
    assert!(suite.boite.is_none(), "{}", suite.dit);
}

/// **UN CLIENT DU COMMERCE APPREND SON REFUS**, à travers TLS, même quand le
/// message est refusé bien avant sa fin : `curl` rend le code du serveur, et non
/// une coupure.
#[test]
fn curl_apprend_un_refus_en_cours_de_message() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("IGNORÉ : `curl` est absent — cet essai n'a RIEN éprouvé.");
        return;
    }
    let banc = Banc::neuf("curl-refus");
    let lettre = banc.atelier.0.join("lettre.eml");
    let corps = "une ligne de la suite\r\n".repeat(200_000);
    std::fs::write(
        &lettre,
        format!("From: <jean@example.com>\r\nSubject: a\r\n\r\nun \r isolé\r\n{corps}"),
    )
    .expect("écriture");
    let sortie = Command::new("curl")
        .args(["-s", "-v", "--insecure", "--ssl-reqd"])
        .args(["-u", "jean:ouvre-toi"])
        .args(["--mail-from", "jean@example.com"])
        .args(["--mail-rcpt", "marie@example.com"])
        .arg("-T")
        .arg(&lettre)
        .arg(format!("smtp://127.0.0.1:{}", banc.port))
        .output()
        .expect("curl s'exécute");
    let dit = String::from_utf8_lossy(&sortie.stderr).into_owned();
    assert!(!sortie.status.success(), "{dit}");
    assert!(
        dit.contains("< 554 5.6.0 Bare CR or LF in message data"),
        "{dit}"
    );
    let boite = banc.atelier.0.join("boite").join("marie").join("new");
    assert!(Banc::relever(&boite, None).is_none());
}

/// **UN MESSAGE RÉDUIT À TROIS CHAMPS SE SOUMET**, sans `Date:` ni `Message-ID:`,
/// quelles que soient ses fins de ligne : `CRLF`, `LF` nus, ou les deux mêlés.
///
/// La boîte le reçoit avec ses propres lignes ; ce qui part au dehors est complété
/// (RFC 6409 §8) et signé.
#[test]
fn un_message_minimal_se_soumet_quelles_que_soient_ses_fins_de_ligne() {
    let banc = Banc::neuf("message-minimal");
    let attendu = "From: jean@example.com\r\nTo: tiers@ailleurs.test\r\nSubject: etat\r\n\
                   \r\nTout va bien.\r\nFin.\r\n";
    for (nom, message) in [
        ("CRLF", attendu.to_string()),
        ("LF nus", attendu.replace("\r\n", "\n")),
        (
            "mêlés",
            "From: jean@example.com\r\nTo: tiers@ailleurs.test\nSubject: etat\r\n\
             \nTout va bien.\nFin.\r\n"
                .to_string(),
        ),
        (
            "mêlés, ligne vide en CRLF",
            "From: jean@example.com\nTo: tiers@ailleurs.test\nSubject: etat\n\
             \r\nTout va bien.\r\nFin.\n"
                .to_string(),
        ),
    ] {
        let suite = banc.envoyer(true, "jean@example.com", Porte::Data, message.as_bytes());
        assert!(suite.verdict().starts_with("250"), "{nom} : {}", suite.dit);
        let boite = suite.boite.expect("remis");
        assert!(
            boite.ends_with(attendu.as_bytes()),
            "{nom} : {}",
            String::from_utf8_lossy(&boite)
        );
        let file = String::from_utf8(suite.file.expect("en file")).expect("ASCII");
        for champ in ["DKIM-Signature:", "Date:", "Message-ID:"] {
            assert!(
                file.lines().any(|ligne| ligne.starts_with(champ)),
                "{nom}, {champ} : {file}"
            );
        }
        assert!(
            file.ends_with("\r\n\r\nTout va bien.\r\nFin.\r\n"),
            "{file}"
        );
    }
}

/// **UN PROGRAMME LOCAL ÉCRIT À UNE BOÎTE D'ICI SANS TLS NI COMPTE** : c'est du
/// courrier en transit, remis octet pour octet. `AUTH` n'est pas servi en clair,
/// et rien ne part au dehors.
#[test]
fn un_message_local_en_clair_est_du_courrier_en_transit() {
    let mut banc = Banc::neuf("local-en-clair");
    let message = "From: Releve ARC <releve@example.com>\r\nTo: marie@example.com\r\n\
                   Subject: releve\r\n\r\nCompteur : 12\r\n";
    let envoi = format!(
        "MAIL FROM:<releve@example.com>\r\nRCPT TO:<marie@example.com>\r\nDATA\r\n{message}.\r\n"
    );

    let suite = banc.dialoguer_en_clair(format!("EHLO localhost\r\n{envoi}").as_bytes());
    assert!(suite.verdict().starts_with("250"), "{}", suite.dit);
    assert!(!suite.dit.contains("AUTH"), "{}", suite.dit);
    let boite = suite.boite.expect("remis");
    assert!(
        boite.ends_with(message.as_bytes()),
        "{}",
        String::from_utf8_lossy(&boite)
    );
    assert!(suite.file.is_none());

    let jeton = base64(b"\0jean\0ouvre-toi");
    let suite = banc.dialoguer_en_clair(
        format!(
            "EHLO localhost\r\nAUTH PLAIN {jeton}\r\n\
             MAIL FROM:<releve@example.com>\r\nRCPT TO:<tiers@ailleurs.test>\r\n"
        )
        .as_bytes(),
    );
    assert!(!suite.dit.contains("235 "), "{}", suite.dit);
    assert!(suite.verdict().starts_with('5'), "{}", suite.dit);
    assert!(suite.file.is_none());

    let vues = banc.transactions();
    assert_eq!(vues.len(), 1);
    assert!(!vues[0].soumission);
}
