// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **DANE, de la question DNS jusqu'à la poignée de main** (RFC 7672).
//!
//! # Ce que ces épreuves ferment
//!
//! `ams-dane` — l'analyse d'un `TLSA`, le choix d'un ensemble, l'extraction du
//! `SubjectPublicKeyInfo` — est couvert à 100 %, et `ams-tls` éprouve le
//! vérificateur qui s'en sert. Ce qui DÉCIDE d'engager DANE ne l'était par rien :
//! `Relay::dane_pour` interroge le `_25._tcp.<hôte>`, exige que la réponse ET le
//! `MX` soient authentiques, et n'engage que si l'ensemble le permet.
//!
//! Aucun essai n'y touchait, et le résolveur d'épreuve ne savait pas même
//! répondre un `TLSA` ni poser le bit `AD`. Il le sait depuis le 2026-09-07.
//!
//! # Le condensat est calculé HORS de ce dépôt
//!
//! Le `TLSA` publié ici porte un condensat du `SubjectPublicKeyInfo` du
//! certificat, calculé par `openssl` :
//!
//! ```text
//! openssl x509 -inform DER -pubkey -noout | openssl pkey -pubin -outform DER \
//!     | openssl dgst -sha256 -binary
//! ```
//!
//! Le fabriquer avec notre propre extraction de `SPKI` ferait une épreuve
//! circulaire : elle passerait aussi bien si cette extraction était fausse, du
//! moment qu'elle l'est deux fois.

mod commun;

use ams_guard::Thresholds;
use ams_loop_tokio::{
    Delivery, DeliveryFailure, Outgoing, Relay, RelayOutcome, Resolver, Service, SharedGuard,
    Timeouts, serve_connection,
};
use ams_proto_smtp::Limits;
use ams_session::{Capabilities, Config};
use commun::{Enregistrement, Materiel, NotreDomaine, PAIR, materiel, resolveur_courrier_signe};
use core::time::Duration;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

/// Une remise qui garde ce qu'elle reçoit.
#[derive(Clone, Default)]
struct Cahier(Arc<Mutex<std::vec::Vec<u8>>>);

impl Delivery for Cahier {
    fn add_recipient(&mut self, _address: &[u8]) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn append(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        self.0.lock().expect("verrou").extend_from_slice(chunk);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn abort(&mut self) {
        self.0.lock().expect("verrou").clear();
    }
}

const CORPS: &[u8] = b"From: nous@nous.test\r\n\
                       To: marie@example.com\r\n\
                       Subject: essai DANE\r\n\
                       \r\n\
                       Bonjour.\r\n";

fn message(destinataires: &[std::string::String]) -> Outgoing<'_> {
    Outgoing {
        sender: "nous@nous.test",
        recipients: destinataires,
        body: CORPS,
        dsn: None,
    }
}

/// Le `TLSA` `3 1 1` du certificat de `materiel`, calculé par `openssl`.
///
/// Rend `None` si `openssl` refuse : l'épreuve se saute alors, en le disant.
fn tlsa_du_certificat(materiel: &Materiel) -> Option<std::vec::Vec<u8>> {
    let cert = materiel.repertoire.join("cert.der");
    let extrait = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-pubkey", "-noout"])
        .arg("-in")
        .arg(&cert)
        .output()
        .ok()?;
    if !extrait.status.success() {
        return None;
    }
    let spki = materiel.repertoire.join("spki.der");
    let pem = materiel.repertoire.join("spki.pem");
    std::fs::write(&pem, &extrait.stdout).ok()?;
    let converti = Command::new("openssl")
        .args(["pkey", "-pubin", "-outform", "DER"])
        .arg("-in")
        .arg(&pem)
        .arg("-out")
        .arg(&spki)
        .output()
        .ok()?;
    if !converti.status.success() {
        return None;
    }
    let condense = Command::new("openssl")
        .args(["dgst", "-sha256", "-binary"])
        .arg(&spki)
        .output()
        .ok()?;
    if !condense.status.success() || condense.stdout.len() != 32 {
        return None;
    }
    // usage 3 (DANE-EE), sélecteur 1 (SPKI), correspondance 1 (SHA-256).
    let mut rdata = std::vec![3_u8, 1, 1];
    rdata.extend_from_slice(&condense.stdout);
    Some(rdata)
}

/// Un `TLSA` de même forme, mais dont le condensat ne désigne RIEN.
fn tlsa_qui_ne_correspond_a_rien() -> std::vec::Vec<u8> {
    let mut rdata = std::vec![3_u8, 1, 1];
    rdata.extend_from_slice(&[0xAA; 32]);
    rdata
}

/// Monte un serveur qui annonce `STARTTLS`, et rend ce qu'il a reçu.
async fn serveur(chiffrement: Arc<rustls::ServerConfig>) -> (std::net::SocketAddr, Cahier) {
    serveur_avec(Some(chiffrement)).await
}

/// Monte un serveur qui n'annonce PAS `STARTTLS` — ce que voit un remetteur
/// dont un tiers sur le chemin a retiré l'annonce — et rend ce qu'il a reçu en
/// clair.
async fn serveur_sans_starttls() -> (std::net::SocketAddr, Cahier) {
    serveur_avec(None).await
}

async fn serveur_avec(
    chiffrement: Option<Arc<rustls::ServerConfig>>,
) -> (std::net::SocketAddr, Cahier) {
    let ecouteur = TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    servir(ecouteur, chiffrement)
}

/// Sert sur un écouteur déjà ouvert, et rend ce qu'il a reçu.
fn servir(
    ecouteur: TcpListener,
    chiffrement: Option<Arc<rustls::ServerConfig>>,
) -> (std::net::SocketAddr, Cahier) {
    let adresse = ecouteur.local_addr().expect("adresse");
    let cahier = Cahier::default();
    let sien = cahier.clone();
    tokio::spawn(async move {
        while let Ok((mut flux, _)) = ecouteur.accept().await {
            let garde = SharedGuard::new(4, Thresholds::DEFAULT);
            let mut remise = sien.clone();
            let service = Service {
                config: Config::new(b"mx.eux.test", 100, 10_485_760, Limits::DEFAULT)
                    .expect("configurable")
                    .with_capabilities(Capabilities {
                        starttls: chiffrement.is_some(),
                        auth: false,
                        dsn: false,
                    }),
                guard: &garde,
                timeouts: Timeouts::default(),
                tls: chiffrement.as_ref().map(Arc::clone),
                spf: None,
                dkim: None,
                dmarc: None,
                reports: None,
            };
            let _ = serve_connection(&mut flux, &service, NotreDomaine, &mut remise, PAIR).await;
        }
    });
    (adresse, cahier)
}

/// La zone d'épreuve : un `MX`, son adresse, et le `TLSA` demandé.
fn zone(tlsa: Option<std::vec::Vec<u8>>) -> std::vec::Vec<(std::string::String, Enregistrement)> {
    let mut table = std::vec![
        (
            std::string::String::from("eux.test"),
            Enregistrement::Mx(10, "mx.eux.test"),
        ),
        (
            std::string::String::from("mx.eux.test"),
            Enregistrement::A([127, 0, 0, 1]),
        ),
    ];
    if let Some(rdata) = tlsa {
        table.push((
            std::string::String::from("_25._tcp.mx.eux.test"),
            Enregistrement::Tlsa(rdata),
        ));
    }
    // **LE DOMAINE DEMANDE DES RAPPORTS.** §3 de RFC 8460 : sans `_smtp._tls`,
    // rien n'est déposé, et le journal ne dirait rien de ce qui a gouverné la
    // remise. C'est ce qui a fait échouer la première écriture de ces épreuves.
    table.push((
        std::string::String::from("_smtp._tls.eux.test"),
        Enregistrement::Txt("v=TLSRPTv1; rua=mailto:tls@eux.test"),
    ));
    table
}

/// Un journal TLSRPT dans un dossier neuf.
///
/// **C'EST LUI QUI REND L'ENGAGEMENT VISIBLE.** Sans ce journal, l'épreuve
/// positive serait faible : une remise qui RÉUSSIT réussirait tout autant si
/// DANE ne s'était pas engagé et que le chiffrement était redevenu
/// opportuniste. Le rapport, lui, écrit `"policy-type": "tlsa"` — et il ne
/// l'écrit que si `dane.is_some()`.
fn journal(
    nom: &str,
    dns: std::net::SocketAddr,
) -> (Arc<ams_loop_tokio::TlsReports>, std::path::PathBuf) {
    let dossier = std::env::temp_dir().join(std::format!(
        "ams-dane-rapports-{nom}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dossier);
    std::fs::create_dir_all(&dossier).expect("dossier de rapports");
    let rapports = ams_loop_tokio::TlsReports::new(
        std::string::String::from("nous"),
        std::string::String::from("tlsrpt@nous.test"),
        std::string::String::from("127.0.0.1"),
        dossier.clone(),
        // LE MÊME résolveur que la remise : c'est lui qui porte le
        // `_smtp._tls` du domaine.
        Resolver::new(std::vec![dns], Duration::from_secs(2)).expect("résolveur"),
        Duration::from_secs(2),
    );
    (Arc::new(rapports), dossier)
}

/// Le genre de politique que le journal a retenu, une fois vidé sur le disque.
async fn genre_rapporte(
    rapports: &Arc<ams_loop_tokio::TlsReports>,
    dossier: &std::path::Path,
) -> std::string::String {
    rapports.vider().await;
    // **LE RAPPORT EST GZIPPÉ** (§3 de RFC 8460), et son voisin en clair ne
    // porte que les destinations. Lire le dossier sans décomprimer rendait
    // « mailto:tls@eux.test » — ce qui n'est pas faux, mais ne dit rien du genre
    // de politique. C'est ce qui a fait échouer la deuxième écriture de ces
    // épreuves.
    let mut tout = std::string::String::new();
    for entree in std::fs::read_dir(dossier)
        .expect("dossier lisible")
        .flatten()
    {
        let Ok(octets) = std::fs::read(entree.path()) else {
            continue;
        };
        let mut decomprime = std::vec::Vec::new();
        let mut lecteur = flate2::read::GzDecoder::new(&octets[..]);
        if std::io::Read::read_to_end(&mut lecteur, &mut decomprime).is_ok()
            && let Ok(texte) = std::string::String::from_utf8(decomprime)
        {
            tout.push_str(&texte);
        }
    }
    tout
}

fn remetteur(dns: std::net::SocketAddr, port: u16) -> Relay {
    Relay::new(
        Resolver::new(std::vec![dns], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(ams_tls::relay_config()),
        std::string::String::from("mail.nous.test"),
        // **`exige_tls` RESTE FAUX**, et c'est le point : ce qui rend le
        // chiffrement obligatoire dans ces épreuves est le `TLSA`, pas un
        // réglage. §2.2 de RFC 7672 ne laisse pas le choix.
        false,
        Duration::from_secs(5),
    )
    .with_port(port)
}

/// **UN `TLSA` QUI CORRESPOND LAISSE PASSER LE COURRIER.**
#[tokio::test]
async fn un_tlsa_qui_correspond_remet_le_courrier() {
    let Some(atelier) = materiel("dane-juste") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        eprintln!("SAUTÉ : `openssl` n'a pas su condenser le SPKI.");
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone(Some(tlsa)), true).await;
    let (rapports, dossier) = journal("juste", dns);
    let remetteur = remetteur(dns, adresse.port()).with_tls_reports(Arc::clone(&rapports));

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(issue, RelayOutcome::Delivered { .. }),
        "la remise a échoué : {issue:?}"
    );
    let vu = recu.0.lock().expect("verrou").clone();
    assert!(
        vu.windows(11).any(|f| f == b"essai DANE\r"),
        "le message n'est pas arrivé"
    );

    // **ET DANE S'EST BIEN ENGAGÉ.** Une remise réussie ne le dirait pas : elle
    // réussirait tout autant en opportuniste. Le rapport, lui, ne porte `tlsa`
    // que si un `TLSA` a gouverné la poignée de main.
    let rapporte = genre_rapporte(&rapports, &dossier).await;
    assert!(
        rapporte.contains("\"tlsa\""),
        "le rapport ne dit pas que DANE a gouverné : {rapporte:.400}"
    );
    let _ = std::fs::remove_dir_all(&dossier);
}

/// **UN `TLSA` QUI NE CORRESPOND PAS FAIT RENONCER, ET NE RETOMBE PAS EN CLAIR.**
///
/// C'est tout l'objet de DANE. Un remetteur qui, faute de correspondance,
/// réessaierait sans chiffrement offrirait à l'attaquant exactement ce qu'il
/// cherche : il lui suffirait de casser la poignée de main.
#[tokio::test]
async fn un_tlsa_qui_ne_correspond_pas_fait_renoncer() {
    let Some(atelier) = materiel("dane-faux") else {
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone(Some(tlsa_qui_ne_correspond_a_rien())), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        !matches!(issue, RelayOutcome::Delivered { .. }),
        "le courrier est parti malgré un `TLSA` qui ne correspond pas : {issue:?}"
    );
    assert!(
        recu.0.lock().expect("verrou").is_empty(),
        "le serveur a reçu quelque chose"
    );
}

/// **SANS BIT `AD`, DANE NE S'ENGAGE PAS** (§2.1 de RFC 7672).
///
/// Le `TLSA` est le bon ; c'est la RÉPONSE qui n'est pas authentique. Un
/// attaquant capable de forger du DNS pourrait sans cela publier un `TLSA` à
/// lui — ou le retirer.
///
/// Ici, le retrait ne coûte rien : le `TLSA` correspond, la remise passe. Ce que
/// l'épreuve montre est que la remise passe **sans DANE**, et c'est l'épreuve
/// suivante qui le rend visible.
#[tokio::test]
async fn sans_bit_ad_dane_ne_s_engage_pas() {
    let Some(atelier) = materiel("dane-non-signe") else {
        return;
    };
    let (adresse, _) = serveur(Arc::clone(&atelier.tls)).await;
    // Le `TLSA` NE CORRESPOND PAS, et pourtant la remise doit passer : puisque
    // la réponse n'est pas authentique, DANE n'est pas engagé, et le
    // chiffrement redevient opportuniste.
    let dns = resolveur_courrier_signe(zone(Some(tlsa_qui_ne_correspond_a_rien())), false).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(issue, RelayOutcome::Delivered { .. }),
        "sans bit `AD`, DANE ne devait pas s'engager : {issue:?}"
    );
}

/// **UN `MX` AUTHENTIQUE NE SUFFIT PAS : LE `TLSA` DOIT L'ÊTRE AUSSI** (§2.1).
///
/// # Le trou que cette épreuve ferme, et comment il s'est vu
///
/// Les quatre premières épreuves montaient une zone ENTIÈREMENT signée ou
/// ENTIÈREMENT non signée. Aucune ne distinguait donc les DEUX contrôles de
/// `dane_pour` : celui du `MX` et celui du `TLSA`. Retirer le second du produit
/// ne faisait tomber AUCUNE d'elles — ce qu'a montré la confrontation, et non la
/// relecture.
///
/// C'est pourtant l'attaque que ce contrôle arrête : un pair capable de forger
/// la réponse `TLSA` seule publierait un condensat à lui, ou la retirerait.
///
/// Ici le `TLSA` ne correspond PAS et sa réponse n'est pas authentique : la
/// remise doit passer quand même, parce que DANE ne s'engage pas. Si le
/// contrôle disparaissait, elle échouerait — le condensat ne correspond à rien.
#[tokio::test]
async fn un_tlsa_non_authentique_n_engage_pas_dane() {
    let Some(atelier) = materiel("dane-tlsa-non-signe") else {
        return;
    };
    let (adresse, _) = serveur(Arc::clone(&atelier.tls)).await;
    let mut table = zone(None);
    table.push((
        std::string::String::from("_25._tcp.mx.eux.test"),
        Enregistrement::TlsaNonSigne(tlsa_qui_ne_correspond_a_rien()),
    ));
    // Le reste de la zone EST authentique : le `MX` passe le premier contrôle.
    let dns = resolveur_courrier_signe(table, true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(issue, RelayOutcome::Delivered { .. }),
        "le `TLSA` n'était pas authentique : DANE ne devait pas s'engager, \
         et la remise devait passer — {issue:?}"
    );
}

/// **SANS `TLSA` DU TOUT, LA REMISE EST CE QU'ELLE ÉTAIT.**
///
/// C'est la moitié du courrier, et elle ne doit rien coûter de plus.
#[tokio::test]
async fn sans_tlsa_la_remise_reste_opportuniste() {
    let Some(atelier) = materiel("dane-absent") else {
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone(None), true).await;
    let (rapports, dossier) = journal("absent", dns);
    let remetteur = remetteur(dns, adresse.port()).with_tls_reports(Arc::clone(&rapports));

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(issue, RelayOutcome::Delivered { .. }),
        "sans `TLSA`, la remise aurait dû passer : {issue:?}"
    );
    assert!(!recu.0.lock().expect("verrou").is_empty());

    // **ET LE RAPPORT DIT QU'AUCUNE POLITIQUE N'A GOUVERNÉ.** C'est le pendant
    // de l'épreuve positive : les deux lisent le même champ, et il diffère.
    let rapporte = genre_rapporte(&rapports, &dossier).await;
    assert!(
        rapporte.contains("no-policy-found"),
        "le rapport devrait dire qu'il n'y avait pas de politique : {rapporte:.400}"
    );
    assert!(!rapporte.contains("\"tlsa\""), "{rapporte:.400}");
    let _ = std::fs::remove_dir_all(&dossier);
}

/// Le domaine d'essai, dont le `TLSA` du `MX` est `tlsa`, servi SIGNÉ.
fn zone_avec(tlsa: Enregistrement) -> std::vec::Vec<(std::string::String, Enregistrement)> {
    let mut table = zone(None);
    table.push((std::string::String::from("_25._tcp.mx.eux.test"), tlsa));
    table
}

/// **UNE PANNE DE RÉSOLUTION `TLSA` NE FAIT PAS PARLER EN CLAIR** (§2.1.2 de
/// RFC 7672).
///
/// Le `MX` est authentique, la question `TLSA` échoue, et le pair n'annonce
/// pas `STARTTLS`. Rendre la panne comme une absence ferait remettre en
/// opportuniste, donc EN CLAIR : la remise doit au contraire être ajournée, et
/// le serveur ne rien recevoir.
#[tokio::test]
async fn une_panne_tlsa_ne_fait_pas_remettre_en_clair() {
    let (adresse, recu) = serveur_sans_starttls().await;
    let dns = resolveur_courrier_signe(zone_avec(Enregistrement::TlsaEnPanne), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert_eq!(
        issue,
        RelayOutcome::Unreachable,
        "une panne `TLSA` doit rendre le serveur injoignable, donc ajourner"
    );
    assert!(
        recu.0.lock().expect("verrou").is_empty(),
        "le message est parti en clair malgré une panne `TLSA`"
    );
}

/// **ET LA PANNE FERME CE SERVEUR MÊME QUAND IL SAIT CHIFFRER** : on ne sait
/// pas ce que le domaine a publié, donc pas quel certificat il faudrait
/// exiger.
#[tokio::test]
async fn une_panne_tlsa_ferme_le_serveur() {
    let Some(atelier) = materiel("dane-panne") else {
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone_avec(Enregistrement::TlsaEnPanne), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert_eq!(issue, RelayOutcome::Unreachable, "{issue:?}");
    assert!(recu.0.lock().expect("verrou").is_empty());
}

/// Un `TLSA` bien formé, mais d'usage `PKIX-EE(1)` : inutilisable pour SMTP
/// (§3.1.3 de RFC 7672).
fn tlsa_pkix() -> std::vec::Vec<u8> {
    let mut rdata = std::vec![1_u8, 1, 1];
    rdata.extend_from_slice(&[0xAA; 32]);
    rdata
}

/// **UN JEU AUTHENTIFIÉ INUTILISABLE EXIGE LE CHIFFREMENT** (§2.2 de RFC 7672) :
/// un pair qui n'annonce pas `STARTTLS` ne reçoit rien.
///
/// Trois jeux : un usage inconnu, un `RDATA` malformé — qu'un décodage écartait
/// en silence, faisant d'un jeu présent un jeu vide —, et les deux ensemble.
#[tokio::test]
async fn un_jeu_inutilisable_refuse_le_clair() {
    for (nom, rdata) in [
        ("pkix", std::vec![tlsa_pkix()]),
        ("malforme", std::vec![std::vec![3_u8, 1]]),
        ("les-deux", std::vec![tlsa_pkix(), std::vec![3_u8, 1, 1]]),
    ] {
        let (adresse, recu) = serveur_sans_starttls().await;
        let mut table = zone(None);
        for un in rdata {
            table.push((
                std::string::String::from("_25._tcp.mx.eux.test"),
                Enregistrement::Tlsa(un),
            ));
        }
        let dns = resolveur_courrier_signe(table, true).await;
        let remetteur = remetteur(dns, adresse.port());

        let destinataires = std::vec![std::string::String::from("marie@example.com")];
        let issue = remetteur.send("eux.test", &message(&destinataires)).await;

        assert_eq!(issue, RelayOutcome::NoEncryption, "{nom} : {issue:?}");
        assert!(
            recu.0.lock().expect("verrou").is_empty(),
            "{nom} : le message est parti en clair"
        );
    }
}

/// **ET IL N'EXIGE PAS D'AUTHENTIFIER** : un pair qui chiffre reçoit le
/// message, quel que soit son certificat — chiffré, non authentifié.
#[tokio::test]
async fn un_jeu_inutilisable_remet_chiffre_sans_authentifier() {
    let Some(atelier) = materiel("dane-inutilisable") else {
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone_avec(Enregistrement::Tlsa(tlsa_pkix())), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                encrypted: true,
                authenticated: false,
                ..
            }
        ),
        "attendu : remis chiffré, non authentifié — {issue:?}"
    );
    assert!(!recu.0.lock().expect("verrou").is_empty());
}

/// **SANS `TLSA` NI `STARTTLS`, LA REMISE RESTE OPPORTUNISTE** : le témoin des
/// deux épreuves en clair ci-dessus. Sans lui, un remetteur qui refuserait
/// TOUT pair sans `STARTTLS` les passerait aussi.
#[tokio::test]
async fn sans_tlsa_un_pair_sans_starttls_recoit_en_clair() {
    let (adresse, recu) = serveur_sans_starttls().await;
    let dns = resolveur_courrier_signe(zone(None), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                encrypted: false,
                ..
            }
        ),
        "{issue:?}"
    );
    assert!(!recu.0.lock().expect("verrou").is_empty());
}

/// **UNE RÉPONSE `TLSA` NON AUTHENTIFIÉE (« insecure ») RESTE OPPORTUNISTE**,
/// même inutilisable : c'est l'autre moitié de §2.2, et elle ne doit pas
/// changer.
#[tokio::test]
async fn un_jeu_inutilisable_non_authentifie_reste_opportuniste() {
    let (adresse, recu) = serveur_sans_starttls().await;
    let dns =
        resolveur_courrier_signe(zone_avec(Enregistrement::TlsaNonSigne(tlsa_pkix())), true).await;
    let remetteur = remetteur(dns, adresse.port());

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(matches!(issue, RelayOutcome::Delivered { .. }), "{issue:?}");
    assert!(!recu.0.lock().expect("verrou").is_empty());
}

// ── PLUSIEURS `MX` ─────────────────────────────────────────────────────────
//
// Deux serveurs sur le MÊME port, à deux adresses de la boucle locale :
// `127.0.0.1` et `127.0.0.2`. Le remetteur n'a qu'un port (`with_port`), et ce
// sont les adresses que le DNS d'épreuve rend qui les distinguent.

/// Ouvre deux écouteurs au même port, sur `127.0.0.1` puis `127.0.0.2`.
///
/// Rend `None` là où `127.0.0.2` ne s'ouvre pas — la boucle locale de macOS
/// n'a que `127.0.0.1` par défaut — et l'épreuve se saute en le disant.
async fn deux_ecouteurs() -> Option<(TcpListener, TcpListener)> {
    for _ in 0..8 {
        let premier = TcpListener::bind("127.0.0.1:0").await.ok()?;
        let port = premier.local_addr().ok()?.port();
        match TcpListener::bind(("127.0.0.2", port)).await {
            Ok(second) => return Some((premier, second)),
            // Le port est pris sur `127.0.0.2` : on en essaie un autre.
            Err(erreur) if erreur.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(erreur) => {
                eprintln!("SAUTÉ : `127.0.0.2` ne s'ouvre pas ({erreur}).");
                return None;
            }
        }
    }
    eprintln!("SAUTÉ : aucun port libre sur `127.0.0.1` et `127.0.0.2` à la fois.");
    None
}

/// Un domaine à deux `MX` : `mx1` (préférence 10, `127.0.0.2`) puis `mx2`
/// (préférence 20, `127.0.0.1`), chacun avec son `TLSA` s'il en a un.
fn zone_deux_mx(
    tlsa1: Option<Enregistrement>,
    tlsa2: Option<Enregistrement>,
) -> std::vec::Vec<(std::string::String, Enregistrement)> {
    let mut table = std::vec![
        (
            std::string::String::from("eux.test"),
            Enregistrement::Mx(10, "mx1.eux.test"),
        ),
        (
            std::string::String::from("eux.test"),
            Enregistrement::Mx(20, "mx2.eux.test"),
        ),
        (
            std::string::String::from("mx1.eux.test"),
            Enregistrement::A([127, 0, 0, 2]),
        ),
        (
            std::string::String::from("mx2.eux.test"),
            Enregistrement::A([127, 0, 0, 1]),
        ),
        (
            std::string::String::from("_smtp._tls.eux.test"),
            Enregistrement::Txt("v=TLSRPTv1; rua=mailto:tls@eux.test"),
        ),
    ];
    if let Some(tlsa) = tlsa1 {
        table.push((std::string::String::from("_25._tcp.mx1.eux.test"), tlsa));
    }
    if let Some(tlsa) = tlsa2 {
        table.push((std::string::String::from("_25._tcp.mx2.eux.test"), tlsa));
    }
    table
}

/// Le montage à deux `MX` : `mx1` sert `chiffrement1`, `mx2` sert
/// `chiffrement2`. Rend le port commun et ce que chacun a reçu.
async fn deux_serveurs(
    chiffrement1: Option<Arc<rustls::ServerConfig>>,
    chiffrement2: Option<Arc<rustls::ServerConfig>>,
) -> Option<(u16, Cahier, Cahier)> {
    let (sur_un, sur_deux) = deux_ecouteurs().await?;
    let (adresse, recu2) = servir(sur_un, chiffrement2);
    let (_, recu1) = servir(sur_deux, chiffrement1);
    Some((adresse.port(), recu1, recu2))
}

fn rien_recu(cahier: &Cahier) -> bool {
    cahier.0.lock().expect("verrou").is_empty()
}

/// **`mx1` REFUSE LE CHIFFREMENT, `mx2` REÇOIT** (§2.2 de RFC 7672 : « falling
/// back to the next SMTP server or delayed delivery »).
///
/// `mx1` publie un jeu authentifié mais inutilisable — le chiffrement y est
/// donc obligatoire — et n'annonce pas `STARTTLS`. Il ne reçoit rien. `mx2`,
/// sous SON `TLSA`, reçoit le message, authentifié.
///
/// **C'est l'épreuve qui échouait avant** : la tournée s'arrêtait sur le refus
/// de `mx1`, et le message était ajourné alors qu'un serveur sain l'attendait.
#[tokio::test]
async fn un_mx_qui_refuse_le_chiffrement_cede_au_suivant() {
    let Some(atelier) = materiel("dane-mx-suivant") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        eprintln!("SAUTÉ : `openssl` n'a pas su condenser le SPKI.");
        return;
    };
    let Some((port, recu1, recu2)) = deux_serveurs(None, Some(Arc::clone(&atelier.tls))).await
    else {
        return;
    };
    let dns = resolveur_courrier_signe(
        zone_deux_mx(
            Some(Enregistrement::Tlsa(tlsa_pkix())),
            Some(Enregistrement::Tlsa(tlsa)),
        ),
        true,
    )
    .await;
    let remetteur = remetteur(dns, port);

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                encrypted: true,
                authenticated: true,
                ..
            }
        ),
        "attendu : remis à `mx2`, authentifié — {issue:?}"
    );
    assert!(rien_recu(&recu1), "`mx1` a reçu en clair");
    assert!(!rien_recu(&recu2), "`mx2` n'a rien reçu");
}

/// **UNE PANNE `TLSA` SUR `mx1`, PUIS `mx2` SOUS SON PROPRE DANE.**
///
/// `mx1` est écarté sans être joint (§2.1.2) ; `mx2` est authentifié par son
/// `TLSA`. Le rapport dit `dnssec-invalid` pour la panne, sous le genre `tlsa`
/// — et ne prête à aucun serveur le résultat d'un autre.
#[tokio::test]
async fn une_panne_tlsa_sur_mx1_cede_a_mx2_sous_son_dane() {
    let Some(atelier) = materiel("dane-panne-mx1") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        eprintln!("SAUTÉ : `openssl` n'a pas su condenser le SPKI.");
        return;
    };
    // `mx1` sait chiffrer : s'il recevait, ce serait la panne ignorée.
    let Some((port, recu1, recu2)) = deux_serveurs(
        Some(Arc::clone(&atelier.tls)),
        Some(Arc::clone(&atelier.tls)),
    )
    .await
    else {
        return;
    };
    let dns = resolveur_courrier_signe(
        zone_deux_mx(
            Some(Enregistrement::TlsaEnPanne),
            Some(Enregistrement::Tlsa(tlsa)),
        ),
        true,
    )
    .await;
    let (rapports, dossier) = journal("panne-mx1", dns);
    let remetteur = remetteur(dns, port).with_tls_reports(Arc::clone(&rapports));

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                authenticated: true,
                ..
            }
        ),
        "{issue:?}"
    );
    assert!(rien_recu(&recu1), "`mx1` a reçu malgré sa panne `TLSA`");
    assert!(!rien_recu(&recu2), "`mx2` n'a rien reçu");

    let rapporte = genre_rapporte(&rapports, &dossier).await;
    assert!(
        rapporte.contains("dnssec-invalid"),
        "la panne de `mx1` n'est pas rapportée : {rapporte:.600}"
    );
    assert!(rapporte.contains("mx1.eux.test"), "{rapporte:.600}");
    assert!(
        !rapporte.contains("sts-policy-invalid"),
        "un serveur porte un résultat qui n'est pas le sien : {rapporte:.600}"
    );
    let _ = std::fs::remove_dir_all(&dossier);
}

/// **TOUS EN ÉCHEC : AJOURNEMENT, ET L'ISSUE LA PLUS PARLANTE.**
///
/// `mx1` est en panne `TLSA` (injoignable), `mx2` n'a pas de certificat qui
/// satisfasse son `TLSA` (chiffrement refusé). Personne ne reçoit, et l'issue
/// est `NoEncryption` — que le dernier serveur soit le refus ou la panne : un
/// injoignable n'efface pas un refus de chiffrer.
#[tokio::test]
async fn tous_en_echec_ajourne_sur_l_issue_la_plus_parlante() {
    let Some(atelier) = materiel("dane-tous-echec") else {
        return;
    };
    for (nom, tlsa1, tlsa2) in [
        (
            "panne-puis-refus",
            Enregistrement::TlsaEnPanne,
            Enregistrement::Tlsa(tlsa_qui_ne_correspond_a_rien()),
        ),
        (
            "refus-puis-panne",
            Enregistrement::Tlsa(tlsa_qui_ne_correspond_a_rien()),
            Enregistrement::TlsaEnPanne,
        ),
    ] {
        let Some((port, recu1, recu2)) = deux_serveurs(
            Some(Arc::clone(&atelier.tls)),
            Some(Arc::clone(&atelier.tls)),
        )
        .await
        else {
            return;
        };
        let dns = resolveur_courrier_signe(zone_deux_mx(Some(tlsa1), Some(tlsa2)), true).await;
        let remetteur = remetteur(dns, port);

        let destinataires = std::vec![std::string::String::from("marie@example.com")];
        let issue = remetteur.send("eux.test", &message(&destinataires)).await;

        assert_eq!(issue, RelayOutcome::NoEncryption, "{nom}");
        assert!(rien_recu(&recu1), "{nom} : `mx1` a reçu");
        assert!(rien_recu(&recu2), "{nom} : `mx2` a reçu");
    }
}

/// **UN JEU MIXTE N'AUTHENTIFIE QUE PAR SES UTILISABLES.**
///
/// Le jeu porte un `3 1 1` qui ne désigne rien, et un `1 1 1` (`PKIX-EE`,
/// inutilisable pour SMTP) dont l'empreinte est EXACTEMENT celle du pair. Le
/// jeu exige donc l'authentification, et le pair ne la satisfait pas :
/// l'enregistrement inutilisable ne lui sert de rien. Deux `MX` tels : personne
/// ne reçoit.
#[tokio::test]
async fn un_jeu_mixte_n_authentifie_pas_par_l_inutilisable() {
    let Some(atelier) = materiel("dane-mixte") else {
        return;
    };
    let Some(juste) = tlsa_du_certificat(&atelier) else {
        eprintln!("SAUTÉ : `openssl` n'a pas su condenser le SPKI.");
        return;
    };
    // Le même condensat, sous l'usage `PKIX-EE(1)`.
    let mut pkix_du_pair = juste;
    if let Some(usage) = pkix_du_pair.first_mut() {
        *usage = 1;
    }
    let Some((port, recu1, recu2)) = deux_serveurs(
        Some(Arc::clone(&atelier.tls)),
        Some(Arc::clone(&atelier.tls)),
    )
    .await
    else {
        return;
    };
    let mut table = zone_deux_mx(None, None);
    for hote in ["_25._tcp.mx1.eux.test", "_25._tcp.mx2.eux.test"] {
        table.push((
            std::string::String::from(hote),
            Enregistrement::Tlsa(pkix_du_pair.clone()),
        ));
        table.push((
            std::string::String::from(hote),
            Enregistrement::Tlsa(tlsa_qui_ne_correspond_a_rien()),
        ));
    }
    let dns = resolveur_courrier_signe(table, true).await;
    let remetteur = remetteur(dns, port);

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert_eq!(issue, RelayOutcome::NoEncryption, "{issue:?}");
    assert!(rien_recu(&recu1), "`mx1` a reçu");
    assert!(rien_recu(&recu2), "`mx2` a reçu");
}

/// **UN MX OPPORTUNISTE SANS `STARTTLS` REÇOIT TOUJOURS EN CLAIR**, et la
/// tournée s'arrête là : passer au suivant n'est dû qu'à un serveur qui DEVAIT
/// chiffrer. Témoin de non-régression du chemin opportuniste.
#[tokio::test]
async fn un_mx_opportuniste_sans_starttls_recoit_et_arrete_la_tournee() {
    let Some((port, recu1, recu2)) = deux_serveurs(None, None).await else {
        return;
    };
    let dns = resolveur_courrier_signe(zone_deux_mx(None, None), true).await;
    let remetteur = remetteur(dns, port);

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert!(
        matches!(
            issue,
            RelayOutcome::Delivered {
                encrypted: false,
                ..
            }
        ),
        "{issue:?}"
    );
    assert!(!rien_recu(&recu1), "`mx1` n'a rien reçu");
    assert!(
        rien_recu(&recu2),
        "`mx2` a été joint alors que `mx1` avait reçu"
    );
}
