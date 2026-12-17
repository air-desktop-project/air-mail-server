// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **DANE, de la question DNS jusqu'à la poignée de main** (RFC 7672).
//!
//! # Ce que ces épreuves ferment
//!
//! `air-dane` — l'analyse d'un `TLSA`, le choix d'un ensemble, l'extraction du
//! `SubjectPublicKeyInfo` — est couvert à 100 %, et `air-tls` éprouve le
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

use ams_loop_tokio::{Outgoing, Relay, RelayOutcome, Resolver};
use commun::{
    Cahier, Enregistrement, Materiel, ecouteurs, materiel, resolveur_courrier_signe, servir,
};
use core::time::Duration;
use std::process::Command;
use std::string::String;
use std::sync::Arc;
use tokio::net::TcpListener;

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
/// Si `openssl` refuse : sous Linux l'épreuve ÉCHOUE, ailleurs elle se saute
/// en le disant ([`commun::prerequis`]).
fn tlsa_du_certificat(materiel: &Materiel) -> Option<std::vec::Vec<u8>> {
    commun::prerequis(
        tlsa_du_certificat_ou_rien(materiel),
        "`openssl` n'a pas su condenser le SPKI",
    )
}

/// Le calcul lui-même, `None` à la première commande qui échoue.
fn tlsa_du_certificat_ou_rien(materiel: &Materiel) -> Option<std::vec::Vec<u8>> {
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
        "air-dane-rapports-{nom}-{}-{:?}",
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
        Arc::new(air_tls::relay_config(
            &ams_tls_systeme::CRYPTOGRAPHIE,
            ams_tls_systeme::horloge(),
        )),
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
    let (port, ouverts) = ecouteurs(&[[127, 0, 0, 1], [127, 0, 0, 2]]).await?;
    let mut ouverts = ouverts.into_iter();
    let (_, recu2) = servir(ouverts.next()?, chiffrement2);
    let (_, recu1) = servir(ouverts.next()?, chiffrement1);
    Some((port, recu1, recu2))
}

fn rien_recu(cahier: &Cahier) -> bool {
    cahier.vide()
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

/// Un jeu de `nombre` enregistrements `TLSA` publiés pour `nom` : le `juste`,
/// puis des `3 1 1` qui ne désignent rien, chacun distinct.
fn jeu_de(
    nom: &str,
    juste: &[u8],
    nombre: u8,
) -> std::vec::Vec<(std::string::String, Enregistrement)> {
    let mut jeu = std::vec![(
        std::string::String::from(nom),
        Enregistrement::Tlsa(juste.to_vec())
    )];
    for rang in 1..nombre {
        let mut rdata = std::vec![3_u8, 1, 1];
        rdata.extend_from_slice(&[rang; 32]);
        jeu.push((std::string::String::from(nom), Enregistrement::Tlsa(rdata)));
    }
    jeu
}

/// **AU-DELÀ DE 32 `TLSA`, LE SERVEUR EST INJOIGNABLE — ET L'ON PASSE AU
/// SUIVANT.**
///
/// `air-dane` borne un jeu à `MAX_TLSA_RECORDS` (32) enregistrements, et le
/// refuse au-delà sans le tronquer (`Unreachable::TooManyRecords`) : garder les
/// trente-deux premiers ferait dépendre le verdict de l'ordre du DNS. `mx1` en
/// publie trente-trois — dont celui qui le désignerait — : il n'est pas joint,
/// et le rapport dit `tlsa-invalid`, non `dnssec-invalid` — la question a
/// abouti, c'est le jeu qui est refusé. `mx2`, sous son propre `TLSA`, reçoit.
#[tokio::test]
async fn au_dela_de_32_tlsa_le_serveur_est_injoignable() {
    let Some(atelier) = materiel("dane-trop-de-tlsa") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        return;
    };
    let Some((port, recu1, recu2)) = deux_serveurs(
        Some(Arc::clone(&atelier.tls)),
        Some(Arc::clone(&atelier.tls)),
    )
    .await
    else {
        return;
    };
    let mut table = zone_deux_mx(None, Some(Enregistrement::Tlsa(tlsa.clone())));
    table.extend(jeu_de("_25._tcp.mx1.eux.test", &tlsa, 33));
    let dns = resolveur_courrier_signe(table, true).await;
    let (rapports, dossier) = journal("trop-de-tlsa", dns);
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
    assert!(rien_recu(&recu1), "`mx1` a été joint malgré ses 33 `TLSA`");
    assert!(!rien_recu(&recu2), "`mx2` n'a rien reçu");

    let rapporte = genre_rapporte(&rapports, &dossier).await;
    assert!(
        rapporte.contains("tlsa-invalid"),
        "le jeu refusé de `mx1` n'est pas rapporté : {rapporte:.600}"
    );
    assert!(
        !rapporte.contains("dnssec-invalid"),
        "un jeu lu et refusé n'est pas une panne de résolution : {rapporte:.600}"
    );
    let _ = std::fs::remove_dir_all(&dossier);
}

/// **ET 32, C'EST ENCORE UN JEU** : la borne est inclusive, et le seul
/// enregistrement qui désigne le pair l'authentifie.
#[tokio::test]
async fn trente_deux_tlsa_restent_un_jeu() {
    let Some(atelier) = materiel("dane-32-tlsa") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        return;
    };
    let (adresse, recu) = serveur(Arc::clone(&atelier.tls)).await;
    let mut table = zone(None);
    table.extend(jeu_de("_25._tcp.mx.eux.test", &tlsa, 32));
    let dns = resolveur_courrier_signe(table, true).await;
    let remetteur = remetteur(dns, adresse.port());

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
        "{issue:?}"
    );
    assert!(!recu.0.lock().expect("verrou").is_empty());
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

/// **UN MX OPPORTUNISTE QUI N'ANNONCE PAS `STARTTLS` REÇOIT EN CLAIR**, et la
/// tournée s'arrête là : la remise a abouti. Témoin de non-régression du chemin
/// opportuniste.
///
/// Ce n'est PAS dire que seul un serveur qui devait chiffrer fait passer au
/// suivant : en opportuniste aussi, un pair qui ANNONCE `STARTTLS` puis le
/// refuse ou rate la poignée de main rend `NoEncryption`, et l'on passe au
/// suivant — voir `une_poignee_ratee_en_opportuniste_cede_au_suivant`.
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

/// Un faux `MX` qui annonce `STARTTLS`, l'accepte, puis n'envoie que des
/// octets qui ne sont pas du TLS : la poignée de main échoue.
fn serveur_qui_rate_la_poignee(ecouteur: TcpListener) {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    tokio::spawn(async move {
        while let Ok((flux, _)) = ecouteur.accept().await {
            tokio::spawn(async move {
                let (lecture, mut ecriture) = flux.into_split();
                let mut lignes = BufReader::new(lecture).lines();
                if ecriture
                    .write_all(b"220 mx1.eux.test ESMTP\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                while let Ok(Some(ligne)) = lignes.next_line().await {
                    let commande = ligne.to_ascii_uppercase();
                    let reponse: &[u8] = if commande.starts_with("EHLO") {
                        b"250-mx1.eux.test\r\n250 STARTTLS\r\n"
                    } else if commande.starts_with("STARTTLS") {
                        b"220 2.0.0 allez-y\r\n"
                    } else {
                        b"502 5.5.1 non\r\n"
                    };
                    if ecriture.write_all(reponse).await.is_err() {
                        return;
                    }
                    if commande.starts_with("STARTTLS") {
                        // Pas un `ServerHello` : la poignée de main échoue.
                        let _ = ecriture.write_all(b"ceci n'est pas du TLS\r\n").await;
                        return;
                    }
                }
            });
        }
    });
}

/// **EN OPPORTUNISTE AUSSI, UNE POIGNÉE DE MAIN RATÉE FAIT PASSER AU SUIVANT.**
///
/// Aucun `TLSA`, aucune politique : `mx1` annonce `STARTTLS`, puis la poignée de
/// main échoue. On ne se rabat pas sur le clair avec lui (`NoEncryption`), et
/// `mx2` reçoit le message, chiffré.
#[tokio::test]
async fn une_poignee_ratee_en_opportuniste_cede_au_suivant() {
    let Some(atelier) = materiel("opportuniste-poignee") else {
        return;
    };
    let Some((port, ouverts)) = ecouteurs(&[[127, 0, 0, 1], [127, 0, 0, 2]]).await else {
        return;
    };
    let mut ouverts = ouverts.into_iter();
    let (Some(sur_un), Some(sur_deux)) = (ouverts.next(), ouverts.next()) else {
        return;
    };
    let (_, recu2) = servir(sur_un, Some(Arc::clone(&atelier.tls)));
    serveur_qui_rate_la_poignee(sur_deux);
    let dns = resolveur_courrier_signe(zone_deux_mx(None, None), true).await;
    let remetteur = remetteur(dns, port);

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
        "attendu : remis à `mx2`, chiffré — {issue:?}"
    );
    assert!(!rien_recu(&recu2), "`mx2` n'a rien reçu");
}

/// Un domaine à `n` `MX`, `mxK` (préférence `10 K`) à l'adresse `127.0.0.(K+1)`.
fn zone_n_mx(n: u8) -> std::vec::Vec<(std::string::String, Enregistrement)> {
    let mut table = std::vec::Vec::new();
    for rang in 1..=n {
        // Les noms doivent vivre `'static` : il y en a peu, on les laisse fuir.
        let nom: &'static str =
            std::boxed::Box::leak(std::format!("mx{rang}.eux.test").into_boxed_str());
        table.push((
            std::string::String::from("eux.test"),
            Enregistrement::Mx(u16::from(rang).saturating_mul(10), nom),
        ));
        table.push((
            std::string::String::from(nom),
            Enregistrement::A([127, 0, 0, rang.saturating_add(1)]),
        ));
    }
    table
}

/// **AU-DELÀ DE CINQ CANDIDATS, RIEN N'EST TENTÉ, ET LA REMISE EST AJOURNÉE.**
///
/// Sept `MX` ; seul un serveur écoute, au rang donné. Les autres refusent la
/// connexion (`Unreachable`). Au rang 5, il est joint et reçoit ; au rang 6, il
/// ne l'est jamais : la borne (`smtp_mx_address_limit` de Postfix, 5) est
/// atteinte avant lui.
#[tokio::test]
async fn au_dela_de_cinq_candidats_rien_n_est_tente() {
    for (rang, joint) in [(5_u8, true), (6_u8, false)] {
        let adresse = [127, 0, 0, rang.saturating_add(1)];
        let Some((port, ouverts)) = ecouteurs(&[adresse]).await else {
            return;
        };
        let Some(ecouteur) = ouverts.into_iter().next() else {
            return;
        };
        let (_, recu) = servir(ecouteur, None);
        let dns = resolveur_courrier_signe(zone_n_mx(7), true).await;
        let remetteur = remetteur(dns, port);

        let destinataires = std::vec![std::string::String::from("marie@example.com")];
        let issue = remetteur.send("eux.test", &message(&destinataires)).await;

        if joint {
            assert!(
                matches!(issue, RelayOutcome::Delivered { .. }),
                "rang {rang} : {issue:?}"
            );
            assert!(!rien_recu(&recu), "rang {rang} : rien reçu");
        } else {
            assert_eq!(issue, RelayOutcome::Unreachable, "rang {rang}");
            assert!(rien_recu(&recu), "rang {rang} : joint au-delà de la borne");
        }
    }
}

/// **DEUX SESSIONS SANS CHIFFREMENT ARRÊTENT LA TOURNÉE.**
///
/// Trois `MX` : `mx1` et `mx2` exigent le chiffrement (jeu `TLSA` authentifié
/// inutilisable) et n'annoncent pas `STARTTLS` ; `mx3` est sain. La borne
/// (`smtp_mx_session_limit` de Postfix, 2) est atteinte après `mx2` : `mx3`
/// n'est pas joint, et la remise est ajournée sur `NoEncryption`.
#[tokio::test]
async fn deux_sessions_sans_chiffrement_arretent_la_tournee() {
    let Some(atelier) = materiel("dane-sessions") else {
        return;
    };
    let Some((port, ouverts)) = ecouteurs(&[[127, 0, 0, 2], [127, 0, 0, 3], [127, 0, 0, 4]]).await
    else {
        return;
    };
    let mut ouverts = ouverts.into_iter();
    let (Some(un), Some(deux), Some(trois)) = (ouverts.next(), ouverts.next(), ouverts.next())
    else {
        return;
    };
    let (_, recu1) = servir(un, None);
    let (_, recu2) = servir(deux, None);
    let (_, recu3) = servir(trois, Some(Arc::clone(&atelier.tls)));
    let mut table = zone_n_mx(3);
    for hote in ["_25._tcp.mx1.eux.test", "_25._tcp.mx2.eux.test"] {
        table.push((
            std::string::String::from(hote),
            Enregistrement::Tlsa(tlsa_pkix()),
        ));
    }
    let dns = resolveur_courrier_signe(table, true).await;
    let remetteur = remetteur(dns, port);

    let destinataires = std::vec![std::string::String::from("marie@example.com")];
    let issue = remetteur.send("eux.test", &message(&destinataires)).await;

    assert_eq!(issue, RelayOutcome::NoEncryption, "{issue:?}");
    assert!(
        rien_recu(&recu1) && rien_recu(&recu2),
        "un serveur a reçu en clair"
    );
    assert!(rien_recu(&recu3), "`mx3` a été joint au-delà de la borne");
}

/// **UN SEUL `MX` À SIX ADRESSES : LA SIXIÈME N'EST JAMAIS TENTÉE.**
///
/// La borne de cinq candidats vaut aussi À L'INTÉRIEUR d'un serveur : c'est la
/// garde de la boucle des adresses qui la tient, et non celle des serveurs. Au
/// rang 5, le serveur qui écoute est joint et reçoit (témoin) ; au rang 6,
/// jamais.
#[tokio::test]
async fn un_mx_a_six_adresses_ne_tente_pas_la_sixieme() {
    for (rang, joint) in [(5_u8, true), (6_u8, false)] {
        let ecoute = [127, 0, 0, rang.saturating_add(1)];
        let Some((port, ouverts)) = ecouteurs(&[ecoute]).await else {
            return;
        };
        let Some(ecouteur) = ouverts.into_iter().next() else {
            return;
        };
        let (_, recu) = servir(ecouteur, None);
        let mut table = std::vec![(
            std::string::String::from("eux.test"),
            Enregistrement::Mx(10, "mx1.eux.test"),
        )];
        for octet in 2_u8..=7 {
            table.push((
                std::string::String::from("mx1.eux.test"),
                Enregistrement::A([127, 0, 0, octet]),
            ));
        }
        let dns = resolveur_courrier_signe(table, true).await;
        let remetteur = remetteur(dns, port);

        let destinataires = std::vec![std::string::String::from("marie@example.com")];
        let issue = remetteur.send("eux.test", &message(&destinataires)).await;

        if joint {
            assert!(
                matches!(issue, RelayOutcome::Delivered { .. }),
                "rang {rang} : {issue:?}"
            );
            assert!(!rien_recu(&recu), "rang {rang} : rien reçu");
        } else {
            assert_eq!(issue, RelayOutcome::Unreachable, "rang {rang}");
            assert!(rien_recu(&recu), "rang {rang} : sixième adresse tentée");
        }
    }
}

// ── LA LIGNE DE JOURNAL DE LA REMISE (0.2.77) ───────────────────────────────
//
// La remise directe dit ce que DANE a donné : valide, en échec, ou en panne.
// Ces essais lisent la ligne que la file écrirait, sans l'objet ni le corps.

fn ligne_de(issue: &RelayOutcome, tentative: &ams_loop_tokio::journal::Tentative) -> String {
    ams_loop_tokio::journal::RemiseSortante {
        identifiant: "dane",
        essai: 1,
        rang: 1,
        total: 1,
        domaine: "eux.test",
        tentative,
        issue: Some(issue),
        duree: Duration::from_millis(3),
    }
    .to_string()
}

fn rien_du_message(ligne: &str) {
    for interdit in ["essai DANE", "Bonjour", "Subject", "marie", "nous@"] {
        assert!(
            !ligne.contains(interdit),
            "`{interdit}` est au journal : {ligne}"
        );
    }
}

#[tokio::test]
async fn une_remise_sous_dane_se_dit_valide() {
    let Some(atelier) = materiel("dane-ligne-juste") else {
        return;
    };
    let Some(tlsa) = tlsa_du_certificat(&atelier) else {
        return;
    };
    let (adresse, _) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone(Some(tlsa)), true).await;
    let destinataires = std::vec![String::from("marie@example.com")];
    let (issue, tentative) = remetteur(dns, adresse.port())
        .send_rapporte("eux.test", &message(&destinataires))
        .await;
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
    let ligne = ligne_de(&issue, &tentative);
    let attendu = std::format!("— MX mx.eux.test [127.0.0.1:{}], TLS1.3 (", adresse.port());
    assert!(ligne.contains(&attendu), "{ligne}");
    assert!(
        ligne.contains("), DANE valide, code 250, remis, 3 ms"),
        "{ligne}"
    );
    rien_du_message(&ligne);
}

#[tokio::test]
async fn un_tlsa_qui_ne_correspond_pas_se_dit_en_echec() {
    let Some(atelier) = materiel("dane-ligne-faux") else {
        return;
    };
    let (adresse, _) = serveur(Arc::clone(&atelier.tls)).await;
    let dns = resolveur_courrier_signe(zone(Some(tlsa_qui_ne_correspond_a_rien())), true).await;
    let destinataires = std::vec![String::from("marie@example.com")];
    let (issue, tentative) = remetteur(dns, adresse.port())
        .send_rapporte("eux.test", &message(&destinataires))
        .await;
    assert_eq!(issue, RelayOutcome::NoEncryption);
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.ends_with(", DANE en échec, sans code, chiffrement impossible (ajourné), 3 ms"),
        "{ligne}"
    );
    assert!(ligne.contains("— MX mx.eux.test [127.0.0.1:"), "{ligne}");
    rien_du_message(&ligne);
}

#[tokio::test]
async fn une_panne_tlsa_se_dit_par_son_type() {
    let (adresse, _) = serveur_sans_starttls().await;
    let dns = resolveur_courrier_signe(zone_avec(Enregistrement::TlsaEnPanne), true).await;
    let destinataires = std::vec![String::from("marie@example.com")];
    let (issue, tentative) = remetteur(dns, adresse.port())
        .send_rapporte("eux.test", &message(&destinataires))
        .await;
    assert_eq!(issue, RelayOutcome::Unreachable);
    let ligne = ligne_de(&issue, &tentative);
    assert_eq!(
        ligne,
        "REMISE dane essai 1, destinataire 1/1 @eux.test — MX mx.eux.test, sans connexion, \
         DANE en panne (dnssec-invalid), sans code, injoignable (ajourné), 3 ms"
    );
}

/// **`(N candidats)` EST LE TOTAL DE LA TOURNÉE, ET NON LE RANG DE L'HÔTE
/// NOMMÉ.** `mx1` refuse de chiffrer (son `TLSA` ne correspond à rien), puis
/// `mx2` est en panne `TLSA`. L'issue rendue est celle de `mx1`, la plus
/// parlante, et la ligne le nomme — mais la tournée a compté deux candidats.
///
/// Contre-épreuve : sans le total posé par `send_rapporte`, la tentative de
/// `mx1` garde son rang, 1, et la ligne ne dit aucun candidat.
#[tokio::test]
async fn la_ligne_compte_tous_les_candidats_et_non_le_rang_du_retenu() {
    let Some(atelier) = materiel("dane-ligne-total") else {
        return;
    };
    let Some((port, _, _)) = deux_serveurs(
        Some(Arc::clone(&atelier.tls)),
        Some(Arc::clone(&atelier.tls)),
    )
    .await
    else {
        return;
    };
    let dns = resolveur_courrier_signe(
        zone_deux_mx(
            Some(Enregistrement::Tlsa(tlsa_qui_ne_correspond_a_rien())),
            Some(Enregistrement::TlsaEnPanne),
        ),
        true,
    )
    .await;
    let destinataires = std::vec![String::from("marie@example.com")];
    let (issue, tentative) = remetteur(dns, port)
        .send_rapporte("eux.test", &message(&destinataires))
        .await;
    assert_eq!(issue, RelayOutcome::NoEncryption);
    let ligne = ligne_de(&issue, &tentative);
    assert!(
        ligne.contains(&std::format!(
            "— MX mx1.eux.test [127.0.0.2:{port}] (2 candidats), "
        )),
        "{ligne}"
    );
    assert!(ligne.contains(", DANE en échec, "), "{ligne}");
    rien_du_message(&ligne);
}
