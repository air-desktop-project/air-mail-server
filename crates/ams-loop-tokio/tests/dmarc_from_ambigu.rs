// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Un `From:` ambigu n'est jamais jugé sur un autre domaine que celui affiché**
//! (revue de sécurité du 2026-12-17, défaut M1 — 0.2.78).
//!
//! # Le défaut
//!
//! Sur `From: <victime@banque.test>pirate@attaquant.test>`, le domaine que DMARC
//! évaluait était `attaquant.test` — `sole_address` prenait le premier `<` et le
//! dernier `>` —, pendant que l'`ENVELOPE` d'IMAP et le JSON des clients
//! montraient `victime@banque.test`. Un attaquant qui détient `attaquant.test`,
//! le signe et y publie une politique obtenait `dmarc=pass` sous le nom de la
//! banque.
//!
//! # Ce qui est vérifié ici
//!
//! 1. Le vérificateur ne rend JAMAIS `Pass` sur ces formes, même quand SPF et
//!    DKIM s'alignent sur le domaine de l'attaquant : il les tient pour
//!    inutilisables (`permerror`).
//! 2. Dans la boucle, l'en-tête `Authentication-Results` le DIT :
//!    `dmarc=permerror`, sans `header.from`.
//!
//! Le résolveur est un faux serveur DNS sur la boucle locale : aucun réseau.

mod commun;

use ams_guard::Thresholds;
use ams_loop_tokio::{
    Authenticated, Delivery, DeliveryFailure, DmarcChecker, DmarcVerdict, Resolver, Service,
    SharedGuard, Timeouts, serve_connection,
};
use ams_proto_smtp::Limits;
use ams_session::Config;
use commun::{NotreDomaine, PAIR, resolveur_par_nom};
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Un extrait de la liste des suffixes publics.
const SUFFIXES: &[u8] = b"test\ncom\nnet\n";

/// Les politiques : la banque refuse, l'attaquant publie de quoi « passer ».
const POLITIQUES: &[(&str, &str)] = &[
    ("_dmarc.banque.test", "v=DMARC1; p=reject"),
    ("_dmarc.attaquant.test", "v=DMARC1; p=none"),
];

/// Les `From:` piégés ou ambigus : aucun ne doit donner `Pass`.
const PIEGES: &[&str] = &[
    // LE CAS REPRODUIT par la revue.
    "<victime@banque.test>pirate@attaquant.test>",
    // Ses variantes : texte après le `>`, deux chevrons, imbrication.
    "<victime@banque.test> pirate@attaquant.test",
    "<victime@banque.test><pirate@attaquant.test>",
    "<<victime@banque.test>>",
    "<pirate@attaquant.test<victime@banque.test>",
    // Deux arobases hors chaîne : le domaine serait celui de la dernière.
    "pirate@attaquant.test victime@banque.test",
    "<pirate@attaquant.test(>)victime@banque.test>",
    // Un `>` égaré, un chevron jamais fermé, une chaîne jamais fermée.
    "\"Banque <victime@banque.test>\" pirate@attaquant.test>",
    "Banque <victime@banque.test",
    "\"Banque <pirate@attaquant.test>",
    // Un mot encodé qui porte un vrai chevron.
    "=?utf-8?Q?<victime@banque.test>?= <pirate@attaquant.test>",
    // Plusieurs adresses, un groupe, un groupe vide, pas d'arobase.
    "victime@banque.test, pirate@attaquant.test",
    "amis: pirate@attaquant.test;",
    "undisclosed-recipients:;",
    "Banque",
];

fn checker(resolveur: SocketAddr) -> DmarcChecker {
    DmarcChecker::new(
        Resolver::new(std::vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(SUFFIXES.to_vec()),
        true,
    )
}

/// SPF et DKIM alignés sur le domaine de l'ATTAQUANT : c'est ce qu'il contrôle.
fn aligne_sur_l_attaquant() -> Authenticated {
    Authenticated {
        spf: Some("attaquant.test".into()),
        dkim: std::vec!["attaquant.test".into()],
    }
}

/// **AUCUNE FORME PIÉGÉE NE PASSE**, même alignée sur le domaine de l'attaquant.
///
/// Jusqu'à 0.2.77, le cas reproduit rendait `Pass` sur `attaquant.test`.
#[tokio::test]
async fn un_from_piege_ne_passe_jamais() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    for from in PIEGES {
        let entetes = std::format!("From: {from}\r\nSubject: virement\r\n\r\n");
        let resultat = verificateur
            .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
            .await;
        assert_eq!(resultat.verdict, DmarcVerdict::Unusable, "« {from} »");
        assert!(
            resultat.domain.is_empty(),
            "« {from} » : {}",
            resultat.domain
        );
        assert!(!resultat.applies, "« {from} »");
    }
}

/// **LE TÉMOIN** : sans piège, la même authentification passe sur le domaine
/// de l'attaquant quand c'est LUI qui s'affiche — et la banque, affichée sans
/// rien d'aligné, échoue et voit sa politique s'appliquer.
#[tokio::test]
async fn sans_piege_le_domaine_affiche_est_celui_qu_on_juge() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);

    let honnete = verificateur
        .verdict(
            b"From: Pirate <pirate@attaquant.test>\r\n\r\n",
            &aligne_sur_l_attaquant(),
        )
        .await;
    assert_eq!(honnete.verdict, DmarcVerdict::Pass);
    assert_eq!(honnete.domain, "attaquant.test");

    // Un `>` dans un commentaire ou une chaîne citée ne trompe personne : le
    // domaine jugé est celui que l'affichage montre — la banque.
    for from in [
        "<victime@banque.test(>)>",
        "<victime@banque.test> (pirate@attaquant.test>)",
        "\"pirate>\" <victime@banque.test>",
    ] {
        let entetes = std::format!("From: {from}\r\n\r\n");
        let usurpe = verificateur
            .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
            .await;
        assert_eq!(usurpe.verdict, DmarcVerdict::Fail, "« {from} »");
        assert_eq!(usurpe.domain, "banque.test", "« {from} »");
        assert!(usurpe.applies, "« {from} » : `p=reject` s'applique");
    }

    // Le nom d'affichage, lui, ne prouve rien : seul le domaine de l'ADRESSE
    // est jugé — et c'est aussi lui que l'affichage montre comme adresse.
    let nom_trompeur = verificateur
        .verdict(
            b"From: \"<victime@banque.test>\" <pirate@attaquant.test>\r\n\r\n",
            &aligne_sur_l_attaquant(),
        )
        .await;
    assert_eq!(nom_trompeur.domain, "attaquant.test");
}

// ── DANS LA BOUCLE : L'EN-TÊTE LE DIT ───────────────────────────────────────

/// Une remise qui garde l'en-tête de trace.
#[derive(Default)]
struct Temoin {
    trace: Vec<u8>,
}

impl Delivery for Temoin {
    fn reserve_trace(&mut self, _combien: usize) {}
    fn trace(&mut self, entete: &[u8]) {
        self.trace = entete.to_vec();
    }
    fn quarantine(&mut self) -> bool {
        false
    }
    fn add_recipient(&mut self, _address: &[u8]) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn append(&mut self, _chunk: &[u8]) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn finish(&mut self) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn abort(&mut self) {}
}

/// Joue une transaction dont le message porte `from`, et rend la trace et la
/// réponse au point final.
async fn transaction(
    dmarc: DmarcChecker,
    from: &str,
) -> (std::string::String, std::string::String) {
    let ecouteur = TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    let adresse = ecouteur.local_addr().expect("adresse");

    let serveur = tokio::spawn(async move {
        let (mut flux, _) = ecouteur.accept().await.expect("connexion");
        let garde = SharedGuard::new(4, Thresholds::DEFAULT);
        let service = Service {
            config: Config::new(b"mail.example.com", 100, 10_485_760, Limits::DEFAULT)
                .expect("configurable"),
            guard: &garde,
            timeouts: Timeouts::default(),
            tls: None,
            spf: None,
            dkim: None,
            dmarc: Some(dmarc),
            reports: None,
        };
        let mut temoin = Temoin::default();
        serve_connection(&mut flux, &service, NotreDomaine, &mut temoin, PAIR)
            .await
            .expect("servie");
        temoin
    });

    let flux = TcpStream::connect(adresse).await.expect("connexion");
    let mut lecteur = BufReader::new(flux);
    let mut ligne = std::string::String::new();
    lecteur.read_line(&mut ligne).await.expect("bannière");
    for commande in [
        "EHLO client.example.net",
        "MAIL FROM:<personne@ailleurs.test>",
        "RCPT TO:<marie@example.com>",
        "DATA",
    ] {
        let ecrit = std::format!("{commande}\r\n");
        lecteur
            .get_mut()
            .write_all(ecrit.as_bytes())
            .await
            .expect("écriture");
        loop {
            ligne.clear();
            lecteur.read_line(&mut ligne).await.expect("réponse");
            if ligne.as_bytes().get(3) != Some(&b'-') {
                break;
            }
        }
    }
    let message = std::format!("From: {from}\r\nSubject: virement\r\n\r\nsalut\r\n.\r\n");
    lecteur
        .get_mut()
        .write_all(message.as_bytes())
        .await
        .expect("corps");
    ligne.clear();
    lecteur.read_line(&mut ligne).await.expect("fin");
    drop(lecteur);
    let temoin = serveur.await.expect("tâche");
    (
        std::string::String::from_utf8(temoin.trace).expect("ASCII"),
        ligne,
    )
}

/// **LE `From:` PIÉGÉ EST MARQUÉ `dmarc=permerror`** dans la trace, et le message
/// est remis — c'est ce que §6.6.1 de RFC 7489 laisse au receveur, et ce que ce
/// serveur faisait déjà d'un `From:` à plusieurs auteurs. Il ne porte ni
/// `dmarc=pass`, ni le domaine de l'attaquant.
#[tokio::test]
async fn le_from_piege_est_marque_permerror() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let (trace, reponse) = transaction(
        checker(resolveur),
        "<victime@banque.test>pirate@attaquant.test>",
    )
    .await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(
        trace.starts_with("Authentication-Results: mail.example.com;\r\n\tdmarc=permerror\r\n"),
        "{trace:?}"
    );
    assert!(!trace.contains("dmarc=pass"), "{trace:?}");
    assert!(!trace.contains("header.from"), "{trace:?}");
}

/// **LE TÉMOIN** : un `From:` lisible garde son `header.from`.
#[tokio::test]
async fn un_from_lisible_garde_son_domaine() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let (trace, _) = transaction(checker(resolveur), "Pirate <pirate@attaquant.test>").await;
    assert!(
        trace.contains("dmarc=fail header.from=attaquant.test"),
        "{trace:?}"
    );
}
