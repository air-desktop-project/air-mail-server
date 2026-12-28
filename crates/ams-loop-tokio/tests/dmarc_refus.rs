// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Un `p=reject` s'oppose, et une panne ne fait jamais refuser** (0.2.86).
//!
//! # Le cas type
//!
//! Un message évalué `spf=softfail … dmarc=fail header.from=email.marque.com`,
//! sans signature DKIM, alors que `marque.com` publie `p=reject; sp=reject`.
//! Envoyé par un script d'un site tiers, en connexion directe : une usurpation
//! pure. En observation, il était remis.
//!
//! # Ce qui est vérifié ici, dans la boucle, sur un faux DNS
//!
//! 1. Le cas reproduit est refusé par un `550 5.7.1` qui nomme le domaine, et
//!    le registre dit qui, quand, d'où et pourquoi ;
//! 2. `sp=` décide pour un sous-domaine, `p=` pour le domaine lui-même ;
//! 3. `p=quarantine` remet, dans le dossier de quarantaine ;
//! 4. `pct=0` n'applique rien ;
//! 5. une signature DKIM alignée fait passer ce que la même politique refuse ;
//! 6. une politique illisible (`temperror`) laisse remettre, marqué ;
//! 7. un `fail` sous `p=reject` avec une signature DKIM en `temperror` est
//!    AJOURNÉ, pas refusé.

mod commun;

use ams_config::registre::{IssueTransaction, Resultat, Transaction};
use ams_guard::Thresholds;
use ams_loop_tokio::{
    Delivery, DeliveryFailure, DkimChecker, DmarcChecker, Resolver, SenderChecker, Service,
    SharedGuard, Timeouts, serve_connection,
};
use ams_proto_smtp::Limits;
use ams_session::{Config, SenderPolicy};
use commun::{NotreDomaine, PAIR, nulle_part, resolveur_par_nom};
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Un extrait de la liste des suffixes publics.
const SUFFIXES: &[u8] = b"com\nexample\n";

/// La clé de `brisbane._domainkey.example.com` (RFC 6376, annexe A).
const CLE: &str = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx6X1Z8atmh0Hi6UhKel/kQjPVpzANayrU7CW+Ds8LPQfHgnHu2xys6Telb22NitOEcIL3BufK1wzm+6AXU42QbSxIXOlzwbiM1r6/1nzaLd0iGrrZyBIlAoAAE5jM/7Hh12Pgf5WFyV1fAfof1OcN5/jqs/PKIn12zer+nBX2XFRHUWeT9mBmCHe2LaP2mbEkeq3waiOvlGQ1N9IrHPYeuiPlB3yAxBn9+FXI1lEamF7u4lVBNc921dGMxDZvE9XPNL9qHRRU8RHwhEeQjO4yVaLGxNlmNOnIukKpdic/WyxcjiK951IEjVj2EOzPxd+N574bs57d9A8RmOa3uU9OQIDAQAB";

/// La signature de l'exemple de RFC 6376.
const B: &str = "g5OKVTgIYQUyq9A2gE95pwI7a1A9SaKub+1WiXm/7aSYmgfJK6unxdE21/i4YhlC8pTrUukqkKf+YICy5WfITO4Nt+0x6lvfWcFLM1yHzL/3eDXjBd0na63VVIfv827zgdIXVNDYCtsL1Il2RPiJ2WmAAmP/lMvx4/yISRVN+z5B6RtQ7QzGLveNzfBf6I35Iz1OrWz6QQ4A7/BwKLUeKCWSjpnFK+wJeZ5is2dnz1cEaP9IERGu9jSeMwK3mjVVfmD9HHCeS5PUr5i1nLoidl/KXx52jnPcgDSldaYlINPssxdahtzJW+Treq03CUSCrAIIEmcXaISEhmfT538Piw==";

/// Le DNS du monde de ces essais.
///
/// - `marque.com` publie la politique du cas reproduit, et rien sous
///   `email.marque.com` : c'est donc `sp=` qui décide pour ce sous-domaine ;
/// - `sp-none.com` refuse pour lui-même et ne demande rien pour ses
///   sous-domaines ;
/// - `prudent.com` met en quarantaine, `echantillon.com` vise 0 % ;
/// - `example.com` publie la clé DKIM de RFC 6376 et refuse, sous-domaines
///   compris ;
/// - `site-tiers.com`, l'enveloppe du script, publie un SPF en `~all`.
const DNS: &[(&str, &str)] = &[
    ("_dmarc.marque.com", "v=DMARC1; p=reject; sp=reject"),
    ("_dmarc.sp-none.com", "v=DMARC1; p=reject; sp=none"),
    ("_dmarc.prudent.com", "v=DMARC1; p=quarantine"),
    ("_dmarc.echantillon.com", "v=DMARC1; p=reject; pct=0"),
    ("_dmarc.example.com", "v=DMARC1; p=reject; sp=reject"),
    ("brisbane._domainkey.example.com", CLE),
    ("site-tiers.com", "v=spf1 ~all"),
];

/// L'enveloppe du script : un site tiers, dont le SPF rend `softfail`.
const ENVELOPPE: &str = "www-data@site-tiers.com";

/// Le message de RFC 6376, signé `d=example.com`, `From:` en
/// `football.example.com` : aligné en mode relâché.
fn message_signe() -> String {
    std::format!(
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=brisbane;\r\n \
         h=from:to:subject:date;\r\n bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n \
         b={B}\r\n\
         From: Joe SixPack <joe@football.example.com>\r\n\
         To: Suzie Q <suzie@shopping.example.net>\r\n\
         Subject: Is dinner ready?\r\n\
         Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n\
         \r\n\
         Hi.\r\n\r\nWe lost the game. Are you hungry yet?\r\n\r\nJoe.\r\n"
    )
}

/// Le même message, SANS sa signature.
fn message_nu() -> String {
    let signe = message_signe();
    let (_, reste) = signe.split_once("From: ").expect("un From");
    std::format!("From: {reste}")
}

/// Un message ordinaire dont le `From:` dit `from`.
fn message(from: &str) -> String {
    std::format!(
        "From: {from}\r\nTo: marie@example.com\r\nSubject: Votre compte\r\n\r\nBonjour.\r\n"
    )
}

fn dmarc(resolveur: SocketAddr) -> DmarcChecker {
    DmarcChecker::new(
        Resolver::new(std::vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(SUFFIXES.to_vec()),
        true,
    )
}

fn dkim(resolveur: SocketAddr) -> DkimChecker {
    DkimChecker::new(
        Resolver::new(std::vec![resolveur], Duration::from_secs(1)).expect("résolveur"),
    )
}

/// Une remise qui garde la trace, peut mettre de côté, et tient un registre.
#[derive(Default)]
struct Temoin {
    trace: Vec<u8>,
    dossier: bool,
    mis_de_cote: bool,
    remis: bool,
    transactions: Vec<Transaction>,
}

impl Delivery for Temoin {
    fn reserve_trace(&mut self, _combien: usize) {}
    fn trace(&mut self, entete: &[u8]) {
        self.trace = entete.to_vec();
    }
    fn quarantine(&mut self) -> bool {
        self.mis_de_cote = self.dossier;
        self.dossier
    }
    fn add_recipient(&mut self, _address: &[u8]) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn append(&mut self, _chunk: &[u8]) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn finish(&mut self) -> Result<(), DeliveryFailure> {
        self.remis = true;
        Ok(())
    }
    fn abort(&mut self) {}
    fn keeps_register(&self) -> bool {
        true
    }
    fn record(&mut self, transaction: Transaction) {
        self.transactions.push(transaction);
    }
}

/// Ce qu'une transaction a donné.
struct Issue {
    reponse: String,
    trace: String,
    temoin: Temoin,
}

/// Ce que le banc branche sur le service.
struct Banc {
    dmarc: DmarcChecker,
    spf: Option<SocketAddr>,
    dkim: Option<DkimChecker>,
    dossier: bool,
}

/// Joue une transaction complète, et rend la réponse au point final.
async fn transaction(banc: Banc, corps: &str) -> Issue {
    let ecouteur = TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    let adresse = ecouteur.local_addr().expect("adresse");
    let Banc {
        dmarc,
        spf,
        dkim,
        dossier,
    } = banc;
    let serveur = tokio::spawn(async move {
        let (mut flux, _) = ecouteur.accept().await.expect("connexion");
        let garde = SharedGuard::new(4, Thresholds::DEFAULT);
        let mut config = Config::new(b"mail.example.com", 100, 10_485_760, Limits::DEFAULT)
            .expect("configurable");
        if spf.is_some() {
            config = config.with_sender_policy(SenderPolicy::Observe);
        }
        let service = Service {
            config,
            guard: &garde,
            timeouts: Timeouts::default(),
            tls: None,
            spf: spf.map(|serveur| {
                SenderChecker::new(std::vec![serveur], Duration::from_secs(2)).expect("SPF")
            }),
            dkim,
            dmarc: Some(dmarc),
            reports: None,
        };
        let mut temoin = Temoin {
            dossier,
            ..Temoin::default()
        };
        serve_connection(&mut flux, &service, NotreDomaine, &mut temoin, PAIR)
            .await
            .expect("servie");
        temoin
    });

    let flux = TcpStream::connect(adresse).await.expect("connexion");
    let mut lecteur = BufReader::new(flux);
    let mut ligne = String::new();
    lecteur.read_line(&mut ligne).await.expect("bannière");
    for commande in [
        "EHLO serveur-web.site-tiers.com".to_string(),
        std::format!("MAIL FROM:<{ENVELOPPE}>"),
        "RCPT TO:<marie@example.com>".to_string(),
        "DATA".to_string(),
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
        assert!(
            ligne.starts_with('2') || ligne.starts_with('3'),
            "{commande} : {ligne}"
        );
    }
    lecteur
        .get_mut()
        .write_all(std::format!("{corps}.\r\n").as_bytes())
        .await
        .expect("corps");
    ligne.clear();
    lecteur.read_line(&mut ligne).await.expect("fin");
    lecteur
        .get_mut()
        .write_all(b"QUIT\r\n")
        .await
        .expect("QUIT");
    drop(lecteur);
    let temoin = serveur.await.expect("tâche");
    Issue {
        reponse: ligne,
        trace: String::from_utf8_lossy(&temoin.trace).into_owned(),
        temoin,
    }
}

/// Le banc du cas reproduit : DMARC appliqué, SPF vérifié en observation.
async fn banc_du_cas() -> Banc {
    let resolveur = resolveur_par_nom(DNS).await;
    Banc {
        dmarc: dmarc(resolveur),
        spf: Some(resolveur),
        dkim: None,
        dossier: true,
    }
}

// ── 1. LE CAS REPRODUIT ─────────────────────────────────────────────────────

/// **LE CAS TYPE EST REFUSÉ, ET LE REFUS EST CONSIGNÉ.**
#[tokio::test]
async fn le_cas_du_28_decembre_est_refuse_et_consigne() {
    let issue = transaction(
        banc_du_cas().await,
        &message("Marque <no-reply@email.marque.com>"),
    )
    .await;
    assert_eq!(
        issue.reponse,
        "550 5.7.1 Message rejected: sender domain policy (DMARC) of email.marque.com\r\n"
    );
    assert!(!issue.temoin.remis, "un message refusé ne se remet pas");
    // L'en-tête dit ce qui a été mesuré, tel qu'un destinataire le lirait.
    assert!(
        issue
            .trace
            .contains("spf=softfail smtp.mailfrom=site-tiers.com"),
        "{}",
        issue.trace
    );
    assert!(
        issue
            .trace
            .contains("dmarc=fail header.from=email.marque.com"),
        "{}",
        issue.trace
    );
    // QUI, QUAND, D'OÙ, POURQUOI.
    let [constat] = issue.temoin.transactions.as_slice() else {
        panic!("une transaction : {}", issue.temoin.transactions.len());
    };
    assert_eq!(constat.issue, IssueTransaction::RefuseePolitique);
    assert_eq!(constat.mail_from, ENVELOPPE);
    assert_eq!(constat.pair.to_string(), "127.0.0.1");
    assert!(constat.recue > 0);
    let juge = constat.dmarc.as_ref().expect("DMARC consigné");
    assert_eq!(juge.resultat, Resultat::Fail);
    assert_eq!(juge.domaine, "email.marque.com");
    assert_eq!(juge.politique, "reject");
    assert!(juge.appliquee);
    assert!(!juge.ecartee);
    let spf = constat.spf.as_ref().expect("SPF consigné");
    assert_eq!(spf.resultat, Resultat::SoftFail);
}

// ── 2. `sp=` POUR UN SOUS-DOMAINE, `p=` POUR LE DOMAINE ─────────────────────

#[tokio::test]
async fn sp_decide_pour_un_sous_domaine() {
    // `sp=none` : le sous-domaine n'est pas protégé, le message est remis.
    let issue = transaction(banc_du_cas().await, &message("x@compte.sp-none.com")).await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    assert!(issue.temoin.remis);
    let juge = issue.temoin.transactions[0].dmarc.as_ref().expect("DMARC");
    assert_eq!(juge.politique, "none");
    assert!(!juge.appliquee);
    // Le domaine lui-même, sous `p=reject`, est refusé.
    let issue = transaction(banc_du_cas().await, &message("x@sp-none.com")).await;
    assert!(
        issue.reponse.starts_with("550 5.7.1") && issue.reponse.contains("of sp-none.com"),
        "{}",
        issue.reponse
    );
}

// ── 3. `p=quarantine` REMET, DANS LE DOSSIER ────────────────────────────────

#[tokio::test]
async fn quarantine_remet_dans_le_dossier_et_le_consigne() {
    let issue = transaction(banc_du_cas().await, &message("x@prudent.com")).await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    assert!(issue.temoin.remis);
    assert!(issue.temoin.mis_de_cote);
    let constat = &issue.temoin.transactions[0];
    assert_eq!(constat.issue, IssueTransaction::Acceptee);
    let juge = constat.dmarc.as_ref().expect("DMARC");
    assert_eq!(juge.politique, "quarantine");
    assert!(juge.ecartee);
}

// ── 4. `pct=0` N'APPLIQUE RIEN ──────────────────────────────────────────────

#[tokio::test]
async fn pct_zero_n_applique_rien() {
    let issue = transaction(banc_du_cas().await, &message("x@echantillon.com")).await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    let juge = issue.temoin.transactions[0].dmarc.as_ref().expect("DMARC");
    assert_eq!(juge.resultat, Resultat::Fail);
    assert!(!juge.appliquee);
}

// ── 5. UN ALIGNEMENT QUI RÉUSSIT NE FAIT JAMAIS REFUSER ─────────────────────

/// **LA MÊME POLITIQUE, LE MÊME `From:`** : sans signature, refusé ; signé et
/// aligné, remis — et SPF, lui, rend toujours `softfail`.
#[tokio::test]
async fn un_dkim_aligne_passe_la_ou_le_meme_message_nu_est_refuse() {
    let resolveur = resolveur_par_nom(DNS).await;
    let nu = transaction(
        Banc {
            dmarc: dmarc(resolveur),
            spf: Some(resolveur),
            dkim: Some(dkim(resolveur)),
            dossier: true,
        },
        &message_nu(),
    )
    .await;
    assert!(
        nu.reponse.starts_with(
            "550 5.7.1 Message rejected: sender domain policy (DMARC) of football.example.com"
        ),
        "{}",
        nu.reponse
    );

    let signe = transaction(
        Banc {
            dmarc: dmarc(resolveur),
            spf: Some(resolveur),
            dkim: Some(dkim(resolveur)),
            dossier: true,
        },
        &message_signe(),
    )
    .await;
    assert!(signe.reponse.starts_with("250"), "{}", signe.reponse);
    assert!(signe.temoin.remis);
    assert!(!signe.temoin.mis_de_cote);
    assert!(signe.trace.contains("dkim=pass"), "{}", signe.trace);
    assert!(signe.trace.contains("spf=softfail"), "{}", signe.trace);
    assert!(
        signe
            .trace
            .contains("dmarc=pass header.from=football.example.com"),
        "{}",
        signe.trace
    );
}

// ── 6. UNE POLITIQUE ILLISIBLE NE FAIT PAS REFUSER ──────────────────────────

/// **LA PANNE EST LA NÔTRE** — notre résolveur ne répond pas — et refuser
/// perdrait du courrier légitime. Le message est remis, marqué
/// `dmarc=temperror`, et le registre le dit.
#[tokio::test]
async fn une_politique_en_panne_laisse_remettre_et_se_consigne() {
    let issue = transaction(
        Banc {
            dmarc: DmarcChecker::new(
                Resolver::new(std::vec![nulle_part()], Duration::from_millis(200))
                    .expect("résolveur"),
                Arc::new(SUFFIXES.to_vec()),
                true,
            ),
            spf: None,
            dkim: None,
            dossier: true,
        },
        &message("Marque <no-reply@email.marque.com>"),
    )
    .await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    assert!(issue.temoin.remis);
    assert!(
        issue
            .trace
            .contains("dmarc=temperror header.from=email.marque.com"),
        "{}",
        issue.trace
    );
    let constat = &issue.temoin.transactions[0];
    assert_eq!(constat.issue, IssueTransaction::Acceptee);
    let juge = constat.dmarc.as_ref().expect("la panne est consignée");
    assert_eq!(juge.resultat, Resultat::TempError);
    assert_eq!(juge.domaine, "email.marque.com");
    assert_eq!(juge.politique, "");
    assert!(!juge.appliquee);
}

// ── 7. UN `fail` DONT UN MÉCANISME ÉTAIT EN PANNE EST AJOURNÉ ───────────────

/// **LA CLÉ DKIM NE SE LIT PAS** : le message signé ne s'aligne plus, et
/// DMARC dirait `fail` sous `p=reject`. Ce n'est pas un verdict : `451 4.4.3`,
/// rien n'est remis, rien n'est perdu, et le registre dit « refusée
/// temporairement » avec la politique NON appliquée.
#[tokio::test]
async fn un_fail_dont_la_cle_dkim_est_en_panne_est_ajourne() {
    let resolveur = resolveur_par_nom(DNS).await;
    let issue = transaction(
        Banc {
            dmarc: dmarc(resolveur),
            spf: Some(resolveur),
            dkim: Some(DkimChecker::new(
                Resolver::new(std::vec![nulle_part()], Duration::from_millis(200))
                    .expect("résolveur"),
            )),
            dossier: true,
        },
        &message_signe(),
    )
    .await;
    assert_eq!(
        issue.reponse,
        "451 4.4.3 Temporary error while checking sender domain policy (DMARC), try again later\r\n"
    );
    assert!(!issue.temoin.remis);
    let constat = &issue.temoin.transactions[0];
    assert_eq!(constat.issue, IssueTransaction::RefuseeTemporaire);
    let juge = constat.dmarc.as_ref().expect("DMARC");
    assert_eq!(juge.resultat, Resultat::Fail);
    assert_eq!(juge.politique, "reject");
    assert!(!juge.appliquee, "ajourner n'est pas appliquer");
    assert_eq!(constat.dkim[0].resultat, Resultat::TempError);
}

/// **UN SPF EN PANNE AJOURNE AUSSI** : l'enveloppe aurait peut-être aligné.
#[tokio::test]
async fn un_fail_dont_spf_est_en_panne_est_ajourne() {
    let resolveur = resolveur_par_nom(DNS).await;
    let issue = transaction(
        Banc {
            dmarc: dmarc(resolveur),
            spf: Some(nulle_part()),
            dkim: None,
            dossier: true,
        },
        &message("Marque <no-reply@email.marque.com>"),
    )
    .await;
    assert!(issue.reponse.starts_with("451 4.4.3"), "{}", issue.reponse);
    assert!(!issue.temoin.remis);
}
