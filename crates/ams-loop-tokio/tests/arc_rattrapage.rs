// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Une liste de diffusion qui casse DKIM sous `p=reject`** : refusée sans
//! ARC, remise avec un ARC valide d'un scelleur cru — et dans ce cas-là
//! seulement.
//!
//! # Le cas
//!
//! `marque.com` publie `p=reject`. Son auteur écrit à une liste,
//! `liste.example.org`, qui ajoute une étiquette à l'objet et un pied de page :
//! la signature DKIM de `marque.com` tombe, et la liste réémet depuis sa propre
//! enveloppe, que SPF n'aligne pas. À l'arrivée : `dmarc=fail`, et un refus en
//! `550 5.7.1`. La liste, elle, a consigné à son entrée que tout passait, et
//! l'a scellé (`i=1`).
//!
//! # Ce qui est vérifié ici, dans la boucle, sur un faux DNS
//!
//! 1. sans ARC, refusé ;
//! 2. avec un ARC valide d'un scelleur CRU, remis — `dmarc=fail` reste écrit,
//!    `(arc override)` dit pourquoi, et le registre le consigne ;
//! 3. le même ARC, scelleur NON cru : refusé ;
//! 4. un ARC cassé (le corps change après le sceau) : refusé ;
//! 5. un scelleur cru qui ne dit pas le `From:` authentifié : refusé ;
//! 6. les clés du scelleur en panne : ajourné s'il est cru, refusé sinon ;
//! 7. `p=quarantine` : un ARC cru évite aussi la quarantaine ;
//! 8. le rapport agrégé dit `trusted_forwarder` quand ARC a rattrapé, et rien
//!    de plus quand la liste des scelleurs crus est vide.

mod commun;

use ams_config::registre::{IssueTransaction, Resultat, Transaction};
use ams_guard::Thresholds;
use ams_loop_tokio::{
    Delivery, DeliveryFailure, DkimChecker, DmarcChecker, ReportSpool, Resolver, SenderChecker,
    Service, SharedGuard, Timeouts, serve_connection,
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
const SUFFIXES: &[u8] = b"com\norg\nexample.org\n";

/// La clé du scelleur et celle de l'auteur, tirées de graines fixes.
fn cle(graine: u8) -> ams_dkim::SigningKey {
    ams_dkim::SigningKey::ed25519_from_seed(&[graine; 32])
}

/// Le texte publié de la clé d'une graine, pour une table `'static`.
fn publiee(graine: u8) -> &'static str {
    let texte = String::from_utf8(cle(graine).public_record()).expect("ASCII");
    Box::leak(texte.into_boxed_str())
}

/// Le DNS du monde de ces essais.
fn dns() -> &'static [(&'static str, &'static str)] {
    let table = vec![
        ("_dmarc.marque.com", "v=DMARC1; p=reject"),
        ("_dmarc.prudent.com", "v=DMARC1; p=quarantine"),
        ("liste.example.org", "v=spf1 ~all"),
        ("s1._domainkey.liste.example.org", publiee(1)),
        ("s1._domainkey.marque.com", publiee(3)),
        ("s1._domainkey.prudent.com", publiee(3)),
    ];
    Box::leak(table.into_boxed_slice())
}

/// L'enveloppe de la liste.
const ENVELOPPE: &str = "liste-bounces@liste.example.org";

/// Le corps, pied de page de la liste compris.
const CORPS: &str = "Bonjour.\r\n--\r\nListe de diffusion\r\n";

/// Les champs du message tel que la liste le réémet : la signature de l'auteur
/// est là, mais l'objet a changé — elle ne vérifie plus.
fn champs(domaine: &str) -> Vec<(String, String)> {
    [
        (
            "DKIM-Signature",
            std::format!(
                " v=1; a=ed25519-sha256; c=relaxed/relaxed; d={domaine}; s=s1; \
                 h=from:subject; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; \
                 b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            ),
        ),
        ("From", std::format!(" Auteur <auteur@{domaine}>")),
        ("To", String::from(" marie@example.com")),
        ("Subject", String::from(" [liste] Ordre du jour")),
        ("Date", String::from(" Mon, 28 Dec 2026 10:00:00 +0100")),
        ("Message-ID", std::format!(" <1@{domaine}>")),
    ]
    .into_iter()
    .map(|(nom, valeur)| (String::from(nom), valeur))
    .collect()
}

/// Scelle comme la liste le ferait, avec ce qu'elle a constaté à son entrée.
fn sceller(champs: &[(String, String)], constate: &str) -> Vec<(String, String)> {
    let vue: Vec<(&[u8], &[u8])> = champs
        .iter()
        .map(|(nom, valeur)| (nom.as_bytes(), valeur.as_bytes()))
        .collect();
    let cle = cle(1);
    let ensemble = ams_arc::seal(
        &vue,
        CORPS.as_bytes(),
        &ams_arc::SealRequest {
            key: &cle,
            domain: b"liste.example.org",
            selector: b"s1",
            authserv_id: b"mx.liste.example.org",
            results: constate.as_bytes(),
            signed_headers: &[
                b"from",
                b"to",
                b"subject",
                b"date",
                b"message-id",
                b"dkim-signature",
            ],
            chain_value: b"none",
            timestamp: 1_798_448_400,
        },
    )
    .expect("scellable");
    let mut tout = vec![
        (
            String::from("ARC-Seal"),
            String::from_utf8(ensemble.seal).expect("ASCII"),
        ),
        (
            String::from("ARC-Message-Signature"),
            String::from_utf8(ensemble.message).expect("ASCII"),
        ),
        (
            String::from("ARC-Authentication-Results"),
            String::from_utf8(ensemble.results).expect("ASCII"),
        ),
    ];
    tout.extend_from_slice(champs);
    tout
}

/// Ce que la liste a constaté : l'auteur était authentifié.
const CONSTATE: &str = "spf=pass smtp.mailfrom=marque.com; dkim=pass header.d=marque.com \
                        header.s=s1; dmarc=pass header.from=marque.com";

/// Le message en octets.
fn message(champs: &[(String, String)], corps: &str) -> String {
    let mut texte = String::new();
    for (nom, valeur) in champs {
        texte.push_str(nom);
        texte.push(':');
        texte.push_str(valeur);
        texte.push_str("\r\n");
    }
    texte.push_str("\r\n");
    texte.push_str(corps);
    texte
}

fn dmarc(resolveur: SocketAddr, crus: &[&str]) -> DmarcChecker {
    DmarcChecker::new(
        Resolver::new(vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(SUFFIXES.to_vec()),
        true,
    )
    .with_arc_trusted_sealers(crus.iter().map(|cru| String::from(*cru)).collect())
}

fn dkim(resolveur: SocketAddr) -> DkimChecker {
    DkimChecker::new(Resolver::new(vec![resolveur], Duration::from_millis(500)).expect("résolveur"))
}

/// Une remise qui garde la trace, peut mettre de côté, et tient un registre.
#[derive(Default)]
struct Temoin {
    trace: Vec<u8>,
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
        self.mis_de_cote = true;
        true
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

impl Issue {
    fn constat(&self) -> &Transaction {
        let [constat] = self.temoin.transactions.as_slice() else {
            panic!("une transaction : {}", self.temoin.transactions.len());
        };
        constat
    }
}

/// Joue une transaction complète, et rend la réponse au point final.
async fn transaction(
    dmarc: DmarcChecker,
    dkim: DkimChecker,
    spf: SocketAddr,
    corps: &str,
) -> Issue {
    transaction_rapportee(dmarc, dkim, spf, corps, None).await
}

/// La même, en tenant le journal des rapports agrégés.
async fn transaction_rapportee(
    dmarc: DmarcChecker,
    dkim: DkimChecker,
    spf: SocketAddr,
    corps: &str,
    rapports: Option<Arc<ReportSpool>>,
) -> Issue {
    let ecouteur = TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    let adresse = ecouteur.local_addr().expect("adresse");
    let serveur = tokio::spawn(async move {
        let (mut flux, _) = ecouteur.accept().await.expect("connexion");
        let garde = SharedGuard::new(4, Thresholds::DEFAULT);
        let config = Config::new(b"mail.example.com", 100, 10_485_760, Limits::DEFAULT)
            .expect("configurable")
            .with_sender_policy(SenderPolicy::Observe);
        let service = Service {
            config,
            guard: &garde,
            timeouts: Timeouts::default(),
            tls: None,
            spf: Some(SenderChecker::new(vec![spf], Duration::from_secs(2)).expect("SPF")),
            dkim: Some(dkim),
            dmarc: Some(dmarc),
            reports: rapports,
        };
        let mut temoin = Temoin::default();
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
        String::from("EHLO mx.liste.example.org"),
        std::format!("MAIL FROM:<{ENVELOPPE}>"),
        String::from("RCPT TO:<marie@example.com>"),
        String::from("DATA"),
    ] {
        lecteur
            .get_mut()
            .write_all(std::format!("{commande}\r\n").as_bytes())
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

/// Joue le message sur le DNS ordinaire, avec ces scelleurs crus.
async fn jouer(texte: &str, crus: &[&str]) -> Issue {
    let resolveur = resolveur_par_nom(dns()).await;
    transaction(dmarc(resolveur, crus), dkim(resolveur), resolveur, texte).await
}

const REFUS: &str = "550 5.7.1 Message rejected: sender domain policy (DMARC) of marque.com\r\n";

// ── 1. SANS ARC, REFUSÉ ─────────────────────────────────────────────────────

#[tokio::test]
async fn sans_arc_la_liste_qui_casse_dkim_est_refusee() {
    let issue = jouer(
        &message(&champs("marque.com"), CORPS),
        &["liste.example.org"],
    )
    .await;
    assert_eq!(issue.reponse, REFUS);
    assert!(!issue.temoin.remis);
    assert!(
        issue.trace.contains("dkim=fail header.d=marque.com"),
        "{}",
        issue.trace
    );
    assert!(!issue.trace.contains("\tarc="), "{}", issue.trace);
    assert_eq!(issue.constat().arc, None);
}

// ── 2. AVEC UN ARC VALIDE D'UN SCELLEUR CRU, REMIS ──────────────────────────

#[tokio::test]
async fn un_arc_valide_d_un_scelleur_cru_fait_remettre() {
    let scelle = sceller(&champs("marque.com"), CONSTATE);
    let issue = jouer(&message(&scelle, CORPS), &["liste.example.org"]).await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    assert!(issue.temoin.remis);
    assert!(!issue.temoin.mis_de_cote, "rattrapé, donc pas mis de côté");
    // L'en-tête dit ce qui a été MESURÉ : DKIM et DMARC échouent, ARC passe,
    // et le rattrapage se dit en commentaire.
    for attendu in [
        "dkim=fail header.d=marque.com",
        "arc=pass (i=1 d=liste.example.org)",
        "dmarc=fail (arc override) header.from=marque.com",
    ] {
        assert!(issue.trace.contains(attendu), "{attendu} : {}", issue.trace);
    }
    let constat = issue.constat();
    assert_eq!(constat.issue, IssueTransaction::Acceptee);
    let arc = constat.arc.as_ref().expect("ARC consigné");
    assert_eq!(arc.resultat, Resultat::Pass);
    assert_eq!(arc.instances, 1);
    assert_eq!(arc.scelleur, "liste.example.org");
    assert!(arc.rattrapage);
    assert!(arc.raison.is_empty());
    let juge = constat.dmarc.as_ref().expect("DMARC consigné");
    assert_eq!(juge.resultat, Resultat::Fail);
    assert_eq!(juge.politique, "reject");
    assert!(!juge.appliquee, "passé outre, donc pas appliqué");
}

// ── 3. LE MÊME ARC, SCELLEUR NON CRU : REFUSÉ ───────────────────────────────

#[tokio::test]
async fn le_meme_arc_d_un_scelleur_non_cru_est_refuse() {
    let scelle = sceller(&champs("marque.com"), CONSTATE);
    for crus in [&[][..], &["autre.example.org"][..], &["example.org"][..]] {
        let issue = jouer(&message(&scelle, CORPS), crus).await;
        assert_eq!(issue.reponse, REFUS, "{crus:?}");
        assert!(
            issue.trace.contains("arc=pass (i=1 d=liste.example.org)"),
            "{}",
            issue.trace
        );
        assert!(
            issue.trace.contains("dmarc=fail header.from=marque.com"),
            "{}",
            issue.trace
        );
        let arc = issue.constat().arc.as_ref().expect("ARC consigné");
        assert_eq!(arc.resultat, Resultat::Pass);
        assert!(!arc.rattrapage);
    }
}

// ── 4. UN ARC CASSÉ : REFUSÉ ────────────────────────────────────────────────

#[tokio::test]
async fn un_arc_casse_est_refuse_meme_d_un_scelleur_cru() {
    let scelle = sceller(&champs("marque.com"), CONSTATE);
    let issue = jouer(
        &message(&scelle, "Bonjour, autrement.\r\n"),
        &["liste.example.org"],
    )
    .await;
    assert_eq!(issue.reponse, REFUS);
    assert!(issue.trace.contains("arc=fail"), "{}", issue.trace);
    let arc = issue.constat().arc.as_ref().expect("ARC consigné");
    assert_eq!(arc.resultat, Resultat::Fail);
    assert_eq!(arc.raison, "body-hash");
    assert!(!arc.rattrapage);
}

// ── 5. UN SCELLEUR CRU QUI NE DIT PAS LE `From:` AUTHENTIFIÉ : REFUSÉ ───────

#[tokio::test]
async fn un_scelleur_cru_qui_n_atteste_rien_ne_fait_rien_rattraper() {
    for constate in [
        "spf=pass smtp.mailfrom=marque.com",
        "dkim=pass header.d=ailleurs.example; dmarc=fail header.from=marque.com",
    ] {
        let scelle = sceller(&champs("marque.com"), constate);
        let issue = jouer(&message(&scelle, CORPS), &["liste.example.org"]).await;
        assert_eq!(issue.reponse, REFUS, "{constate}");
        assert!(!issue.constat().arc.as_ref().expect("ARC").rattrapage);
    }
}

// ── 6. LES CLÉS EN PANNE ────────────────────────────────────────────────────

/// **UNE PANNE N'EST PAS UN VERDICT** : la chaîne d'un scelleur cru aurait
/// peut-être rattrapé, et l'on ajourne. Celle d'un inconnu n'aurait rien
/// changé : le refus tient.
#[tokio::test]
async fn une_panne_des_cles_ajourne_pour_un_scelleur_cru_seulement() {
    let scelle = sceller(&champs("marque.com"), CONSTATE);
    let texte = message(&scelle, CORPS);
    let resolveur = resolveur_par_nom(dns()).await;
    let muet = || dkim(nulle_part());

    let cru = transaction(
        dmarc(resolveur, &["liste.example.org"]),
        muet(),
        resolveur,
        &texte,
    )
    .await;
    assert_eq!(
        cru.reponse,
        "451 4.4.3 Temporary error while checking sender domain policy (DMARC), try again later\r\n"
    );
    assert!(!cru.temoin.remis);
    let constat = cru.constat();
    assert_eq!(constat.issue, IssueTransaction::RefuseeTemporaire);
    let arc = constat.arc.as_ref().expect("ARC consigné");
    assert_eq!(arc.resultat, Resultat::TempError);
    assert!(!arc.rattrapage);
    assert!(cru.trace.contains("arc=temperror"), "{}", cru.trace);

    // La signature DKIM de l'auteur est en panne elle aussi : c'est elle qui
    // ajourne dans ce cas — et c'est la règle de la 0.2.86. Sans signature,
    // seule la chaîne reste, et un inconnu n'ajourne rien.
    let sans_signature: Vec<(String, String)> = champs("marque.com")
        .into_iter()
        .filter(|(nom, _)| nom != "DKIM-Signature")
        .collect();
    let texte = message(&sceller(&sans_signature, CONSTATE), CORPS);
    let inconnu = transaction(dmarc(resolveur, &[]), muet(), resolveur, &texte).await;
    assert_eq!(inconnu.reponse, REFUS);
    let cru = transaction(
        dmarc(resolveur, &["liste.example.org"]),
        muet(),
        resolveur,
        &texte,
    )
    .await;
    assert!(cru.reponse.starts_with("451 4.4.3"), "{}", cru.reponse);
}

// ── 7. `p=quarantine` ───────────────────────────────────────────────────────

#[tokio::test]
async fn un_arc_cru_evite_aussi_la_quarantaine() {
    let constate = "dmarc=pass header.from=prudent.com";
    let nu = jouer(
        &message(&champs("prudent.com"), CORPS),
        &["liste.example.org"],
    )
    .await;
    assert!(nu.reponse.starts_with("250"), "{}", nu.reponse);
    assert!(nu.temoin.mis_de_cote, "sans ARC, mis de côté");

    let scelle = sceller(&champs("prudent.com"), constate);
    let issue = jouer(&message(&scelle, CORPS), &["liste.example.org"]).await;
    assert!(issue.reponse.starts_with("250"), "{}", issue.reponse);
    assert!(
        !issue.temoin.mis_de_cote,
        "rattrapé, donc remis en boîte de réception"
    );
    let constat = issue.constat();
    assert!(constat.arc.as_ref().expect("ARC").rattrapage);
    assert!(!constat.dmarc.as_ref().expect("DMARC").ecartee);
}

// ── 8. LE RAPPORT AGRÉGÉ DIT LE RATTRAPAGE (Q-7) ────────────────────────────

/// Joue le message scellé sous `p=reject` avec un `rua=`, et rend la réponse
/// et le rapport agrégé déposé.
async fn jouer_et_rapporter(crus: &[&str], nom: &str) -> (String, String) {
    use std::io::Read as _;

    let table: Vec<(&'static str, &'static str)> = dns()
        .iter()
        .map(|&(cle, valeur)| match cle {
            "_dmarc.marque.com" => (cle, "v=DMARC1; p=reject; rua=mailto:dmarc@marque.com"),
            _ => (cle, valeur),
        })
        .collect();
    let resolveur = resolveur_par_nom(Box::leak(table.into_boxed_slice())).await;
    let dossier =
        std::env::temp_dir().join(std::format!("ams-arc-rapport-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dossier);
    let rapports = Arc::new(ReportSpool::new(
        String::from("mail.example.com"),
        String::from("dmarc@example.com"),
        dossier.clone(),
        Resolver::new(vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
    ));
    let scelle = sceller(&champs("marque.com"), CONSTATE);
    let issue = transaction_rapportee(
        dmarc(resolveur, crus),
        dkim(resolveur),
        resolveur,
        &message(&scelle, CORPS),
        Some(Arc::clone(&rapports)),
    )
    .await;
    assert_eq!(rapports.vider().await.reports, 1, "un rapport déposé");
    let mut xml = String::new();
    for entree in std::fs::read_dir(&dossier).expect("dossier lisible") {
        let chemin = entree.expect("entrée").path();
        if chemin.extension().is_some_and(|ext| ext == "gz") {
            let octets = std::fs::read(&chemin).expect("rapport lisible");
            flate2::read::GzDecoder::new(&octets[..])
                .read_to_string(&mut xml)
                .expect("du gzip");
        }
    }
    let _ = std::fs::remove_dir_all(&dossier);
    assert!(
        !xml.is_empty(),
        "un rapport compressé dans {}",
        dossier.display()
    );
    (issue.reponse, xml)
}

/// **RATTRAPÉ PAR UN SCELLEUR CRU** : le rapport dit `none` — c'est ce qui a
/// été fait —, les deux verdicts tels qu'ils ont été mesurés, et le motif
/// `trusted_forwarder` avec l'intermédiaire.
#[tokio::test]
async fn le_rapport_dit_trusted_forwarder_quand_arc_a_rattrape() {
    let (reponse, xml) = jouer_et_rapporter(&["liste.example.org"], "cru").await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(
        xml.contains(
            "<disposition>none</disposition>\n        <dkim>fail</dkim>\n        <spf>fail</spf>\n        <reason>\n          <type>trusted_forwarder</type>\n          <comment>arc=pass d=liste.example.org</comment>\n        </reason>\n      </policy_evaluated>"
        ),
        "{xml}"
    );
}

/// **LISTE VIDE, RIEN NE CHANGE** : la même chaîne, valide, n'est crue de
/// personne — refus, `reject` au rapport, et aucun motif.
#[tokio::test]
async fn sans_scelleur_cru_le_rapport_ne_porte_aucun_motif() {
    let (reponse, xml) = jouer_et_rapporter(&[], "vide").await;
    assert_eq!(reponse, REFUS);
    assert!(xml.contains("<disposition>reject</disposition>"), "{xml}");
    assert!(!xml.contains("<reason>"), "{xml}");
    assert!(!xml.contains("trusted_forwarder"), "{xml}");
}
