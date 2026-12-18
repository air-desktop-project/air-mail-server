// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Un `From:` ambigu est jugé sur ce qu'il laisse lire, et jamais plus
//! clémentement que la 0.2.77** (revue de sécurité du 2026-12-17 — 0.2.78).
//!
//! # Les défauts
//!
//! - **M1** : sur `From: <victime@banque.test>pirate@attaquant.test>`, la 0.2.77
//!   jugeait `attaquant.test` pendant que l'`ENVELOPE` et le JSON montraient
//!   `victime@banque.test`.
//! - **B1** : la première correction tenait toute forme ambiguë pour
//!   inutilisable, donc la remettait sans politique. Des `From:` que la 0.2.77
//!   jugeait sur `banque.test` — et refusait sous `p=reject` — passaient.
//! - **M-b** : des formes que `author_domain` refuse s'affichent pourtant comme
//!   `victime@banque.test`.
//!
//! # Ce qui est vérifié ici
//!
//! 1. **Différentiel** : pour chaque forme de la revue, le verdict d'aujourd'hui
//!    est au moins aussi sévère que celui de la 0.2.77. La table de la 0.2.77 et
//!    de la première 0.2.78 (`799ad9c5`) est écrite en dur, d'après la sonde de
//!    la revue (`author_domain` de chaque version).
//! 2. Le domaine jugé est un domaine que le JSON et l'`ENVELOPE` affichent.
//! 3. Seul un `From:` où AUCUN domaine ne se lit est inutilisable, remis et
//!    marqué `dmarc=permerror`.
//!
//! Le résolveur est un faux serveur DNS sur la boucle locale : aucun réseau.

mod commun;

use ams_guard::Thresholds;
use ams_loop_tokio::{
    Authenticated, DOMAINES_JUGES_MAX, Delivery, DeliveryFailure, DmarcChecker, DmarcResult,
    DmarcVerdict, Resolver, Service, SharedGuard, Timeouts, domaines_affiches, serve_connection,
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
const SUFFIXES: &[u8] = b"test\ncom\nnet\nfr\n";

/// Les politiques : la banque et `y.test` refusent, l'attaquant publie de quoi
/// « passer », `d.test` observe.
const POLITIQUES: &[(&str, &str)] = &[
    ("_dmarc.banque.test", "v=DMARC1; p=reject"),
    ("_dmarc.y.test", "v=DMARC1; p=reject"),
    ("_dmarc.attaquant.test", "v=DMARC1; p=none"),
    ("_dmarc.d.test", "v=DMARC1; p=none"),
    ("_dmarc.yahoo.fr", "v=DMARC1; p=reject"),
];

fn checker(resolveur: SocketAddr) -> DmarcChecker {
    DmarcChecker::new(
        Resolver::new(std::vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(SUFFIXES.to_vec()),
        true,
    )
}

/// Un vérificateur en OBSERVATION : il juge, il n'oppose rien.
fn observateur(resolveur: SocketAddr) -> DmarcChecker {
    DmarcChecker::new(
        Resolver::new(std::vec![resolveur], Duration::from_secs(2)).expect("résolveur"),
        Arc::new(SUFFIXES.to_vec()),
        false,
    )
}

/// SPF et DKIM alignés sur le domaine de l'ATTAQUANT : c'est ce qu'il contrôle.
fn aligne_sur_l_attaquant() -> Authenticated {
    Authenticated {
        spf: Some("attaquant.test".into()),
        dkim: std::vec!["attaquant.test".into()],
    }
}

/// La sévérité d'un résultat : la même échelle que le vérificateur.
fn severite(resultat: &DmarcResult) -> u8 {
    match (resultat.verdict, resultat.designated, resultat.policy) {
        (_, true, ams_dmarc::Policy::Reject) => 6,
        (_, true, _) => 5,
        (DmarcVerdict::Fail, false, _) => 4,
        (DmarcVerdict::TempError, _, _) => 3,
        (DmarcVerdict::NoPolicy | DmarcVerdict::Unusable, _, _) => 2,
        (DmarcVerdict::Pass, _, _) => 1,
    }
}

/// Ce qu'une version jugeait d'un `From:`, d'après la sonde.
#[derive(Clone, Copy)]
enum Juge {
    /// `author_domain` rendait ce domaine, et DMARC le jugeait.
    Sur(&'static str),
    /// `author_domain` rendait un nom qu'aucun DNS ne connaît (guillemets,
    /// point-virgule) : aucune politique trouvée, `none`.
    NomInconnu(&'static str),
    /// `author_domain` refusait : inutilisable, remis sans politique.
    Inutilisable,
}

impl Juge {
    fn dire(self) -> std::string::String {
        match self {
            Self::Sur(domaine) => std::format!("jugé sur {domaine}"),
            Self::NomInconnu(nom) => std::format!("jugé sur « {nom} » (none)"),
            Self::Inutilisable => "inutilisable".into(),
        }
    }
}

/// Les formes de la revue : la valeur du `From:`, ce que la 0.2.77 en jugeait,
/// ce que `799ad9c5` en jugeait.
const FORMES: &[(&str, Juge, Juge)] = &[
    (
        "<victime@banque.test>pirate@attaquant.test>",
        Juge::Sur("attaquant.test"),
        Juge::Inutilisable,
    ),
    (
        "Banque: victime@banque.test",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        "Banque: victime@banque.test;",
        Juge::NomInconnu("banque.test;"),
        Juge::Inutilisable,
    ),
    (
        "victime@banque.test;",
        Juge::NomInconnu("banque.test;"),
        Juge::Inutilisable,
    ),
    (
        "victime@banque.test, x@y.test",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "Banque <victime@banque.test> x",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        "<victime@banque.test> pirate@attaquant.test",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        "victime@banque.test )",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        "a@b victime@banque.test",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        "victime@banque.test (",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "Banque <victime@banque.test> (",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "victime@\"banque.test\"",
        Juge::NomInconnu("\"banque.test\""),
        Juge::NomInconnu("\"banque.test\""),
    ),
    (
        "Banque <victime@\"banque.test\">",
        Juge::NomInconnu("\"banque.test\""),
        Juge::NomInconnu("\"banque.test\""),
    ),
    (
        "Banque <victime@ban\"q\"ue.test>",
        Juge::NomInconnu("ban\"q\"ue.test"),
        Juge::NomInconnu("ban\"q\"ue.test"),
    ),
    (
        "Banque <victime@banque.test\"\">",
        Juge::NomInconnu("banque.test\"\""),
        Juge::NomInconnu("banque.test\"\""),
    ),
    (
        "Banque <victime@banque(x).test>",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "Banque <victime@banque.\r\n test>",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "Banque <victime@banque.test\u{a0}>",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "victime@banque.test\u{a0}",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "\"a@b\" <c@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "Jean@Maison <jean@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "jean@d.test (Jean@Maison)",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "Jean (a@b) <jean@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "<jean@d.test> \"Jean\"",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "jean@xn--bcher-kva.test",
        Juge::Sur("xn--bcher-kva.test"),
        Juge::Sur("xn--bcher-kva.test"),
    ),
    ("jean@bücher.test", Juge::Inutilisable, Juge::Inutilisable),
    (
        "Jean <jean@d.test>,",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        "=?utf-8?Q?a=40b?= <jean@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "list via Liste <liste@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "\"Dupont, Jean\" <jean@d.test>",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "Jean Dupont <jean@d.test> (via liste)",
        Juge::Sur("d.test"),
        Juge::Sur("d.test"),
    ),
    (
        "<@relay.test:jean@d.test>",
        Juge::Sur("d.test"),
        Juge::Inutilisable,
    ),
    (
        "Banque <victime@banque.test>\t",
        Juge::Sur("banque.test"),
        Juge::Sur("banque.test"),
    ),
    (
        "\"Banque\\\" <x@y>\" <victime@banque.test>",
        Juge::Sur("banque.test"),
        Juge::Sur("banque.test"),
    ),
];

/// Les formes de la SECONDE revue (`751381d9`) : l'en-tête ENTIER, ce que la
/// 0.2.77 en jugeait, ce que `751381d9` en jugeait (sonde de la revue).
const FORMES_SECONDE_REVUE: &[(&[u8], Juge, Juge)] = &[
    // B1-bis : une adresse dans le nom d'un groupe.
    (
        b"From: Banque <victime@banque.test>:x@attaquant.test;\r\n\r\n",
        Juge::Sur("banque.test"),
        Juge::Sur("attaquant.test"),
    ),
    (
        b"From: Banque <victime@banque.test>:;\r\n\r\n",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        b"From: <victime@banque.test>:\r\n\r\n",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        b"From: \"Banque\" <victime@banque.test> :;\r\n\r\n",
        Juge::Sur("banque.test"),
        Juge::Inutilisable,
    ),
    (
        b"From: Banque <victime@banque.test> x:y@attaquant.test;\r\n\r\n",
        Juge::Sur("banque.test"),
        Juge::Sur("attaquant.test"),
    ),
    // Les formes « groupe » voisines.
    (
        b"From: victime@banque.test:;\r\n\r\n",
        Juge::NomInconnu("banque.test:;"),
        Juge::Inutilisable,
    ),
    (
        b"From: victime@banque.test:pirate@attaquant.test;\r\n\r\n",
        Juge::NomInconnu("attaquant.test;"),
        Juge::Sur("attaquant.test"),
    ),
    // Commentaires.
    (
        b"From: (\"(\") <victime@banque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"From: (<victime@banque.test>) pirate@attaquant.test\r\n\r\n",
        Juge::Sur("attaquant.test"),
        Juge::Sur("attaquant.test"),
    ),
    (
        b"From: ( <victime@banque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    // Mots encodés.
    (
        b"From: =?utf-8?q?victime=40banque.test?=\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"From: <victime@=?utf-8?q?banque.test?=>\r\n\r\n",
        Juge::NomInconnu("=?utf-8?q?banque.test?="),
        Juge::NomInconnu("=?utf-8?q?banque.test?="),
    ),
    // P1 : invisibles et non-ASCII devant le domaine, pli dans le domaine.
    (
        b"From: Banque <victime@\xc2\xa0banque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"From: Banque <victime@\xe2\x80\x8bbanque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"From: Banque <victime@banque\r\n\t.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Sur("banque.test"),
    ),
    // P1 : ce que le lecteur strict refuse.
    (
        b"From : Banque <victime@banque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"X: a\nb\r\nFrom: Banque <victime@banque.test>\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"Sender: victime@banque.test\r\nFrom: Banque\r\n\r\n",
        Juge::Inutilisable,
        Juge::Inutilisable,
    ),
    (
        b"From: pirate@attaquant.test\r\nFrom: victime@banque.test\r\n\r\n",
        Juge::Inutilisable,
        Juge::Sur("banque.test"),
    ),
];

/// Le verdict d'une version, rejoué sous les mêmes politiques.
async fn rejouer(verificateur: &DmarcChecker, juge: Juge) -> u8 {
    match juge {
        Juge::Sur(domaine) => {
            let entetes = std::format!("From: x@{domaine}\r\n\r\n");
            let resultat = verificateur
                .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
                .await;
            assert_eq!(resultat.domain, domaine, "rejeu de {domaine}");
            severite(&resultat)
        }
        // Aucune politique n'est publiée sous ces noms : `none`, ou inutilisable
        // — la même sévérité.
        Juge::NomInconnu(_) | Juge::Inutilisable => 2,
    }
}

/// **DIFFÉRENTIEL** : aucune forme de la revue n'est jugée plus clémentement
/// qu'en 0.2.77 — et le cas reproduit est jugé sur la banque.
///
/// La table imprimée (`--nocapture`) est celle du rapport de correction.
#[tokio::test]
async fn aucune_forme_n_est_jugee_plus_clementement_qu_en_0_2_77() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    for (from, avant, premiere) in FORMES {
        let entetes = std::format!("From: {from}\r\nSubject: virement\r\n\r\n");
        let maintenant = verificateur
            .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
            .await;
        let severite_avant = rejouer(&verificateur, *avant).await;
        let severite_premiere = rejouer(&verificateur, *premiere).await;
        std::println!(
            "{from:?} | 0.2.77 : {} ({severite_avant}) | 799ad9c5 : {} ({severite_premiere}) | maintenant : {:?} sur {:?}, policy {:?}, applies {} ({})",
            avant.dire(),
            premiere.dire(),
            maintenant.verdict,
            maintenant.domain,
            maintenant.policy,
            maintenant.applies,
            severite(&maintenant),
        );
        assert!(
            severite(&maintenant) >= severite_avant,
            "« {from} » : {:?} est plus clément que la 0.2.77",
            maintenant.verdict
        );
        assert_ne!(maintenant.verdict, DmarcVerdict::Pass, "« {from} »");
    }
    let mut longue = b"X-Pad: ".to_vec();
    longue.extend(core::iter::repeat_n(b'a', 995));
    longue.extend_from_slice(b"\r\nFrom: Banque <victime@banque.test>\r\n\r\n");
    let longue: &[u8] = &longue;
    let ligne_longue = [(longue, Juge::Inutilisable, Juge::Inutilisable)];
    for (entetes, avant, seconde) in FORMES_SECONDE_REVUE.iter().chain(&ligne_longue) {
        let lisible = std::string::String::from_utf8_lossy(entetes);
        let maintenant = verificateur
            .verdict(entetes, &aligne_sur_l_attaquant())
            .await;
        let severite_avant = rejouer(&verificateur, *avant).await;
        let severite_seconde = rejouer(&verificateur, *seconde).await;
        std::println!(
            "{lisible:?} | 0.2.77 : {} ({severite_avant}) | 751381d9 : {} ({severite_seconde}) | maintenant : {:?} sur {:?}, policy {:?}, applies {} ({})",
            avant.dire(),
            seconde.dire(),
            maintenant.verdict,
            maintenant.domain,
            maintenant.policy,
            maintenant.applies,
            severite(&maintenant),
        );
        assert!(
            severite(&maintenant) >= severite_avant,
            "{lisible:?} : {:?} est plus clément que la 0.2.77",
            maintenant.verdict
        );
        // Chacune de ces formes montre la banque : refusée, ou mise de côté.
        assert!(severite(&maintenant) >= 5, "{lisible:?} : {maintenant:?}");
    }
}

/// **LE CAS REPRODUIT EST JUGÉ SUR LA BANQUE**, et refusé — même aligné sur
/// l'attaquant.
#[tokio::test]
async fn le_cas_reproduit_est_juge_sur_la_banque() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let resultat = checker(resolveur)
        .verdict(
            b"From: <victime@banque.test>pirate@attaquant.test>\r\n\r\n",
            &aligne_sur_l_attaquant(),
        )
        .await;
    assert_eq!(resultat.verdict, DmarcVerdict::Fail);
    assert_eq!(resultat.domain, "banque.test");
    assert!(resultat.applies, "`p=reject` s'applique");
}

/// Ce que le JSON des clients montre comme adresses, octets non ASCII ôtés.
fn courriels_affiches(valeur: &[u8]) -> std::vec::Vec<std::string::String> {
    ams_mime::named_addresses(valeur)
        .map(|une| {
            let mut sortie = std::vec![0_u8; une.address.len()];
            let ecrits = ams_mime::write_addr_spec(une.address, &mut sortie).expect("tient");
            sortie[..ecrits]
                .iter()
                .filter(|octet| octet.is_ascii())
                .map(|octet| char::from(*octet))
                .collect()
        })
        .collect()
}

/// Ce que l'`ENVELOPE` montre, sans blancs, guillemets, contre-obliques ni
/// octets non ASCII — ce qu'un client en lit.
fn enveloppe_lue(entetes: &[u8]) -> std::string::String {
    let mut sortie = [0_u8; 4096];
    let ecrits = ams_mime::write_envelope(entetes, &mut sortie, &ams_mime::Limits::DEFAULT)
        .expect("composable");
    sortie[..ecrits]
        .iter()
        .filter(|octet| octet.is_ascii() && !matches!(**octet, b' ' | b'"' | b'\\'))
        .map(|octet| char::from(*octet))
        .collect()
}

/// **M-b : CE QUI S'AFFICHE EST CE QUI EST JUGÉ.** Pour chaque forme que
/// `author_domain` refuse et qu'un client montre pourtant comme
/// `victime@banque.test`, le domaine jugé est `banque.test`, que le JSON et
/// l'`ENVELOPE` affichent — et la politique de la banque s'applique.
#[tokio::test]
async fn le_domaine_juge_est_celui_que_l_affichage_montre() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    for entetes in [
        &b"From: amis: victime@banque.test;\r\n\r\n"[..],
        b"From: victime@banque.test, x@y.test\r\n\r\n",
        b"From: victime@banque.test (\r\n\r\n",
        b"From: Banque <victime@banque(x).test>\r\n\r\n",
        b"From: Banque <victime@banque.\r\n test>\r\n\r\n",
        b"From: Banque <victime@banque.test\xc2\xa0>\r\n\r\n",
        b"From: victime@banque.test\xc2\xa0\r\n\r\n",
        b"From: Banque <victime@ban\"q\"ue.test>\r\n\r\n",
        b"From: Banque <victime@banque.test>\r\nFrom: x@y.test\r\n\r\n",
        b"From: x@attaquant.test\r\nFrom: Banque <victime@banque.test>\r\n\r\n",
    ] {
        let lisible = std::string::String::from_utf8_lossy(entetes);
        let resultat = verificateur
            .verdict(entetes, &aligne_sur_l_attaquant())
            .await;
        assert_eq!(resultat.domain, "banque.test", "{lisible:?}");
        assert!(resultat.applies, "{lisible:?} : `p=reject` s'applique");

        // Le JSON : le premier `From:` est celui que le client montre.
        let valeur = ams_mime::Message::parse(entetes, &ams_mime::Limits::DEFAULT)
            .expect("lisible")
            .fields()
            .filter(|champ| champ.name_is(b"From"))
            .map(|champ| champ.raw_value().to_vec())
            .collect::<std::vec::Vec<_>>();
        assert!(
            valeur.iter().any(|champ| {
                courriels_affiches(champ)
                    .iter()
                    .any(|courriel| courriel.replace('"', "").ends_with("@banque.test"))
            }),
            "{lisible:?} : le JSON ne montre pas la banque"
        );
        assert!(
            valeur
                .iter()
                .any(|champ| domaines_affiches(champ).contains(&b"banque.test".to_vec())),
            "{lisible:?}"
        );
        // L'`ENVELOPE` : elle ne montre que le premier `From:`.
        let premier_banque = valeur.first().is_some_and(|champ| {
            courriels_affiches(champ)
                .iter()
                .any(|c| c.contains("banque"))
        });
        if premier_banque {
            assert!(
                enveloppe_lue(entetes).contains("banque.test"),
                "{lisible:?} : {}",
                enveloppe_lue(entetes)
            );
        }
    }
}

/// **LE TÉMOIN** : un `From:` honnête de l'attaquant passe ; ce qui montre la
/// banque — adresse ou nom d'affichage — est jugé sur la banque.
#[tokio::test]
async fn sans_piege_le_domaine_affiche_est_celui_qu_on_juge() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    for from in [
        "Pirate <pirate@attaquant.test>",
        "amis: pirate@attaquant.test;",
    ] {
        let entetes = std::format!("From: {from}\r\n\r\n");
        let resultat = verificateur
            .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
            .await;
        assert_eq!(resultat.verdict, DmarcVerdict::Pass, "« {from} »");
        assert_eq!(resultat.domain, "attaquant.test", "« {from} »");
    }
    // Un `>` dans un commentaire ou une chaîne citée ne trompe personne.
    for from in [
        "<victime@banque.test(>)>",
        "<victime@banque.test> (pirate@attaquant.test>)",
        "\"pirate>\" <victime@banque.test>",
        // Un nom d'affichage qui porte une adresse fait juger son domaine
        // aussi (revue de `751381d9`) : il ne prouve rien, mais il se lit.
        "\"<victime@banque.test>\" <pirate@attaquant.test>",
    ] {
        let entetes = std::format!("From: {from}\r\n\r\n");
        let resultat = verificateur
            .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
            .await;
        assert_eq!(resultat.verdict, DmarcVerdict::Fail, "« {from} »");
        assert_eq!(resultat.domain, "banque.test", "« {from} »");
        assert!(resultat.applies, "« {from} »");
    }
}

/// **P1 : UN `From:` D'OÙ AUCUN DOMAINE NE SE LIT EST MIS DE CÔTÉ**, et non
/// remis : quarantaine désignée, `permerror`. Un message sans `From:` n'a pas
/// d'auteur à juger, et reste remis.
#[tokio::test]
async fn sans_domaine_lisible_le_from_est_mis_de_cote() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    for entetes in [
        &b"From: undisclosed-recipients:;\r\n\r\n"[..],
        b"From: Banque\r\n\r\n",
        b"From: Banque <>\r\n\r\n",
        b"From: \r\n\r\n",
    ] {
        let resultat = verificateur
            .verdict(entetes, &aligne_sur_l_attaquant())
            .await;
        let lisible = std::string::String::from_utf8_lossy(entetes);
        assert_eq!(resultat.verdict, DmarcVerdict::Unusable, "{lisible:?}");
        assert!(resultat.domain.is_empty(), "{lisible:?}");
        assert_eq!(
            resultat.policy,
            ams_dmarc::Policy::Quarantine,
            "{lisible:?}"
        );
        assert!(resultat.designated, "{lisible:?}");
    }
    let sans_auteur = verificateur
        .verdict(b"Subject: sans auteur\r\n\r\n", &aligne_sur_l_attaquant())
        .await;
    assert_eq!(sans_auteur.verdict, DmarcVerdict::Unusable);
    assert!(!sans_auteur.designated);
    assert!(!sans_auteur.applies);
    // Deux formes « groupe » voisines, qui montrent la banque : jugées sur elle.
    for entetes in [
        &b"From: Banque: <victime@banque.test>;\r\n\r\n"[..],
        b"From: <victime@banque.test>, amis:;\r\n\r\n",
    ] {
        let resultat = verificateur
            .verdict(entetes, &aligne_sur_l_attaquant())
            .await;
        assert_eq!(resultat.domain, "banque.test");
        assert!(resultat.applies);
    }
}

/// **TROP DE DOMAINES POUR LES JUGER TOUS** : la disposition la plus sévère, et
/// non un jugement partiel derrière lequel cacher la banque.
#[tokio::test]
async fn trop_de_domaines_recoit_la_disposition_la_plus_severe() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let verificateur = checker(resolveur);
    let leurres: std::vec::Vec<std::string::String> = (0..DOMAINES_JUGES_MAX)
        .map(|rang| std::format!("x@leurre{rang}.test"))
        .collect();
    let entetes = std::format!("From: {}, victime@banque.test\r\n\r\n", leurres.join(", "));
    let resultat = verificateur
        .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
        .await;
    assert_eq!(resultat.verdict, DmarcVerdict::Unusable);
    assert_eq!(resultat.policy, ams_dmarc::Policy::Reject);
    assert!(resultat.designated);
    assert!(resultat.applies);
}

// ── DANS LA BOUCLE : L'EN-TÊTE LE DIT ───────────────────────────────────────

/// Une remise qui garde l'en-tête de trace, et qui a — ou non — un dossier de
/// quarantaine.
#[derive(Default)]
struct Temoin {
    trace: Vec<u8>,
    dossier: bool,
    mis_de_cote: bool,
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
        Ok(())
    }
    fn abort(&mut self) {}
}

/// Joue une transaction dont le message porte `from`, et rend la trace et la
/// réponse au point final.
async fn transaction(
    dmarc: DmarcChecker,
    from: &str,
    dossier: bool,
) -> (std::string::String, std::string::String, bool) {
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
        temoin.mis_de_cote,
    )
}

/// **LE CAS REPRODUIT EST REFUSÉ DANS LA BOUCLE** : `550` sous le `p=reject` de
/// la banque — comme la 0.2.77 refusait les formes qu'elle jugeait sur elle.
#[tokio::test]
async fn le_cas_reproduit_est_refuse_dans_la_boucle() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let (_, reponse, _) = transaction(
        checker(resolveur),
        "<victime@banque.test>pirate@attaquant.test>",
        false,
    )
    .await;
    assert!(reponse.starts_with("550"), "{reponse}");
}

/// **P1 : UN `From:` SANS DOMAINE LISIBLE N'ENTRE PAS DANS LA BOÎTE DE
/// RÉCEPTION.** Avec un dossier de quarantaine, il y va, marqué
/// `dmarc=permerror` ; sans dossier, il est refusé ; en observation, il est
/// remis, marqué.
#[tokio::test]
async fn un_from_sans_domaine_est_mis_de_cote_ou_refuse() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let (trace, reponse, mis_de_cote) =
        transaction(checker(resolveur), "undisclosed-recipients:;", true).await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(mis_de_cote);
    assert!(
        trace.starts_with("Authentication-Results: mail.example.com;\r\n\tdmarc=permerror\r\n"),
        "{trace:?}"
    );
    assert!(!trace.contains("header.from"), "{trace:?}");

    let (_, reponse, mis_de_cote) =
        transaction(checker(resolveur), "undisclosed-recipients:;", false).await;
    assert!(reponse.starts_with("550"), "{reponse}");
    assert!(!mis_de_cote);

    let (trace, reponse, mis_de_cote) =
        transaction(observateur(resolveur), "undisclosed-recipients:;", false).await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(!mis_de_cote);
    assert!(trace.contains("dmarc=permerror"), "{trace:?}");
}

/// **`Trop` EN OBSERVATION** : `reject` désigné, mais rien n'est opposé — le
/// message est remis, marqué `permerror`, sans rapport.
#[tokio::test]
async fn trop_de_domaines_en_observation_est_remis_et_marque() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let leurres: std::vec::Vec<std::string::String> = (0..=DOMAINES_JUGES_MAX)
        .map(|rang| std::format!("x@leurre{rang}.test"))
        .collect();
    let from = leurres.join(", ");
    let entetes = std::format!("From: {from}\r\n\r\n");
    let resultat = observateur(resolveur)
        .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
        .await;
    assert_eq!(resultat.verdict, DmarcVerdict::Unusable);
    assert_eq!(resultat.policy, ams_dmarc::Policy::Reject);
    assert!(resultat.designated);
    assert!(!resultat.applies);
    assert!(resultat.report.is_none());
    let (trace, reponse, _) = transaction(observateur(resolveur), &from, false).await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(trace.contains("dmarc=permerror"), "{trace:?}");
}

/// **LE TÉMOIN** : un `From:` lisible garde son `header.from`.
#[tokio::test]
async fn un_from_lisible_garde_son_domaine() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let (trace, _, _) =
        transaction(checker(resolveur), "Pirate <pirate@attaquant.test>", false).await;
    assert!(
        trace.contains("dmarc=fail header.from=attaquant.test"),
        "{trace:?}"
    );
}

/// **UN DOMAINE LU HORS DE L'ADRESSE EST PLAFONNÉ À `quarantine`** (troisième
/// revue) : une liste qui écrit `"'jean@yahoo.fr' via Liste" <liste@…>` est
/// mise de côté, pas refusée — `yahoo.fr` publie `p=reject`, mais il n'est que
/// dans le nom.
#[tokio::test]
async fn un_domaine_du_nom_est_plafonne_a_quarantine() {
    let resolveur = resolveur_par_nom(POLITIQUES).await;
    let from = "\"'jean@yahoo.fr' via Liste\" <liste@d.test>";
    let entetes = std::format!("From: {from}\r\n\r\n");
    let resultat = checker(resolveur)
        .verdict(entetes.as_bytes(), &aligne_sur_l_attaquant())
        .await;
    assert_eq!(resultat.domain, "yahoo.fr");
    assert_eq!(resultat.verdict, DmarcVerdict::Fail);
    assert_eq!(resultat.policy, ams_dmarc::Policy::Quarantine);
    assert!(resultat.designated);
    let (_, reponse, mis_de_cote) = transaction(checker(resolveur), from, true).await;
    assert!(reponse.starts_with("250"), "{reponse}");
    assert!(mis_de_cote);
    // Le même domaine DANS l'adresse garde sa politique entière.
    let (_, reponse, _) = transaction(checker(resolveur), "Jean <jean@yahoo.fr>", true).await;
    assert!(reponse.starts_with("550"), "{reponse}");
}
