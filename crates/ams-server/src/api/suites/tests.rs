// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les essais des routes des suites.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ams_api::Resource;
use ams_loop_tokio::http::{Api as _, Served};
use ams_proto_http::{Method, StatusCode};

use crate::api::ApiMaildir;

/// Un répertoire qui s'efface quand l'essai finit.
struct Ephemere(PathBuf);

impl Ephemere {
    fn neuf() -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| depuis.as_nanos());
        let chemin = std::env::temp_dir().join(format!(
            "ams-api-suites-{unique}-{:?}",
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

/// Une API sur `marie` et `jean`, avec ses suites et son journal d'audit.
fn api(racine: &Path, avec_suites: bool) -> (ApiMaildir, Arc<crate::audit::Audit>) {
    let comptes = Arc::new(crate::comptes::Comptes::new(
        racine.join("comptes.bin"),
        ["marie", "jean"]
            .iter()
            .map(|login| ams_auth::Account {
                login: (*login).to_string(),
                hash: String::new(),
                addresses: vec![format!("{login}@example.com")],
            })
            .collect(),
    ));
    let remise = Arc::new(crate::delivery::Boites::new(
        std::collections::BTreeMap::new(),
        racine.to_path_buf(),
        b"mail.example.com".to_vec(),
        Arc::clone(&comptes),
    ));
    let boites = Arc::new(crate::imap::BoitesImap::new(
        Arc::clone(&remise),
        b"mail.example.com",
        None,
    ));
    let audit = crate::audit::Audit::ouvrir(racine.join("audit")).expect("ouvrable");
    let api = ApiMaildir::new(
        boites,
        comptes,
        remise,
        Arc::new(vec![String::from("example.com")]),
        Arc::new(ams_loop_tokio::SharedGuard::new(
            4,
            ams_guard::Thresholds::DEFAULT,
        )),
        Arc::new(crate::incidents::Incidents::new()),
    )
    .avec_audit(Arc::clone(&audit))
    .avec_domaine(b"mail.example.com");
    let api = if avec_suites {
        let journal =
            crate::audit::Audit::ouvrir(racine.join("audit").join(".suites")).expect("ouvrable");
        api.avec_suites(Arc::new(
            crate::suites::Suites::ouvrir(racine.join("regles"), racine.join("memoire"))
                .expect("vides")
                .avec_journal(journal),
        ))
    } else {
        api
    };
    (api, audit)
}

/// Sert une requête de `marie`, et rend (statut, corps).
fn servir(
    api: &ApiMaildir,
    resource: Resource<'_>,
    method: Method,
    corps: &[u8],
) -> (StatusCode, String) {
    let mut place = vec![0_u8; 64 * 1024];
    let Served { status, body, .. } = api.serve(
        resource,
        method,
        "marie",
        ams_loop_tokio::http::Appel {
            body: corps,
            query: ams_api::Query::default(),
            range: None,
            content_range: None,
            idempotency_key: None,
            owner: None,
            nonce: 0,
            source: ams_guard::Source::V4([192, 0, 2, 1]),
        },
        &mut place,
    );
    (status, String::from_utf8_lossy(body).into_owned())
}

/// Les lignes du journal d'audit de ce compte, attendues jusqu'à `combien`.
fn audit_de(audit: &crate::audit::Audit, login: &str, combien: usize) -> Vec<String> {
    for _ in 0..200 {
        let lignes = audit.lire(login, 100);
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

/// Les messages de la boîte de réception de ce compte, lus sur le disque.
fn boite(racine: &Path, login: &str) -> Vec<String> {
    let mut chemins = Vec::new();
    for sous in ["new", "cur"] {
        if let Ok(entrees) = std::fs::read_dir(racine.join(login).join(sous)) {
            chemins.extend(entrees.filter_map(Result::ok).map(|entree| entree.path()));
        }
    }
    chemins
        .iter()
        .map(|chemin| std::fs::read_to_string(chemin).expect("lisible"))
        .collect()
}

const REPONDEUR: &[u8] = br#"{"enabled":true,"language":"fr","subject":"Absente","text":"Je reviens lundi.","intervalDays":3}"#;

/// **UN RÉPONDEUR SE POSE, SE RELIT ET SE RETIRE**, et chaque écriture se
/// consigne au journal d'audit.
#[tokio::test(flavor = "multi_thread")]
async fn un_repondeur_se_pose_se_relit_et_se_retire() {
    let temporaire = Ephemere::neuf();
    let (api, audit) = api(&temporaire.0, true);

    let (status, corps) = servir(&api, Resource::OwnVacation, Method::Get, b"");
    assert_eq!(status, StatusCode::OK, "{corps}");
    assert!(corps.contains("\"enabled\":false"), "{corps}");
    assert!(corps.contains("\"updatedAt\":null"), "{corps}");

    let (status, corps) = servir(&api, Resource::OwnVacation, Method::Put, REPONDEUR);
    assert_eq!(status, StatusCode::OK, "{corps}");
    assert!(corps.contains("\"active\":true"), "{corps}");
    assert!(corps.contains("\"intervalDays\":3"), "{corps}");

    let (status, corps) = servir(&api, Resource::OwnVacation, Method::Head, b"");
    assert_eq!(status, StatusCode::OK);
    assert!(corps.contains("\"subject\":\"Absente\""), "{corps}");

    let (status, _) = servir(&api, Resource::OwnVacation, Method::Delete, b"");
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, corps) = servir(&api, Resource::OwnVacation, Method::Get, b"");
    assert!(corps.contains("\"enabled\":false"), "{corps}");

    let lignes = audit_de(&audit, "marie", 2);
    assert!(
        lignes.iter().any(|l| l.contains("\"vacation.set\"")),
        "{lignes:?}"
    );
    assert!(
        lignes.iter().any(|l| l.contains("\"vacation.removed\"")),
        "{lignes:?}"
    );
}

/// **CE QUI NE SE LIT PAS EST UN `400`, CE QUI N'EST PAS PERMIS UN `422`.**
#[tokio::test(flavor = "multi_thread")]
async fn les_refus_du_repondeur() {
    let temporaire = Ephemere::neuf();
    let (api, _) = api(&temporaire.0, true);
    let (status, _) = servir(&api, Resource::OwnVacation, Method::Put, b"{\"inconnu\":1}");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, corps) = servir(
        &api,
        Resource::OwnVacation,
        Method::Put,
        br#"{"enabled":true,"subject":"x","text":"y","intervalDays":0}"#,
    );
    assert_eq!(status, StatusCode::UNPROCESSABLE_CONTENT, "{corps}");
    assert!(corps.contains("rule-refused"), "{corps}");
    // Une méthode que la ressource ne sert pas.
    let (status, _) = servir(&api, Resource::OwnVacation, Method::Post, b"");
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
}

/// **UN COMPTE INCONNU EST UN `404`**, et sans magasin, tout est `501`.
#[tokio::test(flavor = "multi_thread")]
async fn sans_compte_ou_sans_suites() {
    let temporaire = Ephemere::neuf();
    let (avec, _) = api(&temporaire.0, true);
    for resource in [
        Resource::AccountVacation { compte: "personne" },
        Resource::AccountForwarding { compte: "personne" },
    ] {
        let (status, _) = servir(&avec, resource, Method::Get, b"");
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (sans, _) = api(&temporaire.0.join("sans"), false);
    for resource in [
        Resource::OwnVacation,
        Resource::OwnForwarding,
        Resource::OwnFollowups,
    ] {
        let (status, _) = servir(&sans, resource, Method::Get, b"");
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    }
}

/// **LE RENVOI VERS UN COLLÈGUE SE POSE, ET LE TITULAIRE EN EST AVISÉ** dans
/// sa boîte ; l'audit garde les destinations.
#[tokio::test(flavor = "multi_thread")]
async fn un_renvoi_se_pose_et_s_avise() {
    let temporaire = Ephemere::neuf();
    let (api, audit) = api(&temporaire.0, true);
    let (status, corps) = servir(
        &api,
        Resource::OwnForwarding,
        Method::Put,
        br#"{"enabled":true,"destinations":["Jean@Example.com"]}"#,
    );
    assert_eq!(status, StatusCode::OK, "{corps}");
    assert!(
        corps.contains("\"destinations\":[\"jean@example.com\"]"),
        "{corps}"
    );
    assert!(corps.contains("\"externalAllowed\":false"), "{corps}");

    let avis = boite(&temporaire.0, "marie");
    assert_eq!(avis.len(), 1, "un avis dans la boîte du titulaire");
    assert!(avis[0].contains("To: <marie@example.com>"), "{}", avis[0]);
    assert!(
        avis[0].contains("Auto-Submitted: auto-generated"),
        "{}",
        avis[0]
    );

    let (status, _) = servir(&api, Resource::OwnForwarding, Method::Delete, b"");
    assert_eq!(status, StatusCode::NO_CONTENT);
    let avis = boite(&temporaire.0, "marie");
    assert_eq!(avis.len(), 2, "le retrait s'avise aussi");
    let identifiant = |message: &str| {
        message
            .lines()
            .find(|ligne| ligne.starts_with("Message-ID:"))
            .map(String::from)
    };
    assert_ne!(
        identifiant(&avis[0]),
        identifiant(&avis[1]),
        "deux avis, deux identifiants"
    );

    let lignes = audit_de(&audit, "marie", 2);
    assert!(
        lignes
            .iter()
            .any(|l| l.contains("\"forwarding.set\"") && l.contains("jean@example.com")),
        "{lignes:?}"
    );
    assert!(
        lignes.iter().any(|l| l.contains("\"forwarding.removed\"")),
        "{lignes:?}"
    );
}

/// **LE TITULAIRE N'OUVRE PAS LE RENVOI EXTERNE ; L'ADMINISTRATION, SI.**
#[tokio::test(flavor = "multi_thread")]
async fn seule_l_administration_ouvre_le_dehors() {
    let temporaire = Ephemere::neuf();
    let (api, audit) = api(&temporaire.0, true);
    let dehors = br#"{"enabled":true,"destinations":["alice@example.net"],"externalAllowed":true}"#;
    let (status, corps) = servir(&api, Resource::OwnForwarding, Method::Put, dehors);
    assert_eq!(status, StatusCode::FORBIDDEN, "{corps}");
    assert!(corps.contains("external-forwarding-closed"), "{corps}");

    let (status, corps) = servir(
        &api,
        Resource::AccountForwarding { compte: "marie" },
        Method::Put,
        dehors,
    );
    assert_eq!(status, StatusCode::OK, "{corps}");
    assert!(corps.contains("\"externalAllowed\":true"), "{corps}");

    // Ouvert, le titulaire peut maintenant le réécrire lui-même.
    let (status, corps) = servir(&api, Resource::OwnForwarding, Method::Put, dehors);
    assert_eq!(status, StatusCode::OK, "{corps}");
    let (status, corps) = servir(
        &api,
        Resource::AccountForwarding { compte: "marie" },
        Method::Get,
        b"",
    );
    assert_eq!(status, StatusCode::OK);
    assert!(corps.contains("alice@example.net"), "{corps}");

    let lignes = audit_de(&audit, "marie", 3);
    assert!(
        lignes
            .iter()
            .any(|l| l.contains("\"forwarding.external-allowed\"")),
        "{lignes:?}"
    );
}

/// **UNE DESTINATION QUI EST LE COMPTE LUI-MÊME EST UN `422`**, comme une
/// copie qu'on voudrait ne pas garder.
#[tokio::test(flavor = "multi_thread")]
async fn les_refus_du_renvoi() {
    let temporaire = Ephemere::neuf();
    let (api, _) = api(&temporaire.0, true);
    for corps in [
        br#"{"enabled":true,"destinations":["marie@example.com"]}"#.as_slice(),
        br#"{"enabled":true,"destinations":["jean@example.com"],"keepCopy":false}"#,
    ] {
        let (status, rendu) = servir(&api, Resource::OwnForwarding, Method::Put, corps);
        assert_eq!(status, StatusCode::UNPROCESSABLE_CONTENT, "{rendu}");
    }
    let (status, _) = servir(&api, Resource::OwnForwarding, Method::Put, b"[]");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = servir(&api, Resource::OwnForwarding, Method::Post, b"");
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
}

/// **LE JOURNAL DES SUITES SE LIT**, vide d'abord.
#[tokio::test(flavor = "multi_thread")]
async fn le_journal_des_suites_se_lit() {
    let temporaire = Ephemere::neuf();
    let (api, _) = api(&temporaire.0, true);
    let (status, corps) = servir(&api, Resource::OwnFollowups, Method::Get, b"");
    assert_eq!(status, StatusCode::OK, "{corps}");
    assert_eq!(corps, "{\"entries\":[]}");
    let (status, _) = servir(
        &api,
        Resource::AccountFollowups { compte: "jean" },
        Method::Get,
        b"",
    );
    assert_eq!(status, StatusCode::OK);
}
