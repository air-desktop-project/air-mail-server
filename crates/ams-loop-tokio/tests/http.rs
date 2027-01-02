// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! L'écoute HTTP/2, éprouvée de bout en bout : TLS, ALPN, cadres, réponses.
//!
//! # CE QUE CET ESSAI VÉRIFIE VRAIMENT, ET CE QU'IL NE PEUT PAS
//!
//! Le client est écrit ici, à la main, et il **n'emploie pas notre encodeur
//! HPACK** : les en-têtes de requête partent en représentations littérales sans
//! indexation, que §6.2.2 de RFC 7541 impose à tout décodeur d'accepter. C'est
//! donc bien notre décodeur qui est mis à l'épreuve, par des octets qu'il n'a pas
//! produits.
//!
//! **L'autoréférence qui demeure est du côté des réponses** : pour lire un code
//! d'état, il faudrait décoder du HPACK, et le seul décodeur à portée est le
//! nôtre. Cet essai contourne le problème plutôt que de le masquer — il vérifie
//! les CORPS, qui ne sont pas comprimés, et nos documents d'erreur portent leur
//! code d'état à l'intérieur.
//!
//! Ce qui reste hors de portée d'ici : qu'un vrai client tiers nous lise. Cela
//! demande un vrai client tiers, comme `starttls.rs` emploie un vrai OpenSSL.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use ams_api::{Area, Rights, Scope};
use ams_loop_tokio::http::{Admission, Api, Served};
use ams_proto_http::{Method, StatusCode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Le préambule de §3.4 de RFC 9113.
const PREAMBULE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Les heures que l'admission a reçues pour le compte `horloge`.
static HEURES_VUES: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// Un mébioctet dont chaque octet dépend de son rang : un morceau perdu,
/// doublé ou déplacé se voit à la comparaison.
fn gros_corps() -> &'static [u8] {
    static CORPS: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        (0_u32..1 << 20)
            .map(|rang| u8::try_from(rang.wrapping_mul(31) % 251).unwrap_or_default())
            .collect()
    });
    CORPS.as_slice()
}

/// Ce que l'API d'essai sait servir.
struct ApiEssai;

impl Api for ApiEssai {
    fn serve<'o>(
        &self,
        resource: ams_api::Resource<'_>,
        _method: Method,
        account: &str,
        _appel: ams_loop_tokio::http::Appel<'_>,
        sortie: &'o mut [u8],
    ) -> Served<'o> {
        // **LE COMPTE `gros` REÇOIT UN MÉBIOCTET**, quelle que soit la
        // ressource : c'est ce qui éprouve une réponse seize fois plus grande
        // que la fenêtre initiale d'HTTP/2.
        if account == "gros" {
            return Served {
                status: StatusCode::OK,
                media: "application/octet-stream",
                body: gros_corps(),
                ..Served::default()
            };
        }
        let mut json = ams_api::Json::new(sortie);
        let ecrit = (|| {
            json.begin_object()?;
            json.field_str("compte", account)?;
            json.field_str(
                "ressource",
                match resource {
                    ams_api::Resource::Health => "health",
                    ams_api::Resource::Mailboxes => "mailboxes",
                    _ => "autre",
                },
            )?;
            json.end_object()?;
            json.finish()
        })();
        Served {
            status: StatusCode::OK,
            media: ams_api::JSON_MEDIA_TYPE,
            body: ecrit.unwrap_or_default(),
            ..Served::default()
        }
    }

    /// **ELLE REND CE QU'ON LUI A DONNÉ**, plutôt qu'un succès vide : c'est ce
    /// qui permet d'éprouver que le conducteur transmet bien le compte tiré de
    /// l'invitation, et non celui d'un jeton qu'il n'y avait pas.
    fn enrol<'o>(
        &self,
        account: &str,
        public_key: &str,
        name: &str,
        _invitation: &str,
        _attestation: Option<&str>,
        _source: ams_guard::Source,
        sortie: &'o mut [u8],
    ) -> Served<'o> {
        let mut json = ams_api::Json::new(sortie);
        let ecrit = (|| {
            json.begin_object()?;
            json.field_str("compte", account)?;
            json.field_str("clef", public_key)?;
            json.field_str("nom", name)?;
            json.end_object()?;
            json.finish()
        })();
        Served {
            status: StatusCode::CREATED,
            media: ams_api::JSON_MEDIA_TYPE,
            body: ecrit.unwrap_or_default(),
            ..Served::default()
        }
    }

    /// **CE BANC N'OUVRE PAS DE SESSION PAR CLEF.** Il éprouve le transport ;
    /// accorder ici ferait croire à une vérification qui n'a pas lieu.
    fn verify_device(
        &self,
        _account: &str,
        _device: &str,
        _issued_at_ms: u64,
        _challenge: &str,
        _signature: &str,
        _source: ams_guard::Source,
    ) -> Result<Scope, ams_api::Echec> {
        Err(ams_api::Echec {
            motif: ams_api::Motif::AppareilInconnu,
            compte: ams_api::Compte::Connu,
        })
    }

    fn authenticate(
        &self,
        login: &str,
        password: &[u8],
        _source: ams_guard::Source,
    ) -> Result<(String, Scope), ams_api::Echec> {
        (matches!(login, "marc" | "horloge" | "gros") && password == b"secret")
            .then(|| {
                let portee = Scope::one(Area::Mail, Rights::Read).with(Area::Observe, Rights::Read);
                (String::from(login), portee)
            })
            .ok_or(ams_api::Echec {
                motif: ams_api::Motif::MotDePasseRefuse,
                compte: ams_api::Compte::Connu,
            })
    }

    fn nonce(&self) -> u64 {
        7
    }

    // **LES SESSIONS NE SONT PAS CE QU'ÉPROUVE CE BANC.** Une doublure qui dit
    // « toujours ouverte » laisse les essais d'avant valoir exactement ce qu'ils
    // valaient ; le registre, lui, a son banc à part.
    fn open_session(
        &self,
        _login: &str,
        _nonce: u64,
        _expiry: u64,
        _maintenant: u64,
        _device: Option<&str>,
        _source: ams_guard::Source,
    ) {
    }

    /// **LE COMPTE `horloge` NOTE L'HEURE QU'ON LUI DONNE**, et refuse sa
    /// troisième requête : c'est ce qui éprouve que l'heure se relit à chaque
    /// requête, et qu'un refus de débit sort bien en `429`. Les autres comptes
    /// sont toujours admis.
    fn admit(
        &self,
        login: &str,
        _nonce: u64,
        maintenant: u64,
        _source: ams_guard::Source,
    ) -> Admission {
        if login != "horloge" {
            return Admission::Open;
        }
        let mut vues = HEURES_VUES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        vues.push(maintenant);
        match vues.len() {
            0..=2 => Admission::Open,
            _ => Admission::Throttled,
        }
    }

    fn close_session(&self, _login: &str, _nonce: u64) -> bool {
        true
    }
}

/// Fabrique un certificat auto-signé, en PEM.
fn certificat_pem(repertoire: &Path) -> Option<(Vec<u8>, Vec<u8>)> {
    let cle = repertoire.join("cle.pem");
    let cert = repertoire.join("cert.pem");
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
    genere
        .status
        .success()
        .then(|| Some((std::fs::read(&cert).ok()?, std::fs::read(&cle).ok()?)))
        .flatten()
}

/// Écrit un champ en représentation littérale **sans indexation**.
///
/// §6.2.2 de RFC 7541 : le premier octet vaut `0000xxxx`, l'index du nom est nul
/// — donc le nom suit en clair —, puis le nom et la valeur, chacun précédé de sa
/// longueur sur sept bits sans compression Huffman.
///
/// **C'est la forme la plus simple que la RFC définit**, et tout décodeur doit
/// l'accepter. L'employer ici plutôt que notre encodeur est ce qui donne son sens
/// à l'essai : les octets ne viennent pas de nous.
fn champ(nom: &[u8], valeur: &[u8], out: &mut Vec<u8>) {
    out.push(0x00);
    out.push(u8::try_from(nom.len()).expect("un nom court"));
    out.extend_from_slice(nom);
    out.push(u8::try_from(valeur.len()).expect("une valeur courte"));
    out.extend_from_slice(valeur);
}

/// L'en-tête d'un cadre : longueur, type, drapeaux, flux.
fn entete(longueur: usize, sorte: u8, drapeaux: u8, flux: u32) -> Vec<u8> {
    let n = u32::try_from(longueur).expect("un cadre court");
    let mut tete = Vec::with_capacity(9);
    tete.extend_from_slice(&n.to_be_bytes()[1..4]);
    tete.push(sorte);
    tete.push(drapeaux);
    tete.extend_from_slice(&flux.to_be_bytes());
    tete
}

/// Les octets d'une requête : `HEADERS`, et `DATA` s'il y a un corps.
fn requete(flux: u32, methode: &[u8], chemin: &[u8], jeton: Option<&str>, corps: &[u8]) -> Vec<u8> {
    let mut bloc = Vec::new();
    champ(b":method", methode, &mut bloc);
    champ(b":scheme", b"https", &mut bloc);
    champ(b":authority", b"localhost", &mut bloc);
    champ(b":path", chemin, &mut bloc);
    if let Some(porte) = jeton {
        let mut valeur = String::from("Bearer ");
        valeur.push_str(porte);
        champ(b"authorization", valeur.as_bytes(), &mut bloc);
    }
    if !corps.is_empty() {
        champ(b"content-type", b"application/json", &mut bloc);
    }

    // `END_HEADERS` vaut 0x04 ; `END_STREAM` vaut 0x01.
    let drapeaux = match corps.is_empty() {
        true => 0x05,
        false => 0x04,
    };
    let mut octets = entete(bloc.len(), 0x01, drapeaux, flux);
    octets.extend_from_slice(&bloc);
    if !corps.is_empty() {
        octets.extend_from_slice(&entete(corps.len(), 0x00, 0x01, flux));
        octets.extend_from_slice(corps);
    }
    octets
}

/// Lit des cadres jusqu'à en avoir un `DATA`, et rend sa charge.
///
/// Rend `None` si la connexion se ferme d'abord.
async fn attendre_un_corps<S>(flux: &mut S) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut tampon = Vec::new();
    let mut morceau = [0_u8; 4096];
    loop {
        // On analyse ce qu'on a avant d'en redemander.
        let mut rang = 0_usize;
        while let Some(tete) = tampon.get(rang..rang.saturating_add(9)) {
            let longueur = usize::from(tete[0])
                .saturating_mul(65_536)
                .saturating_add(usize::from(tete[1]).saturating_mul(256))
                .saturating_add(usize::from(tete[2]));
            let sorte = tete[3];
            let charge = rang.saturating_add(9);
            let fin = charge.saturating_add(longueur);
            if tampon.len() < fin {
                break;
            }
            if sorte == 0x00 {
                return tampon.get(charge..fin).map(<[u8]>::to_vec);
            }
            rang = fin;
        }
        let lus = flux.read(&mut morceau).await.ok()?;
        if lus == 0 {
            return None;
        }
        tampon.extend_from_slice(morceau.get(..lus)?);
    }
}

/// Un client TLS qui annonce `h2`.
fn client_tls(annonce: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    /// Ce vérificateur accepte tout : l'essai éprouve NOTRE côté, et le
    /// certificat est auto-signé, fabriqué il y a une seconde.
    #[derive(Debug)]
    struct ToutAccepter;

    impl rustls::client::danger::ServerCertVerifier for ToutAccepter {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 n'est pas servi".into()))
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            air_tls::provider(&ams_tls_systeme::CRYPTOGRAPHIE)
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(air_tls::provider(
        &ams_tls_systeme::CRYPTOGRAPHIE,
    )))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(ToutAccepter))
    .with_no_client_auth();
    config.alpn_protocols = annonce.iter().map(|dit| dit.to_vec()).collect();
    Arc::new(config)
}

/// Monte une écoute, et rend son adresse plus de quoi l'arrêter.
async fn ecoute(
    cert: &[u8],
    cle: &[u8],
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    ecoute_avec(cert, cle, ams_guard::Thresholds::default()).await
}

/// La même, avec des seuils choisis : c'est ce qui permet d'éprouver le videur
/// sans envoyer des dizaines de connexions.
async fn ecoute_avec(
    cert: &[u8],
    cle: &[u8],
    seuils: ams_guard::Thresholds,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let tls = Arc::new(
        ams_loop_tokio::http::http_server_config(cert, cle).expect("configuration assemblée"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("un port libre");
    let adresse = listener.local_addr().expect("une adresse");
    let (arret, attente) = tokio::sync::oneshot::channel();
    let session = ams_session::http::Http::new(
        ams_api::Key::new(b"une clef de trente-deux octets!!").expect("trente-deux octets"),
        3_600 * 1_000_000,
    )
    .expect("une durée licite")
    // **UN DOMAINE, POUR QUE LE DÉFI S'ÉMETTE** : sans lui, `POST
    // /v1/sessions/challenge` rend `501`, et l'essai du type n'aurait rien à lire.
    .avec_domaine(b"localhost");
    let guard = Arc::new(ams_loop_tokio::SharedGuard::new(64, seuils));
    let tache = tokio::spawn(async move {
        let _ = ams_loop_tokio::http::serve_http(
            listener,
            ams_proto_http::Limits::DEFAULT,
            Arc::new(ApiEssai),
            guard,
            session,
            tls,
            ams_loop_tokio::ServeOptions::default(),
            async {
                let _ = attente.await;
            },
        )
        .await;
    });
    (adresse, arret, tache)
}

/// **UNE REQUÊTE TRAVERSE TOUT** : TLS, ALPN, préambule, cadres, session,
/// autorisation, rendu.
#[tokio::test]
async fn une_requete_traverse_toute_la_chaine() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main");

    // Le préambule, puis nos réglages (vides), puis la requête.
    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie.extend_from_slice(&requete(
        1,
        b"POST",
        b"/v1/tokens",
        None,
        br#"{"login":"marc","password":"secret"}"#,
    ));
    flux.write_all(&sortie).await.expect("écriture");

    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8(corps).expect("de l'UTF-8");
    assert!(
        texte.starts_with(r#"{"token":""#),
        "l'échange d'identifiants doit rendre un jeton : {texte}"
    );

    // Le jeton rendu ouvre bien ce qu'on lui a donné.
    let debut = texte.find(':').expect("un premier champ").saturating_add(2);
    let fin = texte
        .get(debut..)
        .and_then(|reste| reste.find('"'))
        .expect("une fin de chaîne")
        .saturating_add(debut);
    let jeton = texte[debut..fin].to_string();

    let suite = requete(3, b"GET", b"/v1/health", Some(&jeton), &[]);
    flux.write_all(&suite).await.expect("écriture");
    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8(corps).expect("de l'UTF-8");
    assert_eq!(
        texte, r#"{"compte":"marc","ressource":"health"}"#,
        "la ressource doit être servie pour le compte du jeton"
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **L'HEURE SE RELIT À CHAQUE REQUÊTE D'UNE MÊME CONNEXION** (0.2.36).
///
/// Elle se lisait une fois, à l'acceptation : sur une connexion HTTP/2 gardée
/// ouverte, un jeton n'expirait donc jamais. Deux requêtes espacées sur la même
/// connexion doivent voir deux heures, espacées d'autant. Et la troisième, que
/// la doublure refuse, doit sortir en `429`.
#[tokio::test]
async fn l_heure_se_relit_a_chaque_requete_et_le_debit_rend_429() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-horloge-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main");

    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie.extend_from_slice(&requete(
        1,
        b"POST",
        b"/v1/tokens",
        None,
        br#"{"login":"horloge","password":"secret"}"#,
    ));
    flux.write_all(&sortie).await.expect("écriture");
    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8(corps).expect("de l'UTF-8");
    let debut = texte.find(':').expect("un premier champ").saturating_add(2);
    let fin = texte
        .get(debut..)
        .and_then(|reste| reste.find('"'))
        .expect("une fin de chaîne")
        .saturating_add(debut);
    let jeton = texte[debut..fin].to_string();

    for rang in [3_u32, 5] {
        flux.write_all(&requete(rang, b"GET", b"/v1/health", Some(&jeton), &[]))
            .await
            .expect("écriture");
        let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
        assert!(
            String::from_utf8_lossy(&corps).contains("health"),
            "{}",
            String::from_utf8_lossy(&corps)
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let vues = HEURES_VUES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(vues.len(), 2, "{vues:?}");
    let ecart = vues[1].saturating_sub(vues[0]);
    assert!(
        ecart >= 40_000,
        "deux requêtes à cinquante millisecondes d'écart ont vu {ecart} µs : \
         l'heure est celle de la connexion, pas de la requête"
    );

    flux.write_all(&requete(7, b"GET", b"/v1/health", Some(&jeton), &[]))
        .await
        .expect("écriture");
    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8_lossy(&corps);
    assert!(texte.contains(r#""status":429"#), "{texte}");
    assert!(texte.contains("/problems/too-many-requests"), "{texte}");

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **SANS JETON, RIEN** — et le document d'erreur porte son propre code d'état,
/// ce qui permet de le vérifier sans décoder de HPACK.
#[tokio::test]
async fn sans_jeton_la_ressource_ne_se_sert_pas() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-nu-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main");

    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie.extend_from_slice(&requete(1, b"GET", b"/v1/mailboxes", None, &[]));
    flux.write_all(&sortie).await.expect("écriture");

    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8(corps).expect("de l'UTF-8");
    assert!(texte.contains(r#""status":401"#), "{texte}");
    assert!(texte.contains("/problems/unauthorized"), "{texte}");
    assert!(!texte.contains("mailboxes"), "la réponse redit la requête");

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN CLIENT QUI N'OFFRE PAS `h2` N'EST PAS SERVI**, et le refus tombe pendant
/// la poignée de main — pas après.
#[tokio::test]
async fn un_client_sans_h2_ne_passe_pas_la_poignee_de_main() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-alpn-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"http/1.1"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let issue = connecteur.connect(nom, brut).await;
    assert!(
        issue.is_err(),
        "un client qui n'offre que `http/1.1` doit voir sa poignée de main échouer"
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN PRÉAMBULE QUI N'EN EST PAS UN COMPTE POUR LE VIDEUR** (C8).
///
/// C'était la seule faute du pair que cette écoute ne comptait pas — l'ALPN, les
/// cadres malformés, les identifiants refusés et un en-tête illisible l'étaient
/// tous — et c'est la PREMIÈRE qu'un hostile peut commettre. Une source pouvait
/// donc ouvrir des connexions et envoyer n'importe quoi sans jamais franchir le
/// seuil, alors que chacune coûte une poignée de main TLS.
#[tokio::test]
async fn un_preambule_invalide_compte_pour_le_videur() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-videur-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    // Un seuil bas : trois préambules fautifs suffisent, et le quatrième trouve
    // porte close.
    let seuils = ams_guard::Thresholds {
        invalid_frames_per_minute: 3,
        ..ams_guard::Thresholds::default()
    };
    let (adresse, arret, tache) = ecoute_avec(&cert, &cle, seuils).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut refuses = 0_usize;
    for _ in 0..8 {
        let Ok(brut) = tokio::net::TcpStream::connect(adresse).await else {
            refuses += 1;
            continue;
        };
        let Ok(mut chiffre) = connecteur.connect(nom.clone(), brut).await else {
            refuses += 1;
            continue;
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        if chiffre
            .write_all(b"CE N'EST PAS UN PREAMBULE\r\n\r\n")
            .await
            .is_err()
        {
            refuses += 1;
            continue;
        }
        let mut poubelle = [0_u8; 64];
        if chiffre.read(&mut poubelle).await.unwrap_or(0) == 0 {
            // Le serveur a coupé : c'est ce qu'on attend d'un préambule fautif.
        }
    }

    assert!(
        refuses > 0,
        "au-delà du seuil, la source doit être refusée : aucune ne l'a été"
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN JETON N'APPREND RIEN DES RESSOURCES QU'IL N'OUVRE PAS.**
///
/// # Ce que ce contrôle garde, et ce qu'il a coûté de ne pas l'avoir
///
/// `Reason::status` répond exprès la MÊME chose à « cela n'existe pas » et à
/// « vous n'avez pas le droit de savoir » : « la différence entre les deux
/// serait l'information elle-même ». Onze lignes plus bas dans le même `match`,
/// `MethodNotAllowed` rendait un `405` — et le routage le rendait AVANT toute
/// vérification de jeton.
///
/// Un porteur de jeton de courrier lisait donc la surface d'administration
/// qu'il n'ouvre pas : `PATCH /v1/bans` rendait `405` avec un `Allow`, quand
/// `PATCH /v1/inconnu` rendait `404`. L'arbre entier s'énumérait verbe par
/// verbe.
///
/// **ET LE `405` LÉGITIME EST GARDÉ** : sur une ressource que ce jeton PEUT
/// lire, §15.5.6 veut qu'un mauvais verbe se distingue d'un mauvais chemin,
/// sinon le client réessaie les deux.
#[tokio::test]
async fn un_jeton_n_apprend_rien_des_ressources_hors_de_sa_portee() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-portee-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main");

    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie.extend_from_slice(&requete(
        1,
        b"POST",
        b"/v1/tokens",
        None,
        br#"{"login":"marc","password":"secret"}"#,
    ));
    flux.write_all(&sortie).await.expect("écriture");
    let corps = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8(corps).expect("de l'UTF-8");
    let debut = texte.find(':').expect("un premier champ").saturating_add(2);
    let fin = texte
        .get(debut..)
        .and_then(|reste| reste.find('"'))
        .expect("une fin de chaîne")
        .saturating_add(debut);
    // Ce jeton n'ouvre que le courrier et la supervision — jamais
    // l'administration. Voir l'authentificateur d'essai en tête de ce fichier.
    let jeton = texte[debut..fin].to_string();

    let dire = |rang: u32, methode: &[u8], chemin: &[u8]| {
        requete(rang, methode, chemin, Some(&jeton), &[])
    };

    // ── UNE RESSOURCE D'ADMINISTRATION, ET UN CHEMIN QUI N'EXISTE PAS ───────
    flux.write_all(&dire(3, b"PATCH", b"/v1/bans"))
        .await
        .expect("écriture");
    let hors_portee = attendre_un_corps(&mut flux).await.expect("une réponse");
    flux.write_all(&dire(5, b"PATCH", b"/v1/inconnu"))
        .await
        .expect("écriture");
    let inexistant = attendre_un_corps(&mut flux).await.expect("une réponse");

    assert_eq!(
        String::from_utf8_lossy(&hors_portee),
        String::from_utf8_lossy(&inexistant),
        "une ressource hors portée doit répondre EXACTEMENT comme un chemin qui \
         n'existe pas — sinon la différence est l'information"
    );
    assert!(
        String::from_utf8_lossy(&hors_portee).contains(r#""status":404"#),
        "{}",
        String::from_utf8_lossy(&hors_portee)
    );

    // ── ET LE `405` LÉGITIME, SUR CE QUE CE JETON PEUT LIRE ─────────────────
    flux.write_all(&dire(7, b"DELETE", b"/v1/health"))
        .await
        .expect("écriture");
    let mauvais_verbe = attendre_un_corps(&mut flux).await.expect("une réponse");
    let texte = String::from_utf8_lossy(&mauvais_verbe);
    assert!(
        texte.contains(r#""status":405"#),
        "un lecteur légitime doit apprendre que le verbe ne va pas : {texte}"
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// Ce qu'une réponse HTTP/2 a mis sur le fil : son statut, ses champs décodés, et
/// son corps.
struct Reponse {
    /// Le statut.
    statut: u16,
    /// Les champs, nom et valeur, pseudo-champs compris.
    champs: Vec<(String, String)>,
    /// Le corps, `DATA` mis bout à bout.
    corps: Vec<u8>,
}

impl Reponse {
    /// La valeur de ce champ, s'il y est.
    fn champ(&self, nom: &str) -> Option<&str> {
        self.champs
            .iter()
            .find(|(vu, _)| vu == nom)
            .map(|(_, valeur)| valeur.as_str())
    }
}

/// Lit la prochaine réponse ENTIÈRE d'une connexion : ses en-têtes, **décodés**,
/// puis ses `DATA` jusqu'à `END_STREAM`.
///
/// # L'AUTORÉFÉRENCE, ET POURQUOI ELLE EST ACCEPTABLE ICI
///
/// L'en-tête de ce fichier dit pourquoi les essais d'à côté ne lisent que les
/// corps : le seul décodeur HPACK à portée est le nôtre. Cet essai-ci l'emploie
/// quand même, parce que ce qu'il vérifie n'est pas le codage mais la PRÉSENCE
/// d'un champ : un `content-type` absent ne se fabrique pas au décodage. Le
/// décodeur est gardé d'une réponse à l'autre — la table dynamique est celle de
/// la connexion.
async fn lire_une_reponse<S>(
    flux: &mut S,
    tampon: &mut Vec<u8>,
    decodeur: &mut ams_proto_h2::hpack::Decoder,
) -> Option<Reponse>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reponse: Option<Reponse> = None;
    let mut morceau = [0_u8; 4096];
    loop {
        while let Some(tete) = tampon.get(..9) {
            let longueur = usize::from(tete[0])
                .saturating_mul(65_536)
                .saturating_add(usize::from(tete[1]).saturating_mul(256))
                .saturating_add(usize::from(tete[2]));
            let (sorte, drapeaux) = (tete[3], tete[4]);
            let fin = longueur.saturating_add(9);
            if tampon.len() < fin {
                break;
            }
            let charge: Vec<u8> = tampon.drain(..fin).skip(9).collect();
            let fin_de_flux = drapeaux & 0x01 != 0;
            match sorte {
                // `HEADERS` : ce serveur n'emploie ni remplissage ni priorité, et
                // sa tête tient dans un cadre (`END_HEADERS`).
                0x01 => {
                    assert_eq!(drapeaux & 0x04, 0x04, "une tête en un seul cadre");
                    decodeur.begin_block();
                    let mut champs = Vec::new();
                    let mut lu = 0_usize;
                    let mut place = [0_u8; 4096];
                    while let Some(decode) = decodeur
                        .next(charge.get(lu..).unwrap_or_default(), &mut place)
                        .expect("un bloc HPACK lisible")
                    {
                        champs.push((
                            String::from_utf8_lossy(decode.field.name).into_owned(),
                            String::from_utf8_lossy(decode.field.value).into_owned(),
                        ));
                        lu = lu.saturating_add(decode.read);
                    }
                    let statut = champs
                        .iter()
                        .find(|(nom, _)| nom == ":status")
                        .and_then(|(_, valeur)| valeur.parse().ok())
                        .expect("un statut");
                    let lue = Reponse {
                        statut,
                        champs,
                        corps: Vec::new(),
                    };
                    if fin_de_flux {
                        return Some(lue);
                    }
                    reponse = Some(lue);
                }
                0x00 => {
                    let mut lue = reponse.take().expect("des DATA après une tête");
                    lue.corps.extend_from_slice(&charge);
                    if fin_de_flux {
                        return Some(lue);
                    }
                    reponse = Some(lue);
                }
                // `SETTINGS`, `WINDOW_UPDATE`, `PING`… : rien à lire ici.
                _ => {}
            }
        }
        let lus = flux.read(&mut morceau).await.ok()?;
        if lus == 0 {
            return None;
        }
        tampon.extend_from_slice(morceau.get(..lus)?);
    }
}

/// **LE `Content-Type` SUR LE FIL, FAMILLE PAR FAMILLE** (décision du
/// 2026-12-24).
///
/// Quatre réponses, sur une même connexion HTTP/2 :
///
/// 1. le DÉFI (`POST /v1/sessions/challenge`, `201`) — il partait SANS type, et
///    c'est le défaut qui a ouvert ce chantier ;
/// 2. un refus d'identifiants (`401`) — il partait en `application/json` sur un
///    document de faute ;
/// 3. un jeton émis (`201`) — `application/json` ;
/// 4. la révocation du jeton (`DELETE /v1/tokens/current`, `204`) — elle
///    annonçait `application/problem+json` sur une réponse vide.
#[tokio::test]
async fn chaque_famille_de_reponse_porte_son_type_sur_le_fil() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-type-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;

    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main");
    let mut tampon = Vec::new();
    let mut decodeur = ams_proto_h2::hpack::Decoder::new();

    // 1. Le défi.
    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie.extend_from_slice(&requete(
        1,
        b"POST",
        b"/v1/sessions/challenge",
        None,
        br#"{"login":"marc","deviceId":"appareil"}"#,
    ));
    flux.write_all(&sortie).await.expect("écriture");
    let defi = lire_une_reponse(&mut flux, &mut tampon, &mut decodeur)
        .await
        .expect("une réponse");
    assert_eq!(
        defi.statut,
        201,
        "{:?}",
        String::from_utf8_lossy(&defi.corps)
    );
    assert_eq!(defi.champ("content-type"), Some("application/json"));
    assert!(!defi.corps.is_empty());

    // 2. Un refus d'identifiants.
    let suite = requete(
        3,
        b"POST",
        b"/v1/tokens",
        None,
        br#"{"login":"marc","password":"faux"}"#,
    );
    flux.write_all(&suite).await.expect("écriture");
    let refus = lire_une_reponse(&mut flux, &mut tampon, &mut decodeur)
        .await
        .expect("une réponse");
    assert_eq!(refus.statut, 401);
    assert_eq!(
        refus.champ("content-type"),
        Some("application/problem+json")
    );

    // 3. Un jeton émis.
    let suite = requete(
        5,
        b"POST",
        b"/v1/tokens",
        None,
        br#"{"login":"marc","password":"secret"}"#,
    );
    flux.write_all(&suite).await.expect("écriture");
    let emis = lire_une_reponse(&mut flux, &mut tampon, &mut decodeur)
        .await
        .expect("une réponse");
    assert_eq!(emis.statut, 201);
    assert_eq!(emis.champ("content-type"), Some("application/json"));
    let texte = String::from_utf8(emis.corps).expect("de l'UTF-8");
    let debut = texte.find(':').expect("un premier champ").saturating_add(2);
    let fin = texte
        .get(debut..)
        .and_then(|reste| reste.find('"'))
        .expect("une fin de chaîne")
        .saturating_add(debut);
    let jeton = texte[debut..fin].to_string();

    // 4. La révocation : `204`, aucun corps, aucun type.
    let suite = requete(7, b"DELETE", b"/v1/tokens/current", Some(&jeton), &[]);
    flux.write_all(&suite).await.expect("écriture");
    let vide = lire_une_reponse(&mut flux, &mut tampon, &mut decodeur)
        .await
        .expect("une réponse");
    assert_eq!(vide.statut, 204);
    assert!(vide.corps.is_empty());
    assert_eq!(
        vide.champ("content-type"),
        None,
        "une réponse sans corps n'annonce pas de type : {:?}",
        vide.champs
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

// ── LES GRANDES RÉPONSES ET LE CONTRÔLE DE FLUX (0.2.91) ────────────────────
//
// Une réponse plus grande que la fenêtre initiale (65 535 octets, §6.9.2) ne
// part entière que si le serveur lit les `WINDOW_UPDATE` du client pendant
// qu'il l'émet. Les essais qui suivent éprouvent les trois manières qu'a un
// client de rouvrir : au fil des cadres, tard et d'un coup, ou en ouvrant un
// second flux et en annulant le premier pendant que la fenêtre est fermée.

/// Le document OpenAPI que l'écoute sert : quelque trois cents kilooctets.
const OPENAPI: &[u8] = include_bytes!("../../../docs/openapi.json");

/// `REFUSED_STREAM` (§7).
const REFUSED_STREAM: u32 = 0x7;

/// Un `WINDOW_UPDATE` de `octets` pour le flux `id` (zéro : la connexion).
fn credit(id: u32, octets: u32) -> Vec<u8> {
    let mut cadre = entete(4, 0x08, 0x00, id);
    cadre.extend_from_slice(&octets.to_be_bytes());
    cadre
}

/// Ce qu'un client d'essai a vu passer sur une connexion.
#[derive(Debug, Default)]
struct Vu {
    /// Le statut de la réponse du flux suivi.
    statut: Option<u16>,
    /// Son corps, `DATA` mis bout à bout.
    corps: Vec<u8>,
    /// `END_STREAM` est-il arrivé sur ce flux ?
    fini: bool,
    /// Les `RST_STREAM` reçus : flux et code.
    annulations: Vec<(u32, u32)>,
    /// Les acquittements de `PING` reçus.
    pings: usize,
}

/// Ouvre une connexion TLS `h2` vers l'écoute d'essai.
async fn connecter(
    adresse: std::net::SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let brut = tokio::net::TcpStream::connect(adresse)
        .await
        .expect("connexion");
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    connecteur
        .connect(nom, brut)
        .await
        .expect("poignée de main")
}

/// Lit des cadres en suivant le flux `id`, jusqu'à ce que `assez` dise oui ou
/// que `delai` passe. Rend `true` si `assez` a dit oui.
///
/// Avec `rouvrir`, chaque `DATA` reçu rend aussitôt son crédit, à la
/// connexion ET au flux : c'est ce que fait un client ordinaire qui consomme à
/// mesure.
#[expect(
    clippy::too_many_arguments,
    reason = "un banc d'essai : chaque argument est un réglage que l'essai choisit"
)]
async fn lire_jusqu_a<S>(
    flux: &mut S,
    tampon: &mut Vec<u8>,
    decodeur: &mut ams_proto_h2::hpack::Decoder,
    id: u32,
    rouvrir: bool,
    vu: &mut Vu,
    assez: impl Fn(&Vu) -> bool,
    delai: std::time::Duration,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let echeance = tokio::time::Instant::now()
        .checked_add(delai)
        .expect("une échéance représentable");
    let mut morceau = [0_u8; 16_384];
    loop {
        while let Some(tete) = tampon.get(..9) {
            let longueur = usize::from(tete[0])
                .saturating_mul(65_536)
                .saturating_add(usize::from(tete[1]).saturating_mul(256))
                .saturating_add(usize::from(tete[2]));
            let (sorte, drapeaux) = (tete[3], tete[4]);
            let flux_du_cadre =
                u32::from_be_bytes([tete[5], tete[6], tete[7], tete[8]]) & 0x7fff_ffff;
            let fin = longueur.saturating_add(9);
            if tampon.len() < fin {
                break;
            }
            let charge: Vec<u8> = tampon.drain(..fin).skip(9).collect();
            match sorte {
                0x01 => {
                    // TOUT bloc se décode : la table HPACK est celle de la
                    // connexion.
                    decodeur.begin_block();
                    let mut lu = 0_usize;
                    let mut place = [0_u8; 4096];
                    while let Some(decode) = decodeur
                        .next(charge.get(lu..).unwrap_or_default(), &mut place)
                        .expect("un bloc HPACK lisible")
                    {
                        if flux_du_cadre == id && decode.field.name == b":status" {
                            vu.statut = std::str::from_utf8(decode.field.value)
                                .ok()
                                .and_then(|texte| texte.parse().ok());
                        }
                        lu = lu.saturating_add(decode.read);
                    }
                    if flux_du_cadre == id && drapeaux & 0x01 != 0 {
                        vu.fini = true;
                    }
                }
                0x00 => {
                    if flux_du_cadre == id {
                        vu.corps.extend_from_slice(&charge);
                        if drapeaux & 0x01 != 0 {
                            vu.fini = true;
                        }
                    }
                    if rouvrir && !charge.is_empty() {
                        let n = u32::try_from(charge.len()).expect("un cadre court");
                        let mut rendu = credit(0, n);
                        if drapeaux & 0x01 == 0 {
                            rendu.extend_from_slice(&credit(flux_du_cadre, n));
                        }
                        flux.write_all(&rendu).await.expect("écriture");
                    }
                }
                0x03 => {
                    let code = charge
                        .get(..4)
                        .map(|mot| u32::from_be_bytes([mot[0], mot[1], mot[2], mot[3]]))
                        .unwrap_or_default();
                    vu.annulations.push((flux_du_cadre, code));
                }
                0x06 if drapeaux & 0x01 != 0 => vu.pings = vu.pings.saturating_add(1),
                // `SETTINGS`, `WINDOW_UPDATE`, `GOAWAY`… : rien à suivre ici.
                _ => {}
            }
            if assez(vu) {
                return true;
            }
        }
        let reste = echeance.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Ok(lus)) = tokio::time::timeout(reste, flux.read(&mut morceau)).await else {
            return false;
        };
        if lus == 0 {
            return false;
        }
        tampon.extend_from_slice(&morceau[..lus]);
    }
}

/// Ouvre une session pour `login` sur le flux `id`, et rend le jeton.
async fn ouvrir_une_session<S>(
    flux: &mut S,
    tampon: &mut Vec<u8>,
    decodeur: &mut ams_proto_h2::hpack::Decoder,
    login: &str,
    id: u32,
) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let corps = format!(r#"{{"login":"{login}","password":"secret"}}"#);
    flux.write_all(&requete(id, b"POST", b"/v1/tokens", None, corps.as_bytes()))
        .await
        .expect("écriture");
    let emis = lire_une_reponse(flux, tampon, decodeur)
        .await
        .expect("une réponse");
    assert_eq!(emis.statut, 201);
    let texte = String::from_utf8(emis.corps).expect("de l'UTF-8");
    let debut = texte.find(':').expect("un premier champ").saturating_add(2);
    let fin = texte
        .get(debut..)
        .and_then(|reste| reste.find('"'))
        .expect("une fin de chaîne")
        .saturating_add(debut);
    texte[debut..fin].to_string()
}

/// Le préambule et des réglages vides : la fenêtre initiale du protocole.
fn preambule() -> Vec<u8> {
    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(0, 0x04, 0x00, 0));
    sortie
}

/// Monte une écoute avec un certificat neuf ; `None` si `openssl` manque.
async fn monter(
    nom: &str,
) -> Option<(
    std::path::PathBuf,
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
)> {
    let repertoire = std::env::temp_dir().join(format!("ams-http-{nom}-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return None;
    };
    let (adresse, arret, tache) = ecoute(&cert, &cle).await;
    Some((repertoire, adresse, arret, tache))
}

/// Le délai au-delà duquel un essai conclut que rien ne viendra plus.
const DELAI: std::time::Duration = std::time::Duration::from_secs(30);

/// **LE DOCUMENT OPENAPI PART ENTIER**, à un client qui garde la fenêtre
/// initiale et rouvre à mesure qu'il lit — ce que fait `curl`.
#[tokio::test]
async fn le_document_openapi_part_entier_au_fil_des_credits() {
    let Some((repertoire, adresse, arret, tache)) = monter("openapi-entier").await else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());
    let mut sortie = preambule();
    sortie.extend_from_slice(&requete(1, b"GET", b"/v1/openapi.json", None, &[]));
    flux.write_all(&sortie).await.expect("écriture");

    let mut vu = Vu::default();
    let fini = lire_jusqu_a(
        &mut flux,
        &mut tampon,
        &mut decodeur,
        1,
        true,
        &mut vu,
        |vu| vu.fini,
        DELAI,
    )
    .await;
    assert!(
        fini,
        "la réponse doit finir : {} octets reçus",
        vu.corps.len()
    );
    assert_eq!(vu.statut, Some(200));
    assert!(OPENAPI.len() > 4 * 65_535, "le document dépasse la fenêtre");
    assert_eq!(vu.corps.len(), OPENAPI.len());
    assert!(vu.corps == OPENAPI, "le document doit arriver intact");

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN MÉBIOCTET, À UN CLIENT QUI NE ROUVRE QUE TARD.**
///
/// Le serveur doit s'arrêter EXACTEMENT à la fenêtre initiale — ni un octet de
/// plus, ce serait une faute de contrôle de flux, ni un de moins — puis
/// reprendre quand le crédit arrive, et finir le corps intact.
#[tokio::test]
async fn un_mebioctet_attend_le_credit_puis_part_entier() {
    let Some((repertoire, adresse, arret, tache)) = monter("mebioctet").await else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());
    flux.write_all(&preambule()).await.expect("écriture");
    let jeton = ouvrir_une_session(&mut flux, &mut tampon, &mut decodeur, "gros", 1).await;
    flux.write_all(&requete(3, b"GET", b"/v1/health", Some(&jeton), &[]))
        .await
        .expect("écriture");

    // La fenêtre de connexion a déjà servi au jeton : on la mesure, plutôt que
    // de la supposer.
    let mut vu = Vu::default();
    let plein = lire_jusqu_a(
        &mut flux,
        &mut tampon,
        &mut decodeur,
        3,
        false,
        &mut vu,
        |vu| vu.corps.len() >= 60_000,
        DELAI,
    )
    .await;
    assert!(plein, "la fenêtre initiale doit être servie");
    // Rien ne doit venir au-delà de la fenêtre.
    let deborde = lire_jusqu_a(
        &mut flux,
        &mut tampon,
        &mut decodeur,
        3,
        false,
        &mut vu,
        |vu| vu.corps.len() > 65_535,
        std::time::Duration::from_millis(500),
    )
    .await;
    assert!(!deborde, "le serveur ne doit pas dépasser la fenêtre");
    assert!(!vu.fini);
    let avant = vu.corps.len();

    // Le crédit, d'un coup, pour la connexion et le flux.
    let mut rendu = credit(0, 4 << 20);
    rendu.extend_from_slice(&credit(3, 4 << 20));
    flux.write_all(&rendu).await.expect("écriture");
    let fini = lire_jusqu_a(
        &mut flux,
        &mut tampon,
        &mut decodeur,
        3,
        false,
        &mut vu,
        |vu| vu.fini,
        DELAI,
    )
    .await;
    assert!(
        fini,
        "la réponse doit finir : {} octets reçus",
        vu.corps.len()
    );
    assert!(avant <= 65_535);
    assert_eq!(vu.statut, Some(200));
    assert!(vu.corps == gros_corps(), "le mébioctet doit arriver intact");

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN SECOND FLUX PENDANT UNE RÉPONSE BLOQUÉE EST REFUSÉ, ET LA RÉPONSE
/// FINIT.**
///
/// Nos réglages n'admettent qu'un flux à la fois. Un client qui en ouvre un
/// second pendant que le premier attend son crédit reçoit `REFUSED_STREAM`
/// pour celui-là, un `PING` est acquitté pendant l'attente, et la première
/// réponse finit intacte dès que la fenêtre rouvre. Le flux refusé, réémis
/// ensuite, est servi : la connexion n'a rien perdu, table HPACK comprise.
#[tokio::test]
async fn un_second_flux_pendant_une_reponse_est_refuse_puis_servi() {
    let Some((repertoire, adresse, arret, tache)) = monter("concurrents").await else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());
    flux.write_all(&preambule()).await.expect("écriture");
    let jeton = ouvrir_une_session(&mut flux, &mut tampon, &mut decodeur, "gros", 1).await;
    flux.write_all(&requete(3, b"GET", b"/v1/health", Some(&jeton), &[]))
        .await
        .expect("écriture");
    let mut vu = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            3,
            false,
            &mut vu,
            |vu| vu.corps.len() >= 60_000,
            DELAI,
        )
        .await
    );

    // Un second flux, et un `PING`, pendant que la fenêtre est fermée.
    let mut sortie = requete(5, b"GET", b"/v1/openapi.json", None, &[]);
    sortie.extend_from_slice(&entete(8, 0x06, 0x00, 0));
    sortie.extend_from_slice(b"mesure!!");
    flux.write_all(&sortie).await.expect("écriture");
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            3,
            false,
            &mut vu,
            |vu| vu.pings >= 1 && !vu.annulations.is_empty(),
            DELAI,
        )
        .await,
        "le PING doit être acquitté et le second flux refusé : {vu:?}"
    );
    assert_eq!(vu.annulations, [(5, REFUSED_STREAM)]);

    // La première réponse finit, au fil des crédits.
    let mut rendu = credit(0, 65_535);
    rendu.extend_from_slice(&credit(3, 65_535));
    flux.write_all(&rendu).await.expect("écriture");
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            3,
            true,
            &mut vu,
            |vu| vu.fini,
            DELAI,
        )
        .await,
        "la première réponse doit finir : {} octets",
        vu.corps.len()
    );
    assert!(vu.corps == gros_corps(), "le mébioctet doit arriver intact");

    // Le flux refusé, réémis, est servi entier.
    flux.write_all(&requete(7, b"GET", b"/v1/openapi.json", None, &[]))
        .await
        .expect("écriture");
    let mut suivant = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            7,
            true,
            &mut suivant,
            |vu| vu.fini,
            DELAI,
        )
        .await
    );
    assert_eq!(suivant.statut, Some(200));
    assert!(suivant.corps == OPENAPI);

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN FLUX ANNULÉ PENDANT QU'IL ATTEND SON CRÉDIT LAISSE LA CONNEXION
/// SERVIR.**
#[tokio::test]
async fn un_flux_annule_pendant_l_attente_laisse_la_connexion_servir() {
    let Some((repertoire, adresse, arret, tache)) = monter("annule").await else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());
    flux.write_all(&preambule()).await.expect("écriture");
    let jeton = ouvrir_une_session(&mut flux, &mut tampon, &mut decodeur, "gros", 1).await;
    flux.write_all(&requete(3, b"GET", b"/v1/health", Some(&jeton), &[]))
        .await
        .expect("écriture");
    let mut vu = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            3,
            false,
            &mut vu,
            |vu| vu.corps.len() >= 60_000,
            DELAI,
        )
        .await
    );

    // `RST_STREAM` (CANCEL), puis le crédit de connexion consommé par le flux
    // annulé, puis une nouvelle requête.
    let mut sortie = entete(4, 0x03, 0x00, 3);
    sortie.extend_from_slice(&0x8_u32.to_be_bytes());
    sortie.extend_from_slice(&credit(0, 4 << 20));
    sortie.extend_from_slice(&requete(5, b"GET", b"/v1/openapi.json", None, &[]));
    flux.write_all(&sortie).await.expect("écriture");
    let mut suivant = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            5,
            true,
            &mut suivant,
            |vu| vu.fini,
            DELAI,
        )
        .await,
        "la requête suivante doit être servie : {} octets",
        suivant.corps.len()
    );
    assert_eq!(suivant.statut, Some(200));
    assert!(suivant.corps == OPENAPI);

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UN VRAI CLIENT TIERS** : `curl --http2` lit le document OpenAPI entier.
///
/// Sauté si `curl` manque ou ne parle pas HTTP/2.
#[tokio::test]
async fn curl_lit_le_document_openapi_entier_en_http2() {
    let parle_h2 = Command::new("curl")
        .arg("--version")
        .output()
        .ok()
        .is_some_and(|sortie| String::from_utf8_lossy(&sortie.stdout).contains("HTTP2"));
    if !parle_h2 {
        eprintln!("SAUTÉ : pas de `curl` qui parle HTTP/2.");
        return;
    }
    let Some((repertoire, adresse, arret, tache)) = monter("curl").await else {
        return;
    };
    let url = format!("https://localhost:{}/v1/openapi.json", adresse.port());
    let resolu = format!("localhost:{}:127.0.0.1", adresse.port());
    let sortie = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .args(["--http2", "-sS", "-k", "--max-time", "30", "--resolve"])
            .arg(resolu)
            .arg(url)
            .output()
    })
    .await
    .expect("la tâche")
    .expect("curl lancé");
    assert!(
        sortie.status.success(),
        "curl : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    assert_eq!(sortie.stdout.len(), OPENAPI.len());
    assert!(sortie.stdout == OPENAPI, "le document doit arriver intact");

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **UNE RÉPONSE QUI REMPLIT LE TRANSPORT PART ENTIÈRE, JUSQU'AU DERNIER
/// OCTET.**
///
/// L'écoute et le client sont reliés par un tuyau de quatre kibioctets : le
/// transport se remplit à coup sûr, quel que soit le débit de la machine. Le
/// client ouvre ses fenêtres au maximum dès le départ — l'écoute n'attend
/// jamais de crédit —, puis lit lentement et ne dit plus rien. Quand le dernier
/// cadre est confié à TLS, le tuyau est plein, et ce que TLS n'a pas pu poser
/// doit partir quand même : aucun autre cadre du client ne viendra le pousser.
#[tokio::test]
async fn une_reponse_qui_remplit_le_transport_part_entiere() {
    let repertoire = std::env::temp_dir().join(format!("ams-http-tuyau-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((cert, cle)) = certificat_pem(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        eprintln!("SAUTÉ : `openssl` n'a pas su fabriquer de certificat.");
        return;
    };
    let (cote_serveur, cote_client) = tokio::io::duplex(4096);
    let serveur = tokio::spawn(async move {
        let guard = ams_loop_tokio::SharedGuard::new(4, ams_guard::Thresholds::default());
        let service = ams_loop_tokio::http::HttpService {
            limits: ams_proto_http::Limits::DEFAULT,
            guard: &guard,
            timeouts: ams_loop_tokio::Timeouts::default(),
            tls: Arc::new(
                ams_loop_tokio::http::http_server_config(&cert, &cle)
                    .expect("configuration assemblée"),
            ),
            session: ams_session::http::Http::new(
                ams_api::Key::new(b"une clef de trente-deux octets!!").expect("trente-deux"),
                3_600 * 1_000_000,
            )
            .expect("une durée licite"),
        };
        let _ = ams_loop_tokio::http::serve_http_connection(
            cote_serveur,
            &service,
            &ApiEssai,
            ams_guard::Source::V4([192, 0, 2, 9]),
        )
        .await;
    });
    let connecteur = tokio_rustls::TlsConnector::from(client_tls(&[b"h2"]));
    let nom = rustls::pki_types::ServerName::try_from("localhost").expect("un nom");
    let mut flux = connecteur
        .connect(nom, cote_client)
        .await
        .expect("poignée de main");
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());
    // Réglages : `SETTINGS_INITIAL_WINDOW_SIZE` (0x4) au maximum, puis la
    // fenêtre de la connexion ouverte d'autant.
    let mut sortie = Vec::from(PREAMBULE);
    sortie.extend_from_slice(&entete(6, 0x04, 0x00, 0));
    sortie.extend_from_slice(&[0x00, 0x04, 0x7f, 0xff, 0xff, 0xff]);
    sortie.extend_from_slice(&credit(0, 0x7fff_ffff - 65_535));
    flux.write_all(&sortie).await.expect("écriture");
    let jeton = ouvrir_une_session(&mut flux, &mut tampon, &mut decodeur, "gros", 1).await;
    flux.write_all(&requete(3, b"GET", b"/v1/health", Some(&jeton), &[]))
        .await
        .expect("écriture");

    // Le client lit lentement, et ne dit plus rien.
    let mut recus = 0_usize;
    let mut fini = false;
    let mut morceau = std::vec![0_u8; 2048];
    while !fini {
        while let Some(tete) = tampon.get(..9) {
            let longueur = usize::from(tete[0])
                .saturating_mul(65_536)
                .saturating_add(usize::from(tete[1]).saturating_mul(256))
                .saturating_add(usize::from(tete[2]));
            let (sorte, drapeaux) = (tete[3], tete[4]);
            let flux_du_cadre = u32::from_be_bytes([tete[5], tete[6], tete[7], tete[8]]);
            let total = longueur.saturating_add(9);
            if tampon.len() < total {
                break;
            }
            let charge: Vec<u8> = tampon.drain(..total).skip(9).collect();
            if sorte == 0x00 && flux_du_cadre == 3 {
                let attendu = gros_corps().get(recus..recus.saturating_add(charge.len()));
                assert!(attendu == Some(&charge[..]), "corps altéré à {recus}");
                recus = recus.saturating_add(charge.len());
                fini = drapeaux & 0x01 != 0;
            }
        }
        if fini {
            break;
        }
        // **DEUX SECONDES SANS UN OCTET, C'EST UNE RÉPONSE ARRÊTÉE** : le
        // client ne dit plus rien, et l'écoute n'a aucune raison d'attendre.
        let lus =
            tokio::time::timeout(std::time::Duration::from_secs(2), flux.read(&mut morceau)).await;
        let Ok(Ok(lus)) = lus else {
            break;
        };
        if lus == 0 {
            break;
        }
        tampon.extend_from_slice(&morceau[..lus]);
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;
    }
    assert!(
        fini,
        "la réponse doit finir : {recus} octets reçus sur {}",
        gros_corps().len()
    );
    assert_eq!(recus, gros_corps().len());

    drop(flux);
    let _ = serveur.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

// ── DES FLUX DE FRONT, ET LA TABLE HPACK (0.2.94) ─────────────────────────
//
// Le 2027-01-01, Air Courrier a envoyé sur une connexion neuve, d'un coup, les
// `POST /v1/sessions/challenge` de plusieurs comptes : tous les `HEADERS`, puis
// tous les corps. La 0.2.93 ne suivait qu'un flux, n'en décodait le bloc qu'à
// la fin de son corps, et laissait les blocs écrasés sans décodage : la table
// HPACK se décalait, la requête servie partait en `PROTOCOL_ERROR`, et la
// connexion se fermait sans un mot. Ces essais rejouent cet ordre, avec des
// en-têtes INDEXÉS DANS LA TABLE DYNAMIQUE : un bloc sauté, ou décodé hors de
// son rang, fait lire un autre index — ou aucun, et la connexion tombe en
// `COMPRESSION_ERROR`.

/// `PROTOCOL_ERROR` (§7).
const PROTOCOL_ERROR: u32 = 0x1;

/// Un champ en représentation littérale **avec indexation incrémentale**
/// (§6.2.1 de RFC 7541) : il entre dans la table dynamique, en tête, et
/// repousse d'un rang tout ce qui y était.
fn champ_indexe(nom: &[u8], valeur: &[u8], out: &mut Vec<u8>) {
    out.push(0x40);
    out.push(u8::try_from(nom.len()).expect("un nom court"));
    out.extend_from_slice(nom);
    out.push(u8::try_from(valeur.len()).expect("une valeur courte"));
    out.extend_from_slice(valeur);
}

/// Un champ tout entier désigné par son index (§6.1 de RFC 7541). Les index
/// dynamiques commencent à 62, juste après la table statique.
fn par_index(index: u8, out: &mut Vec<u8>) {
    assert!(index < 0x7f, "un index sur un octet");
    out.push(0x80 | index);
}

/// Le début commun d'un bloc de requête `POST`, sans indexation.
fn debut_post() -> Vec<u8> {
    let mut bloc = Vec::new();
    champ(b":method", b"POST", &mut bloc);
    champ(b":scheme", b"https", &mut bloc);
    champ(b":authority", b"localhost", &mut bloc);
    bloc
}

/// Un `HEADERS` SANS `END_STREAM` : un corps suivra.
fn headers_sans_fin(flux: u32, bloc: &[u8]) -> Vec<u8> {
    let mut octets = entete(bloc.len(), 0x01, 0x04, flux);
    octets.extend_from_slice(bloc);
    octets
}

/// Un `DATA` qui finit son flux.
fn donnees_finales(flux: u32, corps: &[u8]) -> Vec<u8> {
    let mut octets = entete(corps.len(), 0x00, 0x01, flux);
    octets.extend_from_slice(corps);
    octets
}

/// Le corps d'une demande de jeton que l'API d'essai accorde.
const IDENTIFIANTS: &[u8] = br#"{"login":"marc","password":"secret"}"#;

/// Le bloc du premier flux : `:path` puis `content-type` ENTRENT dans la table.
/// Après lui : 62 = `content-type`, 63 = `:path`.
fn bloc_qui_remplit_la_table() -> Vec<u8> {
    let mut bloc = debut_post();
    champ_indexe(b":path", b"/v1/tokens", &mut bloc);
    champ_indexe(b"content-type", b"application/json", &mut bloc);
    bloc
}

/// Un bloc qui LIT la table telle que `rang` blocs refusés l'ont laissée, puis
/// y ajoute sa propre entrée — `x-essai: <rang>` —, qui repousse les autres.
///
/// Après le premier bloc et `rang` blocs comme celui-ci, la table vaut :
/// 62..62+rang-1 = les `x-essai`, du plus récent au plus ancien, puis
/// `content-type`, puis `:path`.
fn bloc_qui_lit_puis_ajoute(rang: u8) -> Vec<u8> {
    let mut bloc = debut_post();
    par_index(63_u8.saturating_add(rang), &mut bloc); // `:path`
    par_index(62_u8.saturating_add(rang), &mut bloc); // `content-type`
    champ_indexe(b"x-essai", &[b'0'.saturating_add(rang)], &mut bloc);
    bloc
}

/// Rejoue l'ordre d'Air Courrier avec `refuses` flux de trop, puis demande un
/// dernier jeton par des index qui n'existent que si TOUS les blocs ont été
/// décodés, et dans l'ordre.
async fn des_flux_de_front(refuses: u8) {
    let Some((repertoire, adresse, arret, tache)) = monter(&format!("front-{refuses}")).await
    else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());

    // Le préambule et des réglages, puis TOUS les `HEADERS`, puis TOUS les
    // corps — sans attendre nos réglages, comme le fait un client pressé.
    let mut sortie = preambule();
    sortie.extend_from_slice(&headers_sans_fin(1, &bloc_qui_remplit_la_table()));
    let trop: Vec<u32> = (1..=u32::from(refuses))
        .map(|rang| rang.saturating_mul(2).saturating_add(1))
        .collect();
    for (rang, id) in (0_u8..).zip(&trop) {
        sortie.extend_from_slice(&headers_sans_fin(*id, &bloc_qui_lit_puis_ajoute(rang)));
    }
    sortie.extend_from_slice(&donnees_finales(1, IDENTIFIANTS));
    for id in &trop {
        sortie.extend_from_slice(&donnees_finales(*id, IDENTIFIANTS));
    }
    flux.write_all(&sortie).await.expect("écriture");

    // Le flux 1 est servi ENTIER ; chacun des autres reçoit `REFUSED_STREAM`.
    let mut vu = Vu::default();
    let attendu = trop.len();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            1,
            true,
            &mut vu,
            |vu| vu.fini && vu.annulations.len() >= attendu,
            DELAI,
        )
        .await,
        "le flux 1 doit être servi et les autres refusés : {vu:?}"
    );
    assert_eq!(vu.statut, Some(201), "le jeton du flux 1 : {vu:?}");
    let refus: Vec<(u32, u32)> = trop.iter().map(|id| (*id, REFUSED_STREAM)).collect();
    assert_eq!(vu.annulations, refus);

    // **LA CONNEXION RESTE UTILISABLE, ET LA TABLE EST JUSTE** : le flux
    // suivant ne se lit que si chaque bloc refusé a pris sa place.
    let suivant = u32::from(refuses)
        .saturating_add(1)
        .saturating_mul(2)
        .saturating_add(1);
    let mut bloc = debut_post();
    par_index(63_u8.saturating_add(refuses), &mut bloc); // `:path`
    par_index(62_u8.saturating_add(refuses), &mut bloc); // `content-type`
    if refuses > 0 {
        par_index(62, &mut bloc); // le dernier `x-essai`
    }
    let mut sortie = headers_sans_fin(suivant, &bloc);
    sortie.extend_from_slice(&donnees_finales(suivant, IDENTIFIANTS));
    flux.write_all(&sortie).await.expect("écriture");
    let mut servi = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            suivant,
            true,
            &mut servi,
            |vu| vu.fini || !vu.annulations.is_empty(),
            DELAI,
        )
        .await,
        "le flux {suivant} doit recevoir une réponse : {servi:?}"
    );
    assert!(servi.annulations.is_empty(), "rien d'annulé : {servi:?}");
    assert_eq!(
        servi.statut,
        Some(201),
        "la table HPACK a dérivé : {servi:?}"
    );

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}

/// **L'ORDRE D'AIR COURRIER, À DEUX FLUX** : `HEADERS` 1, `HEADERS` 3, `DATA` 1,
/// `DATA` 3. Le flux 1 est servi, le 3 est refusé sans risque, et le flux 5
/// — qui lit la table laissée par les deux blocs — est servi à son tour.
#[tokio::test]
async fn deux_flux_de_front_l_un_servi_l_autre_refuse_la_table_juste() {
    des_flux_de_front(1).await;
}

/// **À QUATRE FLUX**, comme les quatre comptes du serveur de production : trois refus, et une
/// table qui porte les entrées des trois blocs refusés.
#[tokio::test]
async fn quatre_flux_de_front_trois_refus_et_la_table_juste() {
    des_flux_de_front(3).await;
}

/// **SANS CONCURRENCE, RIEN NE CHANGE** : la même chaîne d'index, sans flux de
/// trop, est servie deux fois.
#[tokio::test]
async fn un_seul_flux_a_la_fois_reste_servi() {
    des_flux_de_front(0).await;
}

/// **UNE REQUÊTE MALFORMÉE NE CONDAMNE QUE SON FLUX** (§8.1.1) — et la
/// connexion, qui se fermait sans un mot jusqu'à la 0.2.93, continue.
#[tokio::test]
async fn une_requete_malformee_n_emporte_pas_la_connexion() {
    let Some((repertoire, adresse, arret, tache)) = monter("malformee").await else {
        return;
    };
    let mut flux = connecter(adresse).await;
    let (mut tampon, mut decodeur) = (Vec::new(), ams_proto_h2::hpack::Decoder::new());

    // Un bloc sans `:path`, qui entre pourtant une entrée dans la table : elle
    // doit y être pour la requête suivante.
    let mut bloc = debut_post();
    champ_indexe(b"content-type", b"application/json", &mut bloc);
    let mut sortie = preambule();
    sortie.extend_from_slice(&headers_sans_fin(1, &bloc));
    sortie.extend_from_slice(&donnees_finales(1, IDENTIFIANTS));
    let mut bloc = debut_post();
    champ(b":path", b"/v1/tokens", &mut bloc);
    par_index(62, &mut bloc); // `content-type`, du bloc malformé
    sortie.extend_from_slice(&headers_sans_fin(3, &bloc));
    sortie.extend_from_slice(&donnees_finales(3, IDENTIFIANTS));
    flux.write_all(&sortie).await.expect("écriture");

    let mut vu = Vu::default();
    assert!(
        lire_jusqu_a(
            &mut flux,
            &mut tampon,
            &mut decodeur,
            3,
            true,
            &mut vu,
            |vu| vu.fini,
            DELAI,
        )
        .await,
        "le flux 3 doit être servi : {vu:?}"
    );
    assert_eq!(vu.annulations, [(1, PROTOCOL_ERROR)]);
    assert_eq!(vu.statut, Some(201));

    let _ = arret.send(());
    let _ = tache.await;
    let _ = std::fs::remove_dir_all(&repertoire);
}
