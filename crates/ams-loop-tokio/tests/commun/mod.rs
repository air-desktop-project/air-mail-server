// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que les tests d'intégration de cette crate se partagent.
//!
//! Monter un service chiffré demande un certificat, une politique et une remise.
//! Les recopier dans chaque fichier ferait diverger trois copies d'un même
//! montage — et la première qui divergerait serait celle qu'on ne relit plus.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use ams_guard::Source;
use ams_loop_tokio::{Delivery, DeliveryFailure};
use ams_proto_smtp::{Limits, Path as SmtpPath};
use ams_session::{Capabilities, Config, Policy, RecipientVerdict};
use rustls::ServerConfig;

// ── De quoi monter un service ───────────────────────────────────────────────

/// Le seul compte que la politique de test connaisse.
pub const COMPTE: &[u8] = b"jean";
/// Son mot de passe.
pub const SECRET: &[u8] = b"ouvre-toi";

/// N'accepte que ce que ce serveur héberge, et ne connaît qu'un compte.
pub struct NotreDomaine;

impl ams_session::Authenticator for NotreDomaine {
    /// Une comparaison de TEST, et elle n'est pas à temps constant.
    ///
    /// Une vraie politique doit l'être — voir la documentation du trait. Ici, le
    /// seul secret est dans ce fichier, et le mesurer ne rapporterait rien.
    fn authenticate(&self, credentials: &ams_sasl::Credentials<'_>) -> bool {
        credentials.authentication_identity == COMPTE && credentials.password == SECRET
    }
}

/// Une politique qui SERT SCRAM, et ne vérifie AUCUNE preuve.
///
/// # POURQUOI UNE DOUBLURE AUSSI CREUSE, ET CE QU'ELLE PROUVE QUAND MÊME
///
/// Le banc qui l'emploie n'éprouve qu'UNE chose : que les octets de liaison que
/// le serveur tire de SA connexion TLS sont les mêmes que ceux que le client
/// tire de la SIENNE. L'arithmétique de SCRAM — PBKDF2, les trois clés, la
/// comparaison — est déjà couverte à 100 % chez `ams-sasl`, `ams-auth` et
/// `ams-session` ; la refaire ici n'éprouverait qu'une seconde copie.
///
/// **ET C'EST LA SESSION QUI VÉRIFIE LA LIAISON, PAS LA POLITIQUE** : elle le
/// fait AVANT d'appeler `scram_final`. Une politique qui accepte tout laisse
/// donc la liaison seule décider du verdict — ce qui est exactement le point de
/// mesure qu'on veut.
#[allow(dead_code)]
pub struct QuiLieLeCanal;

#[allow(dead_code)]
impl ams_session::Authenticator for QuiLieLeCanal {
    fn scram_first(
        &self,
        client_first: &[u8],
        sortie: &mut [u8],
    ) -> Option<ams_session::ScramFirst> {
        let lu = ams_sasl::parse_client_first(client_first).ok()?;
        let mut message = std::vec::Vec::from(&b"r="[..]);
        message.extend_from_slice(lu.nonce);
        message.extend_from_slice(b"noncedeserveur,s=BQUFBQUFBQUFBQUFBQUFBQ==,i=4096");
        sortie.get_mut(..message.len())?.copy_from_slice(&message);
        Some(ams_session::ScramFirst {
            ecrits: message.len(),
            debut_bare: client_first.len().saturating_sub(lu.bare.len()),
            gs2: lu.gs2,
        })
    }

    fn scram_final(
        &self,
        _bare: &[u8],
        _first: &[u8],
        _client_final: &[u8],
        sortie: &mut [u8],
    ) -> Option<usize> {
        // Une signature de serveur bien formée, et fausse : ce banc ne mesure
        // pas les preuves.
        let dit = b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        sortie.get_mut(..dit.len())?.copy_from_slice(dit);
        Some(dit.len())
    }
}

impl Policy for QuiLieLeCanal {
    fn accepts_recipient(
        &self,
        _forward_path: &SmtpPath<'_>,
        _submitter: bool,
    ) -> RecipientVerdict {
        RecipientVerdict::Accept
    }
}

/// **LES TROIS RÉPONSES, ET NON DEUX.**
///
/// Cette politique d'essai rendait `Accept` pour tout `@example.com` et
/// `RelayDenied` pour le reste. Elle ne pouvait donc pas montrer ce qu'un vrai
/// serveur distingue : un domaine dont on RÉPOND, où l'adresse n'existe pas.
///
/// La différence n'est pas cosmétique — c'est l'état étendu que le rapport de
/// non-remise porte jusqu'à un être humain. `5.1.1` lui dit de relire l'adresse,
/// `5.7.1` l'envoie chercher une autorisation qui ne lui a jamais manqué.
///
/// `inconnu@` est le nom réservé à ce cas : dans un domaine servi, et connu de
/// personne.
impl Policy for NotreDomaine {
    fn accepts_recipient(&self, forward_path: &SmtpPath<'_>, _submitter: bool) -> RecipientVerdict {
        match forward_path {
            SmtpPath::Mailbox(boite) if boite.domain().as_bytes() == b"example.com" => {
                match boite.local_part().as_bytes() {
                    b"inconnu" => RecipientVerdict::RejectPermanent,
                    _ => RecipientVerdict::Accept,
                }
            }
            _ => RecipientVerdict::RelayDenied,
        }
    }
}

/// Une remise qui ne garde rien : ces tests parlent du chiffrement.
pub struct Neant;

impl Delivery for Neant {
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

pub const PAIR: Source = Source::V4([127, 0, 0, 1]);

pub fn config(starttls: bool, auth: bool) -> Config<'static> {
    Config::new(b"mail.example.com", 100, 10_485_760, Limits::DEFAULT)
        .expect("configurable")
        .with_capabilities(Capabilities {
            starttls,
            auth,
            dsn: false,
        })
}

// ── Le certificat, fabriqué à la volée ──────────────────────────────────────

/// Fabrique un certificat auto-signé, en DER pour n'avoir rien à analyser.
///
/// Rien n'est versionné : une clé privée dans un dépôt, même de test, reste une
/// clé privée dans un dépôt.
pub fn certificat(repertoire: &Path) -> Option<(PathBuf, PathBuf)> {
    let cle_pem = repertoire.join("cle.pem");
    let cert = repertoire.join("cert.der");
    let cle = repertoire.join("cle.der");

    let genere = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-days", "1", "-subj", "/CN=localhost"])
        // **UN NOM ALTERNATIF, SANS QUOI AUCUN CLIENT NE VÉRIFIE CE CERTIFICAT.**
        // `webpki` — donc `rustls` — ne regarde plus le `CN` depuis longtemps :
        // RFC 6125 §6.4.4 le dit hérité, et un certificat sans `subjectAltName`
        // est refusé avant même d'être comparé. Les bancs qui ne vérifient rien
        // ne s'en apercevaient pas ; celui de la liaison de canal, si.
        .args(["-addext", "subjectAltName=DNS:localhost"])
        // **ET CE N'EST PAS UNE AUTORITÉ**, ce qu'`openssl req -x509` suppose
        // par défaut. `webpki` refuse d'employer un certificat d'autorité comme
        // certificat de serveur (`CaUsedAsEndEntity`) — à raison : les deux
        // rôles ne se confondent pas. Un vrai certificat de serveur porte
        // `CA:FALSE`, et celui-ci doit lui ressembler.
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(&cle_pem)
        .args(["-outform", "DER"])
        .arg("-out")
        .arg(&cert)
        .output()
        .ok()?;
    if !genere.status.success() {
        return None;
    }
    let convertie = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt"])
        .arg("-in")
        .arg(&cle_pem)
        .args(["-outform", "DER"])
        .arg("-out")
        .arg(&cle)
        .output()
        .ok()?;
    convertie.status.success().then_some((cert, cle))
}

/// Le répertoire de travail d'un test, et sa configuration TLS.
pub struct Materiel {
    pub repertoire: PathBuf,
    pub tls: Arc<ServerConfig>,
}

impl Drop for Materiel {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repertoire);
    }
}

/// Un prérequis d'épreuve (`openssl`, un certificat fabriqué…) qui manque.
///
/// **SOUS LINUX, L'ÉPREUVE ÉCHOUE** : `openssl` y est attendu, et un
/// `eprintln!` que libtest avale ferait passer une épreuve sautée pour une
/// épreuve réussie — en CI, un « ok » qui n'aurait rien prouvé. Ailleurs (le
/// Mac de développement), elle se saute en le disant. La même règle
/// qu'[`ecouteurs`].
#[allow(dead_code)]
pub fn prerequis<T>(valeur: Option<T>, quoi: &str) -> Option<T> {
    if valeur.is_none() {
        #[cfg(target_os = "linux")]
        panic!("{quoi} : sous Linux, ce prérequis doit être là");
        #[cfg(not(target_os = "linux"))]
        eprintln!("SAUTÉ : {quoi}.");
    }
    valeur
}

/// Monte de quoi chiffrer, ou explique pourquoi le test se saute.
pub fn materiel(nom: &str) -> Option<Materiel> {
    materiel_avec(nom, false)
}

/// Le même matériel, mais sur la configuration des ÉCOUTES DE COURRIER : TLS
/// 1.3 préféré, TLS 1.2 accepté — celle que `charger_tls` donne au SMTP et à
/// l'IMAP depuis le 2026-09-22, pour Apple Mail qui ne parle que 1.2.
#[allow(dead_code)]
pub fn materiel_ecoute_courrier(nom: &str) -> Option<Materiel> {
    materiel_avec(nom, true)
}

fn materiel_avec(nom: &str, tolere_tls12: bool) -> Option<Materiel> {
    let repertoire =
        std::env::temp_dir().join(format!("ams-starttls-{nom}-{}", std::process::id()));
    std::fs::create_dir_all(&repertoire).expect("répertoire temporaire");
    let Some((chemin_cert, chemin_cle)) = certificat(&repertoire) else {
        let _ = std::fs::remove_dir_all(&repertoire);
        return prerequis(
            None,
            &format!("`openssl` n'a pas su fabriquer de certificat pour {nom}"),
        );
    };

    let cert = rustls::pki_types::CertificateDer::from(
        std::fs::read(&chemin_cert).expect("certificat lisible"),
    );
    let cle = rustls::pki_types::PrivateKeyDer::try_from(
        std::fs::read(&chemin_cle).expect("clé lisible"),
    )
    .expect("clé PKCS#8");

    // NOTRE fournisseur, celui de `air-tls` : TLS 1.3 seul, groupe hybride en
    // tête. La boucle n'en construit aucun — elle reçoit celui-ci tout fait.
    // Les écoutes de courrier, elles, prennent le fournisseur qui tolère 1.2.
    let (fournisseur, versions): (_, &[&rustls::SupportedProtocolVersion]) = if tolere_tls12 {
        (
            air_tls::provider_tls12(&ams_tls_systeme::CRYPTOGRAPHIE),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )
    } else {
        (
            air_tls::provider(&ams_tls_systeme::CRYPTOGRAPHIE),
            &[&rustls::version::TLS13],
        )
    };
    let tls = ServerConfig::builder_with_provider(Arc::new(fournisseur))
        .with_protocol_versions(versions)
        .expect("versions servies")
        .with_no_client_auth()
        .with_single_cert(vec![cert], cle)
        .expect("certificat accepté");

    Some(Materiel {
        repertoire,
        tls: Arc::new(tls),
    })
}

// ── Un résolveur DNS de test ────────────────────────────────────────────────

/// Monte un résolveur qui répond **le même `TXT`** à toute question `TXT`, et
/// « ce nom n'existe pas » au reste.
///
/// Une politique SPF ou une clé DKIM : c'est le même enregistrement pour qui
/// répond. Et c'est tout ce qu'il faut pour éprouver un CÂBLAGE — ce que le
/// résolveur sait faire de plus (`MX`, `PTR`, reprise en TCP, réponse usurpée)
/// est éprouvé chez lui, sur un montage qui en dit bien davantage.
pub async fn resolveur_txt(texte: &'static str) -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("socket UDP");
    let adresse = socket.local_addr().expect("adresse");
    tokio::spawn(async move {
        let mut recu = vec![0_u8; 2048];
        loop {
            let Ok((lus, pair)) = socket.recv_from(&mut recu).await else {
                return;
            };
            let question = recu.get(..lus).unwrap_or_default().to_vec();
            let Some((genre, fin)) = genre_et_fin(&question) else {
                continue;
            };
            let mut reponse = Vec::new();
            reponse.extend_from_slice(question.get(..2).unwrap_or_default());
            // Réponse, récursion disponible ; `NXDOMAIN` si ce n'est pas un TXT.
            let txt = genre == 16;
            let drapeaux: u16 = if txt { 0x8180 } else { 0x8183 };
            reponse.extend_from_slice(&drapeaux.to_be_bytes());
            reponse.extend_from_slice(&1_u16.to_be_bytes());
            reponse.extend_from_slice(&u16::from(txt).to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(question.get(12..fin).unwrap_or_default());
            if txt {
                let mut donnees = Vec::new();
                for morceau in texte.as_bytes().chunks(255) {
                    donnees.push(u8::try_from(morceau.len()).expect("morceau court"));
                    donnees.extend_from_slice(morceau);
                }
                reponse.extend_from_slice(&[0xC0, 0x0C]);
                reponse.extend_from_slice(&16_u16.to_be_bytes());
                reponse.extend_from_slice(&1_u16.to_be_bytes());
                reponse.extend_from_slice(&60_u32.to_be_bytes());
                reponse.extend_from_slice(
                    &u16::try_from(donnees.len())
                        .expect("politique courte")
                        .to_be_bytes(),
                );
                reponse.extend_from_slice(&donnees);
            }
            let _ = socket.send_to(&reponse, pair).await;
        }
    });
    adresse
}

/// Le type demandé, et où finit la question.
fn genre_et_fin(message: &[u8]) -> Option<(u16, usize)> {
    let mut position = 12_usize;
    loop {
        let &longueur = message.get(position)?;
        position = position.saturating_add(1);
        if longueur == 0 {
            break;
        }
        position = position.saturating_add(usize::from(longueur));
    }
    let genre = u16::from_be_bytes([
        *message.get(position)?,
        *message.get(position.saturating_add(1))?,
    ]);
    Some((genre, position.saturating_add(4)))
}

/// Une socket qui n'écoute pas : de quoi éprouver un résolveur injoignable.
pub fn nulle_part() -> std::net::SocketAddr {
    // Le port 1 en bouclage : rien n'y écoute, et rien n'y écoutera — un port
    // privilégié qu'aucun service de test ne peut ouvrir (C10).
    "127.0.0.1:1".parse().expect("adresse")
}

/// Monte un résolveur qui répond **selon le nom demandé**.
///
/// La table associe un nom exact à un `TXT` ; tout le reste reçoit « ce nom
/// n'existe pas ». C'est ce qu'il faut dès qu'un montage pose plus d'une
/// question — DMARC en pose deux, et pas au même nom.
pub async fn resolveur_par_nom(
    table: &'static [(&'static str, &'static str)],
) -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("socket UDP");
    let adresse = socket.local_addr().expect("adresse");
    tokio::spawn(async move {
        let mut recu = vec![0_u8; 2048];
        loop {
            let Ok((lus, pair)) = socket.recv_from(&mut recu).await else {
                return;
            };
            let question = recu.get(..lus).unwrap_or_default().to_vec();
            let Some((nom, genre, fin)) = nom_genre_et_fin(&question) else {
                continue;
            };
            let texte = (genre == 16)
                .then(|| {
                    table
                        .iter()
                        .find(|(connu, _)| connu.eq_ignore_ascii_case(&nom))
                        .map(|(_, texte)| *texte)
                })
                .flatten();

            let mut reponse = Vec::new();
            reponse.extend_from_slice(question.get(..2).unwrap_or_default());
            let drapeaux: u16 = if texte.is_some() { 0x8180 } else { 0x8183 };
            reponse.extend_from_slice(&drapeaux.to_be_bytes());
            reponse.extend_from_slice(&1_u16.to_be_bytes());
            reponse.extend_from_slice(&u16::from(texte.is_some()).to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(question.get(12..fin).unwrap_or_default());
            if let Some(texte) = texte {
                let mut donnees = Vec::new();
                for morceau in texte.as_bytes().chunks(255) {
                    donnees.push(u8::try_from(morceau.len()).expect("morceau court"));
                    donnees.extend_from_slice(morceau);
                }
                reponse.extend_from_slice(&[0xC0, 0x0C]);
                reponse.extend_from_slice(&16_u16.to_be_bytes());
                reponse.extend_from_slice(&1_u16.to_be_bytes());
                reponse.extend_from_slice(&60_u32.to_be_bytes());
                reponse
                    .extend_from_slice(&u16::try_from(donnees.len()).expect("court").to_be_bytes());
                reponse.extend_from_slice(&donnees);
            }
            let _ = socket.send_to(&reponse, pair).await;
        }
    });
    adresse
}

/// Le nom demandé, son type, et où finit la question.
fn nom_genre_et_fin(message: &[u8]) -> Option<(String, u16, usize)> {
    let mut position = 12_usize;
    let mut nom = String::new();
    loop {
        let &longueur = message.get(position)?;
        position = position.saturating_add(1);
        if longueur == 0 {
            break;
        }
        let fin = position.saturating_add(usize::from(longueur));
        let etiquette = message.get(position..fin)?;
        if !nom.is_empty() {
            nom.push('.');
        }
        nom.push_str(&String::from_utf8_lossy(etiquette));
        position = fin;
    }
    let genre = u16::from_be_bytes([
        *message.get(position)?,
        *message.get(position.saturating_add(1))?,
    ]);
    Some((nom, genre, position.saturating_add(4)))
}

/// Ce qu'un résolveur de test sait répondre pour la remise sortante.
#[derive(Clone)]
pub enum Enregistrement {
    /// Un `MX` : préférence et cible. **Une cible vide est le `MX` nul**
    /// (RFC 7505), qui déclare que le domaine ne reçoit aucun courrier.
    Mx(u16, &'static str),
    /// Un `A`.
    A([u8; 4]),
    /// Un `TXT`, en une seule chaîne.
    ///
    /// MTA-STS en pose un — `_mta-sts.<domaine>` — ET demande un `A` pour
    /// `mta-sts.<domaine>` : c'est le seul montage qui ait besoin des trois
    /// genres à la fois, d'où cette variante ici plutôt qu'un troisième
    /// résolveur d'essai.
    Txt(&'static str),
    /// Un `TLSA` (genre 52), rdata déjà assemblé.
    ///
    /// Il ne peut pas être `&'static` : son condensat se calcule à partir du
    /// certificat fabriqué à la volée, et ne peut donc pas vivre dans une
    /// constante.
    Tlsa(std::vec::Vec<u8>),
    /// Le même, mais dont la RÉPONSE ne portera JAMAIS le bit `AD`.
    ///
    /// **C'EST LE CAS QUE RIEN N'ÉPROUVAIT.** §2.1 de RFC 7672 exige que le
    /// `MX` ET le `TLSA` soient authentiques. Une table entièrement signée ou
    /// entièrement non signée ne distingue pas les deux contrôles : retirer
    /// celui du `TLSA` ne faisait alors tomber aucune épreuve, ce qu'une
    /// confrontation a montré le 2026-09-07.
    ///
    /// C'est aussi l'attaque : un pair capable de forger la réponse `TLSA`
    /// seule — sans toucher au `MX` — retirerait la protection.
    TlsaNonSigne(std::vec::Vec<u8>),
    /// La question `TLSA` sur ce nom ÉCHOUE : le résolveur rend `SERVFAIL`.
    ///
    /// C'est ce qu'un résolveur valideur rend d'une réponse « bogus », et ce
    /// qu'un tiers sur le chemin peut provoquer. §2.1.2 de RFC 7672 : le
    /// serveur ne doit alors pas recevoir le message.
    TlsaEnPanne,
}

/// Monte un résolveur qui répond des `MX` et des `A`.
///
/// C'est ce qu'il faut pour éprouver la remise sortante : trouver le serveur
/// d'un domaine demande les deux, et la moitié des décisions se prend sur ce
/// que le DNS a dit — ou n'a pas dit.
pub async fn resolveur_courrier(
    table: &'static [(&'static str, Enregistrement)],
) -> std::net::SocketAddr {
    resolveur_courrier_signe(
        std::vec::Vec::from_iter(
            table
                .iter()
                .map(|(nom, valeur)| ((*nom).to_owned(), valeur.clone())),
        ),
        false,
    )
    .await
}

/// Le même, mais dont la table se possède ET dont les réponses peuvent porter
/// le bit `AD`.
///
/// **DANE EXIGE LES DEUX** : un `MX` authentique et un `TLSA` authentique
/// (§2.1 de RFC 7672). Un résolveur d'essai qui ne saurait pas poser ce bit ne
/// pourrait éprouver que la moitié de la décision — celle qui refuse.
pub async fn resolveur_courrier_signe(
    table: std::vec::Vec<(std::string::String, Enregistrement)>,
    authentique: bool,
) -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("socket UDP");
    let adresse = socket.local_addr().expect("adresse");
    tokio::spawn(async move {
        let mut recu = vec![0_u8; 2048];
        loop {
            let Ok((lus, pair)) = socket.recv_from(&mut recu).await else {
                return;
            };
            let question = recu.get(..lus).unwrap_or_default().to_vec();
            let Some((nom, genre, fin)) = nom_genre_et_fin(&question) else {
                continue;
            };
            let trouves: Vec<&Enregistrement> = table
                .iter()
                .filter(|(connu, _)| connu.eq_ignore_ascii_case(&nom))
                .map(|(_, valeur)| valeur)
                .filter(|valeur| match valeur {
                    Enregistrement::Mx(_, _) => genre == 15,
                    Enregistrement::A(_) => genre == 1,
                    Enregistrement::Txt(_) => genre == 16,
                    Enregistrement::Tlsa(_)
                    | Enregistrement::TlsaNonSigne(_)
                    | Enregistrement::TlsaEnPanne => genre == 52,
                })
                .collect();

            let mut reponse = Vec::new();
            reponse.extend_from_slice(question.get(..2).unwrap_or_default());
            // Le bit `AD` est le 0x0020 des drapeaux (§3.2.3 de RFC 4035).
            //
            // **UN SEUL ENREGISTREMENT SUFFIT À LE RETIRER.** Une réponse porte
            // `AD` ou ne le porte pas ; elle ne le porte pas à moitié.
            let non_signe = trouves
                .iter()
                .any(|valeur| matches!(valeur, Enregistrement::TlsaNonSigne(_)));
            let signe: u16 = if authentique && !non_signe { 0x0020 } else { 0 };
            let en_panne = trouves
                .iter()
                .any(|valeur| matches!(valeur, Enregistrement::TlsaEnPanne));
            // `SERVFAIL` (rcode 2), sans réponse.
            let trouves: Vec<&Enregistrement> = if en_panne { Vec::new() } else { trouves };
            let drapeaux: u16 = if en_panne {
                0x8182
            } else if trouves.is_empty() {
                0x8183 | signe
            } else {
                0x8180 | signe
            };
            reponse.extend_from_slice(&drapeaux.to_be_bytes());
            reponse.extend_from_slice(&1_u16.to_be_bytes());
            reponse.extend_from_slice(&u16::try_from(trouves.len()).unwrap_or(0).to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(&0_u16.to_be_bytes());
            reponse.extend_from_slice(question.get(12..fin).unwrap_or_default());
            for valeur in trouves {
                let (kind, donnees) = match valeur {
                    Enregistrement::Mx(preference, cible) => {
                        let mut rdata = Vec::from(preference.to_be_bytes());
                        rdata.extend_from_slice(&nom_dns(cible));
                        (15_u16, rdata)
                    }
                    Enregistrement::A(octets) => (1_u16, Vec::from(&octets[..])),
                    Enregistrement::Txt(texte) => {
                        // Une chaîne de caractères DNS porte sa longueur devant.
                        let mut rdata = Vec::new();
                        rdata.push(u8::try_from(texte.len()).expect("chaîne courte"));
                        rdata.extend_from_slice(texte.as_bytes());
                        (16_u16, rdata)
                    }
                    Enregistrement::Tlsa(rdata) | Enregistrement::TlsaNonSigne(rdata) => {
                        (52_u16, rdata.clone())
                    }
                    // Écartée plus haut : une panne ne rend aucune réponse.
                    Enregistrement::TlsaEnPanne => continue,
                };
                reponse.extend_from_slice(&[0xC0, 0x0C]);
                reponse.extend_from_slice(&kind.to_be_bytes());
                reponse.extend_from_slice(&1_u16.to_be_bytes());
                reponse.extend_from_slice(&60_u32.to_be_bytes());
                reponse
                    .extend_from_slice(&u16::try_from(donnees.len()).expect("court").to_be_bytes());
                reponse.extend_from_slice(&donnees);
            }
            let _ = socket.send_to(&reponse, pair).await;
        }
    });
    adresse
}

/// Écrit un nom en étiquettes. Une chaîne vide donne la racine — le `MX` nul.
fn nom_dns(nom: &str) -> Vec<u8> {
    let mut octets = Vec::new();
    for etiquette in nom.split('.').filter(|part| !part.is_empty()) {
        octets.push(u8::try_from(etiquette.len()).expect("étiquette courte"));
        octets.extend_from_slice(etiquette.as_bytes());
    }
    octets.push(0);
    octets
}

// ── Des serveurs de courrier d'épreuve, pour la remise sortante ─────────────

/// Une remise qui garde ce qu'elle reçoit.
#[derive(Clone, Default)]
pub struct Cahier(pub Arc<std::sync::Mutex<Vec<u8>>>);

impl Cahier {
    /// Ce serveur n'a-t-il rien reçu ?
    pub fn vide(&self) -> bool {
        self.0.lock().expect("verrou").is_empty()
    }
}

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

/// Sert SMTP sur un écouteur déjà ouvert, et rend ce qu'il a reçu.
///
/// `chiffrement` à `None` : le serveur n'annonce pas `STARTTLS`.
pub fn servir(
    ecouteur: tokio::net::TcpListener,
    chiffrement: Option<Arc<ServerConfig>>,
) -> (std::net::SocketAddr, Cahier) {
    let adresse = ecouteur.local_addr().expect("adresse");
    let cahier = Cahier::default();
    let sien = cahier.clone();
    tokio::spawn(async move {
        while let Ok((mut flux, _)) = ecouteur.accept().await {
            let garde = ams_loop_tokio::SharedGuard::new(4, ams_guard::Thresholds::DEFAULT);
            let mut remise = sien.clone();
            let service = ams_loop_tokio::Service {
                config: Config::new(b"mx.eux.test", 100, 10_485_760, Limits::DEFAULT)
                    .expect("configurable")
                    .with_capabilities(Capabilities {
                        starttls: chiffrement.is_some(),
                        auth: false,
                        dsn: false,
                    }),
                guard: &garde,
                timeouts: ams_loop_tokio::Timeouts::default(),
                tls: chiffrement.as_ref().map(Arc::clone),
                spf: None,
                dkim: None,
                dmarc: None,
                reports: None,
            };
            let _ = ams_loop_tokio::serve_connection(
                &mut flux,
                &service,
                NotreDomaine,
                &mut remise,
                PAIR,
            )
            .await;
        }
    });
    (adresse, cahier)
}

/// Ouvre un écouteur par adresse de la boucle locale, TOUS AU MÊME PORT.
///
/// Le remetteur n'a qu'un port (`Relay::with_port`) : ce sont les adresses que
/// le DNS d'épreuve rend qui distinguent les serveurs. Rend `None` là où une
/// adresse ne s'ouvre pas — la boucle locale de macOS n'a que `127.0.0.1` par
/// défaut — et l'épreuve se saute en le disant. **Sauf sous Linux**, où elle
/// échoue : c'est ce qui fait qu'un « ok » de la CI prouve qu'elle a tourné.
pub async fn ecouteurs(adresses: &[[u8; 4]]) -> Option<(u16, Vec<tokio::net::TcpListener>)> {
    let (premiere, autres) = adresses.split_first()?;
    'essai: for _ in 0..8 {
        let tete = tokio::net::TcpListener::bind((std::net::Ipv4Addr::from(*premiere), 0))
            .await
            .ok()?;
        let port = tete.local_addr().ok()?.port();
        let mut ouverts = vec![tete];
        for adresse in autres {
            match tokio::net::TcpListener::bind((std::net::Ipv4Addr::from(*adresse), port)).await {
                Ok(ecouteur) => ouverts.push(ecouteur),
                // Le port est pris ailleurs : on en essaie un autre.
                Err(erreur) if erreur.kind() == std::io::ErrorKind::AddrInUse => continue 'essai,
                Err(erreur) => {
                    // Sous Linux, toute `127/8` est la boucle locale : une
                    // adresse qui ne s'ouvre pas y est une faute du montage, et
                    // l'épreuve ÉCHOUE plutôt que de se sauter. Sinon, un « ok »
                    // en CI ne prouverait pas qu'elle a tourné.
                    #[cfg(target_os = "linux")]
                    panic!(
                        "`{}` ne s'ouvre pas ({erreur}) : sous Linux, elle le doit",
                        std::net::Ipv4Addr::from(*adresse)
                    );
                    #[cfg(not(target_os = "linux"))]
                    {
                        eprintln!(
                            "SAUTÉ : `{}` ne s'ouvre pas ({erreur}).",
                            std::net::Ipv4Addr::from(*adresse)
                        );
                        return None;
                    }
                }
            }
        }
        return Some((port, ouverts));
    }
    panic!("aucun port libre sur toutes les adresses demandées, en huit essais");
}
