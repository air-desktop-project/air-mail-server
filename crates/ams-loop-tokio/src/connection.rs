//! Le pilote d'une connexion : il lit, il écrit, il n'décide de rien.

use core::time::Duration;
use std::sync::Arc;

use ams_guard::{Event as GuardEvent, Source, Verdict};
use ams_mime::{AUTHRES_MAX, AUTHRES_RESERVE, RECEIVED_MAX, RETURN_PATH_MAX};
use ams_proto_smtp::{ChunkEvent, DataEvent};
use ams_session::{
    Action, Config, DataOutcome, Identity as SpfIdentity, Mecanisme, Policy, RECEIVED_SPF_MAX,
    SenderDomain, SenderPolicy, SmtpSession,
};
use ams_spf::Verdict as SpfVerdict;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::dkim::{DkimChecker, DkimStream, DkimVerdict};
use crate::dmarc::{Authenticated, DmarcChecker, DmarcResult, DmarcVerdict};
use crate::journal::{Chiffrement, Compte};
use crate::reports::{FailureObservation, Observation, ReportSpool, SignatureVue, SpfVu};
use crate::{Delivery, DeliveryFailure, Error, Origin, SenderChecker, SharedGuard};
use ams_dmarc::Policy as DmarcPolicy;
use ams_dmarc::Verdict as DmarcVerdict2;
use ams_dmarc::report::aggregate::{DkimAuthResult, SpfAuthResult, SpfScope};
use std::string::String;

/// Combien de lignes une réponse peut compter au plus.
///
/// L'`EHLO` est la plus longue : domaine, `SIZE`, `STARTTLS`, `AUTH`.
const REPLY_LINES_MAX: usize = 4;

/// Les délais au-delà desquels un pair silencieux est abandonné.
///
/// # Ils appartiennent à la boucle, pas à la session
///
/// Une machine à états qui n'attend jamais n'a pas d'horloge à consulter. Le temps
/// n'existe qu'ici, à l'endroit où l'on attend vraiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Attente d'une ligne de commande.
    ///
    /// La RFC 5321 §4.5.3.2 recommande cinq minutes entre deux commandes.
    pub command: Duration,
    /// Attente d'un morceau de message.
    pub data: Duration,
    /// Attente de la poignée de main TLS, une fois le `220` envoyé.
    ///
    /// **Il est plus court que les autres, et c'est délibéré.** Une poignée de
    /// main est un échange fixe entre deux programmes : rien ne s'y compose, rien
    /// n'y est tapé. Sans ce délai, un pair qui dirait `STARTTLS` puis se
    /// tairait garderait une place de connexion pour toujours — un déni de
    /// service à une ligne, et gratuit.
    pub handshake: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            command: Duration::from_secs(300),
            data: Duration::from_secs(600),
            handshake: Duration::from_secs(60),
        }
    }
}

/// Comment une connexion s'est terminée.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Outcome {
    /// Servie jusqu'à son terme.
    #[default]
    Served,
    /// Le pair était banni : **rien ne lui a été dit**.
    ///
    /// Pas même une bannière. Répondre confirmerait qu'il y a un serveur ici, et
    /// le texte du refus lui apprendrait qu'il est banni plutôt que hors service
    /// — deux renseignements qu'on n'a aucune raison de lui offrir.
    Banned,
    /// Le débit du pair dépassait le seuil : il a reçu un `421` et la fermeture.
    Throttled,
    /// Le pair avait déjà envoyé autre chose derrière son `STARTTLS`.
    ///
    /// Voir [`serve_connection`] : ces octets-là ne seront jamais exécutés.
    Injected,
}

/// Ce qu'une connexion a produit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// Lignes de commande traitées.
    pub commands: u64,
    /// Messages remis avec succès.
    pub messages: u64,
    /// La connexion a-t-elle été chiffrée ?
    pub tls: bool,
    /// Le pair s'est-il authentifié ?
    pub authenticated: bool,
    /// Comment elle s'est terminée.
    pub outcome: Outcome,
    /// Ce que les signatures DKIM ont donné.
    pub dkim: DkimTally,
    /// Ce que DMARC a conclu.
    pub dmarc: DmarcTally,
    /// Ce que TLS a négocié, si la connexion a été chiffrée.
    ///
    /// **Il ne se déduit pas de [`Summary::tls`]** : une poignée de main peut
    /// aboutir sans que `rustls` rende la version ou la suite.
    pub chiffrement: Option<Chiffrement>,
    /// Sous quel mécanisme le pair s'est authentifié, s'il l'a fait.
    pub mecanisme: Option<Mecanisme>,
    /// Le compte au nom duquel il a parlé, prêt à écrire au journal.
    pub compte: Compte,
}

/// Le compte des verdicts DMARC d'une connexion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DmarcTally {
    /// Messages dont un mécanisme s'alignait.
    pub pass: u32,
    /// Messages dont aucun ne s'alignait.
    pub fail: u32,
    /// Domaines qui ne publient pas de politique.
    pub no_policy: u32,
    /// Politiques qu'on n'a pas pu résoudre.
    pub temp_error: u32,
    /// Messages dont le `From:` est illisible ou multiple.
    pub unusable: u32,
    /// Messages auxquels la politique a été **appliquée**.
    pub applied: u32,
}

/// Le compte des verdicts DKIM d'une connexion.
///
/// # Un compte, et pas la liste
///
/// Le résumé d'une connexion est `Copy` — il traverse la boucle sans allouer —
/// et une liste de domaines ne l'est pas. Ce qu'un journal veut à ce niveau,
/// c'est de savoir COMBIEN ; ce que DMARC voudra, ce sont les résultats
/// eux-mêmes, et il les prendra là où ils sont produits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DkimTally {
    /// Signatures vraies.
    pub pass: u32,
    /// Signatures fausses. **Ce n'est pas « messages faux »** : une liste de
    /// diffusion qui ajoute un pied de page casse une signature honnête.
    pub fail: u32,
    /// Clés qu'on n'a pas pu résoudre.
    pub temp_error: u32,
    /// Signatures, clés ou algorithmes irrecevables.
    pub perm_error: u32,
}

/// Ce qu'un service apporte à CHACUNE de ses connexions.
///
/// # Pourquoi une structure plutôt que des paramètres
///
/// Ces quatre-là ne varient pas d'une connexion à l'autre : ce sont les réglages
/// du service. Ce qui varie — le flux, la politique, la remise, la source — reste
/// en paramètres. La coupure n'est pas cosmétique : elle dit lesquelles de ces
/// valeurs une seconde boucle (celle d'Air) devra elle aussi recevoir telles
/// quelles.
///
/// Pas de `Debug` : le garde n'en a pas, et lui en donner un imprimerait sur
/// demande la table des sources vues — un renseignement qui n'a rien à faire
/// dans une trace.
#[derive(Clone)]
pub struct Service<'a> {
    /// Ce que la session annonce et refuse.
    pub config: Config<'a>,
    /// Le garde anti-flooding (C8), partagé par toutes les connexions.
    pub guard: &'a SharedGuard,
    /// Les délais.
    pub timeouts: Timeouts,
    /// De quoi chiffrer, si le service sait le faire.
    ///
    /// **`Some` sans `capabilities().starttls` ne chiffre jamais rien** : la
    /// session n'annonce pas l'extension, donc aucun pair ne la demande. Ce n'est
    /// pas refusé — un port de soumission implicite pourrait un jour s'en servir
    /// autrement — mais c'est un service en clair, et il vaut mieux le lire ici
    /// que le découvrir sur le fil.
    ///
    /// L'inverse, lui, est refusé : annoncer `STARTTLS` sans matériel TLS ferait
    /// mentir la bannière, et [`serve_connection`] rend alors
    /// [`Error::CapabilityNotSupported`] avant d'ouvrir la bouche.
    ///
    /// La boucle ne construit **aucun** fournisseur cryptographique : celui-ci
    /// vient de `air-tls`, et l'appelant l'apporte tout fait. C'est ce qui garde
    /// C4 et C14 à un seul endroit du dépôt.
    pub tls: Option<Arc<ServerConfig>>,
    /// De quoi vérifier l'expéditeur (C9), si le service sait le faire.
    ///
    /// **`None` avec une politique d'expéditeur qui n'est pas
    /// [`SenderPolicy::Ignore`] fait échouer l'ouverture** : la session
    /// demanderait une vérification que personne ne conduirait, et attendrait
    /// une réponse qui ne viendrait pas. Le dire au démarrage vaut mieux que de
    /// le découvrir sur le premier `MAIL FROM:`.
    pub spf: Option<SenderChecker>,
    /// De quoi vérifier les signatures DKIM (C9), si le service sait le faire.
    ///
    /// `None` ne refuse rien : DKIM ne décide d'aucun message, et un service qui
    /// ne le vérifie pas sert exactement comme avant. C'est la différence avec
    /// [`Service::spf`], dont la session ATTEND une réponse.
    pub dkim: Option<DkimChecker>,
    /// De quoi évaluer DMARC (C9), si le service sait le faire.
    ///
    /// **C'est le seul de ces trois-là qui peut REFUSER un message** — et
    /// seulement quand le domaine du `From:` le demande.
    pub dmarc: Option<DmarcChecker>,
    /// Où consigner ce qu'on rapportera aux domaines qui le demandent.
    ///
    /// `None` ne refuse rien et ne change aucun verdict : un serveur qui ne
    /// rapporte pas sert exactement comme avant. Il laisse simplement les
    /// domaines qu'il protège durcir leur politique à l'aveugle.
    pub reports: Option<Arc<ReportSpool>>,
}

/// Ce qui survit à la montée en chiffrement.
///
/// Les tampons et le résumé traversent la poignée de main ; le flux, lui, change
/// de type. C'est toute la raison d'être de cette structure.
struct Etat<'f> {
    /// Ce que la connexion a produit, et ce que le registre en retiendra —
    /// tenu par l'APPELANT, pour survivre à une connexion interrompue.
    faits: &'f mut Faits,
    lecture: Vec<u8>,
    rempli: usize,
    sortie: Vec<u8>,
    /// Le message qui arrive par morceaux, s'il y en a un.
    ///
    /// # POURQUOI IL VIT ICI ET NON DANS UNE VARIABLE LOCALE
    ///
    /// Un message de `DATA` tient dans un appel : on ouvre la remise, on lit
    /// jusqu'au point, on conclut. Un message de `BDAT` traverse PLUSIEURS
    /// commandes — un appel par morceau — et ce qui s'accumule entre eux (la
    /// remise ouverte, le condensat DKIM en cours, un échec déjà survenu) ne
    /// peut pas vivre sur la pile de l'un d'eux.
    message: Option<EnCours>,
    /// La bannière reste-t-elle à écrire ?
    ///
    /// **VRAI SUR UN PORT À TLS IMPLICITE, ET LÀ SEULEMENT.** En `STARTTLS`, la
    /// bannière part en clair avant toute poignée de main ; en implicite, il n'y
    /// a pas d'« avant », et elle attend le chiffrement.
    ///
    /// Un drapeau plutôt qu'une déduction : lire l'état de la session pour
    /// savoir si l'on a déjà parlé ferait dépendre d'un détail interne une
    /// décision qui appartient à l'ÉCOUTE.
    banniere_due: bool,
}

/// Ce qu'un message accumule pendant qu'il arrive.
struct EnCours {
    /// La remise a-t-elle échoué, et comment ?
    ///
    /// **Un échec n'arrête pas la lecture** : les octets sont annoncés, et ne
    /// pas les consommer laisserait la queue du morceau se faire lire comme des
    /// commandes.
    echec: Option<DeliveryFailure>,
    /// La grammaire a-t-elle refusé le message ?
    refuse: bool,
    /// Le suivi DKIM, quand il y a quelque chose à vérifier.
    flux: Option<DkimStream>,
}

impl<'f> Etat<'f> {
    fn neuf(config: &Config<'_>, faits: &'f mut Faits) -> Self {
        // Le tampon de LECTURE est borné par la borne de commande, plus un octet :
        // quand il se remplit sans CRLF, la ligne dépasse forcément la borne, et la
        // session répond « 500 Line too long » d'elle-même. La boucle n'a donc aucune
        // décision de protocole à prendre pour cela — et rien ne peut croître sans
        // fin en attendant un CRLF qui ne vient pas.
        let capacite = config.limits().max_command_octets.saturating_add(1);
        Self {
            faits,
            lecture: vec![0_u8; capacite],
            rempli: 0,
            message: None,
            // FAUX PAR DÉFAUT : le mode `STARTTLS` écrit sa bannière en clair,
            // avant tout. Seul le mode implicite la doit encore.
            banniere_due: false,
            sortie: vec![
                0_u8;
                config
                    .limits()
                    .max_reply_octets
                    .saturating_mul(REPLY_LINES_MAX)
            ],
        }
    }
}

/// Pourquoi le pilote a rendu la main.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etape {
    /// La connexion est finie ; il n'y a plus rien à faire.
    Terminee,
    /// Le pair a demandé le chiffrement, et le `220` est parti.
    Chiffrement,
}

/// Ce qu'un `DATA` laisse derrière lui.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suite {
    /// Le message est remis, et la conversation continue.
    Remis,
    /// Il ne l'est pas, et la conversation continue aussi.
    NonRemis,
    /// Il a été refusé AVANT SA FIN : la connexion se ferme.
    Interrompue,
}

/// Sert une connexion jusqu'à sa fin.
///
/// # Cette fonction ne connaît aucun protocole
///
/// Elle lit des octets, les donne à la session, écrit ce que la session rend, et
/// exécute l'action demandée. Le seul « choix » qu'elle fait est de fermer quand
/// la session le dit. Tout ce qui décide vit dans `ams-session` et
/// `ams-proto-smtp`.
///
/// C'est ce qui permet d'en écrire une seconde pour Air sans rien réécrire
/// d'autre — et c'est ce que C1 achète.
///
/// # `STARTTLS` : le même pilote, deux fois, sur deux flux différents
///
/// La montée en chiffrement ne change rien à la conversation — elle change le
/// tuyau. Le pilote est donc rejoué **tel quel** au-dessus du flux TLS, avec la
/// même session, les mêmes tampons et le même résumé. La session, elle, se remet
/// à zéro (RFC 3207 §4.2) : ce qu'un pair a dit en clair ne compte plus, et il
/// doit se renommer par un nouvel `EHLO`.
///
/// # Ce qu'un pair envoie derrière son `STARTTLS` n'est JAMAIS exécuté
///
/// Un client conforme attend le `220` avant de parler (RFC 3207 §4). Celui qui
/// écrit `STARTTLS\r\nMAIL FROM:...\r\n` d'un seul trait fait autre chose : il
/// dépose des commandes en clair dans un tampon, en pariant qu'elles y seront
/// encore après la poignée de main — et qu'elles passeront alors pour siennes,
/// dites sous chiffrement. C'est la faille de 2011 (CVE-2011-0411), et elle a
/// touché à peu près tout le monde.
///
/// Ici, le tampon **n'est pas vidé en silence** : le pair reçoit un `421` à la
/// place de son `220`, la connexion se ferme sans chiffrer, et le garde en est
/// averti — c'est une trame invalide au sens de C8, parce qu'aucun client
/// honnête ne fait cela par accident.
///
/// # Un pair qui parle encore quand on ferme peut perdre la dernière réponse
///
/// Quand la connexion se ferme alors que le pair vient d'écrire, TCP jette la
/// connexion (`RST`) au lieu de la clore proprement, et ce qui restait dans le
/// tampon de réception du pair est perdu — y compris le `421` qui explique le
/// refus. Vider ce qui reste avant de fermer l'éviterait, au prix d'une place de
/// connexion tenue plus longtemps par un pair hostile. Le choix n'est pas
/// tranché ; le comportement est celui-ci, et il est écrit plutôt que découvert.
///
/// # Errors
///
/// [`Error::CapabilityNotSupported`] si `service` annonce une extension que cette
/// boucle ne sait pas conduire, ou `STARTTLS` sans matériel TLS ;
/// [`Error::Timeout`], [`Error::Io`] ou [`Error::Session`].
pub async fn serve_connection<S, P, D>(
    stream: &mut S,
    service: &Service<'_>,
    policy: P,
    delivery: &mut D,
    source: Source,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    serve_connection_with(stream, service, policy, delivery, source, TlsMode::StartTls).await
}

/// Le mode TLS d'une écoute.
///
/// # DEUX PORTS, DEUX FAÇONS D'ARRIVER AU MÊME CHIFFREMENT
///
/// RFC 8314 §3 les nomme et les compare. `STARTTLS` parle en clair, annonce
/// l'extension, et le pair demande la bascule ; le TLS implicite fait la
/// poignée de main **avant le premier octet de protocole**, si bien qu'il n'y a
/// ni annonce ni bascule.
///
/// **CE N'EST PAS UN DÉTAIL DE TRANSPORT.** Sur un port implicite, écrire une
/// bannière en clair enverrait au client des octets qu'il lit comme le début
/// d'une poignée de main — il ne verrait pas un serveur poli, il verrait une
/// erreur de protocole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// On parle en clair, et le pair demande le chiffrement (RFC 3207).
    ///
    /// C'est le mode du `25`, où un pair qui ne sait pas chiffrer doit pouvoir
    /// remettre quand même — et du `587`, où l'authentification est de toute
    /// façon refusée hors chiffrement (C6).
    StartTls,
    /// La poignée de main a lieu AVANT le premier octet (RFC 8314 §3).
    ///
    /// C'est le mode du `465`. **Il exige un certificat** : un port qui promet
    /// le chiffrement d'emblée ne peut pas se rabattre en clair, puisque le
    /// client attend déjà une poignée de main.
    Implicit,
}

/// Sert une connexion SMTP, dans le mode TLS de son écoute.
///
/// # Errors
///
/// Comme [`serve_connection`], plus [`Error::CapabilityNotSupported`] si le mode
/// implicite est demandé sans matériel TLS.
pub async fn serve_connection_with<S, P, D>(
    stream: &mut S,
    service: &Service<'_>,
    policy: P,
    delivery: &mut D,
    source: Source,
    mode: TlsMode,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    servir(stream, service, policy, delivery, source, None, mode).await
}

/// Sert une connexion comme [`serve_connection_with`], en disant au registre
/// de réception d'où elle vient et où elle arrive (0.2.44).
///
/// # Errors
///
/// Celles de [`serve_connection_with`].
pub async fn serve_connection_from<S, P, D>(
    stream: &mut S,
    service: &Service<'_>,
    policy: P,
    delivery: &mut D,
    pair: std::net::SocketAddr,
    ecoute: std::net::SocketAddr,
    mode: TlsMode,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // **UNE ADRESSE IPv4 VUE PAR UNE ÉCOUTE IPv6 RESTE UNE ADRESSE IPv4.** Sur
    // `[::]`, un pair IPv4 arrive en `::ffff:a.b.c.d` : le garder tel quel
    // ferait échouer les `ip4:` de SPF — donc DMARC — et rangerait TOUS les
    // pairs IPv4 dans un seul bloc `/64` du garde. La 0.2.44 l'a fait, 52
    // secondes en production ; `source_de` est la conversion de toujours.
    let (pair, ecoute) = adresses_canoniques(pair, ecoute);
    servir(
        stream,
        service,
        policy,
        delivery,
        crate::server::source_de(pair),
        Some((pair, ecoute)),
        mode,
    )
    .await
}

/// Le pair et l'écoute, une adresse IPv4 « mappée » rendue à sa forme IPv4.
fn adresses_canoniques(
    pair: std::net::SocketAddr,
    ecoute: std::net::SocketAddr,
) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let canonique = |adresse: std::net::SocketAddr| {
        std::net::SocketAddr::new(adresse.ip().to_canonical(), adresse.port())
    };
    (canonique(pair), canonique(ecoute))
}

/// Le corps commun : la conversation, puis — si la remise tient un registre —
/// le constat de la session.
async fn servir<S, P, D>(
    stream: &mut S,
    service: &Service<'_>,
    policy: P,
    delivery: &mut D,
    source: Source,
    adresses: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
    mode: TlsMode,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // **UN BANNI NE COÛTE AUCUNE QUESTION AU DNS** : il n'aura rien, et ses
    // tentatives ne feraient qu'user le résolveur. Demander son avis au garde
    // ne nourrit pas ses compteurs.
    let banni = matches!(service.guard.verdict(source), Verdict::Banned { .. });
    let consigne = delivery.keeps_register() && !banni;
    let mut faits = Faits::neuf(source, adresses, consigne, service);
    let issue = crate::pair::sous(
        source,
        crate::pair::Porte::Smtp,
        Box::pin(conduire_smtp(
            stream, service, policy, delivery, source, mode, &mut faits,
        )),
    )
    .await;
    if consigne {
        let session = faits.session(&issue).await;
        delivery.close(session);
    }
    issue
}

/// Ce que la boucle retient d'une connexion : son résumé, et ce que le
/// registre de réception en gardera.
pub(crate) struct Faits {
    resume: Summary,
    /// Le registre est-il tenu ? Faux, rien de ce qui suit ne se remplit.
    registre: bool,
    id: [u8; 16],
    ouverte: u64,
    adresse: std::net::IpAddr,
    adresses: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
    resolveur: Option<crate::resolver::Resolver>,
    /// La résolution inverse, partie dès l'acceptation.
    inverse_en_cours: Option<tokio::task::JoinHandle<ams_config::registre::Inverse>>,
    inverse: Option<ams_config::registre::Inverse>,
    /// Ce que le pair a annoncé au dernier `HELO` ou `EHLO`.
    annonce: Option<Vec<u8>>,
    /// Ce que le pair a dit de lui par `XABOUT` (0.2.45).
    presentation: Option<Vec<u8>>,
    /// Ce que ce nom vaut — résolu une fois par nom annoncé.
    salut: Option<(Vec<u8>, ams_config::registre::Salut)>,
    /// Le rang de la dernière transaction.
    numero: u32,
}

impl Faits {
    fn neuf(
        source: Source,
        adresses: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
        registre: bool,
        service: &Service<'_>,
    ) -> Self {
        let ouverte = crate::registre::maintenant_ms();
        let adresse = adresse_du_pair(source);
        let resolveur = registre
            .then(|| service.spf.as_ref().map(|spf| spf.resolver().clone()))
            .flatten();
        // **LA RÉSOLUTION INVERSE PART MAINTENANT**, en parallèle de la
        // conversation : elle sera attendue avant d'écrire le premier message.
        let inverse_en_cours = resolveur.clone().map(|resolveur| {
            tokio::spawn(async move { crate::registre::inverse(&resolveur, adresse).await })
        });
        Self {
            resume: Summary::default(),
            registre,
            id: crate::registre::identifiant(ouverte),
            ouverte,
            adresse,
            adresses,
            resolveur,
            inverse_en_cours,
            inverse: None,
            annonce: None,
            presentation: None,
            salut: None,
            numero: 0,
        }
    }

    /// La résolution inverse, attendue si elle ne l'est pas encore.
    async fn inverse(&mut self) -> ams_config::registre::Inverse {
        if let Some(en_cours) = self.inverse_en_cours.take() {
            self.inverse = Some(en_cours.await.unwrap_or_default());
        }
        self.inverse.clone().unwrap_or_default()
    }

    /// Ce que vaut le nom annoncé — résolu une fois par nom.
    async fn salut(&mut self) -> ams_config::registre::Salut {
        let Some(annonce) = self.annonce.clone() else {
            return ams_config::registre::Salut::default();
        };
        if let Some((pour, vu)) = &self.salut
            && *pour == annonce
        {
            return vu.clone();
        }
        let vu = crate::registre::salut(self.resolveur.as_ref(), &annonce, self.adresse).await;
        self.salut = Some((annonce, vu.clone()));
        vu
    }

    fn tls(&self) -> Option<ams_config::registre::Tls> {
        self.resume
            .chiffrement
            .map(|chiffrement| ams_config::registre::Tls {
                version: String::from(chiffrement.version),
                suite: String::from(chiffrement.suite),
            })
    }

    /// Le constat de la session, une fois la connexion finie.
    async fn session(&mut self, issue: &Result<Summary, Error>) -> ams_config::registre::Session {
        use ams_config::registre::IssueSession;
        let inverse = self.inverse().await;
        let salut = self.salut().await;
        let resume = self.resume;
        ams_config::registre::Session {
            id: self.id,
            ouverte: self.ouverte,
            fermee: crate::registre::maintenant_ms(),
            ecoute: self
                .adresses
                .map(|(_, ecoute)| ecoute.to_string())
                .unwrap_or_default(),
            pair: self.adresse,
            port: self.adresses.map_or(0, |(pair, _)| pair.port()),
            inverse,
            salut,
            tls: self.tls(),
            commandes: resume.commands,
            messages: resume.messages,
            authentifiee: resume.authenticated,
            mecanisme: resume
                .mecanisme
                .map(|mecanisme| String::from(mecanisme.nom()))
                .unwrap_or_default(),
            issue: match issue {
                Err(_) => IssueSession::Interrompue,
                Ok(fin) => match fin.outcome {
                    Outcome::Throttled => IssueSession::Ralentie,
                    Outcome::Injected => IssueSession::Injection,
                    Outcome::Served | Outcome::Banned => IssueSession::Servie,
                },
            },
            erreur: issue
                .as_ref()
                .err()
                .map(|erreur| ams_config::registre::borne(&erreur.to_string()).0)
                .unwrap_or_default(),
            version: String::from(env!("CARGO_PKG_VERSION")),
            presentation: self.presentation_lue(),
        }
    }

    /// Ce que le pair a dit de lui par `XABOUT`, en texte borné.
    fn presentation_lue(&self) -> String {
        self.presentation
            .as_deref()
            .map(|texte| ams_config::registre::borne_octets(texte).0)
            .unwrap_or_default()
    }
}

/// Le corps de [`serve_connection_with`], sous son pair.
async fn conduire_smtp<S, P, D>(
    stream: &mut S,
    service: &Service<'_>,
    policy: P,
    delivery: &mut D,
    source: Source,
    mode: TlsMode,
    faits: &mut Faits,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // ON REFUSE AVANT DE PARLER, pas au milieu de la conversation. Annoncer une
    // extension qu'on ne sait pas conduire reviendrait à mentir au pair dès la
    // bannière — et un serveur qui annonce `STARTTLS` puis ne chiffre pas est
    // pire qu'un serveur qui ne l'annonce pas.
    // `AUTH` ne figure plus ici : la boucle sait le conduire, parce qu'elle n'a
    // rien à en connaître — c'est la session qui décode, lit et tranche. Seul
    // `STARTTLS` exige encore quelque chose d'elle : du matériel TLS.
    // Même règle pour SPF : une session qui réclamerait une vérification que
    // personne ne conduit attendrait une réponse qui ne vient pas.
    if service.config.sender_policy() != SenderPolicy::Ignore && service.spf.is_none() {
        return Err(Error::CapabilityNotSupported);
    }
    let capacites = service.config.capabilities();
    let accepteur = match (capacites.starttls, service.tls.as_ref()) {
        (true, None) => return Err(Error::CapabilityNotSupported),
        (true, Some(configuration)) => Some(TlsAcceptor::from(Arc::clone(configuration))),
        (false, _) => None,
    };

    let mut session = SmtpSession::new(service.config, policy);
    let mut etat = Etat::neuf(&service.config, faits);

    // ON NE PARLE PAS À UN BANNI. Interroger le garde ne compte pas comme un
    // événement : demander son avis ne doit pas nourrir ses compteurs.
    //
    // **AVANT LA POIGNÉE DE MAIN, y compris en mode implicite** : une poignée de
    // main coûte du calcul asymétrique, et l'offrir à qui est déjà banni ferait
    // du bannissement une dépense plutôt qu'une économie.
    if matches!(service.guard.verdict(source), Verdict::Banned { .. }) {
        etat.faits.resume.outcome = Outcome::Banned;
        return Ok(etat.faits.resume);
    }

    if mode == TlsMode::Implicit {
        // **PAS UN OCTET EN CLAIR SUR CE PORT.** Ni bannière, ni `421` : le
        // client attend une poignée de main, et tout ce qu'on écrirait avant
        // elle serait lu comme un enregistrement TLS mal formé.
        let Some(accepteur) = accepteur else {
            return Err(Error::CapabilityNotSupported);
        };
        let mut chiffre = poignee_de_main(stream, &accepteur, service, source).await?;
        // §4.2 de RFC 3207 n'a rien à défaire ici — rien n'a été dit avant —,
        // mais c'est la MÊME entrée : la session apprend qu'elle est chiffrée,
        // cesse d'annoncer `STARTTLS`, et attend un `EHLO`. Sa phase de départ
        // est déjà « la bannière est partie », qui est exactement où l'on est.
        //
        // **LES OCTETS DE LIAISON VIENNENT D'ICI**, et d'ici seulement : la
        // session ne voit pas la connexion TLS, et c'est C1 qui le veut.
        session.on_tls_established(crate::liaison::liaison_de(chiffre.get_ref().1));
        etat.faits.resume.tls = true;
        etat.faits.resume.chiffrement = crate::journal::chiffrement_de(chiffre.get_ref().1);
        etat.banniere_due = true;
        return servir_chiffre(&mut chiffre, session, etat, service, delivery, source).await;
    }

    if matches!(
        service.guard.observe(source, GuardEvent::Connection),
        Verdict::Throttled | Verdict::Banned { .. }
    ) {
        // Le débit dépasse le seuil : on le dit, et on ferme. Le `421` vient de
        // la SESSION — une réponse fabriquée ici serait la première fuite de
        // protocole hors des crates sans entrée-sortie.
        let refus = session.unavailable(&mut etat.sortie)?;
        stream.write_all(refus).await?;
        stream.flush().await?;
        etat.faits.resume.outcome = Outcome::Throttled;
        return Ok(etat.faits.resume);
    }

    let banniere = session.greeting(&mut etat.sortie)?;
    stream.write_all(banniere).await?;
    stream.flush().await?;

    if conduire(stream, &mut session, &mut etat, service, delivery, source).await?
        == Etape::Terminee
    {
        return Ok(etat.faits.resume);
    }

    // Inatteignable : la session n'annonce `STARTTLS` que si les capacités le
    // disent, et ce cas-là exige le matériel TLS ci-dessus. Comme pour
    // `Suite::NonServie`, on rend une erreur plutôt que de faire tomber un
    // serveur sur un `unreachable!()`.
    let Some(accepteur) = accepteur else {
        return Err(Error::CapabilityNotSupported);
    };

    let mut chiffre = poignee_de_main(stream, &accepteur, service, source).await?;

    // RFC 3207 §4.2 : le serveur DOIT oublier tout ce que le pair a dit en clair.
    // C'est la session qui le fait, pas la boucle.
    session.on_tls_established(crate::liaison::liaison_de(chiffre.get_ref().1));
    etat.faits.resume.tls = true;
    etat.faits.resume.chiffrement = crate::journal::chiffrement_de(chiffre.get_ref().1);

    servir_chiffre(&mut chiffre, session, etat, service, delivery, source).await
}

/// La poignée de main, et ce qu'un échec vaut au garde.
///
/// **UN ÉCHEC EST UNE TRAME INVALIDE AU SENS DE C8** : le pair a demandé le
/// chiffrement — explicitement par `STARTTLS`, ou implicitement en se
/// connectant à ce port-là — puis n'a pas su le conduire. Un client mal
/// configuré s'en remet ; un scanner, non.
async fn poignee_de_main<'s, S>(
    stream: &'s mut S,
    accepteur: &TlsAcceptor,
    service: &Service<'_>,
    source: Source,
) -> Result<tokio_rustls::server::TlsStream<&'s mut S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match timeout(service.timeouts.handshake, accepteur.accept(&mut *stream)).await {
        Ok(Ok(flux)) => Ok(flux),
        Ok(Err(cause)) => {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            Err(Error::Io(cause))
        }
        Err(_) => {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            Err(Error::Timeout)
        }
    }
}

/// La conversation, une fois le chiffrement monté — par l'une ou l'autre voie.
async fn servir_chiffre<S, P, D>(
    chiffre: &mut S,
    mut session: SmtpSession<'_, P>,
    mut etat: Etat<'_>,
    service: &Service<'_>,
    delivery: &mut D,
    source: Source,
) -> Result<Summary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // LA BANNIÈRE PART ICI EN MODE IMPLICITE, et elle est déjà partie en clair
    // en mode `STARTTLS`. Ce qui distingue les deux, c'est `banniere_due`, que
    // l'appelant a posé — la deviner d'après l'état de la session ferait dépendre
    // d'un détail interne une décision qui appartient à l'écoute.
    if etat.banniere_due {
        let banniere = session.greeting(&mut etat.sortie)?;
        chiffre.write_all(banniere).await?;
        chiffre.flush().await?;
        // LE GARDE PARLE MAINTENANT, et pas avant : son `421` est du protocole,
        // et sur un port implicite il n'y a pas d'avant.
        if matches!(
            service.guard.observe(source, GuardEvent::Connection),
            Verdict::Throttled | Verdict::Banned { .. }
        ) {
            let refus = session.unavailable(&mut etat.sortie)?;
            chiffre.write_all(refus).await?;
            chiffre.flush().await?;
            etat.faits.resume.outcome = Outcome::Throttled;
            let _ = chiffre.shutdown().await;
            return Ok(etat.faits.resume);
        }
    }

    let etape = conduire(chiffre, &mut session, &mut etat, service, delivery, source).await?;
    // La session refuse un second `STARTTLS` (`503 TLS already active`) : ce
    // second passage ne peut plus demander de chiffrement. L'affirmation est
    // vérifiée en débogage plutôt que supposée en silence.
    debug_assert_eq!(etape, Etape::Terminee, "un second STARTTLS a été demandé");

    // `close_notify` avant de raccrocher : il dit au pair que la fin est VOULUE.
    // Sans lui, une coupure et une fin propre se ressemblent, et un pair prudent
    // doit traiter la première comme une troncature possible.
    let _ = chiffre.shutdown().await;
    Ok(etat.faits.resume)
}

/// Le pilote proprement dit : il tourne jusqu'à la fin, ou jusqu'au chiffrement.
async fn conduire<S, P, D>(
    stream: &mut S,
    session: &mut SmtpSession<'_, P>,
    etat: &mut Etat<'_>,
    service: &Service<'_>,
    delivery: &mut D,
    source: Source,
) -> Result<Etape, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    let capacite = etat.lecture.len();
    // La ligne SUIVANTE est-elle une réponse SASL plutôt qu'une commande ?
    // C'est tout ce que la boucle sait de l'authentification : ni base64, ni
    // format de `PLAIN`, ni annulation par `*`.
    let mut reponse_sasl_attendue = false;
    loop {
        // CE QUE LE PAIR A ANNONCÉ, retenu pour le registre : la session
        // l'oublie à la poignée de main, le registre veut le dernier.
        if etat.faits.registre
            && let Some(annonce) = session.announced()
            && etat.faits.annonce.as_deref() != Some(annonce)
        {
            etat.faits.annonce = Some(annonce.to_vec());
        }
        // ET CE QU'IL A DIT DE LUI par `XABOUT` — un `XABOUT` nu l'efface.
        if etat.faits.registre && etat.faits.presentation.as_deref() != session.peer_about() {
            etat.faits.presentation = session.peer_about().map(<[u8]>::to_vec);
        }
        let Some(fin_ligne) = trouver_crlf(&etat.lecture[..etat.rempli]) else {
            if etat.rempli == capacite {
                // La ligne dépasse la borne. On la donne telle quelle : la
                // session la refuse et répond, puis on ferme — un pair qui envoie
                // une commande de plus de 512 octets ne se rattrapera pas.
                let tour = session.handle(&etat.lecture[..etat.rempli], &mut etat.sortie)?;
                stream.write_all(tour.reply()).await?;
                stream.flush().await?;
                // Elle a reçu une réponse : elle compte comme les autres.
                etat.faits.resume.commands = etat.faits.resume.commands.saturating_add(1);
                return Ok(Etape::Terminee);
            }
            let lus = lire(
                stream,
                &mut etat.lecture[etat.rempli..],
                service.timeouts.command,
            )
            .await?;
            if lus == 0 {
                // Le pair a raccroché sans `QUIT`.
                return Ok(Etape::Terminee);
            }
            etat.rempli = etat.rempli.saturating_add(lus);
            continue;
        };

        let tour = if reponse_sasl_attendue {
            reponse_sasl_attendue = false;
            // SANS le `CRLF` : c'est la couche qui encadre les lignes qui les
            // décadre, et elle vient justement de le trouver. `handle`, lui,
            // reçoit la ligne entière parce que la grammaire des commandes
            // VALIDE cet encadrement (le contrebandage SMTP se joue là).
            let fin_utile = fin_ligne.saturating_sub(2);
            session.feed_auth(&etat.lecture[..fin_utile], &mut etat.sortie)?
        } else {
            session.handle(&etat.lecture[..fin_ligne], &mut etat.sortie)?
        };
        let action = tour.action();
        // **UN MESSAGE COMMENCÉ NE SURVIT PAS À SA TRANSACTION.** `RSET`, `EHLO`
        // ou un morceau refusé l'ont quittée : la remise ouverte s'abandonne
        // ici. La garder ferait du message suivant la suite de celui-ci, avec
        // ses destinataires et son origine.
        if etat.message.is_some() && !session.message_in_progress() {
            etat.message = None;
            delivery.abort();
        }
        // Le résumé porte l'état de la SESSION, pas une déduction de la boucle —
        // et il est relevé AVANT le `match`, dont plusieurs bras rendent la main.
        // Le relever après en aurait perdu la dernière valeur sur un `QUIT`.
        etat.faits.resume.authenticated = session.is_authenticated();
        // **POUR LE JOURNAL, ET RIEN D'AUTRE.** Relevés au même endroit et pour
        // la même raison : un `QUIT` rend la main depuis le `match`, et les
        // relever après perdrait le mécanisme et le compte de la connexion
        // qu'on s'apprête justement à consigner.
        etat.faits.resume.mecanisme = session.mechanism();
        etat.faits.resume.compte = session
            .submitter()
            .map_or_else(Compte::default, Compte::neuf);
        // C'EST LA SESSION QUI DIT CE QUI EST UNE FAUTE, pas le code de réponse :
        // `502` sanctionne un verbe retiré — une faute — comme un `EXPN` qu'on
        // décline, qui n'en est pas une.
        let faute = tour.peer_fault();
        let refus_de_destinataire = tour.refused_recipient();

        // Le pair a-t-il déjà envoyé autre chose derrière son `STARTTLS` ? Alors
        // il n'aura pas son `220` : voir `serve_connection`.
        if action == Action::StartTls && etat.rempli > fin_ligne {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            let refus = session.unavailable(&mut etat.sortie)?;
            stream.write_all(refus).await?;
            stream.flush().await?;
            etat.faits.resume.outcome = Outcome::Injected;
            return Ok(Etape::Terminee);
        }

        // On décale ce qui reste : plusieurs commandes peuvent tenir dans une
        // seule lecture, et les jeter obligerait le pair à les renvoyer.
        etat.lecture.copy_within(fin_ligne..etat.rempli, 0);
        etat.rempli = etat.rempli.saturating_sub(fin_ligne);

        // **TROIS ÉVÉNEMENTS, ET LE PLUS GRAVE L'EMPORTE.** Un refus de
        // destinataire est aussi une commande ; le compter comme telle SEULEMENT
        // ferait qu'une récolte passerait sous le seuil des commandes, qui est
        // dix fois plus haut. Une faute reste au-dessus de tout : c'est le seul
        // des trois qui dise que le pair a mal parlé.
        let evenement = match (faute, refus_de_destinataire) {
            (true, _) => GuardEvent::InvalidFrame,
            (false, true) => GuardEvent::RefusedRecipient,
            (false, false) => GuardEvent::Command,
        };
        // Compté AVANT de lire ce qui suit : un pair qui raccroche au milieu d'un
        // morceau refusé a fait sa faute quand même.
        let bride = matches!(
            service.guard.observe(source, evenement),
            Verdict::Throttled | Verdict::Banned { .. }
        );
        // **LES OCTETS D'UN `BDAT` REFUSÉ SE JETTENT AVANT LA RÉPONSE** (RFC 3030
        // §2). À un pair bridé, on ne lit plus rien : la connexion se ferme.
        if let Action::DiscardChunk { size } = action
            && !bride
            && !jeter_le_morceau(
                stream,
                &mut etat.lecture,
                &mut etat.rempli,
                size,
                service.timeouts.data,
            )
            .await?
        {
            return Ok(Etape::Terminee);
        }
        stream.write_all(tour.reply()).await?;
        stream.flush().await?;
        etat.faits.resume.commands = etat.faits.resume.commands.saturating_add(1);
        if bride {
            // Le pair a reçu sa réponse ; il apprend maintenant que le canal se
            // ferme. L'ordre compte : répondre d'abord, refuser ensuite.
            let refus = session.unavailable(&mut etat.sortie)?;
            stream.write_all(refus).await?;
            stream.flush().await?;
            etat.faits.resume.outcome = Outcome::Throttled;
            return Ok(Etape::Terminee);
        }

        match action {
            // Un morceau refusé est déjà jeté.
            Action::Continue | Action::DiscardChunk { .. } => {}
            Action::Close => return Ok(Etape::Terminee),
            Action::HangUp => {
                raccrocher(stream, service).await;
                return Ok(Etape::Terminee);
            }
            // La session ne peut pas répondre seule au `MAIL FROM:` : SPF veut
            // le DNS. On résout, on lui rend le verdict, et C'EST ELLE qui
            // compose la réponse — le vocabulaire de sortie reste clos.
            Action::CheckSender => {
                let verdict = verifier_l_expediteur(service, session, source).await;
                let domaine = verifier_le_domaine(service, session).await;
                let tour = session.sender_checked(verdict, domaine, &mut etat.sortie)?;
                stream.write_all(tour.reply()).await?;
                stream.flush().await?;
                if tour.action() == Action::Close {
                    return Ok(Etape::Terminee);
                }
            }
            Action::StartTls => return Ok(Etape::Chiffrement),
            // La session vient de poser son défi ; la ligne suivante y répond.
            Action::ReadAuthResponse => reponse_sasl_attendue = true,
            Action::ReceiveData => {
                match recevoir_message(stream, session, delivery, etat, service, source).await? {
                    Suite::Remis => {
                        etat.faits.resume.messages = etat.faits.resume.messages.saturating_add(1);
                    }
                    Suite::NonRemis => {}
                    Suite::Interrompue => {
                        raccrocher(stream, service).await;
                        return Ok(Etape::Terminee);
                    }
                }
            }
            Action::ReceiveChunk { size, last } => {
                let remis =
                    recevoir_morceau(stream, session, delivery, etat, service, source, size, last)
                        .await?;
                if remis {
                    etat.faits.resume.messages = etat.faits.resume.messages.saturating_add(1);
                }
            }
        }
    }
}

/// Ouvre la remise d'un message : les destinataires, la place réservée, la trace
/// SPF.
///
/// # ELLE N'A LIEU QU'UNE FOIS PAR MESSAGE, ET NON PAR MORCEAU
///
/// Un message de `BDAT` arrive en plusieurs commandes. Refaire ceci à chaque
/// morceau rouvrirait la remise — donc écrirait le message une fois par
/// morceau — et poserait autant d'en-têtes `Received-SPF` que de morceaux.
fn ouvrir_le_message<P, D>(
    session: &mut SmtpSession<'_, P>,
    delivery: &mut D,
    service: &Service<'_>,
    source: Source,
) -> EnCours
where
    P: Policy,
    D: Delivery,
{
    // LES DESTINATAIRES D'ABORD, et c'est la session qui les fournit. La boucle
    // ne voit pas les `RCPT` — elle ne connaît aucun protocole — et ne les garde
    // pas : une liste tenue ici survivrait au `RSET` qu'elle ne voit pas non
    // plus, et livrerait le message suivant aux destinataires du précédent.
    //
    // LE CHEMIN DE RETOUR D'ABORD, parce qu'il vaut pour la transaction entière
    // et non pour un destinataire : c'est à lui qu'un rapport de non-remise
    // reviendra, et une remise qui l'apprendrait après coup aurait déjà écrit
    // une entrée de file sans savoir à qui rendre compte.
    //
    // **QUI ÉCRIT, ET NON SEULEMENT « QUELQU'UN D'AUTORISÉ »** : la remise doit
    // pouvoir refuser un `From:` que ce compte-là n'a pas le droit d'affirmer.
    // C'est l'AUTHENTIFICATION qui fait la soumission, non le nom : un pair
    // authentifié sans nom retenu se déclare avec un nom vide, que la remise
    // refuse, et ne passe jamais pour du courrier en transit.
    let origine = if session.is_authenticated() {
        Origin::Submission(session.submitter().unwrap_or_default())
    } else {
        Origin::Transit
    };
    delivery.begin(session.return_path(), origine);
    // **LA PLACE DE L'EN-TÊTE `Authentication-Results` SE RÉSERVE ICI**, avant
    // le premier octet. DKIM ne se juge qu'une fois le corps entier lu, et DMARC
    // en dépend : le verdict arrivera bien après. Voir `Delivery::reserve_trace`,
    // qui dit pourquoi on réserve plutôt que de rassembler le message.
    delivery.reserve_trace(AUTHRES_RESERVE);
    // L'identifiant d'enveloppe du déposant (RFC 3461 §4.4), s'il en a donné un.
    if let Some(envid) = session.envelope_id() {
        delivery.envelope_id(envid);
    }
    let mut echec: Option<DeliveryFailure> = None;
    // **`enumerate` PLUTÔT QU'UN COMPTEUR** : le rang sert à retrouver ce que CE
    // destinataire-là a demandé, et un compteur tenu à part finirait par
    // désigner le voisin.
    for (rang, adresse) in session.recipients().enumerate() {
        if let Err(cause) = delivery.add_recipient(adresse) {
            echec = Some(cause);
            break;
        }
        if let Some((notify, orcpt)) = session.recipient_report(rang) {
            delivery.recipient_report(
                notify.never(),
                notify.on_success(),
                notify.on_delay(),
                orcpt,
            );
        }
    }
    // ── L'EN-TÊTE `Return-Path:` (RFC 5321 §4.4) ────────────────────────────
    //
    // **§4.4 EN EXIGE DEUX, ET CELUI-CI VIENT EN PREMIER** : « it inserts a
    // return-path line at the beginning of the mail data ». Sans lui,
    // l'expéditeur d'ENVELOPPE est perdu à la remise — `From:` ne le dit pas, et
    // cet écart est toute la base de SPF, de DMARC et du traitement des rebonds.
    //
    // Un `Return-Path:` forgé plus bas dans le message n'est PAS retiré, et
    // c'est le même choix que pour un `Received:` forgé : la frontière de
    // confiance est « ce qui est au-dessus de ce que j'ai ajouté ». Le nôtre
    // étant le premier, une bibliothèque qui rend la première occurrence rend la
    // nôtre.
    //
    // **IL PART PAR `append_final`, ET NON PAR `append`** : §4.4 le réserve à
    // qui fait la remise FINALE. Un message qu'on relaie ne doit pas en porter
    // un de notre main — le saut suivant posera le sien au-dessus, et le nôtre
    // serait un second, périmé.
    let mut chemin = [0_u8; RETURN_PATH_MAX];
    if echec.is_none()
        && let Some(trace) = session.received_return_path(&mut chemin)
        && let Err(cause) = delivery.append_final(trace)
    {
        echec = Some(cause);
    }

    // ── L'EN-TÊTE `Received:` (RFC 5321 §4.4) ───────────────────────────────
    //
    // La trace vient JUSTE APRÈS : un lecteur qui remonte un chemin lit les
    // traces de haut en bas, la plus récente d'abord, et c'est celle-ci qui date
    // le saut.
    //
    // La session le compose — la boucle ne fabrique aucun texte de protocole —
    // et n'apporte que ce qu'elle seule sait : l'adresse du pair, et l'heure.
    // Une session ne lit pas d'horloge (C1).
    let mut trace_recue = [0_u8; RECEIVED_MAX];
    if echec.is_none()
        && let Some(trace) =
            session.received(adresse_du_pair(source), maintenant(), &mut trace_recue)
        && let Err(cause) = delivery.append(trace)
    {
        echec = Some(cause);
    }

    // ── L'EN-TÊTE `Received-SPF` (RFC 7208 §9.1) ────────────────────────────
    //
    // AVANT le premier octet du message : un en-tête de trace se pose EN TÊTE,
    // et l'écrire après les en-têtes du pair le mettrait dans le corps, où
    // personne ne le lirait. La session le compose — la boucle ne fabrique
    // aucun texte de protocole — et n'apporte ici que ce qu'elle seule sait :
    // l'adresse du pair.
    //
    // Rien n'est écrit quand rien n'a été vérifié : un en-tête qui dirait
    // `none` sans qu'aucune résolution ait eu lieu mentirait sur ce qu'on a
    // fait.
    let mut entete = [0_u8; RECEIVED_SPF_MAX];
    if echec.is_none()
        && let Some(trace) = session.received_spf(adresse_du_pair(source), &mut entete)
        && let Err(cause) = delivery.append(trace)
    {
        echec = Some(cause);
    }
    // La vérification DKIM (C9) suit le message OCTET PAR OCTET : son condensat
    // porte sur le corps entier, et rassembler celui-ci laisserait le pair
    // choisir combien de mémoire on lui consacre. DMARC, lui, n'a besoin que du
    // bloc d'en-tête — mais il en a besoin même quand DKIM n'est pas vérifié.
    //
    // **LE REGISTRE AUSSI** (0.2.44) : les en-têtes utiles d'un message se
    // consignent même sur un serveur qui ne vérifie ni DKIM ni DMARC.
    let suivre = service.dkim.is_some() || service.dmarc.is_some() || delivery.keeps_register();
    EnCours {
        echec,
        refuse: false,
        flux: suivre.then(|| DkimStream::new(service.dkim.is_some())),
    }
}

/// Le nombre de secondes depuis l'époque.
///
/// Une horloge d'avant 1970 rendrait zéro : une date à l'époque se remarque, là
/// où une soustraction qui déborde ne se remarquerait pas.
fn maintenant() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |ecoule| ecoule.as_secs())
}

/// Ce domaine est-il celui-là, ou l'un de ses sous-domaines ?
///
/// Sans casse, et sur une frontière d'étiquette : `example.org` ne relève pas
/// de `ample.org`.
fn releve_de(domaine: &str, parent: &str) -> bool {
    let domaine = domaine.trim_end_matches('.');
    let parent = parent.trim_end_matches('.');
    if parent.is_empty() || domaine.len() < parent.len() {
        return false;
    }
    let coupure = domaine.len().saturating_sub(parent.len());
    let (devant, fin) = domaine.split_at_checked(coupure).unwrap_or_default();
    fin.eq_ignore_ascii_case(parent) && (devant.is_empty() || devant.ends_with('.'))
}

/// Le verdict SPF, dans les mots de RFC 8601.
fn resultat_spf(verdict: SpfVerdict) -> ams_mime::SpfResult {
    match verdict {
        SpfVerdict::None => ams_mime::SpfResult::None,
        SpfVerdict::Neutral => ams_mime::SpfResult::Neutral,
        SpfVerdict::Pass => ams_mime::SpfResult::Pass,
        SpfVerdict::Fail => ams_mime::SpfResult::Fail,
        SpfVerdict::SoftFail => ams_mime::SpfResult::SoftFail,
        SpfVerdict::TempError => ams_mime::SpfResult::TempError,
        SpfVerdict::PermError => ams_mime::SpfResult::PermError,
    }
}

/// Le verdict DMARC, dans les mots de RFC 8601.
///
/// **AUCUN FOURRE-TOUT** : chaque verdict a son mot. Un `_` qui rendrait `pass`
/// écrirait, le jour où un verdict s'ajoute, que le message est aligné alors
/// qu'on n'en sait rien — et c'est exactement le genre de mensonge que cet
/// en-tête ne peut pas se permettre, puisqu'il est écrit sous notre nom.
fn resultat_dmarc(verdict: DmarcVerdict) -> ams_mime::DmarcResult {
    match verdict {
        DmarcVerdict::Pass => ams_mime::DmarcResult::Pass,
        DmarcVerdict::Fail => ams_mime::DmarcResult::Fail,
        DmarcVerdict::TempError => ams_mime::DmarcResult::TempError,
        // Pas de politique lisible : il n'y a rien à dire de ce domaine.
        DmarcVerdict::NoPolicy => ams_mime::DmarcResult::None,
        // Une politique qu'on a lue sans pouvoir s'en servir est un défaut
        // PERMANENT de ce que le domaine publie, et non un aléa de réseau.
        DmarcVerdict::Unusable => ams_mime::DmarcResult::PermError,
    }
}

/// Le verdict DMARC, dans les mots du registre.
fn resultat_registre_dmarc(verdict: DmarcVerdict) -> ams_config::registre::Resultat {
    use ams_config::registre::Resultat;
    match verdict {
        DmarcVerdict::Pass => Resultat::Pass,
        DmarcVerdict::Fail => Resultat::Fail,
        DmarcVerdict::TempError => Resultat::TempError,
        DmarcVerdict::NoPolicy => Resultat::None,
        DmarcVerdict::Unusable => Resultat::PermError,
    }
}

/// Ce qu'une signature DKIM devient dans un rapport (§7.2, `DKIMResultType`).
fn resultat_dkim(verdict: DkimVerdict) -> DkimAuthResult {
    match verdict {
        DkimVerdict::Pass => DkimAuthResult::Pass,
        DkimVerdict::Fail => DkimAuthResult::Fail,
        DkimVerdict::TempError => DkimAuthResult::TempError,
        DkimVerdict::PermError => DkimAuthResult::PermError,
    }
}

/// Ce que SPF devient dans un rapport (§7.2, `SPFResultType`).
///
/// **Sans verdict, on écrit `none`** : c'est le mot de la RFC 7208 §2.6 pour
/// « rien n'a été évalué », et c'est exactement la situation d'un serveur qui ne
/// vérifie pas l'expéditeur. Écrire autre chose ferait dire au rapport une
/// évaluation qui n'a pas eu lieu.
fn spf_vu<P: Policy>(session: &SmtpSession<'_, P>) -> SpfVu {
    let identite = session.sender_identity();
    SpfVu {
        domain: identite
            .map(|vue| String::from_utf8_lossy(vue.domain).into_owned())
            .unwrap_or_default(),
        scope: match identite.map(|vue| vue.scope) {
            Some(SpfIdentity::Helo) => SpfScope::Helo,
            _ => SpfScope::MailFrom,
        },
        result: match session.sender_verdict() {
            Some(SpfVerdict::Pass) => SpfAuthResult::Pass,
            Some(SpfVerdict::Fail) => SpfAuthResult::Fail,
            Some(SpfVerdict::SoftFail) => SpfAuthResult::SoftFail,
            Some(SpfVerdict::Neutral) => SpfAuthResult::Neutral,
            Some(SpfVerdict::TempError) => SpfAuthResult::TempError,
            Some(SpfVerdict::PermError) => SpfAuthResult::PermError,
            Some(SpfVerdict::None) | None => SpfAuthResult::None,
        },
    }
}

/// Verse un verdict DMARC dans le compte d'une connexion.
fn compter_dmarc(compte: DmarcTally, resultat: &DmarcResult) -> DmarcTally {
    let mut compte = compte;
    match resultat.verdict {
        DmarcVerdict::Pass => compte.pass = compte.pass.saturating_add(1),
        DmarcVerdict::Fail => compte.fail = compte.fail.saturating_add(1),
        DmarcVerdict::NoPolicy => compte.no_policy = compte.no_policy.saturating_add(1),
        DmarcVerdict::TempError => compte.temp_error = compte.temp_error.saturating_add(1),
        DmarcVerdict::Unusable => compte.unusable = compte.unusable.saturating_add(1),
    }
    if resultat.applies {
        compte.applied = compte.applied.saturating_add(1);
    }
    compte
}

/// Conduit la vérification de l'expéditeur, et rend son verdict.
async fn verifier_l_expediteur<P: Policy>(
    service: &Service<'_>,
    session: &SmtpSession<'_, P>,
    source: Source,
) -> SpfVerdict {
    match (service.spf.as_ref(), session.sender_identity()) {
        (Some(verificateur), Some(identite)) => {
            verificateur
                .verdict(adresse_du_pair(source), &identite)
                .await
        }
        // Refusé à l'ouverture — la session ne demande une vérification que si
        // quelqu'un a déclaré savoir la conduire. Si l'impossible arrivait, ON
        // AJOURNE : un message ajourné revient, un message accepté en silence
        // aurait franchi une vérification qui n'a pas eu lieu.
        _ => SpfVerdict::TempError,
    }
}

/// Le domaine de l'expéditeur existe-t-il ?
///
/// **DEUX POLITIQUES, UNE SEULE ACTION.** SPF et l'existence du domaine
/// demandent le même aller-retour DNS au même moment, et la session ne rend
/// qu'une action pour les deux. Elle dit LAQUELLE elle veut en rendant, ou non,
/// un domaine à vérifier.
///
/// `NotChecked` quand elle n'en rend aucun : le contrôle n'était pas exigé, le
/// pair est authentifié, le chemin est nul, ou le domaine est un littéral
/// d'adresse. Affirmer « existe » dans ces cas-là serait affirmer ce qu'on n'a
/// pas regardé.
async fn verifier_le_domaine<P: Policy>(
    service: &Service<'_>,
    session: &SmtpSession<'_, P>,
) -> SenderDomain {
    match (service.spf.as_ref(), session.sender_domain()) {
        (Some(verificateur), Some(domaine)) => verificateur.domaine_existe(domaine).await,
        // La session réclame un contrôle que personne ne sait conduire — le
        // serveur a été monté sans résolveur. **ON AJOURNE**, comme pour SPF :
        // un message ajourné revient, un message accepté en silence aurait
        // franchi une vérification qui n'a pas eu lieu.
        (None, Some(_)) => SenderDomain::Unknown,
        (_, None) => SenderDomain::NotChecked,
    }
}

/// L'adresse exacte du pair.
///
/// **Pas celle que le garde compte** : il replie les sources sur un préfixe
/// (`/64` en IPv6), et SPF compare des adresses. Vérifier sur une adresse
/// repliée autoriserait tout un bloc pour ce qu'une seule machine a le droit
/// d'émettre.
pub(crate) fn adresse_du_pair(source: Source) -> std::net::IpAddr {
    match source {
        Source::V4(octets) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
        Source::V6(octets) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
    }
}

/// Lit le message jusqu'à sa fin, ou jusqu'à la faute qui le fait refuser.
///
/// # UNE FAUTE EN COURS DE MESSAGE FERME LA CONNEXION
///
/// Le refus part aussitôt, et le reste du message est encore en route. On n'en
/// cherche pas la fin : [`Suite::Interrompue`] dit à l'appelant de raccrocher.
///
/// Un client qui avait d'autres messages à envoyer n'en perd aucun : celui-ci a
/// reçu son code, et les suivants n'ont reçu aucun accord.
async fn recevoir_message<S, P, D>(
    stream: &mut S,
    session: &mut SmtpSession<'_, P>,
    delivery: &mut D,
    etat: &mut Etat<'_>,
    service: &Service<'_>,
    source: Source,
) -> Result<Suite, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // LES DESTINATAIRES D'ABORD, et c'est la session qui les fournit. La boucle
    // ne voit pas les `RCPT` — elle ne connaît aucun protocole — et ne les garde
    // pas : une liste tenue ici survivrait au `RSET` qu'elle ne voit pas non
    // plus, et livrerait le message suivant aux destinataires du précédent.
    //
    // LE CHEMIN DE RETOUR D'ABORD, parce qu'il vaut pour la transaction entière
    // et non pour un destinataire : c'est à lui qu'un rapport de non-remise
    // reviendra, et une remise qui l'apprendrait après coup aurait déjà écrit
    // une entrée de file sans savoir à qui rendre compte.
    let mut en_cours = ouvrir_le_message(session, delivery, service, source);
    let mut fini = false;

    while !fini {
        if etat.rempli == 0 {
            let lus = lire(stream, &mut etat.lecture, service.timeouts.data).await?;
            if lus == 0 {
                // Le pair a raccroché en plein message : rien n'est remis.
                delivery.abort();
                return Ok(Suite::NonRemis);
            }
            etat.rempli = lus;
        }
        match session.feed_data(&etat.lecture[..etat.rempli]) {
            Ok((evenement, consomme)) => {
                match evenement {
                    DataEvent::Content(morceau) => {
                        // ON CONTINUE DE LIRE APRÈS UN ÉCHEC DE REMISE. S'arrêter
                        // laisserait la connexion désynchronisée, et le reste du
                        // message serait lu comme des commandes.
                        // La chaîne `&&` COURT-CIRCUITE : après un échec,
                        // `append` n'est plus appelé du tout. Un tuple
                        // `(echec, delivery.append(..))` l'appellerait encore,
                        // et continuerait d'écrire dans une remise abandonnée.
                        if let Some(lecture) = en_cours.flux.as_mut() {
                            lecture.update(morceau);
                        }
                        if en_cours.echec.is_none()
                            && let Err(cause) = delivery.append(morceau)
                        {
                            en_cours.echec = Some(cause);
                        }
                    }
                    DataEvent::Complete => fini = true,
                    DataEvent::NeedMore => {}
                }
                etat.lecture.copy_within(consomme..etat.rempli, 0);
                etat.rempli = etat.rempli.saturating_sub(consomme);
            }
            Err(ams_session::Error::DataRefused) => {
                en_cours.refuse = true;
                fini = true;
            }
            Err(autre) => return Err(Error::Session(autre)),
        }
    }

    let coupe = en_cours.refuse;
    let remis =
        conclure_le_message(stream, session, delivery, etat, service, source, en_cours).await?;
    Ok(match (coupe, remis) {
        (true, _) => Suite::Interrompue,
        (false, true) => Suite::Remis,
        (false, false) => Suite::NonRemis,
    })
}

/// Le plus longtemps qu'on lise un pair à qui l'on a dit que c'était fini.
///
/// Bien moins que le délai de `DATA` : il n'y a plus de message à recevoir, il n'y
/// a qu'une réponse à laisser lire.
const RACCROCHAGE_MAX: Duration = Duration::from_secs(60);

/// Dit au pair que c'est fini, puis jette ce qu'il envoie encore.
///
/// # POURQUOI LIRE CE QU'ON JETTE
///
/// Fermer une socket dont il reste des octets à lire fait partir un `RST`, et un
/// `RST` efface chez le pair ce qu'il n'a pas encore lu — donc notre refus. Il
/// croirait à une coupure, et renverrait le même message. On ferme notre sens,
/// on lit jusqu'à ce qu'il ferme le sien.
///
/// # NI LONGTEMPS, NI SANS FIN
///
/// Un pair refusé peut continuer d'envoyer. On s'arrête à [`RACCROCHAGE_MAX`] EN
/// TOUT — ou au délai de `DATA`, s'il est plus court — et à la taille du plus
/// gros message accepté : c'est assez pour qui finissait le sien.
///
/// Rien ne se garde (C3), et une erreur ne change rien : on raccrochait.
async fn raccrocher<S>(stream: &mut S, service: &Service<'_>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = timeout(service.timeouts.data.min(RACCROCHAGE_MAX), async {
        stream.shutdown().await?;
        let mut jete = [0_u8; 4096];
        let mut reste = service.config.max_message_octets();
        while reste > 0 {
            let lus = stream.read(&mut jete).await?;
            if lus == 0 {
                break;
            }
            reste = reste.saturating_sub(lus as u64);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
}

/// Jette **exactement** les octets d'un `BDAT` refusé. Ce qui suit est une
/// commande, et reste dans le tampon.
///
/// Rend `false` si le pair a raccroché avant la fin : il n'y a plus personne à
/// qui répondre.
async fn jeter_le_morceau<S>(
    stream: &mut S,
    lecture: &mut [u8],
    rempli: &mut usize,
    size: u64,
    delai: Duration,
) -> Result<bool, Error>
where
    S: AsyncRead + Unpin,
{
    let mut reste = size;
    while reste > 0 {
        if *rempli == 0 {
            *rempli = lire(stream, lecture, delai).await?;
            if *rempli == 0 {
                return Ok(false);
            }
        }
        let pris = usize::try_from(reste).unwrap_or(usize::MAX).min(*rempli);
        lecture.copy_within(pris..*rempli, 0);
        *rempli = rempli.saturating_sub(pris);
        reste = reste.saturating_sub(pris as u64);
    }
    Ok(true)
}

/// Lit **exactement** les octets qu'un `BDAT` a annoncés (RFC 3030 §2).
///
/// # ON LES LIT TOUS, MÊME QUAND ON N'EN VEUT PLUS
///
/// C'est la règle qui tient toute cette fonction. Les octets sont ANNONCÉS :
/// ils arriveront, quoi qu'on décide de leur contenu. En cesser la lecture
/// laisserait la queue du morceau dans la socket, et la commande suivante
/// commencerait au milieu du message — c'est-à-dire que le pair choisirait ce
/// que nous lisons comme des commandes. La contrebande, par l'autre porte.
///
/// Un refus se retient donc, et ne s'arrête pas.
///
/// # ET LA CONCLUSION N'A LIEU QU'AU DERNIER
///
/// Les morceaux précédents nourrissent le condensat DKIM et la remise, puis
/// rendent un `250`. Seul celui qui porte `LAST` fait juger le message.
#[expect(
    clippy::too_many_arguments,
    reason = "chaque argument est une pièce distincte du service ; les grouper \
              dans une structure n'ajouterait qu'un nom à retenir"
)]
async fn recevoir_morceau<S, P, D>(
    stream: &mut S,
    session: &mut SmtpSession<'_, P>,
    delivery: &mut D,
    etat: &mut Etat<'_>,
    service: &Service<'_>,
    source: Source,
    size: u64,
    last: bool,
) -> Result<bool, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    // **LE PREMIER MORCEAU OUVRE LE MESSAGE, LES SUIVANTS LE CONTINUENT.** Le
    // rouvrir à chaque morceau écrirait le message une fois par morceau, et
    // poserait autant d'en-têtes `Received-SPF`.
    let mut en_cours = match etat.message.take() {
        Some(deja) => deja,
        None => ouvrir_le_message(session, delivery, service, source),
    };
    let mut reste = size;

    while reste > 0 {
        if etat.rempli == 0 {
            let lus = lire(stream, &mut etat.lecture, service.timeouts.data).await?;
            if lus == 0 {
                // Le pair a raccroché en plein morceau : rien n'est remis, et il
                // n'y a personne à qui répondre.
                delivery.abort();
                return Ok(false);
            }
            etat.rempli = lus;
        }
        // ON NE DONNE À LA SESSION QUE CE QUI APPARTIENT AU MORCEAU. Ce qui
        // suit est une COMMANDE, et le lui donner reviendrait à la lui faire
        // avaler comme des données.
        let dispo = usize::try_from(reste)
            .unwrap_or(usize::MAX)
            .min(etat.rempli);
        let (evenement, consomme) =
            session.feed_chunk(etat.lecture.get(..dispo).unwrap_or_default())?;
        if let ChunkEvent::Content(morceau) = evenement {
            if let Some(lecture) = en_cours.flux.as_mut() {
                lecture.update(morceau);
            }
            if en_cours.echec.is_none()
                && let Err(cause) = delivery.append(morceau)
            {
                en_cours.echec = Some(cause);
            }
        }
        reste = reste.saturating_sub(consomme as u64);
        etat.lecture.copy_within(consomme..etat.rempli, 0);
        etat.rempli = etat.rempli.saturating_sub(consomme);
    }
    // Le morceau est consommé jusqu'au dernier octet annoncé ; on le dit à la
    // session, qui saura si la grammaire l'a refusé.
    let (evenement, _) = session.feed_chunk(&[])?;
    if evenement != ChunkEvent::Complete && last {
        // Un dernier morceau qui ne conclut pas est un message refusé — un `CR`
        // pendant, par exemple. La session le sait déjà.
        en_cours.refuse = true;
    }

    if !last {
        etat.message = Some(en_cours);
        let tour = session.on_chunk_received(&mut etat.sortie)?;
        stream.write_all(tour.reply()).await?;
        stream.flush().await?;
        return Ok(false);
    }
    conclure_le_message(stream, session, delivery, etat, service, source, en_cours).await
}

/// Conclut un message : les vérifications, l'en-tête de trace, la remise, et la
/// réponse.
///
/// # ELLE N'A LIEU QU'UNE FOIS PAR MESSAGE, ET NON PAR MORCEAU
///
/// DKIM ne se juge qu'une fois le corps entier lu — son condensat porte
/// dessus — et DMARC en dépend. Un message de `BDAT` n'est donc jugé qu'au
/// morceau marqué `LAST`, et les précédents ne font que nourrir le condensat.
async fn conclure_le_message<S, P, D>(
    stream: &mut S,
    session: &mut SmtpSession<'_, P>,
    delivery: &mut D,
    etat: &mut Etat<'_>,
    service: &Service<'_>,
    source: Source,
    en_cours: EnCours,
) -> Result<bool, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: Policy,
    D: Delivery,
{
    let EnCours {
        echec,
        refuse,
        flux,
    } = en_cours;
    // ON NE VÉRIFIE PAS CE QU'ON REFUSE. Chaque signature coûte une résolution
    // DNS et une exponentiation modulaire ; les dépenser pour un message qu'on
    // jette offrirait à un pair de faire travailler la machine sans rien livrer.
    let mut usurpe = false;
    // **AJOURNÉ PLUTÔT QUE REFUSÉ** (0.2.86) : DMARC condamne, mais SPF ou une
    // signature DKIM a rendu `temperror` — le mécanisme qui aurait aligné n'a
    // peut-être pas pu répondre. Voir `DataOutcome::DeferredByPolicy`.
    let mut ajourne = false;
    // Le domaine que la politique a fait refuser, pour le `550` qui le nomme.
    let mut domaine_refuse = String::new();
    // Ce que l'en-tête `Authentication-Results` dira. Les trois se remplissent
    // au fil des vérifications, et rien n'est écrit qui n'ait été mesuré.
    let mut dkim_vus: Vec<(ams_mime::DkimResult, String, String)> = Vec::new();
    let mut dmarc_vu: Option<(ams_mime::DmarcResult, String)> = None;
    // La chaîne ARC, quand le message en porte une et que DKIM est vérifié —
    // et si DMARC a été passé outre sur sa foi.
    let mut arc_vu: Option<crate::dkim::ArcResult> = None;
    let mut rattrape = false;
    // ── UNE SOUMISSION AUTHENTIFIÉE N'EST PAS DU COURRIER ENTRANT ───────────
    //
    // SPF, DKIM et DMARC répondent à une question : **ce message vient-il bien
    // de qui il prétend ?** Elle ne se pose que pour un inconnu. Quand le pair
    // s'est authentifié, ce serveur n'est pas le destinataire du message, il en
    // est l'ORIGINE — et il sait déjà qui parle, puisqu'il vient de le lui
    // faire prouver.
    //
    // **LES ÉVALUER QUAND MÊME ÉCRIT `dmarc=fail` SUR LE COURRIER DE SON PROPRE
    // CLIENT.** Vu en production le 2026-09-23 : une passerelle qui se présente
    // en `HELO 127.0.0.1` — ce qu'on lui a accordé — n'a rien d'aligné en SPF et
    // n'est pas signée à la soumission ; elle recevait donc un verdict
    // d'usurpation après avoir prouvé son identité. Sans dossier de quarantaine
    // configuré, rien n'était écarté ; avec, ses alertes auraient été mises de
    // côté en silence.
    //
    // **CE QUI PROTÈGE ICI, CE N'EST PAS DMARC**, c'est la règle « un compte
    // n'écrit qu'en son nom », que la remise vérifie sur chaque soumission
    // authentifiée et qui, elle, ne bouge pas.
    let soumission = session.is_authenticated();
    // **LES EN-TÊTES UTILES, POUR LE REGISTRE** — lus avant que la
    // vérification ne consomme le suivi. Ce sont des indices : rien ne les
    // authentifie en soi.
    let entetes_vus = if etat.faits.registre {
        flux.as_ref()
            .map(|lecture| ams_config::registre::en_tetes(lecture.headers()))
            .unwrap_or_default()
    } else {
        ams_config::registre::EnTetes::default()
    };
    let mut dmarc_registre: Option<ams_config::registre::Dmarc> = None;
    if !refuse
        && echec.is_none()
        && !soumission
        && let Some(mut lecture) = flux
    {
        let mut authentifies = Authenticated::default();
        // CE QUE LES SIGNATURES ONT DONNÉ, TOUTES, et pas seulement les vraies :
        // un rapport qui ne nommerait que les signatures réussies cacherait au
        // domaine le prestataire dont la clé a expiré — c'est-à-dire exactement
        // ce qu'il cherche à apprendre.
        let mut vues: Vec<SignatureVue> = Vec::new();
        if let Some(verificateur) = service.dkim.as_ref() {
            for resultat in lecture.finish(verificateur).await {
                vues.push(SignatureVue {
                    domain: resultat.domain.clone(),
                    selector: resultat.selector.clone(),
                    result: resultat_dkim(resultat.verdict),
                });
                dkim_vus.push((
                    match resultat.verdict {
                        DkimVerdict::Pass => ams_mime::DkimResult::Pass,
                        DkimVerdict::Fail => ams_mime::DkimResult::Fail,
                        DkimVerdict::TempError => ams_mime::DkimResult::TempError,
                        DkimVerdict::PermError => ams_mime::DkimResult::PermError,
                    },
                    resultat.domain.clone(),
                    resultat.selector.clone(),
                ));
                let compte = &mut etat.faits.resume.dkim;
                match resultat.verdict {
                    DkimVerdict::Pass => {
                        compte.pass = compte.pass.saturating_add(1);
                        // C'est ce domaine-là que DMARC comparera au `From:`.
                        authentifies.dkim.push(resultat.domain);
                    }
                    DkimVerdict::Fail => compte.fail = compte.fail.saturating_add(1),
                    DkimVerdict::TempError => {
                        compte.temp_error = compte.temp_error.saturating_add(1);
                    }
                    DkimVerdict::PermError => {
                        compte.perm_error = compte.perm_error.saturating_add(1);
                    }
                }
            }
            // ARC (RFC 8617) : les mêmes clés, le même résolveur. Le verdict
            // ne change rien tout seul — c'est DMARC qui en fait, ou non,
            // quelque chose.
            arc_vu = lecture.finish_arc(verificateur).await;
        }
        if let Some(verificateur) = service.dmarc.as_ref() {
            // Le domaine que SPF a autorisé est celui de l'ENVELOPPE, et il ne
            // compte que si SPF a bien rendu `pass`.
            if session.sender_verdict() == Some(SpfVerdict::Pass)
                && let Some(identite) = session.sender_identity()
            {
                authentifies.spf = Some(String::from_utf8_lossy(identite.domain).into_owned());
            }
            let mut resultat = verificateur.verdict(lecture.headers(), &authentifies).await;
            // ── ARC : LE RATTRAPAGE, ET POUR UN SCELLEUR CRU SEULEMENT ──────
            //
            // Une liste de diffusion ou une redirection casse DKIM et SPF : le
            // message ressort `dmarc=fail` alors qu'il était authentifié à son
            // premier saut. On passe outre SI la chaîne vaut `pass`, que son
            // DERNIER scelleur est nommé par `--arc-trusted-sealer`, et que ce
            // scelleur dit lui-même le `From:` authentifié à son entrée. Rien
            // n'est alors refusé ni mis en quarantaine ; le verdict DMARC, lui,
            // reste `fail` partout où il s'écrit.
            //
            // **UNE PANNE D'UNE CHAÎNE CRUE AJOURNE** un refus `p=reject`,
            // comme une panne SPF ou DKIM (0.2.86) : la chaîne l'aurait
            // peut-être rattrapé. Une chaîne d'un scelleur inconnu, en panne
            // ou non, ne change rien.
            if resultat.verdict == DmarcVerdict::Fail
                && resultat.designated
                && let Some(arc) = arc_vu.as_ref()
            {
                if verificateur.arc_override(&resultat, arc) == ams_arc::Override::Granted {
                    rattrape = true;
                    resultat.applies = false;
                    resultat.designated = false;
                } else if arc.validation == ams_arc::Validation::TempError
                    && resultat.applies
                    && resultat.policy == DmarcPolicy::Reject
                    && verificateur.trusts_arc_sealer(&arc.sealer)
                {
                    ajourne = true;
                    resultat.applies = false;
                }
            }
            // ── UNE PANNE NE FAIT JAMAIS REFUSER (0.2.86) ───────────────────
            //
            // Un `fail` sous `p=reject` n'est un verdict que si les deux
            // mécanismes ont pu répondre. Quand SPF ou une signature DKIM a
            // rendu `temperror`, l'échec peut n'être que l'ombre de la panne :
            // la clé DKIM du vrai expéditeur, par exemple, n'a pas pu être lue.
            // On AJOURNE (`451 4.4.3`) : rien ne se perd, rien n'entre, et le
            // pair réessaie. La politique n'est alors pas APPLIQUÉE — le
            // compte, le registre et les rapports le disent ainsi.
            //
            // Ce n'est pas une porte pour l'usurpateur : un message ajourné
            // n'est pas remis, et il le sera autant de fois qu'il reviendra
            // avec sa panne.
            let panne_dkim = vues
                .iter()
                .any(|vue| vue.result == DkimAuthResult::TempError);
            let panne_spf = session.sender_verdict() == Some(SpfVerdict::TempError);
            if resultat.applies
                && resultat.verdict == DmarcVerdict::Fail
                && resultat.policy == DmarcPolicy::Reject
                && (panne_dkim || panne_spf)
            {
                ajourne = true;
                resultat.applies = false;
            }
            etat.faits.resume.dmarc = compter_dmarc(etat.faits.resume.dmarc, &resultat);
            // **LA QUARANTAINE NE DÉPEND PAS DE `enforce`**, qui gouverne le
            // refus d'un `p=reject` — c'est-à-dire ce qui se perd si l'on se
            // trompe. Mettre de côté ne perd rien : le message est remis, dans
            // un dossier que son destinataire ouvre quand il veut.
            //
            // ET C'EST LA REMISE QUI DIT SI ELLE L'A FAIT : sans dossier
            // configuré, elle rend `false`, et le rapport dira `none`.
            let ecarte = resultat.designated
                && resultat.policy == DmarcPolicy::Quarantine
                && delivery.quarantine();
            // C'EST ICI, ET SEULEMENT ICI, QU'UN MESSAGE EST REFUSÉ POUR CE
            // QU'IL PRÉTEND ÊTRE. La quarantaine, elle, REMET : elle déplace le
            // message, elle ne le jette pas.
            //
            // **UN `From:` ILLISIBLE N'ENTRE PAS DANS LA BOÎTE DE RÉCEPTION**
            // (0.2.78, P1) : il est mis en quarantaine s'il y a un dossier pour
            // l'y mettre — en observation aussi ; faute de dossier, il est
            // refusé si ce serveur oppose, et remis, marqué `permerror`, en
            // observation.
            let illisible_non_ecarte = resultat.verdict == DmarcVerdict::Unusable
                && resultat.policy == DmarcPolicy::Quarantine
                && !ecarte;
            usurpe = resultat.applies
                && (resultat.policy == DmarcPolicy::Reject || illisible_non_ecarte);
            if usurpe {
                domaine_refuse.clone_from(&resultat.domain);
            }
            // **UNE PANNE DE POLITIQUE SE CONSIGNE AUSSI** (0.2.86) : la
            // politique n'a pas pu être lue, le message est REMIS — refuser sur
            // une panne de notre résolveur perdrait du courrier légitime —, et
            // le registre doit pouvoir dire après coup ce qui est entré sans
            // jugement. La politique est alors inconnue : chaîne vide.
            let panne_de_politique = resultat.verdict == DmarcVerdict::TempError;
            dmarc_registre = (resultat.report.is_some() || panne_de_politique).then(|| {
                ams_config::registre::Dmarc {
                    resultat: resultat_registre_dmarc(resultat.verdict),
                    domaine: ams_config::registre::borne(&resultat.domain).0,
                    politique: String::from(match (panne_de_politique, resultat.policy) {
                        (true, _) => "",
                        (false, DmarcPolicy::None) => "none",
                        (false, DmarcPolicy::Quarantine) => "quarantine",
                        (false, DmarcPolicy::Reject) => "reject",
                    }),
                    appliquee: resultat.applies,
                    ecartee: ecarte,
                }
            });
            // **CE QU'ON ÉCRIT EST CE QU'ON A TROUVÉ**, et non ce que la
            // politique demandait ni ce qu'on en a fait : `pass` quand le
            // message est aligné, `fail` sinon, et rien du tout quand le domaine
            // ne publie pas.
            //
            // C'est le VERDICT qu'on lit, et non `applies` : en observation,
            // rien ne s'applique, et écrire `dmarc=pass` sur un message qui
            // échoue en ferait un en-tête qui ment.
            //
            // **UN `From:` INUTILISABLE SE DIT AUSSI** (0.2.78) : aucun domaine
            // ne s'y lit (un `From:` ambigu qui en laisse lire un est jugé sur
            // tous, voir `DmarcChecker::verdict`). Ne rien écrire laissait un
            // lecteur — un filtre, un client — sans un mot là où le message n'a
            // PAS pu être jugé. `dmarc=permerror`, sans `header.from`, le dit ;
            // ce n'est jamais un `pass`.
            dmarc_vu = match resultat.verdict {
                DmarcVerdict::Unusable => Some((ams_mime::DmarcResult::PermError, String::new())),
                // **UNE PANNE SE DIT `temperror`** (RFC 8601 §2.7.1), et non
                // par un silence : un filtre en aval doit savoir que ce message
                // n'a PAS été jugé.
                DmarcVerdict::TempError => {
                    Some((ams_mime::DmarcResult::TempError, resultat.domain.clone()))
                }
                _ => resultat
                    .report
                    .as_ref()
                    .map(|_| (resultat_dmarc(resultat.verdict), resultat.domain.clone())),
            };
            // ── Ce qu'on en rapportera (RFC 7489 §7.2) ──────────────────────
            //
            // On rapporte CE QU'ON A FAIT, jamais ce qui était demandé : un
            // message que `p=quarantine` visait et que ce serveur a remis dans
            // la boîte de réception — faute de dossier configuré — se rapporte
            // `none`, parce que c'est la vérité. Écrire `quarantine` ferait
            // croire à un domaine qu'il est protégé là où il ne l'est pas, et
            // c'est le seul mensonge qu'un rapport ne peut pas se permettre.
            // UN MESSAGE AJOURNÉ NE SE RAPPORTE PAS : il reviendra, et c'est
            // son issue finale que le domaine doit lire, une fois.
            if let Some(spool) = service.reports.as_ref()
                && let Some(pour) = resultat.report.as_ref()
                && !ajourne
            {
                // ── LE RAPPORT D'ÉCHEC, S'IL EST DEMANDÉ ────────────────
                //
                // Il part AVANT le compte agrégé : il a besoin des signatures
                // et du bloc d'en-tête, que la ligne suivante consomme. Et il
                // ne part que si `fo=` le demande — le défaut du défaut étant
                // « seulement quand rien n'a réussi ».
                let vu_pour_le_compte = spf_vu(session);
                let signature_fautive = vues
                    .iter()
                    .find(|vue| vue.result == DkimAuthResult::Fail)
                    .or_else(|| vues.first());
                let spf_casse = matches!(
                    session.sender_verdict(),
                    Some(verdict) if verdict != SpfVerdict::Pass
                );
                if !pour.failure_destinations.is_empty()
                    && pour.failure_options.wants(
                        pour.dkim,
                        pour.spf,
                        signature_fautive.is_some_and(|vue| vue.result == DkimAuthResult::Fail),
                        spf_casse,
                    )
                {
                    let vu = &vu_pour_le_compte;
                    spool
                        .echec(&FailureObservation {
                            domain: resultat.domain.clone(),
                            destinations: pour.failure_destinations.clone(),
                            source: adresse_du_pair(source),
                            arrival: maintenant(),
                            envelope_from: session.sender_identity().map(|identite| {
                                String::from_utf8_lossy(identite.sender).into_owned()
                            }),
                            // Vide quand la signature était illisible : on la
                            // rapporte en `permerror` sans propriétés, et un
                            // `d=` vide dans un rapport d'échec ne nommerait
                            // rien. Même raison que pour le sélecteur, juste
                            // dessous.
                            dkim_domain: signature_fautive
                                .map(|vue| vue.domain.clone())
                                .filter(|domaine| !domaine.is_empty()),
                            dkim_selector: signature_fautive
                                .map(|vue| vue.selector.clone())
                                .filter(|selecteur| !selecteur.is_empty()),
                            spf_domain: (!vu.domain.is_empty()).then(|| vu.domain.clone()),
                            rejected: usurpe,
                            aligned_dkim: pour.dkim == DmarcVerdict2::Pass,
                            aligned_spf: pour.spf == DmarcVerdict2::Pass,
                            headers: lecture.headers().to_vec(),
                        })
                        .await;
                }
                spool.observer(Observation {
                    domain: resultat.domain.clone(),
                    published: pour.published,
                    destinations: pour.destinations.clone(),
                    source: adresse_du_pair(source),
                    disposition: if usurpe {
                        DmarcPolicy::Reject
                    } else if ecarte {
                        DmarcPolicy::Quarantine
                    } else {
                        DmarcPolicy::None
                    },
                    dkim: pour.dkim,
                    spf: pour.spf,
                    envelope_from: session
                        .sender_identity()
                        .map(|identite| String::from_utf8_lossy(identite.domain).into_owned()),
                    signatures: vues,
                    spf_auth: vu_pour_le_compte,
                    // **SEULEMENT QUAND ARC A FAIT PASSER OUTRE** : un scelleur
                    // cru, une chaîne `pass`, et le `From:` qu'il atteste.
                    // `rattrape` ne vaut jamais quand la liste est vide.
                    trusted_forwarder: arc_vu
                        .as_ref()
                        .filter(|_| rattrape)
                        .map(|arc| arc.sealer.clone()),
                });
            }
        }
    }

    // ── L'EN-TÊTE `Authentication-Results` (RFC 8601) ───────────────────────
    //
    // Il tient dans la place réservée, et la remise l'y complète. Quand rien n'a
    // été vérifié, §2.2 prévoit le mot `none`, et c'est celui-là qu'on écrit — un
    // en-tête absent laisserait croire qu'un autre, fabriqué par le pair, vient
    // de nous.
    let signatures: Vec<ams_mime::DkimSeen<'_>> = dkim_vus
        .iter()
        .map(|(resultat, domaine, selecteur)| ams_mime::DkimSeen {
            result: *resultat,
            domain: domaine.as_bytes(),
            selector: selecteur.as_bytes(),
        })
        .collect();
    // **UNE SOUMISSION NE PORTE QUE `auth=`.** Les autres méthodes n'ont pas été
    // conduites ; en écrire le résultat serait inventer une mesure.
    let identite = session.sender_identity();
    let spf_vu = (!soumission)
        .then(|| session.sender_verdict())
        .flatten()
        .and_then(|verdict| {
            let vue = identite.as_ref()?;
            Some((
                resultat_spf(verdict),
                match vue.scope {
                    SpfIdentity::Helo => ams_mime::SpfIdentity::Helo,
                    SpfIdentity::MailFrom => ams_mime::SpfIdentity::MailFrom,
                },
                vue.domain,
            ))
        });
    // ── CE QUI EST ÉTABLI DE L'EXPÉDITEUR, POUR LES SUITES (0.2.89) ────────
    //
    // Le répondeur écrit au chemin de retour : il doit savoir si quelque chose
    // l'authentifie. SPF `pass` sur `MAIL FROM` l'authentifie directement ;
    // une signature DKIM `pass` l'authentifie si son domaine est celui du
    // chemin, ou l'un de ses parents ; une soumission authentifiée l'est par
    // construction.
    let domaine_du_retour = identite
        .as_ref()
        .filter(|vue| matches!(vue.scope, SpfIdentity::MailFrom))
        .map(|vue| String::from_utf8_lossy(vue.domain).to_ascii_lowercase());
    let spf_du_retour = matches!(
        spf_vu,
        Some((
            ams_mime::SpfResult::Pass,
            ams_mime::SpfIdentity::MailFrom,
            _
        ))
    );
    let dkim_du_retour = domaine_du_retour.as_deref().is_some_and(|retour| {
        dkim_vus.iter().any(|(resultat, domaine, _)| {
            matches!(resultat, ams_mime::DkimResult::Pass) && releve_de(retour, domaine)
        })
    });
    delivery.provenance(crate::delivery::Provenance {
        authenticated_return_path: soumission || spf_du_retour || dkim_du_retour,
        dmarc_spoofed: !rattrape && matches!(dmarc_vu, Some((ams_mime::DmarcResult::Fail, _))),
    });
    let mut trace = [0_u8; AUTHRES_MAX];
    let mut authentification = String::new();
    if let Ok(entete) = ams_mime::write_authres(
        &mut trace,
        &ams_mime::Authentication {
            serv_id: service.config.domain(),
            spf: spf_vu,
            dkim: &signatures,
            arc: arc_vu.as_ref().map(|arc| ams_mime::ArcSeen {
                result: match arc.validation {
                    ams_arc::Validation::None => ams_mime::ArcResult::None,
                    ams_arc::Validation::Pass => ams_mime::ArcResult::Pass,
                    ams_arc::Validation::Fail => ams_mime::ArcResult::Fail,
                    ams_arc::Validation::TempError => ams_mime::ArcResult::TempError,
                },
                instance: arc.instances,
                sealer: arc.sealer.as_bytes(),
                dmarc_override: rattrape,
            }),
            dmarc: dmarc_vu
                .as_ref()
                .map(|(resultat, domaine)| (*resultat, domaine.as_bytes())),
            // **UNE ADRESSE QUE LA REMISE A CONTRÔLÉE, OU RIEN** : vide, il
            // s'écrit `auth=pass` seul. Le nom du compte n'est pas une adresse,
            // et n'est dit qu'au registre.
            auth: soumission.then(|| delivery.submitter_address().unwrap_or_default()),
        },
    ) {
        authentification = String::from(String::from_utf8_lossy(entete).trim_end());
        delivery.trace(entete);
    }

    // ── LE CONSTAT, POUR LE REGISTRE (0.2.44) ───────────────────────────────
    //
    // L'issue se pose AVANT de remettre : c'est la remise qui écrit le constat
    // d'un message accepté, et qui le refuse temporairement si elle ne le peut
    // pas. La résolution inverse est attendue ici — chaque message porte le
    // DNS tel qu'il répondait.
    if etat.faits.registre {
        use ams_config::registre::{IssueTransaction, Resultat};
        let issue = if usurpe {
            IssueTransaction::RefuseePolitique
        } else if ajourne {
            IssueTransaction::RefuseeTemporaire
        } else if refuse {
            IssueTransaction::RefuseeDefinitive
        } else {
            match echec {
                None => IssueTransaction::Acceptee,
                Some(DeliveryFailure::Permanent | DeliveryFailure::Submission(_)) => {
                    IssueTransaction::RefuseeDefinitive
                }
                Some(DeliveryFailure::Temporary) => IssueTransaction::RefuseeTemporaire,
            }
        };
        etat.faits.numero = etat.faits.numero.saturating_add(1);
        let inverse = etat.faits.inverse().await;
        let salut = etat.faits.salut().await;
        let constat = ams_config::registre::Transaction {
            session: etat.faits.id,
            numero: etat.faits.numero,
            recue: crate::registre::maintenant_ms(),
            soumission,
            arc: arc_vu.as_ref().map(|arc| ams_config::registre::Arc {
                resultat: match arc.validation {
                    ams_arc::Validation::None => Resultat::None,
                    ams_arc::Validation::Pass => Resultat::Pass,
                    ams_arc::Validation::Fail => Resultat::Fail,
                    ams_arc::Validation::TempError => Resultat::TempError,
                },
                instances: u32::from(arc.instances),
                scelleur: ams_config::registre::borne(&arc.sealer).0,
                rattrapage: rattrape,
                raison: String::from(arc.failure.map_or("", ams_arc::Failure::name)),
            }),
            // Le même nom que celui que la remise contrôle.
            deposant: session
                .submitter()
                .map(|compte| ams_config::registre::borne_octets(compte).0)
                .unwrap_or_default(),
            mail_from: session
                .return_path()
                .map(|chemin| ams_config::registre::borne_octets(chemin).0)
                .unwrap_or_default(),
            destinataires: session
                .recipients()
                .take(ams_config::registre::LISTE_MAX)
                .map(|adresse| ams_config::registre::Destinataire {
                    adresse: ams_config::registre::borne_octets(adresse).0,
                    ..ams_config::registre::Destinataire::default()
                })
                .collect(),
            octets: session.received_octets(),
            entetes: entetes_vus,
            spf: spf_vu.map(|(resultat, portee, domaine)| ams_config::registre::Spf {
                resultat: match resultat {
                    ams_mime::SpfResult::None => Resultat::None,
                    ams_mime::SpfResult::Neutral => Resultat::Neutral,
                    ams_mime::SpfResult::Pass => Resultat::Pass,
                    ams_mime::SpfResult::Fail => Resultat::Fail,
                    ams_mime::SpfResult::SoftFail => Resultat::SoftFail,
                    ams_mime::SpfResult::TempError => Resultat::TempError,
                    ams_mime::SpfResult::PermError => Resultat::PermError,
                },
                helo: portee == ams_mime::SpfIdentity::Helo,
                domaine: ams_config::registre::borne_octets(domaine).0,
            }),
            dkim: dkim_vus
                .iter()
                .take(ams_config::registre::LISTE_MAX)
                .map(
                    |(resultat, domaine, selecteur)| ams_config::registre::Dkim {
                        resultat: match resultat {
                            ams_mime::DkimResult::None => Resultat::None,
                            ams_mime::DkimResult::Pass => Resultat::Pass,
                            ams_mime::DkimResult::Fail => Resultat::Fail,
                            ams_mime::DkimResult::Neutral => Resultat::Neutral,
                            ams_mime::DkimResult::Policy => Resultat::Policy,
                            ams_mime::DkimResult::TempError => Resultat::TempError,
                            ams_mime::DkimResult::PermError => Resultat::PermError,
                        },
                        domaine: ams_config::registre::borne(domaine).0,
                        selecteur: ams_config::registre::borne(selecteur).0,
                    },
                )
                .collect(),
            dmarc: dmarc_registre,
            authentification,
            issue,
            inverse,
            salut,
            pair: etat.faits.adresse,
            tls: etat.faits.tls(),
            presentation: etat.faits.presentation_lue(),
        };
        delivery.record(constat);
    }

    let verdict = if ajourne {
        delivery.abort();
        DataOutcome::DeferredByPolicy
    } else if refuse || usurpe {
        // Refusé : soit la session a dit la faute, soit DMARC vient de dire que
        // ce message n'est pas de qui il prétend. On nettoie ce qui a été écrit
        // — un message refusé ne se remet pas à moitié.
        //
        // LES DEUX RAISONS NE SE DISENT PAS PAREIL : le pair dont le message est
        // mal formé doit corriger son message ; celui qu'une politique refuse
        // n'a rien à corriger chez lui.
        delivery.abort();
        if usurpe {
            DataOutcome::RejectedByPolicy
        } else {
            DataOutcome::RejectedPermanent
        }
    } else {
        match echec.map_or_else(|| delivery.finish(), Err) {
            Ok(()) => DataOutcome::Accepted,
            Err(DeliveryFailure::Permanent) => {
                delivery.abort();
                DataOutcome::RejectedPermanent
            }
            Err(DeliveryFailure::Submission(faute)) => {
                delivery.abort();
                DataOutcome::RejectedSubmission(faute)
            }
            Err(DeliveryFailure::Temporary) => {
                delivery.abort();
                DataOutcome::RejectedTemporary
            }
        }
    };

    let tour =
        session.on_data_settled_for_author(verdict, domaine_refuse.as_bytes(), &mut etat.sortie)?;
    stream.write_all(tour.reply()).await?;
    stream.flush().await?;
    Ok(verdict == DataOutcome::Accepted)
}

/// Lit, en abandonnant un pair qui se tait trop longtemps.
pub(crate) async fn lire<S: AsyncRead + Unpin>(
    stream: &mut S,
    cible: &mut [u8],
    delai: Duration,
) -> Result<usize, Error> {
    match timeout(delai, stream.read(cible)).await {
        Ok(lus) => Ok(lus?),
        Err(_) => Err(Error::Timeout),
    }
}

/// L'indice **après** le premier CRLF, s'il y en a un.
pub(crate) fn trouver_crlf(tampon: &[u8]) -> Option<usize> {
    tampon
        .windows(2)
        .position(|paire| paire == b"\r\n")
        .map(|at| at.saturating_add(2))
}

#[cfg(test)]
mod tests {
    use super::{Outcome, Service, Summary, Timeouts, releve_de, serve_connection};
    use crate::connection::{DkimTally, DmarcTally};
    use crate::{Delivery, DeliveryFailure, Error, SharedGuard};
    use ams_guard::{Source, Thresholds};
    use ams_proto_smtp::{Limits, Path};
    use ams_session::{Capabilities, Config, Policy, RecipientVerdict};
    use core::time::Duration;
    use tokio::io::AsyncWriteExt as _;

    /// N'accepte que ce que ce serveur héberge.
    struct NotreDomaine;

    impl ams_session::Authenticator for NotreDomaine {}

    impl Policy for NotreDomaine {
        fn accepts_recipient(&self, forward_path: &Path<'_>, _submitter: bool) -> RecipientVerdict {
            match forward_path {
                Path::Mailbox(boite) if boite.domain().as_bytes() == b"example.com" => {
                    RecipientVerdict::Accept
                }
                _ => RecipientVerdict::RelayDenied,
            }
        }
    }

    /// Une remise en mémoire, qui peut être réglée pour échouer.
    #[derive(Default)]
    struct Boite {
        destinataires: Vec<Vec<u8>>,
        echec_a_l_ouverture: Option<DeliveryFailure>,
        recu: Vec<u8>,
        acheve: bool,
        abandonne: bool,
        echec: Option<DeliveryFailure>,
    }

    impl Delivery for Boite {
        fn add_recipient(&mut self, address: &[u8]) -> Result<(), DeliveryFailure> {
            if let Some(cause) = self.echec_a_l_ouverture {
                return Err(cause);
            }
            self.destinataires.push(address.to_vec());
            Ok(())
        }

        fn append(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
            if let Some(cause) = self.echec {
                return Err(cause);
            }
            self.recu.extend_from_slice(chunk);
            Ok(())
        }

        fn finish(&mut self) -> Result<(), DeliveryFailure> {
            self.acheve = true;
            Ok(())
        }

        fn abort(&mut self) {
            self.abandonne = true;
            self.recu.clear();
        }
    }

    fn config() -> Config<'static> {
        Config::new(b"mail.example.com", 100, 10_485_760, Limits::DEFAULT).expect("configurable")
    }

    const PAIR: Source = Source::V4([192, 0, 2, 1]);

    /// Un garde qui ne freine ni ne bannit personne.
    fn garde_permissif() -> SharedGuard {
        SharedGuard::new(16, Thresholds::DEFAULT)
    }

    /// Joue une conversation entière en mémoire, et rend ce que le serveur a dit.
    async fn conversation(envoi: &[u8], boite: &mut Boite) -> (Result<Summary, Error>, String) {
        conversation_avec(config(), envoi, boite).await
    }

    async fn conversation_avec(
        config: Config<'_>,
        envoi: &[u8],
        boite: &mut Boite,
    ) -> (Result<Summary, Error>, String) {
        conversation_gardee(config, envoi, boite, &garde_permissif()).await
    }

    async fn conversation_gardee(
        config: Config<'_>,
        envoi: &[u8],
        boite: &mut Boite,
        garde: &SharedGuard,
    ) -> (Result<Summary, Error>, String) {
        // `duplex` donne deux bouts de tuyau en mémoire : la conversation se joue
        // ENTIÈREMENT sans ouvrir un port, donc sans dépendre du réseau de la
        // machine de test.
        let (mut serveur, mut client) = tokio::io::duplex(4096);
        let ecriture = tokio::spawn({
            let envoi = envoi.to_vec();
            async move {
                // Le serveur peut avoir raccroché avant d'avoir tout lu — c'est
                // le cas quand il refuse de servir. Un tuyau rompu n'est pas une
                // faute du test.
                let _ = client.write_all(&envoi).await;
                let _ = client.shutdown().await;
                let mut recu = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut recu)
                    .await
                    .expect("lecture");
                recu
            }
        });
        let service = Service {
            config,
            guard: garde,
            timeouts: Timeouts::default(),
            tls: None,
            spf: None,
            dkim: None,
            dmarc: None,
            reports: None,
        };
        let resultat = serve_connection(&mut serveur, &service, NotreDomaine, boite, PAIR).await;
        drop(serveur);
        let dit = ecriture.await.expect("tâche cliente");
        (resultat, String::from_utf8_lossy(&dit).into_owned())
    }

    /// Une remise qui tient un registre, et garde ce qu'on lui en dit.
    #[derive(Default)]
    struct Consignee {
        boite: Boite,
        transactions: Vec<ams_config::registre::Transaction>,
        sessions: Vec<ams_config::registre::Session>,
    }

    impl Delivery for Consignee {
        fn add_recipient(&mut self, address: &[u8]) -> Result<(), DeliveryFailure> {
            self.boite.add_recipient(address)
        }
        fn append(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
            self.boite.append(chunk)
        }
        fn finish(&mut self) -> Result<(), DeliveryFailure> {
            self.boite.finish()
        }
        fn abort(&mut self) {
            self.boite.abort();
        }
        fn keeps_register(&self) -> bool {
            true
        }
        fn record(&mut self, transaction: ams_config::registre::Transaction) {
            self.transactions.push(transaction);
        }
        fn close(&mut self, session: ams_config::registre::Session) {
            self.sessions.push(session);
        }
    }

    /// **UN PAIR IPv4 SUR UNE ÉCOUTE IPv6 RESTE UN PAIR IPv4** — régression
    /// de la 0.2.44 : sur `[::]`, il arrive en `::ffff:a.b.c.d`, et le garder
    /// tel quel faisait échouer les `ip4:` de SPF et rangeait tous les pairs
    /// IPv4 dans un seul bloc du garde. La trace `Received:`, le registre et
    /// l'écoute le disent désormais en IPv4.
    #[tokio::test]
    async fn un_pair_ipv4_mappe_reste_ipv4() {
        let (mut serveur, mut client) = tokio::io::duplex(4096);
        let ecriture = tokio::spawn(async move {
            let _ = client
                .write_all(
                    b"EHLO client.example\r\n\
                      MAIL FROM:<moi@ailleurs.example>\r\n\
                      RCPT TO:<jean@example.com>\r\n\
                      DATA\r\n\
                      From: moi\r\n\r\nbonjour\r\n.\r\n\
                      QUIT\r\n",
                )
                .await;
            let _ = client.shutdown().await;
            let mut recu = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut client, &mut recu).await;
        });
        let garde = garde_permissif();
        let service = Service {
            config: config(),
            guard: &garde,
            timeouts: Timeouts::default(),
            tls: None,
            spf: None,
            dkim: None,
            dmarc: None,
            reports: None,
        };
        let mut remise = Consignee::default();
        let pair: std::net::SocketAddr = "[::ffff:192.0.2.7]:40000".parse().expect("adresse");
        let ecoute: std::net::SocketAddr = "[::ffff:127.0.0.1]:25".parse().expect("adresse");
        let resume = super::serve_connection_from(
            &mut serveur,
            &service,
            NotreDomaine,
            &mut remise,
            pair,
            ecoute,
            super::TlsMode::StartTls,
        )
        .await
        .expect("servie");
        drop(serveur);
        ecriture.await.expect("tâche cliente");
        assert_eq!(resume.messages, 1);
        let recu = String::from_utf8_lossy(&remise.boite.recu).into_owned();
        assert!(recu.contains("192.0.2.7"), "{recu}");
        assert!(!recu.contains("::ffff"), "{recu}");
        let v4: std::net::IpAddr = "192.0.2.7".parse().expect("adresse");
        assert_eq!(remise.transactions.len(), 1);
        assert_eq!(remise.transactions[0].pair, v4);
        assert_eq!(remise.sessions.len(), 1);
        assert_eq!(remise.sessions[0].pair, v4);
        assert_eq!(remise.sessions[0].port, 40000);
        assert_eq!(remise.sessions[0].ecoute, "127.0.0.1:25");
        // Une vraie adresse IPv6 ne change pas.
        let (pair, ecoute) = super::adresses_canoniques(
            "[2001:db8::1]:1".parse().expect("adresse"),
            "[::1]:25".parse().expect("adresse"),
        );
        assert_eq!(pair.to_string(), "[2001:db8::1]:1");
        assert_eq!(ecoute.to_string(), "[::1]:25");
    }

    // ── Un message refusé avant sa fin ──────────────────────────────────────

    /// De quoi faire refuser un message en cours de route, et la réponse due.
    ///
    /// `borne` est la taille du plus gros message accepté.
    fn refus_en_cours_de_route(borne: usize) -> [(&'static str, Vec<u8>, &'static str); 4] {
        [
            ("CR isolé", b"a\rb\r\n".to_vec(), "554 "),
            ("ligne trop longue", [b'x'; 70_000].to_vec(), "500 "),
            ("trop gros", b"0123456789\r\n".repeat(borne / 10), "552 "),
            (
                "trop de traces",
                b"Received: from a by b\r\n".repeat(200),
                "554 ",
            ),
        ]
    }

    /// **APRÈS UN REFUS EN COURS DE MESSAGE, LA CONNEXION SE FERME** : une seule
    /// réponse, et plus rien n'est lu comme une commande.
    #[tokio::test]
    async fn un_message_refuse_avant_sa_fin_ferme_la_connexion() {
        for (nom, faute, code) in refus_en_cours_de_route(4_096) {
            let envoi = [
                b"EHLO client.example\r\n\
                  MAIL FROM:<moi@ailleurs.example>\r\n\
                  RCPT TO:<jean@example.com>\r\n\
                  DATA\r\n"
                    .as_slice(),
                &faute,
                b"\r\nNOOP\r\n.\r\n\
                  MAIL FROM:<moi@ailleurs.example>\r\n\
                  RCPT TO:<marie@example.com>\r\n\
                  DATA\r\n\
                  Subject: suite\r\n\r\n.\r\n\
                  QUIT\r\n",
            ]
            .concat();
            let config = Config::new(b"mail.example.com", 100, 4_096, Limits::DEFAULT)
                .expect("configurable");
            let mut boite = Boite::default();
            let (resultat, dit) = conversation_avec(config, &envoi, &mut boite).await;
            let resume = resultat.expect("servie");

            let (_, apres) = dit.split_once("354 ").expect("le message est attendu");
            let reponses: Vec<&str> = apres.lines().skip(1).collect();
            assert_eq!(reponses.len(), 1, "{nom} : {dit}");
            assert!(reponses[0].starts_with(code), "{nom} : {dit}");
            assert_eq!(resume.messages, 0, "{nom}");
            assert_eq!(resume.commands, 4, "{nom}");
            assert_eq!(boite.destinataires, [b"jean@example.com".to_vec()], "{nom}");
            assert!(boite.abandonne && !boite.acheve, "{nom}");
        }
    }

    /// **L'ÉMETTEUR LIT SON REFUS, MÊME S'IL FINIT D'ENVOYER D'ABORD.**
    ///
    /// Fermer en laissant des octets non lus fait partir un `RST`, qui efface
    /// chez le pair la réponse qu'il n'a pas encore lue. Il croirait alors à une
    /// coupure, et renverrait le même message. Une vraie socket, donc : un tuyau
    /// en mémoire n'a pas de `RST`.
    #[tokio::test]
    async fn l_emetteur_lit_le_refus_avant_la_fermeture() {
        use std::io::{Read as _, Write as _};
        // Ce qu'on jette est borné par la taille d'un message : celui-ci tient.
        const BORNE: u32 = 10 * 1024 * 1024;
        for (nom, faute, code) in refus_en_cours_de_route(BORNE as usize) {
            let ecoute = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("une écoute");
            let adresse = ecoute.local_addr().expect("une adresse");
            let client = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                let mut flux = std::net::TcpStream::connect(adresse)?;
                flux.write_all(
                    b"EHLO client.example\r\n\
                      MAIL FROM:<moi@ailleurs.example>\r\n\
                      RCPT TO:<jean@example.com>\r\n\
                      DATA\r\n",
                )?;
                flux.write_all(&faute)?;
                // Bien plus que ce que les tampons du noyau retiennent.
                let reste = b"la suite du message\r\n".repeat(50_000);
                for _ in 0..8 {
                    flux.write_all(&reste)?;
                }
                flux.write_all(b".\r\n")?;
                std::thread::sleep(Duration::from_millis(50));
                let mut dit = Vec::new();
                flux.read_to_end(&mut dit)?;
                Ok(dit)
            });
            let (mut serveur, _) = ecoute.accept().await.expect("une connexion");
            let garde = garde_permissif();
            let service = Service {
                config: Config::new(b"mail.example.com", 100, BORNE.into(), Limits::DEFAULT)
                    .expect("configurable"),
                guard: &garde,
                timeouts: Timeouts::default(),
                tls: None,
                spf: None,
                dkim: None,
                dmarc: None,
                reports: None,
            };
            let mut boite = Boite::default();
            let servi =
                serve_connection(&mut serveur, &service, NotreDomaine, &mut boite, PAIR).await;
            drop(serveur);
            let dit = client.await.expect("le client");
            let dit = dit.unwrap_or_else(|cause| panic!("{nom} : {cause}"));
            let dit = String::from_utf8_lossy(&dit).into_owned();
            assert!(servi.is_ok(), "{nom} : {servi:?}");
            let derniere = dit.lines().last().unwrap_or_default();
            assert!(derniere.starts_with(code), "{nom} : {dit}");
        }
    }

    /// Un pair qui ne raccroche pas ne garde pas sa place pour autant.
    #[tokio::test]
    async fn un_pair_refuse_qui_ne_raccroche_pas_est_quitte() {
        let (mut serveur, mut client) = tokio::io::duplex(4096);
        client
            .write_all(
                b"EHLO client.example\r\n\
                  MAIL FROM:<moi@ailleurs.example>\r\n\
                  RCPT TO:<jean@example.com>\r\n\
                  DATA\r\na\rb\r\n",
            )
            .await
            .expect("écriture");
        let garde = garde_permissif();
        let service = Service {
            config: config(),
            guard: &garde,
            timeouts: Timeouts {
                data: Duration::from_millis(200),
                ..Timeouts::default()
            },
            tls: None,
            spf: None,
            dkim: None,
            dmarc: None,
            reports: None,
        };
        let mut boite = Boite::default();
        let debut = tokio::time::Instant::now();
        let servi = serve_connection(&mut serveur, &service, NotreDomaine, &mut boite, PAIR).await;
        assert!(servi.is_ok(), "{servi:?}");
        assert!(debut.elapsed() >= Duration::from_millis(200));
        assert!(debut.elapsed() < Duration::from_secs(60));
        drop(client);
    }

    /// Un pair refusé qui envoie sans fin est quitté avant le délai : ce qu'on
    /// jette de lui est borné.
    #[tokio::test]
    async fn un_pair_refuse_qui_envoie_sans_fin_est_quitte() {
        for refus in [&b"DATA\r\na\rb\r\n"[..], b"BDAT x\r\n"] {
            let (mut serveur, mut client) = tokio::io::duplex(4096);
            let client = tokio::spawn(async move {
                client
                    .write_all(
                        b"EHLO client.example\r\n\
                          MAIL FROM:<moi@ailleurs.example>\r\n\
                          RCPT TO:<jean@example.com>\r\n",
                    )
                    .await?;
                client.write_all(refus).await?;
                let mut envoyes = 0_usize;
                while client.write_all(&[b'z'; 1024]).await.is_ok() {
                    envoyes += 1024;
                }
                Ok::<usize, std::io::Error>(envoyes)
            });
            let garde = garde_permissif();
            let service = Service {
                config: Config::new(b"mail.example.com", 100, 100_000, Limits::DEFAULT)
                    .expect("configurable"),
                guard: &garde,
                timeouts: Timeouts::default(),
                tls: None,
                spf: None,
                dkim: None,
                dmarc: None,
                reports: None,
            };
            let mut boite = Boite::default();
            let debut = tokio::time::Instant::now();
            let servi =
                serve_connection(&mut serveur, &service, NotreDomaine, &mut boite, PAIR).await;
            drop(serveur);
            assert!(servi.is_ok(), "{servi:?}");
            assert!(debut.elapsed() < super::RACCROCHAGE_MAX);
            let envoyes = client.await.expect("le client").expect("le dialogue");
            assert!((90_000..300_000).contains(&envoyes), "{envoyes}");
        }
    }

    /// **LE REFUS D'UN MORCEAU ATTEND SES OCTETS** (RFC 3030 §2), et un pair qui
    /// raccroche avant la fin n'en reçoit pas.
    #[tokio::test]
    async fn le_refus_d_un_morceau_part_apres_ses_octets() {
        use tokio::io::AsyncReadExt as _;
        for entier in [true, false] {
            let (mut serveur, mut client) = tokio::io::duplex(4096);
            let client = tokio::spawn(async move {
                client.write_all(b"BDAT 6\r\nNO").await?;
                let mut dit = [0_u8; 512];
                let mut lus = 0;
                // La bannière, et rien d'autre.
                while let Ok(un) = tokio::time::timeout(
                    Duration::from_millis(100),
                    client.read(dit.get_mut(lus..).unwrap_or_default()),
                )
                .await
                {
                    lus += un?;
                }
                let avant = dit.get(..lus).unwrap_or_default().to_vec();
                if entier {
                    client.write_all(b"OP\r\nQUIT\r\n").await?;
                }
                client.shutdown().await?;
                let mut apres = Vec::new();
                client.read_to_end(&mut apres).await?;
                Ok::<_, std::io::Error>((avant, apres))
            });
            let garde = garde_permissif();
            let service = Service {
                config: config(),
                guard: &garde,
                timeouts: Timeouts::default(),
                tls: None,
                spf: None,
                dkim: None,
                dmarc: None,
                reports: None,
            };
            let mut boite = Boite::default();
            let servi =
                serve_connection(&mut serveur, &service, NotreDomaine, &mut boite, PAIR).await;
            drop(serveur);
            assert!(servi.is_ok(), "{servi:?}");
            let (avant, apres) = client.await.expect("le client").expect("le dialogue");
            let (avant, apres) = (
                String::from_utf8_lossy(&avant),
                String::from_utf8_lossy(&apres),
            );
            assert!(avant.starts_with("220 "), "{avant}");
            assert_eq!(avant.lines().count(), 1, "{avant}");
            let codes: Vec<&str> = apres.lines().filter_map(|ligne| ligne.get(..3)).collect();
            let attendus: &[&str] = if entier { &["503", "221"] } else { &[] };
            assert_eq!(codes, attendus, "{apres}");
        }
    }

    // ── Le cas nominal ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn une_transaction_complete_remet_le_message() {
        let mut boite = Boite::default();
        let (resume, dit) = conversation(
            b"EHLO client.example\r\n\
              MAIL FROM:<moi@ailleurs.example>\r\n\
              RCPT TO:<jean@example.com>\r\n\
              DATA\r\n\
              From: moi\r\n\r\nbonjour\r\n.\r\n\
              QUIT\r\n",
            &mut boite,
        )
        .await;

        let resume = resume.expect("connexion servie");
        assert_eq!(resume.messages, 1);
        // `EHLO`, `MAIL`, `RCPT`, `DATA`, `QUIT` : les lignes du message n'en
        // sont pas.
        assert_eq!(resume.commands, 5);
        // **LES DEUX EN-TÊTES DE §4.4 VIENNENT EN TÊTE, DANS CET ORDRE, ET LE
        // MESSAGE SUIT INTACT.** Le `Return-Path:` d'abord — « at the beginning
        // of the mail data » —, puis la trace, qu'un lecteur remontant le chemin
        // lit la plus récente d'abord.
        let recu = std::string::String::from_utf8_lossy(&boite.recu).into_owned();
        assert!(
            recu.starts_with(
                "Return-Path: <moi@ailleurs.example>\r\n\
                 Received: from client.example ([192.0.2.1])\r\n\tby \
                 mail.example.com with ESMTP;\r\n\t"
            ),
            "{recu:?}"
        );
        assert!(
            recu.ends_with("\r\nFrom: moi\r\n\r\nbonjour\r\n"),
            "{recu:?}"
        );
        assert!(
            !recu.contains(" for "),
            "aucun destinataire nommé : {recu:?}"
        );
        assert!(boite.acheve);
        assert!(!boite.abandonne);

        assert!(dit.starts_with("220 mail.example.com ESMTP\r\n"));
        assert!(dit.contains("250 2.0.0 Message accepted\r\n"));
        assert!(dit.ends_with("221 2.0.0 Bye\r\n"));
        // Rien n'est annoncé que cette boucle ne sache conduire.
        assert!(!dit.contains("STARTTLS"));
        assert!(!dit.contains("AUTH"));
    }

    #[tokio::test]
    async fn le_relais_est_refuse_pour_un_domaine_etranger() {
        let mut boite = Boite::default();
        let (resume, dit) = conversation(
            b"EHLO client.example\r\n\
              MAIL FROM:<moi@ailleurs.example>\r\n\
              RCPT TO:<qui@ailleurs.example>\r\n\
              QUIT\r\n",
            &mut boite,
        )
        .await;
        assert_eq!(resume.expect("servie").messages, 0);
        assert!(dit.contains("550 5.7.1 Relay access denied\r\n"));
    }

    #[tokio::test]
    async fn plusieurs_commandes_dans_une_seule_lecture_sont_toutes_traitees() {
        // Les jeter obligerait le pair à les renvoyer.
        let mut boite = Boite::default();
        let (resume, dit) = conversation(b"NOOP\r\nNOOP\r\nNOOP\r\nQUIT\r\n", &mut boite).await;
        assert_eq!(resume.expect("servie").commands, 4);
        assert_eq!(dit.matches("250 2.0.0 OK\r\n").count(), 3);
    }

    #[tokio::test]
    async fn un_pair_qui_raccroche_sans_quit_est_servi_quand_meme() {
        let mut boite = Boite::default();
        let (resume, _) = conversation(b"NOOP\r\n", &mut boite).await;
        assert_eq!(resume.expect("servie").commands, 1);
    }

    // ── Ce que la boucle refuse ─────────────────────────────────────────────

    #[tokio::test]
    async fn une_capacite_non_conduite_est_refusee_avant_la_banniere() {
        // MENTIR DÈS LA BANNIÈRE serait pire que ne rien servir : un client qui
        // aurait cru l'offre `STARTTLS` attendrait un chiffrement qui ne
        // viendrait pas.
        let menteuse = config().with_capabilities(Capabilities {
            starttls: true,
            auth: false,
            dsn: false,
        });
        let mut boite = Boite::default();
        let (resultat, dit) = conversation_avec(menteuse, b"QUIT\r\n", &mut boite).await;
        assert!(matches!(resultat, Err(Error::CapabilityNotSupported)));
        assert_eq!(dit, "", "le serveur n'a pas dit un mot");
    }

    #[tokio::test]
    async fn une_ligne_trop_longue_est_refusee_puis_la_connexion_ferme() {
        let mut boite = Boite::default();
        let mut ligne = Vec::from(b"NOOP ".as_slice());
        ligne.extend(std::iter::repeat_n(b'a', 1000));
        ligne.extend_from_slice(b"\r\nNOOP\r\n");
        let (resume, dit) = conversation(&ligne, &mut boite).await;
        assert_eq!(resume.expect("servie").commands, 1);
        assert!(dit.contains("500 5.5.2 Line too long\r\n"));
        // La seconde commande n'a jamais été traitée.
        assert!(!dit.contains("250 2.0.0 OK\r\n"));
    }

    #[tokio::test]
    async fn la_contrebande_est_refusee_et_le_verdict_n_est_pas_consulte() {
        // Le message porte un LF isolé suivi de ce qui ressemble à de nouvelles
        // commandes. Rien n'est remis, et la réponse est celle de la faute.
        let mut boite = Boite::default();
        let (resume, dit) = conversation(
            b"EHLO client.example\r\n\
              MAIL FROM:<moi@ailleurs.example>\r\n\
              RCPT TO:<jean@example.com>\r\n\
              DATA\r\n\
              corps\r\n\n.\r\nMAIL FROM:<usurpe@example.com>\r\n",
            &mut boite,
        )
        .await;
        assert_eq!(resume.expect("servie").messages, 0);
        assert!(dit.contains("554 5.6.0 Bare CR or LF in message data\r\n"));
        assert!(boite.abandonne);
        assert!(boite.recu.is_empty());
    }

    #[tokio::test]
    async fn un_echec_de_remise_ne_desynchronise_pas_la_connexion() {
        // ON CONTINUE DE LIRE APRÈS L'ÉCHEC : s'arrêter laisserait le reste du
        // message être lu comme des commandes.
        let mut boite = Boite {
            echec: Some(DeliveryFailure::Temporary),
            ..Boite::default()
        };
        let (resume, dit) = conversation(
            b"EHLO client.example\r\n\
              MAIL FROM:<moi@ailleurs.example>\r\n\
              RCPT TO:<jean@example.com>\r\n\
              DATA\r\n\
              corps\r\n.\r\n\
              NOOP\r\n\
              QUIT\r\n",
            &mut boite,
        )
        .await;
        let resume = resume.expect("servie");
        assert_eq!(resume.messages, 0);
        assert!(dit.contains("451 4.3.2 Message not accepted, try again later\r\n"));
        // La connexion a suivi : le `NOOP` d'après le message a bien été traité.
        assert!(dit.contains("250 2.0.0 OK\r\n"));
        assert!(dit.ends_with("221 2.0.0 Bye\r\n"));
        assert!(boite.abandonne);
    }

    #[tokio::test]
    async fn un_pair_qui_raccroche_en_plein_message_ne_remet_rien() {
        let mut boite = Boite::default();
        let (resume, _) = conversation(
            b"EHLO client.example\r\n\
              MAIL FROM:<moi@ailleurs.example>\r\n\
              RCPT TO:<jean@example.com>\r\n\
              DATA\r\n\
              debut sans fin\r\n",
            &mut boite,
        )
        .await;
        assert_eq!(resume.expect("servie").messages, 0);
        assert!(boite.abandonne);
        assert!(!boite.acheve);
    }

    #[tokio::test]
    async fn un_pair_muet_est_abandonne() {
        let (mut serveur, _client) = tokio::io::duplex(64);
        let mut boite = Boite::default();
        let garde = garde_permissif();
        let service = Service {
            config: config(),
            guard: &garde,
            timeouts: Timeouts {
                command: Duration::from_millis(20),
                data: Duration::from_millis(20),
                handshake: Duration::from_millis(20),
            },
            tls: None,
            spf: None,
            dkim: None,
            dmarc: None,
            reports: None,
        };
        let resultat =
            serve_connection(&mut serveur, &service, NotreDomaine, &mut boite, PAIR).await;
        assert!(matches!(resultat, Err(Error::Timeout)));
    }

    // ── Le garde ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn on_ne_dit_pas_un_mot_a_un_banni() {
        // Répondre confirmerait qu'il y a un serveur ici, et le texte du refus
        // apprendrait au pair qu'il est banni plutôt que hors service.
        let garde = SharedGuard::new(
            8,
            Thresholds {
                invalid_frames_per_minute: 0,
                ..Thresholds::DEFAULT
            },
        );
        garde.observe(PAIR, ams_guard::Event::InvalidFrame);

        let mut boite = Boite::default();
        let (resume, dit) = conversation_gardee(config(), b"QUIT\r\n", &mut boite, &garde).await;
        assert_eq!(resume.expect("servie").outcome, Outcome::Banned);
        assert_eq!(dit, "", "le serveur n'a pas dit un mot");
    }

    #[tokio::test]
    async fn un_debit_de_connexion_excessif_recoit_un_421_et_la_fermeture() {
        let garde = SharedGuard::new(
            8,
            Thresholds {
                connections_per_minute: 1,
                ..Thresholds::DEFAULT
            },
        );
        let mut boite = Boite::default();
        // La première connexion passe.
        let (premiere, _) = conversation_gardee(config(), b"QUIT\r\n", &mut boite, &garde).await;
        assert_eq!(premiere.expect("servie").outcome, Outcome::Served);
        // La seconde est refusée avant même la bannière.
        let (seconde, dit) = conversation_gardee(config(), b"QUIT\r\n", &mut boite, &garde).await;
        assert_eq!(seconde.expect("servie").outcome, Outcome::Throttled);
        assert_eq!(
            dit,
            "421 4.3.2 Service not available, closing transmission channel\r\n"
        );
        assert!(!dit.contains("220 "), "aucune bannière n'a été envoyée");
    }

    #[tokio::test]
    async fn les_trames_invalides_finissent_par_bannir_en_cours_de_connexion() {
        let garde = SharedGuard::new(
            8,
            Thresholds {
                invalid_frames_per_minute: 2,
                ..Thresholds::DEFAULT
            },
        );
        let mut boite = Boite::default();
        let (resume, dit) = conversation_gardee(
            config(),
            b"XYZZY\r\nXYZZY\r\nXYZZY\r\nNOOP\r\n",
            &mut boite,
            &garde,
        )
        .await;
        let resume = resume.expect("servie");
        assert_eq!(resume.outcome, Outcome::Throttled);
        // Le pair a reçu ses trois réponses, PUIS la fermeture. L'ordre compte.
        assert_eq!(
            dit.matches("500 5.5.1 Command not recognised\r\n").count(),
            3
        );
        assert!(dit.ends_with("421 4.3.2 Service not available, closing transmission channel\r\n"));
        // Le `NOOP` qui suivait n'a jamais été traité.
        assert!(!dit.contains("250 2.0.0 OK\r\n"));
    }

    #[tokio::test]
    async fn les_refus_legitimes_ne_bannissent_personne() {
        // UN EXPÉDITEUR QUI SE TROMPE D'ADRESSE N'EST PAS UN ATTAQUANT. Vingt
        // destinataires refusés, sous un seuil de deux trames invalides.
        let garde = SharedGuard::new(
            8,
            Thresholds {
                invalid_frames_per_minute: 2,
                ..Thresholds::DEFAULT
            },
        );
        let mut envoi =
            Vec::from(b"EHLO client.example\r\nMAIL FROM:<moi@ailleurs.example>\r\n".as_slice());
        for _ in 0..20 {
            envoi.extend_from_slice(b"RCPT TO:<qui@ailleurs.example>\r\n");
        }
        envoi.extend_from_slice(b"QUIT\r\n");

        let mut boite = Boite::default();
        let (resume, dit) = conversation_gardee(config(), &envoi, &mut boite, &garde).await;
        assert_eq!(resume.expect("servie").outcome, Outcome::Served);
        assert_eq!(dit.matches("550 5.7.1 Relay access denied\r\n").count(), 20);
        assert!(dit.ends_with("221 2.0.0 Bye\r\n"));
    }

    #[tokio::test]
    async fn le_garde_partage_survit_aux_connexions() {
        // C'est tout l'intérêt : ce qu'une connexion a appris sert à la suivante.
        let garde = SharedGuard::new(
            8,
            Thresholds {
                invalid_frames_per_minute: 1,
                ..Thresholds::DEFAULT
            },
        );
        let mut boite = Boite::default();
        let (premiere, _) =
            conversation_gardee(config(), b"XYZZY\r\nXYZZY\r\n", &mut boite, &garde).await;
        assert_eq!(premiere.expect("servie").outcome, Outcome::Throttled);
        assert_eq!(garde.tracked(), 1);

        let (seconde, dit) = conversation_gardee(config(), b"NOOP\r\n", &mut boite, &garde).await;
        assert_eq!(seconde.expect("servie").outcome, Outcome::Banned);
        assert_eq!(dit, "");
    }

    #[test]
    fn les_delais_par_defaut_suivent_la_rfc() {
        // RFC 5321 §4.5.3.2 : cinq minutes entre deux commandes.
        let defaut = Timeouts::default();
        assert_eq!(defaut.command, Duration::from_secs(300));
        assert!(defaut.data > defaut.command);
        // La poignée de main est plus courte que l'attente d'une commande, et
        // c'est le sens même du réglage : rien ne s'y compose, rien n'y est tapé.
        assert!(defaut.handshake < defaut.command);
        assert!(!format!("{defaut:?}").is_empty());
        assert_eq!(
            Summary::default(),
            Summary {
                commands: 0,
                messages: 0,
                tls: false,
                authenticated: false,
                outcome: Outcome::Served,
                dkim: DkimTally::default(),
                dmarc: DmarcTally::default(),
                chiffrement: None,
                mecanisme: None,
                compte: crate::journal::Compte::default(),
            }
        );
    }

    /// Un domaine relève de lui-même et de ses parents, sur une frontière
    /// d'étiquette, sans casse.
    #[test]
    fn un_domaine_releve_de_ses_parents() {
        assert!(releve_de("example.org", "example.org"));
        assert!(releve_de("mail.example.org", "Example.ORG"));
        assert!(releve_de("mail.example.org.", "example.org"));
        assert!(!releve_de("example.org", "ample.org"));
        assert!(!releve_de("example.org", "mail.example.org"));
        assert!(!releve_de("example.org", ""));
        assert!(!releve_de("é.org", "x.org"));
    }
}
