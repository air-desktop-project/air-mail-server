//! La remise SORTANTE : trouver le serveur d'un domaine, et lui parler.
//!
//! # C'est le premier endroit où ce serveur PARLE À UN INCONNU
//!
//! Jusqu'ici, tout venait à lui : des pairs frappaient à la porte, et il
//! répondait. Émettre inverse la relation, et avec elle toutes les questions de
//! confiance. **Le serveur qu'on va joindre est désigné par le destinataire** —
//! c'est-à-dire par quiconque publie un `MX` — et ce qu'il répondra est une
//! entrée hostile comme une autre.
//!
//! # Trois refus qui ont l'air d'être le même, et qui ne le sont pas
//!
//! - **`4yz`** : réessayer plus tard a un sens. Jeter le message ici, c'est
//!   perdre du courrier qui serait passé.
//! - **`5yz`** : réessayer n'en a aucun. Insister, c'est harceler un serveur qui
//!   a dit non, et remplir une file qui ne se videra jamais.
//! - **Le `MX` nul** (RFC 7505) : le domaine déclare ne recevoir AUCUN courrier.
//!   C'est un refus définitif publié à l'avance, et le confondre avec une panne
//!   ferait réessayer des jours durant ce qu'un domaine a explicitement fermé.
//!
//! # LE CHIFFREMENT EST OPPORTUNISTE, ET IL N'AUTHENTIFIE PERSONNE
//!
//! Voir `air_tls::relay_config` : le `MX` vient d'un DNS non validé, et vérifier
//! un certificat contre un nom qu'un attaquant vient de choisir ne prouverait
//! rien. Ce qui est acquis est réel et limité — un espion passif ne lit plus
//! rien — et ce qui ne l'est pas est écrit plutôt que tu.
//!
//! **Le repli, lui, n'est pas opportuniste** : un serveur qui annonce `STARTTLS`
//! puis refuse la poignée de main ne nous fera pas parler en clair. C'est
//! exactement le levier d'une attaque par déclassement.

use core::time::Duration;
use std::io::Write as _;
use std::net::SocketAddr;
use std::string::{String, ToString as _};
use std::sync::Arc;
use std::vec::Vec;

use air_dane::{Policy, Unreachable};
use ams_proto_smtp::{Limits, Reply, Status, Stuffer, reply_len, stuffed_max};
use ams_session::{
    CLIENT_COMMAND_MAX, ClientConfig, ClientDsn, ClientOutcome, ClientStep, SmtpClient,
};
use ams_tls_systeme::{CRYPTOGRAPHIE, horloge};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::connection::lire;
use crate::journal::{Politique, Tentative};
use crate::resolver::{Mx, Resolver};

/// Un relais de sortie : tout ce qui part passe par lui.
///
/// # POURQUOI CETTE FONCTION EXISTE
///
/// Beaucoup de machines n'émettent pas en direct — parce que leur adresse n'a
/// pas d'histoire, parce que l'hébergeur ferme le 25 sortant, ou parce que la
/// délivrabilité se loue. Elles confient alors leur courrier à un service qui
/// l'expédie sous SA réputation, et s'authentifient auprès de lui.
///
/// C'est l'équivalent du `relayhost` de Postfix, et il a été ajouté pour
/// remplacer exactement cela sur une machine qui l'employait.
///
/// # CE QU'ON PERD, ET QUI SE DIT
///
/// DANE et MTA-STS protègent le chemin jusqu'au serveur du DESTINATAIRE. Ce
/// chemin, on ne le parcourt plus : c'est le relais qui le fait, et on ne voit
/// pas comment. Les deux cessent donc de s'appliquer, et ce n'est pas un
/// oubli — c'est ce qu'on a accepté en confiant le courrier à un tiers.
///
/// # CE QU'ON NE PERD PAS
///
/// Le chiffrement jusqu'au relais est EXIGÉ, sans réglage pour l'affaiblir :
/// §4 de RFC 4954 interdit `PLAIN` en clair, et un mot de passe qui traverse un
/// réseau en clair est un mot de passe volé. La signature DKIM, elle, est
/// apposée AVANT — le relais reçoit un message déjà signé de notre domaine.
///
/// # ET SON CERTIFICAT EST VÉRIFIÉ, CONTRE L'USAGE
///
/// Postfix expédie par défaut sous `smtp_tls_security_level = encrypt`, qui
/// chiffre SANS vérifier le certificat. C'est défendable entre MTA — mieux vaut
/// du chiffre non vérifié que du clair — et ce ne l'est PAS ici : on présente un
/// mot de passe, et un pair qu'on n'a pas identifié peut être n'importe qui.
///
/// La vérification est donc ordinaire — chaîne, nom et dates —, contre les
/// autorités que l'exploitant a nommées. **Sans autorités, le relais ne se
/// configure pas** : il n'y a pas de mode dégradé, parce qu'un mode dégradé
/// serait celui qu'on emploierait par défaut.
#[derive(Debug, Clone)]
pub struct Relayhost {
    /// Le nom du relais, tel qu'on le résout et tel qu'on le vérifie en TLS.
    pub host: String,
    /// Son port. Le 465 pour un TLS implicite, le 587 pour un `STARTTLS`.
    pub port: u16,
    /// Le TLS est-il monté d'emblée, sans `STARTTLS` (RFC 8314 §3) ?
    pub implicit_tls: bool,
    /// L'identité du compte que nous avons chez lui.
    pub user: String,
    /// Le secret. Il ne sort jamais en clair.
    pub password: String,
    /// De quoi VÉRIFIER le relais : chaîne, nom et dates.
    ///
    /// C'est la même configuration que celle de MTA-STS, et pour la même raison :
    /// elle vérifie comme un navigateur, contre des autorités nommées.
    pub tls: Arc<rustls::ClientConfig>,
}

/// Le port de la remise entre serveurs (RFC 5321 §4.1.1).
///
/// **Ce n'est pas 587**, qui est celui de la SOUMISSION — là où un humain
/// authentifié dépose son courrier. Les confondre ferait frapper à une porte qui
/// exige une authentification qu'on n'a pas.
pub const SMTP_PORT: u16 = 25;

/// Le nombre de CANDIDATS d'une tournée, tous `MX` confondus.
///
/// L'équivalent de `smtp_mx_address_limit` de Postfix, et sa valeur par défaut.
/// Un candidat est une adresse essayée, **ou** un serveur écarté sans qu'aucune
/// adresse ait été essayée — panne `TLSA`, hors politique MTA-STS, aucune
/// adresse. Postfix ne compte que les adresses ; compter aussi les serveurs
/// écartés borne de même les questions DNS (`TLSA`, `A`, `AAAA`) qu'un `MX` de
/// cent noms ferait poser.
///
/// Au-delà, rien n'est tenté — ni question, ni connexion — et la remise est
/// ajournée sur l'issue la plus parlante rencontrée.
///
/// **Dans le code, et non dans la configuration**, comme les autres bornes de
/// ce dépôt (`SIGNATURES_MAX` de DKIM) : c'est une défense, pas une préférence.
const CANDIDATS_MAX: usize = 5;

/// Le nombre de sessions qui ont joint un pair et se sont conclues par
/// `NoEncryption` avant que la tournée ne s'arrête.
///
/// Ce n'est pas seulement le chiffrement EXIGÉ qui manque : **en opportuniste
/// aussi**, un pair qui annonce `STARTTLS` puis le refuse ou rate la poignée de
/// main rend `NoEncryption`, et cette session compte.
///
/// L'équivalent de `smtp_mx_session_limit` de Postfix, et sa valeur par défaut.
/// **Le décompte diffère** : Postfix ne compte pas une session dont la poignée
/// de main TLS échoue ; ici, c'est précisément elle qu'on compte. Une session
/// qui aboutit — remise, refus SMTP — arrête de toute façon la tournée, si bien
/// que le décompte de Postfix ne bornerait rien. Ce qui coûte est la poignée de
/// main ratée, et c'est elle qui se borne.
///
/// Conséquence assumée : un premier `MX` à deux adresses qui refusent toutes
/// deux le chiffrement épuise la borne, et la remise est ajournée sans essayer
/// le suivant.
const SESSIONS_MAX: usize = 2;

/// Ce qu'une remise a donné.
/// Ce qu'un pair a dit en refusant.
///
/// # LE CODE NE SUFFIT PAS, ET C'EST TOUT L'OBJET DE CE TYPE
///
/// `550` couvre aussi bien une boîte inconnue qu'un refus de politique. Ce qui
/// distingue les deux est l'ÉTAT ÉTENDU (RFC 3463) et le TEXTE — souvent la
/// seule chose exploitable qu'un déposant recevra, l'adresse d'une page
/// d'explication comprise. Les jeter pour n'en garder que le nombre obligeait à
/// écrire une phrase à la place du pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refus {
    /// Le code de trois chiffres.
    pub code: u16,
    /// L'état étendu que le pair a écrit, s'il s'accorde avec son code (§3.2).
    pub status: Option<Status>,
    /// Ce que le pair a dit, tel qu'il l'a dit. **Vide s'il n'a rien dit qu'on
    /// puisse rendre** — le champ est alors omis, jamais inventé.
    pub diagnostic: String,
}

/// Ce qu'une tentative de remise a donné.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayOutcome {
    /// Le message est parti, et le pair l'a pris en charge.
    Delivered {
        /// Destinataires acceptés.
        accepted: usize,
        /// Destinataires refusés — la remise a eu lieu pour les autres.
        refused: usize,
        /// La conversation était-elle chiffrée ?
        encrypted: bool,
        /// Le pair a-t-il été AUTHENTIFIÉ par DANE (RFC 7672) ?
        ///
        /// # CE N'EST PAS LA MÊME CHOSE QUE `encrypted`, ET LA NUANCE EST TOUT
        ///
        /// Chiffré sans authentifié, c'est le chiffrement opportuniste : un
        /// espion passif ne lit rien, un attaquant actif lit tout. Authentifié,
        /// c'est le domaine lui-même qui a dit dans son DNS signé quel
        /// certificat il présenterait — il n'y a plus de tiers à croire.
        ///
        /// **Il est rendu pour être COMPTÉ.** Une protection qu'on ne voit pas
        /// est une protection qu'on croit avoir.
        authenticated: bool,
        /// Le pair a-t-il pris en charge les demandes de RFC 3461 ?
        ///
        /// Vrai, c'est LUI qui rendra compte, et nous n'émettons rien : deux
        /// rapports pour un même envoi laisseraient le déposant sans savoir
        /// lequel croire (§5.2.1).
        dsn_forwarded: bool,
    },
    /// Refus **définitif**. Ne pas réessayer.
    Rejected(Refus),
    /// Refus **temporaire**. Réessayer plus tard.
    Deferred(Refus),
    /// Le domaine déclare ne recevoir aucun courrier (RFC 7505). Définitif.
    NullMx,
    /// Aucun serveur n'a pu être joint. **Temporaire** : une panne de réseau
    /// n'est pas un refus, et la traiter comme tel perdrait du courrier.
    Unreachable,
    /// Le pair ne sait pas chiffrer, et on l'exigeait.
    NoEncryption,
    /// Le relais de sortie ne nous a pas laissés passer.
    ///
    /// Ou il n'offre pas `AUTH PLAIN`, ou il a refusé nos identifiants. **C'est
    /// TEMPORAIRE** : le message n'y est pour rien, et le rendre à son
    /// expéditeur ferait payer à un utilisateur une erreur de configuration.
    RelayAuth,
    /// Ce que le pair a dit n'est pas du SMTP, ou pas à cet endroit.
    Protocol,
    /// **Le serveur n'est pas dans la politique MTA-STS du domaine.**
    ///
    /// §5 de RFC 8461 : une politique `enforce` qui ne nomme pas ce serveur
    /// interdit d'y remettre. C'est TEMPORAIRE — le domaine corrige sa politique
    /// ou son `MX`, et le message repartira — et surtout, ce n'est **pas** un
    /// refus du pair : on ne lui a rien demandé.
    PolicyMismatch,
    /// Le message ou une adresse ne peut pas être émis tel quel.
    ///
    /// Un `LF` isolé dans le corps, un `CRLF` dans une adresse : ce sont des
    /// fautes **de notre côté**, et les envoyer serait pire que de les voir.
    Unsendable,
}

/// Un message à remettre.
#[derive(Debug, Clone, Copy)]
pub struct Outgoing<'a> {
    /// L'expéditeur d'enveloppe. **Vide vaut `<>`**.
    pub sender: &'a str,
    /// Les destinataires, chez le même domaine.
    pub recipients: &'a [String],
    /// Le message, en-têtes compris, lignes terminées par `CRLF`.
    pub body: &'a [u8],
    /// Ce que le déposant a demandé du sort de son message (RFC 3461 §5.2.1).
    ///
    /// **CE N'EST PAS À NOUS DE LE GARDER.** Un serveur intermédiaire qui lit
    /// `NOTIFY=NEVER` et ne le transmet pas laisse le saut suivant émettre le
    /// rapport que le déposant avait explicitement refusé. La demande suit le
    /// message aussi loin que des serveurs savent la lire.
    pub dsn: Option<ClientDsn<'a>>,
}

/// De quoi remettre du courrier à d'autres serveurs.
#[derive(Debug, Clone)]
pub struct Relay {
    resolveur: Resolver,
    tls: Arc<rustls::ClientConfig>,
    /// Le nom qu'on annonce à l'`EHLO`.
    nom: String,
    /// Le relais de sortie, quand l'exploitant en a nommé un.
    relais: Option<Arc<Relayhost>>,
    /// Le port où l'on frappe. Toujours 25, sauf sous test.
    port: u16,
    /// Exige-t-on le chiffrement ?
    exige_tls: bool,
    /// Le temps accordé à chaque lecture.
    delai: Duration,
    /// Où consigner ce qu'on rapportera aux domaines qui le demandent.
    ///
    /// **`None` NE CHANGE AUCUNE REMISE** : un serveur qui ne rapporte pas remet
    /// exactement comme avant. Il laisse simplement les domaines d'en face
    /// découvrir leurs pannes de chiffrement à leur courrier qui n'arrive plus.
    rapports: Option<Arc<crate::tlsreports::TlsReports>>,
    /// De quoi évaluer MTA-STS, si l'exploitant l'a demandé.
    ///
    /// **`None` NE REFUSE RIEN** : sans magasin de racines ni cache, MTA-STS
    /// n'est pas évalué, et la remise est ce qu'elle était — DANE si le domaine
    /// publie un `TLSA`, opportuniste sinon.
    sts: Option<Arc<crate::mtasts::Sts>>,
    /// Se présente-t-on par `XABOUT` aux pairs qui l'annoncent (0.2.45) ?
    presente: bool,
}

impl Relay {
    /// Prépare un remetteur.
    #[must_use]
    pub fn new(
        resolveur: Resolver,
        tls: Arc<rustls::ClientConfig>,
        nom: String,
        exige_tls: bool,
        delai: Duration,
    ) -> Self {
        Self {
            resolveur,
            tls,
            nom,
            port: SMTP_PORT,
            exige_tls,
            delai,
            // **PAS DE RELAIS, SAUF DEMANDE EXPRESSE.** Le défaut est la remise
            // directe : c'est celle qui ne confie le courrier à personne.
            relais: None,
            // **ON N'ÉVALUE PAS MTA-STS, SAUF DEMANDE EXPRESSE.** Le
            // constructeur ne le prend pas : un argument de plus dans une liste
            // qui en compte cinq se passe à l'envers sans que le compilateur
            // bronche, et celui-ci décide de remises.
            sts: None,
            rapports: None,
            // **ON NE SE PRÉSENTE PAS, SAUF DEMANDE EXPRESSE** : dire son
            // logiciel et sa version est un choix de l'exploitant.
            presente: false,
        }
    }

    /// Se présente par `XABOUT` aux pairs qui l'annoncent, sous TLS — voir
    /// [`crate::PRESENTATION`].
    #[must_use]
    pub fn with_presentation(mut self) -> Self {
        self.presente = true;
        self
    }

    /// Lui donne de quoi consigner ce qu'il rapportera (RFC 8460).
    #[must_use]
    pub fn with_tls_reports(mut self, rapports: Arc<crate::tlsreports::TlsReports>) -> Self {
        self.rapports = Some(rapports);
        self
    }

    /// Lui donne de quoi évaluer MTA-STS (RFC 8461).
    ///
    /// **C'est la seule façon de l'activer**, et elle laisse une ligne à lire au
    /// démarrage du serveur.
    #[must_use]
    pub fn with_mtasts(mut self, sts: Arc<crate::mtasts::Sts>) -> Self {
        self.sts = Some(sts);
        self
    }

    /// Donne à ce remetteur un RELAIS DE SORTIE.
    ///
    /// # CE QUE CELA CHANGE, ET CE QUE CELA COÛTE
    ///
    /// Tout part alors chez ce relais, quel que soit le destinataire. Le `MX` du
    /// domaine visé n'est plus interrogé — ce n'est plus notre affaire —, et
    /// avec lui **DANE et MTA-STS cessent de s'appliquer** : ils protègent le
    /// chemin jusqu'au serveur d'un destinataire, et ce chemin est désormais
    /// parcouru par quelqu'un d'autre.
    ///
    /// C'est une perte réelle, et elle est le prix de la fonction : on troque
    /// une protection qu'on vérifie soi-même contre la réputation d'un tiers.
    /// Le chiffrement jusqu'au relais, lui, reste EXIGÉ — voir [`Relayhost`].
    #[must_use]
    pub fn with_relayhost(mut self, relais: Arc<Relayhost>) -> Self {
        self.relais = Some(relais);
        self
    }

    /// Remet au relais de sortie, et à lui seul.
    ///
    /// # LE CHIFFREMENT EST EXIGÉ, ET IL N'Y A PAS DE RÉGLAGE
    ///
    /// On présente un mot de passe : §4 de RFC 4954 interdit `PLAIN` en clair,
    /// et un secret qui traverse un réseau en clair est un secret volé. Que le
    /// relais parle en TLS implicite (le 465) ou monte par `STARTTLS` (le 587),
    /// le résultat est le même — sans chiffrement, rien ne part.
    ///
    /// # ON ESSAIE TOUTES SES ADRESSES
    ///
    /// Un relais de service porte souvent plusieurs `A` et `AAAA`, et une seule
    /// injoignable ne doit pas retenir le courrier.
    async fn envoyer_au_relais(
        &self,
        relais: &Relayhost,
        message: &Outgoing<'_>,
    ) -> (RelayOutcome, Tentative) {
        // **LE RELAIS EST NOMMÉ MÊME QUAND IL NE RÉPOND PAS** : c'est lui
        // qu'on cherchait, et le journal doit dire qui a manqué.
        let neuve = || Tentative {
            relais: true,
            hote: Some(relais.host.clone()),
            politique: Politique::SansObjet,
            ..Tentative::default()
        };
        let adresses = self.resolveur.addresses(relais.host.as_bytes()).await;
        let mut retenue = neuve();
        let mut issue = RelayOutcome::Unreachable;
        let mut candidats: usize = 0;
        for adresse in adresses {
            candidats = candidats.saturating_add(1);
            let mut tentative = neuve();
            tentative.candidats = candidats;
            issue = self
                .send_to_complet(
                    &relais.host,
                    SocketAddr::new(adresse, relais.port),
                    message,
                    None,
                    // Le chiffrement est exigé jusqu'au relais. La
                    // configuration qui le vérifie est la sienne, choisie dans
                    // `monter` avant toute autre.
                    Exigence::Chiffrement,
                    relais.implicit_tls,
                    &mut tentative,
                )
                .await;
            retenue = tentative;
            // **UN REFUS ARRÊTE LA TOURNÉE.** Le relais qui dit non à une
            // adresse dira non à l'autre : ce sont les mêmes machines.
            if !matches!(issue, RelayOutcome::Unreachable) {
                break;
            }
        }
        // **LE TOTAL DES ADRESSES ESSAYÉES**, posé sur ce qu'on rend.
        retenue.candidats = candidats;
        (issue, retenue)
    }

    /// Les identifiants à présenter, s'il y a un relais.
    fn identifiants_du_relais(&self) -> Option<ams_session::ClientCredentials<'_>> {
        self.relais
            .as_ref()
            .map(|relais| ams_session::ClientCredentials {
                user: relais.user.as_bytes(),
                password: relais.password.as_bytes(),
            })
    }

    /// Change le port. **Réservé aux tests** : en production c'est 25, et un
    /// autre port ne joindrait personne.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Remet un message au domaine d'un destinataire.
    ///
    /// # L'ordre des serveurs est celui du domaine, pas le nôtre
    ///
    /// On essaie les `MX` par préférence croissante, et pour chacun toutes ses
    /// adresses. **Un refus arrête la tournée** : un `5yz` du premier serveur
    /// n'est pas une invitation à demander au suivant s'il est plus complaisant.
    /// Seul ce qui n'a pas abouti — machine injoignable, panne `TLSA`, serveur
    /// hors politique MTA-STS, chiffrement ou authentification refusés — fait
    /// passer au suivant (voir `passe_au_suivant`), dans la limite de
    /// `CANDIDATS_MAX` candidats et de `SESSIONS_MAX` sessions par tournée.
    pub async fn send(&self, domaine: &str, message: &Outgoing<'_>) -> RelayOutcome {
        self.send_rapporte(domaine, message).await.0
    }

    /// Comme [`Relay::send`], et rend en plus ce qu'on a appris de l'hôte
    /// retenu — de quoi écrire la ligne de journal de la remise (0.2.77,
    /// voir [`crate::journal::RemiseSortante`]).
    ///
    /// **L'issue est exactement celle de [`Relay::send`]** : cette fonction en
    /// est le corps, et `send` n'en garde que la première moitié.
    pub async fn send_rapporte(
        &self,
        domaine: &str,
        message: &Outgoing<'_>,
    ) -> (RelayOutcome, Tentative) {
        // **UN RELAIS DE SORTIE COURT-CIRCUITE TOUT CE QUI SUIT.**
        //
        // Ni `MX`, ni `TLSA`, ni politique MTA-STS : ce n'est plus nous qui
        // joignons le destinataire. Interroger son `MX` coûterait une résolution
        // par message pour une réponse dont on ne ferait rien, et évaluer sa
        // politique laisserait croire qu'on l'applique.
        if let Some(relais) = self.relais.as_ref() {
            return self.envoyer_au_relais(relais, message).await;
        }
        let mut retenue = Tentative::default();
        let (serveurs, mx_authentique): (Vec<String>, bool) =
            match self.resolveur.mx(domaine.as_bytes()).await {
                Mx::Trouves {
                    serveurs,
                    authentique,
                } => (
                    serveurs
                        .into_iter()
                        .map(|(_, nom)| String::from_utf8_lossy(&nom).into_owned())
                        .collect(),
                    authentique,
                ),
                // RFC 5321 §5.1 : sans `MX`, c'est le nom lui-même qui reçoit.
                //
                // **ET DANE NE S'Y APPLIQUE PAS.** §2.2 de RFC 7672 demande que
                // la ABSENCE de `MX` soit elle-même prouvée par DNSSEC, ce que
                // ce résolveur ne rend pas : le bit `AD` d'une réponse vide ne
                // dit pas de quoi il parle. Retomber sur l'opportuniste est le
                // seul refus honnête — on ne prétend pas ce qu'on n'a pas.
                Mx::Absent => (std::vec![domaine.to_string()], false),
                Mx::Nul => return (RelayOutcome::NullMx, retenue),
                Mx::Panne => return (RelayOutcome::Unreachable, retenue),
            };

        // **MTA-STS SE CHERCHE PAR DOMAINE, ET UNE SEULE FOIS** (§3.1 de
        // RFC 8461) : c'est le domaine du destinataire qui publie, et sa
        // politique vaut pour tous ses serveurs.
        let politique = self.politique_pour(domaine).await;

        // **L'ISSUE RENDUE SI AUCUN SERVEUR N'ABOUTIT** : la plus parlante de
        // celles qu'on a rencontrées (voir `plus_parlante`), et non la
        // dernière — un dernier serveur injoignable ne doit pas effacer le
        // refus de chiffrer d'un premier.
        let mut issue = RelayOutcome::Unreachable;
        // **DEUX BORNES PAR TOURNÉE** : `CANDIDATS_MAX` et `SESSIONS_MAX`.
        let mut candidats: usize = 0;
        let mut sessions: usize = 0;
        for hote in &serveurs {
            if candidats >= CANDIDATS_MAX {
                break;
            }
            let pour_cet_hote = |politique: Politique, candidats: usize| Tentative {
                hote: Some(hote.clone()),
                politique,
                candidats,
                ..Tentative::default()
            };
            // **LE `TLSA` SE CHERCHE PAR SERVEUR, PAS PAR DOMAINE** (§3.1 de
            // RFC 7672) : c'est le nom du `MX` qui publie, et deux serveurs d'un
            // même domaine peuvent porter deux certificats. **CHAQUE SERVEUR
            // GARDE DONC SA PROPRE DÉCISION**, DANE ou MTA-STS : passer au
            // suivant ne transporte rien de ce qu'on a appris du précédent.
            let (dane, chiffrement) = match self.dane_pour(hote, mx_authentique).await {
                // **UNE PANNE DE RÉSOLUTION `TLSA` FERME CE SERVEUR** (§2.1.2
                // de RFC 7672) : on ne sait pas ce que le domaine a publié, et
                // remettre en opportuniste laisserait à qui a provoqué la panne
                // le choix de nous faire parler en clair. Il est traité comme
                // injoignable : on passe au suivant, et sans suivant la remise
                // est ajournée.
                Dane::Panne(echec) => {
                    candidats = candidats.saturating_add(1);
                    self.consigner_panne_tlsa(domaine, hote, echec);
                    retenir(
                        &mut issue,
                        &mut retenue,
                        RelayOutcome::Unreachable,
                        pour_cet_hote(Politique::DanePanne(echec.name()), candidats),
                    );
                    continue;
                }
                Dane::Opportuniste => (None, false),
                Dane::Chiffrement => (None, true),
                Dane::Authentification(configuration) => (Some(configuration), false),
            };
            // **DANE L'EMPORTE** (§2 de RFC 8461). Quand un domaine publie les
            // deux, c'est celui dont la confiance ne passe par aucun tiers qui
            // décide, et MTA-STS n'est même pas consulté.
            let sts = match dane {
                Some(_) => Consigne::Aucune,
                None => self.consigne(politique.as_deref(), hote),
            };
            let politique_de_l_hote = politique_de(dane.is_some(), chiffrement, sts);
            if sts == Consigne::Interdit {
                // **CE SERVEUR N'EST PAS DANS LA POLITIQUE.** On n'y remet pas,
                // et l'on essaie le suivant : le domaine a peut-être publié une
                // liste dont celui-ci a été retiré. On le consigne ICI, pour LUI
                // seul : un autre serveur écarté pour une autre raison ne
                // portera pas ce résultat.
                candidats = candidats.saturating_add(1);
                self.consigner(
                    domaine,
                    hote,
                    false,
                    politique.as_deref(),
                    &RelayOutcome::PolicyMismatch,
                );
                retenir(
                    &mut issue,
                    &mut retenue,
                    RelayOutcome::PolicyMismatch,
                    pour_cet_hote(politique_de_l_hote, candidats),
                );
                continue;
            }
            // MTA-STS en `enforce` vérifie le certificat, ce qui contient le
            // chiffrement ; un jeu `TLSA` inutilisable n'exige que le second.
            let exigence = match (sts, chiffrement) {
                (Consigne::Exige, _) => Exigence::MtaSts,
                (_, true) => Exigence::Chiffrement,
                (_, false) => Exigence::Aucune,
            };
            let adresses = self.resolveur.addresses(hote.as_bytes()).await;
            if adresses.is_empty() {
                candidats = candidats.saturating_add(1);
                retenir(
                    &mut issue,
                    &mut retenue,
                    RelayOutcome::Unreachable,
                    pour_cet_hote(politique_de_l_hote, candidats),
                );
                continue;
            }
            for adresse in adresses {
                if candidats >= CANDIDATS_MAX {
                    retenue.candidats = candidats;
                    return (issue, retenue);
                }
                candidats = candidats.saturating_add(1);
                let mut tentative = pour_cet_hote(politique_de_l_hote, candidats);
                let essai = self
                    .send_to_complet(
                        hote,
                        SocketAddr::new(adresse, self.port),
                        message,
                        dane.as_ref(),
                        exigence,
                        false,
                        &mut tentative,
                    )
                    .await;
                // **ON CONSIGNE CHAQUE ESSAI, RÉUSSI COMME MANQUÉ.** §4.2 exige
                // les DEUX comptes : un rapport qui ne dirait que les échecs ne
                // permettrait pas de savoir s'ils sont l'exception ou la règle.
                self.consigner(domaine, hote, dane.is_some(), politique.as_deref(), &essai);
                if !passe_au_suivant(&essai) {
                    let mut tentative = tentative;
                    tentative.candidats = candidats;
                    return (essai, tentative);
                }
                if essai == RelayOutcome::NoEncryption {
                    sessions = sessions.saturating_add(1);
                }
                retenir(&mut issue, &mut retenue, essai, tentative);
                if sessions >= SESSIONS_MAX {
                    retenue.candidats = candidats;
                    return (issue, retenue);
                }
            }
        }
        // **LE TOTAL, ET NON LE RANG DE L'HÔTE RETENU.** `retenir` garde l'hôte
        // dont l'issue est rendue ; un `MX1` qui refuse de chiffrer suivi d'un
        // `MX2` injoignable nomme `MX1`, et la ligne doit dire que la tournée en
        // a compté deux.
        retenue.candidats = candidats;
        (issue, retenue)
    }

    /// Consigne une panne de la question `TLSA` d'un serveur, pour le rapport
    /// TLS (RFC 8460), sous le genre `tlsa` : c'est une défaillance propre à
    /// DANE, et la politique — les `TLSA` — n'a pas pu être retenue, d'où des
    /// lignes vides.
    ///
    /// - **`dnssec-invalid`** (§4.3.2.1 : « no valid records were returned
    ///   from the recursive resolver ») : la réponse « bogus », ou la question
    ///   qui a échoué ;
    /// - **`tlsa-invalid`** (« a validation error in the TLSA record ») : le
    ///   jeu a été lu, et `air-dane` le refuse tel quel — au-delà de sa borne,
    ///   ou une réponse « secure » vide.
    fn consigner_panne_tlsa(&self, domaine: &str, hote: &str, echec: ams_tlsrpt::ResultType) {
        let Some(rapports) = self.rapports.as_ref() else {
            return;
        };
        rapports.observer(&crate::tlsreports::TlsObservation {
            domain: String::from(domaine),
            mx_host: String::from(hote),
            policy_type: ams_tlsrpt::PolicyType::Tlsa,
            policy_strings: Vec::new(),
            mx_hosts: Vec::new(),
            failure: Some(echec),
        });
    }

    /// Consigne ce qu'un essai a appris, pour le rapport TLS (RFC 8460).
    ///
    /// **RIEN NE SE FAIT SI PERSONNE NE RAPPORTE** : le journal n'existe que si
    /// l'exploitant a nommé un dossier, et la question « ce domaine demande-t-il
    /// un rapport ? » se pose au dépôt, pas ici — une résolution DNS de plus par
    /// message doublerait le trafic pour une réponse qui ne change pas d'une
    /// heure à l'autre.
    fn consigner(
        &self,
        domaine: &str,
        hote: &str,
        dane: bool,
        politique: Option<&str>,
        issue: &RelayOutcome,
    ) {
        let Some(rapports) = self.rapports.as_ref() else {
            return;
        };
        let (genre, lignes, serveurs) = match (dane, politique) {
            (true, _) => (ams_tlsrpt::PolicyType::Tlsa, Vec::new(), Vec::new()),
            (false, Some(texte)) => {
                let mut place = [""; ams_mtasts::MX_MAX];
                let serveurs = ams_mtasts::parse_policy(texte, &mut place)
                    .map(|lue| lue.mx().iter().map(|un| String::from(*un)).collect())
                    .unwrap_or_default();
                (
                    ams_tlsrpt::PolicyType::Sts,
                    texte.lines().map(String::from).collect(),
                    serveurs,
                )
            }
            (false, None) => (
                ams_tlsrpt::PolicyType::NoPolicyFound,
                Vec::new(),
                Vec::new(),
            ),
        };
        rapports.observer(&crate::tlsreports::TlsObservation {
            domain: String::from(domaine),
            mx_host: String::from(hote),
            policy_type: genre,
            policy_strings: lignes,
            mx_hosts: serveurs,
            failure: cause_de(issue, dane),
        });
    }

    /// Ce que la politique MTA-STS du domaine dit de ce serveur.
    ///
    /// # `testing` CONSIGNE, ET REMET QUAND MÊME
    ///
    /// §5.2 : `testing` dit « je m'installe, ne refusez pas encore ». On évalue,
    /// on écrit ce qui aurait échoué, et l'on remet. L'ignorer priverait
    /// l'exploitant de la seule trace qui lui dirait que ses remises vers ce
    /// domaine échoueront une fois la politique durcie.
    fn consigne(&self, politique: Option<&str>, hote: &str) -> Consigne {
        let Some(texte) = politique else {
            return Consigne::Aucune;
        };
        let mut place = [""; ams_mtasts::MX_MAX];
        let Ok(lue) = ams_mtasts::parse_policy(texte, &mut place) else {
            // Une politique qu'on ne sait pas lire ne dit rien : §5 ne demande
            // pas de refuser sur ce qu'on n'a pas compris.
            return Consigne::Aucune;
        };
        let permis = lue.allows(hote);
        match (lue.mode(), permis) {
            (ams_mtasts::Mode::Enforce, true) => Consigne::Exige,
            (ams_mtasts::Mode::Enforce, false) => Consigne::Interdit,
            (ams_mtasts::Mode::Testing, permis) => {
                if !permis {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "air-mail-server : MTA-STS en `testing` — `{hote}` n'est pas dans la \
                         politique de ce domaine, et la remise SERAIT REFUSÉE si elle passait \
                         en `enforce`. On remet tout de même."
                    );
                }
                Consigne::Aucune
            }
            // `none` : le domaine retire sa politique.
            (ams_mtasts::Mode::None, _) => Consigne::Aucune,
        }
    }

    /// La politique MTA-STS de ce domaine, si l'on sait l'évaluer.
    async fn politique_pour(&self, domaine: &str) -> Option<String> {
        let sts = self.sts.as_ref()?;
        let maintenant = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| depuis.as_secs());
        sts.policy_for(domaine, maintenant).await
    }

    /// Ce que DANE exige de ce serveur (§2.2 de RFC 7672).
    ///
    /// C'est [`Policy::from_resolution`] d'`air-dane` qui décide, sur la
    /// [`air_dane::Resolution`] que le résolveur a rangée (voir
    /// `Resolver::tlsa`, seul endroit où l'authenticité s'affirme) :
    ///
    /// - [`Dane::Opportuniste`] : pas de `TLSA` (absence, prouvée ou non), une
    ///   réponse non authentifiée, ou un `MX` non authentifié — la remise est
    ///   alors ce qu'elle était ;
    /// - [`Dane::Chiffrement`] : un jeu authentifié dont aucun enregistrement
    ///   n'est utilisable — un `RDATA` malformé compris ;
    /// - [`Dane::Authentification`] : au moins un utilisable, et la
    ///   configuration qui l'EXIGE, sur le jeu retenu par `air-dane` (agilité
    ///   d'empreinte appliquée) ;
    /// - [`Dane::Panne`] : la question a échoué, ou le jeu est refusé tel quel
    ///   (plus de `MAX_TLSA_RECORDS` enregistrements) — ce serveur est
    ///   injoignable (§2.1.2).
    ///
    /// **LES DEUX RÉPONSES DOIVENT ÊTRE AUTHENTIQUES**, celle du `MX` comme
    /// celle du `TLSA`. Un `MX` qu'un tiers a pu réécrire désignerait un serveur
    /// qu'il a choisi, dont le `TLSA` serait le sien : la chaîne doit être signée
    /// d'un bout à l'autre, ou elle ne vaut rien.
    async fn dane_pour(&self, hote: &str, mx_authentique: bool) -> Dane {
        if !mx_authentique {
            return Dane::Opportuniste;
        }
        let nom = std::format!("{}{hote}", air_dane::SMTP_PREFIX);
        let resolution = self.resolveur.tlsa(nom.as_bytes()).await;
        // **LA POLITIQUE SE LIT SUR LES `RDATA` BRUTS**, pas sur ce qui s'en
        // décode : un `RDATA` malformé dans une réponse signée est un
        // enregistrement inutilisable, et l'écarter ferait d'un jeu
        // entièrement malformé un jeu vide — donc une remise opportuniste.
        // `air-dane` les reçoit tels quels.
        match Policy::from_resolution(&resolution) {
            Ok(Policy::Opportunistic) => Dane::Opportuniste,
            Ok(Policy::EncryptionRequired) => Dane::Chiffrement,
            Ok(Policy::AuthenticationRequired(jeu)) => Dane::Authentification(Arc::new(
                air_tls::dane_config(&CRYPTOGRAPHIE, horloge(), jeu),
            )),
            // `Policy` est `#[non_exhaustive]`. Une politique qu'on ne connaît
            // pas ne s'applique pas à moitié : ce serveur est tenu pour
            // injoignable, jamais pour opportuniste.
            //
            // Au rapport, `tlsa-invalid` : la résolution a RÉUSSI — c'est le
            // jeu lu qui n'a pas pu être appliqué. `dnssec-invalid` accuserait
            // à tort le DNS du domaine.
            Ok(_) => Dane::Panne(ams_tlsrpt::ResultType::TlsaInvalid),
            Err(raison) => Dane::Panne(type_de_panne(raison)),
        }
    }

    /// Remet un message à un serveur nommé, à une adresse donnée.
    ///
    /// `hote` sert au `SNI` de la poignée de main ; l'adresse dit où frapper.
    /// Les séparer permet d'essayer chaque adresse d'un même nom, et c'est aussi
    /// ce qui rend cette fonction éprouvable sans DNS.
    pub async fn send_to(
        &self,
        hote: &str,
        adresse: SocketAddr,
        message: &Outgoing<'_>,
    ) -> RelayOutcome {
        self.send_to_avec(hote, adresse, message, None, Exigence::Aucune)
            .await
    }

    /// Le corps de [`Relay::send_to`], avec ce que DANE exige.
    ///
    /// `dane` porte la configuration TLS qui EXIGE un `TLSA` satisfait. Sa
    /// présence rend le chiffrement obligatoire : §2.2 de RFC 7672 ne laisse pas
    /// le choix, et il n'y a aucun réglage pour l'affaiblir.
    async fn send_to_avec(
        &self,
        hote: &str,
        adresse: SocketAddr,
        message: &Outgoing<'_>,
        dane: Option<&Arc<rustls::ClientConfig>>,
        exigence: Exigence,
    ) -> RelayOutcome {
        let mut tentative = Tentative::default();
        self.send_to_complet(
            hote,
            adresse,
            message,
            dane,
            exigence,
            false,
            &mut tentative,
        )
        .await
    }

    /// Le corps de [`Relay::send_to_avec`], avec le TLS implicite en plus.
    ///
    /// `implicite` monte la poignée de main AVANT la bannière (RFC 8314 §3) : il
    /// n'y a alors pas de `STARTTLS` à demander, et en attendre un ferait
    /// attendre pour rien. C'est le 465 d'un relais de sortie.
    ///
    /// `tentative` reçoit ce qu'on apprend en chemin — adresse, connexion,
    /// version TLS, dernier code —, pour la ligne de journal de la remise.
    #[expect(
        clippy::too_many_arguments,
        reason = "la tentative est ce que l'essai apprend, et non ce qu'il \
                  décide : la ranger avec l'exigence et l'option DANE ferait \
                  passer un compte rendu pour une consigne"
    )]
    async fn send_to_complet(
        &self,
        hote: &str,
        adresse: SocketAddr,
        message: &Outgoing<'_>,
        dane: Option<&Arc<rustls::ClientConfig>>,
        exigence: Exigence,
        implicite: bool,
        tentative: &mut Tentative,
    ) -> RelayOutcome {
        tentative.adresse = Some(adresse);
        let Some(corps) = farcir(message.body) else {
            return RelayOutcome::Unsendable;
        };
        let destinataires: Vec<&[u8]> = message
            .recipients
            .iter()
            .map(|adresse| adresse.as_bytes())
            .collect();
        let Ok(mut client) = SmtpClient::new(ClientConfig {
            about: self.presente.then_some(crate::PRESENTATION.as_bytes()),
            name: self.nom.as_bytes(),
            sender: message.sender.as_bytes(),
            recipients: &destinataires,
            dsn: message.dsn,
            // **UN DOMAINE QUI PUBLIE UN `TLSA` EXIGE LE CHIFFREMENT.** Un pair
            // qui n'annonce pas `STARTTLS` alors que son domaine a publié est
            // soit en panne, soit déclassé par un tiers ; dans les deux cas on
            // n'émet pas.
            //
            // **UN JEU `TLSA` AUTHENTIFIÉ MAIS INUTILISABLE L'EXIGE AUSSI**
            // (§2.2) : `Exigence::Chiffrement`, sans authentification.
            require_tls: self.exige_tls || dane.is_some() || exigence != Exigence::Aucune,
            credentials: self.identifiants_du_relais(),
            implicit_tls: implicite,
        }) else {
            return RelayOutcome::Unsendable;
        };

        let Ok(Ok(mut flux)) = timeout(self.delai, TcpStream::connect(adresse)).await else {
            return RelayOutcome::Unreachable;
        };
        tentative.connecte = true;
        // **LE TLS IMPLICITE MONTE AVANT LA BANNIÈRE**, et la conversation
        // entière se tient alors sur le flux chiffré — bannière comprise.
        if implicite {
            let Ok(nom) = ServerName::try_from(hote.to_string()) else {
                return RelayOutcome::NoEncryption;
            };
            // **LA CONFIGURATION DU RELAIS, ET NON L'OPPORTUNISTE.** Celle-ci
            // VÉRIFIE ; l'autre accepte n'importe quel certificat, ce qui
            // conviendrait à un `MX` et jamais à qui reçoit un mot de passe.
            let verificateur = match self.relais.as_ref() {
                Some(relais) => Arc::clone(&relais.tls),
                None => Arc::clone(&self.tls),
            };
            let connecteur = TlsConnector::from(verificateur);
            let Ok(Ok(mut chiffre)) = timeout(self.delai, connecteur.connect(nom, flux)).await
            else {
                // On ne se rabat PAS sur le clair : ce port ne parle que chiffré,
                // et un échec qu'un tiers peut provoquer serait sinon le levier
                // d'un déclassement.
                return RelayOutcome::NoEncryption;
            };
            tentative.tls = true;
            tentative.chiffrement = crate::journal::chiffrement_de(chiffre.get_ref().1);
            let mut tampon = Vec::new();
            let issue = match self
                .dialoguer(&mut chiffre, &mut client, &corps, &mut tampon, tentative)
                .await
            {
                Suite::Fini(issue) => issue,
                // Un pair qui annoncerait `STARTTLS` sous TLS implicite est
                // confus ; le client ne le demande pas, puisqu'il se sait
                // chiffré. Cette branche n'est donc pas atteignable, et l'on
                // rend ce qu'on rendrait d'un protocole qu'on ne comprend pas.
                Suite::Monter => RelayOutcome::Protocol,
            };
            dire_la_presentation(hote, &client);
            return issue;
        }
        let mut tampon = Vec::new();
        let issue = match self
            .dialoguer(&mut flux, &mut client, &corps, &mut tampon, tentative)
            .await
        {
            Suite::Fini(issue) => issue,
            Suite::Monter => {
                self.monter(
                    flux,
                    hote,
                    &mut client,
                    &corps,
                    tampon,
                    dane,
                    exigence,
                    tentative,
                )
                .await
            }
        };
        dire_la_presentation(hote, &client);
        // **LA POIGNÉE DE MAIN A RÉUSSI SOUS DANE, DONC LE PAIR EST AUTHENTIFIÉ.**
        //
        // Il n'y a pas d'autre chemin : la configuration DANE refuse tout
        // certificat qu'aucun `TLSA` ne nomme, et un refus de poignée de main ne
        // rend jamais `Delivered`. C'est ici qu'on le dit, parce que c'est ici
        // qu'on sait sous quelle configuration on a parlé.
        match (dane.is_some(), issue) {
            (
                true,
                RelayOutcome::Delivered {
                    accepted,
                    refused,
                    encrypted,
                    dsn_forwarded,
                    ..
                },
            ) => RelayOutcome::Delivered {
                accepted,
                refused,
                encrypted,
                authenticated: true,
                dsn_forwarded,
            },
            (_, issue) => issue,
        }
    }

    /// Monte en chiffrement, puis reprend la conversation.
    #[expect(
        clippy::too_many_arguments,
        reason = "les trois configurations TLS possibles — opportuniste, DANE et \
                  MTA-STS — se décident ici, et les rassembler dans une structure \
                  ne dirait rien de plus qu'une exigence et une option"
    )]
    async fn monter(
        &self,
        flux: TcpStream,
        hote: &str,
        client: &mut SmtpClient<'_>,
        corps: &[u8],
        mut tampon: Vec<u8>,
        dane: Option<&Arc<rustls::ClientConfig>>,
        exigence: Exigence,
        tentative: &mut Tentative,
    ) -> RelayOutcome {
        let Ok(nom) = ServerName::try_from(hote.to_string()) else {
            // Un `MX` qui n'est pas un nom de domaine ne se joint pas en TLS, et
            // l'on ne se rabat pas sur le clair pour autant.
            return RelayOutcome::NoEncryption;
        };
        // **LE VÉRIFICATEUR VIENT DU DNS.** Un domaine qui publie un `TLSA`
        // authentique est joint avec la configuration qui l'EXIGE ; tous les
        // autres, avec l'opportuniste. Il n'y a pas de troisième cas, et pas de
        // réglage pour en fabriquer un.
        //
        // **ET MTA-STS EN EXIGE UNE TROISIÈME**, quand un domaine l'applique :
        // la vérification ORDINAIRE de la WebPKI, contre les autorités que
        // l'exploitant a nommées et pour le nom du `MX`. DANE passe avant.
        //
        // `Exigence::Chiffrement` n'en demande aucune : l'opportuniste, qui
        // chiffre sans vérifier, est ce que §2.2 de RFC 7672 exige d'un jeu
        // `TLSA` inutilisable.
        let sous_politique = if exigence == Exigence::MtaSts {
            self.sts.as_ref()
        } else {
            None
        };
        // **ET UN RELAIS DE SORTIE PASSE AVANT TOUT LE RESTE.** On lui présente
        // un mot de passe ; l'opportuniste, qui accepte n'importe quel
        // certificat, ne convient pas. Le `STARTTLS` d'un 587 doit vérifier
        // autant que le TLS implicite d'un 465.
        let configuration = match (self.relais.as_ref(), dane, sous_politique) {
            (Some(relais), _, _) => Arc::clone(&relais.tls),
            (None, Some(dane), _) => Arc::clone(dane),
            (None, None, Some(sts)) => Arc::clone(sts.tls()),
            (None, None, None) => Arc::clone(&self.tls),
        };
        let connecteur = TlsConnector::from(configuration);
        let Ok(Ok(mut chiffre)) = timeout(self.delai, connecteur.connect(nom, flux)).await else {
            // LA POIGNÉE DE MAIN A ÉCHOUÉ APRÈS UN `STARTTLS` ACCEPTÉ. On ne
            // recommence pas en clair : un échec qu'un tiers peut provoquer
            // serait alors le levier d'un déclassement.
            //
            // **ET EN DANE, C'EST AUSSI LE REFUS D'AUTHENTIFICATION** : le pair
            // n'a satisfait aucun `TLSA`. `send` essaie alors le serveur
            // suivant du domaine, sous SA propre décision ; sans suivant, la
            // remise est ajournée et le message reste en file. C'est ce que
            // §2.2 de RFC 7672 demande, et il n'y a rien pour l'affaiblir.
            return RelayOutcome::NoEncryption;
        };
        tentative.tls = true;
        tentative.chiffrement = crate::journal::chiffrement_de(chiffre.get_ref().1);

        let mut sortie = [0_u8; CLIENT_COMMAND_MAX];
        let geste = match client.on_secured(&mut sortie) {
            Ok(ClientStep::Send(ecrits)) => ecrits,
            // `on_secured` n'écrit qu'un `EHLO` dans un tampon dimensionné pour
            // lui : le seul autre chemin est un tampon trop court, qui n'existe
            // pas ici.
            _ => return RelayOutcome::Protocol,
        };
        if chiffre
            .write_all(sortie.get(..geste).unwrap_or_default())
            .await
            .is_err()
            || chiffre.flush().await.is_err()
        {
            return RelayOutcome::Unreachable;
        }

        match self
            .dialoguer(&mut chiffre, client, corps, &mut tampon, tentative)
            .await
        {
            Suite::Fini(issue) => issue,
            // On ne monte pas deux fois : `SmtpClient` n'offre `STARTTLS` que
            // tant que la conversation est en clair.
            Suite::Monter => RelayOutcome::Protocol,
        }
    }

    /// Conduit la conversation jusqu'à son terme, ou jusqu'au chiffrement.
    async fn dialoguer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        flux: &mut S,
        client: &mut SmtpClient<'_>,
        corps: &[u8],
        tampon: &mut Vec<u8>,
        tentative: &mut Tentative,
    ) -> Suite {
        let mut lecture = std::vec![0_u8; 4096];
        loop {
            let longueur = match self.attendre(flux, tampon, &mut lecture).await {
                Ok(longueur) => longueur,
                Err(issue) => return Suite::Fini(issue),
            };
            let mut sortie = [0_u8; CLIENT_COMMAND_MAX];
            let geste = {
                let Ok(reponse) =
                    Reply::parse(tampon.get(..longueur).unwrap_or_default(), &Limits::DEFAULT)
                else {
                    return Suite::Fini(RelayOutcome::Protocol);
                };
                // **LE DERNIER CODE LU**, quel qu'il soit : c'est la ligne de
                // journal qui décide s'il est le résultat de la remise.
                tentative.dernier_code = Some(reponse.code().value());
                match client.on_reply(&reponse, &mut sortie) {
                    Ok(geste) => geste,
                    Err(_) => return Suite::Fini(RelayOutcome::Protocol),
                }
            };
            tampon.drain(..longueur.min(tampon.len()));

            match geste {
                ClientStep::Send(ecrits) => {
                    if ecrire(flux, sortie.get(..ecrits).unwrap_or_default())
                        .await
                        .is_err()
                    {
                        return Suite::Fini(RelayOutcome::Unreachable);
                    }
                }
                ClientStep::Secure => return Suite::Monter,
                ClientStep::SendBody => {
                    if ecrire(flux, corps).await.is_err() {
                        return Suite::Fini(RelayOutcome::Unreachable);
                    }
                }
                ClientStep::Done { sent, outcome } => {
                    // LE `QUIT` PART, ET L'ON N'ATTEND PAS SA RÉPONSE : elle
                    // n'apprend rien, et l'attendre offrirait à un pair muet de
                    // nous retenir une connexion aussi longtemps qu'il lui plaît.
                    let _ = ecrire(flux, sortie.get(..sent).unwrap_or_default()).await;
                    return Suite::Fini(issue_du_client(outcome, client));
                }
            }
        }
    }

    /// Lit jusqu'à tenir une réponse entière, et rend sa longueur.
    async fn attendre<S: AsyncRead + Unpin>(
        &self,
        flux: &mut S,
        tampon: &mut Vec<u8>,
        lecture: &mut [u8],
    ) -> Result<usize, RelayOutcome> {
        loop {
            match reply_len(tampon, &Limits::DEFAULT) {
                Ok(Some(longueur)) => return Ok(longueur),
                Ok(None) => {}
                // Une réponse qui n'en est pas une, ou qui n'en finit pas.
                Err(_) => return Err(RelayOutcome::Protocol),
            }
            let lus = lire(flux, lecture, self.delai)
                .await
                .map_err(|_| RelayOutcome::Unreachable)?;
            if lus == 0 {
                // Le pair a raccroché au milieu d'une réponse. Ce n'est pas un
                // refus : on n'a pas de code, donc pas de raison de renoncer.
                return Err(RelayOutcome::Unreachable);
            }
            tampon.extend_from_slice(lecture.get(..lus).unwrap_or_default());
        }
    }
}

/// Où en est la conversation quand `dialoguer` rend la main.
enum Suite {
    /// C'est terminé.
    Fini(RelayOutcome),
    /// Il faut monter en chiffrement, puis reprendre.
    Monter,
}

/// Pourquoi cet essai a échoué, dans les mots de §4.3 de RFC 8460.
///
/// `None` quand il a abouti — c'est alors une session réussie, qu'on compte
/// aussi.
///
/// **ON NE DEVINE PAS PLUS QUE CE QU'ON SAIT.** Un pair injoignable n'est pas un
/// échec de chiffrement : c'est une panne de réseau, et la rapporter comme un
/// problème de certificat enverrait le domaine chercher au mauvais endroit.
fn cause_de(issue: &RelayOutcome, dane: bool) -> Option<ams_tlsrpt::ResultType> {
    match issue {
        RelayOutcome::Delivered { .. } => None,
        RelayOutcome::NoEncryption if dane => Some(ams_tlsrpt::ResultType::ValidationFailureDane),
        // La poignée de main a échoué, ou le pair n'a pas annoncé `STARTTLS`.
        // Les deux se rendent par la même issue, et l'on nomme celle qui
        // n'accuse personne à tort.
        RelayOutcome::NoEncryption => Some(ams_tlsrpt::ResultType::ValidationFailure),
        RelayOutcome::PolicyMismatch => Some(ams_tlsrpt::ResultType::StsPolicyInvalid),
        // Un refus SMTP, une panne de réseau, un message qu'on ne sait pas
        // émettre : rien de tout cela ne dit quoi que ce soit du chiffrement.
        //
        // `RelayAuth` non plus : un relais qui refuse notre mot de passe n'a
        // rien dit du chiffrement — il a d'ailleurs fallu que le chiffrement
        // MARCHE pour qu'on lui présente ce mot de passe.
        RelayOutcome::Rejected(_)
        | RelayOutcome::Deferred(_)
        | RelayOutcome::NullMx
        | RelayOutcome::Unreachable
        | RelayOutcome::Protocol
        | RelayOutcome::RelayAuth
        | RelayOutcome::Unsendable => None,
    }
}

/// Cette issue fait-elle essayer le serveur suivant du domaine ?
///
/// # INJOIGNABLE, OU PAS DE CHIFFREMENT : OUI
///
/// - §2.2 de RFC 7672, pour un jeu `TLSA` qui authentifie comme pour un jeu
///   inutilisable : « Failure to establish an authenticated [an encrypted]
///   TLS connection MUST result in falling back to the next SMTP server or
///   delayed delivery. »
/// - §5.1 de RFC 8461 (MTA-STS) : « If a candidate fails validation, continue
///   to the next candidate (if there is one). »
///
/// `NoEncryption` couvre le pair qui n'annonce pas `STARTTLS` alors qu'on
/// l'exige, la commande `STARTTLS` refusée, la poignée de main ratée, et
/// l'échec d'authentification DANE ou MTA-STS. **Y compris en opportuniste** :
/// un pair qui annonce `STARTTLS` puis le refuse ou rate la poignée de main
/// rend aussi `NoEncryption` — on ne se rabat jamais sur le clair avec lui —,
/// et l'on passe donc au suivant. **Le serveur suivant n'hérite de rien** : il est
/// joint sous SA propre décision DANE ou MTA-STS, et `require_tls` ne se
/// relâche jamais d'un serveur à l'autre.
///
/// # UN REFUS SMTP, NON
///
/// Un `4yz` ou un `5yz` est la réponse du domaine, pas une panne de transport :
/// demander au serveur suivant s'il est plus complaisant n'est pas une
/// politique. Un message qu'on ne sait pas émettre ne s'émettra pas mieux
/// ailleurs, et un pair qui ne parle pas SMTP arrête la tournée comme avant.
fn passe_au_suivant(issue: &RelayOutcome) -> bool {
    matches!(
        issue,
        RelayOutcome::Unreachable | RelayOutcome::NoEncryption
    )
}

/// Des deux issues d'échec, celle qui en dit le plus à l'expéditeur.
///
/// Un refus de chiffrer (`4.7.4`) dit plus qu'un serveur écarté par la
/// politique MTA-STS, qui dit plus qu'un serveur injoignable (`4.4.1`). À
/// rang égal, la première rencontrée reste.
fn plus_parlante(jusqu_ici: RelayOutcome, nouvelle: RelayOutcome) -> RelayOutcome {
    if rang(&nouvelle) > rang(&jusqu_ici) {
        nouvelle
    } else {
        jusqu_ici
    }
}

/// Ce que la ligne de journal dira de DANE et de MTA-STS pour un hôte.
///
/// **L'ORDRE EST CELUI DE L'EXIGENCE APPLIQUÉE** (voir `Exigence` dans
/// `send_rapporte`) : un `TLSA` utilisable l'emporte sur tout ; sinon MTA-STS
/// en `enforce` l'emporte sur un jeu `TLSA` inutilisable, parce que c'est sa
/// vérification WebPKI qui gouverne alors la poignée de main.
fn politique_de(dane: bool, tlsa_inutilisable: bool, sts: Consigne) -> Politique {
    match (dane, sts, tlsa_inutilisable) {
        (true, _, _) => Politique::Dane,
        (false, Consigne::Exige, _) => Politique::MtaSts,
        (false, Consigne::Interdit, _) => Politique::MtaStsHorsPolitique,
        (false, Consigne::Aucune, true) => Politique::DaneInutilisable,
        (false, Consigne::Aucune, false) => Politique::Aucune,
    }
}

/// Fait de `nouvelle` l'issue courante si elle est plus parlante, et garde
/// l'hôte qui va avec.
///
/// **À RANG ÉGAL, L'ISSUE RESTE ET L'HÔTE CHANGE** : l'issue ne change alors pas
/// de nature (deux injoignables, deux refus de chiffrer), et le journal nomme le
/// dernier hôte essayé. **`candidats` n'est PAS recopié ici** : la tentative
/// porte son rang, et c'est `send_rapporte` qui pose le total sur ce qu'il rend.
fn retenir(
    issue: &mut RelayOutcome,
    retenue: &mut Tentative,
    nouvelle: RelayOutcome,
    tentative: Tentative,
) {
    if rang(&nouvelle) >= rang(issue) {
        *retenue = tentative;
    }
    let jusqu_ici = core::mem::replace(issue, RelayOutcome::Unreachable);
    *issue = plus_parlante(jusqu_ici, nouvelle);
}

/// Le rang d'une issue d'échec pour [`plus_parlante`]. Seules les trois
/// premières y parviennent ; les autres arrêtent la tournée avant.
fn rang(issue: &RelayOutcome) -> u8 {
    match issue {
        RelayOutcome::NoEncryption => 2,
        RelayOutcome::PolicyMismatch => 1,
        RelayOutcome::Unreachable
        | RelayOutcome::Delivered { .. }
        | RelayOutcome::Rejected(_)
        | RelayOutcome::Deferred(_)
        | RelayOutcome::NullMx
        | RelayOutcome::RelayAuth
        | RelayOutcome::Protocol
        | RelayOutcome::Unsendable => 0,
    }
}

/// Ce que DANE décide pour un serveur (§2.1.2 et §2.2 de RFC 7672).
enum Dane {
    /// Rien au titre de DANE : la remise est ce qu'elle était.
    Opportuniste,
    /// Un jeu authentifié dont aucun enregistrement n'est utilisable : le
    /// chiffrement est obligatoire, l'authentification ne l'est pas.
    Chiffrement,
    /// La configuration TLS qui EXIGE un `TLSA` satisfait.
    Authentification(Arc<rustls::ClientConfig>),
    /// La question `TLSA` a échoué, ou son jeu est refusé : on ne remet pas
    /// à ce serveur. Le type de résultat va au rapport TLS (RFC 8460).
    Panne(ams_tlsrpt::ResultType),
}

/// Le type de résultat TLSRPT d'un refus d'`air-dane`.
///
/// Une RÉSOLUTION en échec (`Bogus`, panne) est `dnssec-invalid` ; un jeu
/// obtenu mais refusé tel quel (trop d'enregistrements, réponse signée vide)
/// est `tlsa-invalid`.
fn type_de_panne(raison: Unreachable) -> ams_tlsrpt::ResultType {
    match raison {
        Unreachable::Bogus | Unreachable::ResolutionFailure => {
            ams_tlsrpt::ResultType::DnssecInvalid
        }
        // `Unreachable` est `#[non_exhaustive]` : une raison qu'`air-dane`
        // ajouterait un jour porte sur le jeu lu, pas sur la résolution.
        _ => ams_tlsrpt::ResultType::TlsaInvalid,
    }
}

/// Ce qu'une remise exige du chiffrement, DANE authentifiant mis à part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exigence {
    /// Rien : chiffrement opportuniste, sauf `exige_tls`.
    Aucune,
    /// Le chiffrement, sans vérification du certificat — un jeu `TLSA`
    /// inutilisable, ou le relais de sortie (qui vérifie avec sa propre
    /// configuration).
    Chiffrement,
    /// MTA-STS en `enforce` : chiffrement ET vérification WebPKI.
    MtaSts,
}

/// Ce que la politique MTA-STS d'un domaine dit d'un de ses serveurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Consigne {
    /// Rien : pas de politique, `none`, `testing`, ou DANE qui l'emporte.
    Aucune,
    /// `enforce`, et ce serveur y figure : la remise doit être authentifiée.
    Exige,
    /// `enforce`, et ce serveur n'y figure PAS : on n'y remet pas.
    Interdit,
}

/// Rassemble ce qu'un pair a dit en refusant.
fn refus_du_client(code: ams_proto_smtp::Code, client: &SmtpClient<'_>) -> Refus {
    Refus {
        code: code.value(),
        status: client.peer_status(),
        // Le texte est déjà filtré par la session : seul de l'ASCII imprimable
        // en sort, et une ligne qu'on ne pouvait pas rendre a été écartée
        // ENTIÈRE plutôt que rafistolée.
        diagnostic: String::from_utf8_lossy(client.diagnostic()).into_owned(),
    }
}

/// Traduit l'issue de la session en issue de remise.
fn issue_du_client(outcome: ClientOutcome, client: &SmtpClient<'_>) -> RelayOutcome {
    match outcome {
        // **`authenticated` SE POSE PLUS HAUT**, dans `send_to_avec`, qui est le
        // seul à savoir si la poignée de main s'est faite sous DANE. Ici on ne
        // voit que la conversation SMTP, et elle est la même dans les deux cas.
        ClientOutcome::Delivered => RelayOutcome::Delivered {
            accepted: client.accepted(),
            refused: client.refused(),
            encrypted: client.is_encrypted(),
            authenticated: false,
            dsn_forwarded: client.dsn_forwarded(),
        },
        // **CE QUE LE PAIR A DIT REMONTE AVEC SON CODE.** L'écarter ici obligeait
        // la file à composer un diagnostic de toutes pièces, que le déposant
        // lisait comme la parole du serveur distant.
        ClientOutcome::Rejected(code) => RelayOutcome::Rejected(refus_du_client(code, client)),
        ClientOutcome::Deferred(code) => RelayOutcome::Deferred(refus_du_client(code, client)),
        ClientOutcome::NoEncryption => RelayOutcome::NoEncryption,
        // **UN RELAIS QUI NOUS REFUSE EST UNE PANNE, PAS UN VERDICT.**
        //
        // Le message n'y est pour rien : c'est notre configuration, ou le compte
        // que nous avons chez ce relais. Rendre ces messages à leurs expéditeurs
        // ferait payer aux utilisateurs une faute qui n'est pas la leur, et une
        // fois rendus ils ne reviennent pas. On les garde en file ; l'exploitant
        // corrige, et la file se vide toute seule.
        ClientOutcome::NoAuthOffered | ClientOutcome::AuthRefused(_) => RelayOutcome::RelayAuth,
        ClientOutcome::Unexpected(_) => RelayOutcome::Protocol,
    }
}

/// Point-farcit un corps, une fois pour toutes.
fn farcir(corps: &[u8]) -> Option<Vec<u8>> {
    let mut sortie = std::vec![0_u8; stuffed_max(corps.len())];
    let mut plume = Stuffer::new();
    let ecrits = plume.push(corps, &mut sortie).ok()?;
    let fin = plume.finish(sortie.get_mut(ecrits..)?).ok()?;
    sortie.truncate(ecrits.saturating_add(fin));
    Some(sortie)
}

/// Écrit et pousse, en une fois.
async fn ecrire<S: AsyncWrite + Unpin>(flux: &mut S, octets: &[u8]) -> std::io::Result<()> {
    flux.write_all(octets).await?;
    flux.flush().await
}

/// Dit au journal qu'un pair s'est présenté par `XABOUT` (0.2.45) — un des
/// nôtres, d'ordinaire. Rien ne s'écrit pour qui ne s'est pas présenté : la
/// remise, elle, se dit dans sa propre ligne, écrite par la file
/// (`Spool::remettre_a`, 0.2.77).
///
/// *(Jusqu'à 0.2.76, cette phrase disait déjà « la remise se dit ailleurs » ; ce
/// n'était pas vrai : aucune ligne ne disait l'issue d'une remise sortante.)*
fn dire_la_presentation(hote: &str, client: &SmtpClient<'_>) {
    if let Some(presentation) = client.peer_about() {
        let _ = writeln!(
            std::io::stderr().lock(),
            "air-mail-server : remise à {hote} — le pair se présente : {}",
            String::from_utf8_lossy(presentation)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{Consigne, politique_de};
    use crate::journal::Politique;

    /// **MTA-STS EN `enforce` L'EMPORTE SUR UN `TLSA` INUTILISABLE** : c'est
    /// lui qui gouverne la poignée de main (`Exigence::MtaSts`), et la ligne
    /// doit le dire, avec son résultat.
    #[test]
    fn la_politique_dite_est_l_exigence_appliquee() {
        assert_eq!(politique_de(true, true, Consigne::Exige), Politique::Dane);
        assert_eq!(
            politique_de(false, true, Consigne::Exige),
            Politique::MtaSts
        );
        assert_eq!(
            politique_de(false, true, Consigne::Interdit),
            Politique::MtaStsHorsPolitique
        );
        assert_eq!(
            politique_de(false, true, Consigne::Aucune),
            Politique::DaneInutilisable
        );
        assert_eq!(
            politique_de(false, false, Consigne::Aucune),
            Politique::Aucune
        );
    }
}
