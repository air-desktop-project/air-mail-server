// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! L'écoute HTTP/2 : **la seule pièce de l'API qui touche au réseau**.
//!
//! # IL N'Y A PAS DE HTTP EN CLAIR ICI, ET CE N'EST PAS UN RÉGLAGE
//!
//! SMTP, POP3 et IMAP montent en TLS par `STARTTLS`, et servent en clair quand
//! aucun certificat n'est nommé. Cette écoute-ci ne le peut pas : elle porte des
//! jetons porteurs, et un jeton qui traverse un réseau en clair est un jeton
//! volé. La configuration TLS n'est donc **pas** un `Option` — sans certificat,
//! il n'y a pas d'écoute HTTP du tout (C4).
//!
//! # ET L'ALPN N'EST PAS UNE COMMODITÉ
//!
//! §3.4 de RFC 9113 : un client qui veut parler HTTP/2 sur TLS l'annonce par
//! ALPN. Ce serveur n'annonce que `h2` — un client qui n'offre que `http/1.1`
//! voit sa poignée de main échouer, plutôt que d'être accepté puis refusé.
//!
//! **C'est le bon endroit pour dire non.** Refuser après la poignée de main
//! obligerait à répondre quelque chose, et ce quelque chose serait de
//! l'HTTP/1.1 — c'est-à-dire le cadrage qu'on refuse justement de lire (C6).
//!
//! # UNE REQUÊTE À LA FOIS, ET C'EST ANNONCÉ
//!
//! Nos réglages disent `SETTINGS_MAX_CONCURRENT_STREAMS = 1`. HTTP/2 permet
//! d'entrelacer, et un serveur qui en tire parti sert plus vite ; mais entrelacer
//! demande de retenir autant de requêtes à demi lues que de flux ouverts, donc de
//! laisser le pair décider combien de mémoire on garde.
//!
//! C7 tranche : la sécurité avant la vitesse. **Le pair sait à quoi s'en tenir**
//! — mais pas forcément avant sa première requête : §3.4 lui permet d'envoyer
//! ses `HEADERS` sans attendre nos réglages, et un client pressé en envoie
//! plusieurs. **La limite se tient donc pour de vrai** : la connexion refuse
//! tout flux de trop par `REFUSED_STREAM`, qui lui promet qu'il peut réémettre
//! sans risque (§8.7), et son bloc d'en-têtes se décode quand même, à son rang,
//! pour que la table HPACK reste celle du pair. Jusqu'à la 0.2.93, la limite
//! n'était qu'annoncée : voir `lire_une_requete`.
//!
//! Servir ces flux de front plutôt que les refuser est une suite possible, pas
//! une évidence : il faudrait retenir autant de têtes décodées et de corps que
//! de flux ouverts, et décider qui borne cette mémoire.
//!
//! # CE QUE CETTE ÉCOUTE NE FAIT PAS
//!
//! Elle ne sait rien des boîtes. Le contenu des réponses vient d'un [`Api`] que
//! l'appelant fournit : c'est lui qui lit le magasin et qui met en forme. La
//! boucle conduit HTTP/2, vérifie qui parle, et écoule des octets.

use core::future::Future;
use std::sync::Arc;

use ams_api::{Area, JSON_MEDIA_TYPE, Resource, Rights, Scope};
use ams_guard::{Event as GuardEvent, Source, Verdict};
use ams_proto_h2::{
    Connection, ErrorCode, Event, FRAME_HEADER_OCTETS, FrameReader, Handshake, Need, PREFACE,
    Settings as H2Settings,
};
use ams_proto_http::{Limits, Method, RequestHead, StatusCode};
use ams_session::http::{
    BODY_OCTETS_MAX, Http, MESSAGE_OCTETS_MAX, Next, SCRATCH_OCTETS_MIN, Turn,
};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use crate::connection::Timeouts;
use crate::error::Error;
use crate::guard::SharedGuard;

/// Ce que le tampon de lecture peut retenir.
///
/// Il doit porter le plus grand cadre qu'on accepte, en-tête compris, plus ce
/// qui suit. Nos réglages bornent la taille d'un cadre à seize kibioctets.
const LECTURE_OCTETS: usize = 64 * 1024;

/// Ce que le tampon d'écriture peut porter.
const ECRITURE_OCTETS: usize = 128 * 1024;

/// Ce que le tampon de travail de la session peut porter.
const TRAVAIL_OCTETS: usize = SCRATCH_OCTETS_MIN + 64 * 1024;

/// Ce qu'un bloc d'en-têtes décomprimé peut occuper.
const ENTETES_OCTETS: usize = 16 * 1024;

/// Ce qu'une réponse servie peut porter.
///
/// **LES DEUX TRANSPORTS PARTAGENT CETTE BORNE**, et une assertion de
/// compilation l'exige dans `h3.rs` : celui d'HTTP/3 valait 64 Kio, soit quatre
/// fois moins. Une réponse qui tenait sur un transport était donc refusée sur
/// l'autre, et le client ne savait pas auquel des deux il parlait.
pub(crate) const RENDU_OCTETS: usize = 256 * 1024;

/// Combien de champs une réponse porte au plus, `content-type` compris.
const CHAMPS_MAX: usize = ams_session::http::FIELDS_MAX + 1 + ams_session::http::PIECE_MAX;

/// Assemble la configuration TLS d'une écoute HTTP/2.
///
/// C'est [`air_tls::server_config`], plus la seule liste ALPN qu'`air-tls`
/// sanctionne.
///
/// # POURQUOI L'ASSEMBLAGE VIT ICI ET NON DANS `air-tls`
///
/// Poser cette liste demande une configuration, donc un certificat — que
/// `air-tls` ne peut pas fabriquer sans matériel, et qu'on ne versionne pas. Le
/// seuil de couverture ne lançant que les essais des crates du périmètre, une
/// ligne d'assemblage posée là-bas ne serait couverte que par un essai qui n'y
/// compte pas.
///
/// Ici, en revanche, un essai d'intégration fabrique un certificat à la volée et
/// s'en sert vraiment.
///
/// # Errors
///
/// Les mêmes que [`air_tls::server_config`] : chaîne illisible ou vide, clé
/// illisible, ou clé qui ne correspond pas au certificat de tête.
pub fn http_server_config(
    chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<ServerConfig, air_tls::MaterialError> {
    let mut config = air_tls::server_config(
        &ams_tls_systeme::CRYPTOGRAPHIE,
        ams_tls_systeme::horloge(),
        chain_pem,
        key_pem,
    )?;
    config.alpn_protocols = air_tls::alpn();
    Ok(config)
}

/// Ce qu'une réponse servie porte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served<'o> {
    /// Le code d'état.
    pub status: StatusCode,
    /// Le type de média du corps.
    ///
    /// **IL PEUT VENIR DU MESSAGE** : une partie servie porte le type que son
    /// en-tête déclare, écrit dans le tampon de sortie comme le corps.
    pub media: &'o str,
    /// La disposition d'une PARTIE de message, si c'en est une.
    ///
    /// Sa présence fait écrire `content-disposition` et une politique de
    /// contenu qui interdit tout — voir
    /// [`ams_session::http::champs_d_une_piece`] : ce corps a été écrit par un
    /// inconnu, et c'est notre origine qui le sert.
    pub disposition: Option<&'o str>,
    /// Le corps.
    pub body: &'o [u8],
    /// Cette ressource se lit-elle par morceaux (§14.3 de RFC 9110) ?
    ///
    /// **C'EST UNE INVITATION, PAS UN ÉTAT** : elle fait écrire
    /// `Accept-Ranges: bytes`, qui dit au client qu'il PEUT demander une portée.
    /// Sans elle, un client devant une représentation trop grande n'aurait aucun
    /// moyen de savoir qu'une porte existe.
    pub ranges: bool,
    /// Ce que ce corps couvre, s'il n'est qu'un morceau (§14.4).
    ///
    /// Sa présence fait écrire `Content-Range` — **et c'est ce champ, et lui
    /// seul, qui dit quels octets partent**. Un `206` sans lui laisserait le
    /// client deviner, et deviner faux d'un octet ne se voit qu'à la fin.
    pub range: Option<ContentRange>,
    /// **CE REFUS COMPTE CONTRE LE PAIR**, comme une trame invalide.
    ///
    /// # POURQUOI UN CHAMP, ET NON L'ADRESSE DU PAIR EN PARAMÈTRE
    ///
    /// Le service ne connaît pas la source, et ne doit pas la connaître : elle
    /// est de la boucle, comme le videur. Lui passer l'une et l'autre le
    /// rendrait capable de bannir, ce qui n'est pas son travail. Il dit
    /// seulement « ce refus-ci vient d'une tentative, pas d'une méprise », et
    /// la boucle en fait ce qu'elle fait déjà d'un refus d'identifiants.
    ///
    /// C'est le même concept que `peer_fault` sur le `Turn` d'une session SMTP,
    /// et il porte le même nom pour cette raison.
    ///
    /// # CE QU'IL BORNE
    ///
    /// Un mot de passe actuel faux sur `/v1/me/password`. Sans lui, un jeton
    /// volé permettrait de DEVINER le mot de passe à la cadence des commandes —
    /// six cents par minute par défaut — et le mot de passe vaut plus que le
    /// jeton : le second expire, le premier non.
    pub peer_fault: bool,
}

/// Ce qu'un corps partiel couvre de la représentation (§14.4 de RFC 9110).
///
/// # POURQUOI C'EST TYPÉ, ET NON UN CHAMP DE PLUS À ÉCRIRE
///
/// Ouvrir cette interface à des champs de réponse quelconques laisserait une API
/// poser ce qui contredit ce que la boucle garantit — `cache-control: no-store`,
/// `nosniff`. Le contrat gagne donc le CONCEPT dont il a besoin, et chaque boucle
/// l'écrit à sa façon : aucune n'apprend un en-tête nouveau.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// Les octets que ce corps couvre, bornes comprises.
    ///
    /// **`None` EST LA FORME `*` DE §14.4**, et elle a son emploi : un `416` doit
    /// dire la taille de la représentation SANS désigner de portée — c'est
    /// exactement ce qui permet au client de recommencer sans deviner.
    pub part: Option<(u64, u64)>,
    /// La taille de la représentation entière.
    pub complete: u64,
}

impl ContentRange {
    /// Écrit `bytes <first>-<last>/<complete>`, ou `bytes */<complete>` (§14.4).
    ///
    /// Rend ce que cela occupe.
    ///
    /// # LES TROIS NOMBRES TIENNENT, ET LE TAMPON EST LE NÔTRE
    ///
    /// Trois entiers de soixante-quatre bits font au plus vingt chiffres chacun ;
    /// avec `bytes `, deux séparateurs, cela tient dans [`CONTENT_RANGE_MAX`].
    /// C'est notre tampon, pas celui d'un pair : un `expect` ici dirait une faute
    /// de notre code, et il n'y en a pas.
    #[must_use]
    pub fn write(&self, out: &mut [u8; CONTENT_RANGE_MAX]) -> usize {
        use core::fmt::Write as _;
        let mut plume = Plume { out, ecrits: 0 };
        let _ = match self.part {
            Some((first, last)) => write!(plume, "bytes {first}-{last}/{}", self.complete),
            None => write!(plume, "bytes */{}", self.complete),
        };
        plume.ecrits
    }
}

/// Ce que `bytes <u64>-<u64>/<u64>` peut occuper.
pub const CONTENT_RANGE_MAX: usize = 6 + 20 + 1 + 20 + 1 + 20;

/// De quoi écrire dans un tableau de taille fixe.
struct Plume<'a> {
    /// Où l'on écrit.
    out: &'a mut [u8; CONTENT_RANGE_MAX],
    /// Combien on a écrit.
    ecrits: usize,
}

impl core::fmt::Write for Plume<'_> {
    fn write_str(&mut self, texte: &str) -> core::fmt::Result {
        for octet in texte.as_bytes() {
            let place = self.out.get_mut(self.ecrits).ok_or(core::fmt::Error)?;
            *place = *octet;
            self.ecrits = self.ecrits.saturating_add(1);
        }
        Ok(())
    }
}

impl Default for Served<'_> {
    fn default() -> Self {
        Self {
            status: StatusCode::OK,
            media: JSON_MEDIA_TYPE,
            disposition: None,
            body: &[],
            ranges: false,
            range: None,
            peer_fault: false,
        }
    }
}

/// Ce qui sait servir les ressources de l'API.
///
/// # LA BOUCLE CONDUIT, CETTE INTERFACE RÉPOND
///
/// Ce qu'une requête dit, en plus de la ressource qu'elle vise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appel<'a> {
    /// Le corps, s'il y en avait un.
    pub body: &'a [u8],
    /// Les paramètres de la chaîne de requête, **déjà lus et déjà jugés
    /// recevables** pour cette ressource par la session.
    pub query: ams_api::Query,
    /// Le champ `Range` **tel que le client l'a écrit** (§14.2 de RFC 9110),
    /// sans analyse : ce qu'une portée a le droit d'être dépend de la
    /// RESSOURCE — de sa taille, et de si elle se lit par morceaux —, et la
    /// boucle ne sait ni l'un ni l'autre.
    pub range: Option<&'a [u8]>,
    /// Le champ `Content-Range` d'une REQUÊTE, tel qu'écrit : la place d'un
    /// morceau de pièce jointe dans le fichier entier (§14.4 de RFC 9110). La
    /// ressource le lit, pour la même raison que `range`.
    pub content_range: Option<&'a [u8]>,
    /// Le champ `Idempotency-Key`, tel qu'écrit : ce qui permet à un client de
    /// rejouer une soumission sans la doubler. La ressource le lit.
    pub idempotency_key: Option<&'a [u8]>,
    /// Le titulaire de la boîte visée, quand ce n'est pas qui appelle. Voir
    /// `ams_api::Resolved::owner`.
    pub owner: Option<&'a str>,
    /// L'identifiant de la session qui porte cette requête, tel que le jeton
    /// le dit.
    ///
    /// **IL NE PROUVE RIEN À LUI SEUL** — le sceau et le registre l'ont déjà
    /// vérifié avant qu'on arrive ici. Il sert à retrouver, dans le registre,
    /// l'appareil qui a ouvert la session.
    pub nonce: u64,
    /// L'adresse d'où vient la requête — pour le journal d'audit, et pour rien
    /// d'autre : l'autorisation est faite, et elle ne dépend pas d'où l'on
    /// appelle.
    pub source: Source,
}

/// Tout ce qui touche au magasin vit derrière ceci : la boucle n'ouvre aucune
/// boîte et ne connaît aucun compte. C'est la même séparation qu'entre une
/// session et sa politique, et pour la même raison — ce qui décide et ce qui
/// exécute ne se vérifient pas de la même façon.
pub trait Api {
    /// Un compte peut-il s'ouvrir, en ce moment ?
    ///
    /// Demandé à chaque requête, **avant de lire ce qu'elle présente** : à
    /// `false`, aucun secret n'est vérifié, et tous reçoivent le même `503`.
    fn accounts_open(&self) -> bool {
        true
    }

    /// Sert cette ressource, et écrit la réponse dans `sortie`.
    ///
    /// `appel` porte ce que la requête dit d'autre que sa ressource : son
    /// corps, ses paramètres déjà lus, et son champ `Range` brut — voir
    /// [`Appel`].
    ///
    /// L'autorisation est **déjà faite** : recevoir cet appel veut dire qu'un
    /// jeton scellé par notre clé, non expiré, ouvrait la portée que la route
    /// exige. Cette interface n'a donc rien à revérifier, et rien à décider sur
    /// l'identité de qui appelle.
    fn serve<'o>(
        &self,
        resource: Resource<'_>,
        method: Method,
        account: &str,
        appel: Appel<'_>,
        sortie: &'o mut [u8],
    ) -> Served<'o>;

    /// Enrôle cette clef sur ce compte, et écrit la réponse.
    ///
    /// **L'INVITATION EST DÉJÀ VÉRIFIÉE** : recevoir cet appel veut dire qu'une
    /// invitation scellée par notre clé, portant la bonne version et non
    /// expirée, désignait `account`. Ce qui reste à décider est ce que la
    /// session ne peut pas savoir : ce compte existe-t-il, a-t-il déjà un
    /// appareil, et cette clef est-elle un point de la courbe.
    ///
    /// `public_key` arrive **telle qu'elle a été écrite**, en base64url : la
    /// décoder dans la session aurait demandé un tampon de plus à une machine
    /// qui n'alloue pas.
    ///
    /// `invitation` est l'invitation telle qu'écrite : son condensat est le
    /// défi que doit porter `attestation`, l'attestation de la clef en
    /// base64url, quand l'appareil en présente une (0.2.39).
    #[expect(
        clippy::too_many_arguments,
        reason = "un enrôlement porte ce que l'invitation, la clef et son attestation disent, \
                  et d'où il vient : les grouper déplacerait la liste sans la raccourcir"
    )]
    fn enrol<'o>(
        &self,
        account: &str,
        public_key: &str,
        name: &str,
        invitation: &str,
        attestation: Option<&str>,
        source: Source,
        sortie: &'o mut [u8],
    ) -> Served<'o>;

    /// Cette signature d'appareil ouvre-t-elle une session, et sur quelle portée ?
    ///
    /// **LE DÉFI EST DÉJÀ VÉRIFIÉ** : son sceau, sa version et ses soixante
    /// secondes l'étaient avant cet appel. Ce qui reste à décider est ce que la
    /// session ne peut pas savoir :
    ///
    ///   - cet appareil existe-t-il, sous ce compte, avec quelle clef ;
    ///   - la signature couvre-t-elle le condensat de CE défi, lié au domaine ;
    ///   - **ce défi a-t-il été émis APRÈS la dernière session de cet
    ///     appareil** — sans quoi c'est un rejeu.
    ///
    /// Et si elle accorde, elle doit **noter la date de cette session** : c'est
    /// ce qui tue le défi qu'on vient d'employer. Une acceptation qui n'écrirait
    /// pas cette date rendrait le défi rejouable pendant soixante secondes.
    ///
    /// `Err` refuse, et le client l'apprend **d'une seule façon pour toutes
    /// les causes** : dire laquelle apprendrait à qui essaie si cet appareil
    /// existe. L'adresse du pair peut en être une.
    ///
    /// **LE MOTIF EST POUR LE JOURNAL DU SERVEUR**, et pour lui seul : la boucle
    /// l'écrit, plafonné, et rend le même `401` quel qu'il soit.
    fn verify_device(
        &self,
        account: &str,
        device: &str,
        issued_at_ms: u64,
        challenge: &str,
        signature: &str,
        source: Source,
    ) -> Result<Scope, ams_api::Echec>;

    /// Ces identifiants ouvrent-ils une session, et sur quelle portée ?
    ///
    /// `Err` refuse, avec un motif que seul le journal du serveur lit. **LE
    /// TEMPS QUE PREND UN REFUS NE DOIT PAS DIRE POURQUOI IL
    /// REFUSE** : un compte absent doit coûter le même travail qu'un mot de passe
    /// faux, comme `ams_auth::authenticate` le fait déjà pour SMTP — et un mot de
    /// passe juste présenté d'une adresse non permise aussi.
    ///
    /// **LE JOURNAL D'AUDIT DU COMPTE S'ÉCRIT ICI** : la boucle ne sait pas
    /// lequel c'était. Ce qui s'écrit ne doit pas se voir au temps de la
    /// réponse, et un compte inconnu ne s'y écrit pas du tout. **LA LIGNE DU
    /// JOURNAL DU SERVICE, ELLE, S'ÉCRIT DANS LA BOUCLE** (0.2.93), à partir du
    /// motif rendu ici — sans jamais le nom de compte.
    ///
    /// **CE QUI EST RENDU EST LE NOM DU COMPTE**, et non `login` : un compte
    /// s'ouvre aussi sous ses adresses, et c'est le compte que le jeton, la
    /// session et le journal désignent ensuite.
    fn authenticate(
        &self,
        login: &str,
        password: &[u8],
        source: Source,
    ) -> Result<(String, Scope), ams_api::Echec>;

    /// Un identifiant qui distingue ce jeton des autres du même compte.
    ///
    /// **SANS LUI, RÉVOQUER UN JETON REVIENDRAIT À RÉVOQUER LE COMPTE.** Il doit
    /// être imprévisible : la boucle ne le fabrique pas, parce qu'une source
    /// d'aléa est une dépendance, et que les dépendances entrent par l'appelant.
    fn nonce(&self) -> u64;

    // ── LES SESSIONS, ET POURQUOI ELLES PASSENT PAR ICI ─────────────────────
    //
    // Un jeton se vérifie sans rien consulter, et c'est ce qui le rendait
    // IRRÉVOCABLE : sa seule fin garantie était son expiration. Le registre des
    // sessions vivantes est ce qui lui donne une fin décidée.
    //
    // **IL N'EST PAS DANS LA BOUCLE**, parce qu'il a un état partagé et une
    // horloge : `ams-session` n'a ni l'un ni l'autre (C1), et la boucle n'a pas
    // à porter la mémoire du serveur. Il vit donc chez l'appelant, comme le
    // magasin de comptes.

    /// Inscrit une session qui vient de s'ouvrir.
    ///
    /// Appelée APRÈS qu'un jeton a été émis, et jamais avant : inscrire une
    /// session dont l'émission échouerait laisserait une entrée que personne ne
    /// fermera.
    ///
    /// `device` est l'appareil dont la clef a ouvert la session, ou `None`
    /// pour un mot de passe : c'est ce qui permet de fermer ses sessions quand
    /// on le révoque, et de rattacher une requête à son abonnement.
    fn open_session(
        &self,
        login: &str,
        nonce: u64,
        expiry: u64,
        maintenant: u64,
        device: Option<&str>,
        source: Source,
    );

    /// Cette session est-elle encore ouverte, et son appareil a-t-il encore
    /// du débit ?
    ///
    /// **CONSULTÉE APRÈS LA VÉRIFICATION DU SCEAU, ET SEULEMENT APRÈS.** La
    /// consulter avant reviendrait à laisser un inconnu faire chercher dans
    /// notre table avec des octets qu'il a choisis.
    ///
    /// **UNE ADMISSION PREND UN JETON** au seau de l'appareil : elle ne se
    /// demande donc qu'UNE fois par requête. Voir [`Admission`].
    ///
    /// `source` est l'adresse de CETTE requête : un jeton obtenu d'une adresse
    /// permise ne vaut pas depuis une autre, si le compte est restreint.
    fn admit(&self, login: &str, nonce: u64, maintenant: u64, source: Source) -> Admission;

    /// Ferme une session. Rend `true` si elle était ouverte.
    fn close_session(&self, login: &str, nonce: u64) -> bool;
}

/// Ce que le registre dit d'une requête authentifiée.
///
/// # LE DÉBIT SE COMPTE ICI, ET NON PAR ADRESSE
///
/// Le videur compte par source, et c'est juste pour ce qui arrive SANS
/// jeton. Une requête authentifiée dit qui elle est : c'est son APPAREIL qui a
/// un débit, et des milliers d'abonnés mobiles derrière une même adresse IPv4
/// n'ont pas à se partager le sien.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Servir.
    Open,
    /// La session a été fermée : `401`, qui le dit.
    Closed,
    /// Le compte ne s'ouvre pas de cette adresse : `401`, **celui d'un jeton
    /// faux**. D'où le compte ne s'ouvre pas, rien ne dit qu'un jeton est juste.
    Elsewhere,
    /// L'appareil demande plus vite que son débit : `429`, `Retry-After: 1`.
    Throttled,
}

/// Ce que le registre dit de cette requête, s'il a quelque chose à en dire.
///
/// **UN JETON D'ADMINISTRATION N'EST PAS UNE SESSION** : aucune n'a été
/// ouverte, il n'y a rien à consulter, et l'exploitant n'a pas de débit — voir
/// le conducteur. Tout ce qui n'est pas une ressource servie passe aussi.
///
/// **LES DEUX CONDUCTEURS L'APPELLENT**, pour ne pas diverger : une règle
/// appliquée en HTTP/2 et oubliée en HTTP/3 serait une porte par la version du
/// protocole.
pub(crate) fn admettre<A: Api>(
    api: &A,
    suivant: Next<'_>,
    maintenant: u64,
    source: Source,
) -> Admission {
    match suivant {
        Next::Serve {
            account,
            nonce,
            scope,
            ..
        }
        | Next::RespondTo {
            account,
            nonce,
            scope,
        } if !scope.contains(Scope::one(Area::Admin, Rights::Read)) => {
            api.admit(account, nonce, maintenant, source)
        }
        _ => Admission::Open,
    }
}

/// Ce que lit un porteur que le registre n'admet pas.
pub(crate) const fn raison_du_refus(admission: Admission) -> ams_api::Reason {
    match admission {
        Admission::Elsewhere => ams_api::Reason::BadToken,
        _ => ams_api::Reason::SessionClosed,
    }
}

// ── LE JOURNAL DES REFUS D'AUTHENTIFICATION ───────────────────────────────
//
// Un `401` partait sans laisser de trace : le journal d'audit n'écrit pas pour
// un compte inconnu, et la boucle n'écrivait rien. Le 2026-12-30, une session
// par clef refusée en service ne s'est expliquée qu'en rejouant l'échange à la
// main. Ces deux fonctions écrivent une ligne par refus, plafonnée par source
// — voir `ams_guard::Plafond` —, et **ne changent rien à ce qui part sur le
// fil**. Les deux conducteurs les appellent aux mêmes endroits.

/// Journalise le refus que ce tour porte, s'il en porte un : un `401` que la
/// session a rendu d'elle-même (jeton, défi, corps d'identifiants ou
/// d'enrôlement), ou une session que le registre n'admet plus.
pub(crate) fn noter_le_refus_du_tour(
    guard: &SharedGuard,
    source: Source,
    tete: &RequestHead<'_>,
    tour: &Turn<'_>,
    admission: Admission,
) {
    let motif = match tour.next() {
        Next::Respond => tour.raison().and_then(|raison| {
            ams_api::ressource(tete.method(), tete.path())
                .and_then(|ressource| ams_api::Motif::de_la_session(raison, ressource))
        }),
        Next::Serve { .. } | Next::RespondTo { .. } => match admission {
            Admission::Closed => Some(ams_api::Motif::SessionFermee),
            Admission::Elsewhere => Some(ams_api::Motif::AdresseRefusee),
            Admission::Open | Admission::Throttled => None,
        },
        _ => None,
    };
    let Some(motif) = motif else {
        return;
    };
    guard.refus_d_authentification(
        source,
        &ams_api::Refus {
            method: tete.method(),
            gabarit: ams_api::gabarit(tete.method(), tete.path()),
            // **LE COMPTE N'A PAS ÉTÉ CHERCHÉ** : le refus tombe avant, ou le
            // registre ne dit pas lequel des cas l'a fermé.
            compte: ams_api::Compte::NonVerifie,
            appareil: ams_api::Appareil::AUCUN,
            motif,
        },
    );
}

/// Journalise une preuve que le serveur a refusée — mot de passe sur
/// `/v1/tokens`, signature d'appareil sur `/v1/sessions`.
pub(crate) fn noter_l_echec(
    guard: &SharedGuard,
    source: Source,
    ressource: Resource<'_>,
    echec: ams_api::Echec,
    appareil: ams_api::Appareil<'_>,
) {
    guard.refus_d_authentification(
        source,
        &ams_api::Refus {
            method: Method::Post,
            gabarit: ams_api::gabarit_de(ressource),
            compte: echec.compte,
            appareil,
            motif: echec.motif,
        },
    );
}

/// Ce qu'une connexion a fait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpSummary {
    /// Combien de requêtes ont été servies.
    pub requests: u64,
    /// Combien ont reçu un refus.
    pub refused: u64,
    /// La poignée de main TLS a-t-elle abouti ?
    pub tls: bool,
}

/// Ce qu'il faut pour conduire une connexion.
pub struct HttpService<'a> {
    /// Les bornes de la sémantique HTTP.
    pub limits: Limits,
    /// Le videur (C8).
    pub guard: &'a SharedGuard,
    /// Les délais.
    pub timeouts: Timeouts,
    /// La configuration TLS. **Elle n'est pas facultative.**
    pub tls: Arc<ServerConfig>,
    /// La session qui décide.
    pub session: Http,
}

/// Conduit une connexion HTTP/2 de bout en bout.
///
/// # Errors
///
/// Toute faute d'entrée-sortie, la poignée de main TLS qui échoue, un pair qui
/// n'annonce pas `h2`, ou un pair qui parle mal.
pub async fn serve_http_connection<S, A>(
    flux: S,
    service: &HttpService<'_>,
    api: &A,
    source: Source,
) -> Result<HttpSummary, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Api,
{
    let mut resume = HttpSummary::default();
    // **LE VIDEUR PARLE AVANT LA POIGNÉE DE MAIN** (C8) : chiffrer pour une
    // source bannie coûte un échange de clés, ce qu'un attaquant obtiendrait
    // gratuitement.
    if matches!(service.guard.verdict(source), Verdict::Banned { .. }) {
        return Err(Error::Refused);
    }
    // **LE BANNISSEMENT SE DIT, ET IL SE DIT UNE SEULE FOIS** (0.2.52) : ici,
    // au moment où il est PRONONCÉ. Les connexions suivantes de cette source
    // sont refusées par le `return` ci-dessus, avant d'arriver jusqu'à cette
    // ligne — elles ne peuvent donc pas noyer le journal, et la règle de
    // `server.rs` est respectée : « consigner chacune de ses tentatives
    // donnerait à qui frappe le moyen de remplir le disque de celui qui l'a
    // banni ».
    //
    // # POURQUOI CETTE LIGNE MANQUAIT, ET CE QU'ELLE COÛTAIT
    //
    // Un refus tombe AVANT la poignée de main — c'est voulu, chiffrer pour une
    // source bannie offrirait un échange de clés gratuit. Mais le client, lui,
    // a déjà commencé : il rend une erreur de connexion sécurisée SANS CAUSE
    // LISIBLE (`curl` dit 35, `CURLE_SSL_CONNECT_ERROR`). Et l'exploitant ne
    // voyait RIEN. Un client de messagerie qui reconnecte trop vite, ou tout un
    // bureau derrière une seule adresse, devenait injoignable sans que personne
    // ne puisse dire pourquoi.
    // **PAS DE COMPTE À REBOURS** : l'horloge du garde compte en millisecondes
    // depuis une origine qui lui est propre, et la soustraire d'un
    // `std::time::Instant` donnerait un nombre faux. La durée du bannissement
    // est dans la configuration, que le message nomme.
    if matches!(
        service.guard.observe(source, GuardEvent::Connection),
        Verdict::Banned { .. }
    ) {
        std::eprintln!(
            "air-mail-server : API {} — source BANNIE par le garde. Ses connexions suivantes \
             sont refusées AVANT la poignée de main TLS : le client n'y lira qu'une erreur de \
             connexion sécurisée, sans cause. Les seuils se règlent par `air-mail-admin config \
             write … --connections-per-minute … --ban-seconds …`.",
            crate::connection::adresse_du_pair(source)
        );
    }

    let accepteur = TlsAcceptor::from(Arc::clone(&service.tls));
    let mut chiffre = tokio::time::timeout(service.timeouts.handshake, accepteur.accept(flux))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Io)?;
    resume.tls = true;

    // **L'ALPN SE VÉRIFIE, MÊME QUAND ON N'ANNONCE QUE `h2`.** Un client qui
    // n'envoie aucune extension ALPN négocie « rien » sans que la poignée de main
    // échoue, et §3.4 de RFC 9113 en fait une faute.
    let parle_h2 = chiffre
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|dit| dit == b"h2");
    if !parle_h2 {
        service.guard.observe(source, GuardEvent::InvalidFrame);
        let _ = chiffre.shutdown().await;
        return Err(Error::Alpn);
    }

    let issue = conduire(&mut chiffre, service, api, source, &mut resume).await;
    // On ferme proprement quoi qu'il arrive : un `close_notify` manquant fait
    // croire au pair à une troncature.
    let _ = chiffre.shutdown().await;
    issue.map(|()| resume)
}

/// La boucle d'une connexion déjà chiffrée.
async fn conduire<S, A>(
    flux: &mut S,
    service: &HttpService<'_>,
    api: &A,
    source: Source,
    resume: &mut HttpSummary,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Api,
{
    let mut lecture = std::vec![0_u8; LECTURE_OCTETS];
    let mut remplis = 0_usize;
    let mut ecriture = std::vec![0_u8; ECRITURE_OCTETS];
    let mut entetes = std::vec![0_u8; ENTETES_OCTETS];
    let mut tete_place = std::vec![0_u8; ENTETES_OCTETS];
    // **LE CORPS GRANDIT À LA DEMANDE**, jusqu'à ce qu'un message peut faire
    // plus un octet, et revient à sa taille ordinaire entre deux requêtes : une
    // connexion au repos ne garde pas un mébioctet pour rien.
    let mut corps: Vec<u8> = Vec::with_capacity(BODY_OCTETS_MAX);
    let mut travail = std::vec![0_u8; TRAVAIL_OCTETS];
    let mut echange = std::vec![0_u8; TRAVAIL_OCTETS];
    let mut rendu = std::vec![0_u8; RENDU_OCTETS];

    let mut connexion = ouvrir(
        flux,
        service,
        source,
        &mut lecture,
        &mut remplis,
        &mut ecriture,
    )
    .await?;

    loop {
        corps.clear();
        corps.shrink_to(BODY_OCTETS_MAX);
        let lue = lire_une_requete(
            flux,
            &mut connexion,
            service,
            source,
            &mut lecture,
            &mut remplis,
            &mut entetes,
            &mut tete_place,
            &mut corps,
            &mut ecriture,
        )
        .await?;
        let demande = match lue {
            Some(Lue::Demande(demande)) => demande,
            Some(Lue::Rien) => continue,
            None => return Ok(()),
        };
        service.guard.observe(source, GuardEvent::Command);
        let corps_lu = corps.get(..demande.corps).unwrap_or_default();
        // ── L'HEURE SE LIT À CHAQUE REQUÊTE ─────────────────────────────────
        //
        // Elle se lisait UNE FOIS, à l'acceptation de la connexion, et servait
        // à toutes les requêtes qui la suivaient. Sur une connexion HTTP/2 que
        // le client garde ouverte — et c'est ce qu'il fait —, un jeton
        // n'expirait donc JAMAIS : seule une révocation l'arrêtait. Et un jeton
        // émis tard sur cette connexion naissait avec une échéance déjà
        // passée pour toutes les autres. HTTP/3 lisait déjà l'heure ici.
        let maintenant = maintenant();

        // La session décide, et ne touche à rien.
        let tour = service.session.request_when(
            api.accounts_open(),
            &demande.tete,
            corps_lu,
            maintenant,
            &mut travail,
        );
        // Ce que la ressource dit de sa divisibilité (§14 de RFC 9110). Une
        // ressource qui ne se lit pas par morceaux n'en dit rien, et c'est le cas
        // de toutes sauf deux.
        let mut portee: (bool, Option<ContentRange>) = (false, None);
        // La disposition d'une partie servie : elle ne vient que d'un `Serve`.
        let mut piece: Option<&str> = None;
        // **UNE SEULE ADMISSION PAR REQUÊTE** : elle prend un jeton au seau de
        // l'appareil.
        let admission = admettre(api, tour.next(), maintenant, source);
        // **CE QUE LA SESSION A DÉJÀ DÉCIDÉ NE SE DEVINE PAS ICI.** `Allow` est
        // vide partout sauf sur un `405` et sur la réponse à `OPTIONS` ; le lire
        // sur le tour évite une seconde table, et une seconde divergence.
        // **ET IL NE PART QUE SI LA SESSION EST ADMISE** : avec un refus, il
        // dirait de quelle ressource ce jeton, juste, approchait.
        let permises = match admission {
            Admission::Open => tour.allow(),
            _ => &[],
        };
        noter_le_refus_du_tour(service.guard, source, &demande.tete, &tour, admission);
        let (status, media, corps_a_ecrire) = match tour.next() {
            // **LE TYPE VENAIT D'ICI, ET IL ÉTAIT FAUX.** Ce bras écrivait
            // `PROBLEM_MEDIA_TYPE` pour tout `Next::Respond`, sur la foi que
            // seule une faute y passe. `OPTIONS` rend un `204` sans corps : il
            // partait avec `content-type: application/problem+json`.
            Next::Respond => (tour.status(), tour.media(), tour.body()),
            Next::CheckCredentials { login, password } => {
                let accorde = api.authenticate(login, password, source);
                if let Err(echec) = accorde {
                    noter_l_echec(
                        service.guard,
                        source,
                        Resource::Tokens,
                        echec,
                        ams_api::Appareil::AUCUN,
                    );
                }
                let accorde = accorde.ok();
                // **LE JETON ET LA SESSION PORTENT LE COMPTE**, et non ce qui a
                // été tapé : une adresse peut changer de main, un compte non.
                let compte = accorde.as_ref().map_or(login, |ouvert| ouvert.0.as_str());
                // **L'IDENTIFIANT SE TIRE UNE FOIS**, et il sert deux fois : à sceller
                // le jeton, et à inscrire la session. En tirer deux donnerait une
                // session que le jeton ne désigne pas — donc un jeton refusé au
                // premier usage.
                let identifiant = api.nonce();
                let suite = service.session.on_credentials(
                    accorde.is_some(),
                    compte,
                    accorde.as_ref().map_or_else(Scope::none, |ouvert| ouvert.1),
                    identifiant,
                    maintenant,
                    &mut echange,
                );
                if accorde.is_none() {
                    // **UN REFUS D'IDENTIFIANTS EST UNE TRAME INVALIDE** pour le
                    // videur : c'est ce qui borne une attaque par essais.
                    service.guard.observe(source, GuardEvent::InvalidFrame);
                } else if suite.status().class() < 4 {
                    // **ON N'INSCRIT QUE CE QUI A ÉTÉ ÉMIS.** Un jeton que la
                    // session n'a pas su écrire laisserait ici une entrée que
                    // personne ne viendra jamais fermer — et le plafond du
                    // compte se remplirait de sessions qui n'existent pas.
                    api.open_session(
                        compte,
                        identifiant,
                        maintenant.saturating_add(service.session.duree()),
                        maintenant,
                        None,
                        source,
                    );
                }
                (suite.status(), suite.media(), suite.body())
            }
            // **UNE SESSION PAR CLEF EST UNE SESSION**, et elle passe donc par
            // le même chemin de frappe et le même registre que le mot de passe.
            // Deux chemins donneraient deux jetons, et l'un des deux finirait
            // par ne plus être inscrit.
            Next::CheckDevice {
                account,
                device,
                issued_at_ms,
                challenge,
                signature,
            } => {
                let accorde =
                    api.verify_device(account, device, issued_at_ms, challenge, signature, source);
                if let Err(echec) = accorde {
                    noter_l_echec(
                        service.guard,
                        source,
                        Resource::Sessions,
                        echec,
                        ams_api::Appareil::lire(device),
                    );
                }
                let accorde = accorde.ok();
                let identifiant = api.nonce();
                let suite = service.session.on_credentials(
                    accorde.is_some(),
                    account,
                    accorde.unwrap_or_else(Scope::none),
                    identifiant,
                    maintenant,
                    &mut echange,
                );
                if accorde.is_none() {
                    // **LE MÊME COMPTE QU'UN REFUS D'IDENTIFIANTS.** Cette porte
                    // s'ouvre sans jeton : sans cela, elle offrirait des essais
                    // illimités sur des signatures forgées.
                    service.guard.observe(source, GuardEvent::InvalidFrame);
                } else if suite.status().class() < 4 {
                    api.open_session(
                        account,
                        identifiant,
                        maintenant.saturating_add(service.session.duree()),
                        maintenant,
                        Some(device),
                        source,
                    );
                }
                (suite.status(), suite.media(), suite.body())
            }
            // ── UN JETON D'ADMINISTRATION N'EST PAS UNE SESSION ────────────
            //
            // Cette API n'émet JAMAIS la portée `admin` : `authenticate` accorde
            // le courrier, la soumission et la supervision, et rien d'autre. Un
            // jeton qui la porte vient donc de `air-mail-admin token`, frappé
            // par quelqu'un qui lit le secret de scellement — la même autorité
            // que celle qui peut arrêter le service.
            //
            // **IL N'Y A AUCUNE SESSION À CONSULTER**, puisque personne n'en a
            // ouvert. Exiger qu'il y en ait une retirerait à l'exploitant
            // l'outil qu'on lui a donné, et c'est exactement ce qu'un essai a
            // attrapé avant que cela ne parte.
            //
            // **CE QUE CELA COÛTE, ET IL FAUT LE DIRE** : un jeton
            // d'administration reste IRRÉVOCABLE jusqu'à son heure. C'est
            // l'état d'avant, que cette tranche n'aggrave pas — et la raison
            // pour laquelle l'outil le frappe court par défaut.
            Next::Serve { .. } | Next::RespondTo { .. }
                if matches!(admission, Admission::Closed | Admission::Elsewhere) =>
            {
                // ── LA SESSION A ÉTÉ FERMÉE ─────────────────────────────────
                //
                // Le sceau est bon, l'heure n'est pas passée, et pourtant ce
                // jeton ne vaut plus : quelqu'un a fermé sa session. C'est
                // précisément ce que le registre existe pour rendre possible —
                // sans lui, la seule fin d'un jeton était son expiration.
                //
                // **APRÈS LA VÉRIFICATION DU SCEAU, ET JAMAIS AVANT** : chercher
                // dans notre table avec des octets qu'un inconnu a choisis,
                // c'est lui offrir un oracle.
                let corps =
                    ams_api::problem(raison_du_refus(admission), &mut rendu).unwrap_or_default();
                (StatusCode::UNAUTHORIZED, ams_api::PROBLEM_MEDIA_TYPE, corps)
            }
            // ── L'APPAREIL DEMANDE PLUS VITE QUE SON DÉBIT ──────────────────
            //
            // **CE N'EST PAS UNE FAUTE DU PAIR** pour le videur : un client
            // pressé n'est pas un attaquant, et le bannir par son adresse
            // punirait ses voisins. Il lit `429`, et quand revenir.
            Next::Serve { .. } | Next::RespondTo { .. } if admission == Admission::Throttled => {
                let corps = ams_api::problem(ams_api::Reason::TooManyRequests, &mut rendu)
                    .unwrap_or_default();
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    ams_api::PROBLEM_MEDIA_TYPE,
                    corps,
                )
            }
            // La session est admise : ce qu'on refuse à ce porteur peut se dire.
            Next::RespondTo { .. } => (tour.status(), tour.media(), tour.body()),
            // **UN ENRÔLEMENT N'EST PAS UNE SESSION**, et ne passe donc pas
            // par le registre : il n'y a rien à y chercher, et l'y chercher
            // refuserait tout enrôlement. C'est l'invitation qui a autorisé,
            // et la session l'a déjà vérifiée.
            Next::Enrol {
                account,
                public_key,
                name,
                invitation,
                attestation,
            } => {
                let servi = api.enrol(
                    account,
                    public_key,
                    name,
                    invitation,
                    attestation,
                    source,
                    &mut rendu,
                );
                if servi.peer_fault {
                    // **LE MÊME COMPTE QU'UN REFUS D'IDENTIFIANTS.** Cette
                    // porte s'ouvre SANS JETON : sans cela, elle offrirait des
                    // essais illimités sur des invitations forgées.
                    service.guard.observe(source, GuardEvent::InvalidFrame);
                }
                (servi.status, servi.media, servi.body)
            }
            Next::Serve {
                resource,
                method,
                account,
                nonce,
                body,
                query,
                owner,
                ..
            } => {
                // **SE DÉCONNECTER, C'EST FERMER SA SESSION.** Cette ressource
                // rendait `501` : elle annonçait une révocation qui n'existait
                // pas, ce qui est pire que de ne pas l'annoncer.
                if matches!(resource, Resource::CurrentToken) {
                    let ferme = api.close_session(account, nonce);
                    let status = if ferme {
                        StatusCode::NO_CONTENT
                    } else {
                        // Fermer ce qui l'est déjà n'est pas une faute, mais le
                        // client a le droit de savoir qu'il n'a rien fait.
                        StatusCode::NOT_FOUND
                    };
                    (status, ams_api::PROBLEM_MEDIA_TYPE, &[][..])
                } else {
                    let servi = api.serve(
                        resource,
                        method,
                        account,
                        Appel {
                            body,
                            query,
                            owner,
                            range: demande.tete.field(b"range"),
                            content_range: demande.tete.field(b"content-range"),
                            idempotency_key: demande.tete.field(b"idempotency-key"),
                            nonce,
                            source,
                        },
                        &mut rendu,
                    );
                    portee = (servi.ranges, servi.range);
                    piece = servi.disposition;
                    if servi.peer_fault {
                        // Le même compte que pour un refus d'identifiants : c'est
                        // ce qui borne une attaque par essais, ici comme là.
                        service.guard.observe(source, GuardEvent::InvalidFrame);
                    }
                    (servi.status, servi.media, servi.body)
                }
            }
        };
        if status.class() >= 4 {
            resume.refused = resume.refused.saturating_add(1);
        }
        resume.requests = resume.requests.saturating_add(1);

        // **`HEAD` REND LES MÊMES EN-TÊTES, ET PAS DE CORPS** (§9.3.2 de
        // RFC 9110). Le rendre plus court ferait deviner la taille de ce qu'on
        // refusait de rendre — mais le rendre entier serait un envoi pour rien.
        let sans_corps = matches!(demande.tete.method(), Method::Head);
        let mut lu = Lu {
            tampon: &mut lecture,
            remplis: &mut remplis,
            entetes: &mut entetes,
        };
        let suite = repondre(
            flux,
            &mut connexion,
            service,
            (source, &mut lu),
            portee,
            demande.stream,
            status,
            (media, piece),
            permises,
            corps_a_ecrire,
            sans_corps,
            &mut ecriture,
        )
        .await?;
        if suite == Suite::Arreter {
            return Ok(());
        }
    }
}

/// Une requête complète, prête à servir.
struct Demande<'t> {
    /// Le flux qui la porte.
    stream: u32,
    /// Sa tête.
    tete: RequestHead<'t>,
    /// Combien d'octets de corps sont arrivés.
    corps: usize,
}

/// Lit le préambule, envoie nos réglages, et rend la connexion.
async fn ouvrir<S>(
    flux: &mut S,
    service: &HttpService<'_>,
    source: Source,
    lecture: &mut [u8],
    remplis: &mut usize,
    ecriture: &mut [u8],
) -> Result<Connection, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let poignee = Handshake::new(reglages());
    loop {
        // **UN PRÉAMBULE QUI N'EN EST PAS UN EST UNE TRAME INVALIDE.**
        //
        // C'était la seule faute du pair que cette écoute ne comptait pas, et
        // c'est la PREMIÈRE qu'un hostile peut commettre : l'ALPN, les cadres
        // malformés, les identifiants refusés et un en-tête illisible sont tous
        // rapportés au videur, celle-ci ne l'était pas. Une source pouvait donc
        // ouvrir des connexions et envoyer n'importe quoi sans jamais franchir le
        // seuil — alors que chacune coûte une poignée de main TLS, ce que le
        // videur existe précisément pour ne pas offrir.
        //
        // **LA SOURCE EST VÉRIFIÉE ICI**, et c'est ce qui rend le décompte sûr :
        // le pair a terminé un `TCP` en trois temps puis un `TLS`. Sur QUIC,
        // compter avant la validation d'adresse laisserait usurper une source
        // pour faire bannir un tiers.
        let (peut_etre, ecrits) = poignee
            .open(lecture.get(..*remplis).unwrap_or_default(), ecriture)
            .map_err(|_| {
                service.guard.observe(source, GuardEvent::InvalidFrame);
                Error::Http
            })?;
        if let Some(connexion) = peut_etre {
            let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
            ecrire(flux, &sortie, service).await?;
            // Le préambule est consommé ; ce qui suit reste dans le tampon.
            consommer(lecture, remplis, PREFACE.len());
            return Ok(connexion);
        }
        let avant = *remplis;
        *remplis = remplir(flux, lecture, *remplis, service).await?;
        if *remplis == avant {
            return Err(Error::Http);
        }
    }
}

/// Ce que la lecture d'une requête a donné.
#[expect(
    clippy::large_enum_variant,
    reason = "une valeur par requête, rendue puis défaite aussitôt : la mettre \
              en boîte coûterait une allocation par requête pour n'épargner \
              qu'une copie sur la pile."
)]
enum Lue<'t> {
    /// Une requête entière, à servir.
    Demande(Demande<'t>),
    /// Le flux suivi n'ira pas jusqu'au bout — annulé par le pair, requête
    /// malformée, remorques refusées. **LA CONNEXION CONTINUE** (§8.1.1 : une
    /// requête malformée ne condamne que son flux), et l'on relit.
    Rien,
}

/// Un écart de protocole, à écrire au journal — **EN VALEURS FERMÉES**.
///
/// Un numéro de flux, un code de §7, une cause tirée d'une énumération : rien
/// de ce que le pair a écrit dans ses en-têtes ni dans son corps, et donc
/// aucun jeton. La source est ajoutée par le garde, qui plafonne les lignes.
enum Ecart {
    /// Un flux refusé dès son `HEADERS`.
    Refuse {
        /// Le flux.
        stream: u32,
        /// Le code de l'annulation partie.
        code: ErrorCode,
        /// Combien de flux de front on a annoncés.
        limite: u32,
    },
    /// Une requête bien décomprimée qui n'en est pas une.
    Malformee {
        /// Le flux.
        stream: u32,
        /// Ce qui manquait.
        faute: ams_proto_h2::Error,
    },
    /// La connexion elle-même est fermée par un `GOAWAY`.
    Congediee {
        /// Pourquoi.
        faute: ams_proto_h2::Error,
    },
}

impl core::fmt::Display for Ecart {
    fn fmt(&self, sortie: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refuse {
                stream,
                code: ErrorCode::RefusedStream,
                limite,
            } => write!(
                sortie,
                "flux {stream} refusé (RST_STREAM RefusedStream) : {limite} flux de front \
                 annoncé(s), et le client peut réémettre sans risque (§8.7)"
            ),
            Self::Refuse { stream, code, .. } => {
                write!(sortie, "flux {stream} refusé (RST_STREAM {code:?})")
            }
            Self::Malformee { stream, faute } => write!(
                sortie,
                "flux {stream} annulé (RST_STREAM ProtocolError) : {faute} ; la connexion continue"
            ),
            Self::Congediee { faute } => write!(
                sortie,
                "connexion fermée (GOAWAY {:?}) : {faute}",
                faute.code()
            ),
        }
    }
}

/// Lit le prochain cadre ENTIER, et le rend avec sa charge.
///
/// Rend `None` quand le pair s'en va.
async fn prochain_cadre<S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    source: Source,
    (tampon, remplis): (&mut [u8], &mut usize),
    ecriture: &mut [u8],
) -> Result<Option<(ams_proto_h2::FrameHeader, Vec<u8>)>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let besoin = FrameReader::poll(
            tampon.get(..*remplis).unwrap_or_default(),
            connexion.settings().max_frame_size,
        );
        match besoin {
            Ok(Need::Complete(entete)) => {
                let charge = tampon
                    .get(FRAME_HEADER_OCTETS..entete.total())
                    .unwrap_or_default()
                    .to_vec();
                return Ok(Some((entete, charge)));
            }
            Ok(Need::More) => {
                let avant = *remplis;
                *remplis = remplir(flux, tampon, *remplis, service).await?;
                if *remplis == avant {
                    return Ok(None);
                }
            }
            Err(faute) => {
                service.guard.observe(source, GuardEvent::InvalidFrame);
                return Err(fermer(flux, connexion, ecriture, service, source, faute).await);
            }
        }
    }
}

/// Présente un cadre à la connexion, envoie ce qu'il faut répondre, et rend
/// l'événement.
#[expect(
    clippy::too_many_arguments,
    reason = "le cadre, sa charge, l'accumulateur et la sortie ont chacun leur \
              durée de vie ; l'événement rendu emprunte la charge."
)]
async fn recevoir<'c, S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    source: Source,
    entete: ams_proto_h2::FrameHeader,
    charge: &'c [u8],
    entetes: &mut [u8],
    ecriture: &mut [u8],
) -> Result<Event<'c>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (evenement, ecrits) = match connexion.receive(entete, charge, entetes, ecriture) {
        Ok(rendu) => rendu,
        Err(faute) => {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            return Err(fermer(flux, connexion, ecriture, service, source, faute).await);
        }
    };
    if ecrits > 0 {
        let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
        ecrire(flux, &sortie, service).await?;
    }
    Ok(evenement)
}

/// Décode le bloc d'un flux qu'on ne servira pas, le jette, et le dit.
///
/// **LE DÉCODAGE N'EST PAS FACULTATIF** : voir [`decoder_et_jeter`]. Une faute
/// de COMPRESSION condamne la connexion, et se rend comme telle.
async fn refuser_un_bloc<S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    source: Source,
    entetes: &[u8],
    (stream, octets, code): (u32, usize, ErrorCode),
    ecriture: &mut [u8],
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(faute) = decoder_et_jeter(connexion, service, entetes, octets) {
        service.guard.observe(source, GuardEvent::InvalidFrame);
        return Err(fermer(flux, connexion, ecriture, service, source, faute).await);
    }
    let limite = connexion.streams().limit();
    service.guard.ecart_de_protocole(
        source,
        &Ecart::Refuse {
            stream,
            code,
            limite,
        },
    );
    Ok(())
}

/// Lit des cadres jusqu'à ce qu'une requête soit entière.
///
/// Rend `None` quand le pair s'en va.
///
/// # CHAQUE BLOC SE DÉCODE À SON ARRIVÉE, DANS L'ORDRE DE LA CONNEXION
///
/// La table dynamique HPACK est commune à la connexion, et chaque bloc la met
/// à jour dans l'ordre où il ARRIVE (§4.3 de RFC 9113). **JUSQU'À LA 0.2.93,
/// LE BLOC D'UNE REQUÊTE NE SE DÉCODAIT QU'À LA FIN DE SON FLUX** : un client
/// qui envoyait le `HEADERS` du flux 1, puis celui du flux 3, puis le corps du
/// flux 1, voyait le bloc 3 décodé AVANT le bloc 1 — ou le bloc 1 jamais, son
/// accumulateur écrasé par le suivant. La table se décalait, la requête
/// suivante se lisait de travers, partait en `PROTOCOL_ERROR`, et la connexion
/// se fermait sans un mot au journal. C'est ce qu'Air Courrier a rencontré le
/// 2027-01-01 : plusieurs `POST /v1/sessions/challenge` de front, tous perdus.
///
/// La lecture se fait donc en trois temps, et le décodage est au milieu :
///
/// 1. des cadres jusqu'au bloc COMPLET d'un flux accepté ; les blocs refusés
///    rencontrés en chemin se décodent et se jettent aussitôt ;
/// 2. **ce bloc se décode tout de suite**, avant qu'aucun autre cadre soit lu ;
/// 3. son corps, jusqu'à `END_STREAM`. Pendant ce temps, tout autre flux est
///    refusé par la connexion — nos réglages n'en admettent qu'un —, et son
///    bloc se décode et se jette à son tour, à sa place dans l'ordre.
#[expect(
    clippy::too_many_arguments,
    reason = "chaque tampon a une durée de vie distincte, et les regrouper dans \
              une structure ne ferait que déplacer les emprunts sans les réduire."
)]
async fn lire_une_requete<'t, S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    source: Source,
    lecture: &mut [u8],
    remplis: &mut usize,
    entetes: &mut [u8],
    tete_place: &'t mut [u8],
    corps: &mut Vec<u8>,
    ecriture: &mut [u8],
) -> Result<Option<Lue<'t>>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // ── 1. JUSQU'AU BLOC D'UN FLUX ACCEPTÉ ─────────────────────────────────
    let (stream, octets, mut fini) = loop {
        let Some((entete, charge)) = prochain_cadre(
            flux,
            connexion,
            service,
            source,
            (&mut *lecture, &mut *remplis),
            ecriture,
        )
        .await?
        else {
            return Ok(None);
        };
        let evenement = recevoir(
            flux, connexion, service, source, entete, &charge, entetes, ecriture,
        )
        .await?;
        let accepte = match evenement {
            Event::Head {
                stream,
                octets,
                end_stream,
                refused: None,
            } => Some((stream, octets, end_stream)),
            Event::Head {
                stream,
                octets,
                refused: Some(code),
                ..
            } => {
                refuser_un_bloc(
                    flux,
                    connexion,
                    service,
                    source,
                    entetes,
                    (stream, octets, code),
                    ecriture,
                )
                .await?;
                None
            }
            // §6.8 : le pair s'en va. On finit ce qui est commencé, et l'on
            // n'accepte plus rien — ici, il n'y a rien de commencé.
            Event::GoAway { .. } => return Ok(None),
            Event::Nothing | Event::Data { .. } | Event::Reset { .. } => None,
        };
        consommer(lecture, remplis, entete.total());
        if let Some(accepte) = accepte {
            break accepte;
        }
    };

    // ── 2. LE BLOC SE DÉCODE MAINTENANT, AVANT TOUT AUTRE CADRE ────────────
    let bloc = entetes.get(..octets).unwrap_or_default().to_vec();
    let tete = match connexion.read_head(&bloc, tete_place, &service.limits) {
        Ok(tete) => tete,
        // Une faute de COMPRESSION : la table n'est plus celle du pair, et
        // plus rien ne se lirait juste sur cette connexion.
        Err(faute) if faute.is_fatal() => {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            return Err(fermer(flux, connexion, ecriture, service, source, faute).await);
        }
        Err(faute) => {
            service.guard.observe(source, GuardEvent::InvalidFrame);
            // §8.1.1 : une requête malformée ne condamne que son flux.
            let ecrits = connexion
                .write_reset(stream, ErrorCode::ProtocolError, ecriture)
                .map_err(|_| Error::Http)?;
            let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
            ecrire(flux, &sortie, service).await?;
            service
                .guard
                .ecart_de_protocole(source, &Ecart::Malformee { stream, faute });
            return Ok(Some(Lue::Rien));
        }
    };

    // ── 3. SON CORPS, JUSQU'À `END_STREAM` ─────────────────────────────────
    let mut recu = 0_usize;
    while !fini {
        let Some((entete, charge)) = prochain_cadre(
            flux,
            connexion,
            service,
            source,
            (&mut *lecture, &mut *remplis),
            ecriture,
        )
        .await?
        else {
            return Ok(None);
        };
        let evenement = recevoir(
            flux, connexion, service, source, entete, &charge, entetes, ecriture,
        )
        .await?;
        let mut abandon = false;
        match evenement {
            Event::Data {
                stream: de,
                payload,
                end_stream,
            } if de == stream => {
                recu = pousser(corps, recu, payload);
                fini = end_stream;
            }
            Event::Head {
                stream: autre,
                octets,
                refused,
                ..
            } => {
                // La connexion refuse d'elle-même tout second flux : nos
                // réglages n'en admettent qu'un, et celui qu'on lit est ouvert.
                // S'il en passait un quand même, on le refuserait ici — il
                // resterait sinon ouvert pour personne.
                let code = match refused {
                    Some(code) => code,
                    None => {
                        let ecrits = connexion
                            .write_reset(autre, ErrorCode::RefusedStream, ecriture)
                            .map_err(|_| Error::Http)?;
                        let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
                        ecrire(flux, &sortie, service).await?;
                        ErrorCode::RefusedStream
                    }
                };
                refuser_un_bloc(
                    flux,
                    connexion,
                    service,
                    source,
                    entetes,
                    (autre, octets, code),
                    ecriture,
                )
                .await?;
                // Un second `HEADERS` sur NOTRE flux — des remorques — l'a fait
                // annuler par la connexion : il n'y a plus rien à servir.
                abandon = autre == stream;
            }
            Event::Reset { stream: annule, .. } => abandon = annule == stream,
            // §6.8 : le pair s'en va, mais finit ce qu'il a commencé — et nous
            // aussi.
            Event::Nothing | Event::Data { .. } | Event::GoAway { .. } => {}
        }
        consommer(lecture, remplis, entete.total());
        if abandon {
            return Ok(Some(Lue::Rien));
        }
    }
    Ok(Some(Lue::Demande(Demande {
        stream,
        tete,
        corps: recu,
    })))
}

/// Écrit une réponse.
#[expect(
    clippy::too_many_arguments,
    reason = "une réponse HTTP/2 demande le flux, la connexion, le service, la \
              portée, le flux visé, le code, le type, l'`Allow`, le corps, et de \
              savoir s'il faut l'écrire. Les regrouper masquerait ce que chacun \
              décide."
)]
async fn repondre<S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    (source, lu): (Source, &mut Lu<'_>),
    portee: (bool, Option<ContentRange>),
    stream: u32,
    status: StatusCode,
    (media, piece): (&str, Option<&str>),
    permises: &[u8],
    corps: &[u8],
    sans_corps: bool,
    ecriture: &mut [u8],
) -> Result<Suite, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let vide = corps.is_empty() || sans_corps;
    let mut champs: std::vec::Vec<(&[u8], &[u8])> = std::vec::Vec::with_capacity(CHAMPS_MAX);
    // **LE TYPE SE DÉCIDE À UN SEUL ENDROIT**, pour les deux transports : sans
    // corps aucun, sinon le type déclaré, sinon celui d'un document de cette
    // API. Ce composeur testait le type déclaré et non le corps : chaque `204`
    // de l'application annonçait un type sur une réponse vide, et la réponse au
    // défi, qui n'en déclarait pas, partait sans. Voir
    // [`ams_session::http::type_annonce`].
    let media = ams_session::http::type_annonce(status, media, corps);
    if !media.is_empty() {
        champs.push((b"content-type", media.as_bytes()));
    }
    // §15.5.6 de RFC 9110 sur un `405`, §9.3.7 sur la réponse à `OPTIONS`.
    if !permises.is_empty() {
        champs.push((b"allow", permises));
    }
    // **CE QUE TOUTE RÉPONSE PORTE VIENT DE LA SESSION**, et non d'une liste
    // écrite ici. Deux listes pour une même API en ont donné deux le jour où
    // l'une a bougé : celle d'HTTP/3 ne portait ni `no-store` ni `nosniff`.
    champs.extend(
        ams_session::http::champs_de_toute_reponse(status, service.session.alt_svc())
            .into_iter()
            .flatten(),
    );
    // UNE PARTIE DE MESSAGE EST ÉCRITE PAR UN INCONNU : ce qui l'empêche de
    // s'exécuter chez nous vient de la session, pour les deux transports.
    if let Some(disposition) = piece {
        champs.extend(ams_session::http::champs_d_une_piece(
            disposition.as_bytes(),
        ));
    }
    // §14.3 : l'invitation D'ABORD — un client qui reçoit un refus doit savoir
    // qu'une porte existe, et c'est sur le refus qu'il en a le plus besoin.
    let (divisible, morceau) = portee;
    if divisible {
        champs.push((b"accept-ranges", b"bytes"));
    }
    let mut dit = [0_u8; CONTENT_RANGE_MAX];
    let dits = morceau.map_or(0, |quoi| quoi.write(&mut dit));
    if morceau.is_some() {
        champs.push((b"content-range", dit.get(..dits).unwrap_or_default()));
    }

    let ecrits = connexion
        .write_head(stream, status, &champs, vide, ecriture)
        .map_err(|_| Error::Http)?;
    let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
    ecrire(flux, &sortie, service).await?;
    if vide {
        connexion.response_sent();
        return Ok(Suite::Continuer);
    }

    // ── LE CORPS PART AU RYTHME DES FENÊTRES DU PAIR ────────────────────────
    //
    // `write_data` prend ce que la taille de cadre, la place et LES DEUX
    // fenêtres laissent passer, et le rend : c'est `pris`, et c'est lui — pas
    // la longueur demandée — qui fait avancer le corps. Quand il ne passe plus
    // rien, la fenêtre est fermée : on lit les cadres du pair jusqu'à ce que son
    // `WINDOW_UPDATE` la rouvre (§6.9). Le corps restant est confié entier à
    // chaque tour, avec `END_STREAM` : le drapeau ne part que sur le cadre qui
    // en porte le dernier octet.
    let mut reste = corps;
    loop {
        let (ecrits, pris) = connexion
            .write_data(stream, reste, true, ecriture)
            .map_err(|_| Error::Http)?;
        if ecrits > 0 {
            let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
            ecrire(flux, &sortie, service).await?;
            reste = reste.get(pris..).unwrap_or_default();
            if reste.is_empty() {
                // `write_data` a écrit le dernier cadre, `END_STREAM` compris,
                // et rendu le jeton d'annulation en concluant le flux.
                return Ok(Suite::Continuer);
            }
            continue;
        }
        match attendre_le_credit(flux, connexion, service, source, lu, ecriture, stream).await? {
            Attente::Credit => {}
            // Le pair a annulé ce flux : la réponse s'arrête là, et la
            // connexion continue. **PAS DE `response_sent`** : un flux annulé
            // ne rend pas de jeton, c'est ce qui borne *Rapid Reset*.
            Attente::Annule => return Ok(Suite::Continuer),
            Attente::Fin => return Ok(Suite::Arreter),
        }
    }
}

/// Ce que la connexion fait après une réponse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suite {
    /// Lire la requête suivante.
    Continuer,
    /// Le pair est parti, ou a été congédié : la connexion s'arrête là.
    Arreter,
}

/// Ce que l'attente d'un crédit a donné.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attente {
    /// Les deux fenêtres sont rouvertes : l'émission reprend.
    Credit,
    /// Le pair a annulé le flux en cours.
    Annule,
    /// Le pair est parti, ou a commis une faute qui ferme la connexion.
    Fin,
}

/// Ce que la lecture garde d'un tour à l'autre : le tampon des cadres reçus,
/// ce qu'il en contient, et l'accumulateur des blocs d'en-têtes.
struct Lu<'b> {
    /// Les octets reçus et pas encore lus.
    tampon: &'b mut [u8],
    /// Combien d'octets de `tampon` sont remplis.
    remplis: &'b mut usize,
    /// L'accumulateur des blocs d'en-têtes.
    entetes: &'b mut [u8],
}

/// Lit les cadres du pair jusqu'à ce que les fenêtres d'émission de la
/// connexion ET du flux `stream` soient rouvertes.
///
/// # UNE RÉPONSE EN COURS N'EMPÊCHE PAS LE PAIR DE PARLER
///
/// Pendant qu'on attend son crédit, le pair peut envoyer ses réglages, un
/// `PING`, annuler le flux, s'en aller — ou ouvrir un second flux, que nos
/// réglages (un flux à la fois) font refuser par `REFUSED_STREAM`. Chacun de
/// ces cadres passe par [`Connection::receive`], comme entre deux requêtes, et
/// ce qu'il faut y répondre part aussitôt.
///
/// # LA DURÉE EST BORNÉE
///
/// Chaque lecture attend au plus le délai d'une commande : un pair qui ne
/// rouvre jamais sa fenêtre ne retient pas la connexion indéfiniment.
async fn attendre_le_credit<S>(
    flux: &mut S,
    connexion: &mut Connection,
    service: &HttpService<'_>,
    source: Source,
    lu: &mut Lu<'_>,
    ecriture: &mut [u8],
    stream: u32,
) -> Result<Attente, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Ce qui est écrit doit être PARTI avant qu'on attende le pair : un crédit
    // ne vient que pour des octets qu'il a reçus.
    tokio::time::timeout(service.timeouts.data, flux.flush())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Io)?;
    loop {
        let ouvert = connexion.send_window().available() > 0
            && connexion
                .streams()
                .send_window(stream)
                .is_some_and(|fenetre| fenetre.available() > 0);
        if ouvert {
            return Ok(Attente::Credit);
        }
        let besoin = FrameReader::poll(
            lu.tampon.get(..*lu.remplis).unwrap_or_default(),
            connexion.settings().max_frame_size,
        );
        let entete = match besoin {
            Ok(Need::Complete(entete)) => entete,
            Ok(Need::More) => {
                let avant = *lu.remplis;
                *lu.remplis = remplir(flux, lu.tampon, *lu.remplis, service).await?;
                if *lu.remplis == avant {
                    return Ok(Attente::Fin);
                }
                continue;
            }
            Err(faute) => {
                service.guard.observe(source, GuardEvent::InvalidFrame);
                return congedier(flux, connexion, ecriture, service, source, faute).await;
            }
        };
        let total = entete.total();
        let charge = lu
            .tampon
            .get(FRAME_HEADER_OCTETS..total)
            .unwrap_or_default()
            .to_vec();
        let (evenement, ecrits) = match connexion.receive(entete, &charge, lu.entetes, ecriture) {
            Ok(rendu) => rendu,
            Err(faute) => {
                service.guard.observe(source, GuardEvent::InvalidFrame);
                return congedier(flux, connexion, ecriture, service, source, faute).await;
            }
        };
        if ecrits > 0 {
            let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
            ecrire(flux, &sortie, service).await?;
        }
        let mut rendue = None;
        match evenement {
            // Un `WINDOW_UPDATE`, des réglages, un `PING`, un départ annoncé
            // (§6.8 : on finit ce qui est commencé) : le haut de la boucle dira
            // si les fenêtres sont rouvertes.
            Event::Nothing | Event::Data { .. } | Event::GoAway { .. } => {}
            Event::Head {
                stream: autre,
                octets,
                refused,
                ..
            } => {
                // Nos réglages ne laissent qu'un flux ouvert, et c'est celui
                // qu'on sert : un second ne passe pas `open`. Si cela arrivait
                // quand même, on le refuse ici — il resterait sinon ouvert pour
                // personne.
                let code = match refused {
                    Some(code) => code,
                    None => {
                        let ecrits = connexion
                            .write_reset(autre, ErrorCode::RefusedStream, ecriture)
                            .map_err(|_| Error::Http)?;
                        let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
                        ecrire(flux, &sortie, service).await?;
                        ErrorCode::RefusedStream
                    }
                };
                refuser_un_bloc(
                    flux,
                    connexion,
                    service,
                    source,
                    lu.entetes,
                    (autre, octets, code),
                    ecriture,
                )
                .await?;
            }
            Event::Reset { stream: annule, .. } if annule == stream => {
                rendue = Some(Attente::Annule);
            }
            Event::Reset { .. } => {}
        }
        consommer(lu.tampon, lu.remplis, total);
        if let Some(rendue) = rendue {
            return Ok(rendue);
        }
    }
}

/// Dit au pair pourquoi l'on s'en va, pendant une réponse.
async fn congedier<S>(
    flux: &mut S,
    connexion: &mut Connection,
    ecriture: &mut [u8],
    service: &HttpService<'_>,
    source: Source,
    faute: ams_proto_h2::Error,
) -> Result<Attente, Error>
where
    S: AsyncWrite + Unpin,
{
    let _ = fermer(flux, connexion, ecriture, service, source, faute).await;
    Ok(Attente::Fin)
}

/// Décode un bloc d'en-têtes qu'on ne servira pas, et le jette.
///
/// La table dynamique HPACK est commune à la connexion : sauter le décodage
/// d'un bloc refusé la décalerait pour tous les blocs suivants. Une requête
/// malformée n'est pas une faute ici — le flux est déjà refusé ; une faute de
/// COMPRESSION, elle, condamne la connexion, et se rend.
fn decoder_et_jeter(
    connexion: &mut Connection,
    service: &HttpService<'_>,
    entetes: &[u8],
    octets: usize,
) -> Result<(), ams_proto_h2::Error> {
    let bloc = entetes.get(..octets).unwrap_or_default().to_vec();
    let mut place = std::vec![0_u8; ENTETES_OCTETS];
    match connexion.read_head(&bloc, &mut place, &service.limits) {
        Err(faute) if faute.is_fatal() => Err(faute),
        _ => Ok(()),
    }
}

/// Ajoute un morceau de corps, et rend la nouvelle longueur.
///
/// # UN CORPS QUI DÉBORDE SE RETIENT D'UN OCTET DE TROP, ET SE REFUSE
///
/// On retient au plus [`MESSAGE_OCTETS_MAX`] **plus un** octet : la session
/// voit alors un corps plus long que ce qu'une ressource reçoit, et répond
/// `413`. Ce qui suit est lu — c'est le flux du pair — et jeté.
///
/// **CE COMMENTAIRE MENTAIT JUSQU'À LA 0.2.24.** Il disait qu'un corps trop
/// long serait refusé parce que la session comparerait sa longueur au
/// `content-length` ; elle ne le faisait pas. Au-delà de 64 Kio, les morceaux
/// cessaient simplement d'être écrits, et la requête partait avec un corps
/// TRONQUÉ — un message amputé, soumis comme s'il était complet. Elle le
/// compare désormais, et cette borne-ci ne laisse plus rien passer d'amputé.
fn pousser(corps: &mut Vec<u8>, lu: usize, morceau: &[u8]) -> usize {
    let place = MESSAGE_OCTETS_MAX.saturating_add(1).saturating_sub(lu);
    corps.truncate(lu);
    corps.extend_from_slice(morceau.get(..morceau.len().min(place)).unwrap_or_default());
    corps.len()
}

/// Ôte les `combien` premiers octets du tampon.
fn consommer(tampon: &mut [u8], remplis: &mut usize, combien: usize) {
    let combien = combien.min(*remplis);
    tampon.copy_within(combien..*remplis, 0);
    *remplis = remplis.saturating_sub(combien);
}

/// Nos réglages : ce qu'on annonce au pair.
///
/// **UN SEUL FLUX À LA FOIS** : voir la documentation du module.
///
/// **ET L'ON PART DE CE QU'UN SERVEUR A LE DROIT D'ANNONCER**, non des valeurs
/// par défaut du protocole : celles-ci donnent un à `SETTINGS_ENABLE_PUSH`, qui
/// est la valeur initiale d'un CLIENT. Les reprendre telles quelles faisait
/// annoncer la poussée par ce serveur, ce que §6.5.2 interdit et qu'un client
/// conforme traite en `PROTOCOL_ERROR` — l'API n'était joignable par aucun.
fn reglages() -> H2Settings {
    let mut nous = H2Settings::DEFAULT.pour_un_serveur();
    nous.max_concurrent_streams = Some(1);
    nous
}

/// Lit davantage dans le tampon.
async fn remplir<S>(
    flux: &mut S,
    tampon: &mut [u8],
    remplis: usize,
    service: &HttpService<'_>,
) -> Result<usize, Error>
where
    S: AsyncRead + Unpin,
{
    let place = tampon.get_mut(remplis..).unwrap_or_default();
    if place.is_empty() {
        // **UN CADRE PLUS GRAND QUE LE TAMPON N'ARRIVERA JAMAIS** : nos réglages
        // bornent la taille, et le pair les a reçus avant sa première requête.
        // S'il déborde quand même, il ne parle pas le protocole qu'il a accepté.
        return Err(Error::Http);
    }
    let lus = tokio::time::timeout(service.timeouts.command, flux.read(place))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Io)?;
    Ok(remplis.saturating_add(lus))
}

/// Écrit tout et le fait partir, ou échoue.
///
/// # ÉCRIRE N'EST PAS ENVOYER
///
/// Sous TLS, `write_all` rend la main dès que la couche de chiffrement a
/// ACCEPTÉ les octets — même si le transport, plein, n'en a rien pris : ils
/// restent dans le tampon de TLS. Rien ne les en fera sortir tant qu'on
/// n'écrira pas de nouveau ou qu'on ne videra pas. Après le dernier cadre d'une
/// réponse, l'écoute retourne lire : sans ce vidage, la fin de la réponse
/// attendrait le prochain cadre du client, qui attend lui-même cette fin.
async fn ecrire<S>(flux: &mut S, octets: &[u8], service: &HttpService<'_>) -> Result<(), Error>
where
    S: AsyncWrite + Unpin,
{
    tokio::time::timeout(service.timeouts.data, async {
        flux.write_all(octets).await?;
        flux.flush().await
    })
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(Error::Io)
}

/// Dit au pair pourquoi l'on s'en va, le dit au journal, et rend l'erreur
/// qui ferme la connexion.
///
/// **LA LIGNE AU JOURNAL N'EST PAS UN LUXE.** Une connexion fermée sur une
/// faute du pair ne laissait, au mieux, que « le pair parle mal HTTP/2 » — sans
/// le code envoyé, sans la cause : l'enquête du 2027-01-01 a dû rejouer
/// l'échange depuis le journal du client. La cause est une valeur fermée
/// (une [`ams_proto_h2::Cause`]), jamais ce que le pair a écrit.
async fn fermer<S>(
    flux: &mut S,
    connexion: &mut Connection,
    ecriture: &mut [u8],
    service: &HttpService<'_>,
    source: Source,
    faute: ams_proto_h2::Error,
) -> Error
where
    S: AsyncWrite + Unpin,
{
    service
        .guard
        .ecart_de_protocole(source, &Ecart::Congediee { faute });
    // §6.8 : le lui taire le laisserait chercher la faute chez lui.
    if let Ok(ecrits) = connexion.write_goaway(faute.code(), ecriture) {
        let sortie = ecriture.get(..ecrits).unwrap_or_default().to_vec();
        let _ = ecrire(flux, &sortie, service).await;
    }
    Error::Http
}

/// Sert HTTP/2 sur ce port, jusqu'à l'arrêt.
///
/// # Errors
///
/// Toute faute d'acceptation qui n'est pas propre à une connexion.
#[expect(
    clippy::too_many_arguments,
    reason = "une écoute demande son port, ses bornes, ce qui sert, le videur, \
              la session, TLS, les options et l'arrêt — chacun vient d'un \
              endroit différent de la configuration."
)]
pub async fn serve_http<A, Arret>(
    listener: tokio::net::TcpListener,
    limits: Limits,
    api: Arc<A>,
    guard: Arc<SharedGuard>,
    session: Http,
    tls: Arc<ServerConfig>,
    options: crate::ServeOptions,
    shutdown: Arret,
) -> Result<crate::Stats, Error>
where
    A: Api + Send + Sync + 'static,
    Arret: Future<Output = ()>,
{
    let places = Arc::new(tokio::sync::Semaphore::new(options.max_connections));
    let mut stats = crate::Stats::default();
    let mut arret = core::pin::pin!(shutdown);

    loop {
        let acceptee = tokio::select! {
            // `biased` : l'arrêt est examiné EN PREMIER, comme partout ailleurs
            // dans cette crate. Un serveur qu'on ne peut pas arrêter sous charge
            // est un serveur qu'on finit par tuer.
            biased;
            () = &mut arret => return Ok(stats),
            acceptee = listener.accept() => acceptee,
        };
        let (flux, pair) = match acceptee {
            Ok(connexion) => connexion,
            Err(cause) => {
                // **UN `accept` QUI ÉCHOUE SE DIT** (0.2.52), et il était le
                // dernier chemin muet de cette boucle. Un pair voit sa
                // connexion mourir sans explication — `curl` rend 35, « échec
                // de la poignée de main » —, et l'exploitant ne voyait RIEN.
                // Descripteurs épuisés, mémoire du noyau, file d'acceptation
                // pleine : ce sont des pannes d'exploitation, et ce sont
                // précisément celles qu'il faut pouvoir lire.
                //
                // **UNE FOIS, PUIS UNE SUR CENT** : une tempête d'échecs ne
                // doit pas remplir le disque — la même règle que pour les
                // entrées d'audit perdues.
                stats.failed = stats.failed.saturating_add(1);
                if stats.failed == 1 || stats.failed.is_multiple_of(100) {
                    std::eprintln!(
                        "air-mail-server : API — {} connexion(s) PERDUE(S) à l'acceptation \
                         depuis le démarrage, la dernière : {cause}",
                        stats.failed
                    );
                }
                continue;
            }
        };
        // **NAGLE CONTRE LE PIPELINING** : voir `server.rs`, qui porte la
        // mesure et la raison. Ce protocole-ci écrit lui aussi des réponses
        // complètes, jamais un flot.
        let _ = flux.set_nodelay(true);
        stats.accepted = stats.accepted.saturating_add(1);

        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return Ok(stats);
        };
        let api = Arc::clone(&api);
        let guard = Arc::clone(&guard);
        let tls = Arc::clone(&tls);
        let timeouts = options.timeouts;
        let session = session.clone();

        tokio::spawn(async move {
            let service = HttpService {
                limits,
                guard: &guard,
                timeouts,
                tls,
                session,
            };
            // **CE QUI CÈDE SE DIT**, comme pour SMTP, IMAP et POP3 (0.2.52).
            //
            // Le résultat était jeté, et le commentaire d'alors disait « le
            // journal viendra avec `air-log` ». Le coût de ce report s'est
            // mesuré : une poignée de main TLS qui échouait ne laissait AUCUNE
            // trace — ni chez le client, qui ne lit qu'une erreur TLS opaque,
            // ni chez l'exploitant. Trois enquêtes ont été refaites de zéro
            // faute de cette ligne, sur un défaut qui ne se montre qu'une fois
            // sur vingt sous charge.
            let debut = std::time::Instant::now();
            if let Err(cause) =
                serve_http_connection(flux, &service, &*api, crate::source_de(pair)).await
            {
                // **LE BANNI NE DIT RIEN ICI** : son bannissement s'est déjà dit
                // une fois, là où il a été prononcé. Consigner chacune de ses
                // tentatives rendrait le journal remplissable par qui frappe.
                if !matches!(cause, Error::Refused) {
                    crate::server::journaliser_l_echec("API", pair, &cause, debut.elapsed());
                }
            }
            drop(place);
        });
    }
}

/// L'instant présent, en microsecondes depuis l'époque.
///
/// **C'EST LE SEUL ENDROIT DE LA CHAÎNE HTTP QUI LIT UNE HORLOGE.** Tout ce qui
/// décide — la session, les jetons, l'API — le reçoit en paramètre (C1).
pub(crate) fn maintenant() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |depuis| {
            u64::try_from(depuis.as_micros()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    /// **CE QUE CETTE ÉCOUTE-CI MET SUR LE FIL**, et non ce qu'un décor d'essai
    /// lui souffle.
    ///
    /// L'essai qui existait pour cela vivait dans `ams-proto-h2` et relisait des
    /// réglages qu'il avait lui-même fabriqués avec `enable_push` à faux : il
    /// prouvait la fidélité de l'aller-retour, jamais la valeur que ce serveur
    /// annonce. Celle-ci était à UN, et §6.5.2 ordonne alors au client de
    /// raccrocher — l'API REST n'était joignable par aucun client conforme.
    /// **CE QUE LE JOURNAL DIT D'UN ÉCART, MOT POUR MOT** — et rien qui vienne
    /// du pair : un numéro, un code, une cause.
    #[test]
    fn un_ecart_se_dit_en_valeurs_fermees() {
        use super::Ecart;
        use ams_proto_h2::{Cause, Error, ErrorCode};

        let refuse = Ecart::Refuse {
            stream: 3,
            code: ErrorCode::RefusedStream,
            limite: 1,
        };
        assert_eq!(
            refuse.to_string(),
            "flux 3 refusé (RST_STREAM RefusedStream) : 1 flux de front annoncé(s), et le \
             client peut réémettre sans risque (§8.7)"
        );
        let ferme = Ecart::Refuse {
            stream: 5,
            code: ErrorCode::StreamClosed,
            limite: 1,
        };
        assert_eq!(ferme.to_string(), "flux 5 refusé (RST_STREAM StreamClosed)");
        let malformee = Ecart::Malformee {
            stream: 7,
            faute: Error::stream(ErrorCode::ProtocolError, Cause::MalformedRequest),
        };
        assert_eq!(
            malformee.to_string(),
            "flux 7 annulé (RST_STREAM ProtocolError) : la liste d'en-têtes ne fait pas une \
             requête (flux, ProtocolError) ; la connexion continue"
        );
        let congediee = Ecart::Congediee {
            faute: Error::connection(ErrorCode::CompressionError, Cause::BadIndex),
        };
        assert_eq!(
            congediee.to_string(),
            "connexion fermée (GOAWAY CompressionError) : un index HPACK qui ne désigne rien \
             (connexion, CompressionError)"
        );
    }

    #[test]
    fn nos_reglages_n_annoncent_pas_la_poussee() {
        let nous = super::reglages();

        assert!(
            !nous.enable_push,
            "§6.5.2 : un serveur ne dit jamais un, et tout client conforme \
             raccrocherait s'il l'entendait"
        );
        assert_eq!(
            nous.max_concurrent_streams,
            Some(1),
            "et l'on continue de n'accepter qu'un flux à la fois"
        );
    }
}
