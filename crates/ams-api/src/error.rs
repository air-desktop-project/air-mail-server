// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qui peut mal tourner, et ce que le client en lira.
//!
//! # LE CODE D'ÉTAT EST UNE RÉPONSE, ET IL EN DIT PLUS QU'ON NE CROIT
//!
//! Répondre 404 à une ressource existante qu'on n'a pas le droit de voir, ou 403
//! à une ressource qui n'existe pas : le choix n'est pas cosmétique. La
//! différence entre les deux réponses **est** l'information « cette ressource
//! existe », et un client qui n'a aucun droit peut la collecter en balayant.
//!
//! Cette API répond donc 404 dans les deux cas dès que la portée manque, et
//! réserve 403 à ce qui est visible mais interdit.

use ams_proto_http::StatusCode;

/// Ce qui a mal tourné.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Un chemin qu'on refuse d'interpréter (segment vide, `.`, `..`, octet de
    /// contrôle, pourcentage mal écrit, UTF-8 invalide).
    BadPath,
    /// Un chemin qui porte plus de segments qu'on n'en retient.
    PathTooLong,
    /// Aucune ressource de cette API ne porte ce chemin.
    NoSuchResource,
    /// La ressource existe, mais pas avec cette méthode (§15.5.6 de RFC 9110).
    ///
    /// **CELLE-CI SE RÉPOND AVEC UN `Allow`**, et §15.5.6 en fait une
    /// obligation : sans lui, le client sait qu'il s'est trompé mais pas de quoi.
    MethodNotAllowed,
    /// Le jeton présenté n'ouvre pas cette portée.
    Forbidden,
    /// **Le mot de passe actuel présenté ne correspond pas.**
    ///
    /// # POURQUOI CE N'EST PAS `Forbidden`, ET POURQUOI CE N'EST PAS 404
    ///
    /// `Forbidden` dit « votre jeton n'ouvre pas cette portée », et répond 404
    /// pour que l'existence de la ressource ne se lise pas dans la réponse. Ici,
    /// rien de tel à cacher : le porteur agit sur SA PROPRE ressource, dont il
    /// connaît évidemment l'existence. Répondre 404 lui dirait que sa route a
    /// disparu, ce qui est faux et le ferait chercher au mauvais endroit.
    ///
    /// Ce n'est pas 401 non plus : le jeton, lui, est bon — c'est ce qui a
    /// permis d'arriver ici. Un 401 ferait recommencer une authentification qui
    /// a réussi. §15.5.4 de RFC 9110 nomme exactement ce cas : « the server
    /// understood the request but refuses to fulfill it ».
    BadPassword,
    /// Le jeton présenté ne se vérifie pas — sceau, structure, ou écriture.
    ///
    /// **UNE SEULE RAISON POUR TOUTES CES FAUTES** : dire laquelle apprendrait à
    /// qui forge jusqu'où il est allé.
    BadToken,
    /// Le jeton est authentique, et son heure est passée.
    ///
    /// **LE DISTINGUER N'APPREND RIEN À QUI FORGE** : on ne l'atteint qu'après
    /// un sceau valide. Et cela apprend au client honnête qu'il doit se
    /// réauthentifier plutôt que de croire son jeton refusé.
    TokenExpired,
    /// Le jeton est authentique, et **sa session a été fermée**.
    ///
    /// # POURQUOI LA DISTINGUER DE L'EXPIRATION
    ///
    /// Les deux disent au client « réauthentifie-toi », et les deux répondent
    /// 401. Mais elles ne se réparent pas pareil : une expiration est la marche
    /// normale du temps, une fermeture est une DÉCISION — un appareil révoqué,
    /// une déconnexion ailleurs. Un exploitant qui lit « session fermée » dans
    /// un journal sait que quelqu'un a agi ; « jeton expiré » le laisserait
    /// chercher une horloge qui dérive.
    ///
    /// **ET CELA N'APPREND RIEN À QUI FORGE** : on ne l'atteint qu'après un
    /// sceau valide, c'est-à-dire en tenant déjà un jeton de ce compte.
    SessionClosed,
    /// La clé de scellement n'est pas acceptable. **Notre faute** : c'est la
    /// configuration du serveur qui la fournit.
    BadKey,
    /// Le compte demandé n'est pas acceptable.
    ///
    /// **CELLE-CI SE DIT, ET C'EST L'INVERSE DE [`Self::BadMessage`]** : qui la
    /// lit tient un jeton d'administration, donc l'autorité qui peut déjà lire la
    /// liste des comptes. Lui cacher pourquoi son nom est refusé ne protégerait
    /// rien et l'enverrait chercher au hasard.
    BadAccount,
    /// Le message déposé n'est pas recevable.
    ///
    /// **UNE SEULE RAISON POUR LES DESTINATAIRES** : celui qu'on ne sait pas
    /// lire, et celui qui n'est pas d'ici. Les distinguer ferait de la soumission
    /// un moyen d'ÉNUMÉRER les comptes locaux — « celui-ci passe, celui-là
    /// non » —, et un compte ouvert suffirait alors à dresser la liste de tous
    /// les autres.
    BadMessage,
    /// Le corps reçu n'est pas un JSON que ce serveur accepte.
    ///
    /// **UNE SEULE RAISON POUR TOUT** : profondeur, clé répétée, virgule finale,
    /// nombre à virgule, moitié de paire d'indirection. Dire laquelle
    /// apprendrait à qui sonde quelle règle il a touchée.
    BadJsonBody,
    /// L'écrivain JSON a reçu une suite impossible. **Notre faute.**
    BadJson,
    /// Une représentation plus profonde que ce qu'on écrit. **Notre faute.**
    JsonTooDeep,
    /// Le tampon de sortie ne suffit pas. **Notre faute, pas celle du client.**
    BufferTooSmall,
    /// La ressource existe dans cette API, et **ce serveur-ci ne la sert pas**.
    ///
    /// # POURQUOI CE N'EST PAS 404, POUR UNE FOIS
    ///
    /// La règle de ce module est que « cela n'existe pas » et « vous n'avez pas
    /// le droit de savoir » se répondent pareil. Elle ne s'applique pas ici :
    /// ce qui manque n'est pas une ressource d'un AUTRE, c'est une capacité que
    /// l'exploitant n'a pas configurée. Le porteur agit sur SA propre ressource,
    /// et répondre 404 lui dirait que sa route a disparu — il chercherait le
    /// défaut dans son client, alors qu'il est dans la configuration du serveur.
    ///
    /// **ET CELA N'APPREND RIEN QU'UN BALAYAGE PUISSE EXPLOITER** : la réponse
    /// ne dépend d'aucun compte, seulement de ce que ce serveur sert. Deux
    /// comptes obtiennent la même.
    NotImplemented,
    /// **Ce compte a déjà un appareil**, et l'invitation ne vaut que pour le
    /// premier.
    ///
    /// # POURQUOI ELLE SE DIT, ET NE SE CACHE PAS
    ///
    /// Qui la reçoit a présenté une invitation que NOTRE clé a scellée : il est
    /// autorisé, et lui répondre « aucune ressource ici » l'enverrait chercher
    /// un défaut dans son application. Ce qu'il doit savoir est précis — il faut
    /// révoquer l'appareil existant avant d'en enrôler un autre —, et lui seul
    /// peut le demander à son exploitant.
    ///
    /// §15.5.10 de RFC 9110 nomme exactement ce cas : « the request could not be
    /// completed due to a conflict with the current state of the target
    /// resource ».
    AlreadyEnrolled,
    /// **La limite est atteinte** : ce compte a déjà autant de mots de passe
    /// applicatifs qu'il en peut avoir.
    ///
    /// Un `409`, comme un appareil déjà enrôlé : la demande est bien formée, et
    /// c'est l'état du compte qui l'empêche. Ce que le client doit en faire est
    /// précis — révoquer celui dont il ne se sert plus.
    LimitReached,
    /// **La chaîne de requête est refusée** : un paramètre inconnu, en double,
    /// ou dont la valeur n'est pas un entier écrit d'une seule façon.
    ///
    /// Refusée plutôt qu'ignorée : un paramètre ignoré ferait croire au client
    /// qu'il a été entendu.
    BadQuery,
    /// **Le curseur de synchronisation n'est plus servi** : le journal de la
    /// boîte a oublié ce qui s'est passé avant lui, ou a été recréé.
    ///
    /// `410` (§15.5.11 de RFC 9110), et non `404` : la ressource existe, c'est
    /// le passé qu'elle ne sait plus rendre. Le client relit la boîte entière,
    /// prend le nouveau `highestModseq`, et reprend les deltas depuis lui.
    SyncExpired,
    /// **La boîte n'a plus l'`UIDVALIDITY` sous laquelle le client a lu ses
    /// UID** (0.2.90) : elle a été supprimée puis recréée sous le même nom, et
    /// les UID qu'il désigne ne nomment plus les mêmes messages (§2.3.1.1 de
    /// RFC 9051).
    ///
    /// `409` : la demande est bien formée, c'est l'état de la boîte qui
    /// l'empêche. **RIEN N'A ÉTÉ TOUCHÉ** : agir sur ces UID aurait marqué,
    /// déplacé ou effacé d'autres messages que ceux que le client voyait. Il
    /// relit la boîte, et désigne de nouveau.
    UidValidityChanged,
    /// **Le message à effacer ne porte pas `\Deleted`** (0.2.91) : un `DELETE`
    /// n'efface que ce qui a été marqué, comme `UID EXPUNGE` (§6.4.9 de
    /// RFC 9051).
    ///
    /// `409` : la demande est bien formée, c'est l'état du message qui
    /// l'empêche. **RIEN N'A ÉTÉ TOUCHÉ.** Effacer se fait en deux gestes —
    /// poser `\Deleted` (`PATCH`), puis `DELETE` — pour qu'un client n'efface
    /// jamais un message dont un autre a ôté la marque entre-temps.
    NotMarkedDeleted,
    /// **Le corps de la requête dépasse ce que cette ressource reçoit** :
    /// 64 Kio pour un document JSON, 1 Mio pour un message.
    ///
    /// `413` (§15.5.14 de RFC 9110), et non `400` : la requête est bien formée,
    /// c'est sa TAILLE qui gêne. Un message qui porte des pièces jointes ne se
    /// soumet pas d'un seul tenant — il passe par un brouillon.
    BodyTooLarge,
    /// **La représentation demandée dépasse ce qu'une réponse porte** (0.2.88) :
    /// un message ou une partie plus long que la fenêtre de réponse, demandé
    /// sans `Range`. Le client la redemande par portées.
    ///
    /// `413`, comme [`Self::BodyTooLarge`] et sous le même `type` : c'est la
    /// TAILLE qui gêne. Elle se distingue par sa phrase, qui dit quoi faire.
    /// Jusqu'en 0.2.87, ce cas écrivait un document `not-found` et `404` sous
    /// une ligne `413` — un document que §3.1 de RFC 9457 interdit, puisque son
    /// `status` doit être celui de la ligne.
    ResponseTooLarge,
    /// **La portée demandée commence au-delà de la représentation** (§15.5.17
    /// de RFC 9110). `416`, avec un `Content-Range: bytes */<taille>` qui dit
    /// la taille entière (0.2.88 pour le document : il portait `not-found` et
    /// `404` sous une ligne `416`).
    RangeNotSatisfiable,
    /// **Le message porte plus que son corps** : une pièce jointe, une image
    /// en ligne. Il ne se soumet pas d'un seul tenant : il passe par un
    /// brouillon (`/v1/drafts`), corps d'abord, pièces jointes ensuite. Le
    /// dépôt dans une boîte, qui n'envoie rien, prend le message entier
    /// depuis 0.2.90.
    ///
    /// `422` (§15.5.21 de RFC 9110) : le message est bien formé et compris, et
    /// c'est sa FORME qui demande un autre chemin.
    AttachmentsNeedDraft,
    /// **L'état du brouillon empêche ce geste** : une pièce jointe encore
    /// incomplète au moment d'envoyer, un morceau qui en chevauche un autre
    /// sans l'égaler, une pièce déjà entière, ou trop de pièces.
    ///
    /// `409`, comme un appareil déjà enrôlé : la demande est bien formée, et
    /// c'est l'état de la ressource qui l'empêche. Le client relit le brouillon
    /// (`GET /v1/drafts/{id}`) pour savoir ce qui manque.
    DraftConflict,
    /// **Le champ `Idempotency-Key` est mal formé** : ce doit être une chaîne
    /// structurée (§3.3.3 de RFC 8941) — `"…"`, de l'ASCII imprimable, au plus
    /// deux cent cinquante-cinq caractères.
    BadIdempotencyKey,
    /// **Cette clé d'idempotence a déjà servi, pour une AUTRE requête** : même
    /// clé, autre chemin ou autre corps. `422`, comme le prévoit le brouillon
    /// IETF `httpapi-idempotency-key-header` : rejouer la première réponse
    /// ferait croire au client que sa seconde demande a eu lieu.
    IdempotencyKeyReused,
    /// **La requête qui porte cette clé est encore en cours.** `409` : le client
    /// réessaie un peu plus tard, et obtiendra la réponse de la première.
    IdempotencyInFlight,
    /// **Cette partie porte un `Content-Transfer-Encoding` que ce serveur ne
    /// sait pas défaire** (§6.4.5 de RFC 9051 dit `UNKNOWN-CTE`). `422` : la
    /// demande est bien formée, c'est le message qui ne se lit pas. Rendre les
    /// octets encodés en les faisant passer pour le contenu tromperait le
    /// client sans qu'il puisse s'en apercevoir ; le message brut, lui, reste
    /// servi.
    UnknownEncoding,
    /// **Cette session n'a pas été ouverte par un appareil** : par mot de
    /// passe, elle n'a pas d'appareil à abonner. `409` : la demande est bien
    /// formée, c'est l'état de la session qui l'empêche — une session ouverte
    /// par la clef de l'appareil le pourra.
    NotADevice,
    /// **Cet appareil demande plus vite que son débit.** `429` (§4 de
    /// RFC 6585), avec `Retry-After: 1` : un seau vide retrouve toujours un
    /// jeton dans la seconde. Le débit se compte PAR APPAREIL, et non par
    /// adresse — voir `ams_guard::Rate`.
    TooManyRequests,
    /// **L'attestation de la clef n'est pas recevable** (0.2.39) : absente
    /// quand le serveur l'exige, ou refusée par sa politique. `422` : la
    /// demande est bien formée, c'est la clef qui ne prouve pas ce qu'on
    /// exige d'elle. Laquelle des règles a manqué ne se dit pas au client.
    AttestationRefused,
    /// **La remise n'a pas pu se faire, et ce n'est pas la faute du client**
    /// (0.2.46) : la file de sortie n'a pas pris le message, ou un destinataire
    /// n'a pas pu être retenu.
    ///
    /// `503`, ET NON `400` : la demande était bonne, c'est ce serveur qui n'a
    /// pas tenu. Un `400` dirait au client de corriger son message, alors qu'il
    /// n'a qu'à réessayer — et §3.1 de RFC 9457 veut de toute façon que le
    /// document porte LE MÊME code que la ligne de statut.
    ///
    /// **ELLE EXISTE PARCE QU'AUCUNE AUTRE RAISON NE VALAIT `503`.** Faute de
    /// quoi `indisponible()` écrivait un document `Reason::BadMessage` — donc
    /// `"status":400` — sous une ligne `503`. C'est exactement le défaut que
    /// `pas_encore()` avait déjà porté, et que son commentaire raconte.
    DeliveryUnavailable,
    /// **Aucun compte ne s'ouvre pour l'instant**, quel que soit ce qu'on
    /// présente : le serveur ne sait pas lire les règles qui disent d'où
    /// chacun peut entrer.
    ///
    /// `503`, et rendue AVANT de regarder ce qui est présenté : la même à tous,
    /// elle ne dit rien d'un secret. Le client réessaie plus tard.
    AccountsUnavailable,
    /// Le message n'a aucun champ `From:`.
    MissingAuthor,
    /// Le message porte plusieurs champs `From:`.
    RepeatedAuthor,
    /// Le `From:` ne donne pas une seule adresse.
    UnreadableAuthor,
    /// Ce compte n'a pas le droit d'écrire sous cette adresse.
    ///
    /// **LA MÊME RÉPONSE QUE L'ADRESSE SOIT CELLE D'UN AUTRE COMPTE OU DE
    /// PERSONNE** : les distinguer ferait énumérer les comptes locaux.
    AuthorNotAllowed,
    /// Le bloc d'en-tête du message est trop long.
    HeaderTooLong,
    /// Le bloc d'en-tête du message ne se lit pas.
    UnreadableHeader,
    /// Un répondeur ou un renvoi qui n'a pas le droit d'être : une valeur hors
    /// de ses bornes, une période inversée, un texte vide sous `enabled`, une
    /// copie qu'on ne garderait pas, une destination qui est le compte
    /// lui-même.
    ///
    /// **LE CORPS SE LISAIT** — c'est ce qui le distingue de
    /// [`Self::BadJsonBody`] : le client a écrit ce qu'il voulait, et c'est ce
    /// qu'il voulait qui est refusé.
    RuleRefused,
    /// Un renvoi vers une adresse hors des domaines de ce serveur, pour un
    /// compte que l'administration n'a pas ouvert au renvoi externe.
    ///
    /// **C'EST UN `403` ET NON UN `422`** : la règle serait recevable, c'est
    /// le droit de la poser qui manque. Le client peut le dire à son
    /// utilisateur — « demandez à votre administrateur » — au lieu de lui
    /// faire corriger ce qui n'est pas faux.
    ExternalForwardingClosed,
}

impl Reason {
    /// Le type de problème que désigne ce code d'état.
    ///
    /// **CE SONT DES RÉFÉRENCES RELATIVES**, et §4.2.1 de RFC 9457 les autorise :
    /// « If the type URI is a relative reference, it MUST be resolved against the
    /// document's base URI ». Les écrire absolues obligerait ce serveur à connaître
    /// le nom sous lequel on l'atteint — qu'un mandataire peut changer sans le lui
    /// dire.
    ///
    /// **DEUX RAISONS PARTAGENT `422`**, et le client doit les distinguer — l'une
    /// l'envoie vers un brouillon, l'autre lui dit qu'il a réutilisé une clé. Le
    /// type se choisit donc sur la raison, et se replie sur le code d'état.
    ///
    /// **ELLE VIVAIT DANS `problem.rs`**, en fonction libre, et le document
    /// OpenAPI avait besoin de l'énumérer : deux copies d'une même table de
    /// types auraient divergé au premier ajout de motif.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::AttachmentsNeedDraft => return "/problems/attachments-need-draft",
            Self::UidValidityChanged => return "/problems/uid-validity-changed",
            Self::NotMarkedDeleted => return "/problems/not-marked-deleted",
            Self::IdempotencyKeyReused => return "/problems/idempotency-key-reused",
            Self::UnknownEncoding => return "/problems/unknown-encoding",
            Self::AttestationRefused => return "/problems/attestation-refused",
            Self::RuleRefused => return "/problems/rule-refused",
            Self::ExternalForwardingClosed => return "/problems/external-forwarding-closed",
            _ => {}
        }
        match self.status().value() {
            400 => "/problems/bad-request",
            401 => "/problems/unauthorized",
            403 => "/problems/forbidden",
            404 => "/problems/not-found",
            405 => "/problems/method-not-allowed",
            409 => "/problems/conflict",
            410 => "/problems/gone",
            413 => "/problems/content-too-large",
            414 => "/problems/uri-too-long",
            416 => "/problems/range-not-satisfiable",
            429 => "/problems/too-many-requests",
            501 => "/problems/not-implemented",
            503 => "/problems/service-unavailable",
            // Tout ce qui est nôtre se dit d'une seule façon : le client n'a rien à
            // en tirer, et le détailler dirait ce que notre code a fait de travers.
            _ => "/problems/internal",
        }
    }

    /// Les quarante-cinq motifs, pour les ÉNUMÉRER.
    ///
    /// **C'EST UN TABLEAU, ET NON UN `match`** : il faut pouvoir les parcourir —
    /// le document OpenAPI énumère les types de refus, et un `match` ne se
    /// parcourt pas. Un essai exige qu'il les porte tous, une fois chacun.
    pub const TOUS: [Self; 45] = [
        Self::BadPath,
        Self::PathTooLong,
        Self::NoSuchResource,
        Self::MethodNotAllowed,
        Self::Forbidden,
        Self::BadPassword,
        Self::BadToken,
        Self::TokenExpired,
        Self::SessionClosed,
        Self::BadKey,
        Self::BadAccount,
        Self::BadMessage,
        Self::BadJsonBody,
        Self::BadJson,
        Self::JsonTooDeep,
        Self::BufferTooSmall,
        Self::NotImplemented,
        Self::AlreadyEnrolled,
        Self::LimitReached,
        Self::BadQuery,
        Self::SyncExpired,
        Self::UidValidityChanged,
        Self::NotMarkedDeleted,
        Self::BodyTooLarge,
        Self::ResponseTooLarge,
        Self::RangeNotSatisfiable,
        Self::AttachmentsNeedDraft,
        Self::DraftConflict,
        Self::BadIdempotencyKey,
        Self::IdempotencyKeyReused,
        Self::IdempotencyInFlight,
        Self::UnknownEncoding,
        Self::NotADevice,
        Self::TooManyRequests,
        Self::AttestationRefused,
        Self::DeliveryUnavailable,
        Self::AccountsUnavailable,
        Self::MissingAuthor,
        Self::RepeatedAuthor,
        Self::UnreadableAuthor,
        Self::AuthorNotAllowed,
        Self::HeaderTooLong,
        Self::UnreadableHeader,
        Self::RuleRefused,
        Self::ExternalForwardingClosed,
    ];

    /// Le code d'état qui va avec.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::BadPath
            | Self::BadQuery
            | Self::BadJsonBody
            | Self::BadMessage
            | Self::BadAccount
            | Self::MissingAuthor
            | Self::RepeatedAuthor
            | Self::UnreadableAuthor
            | Self::AuthorNotAllowed
            | Self::HeaderTooLong
            | Self::UnreadableHeader
            | Self::BadIdempotencyKey => StatusCode::BAD_REQUEST,
            // §15.5.15 : celui-ci existe exactement pour un chemin trop long, et
            // le distinguer d'un 400 dit au client que c'est la LONGUEUR qui
            // gêne — donc qu'il peut réessayer plus court.
            Self::PathTooLong => StatusCode::URI_TOO_LONG,
            // **LA MÊME RÉPONSE POUR « CELA N'EXISTE PAS » ET « VOUS N'AVEZ PAS
            // LE DROIT DE SAVOIR »** : la différence entre les deux serait
            // l'information elle-même.
            Self::NoSuchResource | Self::Forbidden => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::BadPassword | Self::ExternalForwardingClosed => StatusCode::FORBIDDEN,
            // §11.6.1 de RFC 9110 : « the request has not been applied because
            // it lacks valid authentication credentials ». Un jeton qui ne se
            // vérifie pas et un jeton périmé sont tous deux cela.
            Self::BadToken | Self::TokenExpired | Self::SessionClosed => StatusCode::UNAUTHORIZED,
            Self::BadKey | Self::BadJson | Self::JsonTooDeep | Self::BufferTooSmall => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            // §15.6.2 de RFC 9110 : « the server does not support the
            // functionality required to fulfill the request ».
            Self::NotImplemented => StatusCode::NOT_IMPLEMENTED,
            Self::AlreadyEnrolled
            | Self::LimitReached
            | Self::DraftConflict
            | Self::IdempotencyInFlight
            | Self::NotADevice
            | Self::UidValidityChanged
            | Self::NotMarkedDeleted => StatusCode::CONFLICT,
            Self::SyncExpired => StatusCode::GONE,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::BodyTooLarge | Self::ResponseTooLarge => StatusCode::CONTENT_TOO_LARGE,
            Self::RangeNotSatisfiable => StatusCode::RANGE_NOT_SATISFIABLE,
            Self::AttachmentsNeedDraft
            | Self::IdempotencyKeyReused
            | Self::UnknownEncoding
            | Self::AttestationRefused
            | Self::RuleRefused => StatusCode::UNPROCESSABLE_CONTENT,
            // §15.6.4 de RFC 9110 : « the server is currently unable to handle
            // the request due to a temporary overload or scheduled
            // maintenance ». Une file qui n'a pas pris est de cet ordre.
            Self::DeliveryUnavailable | Self::AccountsUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    /// Ce qu'on dit au client.
    ///
    /// # ON NE DIT JAMAIS CE QU'ON A REFUSÉ, NI POURQUOI PRÉCISÉMENT
    ///
    /// « le chemin est refusé » et non « le segment 3 contient un `..` » : la
    /// seconde formulation apprend à qui sonde exactement quelle règle il a
    /// touchée, et donc laquelle contourner. Le journal du serveur, lui, a le
    /// droit d'être précis — il ne va pas au client.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::BadPath => "le chemin est refusé",
            Self::BadJsonBody => "le corps de la requête est refusé",
            Self::BadMessage => "le message déposé est refusé",
            Self::MissingAuthor => "le message n'a pas de champ From",
            Self::RepeatedAuthor => "le message a plusieurs champs From",
            Self::UnreadableAuthor => "le champ From doit porter une seule adresse",
            Self::AuthorNotAllowed => "ce compte ne peut pas écrire sous cette adresse",
            Self::HeaderTooLong => "l'en-tête du message est trop long",
            Self::UnreadableHeader => "l'en-tête du message ne se lit pas",
            Self::BadAccount => "ce compte n'est pas acceptable",
            Self::PathTooLong => "le chemin est trop long",
            Self::NoSuchResource | Self::Forbidden => "aucune ressource ici",
            Self::MethodNotAllowed => "cette méthode n'est pas servie ici",
            Self::BadPassword => "le mot de passe actuel ne correspond pas",
            Self::BadToken => "l'authentification n'est pas recevable",
            Self::TokenExpired => "l'authentification a expiré",
            Self::SessionClosed => "la session a été fermée",
            Self::NotImplemented => "ce serveur ne sert pas cette ressource",
            Self::AlreadyEnrolled => "ce compte a déjà un appareil enrôlé",
            Self::LimitReached => "ce compte a atteint sa limite ; révoquez-en un d'abord",
            Self::BadQuery => "la chaîne de requête est refusée",
            Self::SyncExpired => "ce curseur n'est plus servi ; relisez la boîte entière",
            Self::UidValidityChanged => {
                "la boîte a été recréée : ces UID ne désignent plus les mêmes messages ; relisez-la, rien n'a été touché"
            }
            Self::NotMarkedDeleted => {
                "ce message ne porte pas \\Deleted : marquez-le d'abord, puis effacez ; rien n'a été touché"
            }
            Self::BodyTooLarge => "le corps de la requête est trop long pour cette ressource",
            Self::ResponseTooLarge => {
                "la représentation dépasse une réponse ; demandez-la par portées (Range)"
            }
            Self::RangeNotSatisfiable => {
                "la portée demandée commence au-delà de la représentation ; sa taille est dans Content-Range"
            }
            Self::BadIdempotencyKey => "le champ Idempotency-Key est refusé",
            Self::IdempotencyKeyReused => {
                "cette clé d'idempotence a déjà servi pour une autre requête"
            }
            Self::IdempotencyInFlight => {
                "la requête qui porte cette clé est encore en cours ; réessayez plus tard"
            }
            Self::DraftConflict => {
                "l'état du brouillon l'empêche ; relisez-le pour savoir ce qui manque"
            }
            Self::AttachmentsNeedDraft => {
                "ce message porte des pièces jointes : envoyez-le par un brouillon (/v1/drafts)"
            }
            Self::NotADevice => {
                "cette session n'a pas été ouverte par un appareil ; ouvrez-la avec sa clef"
            }
            Self::TooManyRequests => {
                "trop de requêtes pour cet appareil ; réessayez dans une seconde"
            }
            Self::AttestationRefused => "l'attestation de la clef n'est pas recevable",
            Self::RuleRefused => {
                "cette règle n'est pas recevable ; ses bornes sont dans la description de l'API"
            }
            Self::ExternalForwardingClosed => {
                "le renvoi hors de ce serveur n'est pas ouvert pour ce compte ; voyez avec l'administration"
            }
            Self::DeliveryUnavailable => "la remise n'est pas possible pour l'instant ; réessayez",
            Self::AccountsUnavailable => {
                "aucun compte ne s'ouvre pour l'instant ; réessayez plus tard"
            }
            Self::UnknownEncoding => {
                "cette partie porte un encodage que le serveur ne sait pas défaire ; lisez le message brut"
            }
            // **CE QUI EST NÔTRE SE DIT D'UNE SEULE FAÇON.** Distinguer nos
            // fautes internes apprendrait au client ce que notre code a fait de
            // travers, et ne lui servirait à rien : il n'y peut rien. Le journal
            // du serveur, lui, garde la raison exacte.
            Self::BadKey | Self::BadJson | Self::JsonTooDeep | Self::BufferTooSmall => {
                "le serveur n'a pas pu produire la réponse"
            }
        }
    }
}

/// Une faute, avec ce que le client en lira.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Ce qui a mal tourné.
    reason: Reason,
}

impl Error {
    /// La faute qui va avec cette raison.
    #[must_use]
    pub const fn new(reason: Reason) -> Self {
        Self { reason }
    }

    /// Ce qui a mal tourné.
    #[must_use]
    pub const fn reason(self) -> Reason {
        self.reason
    }

    /// Le code d'état qui va avec.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        self.reason.status()
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} ({})",
            self.reason.message(),
            self.reason.status().value()
        )
    }
}

#[cfg(test)]
mod tests;
