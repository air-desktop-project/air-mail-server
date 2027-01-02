// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! L'API REST : **ce qu'une requête désigne, et le droit qu'elle demande**,
//! sans entrée-sortie (C1).
//!
//! # C'EST LA PREMIÈRE SURFACE DE CE SERVEUR QU'UNE RFC NE DÉCRIT PAS
//!
//! SMTP, POP3, IMAP, HTTP, QUIC : jusqu'ici, chaque octet accepté ou refusé
//! l'était parce qu'un document le disait. Ici, c'est nous qui décidons — et
//! c'est précisément pour cela que les règles doivent être écrites d'un seul
//! endroit, sous une forme qui se vérifie.
//!
//! # UN CHEMIN N'EST PAS UNE CHAÎNE, C'EST UNE DÉSIGNATION
//!
//! La quasi-totalité des fautes de sécurité d'une API vient de la distance entre
//! les deux : deux écritures d'un même chemin que le contrôle d'accès traite
//! différemment, un `%2F` qui devient un séparateur après la vérification, un
//! `..` qui remonte hors de ce qu'on croyait borner.
//!
//! Ce module ne normalise donc RIEN. **Il refuse.** Une désignation ambiguë n'a
//! pas de forme canonique à choisir : elle a un auteur à qui dire non. Voir
//! [`path`].
//!
//! # ET UN DROIT SE DEMANDE AVANT DE S'ACCORDER
//!
//! Chaque ressource dit elle-même la portée qu'elle exige ([`Resource::scope`]).
//! La liste vit à côté de la table de routage, dans le même `match` : ajouter une
//! ressource sans lui donner de portée ne compile pas.
//!
//! C'est l'inverse d'une liste de contrôle tenue à part, qui se désynchronise
//! au premier ajout — et dont le premier symptôme est une ressource servie sans
//! droit.
//!
//! # LE JETON, LUI, NE NÉGOCIE RIEN
//!
//! Un JWT porte son algorithme dans un champ que le vérificateur est censé lire
//! pour savoir comment vérifier : c'est demander à un message non authentifié
//! comment l'authentifier. [`Token`] n'a pas de champ d'algorithme — sa version
//! en fixe un seul, et il n'y a qu'une version.
//!
//! # ET CE QU'ON REND NE SE CONCATÈNE JAMAIS
//!
//! Presque tout ce que cette API rend vient d'ailleurs : un nom de boîte qu'un
//! client a choisi, un sujet qu'un inconnu a écrit. Un seul guillemet non
//! échappé dans l'un d'eux ferme la chaîne, et ce qui suit devient de la
//! STRUCTURE. [`Json`] est le seul chemin par lequel une représentation sort
//! d'ici, et [`problem`] le seul par lequel une faute sort.
//!
//! # ET CE QU'ON LIT, ON N'EST JAMAIS SEUL À LE LIRE
//!
//! Un corps JSON traverse souvent plus d'un logiciel avant nous. Si deux d'entre
//! eux ne lisent pas la même chose dans les mêmes octets, le filtre protège un
//! document que le serveur ne verra jamais. [`Reader`] refuse donc tout ce sur
//! quoi les analyseurs divergent, même quand la RFC le tolère.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

// LES TESTS, EUX, ONT LE DROIT D'ALLOUER.
#[cfg(test)]
extern crate std;

mod base64url;
mod catalogue;
mod challenge;
mod corps;
mod error;
mod invitation;
mod json;
mod path;
mod problem;
mod query;
mod reader;
mod refus;
mod route;
mod scope;
mod token;

// **LE DÉCODAGE SORT, L'ENCODAGE NON.** Le serveur lit une clef publique que
// le client a écrite ; il n'écrit rien en base64url de son côté, et exporter
// ce dont personne ne se sert donnerait une surface à maintenir pour rien.
pub use base64url::decode as decode_base64url;
pub use catalogue::{CATALOGUE, Entree};
pub use corps::{Champ, Forme, SCHEMAS, Schema, Succes, schema, succes};
pub use error::{Error, Reason};
pub use json::{DEPTH_MAX, FIELDS_MAX as JSON_FIELDS_MAX, Json};
pub use path::{SEGMENT_OCTETS_MAX, SEGMENTS_MAX, Segments, split_query};
pub use problem::{
    JSON_MEDIA_TYPE, MESSAGE_MEDIA_TYPE, OCTET_STREAM_MEDIA_TYPE, PROBLEM_MEDIA_TYPE, problem,
};
pub use query::{Query, RECEIVED_MAX, parse_query};
pub use reader::{BODY_DEPTH_MAX, Event, FIELDS_MAX, Number, Reader, Str};
pub use refus::{
    APPAREIL_HEX, Appareil, CHEMIN_OCTETS, Compte, Echec, HORS_CATALOGUE, Ligne, Motif,
    PREFIXE as REFUS_PREFIXE, Refus, Tus, gabarit, gabarit_de, ressource,
};
pub use route::{ALLOW_OCTETS_MAX, Resolved, Resource, resolve};
pub use scope::{Area, Rights, Scope};
pub use token::{
    ADMIN_KEY_OCTETS, DEVICE_OCTETS_MAX as TOKEN_DEVICE_OCTETS_MAX, ENCODED_OCTETS_MAX, Holder,
    KEY_OCTETS_MIN, Key, KeyProblem, LIFETIME_MAX_US, LOGIN_OCTETS_MAX, MAC_OCTETS,
    TOKEN_OCTETS_MAX, Token, VERSION as TOKEN_VERSION, VERSION_V2 as TOKEN_VERSION_V2, authorize,
    bearer, issue, issue_v2, key_from_hex, verify,
};
// **LES NOMS SONT PRÉFIXÉS, ET CE N'EST PAS DE LA COQUETTERIE** : `issue` et
// `verify` existent des deux côtés, et importer les deux sans les distinguer
// ferait sceller une invitation là où l'on croyait sceller un jeton.
pub use challenge::{
    CHALLENGE_OCTETS_MAX, Challenge, ENCODED_OCTETS_MAX as CHALLENGE_ENCODED_OCTETS_MAX, Geste,
    ID_OCTETS_MAX as CHALLENGE_ID_OCTETS_MAX, ROLE as CHALLENGE_ROLE,
    ROLE_APPAIRAGE as CHALLENGE_ROLE_APPAIRAGE, ROLES as CHALLENGE_ROLES,
    VERSION as CHALLENGE_VERSION, VIE_SECONDES as CHALLENGE_VIE_SECONDES, digest,
    issue as issue_challenge, verify as verify_challenge,
};
pub use invitation::{
    ENCODED_OCTETS_MAX as INVITATION_ENCODED_OCTETS_MAX, INVITATION_OCTETS_MAX, Invitation,
    LIFETIME_MAX_US as INVITATION_LIFETIME_MAX_US, VERSION as INVITATION_VERSION,
    issue as issue_invitation, verify as verify_invitation,
};
