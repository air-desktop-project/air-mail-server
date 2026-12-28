// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les corps de réponse que l'API **publie** : leur forme, champ par champ.
//!
//! # POURQUOI ICI, ET POURQUOI UNE TABLE
//!
//! Le document OpenAPI ne décrivait aucun corps : ils vivent dans les
//! écrivains d'`ams-session::http::render`, et les deviner depuis
//! `ams-admin` aurait produit un contrat que rien ne relit. Cette table est le
//! contrat ; `ams-admin` l'écrit en JSON Schema, et les essais d'`ams-server`
//! confrontent **chaque document réellement servi** à la forme qu'elle
//! déclare — fermée : un champ que la table ne nomme pas fait échouer l'essai.
//! Un champ ajouté à un écrivain sans l'être ici ne passe donc pas.
//!
//! # CE QU'ELLE COUVRE
//!
//! Les lectures d'une boîte, celles qu'un client synchronise : la liste des
//! boîtes, une boîte, une page de messages, un message, son contenu brut, et
//! le journal des changements. Les autres opérations gardent leur succès par
//! plage (`2XX`), et le document le dit.

use ams_proto_http::Method;

use crate::route::Resource;

/// La forme d'une valeur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forme {
    /// Un entier positif ou nul.
    Entier,
    /// Une chaîne.
    Texte,
    /// `true` ou `false`.
    Booleen,
    /// Un objet décrit par un autre schéma de cette table, par son nom.
    Schema(&'static str),
    /// Un tableau d'entiers.
    Entiers,
    /// Un tableau de chaînes.
    Textes,
    /// Un tableau d'objets décrits par ce schéma.
    Liste(&'static str),
}

/// Un champ d'un objet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Champ {
    /// Son nom, tel qu'il s'écrit.
    pub nom: &'static str,
    /// Sa forme.
    pub forme: Forme,
    /// Peut-il valoir `null` ?
    pub nul: bool,
    /// Est-il toujours écrit ?
    pub requis: bool,
    /// Ce qu'il dit, en une phrase.
    pub description: &'static str,
}

/// Un objet : son nom de schéma, et ses champs — **tous** ses champs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schema {
    /// Le nom sous lequel le document le référence.
    pub nom: &'static str,
    /// Ce qu'il représente.
    pub description: &'static str,
    /// Ses champs, dans l'ordre où le serveur les écrit.
    pub champs: &'static [Champ],
}

/// Ce qu'une opération rend quand elle réussit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Succes {
    /// Les codes de succès, chacun avec ce qu'il veut dire.
    pub codes: &'static [(u16, &'static str)],
    /// Le type de média du corps.
    pub media: &'static str,
    /// Le schéma du corps, ou `None` pour un corps qui n'est pas du JSON.
    pub schema: Option<&'static str>,
}

/// Un champ toujours écrit, jamais nul.
///
/// **UNE MACRO ET NON UNE FONCTION** : la table se construit à la
/// compilation, et une `const fn` qu'on n'appelle qu'à la compilation passe
/// pour non couverte.
macro_rules! ferme {
    ($nom:expr, $forme:expr, $description:expr $(,)?) => {
        Champ {
            nom: $nom,
            forme: $forme,
            nul: false,
            requis: true,
            description: $description,
        }
    };
}

/// Un champ toujours écrit, qui peut valoir `null`.
///
/// **UNE MACRO ET NON UNE FONCTION** : la table se construit à la
/// compilation, et une `const fn` qu'on n'appelle qu'à la compilation passe
/// pour non couverte.
macro_rules! nullable {
    ($nom:expr, $forme:expr, $description:expr $(,)?) => {
        Champ {
            nom: $nom,
            forme: $forme,
            nul: true,
            requis: true,
            description: $description,
        }
    };
}

/// Un champ que certaines parties seulement portent, qui peut valoir `null`.
///
/// **UNE MACRO ET NON UNE FONCTION** : la table se construit à la
/// compilation, et une `const fn` qu'on n'appelle qu'à la compilation passe
/// pour non couverte.
macro_rules! selon {
    ($nom:expr, $forme:expr, $description:expr $(,)?) => {
        Champ {
            nom: $nom,
            forme: $forme,
            nul: true,
            requis: false,
            description: $description,
        }
    };
}

/// Un champ que certaines parties seulement portent, jamais nul quand il y est.
///
/// **UNE MACRO ET NON UNE FONCTION** : la table se construit à la
/// compilation, et une `const fn` qu'on n'appelle qu'à la compilation passe
/// pour non couverte.
macro_rules! facultatif {
    ($nom:expr, $forme:expr, $description:expr $(,)?) => {
        Champ {
            nom: $nom,
            forme: $forme,
            nul: false,
            requis: false,
            description: $description,
        }
    };
}

/// Les champs qu'un message porte dans toutes ses représentations.
macro_rules! champs_d_un_message {
    () => {
        [
            ferme!(
                "uid",
                Forme::Entier,
                "Son UID dans la boîte (§2.3.1.1 de RFC 9051).",
            ),
            ferme!("size", Forme::Entier, "Sa taille stockée, en octets."),
            ferme!(
                "received",
                Forme::Entier,
                "Son arrivée, en secondes depuis l'époque.",
            ),
            nullable!(
                "subject",
                Forme::Texte,
                "Son sujet décodé ; `null` s'il n'en porte pas, `\"\"` s'il est vide.",
            ),
            nullable!("from", Forme::Texte, "Son expéditeur, décodé."),
            ferme!(
                "flags",
                Forme::Textes,
                "Ses drapeaux, sous leurs noms IMAP (`\\Seen`…).",
            ),
        ]
    };
}

/// Les champs d'un résumé de message.
const RESUME: [Champ; 6] = champs_d_un_message!();

/// Les champs d'un message seul : le résumé, son enveloppe et sa structure.
const MESSAGE: [Champ; 8] = {
    let [uid, size, received, subject, from, flags] = champs_d_un_message!();
    [
        uid,
        size,
        received,
        subject,
        from,
        flags,
        nullable!(
            "envelope",
            Forme::Schema("Enveloppe"),
            "L'enveloppe décodée ; `null` si l'en-tête ne se lit pas ou ne tient pas.",
        ),
        nullable!(
            "structure",
            Forme::Schema("Partie"),
            "L'arbre des parties ; `null` si le message ne tient pas dans la réponse.",
        ),
    ]
};

/// Les schémas publiés, chacun une fois.
pub const SCHEMAS: [Schema; 10] = [
    Schema {
        nom: "ListeDeBoites",
        description: "Les boîtes du compte qu'une requête peut désigner.",
        champs: &[ferme!("mailboxes", Forme::Liste("Boite"), "Les boîtes.")],
    },
    Schema {
        nom: "Boite",
        description: "Une boîte et ses compteurs.",
        champs: &[
            ferme!("name", Forme::Texte, "Son nom, tel qu'IMAP le nomme."),
            ferme!("messages", Forme::Entier, "Combien de messages elle porte."),
            ferme!("unseen", Forme::Entier, "Combien ne sont pas lus."),
            ferme!("uidNext", Forme::Entier, "L'UID du prochain message."),
            ferme!(
                "uidValidity",
                Forme::Entier,
                "Sous quel `UIDVALIDITY` ces UID valent.",
            ),
            ferme!(
                "highestModseq",
                Forme::Entier,
                "Le dernier point du journal des changements : le `since` d'où demander les deltas.",
            ),
        ],
    },
    Schema {
        nom: "ResumeDeMessage",
        description: "Un message, tel qu'une page ou un delta le rend.",
        champs: &RESUME,
    },
    Schema {
        nom: "PageDeMessages",
        description: "Une page de messages, les plus récents d'abord.",
        champs: &[
            ferme!(
                "uidValidity",
                Forme::Entier,
                "Sous quel `UIDVALIDITY` ces UID valent.",
            ),
            ferme!(
                "messages",
                Forme::Liste("ResumeDeMessage"),
                "Les messages de la page.",
            ),
            nullable!(
                "next",
                Forme::Entier,
                "Le `before` de la page suivante ; `null` s'il n'y en a plus.",
            ),
        ],
    },
    Schema {
        nom: "Changements",
        description: "Ce qui a changé dans une boîte depuis `since`.",
        champs: &[
            ferme!(
                "uidValidity",
                Forme::Entier,
                "Sous quel `UIDVALIDITY` ces UID valent.",
            ),
            ferme!(
                "modseq",
                Forme::Entier,
                "Le point jusqu'où ce delta va : le `since` suivant.",
            ),
            ferme!(
                "more",
                Forme::Booleen,
                "Il reste des changements : redemander tout de suite depuis `modseq`.",
            ),
            ferme!(
                "changed",
                Forme::Liste("ResumeDeMessage"),
                "Les messages arrivés ou dont les drapeaux ont changé. Un UID n'y figure jamais en même temps que dans `vanished`.",
            ),
            ferme!(
                "vanished",
                Forme::Entiers,
                "Les UID disparus — un message changé puis effacé n'est que là.",
            ),
        ],
    },
    Schema {
        nom: "MessageSeul",
        description: "Un message, son enveloppe et sa structure.",
        champs: &[
            ferme!(
                "uidValidity",
                Forme::Entier,
                "Sous quel `UIDVALIDITY` cet UID vaut.",
            ),
            ferme!("message", Forme::Schema("Message"), "Le message."),
        ],
    },
    Schema {
        nom: "Message",
        description: "Un message, avec son enveloppe et sa structure.",
        champs: &MESSAGE,
    },
    Schema {
        nom: "Enveloppe",
        description: "L'enveloppe du message, décodée. Un champ absent du message vaut `null`.",
        champs: &[
            nullable!(
                "date",
                Forme::Entier,
                "Le champ `Date:`, en secondes depuis l'époque.",
            ),
            nullable!(
                "dateZone",
                Forme::Texte,
                "Son décalage, tel qu'écrit (`+0200`).",
            ),
            nullable!("from", Forme::Liste("Adresse"), "`From:`."),
            nullable!("sender", Forme::Liste("Adresse"), "`Sender:`."),
            nullable!("replyTo", Forme::Liste("Adresse"), "`Reply-To:`."),
            nullable!("to", Forme::Liste("Adresse"), "`To:`."),
            nullable!("cc", Forme::Liste("Adresse"), "`Cc:`."),
            nullable!("bcc", Forme::Liste("Adresse"), "`Bcc:`."),
            nullable!("messageId", Forme::Texte, "`Message-ID:`, sans chevrons."),
            nullable!("inReplyTo", Forme::Textes, "`In-Reply-To:`, sans chevrons."),
            nullable!("references", Forme::Textes, "`References:`, sans chevrons."),
            ferme!(
                "complete",
                Forme::Booleen,
                "`false` si une liste a été coupée ou une adresse écartée.",
            ),
        ],
    },
    Schema {
        nom: "Adresse",
        description: "Une adresse et son nom d'affichage.",
        champs: &[
            nullable!("name", Forme::Texte, "Le nom d'affichage, décodé."),
            ferme!("email", Forme::Texte, "L'adresse."),
        ],
    },
    Schema {
        nom: "Partie",
        description: "Une partie MIME. Un `multipart` ne porte que `part`, `type` et `parts` ; une feuille ne porte pas `parts`.",
        champs: &[
            nullable!(
                "part",
                Forme::Texte,
                "Son chemin, celui que `…/parts/{partie}` sert ; `null` pour un `multipart` à la racine.",
            ),
            ferme!("type", Forme::Texte, "Son `type/sous-type`, en minuscules."),
            selon!(
                "charset",
                Forme::Texte,
                "Le jeu de caractères d'une feuille.",
            ),
            selon!(
                "name",
                Forme::Texte,
                "Le nom de fichier, décodé (RFC 2231, RFC 2047) : un texte, jamais un chemin.",
            ),
            selon!("disposition", Forme::Texte, "`inline` ou `attachment`."),
            selon!(
                "cid",
                Forme::Texte,
                "Le `Content-ID` d'une feuille, sans chevrons.",
            ),
            selon!(
                "encoding",
                Forme::Texte,
                "Le `Content-Transfer-Encoding` d'une feuille, en minuscules.",
            ),
            facultatif!("size", Forme::Entier, "Sa taille encodée, en octets."),
            facultatif!("parts", Forme::Liste("Partie"), "Ses filles."),
        ],
    },
];

/// Le schéma de ce nom.
#[must_use]
pub fn schema(nom: &str) -> Option<&'static Schema> {
    SCHEMAS.iter().find(|schema| schema.nom == nom)
}

/// Ce que cette opération rend quand elle réussit, **si la table le publie**.
#[must_use]
pub fn succes(resource: Resource<'_>, method: Method) -> Option<Succes> {
    if !matches!(method, Method::Get) {
        return None;
    }
    const OK: &[(u16, &str)] = &[(200, "Le document.")];
    let json = |schema: &'static str| Succes {
        codes: OK,
        media: crate::JSON_MEDIA_TYPE,
        schema: Some(schema),
    };
    match resource {
        Resource::Mailboxes => Some(json("ListeDeBoites")),
        Resource::Mailbox { .. } => Some(json("Boite")),
        Resource::Messages { .. } => Some(json("PageDeMessages")),
        Resource::Message { .. } => Some(json("MessageSeul")),
        Resource::Changes { .. } => Some(json("Changements")),
        Resource::MessageRaw { .. } => Some(Succes {
            codes: &[
                (
                    200,
                    "Le message entier : demandé sans `Range`, ou de zéro octet (aucune portée ne le découpe).",
                ),
                (
                    206,
                    "La portée demandée, bornée à 64 Kio ; `Content-Range` dit exactement ce qui part, et la taille entière.",
                ),
            ],
            media: crate::MESSAGE_MEDIA_TYPE,
            schema: None,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
