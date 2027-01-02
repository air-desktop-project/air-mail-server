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
//! le journal des changements ; puis le répondeur d'absence, le renvoi et le
//! journal des suites, qu'un client et un agent configurent. Les autres
//! opérations gardent leur succès par plage (`2XX`), et le document le dit.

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
pub const SCHEMAS: [Schema; 15] = [
    Schema {
        nom: "MessageRange",
        description: "Un message qu'on vient de ranger : son UID, et l'`UIDVALIDITY` sous lequel il vaut (0.2.91).",
        champs: &[
            ferme!(
                "uid",
                Forme::Entier,
                "Son UID dans la boîte (§2.3.1.1 de RFC 9051).",
            ),
            ferme!(
                "uidValidity",
                Forme::Entier,
                "Sous quel `UIDVALIDITY` cet UID vaut, comme `APPENDUID` en IMAP.",
            ),
        ],
    },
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
    Schema {
        nom: "Repondeur",
        description: "Le répondeur d'absence d'un compte. `GET` le rend même sans répondeur posé : les valeurs par défaut, `updatedAt` à `null`. `PUT` prend la même forme ; `active` et `updatedAt` y sont admis et ignorés.",
        champs: &[
            ferme!("enabled", Forme::Booleen, "L'interrupteur du titulaire."),
            nullable!(
                "start",
                Forme::Entier,
                "Le premier instant couvert, en secondes depuis l'époque ; `null` : depuis toujours.",
            ),
            nullable!(
                "end",
                Forme::Entier,
                "Le premier instant qui ne l'est plus (exclu) ; `null` : sans fin. Doit suivre `start`.",
            ),
            nullable!(
                "language",
                Forme::Texte,
                "L'étiquette de langue du premier texte (RFC 5646, au plus 35 octets).",
            ),
            nullable!(
                "subject",
                Forme::Texte,
                "Le sujet, au plus 200 octets ; `null` : `Auto: ` suivi du sujet reçu.",
            ),
            nullable!(
                "text",
                Forme::Texte,
                "Le texte, au plus 4 096 octets ; exigé quand `enabled`.",
            ),
            nullable!(
                "secondLanguage",
                Forme::Texte,
                "L'étiquette de la seconde langue, facultative.",
            ),
            nullable!(
                "secondSubject",
                Forme::Texte,
                "Le sujet dans la seconde langue ; les deux sujets s'écrivent `premier / second`.",
            ),
            nullable!(
                "secondText",
                Forme::Texte,
                "Le texte dans la seconde langue ; il suit le premier après une ligne `--`.",
            ),
            ferme!(
                "intervalDays",
                Forme::Entier,
                "Une réponse par correspondant et par tant de jours, de 1 à 30 ; 7 par défaut (RFC 5230 §4.1).",
            ),
            ferme!(
                "onlyDirect",
                Forme::Booleen,
                "Ne répondre que si une adresse du compte est nommée dans `To`, `Cc` ou `Bcc` ; vrai par défaut.",
            ),
            ferme!(
                "active",
                Forme::Booleen,
                "Calculé : `enabled`, et l'instant présent dans la période.",
            ),
            nullable!(
                "updatedAt",
                Forme::Entier,
                "La dernière écriture, en secondes depuis l'époque ; `null` sans répondeur posé.",
            ),
        ],
    },
    Schema {
        nom: "Renvoi",
        description: "Le renvoi d'un compte. Les messages sensibles (codes, réinitialisations, alertes de connexion), ceux mis en quarantaine ou suspects, et les boucles ne sont jamais renvoyés. `PUT` prend la même forme ; `active` et `updatedAt` y sont admis et ignorés.",
        champs: &[
            ferme!("enabled", Forme::Booleen, "L'interrupteur du titulaire."),
            nullable!(
                "start",
                Forme::Entier,
                "Le premier instant couvert ; `null` : depuis toujours.",
            ),
            nullable!(
                "end",
                Forme::Entier,
                "Le premier instant qui ne l'est plus (exclu) ; `null` : sans fin.",
            ),
            ferme!(
                "destinations",
                Forme::Textes,
                "Où renvoyer : de 1 à 3 adresses quand `enabled`, sans doublon, aucune du compte lui-même.",
            ),
            ferme!(
                "keepCopy",
                Forme::Booleen,
                "La boîte garde sa copie. Toujours vrai : `false` est refusé.",
            ),
            ferme!(
                "excludeLists",
                Forme::Booleen,
                "Ne pas renvoyer les listes de diffusion ni les envois en masse ; vrai par défaut.",
            ),
            ferme!(
                "externalAllowed",
                Forme::Booleen,
                "L'administration a ouvert le renvoi hors de ce serveur pour ce compte. Ne s'écrit que sous `/v1/accounts/{compte}/forwarding` ; ignoré ailleurs.",
            ),
            ferme!(
                "active",
                Forme::Booleen,
                "Calculé : `enabled`, et l'instant présent dans la période.",
            ),
            nullable!(
                "updatedAt",
                Forme::Entier,
                "La dernière écriture ; `null` sans renvoi posé.",
            ),
        ],
    },
    Schema {
        nom: "JournalDesSuites",
        description: "Les suites données ou écartées, des plus récentes aux plus anciennes.",
        champs: &[ferme!("entries", Forme::Liste("Suite"), "Les entrées.")],
    },
    Schema {
        nom: "Suite",
        description: "Une réponse ou un renvoi, donné ou écarté. Ni le sujet ni le contenu n'y figurent.",
        champs: &[
            ferme!("at", Forme::Entier, "Quand, en secondes depuis l'époque."),
            ferme!(
                "event",
                Forme::Texte,
                "`vacation.replied`, `vacation.skipped`, `forwarding.forwarded` ou `forwarding.skipped`.",
            ),
            ferme!(
                "correspondent",
                Forme::Texte,
                "Le chemin de retour du message reçu ; vide pour un chemin nul.",
            ),
            ferme!(
                "to",
                Forme::Textes,
                "Vers qui la suite est partie, ou serait partie.",
            ),
            nullable!(
                "reason",
                Forme::Texte,
                "Pourquoi elle a été écartée : un code stable de la spécification ; `null` si elle est partie.",
            ),
            nullable!(
                "messageId",
                Forme::Texte,
                "Le `Message-ID` du message reçu, sans chevrons ; au plus 998 octets.",
            ),
            facultatif!(
                "messageIdTruncated",
                Forme::Booleen,
                "`true` si le `Message-ID` dépassait 998 octets et n'en garde que le début. Absent des entrées écrites avant que la ligne ne le porte (QRL1-11, 2027-01-02).",
            ),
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
    // **LE DÉPÔT DIT CE QU'IL A RANGÉ**, et sous quelle génération (0.2.91).
    if matches!(
        (resource, method),
        (Resource::Messages { .. }, Method::Post)
    ) {
        return Some(Succes {
            codes: &[(
                201,
                "Le message est rangé : son UID et l'`uidValidity` de la boîte.",
            )],
            media: crate::JSON_MEDIA_TYPE,
            schema: Some("MessageRange"),
        });
    }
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
        Resource::OwnVacation | Resource::AccountVacation { .. } => Some(json("Repondeur")),
        Resource::OwnForwarding | Resource::AccountForwarding { .. } => Some(json("Renvoi")),
        Resource::OwnFollowups | Resource::AccountFollowups { .. } => {
            Some(json("JournalDesSuites"))
        }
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
