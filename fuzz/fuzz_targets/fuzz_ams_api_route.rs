// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Cible : le routage de l'API REST** — ce qu'une requête désigne, et le droit
//! qu'elle demande.
//!
//! # Pourquoi celle-ci
//!
//! C'est la première surface de ce serveur qu'aucune RFC ne décrit, et c'est
//! celle qu'un attaquant atteint en premier : un chemin est ce qu'il contrôle
//! entièrement.
//!
//! La quasi-totalité des fautes d'autorisation d'une API vit dans l'écart entre
//! deux écritures d'un même chemin. Ce module refuse au lieu de normaliser, et
//! c'est cette promesse-là qu'il faut vérifier sur des octets qu'on n'a pas
//! choisis : **rien de ce qui est accepté ne doit pouvoir remonter, ni s'écrire
//! de deux façons.**
//!
//! # Les propriétés
//!
//! 1. **Rien ne panique**, quels que soient les octets et la méthode.
//! 2. **AUCUN SEGMENT ACCEPTÉ N'EST `.`, `..`, VIDE, OU PORTEUR D'UN OCTET DE
//!    CONTRÔLE.** C'est la promesse entière du module, et elle se vérifie sur le
//!    résultat plutôt que sur l'entrée — ce qui la rend indépendante de la façon
//!    dont on l'a obtenue.
//! 3. **CE QU'ON A COMPRIS, ON SAIT LE RÉÉCRIRE — ET LE RELIRE À L'IDENTIQUE.**
//!    Le percent-encodage donne plusieurs écritures d'un même nom, et §6.2.2.2
//!    de RFC 3986 les déclare équivalentes : « une seule écriture » serait donc
//!    une propriété fausse. La vraie est l'aller-retour — réencoder ce qu'on a
//!    décodé doit redonner la même ressource. Sans elle, il existerait un nom
//!    que le serveur accepte mais ne sait pas désigner, et les deux moitiés du
//!    serveur ne parleraient plus du même objet.
//! 4. **UNE RESSOURCE SERT CE QU'ELLE ANNONCE, ET RIEN D'AUTRE** : `serves` dit
//!    exactement ce que `allowed` nomme, plus `OPTIONS`.
//!
//!    **LE ROUTAGE N'ÉCHOUE PLUS SUR LE VERBE**, et c'est une propriété de
//!    sécurité : rendre `405` depuis ici le rendait AVANT toute vérification de
//!    jeton, ce qui distinguait une ressource qui existe d'un chemin qui n'existe
//!    pas — la distinction même que `Reason::status` s'interdit. C'est la session
//!    qui en tire le `405`, une fois l'autorisation acquise.
//! 5. **TOUTE RESSOURCE EXIGE UNE PORTÉE, SAUF L'ÉCHANGE DE JETON** — c'est là
//!    qu'on en obtient une, et c'est la seule.
//! 6. **LA LECTURE NE DONNE JAMAIS L'ÉCRITURE** : une méthode sûre n'exige
//!    jamais un droit d'écriture, et une méthode servie qui modifie l'exige
//!    toujours.
//! 7. **LE SECRET D'UN COMPTE NE SE LIT PAR AUCUNE MÉTHODE.**
//! 9. **UN VERBE NON SERVI N'EXIGE JAMAIS PLUS QUE LA LECTURE** : apprendre
//!    qu'une ressource ne sert pas ce verbe, c'est apprendre quelque chose
//!    d'elle, et le droit d'y avoir part est celui de la lire — jamais celui de
//!    l'écrire, qu'un lecteur légitime n'a pas.
//! 8. **LA CHAÎNE DE REQUÊTE NE CHANGE JAMAIS LA RESSOURCE** : ce qui suit le
//!    `?` est hors du chemin, et l'y laisser entrer ferait d'un paramètre un
//!    nom de boîte.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use ams_api::{Area, Reason, Resource, Rights, Scope, resolve, split_query};
use ams_proto_http::Method;

/// Ce qu'on soumet.
#[derive(Arbitrary, Debug)]
struct Entree<'a> {
    /// La cible, telle qu'elle arriverait du réseau.
    cible: &'a [u8],
    /// La méthode.
    methode: u8,
}

/// La méthode que désigne un octet.
const fn methode(brut: u8) -> Method {
    match brut % 7 {
        0 => Method::Get,
        1 => Method::Head,
        2 => Method::Post,
        3 => Method::Put,
        4 => Method::Delete,
        5 => Method::Patch,
        _ => Method::Options,
    }
}

/// Une méthode modifie-t-elle ?
const fn modifie(method: Method) -> bool {
    matches!(
        method,
        Method::Post | Method::Put | Method::Delete | Method::Patch
    )
}

/// Les ressources qui n'exigent **aucune** portée, et les deux raisons distinctes
/// qui les y mettent.
///
/// **UNE SEULE LISTE, LUE DANS LES DEUX SENS** par la propriété 5. Elle vivait en
/// deux copies — l'une pour le cas `None`, l'autre pour le cas `Some` — et deux
/// copies d'une même vérité dérivent un jour l'une de l'autre, sans que rien ne le
/// dise. D'où cette fonction : le sens « absente d'ici, donc elle ne doit pas être
/// publique » et le sens « présente ici, donc elle ne doit rien exiger » lisent
/// désormais le même texte.
///
/// **Quatre portes d'entrée.** `Tokens`, `Devices`, `Sessions`, `SessionChallenge` :
/// ce qui autorise est dans le CORPS — des identifiants pour l'une, une invitation
/// scellée pour l'autre — et non dans un jeton qu'on n'a pas encore.
///
/// **Une description, et ce n'est pas la même chose.** `OpenApi` n'est pas une porte :
/// c'est le contrat de l'API, servi en lecture seule (`allowed()` le borne à `GET` et
/// `HEAD`). **Décision du BDFL du 2026-10-10**, prise en connaissance de l'échange :
/// un lecteur sans jeton apprend *toutes* les routes du serveur, contre un client qui
/// se configure sans en demander un. Le serveur dit la même chose au même endroit —
/// `Resource::scope` dans `ams-api/src/route.rs` : « ce n'est pas une porte, c'est une
/// description ; découvrir n'est pas utiliser ».
fn sans_portee(resource: Resource<'_>) -> bool {
    matches!(
        resource,
        Resource::Tokens
            | Resource::Devices
            | Resource::Sessions
            | Resource::SessionChallenge
            | Resource::OpenApi
    )
}

fuzz_target!(|entree: Entree| {
    let method = methode(entree.methode);
    let (chemin, requete) = split_query(entree.cible);
    // PROPRIÉTÉ 8 : le chemin et la requête recomposent la cible.
    assert!(
        chemin.len() <= entree.cible.len(),
        "le chemin déborde la cible"
    );
    assert!(
        requete.len() <= entree.cible.len(),
        "la requête déborde la cible"
    );
    assert!(!chemin.contains(&b'?'), "un `?` est resté dans le chemin");

    let mut place = [0_u8; 4_096];
    let Ok(resolu) = resolve(method, chemin, &mut place) else {
        return;
    };
    let resource = resolu.resource;

    // PROPRIÉTÉ 4 : la ressource sert ce qu'elle annonce, et rien d'autre.
    let annonce = resource.allowed().contains(&method) || matches!(method, Method::Options);
    assert_eq!(
        resolu.serves, annonce,
        "{resource:?} et {method:?} : `serves` ne dit pas ce qu'`allowed` annonce"
    );
    assert_eq!(resolu.serves, resource.serves(method));
    assert_eq!(resolu.method, method);

    // PROPRIÉTÉ 9 : un verbe non servi n'exige jamais plus que la lecture.
    if !resolu.serves {
        assert_eq!(
            resolu.scope,
            resource.scope(Method::Get),
            "{resource:?} et {method:?} : un verbe non servi exige autre chose que la lecture"
        );
    }

    // PROPRIÉTÉ 5 : toute ressource exige une portée, sauf celles que
    // `sans_portee` énumère — et cette fonction est lue DANS LES DEUX SENS,
    // ci-dessous. Une ressource qui cesserait d'exiger une portée sans y figurer
    // ouvrirait une porte publique que personne n'aurait voulue ; une ressource
    // qui y figure et se mettrait à en exiger une se dénoncerait de même. Cet
    // oracle a déjà attrapé les deux cas : `/v1/devices` ajouté sans qu'il le
    // sache, puis `/v1/openapi.json` le 2026-10-10.
    match resolu.scope {
        None => assert!(sans_portee(resource), "{resource:?} n'exige aucune portée"),
        Some(portee) => {
            assert!(
                !sans_portee(resource),
                "{resource:?} ne devrait exiger aucune portée, et en exige une"
            );
            // PROPRIÉTÉ 6 : la lecture ne donne jamais l'écriture.
            let ecrit = Area::TOUS
                .into_iter()
                .any(|area| portee.allows(area, Rights::Write));
            // La révocation de son propre jeton n'exige rien de plus que de
            // l'avoir : c'est la seule portée vide qui soit légitime.
            let vide = portee == Scope::none();
            // **LE VERBE NE COMMANDE LE DROIT QUE S'IL EST SERVI.** Sinon la
            // portée est celle de la LECTURE, et c'est la propriété 9 qui la
            // juge — un `PATCH` qu'on ne sert pas n'exige pas d'écrire.
            assert!(
                vide || !resolu.serves || ecrit == modifie(method),
                "{resource:?} et {method:?} : le droit ne suit pas le verbe"
            );
            assert!(
                resolu.serves || !ecrit,
                "{resource:?} et {method:?} : un verbe non servi exige d'écrire"
            );
            // Une portée n'ouvre jamais deux domaines à la fois.
            let domaines = Area::TOUS
                .into_iter()
                .filter(|area| portee.allows(*area, Rights::Read))
                .count();
            assert!(domaines <= 1, "{resource:?} ouvre {domaines} domaines");
        }
    }

    // PROPRIÉTÉ 7 : le secret d'un compte ne se lit par aucune méthode.
    if matches!(resource, Resource::AccountPassword { .. }) {
        assert!(
            !resolu.serves || !matches!(method, Method::Get | Method::Head),
            "une empreinte s'est laissé lire"
        );
    }

    // PROPRIÉTÉS 2 et 3 : on réécrit le chemin depuis ce qu'on en a compris, et
    // il doit se relire à l'identique.
    let mut refait = std::string::String::new();
    for segment in segments_de(&resource, resolu.owner) {
        let segment = segment.as_str();
        // PROPRIÉTÉ 2 : rien de ce qui est accepté ne peut remonter.
        assert!(!segment.is_empty(), "un segment vide est passé");
        assert_ne!(segment, ".", "un segment `.` est passé");
        assert_ne!(segment, "..", "un segment `..` est passé");
        assert!(
            !segment.bytes().any(|o| o < 0x20 || o == 0x7f),
            "un octet de contrôle est passé : {segment:?}"
        );
        refait.push('/');
        // **ON RÉENCODE** : un nom peut contenir `%` ou `/`, et les écrire tels
        // quels donnerait un autre chemin — ou pas de chemin du tout.
        for octet in segment.bytes() {
            match octet {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    refait.push(char::from(octet));
                }
                autre => refait.push_str(&std::format!("%{autre:02X}")),
            }
        }
    }

    // PROPRIÉTÉ 3 : la réécriture désigne la même chose.
    let mut encore = [0_u8; 4_096];
    let relu = resolve(method, refait.as_bytes(), &mut encore)
        .expect("un chemin reconstruit depuis ses segments se relit");
    assert_eq!(
        relu.resource, resource,
        "deux écritures désignent la même ressource : {refait}"
    );
    // **ET LE MÊME TITULAIRE** : une boîte d'autrui ne devient pas la sienne en
    // se réécrivant, ni l'inverse.
    assert_eq!(relu.owner, resolu.owner, "le titulaire a changé : {refait}");
    // Un titulaire ne se nomme que pour une boîte.
    if resolu.owner.is_some() {
        assert!(
            matches!(
                resource,
                Resource::Mailboxes
                    | Resource::Mailbox { .. }
                    | Resource::Messages { .. }
                    | Resource::Message { .. }
                    | Resource::MessageRaw { .. }
                    | Resource::MessagePart { .. }
                    | Resource::Search { .. }
                    | Resource::Copy { .. }
                    | Resource::Move { .. }
                    | Resource::Changes { .. }
            ),
            "un titulaire nommé pour autre chose qu'une boîte : {resource:?}"
        );
    }
    assert_eq!(relu.scope, resolu.scope);

    // Et une faute de chemin ne se déguise jamais en ressource inconnue.
    if let Err(faute) = resolve(method, entree.cible, &mut encore) {
        assert!(
            matches!(
                faute.reason(),
                // `MethodNotAllowed` N'EN EST PLUS : le routage ne juge plus le
                // verbe, et c'est la session qui le fait après l'autorisation.
                Reason::BadPath
                    | Reason::PathTooLong
                    | Reason::NoSuchResource
                    | Reason::BufferTooSmall
            ),
            "une faute inattendue : {faute:?}"
        );
    }
});

/// Les segments qui recomposent le chemin de cette ressource.
///
/// On rend des chaînes possédées : emprunter obligerait à faire vivre l'écriture
/// décimale d'un identifiant aussi longtemps que le chemin, donc à la fuir — et
/// une fuite délibérée dans le harnais masquerait celles du code.
fn segments_de(
    resource: &Resource<'_>,
    titulaire: Option<&str>,
) -> std::vec::Vec<std::string::String> {
    let mut segments = std::vec![std::string::String::from("v1")];
    // UNE BOÎTE D'AUTRUI SE PRÉFIXE DE SON TITULAIRE, puis s'écrit comme la
    // sienne.
    if let Some(titulaire) = titulaire {
        segments.push(std::string::String::from("accounts"));
        segments.push(std::string::String::from(titulaire));
    }
    let mut pousser = |texte: &str| segments.push(std::string::String::from(texte));
    match *resource {
        Resource::Tokens => pousser("tokens"),
        Resource::Devices => pousser("devices"),
        Resource::Sessions => pousser("sessions"),
        Resource::SessionChallenge => {
            pousser("sessions");
            pousser("challenge");
        }
        Resource::Invitations => pousser("invitations"),
        Resource::OwnPassword => {
            pousser("me");
            pousser("password");
        }
        Resource::OwnDevices => {
            pousser("me");
            pousser("devices");
        }
        Resource::OwnDevice { id } => {
            pousser("me");
            pousser("devices");
            pousser(id);
        }
        Resource::OwnPush => {
            pousser("me");
            pousser("push");
        }
        Resource::OwnAppPasswords => {
            pousser("me");
            pousser("app-passwords");
        }
        Resource::OwnDelegations => {
            pousser("me");
            pousser("delegations");
        }
        Resource::OwnAudit => {
            pousser("me");
            pousser("audit");
        }
        Resource::OwnVacation => {
            pousser("me");
            pousser("vacation");
        }
        Resource::OwnForwarding => {
            pousser("me");
            pousser("forwarding");
        }
        Resource::OwnFollowups => {
            pousser("me");
            pousser("followups");
        }
        Resource::AccountDevices { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("devices");
        }
        Resource::AccountDevice { compte, id } => {
            pousser("accounts");
            pousser(compte);
            pousser("devices");
            pousser(id);
        }
        Resource::AccountAudit { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("audit");
        }
        Resource::AccountVacation { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("vacation");
        }
        Resource::AccountForwarding { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("forwarding");
        }
        Resource::AccountFollowups { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("followups");
        }
        Resource::Delegates { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("delegates");
        }
        Resource::Delegate { compte, delegue } => {
            pousser("accounts");
            pousser(compte);
            pousser("delegates");
            pousser(delegue);
        }
        Resource::OwnAppPassword { id } => {
            pousser("me");
            pousser("app-passwords");
            pousser(id);
        }
        Resource::CurrentToken => {
            pousser("tokens");
            pousser("current");
        }
        Resource::Mailboxes => pousser("mailboxes"),
        Resource::Mailbox { boite } => {
            pousser("mailboxes");
            pousser(boite);
        }
        Resource::Messages { boite } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("messages");
        }
        Resource::Search { boite } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("search");
        }
        Resource::Copy { boite } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("copy");
        }
        Resource::Move { boite } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("move");
        }
        Resource::Changes { boite } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("changes");
        }
        Resource::Message { boite, uid } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("messages");
            pousser(&std::format!("{uid}"));
        }
        Resource::MessageRaw { boite, uid } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("messages");
            pousser(&std::format!("{uid}"));
            pousser("raw");
        }
        Resource::MessagePart { boite, uid, partie } => {
            pousser("mailboxes");
            pousser(boite);
            pousser("messages");
            pousser(&std::format!("{uid}"));
            pousser("parts");
            pousser(partie);
        }
        Resource::Accounts => pousser("accounts"),
        Resource::Account { compte } => {
            pousser("accounts");
            pousser(compte);
        }
        Resource::AccountPassword { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("password");
        }
        Resource::AccountAddresses { compte } => {
            pousser("accounts");
            pousser(compte);
            pousser("addresses");
        }
        Resource::Domains => pousser("domains"),
        Resource::Bans => pousser("bans"),
        Resource::Ban { source } => {
            pousser("bans");
            pousser(source);
        }
        Resource::Submissions => pousser("submissions"),
        Resource::Drafts => pousser("drafts"),
        Resource::Draft { id } => {
            pousser("drafts");
            pousser(id);
        }
        Resource::DraftAttachments { id } => {
            pousser("drafts");
            pousser(id);
            pousser("attachments");
        }
        Resource::DraftAttachment { id, piece } => {
            pousser("drafts");
            pousser(id);
            pousser("attachments");
            pousser(&std::format!("{piece}"));
        }
        Resource::DraftSend { id } => {
            pousser("drafts");
            pousser(id);
            pousser("send");
        }
        Resource::DraftStore { id } => {
            pousser("drafts");
            pousser(id);
            pousser("store");
        }
        Resource::Health => pousser("health"),
        Resource::Metrics => pousser("metrics"),
        Resource::OpenApi => pousser("openapi.json"),
    }
    segments
}
