// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! La table des corps se tient : chaque référence aboutit, chaque nom est
//! unique, et chaque lecture publiée a son succès.

use super::{Forme, SCHEMAS, schema, succes};
use crate::route::Resource;
use ams_proto_http::Method;

/// Le schéma qu'une forme référence, s'il y en a un.
const fn reference(forme: Forme) -> Option<&'static str> {
    match forme {
        Forme::Schema(nom) | Forme::Liste(nom) => Some(nom),
        Forme::Entier | Forme::Texte | Forme::Booleen | Forme::Entiers | Forme::Textes => None,
    }
}

/// **CHAQUE RÉFÉRENCE ABOUTIT, ET CHAQUE NOM EST UNIQUE** — schémas et champs.
#[test]
fn la_table_se_tient() {
    for (rang, un) in SCHEMAS.iter().enumerate() {
        assert!(
            SCHEMAS
                .iter()
                .skip(rang + 1)
                .all(|autre| autre.nom != un.nom),
            "{} est déclaré deux fois",
            un.nom
        );
        assert!(
            !un.description.is_empty() && !un.champs.is_empty(),
            "{}",
            un.nom
        );
        for (place, champ) in un.champs.iter().enumerate() {
            assert!(
                un.champs
                    .iter()
                    .skip(place + 1)
                    .all(|autre| autre.nom != champ.nom),
                "{}.{} est déclaré deux fois",
                un.nom,
                champ.nom
            );
            assert!(!champ.description.is_empty(), "{}.{}", un.nom, champ.nom);
            if let Some(nom) = reference(champ.forme) {
                assert!(schema(nom).is_some(), "{}.{} → {nom}", un.nom, champ.nom);
            }
        }
    }
    assert!(schema("Inconnu").is_none());
}

/// **LE MESSAGE SEUL PORTE LE RÉSUMÉ ENTIER**, plus son enveloppe et sa
/// structure : un client qui lit l'un sait lire l'autre.
#[test]
fn le_message_seul_prolonge_le_resume() {
    let resume = schema("ResumeDeMessage").expect("déclaré");
    let message = schema("Message").expect("déclaré");
    assert_eq!(
        message.champs.get(..resume.champs.len()),
        Some(resume.champs)
    );
    let noms: std::vec::Vec<&str> = message.champs.iter().map(|c| c.nom).collect();
    assert_eq!(
        noms.get(resume.champs.len()..),
        Some(&["envelope", "structure"][..])
    );
}

/// **LES DOUZE LECTURES ONT LEUR SUCCÈS**, et rien d'autre n'en a — ni une autre
/// ressource, ni un autre verbe.
#[test]
fn les_douze_lectures_ont_leur_succes() {
    let boite = "INBOX";
    for (ressource, nom) in [
        (Resource::Mailboxes, Some("ListeDeBoites")),
        (Resource::Mailbox { boite }, Some("Boite")),
        (Resource::Messages { boite }, Some("PageDeMessages")),
        (Resource::Message { boite, uid: 1 }, Some("MessageSeul")),
        (Resource::Changes { boite }, Some("Changements")),
        (Resource::MessageRaw { boite, uid: 1 }, None),
        (Resource::OwnVacation, Some("Repondeur")),
        (
            Resource::AccountVacation { compte: "ada" },
            Some("Repondeur"),
        ),
        (Resource::OwnForwarding, Some("Renvoi")),
        (
            Resource::AccountForwarding { compte: "ada" },
            Some("Renvoi"),
        ),
        (Resource::OwnFollowups, Some("JournalDesSuites")),
        (
            Resource::AccountFollowups { compte: "ada" },
            Some("JournalDesSuites"),
        ),
    ] {
        let dit = succes(ressource, Method::Get).expect("publié");
        assert_eq!(dit.schema, nom, "{ressource:?}");
        assert!(!dit.codes.is_empty());
        match nom {
            Some(nom) => {
                assert_eq!(dit.media, crate::JSON_MEDIA_TYPE);
                assert!(schema(nom).is_some());
                assert_eq!(
                    dit.codes.iter().map(|c| c.0).collect::<std::vec::Vec<_>>(),
                    [200]
                );
            }
            None => {
                assert_eq!(dit.media, crate::MESSAGE_MEDIA_TYPE);
                assert_eq!(
                    dit.codes.iter().map(|c| c.0).collect::<std::vec::Vec<_>>(),
                    [200, 206]
                );
            }
        }
        for autre in [Method::Head, Method::Post, Method::Patch, Method::Delete] {
            // Le dépôt a le sien : voir l'essai d'après.
            if matches!(ressource, Resource::Messages { .. }) && autre == Method::Post {
                continue;
            }
            assert!(
                succes(ressource, autre).is_none(),
                "{ressource:?} {autre:?}"
            );
        }
    }
    assert!(succes(Resource::Search { boite }, Method::Get).is_none());
    assert!(succes(Resource::Tokens, Method::Get).is_none());
}

/// **LE DÉPÔT PUBLIE SON `201`** : l'UID rangé et l'`uidValidity` de la boîte.
#[test]
fn le_depot_publie_ce_qu_il_a_range() {
    let dit = succes(Resource::Messages { boite: "INBOX" }, Method::Post).expect("publié");
    assert_eq!(dit.schema, Some("MessageRange"));
    assert_eq!(dit.media, crate::JSON_MEDIA_TYPE);
    assert_eq!(
        dit.codes.iter().map(|c| c.0).collect::<std::vec::Vec<_>>(),
        [201]
    );
    let range = schema("MessageRange").expect("publié");
    assert_eq!(
        range
            .champs
            .iter()
            .map(|c| c.nom)
            .collect::<std::vec::Vec<_>>(),
        ["uid", "uidValidity"]
    );
}

#[test]
fn les_types_se_comparent_et_se_deboguent() {
    let un = SCHEMAS[0];
    assert_eq!(un, un.clone());
    assert_eq!(un.champs[0], un.champs[0].clone());
    assert_eq!(un.champs[0].forme, un.champs[0].forme.clone());
    let dit = succes(Resource::Mailboxes, Method::Get).expect("publié");
    assert_eq!(dit, dit.clone());
    for trace in [
        std::format!("{un:?}"),
        std::format!("{:?}", un.champs[0]),
        std::format!("{:?}", un.champs[0].forme),
        std::format!("{dit:?}"),
    ] {
        assert!(!trace.is_empty());
    }
}
