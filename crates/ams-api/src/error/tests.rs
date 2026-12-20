// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'une faute d'API dit au client.

use ams_proto_http::StatusCode;

use super::{Error, Reason};

/// Chaque raison a son code, et son message.
#[test]
fn chaque_raison_a_son_code_et_son_message() {
    let cas = [
        (
            Reason::BadPath,
            StatusCode::BAD_REQUEST,
            "chemin est refusé",
        ),
        (
            Reason::BadJsonBody,
            StatusCode::BAD_REQUEST,
            "corps de la requête est refusé",
        ),
        (
            Reason::BadMessage,
            StatusCode::BAD_REQUEST,
            "message déposé est refusé",
        ),
        (
            Reason::MissingAuthor,
            StatusCode::BAD_REQUEST,
            "le message n'a pas de champ From",
        ),
        (
            Reason::RepeatedAuthor,
            StatusCode::BAD_REQUEST,
            "le message a plusieurs champs From",
        ),
        (
            Reason::UnreadableAuthor,
            StatusCode::BAD_REQUEST,
            "le champ From doit porter une seule adresse",
        ),
        (
            Reason::AuthorNotAllowed,
            StatusCode::BAD_REQUEST,
            "ce compte ne peut pas écrire sous cette adresse",
        ),
        (
            Reason::HeaderTooLong,
            StatusCode::BAD_REQUEST,
            "l'en-tête du message est trop long",
        ),
        (
            Reason::UnreadableHeader,
            StatusCode::BAD_REQUEST,
            "l'en-tête du message ne se lit pas",
        ),
        (
            Reason::BadAccount,
            StatusCode::BAD_REQUEST,
            "compte n'est pas acceptable",
        ),
        (Reason::PathTooLong, StatusCode::URI_TOO_LONG, "trop long"),
        (
            Reason::NoSuchResource,
            StatusCode::NOT_FOUND,
            "aucune ressource",
        ),
        (
            Reason::MethodNotAllowed,
            StatusCode::METHOD_NOT_ALLOWED,
            "méthode",
        ),
        (Reason::Forbidden, StatusCode::NOT_FOUND, "aucune ressource"),
        (
            Reason::BadToken,
            StatusCode::UNAUTHORIZED,
            "n'est pas recevable",
        ),
        (Reason::TokenExpired, StatusCode::UNAUTHORIZED, "a expiré"),
        // **UNE SESSION FERMÉE SE DISTINGUE D'UNE EXPIRATION**, bien que les
        // deux répondent 401 : l'une est la marche du temps, l'autre une
        // DÉCISION. Un exploitant qui lit l'une ne cherche pas la même chose
        // que s'il lisait l'autre.
        (
            Reason::SessionClosed,
            StatusCode::UNAUTHORIZED,
            "session a été fermée",
        ),
        (
            Reason::BadKey,
            StatusCode::INTERNAL_SERVER_ERROR,
            "n'a pas pu produire",
        ),
        (
            Reason::BadJson,
            StatusCode::INTERNAL_SERVER_ERROR,
            "n'a pas pu produire",
        ),
        (
            Reason::JsonTooDeep,
            StatusCode::INTERNAL_SERVER_ERROR,
            "n'a pas pu produire",
        ),
        (
            Reason::BufferTooSmall,
            StatusCode::INTERNAL_SERVER_ERROR,
            "n'a pas pu produire",
        ),
    ];
    for (raison, code, morceau) in cas {
        let faute = Error::new(raison);
        assert_eq!(faute.reason(), raison);
        assert_eq!(faute.status(), code, "{raison:?}");
        assert_eq!(raison.status(), code);
        let dit = std::format!("{faute}");
        assert!(dit.contains(morceau), "{raison:?} dit « {dit} »");
        assert!(
            dit.contains(&std::format!("{}", code.value())),
            "{raison:?} ne dit pas son code"
        );
    }
}

/// **LA MÊME RÉPONSE POUR « CELA N'EXISTE PAS » ET « VOUS N'AVEZ PAS LE DROIT DE
/// SAVOIR »** : la différence entre les deux serait l'information elle-même, et
/// un client sans aucun droit pourrait la collecter en balayant.
#[test]
fn l_absence_et_l_interdit_ne_se_distinguent_pas() {
    assert_eq!(
        Reason::NoSuchResource.status(),
        Reason::Forbidden.status(),
        "les deux codes doivent être indiscernables"
    );
    assert_eq!(
        Reason::NoSuchResource.message(),
        Reason::Forbidden.message(),
        "les deux messages doivent être indiscernables"
    );
}

/// **CE QUI EST NÔTRE SE DIT D'UNE SEULE FAÇON** : distinguer nos fautes
/// internes apprendrait au client ce que notre code a fait de travers, et ne lui
/// servirait à rien — il n'y peut rien.
#[test]
fn nos_propres_fautes_se_disent_pareil() {
    let miennes = [
        Reason::BadKey,
        Reason::BadJson,
        Reason::JsonTooDeep,
        Reason::BufferTooSmall,
    ];
    for raison in miennes {
        assert_eq!(
            raison.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{raison:?}"
        );
        assert_eq!(
            raison.message(),
            Reason::BufferTooSmall.message(),
            "{raison:?} se distingue des autres fautes internes"
        );
    }
}

/// **ON NE DIT JAMAIS CE QU'ON A REFUSÉ PRÉCISÉMENT** : la formulation précise
/// apprendrait à qui sonde quelle règle il a touchée, et donc laquelle
/// contourner.
#[test]
fn le_message_ne_nomme_aucune_regle() {
    for raison in [
        Reason::BadPath,
        Reason::PathTooLong,
        Reason::NoSuchResource,
        Reason::Forbidden,
        Reason::BadToken,
        Reason::TokenExpired,
        Reason::BadJsonBody,
        Reason::BadMessage,
        Reason::BadAccount,
    ] {
        let dit = raison.message();
        for indice in [
            "segment",
            "..",
            "%",
            "UTF-8",
            "portée",
            "sceau",
            "clé",
            "profondeur",
            "virgule",
        ] {
            assert!(
                !dit.contains(indice),
                "« {dit} » nomme « {indice} », ce qui apprend où appuyer"
            );
        }
    }
}
