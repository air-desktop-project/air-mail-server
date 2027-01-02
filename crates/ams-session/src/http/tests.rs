// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'une session HTTP a le droit de décider.

use std::string::{String, ToString};
use std::vec::Vec;

use ams_api::{Area, Key, Resource, Rights, Scope, Token, issue};
use ams_proto_http::{HeadBuilder, Limits, Method, RequestHead, StatusCode};

use super::{BODY_OCTETS_MAX, Http, MESSAGE_OCTETS_MAX, Next, SCRATCH_OCTETS_MIN};

/// Une clé de scellement d'essai.
const CLEF: &[u8; 32] = b"une clef de trente-deux octets!!";

/// Un instant commode.
const MAINTENANT: u64 = 1_700_000_000_000_000;

/// Une heure, en microsecondes.
const HEURE: u64 = 3_600 * 1_000_000;

/// Le tampon de travail.
const PLACE: usize = SCRATCH_OCTETS_MIN + 4_096;

/// La session d'essai.
fn une_session() -> Http {
    Http::new(Key::new(CLEF).expect("trente-deux octets"), HEURE).expect("une durée licite")
}

/// L'identifiant que portent les jetons de ce banc.
const IDENTIFIANT: u64 = 7;

/// Un jeton scellé pour ce compte et cette portée.
fn jeton(login: &str, scope: Scope) -> String {
    let mut place = [0_u8; ams_api::ENCODED_OCTETS_MAX];
    let ecrit = issue(
        &Key::new(CLEF).expect("trente-deux octets"),
        &Token {
            login,
            scope,
            expiry: MAINTENANT + HEURE,
            nonce: IDENTIFIANT,
            holder: ams_api::Holder::Absent,
        },
        MAINTENANT,
        &mut place,
    )
    .expect("émissible");
    let mut valeur = String::from("Bearer ");
    valeur.push_str(ecrit);
    valeur
}

/// Construit une requête à partir de ses champs.
fn entete<'a>(champs: &[(&'a [u8], &'a [u8])]) -> RequestHead<'a> {
    let limites = Limits::DEFAULT;
    let mut constructeur = HeadBuilder::new(&limites);
    for (nom, valeur) in champs {
        constructeur.field(nom, valeur).expect("un champ licite");
    }
    constructeur.finish().expect("une requête complète")
}

/// Les champs d'une requête ordinaire, avec ce jeton.
fn requete<'a>(method: &'a [u8], chemin: &'a [u8], porte: &'a [u8]) -> Vec<(&'a [u8], &'a [u8])> {
    std::vec![
        (&b":method"[..], method),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], chemin),
        (&b"authorization"[..], porte),
    ]
}

/// La ressource qu'une suite désigne, si elle en désigne une.
fn en_ressource<'o>(next: Next<'o>) -> Option<(Resource<'o>, Method, &'o str, u64, Scope)> {
    match next {
        Next::Serve {
            resource,
            method,
            account,
            nonce,
            scope,
            ..
        } => Some((resource, method, account, nonce, scope)),
        _ => None,
    }
}

/// **L'EXTRACTEUR REND `None` SUR AUTRE CHOSE**, et c'est ce qui permet aux
/// essais de dire `expect` plutôt que d'ouvrir un arc qu'ils n'empruntent jamais.
#[test]
fn l_extracteur_refuse_ce_qui_n_est_pas_un_service() {
    assert!(en_ressource(Next::Respond).is_none());
    assert!(
        en_ressource(Next::CheckCredentials {
            login: "marc",
            password: b"x",
        })
        .is_none()
    );
}

/// Le corps d'une réponse, en texte.
fn texte(corps: &[u8]) -> String {
    core::str::from_utf8(corps).expect("de l'UTF-8").to_string()
}

/// **UNE REQUÊTE AUTORISÉE ARRIVE JUSQU'AU MAGASIN**, et pas plus loin.
#[test]
fn une_requete_autorisee_demande_a_servir() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(b"GET", b"/v1/mailboxes", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    let (resource, method, account, nonce, portee) = en_ressource(tour.next()).expect("on sert");
    assert_eq!(resource, Resource::Mailboxes);
    assert_eq!(method, Method::Get);
    assert_eq!(account, "marc");
    // **L'IDENTIFIANT DE SESSION REMONTE JUSQU'À L'APPELANT**, et c'est ce qui
    // lui permet de fermer CETTE session-là plutôt que le compte entier.
    assert_eq!(nonce, IDENTIFIANT);
    assert_eq!(
        tour.next(),
        Next::Serve {
            resource,
            method,
            account,
            nonce,
            scope: portee,
            body: &[],
            query: ams_api::Query::default(),
            owner: None,
        }
    );
}

/// **CE SERVEUR NE SERT RIEN EN CLAIR** (C4) : une requête qui prétend l'inverse
/// s'est trompée d'adresse.
#[test]
fn le_schema_doit_etre_https() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    // La grammaire accepte `http` et `https` — elle dit elle-même que « que
    // `http` soit recevable est une question de POLITIQUE ». C'est ici qu'on la
    // tranche, et le reste ne franchit même pas la grammaire.
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"http"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/mailboxes"[..]),
        (&b"authorization"[..], porte.as_bytes()),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);
    assert_eq!(tour.next(), Next::Respond);

    // Et `https` passe, sans quoi cet essai ne dirait rien.
    let champs = requete(b"GET", b"/v1/mailboxes", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        session.request(&tete, &[], MAINTENANT, &mut place).status(),
        StatusCode::OK
    );
}

/// **SANS JETON, RIEN** — et la réponse dit COMMENT s'authentifier (§3 de
/// RFC 6750).
#[test]
fn sans_jeton_on_refuse_et_l_on_dit_comment() {
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/mailboxes"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    let champs: Vec<_> = tour.fields().collect();
    assert!(
        champs.contains(&(&b"www-authenticate"[..], &b"Bearer"[..])),
        "un 401 sans `WWW-Authenticate` laisse le client deviner"
    );
    assert!(texte(tour.body()).contains("/problems/unauthorized"));
    // **LA RAISON VA AU JOURNAL DU SERVEUR**, pas sur le fil.
    assert_eq!(tour.raison(), Some(ams_api::Reason::BadToken));
}

/// **UN JETON QUI N'OUVRE PAS LA PORTÉE NE PASSE PAS**, et la réponse ne dit pas
/// que la ressource existe.
#[test]
fn une_portee_insuffisante_repond_comme_une_absence() {
    // Un jeton de courrier ne touche pas à l'administration.
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    let champs = requete(b"GET", b"/v1/accounts", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::NOT_FOUND);
    assert!(texte(tour.body()).contains("/problems/not-found"));

    // Et un chemin qui n'existe pas répond exactement pareil.
    let champs = requete(b"GET", b"/v1/inconnu", porte.as_bytes());
    let tete = entete(&champs);
    let mut autre = [0_u8; PLACE];
    let absent = session.request(&tete, &[], MAINTENANT, &mut autre);
    assert_eq!(absent.status(), tour.status());
    assert_eq!(texte(absent.body()), texte(tour.body()));
}

/// Un jeton v2 scellé pour ce compte, cette portée et ce porteur.
fn jeton_v2(login: &str, scope: Scope, holder: ams_api::Holder<'_>) -> String {
    let mut place = [0_u8; ams_api::ENCODED_OCTETS_MAX];
    let ecrit = ams_api::issue_v2(
        &Key::new(CLEF).expect("trente-deux octets"),
        &Token {
            login,
            scope,
            expiry: MAINTENANT + HEURE,
            nonce: IDENTIFIANT,
            holder,
        },
        MAINTENANT,
        &mut place,
    )
    .expect("émissible");
    let mut valeur = String::from("Bearer ");
    valeur.push_str(ecrit);
    valeur
}

/// **UN JETON TENU PAR UNE CLEF D'ADMINISTRATEUR SE REFUSE, TANT QU'AUCUNE
/// SESSION NE LE SUIT** (ADR-282 S0).
///
/// Un jeton d'administration n'est pas confronté au registre des sessions :
/// l'admettre maintenant, ce serait ouvrir l'administration sans session ni
/// journal. Il est refusé comme un jeton faux.
#[test]
fn une_clef_d_administrateur_n_ouvre_rien_avant_sa_session() {
    let empreinte = [0x5a_u8; ams_api::ADMIN_KEY_OCTETS];
    let porte = jeton_v2(
        "thierry",
        Scope::one(Area::Admin, Rights::Write),
        ams_api::Holder::AdminKey(&empreinte),
    );
    let champs = requete(b"GET", b"/v1/accounts", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tour.raison(), Some(ams_api::Reason::BadToken));

    // Le même droit, par le jeton v1 de l'outil local, passe toujours : ce
    // refus ne touche que la clef.
    let porte = jeton("thierry", Scope::one(Area::Admin, Rights::Write));
    let champs = requete(b"GET", b"/v1/accounts", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
}

/// **LES DEUX VERSIONS SE VÉRIFIENT PENDANT LA TRANSITION** (étape 25) : un
/// jeton v2 d'appareil ou sans porteur ouvre ce que sa portée ouvre, et passe
/// ensuite par le registre des sessions comme un v1.
#[test]
fn un_jeton_v2_d_appareil_ou_sans_porteur_se_sert() {
    for holder in [ams_api::Holder::Absent, ams_api::Holder::Device("a1b2")] {
        let porte = jeton_v2("marc", Scope::one(Area::Mail, Rights::Read), holder);
        let champs = requete(b"GET", b"/v1/mailboxes", porte.as_bytes());
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, &[], MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::OK, "{holder:?}");
        let (resource, _, account, nonce, _) = en_ressource(tour.next()).expect("on sert");
        assert_eq!(resource, Resource::Mailboxes);
        assert_eq!(account, "marc");
        assert_eq!(nonce, IDENTIFIANT);
    }
}

/// **LA LECTURE NE DONNE PAS L'ÉCRITURE.**
#[test]
fn un_jeton_de_lecture_n_ecrit_pas() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(b"POST", b"/v1/mailboxes/INBOX/messages", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::NOT_FOUND);
}

/// **UN JETON EXPIRÉ SE DIT**, et le client sait qu'il doit se réauthentifier.
#[test]
fn un_jeton_expire_se_dit() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(b"GET", b"/v1/mailboxes", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT + HEURE, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tour.raison(), Some(ams_api::Reason::TokenExpired));
    // Le même jeton, à l'heure : aucune faute à dire.
    let mut place = [0_u8; PLACE];
    let servi = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(servi.raison(), None);
}

/// **UN 405 PORTE CE QU'IL FAUT POUR SE CORRIGER** (§15.5.6).
#[test]
fn un_mauvais_verbe_se_distingue_d_un_mauvais_chemin() {
    let porte = jeton("marc", Scope::one(Area::Observe, Rights::Read));
    let champs = requete(b"DELETE", b"/v1/health", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(texte(tour.body()).contains("/problems/method-not-allowed"));
}

/// **§9.3.1 : UN CORPS SUR UN `GET` N'A PAS DE SENS DÉFINI**, et ce qui n'a pas
/// de sens défini se lit différemment d'un logiciel à l'autre.
#[test]
fn un_corps_la_ou_il_n_a_pas_de_sens_se_refuse() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    for methode in [&b"GET"[..], b"HEAD", b"DELETE"] {
        let champs = requete(methode, b"/v1/mailboxes", porte.as_bytes());
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::BAD_REQUEST, "{methode:?}");
    }
}

/// **UN CORPS DIT CE QU'IL EST, OU ON NE LE LIT PAS.**
#[test]
fn un_corps_sans_type_se_refuse() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    // Sans `content-type`.
    let champs = requete(
        b"PATCH",
        b"/v1/mailboxes/INBOX/messages/1",
        porte.as_bytes(),
    );
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);

    // Avec un type qu'on ne lit pas.
    for dit in [
        &b"text/plain"[..],
        b"application/xml",
        b"application/json-patch+json",
        b"",
    ] {
        let mut champs = requete(
            b"PATCH",
            b"/v1/mailboxes/INBOX/messages/1",
            porte.as_bytes(),
        );
        champs.push((b"content-type", dit));
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::BAD_REQUEST, "{dit:?}");
    }
}

/// **LES PARAMÈTRES SONT ADMIS, ET LA CASSE NE COMPTE PAS** (§8.3 de RFC 9110) :
/// les refuser écarterait des clients conformes.
#[test]
fn le_type_se_lit_avec_ses_parametres() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    for dit in [
        &b"application/json"[..],
        b"application/json; charset=utf-8",
        b"APPLICATION/JSON",
        b"application/json ;charset=utf-8",
        b"application/json; charset=UTF-8",
    ] {
        let mut champs = requete(
            b"PATCH",
            b"/v1/mailboxes/INBOX/messages/1",
            porte.as_bytes(),
        );
        champs.push((b"content-type", dit));
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::OK, "{dit:?}");
        assert!(en_ressource(tour.next()).is_some(), "{dit:?}");
    }
}

/// **UNE SOUMISSION ET UN DÉPÔT PORTENT UN MESSAGE, ET LE RESTE PORTE DU JSON.**
///
/// §5.2.1 de RFC 2046 nomme le type d'un message de courrier. L'emballer dans une
/// chaîne JSON doublerait sa taille pour ne rien dire de plus.
///
/// **CET ESSAI VERROUILLAIT LE DÉFAUT** : il exigeait qu'un dépôt
/// (`POST …/messages`) refuse `message/rfc822`, le type que le manuel annonce —
/// et la production acceptait `application/json` pour un message brut. Il dit
/// désormais ce que le manuel dit.
///
/// **ET PAS L'INVERSE** : accepter un message là où l'on attend du JSON ferait
/// lire un message comme une représentation, et du JSON là où l'on attend un
/// message ferait remettre une accolade à quelqu'un.
#[test]
fn une_soumission_porte_un_message_et_rien_d_autre() {
    let porte = jeton("marc", Scope::one(Area::Submit, Rights::Write));
    let message = b"From: marc@exemple.test\r\nTo: marc@exemple.test\r\n\r\nbonjour";

    let mut champs = requete(b"POST", b"/v1/submissions", porte.as_bytes());
    champs.push((b"content-type", b"message/rfc822"));
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, message, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert!(
        en_ressource(tour.next()).is_some(),
        "et le message va jusqu'à la ressource"
    );

    // Du JSON sur une soumission : refusé.
    let mut champs = requete(b"POST", b"/v1/submissions", porte.as_bytes());
    champs.push((b"content-type", b"application/json"));
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);

    // Un dépôt porte un message, lui aussi…
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    let mut champs = requete(b"POST", b"/v1/mailboxes/INBOX/messages", porte.as_bytes());
    champs.push((b"content-type", b"message/rfc822"));
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, message, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert!(en_ressource(tour.next()).is_some());

    // … et non du JSON.
    let mut champs = requete(b"POST", b"/v1/mailboxes/INBOX/messages", porte.as_bytes());
    champs.push((b"content-type", b"application/json"));
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, b"{}", MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);

    // Un message là où l'on attend du JSON — changer des drapeaux : refusé.
    let mut champs = requete(
        b"PATCH",
        b"/v1/mailboxes/INBOX/messages/1",
        porte.as_bytes(),
    );
    champs.push((b"content-type", b"message/rfc822"));
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, message, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);

    // **LE `PATCH` D'UN MESSAGE EST DU JSON, ET SEULEMENT DU JSON** (0.2.90) :
    // son corps n'est ni un JSON Patch ni un JSON Merge Patch, et leurs types
    // se refusent au lieu d'être lus sous une sémantique qu'on ne sert pas.
    let patch = br#"{"add":["\\Seen"]}"#;
    for (type_, attendu) in [
        (&b"application/json"[..], StatusCode::OK),
        (b"application/json; charset=utf-8", StatusCode::OK),
        (b"application/json-patch+json", StatusCode::BAD_REQUEST),
        (b"application/merge-patch+json", StatusCode::BAD_REQUEST),
    ] {
        let mut champs = requete(
            b"PATCH",
            b"/v1/mailboxes/INBOX/messages/1",
            porte.as_bytes(),
        );
        champs.push((b"content-type", type_));
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, patch, MAINTENANT, &mut place);
        assert_eq!(
            tour.status(),
            attendu,
            "{}",
            std::string::String::from_utf8_lossy(type_)
        );
    }
}

/// **PAS DE CORPS, PAS DE TYPE À VÉRIFIER.**
///
/// Une ressource qui exige un corps le dira elle-même, en refusant ce qu'elle n'a
/// pas reçu : c'est elle qui sait ce qu'elle attend.
#[test]
fn un_corps_vide_ne_demande_aucun_type() {
    let porte = jeton("marc", Scope::one(Area::Submit, Rights::Write));
    let champs = requete(b"POST", b"/v1/submissions", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, b"", MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
}

/// **UN CORPS TROP LONG POUR SA RESSOURCE DIT `413`** : 64 Kio pour un
/// document JSON, un mébioctet pour un message — et un message de plus de
/// 64 Kio passe, ce que HTTP/2 tronquait en silence jusqu'à la 0.2.24.
#[test]
fn un_corps_trop_gros_pour_sa_ressource_dit_413() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    let session = une_session();
    let essai = |verbe: &[u8], chemin: &[u8], type_: &[u8], taille: usize| {
        let mut champs = requete(verbe, chemin, porte.as_bytes());
        champs.push((b"content-type", type_));
        let tete = entete(&champs);
        let corps = std::vec![b'x'; taille];
        let mut place = [0_u8; PLACE];
        session
            .request(&tete, &corps, MAINTENANT, &mut place)
            .status()
    };
    let json = (
        &b"PATCH"[..],
        &b"/v1/mailboxes/INBOX/messages/1"[..],
        &b"application/json"[..],
    );
    let message = (
        &b"POST"[..],
        &b"/v1/mailboxes/INBOX/messages"[..],
        &b"message/rfc822"[..],
    );
    assert_eq!(
        essai(json.0, json.1, json.2, BODY_OCTETS_MAX + 1),
        StatusCode::CONTENT_TOO_LARGE
    );
    assert_eq!(
        essai(message.0, message.1, message.2, BODY_OCTETS_MAX + 1),
        StatusCode::OK,
        "un message de plus de 64 Kio passe"
    );
    assert_eq!(
        essai(message.0, message.1, message.2, MESSAGE_OCTETS_MAX),
        StatusCode::OK
    );
    assert_eq!(
        essai(message.0, message.1, message.2, MESSAGE_OCTETS_MAX + 1),
        StatusCode::CONTENT_TOO_LARGE
    );
}

/// **LE CORPS DIT CE QUE `content-length` ANNONÇAIT** (§8.1.1 de RFC 9113) :
/// c'est ce qui distingue un corps complet d'un corps que la boucle aurait
/// cessé de retenir.
#[test]
fn un_corps_qui_contredit_content_length_se_refuse() {
    let porte = jeton("marc", Scope::one(Area::Submit, Rights::Write));
    let session = une_session();
    let message = b"From: marc@exemple.test\r\n\r\nbonjour";
    let juste = message.len().to_string();
    for (annonce, corps, attendu) in [
        (juste.as_bytes(), &message[..], StatusCode::OK),
        (b"99", message, StatusCode::BAD_REQUEST),
        (b"5", b"", StatusCode::BAD_REQUEST),
    ] {
        let mut champs = requete(b"POST", b"/v1/submissions", porte.as_bytes());
        champs.push((b"content-type", b"message/rfc822"));
        champs.push((b"content-length", annonce));
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps, MAINTENANT, &mut place);
        assert_eq!(
            tour.status(),
            attendu,
            "{}",
            String::from_utf8_lossy(annonce)
        );
    }
}

/// **`no-store` ET `nosniff` SUR TOUTE RÉPONSE**, quelle qu'elle soit.
#[test]
fn toute_reponse_porte_ses_gardes() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let cas: [(&[u8], &[u8]); 3] = [
        (b"GET", b"/v1/mailboxes"),
        (b"GET", b"/v1/inconnu"),
        (b"DELETE", b"/v1/health"),
    ];
    for (methode, chemin) in cas {
        let champs = requete(methode, chemin, porte.as_bytes());
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, &[], MAINTENANT, &mut place);
        let champs: Vec<_> = tour.fields().collect();
        assert!(
            champs.contains(&(&b"cache-control"[..], &b"no-store"[..])),
            "{chemin:?} : un intermédiaire pourrait garder cette réponse"
        );
        assert!(
            champs.contains(&(&b"x-content-type-options"[..], &b"nosniff"[..])),
            "{chemin:?}"
        );
        // **PAS DE `server`** : nommer le logiciel et sa version répond à la
        // première question de tout balayage.
        assert!(
            !champs.iter().any(|(nom, _)| *nom == b"server"),
            "{chemin:?} nomme le logiciel"
        );
    }
}

/// **L'ÉCHANGE D'IDENTIFIANTS N'EXIGE AUCUN JETON**, puisque c'est là qu'on en
/// obtient un.
#[test]
fn l_echange_d_identifiants_n_exige_pas_de_jeton() {
    let champs = std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/tokens"[..]),
        (&b"content-type"[..], &b"application/json"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(
        &tete,
        br#"{"login":"marc","password":"secret"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(
        tour.next(),
        Next::CheckCredentials {
            login: "marc",
            password: b"secret",
        }
    );
}

/// **LA PORTE PUBLIQUE GARDE SON VERBE ET SON TYPE**, bien qu'elle n'exige
/// aucune portée.
///
/// `/v1/tokens` est la seule ressource que l'on atteigne sans rien présenter :
/// son autorisation ne peut donc rien retarder. Les deux contrôles que les
/// autres ressources font APRÈS le jeton — le verbe, puis le type du corps —
/// doivent y être faits quand même, et sans rien divulguer : l'existence de
/// cette porte-là n'est pas un secret.
///
/// **SANS LE PREMIER, UN `GET /v1/tokens` ENTRERAIT DANS L'ÉCHANGE** au lieu
/// d'être refusé.
#[test]
fn la_porte_publique_garde_son_verbe_et_son_type() {
    let session = une_session();

    // Un verbe que cette ressource ne sert pas.
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/tokens"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Un corps qui ne dit pas ce que cette ressource sait lire.
    let champs = std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/tokens"[..]),
        (&b"content-type"[..], &b"message/rfc822"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(
        &tete,
        br#"{"login":"marc","password":"secret"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::BAD_REQUEST);
}

/// Un corps d'échange mal formé se refuse comme un mauvais mot de passe.
#[test]
fn un_corps_d_echange_mal_forme_se_refuse_pareil() {
    let session = une_session();
    let attendu = {
        let mut place = [0_u8; PLACE];
        let tour = session.on_credentials(false, "marc", Scope::none(), 1, MAINTENANT, &mut place);
        (tour.status(), texte(tour.body()))
    };
    for corps in [
        &b"{}"[..],
        br#"{"login":"marc"}"#,
        br#"{"password":"x"}"#,
        b"pas du json",
        br#"{"login":1,"password":"x"}"#,
        // Un identifiant échappé : on ne le décode pas ici.
        br#"{"login":"\u006darc","password":"x"}"#,
    ] {
        let champs = std::vec![
            (&b":method"[..], &b"POST"[..]),
            (&b":scheme"[..], &b"https"[..]),
            (&b":authority"[..], &b"exemple.fr"[..]),
            (&b":path"[..], &b"/v1/tokens"[..]),
            (&b"content-type"[..], &b"application/json"[..]),
        ];
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps, MAINTENANT, &mut place);
        assert_eq!(tour.status(), attendu.0, "{corps:?}");
        assert_eq!(texte(tour.body()), attendu.1, "{corps:?}");
    }
}

/// **UNE DURÉE IMPOSSIBLE SE REFUSE AU MONTAGE**, et non requête après requête.
#[test]
fn une_duree_impossible_se_refuse_au_montage() {
    let clef = || Key::new(CLEF).expect("trente-deux octets");
    assert!(Http::new(clef(), 0).is_err(), "une durée nulle");
    assert!(
        Http::new(clef(), ams_api::LIFETIME_MAX_US + 1).is_err(),
        "au-delà de ce qu'un jeton peut vivre"
    );
    assert!(Http::new(clef(), ams_api::LIFETIME_MAX_US).is_ok(), "pile");
    assert!(Http::new(clef(), 1).is_ok());
}

/// **UN NOM DE COMPTE IMPOSSIBLE NE FAIT PAS DE JETON**, et c'est notre faute :
/// c'est le magasin qui nous l'a rendu.
#[test]
fn un_nom_de_compte_impossible_ne_fait_pas_de_jeton() {
    let long = "x".repeat(ams_api::LOGIN_OCTETS_MAX + 1);
    for login in ["", long.as_str()] {
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.on_credentials(
            true,
            login,
            Scope::one(Area::Mail, Rights::Read),
            1,
            MAINTENANT,
            &mut place,
        );
        assert_eq!(tour.status().class(), 5, "« {login} »");
    }
}

/// Un corps d'échange qui porte autre chose que des chaînes ne trouble rien.
#[test]
fn un_corps_d_echange_bavard_se_lit_quand_meme() {
    let champs = std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/tokens"[..]),
        (&b"content-type"[..], &b"application/json"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    // Des champs qu'on ne connaît pas, des valeurs qui ne sont pas des chaînes,
    // et un tableau : rien de tout cela ne change les deux qu'on cherche.
    let session = une_session();
    let tour = session.request(
        &tete,
        br#"{"autre":"x","login":"marc","liste":[1,true,null],"password":"secret"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(
        tour.next(),
        Next::CheckCredentials {
            login: "marc",
            password: b"secret",
        }
    );
}

/// **NOTRE TAMPON, NOTRE FAUTE**, même quand l'échange a réussi : on rend le
/// code seul plutôt qu'un jeton coupé en deux.
#[test]
fn un_tampon_trop_court_pour_le_jeton_est_notre_faute() {
    // Toutes les tailles jusqu'à la bonne : c'est ce qui met en jeu chacune des
    // écritures du chemin, plutôt que la première qui échoue.
    let session = une_session();
    let entier = {
        let mut place = [0_u8; PLACE];
        session
            .on_credentials(
                true,
                "marc",
                Scope::one(Area::Mail, Rights::Read),
                1,
                MAINTENANT,
                &mut place,
            )
            .body()
            .len()
    };
    assert!(entier > 0, "l'échange doit écrire quelque chose");
    for taille in 0..entier {
        let mut petit = std::vec![0_u8; taille];
        let tour = session.on_credentials(
            true,
            "marc",
            Scope::one(Area::Mail, Rights::Read),
            1,
            MAINTENANT,
            &mut petit,
        );
        assert_eq!(tour.status().class(), 5, "{taille}");
        assert!(tour.body().is_empty(), "{taille}");
    }
}

/// **UN ÉCHANGE RÉUSSI REND UN JETON QUI OUVRE CE QU'ON LUI A DONNÉ.**
#[test]
fn un_echange_reussi_rend_un_jeton_utilisable() {
    let portee = Scope::one(Area::Mail, Rights::Write);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.on_credentials(true, "marc", portee, 42, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::CREATED);
    assert_eq!(tour.next(), Next::Respond);
    let corps = texte(tour.body());
    assert!(corps.starts_with(r#"{"token":""#), "{corps}");
    assert!(corps.contains(r#""expires":"#), "{corps}");

    // Le jeton rendu ouvre bien ce qu'on lui a donné.
    let debut = corps.find(':').expect("un premier champ") + 2;
    let fin = corps[debut..].find('"').expect("une fin de chaîne") + debut;
    let mut valeur = String::from("Bearer ");
    valeur.push_str(&corps[debut..fin]);
    let champs = requete(b"POST", b"/v1/mailboxes/INBOX/search", valeur.as_bytes());
    let tete = entete(&champs);
    let mut autre = [0_u8; PLACE];
    let suite = session.request(&tete, &[], MAINTENANT, &mut autre);
    assert_eq!(suite.status(), StatusCode::OK);
    assert!(matches!(
        suite.next(),
        Next::Serve {
            account: "marc",
            ..
        }
    ));
}

/// **UN REFUS D'IDENTIFIANTS NE DIT PAS CE QUI CLOCHE.**
#[test]
fn un_refus_d_identifiants_ne_dit_rien() {
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.on_credentials(false, "marc", Scope::none(), 1, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    let dit = texte(tour.body());
    for indice in ["marc", "compte", "mot de passe", "inconnu"] {
        assert!(!dit.contains(indice), "« {dit} » nomme « {indice} »");
    }
}

/// **AUCUNE RÉPONSE NE REDIT CE QUE LE CLIENT A ÉCRIT.**
#[test]
fn aucune_reponse_ne_redit_la_requete() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let chemin = b"/v1/mailboxes/%3Cscript%3E/messages/0";
    let champs = requete(b"GET", chemin, porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    let dit = texte(tour.body());
    assert!(!dit.contains("script"), "{dit}");
    assert!(!dit.contains("mailboxes"), "{dit}");
    assert!(!dit.contains('<'), "{dit}");
}

/// **NOTRE TAMPON, NOTRE FAUTE** : sous la place qu'il faut, on rend le code seul
/// plutôt que d'écrire à moitié.
#[test]
fn un_tampon_trop_court_est_notre_faute() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(b"GET", b"/v1/mailboxes", porte.as_bytes());
    let tete = entete(&champs);
    for taille in [0_usize, 16, 256, 1_024] {
        let mut petit = std::vec![0_u8; taille];
        let session = une_session();
        let tour = session.request(&tete, &[], MAINTENANT, &mut petit);
        assert_eq!(tour.status().class(), 5, "{taille}");
        assert_eq!(tour.next(), Next::Respond);
    }
}

/// La chaîne de requête ne participe pas au routage (§3.4 de RFC 3986).
///
/// **ELLE N'EST PLUS IGNORÉE POUR AUTANT** : jusqu'en 0.2.17, `?depuis=10`
/// passait ici sans un mot. Désormais, un paramètre inconnu est refusé — voir
/// `les_parametres_incompris_ou_hors_de_propos_sont_refuses`. Reste vrai qu'une
/// chaîne VIDE, avec ou sans `?`, désigne la même ressource.
#[test]
fn la_chaine_de_requete_ne_change_pas_la_ressource() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    for chemin in [&b"/v1/mailboxes"[..], b"/v1/mailboxes?"] {
        let champs = requete(b"GET", chemin, porte.as_bytes());
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, &[], MAINTENANT, &mut place);
        let (resource, _, _, _, _) = en_ressource(tour.next()).expect("on sert");
        assert_eq!(resource, Resource::Mailboxes, "{chemin:?}");
    }
}

// ── CE QUE TOUTE RÉPONSE PORTE (un seul endroit le dit) ─────────────────────

/// Les noms de champ d'un tour, dans l'ordre.
fn noms(tour: &super::Turn<'_>) -> std::vec::Vec<std::string::String> {
    tour.fields()
        .map(|(nom, _)| std::string::String::from_utf8_lossy(nom).into_owned())
        .collect()
}

/// **DEUX PROTECTIONS SUR TOUTE RÉPONSE**, quelle qu'elle soit.
///
/// `no-store` parce que ce qu'on rend dépend du jeton présenté (§5.2.2.5 de
/// RFC 9111), et `nosniff` parce qu'un JSON deviné comme du HTML se lit comme du
/// HTML. Elles ne dépendent ni du code, ni de la ressource, ni de la version
/// d'HTTP — et c'est précisément ce qui avait cessé d'être vrai.
#[test]
fn toute_reponse_porte_les_memes_protections() {
    let alt = &b"h3=\":443\"; ma=86400"[..];
    for status in [
        StatusCode::OK,
        StatusCode::CREATED,
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let champs = super::champs_de_toute_reponse(status, alt);
        let vus: std::vec::Vec<&[u8]> = champs.iter().flatten().map(|(nom, _)| *nom).collect();
        assert!(vus.contains(&&b"cache-control"[..]), "{}", status.value());
        assert!(
            vus.contains(&&b"x-content-type-options"[..]),
            "{}",
            status.value()
        );
        // **`www-authenticate` NE SORT QUE SUR UN 401** (§3 de RFC 6750) :
        // l'écrire ailleurs inviterait à s'authentifier là où ce n'est pas la
        // question.
        assert_eq!(
            vus.contains(&&b"www-authenticate"[..]),
            status == StatusCode::UNAUTHORIZED,
            "{}",
            status.value()
        );
        // **`retry-after` NE SORT QUE SUR UN 429**, et dit une seconde.
        let apres = champs
            .iter()
            .flatten()
            .find(|(nom, _)| *nom == b"retry-after")
            .map(|(_, valeur)| *valeur);
        match status == StatusCode::TOO_MANY_REQUESTS {
            true => assert_eq!(apres, Some(&b"1"[..])),
            false => assert_eq!(apres, None, "{}", status.value()),
        }
    }
}

/// **ON N'ANNONCE PAS UNE ALTERNATIVE QU'ON NE SERT PAS.**
///
/// Sans HTTP/3, aucun `alt-svc` : un client qui croirait l'annonce perdrait une
/// connexion sur un port muet avant de se rabattre. C'est la même règle que pour
/// `DSN`, qui ne s'annonce pas sans file.
#[test]
fn sans_http3_aucune_alternative_n_est_annoncee() {
    let champs = super::champs_de_toute_reponse(StatusCode::OK, &[]);
    let vus: std::vec::Vec<&[u8]> = champs.iter().flatten().map(|(nom, _)| *nom).collect();
    assert!(!vus.contains(&&b"alt-svc"[..]), "{vus:?}");

    // Et une session qu'on n'a pas renseignée n'annonce rien non plus.
    let session = une_session();
    assert!(session.alt_svc().is_empty());
    let champs = requete(b"GET", b"/v1/mailboxes", b"");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert!(!noms(&tour).iter().any(|nom| nom == "alt-svc"));
}

/// **AVEC HTTP/3, `Alt-Svc` PART SUR TOUTE RÉPONSE** (RFC 7838).
///
/// C'est la seule chose qui rende le port UDP trouvable (§3.1 de RFC 9114) : un
/// port qu'aucun client ne cherche est du code qui ne sert jamais.
#[test]
fn le_port_http3_se_fait_annoncer() {
    let session = une_session().with_h3_port(443);
    assert_eq!(session.alt_svc(), b"h3=\":443\"; ma=86400");

    // Sur un refus AUSSI : c'est souvent la première réponse qu'un client voit.
    let champs = requete(b"GET", b"/v1/mailboxes", b"");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    let vus = noms(&tour);
    assert!(vus.iter().any(|nom| nom == "alt-svc"), "{vus:?}");
    assert!(vus.iter().any(|nom| nom == "www-authenticate"), "{vus:?}");
    assert!(vus.iter().any(|nom| nom == "cache-control"), "{vus:?}");
    // **UNE SEULE FOIS** : `www-authenticate` était écrit à deux endroits, et un
    // client qui en lit deux ne sait pas lequel croire.
    assert_eq!(
        vus.iter().filter(|nom| *nom == "www-authenticate").count(),
        1,
        "{vus:?}"
    );
}

/// **UN PORT QUELCONQUE S'ÉCRIT JUSTE**, y compris aux bornes.
///
/// Le port vient du socket LIÉ, et `:0` fait choisir le noyau : la valeur
/// annoncée peut donc être n'importe laquelle.
#[test]
fn tout_port_s_annonce_sans_se_tronquer() {
    for (port, attendu) in [
        (0_u16, &b"h3=\":0\"; ma=86400"[..]),
        (443, b"h3=\":443\"; ma=86400"),
        (8_443, b"h3=\":8443\"; ma=86400"),
        (u16::MAX, b"h3=\":65535\"; ma=86400"),
    ] {
        let session = une_session().with_h3_port(port);
        assert_eq!(session.alt_svc(), attendu, "port {port}");
        // La borne annoncée couvre le pire cas.
        assert!(session.alt_svc().len() <= super::ALT_SVC_MAX, "port {port}");
    }
}

/// **LA DURÉE QU'ON ANNONCE EST CELLE QU'ON ÉMET.**
///
/// L'appelant s'en sert pour inscrire la session : si elle différait de celle
/// que le jeton porte, la session mourrait avant lui — et un porteur parfaitement
/// légitime serait refusé sans que rien ne l'explique.
#[test]
fn la_duree_annoncee_est_celle_des_jetons_emis() {
    let session = Http::new(Key::new(CLEF).expect("trente-deux octets"), HEURE).expect("montable");
    assert_eq!(session.duree(), HEURE);

    // Et elle se retrouve dans ce qu'un échange rend.
    let mut place = [0_u8; 4096];
    let tour = session.on_credentials(
        true,
        "marc",
        Scope::one(Area::Mail, Rights::Read),
        IDENTIFIANT,
        MAINTENANT,
        &mut place,
    );
    let dit = String::from_utf8_lossy(tour.body()).into_owned();
    let attendu = std::format!("\"expires\":{}", MAINTENANT + HEURE);
    assert!(dit.contains(&attendu), "{dit}");
}

/// Frappe une invitation d'épreuve pour ce compte.
fn une_invitation(login: &str, expiry: u64) -> std::string::String {
    use std::string::ToString as _;
    let mut place = [0_u8; ams_api::INVITATION_ENCODED_OCTETS_MAX];
    ams_api::issue_invitation(
        &Key::new(CLEF).expect("trente-deux octets"),
        &ams_api::Invitation { login, expiry },
        MAINTENANT,
        &mut place,
    )
    .expect("écrivable")
    .to_string()
}

/// Les champs d'une requête d'enrôlement bien formée.
fn champs_d_enrolement<'a>() -> std::vec::Vec<(&'a [u8], &'a [u8])> {
    std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/devices"[..]),
        (&b"content-type"[..], &b"application/json"[..]),
    ]
}

/// **L'ENRÔLEMENT N'EXIGE AUCUN JETON, ET L'INVITATION DIT QUI C'EST.**
///
/// C'est tout l'amorçage : celui qui s'enrôle n'a rien à présenter — ni mot de
/// passe qu'il veuille donner, ni appareil déjà connu. Ce qui l'autorise est le
/// sceau, et la session en tire le compte.
#[test]
fn un_enrolement_tire_son_compte_de_l_invitation() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(
        r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","name":"iPhone de Marc"}}"#
    );
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
    assert_eq!(
        tour.next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "iPhone de Marc",
            invitation: &invitation,
            attestation: None,
        }
    );
}

/// **LE NOM EST FACULTATIF** : un appareil qu'on n'a pas nommé reste un
/// appareil, et refuser l'enrôlement pour cela serait une pédanterie.
#[test]
fn un_enrolement_sans_nom_passe() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ"}}"#);
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        une_session()
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "",
            invitation: &invitation,
            attestation: None,
        }
    );
}

/// **UN JETON PORTEUR NE S'ENRÔLE PAS.**
///
/// Il est scellé par la MÊME clé ; seule sa version le sépare d'une invitation.
/// Sans cette séparation, le jeton de courrier de n'importe qui — ou le sien —
/// s'échangerait contre une clef d'appareil permanente sur le compte.
#[test]
fn un_jeton_ne_s_enrole_pas() {
    use std::string::ToString as _;
    let mut ecrit = [0_u8; ams_api::ENCODED_OCTETS_MAX];
    let jeton = ams_api::issue(
        &Key::new(CLEF).expect("trente-deux octets"),
        &ams_api::Token {
            login: "marc",
            scope: Scope::one(Area::Mail, Rights::Read),
            expiry: MAINTENANT + HEURE,
            nonce: 7,
            holder: ams_api::Holder::Absent,
        },
        MAINTENANT,
        &mut ecrit,
    )
    .expect("écrivable")
    .to_string();

    let corps = std::format!(r#"{{"invitation":"{jeton}","publicKey":"BAECAwQ"}}"#);
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tour.next(), Next::Respond);
}

/// **TOUT CE QUI NE S'ENRÔLE PAS SE REFUSE PAREIL.**
///
/// Une invitation forgée, une invitation expirée, un corps sans invitation, un
/// corps sans clef : les distinguer dirait à qui essaie jusqu'où il est allé —
/// et une invitation EXPIRÉE distinguée apprendrait qu'elle a existé, donc que
/// ce compte a été invité.
#[test]
fn tout_ce_qui_ne_s_enrole_pas_se_refuse_pareil() {
    // **DÉJÀ MORTE À L'INSTANT OÙ ON LA LIT** : `maintenant >= expiry` refuse.
    let expiree = une_invitation("marc", MAINTENANT);
    let bonne = une_invitation("marc", MAINTENANT + HEURE);
    let cas: std::vec::Vec<std::string::String> = std::vec![
        // Forgée : un sceau qui n'est pas le nôtre.
        std::string::String::from(
            r#"{"invitation":"AAAAAAAAAAAAAAAAAAAAAA","publicKey":"BAECAwQ"}"#
        ),
        // Authentique, et son heure est passée.
        std::format!(r#"{{"invitation":"{expiree}","publicKey":"BAECAwQ"}}"#),
        // Pas d'invitation du tout.
        std::string::String::from(r#"{"publicKey":"BAECAwQ"}"#),
        // Pas de clef.
        std::format!(r#"{{"invitation":"{bonne}"}}"#),
        // Un corps qui n'est pas du JSON.
        std::string::String::from("pas du json"),
    ];
    for corps in &cas {
        let champs = champs_d_enrolement();
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
        assert_eq!(
            tour.status(),
            StatusCode::UNAUTHORIZED,
            "« {corps} » n'a pas été refusé pareil"
        );
    }
}

/// **UNE INVITATION AUTHENTIQUE CESSE DE VALOIR À SON HEURE**, et pas avant.
#[test]
fn une_invitation_vaut_jusqu_a_son_heure() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ"}}"#);

    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert!(
        matches!(
            une_session()
                .request(&tete, corps.as_bytes(), MAINTENANT + HEURE - 1, &mut place)
                .next(),
            Next::Enrol { .. }
        ),
        "une microseconde avant, elle vaut encore"
    );

    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        une_session()
            .request(&tete, corps.as_bytes(), MAINTENANT + HEURE, &mut place)
            .status(),
        StatusCode::UNAUTHORIZED,
        "à l'heure exacte, elle ne vaut DÉJÀ plus"
    );
}

/// **L'ENRÔLEMENT GARDE SON VERBE ET SON TYPE**, comme l'autre porte publique.
#[test]
fn l_enrolement_garde_son_verbe_et_son_type() {
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/devices"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        une_session()
            .request(&tete, &[], MAINTENANT, &mut place)
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ"}}"#);
    let champs = std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/devices"[..]),
        (&b"content-type"[..], &b"message/rfc822"[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        une_session()
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .status(),
        StatusCode::BAD_REQUEST
    );
}

/// **UN CHAMP INCONNU DANS UN CORPS D'ENRÔLEMENT EST IGNORÉ**, et n'empêche pas
/// l'enrôlement.
///
/// # POURQUOI ICI ON TOLÈRE, ET DANS LA DEMANDE D'INVITATION ON REFUSE
///
/// Ce ne sont pas les mêmes appelants. La demande d'invitation vient de
/// l'exploitant, d'un seul outil : y refuser `minute` pour `minutes` lui dit
/// qu'on ne l'a pas écouté, ce qu'il doit savoir.
///
/// **CE CORPS-CI VIENT DE CINQ APPLICATIONS NATIVES**, qui ne se mettent pas à
/// jour le même jour que le serveur. Un champ qu'une version plus récente
/// ajouterait ferait refuser tout enrôlement par un serveur plus ancien — alors
/// que les champs dont il a besoin sont là. Ce qui manque se voit autrement :
/// une invitation ou une clef absente refuse, puisqu'on les exige.
#[test]
fn un_champ_inconnu_n_empeche_pas_un_enrolement() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(
        r#"{{"futur":"d'une version future","invitation":"{invitation}","publicKey":"BAECAwQ"}}"#
    );
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    assert_eq!(
        session
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "",
            invitation: &invitation,
            attestation: None,
        }
    );
}

/// **L'ATTESTATION DE LA CLEF REMONTE TELLE QU'ÉCRITE**, avec l'invitation
/// dont le condensat est son défi (0.2.39). La session ne la juge pas : c'est
/// la politique du serveur qui dit si elle est exigée.
#[test]
fn une_attestation_remonte_avec_son_invitation() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(
        r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","attestation":"MIIB-_"}}"#
    );
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        une_session()
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "",
            invitation: &invitation,
            attestation: Some("MIIB-_"),
        }
    );
    // Une attestation échappée n'en est pas une : son alphabet n'en a pas
    // besoin, et l'enrôlement se refuse comme un corps mal formé.
    let corps = std::format!(
        r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","attestation":"\u004d"}}"#
    );
    let session = une_session();
    let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
    assert!(!matches!(tour.next(), Next::Enrol { .. }));
}

/// **UN NOM ÉCHAPPÉ S'ENRÔLE, ET C'EST UN PIÈGE RÉEL QUI L'A IMPOSÉ.**
///
/// # CE QUI A CHANGÉ, ET POURQUOI
///
/// La première écriture refusait toute chaîne échappée : déséchapper demandait
/// un tampon que cette session n'avait pas. C'était juste pour l'invitation et
/// la clef — leur alphabet est celui de §5 de RFC 4648, qui ne contient rien
/// qu'on échappe.
///
/// **POUR LE NOM, C'ÉTAIT UN PIÈGE D'INTEROPÉRABILITÉ.** Beaucoup d'encodeurs
/// JSON échappent le non-ASCII PAR DÉFAUT — celui de Python le premier — et un
/// appareil nommé « Téléphone de Renée » partait alors en
/// `T\u00e9l\u00e9phone`. L'enrôlement échouait avec un `401` qui n'expliquait
/// rien, et les cinq applications natives l'auraient rencontré.
///
/// Le nom a donc sa place à part dans le tampon de sortie, et se déséchappe.
#[test]
fn un_nom_echappe_s_enrole() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(
        r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","name":"T\u00e9l\u00e9phone de Ren\u00e9e"}}"#
    );
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    assert_eq!(
        session
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "Téléphone de Renée",
            invitation: &invitation,
            attestation: None,
        },
        "un nom échappé doit arriver DÉSÉCHAPPÉ"
    );
}

/// **UN NOM PLUS LONG QUE LA BORNE SE REFUSE ICI**, et non au magasin.
///
/// Le refuser plus loin ferait consommer l'invitation pour rien : le magasin
/// n'est atteint qu'après, et une invitation ne vaut qu'une fois.
#[test]
fn un_nom_trop_long_ne_s_enrole_pas() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let trop: std::string::String =
        core::iter::repeat_n('x', super::NOM_D_APPAREIL_MAX + 1).collect();
    let corps =
        std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","name":"{trop}"}}"#);
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    assert_eq!(
        session
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .status(),
        StatusCode::BAD_REQUEST
    );

    // **ET À LA BORNE EXACTE, CELA PASSE.**
    let juste: std::string::String = core::iter::repeat_n('x', super::NOM_D_APPAREIL_MAX).collect();
    let corps =
        std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","name":"{juste}"}}"#);
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    assert!(matches!(
        session
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol { .. }
    ));
}

/// **UN NOM EN UTF-8 LITTÉRAL PASSE**, lui : c'est la moitié de la règle
/// ci-dessus, et sans elle un appareil nommé « Téléphone de Renée » serait
/// refusé.
#[test]
fn un_nom_accentue_s_enrole() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    let corps = std::format!(
        r#"{{"invitation":"{invitation}","publicKey":"BAECAwQ","name":"Téléphone de Renée"}}"#
    );
    let champs = champs_d_enrolement();
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    assert_eq!(
        session
            .request(&tete, corps.as_bytes(), MAINTENANT, &mut place)
            .next(),
        Next::Enrol {
            account: "marc",
            public_key: "BAECAwQ",
            name: "Téléphone de Renée",
            invitation: &invitation,
            attestation: None,
        }
    );
}

/// Une session qui connaît son domaine — sans lui, les sessions par clef ne
/// sont pas servies.
fn une_session_avec_domaine() -> Http {
    une_session().avec_domaine(b"mail.exemple.fr")
}

/// Les champs d'une requête vers cette route.
fn champs_vers(chemin: &[u8]) -> std::vec::Vec<(&[u8], &[u8])> {
    std::vec![
        (&b":method"[..], &b"POST"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], chemin),
        (&b"content-type"[..], &b"application/json"[..]),
    ]
}

/// **UN DÉFI S'ÉMET SANS RIEN CONSULTER, ET POUR N'IMPORTE QUI.**
///
/// Cette session n'a pas le magasin : elle ne peut pas savoir si cet appareil
/// existe, et c'est précisément ce qui rend l'énumération impossible par
/// construction.
#[test]
fn un_defi_s_emet_pour_n_importe_quel_appareil() {
    let champs = champs_vers(b"/v1/sessions/challenge");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session_avec_domaine();
    let tour = session.request(
        &tete,
        br#"{"login":"marc","deviceId":"appareil-inconnu"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::CREATED);
    assert_eq!(tour.next(), Next::Respond);

    let dit = std::str::from_utf8(tour.body()).expect("utf8");
    assert!(dit.contains("\"challenge\":\""), "{dit}");
    assert!(dit.contains("\"role\":\"ams-session\""), "{dit}");
    assert!(
        dit.contains("\"serverIdentity\":\"mail.exemple.fr\""),
        "le client ne doit pas avoir à deviner le domaine : {dit}"
    );
    assert!(dit.contains("\"expiresInSeconds\":60"), "{dit}");
}

/// **SANS DOMAINE, LES SESSIONS PAR CLEF NE SONT PAS SERVIES.**
///
/// Un défi lié à un domaine vide serait un défi que deux serveurs partageraient,
/// et une signature obtenue chez l'un vaudrait chez l'autre. Mieux vaut `501`.
#[test]
fn sans_domaine_les_sessions_par_clef_ne_se_servent_pas() {
    let session = une_session();
    for (chemin, corps) in [
        (
            &b"/v1/sessions/challenge"[..],
            &br#"{"login":"marc","deviceId":"a1"}"#[..],
        ),
        (
            &b"/v1/sessions"[..],
            &br#"{"challenge":"AAAA","signature":"AAAA"}"#[..],
        ),
    ] {
        let champs = champs_vers(chemin);
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps, MAINTENANT, &mut place);
        assert_eq!(
            tour.status(),
            StatusCode::NOT_IMPLEMENTED,
            "{}",
            std::str::from_utf8(chemin).expect("utf8")
        );

        // **LE DOCUMENT EST CELUI DU VOCABULAIRE, ET CET ESSAI LE LIE.**
        //
        // Le banc de fuzz vérifie qu'un refus écrit l'un des documents connus,
        // et sa liste est tenue à la main. Un motif devenu joignable sans y
        // figurer ne se voit qu'en campagne, au hasard d'une entrée — et
        // l'intégration continue l'a trouvé là où la machine de développement
        // ne l'avait pas. Cet essai-ci le dit à chaque `cargo test`.
        let mut attendu = [0_u8; 256];
        assert_eq!(
            tour.body(),
            ams_api::problem(ams_api::Reason::NotImplemented, &mut attendu).expect("écrivable"),
            "le 501 doit écrire le document de `NotImplemented`"
        );
    }
}

/// **UN DÉFI VÉRIFIÉ DEMANDE À L'APPELANT DE JUGER LA SIGNATURE.**
///
/// La session ne peut pas la juger : elle n'a ni le magasin, ni la clef
/// publique. Elle vérifie le SCEAU, en tire le compte et l'appareil, et passe.
#[test]
fn un_defi_verifie_demande_la_signature_a_l_appelant() {
    let session = une_session_avec_domaine();

    // On obtient d'abord un vrai défi de cette session.
    let champs = champs_vers(b"/v1/sessions/challenge");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(
        &tete,
        br#"{"login":"marc","deviceId":"a1b2"}"#,
        MAINTENANT,
        &mut place,
    );
    let dit = std::string::String::from(std::str::from_utf8(tour.body()).expect("utf8"));
    let defi = dit
        .split_once("\"challenge\":\"")
        .and_then(|(_, reste)| reste.split_once('"'))
        .map(|(texte, _)| std::string::String::from(texte))
        .expect("un défi");

    let corps = std::format!(r#"{{"challenge":"{defi}","signature":"AQID"}}"#);
    let champs = champs_vers(b"/v1/sessions");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session_avec_domaine();
    let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
    assert_eq!(
        tour.next(),
        Next::CheckDevice {
            account: "marc",
            device: "a1b2",
            issued_at_ms: MAINTENANT / 1_000,
            challenge: &defi,
            signature: "AQID",
        }
    );
}

/// **UN DÉFI EXPIRÉ SE DIT DISTINCTEMENT D'UN DÉFI FORGÉ.**
///
/// Le tableau des risques l'exige : une horloge de client qui dérive produirait
/// sinon des échecs que personne ne sait expliquer. Et cela n'apprend rien à qui
/// forge — on n'atteint cette réponse qu'après un sceau valide.
#[test]
fn un_defi_expire_se_distingue_d_un_defi_forge() {
    let session = une_session_avec_domaine();
    let champs = champs_vers(b"/v1/sessions/challenge");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(
        &tete,
        br#"{"login":"marc","deviceId":"a1"}"#,
        MAINTENANT,
        &mut place,
    );
    let dit = std::string::String::from(std::str::from_utf8(tour.body()).expect("utf8"));
    let defi = dit
        .split_once("\"challenge\":\"")
        .and_then(|(_, reste)| reste.split_once('"'))
        .map(|(texte, _)| std::string::String::from(texte))
        .expect("un défi");

    // Soixante secondes plus tard, à la seconde exacte.
    let corps = std::format!(r#"{{"challenge":"{defi}","signature":"AQID"}}"#);
    let champs = champs_vers(b"/v1/sessions");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session_avec_domaine();
    let tour = session.request(
        &tete,
        corps.as_bytes(),
        MAINTENANT + 60 * 1_000_000,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    let document = std::str::from_utf8(tour.body()).expect("utf8");
    assert!(
        document.contains("l'authentification a expiré"),
        "un défi expiré doit se dire : {document}"
    );

    // Un défi forgé, lui, ne dit rien de plus que « irrecevable ».
    let champs = champs_vers(b"/v1/sessions");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session_avec_domaine();
    let tour = session.request(
        &tete,
        br#"{"challenge":"AAAAAAAAAAAAAAAAAAAAAA","signature":"AQID"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    let document = std::str::from_utf8(tour.body()).expect("utf8");
    assert!(
        document.contains("n'est pas recevable"),
        "un défi forgé ne doit rien dire de plus : {document}"
    );
}

/// **TOUT CE QUI N'EST PAS UNE DEMANDE SE REFUSE.**
#[test]
fn les_corps_irrecevables_des_sessions_se_refusent() {
    let session = une_session_avec_domaine();
    for (chemin, corps) in [
        (&b"/v1/sessions/challenge"[..], &b"{}"[..]),
        (&b"/v1/sessions/challenge"[..], br#"{"login":"marc"}"#),
        (&b"/v1/sessions/challenge"[..], br#"{"deviceId":"a1"}"#),
        (
            &b"/v1/sessions/challenge"[..],
            br#"{"login":"","deviceId":"a1"}"#,
        ),
        (
            &b"/v1/sessions/challenge"[..],
            br#"{"login":"marc","inconnu":1}"#,
        ),
        (&b"/v1/sessions/challenge"[..], b"pas du json"),
        (&b"/v1/sessions"[..], &b"{}"[..]),
        (&b"/v1/sessions"[..], br#"{"challenge":"AAAA"}"#),
        (&b"/v1/sessions"[..], br#"{"signature":"AAAA"}"#),
        (&b"/v1/sessions"[..], b"pas du json"),
    ] {
        let champs = champs_vers(chemin);
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps, MAINTENANT, &mut place);
        assert!(
            tour.status().class() >= 4,
            "« {} » sur {} a été accepté",
            std::string::String::from_utf8_lossy(corps),
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// **UN DOMAINE IRRECEVABLE EST IGNORÉ, ET NON TRONQUÉ.**
///
/// Un domaine tronqué donnerait un condensat qu'aucun client ne saurait
/// reproduire : toutes les sessions par clef échoueraient, et rien ne dirait
/// pourquoi. L'ignorer laisse la route répondre `501`, ce qui se comprend.
#[test]
fn un_domaine_irrecevable_est_ignore() {
    let trop_long: std::vec::Vec<u8> = std::vec![b'x'; super::DOMAINE_MAX + 1];
    for domaine in [&b""[..], &trop_long] {
        let session = une_session().avec_domaine(domaine);
        let champs = champs_vers(b"/v1/sessions/challenge");
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        assert_eq!(
            session
                .request(
                    &tete,
                    br#"{"login":"marc","deviceId":"a1"}"#,
                    MAINTENANT,
                    &mut place
                )
                .status(),
            StatusCode::NOT_IMPLEMENTED,
            "domaine de {} octets",
            domaine.len()
        );
    }

    // **ET À LA BORNE EXACTE, CELA PASSE** : une borne inatteignable est mal
    // écrite.
    let juste: std::vec::Vec<u8> = std::vec![b'x'; super::DOMAINE_MAX];
    let session = une_session().avec_domaine(&juste);
    let champs = champs_vers(b"/v1/sessions/challenge");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    assert_eq!(
        session
            .request(
                &tete,
                br#"{"login":"marc","deviceId":"a1"}"#,
                MAINTENANT,
                &mut place
            )
            .status(),
        StatusCode::CREATED
    );
}

/// **UN TAMPON TROP COURT POUR UN DÉFI EST NOTRE FAUTE**, et se dit `500`.
///
/// Toutes les tailles jusqu'à la bonne : c'est ce qui met en jeu chacune des
/// écritures du chemin, plutôt que la première qui échoue. Et rien ne doit
/// paniquer — un tampon trop court est une faute de configuration, pas un
/// effondrement.
#[test]
fn un_tampon_trop_court_pour_un_defi_est_notre_faute() {
    let session = une_session_avec_domaine();
    let champs = champs_vers(b"/v1/sessions/challenge");

    let entier = {
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        session
            .request(
                &tete,
                br#"{"login":"marc","deviceId":"a1"}"#,
                MAINTENANT,
                &mut place,
            )
            .body()
            .len()
    };
    assert!(entier > 0, "un défi doit écrire quelque chose");

    let mut vu_un_cinq_cents = false;
    for taille in 0..PLACE {
        let tete = entete(&champs);
        let mut petit = std::vec![0_u8; taille];
        let tour = session.request(
            &tete,
            br#"{"login":"marc","deviceId":"a1"}"#,
            MAINTENANT,
            &mut petit,
        );
        if tour.status() == StatusCode::INTERNAL_SERVER_ERROR {
            vu_un_cinq_cents = true;
            assert!(
                tour.body().is_empty(),
                "on ne peut plus écrire dans le tampon qui manque"
            );
        }
    }
    assert!(
        vu_un_cinq_cents,
        "aucune taille n'a mis le chemin d'écriture en défaut"
    );
}

/// **UN DÉFI AUX BORNES SE DÉCHIFFRE**, et c'est un défaut réel qui impose cet
/// essai.
///
/// # CE QUE LA PRODUCTION A TROUVÉ ET QUE LES ESSAIS AVAIENT MANQUÉ
///
/// La place où la session déchiffre ce qu'on lui présente valait la taille d'un
/// JETON. Un défi est plus gros — il porte DEUX noms, le compte et l'appareil —
/// et son déchiffrage échouait donc par manque de place : `500` à toute
/// ouverture de session par clef.
///
/// **L'ESSAI DE BOUT EN BOUT NE L'A PAS VU** parce que son compte s'appelle
/// `marie` : le total tombait à trois octets sous la borne. En production, avec
/// un compte de seize caractères, il la dépassait de huit. Un essai qui passe
/// par la longueur de ses données d'épreuve ne prouve rien.
///
/// Celui-ci emploie donc les noms les plus longs que les bornes admettent.
#[test]
fn un_defi_aux_bornes_se_dechiffre() {
    let compte: std::string::String =
        core::iter::repeat_n('c', ams_api::LOGIN_OCTETS_MAX).collect();
    let appareil: std::string::String =
        core::iter::repeat_n('a', ams_api::CHALLENGE_ID_OCTETS_MAX).collect();

    let session = une_session_avec_domaine();
    let corps = std::format!(r#"{{"login":"{compte}","deviceId":"{appareil}"}}"#);
    let champs = champs_vers(b"/v1/sessions/challenge");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::CREATED, "le défi doit s'émettre");
    let dit = std::string::String::from(std::str::from_utf8(tour.body()).expect("utf8"));
    let defi = dit
        .split_once("\"challenge\":\"")
        .and_then(|(_, reste)| reste.split_once('"'))
        .map(|(texte, _)| std::string::String::from(texte))
        .expect("un défi");

    // **ET IL SE RELIT** : c'est ici que la place manquait.
    let reponse = std::format!(r#"{{"challenge":"{defi}","signature":"AQID"}}"#);
    let champs = champs_vers(b"/v1/sessions");
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session_avec_domaine();
    let tour = session.request(&tete, reponse.as_bytes(), MAINTENANT, &mut place);
    assert_eq!(
        tour.next(),
        Next::CheckDevice {
            account: &compte,
            device: &appareil,
            issued_at_ms: MAINTENANT / 1_000,
            challenge: &defi,
            signature: "AQID",
        },
        "un défi aux bornes doit se déchiffrer, et non rendre 500"
    );
}

/// **L'INVITATION ET LA CLEF NE S'ACCEPTENT JAMAIS ÉCHAPPÉES**, contrairement au
/// nom.
///
/// # POURQUOI LA RÈGLE DIFFÈRE D'UN CHAMP À L'AUTRE
///
/// Leur alphabet est celui de §5 de RFC 4648 — lettres, chiffres, tiret et
/// souligné — et **aucun encodeur JSON n'échappe rien de cela**. Une invitation
/// échappée n'est donc jamais l'œuvre d'un client honnête : c'est une écriture
/// de plus pour désigner la même chose, et ce dépôt refuse partout qu'une chose
/// ait deux écritures.
///
/// Le NOM est l'inverse : il porte du texte humain, et beaucoup d'encodeurs y
/// échappent le non-ASCII par défaut. Le refuser aurait fait échouer tout
/// appareil au nom accentué.
#[test]
fn ni_l_invitation_ni_la_clef_ne_s_acceptent_echappees() {
    let invitation = une_invitation("marc", MAINTENANT + HEURE);
    // La MÊME chaîne, écrite deux fois : dans l'invitation chaque `A`
    // devient `\u0041`, et la clef `BAECAwQ` s'écrit `BAECAw\u0051`.
    let cas = [
        std::format!(
            r#"{{"invitation":"{}","publicKey":"BAECAwQ"}}"#,
            invitation.replace('A', "\\u0041")
        ),
        std::format!(r#"{{"invitation":"{invitation}","publicKey":"BAECAw\u0051"}}"#),
    ];
    for corps in &cas {
        let champs = champs_d_enrolement();
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
        assert_eq!(
            tour.status(),
            StatusCode::UNAUTHORIZED,
            "une écriture échappée est passée : {corps}"
        );
        assert_eq!(tour.next(), Next::Respond);
    }
}

/// **L'USAGE DEMANDÉ CHOISIT LE RÔLE QUE LE SERVEUR ANNONCE.**
///
/// Le défi, lui, ne change pas : le rôle n'est pas dans le sceau, il entre dans
/// le CONDENSAT que l'appareil signera. C'est ce qui sépare « ouvrir une boîte »
/// de « approuver un appairage » sans qu'il existe deux sortes de défis.
#[test]
fn l_usage_demande_choisit_le_role_annonce() {
    let session = une_session_avec_domaine();
    for (usage, attendu) in [("session", "ams-session"), ("pairing", "ams-pairing")] {
        let corps = std::format!(r#"{{"login":"marc","deviceId":"a1","purpose":"{usage}"}}"#);
        let champs = champs_vers(b"/v1/sessions/challenge");
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::CREATED, "{usage}");
        let dit = std::str::from_utf8(tour.body()).expect("utf8");
        assert!(
            dit.contains(&std::format!("\"role\":\"{attendu}\"")),
            "usage `{usage}` : {dit}"
        );
    }

    // **LE DÉFI EST LE MÊME DANS LES DEUX CAS**, et c'est voulu : ce qui
    // distingue les deux gestes est la signature, pas le scellé.
    let lire_le_defi = |usage: &str| -> std::string::String {
        let corps = std::format!(r#"{{"login":"marc","deviceId":"a1","purpose":"{usage}"}}"#);
        let champs = champs_vers(b"/v1/sessions/challenge");
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let tour = session.request(&tete, corps.as_bytes(), MAINTENANT, &mut place);
        let dit = std::string::String::from(std::str::from_utf8(tour.body()).expect("utf8"));
        dit.split_once("\"challenge\":\"")
            .and_then(|(_, reste)| reste.split_once('"'))
            .map(|(texte, _)| std::string::String::from(texte))
            .expect("un défi")
    };
    assert_eq!(lire_le_defi("session"), lire_le_defi("pairing"));
}

/// Les paramètres qu'une requête a fait remonter jusqu'à l'appelant.
fn parametres(next: Next<'_>) -> Option<ams_api::Query> {
    match next {
        Next::Serve { query, .. } => Some(query),
        _ => None,
    }
}

/// **LA LISTE DES MESSAGES PREND `before` ET `limit`**, et l'appelant les
/// reçoit déjà lus.
#[test]
fn la_liste_des_messages_recoit_ses_parametres() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(
        b"GET",
        b"/v1/mailboxes/INBOX/messages?before=1201&limit=20",
        porte.as_bytes(),
    );
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert_eq!(
        parametres(tour.next()),
        Some(ams_api::Query {
            before: Some(1201),
            limit: Some(20),
            since: None,
            ..ams_api::Query::default()
        })
    );
    assert!(parametres(Next::Respond).is_none());
}

/// **LES ACTIONS REÇOIVENT `uidValidity`, LE DÉPÔT SES DRAPEAUX ET SA DATE**
/// (0.2.90), déjà lus — `%5C` et `$` passent la ligne de requête —, et rien de
/// cela ne passe là où la ressource ne le prend pas.
#[test]
fn les_actions_recoivent_leurs_parametres() {
    let ecrivain = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    let servie = |methode: &[u8], chemin: &[u8]| {
        let champs = requete(methode, chemin, ecrivain.as_bytes());
        let tete = entete(&champs);
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = session.request(&tete, &[], MAINTENANT, &mut place);
        (tour.status(), parametres(tour.next()))
    };
    let attendue = Some(ams_api::Query {
        uid_validity: Some(1_756_900_000),
        ..ams_api::Query::default()
    });
    for (methode, chemin) in [
        (
            &b"PATCH"[..],
            &b"/v1/mailboxes/INBOX/messages/7?uidValidity=1756900000"[..],
        ),
        (
            b"DELETE",
            b"/v1/mailboxes/INBOX/messages/7?uidValidity=1756900000",
        ),
        (b"POST", b"/v1/mailboxes/INBOX/move?uidValidity=1756900000"),
        (b"POST", b"/v1/mailboxes/INBOX/copy?uidValidity=1756900000"),
    ] {
        assert_eq!(
            servie(methode, chemin),
            (StatusCode::OK, attendue),
            "{}",
            std::string::String::from_utf8_lossy(chemin)
        );
    }
    assert_eq!(
        servie(
            b"POST",
            b"/v1/mailboxes/INBOX/messages?flags=%5CSeen,$Junk&received=1787994511"
        ),
        (
            StatusCode::OK,
            Some(ams_api::Query {
                flags: Some(ams_proto_imap::Flags::SEEN.with(ams_proto_imap::Flags::JUNK)),
                received: Some(1_787_994_511),
                ..ams_api::Query::default()
            })
        )
    );
    for (methode, chemin) in [
        (
            &b"GET"[..],
            &b"/v1/mailboxes/INBOX/messages/7?uidValidity=1"[..],
        ),
        (b"POST", b"/v1/mailboxes/INBOX/messages?uidValidity=1"),
        (b"POST", b"/v1/mailboxes/INBOX/move?flags=%5CSeen"),
        (b"PATCH", b"/v1/mailboxes/INBOX/messages/7?received=1"),
        (
            b"POST",
            b"/v1/mailboxes/INBOX/messages?flags=%5CPasUnDrapeau",
        ),
    ] {
        let (statut, _) = servie(methode, chemin);
        assert_eq!(
            statut,
            StatusCode::BAD_REQUEST,
            "{}",
            std::string::String::from_utf8_lossy(chemin)
        );
    }
}

/// Le statut que rend cette requête, et le type de problème qu'elle écrit.
fn refus_de(methode: &[u8], chemin: &[u8], porte: &[u8]) -> (StatusCode, String) {
    let champs = requete(methode, chemin, porte);
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    (tour.status(), texte(tour.body()))
}

/// **CE QUI N'EST PAS COMPRIS EST REFUSÉ, PAS IGNORÉ** — et le sens d'un
/// paramètre ne se juge qu'APRÈS le jeton : sans lui, un `400` sur une
/// ressource dirait qu'elle existe.
#[test]
fn les_parametres_incompris_ou_hors_de_propos_sont_refuses() {
    let lecteur = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let ecrivain = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    // Une grammaire fautive, où que ce soit.
    let (statut, _) = refus_de(
        b"GET",
        b"/v1/mailboxes/INBOX/messages?limt=10",
        lecteur.as_bytes(),
    );
    assert_eq!(statut, StatusCode::BAD_REQUEST);
    // Un paramètre juste, sur une ressource qui ne le prend pas.
    let (statut, _) = refus_de(b"GET", b"/v1/mailboxes?limit=10", lecteur.as_bytes());
    assert_eq!(statut, StatusCode::BAD_REQUEST);
    // `since` n'est pas pour la liste.
    let (statut, _) = refus_de(
        b"GET",
        b"/v1/mailboxes/INBOX/messages?since=3",
        lecteur.as_bytes(),
    );
    assert_eq!(statut, StatusCode::BAD_REQUEST);
    // Ni pour un dépôt dans la liste.
    let (statut, _) = refus_de(
        b"POST",
        b"/v1/mailboxes/INBOX/messages?limit=3",
        ecrivain.as_bytes(),
    );
    assert_eq!(statut, StatusCode::BAD_REQUEST);
    // **SANS JETON, UN PARAMÈTRE BIEN ÉCRIT N'APPREND RIEN** : 401, pas 400.
    let (statut, _) = refus_de(b"GET", b"/v1/mailboxes?limit=10", b"Bearer rien");
    assert_eq!(statut, StatusCode::UNAUTHORIZED);
    // Et une porte d'entrée n'en prend aucun.
    let (statut, _) = refus_de(b"POST", b"/v1/tokens?limit=1", b"");
    assert_eq!(statut, StatusCode::BAD_REQUEST);
}

/// **LE JOURNAL EXIGE `since`**, prend `limit`, et refuse `before` : une
/// synchronisation incrémentale part de quelque part, et ne se pagine que par
/// son propre curseur.
#[test]
fn le_journal_des_changements_exige_son_point_de_depart() {
    let lecteur = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(
        b"GET",
        b"/v1/mailboxes/INBOX/changes?since=1790000000000&limit=10",
        lecteur.as_bytes(),
    );
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert_eq!(
        parametres(tour.next()),
        Some(ams_api::Query {
            before: None,
            limit: Some(10),
            since: Some(1_790_000_000_000),
            ..ams_api::Query::default()
        })
    );
    for chemin in [
        &b"/v1/mailboxes/INBOX/changes"[..],
        b"/v1/mailboxes/INBOX/changes?limit=10",
        b"/v1/mailboxes/INBOX/changes?since=1&before=5",
    ] {
        let (statut, _) = refus_de(b"GET", chemin, lecteur.as_bytes());
        assert_eq!(
            statut,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(chemin)
        );
    }
}

/// **LE JOURNAL D'AUDIT PREND `limit`, ET RIEN D'AUTRE** : il se lit par la
/// fin, et un curseur qu'il ne sert pas serait ignoré sans le dire.
#[test]
fn le_journal_d_audit_ne_prend_que_limit() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(b"GET", b"/v1/me/audit?limit=7", porte.as_bytes());
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert_eq!(
        parametres(tour.next()),
        Some(ams_api::Query {
            before: None,
            limit: Some(7),
            since: None,
            ..ams_api::Query::default()
        })
    );
    for chemin in [&b"/v1/me/audit?before=3"[..], b"/v1/me/audit?since=3"] {
        let (statut, _) = refus_de(b"GET", chemin, porte.as_bytes());
        assert_eq!(
            statut,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(chemin)
        );
    }
}

/// **LE TITULAIRE D'UNE BOÎTE D'AUTRUI REMONTE JUSQU'À L'APPELANT** — et la
/// session n'en juge pas : c'est la table des délégations qui décide.
#[test]
fn le_titulaire_d_une_boite_d_autrui_remonte() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let champs = requete(
        b"GET",
        b"/v1/accounts/support/mailboxes/INBOX/messages",
        porte.as_bytes(),
    );
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    match tour.next() {
        Next::Serve {
            resource, owner, ..
        } => {
            assert_eq!(resource, Resource::Messages { boite: "INBOX" });
            assert_eq!(owner, Some("support"));
        }
        autre => panic!("on devait servir : {autre:?}"),
    }
}

/// **UN BROUILLON COMMENCE PAR UN MESSAGE, ET SES PIÈCES JOINTES ARRIVENT EN
/// OCTETS** — chacun dans la borne d'un message.
#[test]
fn les_corps_d_un_brouillon_ont_leur_type() {
    let porte = jeton("marc", Scope::one(Area::Submit, Rights::Write));
    let session = une_session();
    let essai = |chemin: &[u8], verbe: &[u8], type_: &[u8], taille: usize| {
        let mut champs = requete(verbe, chemin, porte.as_bytes());
        champs.push((b"content-type", type_));
        let tete = entete(&champs);
        let corps = std::vec![b'x'; taille];
        let mut place = [0_u8; PLACE];
        session
            .request(&tete, &corps, MAINTENANT, &mut place)
            .status()
    };
    let (brouillon, morceau) = (&b"/v1/drafts"[..], &b"/v1/drafts/ab/attachments/1"[..]);
    assert_eq!(
        essai(brouillon, b"POST", b"message/rfc822", 10),
        StatusCode::OK
    );
    assert_eq!(
        essai(brouillon, b"POST", b"application/json", 10),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        essai(
            morceau,
            b"PUT",
            b"application/octet-stream",
            MESSAGE_OCTETS_MAX
        ),
        StatusCode::OK
    );
    assert_eq!(
        essai(morceau, b"PUT", b"application/json", 10),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        essai(
            morceau,
            b"PUT",
            b"application/octet-stream",
            MESSAGE_OCTETS_MAX + 1
        ),
        StatusCode::CONTENT_TOO_LARGE
    );
}

/// **UNE PARTIE DE MESSAGE NE S'EXÉCUTE PAS CHEZ NOUS** : elle part en pièce
/// jointe, sous une politique qui interdit tout.
#[test]
fn une_partie_porte_sa_disposition_et_sa_politique() {
    let champs = super::champs_d_une_piece(b"attachment; filename=\"x.html\"");
    assert_eq!(champs.len(), super::PIECE_MAX);
    assert_eq!(
        champs,
        [
            (
                &b"content-disposition"[..],
                &b"attachment; filename=\"x.html\""[..]
            ),
            (
                &b"content-security-policy"[..],
                &b"default-src 'none'; sandbox"[..]
            ),
        ]
    );
}

// ── `OPTIONS` ET `Allow` ────────────────────────────────────────────────────

/// La valeur d'un champ de la réponse, s'il y est.
fn champ(tour: &super::Turn<'_>, nom: &[u8]) -> Option<std::string::String> {
    tour.fields()
        .find(|(candidat, _)| *candidat == nom)
        .map(|(_, valeur)| std::string::String::from_utf8_lossy(valeur).into_owned())
}

/// Mène une requête et rend le tour.
fn tour_de<'p>(
    methode: &[u8],
    chemin: &[u8],
    porte: &[u8],
    place: &'p mut [u8],
    session: &'p Http,
) -> super::Turn<'p> {
    let champs = requete(methode, chemin, porte);
    let tete = entete(&champs);
    session.request(&tete, &[], MAINTENANT, place)
}

/// **`OPTIONS` SE RÉPOND, ET NE DESCEND PLUS DANS L'APPLICATION.**
///
/// Elle y rendait 501 : `Resource::serves` la laissait passer, et aucun bras du
/// dispatch ne la reconnaissait. Elle rend maintenant 204 avec son `Allow`.
#[test]
fn options_rend_204_et_son_allow() {
    let porte = jeton("marc", Scope::one(Area::Observe, Rights::Read));
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(
        b"OPTIONS",
        b"/v1/health",
        porte.as_bytes(),
        &mut place,
        &session,
    );
    assert_eq!(tour.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        champ(&tour, b"allow").as_deref(),
        Some("GET, HEAD, OPTIONS")
    );
    // §15.3.5 de RFC 9110 : un 204 ne porte JAMAIS de contenu.
    assert!(tour.body().is_empty(), "un 204 ne porte pas de corps");
    assert!(
        champ(&tour, b"content-type").is_none(),
        "un 204 sans corps n'annonce pas de type"
    );
}

/// `Allow` dit ce que la ressource sert, et il change avec elle.
#[test]
fn allow_suit_la_ressource() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    for (chemin, attendu) in [
        (&b"/v1/mailboxes"[..], "GET, HEAD, OPTIONS"),
        (b"/v1/mailboxes/INBOX", "GET, HEAD, PUT, DELETE, OPTIONS"),
        (b"/v1/mailboxes/INBOX/messages", "GET, HEAD, POST, OPTIONS"),
        (b"/v1/mailboxes/INBOX/search", "POST, OPTIONS"),
    ] {
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = tour_de(b"OPTIONS", chemin, porte.as_bytes(), &mut place, &session);
        assert_eq!(tour.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            champ(&tour, b"allow").as_deref(),
            Some(attendu),
            "{}",
            texte(chemin)
        );
    }
}

/// **UN 405 PORTE SON `Allow`**, et §15.5.6 de RFC 9110 en fait une obligation.
///
/// Sans lui, un client sait qu'il s'est trompé mais pas de quoi — et réessaiera
/// le chemin ET le verbe.
#[test]
fn un_405_porte_son_allow() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Write));
    let mut place = [0_u8; PLACE];
    let session = une_session();
    // `/v1/mailboxes` ne se lit que ; un `POST` n'y va pas.
    let tour = tour_de(
        b"POST",
        b"/v1/mailboxes",
        porte.as_bytes(),
        &mut place,
        &session,
    );
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        champ(&tour, b"allow").as_deref(),
        Some("GET, HEAD, OPTIONS")
    );
    // Le document de refus reste du `problem+json`.
    assert!(
        champ(&tour, b"content-type")
            .as_deref()
            .is_some_and(|type_| type_.contains("problem+json")),
        "un refus se dit en problem+json"
    );
    assert!(texte(tour.body()).contains("method-not-allowed"));
}

/// Le 405 d'une PORTE D'ENTRÉE porte son `Allow` aussi.
///
/// `/v1/tokens` n'exige aucune portée, et son verbe se juge tout de même : son
/// refus passe par l'autre branche de `decider`, qui l'oubliait.
#[test]
fn un_405_de_porte_d_entree_porte_son_allow() {
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(b"GET", b"/v1/tokens", b"", &mut place, &session);
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(champ(&tour, b"allow").as_deref(), Some("POST, OPTIONS"));
}

/// **`OPTIONS` NE DEMANDE AUCUN JETON**, et c'est une décision mesurée.
///
/// # ELLE EN EXIGEAIT UN, ET CE REFUS NE PROTÉGEAIT RIEN
///
/// Le motif était : `Allow` dit quelles méthodes existent sur un chemin, et le
/// rendre à un inconnu ferait de ce routeur un annuaire public. Deux mesures ont
/// montré que l'annuaire était déjà ouvert, et que cette réponse-ci n'y ajoute
/// rien — voir `ce_qu_un_inconnu_apprend_et_ce_qu_il_n_apprend_pas` et
/// `l_allow_ne_depend_jamais_de_l_objet`.
///
/// **DÉCOUVRIR N'EST PAS UTILISER.** `OPTIONS` demande ce que l'API fait ; tout
/// le reste lui demande de faire quelque chose. Et c'est ce qui rend possible le
/// sondage préalable de CORS, qui est sans identifiant par définition.
#[test]
fn options_ne_demande_aucun_jeton() {
    for (chemin, attendu) in [
        (&b"/v1/mailboxes"[..], "GET, HEAD, OPTIONS"),
        (b"/v1/health", "GET, HEAD, OPTIONS"),
        (b"/v1/accounts/ada", "GET, HEAD, PUT, DELETE, OPTIONS"),
        (b"/v1/tokens", "POST, OPTIONS"),
    ] {
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = tour_de(b"OPTIONS", chemin, b"", &mut place, &session);
        assert_eq!(
            tour.status(),
            StatusCode::NO_CONTENT,
            "{} : OPTIONS répond sans jeton",
            texte(chemin)
        );
        assert_eq!(champ(&tour, b"allow").as_deref(), Some(attendu));
        assert!(tour.body().is_empty(), "un 204 ne porte pas de corps");
    }
}

/// `OPTIONS` sur une porte d'entrée n'exige rien, et rend son `Allow`.
#[test]
fn options_sur_une_porte_d_entree_passe_sans_jeton() {
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(b"OPTIONS", b"/v1/tokens", b"", &mut place, &session);
    assert_eq!(tour.status(), StatusCode::NO_CONTENT);
    assert_eq!(champ(&tour, b"allow").as_deref(), Some("POST, OPTIONS"));
}

/// `OPTIONS` sur un chemin qui n'existe pas rend 404, et non 204.
///
/// §9.3.7 ne s'applique qu'aux ressources QUI EXISTENT ; répondre 204 sur un
/// chemin inconnu dirait qu'il existe.
#[test]
fn options_sur_un_chemin_inconnu_rend_404() {
    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(
        b"OPTIONS",
        b"/v1/inconnu",
        porte.as_bytes(),
        &mut place,
        &session,
    );
    assert_eq!(tour.status(), StatusCode::NOT_FOUND);
    assert!(champ(&tour, b"allow").is_none());
}

/// **LES ACCESSEURS QUE LES CONDUCTEURS LISENT**, éprouvés ici.
///
/// # POURQUOI CET ESSAI EXISTE
///
/// `Turn::fields` n'était lu par AUCUN code de production : les deux conducteurs
/// rebâtissaient leur liste, et celui d'HTTP/2 écrivait `PROBLEM_MEDIA_TYPE` pour
/// toute réponse. Un `204` d'`OPTIONS` partait donc avec un `content-type` qui ne
/// décrivait rien, et l'`Allow` ne partait pas du tout — alors que les essais de
/// cette session, qui lisaient `fields`, passaient.
///
/// `media` et `allow` sont ce que les conducteurs lisent désormais. Les éprouver
/// ici, c'est éprouver ce qui part sur le fil.
#[test]
fn le_tour_dit_son_type_et_son_allow() {
    let porte = jeton("marc", Scope::one(Area::Observe, Rights::Read));
    let mut place = [0_u8; PLACE];
    let session = une_session();

    // La réponse à `OPTIONS` : un `Allow`, et AUCUN type.
    let tour = tour_de(
        b"OPTIONS",
        b"/v1/health",
        porte.as_bytes(),
        &mut place,
        &session,
    );
    assert_eq!(tour.allow(), b"GET, HEAD, OPTIONS");
    assert_eq!(tour.media(), "", "un 204 sans corps n'annonce pas de type");

    // Un refus de méthode : les deux.
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(
        b"POST",
        b"/v1/health",
        porte.as_bytes(),
        &mut place,
        &session,
    );
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(tour.allow(), b"GET, HEAD, OPTIONS");
    assert_eq!(tour.media(), super::PROBLEM_MEDIA_TYPE);

    // Un refus ordinaire : un type, et pas d'`Allow`.
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(b"GET", b"/v1/health", b"", &mut place, &session);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tour.media(), super::PROBLEM_MEDIA_TYPE);
    assert!(
        tour.allow().is_empty(),
        "un refus d'autorisation ne dit pas ce que la ressource sert"
    );
}

/// **LE TAMPON TROP COURT GARDE L'`Allow`**, et perd le document.
///
/// Un refus dont le corps ne tient pas part tout de même avec son code et son
/// en-tête : c'est ce qui reste utile. Le même repli que `refus`, qui rend le
/// code seul.
#[test]
fn un_405_sans_place_pour_son_document_garde_son_allow() {
    let resource = ams_api::Resource::Health;
    // De quoi écrire l'`Allow`, et rien de plus : le document ne tient pas.
    let mut place = [0_u8; ams_api::ALLOW_OCTETS_MAX];
    let tour = super::methode_refusee(b"", resource, &mut place);
    assert_eq!(tour.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(tour.allow(), b"GET, HEAD, OPTIONS");
    assert!(tour.body().is_empty(), "le document n'a pas tenu");
    assert_eq!(tour.media(), "", "sans corps, aucun type n'est annoncé");
}

/// Et l'`Allow` lui-même s'arrête sur une méthode entière quand la place manque.
#[test]
fn un_allow_sans_place_ne_coupe_pas_un_nom() {
    let resource = ams_api::Resource::Health;
    let mut place = [0_u8; 4];
    let tour = super::methode_refusee(b"", resource, &mut place);
    assert_eq!(tour.allow(), b"GET", "seule la première méthode tient");
}

/// **CE QU'UN INCONNU APPREND DÉJÀ, SANS AUCUN JETON** — et ce qu'il n'apprend
/// pas.
///
/// # CET ESSAI FIXE DEUX PROPRIÉTÉS DE SÉCURITÉ, ET IL A CORRIGÉ UNE ERREUR
///
/// Il a été écrit le 2026-10-09 pour répondre à une question : exiger un jeton
/// pour `OPTIONS` protège-t-il quelque chose ? La mesure dit non, et dit pourquoi.
///
/// **CE QUI EST DÉJÀ PUBLIC : LA LISTE DES GABARITS.** Un chemin qui existe rend
/// `401`, un chemin inventé rend `404` — sans jeton, et pour tout verbe qui n'est
/// pas `OPTIONS`. La surface des routes est donc énumérable par n'importe qui,
/// aujourd'hui, et le document OpenAPI la publie désormais de toute façon.
///
/// **C'EST CE CONSTAT QUI A OUVERT `OPTIONS` SANS JETON** : refuser de dire ce
/// qu'une ressource sert ne cachait rien que ces deux codes ne disent déjà. Elle
/// rend donc `204` ici, et `404` sur un gabarit inventé — jamais `204` sur un
/// chemin qui n'existe pas, ce qui dirait qu'il existe.
///
/// **CE QUI RESTE CACHÉ : L'EXISTENCE D'UN OBJET.** `/v1/accounts/<n'importe
/// quoi>` rend `401` que le compte existe ou non. C'est le secret que la tranche
/// du `405` protège, et c'est celui-là qu'il ne faut jamais perdre.
#[test]
fn ce_qu_un_inconnu_apprend_et_ce_qu_il_n_apprend_pas() {
    // Un gabarit qui existe : `401`, et non `404`. Le verbe n'y change rien.
    for chemin in [
        &b"/v1/health"[..],
        b"/v1/mailboxes",
        b"/v1/accounts/ada",
        b"/v1/me/audit",
    ] {
        // **`OPTIONS` EST À PART** : elle répond, puisqu'elle ne dit rien de
        // plus que le gabarit. Tout le reste demande un jeton.
        for methode in [&b"GET"[..], b"PATCH", b"DELETE"] {
            let mut place = [0_u8; PLACE];
            let session = une_session();
            let tour = tour_de(methode, chemin, b"", &mut place, &session);
            assert_eq!(
                tour.status(),
                StatusCode::UNAUTHORIZED,
                "{} {} : un gabarit connu rend 401",
                texte(methode),
                texte(chemin)
            );
        }
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = tour_de(b"OPTIONS", chemin, b"", &mut place, &session);
        assert_eq!(
            tour.status(),
            StatusCode::NO_CONTENT,
            "{} : OPTIONS répond sans jeton",
            texte(chemin)
        );
    }

    // Un gabarit inventé : `404`, sans jeton, pour tout verbe.
    for chemin in [
        &b"/v1/inconnu"[..],
        b"/v1/mailboxes/INBOX/zzz",
        b"/v1/accounts/ada/zzz",
        b"/v2/health",
    ] {
        for methode in [&b"GET"[..], b"OPTIONS", b"PATCH"] {
            let mut place = [0_u8; PLACE];
            let session = une_session();
            let tour = tour_de(methode, chemin, b"", &mut place, &session);
            assert_eq!(
                tour.status(),
                StatusCode::NOT_FOUND,
                "{} {} : un gabarit inventé rend 404",
                texte(methode),
                texte(chemin)
            );
        }
    }
}

/// **L'`Allow` NE DÉPEND QUE DU GABARIT, JAMAIS DE L'OBJET.**
///
/// # C'EST CETTE PROPRIÉTÉ QUI REND `OPTIONS` ANODINE
///
/// `Resource::allowed` est un `match` sur la VARIANTE, et rien d'autre : il ne
/// consulte aucun magasin. Deux boîtes, l'une plausible et l'autre absurde,
/// obtiennent donc le même `Allow`.
///
/// **LE JOUR OÙ CELA CESSERAIT D'ÊTRE VRAI**, `OPTIONS` deviendrait un oracle
/// d'existence : une boîte en lecture seule qui n'annoncerait pas `PUT` dirait,
/// à qui sait lire, qu'elle existe et comment. Cet essai est ce qui l'empêche.
#[test]
fn l_allow_ne_depend_jamais_de_l_objet() {
    for (plausible, absurde) in [
        (
            ams_api::Resource::Mailbox { boite: "INBOX" },
            ams_api::Resource::Mailbox {
                boite: "n-existe-pas",
            },
        ),
        (
            ams_api::Resource::Account { compte: "ada" },
            ams_api::Resource::Account {
                compte: "fantome-total",
            },
        ),
        (
            ams_api::Resource::Draft { id: "br" },
            ams_api::Resource::Draft { id: "zzzz" },
        ),
    ] {
        let mut un = [0_u8; ams_api::ALLOW_OCTETS_MAX];
        let mut autre = [0_u8; ams_api::ALLOW_OCTETS_MAX];
        assert_eq!(
            plausible.allow(&mut un),
            absurde.allow(&mut autre),
            "l'`Allow` distingue deux objets : c'est un oracle d'existence"
        );
    }
}

// ── LE DOCUMENT OPENAPI ─────────────────────────────────────────────────────

/// **LE DOCUMENT SE REND SANS JETON**, et c'est de la découverte, non de l'usage.
///
/// # DÉCOUVRIR N'EST PAS UTILISER
///
/// Ce document décrit l'API comme un PRODUIT : les mêmes chemins pour tout
/// appelant, quelle que soit l'installation. Il ne nomme aucun compte, aucune
/// boîte, aucun domaine, aucun réglage. Et ce qu'il publie — la liste des
/// gabarits — est déjà énumérable sans jeton, par le seul écart entre `401` et
/// `404` (voir `ce_qu_un_inconnu_apprend_et_ce_qu_il_n_apprend_pas`).
#[test]
fn le_document_openapi_se_rend_sans_jeton() {
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(b"GET", b"/v1/openapi.json", b"", &mut place, &session);
    assert_eq!(tour.status(), StatusCode::OK);
    assert_eq!(tour.media(), "application/json");
    assert!(
        tour.body().starts_with(b"{\n  \"openapi\": \"3.1.0\""),
        "le corps n'est pas le document"
    );
    assert!(
        tour.body().len() > 100_000,
        "le document fait {} octets",
        tour.body().len()
    );
    // Il se décrit lui-même.
    assert!(
        core::str::from_utf8(tour.body())
            .expect("de l'UTF-8")
            .contains("\"/v1/openapi.json\""),
        "le document ne se décrit pas"
    );
}

/// **L'`ETag` EST LA VERSION**, et un client qui l'a déjà obtient un `304`.
///
/// C'est ce qui rend tenable une route sans jeton : un outil OpenAPI met le
/// document en cache, et sa relecture coûte alors quelques octets au lieu de
/// deux cent dix kibioctets.
#[test]
fn le_document_se_valide_par_son_etag() {
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = tour_de(b"GET", b"/v1/openapi.json", b"", &mut place, &session);
    let etiquette = champ(&tour, b"etag").expect("un `ETag`");
    assert_eq!(
        etiquette,
        std::format!("\"{}\"", env!("CARGO_PKG_VERSION")),
        "l'`ETag` devrait être la version, entre guillemets"
    );

    // Le même `ETag` présenté : `304`, sans corps et sans type.
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/openapi.json"[..]),
        (&b"if-none-match"[..], etiquette.as_bytes()),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::NOT_MODIFIED);
    assert!(tour.body().is_empty(), "un 304 ne porte pas de corps");
    assert_eq!(tour.media(), "", "un 304 n'annonce pas de type");
    assert_eq!(champ(&tour, b"etag").as_deref(), Some(etiquette.as_str()));
}

/// Un `ETag` qui ne correspond pas rend le document entier.
#[test]
fn un_etag_perime_rend_le_document() {
    let champs = std::vec![
        (&b":method"[..], &b"GET"[..]),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"exemple.fr"[..]),
        (&b":path"[..], &b"/v1/openapi.json"[..]),
        (&b"if-none-match"[..], &b"\"0.0.1\""[..]),
    ];
    let tete = entete(&champs);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&tete, &[], MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::OK);
    assert!(!tour.body().is_empty());
}

/// Le document ne se lit que par `GET` et `HEAD`, et son `405` porte l'`Allow`.
#[test]
fn le_document_ne_s_ecrit_pas() {
    for methode in [&b"POST"[..], b"PUT", b"DELETE", b"PATCH"] {
        let mut place = [0_u8; PLACE];
        let session = une_session();
        let tour = tour_de(methode, b"/v1/openapi.json", b"", &mut place, &session);
        assert_eq!(
            tour.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{} devrait être refusée",
            texte(methode)
        );
        assert_eq!(
            champ(&tour, b"allow").as_deref(),
            Some("GET, HEAD, OPTIONS")
        );
    }
}

/// **UN JETON JUSTE NE SE DEVINE PAS À UNE REQUÊTE MAL FAITE** : tout ce qu'on
/// refuse après le sceau ne part que si la session du porteur est admise. Un
/// jeton faux, lui, lit `401` quoi qu'il demande.
#[test]
fn ce_qui_se_refuse_a_un_porteur_attend_que_sa_session_soit_admise() {
    let portee = Scope::one(Area::Mail, Rights::Write);
    let porte = jeton("marc", portee);
    for (methode, chemin, type_du_corps, status) in [
        (
            &b"DELETE"[..],
            &b"/v1/mailboxes"[..],
            &b"application/json"[..],
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            b"POST",
            b"/v1/mailboxes/INBOX/messages",
            b"text/html",
            StatusCode::BAD_REQUEST,
        ),
        (
            b"GET",
            b"/v1/mailboxes?before=3",
            b"application/json",
            StatusCode::BAD_REQUEST,
        ),
        (
            b"GET",
            b"/v1/accounts",
            b"application/json",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let session = une_session();
        let corps: &[u8] = if methode == b"POST" { b"{}" } else { b"" };
        let mut champs = requete(methode, chemin, porte.as_bytes());
        champs.push((&b"content-type"[..], type_du_corps));
        let mut place = [0_u8; PLACE];
        let tour = session.request(&entete(&champs), corps, MAINTENANT, &mut place);
        assert_eq!(tour.status(), status);
        assert_eq!(
            tour.next(),
            Next::RespondTo {
                account: "marc",
                nonce: IDENTIFIANT,
                scope: portee,
            }
        );

        let mut champs = requete(methode, chemin, b"Bearer un-jeton-faux");
        champs.push((&b"content-type"[..], type_du_corps));
        let mut place = [0_u8; PLACE];
        let tour = session.request(&entete(&champs), corps, MAINTENANT, &mut place);
        assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(tour.next(), Next::Respond);
    }
}

/// **QUAND AUCUN COMPTE NE S'OUVRE, TOUTES LES PORTES SANS JETON RENDENT LE
/// MÊME `503`**, que l'invitation soit juste ou fausse ; ce qui ne demande pas
/// de compte, et un jeton déjà frappé, restent ce qu'ils étaient.
#[test]
fn quand_rien_ne_s_ouvre_les_portes_le_disent_avant_de_lire() {
    let session = une_session();
    let invitation = std::format!(
        r#"{{"invitation":"{}","publicKey":"BAECAwQ"}}"#,
        une_invitation("marc", MAINTENANT + HEURE)
    );
    let mut vus = std::vec::Vec::new();
    for (chemin, corps) in [
        (&b"/v1/devices"[..], invitation.as_str()),
        (b"/v1/devices", r#"{"invitation":"x","publicKey":"AA"}"#),
        (b"/v1/tokens", r#"{"login":"marc","password":"x"}"#),
        (b"/v1/sessions", r#"{"challenge":"x","signature":"y"}"#),
        (b"/v1/sessions/challenge", "{"),
    ] {
        let mut champs = champs_d_enrolement();
        champs[3].1 = chemin;
        let mut place = [0_u8; PLACE];
        let tour = session.request_when(
            false,
            &entete(&champs),
            corps.as_bytes(),
            MAINTENANT,
            &mut place,
        );
        assert_eq!(tour.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(tour.next(), Next::Respond);
        vus.push(texte(tour.body()));
    }
    vus.dedup();
    assert_eq!(vus.len(), 1, "{vus:?}");

    let porte = jeton("marc", Scope::one(Area::Mail, Rights::Read));
    for (chemin, status) in [
        (&b"/v1/mailboxes"[..], StatusCode::OK),
        (b"/v1/openapi.json", StatusCode::OK),
        (b"/v1/tokens", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let champs = requete(b"GET", chemin, porte.as_bytes());
        let mut place = [0_u8; PLACE];
        let tour = session.request_when(false, &entete(&champs), b"", MAINTENANT, &mut place);
        assert_eq!(tour.status(), status);
    }
}
