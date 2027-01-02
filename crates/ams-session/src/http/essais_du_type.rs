// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le `Content-Type` de chaque réponse que la session écrit.
//!
//! # POURQUOI UN FICHIER À PART
//!
//! La réponse au défi (`POST /v1/sessions/challenge`) partait sans type : c'était
//! le seul tour à corps que la session écrivait sans le poser, et aucun essai ne
//! regardait le type d'une réponse réussie. Ces essais-ci le regardent pour
//! chaque famille de réponse, puis pour toutes les routes du catalogue.

use std::string::String;
use std::vec::Vec;

use ams_api::{Area, CATALOGUE, JSON_MEDIA_TYPE, Key, PROBLEM_MEDIA_TYPE, Rights, Scope, Token};
use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};

use super::{Http, Next, SCRATCH_OCTETS_MIN, Turn, type_annonce};

/// Une clé de scellement d'essai.
const CLEF: &[u8; 32] = b"une clef de trente-deux octets!!";

/// Un instant commode.
const MAINTENANT: u64 = 1_700_000_000_000_000;

/// Une heure, en microsecondes.
const HEURE: u64 = 3_600 * 1_000_000;

/// Le tampon de travail.
const PLACE: usize = SCRATCH_OCTETS_MIN + 4_096;

/// La session d'essai, avec un domaine : sans lui, le défi rendrait `501`.
fn une_session() -> Http {
    Http::new(Key::new(CLEF).expect("trente-deux octets"), HEURE)
        .expect("une durée licite")
        .avec_domaine(b"mail.example.com")
}

/// Un jeton qui ouvre TOUT, pour atteindre chaque route jusqu'à l'application.
fn jeton_total() -> String {
    let scope = Area::TOUS.into_iter().fold(Scope::none(), |portee, area| {
        portee.with(area, Rights::Write)
    });
    let mut place = [0_u8; ams_api::ENCODED_OCTETS_MAX];
    let ecrit = ams_api::issue(
        &Key::new(CLEF).expect("trente-deux octets"),
        &Token {
            login: "ada",
            scope,
            expiry: MAINTENANT + HEURE,
            nonce: 7,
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

/// Les champs d'une requête : un verbe, un chemin, un jeton éventuel, et le
/// type JSON si un corps suit.
fn champs<'a>(
    methode: &'a [u8],
    chemin: &'a [u8],
    porte: Option<&'a [u8]>,
    avec_corps: bool,
) -> Vec<(&'a [u8], &'a [u8])> {
    let mut champs = std::vec![
        (&b":method"[..], methode),
        (&b":scheme"[..], &b"https"[..]),
        (&b":authority"[..], &b"mail.example.com"[..]),
        (&b":path"[..], chemin),
    ];
    if let Some(porte) = porte {
        champs.push((&b"authorization"[..], porte));
    }
    if avec_corps {
        champs.push((&b"content-type"[..], &b"application/json"[..]));
    }
    champs
}

/// La valeur du champ `content-type` du tour, s'il y est.
fn type_du_tour(tour: &Turn<'_>) -> Option<String> {
    tour.fields()
        .find(|(nom, _)| *nom == b"content-type")
        .map(|(_, valeur)| String::from_utf8_lossy(valeur).into_owned())
}

/// **LA RÈGLE, VÉRIFIÉE SUR UN TOUR** : sans corps aucun type ; avec un corps,
/// `application/problem+json` pour une faute et `application/json` sinon. Et le
/// champ écrit est celui que [`Turn::media`] rend aux conducteurs.
fn verifier(tour: &Turn<'_>, contexte: &str) {
    let ecrit = type_du_tour(tour);
    assert_eq!(
        ecrit.as_deref().unwrap_or_default(),
        tour.media(),
        "{contexte} : le champ écrit et le type rendu aux conducteurs diffèrent"
    );
    if tour.body().is_empty() {
        assert_eq!(
            ecrit, None,
            "{contexte} : un tour sans corps n'annonce pas de type"
        );
        return;
    }
    let attendu = match tour.status().class() >= 4 {
        true => PROBLEM_MEDIA_TYPE,
        false => JSON_MEDIA_TYPE,
    };
    assert_eq!(
        ecrit.as_deref(),
        Some(attendu),
        "{contexte} : statut {}",
        tour.status().value()
    );
}

/// **LE DÉFI EST UN DOCUMENT JSON, ET IL LE DIT** — le défaut relevé le
/// 2026-12-24, que le client d'Air tolérait.
#[test]
fn le_defi_porte_son_type() {
    let champs = champs(b"POST", b"/v1/sessions/challenge", None, true);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(
        &entete(&champs),
        br#"{"login":"ada","deviceId":"appareil"}"#,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::CREATED);
    assert_eq!(tour.next(), Next::Respond);
    assert_eq!(type_du_tour(&tour).as_deref(), Some(JSON_MEDIA_TYPE));
    assert_eq!(tour.media(), JSON_MEDIA_TYPE);
}

/// Un succès JSON : le jeton d'un échange d'identifiants.
#[test]
fn un_jeton_emis_porte_son_type() {
    let session = une_session();
    let mut place = [0_u8; PLACE];
    let tour = session.on_credentials(
        true,
        "ada",
        Scope::one(Area::Mail, Rights::Read),
        7,
        MAINTENANT,
        &mut place,
    );
    assert_eq!(tour.status(), StatusCode::CREATED);
    assert_eq!(tour.media(), JSON_MEDIA_TYPE);
    verifier(&tour, "jeton émis");
}

/// **UN REFUS D'IDENTIFIANTS EST UN DOCUMENT DE FAUTE**, et non un JSON
/// ordinaire : les conducteurs lui donnaient le type d'un jeton.
#[test]
fn un_refus_d_identifiants_porte_le_type_d_une_faute() {
    let session = une_session();
    let mut place = [0_u8; PLACE];
    let tour = session.on_credentials(false, "ada", Scope::none(), 7, MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tour.media(), PROBLEM_MEDIA_TYPE);
    verifier(&tour, "refus d'identifiants");
}

/// Une faute : un chemin inconnu rend un document de faute, typé comme tel.
#[test]
fn une_faute_porte_le_type_d_une_faute() {
    let champs = champs(b"GET", b"/v1/inconnu", None, false);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&entete(&champs), b"", MAINTENANT, &mut place);
    assert!(tour.status().class() >= 4);
    assert_eq!(type_du_tour(&tour).as_deref(), Some(PROBLEM_MEDIA_TYPE));
}

/// Une réponse vide : `OPTIONS` rend `204`, et aucun type.
#[test]
fn une_reponse_vide_n_annonce_aucun_type() {
    let champs = champs(b"OPTIONS", b"/v1/health", None, false);
    let mut place = [0_u8; PLACE];
    let session = une_session();
    let tour = session.request(&entete(&champs), b"", MAINTENANT, &mut place);
    assert_eq!(tour.status(), StatusCode::NO_CONTENT);
    assert!(tour.body().is_empty());
    assert_eq!(type_du_tour(&tour), None);
}

/// **LA RÈGLE DU FIL**, celle que les deux composeurs appliquent.
#[test]
fn le_type_annonce_suit_le_corps() {
    // Sans corps, rien — même si un type était déclaré (un `204` d'effacement).
    assert_eq!(
        type_annonce(StatusCode::NO_CONTENT, PROBLEM_MEDIA_TYPE, b""),
        ""
    );
    assert_eq!(type_annonce(StatusCode::OK, JSON_MEDIA_TYPE, b""), "");
    // Un type déclaré se garde : une partie de message porte le sien.
    assert_eq!(
        type_annonce(StatusCode::OK, "text/plain; charset=utf-8", b"x"),
        "text/plain; charset=utf-8"
    );
    // Un corps que personne n'a typé est un document de cette API.
    assert_eq!(
        type_annonce(StatusCode::CREATED, "", b"{}"),
        JSON_MEDIA_TYPE
    );
    assert_eq!(
        type_annonce(StatusCode::BAD_REQUEST, "", b"{}"),
        PROBLEM_MEDIA_TYPE
    );
    assert_eq!(
        type_annonce(StatusCode::INTERNAL_SERVER_ERROR, "", b"{}"),
        PROBLEM_MEDIA_TYPE
    );
}

/// Les valeurs qu'on met à la place des paramètres de gabarit, par nom — les
/// mêmes témoins que l'essai du catalogue d'`ams-api`.
const TEMOINS: [(&str, &str); 8] = [
    ("boite", "INBOX"),
    ("uid", "1"),
    ("n", "1"),
    ("partie", "1.2"),
    ("id", "br"),
    ("compte", "ada"),
    ("delegue", "bob"),
    ("source", "198.51.100.7"),
];

/// Le témoin d'un paramètre. **UN TABLEAU ET NON UN `match`** : un bras de
/// repli que rien n'atteint serait une région non couverte.
fn temoin(nom: &str) -> &'static str {
    TEMOINS
        .iter()
        .find(|(candidat, _)| *candidat == nom)
        .map(|(_, valeur)| *valeur)
        .expect("le gabarit porte un paramètre sans témoin")
}

/// Instancie un gabarit : chaque `{nom}` devient son témoin.
fn concret(gabarit: &str) -> String {
    let mut sortie = String::new();
    let mut reste = gabarit;
    while let Some(debut) = reste.find('{') {
        sortie.push_str(reste.get(..debut).unwrap_or_default());
        let apres = reste.get(debut.saturating_add(1)..).unwrap_or_default();
        let fin = apres.find('}').expect("une accolade ouverte se ferme");
        sortie.push_str(temoin(apres.get(..fin).unwrap_or_default()));
        reste = apres.get(fin.saturating_add(1)..).unwrap_or_default();
    }
    sortie.push_str(reste);
    sortie
}

/// **TOUTES LES ROUTES DU CATALOGUE, TOUS LES VERBES, AVEC ET SANS JETON.**
///
/// Le catalogue est la table de routage rendue énumérable, et un essai d'`ams-api`
/// exige qu'il la couvre entière : une route ajoutée y entre, donc ici. Chaque
/// tour que la session rend obéit à la règle — y compris ceux qui descendent
/// dans l'application (`Serve`, `Check*`, `Enrol`), qui ne portent ni corps ni
/// type : c'est l'application qui écrira le corps, et le composeur qui décidera
/// du type par [`type_annonce`].
///
/// Le corps présenté est `{}` : il ne sert aucune route, et c'est voulu — il
/// fait passer chaque porte par ses refus, qui sont des documents de faute.
#[test]
fn chaque_route_du_catalogue_annonce_le_bon_type() {
    let porte = jeton_total();
    let session = une_session();
    let mut vus = 0_usize;
    for entree in CATALOGUE {
        let chemin = concret(entree.gabarit);
        for methode in [
            &b"GET"[..],
            b"HEAD",
            b"POST",
            b"PUT",
            b"PATCH",
            b"DELETE",
            b"OPTIONS",
        ] {
            let avec_corps = matches!(methode, b"POST" | b"PUT" | b"PATCH");
            let corps: &[u8] = if avec_corps { b"{}" } else { b"" };
            for jeton in [None, Some(porte.as_bytes())] {
                let champs = champs(methode, chemin.as_bytes(), jeton, avec_corps);
                let mut place = [0_u8; PLACE];
                let tour = session.request(&entete(&champs), corps, MAINTENANT, &mut place);
                let contexte = std::format!(
                    "{} {chemin} ({})",
                    String::from_utf8_lossy(methode),
                    if jeton.is_some() {
                        "avec jeton"
                    } else {
                        "sans jeton"
                    }
                );
                verifier(&tour, &contexte);
                vus = vus.saturating_add(1);
            }
        }
    }
    // Le catalogue n'est pas vide, et chaque route a été vue sous chaque forme.
    assert_eq!(vus, CATALOGUE.len().saturating_mul(14));
}
