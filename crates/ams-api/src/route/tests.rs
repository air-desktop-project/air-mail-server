// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que cette API met à disposition, et ce qu'il faut pour y accéder.

use ams_proto_http::Method;

use super::{Resource, resolve};
use crate::error::Reason;
use crate::scope::{Area, Rights, Scope};

/// Un tampon confortable.
const PLACE: usize = 1_024;

/// Résout, et rend tout ce que le routage a décidé.
fn resolu(method: Method, chemin: &[u8]) -> Result<super::Resolved<'static>, Reason> {
    // La sortie survit à l'appel : on la fuit exprès, pour que les emprunts
    // rendus vivent aussi longtemps que le test.
    let place = std::boxed::Box::leak(std::boxed::Box::new([0_u8; PLACE]));
    resolve(method, chemin, place).map_err(|e| e.reason())
}

/// Résout, et rend la ressource.
fn ou(method: Method, chemin: &[u8]) -> Result<Resource<'static>, Reason> {
    resolu(method, chemin).map(|resolu| resolu.resource)
}

/// Chaque ressource se désigne par son chemin.
#[test]
fn chaque_ressource_se_designe() {
    let cas: [(Method, &[u8], Resource<'_>); 49] = [
        (
            Method::Delete,
            b"/v1/accounts/marie/devices",
            Resource::AccountDevices { compte: "marie" },
        ),
        (
            Method::Delete,
            b"/v1/accounts/marie/devices/a1b2",
            Resource::AccountDevice {
                compte: "marie",
                id: "a1b2",
            },
        ),
        (Method::Post, b"/v1/tokens", Resource::Tokens),
        (Method::Get, b"/v1/me/audit", Resource::OwnAudit),
        (Method::Put, b"/v1/me/vacation", Resource::OwnVacation),
        (
            Method::Delete,
            b"/v1/me/forwarding",
            Resource::OwnForwarding,
        ),
        (Method::Get, b"/v1/me/followups", Resource::OwnFollowups),
        (
            Method::Put,
            b"/v1/accounts/marie/vacation",
            Resource::AccountVacation { compte: "marie" },
        ),
        (
            Method::Get,
            b"/v1/accounts/marie/forwarding",
            Resource::AccountForwarding { compte: "marie" },
        ),
        (
            Method::Get,
            b"/v1/accounts/marie/followups",
            Resource::AccountFollowups { compte: "marie" },
        ),
        (
            Method::Get,
            b"/v1/accounts/marie/audit",
            Resource::AccountAudit { compte: "marie" },
        ),
        (Method::Post, b"/v1/sessions", Resource::Sessions),
        (
            Method::Post,
            b"/v1/sessions/challenge",
            Resource::SessionChallenge,
        ),
        (Method::Post, b"/v1/devices", Resource::Devices),
        (Method::Post, b"/v1/invitations", Resource::Invitations),
        (Method::Put, b"/v1/me/password", Resource::OwnPassword),
        (Method::Get, b"/v1/me/devices", Resource::OwnDevices),
        (Method::Put, b"/v1/me/push", Resource::OwnPush),
        (
            Method::Delete,
            b"/v1/me/devices/a1b2c3",
            Resource::OwnDevice { id: "a1b2c3" },
        ),
        (
            Method::Get,
            b"/v1/me/app-passwords",
            Resource::OwnAppPasswords,
        ),
        (
            Method::Delete,
            b"/v1/me/app-passwords/0123456789abcdef",
            Resource::OwnAppPassword {
                id: "0123456789abcdef",
            },
        ),
        (
            Method::Delete,
            b"/v1/tokens/current",
            Resource::CurrentToken,
        ),
        (Method::Get, b"/v1/mailboxes", Resource::Mailboxes),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX",
            Resource::Mailbox { boite: "INBOX" },
        ),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX/messages",
            Resource::Messages { boite: "INBOX" },
        ),
        (
            Method::Post,
            b"/v1/mailboxes/INBOX/messages",
            Resource::Messages { boite: "INBOX" },
        ),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX/messages/12",
            Resource::Message {
                boite: "INBOX",
                uid: 12,
            },
        ),
        (
            Method::Patch,
            b"/v1/mailboxes/INBOX/messages/12",
            Resource::Message {
                boite: "INBOX",
                uid: 12,
            },
        ),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX/messages/12/raw",
            Resource::MessageRaw {
                boite: "INBOX",
                uid: 12,
            },
        ),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX/messages/12/parts/1.2",
            Resource::MessagePart {
                boite: "INBOX",
                uid: 12,
                partie: "1.2",
            },
        ),
        (
            Method::Post,
            b"/v1/mailboxes/INBOX/search",
            Resource::Search { boite: "INBOX" },
        ),
        (
            Method::Get,
            b"/v1/mailboxes/INBOX/changes",
            Resource::Changes { boite: "INBOX" },
        ),
        (
            Method::Post,
            b"/v1/mailboxes/INBOX/copy",
            Resource::Copy { boite: "INBOX" },
        ),
        (
            Method::Post,
            b"/v1/mailboxes/INBOX/move",
            Resource::Move { boite: "INBOX" },
        ),
        (Method::Get, b"/v1/accounts", Resource::Accounts),
        (Method::Post, b"/v1/accounts", Resource::Accounts),
        (
            Method::Get,
            b"/v1/accounts/marc",
            Resource::Account { compte: "marc" },
        ),
        (
            Method::Put,
            b"/v1/accounts/marc/password",
            Resource::AccountPassword { compte: "marc" },
        ),
        (
            Method::Get,
            b"/v1/accounts/marc/addresses",
            Resource::AccountAddresses { compte: "marc" },
        ),
        (Method::Get, b"/v1/domains", Resource::Domains),
        (Method::Get, b"/v1/bans", Resource::Bans),
        (
            Method::Delete,
            b"/v1/bans/198.51.100.4",
            Resource::Ban {
                source: "198.51.100.4",
            },
        ),
        (Method::Post, b"/v1/submissions", Resource::Submissions),
        (Method::Post, b"/v1/drafts", Resource::Drafts),
        (
            Method::Get,
            b"/v1/drafts/0123abcd",
            Resource::Draft { id: "0123abcd" },
        ),
        (
            Method::Post,
            b"/v1/drafts/0123abcd/attachments",
            Resource::DraftAttachments { id: "0123abcd" },
        ),
        (
            Method::Put,
            b"/v1/drafts/0123abcd/attachments/2",
            Resource::DraftAttachment {
                id: "0123abcd",
                piece: 2,
            },
        ),
        (
            Method::Post,
            b"/v1/drafts/0123abcd/send",
            Resource::DraftSend { id: "0123abcd" },
        ),
        (
            Method::Post,
            b"/v1/drafts/0123abcd/store",
            Resource::DraftStore { id: "0123abcd" },
        ),
    ];
    for (method, chemin, attendue) in cas {
        assert_eq!(ou(method, chemin), Ok(attendue), "{chemin:?}");
    }
    assert_eq!(ou(Method::Get, b"/v1/health"), Ok(Resource::Health));
    assert_eq!(ou(Method::Get, b"/v1/metrics"), Ok(Resource::Metrics));
}

/// **LA VERSION EST OBLIGATOIRE** : sans elle, la première rupture de
/// compatibilité n'aurait nulle part où se dire.
#[test]
fn la_version_est_obligatoire() {
    for sans in [&b"/health"[..], b"/v2/health", b"/V1/health", b"/"] {
        assert_eq!(
            ou(Method::Get, sans),
            Err(Reason::NoSuchResource),
            "{sans:?}"
        );
    }
}

/// **LE MAUVAIS VERBE SE DIT, MAIS CE N'EST PLUS ICI QU'ON LE DIT.**
///
/// §15.5.6 veut qu'une ressource qui existe sans servir ce verbe rende 405 et
/// non 404 — sinon le client réessaie les deux et double le trafic pour rien.
/// Mais rendre ce 405 DEPUIS LE ROUTAGE le rendait avant toute autorisation, et
/// `Reason::status` déclare que « cela n'existe pas » et « vous n'avez pas le
/// droit de savoir » se répondent PAREIL. Le 405 rendait cette différence à qui
/// n'avait rien présenté.
///
/// Le routage rend donc `serves`, et la session en tire le 405 UNE FOIS LE JETON
/// VÉRIFIÉ — c'est éprouvé dans `ams-session`, sur le fil.
#[test]
fn le_mauvais_verbe_se_dit_sans_faire_echouer_le_routage() {
    for (verbe, chemin) in [
        (Method::Delete, &b"/v1/health"[..]),
        (Method::Get, b"/v1/submissions"),
    ] {
        let resolu = resolu(verbe, chemin).expect("le chemin désigne une ressource");
        assert!(!resolu.serves, "{chemin:?} ne sert pas {verbe:?}");
        // **ET LA PORTÉE EXIGÉE EST CELLE DE LA LECTURE** : apprendre qu'un
        // verbe n'est pas servi, c'est apprendre quelque chose de la ressource.
        assert_eq!(
            resolu.scope,
            resolu.resource.scope(Method::Get),
            "{chemin:?} n'exige pas la portée de lecture"
        );
    }
    // Et un chemin qui ne désigne rien reste un 404, quel que soit le verbe.
    assert_eq!(
        ou(Method::Delete, b"/v1/inconnu"),
        Err(Reason::NoSuchResource)
    );
}

/// **CELLE-CI NE SE LIT PAS** : il n'existe aucune méthode qui rende une
/// empreinte, et c'est la raison d'être de cette ressource.
#[test]
fn un_secret_ne_se_lit_jamais() {
    for lecture in [Method::Get, Method::Head] {
        let resolu = resolu(lecture, b"/v1/accounts/marc/password").expect("désignée");
        assert!(!resolu.serves, "{lecture:?} ne rend jamais une empreinte");
    }
    let pose = resolu(Method::Put, b"/v1/accounts/marc/password").expect("désignée");
    assert!(pose.serves, "`PUT` pose le secret");
}

/// **`OPTIONS` S'APPLIQUE À TOUTE RESSOURCE QUI EXISTE** (§9.3.7) : c'est le
/// moyen normalisé de demander ce qu'elle sert.
#[test]
fn options_s_applique_partout() {
    for chemin in [
        &b"/v1/health"[..],
        b"/v1/accounts/marc/password",
        b"/v1/submissions",
        b"/v1/mailboxes/INBOX/messages/12",
    ] {
        assert!(ou(Method::Options, chemin).is_ok(), "{chemin:?}");
    }
    // Mais pas à ce qui n'existe pas.
    assert_eq!(
        ou(Method::Options, b"/v1/inconnu"),
        Err(Reason::NoSuchResource)
    );
}

/// **CHAQUE RESSOURCE PORTE SA PORTÉE**, et la méthode décide du droit.
#[test]
fn chaque_ressource_porte_sa_portee() {
    let mut place = [0_u8; PLACE];
    let lecture = resolve(Method::Get, b"/v1/mailboxes", &mut place).expect("licite");
    assert_eq!(
        lecture.scope,
        Some(Scope::one(Area::Mail, Rights::Read)),
        "lire du courrier ne demande que de lire"
    );

    let mut place = [0_u8; PLACE];
    let ecriture = resolve(Method::Post, b"/v1/accounts", &mut place).expect("licite");
    assert_eq!(ecriture.scope, Some(Scope::one(Area::Admin, Rights::Write)));
    assert_eq!(ecriture.method, Method::Post);

    let mut place = [0_u8; PLACE];
    let depot = resolve(Method::Post, b"/v1/submissions", &mut place).expect("licite");
    assert_eq!(depot.scope, Some(Scope::one(Area::Submit, Rights::Write)));

    let mut place = [0_u8; PLACE];
    let compteurs = resolve(Method::Get, b"/v1/metrics", &mut place).expect("licite");
    assert_eq!(
        compteurs.scope,
        Some(Scope::one(Area::Observe, Rights::Read))
    );
}

/// **`HEAD` DEMANDE LE MÊME DROIT QUE `GET`** (§9.3.2) : le laisser passer plus
/// facilement rendrait lisible par sa longueur ce qu'on refusait de rendre.
#[test]
fn head_demande_autant_que_get() {
    let mut un = [0_u8; PLACE];
    let mut deux = [0_u8; PLACE];
    let par_get = resolve(Method::Get, b"/v1/accounts/marc", &mut un).expect("licite");
    let par_head = resolve(Method::Head, b"/v1/accounts/marc", &mut deux).expect("licite");
    assert_eq!(par_get.scope, par_head.scope);
}

/// **L'ÉCHANGE DE JETON EST LA SEULE RESSOURCE QUI N'EXIGE AUCUNE PORTÉE**,
/// puisque c'est là qu'on en obtient une.
#[test]
fn seul_l_echange_de_jeton_n_exige_rien() {
    let mut place = [0_u8; PLACE];
    let echange = resolve(Method::Post, b"/v1/tokens", &mut place).expect("licite");
    assert_eq!(echange.scope, None);

    // Révoquer le sien demande de l'avoir, et rien de plus.
    let mut place = [0_u8; PLACE];
    let revoque = resolve(Method::Delete, b"/v1/tokens/current", &mut place).expect("licite");
    assert_eq!(revoque.scope, Some(Scope::none()));

    // Et toutes les autres exigent quelque chose.
    for (method, chemin) in [
        (Method::Get, &b"/v1/health"[..]),
        (Method::Get, b"/v1/mailboxes"),
        (Method::Get, b"/v1/accounts"),
        (Method::Post, b"/v1/submissions"),
    ] {
        let mut place = [0_u8; PLACE];
        let resolu = resolve(method, chemin, &mut place).expect("licite");
        let portee = resolu.scope.expect("une portée");
        assert_ne!(portee, Scope::none(), "{chemin:?} n'exige rien");
    }
}

/// **UN SEUL FORMAT D'IDENTIFIANT, ET PAS DE SIGNE** : chaque autre écriture est
/// une seconde clé pour un cache ou pour un journal.
#[test]
fn un_identifiant_n_a_qu_une_ecriture() {
    for mauvais in [
        &b"/v1/mailboxes/INBOX/messages/012"[..],
        b"/v1/mailboxes/INBOX/messages/+12",
        b"/v1/mailboxes/INBOX/messages/-12",
        b"/v1/mailboxes/INBOX/messages/0x0c",
        b"/v1/mailboxes/INBOX/messages/12abc",
        b"/v1/mailboxes/INBOX/messages/1 2",
        // Zéro n'est pas un identifiant (§2.3.1.1 de RFC 9051).
        b"/v1/mailboxes/INBOX/messages/0",
        // Et ce qui déborde n'en est pas un non plus.
        b"/v1/mailboxes/INBOX/messages/99999999999999999999999",
    ] {
        assert_eq!(
            ou(Method::Get, mauvais),
            Err(Reason::NoSuchResource),
            "{mauvais:?}"
        );
    }
    // La plus grande valeur qui tient, elle, passe.
    let grand = std::format!("/v1/mailboxes/INBOX/messages/{}", u64::MAX);
    assert_eq!(
        ou(Method::Get, grand.as_bytes()),
        Ok(Resource::Message {
            boite: "INBOX",
            uid: u64::MAX,
        })
    );
}

/// **UNE FAUTE DE CHEMIN REMONTE TELLE QUELLE** : le routage ne la traduit pas
/// en « ressource inconnue », sans quoi un client qui a mal écrit son chemin
/// chercherait la ressource au lieu de relire son URL.
#[test]
fn une_faute_de_chemin_remonte_telle_quelle() {
    assert_eq!(ou(Method::Get, b"/v1/.."), Err(Reason::BadPath));
    assert_eq!(ou(Method::Get, b"/v1//health"), Err(Reason::BadPath));
    assert_eq!(ou(Method::Get, b"v1/health"), Err(Reason::BadPath));
    assert_eq!(
        ou(Method::Get, b"/a/b/c/d/e/f/g/h/i/j"),
        Err(Reason::PathTooLong)
    );
}

/// **L'IDENTIFIANT SE VÉRIFIE SUR TOUTES LES ROUTES QUI EN PORTENT UN**, et non
/// seulement sur la plus courte : chacune est une porte, et une porte oubliée
/// suffit.
#[test]
fn l_identifiant_se_verifie_sur_chaque_route() {
    for mauvais in [
        &b"/v1/mailboxes/INBOX/messages/0/raw"[..],
        b"/v1/mailboxes/INBOX/messages/012/raw",
        b"/v1/mailboxes/INBOX/messages/abc/raw",
        b"/v1/mailboxes/INBOX/messages/0/parts/1",
        b"/v1/mailboxes/INBOX/messages/012/parts/1",
        b"/v1/mailboxes/INBOX/messages/abc/parts/1",
    ] {
        assert_eq!(
            ou(Method::Get, mauvais),
            Err(Reason::NoSuchResource),
            "{mauvais:?}"
        );
    }
}

/// Les chemins qui ressemblent à une ressource sans en être une se refusent.
#[test]
fn les_presque_ressources_se_refusent() {
    for mauvais in [
        &b"/v1"[..],
        b"/v1/tokens/autre",
        b"/v1/tokens/current/encore",
        b"/v1/mailboxes/INBOX/autre",
        b"/v1/mailboxes/INBOX/messages/12/autre",
        b"/v1/mailboxes/INBOX/messages/12/parts",
        b"/v1/mailboxes/INBOX/messages/12/raw/encore",
        b"/v1/mailboxes/INBOX/messages/12/parts/1/encore",
        b"/v1/accounts/marc/autre",
        b"/v1/accounts/marc/password/encore",
        b"/v1/domains/exemple.fr",
        b"/v1/bans/1.2.3.4/encore",
        b"/v1/submissions/1",
        b"/v1/health/detail",
        b"/v1/metrics/detail",
    ] {
        assert_eq!(
            ou(Method::Get, mauvais),
            Err(Reason::NoSuchResource),
            "{mauvais:?}"
        );
    }
}

/// **CE QUE `Allow` DIRA** : §15.5.6 en fait une obligation sur un 405.
#[test]
fn chaque_ressource_dit_ce_qu_elle_sert() {
    let toutes = [
        Resource::AccountDevices { compte: "c" },
        Resource::AccountDevice {
            compte: "c",
            id: "a1",
        },
        Resource::OwnAudit,
        Resource::AccountAudit { compte: "c" },
        Resource::OwnVacation,
        Resource::OwnForwarding,
        Resource::OwnFollowups,
        Resource::AccountVacation { compte: "c" },
        Resource::AccountForwarding { compte: "c" },
        Resource::AccountFollowups { compte: "c" },
        Resource::Delegates { compte: "c" },
        Resource::Delegate {
            compte: "c",
            delegue: "d",
        },
        Resource::OwnDelegations,
        Resource::Tokens,
        Resource::CurrentToken,
        Resource::Mailboxes,
        Resource::Mailbox { boite: "b" },
        Resource::Messages { boite: "b" },
        Resource::Message { boite: "b", uid: 1 },
        Resource::MessageRaw { boite: "b", uid: 1 },
        Resource::MessagePart {
            boite: "b",
            uid: 1,
            partie: "1",
        },
        Resource::Search { boite: "b" },
        Resource::Copy { boite: "b" },
        Resource::Move { boite: "b" },
        Resource::Changes { boite: "b" },
        Resource::Accounts,
        Resource::Account { compte: "c" },
        Resource::AccountPassword { compte: "c" },
        Resource::AccountAddresses { compte: "c" },
        Resource::Domains,
        Resource::Bans,
        Resource::Ban { source: "s" },
        Resource::Submissions,
        Resource::Drafts,
        Resource::Draft { id: "d" },
        Resource::DraftAttachments { id: "d" },
        Resource::DraftAttachment { id: "d", piece: 1 },
        Resource::DraftSend { id: "d" },
        Resource::DraftStore { id: "d" },
        Resource::Health,
        Resource::Metrics,
    ];
    for resource in toutes {
        let servies = resource.allowed();
        assert!(!servies.is_empty(), "{resource:?} ne sert rien");
        // Ce qu'elle annonce, elle le sert.
        for method in servies {
            assert!(resource.serves(*method), "{resource:?} ment sur {method:?}");
            // **SEUL L'ÉCHANGE DE JETON N'A PAS DE PORTÉE** : l'assertion le
            // dit dans les deux sens, plutôt que de tolérer l'absence.
            assert_eq!(
                resource.scope(*method).is_some(),
                !matches!(resource, Resource::Tokens),
                "{resource:?} et {method:?}"
            );
        }
        // **UN `GET` VA TOUJOURS AVEC UN `HEAD`** (§9.3.2).
        assert_eq!(
            servies.contains(&Method::Get),
            servies.contains(&Method::Head),
            "{resource:?} sépare `GET` et `HEAD`"
        );
    }
}

/// **LA ROUTE « MOI » N'EXIGE AUCUNE PORTÉE, ET NE SE LIT PAS.**
///
/// Aucune portée, parce qu'elle agit sur SOI : le jeton présenté dit déjà de qui
/// il s'agit, et exiger `Admin` en ferait la route que seul un administrateur
/// peut emprunter — très exactement ce qu'elle existe pour éviter. La preuve de
/// possession est ailleurs, dans le corps : le mot de passe actuel.
///
/// Et elle ne se lit pas, pour la même raison que celle de l'administrateur :
/// il n'existe aucune méthode qui rende une empreinte.
#[test]
fn mon_secret_n_exige_aucune_portee_et_ne_se_lit_pas() {
    let pose = resolu(Method::Put, b"/v1/me/password").expect("désignée");
    assert!(pose.serves, "`PUT` pose le secret");
    assert_eq!(pose.scope, Some(Scope::none()), "aucune portée exigée");

    for lecture in [Method::Get, Method::Head, Method::Delete, Method::Post] {
        let resolu = resolu(lecture, b"/v1/me/password").expect("désignée");
        assert!(!resolu.serves, "{lecture:?} n'est pas servi");
    }
    assert!(ou(Method::Options, b"/v1/me/password").is_ok(), "OPTIONS");
}

/// **`/v1/me` NE PORTE QUE `password`**, et rien d'autre ne s'y accroche.
///
/// Un segment de tête qui accepterait n'importe quoi derrière lui rendrait `404`
/// là où il faut `404` — mais il faudrait le vérifier à chaque ajout. On le
/// vérifie une fois ici.
#[test]
fn rien_d_autre_ne_pend_a_la_route_moi() {
    for chemin in [
        &b"/v1/me"[..],
        b"/v1/me/addresses",
        b"/v1/me/password/encore",
    ] {
        assert_eq!(
            ou(Method::Put, chemin),
            Err(Reason::NoSuchResource),
            "{chemin:?}"
        );
    }

    // **ET LA BARRE FINALE EST UN CHEMIN FAUTIF, PAS UNE RESSOURCE ABSENTE.**
    // Elle fait un segment VIDE, que le décodeur refuse avant que le routage ne
    // soit consulté. Les deux erreurs ne disent pas la même chose au client :
    // l'une lui apprend que sa ressource n'existe pas, l'autre que son chemin
    // est mal formé.
    assert_eq!(ou(Method::Put, b"/v1/me/"), Err(Reason::BadPath));
}

/// **UN COMPTE PEUT S'APPELER `me`**, et sa route d'administration reste
/// atteignable.
///
/// C'est la raison d'être de `/v1/me/password` plutôt que
/// `/v1/accounts/me/password` : `check_login` accepte `me`, et faire tenir une
/// route au prix d'un nom de compte réservé aurait rendu ce compte-là
/// ingérable. L'essai le CONSTATE, pour que le jour où quelqu'un déplacerait la
/// route, la raison soit encore là.
#[test]
fn un_compte_nomme_me_reste_administrable() {
    assert_eq!(
        ou(Method::Put, b"/v1/accounts/me/password"),
        Ok(Resource::AccountPassword { compte: "me" })
    );
    assert_eq!(
        ou(Method::Get, b"/v1/accounts/me"),
        Ok(Resource::Account { compte: "me" })
    );
}

/// **LES APPAREILS À SOI N'EXIGENT AUCUNE PORTÉE**, comme le mot de passe à soi
/// et la révocation de son propre jeton.
///
/// Exiger `Admin` ferait de « je viens de perdre mon téléphone » une demande à
/// adresser à l'administrateur du serveur. C'est très exactement ce que cette
/// route existe pour éviter.
#[test]
fn les_appareils_a_soi_n_exigent_aucune_portee() {
    for (methode, chemin) in [
        (Method::Get, &b"/v1/me/devices"[..]),
        (Method::Head, &b"/v1/me/devices"[..]),
        (Method::Delete, &b"/v1/me/devices/a1"[..]),
    ] {
        assert_eq!(
            resolu(methode, chemin).expect("résolue").scope,
            Some(Scope::none()),
            "{methode:?} {}",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// **LA LISTE S'ÉCRIT PAR APPAIRAGE, ET L'APPAREIL NE SE LIT PAS.**
///
/// Le `POST` sur la liste est l'appairage croisé : il enrôle un second appareil,
/// approuvé par un premier. Ce n'est PAS le `POST /v1/devices` de l'amorçage —
/// celui-là s'atteint sans jeton, sur invitation ; celui-ci exige un jeton ET un
/// défi signé par un appareil déjà enrôlé.
///
/// Un `GET` sur un appareil nommé, lui, ne dirait rien que la liste ne dise
/// déjà.
/// **LES MOTS DE PASSE APPLICATIFS SE LISTENT, SE CRÉENT, SE RÉVOQUENT** — et
/// n'importe quel jeton de leur propriétaire y suffit, comme pour ses
/// appareils : « j'ai perdu mon portable » ne s'adresse pas à l'exploitant.
#[test]
fn les_verbes_des_mots_de_passe_applicatifs() {
    assert_eq!(
        Resource::OwnAppPasswords.allowed(),
        &[Method::Get, Method::Head, Method::Post]
    );
    assert_eq!(
        Resource::OwnAppPassword { id: "a1" }.allowed(),
        &[Method::Delete]
    );
    assert_eq!(
        Resource::OwnAppPasswords.scope(Method::Post),
        Some(Scope::none())
    );
    assert_eq!(
        Resource::OwnAppPassword { id: "a1" }.scope(Method::Delete),
        Some(Scope::none())
    );
}

#[test]
fn les_verbes_des_appareils_sont_ceux_la_et_pas_d_autres() {
    assert_eq!(
        Resource::OwnPush.allowed(),
        &[Method::Get, Method::Head, Method::Put, Method::Delete]
    );
    assert_eq!(
        Resource::OwnDevices.allowed(),
        &[Method::Get, Method::Head, Method::Post]
    );
    assert_eq!(
        Resource::OwnDevice { id: "a1" }.allowed(),
        &[Method::Delete]
    );

    // **L'APPAIRAGE EXIGE UN JETON**, contrairement à l'amorçage : c'est ce qui
    // sépare « ajouter une tablette depuis son téléphone » de « enrôler son
    // premier appareil sur invitation ».
    assert_eq!(
        resolu(Method::Post, b"/v1/me/devices")
            .expect("résolue")
            .scope,
        Some(Scope::none()),
        "un jeton valide, et rien de plus"
    );
    assert_eq!(
        resolu(Method::Post, b"/v1/devices").expect("résolue").scope,
        None,
        "l'amorçage, lui, n'exige aucun jeton"
    );

    assert!(
        !resolu(Method::Get, b"/v1/me/devices/a1")
            .expect("résolue")
            .serves
    );
}

/// **`/v1/me` NE DÉSIGNE RIEN**, et un segment inconnu sous lui non plus.
///
/// Sans cela, un chemin mal écrit obtiendrait une réponse au lieu d'un refus, et
/// le client croirait avoir atteint quelque chose.
#[test]
fn un_chemin_de_soi_mal_forme_ne_designe_rien() {
    for chemin in [
        &b"/v1/me"[..],
        &b"/v1/me/inconnu"[..],
        &b"/v1/me/devices/a1/quelque-chose"[..],
        &b"/v1/me/password/en-trop"[..],
    ] {
        assert_eq!(
            ou(Method::Get, chemin).err(),
            Some(Reason::NoSuchResource),
            "{}",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// **L'ENRÔLEMENT N'EXIGE AUCUN JETON**, comme l'échange d'identifiants.
///
/// # SANS CELA, IL N'Y AURAIT PAS D'AMORÇAGE
///
/// Celui qui s'enrôle n'a rien : ni jeton, ni appareil déjà connu. Exiger un
/// jeton ferait de l'enrôlement une opération qui suppose ce qu'elle produit.
/// Ce qui l'autorise est l'invitation, dans le corps, scellée par la même clé.
#[test]
fn l_enrolement_n_exige_aucun_jeton() {
    assert_eq!(
        resolu(Method::Post, b"/v1/devices").expect("résolue").scope,
        None,
        "aucune portée, donc aucun jeton"
    );
}

/// **QUATRE PORTES D'ENTRÉE, ET PAS UNE DE PLUS.**
///
/// Elles n'exigent aucun jeton parce qu'on n'en a pas encore : on y échange des
/// identifiants, on y enrôle une clef, on y demande un défi, on y présente ce
/// défi signé. **Toute autre ressource en exige un**, et cet essai le vérifie
/// dans les deux sens — une porte de plus ouverte par mégarde serait attrapée
/// ici.
#[test]
fn il_y_a_quatre_portes_d_entree_et_pas_une_de_plus() {
    let publiques: [&[u8]; 4] = [
        b"/v1/tokens",
        b"/v1/devices",
        b"/v1/sessions",
        b"/v1/sessions/challenge",
    ];
    for chemin in publiques {
        assert_eq!(
            resolu(Method::Post, chemin).expect("résolue").scope,
            None,
            "{}",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
    // Et un échantillon de tout le reste en exige une.
    for (methode, chemin) in [
        (Method::Get, &b"/v1/mailboxes"[..]),
        (Method::Get, &b"/v1/accounts"[..]),
        (Method::Get, &b"/v1/health"[..]),
        (Method::Get, &b"/v1/me/devices"[..]),
        (Method::Post, &b"/v1/invitations"[..]),
        (Method::Post, &b"/v1/submissions"[..]),
        (Method::Delete, &b"/v1/tokens/current"[..]),
    ] {
        assert!(
            resolu(methode, chemin).expect("résolue").scope.is_some(),
            "{} n'exige aucune portée",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// **MAIS INVITER EST UN GESTE D'EXPLOITANT.**
///
/// La dissymétrie est le cœur du dispositif : n'importe qui peut présenter une
/// invitation, personne ne peut en fabriquer une sans la portée `admin` — et
/// l'API n'émet jamais cette portée, qui se frappe depuis la machine.
#[test]
fn inviter_exige_l_administration() {
    assert_eq!(
        resolu(Method::Post, b"/v1/invitations")
            .expect("résolue")
            .scope,
        Some(Scope::one(Area::Admin, Rights::Write))
    );
}

/// **LES DEUX NE SERVENT QUE `POST`.**
///
/// Pas de `GET` sur les invitations : il n'y a pas de registre à lire — l'usage
/// unique vient du magasin d'appareils, et non d'une liste d'invitations en
/// attente. Pas de `GET` sur `/v1/devices` non plus : ses appareils, on les lit
/// sous `/v1/me/devices`, avec un jeton.
#[test]
fn l_enrolement_et_l_invitation_ne_servent_que_post() {
    assert_eq!(Resource::Devices.allowed(), &[Method::Post]);
    assert_eq!(Resource::Invitations.allowed(), &[Method::Post]);
    for methode in [Method::Get, Method::Head, Method::Put, Method::Delete] {
        assert!(!Resource::Devices.serves(methode), "{methode:?}");
        assert!(!Resource::Invitations.serves(methode), "{methode:?}");
    }
}

/// **UN SEGMENT SOUS L'UNE OU L'AUTRE NE DÉSIGNE RIEN.**
#[test]
fn rien_ne_pend_sous_l_enrolement_ni_sous_l_invitation() {
    for chemin in [
        &b"/v1/devices/a1"[..],
        &b"/v1/invitations/a1"[..],
        &b"/v1/devices/a1/quelque-chose"[..],
    ] {
        assert_eq!(
            ou(Method::Post, chemin).err(),
            Some(Reason::NoSuchResource),
            "{}",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// **LES DEUX ROUTES DE SESSION NE SERVENT QUE `POST`.**
#[test]
fn les_routes_de_session_ne_servent_que_post() {
    assert_eq!(Resource::Sessions.allowed(), &[Method::Post]);
    assert_eq!(Resource::SessionChallenge.allowed(), &[Method::Post]);
    for methode in [Method::Get, Method::Head, Method::Put, Method::Delete] {
        assert!(!Resource::Sessions.serves(methode), "{methode:?}");
        assert!(!Resource::SessionChallenge.serves(methode), "{methode:?}");
    }
}

/// **RIEN D'AUTRE NE PEND SOUS `/v1/sessions`.**
///
/// `challenge` est le seul segment reconnu : sans cette exactitude,
/// `/v1/sessions/nimporte` désignerait une ressource, et le client croirait
/// avoir atteint quelque chose.
#[test]
fn rien_d_autre_ne_pend_sous_les_sessions() {
    for chemin in [
        &b"/v1/sessions/nimporte"[..],
        &b"/v1/sessions/challenge/en-trop"[..],
        &b"/v1/sessions/Challenge"[..],
    ] {
        assert_eq!(
            ou(Method::Post, chemin).err(),
            Some(Reason::NoSuchResource),
            "{}",
            std::str::from_utf8(chemin).expect("utf8")
        );
    }
}

/// La ressource et le titulaire qu'un chemin désigne.
fn avec_titulaire(
    method: Method,
    chemin: &[u8],
) -> Result<(Resource<'static>, Option<&'static str>), Reason> {
    resolu(method, chemin).map(|resolu| (resolu.resource, resolu.owner))
}

/// **UNE BOÎTE D'AUTRUI SE DÉSIGNE PAR SON TITULAIRE, PUIS COMME LA SIENNE** —
/// les mêmes ressources, jusqu'à la plus longue, qui compte neuf segments.
#[test]
fn une_boite_d_autrui_mene_aux_memes_ressources() {
    for (chemin, attendue) in [
        (&b"/v1/accounts/support/mailboxes"[..], Resource::Mailboxes),
        (
            b"/v1/accounts/support/mailboxes/INBOX",
            Resource::Mailbox { boite: "INBOX" },
        ),
        (
            b"/v1/accounts/support/mailboxes/INBOX/messages",
            Resource::Messages { boite: "INBOX" },
        ),
        (
            b"/v1/accounts/support/mailboxes/INBOX/changes",
            Resource::Changes { boite: "INBOX" },
        ),
        (
            b"/v1/accounts/support/mailboxes/INBOX/messages/7/raw",
            Resource::MessageRaw {
                boite: "INBOX",
                uid: 7,
            },
        ),
        (
            b"/v1/accounts/support/mailboxes/INBOX/messages/7/parts/1.2",
            Resource::MessagePart {
                boite: "INBOX",
                uid: 7,
                partie: "1.2",
            },
        ),
    ] {
        assert_eq!(
            avec_titulaire(Method::Get, chemin),
            Ok((attendue, Some("support"))),
            "{}",
            std::string::String::from_utf8_lossy(chemin)
        );
    }
    // Sa propre boîte n'a pas de titulaire à nommer.
    assert_eq!(
        avec_titulaire(Method::Get, b"/v1/mailboxes/INBOX"),
        Ok((Resource::Mailbox { boite: "INBOX" }, None))
    );
    // Et ce qui ne mène à rien sous une boîte d'autrui reste inconnu.
    assert_eq!(
        ou(
            Method::Get,
            b"/v1/accounts/support/mailboxes/INBOX/nulle-part"
        ),
        Err(Reason::NoSuchResource)
    );
    // La portée est celle du courrier, pas de l'administration : c'est la table
    // des délégations, et non le jeton, qui décide.
    let lu = resolu(Method::Get, b"/v1/accounts/support/mailboxes").expect("résolu");
    assert_eq!(lu.scope, Some(Scope::one(Area::Mail, Rights::Read)));
}

/// **LES DÉLÉGATIONS S'ADMINISTRENT**, et chacun voit les siennes.
#[test]
fn les_delegations_se_designent() {
    assert_eq!(
        avec_titulaire(Method::Get, b"/v1/accounts/support/delegates"),
        Ok((Resource::Delegates { compte: "support" }, None))
    );
    assert_eq!(
        ou(Method::Put, b"/v1/accounts/support/delegates/thierry"),
        Ok(Resource::Delegate {
            compte: "support",
            delegue: "thierry",
        })
    );
    assert_eq!(
        ou(Method::Get, b"/v1/me/delegations"),
        Ok(Resource::OwnDelegations)
    );
    // L'administration, pour les poser ; n'importe quel jeton, pour les siennes.
    assert_eq!(
        Resource::Delegates { compte: "c" }.scope(Method::Get),
        Some(Scope::one(Area::Admin, Rights::Read))
    );
    assert_eq!(
        Resource::Delegate {
            compte: "c",
            delegue: "d",
        }
        .scope(Method::Put),
        Some(Scope::one(Area::Admin, Rights::Write))
    );
    assert_eq!(
        Resource::OwnDelegations.scope(Method::Get),
        Some(Scope::none())
    );
    assert_eq!(
        Resource::Delegate {
            compte: "c",
            delegue: "d",
        }
        .allowed(),
        &[Method::Put, Method::Delete]
    );
    assert_eq!(
        Resource::Delegates { compte: "c" }.allowed(),
        &[Method::Get, Method::Head]
    );
}

/// Ce qu'un chemin de brouillon ne peut pas être.
#[test]
fn un_chemin_de_brouillon_mal_forme_ne_designe_rien() {
    for chemin in [
        &b"/v1/drafts/d/inconnu"[..],
        b"/v1/drafts/d/attachments/0",
        b"/v1/drafts/d/attachments/x",
        b"/v1/drafts/d/autre/1",
        b"/v1/drafts/d/attachments/1/plus",
    ] {
        let mut place = [0_u8; 256];
        assert!(
            resolve(Method::Put, chemin, &mut place).is_err(),
            "{}",
            std::string::String::from_utf8_lossy(chemin)
        );
    }
}

/// **UN JOURNAL D'AUDIT SE LIT, ET NE S'ÉCRIT PAS** ; le sien avec n'importe
/// quel jeton, celui d'un autre avec l'administration.
#[test]
fn le_journal_d_audit_se_lit_seulement() {
    assert_eq!(Resource::OwnAudit.allowed(), &[Method::Get, Method::Head]);
    assert_eq!(
        Resource::AccountAudit { compte: "c" }.allowed(),
        &[Method::Get, Method::Head]
    );
    assert_eq!(Resource::OwnAudit.scope(Method::Get), Some(Scope::none()));
    assert_eq!(
        Resource::AccountAudit { compte: "c" }.scope(Method::Get),
        Some(Scope::one(Area::Admin, Rights::Read))
    );
    assert_eq!(
        ou(Method::Delete, b"/v1/me/audit").err(),
        None,
        "le chemin existe ; c'est le verbe que la session refusera"
    );
}

/// **LES APPAREILS D'UN COMPTE S'ADMINISTRENT** (0.2.41) : la voie de secours
/// quand leur titulaire les a tous perdus.
#[test]
fn les_appareils_d_un_compte_s_administrent() {
    assert_eq!(
        Resource::AccountDevices { compte: "c" }.allowed(),
        &[Method::Get, Method::Head, Method::Delete]
    );
    assert_eq!(
        Resource::AccountDevice {
            compte: "c",
            id: "a1"
        }
        .allowed(),
        &[Method::Delete]
    );
    assert_eq!(
        Resource::AccountDevices { compte: "c" }.scope(Method::Delete),
        Some(Scope::one(Area::Admin, Rights::Write))
    );
    assert_eq!(
        Resource::AccountDevice {
            compte: "c",
            id: "a1"
        }
        .scope(Method::Delete),
        Some(Scope::one(Area::Admin, Rights::Write))
    );
    assert_eq!(
        ou(Method::Get, b"/v1/accounts/c/devices/a1/x"),
        Err(Reason::NoSuchResource)
    );
}

/// Une requête qui ne porte que ce paramètre.
fn avec(nom: &str) -> crate::query::Query {
    let mut requete = crate::query::Query::default();
    match nom {
        "since" => requete.since = Some(1),
        "before" => requete.before = Some(1),
        "limit" => requete.limit = Some(1),
        "uidValidity" => requete.uid_validity = Some(1),
        "received" => requete.received = Some(1),
        "flags" => requete.flags = Some(ams_proto_imap::Flags::SEEN),
        _ => panic!("paramètre inconnu : {nom}"),
    }
    requete
}

/// Ce que chaque ressource accepte comme paramètres de requête.
///
/// **LES QUATRE BRANCHES, Y COMPRIS L'AUDIT D'AUTRUI.** Cette règle vivait dans
/// `ams-session`, où seul `/v1/me/audit` était emprunté par un essai : la
/// branche `AccountAudit` n'était jamais prise. Elle l'est ici.
#[test]
fn les_parametres_de_requete_admis() {
    let vide = crate::query::Query::default();

    // La liste des messages : `before` et `limit` en lecture, jamais `since`.
    let messages = Resource::Messages { boite: "INBOX" };
    assert!(messages.requete_permise(Method::Get, &vide));
    assert!(messages.requete_permise(Method::Get, &avec("before")));
    assert!(messages.requete_permise(Method::Get, &avec("limit")));
    assert!(!messages.requete_permise(Method::Get, &avec("since")));
    // **PAS EN ÉCRITURE** : un `POST` qui déposerait un message en filtrant
    // n'aurait aucun sens, et l'ignorer le laisserait croire.
    assert!(!messages.requete_permise(Method::Post, &avec("before")));
    assert!(messages.requete_permise(Method::Post, &vide));

    // Le journal des changements : `since` EXIGÉ, `before` refusé.
    let changes = Resource::Changes { boite: "INBOX" };
    assert!(!changes.requete_permise(Method::Get, &vide));
    assert!(changes.requete_permise(Method::Get, &avec("since")));
    assert!(!changes.requete_permise(Method::Get, &avec("before")));
    assert!(!changes.requete_permise(Method::Get, &avec("limit")));
    let mut deux = avec("since");
    deux.limit = Some(10);
    assert!(changes.requete_permise(Method::Get, &deux));
    let mut trois = avec("since");
    trois.before = Some(5);
    assert!(!changes.requete_permise(Method::Get, &trois));
    for nom in ["uidValidity", "received", "flags"] {
        let mut ecriture = avec("since");
        let autre = avec(nom);
        ecriture.uid_validity = autre.uid_validity;
        ecriture.received = autre.received;
        ecriture.flags = autre.flags;
        assert!(!changes.requete_permise(Method::Get, &ecriture), "{nom}");
    }

    // Les deux journaux d'audit et les deux des suites : `limit`, et rien
    // d'autre.
    for audit in [
        Resource::OwnAudit,
        Resource::AccountAudit { compte: "ada" },
        Resource::OwnFollowups,
        Resource::AccountFollowups { compte: "ada" },
    ] {
        assert!(audit.requete_permise(Method::Get, &vide));
        assert!(audit.requete_permise(Method::Get, &avec("limit")));
        assert!(!audit.requete_permise(Method::Get, &avec("since")));
        assert!(!audit.requete_permise(Method::Get, &avec("before")));
        assert!(!audit.requete_permise(Method::Get, &avec("uidValidity")));
    }

    // **LE DÉPÔT PREND `flags` ET `received`** (0.2.90), ensemble ou seuls ;
    // jamais `uidValidity` — il ne désigne aucun UID —, jamais ce que les
    // lectures prennent. Et une lecture de la liste ne les prend pas.
    assert!(messages.requete_permise(Method::Post, &avec("flags")));
    assert!(messages.requete_permise(Method::Post, &avec("received")));
    let mut depot = avec("flags");
    depot.received = Some(1_787_994_511);
    assert!(messages.requete_permise(Method::Post, &depot));
    for nom in ["uidValidity", "since", "limit"] {
        assert!(!messages.requete_permise(Method::Post, &avec(nom)), "{nom}");
    }
    for nom in ["uidValidity", "received", "flags"] {
        assert!(!messages.requete_permise(Method::Get, &avec(nom)), "{nom}");
        let mut melange = avec("limit");
        let autre = avec(nom);
        melange.uid_validity = autre.uid_validity;
        melange.received = autre.received;
        melange.flags = autre.flags;
        assert!(!messages.requete_permise(Method::Get, &melange), "{nom}");
    }

    // **`uidValidity` SUR CE QUI AGIT PAR UID**, et rien d'autre avec lui.
    let message = Resource::Message {
        boite: "INBOX",
        uid: 7,
    };
    for verbe in [Method::Patch, Method::Delete] {
        assert!(message.requete_permise(verbe, &vide));
        assert!(message.requete_permise(verbe, &avec("uidValidity")));
        for nom in ["since", "before", "limit", "received", "flags"] {
            assert!(!message.requete_permise(verbe, &avec(nom)), "{nom}");
        }
    }
    assert!(!message.requete_permise(Method::Get, &avec("uidValidity")));
    for transfert in [
        Resource::Copy { boite: "INBOX" },
        Resource::Move { boite: "INBOX" },
    ] {
        assert!(transfert.requete_permise(Method::Post, &vide));
        assert!(transfert.requete_permise(Method::Post, &avec("uidValidity")));
        for nom in ["since", "before", "limit", "received", "flags"] {
            assert!(
                !transfert.requete_permise(Method::Post, &avec(nom)),
                "{nom}"
            );
        }
    }

    // Partout ailleurs, aucun paramètre : il est refusé, pas ignoré.
    for ressource in [
        Resource::Mailboxes,
        Resource::Health,
        Resource::Tokens,
        Resource::Bans,
    ] {
        assert!(ressource.requete_permise(Method::Get, &vide));
        for nom in [
            "since",
            "before",
            "limit",
            "uidValidity",
            "received",
            "flags",
        ] {
            assert!(
                !ressource.requete_permise(Method::Get, &avec(nom)),
                "{ressource:?} ne devrait pas accepter {nom}"
            );
        }
    }
}

/// La valeur d'`Allow`, par ressource.
fn allow(resource: Resource<'_>) -> std::string::String {
    let mut place = [0_u8; super::ALLOW_OCTETS_MAX];
    let ecrit = resource.allow(&mut place);
    std::string::String::from_utf8(ecrit.to_vec()).expect("les noms de méthode sont de l'ASCII")
}

/// `Allow` énumère les méthodes servies, `OPTIONS` comprise.
///
/// **ELLE N'EST PAS DANS `allowed`, ET ELLE EST DANS `Allow`.** Les deux sont
/// vrais : `allowed` dit les droits qu'on a sur la ressource, `Allow` dit ce
/// qu'on peut envoyer — et `OPTIONS` est servie.
#[test]
fn allow_enumere_les_methodes_servies() {
    assert_eq!(allow(Resource::Health), "GET, HEAD, OPTIONS");
    assert_eq!(allow(Resource::Tokens), "POST, OPTIONS");
    assert_eq!(allow(Resource::CurrentToken), "DELETE, OPTIONS");
    assert_eq!(
        allow(Resource::Mailbox { boite: "INBOX" }),
        "GET, HEAD, PUT, DELETE, OPTIONS"
    );
    assert_eq!(
        allow(Resource::Message {
            boite: "INBOX",
            uid: 1
        }),
        "GET, HEAD, PATCH, DELETE, OPTIONS"
    );
    assert_eq!(
        allow(Resource::DraftAttachment { id: "br", piece: 1 }),
        "PUT, DELETE, OPTIONS"
    );
}

/// `Allow` dit exactement ce que `allowed` dit, plus `OPTIONS`, pour TOUTES.
///
/// L'essai qui vaut : il ne cite aucune valeur, il compare les deux sources.
#[test]
fn allow_et_allowed_disent_la_meme_chose() {
    for entree in crate::catalogue::CATALOGUE {
        let rendu = allow(entree.exemplaire);
        let noms: std::vec::Vec<&str> = rendu.split(", ").collect();
        let attendues: std::vec::Vec<&str> = entree
            .exemplaire
            .allowed()
            .iter()
            .map(|method| core::str::from_utf8(method.as_bytes()).expect("de l'ASCII"))
            .chain(core::iter::once("OPTIONS"))
            .collect();
        assert_eq!(
            noms, attendues,
            "{} : `Allow` et `allowed` divergent",
            entree.gabarit
        );
        // Et chaque méthode nommée est bien servie.
        for nom in &noms {
            let method = Method::parse(nom.as_bytes()).expect("un nom connu");
            assert!(
                entree.exemplaire.serves(method),
                "{} : `Allow` nomme {nom}, que la ressource ne sert pas",
                entree.gabarit
            );
        }
    }
}

/// `ALLOW_OCTETS_MAX` suffit à la plus longue valeur possible.
#[test]
fn allow_octets_max_suffit() {
    let plus_longue = crate::catalogue::CATALOGUE
        .iter()
        .map(|entree| allow(entree.exemplaire).len())
        .max()
        .expect("le catalogue n'est pas vide");
    assert!(
        plus_longue < super::ALLOW_OCTETS_MAX,
        "la plus longue valeur fait {plus_longue} octets"
    );
    // Les sept méthodes à la fois — ce qu'aucune ressource ne sert, mais ce que
    // la borne doit porter.
    assert!(
        "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS".len() < super::ALLOW_OCTETS_MAX,
        "la borne ne porte pas les sept"
    );
}

/// Un tampon trop court s'arrête sur une méthode ENTIÈRE.
///
/// Un nom coupé en deux donnerait un en-tête qu'un client lirait de travers —
/// « DELE » est une méthode qui n'existe pas, et il la croirait servie.
#[test]
fn allow_ne_coupe_jamais_un_nom() {
    let resource = Resource::Mailbox { boite: "INBOX" };
    for taille in 0..="GET, HEAD, PUT, DELETE, OPTIONS".len() {
        let mut place = std::vec![0_u8; taille];
        let ecrit = resource.allow(&mut place);
        let rendu = core::str::from_utf8(ecrit).expect("de l'ASCII");
        assert!(
            !rendu.ends_with(',') && !rendu.ends_with(' '),
            "{taille} : la valeur finit sur un séparateur : {rendu:?}"
        );
        for nom in rendu.split(", ").filter(|nom| !nom.is_empty()) {
            assert!(
                Method::parse(nom.as_bytes()).is_some(),
                "{taille} : {nom:?} n'est pas une méthode entière"
            );
        }
    }
}

/// **LE RÉPONDEUR ET LE RENVOI DEMANDENT LA PORTÉE DE LA SOUMISSION**, en
/// lecture comme en écriture : ils font émettre le serveur au nom du compte.
/// Le journal des suites se lit sous celle du courrier ; ceux d'autrui sous
/// celle de l'administration.
#[test]
fn les_suites_ont_leurs_portees() {
    for ressource in [Resource::OwnVacation, Resource::OwnForwarding] {
        assert_eq!(
            ressource.allowed(),
            &[Method::Get, Method::Head, Method::Put, Method::Delete]
        );
        assert_eq!(
            ressource.scope(Method::Get),
            Some(Scope::one(Area::Submit, Rights::Read))
        );
        assert_eq!(
            ressource.scope(Method::Put),
            Some(Scope::one(Area::Submit, Rights::Write))
        );
    }
    assert_eq!(
        Resource::OwnFollowups.allowed(),
        &[Method::Get, Method::Head]
    );
    assert_eq!(
        Resource::OwnFollowups.scope(Method::Get),
        Some(Scope::one(Area::Mail, Rights::Read))
    );
    for ressource in [
        Resource::AccountVacation { compte: "c" },
        Resource::AccountForwarding { compte: "c" },
        Resource::AccountFollowups { compte: "c" },
    ] {
        assert_eq!(
            ressource.scope(Method::Delete),
            Some(Scope::one(Area::Admin, Rights::Write))
        );
    }
    assert_eq!(
        Resource::AccountFollowups { compte: "c" }.allowed(),
        &[Method::Get, Method::Head]
    );
    assert!(ou(Method::Get, b"/v1/me/vacations").is_err());
    assert!(ou(Method::Get, b"/v1/accounts/marie/forwardings").is_err());
}

/// **LE TYPE D'UN CORPS SE LIT SUR LA RESSOURCE**, d'un seul endroit : un
/// message pour une soumission, un dépôt ou un brouillon, des octets pour un
/// morceau de pièce jointe, du JSON partout ailleurs — `PATCH` d'un message
/// compris, qui n'est ni un JSON Patch ni un JSON Merge Patch.
#[test]
fn le_type_du_corps_se_lit_sur_la_ressource() {
    for message in [
        Resource::Submissions,
        Resource::Messages { boite: "INBOX" },
        Resource::Drafts,
    ] {
        assert_eq!(message.body_media(), "message/rfc822", "{message:?}");
    }
    assert_eq!(
        Resource::DraftAttachment { id: "br", piece: 1 }.body_media(),
        "application/octet-stream"
    );
    for json in [
        Resource::Message {
            boite: "INBOX",
            uid: 1,
        },
        Resource::Move { boite: "INBOX" },
        Resource::Copy { boite: "INBOX" },
        Resource::Search { boite: "INBOX" },
    ] {
        assert_eq!(json.body_media(), "application/json", "{json:?}");
    }
}
