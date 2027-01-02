// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'un jeton porteur a le droit d'être.

use super::{
    ADMIN_KEY_OCTETS, DEVICE_OCTETS_MAX, ENCODED_OCTETS_MAX, Holder, Key, KeyProblem,
    LIFETIME_MAX_US, LOGIN_OCTETS_MAX, TOKEN_OCTETS_MAX, Token, VERSION, VERSION_V2, authorize,
    bearer, issue, issue_v2, key_from_hex, verify,
};
use crate::error::Reason;
use crate::scope::{Area, Rights, Scope};

/// Une clé d'essai.
const CLEF: &[u8; 32] = b"une clef de trente-deux octets!!";

/// Une autre, qui ne doit rien ouvrir de ce que la première a scellé.
const AUTRE: &[u8; 32] = b"une AUTRE clef de trente-deux o!";

/// Un instant commode, et une expiration une heure plus tard.
const MAINTENANT: u64 = 1_700_000_000_000_000;

/// Une heure, en microsecondes.
const HEURE: u64 = 3_600 * 1_000_000;

/// La clé d'essai.
fn clef() -> Key {
    Key::new(CLEF).expect("trente-deux octets")
}

/// Un jeton ordinaire.
fn jeton() -> Token<'static> {
    Token {
        login: "marc",
        scope: Scope::one(Area::Mail, Rights::Write),
        expiry: MAINTENANT + HEURE,
        nonce: 0x0123_4567_89ab_cdef,
        holder: super::Holder::Absent,
    }
}

/// Émet le jeton, et rend son écriture.
fn emettre(token: &Token<'_>) -> std::vec::Vec<u8> {
    let mut place = [0_u8; ENCODED_OCTETS_MAX];
    issue(&clef(), token, MAINTENANT, &mut place)
        .expect("émissible")
        .as_bytes()
        .to_vec()
}

/// **CE QU'ON SCELLE SE RELIT À L'IDENTIQUE.**
#[test]
fn ce_qu_on_scelle_se_relit() {
    let attendu = jeton();
    let ecrit = emettre(&attendu);
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let lu = verify(&clef(), &ecrit, MAINTENANT, &mut place).expect("vérifiable");
    assert_eq!(lu, attendu);
}

/// Tous les noms de compte et toutes les portées font l'aller-retour.
#[test]
fn tous_les_champs_font_l_aller_retour() {
    for login in ["a", "marc", &"x".repeat(LOGIN_OCTETS_MAX)] {
        for bits in [0_u8, 0x01, 0x55, 0xaa, u8::MAX] {
            let attendu = Token {
                login,
                scope: Scope::from_bits(bits),
                expiry: MAINTENANT + 1,
                nonce: u64::from(bits),
                holder: super::Holder::Absent,
            };
            let ecrit = emettre(&attendu);
            let mut place = [0_u8; TOKEN_OCTETS_MAX];
            let lu = verify(&clef(), &ecrit, MAINTENANT, &mut place).expect("vérifiable");
            assert_eq!(lu, attendu, "{login} et {bits:#04x}");
        }
    }
}

/// **UNE AUTRE CLÉ N'OUVRE RIEN**, et c'est toute la raison d'être du sceau.
#[test]
fn une_autre_clef_n_ouvre_rien() {
    let ecrit = emettre(&jeton());
    let autre = Key::new(AUTRE).expect("trente-deux octets");
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let issue = verify(&autre, &ecrit, MAINTENANT, &mut place).expect_err("scellé ailleurs");
    assert_eq!(issue.reason(), Reason::BadToken);
}

/// **UN SEUL OCTET CHANGÉ SUFFIT À LE REFUSER**, où qu'il soit.
#[test]
fn un_octet_change_suffit_a_le_refuser() {
    let ecrit = emettre(&jeton());
    for rang in 0..ecrit.len() {
        let mut abime = ecrit.clone();
        // On remplace par un autre caractère de l'alphabet, pour que ce ne soit
        // pas le décodage qui refuse.
        abime[rang] = match abime[rang] {
            b'A' => b'B',
            _ => b'A',
        };
        let mut sortie = [0_u8; TOKEN_OCTETS_MAX];
        assert!(
            verify(&clef(), &abime, MAINTENANT, &mut sortie).is_err(),
            "l'octet {rang} a été changé et le jeton passe encore"
        );
    }
}

/// **UN JETON EXPIRÉ SE DIT, ET LE DIRE N'APPREND RIEN À QUI FORGE** : on ne
/// l'atteint qu'après un sceau valide.
#[test]
fn un_jeton_expire_se_dit() {
    let token = jeton();
    let ecrit = emettre(&token);
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    // Une microseconde avant : il vaut encore.
    assert!(verify(&clef(), &ecrit, token.expiry - 1, &mut place).is_ok());
    // À l'instant même : il ne vaut plus.
    let issue = verify(&clef(), &ecrit, token.expiry, &mut place).expect_err("expiré");
    assert_eq!(issue.reason(), Reason::TokenExpired);
    let issue = verify(&clef(), &ecrit, u64::MAX, &mut place).expect_err("expiré");
    assert_eq!(issue.reason(), Reason::TokenExpired);
}

/// **UN JETON NE SE RÉVOQUE PAS TOUT SEUL** : sa seule fin garantie est son
/// expiration, et l'émission la borne.
#[test]
fn la_vie_d_un_jeton_est_bornee_a_l_emission() {
    let mut trop = jeton();
    trop.expiry = MAINTENANT + LIFETIME_MAX_US + 1;
    let mut place = [0_u8; ENCODED_OCTETS_MAX];
    let faute = issue(&clef(), &trop, MAINTENANT, &mut place).expect_err("trop long");
    assert_eq!(faute.reason(), Reason::BadToken);

    // Pile la borne passe.
    let mut pile = jeton();
    pile.expiry = MAINTENANT + LIFETIME_MAX_US;
    assert!(issue(&clef(), &pile, MAINTENANT, &mut place).is_ok());
}

/// Un nom de compte vide ou trop long ne fait pas un jeton.
#[test]
fn un_nom_de_compte_impossible_se_refuse() {
    let long = "x".repeat(LOGIN_OCTETS_MAX + 1);
    for login in ["", long.as_str()] {
        let mut token = jeton();
        token.login = login;
        let mut place = [0_u8; ENCODED_OCTETS_MAX];
        let faute = issue(&clef(), &token, MAINTENANT, &mut place).expect_err("impossible");
        assert_eq!(faute.reason(), Reason::BadToken, "« {login} »");
    }
}

/// **UNE CLÉ TROP COURTE SE REFUSE**, et c'est notre faute : c'est la
/// configuration du serveur qui la fournit.
#[test]
fn une_clef_trop_courte_se_refuse() {
    for taille in 0..32_usize {
        let courte = std::vec![0x41_u8; taille];
        let issue = Key::new(&courte).expect_err("trop courte");
        assert_eq!(issue.reason(), Reason::BadKey, "{taille} octets");
    }
    // Trente-deux passent, et davantage aussi — on prend les trente-deux
    // premiers.
    assert!(Key::new(&[0x41_u8; 32]).is_ok());
    assert!(Key::new(&[0x41_u8; 64]).is_ok());
}

/// **UNE CLÉ NE S'AFFICHE PAS**, même en débogage.
#[test]
fn une_clef_ne_s_affiche_pas() {
    let dit = std::format!("{:?}", clef());
    assert!(!dit.contains("clef de trente"), "la clé a fui : {dit}");
    assert!(dit.contains("secret"));
    // Et le clonage n'y change rien.
    let copie = clef().clone();
    assert!(!std::format!("{copie:?}").contains("clef de trente"));
}

/// Ce qui ne se décode pas, ou ne fait pas la taille d'un jeton, se refuse.
#[test]
fn ce_qui_n_est_pas_un_jeton_se_refuse() {
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    for mauvais in [
        &b""[..],
        b"A",
        b"AAAA",
        // Hors de l'alphabet.
        b"AAA+",
        b"AAA/",
        b"AAA=",
        // Une longueur impossible en base64url.
        b"AAAAA",
        // Trop long pour un jeton.
        &[b'A'; ENCODED_OCTETS_MAX + 4],
    ] {
        let issue = verify(&clef(), mauvais, MAINTENANT, &mut place).expect_err("pas un jeton");
        assert_eq!(issue.reason(), Reason::BadToken, "{mauvais:?}");
    }
}

/// **UN JETON D'UNE AUTRE VERSION SE REFUSE** : la version fixe l'algorithme, et
/// il n'y en a qu'un.
#[test]
fn une_autre_version_se_refuse() {
    // On fabrique un jeton scellé dont le premier octet n'est pas la version.
    // Il faut sceller nous-mêmes, sinon c'est le sceau qui refuserait.
    let token = jeton();
    let ecrit = emettre(&token);
    let mut brut = [0_u8; TOKEN_OCTETS_MAX];
    let decode = crate::base64url::decode(&ecrit, &mut brut).expect("décodable");
    assert_eq!(decode.first(), Some(&VERSION));

    // Le même jeton avec une autre version, rescellé pour que seul le numéro de
    // version puisse le faire refuser.
    let mut modifie = decode.to_vec();
    modifie[0] = VERSION.wrapping_add(1);
    let coupe = modifie.len() - super::MAC_OCTETS;
    let sceau = ams_sasl::hmac_sha256(CLEF, modifie.get(..coupe).unwrap_or_default());
    modifie.truncate(coupe);
    modifie.extend_from_slice(&sceau);

    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let refait = crate::base64url::encode(&modifie, &mut ecrit).expect("écrivable");
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let issue = verify(&clef(), refait, MAINTENANT, &mut place).expect_err("autre version");
    assert_eq!(issue.reason(), Reason::BadToken);
}

/// **UNE LONGUEUR DE NOM QUI MENT SE REFUSE**, même scellée : deux jetons
/// authentiques désigneraient le même compte de deux façons.
#[test]
fn une_longueur_de_nom_qui_ment_se_refuse() {
    let ecrit = emettre(&jeton());
    let mut brut = [0_u8; TOKEN_OCTETS_MAX];
    let decode = crate::base64url::decode(&ecrit, &mut brut).expect("décodable");
    let mut modifie = decode.to_vec();
    // L'octet 18 porte la longueur du nom.
    modifie[18] = modifie[18].wrapping_add(1);
    let coupe = modifie.len() - super::MAC_OCTETS;
    let sceau = ams_sasl::hmac_sha256(CLEF, modifie.get(..coupe).unwrap_or_default());
    modifie.truncate(coupe);
    modifie.extend_from_slice(&sceau);

    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let refait = crate::base64url::encode(&modifie, &mut ecrit).expect("écrivable");
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let issue = verify(&clef(), refait, MAINTENANT, &mut place).expect_err("longueur menteuse");
    assert_eq!(issue.reason(), Reason::BadToken);
}

/// Un jeton sans nom de compte n'en est pas un.
#[test]
fn un_jeton_sans_nom_se_refuse() {
    // Dix-neuf octets d'en-tête et trente-deux de sceau, sans un octet de nom.
    let mut brut = std::vec![0_u8; 19];
    brut[0] = VERSION;
    let sceau = ams_sasl::hmac_sha256(CLEF, &brut);
    brut.extend_from_slice(&sceau);
    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let refait = crate::base64url::encode(&brut, &mut ecrit).expect("écrivable");
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let issue = verify(&clef(), refait, MAINTENANT, &mut place).expect_err("sans nom");
    assert_eq!(issue.reason(), Reason::BadToken);
}

/// Un nom de compte qui n'est pas de l'UTF-8 se refuse, même scellé.
#[test]
fn un_nom_qui_n_est_pas_de_l_utf8_se_refuse() {
    let mut brut = std::vec![0_u8; 19];
    brut[0] = VERSION;
    // Une expiration lointaine, pour que ce ne soit pas elle qui refuse.
    for (rang, octet) in u64::MAX.to_be_bytes().into_iter().enumerate() {
        brut[rang.saturating_add(2)] = octet;
    }
    brut[18] = 2;
    brut.extend_from_slice(&[0xff, 0xfe]);
    let sceau = ams_sasl::hmac_sha256(CLEF, &brut);
    brut.extend_from_slice(&sceau);
    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let refait = crate::base64url::encode(&brut, &mut ecrit).expect("écrivable");
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let issue = verify(&clef(), refait, MAINTENANT, &mut place).expect_err("pas de l'UTF-8");
    assert_eq!(issue.reason(), Reason::BadToken);
}

/// **NOTRE TAMPON, NOTRE FAUTE.**
#[test]
fn un_tampon_trop_court_est_notre_faute() {
    let token = jeton();
    let mut minuscule = [0_u8; 4];
    let faute = issue(&clef(), &token, MAINTENANT, &mut minuscule).expect_err("trop court");
    assert_eq!(faute.reason(), Reason::BufferTooSmall);

    let ecrit = emettre(&token);
    let mut minuscule = [0_u8; 4];
    let faute = verify(&clef(), &ecrit, MAINTENANT, &mut minuscule).expect_err("trop court");
    assert_eq!(faute.reason(), Reason::BufferTooSmall);
}

/// **LA PORTÉE DU JETON DOIT CONTENIR CELLE DE LA ROUTE.**
#[test]
fn l_autorisation_compare_les_portees() {
    let token = Token {
        login: "marc",
        scope: Scope::one(Area::Mail, Rights::Read),
        expiry: MAINTENANT + HEURE,
        nonce: 1,
        holder: super::Holder::Absent,
    };
    // Ce qui n'exige rien passe toujours.
    assert!(authorize(&token, None).is_ok());
    // Ce qu'il ouvre passe.
    assert!(authorize(&token, Some(Scope::one(Area::Mail, Rights::Read))).is_ok());
    assert!(authorize(&token, Some(Scope::none())).is_ok());
    // Ce qu'il n'ouvre pas ne passe pas.
    let issue = authorize(&token, Some(Scope::one(Area::Mail, Rights::Write)))
        .expect_err("il ne peut que lire");
    assert_eq!(issue.reason(), Reason::Forbidden);
    assert!(authorize(&token, Some(Scope::one(Area::Admin, Rights::Read))).is_err());
}

/// **LE NOM DU SCHÉMA EST INSENSIBLE À LA CASSE** (§11.1 de RFC 9110), et le
/// jeton ne l'est pas.
#[test]
fn le_schema_se_lit_sans_egard_a_la_casse() {
    for ecriture in [
        &b"Bearer abc"[..],
        b"bearer abc",
        b"BEARER abc",
        b"BeArEr abc",
    ] {
        assert_eq!(bearer(ecriture), Ok(&b"abc"[..]), "{ecriture:?}");
    }
}

/// Ce qui n'est pas un jeton porteur se refuse.
#[test]
fn ce_qui_n_est_pas_porteur_se_refuse() {
    for mauvais in [
        &b""[..],
        b"Bearer",
        b"Bearer ",
        b"Basic abc",
        b"Bear abc",
        b"Bearerabc",
        // **UN SEUL ESPACE** : deux écritures d'un même en-tête sont une de
        // trop, puisque c'est la valeur entière qu'un journal retient.
        b"Bearer  abc",
        b"Bearer abc def",
    ] {
        let faute = bearer(mauvais).expect_err("pas un jeton porteur");
        assert_eq!(faute.reason(), Reason::BadToken, "{mauvais:?}");
    }
}

/// **UN SECRET DE SCELLEMENT SE LIT À UN SEUL ENDROIT.**
///
/// Le serveur le lit pour vérifier les jetons, l'outil d'administration pour en
/// frapper. Deux lectures de la même chaîne finiraient par différer, et un secret
/// réputé bon d'un côté ne serait plus la même clé de l'autre.
#[test]
fn un_secret_hexadecimal_se_lit() {
    let trente_deux = "ab".repeat(32);
    let clef = key_from_hex(&trente_deux).expect("trente-deux octets");
    let attendue = Key::new(&[0xab; 32]).expect("de même");
    // Deux clés égales scellent le même jeton : c'est la seule égalité qui
    // compte, et `Key` ne se compare pas autrement.
    let jeton = Token {
        login: "marc",
        scope: Scope::one(Area::Admin, Rights::Write),
        expiry: 1_000,
        nonce: 7,
        holder: super::Holder::Absent,
    };
    let (mut ici, mut la) = ([0_u8; ENCODED_OCTETS_MAX], [0_u8; ENCODED_OCTETS_MAX]);
    assert_eq!(
        issue(&clef, &jeton, 0, &mut ici).expect("scellable"),
        issue(&attendue, &jeton, 0, &mut la).expect("scellable")
    );
}

/// **TROIS CAS, ET NON UNE SEULE FAUTE.**
///
/// Celui qui lit ce refus a écrit la configuration, et il a le droit de savoir ce
/// qu'il doit corriger. C'est l'exact contraire de ce qu'on dit à un client de
/// l'API, et pour la même raison.
#[test]
fn un_secret_refuse_dit_lequel_des_trois_cas() {
    let trente_deux = "ab".repeat(32);
    assert_eq!(
        key_from_hex(&trente_deux[..63]).expect_err("impair"),
        KeyProblem::OddLength
    );
    let mut fautif = trente_deux.clone();
    fautif.replace_range(0..2, "zz");
    assert_eq!(
        key_from_hex(&fautif).expect_err("pas de l'hexa"),
        KeyProblem::NotHex
    );
    assert_eq!(
        key_from_hex(&"ab".repeat(31)).expect_err("trop court"),
        KeyProblem::TooShort
    );
    assert_eq!(key_from_hex("").expect_err("vide"), KeyProblem::TooShort);
}

/// **UN CHIFFRE FAUTIF AU-DELÀ DU TRENTE-DEUXIÈME OCTET SE VOIT QUAND MÊME.**
///
/// La clé n'en retient que trente-deux, mais le reste est une faute de
/// configuration : la taire ferait accepter une chaîne que l'exploitant croit
/// correcte, et il ne saurait pas laquelle de ses deux moitiés est bonne.
#[test]
fn un_chiffre_fautif_au_dela_de_la_cle_se_dit() {
    let mut trop_long = "ab".repeat(40);
    trop_long.replace_range(78..80, "zz");
    assert_eq!(
        key_from_hex(&trop_long).expect_err("pas de l'hexa"),
        KeyProblem::NotHex
    );
    // Sans faute, une chaîne plus longue est acceptée : on n'en retient que le
    // début, et c'est ce que `Key::new` fait déjà.
    assert!(key_from_hex(&"ab".repeat(40)).is_ok());
}

// ── LA VERSION 2 (ADR-282 S0, étape 25 d'`analyse-a-la-reception.md`) ─────────

/// Une empreinte de clef d'administrateur d'essai.
const EMPREINTE: [u8; ADMIN_KEY_OCTETS] = [0x5a; ADMIN_KEY_OCTETS];

/// Un jeton v2 d'appareil, de courrier.
fn jeton_d_appareil() -> Token<'static> {
    Token {
        login: "marc",
        scope: Scope::one(Area::Mail, Rights::Write).with(Area::Submit, Rights::Write),
        expiry: MAINTENANT + HEURE,
        nonce: 0x0123_4567_89ab_cdef,
        holder: Holder::Device("a1b2c3"),
    }
}

/// Un jeton v2 d'administrateur.
fn jeton_d_administrateur() -> Token<'static> {
    Token {
        login: "thierry",
        scope: Scope::one(Area::Admin, Rights::Write).with(Area::Observe, Rights::Read),
        expiry: MAINTENANT + HEURE,
        nonce: 9,
        holder: Holder::AdminKey(&EMPREINTE),
    }
}

/// Émet un jeton v2, et rend son écriture.
fn emettre_v2(token: &Token<'_>) -> std::vec::Vec<u8> {
    let mut place = [0_u8; ENCODED_OCTETS_MAX];
    issue_v2(&clef(), token, MAINTENANT, &mut place)
        .expect("émissible")
        .as_bytes()
        .to_vec()
}

/// Scelle des octets bruts avec la clé d'essai, et les écrit : de quoi
/// atteindre ce que l'émetteur refuse d'écrire, et vérifier que la LECTURE le
/// refuse aussi.
fn sceller(clair: &[u8]) -> std::vec::Vec<u8> {
    let mut brut = clair.to_vec();
    brut.extend_from_slice(&ams_sasl::hmac_sha256(CLEF, clair));
    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    crate::base64url::encode(&brut, &mut ecrit)
        .expect("écrivable")
        .to_vec()
}

/// La partie en clair d'un jeton v2, champ par champ.
fn clair_v2(portees: u32, sorte: u8, login: &[u8], porteur: &[u8]) -> std::vec::Vec<u8> {
    let mut clair = std::vec![VERSION_V2];
    clair.extend_from_slice(&portees.to_be_bytes());
    clair.extend_from_slice(&u64::MAX.to_be_bytes());
    clair.extend_from_slice(&1_u64.to_be_bytes());
    clair.push(sorte);
    clair.push(u8::try_from(login.len()).expect("court"));
    clair.push(u8::try_from(porteur.len()).expect("court"));
    clair.extend_from_slice(login);
    clair.extend_from_slice(porteur);
    clair
}

/// La lecture d'octets scellés à la main : seule la forme du verdict compte.
fn lire(ecrit: &[u8]) -> Result<(), Reason> {
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    verify(&clef(), ecrit, MAINTENANT, &mut place)
        .map(|_| ())
        .map_err(|faute| faute.reason())
}

/// **LES VERSIONS SONT DISTINCTES**, puisque la même clé scelle les trois objets.
#[test]
fn la_version_2_ne_reprend_aucun_numero() {
    const { assert!(VERSION_V2 != VERSION) }
    const { assert!(VERSION_V2 != crate::invitation::VERSION) }
    const { assert!(VERSION_V2 != crate::challenge::VERSION) }
}

/// **CE QU'ON SCELLE EN VERSION 2 SE RELIT À L'IDENTIQUE**, porteur compris.
#[test]
fn un_jeton_v2_se_relit() {
    let longue = "d".repeat(DEVICE_OCTETS_MAX);
    let cas = [
        jeton_d_appareil(),
        jeton_d_administrateur(),
        Token {
            holder: Holder::Absent,
            ..jeton_d_appareil()
        },
        Token {
            holder: Holder::Device(longue.as_str()),
            login: "x",
            ..jeton_d_appareil()
        },
    ];
    for attendu in cas {
        let ecrit = emettre_v2(&attendu);
        let mut place = [0_u8; TOKEN_OCTETS_MAX];
        let lu = verify(&clef(), &ecrit, MAINTENANT, &mut place).expect("vérifiable");
        assert_eq!(lu, attendu);
    }
    // Le plus grand jeton possible tient dans les bornes annoncées.
    let nom = "n".repeat(LOGIN_OCTETS_MAX);
    let plus_grand = Token {
        login: nom.as_str(),
        holder: Holder::Device(longue.as_str()),
        ..jeton_d_appareil()
    };
    let ecrit = emettre_v2(&plus_grand);
    assert!(ecrit.len() <= ENCODED_OCTETS_MAX);
}

/// **LES DEUX VERSIONS SE VÉRIFIENT PENDANT LA TRANSITION** (étape 25) : un
/// jeton v1 vaut encore, et son porteur est toujours absent.
#[test]
fn un_jeton_v1_vaut_encore() {
    let ecrit = emettre(&jeton());
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let lu = verify(&clef(), &ecrit, MAINTENANT, &mut place).expect("vérifiable");
    assert_eq!(lu.holder, Holder::Absent);
}

/// **LA VERSION 1 NE SAIT PAS DIRE QUI TIENT LE JETON**, et l'émetteur refuse
/// plutôt que de le taire.
#[test]
fn la_version_1_refuse_un_porteur() {
    for holder in [Holder::Device("a1"), Holder::AdminKey(&EMPREINTE)] {
        let token = Token {
            holder,
            scope: Scope::one(Area::Observe, Rights::Read),
            ..jeton()
        };
        let mut place = [0_u8; ENCODED_OCTETS_MAX];
        let faute = issue(&clef(), &token, MAINTENANT, &mut place).expect_err("porteur");
        assert_eq!(faute.reason(), Reason::BadToken);
    }
}

/// **UN V2 SANS CLEF D'ADMINISTRATEUR POUR UNE PORTÉE ADMIN SE REFUSE**
/// (étape 25, ADR-282 QAA-2) — à l'émission comme à la lecture, et par l'un ou
/// l'autre des deux bits.
#[test]
fn l_administration_exige_une_clef_d_administrateur() {
    for scope in [
        Scope::one(Area::Admin, Rights::Read),
        Scope::one(Area::Admin, Rights::Write),
        // Le seul bit d'écriture, sans la lecture : `from_bits` le permet.
        Scope::from_bits(0b1000),
    ] {
        for holder in [Holder::Absent, Holder::Device("a1")] {
            let token = Token {
                scope,
                holder,
                ..jeton_d_appareil()
            };
            let mut place = [0_u8; ENCODED_OCTETS_MAX];
            let faute = issue_v2(&clef(), &token, MAINTENANT, &mut place).expect_err("admin");
            assert_eq!(faute.reason(), Reason::BadToken, "{scope:?} {holder:?}");
        }
        // Et la lecture d'un tel jeton, scellé à la main, le refuse aussi.
        for (sorte, porteur) in [(0_u8, &b""[..]), (1, b"a1")] {
            let ecrit = sceller(&clair_v2(u32::from(scope.bits()), sorte, b"marc", porteur));
            assert_eq!(lire(&ecrit), Err(Reason::BadToken), "{scope:?} {sorte}");
        }
    }
}

/// **UNE CLEF D'ADMINISTRATEUR N'OUVRE NI LE COURRIER NI LA SOUMISSION**
/// (ADR-282 D3), par aucun des deux bits.
#[test]
fn une_clef_d_administrateur_ne_lit_pas_le_courrier() {
    for bits in [0b0000_0001_u8, 0b0000_0010, 0b0001_0000, 0b0010_0000] {
        let scope = Scope::from_bits(bits).with(Area::Admin, Rights::Write);
        let token = Token {
            scope,
            ..jeton_d_administrateur()
        };
        let mut place = [0_u8; ENCODED_OCTETS_MAX];
        let faute = issue_v2(&clef(), &token, MAINTENANT, &mut place).expect_err("courrier");
        assert_eq!(faute.reason(), Reason::BadToken, "{bits:#010b}");
        let ecrit = sceller(&clair_v2(
            u32::from(scope.bits()),
            2,
            b"thierry",
            &EMPREINTE,
        ));
        assert_eq!(lire(&ecrit), Err(Reason::BadToken), "{bits:#010b}");
    }
    // La supervision lui reste permise EN PLUS de l'administration.
    let token = Token {
        scope: Scope::one(Area::Admin, Rights::Read).with(Area::Observe, Rights::Write),
        ..jeton_d_administrateur()
    };
    let ecrit = emettre_v2(&token);
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    assert_eq!(
        verify(&clef(), &ecrit, MAINTENANT, &mut place).expect("vérifiable"),
        token
    );
}

/// **UNE CLEF D'ADMINISTRATEUR ADMINISTRE** : sans aucun bit `admin` — la
/// supervision seule, ou rien du tout —, elle n'a rien à faire dans un jeton.
#[test]
fn une_clef_d_administrateur_sans_administration_se_refuse() {
    for scope in [Scope::one(Area::Observe, Rights::Write), Scope::none()] {
        let token = Token {
            scope,
            ..jeton_d_administrateur()
        };
        let mut place = [0_u8; ENCODED_OCTETS_MAX];
        let faute = issue_v2(&clef(), &token, MAINTENANT, &mut place).expect_err("sans admin");
        assert_eq!(faute.reason(), Reason::BadToken, "{scope:?}");
        let ecrit = sceller(&clair_v2(
            u32::from(scope.bits()),
            2,
            b"thierry",
            &EMPREINTE,
        ));
        assert_eq!(lire(&ecrit), Err(Reason::BadToken), "{scope:?}");
    }
}

/// **UN NOM PLUS LONG QUE LA BORNE SE REFUSE À LA LECTURE**, dans les deux
/// versions, même scellé : le tampon commun a grandi avec la version 2, et un
/// v1 aurait pu porter un nom que `issue` refuse d'écrire.
#[test]
fn un_nom_trop_long_se_refuse_a_la_lecture() {
    let long = [b'x'; LOGIN_OCTETS_MAX + 1];
    // Version 1 : en-tête de dix-neuf octets, expiration lointaine.
    let mut v1 = std::vec![0_u8; 19];
    v1[0] = VERSION;
    v1[1] = 0b01;
    for (rang, octet) in u64::MAX.to_be_bytes().into_iter().enumerate() {
        v1[rang + 2] = octet;
    }
    v1[18] = u8::try_from(long.len()).expect("court");
    v1.extend_from_slice(&long);
    assert_eq!(lire(&sceller(&v1)), Err(Reason::BadToken));
    // À la borne, il passe : c'est bien la longueur qui refuse.
    v1[18] = u8::try_from(LOGIN_OCTETS_MAX).expect("court");
    v1.pop();
    assert!(lire(&sceller(&v1)).is_ok());

    // Version 2.
    assert_eq!(
        lire(&sceller(&clair_v2(1, 1, &long, b"a1"))),
        Err(Reason::BadToken)
    );
    assert!(lire(&sceller(&clair_v2(1, 1, &long[1..], b"a1"))).is_ok());
}

/// **UN NOM ANNONCÉ PLUS LONG QUE CE QUI RESTE SE REFUSE**, même scellé.
#[test]
fn un_nom_annonce_plus_long_que_le_jeton_se_refuse() {
    let mut clair = clair_v2(1, 1, b"marc", b"a1");
    // L'octet 22 porte la longueur du nom.
    clair[22] = 60;
    assert_eq!(lire(&sceller(&clair)), Err(Reason::BadToken));
}

/// **UN DOMAINE QUI N'EXISTE PAS ENCORE NE S'OUVRE PAS PAR AVANCE** : les
/// vingt-quatre bits réservés se refusent, même scellés.
#[test]
fn un_bit_de_portee_reserve_se_refuse() {
    for rang in 8..32 {
        let portees = 0b0000_0001_u32 | (1_u32 << rang);
        let ecrit = sceller(&clair_v2(portees, 1, b"marc", b"a1"));
        assert_eq!(lire(&ecrit), Err(Reason::BadToken), "bit {rang}");
    }
    // Sans lui, le même jeton passe : c'est bien le bit qui refuse.
    let ecrit = sceller(&clair_v2(0b0000_0001, 1, b"marc", b"a1"));
    assert!(lire(&ecrit).is_ok());
}

/// **UN PORTEUR MAL FORMÉ SE REFUSE, MÊME SCELLÉ** : sorte inconnue, longueur
/// qui ne va pas avec la sorte, identifiant qui n'est pas de l'UTF-8.
#[test]
fn un_porteur_mal_forme_se_refuse() {
    let trop_long = [b'd'; DEVICE_OCTETS_MAX + 1];
    let cas: [(u32, u8, &[u8]); 8] = [
        // Aucun porteur, mais des octets.
        (1, 0, b"a1"),
        // Un appareil sans identifiant, ou trop long.
        (1, 1, b""),
        (1, 1, &trop_long),
        // Un identifiant qui n'est pas de l'UTF-8.
        (1, 1, &[0xff, 0xfe]),
        // Une empreinte trop courte, trop longue, absente.
        (0b100, 2, &[0x5a; ADMIN_KEY_OCTETS - 1]),
        (0b100, 2, &[0x5a; ADMIN_KEY_OCTETS + 1]),
        (0b100, 2, b""),
        // Une sorte que la liste fermée ne connaît pas.
        (1, 3, b"a1"),
    ];
    for (portees, sorte, porteur) in cas {
        let ecrit = sceller(&clair_v2(portees, sorte, b"marc", porteur));
        assert_eq!(lire(&ecrit), Err(Reason::BadToken), "{sorte} {porteur:?}");
    }
}

/// **UNE LONGUEUR QUI MENT SE REFUSE, MÊME SCELLÉE**, et un nom vide ou qui
/// n'est pas de l'UTF-8 aussi.
#[test]
fn les_longueurs_d_un_jeton_v2_ne_mentent_pas() {
    // Un octet de plus que les longueurs annoncées.
    let mut plus = clair_v2(1, 1, b"marc", b"a1");
    plus.push(b'x');
    assert_eq!(lire(&sceller(&plus)), Err(Reason::BadToken));
    // Un octet de moins.
    let mut moins = clair_v2(1, 1, b"marc", b"a1");
    moins.pop();
    assert_eq!(lire(&sceller(&moins)), Err(Reason::BadToken));
    // Un nom vide, le porteur prenant toute la place.
    assert_eq!(
        lire(&sceller(&clair_v2(1, 1, b"", b"a1"))),
        Err(Reason::BadToken)
    );
    // Un nom qui n'est pas de l'UTF-8.
    assert_eq!(
        lire(&sceller(&clair_v2(1, 1, &[0xff, 0xfe], b"a1"))),
        Err(Reason::BadToken)
    );
    // Un en-tête tronqué : plus long qu'un en-tête v1, plus court qu'un v2.
    let mut court = std::vec![VERSION_V2];
    court.resize(22, 0);
    assert_eq!(lire(&sceller(&court)), Err(Reason::BadToken));
}

/// **L'ÉMETTEUR V2 REFUSE CE QU'IL A ANNONCÉ REFUSER**, et rien d'autre.
#[test]
fn l_emetteur_v2_refuse_ce_qu_il_annonce() {
    let trop_long = "d".repeat(DEVICE_OCTETS_MAX + 1);
    let nom_trop_long = "x".repeat(LOGIN_OCTETS_MAX + 1);
    let cas = [
        Token {
            login: "",
            ..jeton_d_appareil()
        },
        Token {
            login: nom_trop_long.as_str(),
            ..jeton_d_appareil()
        },
        Token {
            expiry: MAINTENANT + LIFETIME_MAX_US + 1,
            ..jeton_d_appareil()
        },
        Token {
            holder: Holder::Device(""),
            ..jeton_d_appareil()
        },
        Token {
            holder: Holder::Device(trop_long.as_str()),
            ..jeton_d_appareil()
        },
    ];
    for token in cas {
        let mut place = [0_u8; ENCODED_OCTETS_MAX];
        let faute = issue_v2(&clef(), &token, MAINTENANT, &mut place).expect_err("refusé");
        assert_eq!(faute.reason(), Reason::BadToken, "{token:?}");
    }
    // Le tampon trop court est notre faute, comme en version 1.
    let mut minuscule = [0_u8; 4];
    let faute =
        issue_v2(&clef(), &jeton_d_appareil(), MAINTENANT, &mut minuscule).expect_err("court");
    assert_eq!(faute.reason(), Reason::BufferTooSmall);
}

/// **UN JETON V2 EXPIRÉ SE DIT**, et une autre clé ne l'ouvre pas.
#[test]
fn un_jeton_v2_expire_ou_scelle_ailleurs_se_refuse() {
    let token = jeton_d_administrateur();
    let ecrit = emettre_v2(&token);
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    let faute = verify(&clef(), &ecrit, token.expiry, &mut place).expect_err("expiré");
    assert_eq!(faute.reason(), Reason::TokenExpired);
    let autre = Key::new(AUTRE).expect("trente-deux octets");
    let faute = verify(&autre, &ecrit, MAINTENANT, &mut place).expect_err("ailleurs");
    assert_eq!(faute.reason(), Reason::BadToken);
    // Et un seul octet changé suffit, où qu'il soit.
    for rang in 0..ecrit.len() {
        let mut abime = ecrit.clone();
        abime[rang] = match abime[rang] {
            b'A' => b'B',
            _ => b'A',
        };
        assert!(
            verify(&clef(), &abime, MAINTENANT, &mut place).is_err(),
            "l'octet {rang}"
        );
    }
}
