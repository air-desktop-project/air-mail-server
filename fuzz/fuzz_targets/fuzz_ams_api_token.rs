// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Cible : les jetons porteurs de l'API REST.**
//!
//! # Pourquoi celle-ci
//!
//! Un jeton est ce qu'un attaquant contrôle entièrement, et ce qui décide de
//! tout : il porte le compte pour qui il vaut et les pouvoirs qu'il ouvre. Une
//! seule suite d'octets qui se ferait accepter sans avoir été scellée
//! donnerait tous les pouvoirs qu'elle s'attribue.
//!
//! Et le danger n'est pas seulement la contrefaçon. Deux écritures d'un même
//! jeton, un champ lu avant d'être authentifié, une longueur qui ment : chacune
//! ouvre une porte différente, et aucune ne se voit à l'exécution.
//!
//! # Les propriétés
//!
//! 1. **Rien ne panique**, quels que soient les octets présentés.
//! 2. **RIEN NE SE VÉRIFIE SANS AVOIR ÉTÉ SCELLÉ AVEC LA BONNE CLÉ.** C'est la
//!    propriété entière : des octets arbitraires ne doivent jamais passer, et
//!    ceux scellés avec une autre clé non plus.
//! 3. **CE QU'ON SCELLE SE RELIT EXACTEMENT** — compte, portées, expiration,
//!    identifiant. Un aller-retour qui perdrait un bit de portée donnerait un
//!    pouvoir qu'on n'a pas accordé.
//! 4. **UN SEUL OCTET CHANGÉ SUFFIT À LE REFUSER**, où qu'il soit dans
//!    l'écriture.
//! 5. **UN JETON N'OUVRE JAMAIS PLUS QUE SA PORTÉE** : `authorize` n'accorde que
//!    ce que `contains` accorde, et un jeton vide n'ouvre rien.
//! 6. **UNE ÉCRITURE NON CANONIQUE SE REFUSE** (§3.5 de RFC 4648) : sans cela,
//!    plusieurs écritures désignent le même jeton, et une révocation cesse de
//!    reconnaître ce qu'elle a révoqué.
//! 7. **UN JETON EXPIRÉ NE SE VÉRIFIE JAMAIS**, quelle que soit l'heure qu'on
//!    présente.
//! 8. **LA VERSION 2 FAIT L'ALLER-RETOUR, PORTEUR COMPRIS** (ADR-282 S0), et son
//!    émetteur ne refuse que ce qu'il annonce : nom, vie, identifiant
//!    d'appareil, et les deux règles du porteur — l'administration à la seule
//!    clef d'administrateur, qui administre toujours et n'ouvre jamais le
//!    courrier ni la soumission. Ce qu'il accepte se relit à l'identique ; un
//!    octet changé le fait refuser.
//! 9. **CE QUE LE LECTEUR V2 ACCEPTE, L'ÉMETTEUR L'AURAIT ÉCRIT, OCTET POUR
//!    OCTET.** Une partie en clair ARBITRAIRE, préfixée de `0x04` et scellée
//!    avec la bonne clé — donc tout ce que le sceau laisse passer —, ne fait
//!    jamais paniquer ; si elle est acceptée, elle ne pose aucun bit réservé,
//!    son porteur convient à sa portée, et `issue_v2` du jeton lu redonne
//!    exactement l'écriture présentée. Sans cette canonicité, deux écritures
//!    scellées désigneraient le même jeton.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use ams_api::{
    ADMIN_KEY_OCTETS, Area, ENCODED_OCTETS_MAX, Holder, Key, LIFETIME_MAX_US, LOGIN_OCTETS_MAX,
    Reason, Rights, Scope, TOKEN_DEVICE_OCTETS_MAX, TOKEN_OCTETS_MAX, TOKEN_VERSION_V2, Token,
    authorize, bearer, issue, issue_v2, verify,
};

/// Ce qu'on soumet.
#[derive(Arbitrary, Debug)]
struct Entree<'a> {
    /// Des octets bruts, tels qu'un client les présenterait.
    presente: &'a [u8],
    /// La clé du serveur.
    clef: [u8; 32],
    /// Une autre clé, qui ne doit rien ouvrir de la première.
    autre: [u8; 32],
    /// Un compte, ses pouvoirs, son heure et son identifiant.
    login: &'a str,
    bits: u8,
    vie: u32,
    nonce: u64,
    /// L'instant qu'on présente.
    maintenant: u64,
    /// Ce que la route demande.
    voulue: u8,
    /// Le rang d'un octet à changer.
    abime: u16,
    /// Une valeur de champ `Authorization`.
    entete: &'a [u8],
    /// La sorte de porteur d'un jeton v2, et de quoi le nommer.
    sorte: u8,
    appareil: &'a str,
    empreinte: [u8; ADMIN_KEY_OCTETS],
    /// Une partie en clair v2 arbitraire, sans son octet de version.
    clair_v2: &'a [u8],
}

fuzz_target!(|entree: Entree| {
    let Ok(clef) = Key::new(&entree.clef) else {
        return;
    };
    let Ok(autre) = Key::new(&entree.autre) else {
        return;
    };

    // PROPRIÉTÉ 2 : des octets arbitraires ne passent pas — sauf s'ils sont
    // exactement un jeton que cette clé a scellé, ce que le hasard ne trouve
    // pas.
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    if let Err(faute) = verify(&clef, entree.presente, entree.maintenant, &mut place) {
        assert!(
            matches!(
                faute.reason(),
                Reason::BadToken | Reason::TokenExpired | Reason::BufferTooSmall
            ),
            "une faute inattendue : {faute:?}"
        );
    }

    // On émet un jeton, si les champs le permettent.
    let expiry = entree.maintenant.saturating_add(u64::from(entree.vie));

    // PROPRIÉTÉ 8 : la version 2.
    version_2(&entree, &clef, expiry);
    // PROPRIÉTÉ 9 : ce que le lecteur v2 accepte de n'importe quoi de scellé.
    v2_scelle_arbitraire(&entree, &clef);

    let attendu = Token {
        login: entree.login,
        scope: Scope::from_bits(entree.bits),
        expiry,
        nonce: entree.nonce,
        holder: Holder::Absent,
    };
    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let Ok(jeton) = issue(&clef, &attendu, entree.maintenant, &mut ecrit) else {
        // L'émission ne refuse que ce qu'elle a annoncé refuser.
        assert!(
            entree.login.is_empty()
                || entree.login.len() > LOGIN_OCTETS_MAX
                || expiry > entree.maintenant.saturating_add(LIFETIME_MAX_US),
            "l'émission a refusé un jeton licite : {attendu:?}"
        );
        return;
    };
    let jeton = jeton.as_bytes().to_vec();

    // L'écriture ne porte que l'alphabet de §5 de RFC 4648.
    assert!(
        jeton
            .iter()
            .all(|octet| octet.is_ascii_alphanumeric() || *octet == b'-' || *octet == b'_'),
        "un caractère hors alphabet est écrit"
    );

    // PROPRIÉTÉS 3 et 7 : l'aller-retour, et l'expiration.
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    match verify(&clef, &jeton, entree.maintenant, &mut place) {
        Ok(lu) => {
            assert_eq!(lu, attendu, "un aller-retour a changé le jeton");
            assert!(entree.maintenant < expiry, "un jeton expiré s'est vérifié");
            // PROPRIÉTÉ 5 : il n'ouvre jamais plus que sa portée.
            let voulue = Scope::from_bits(entree.voulue);
            assert_eq!(
                authorize(&lu, Some(voulue)).is_ok(),
                lu.scope.contains(voulue),
                "l'autorisation ne suit pas la portée"
            );
            assert!(authorize(&lu, None).is_ok(), "ce qui n'exige rien passe");
            // Un jeton vide n'ouvre aucun domaine.
            if lu.scope == Scope::none() {
                for area in Area::TOUS {
                    assert!(authorize(&lu, Some(Scope::one(area, Rights::Read))).is_err());
                }
            }
        }
        Err(faute) => assert_eq!(
            faute.reason(),
            Reason::TokenExpired,
            "un jeton qu'on vient d'émettre ne se vérifie pas"
        ),
    }

    // PROPRIÉTÉ 7 : passé l'expiration, jamais.
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    if let Ok(lu) = verify(&clef, &jeton, expiry, &mut place) {
        panic!("un jeton s'est vérifié à son heure d'expiration : {lu:?}");
    }
    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    assert!(
        verify(&clef, &jeton, u64::MAX, &mut place).is_err(),
        "un jeton s'est vérifié à la fin des temps"
    );

    // PROPRIÉTÉ 2 : une autre clé n'ouvre rien.
    if entree.clef != entree.autre {
        let mut place = [0_u8; TOKEN_OCTETS_MAX];
        let faute = verify(&autre, &jeton, entree.maintenant, &mut place)
            .expect_err("une autre clé a ouvert le jeton");
        assert_eq!(faute.reason(), Reason::BadToken);
    }

    // PROPRIÉTÉ 4 : un seul octet changé suffit.
    if !jeton.is_empty() {
        let rang = usize::from(entree.abime) % jeton.len();
        let mut abime = jeton.clone();
        abime[rang] = match abime[rang] {
            b'A' => b'B',
            _ => b'A',
        };
        if abime != jeton {
            let mut place = [0_u8; TOKEN_OCTETS_MAX];
            assert!(
                verify(&clef, &abime, entree.maintenant, &mut place).is_err(),
                "l'octet {rang} a été changé et le jeton passe encore"
            );
        }
    }

    // PROPRIÉTÉ 6 : le remplissage ajouté ne fait pas une seconde écriture.
    for suffixe in [&b"="[..], b"==", b"A", b" "] {
        let mut avec = jeton.clone();
        avec.extend_from_slice(suffixe);
        let mut place = [0_u8; TOKEN_OCTETS_MAX];
        assert!(
            verify(&clef, &avec, entree.maintenant, &mut place).is_err(),
            "une seconde écriture du même jeton est passée : {suffixe:?}"
        );
    }

    // Le champ `Authorization` : ce qu'il rend est toujours une part de ce
    // qu'on lui a donné, et ne porte jamais d'espace.
    if let Ok(porte) = bearer(entree.entete) {
        assert!(!porte.is_empty(), "un jeton vide est passé");
        assert!(!porte.contains(&b' '), "un jeton avec une espace est passé");
        assert!(
            porte.len() < entree.entete.len(),
            "le schéma n'a pas été ôté"
        );
    }
    // Et notre propre écriture s'y relit.
    let mut entete = std::vec::Vec::from(&b"Bearer "[..]);
    entete.extend_from_slice(&jeton);
    assert_eq!(
        bearer(&entete),
        Ok(jeton.as_slice()),
        "notre propre en-tête ne se relit pas"
    );
});

/// La propriété 8 : l'aller-retour d'un jeton v2, et ce que l'émetteur refuse.
fn version_2(entree: &Entree<'_>, clef: &Key, expiry: u64) {
    let holder = match entree.sorte % 3 {
        0 => Holder::Absent,
        1 => Holder::Device(entree.appareil),
        _ => Holder::AdminKey(&entree.empreinte),
    };
    let attendu = Token {
        login: entree.login,
        scope: Scope::from_bits(entree.bits),
        expiry,
        nonce: entree.nonce,
        holder,
    };
    // Les deux règles du porteur, réécrites ici à partir des bits : l'écrire
    // une seconde fois, autrement, est ce qui permet de voir que la première
    // se trompe.
    let incoherent = !convient(entree.bits, &holder);
    let appareil_impossible = matches!(holder, Holder::Device(id)
        if id.is_empty() || id.len() > TOKEN_DEVICE_OCTETS_MAX);

    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let Ok(jeton) = issue_v2(clef, &attendu, entree.maintenant, &mut ecrit) else {
        assert!(
            entree.login.is_empty()
                || entree.login.len() > LOGIN_OCTETS_MAX
                || expiry > entree.maintenant.saturating_add(LIFETIME_MAX_US)
                || appareil_impossible
                || incoherent,
            "l'émission v2 a refusé un jeton licite : {attendu:?}"
        );
        return;
    };
    assert!(
        !incoherent,
        "un porteur incohérent a été scellé : {attendu:?}"
    );
    let jeton = jeton.as_bytes().to_vec();

    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    match verify(clef, &jeton, entree.maintenant, &mut place) {
        Ok(lu) => assert_eq!(lu, attendu, "un aller-retour v2 a changé le jeton"),
        Err(faute) => assert_eq!(faute.reason(), Reason::TokenExpired),
    }

    if !jeton.is_empty() {
        let rang = usize::from(entree.abime) % jeton.len();
        let mut abime = jeton.clone();
        abime[rang] = match abime[rang] {
            b'A' => b'B',
            _ => b'A',
        };
        let mut place = [0_u8; TOKEN_OCTETS_MAX];
        assert!(
            verify(clef, &abime, entree.maintenant, &mut place).is_err(),
            "l'octet {rang} d'un jeton v2 a été changé et il passe encore"
        );
    }
}

/// Les deux règles du porteur, réécrites ici à partir des bits.
fn convient(bits: u8, holder: &Holder<'_>) -> bool {
    let administre = bits & 0b0000_1100 != 0;
    let courrier = bits & 0b0011_0011 != 0;
    match holder {
        Holder::AdminKey(_) => administre && !courrier,
        Holder::Absent | Holder::Device(_) => !administre,
    }
}

/// L'alphabet de §5 de RFC 4648.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Écrit ces octets en base64url sans remplissage — l'écriture canonique que
/// `verify` attend. `ams-api` n'exporte pas son encodeur.
fn en_base64url(octets: &[u8]) -> std::vec::Vec<u8> {
    let mut sortie = std::vec::Vec::new();
    for bloc in octets.chunks(3) {
        let a = u32::from(bloc[0]);
        let b = bloc.get(1).copied().map_or(0, u32::from);
        let c = bloc.get(2).copied().map_or(0, u32::from);
        let n = (a << 16) | (b << 8) | c;
        let signes = bloc.len() + 1;
        for rang in 0..signes {
            let indice = (n >> (18 - 6 * rang)) & 0x3f;
            sortie.push(ALPHABET[usize::try_from(indice).unwrap_or(0)]);
        }
    }
    sortie
}

/// La propriété 9.
fn v2_scelle_arbitraire(entree: &Entree<'_>, clef: &Key) {
    let mut brut = std::vec![TOKEN_VERSION_V2];
    brut.extend_from_slice(entree.clair_v2);
    let sceau = ams_sasl::hmac_sha256(&entree.clef, &brut);
    brut.extend_from_slice(&sceau);
    let presente = en_base64url(&brut);

    let mut place = [0_u8; TOKEN_OCTETS_MAX];
    // Aucune panique, quoi qu'il arrive.
    let Ok(lu) = verify(clef, &presente, entree.maintenant, &mut place) else {
        return;
    };
    // Aucun bit réservé : les octets 1 à 4 sont la portée.
    let portees = u32::from_be_bytes([brut[1], brut[2], brut[3], brut[4]]);
    assert!(portees <= 0xff, "un bit de portée réservé a été accepté");
    assert!(
        convient(lu.scope.bits(), &lu.holder),
        "un porteur incohérent a été accepté : {lu:?}"
    );
    // Canonicité : l'émetteur redonne exactement l'écriture présentée. On
    // l'émet à un instant où l'expiration tient sous la borne de vie.
    let instant = lu.expiry.saturating_sub(LIFETIME_MAX_US);
    let mut ecrit = [0_u8; ENCODED_OCTETS_MAX];
    let refait = issue_v2(clef, &lu, instant, &mut ecrit)
        .unwrap_or_else(|faute| panic!("un jeton lu ne se réémet pas ({faute:?}) : {lu:?}"));
    assert_eq!(
        refait.as_bytes(),
        presente.as_slice(),
        "deux écritures scellées du même jeton v2"
    );
}
