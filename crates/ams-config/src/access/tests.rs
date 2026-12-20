// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use ams_guard::{Network, Source};

use super::{
    ACCESS_NETWORKS_MAX, ACCESS_RULES_MAX, AccessMode, AccessRule, decode_access, encode_access,
};
use crate::ams_access_capnp::{Mode, access};
use crate::codec::Error;

fn regle(login: &str, mode: AccessMode, reseaux: &[&str]) -> AccessRule {
    AccessRule {
        login: login.to_string(),
        mode,
        networks: reseaux
            .iter()
            .map(|texte| Network::parse(texte).expect("un réseau"))
            .collect(),
    }
}

/// Une règle écrite À LA MAIN, sans passer par l'encodeur — qui refuserait ce
/// que ces essais veulent faire lire.
type Brute<'a> = (&'a [u8], Mode, &'a [(&'a [u8], u8)]);

fn brut(regles: &[Brute<'_>]) -> Vec<u8> {
    let mut message = capnp::message::Builder::new_default();
    {
        let ecrit = message.init_root::<access::Builder<'_>>();
        let mut liste = ecrit.init_rules(u32::try_from(regles.len()).expect("court"));
        for (rang, (login, mode, reseaux)) in (0_u32..).zip(regles) {
            let mut case = liste.reborrow().get(rang);
            case.set_login(capnp::text::Reader(login));
            case.set_mode(*mode);
            let mut places = case.init_networks(u32::try_from(reseaux.len()).expect("court"));
            for (rang, (adresse, prefixe)) in (0_u32..).zip(*reseaux) {
                let mut place = places.reborrow().get(rang);
                place.set_address(adresse);
                place.set_prefix(*prefixe);
            }
        }
    }
    capnp::serialize::write_message_to_words(&message)
}

const ICI: (&[u8], u8) = (&[192, 0, 2, 0], 24);

#[test]
fn un_fichier_ecrit_se_relit_a_l_identique() {
    let ecrites = [
        regle(
            "sonde",
            AccessMode::Enforce,
            &["192.0.2.0/24", "2001:db8::/48"],
        ),
        regle("jean", AccessMode::Observe, &["198.51.100.7"]),
    ];
    let octets = encode_access(&ecrites).expect("encodable");
    assert_eq!(decode_access(&octets).expect("relisible"), ecrites);
    let vide = encode_access(&[]).expect("encodable");
    assert!(decode_access(&vide).expect("relisible").is_empty());
}

#[test]
fn une_regle_permet_ses_reseaux_et_eux_seuls() {
    let sonde = regle(
        "sonde",
        AccessMode::Enforce,
        &["192.0.2.0/24", "2001:db8::7"],
    );
    assert!(sonde.allows(Source::V4([192, 0, 2, 9])));
    assert!(!sonde.allows(Source::V4([198, 51, 100, 9])));
    // UNE ADRESSE SEULE VAUT POUR ELLE SEULE : sa voisine du même `/64` n'y est
    // pas.
    let mut voisine = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    assert!(sonde.allows(Source::V6(voisine)));
    voisine[15] = 8;
    assert!(!sonde.allows(Source::V6(voisine)));
}

#[test]
fn ce_qu_une_regle_ne_peut_pas_etre_se_refuse() {
    // Le témoin passe : chaque refus qui suit tient à sa seule faute.
    assert!(decode_access(&brut(&[(b"sonde", Mode::Enforce, &[ICI])])).is_ok());
    let mappee: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 0];
    let fautes: [(Brute<'_>, &str); 8] = [
        ((b"sonde", Mode::Unset, &[ICI]), "mode"),
        ((b"sonde", Mode::Enforce, &[]), "aucun réseau"),
        ((b"sonde", Mode::Enforce, &[ICI, ICI]), "deux fois"),
        (
            (b"sonde", Mode::Enforce, &[(&[192, 0, 2], 24)]),
            "mal formé",
        ),
        (
            (b"sonde", Mode::Enforce, &[(&[192, 0, 2, 7], 24)]),
            "mal formé",
        ),
        (
            (b"sonde", Mode::Enforce, &[(&[0, 0, 0, 0], 0)]),
            "mal formé",
        ),
        (
            (b"sonde", Mode::Enforce, &[(&[192, 0, 2, 0], 33)]),
            "mal formé",
        ),
        // Une IPv4 écrite en IPv6 : lisible, et pourtant pas sous sa forme.
        ((b"sonde", Mode::Enforce, &[(mappee, 120)]), "mal formé"),
    ];
    for (faute, attendu) in fautes {
        let dit = decode_access(&brut(&[faute])).expect_err("refusé");
        assert!(dit.to_string().contains(attendu), "{dit}");
        assert!(dit.to_string().contains("sonde"), "{dit}");
    }
    let double: Brute<'_> = (b"sonde", Mode::Observe, &[ICI]);
    assert_eq!(
        decode_access(&brut(&[double, double])).err(),
        Some(Error::BadAccess(
            String::from("sonde"),
            "deux règles pour ce compte"
        ))
    );
    assert!(matches!(
        decode_access(&brut(&[(b"../etc", Mode::Observe, &[ICI])])),
        Err(Error::WeakAccount { .. })
    ));
    assert_eq!(
        decode_access(&brut(&[(b"so\xffnde", Mode::Observe, &[ICI])])).err(),
        Some(Error::NotUtf8)
    );
    assert!(decode_access(b"ceci n'est pas un fichier").is_err());
}

#[test]
fn les_bornes_se_tiennent_a_l_ecriture_comme_a_la_lecture() {
    let mut pleine = regle("sonde", AccessMode::Observe, &[]);
    for rang in 0..ACCESS_NETWORKS_MAX {
        let dernier = u8::try_from(rang).expect("petit");
        pleine
            .networks
            .push(Network::new(Source::V4([192, 0, 2, dernier]), 32).expect("un réseau"));
    }
    // LE PIRE FICHIER PERMIS SE RELIT : toutes les règles, pleines, au nom le
    // plus long. Une borne de lecture plus basse refuserait ce que l'autre
    // annonce permis.
    let mut beaucoup: Vec<AccessRule> = (0..ACCESS_RULES_MAX)
        .map(|rang| AccessRule {
            login: alloc::format!("{rang:064}"),
            ..pleine.clone()
        })
        .collect();
    let octets = encode_access(&beaucoup).expect("encodable");
    assert_eq!(decode_access(&octets).expect("relisible"), beaucoup);
    beaucoup.push(regle("de-trop", AccessMode::Observe, &["192.0.2.0/24"]));
    assert_eq!(
        encode_access(&beaucoup).err(),
        Some(Error::TooLong("rules"))
    );

    pleine
        .networks
        .push(Network::parse("198.51.100.0/24").expect("un réseau"));
    assert_eq!(
        encode_access(&[pleine]).err(),
        Some(Error::TooLong("networks"))
    );
}

/// **AUCUN OCTET RETOURNÉ NE FAIT PANIQUER**, et un mode qu'on ne connaît pas
/// ne se lit jamais comme « observer ».
#[test]
fn un_fichier_corrompu_ne_fait_jamais_paniquer() {
    let sain = encode_access(&[regle("sonde", AccessMode::Enforce, &["192.0.2.0/24"])])
        .expect("encodable");
    let (mut refuses, mut acceptes, mut modes) = (0_u32, 0_u32, 0_u32);
    for position in 0..sain.len() {
        for masque in [0xFF_u8, 0x01, 0x40, 0x80] {
            let mut corrompu = sain.clone();
            corrompu[position] ^= masque;
            match decode_access(&corrompu) {
                // Aucun de ces masques ne change `enforce` en `observe` : une
                // règle relue en observation l'aurait été par défaut.
                Ok(regles) => {
                    assert!(regles.iter().all(|regle| regle.mode == AccessMode::Enforce));
                    acceptes += 1;
                }
                Err(faute) => {
                    modes += u32::from(
                        faute
                            == Error::BadAccess(String::from("sonde"), "un mode absent ou inconnu"),
                    );
                    refuses += 1;
                }
            }
        }
    }
    assert!(refuses > 0 && acceptes > 0);
    // Les deux octets du mode, sous chacun des quatre masques.
    assert_eq!(modes, 8);
}

#[test]
fn les_types_se_copient_et_se_deboguent() {
    let une = regle("sonde", AccessMode::Enforce, &["192.0.2.0/24"]);
    assert_eq!(une.clone(), une);
    assert!(!alloc::format!("{une:?}").is_empty());
}
