//! Fuzz : le fichier des adresses permises — **ce qui se lit se réécrit, et rien
//! de ce qui se lit n'autorise tout le monde**.
//!
//! Ce fichier décide de qui entre. Un octet retourné ne doit ni faire paniquer
//! le serveur, ni changer une règle qui refuse en une règle qui laisse passer
//! l'Internet entier.
//!
//! L'entrée est lue TELLE QUELLE, une fois comme fichier, une fois comme texte
//! de réseau : les graines sont donc de vrais fichiers et de vrais réseaux.
//!
//! Harnais **pur** : aucune entrée-sortie (C1).

#![no_main]

use ams_config::{ACCESS_NETWORKS_MAX, ACCESS_RULES_MAX, decode_access, encode_access};
use ams_guard::{Network, Source};
use libfuzzer_sys::fuzz_target;

/// Ce que tout réseau tient, d'où qu'il vienne.
fn eprouver(reseau: &Network) {
    // Il se contient, et il se relit de son texte.
    assert!(reseau.contains(reseau.base()));
    assert_eq!(Network::parse(&reseau.to_string()), Ok(*reseau));
    // Il n'a qu'une écriture : une IPv4 n'y est jamais une IPv6.
    assert_eq!(reseau.base().canonical(), reseau.base());
    // ET IL N'EST JAMAIS L'INTERNET ENTIER : de deux adresses que tout sépare,
    // il n'en contient qu'une.
    assert!(
        !(reseau.contains(Source::V4([0; 4])) && reseau.contains(Source::V4([255; 4]))),
        "toute l'IPv4"
    );
    assert!(
        !(reseau.contains(Source::V6([0x20; 16])) && reseau.contains(Source::V6([0x3F; 16]))),
        "toute l'IPv6"
    );
    // Les deux familles ne se mêlent pas, l'IPv4 mappée étant une IPv4.
    if let Source::V4([a, b, c, d]) = reseau.base() {
        let mappee = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, a, b, c, d];
        assert!(reseau.contains(Source::V6(mappee)));
        assert!(!reseau.contains(Source::V6([0x20; 16])));
    }
}

fuzz_target!(|octets: &[u8]| {
    if let Ok(regles) = decode_access(octets) {
        assert!(regles.len() <= ACCESS_RULES_MAX);
        for regle in &regles {
            assert!(!regle.networks.is_empty() && regle.networks.len() <= ACCESS_NETWORKS_MAX);
            regle.networks.iter().for_each(eprouver);
        }
        let ecrit = encode_access(&regles).expect("ce qui se lit se réécrit");
        assert_eq!(decode_access(&ecrit).expect("relisible"), regles);
    }
    if let Ok(texte) = core::str::from_utf8(octets)
        && let Ok(reseau) = Network::parse(texte)
    {
        eprouver(&reseau);
    }
});
