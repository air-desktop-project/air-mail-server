// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Un réseau : une adresse et un préfixe, ce qu'une règle d'accès énumère.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::source::{Key, Source};

/// Un réseau IPv4 ou IPv6, **sous une seule écriture**.
///
/// # UNE RÈGLE QU'ON LIT DE DEUX FAÇONS N'EST PAS UNE RÈGLE
///
/// - les bits hors du préfixe sont nuls : `192.0.2.7/24` se refuse. L'accepter
///   en silence cacherait une faute de frappe — sur l'adresse ou sur le
///   préfixe, et rien ne dirait lequel ;
/// - une IPv4 écrite en IPv6 (`::ffff:192.0.2.0/120`) devient l'IPv4 qu'elle
///   est. Une écoute en `[::]` voit arriver les pairs IPv4 sous cette forme :
///   deux écritures du même réseau ne se ressembleraient pas ;
/// - un préfixe trop court se refuse. `/0` autoriserait toute la planète sous
///   l'apparence d'une restriction ;
/// - un réseau IPv6 qui contient TOUTE l'IPv4 traduite se refuse aussi :
///   `2002::/16` (6to4, RFC 3056) et `64:ff9b::/96` (NAT64, RFC 6052) ont
///   chacun la taille de l'Internet IPv4, sous un préfixe qui n'en a pas l'air.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    base: Source,
    bits: u8,
}

/// Ce qui fait qu'un texte ou des octets ne sont pas un [`Network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkFault {
    /// Ce n'est pas une adresse IP, suivie ou non d'un `/` et d'un nombre.
    Malformed,
    /// Le préfixe est plus long que l'adresse.
    TooLong,
    /// Le préfixe est plus court que ce qu'une règle peut autoriser.
    TooWide,
    /// Le réseau contient toute l'IPv4, traduite en IPv6.
    TranslatedV4,
    /// Des bits hors du préfixe ne sont pas nuls.
    HostBits,
}

impl fmt::Display for NetworkFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("ce n'est ni une adresse IP ni un réseau `adresse/n`"),
            Self::TooLong => f.write_str("le préfixe est plus long que l'adresse"),
            Self::TooWide => write!(
                f,
                "le préfixe est trop court : /{} au moins en IPv4, /{} en IPv6",
                Network::V4_BITS_MIN,
                Network::V6_BITS_MIN
            ),
            Self::TranslatedV4 => f.write_str(
                "ce réseau contient toute l'IPv4, traduite en IPv6 (2002::/16 ou 64:ff9b::/96)",
            ),
            Self::HostBits => f.write_str(
                "des bits hors du préfixe ne sont pas nuls : l'adresse ou le préfixe est faux",
            ),
        }
    }
}

impl Source {
    /// La même source, une IPv4 écrite en IPv6 (`::ffff:a.b.c.d`) ramenée à
    /// l'IPv4 qu'elle est.
    #[must_use]
    pub fn canonical(self) -> Self {
        match self {
            Self::V4(_) => self,
            Self::V6(octets) => Ipv6Addr::from(octets)
                .to_ipv4_mapped()
                .map_or(self, |quatre| Self::V4(quatre.octets())),
        }
    }
}

impl Network {
    /// Le plus court préfixe IPv4 qu'une règle peut porter : `/8`, le plus
    /// grand bloc jamais attribué d'un tenant.
    pub const V4_BITS_MIN: u8 = 8;
    /// Le plus court préfixe IPv6 : `/16`, plus large que tout bloc d'un
    /// opérateur, et encore loin de « tout l'Internet » (`2000::/3`).
    pub const V6_BITS_MIN: u8 = 16;

    /// Les deux préfixes IPv6 sous lesquels toute l'IPv4 s'écrit : 6to4 et
    /// NAT64. Un réseau qui en recouvre un entier vaudrait `0.0.0.0/0`.
    const TRADUITES: [([u8; 16], u8); 2] = [
        ([0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 16),
        (
            [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            96,
        ),
    ];

    /// Un réseau, de son adresse et de son préfixe.
    ///
    /// # Errors
    ///
    /// [`NetworkFault`].
    pub fn new(base: Source, bits: u8) -> Result<Self, NetworkFault> {
        let canonique = base.canonical();
        let (minimum, maximum, retire) = match (base, canonique) {
            (Source::V6(_), Source::V4(_)) => (Self::V4_BITS_MIN, 32, 96),
            (_, Source::V4(_)) => (Self::V4_BITS_MIN, 32, 0),
            _ => (Self::V6_BITS_MIN, 128, 0),
        };
        let bits = bits.checked_sub(retire).ok_or(NetworkFault::TooWide)?;
        if bits > maximum {
            return Err(NetworkFault::TooLong);
        }
        if bits < minimum {
            return Err(NetworkFault::TooWide);
        }
        if Key::from_source(canonique, bits, bits) != Key::from_source(canonique, 32, 128) {
            return Err(NetworkFault::HostBits);
        }
        let reseau = Self {
            base: canonique,
            bits,
        };
        if Self::TRADUITES
            .iter()
            .any(|(base, longueur)| bits <= *longueur && reseau.contains(Source::V6(*base)))
        {
            return Err(NetworkFault::TranslatedV4);
        }
        Ok(reseau)
    }

    /// Lit `192.0.2.0/24`, `2001:db8::/32`, ou une adresse seule — qui vaut
    /// alors pour elle-même.
    ///
    /// # Errors
    ///
    /// [`NetworkFault`].
    pub fn parse(texte: &str) -> Result<Self, NetworkFault> {
        let (adresse, prefixe) = match texte.split_once('/') {
            Some((adresse, prefixe)) => (adresse, Some(prefixe)),
            None => (texte, None),
        };
        let (base, entier) = match adresse.parse::<IpAddr>() {
            Ok(IpAddr::V4(lue)) => (Source::V4(lue.octets()), 32),
            Ok(IpAddr::V6(lue)) => (Source::V6(lue.octets()), 128),
            Err(_) => return Err(NetworkFault::Malformed),
        };
        let bits = match prefixe {
            None => entier,
            // Des chiffres, et rien d'autre : `parse` accepterait `+24`, et
            // `024` se lirait autrement ailleurs.
            Some(chiffres)
                if chiffres.bytes().all(|octet| octet.is_ascii_digit())
                    && (chiffres.len() == 1 || !chiffres.starts_with('0')) =>
            {
                chiffres.parse().map_err(|_| NetworkFault::Malformed)?
            }
            Some(_) => return Err(NetworkFault::Malformed),
        };
        Self::new(base, bits)
    }

    /// Cette source est-elle dans ce réseau ?
    #[must_use]
    pub fn contains(&self, source: Source) -> bool {
        Key::from_source(source.canonical(), self.bits, self.bits)
            == Key::from_source(self.base, 32, 128)
    }

    /// L'adresse du réseau.
    #[must_use]
    pub const fn base(&self) -> Source {
        self.base
    }

    /// La longueur du préfixe.
    #[must_use]
    pub const fn bits(&self) -> u8 {
        self.bits
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.base {
            Source::V4(octets) => write!(f, "{}/{}", Ipv4Addr::from(octets), self.bits),
            Source::V6(octets) => write!(f, "{}/{}", Ipv6Addr::from(octets), self.bits),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString as _;

    use super::{Network, NetworkFault};
    use crate::Source;

    fn source(texte: &str) -> Source {
        match texte.parse().expect("une adresse") {
            core::net::IpAddr::V4(lue) => Source::V4(lue.octets()),
            core::net::IpAddr::V6(lue) => Source::V6(lue.octets()),
        }
    }

    fn lu(texte: &str) -> Network {
        Network::parse(texte).expect("un réseau")
    }

    #[test]
    fn un_reseau_se_lit_et_se_reecrit_sous_une_seule_forme() {
        for (ecrit, attendu) in [
            ("192.0.2.0/24", "192.0.2.0/24"),
            ("192.0.2.7", "192.0.2.7/32"),
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("2400::/16", "2400::/16"),
            // UNE PARTIE de l'IPv4 traduite est un réseau comme un autre.
            ("2002:c000:200::/40", "2002:c000:200::/40"),
            ("2002::/17", "2002::/17"),
            ("64:ff9b::c000:200/120", "64:ff9b::c000:200/120"),
            ("64:ff9b::/97", "64:ff9b::/97"),
            ("2001:DB8:0:0::7", "2001:db8::7/128"),
            // Une IPv4 écrite en IPv6 est une IPv4, préfixe compris.
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.7", "192.0.2.7/32"),
        ] {
            assert_eq!(lu(ecrit).to_string(), attendu);
            assert_eq!(lu(attendu), lu(ecrit));
        }
        assert_eq!(lu("192.0.2.0/24").bits(), 24);
        assert_eq!(lu("192.0.2.0/24").base(), Source::V4([192, 0, 2, 0]));
    }

    #[test]
    fn ce_qui_n_est_pas_un_reseau_se_refuse() {
        use NetworkFault::{HostBits, Malformed, TooLong, TooWide, TranslatedV4};
        for (ecrit, attendu) in [
            ("", Malformed),
            ("example.com", Malformed),
            ("192.0.2", Malformed),
            ("192.0.2.07", Malformed),
            ("192.0.2.0/", Malformed),
            ("192.0.2.0/+24", Malformed),
            ("192.0.2.0/024", Malformed),
            ("192.0.2.0/24/24", Malformed),
            ("192.0.2.0/999", Malformed),
            (" 192.0.2.0/24", Malformed),
            ("192.0.2.0/33", TooLong),
            ("2001:db8::/129", TooLong),
            ("0.0.0.0/0", TooWide),
            ("8.0.0.0/7", TooWide),
            ("::/0", TooWide),
            ("2000::/3", TooWide),
            // La borne EXACTE : `/15` se refuse, `/16` passe (plus haut).
            ("2400::/15", TooWide),
            // Toute l'IPv4 traduite, au plus juste et plus large.
            ("2002::/16", TranslatedV4),
            ("64:ff9b::/96", TranslatedV4),
            ("64:ff9b::/32", TranslatedV4),
            ("64::/16", TranslatedV4),
            // Toute l'IPv4, écrite en IPv6 : `/0`, puis moins encore.
            ("::ffff:0.0.0.0/96", TooWide),
            ("::ffff:0.0.0.0/80", TooWide),
            ("192.0.2.7/24", HostBits),
            ("2001:db8::7/64", HostBits),
            ("::ffff:192.0.2.7/120", HostBits),
        ] {
            assert_eq!(Network::parse(ecrit), Err(attendu), "{ecrit}");
            assert!(!attendu.to_string().is_empty());
        }
    }

    #[test]
    fn un_reseau_contient_ses_adresses_et_aucune_autre() {
        let quatre = lu("192.0.2.128/25");
        for (adresse, dedans) in [
            ("192.0.2.128", true),
            ("192.0.2.255", true),
            ("192.0.2.127", false),
            ("198.51.100.128", false),
            // Le pair IPv4 d'une écoute en `[::]`.
            ("::ffff:192.0.2.129", true),
            ("::ffff:192.0.2.1", false),
            // Les mêmes octets en tête, et pourtant une IPv6.
            ("c000:280::", false),
        ] {
            assert_eq!(quatre.contains(source(adresse)), dedans, "{adresse}");
        }
        let six = lu("2001:db8:0:10::/60");
        for (adresse, dedans) in [
            ("2001:db8:0:10::1", true),
            ("2001:db8:0:1f:ffff::", true),
            ("2001:db8:0:20::1", false),
            ("192.0.2.1", false),
        ] {
            assert_eq!(six.contains(source(adresse)), dedans, "{adresse}");
        }
    }

    #[test]
    fn un_reseau_se_copie_et_se_debogue() {
        let un = lu("192.0.2.0/24");
        let copie = un;
        assert_eq!(un, copie);
        assert!(!std::format!("{un:?}{:?}", NetworkFault::Malformed).is_empty());
    }
}
