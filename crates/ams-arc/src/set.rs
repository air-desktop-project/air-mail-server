//! Les trois champs d'un ensemble ARC (RFC 8617 §4.1), lus un à un.

use ams_dkim::{Algorithm, Canonicalization, SignedHeaders, Tags};

use crate::Failure;

/// La plus haute instance qu'une chaîne puisse porter (§4.2.1, §5.2).
pub const INSTANCES_MAX: u8 = 50;

/// Le genre d'un champ ARC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `ARC-Authentication-Results` : ce que le scelleur a constaté.
    Results,
    /// `ARC-Message-Signature` : une signature du message, à la DKIM.
    Message,
    /// `ARC-Seal` : la signature de la chaîne.
    Seal,
}

impl Kind {
    /// Le genre d'un champ, d'après son nom — sans casse (RFC 5322 §1.2.2).
    #[must_use]
    pub fn of(name: &[u8]) -> Option<Self> {
        [
            (&b"ARC-Authentication-Results"[..], Self::Results),
            (b"ARC-Message-Signature", Self::Message),
            (b"ARC-Seal", Self::Seal),
        ]
        .into_iter()
        .find_map(|(nom, genre)| name.eq_ignore_ascii_case(nom).then_some(genre))
    }

    /// Son rang dans un ensemble : AAR, AMS, AS — l'ordre où l'`ARC-Seal`
    /// les condense (§5.1.1).
    pub(crate) fn rank(self) -> usize {
        match self {
            Self::Results => 0,
            Self::Message => 1,
            Self::Seal => 2,
        }
    }
}

/// Lit un `i=` : un ou deux chiffres, de 1 à [`INSTANCES_MAX`].
fn instance(valeur: &[u8]) -> Result<u8, Failure> {
    let (Some(premier), reste) = (valeur.first(), valeur.get(1..).unwrap_or_default()) else {
        return Err(Failure::Malformed);
    };
    if reste.len() > 1 || !valeur.iter().all(u8::is_ascii_digit) {
        return Err(Failure::Malformed);
    }
    let rang = reste
        .iter()
        .fold(premier.wrapping_sub(b'0'), |total, chiffre| {
            total
                .wrapping_mul(10)
                .wrapping_add(chiffre.wrapping_sub(b'0'))
        });
    if rang == 0 || rang > INSTANCES_MAX {
        return Err(Failure::Malformed);
    }
    Ok(rang)
}

/// L'instance d'un champ, quel que soit son genre.
///
/// L'`ARC-Authentication-Results` n'est PAS une liste d'étiquettes : il porte
/// `i=N;` puis la charge d'un `Authentication-Results` (§4.1.1). Seul son
/// premier morceau se lit ici ; les deux autres se lisent entiers, plus tard.
pub(crate) fn instance_of(genre: Kind, valeur: &[u8]) -> Result<u8, Failure> {
    let liste = match genre {
        Kind::Results => results_prefix(valeur)?.0,
        Kind::Message | Kind::Seal => valeur,
    };
    let mut trouve = None;
    for etiquette in Tags::new(liste) {
        let etiquette = etiquette.map_err(|_| Failure::Malformed)?;
        if etiquette.name == b"i" && trouve.replace(etiquette.value).is_some() {
            return Err(Failure::Malformed);
        }
    }
    instance(trouve.ok_or(Failure::Malformed)?)
}

/// Coupe un `ARC-Authentication-Results` : `(i=N, la charge qui suit)`.
pub(crate) fn results_prefix(valeur: &[u8]) -> Result<(&[u8], &[u8]), Failure> {
    let rang = valeur
        .iter()
        .position(|octet| *octet == b';')
        .ok_or(Failure::Malformed)?;
    let (avant, apres) = valeur.split_at(rang);
    // L'avant ne doit porter QUE `i=` : `Tags` lirait aussi `i=1 x=2` comme
    // une seule valeur, et `instance` la refuse alors.
    Ok((avant, apres.get(1..).unwrap_or_default()))
}

/// Ce que les deux champs signés portent d'étiquettes utiles.
#[derive(Default)]
struct Lues<'a> {
    i: Option<&'a [u8]>,
    a: Option<&'a [u8]>,
    b: Option<&'a [u8]>,
    bh: Option<&'a [u8]>,
    c: Option<&'a [u8]>,
    cv: Option<&'a [u8]>,
    d: Option<&'a [u8]>,
    h: Option<&'a [u8]>,
    l: Option<&'a [u8]>,
    s: Option<&'a [u8]>,
}

impl<'a> Lues<'a> {
    /// Lit la liste ENTIÈRE avant de rendre quoi que ce soit (RFC 6376 §3.9).
    ///
    /// Une étiquette en double est une faute : deux `d=` désigneraient deux
    /// domaines, et rien ne dirait lequel signe. Une étiquette inconnue
    /// s'ignore (§3.2) — `t=` en est une ici, qu'on ne vérifie pas.
    fn of(valeur: &'a [u8]) -> Result<Self, Failure> {
        let mut lues = Self::default();
        for etiquette in Tags::new(valeur) {
            let etiquette = etiquette.map_err(|_| Failure::Malformed)?;
            let place = match etiquette.name {
                b"i" => &mut lues.i,
                b"a" => &mut lues.a,
                b"b" => &mut lues.b,
                b"bh" => &mut lues.bh,
                b"c" => &mut lues.c,
                b"cv" => &mut lues.cv,
                b"d" => &mut lues.d,
                b"h" => &mut lues.h,
                b"l" => &mut lues.l,
                b"s" => &mut lues.s,
                _ => continue,
            };
            if place.replace(etiquette.value).is_some() {
                return Err(Failure::Malformed);
            }
        }
        Ok(lues)
    }
}

/// Une étiquette obligatoire, non vide.
fn requise(valeur: Option<&[u8]>) -> Result<&[u8], Failure> {
    valeur
        .filter(|valeur| !valeur.is_empty())
        .ok_or(Failure::Malformed)
}

/// Un entier décimal, sans débordement.
fn nombre(valeur: &[u8]) -> Result<u64, Failure> {
    if valeur.is_empty() || !valeur.iter().all(u8::is_ascii_digit) {
        return Err(Failure::Malformed);
    }
    valeur.iter().try_fold(0_u64, |total, chiffre| {
        total
            .checked_mul(10)
            .and_then(|dizaines| dizaines.checked_add(u64::from(chiffre.wrapping_sub(b'0'))))
            .ok_or(Failure::Malformed)
    })
}

/// Un `ARC-Message-Signature` lu (§4.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MessageSignature<'a> {
    pub(crate) algorithm: Algorithm,
    pub(crate) canonicalization: Canonicalization,
    pub(crate) domain: &'a [u8],
    pub(crate) selector: &'a [u8],
    pub(crate) headers: &'a [u8],
    pub(crate) length: Option<u64>,
    pub(crate) signature: &'a [u8],
    pub(crate) body_hash: &'a [u8],
}

/// Les champs qu'un AMS ne doit jamais couvrir (§4.1.2).
///
/// Ils sont AJOUTÉS par les intermédiaires suivants : une signature qui les
/// couvrirait tomberait au premier saut, ou couvrirait ce qu'elle-même atteste.
const JAMAIS_COUVERTS: [&[u8]; 4] = [
    b"arc-authentication-results",
    b"arc-message-signature",
    b"arc-seal",
    b"authentication-results",
];

impl<'a> MessageSignature<'a> {
    pub(crate) fn parse(valeur: &'a [u8]) -> Result<Self, Failure> {
        let lues = Lues::of(valeur)?;
        let headers = requise(lues.h)?;
        let mut noms = SignedHeaders::new(headers);
        let from = noms.clone().any(|nom| nom.eq_ignore_ascii_case(b"from"));
        let interdit = noms.any(|nom| {
            JAMAIS_COUVERTS
                .iter()
                .any(|jamais| nom.eq_ignore_ascii_case(jamais))
        });
        if !from || interdit {
            return Err(Failure::BadHeaderList);
        }
        Ok(Self {
            algorithm: Algorithm::parse(requise(lues.a)?).map_err(|_| Failure::Malformed)?,
            canonicalization: lues
                .c
                .map_or(Ok(Canonicalization::default()), Canonicalization::parse)
                .map_err(|_| Failure::Malformed)?,
            domain: requise(lues.d)?,
            selector: requise(lues.s)?,
            headers,
            length: lues.l.map(nombre).transpose()?,
            signature: requise(lues.b)?,
            body_hash: requise(lues.bh)?,
        })
    }
}

/// Ce que dit le `cv=` d'un `ARC-Seal` (§4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainValue {
    None,
    Pass,
    Fail,
}

/// Un `ARC-Seal` lu (§4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seal<'a> {
    pub(crate) algorithm: Algorithm,
    pub(crate) chain: ChainValue,
    pub(crate) domain: &'a [u8],
    pub(crate) selector: &'a [u8],
    pub(crate) signature: &'a [u8],
}

impl<'a> Seal<'a> {
    pub(crate) fn parse(valeur: &'a [u8]) -> Result<Self, Failure> {
        let lues = Lues::of(valeur)?;
        if lues.h.is_some() {
            return Err(Failure::SealHasHeaders);
        }
        let cv = requise(lues.cv)?;
        let chain = [
            (&b"none"[..], ChainValue::None),
            (b"pass", ChainValue::Pass),
            (b"fail", ChainValue::Fail),
        ]
        .into_iter()
        .find_map(|(mot, valeur)| cv.eq_ignore_ascii_case(mot).then_some(valeur))
        .ok_or(Failure::Malformed)?;
        Ok(Self {
            algorithm: Algorithm::parse(requise(lues.a)?).map_err(|_| Failure::Malformed)?,
            chain,
            domain: requise(lues.d)?,
            selector: requise(lues.s)?,
            signature: requise(lues.b)?,
        })
    }
}

#[cfg(test)]
mod tests;
