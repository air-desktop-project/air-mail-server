//! Pourquoi une chaîne ARC ne vaut pas.

use core::fmt;

/// Pourquoi une chaîne vaut `fail`.
///
/// # Toutes valent `cv=fail`, et la nuance sert à l'humain
///
/// RFC 8617 §5.2 n'a qu'une issue pour chacune : `fail`, traité comme une
/// absence de chaîne. La distinction sert à l'administrateur qui relit son
/// registre — un sceau faux et une instance manquante ne se diagnostiquent
/// pas de la même façon —, jamais à la décision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// Plus de 50 instances, ou plus de champs ARC que 50 instances n'en
    /// portent (§5.2, étape 1).
    TooManySets,
    /// L'`ARC-Seal` de plus haute instance dit lui-même `cv=fail` (étape 2).
    SealedFail,
    /// Un champ ARC est illisible : `i=` absent ou hors de 1..=50, liste
    /// d'étiquettes mal formée, étiquette en double, obligatoire manquante,
    /// algorithme refusé.
    Malformed,
    /// Deux champs du même genre portent la même instance (étape 3).
    Duplicate,
    /// Une instance de 1 à N manque l'un de ses trois champs (étape 3).
    Incomplete,
    /// `cv=` ne vaut pas `none` en `i=1`, ou pas `pass` au-delà (étape 3).
    BadChainValue,
    /// Un `ARC-Seal` porte un `h=` (§4.1.3).
    SealHasHeaders,
    /// Le `h=` d'un `ARC-Message-Signature` ne nomme pas `from`, ou nomme un
    /// champ ARC ou `Authentication-Results` (§4.1.2).
    BadHeaderList,
    /// Plus de [`crate::KEYS_MAX`] clés distinctes à résoudre.
    ///
    /// **Une amplification**, pas une règle de la RFC : cinquante instances
    /// signées par cinquante domaines feraient poser cinquante et une
    /// questions au DNS pour un seul message.
    TooManyKeys,
    /// Une clé nommée n'existe pas, ou n'est pas une clé DKIM lisible.
    KeyUnusable,
    /// Le condensat du corps ne correspond pas au `bh=` de l'AMS de plus haute
    /// instance, ou le corps est plus court que son `l=`.
    BodyHash,
    /// La signature de l'AMS de plus haute instance est fausse (étape 4).
    MessageSignature,
    /// La signature d'un `ARC-Seal` est fausse (étape 6).
    Seal,
}

impl Failure {
    /// Un mot court, pour le registre et les journaux.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::TooManySets => "too-many-sets",
            Self::SealedFail => "sealed-fail",
            Self::Malformed => "malformed",
            Self::Duplicate => "duplicate",
            Self::Incomplete => "incomplete",
            Self::BadChainValue => "bad-cv",
            Self::SealHasHeaders => "seal-has-h",
            Self::BadHeaderList => "bad-h",
            Self::TooManyKeys => "too-many-keys",
            Self::KeyUnusable => "key-unusable",
            Self::BodyHash => "body-hash",
            Self::MessageSignature => "ams-signature",
            Self::Seal => "seal-signature",
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl core::error::Error for Failure {}

#[cfg(test)]
mod tests {
    use super::Failure;

    #[test]
    fn chaque_echec_a_son_mot() {
        let tous = [
            Failure::TooManySets,
            Failure::SealedFail,
            Failure::Malformed,
            Failure::Duplicate,
            Failure::Incomplete,
            Failure::BadChainValue,
            Failure::SealHasHeaders,
            Failure::BadHeaderList,
            Failure::TooManyKeys,
            Failure::KeyUnusable,
            Failure::BodyHash,
            Failure::MessageSignature,
            Failure::Seal,
        ];
        let mut vus = std::collections::BTreeSet::new();
        for echec in tous {
            assert!(vus.insert(echec.name()), "{echec:?}");
            assert_eq!(std::format!("{echec}"), echec.name());
        }
    }
}
