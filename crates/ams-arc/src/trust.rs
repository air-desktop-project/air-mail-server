//! La décision de confiance : passer outre un échec DMARC, ou non.
//!
//! # CE N'EST PAS DE LA CRYPTOGRAPHIE, ET C'EST LÀ QU'EST LE RISQUE
//!
//! Une chaîne `pass` prouve que personne n'a altéré ce que les scelleurs ont
//! écrit. Elle ne prouve pas qu'ils disent vrai. Rattraper un `dmarc=fail`
//! sur la parole d'un scelleur, c'est accepter du courrier au nom d'un domaine
//! qui a demandé qu'on le refuse : on ne le fait que pour des scelleurs que
//! l'administrateur a NOMMÉS, et seulement s'ils disent eux-mêmes que le
//! `From:` était authentifié à leur entrée.

use crate::chain::{Outcome, Validation};
use crate::results::{passes_for, same_domain};

/// Pourquoi un échec DMARC n'est pas rattrapé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// La chaîne ne vaut pas `pass` : `none`, `fail` ou `temperror`.
    NotPass,
    /// La liste de confiance est vide — c'est le défaut.
    NoTrustedSealers,
    /// Le dernier scelleur n'est pas dans la liste.
    UntrustedSealer,
    /// Le scelleur ne dit pas le `From:` authentifié à son entrée.
    NoPassingResult,
}

/// La décision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Override {
    /// L'échec DMARC est passé outre : le message est remis.
    Granted,
    /// Il ne l'est pas, et voici pourquoi.
    Refused(Refusal),
}

/// Ce scelleur est-il dans la liste ? Domaine EXACT, sans casse ni point
/// final : un sous-domaine peut avoir été délégué à un tiers.
#[must_use]
pub fn sealer_is_trusted<S: AsRef<[u8]>>(sealer: &[u8], trusted: &[S]) -> bool {
    trusted
        .iter()
        .any(|domaine| same_domain(domaine.as_ref(), sealer))
}

/// Faut-il passer outre un échec DMARC sur la foi de cette chaîne ?
///
/// **Toutes** ces conditions, dans cet ordre :
///
/// 1. la chaîne vaut `pass` ;
/// 2. la liste de confiance n'est pas vide ;
/// 3. le dernier scelleur y figure ;
/// 4. son `ARC-Authentication-Results` dit `dmarc=pass` pour le domaine du
///    `From:`, ou `dkim=pass` pour un domaine aligné sur lui
///    ([`passes_for`]).
///
/// L'appelant ne la pose que sur un `dmarc=fail` : elle ne dit pas si DMARC a
/// échoué, elle dit si cet échec peut être pardonné.
#[must_use]
pub fn dmarc_override<S: AsRef<[u8]>>(
    outcome: &Outcome<'_>,
    trusted: &[S],
    from: &[u8],
    aligned: impl Fn(&[u8], &[u8]) -> bool,
) -> Override {
    if outcome.validation != Validation::Pass {
        return Override::Refused(Refusal::NotPass);
    }
    if trusted.is_empty() {
        return Override::Refused(Refusal::NoTrustedSealers);
    }
    if !sealer_is_trusted(outcome.sealer, trusted) {
        return Override::Refused(Refusal::UntrustedSealer);
    }
    if !passes_for(outcome.results, from, aligned) {
        return Override::Refused(Refusal::NoPassingResult);
    }
    Override::Granted
}

#[cfg(test)]
mod tests;
