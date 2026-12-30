// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Combien de lignes un journal accorde à une source, et ce qu'il dit de
//! celles qu'il tait.
//!
//! # POURQUOI UN PLAFOND
//!
//! Une ligne par refus d'authentification est ce qu'il faut pour comprendre
//! une panne ; c'est aussi ce qu'un attaquant peut faire écrire au journal à
//! volonté, une requête par ligne. Sans plafond, journaliser les refus
//! ouvrirait une inondation du journal — et noierait précisément les lignes
//! qu'on voulait lire.
//!
//! # CE QUE LE PLAFOND GARANTIT
//!
//! - **Par source** (la même clé que le videur : un `/64` en IPv6), au plus
//!   [`PAR_SOURCE`] lignes par fenêtre de [`FENETRE_MS`] ;
//! - **en tout**, au plus [`GLOBAL`] lignes par fenêtre, quelle que soit la
//!   répartition des sources ;
//! - **une mémoire fixe** : [`CASES`] sources suivies, aucune allocation. Une
//!   source de plus ne s'inscrit qu'à la place d'une dont la fenêtre est finie ;
//!   sinon, son refus est compté au global ;
//! - **aucun refus perdu sans être compté** : chaque refus tu entre dans un
//!   compteur — celui de sa source, ou le global —, et le compteur se dit à la
//!   ligne suivante qui s'écrit. Une source chassée de la table verse le sien
//!   au global.
//!
//! # CE QU'IL NE GARANTIT PAS
//!
//! Un compteur ne se dit qu'à la ligne SUIVANTE. Une source qui se tait pour
//! de bon après avoir été tue garde son compte jusqu'à ce qu'elle revienne, ou
//! qu'on la chasse de la table — il n'y a pas d'horloge ici pour le dire seul.

use crate::guard::Instant;
use crate::{Key, Source};

/// La fenêtre, en millisecondes.
pub const FENETRE_MS: u64 = 60_000;
/// Les lignes qu'une source peut faire écrire par fenêtre.
pub const PAR_SOURCE: u32 = 5;
/// Les lignes que toutes les sources ensemble peuvent faire écrire par fenêtre.
pub const GLOBAL: u32 = 60;
/// Les sources suivies à la fois.
pub const CASES: usize = 256;

/// Une source suivie.
#[derive(Debug, Clone, Copy)]
struct Case {
    occupee: bool,
    cle: Key,
    debut: u64,
    ecrits: u32,
    tus: u32,
}

impl Case {
    const LIBRE: Self = Self {
        occupee: false,
        cle: Key::ZERO,
        debut: 0,
        ecrits: 0,
        tus: 0,
    };
}

/// Ce qu'il faut faire de ce refus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// L'écrire — après avoir dit, s'ils ne sont pas nuls, ce que le plafond a
    /// tu de cette source puis en tout depuis la dernière ligne.
    Ecrire {
        /// Les refus tus de cette source.
        tus_source: u32,
        /// Les refus tus au global, ou d'une source chassée de la table.
        tus_global: u32,
    },
    /// Le taire : il est compté.
    Taire,
}

/// Le plafond.
#[derive(Debug, Clone)]
pub struct Plafond {
    cases: [Case; CASES],
    v4_bits: u8,
    v6_bits: u8,
    debut_global: u64,
    ecrits_global: u32,
    tus_global: u32,
}

impl Plafond {
    /// Un plafond vide, qui compte les sources sous les préfixes que le videur
    /// emploie.
    #[must_use]
    pub const fn new(v4_bits: u8, v6_bits: u8) -> Self {
        Self {
            cases: [Case::LIBRE; CASES],
            v4_bits,
            v6_bits,
            debut_global: 0,
            ecrits_global: 0,
            tus_global: 0,
        }
    }

    /// Les sources suivies en ce moment.
    #[must_use]
    pub fn suivies(&self) -> usize {
        self.cases.iter().filter(|case| case.occupee).count()
    }

    /// Un refus vient de `source` : l'écrire, ou le taire ?
    pub fn observer(&mut self, source: Source, maintenant: Instant) -> Decision {
        let maintenant = maintenant.as_millis();
        let fini = |debut: u64| maintenant.saturating_sub(debut) >= FENETRE_MS;

        if fini(self.debut_global) {
            self.debut_global = maintenant;
            self.ecrits_global = 0;
        }

        // **UN SEUL PASSAGE** : la case de cette source si elle en a une, sinon
        // la première libre, sinon la plus ancienne dont la fenêtre est finie.
        let cle = Key::from_source(source, self.v4_bits, self.v6_bits);
        let mut sienne = None;
        let mut libre: Option<&mut Case> = None;
        let mut ancienne: Option<&mut Case> = None;
        for case in &mut self.cases {
            if case.occupee && case.cle == cle {
                sienne = Some(case);
                break;
            } else if !case.occupee {
                if libre.is_none() {
                    libre = Some(case);
                }
            } else if fini(case.debut)
                && ancienne
                    .as_ref()
                    .is_none_or(|retenue| case.debut < retenue.debut)
            {
                ancienne = Some(case);
            }
        }
        let case = match (sienne, libre.or(ancienne)) {
            (Some(case), _) => case,
            (None, Some(case)) => {
                // **CE QUE LA SOURCE CHASSÉE N'A PAS PU DIRE PASSE AU GLOBAL**
                // — zéro pour une case libre.
                self.tus_global = self.tus_global.saturating_add(case.tus);
                *case = Case {
                    occupee: true,
                    cle,
                    debut: maintenant,
                    ecrits: 0,
                    tus: 0,
                };
                case
            }
            // Toutes les cases vivent : la table est pleine.
            (None, None) => {
                self.tus_global = self.tus_global.saturating_add(1);
                return Decision::Taire;
            }
        };

        if fini(case.debut) {
            case.debut = maintenant;
            case.ecrits = 0;
        }
        if case.ecrits >= PAR_SOURCE {
            case.tus = case.tus.saturating_add(1);
            return Decision::Taire;
        }
        if self.ecrits_global >= GLOBAL {
            self.tus_global = self.tus_global.saturating_add(1);
            return Decision::Taire;
        }
        case.ecrits = case.ecrits.saturating_add(1);
        self.ecrits_global = self.ecrits_global.saturating_add(1);
        Decision::Ecrire {
            tus_source: core::mem::take(&mut case.tus),
            tus_global: core::mem::take(&mut self.tus_global),
        }
    }
}

#[cfg(test)]
mod tests;
