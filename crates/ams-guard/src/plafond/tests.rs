// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le plafond : combien il écrit, ce qu'il tait, et qu'il le dit.

use super::{CASES, Decision, FENETRE_MS, GLOBAL, PAR_SOURCE, Plafond, RESERVE_NOUVELLES};
use crate::Source;
use crate::guard::Instant;

const fn a(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn v4(dernier: u8) -> Source {
    Source::V4([192, 0, 2, dernier])
}

/// Une source parmi 65 536, toutes distinctes en /32.
fn v4_rang(rang: usize) -> Source {
    let octets = u16::try_from(rang).unwrap_or(u16::MAX).to_be_bytes();
    Source::V4([10, 0, octets[0], octets[1]])
}

const RIEN: Decision = Decision::Ecrire {
    tus_source: 0,
    tus_global: 0,
};

/// **UNE SOURCE ÉCRIT `PAR_SOURCE` LIGNES PAR FENÊTRE**, puis se tait — et le
/// dit à la fenêtre suivante.
#[test]
fn une_source_est_plafonnee_et_le_compte_se_dit() {
    let mut plafond = Plafond::new(32, 64);
    for _ in 0..PAR_SOURCE {
        assert_eq!(plafond.observer(v4(1), a(1_000)), RIEN);
    }
    for _ in 0..7 {
        assert_eq!(plafond.observer(v4(1), a(2_000)), Decision::Taire);
    }
    // Une autre source n'en souffre pas.
    assert_eq!(plafond.observer(v4(2), a(2_000)), RIEN);
    // La fenêtre passe : la première ligne dit les sept tus, la suivante rien.
    assert_eq!(
        plafond.observer(v4(1), a(1_000 + FENETRE_MS)),
        Decision::Ecrire {
            tus_source: 7,
            tus_global: 0
        }
    );
    assert_eq!(plafond.observer(v4(1), a(1_000 + FENETRE_MS)), RIEN);
    assert_eq!(plafond.suivies(), 2);
}

/// **LE VIDEUR ET LE PLAFOND COMPTENT LA MÊME CHOSE** : un /64 IPv6 est une
/// seule source, quelle que soit l'adresse qu'il prend.
#[test]
fn un_prefixe_ipv6_est_une_seule_source() {
    let mut plafond = Plafond::new(32, 64);
    for rang in 0..10_u8 {
        let mut adresse = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        adresse[15] = rang;
        let attendu = if u32::from(rang) < PAR_SOURCE {
            RIEN
        } else {
            Decision::Taire
        };
        assert_eq!(plafond.observer(Source::V6(adresse), a(5)), attendu);
    }
    assert_eq!(plafond.suivies(), 1);
}

/// **LE PLAFOND GLOBAL TIENT, QUELLE QUE SOIT LA RÉPARTITION**, et ce qu'il tait
/// se dit à la première ligne de la fenêtre suivante.
#[test]
fn le_plafond_global_tient() {
    let mut plafond = Plafond::new(32, 64);
    let mut ecrites = 0_u32;
    let mut tues = 0_u32;
    for rang in 0..200 {
        match plafond.observer(v4_rang(rang), a(10)) {
            Decision::Ecrire { .. } => ecrites += 1,
            Decision::Taire => tues += 1,
        }
    }
    assert_eq!(ecrites, GLOBAL);
    assert_eq!(tues, 200 - GLOBAL);
    assert_eq!(
        plafond.observer(v4_rang(0), a(10 + FENETRE_MS)),
        Decision::Ecrire {
            tus_source: 0,
            tus_global: 200 - GLOBAL
        }
    );
}

/// **LA MÉMOIRE EST BORNÉE** : une table pleine de sources vivantes n'inscrit
/// pas la suivante — et, le global épuisé, la compte.
#[test]
fn la_table_pleine_compte_au_global() {
    let mut plafond = Plafond::new(32, 64);
    // Chaque source prend sa case à un instant distinct, et dans une fenêtre
    // globale neuve, pour que le global ne s'en mêle pas.
    for rang in 0..CASES {
        let quand = u64::try_from(rang).unwrap_or(0).saturating_mul(10);
        let _ = plafond.observer(v4_rang(rang), a(quand));
    }
    assert_eq!(plafond.suivies(), CASES);
    let dernier = u64::try_from(CASES).unwrap_or(0).saturating_mul(10);
    assert_eq!(
        plafond.observer(v4_rang(CASES), a(dernier)),
        Decision::Taire
    );
    assert_eq!(plafond.suivies(), CASES);

    // Une fois la fenêtre de la PLUS ANCIENNE passée, la nouvelle source prend
    // SA case, et la première ligne dit ce que la table pleine a tu.
    let apres = FENETRE_MS.saturating_add(5);
    assert_eq!(
        plafond.observer(v4_rang(CASES + 1), a(apres)),
        Decision::Ecrire {
            tus_source: 0,
            tus_global: 1 + tus_du_remplissage()
        }
    );
    assert_eq!(plafond.suivies(), CASES);
}

/// Ce que le remplissage de la table a tu au global : tout ce qui dépasse
/// `GLOBAL` dans la première fenêtre globale.
fn tus_du_remplissage() -> u32 {
    u32::try_from(CASES).unwrap_or(0).saturating_sub(GLOBAL)
}

/// **UNE SOURCE CHASSÉE VERSE CE QU'ELLE N'A PAS DIT AU GLOBAL**, et c'est la
/// plus ancienne qu'on chasse.
#[test]
fn la_source_chassee_verse_ses_tus_au_global() {
    let mut plafond = Plafond::new(32, 64);
    // La source 0 se fait taire trois fois, au temps 0.
    for _ in 0..PAR_SOURCE + 3 {
        let _ = plafond.observer(v4_rang(0), a(0));
    }
    // Les autres remplissent la table plus tard, à des temps décroissants puis
    // croissants : la recherche de la plus ancienne voit les deux ordres.
    for rang in 1..CASES {
        let quand = if rang % 2 == 0 { 2_000 } else { 1_000 };
        let _ = plafond.observer(v4_rang(rang), a(quand));
    }
    // Toutes les fenêtres sont finies : la source 0, la plus ancienne, est
    // chassée, et ses trois tus passent au global.
    let quand = 2_000 + FENETRE_MS;
    match plafond.observer(v4_rang(CASES), a(quand)) {
        Decision::Ecrire { tus_global, .. } => {
            assert!(tus_global >= 3, "{tus_global}");
        }
        Decision::Taire => panic!("la nouvelle source devait écrire"),
    }
    // La source 0 n'est plus suivie : elle repart de rien.
    assert_eq!(plafond.observer(v4_rang(0), a(quand)), RIEN);
}

/// **PROPRIÉTÉ : AUCUN REFUS N'EST PERDU SANS ÊTRE COMPTÉ**, et aucune fenêtre
/// n'écrit plus que le global.
#[test]
fn propriete_tout_refus_est_ecrit_ou_compte() {
    let mut alea = 0x2545_F491_4F6C_DD1D_u64;
    let mut suivant = || {
        alea ^= alea << 13;
        alea ^= alea >> 7;
        alea ^= alea << 17;
        alea
    };
    let mut plafond = Plafond::new(32, 64);
    let mut ecrits = 0_u64;
    let mut dits = 0_u64;
    let mut quand = 0_u64;
    let mut par_fenetre = 0_u32;
    let mut fenetre = 0_u64;
    let tours = 50_000_u64;
    for _ in 0..tours {
        quand = quand.saturating_add(suivant() % 50);
        // 400 sources : plus que la table n'en tient.
        let rang = usize::try_from(suivant() % 400).unwrap_or(0);
        if quand.saturating_sub(fenetre) >= FENETRE_MS {
            fenetre = quand;
            par_fenetre = 0;
        }
        if let Decision::Ecrire {
            tus_source,
            tus_global,
        } = plafond.observer(v4_rang(rang), a(quand))
        {
            ecrits += 1;
            par_fenetre += 1;
            dits += u64::from(tus_source) + u64::from(tus_global);
        }
        assert!(par_fenetre <= GLOBAL);
    }
    // Ce qui reste tu à la fin attend dans les cases ou au global : écrit, dit
    // ou en attente, chaque refus est compté UNE fois, ni plus ni moins.
    let en_attente: u64 = plafond
        .cases
        .iter()
        .map(|case| u64::from(case.tus))
        .sum::<u64>()
        + u64::from(plafond.tus_global);
    assert_eq!(ecrits + dits + en_attente, tours);
    assert!(ecrits > 0);
}

/// **REMPLIR LA TABLE NE FAIT PAS TAIRE UNE SOURCE NEUVE** : sans case, elle
/// écrit sur ce qui reste du plafond global, et seul le global la borne.
#[test]
fn une_table_pleine_laisse_ecrire_sur_le_global() {
    let mut plafond = Plafond::new(32, 64);
    // A ouvre la fenêtre globale à 0 ; 255 autres remplissent la table à 50 s.
    assert_eq!(plafond.observer(v4_rang(0), a(0)), RIEN);
    for rang in 1..CASES {
        let _ = plafond.observer(v4_rang(rang), a(50_000));
    }
    assert_eq!(plafond.suivies(), CASES);
    let tus = u32::try_from(CASES).unwrap_or(0) - GLOBAL;
    // À 60 s, A rouvre la fenêtre globale ; toutes les cases vivent encore.
    assert_eq!(
        plafond.observer(v4_rang(0), a(FENETRE_MS)),
        Decision::Ecrire {
            tus_source: 0,
            tus_global: tus
        }
    );
    // Une source neuve, table pleine : elle écrit, sans case.
    assert_eq!(plafond.observer(v4_rang(CASES), a(FENETRE_MS + 1)), RIEN);
    assert_eq!(plafond.suivies(), CASES);
    // Le global la borne : 60 lignes, puis le silence compté.
    for rang in 0..GLOBAL - 2 {
        let rang = CASES + 1 + usize::try_from(rang).unwrap_or(0);
        assert_eq!(plafond.observer(v4_rang(rang), a(FENETRE_MS + 2)), RIEN);
    }
    assert_eq!(
        plafond.observer(v4_rang(CASES + 500), a(FENETRE_MS + 3)),
        Decision::Taire
    );
    assert_eq!(plafond.tus_global, 1);
}

/// **DOUZE SOURCES BAVARDES NE FONT PLUS TAIRE LA TREIZIÈME** : leurs lignes
/// répétées s'arrêtent à `GLOBAL - RESERVE_NOUVELLES`, et la réserve va aux
/// premières lignes.
#[test]
fn la_reserve_garde_la_place_des_sources_neuves() {
    let mut plafond = Plafond::new(32, 64);
    let mut ecrites = 0_u32;
    for rang in 0..12 {
        for _ in 0..PAR_SOURCE {
            if plafond.observer(v4_rang(rang), a(7)) != Decision::Taire {
                ecrites += 1;
            }
        }
    }
    // Huit sources pleines (40), puis une seule ligne pour chacune des quatre
    // suivantes.
    assert_eq!(GLOBAL - RESERVE_NOUVELLES, 40);
    assert_eq!(ecrites, 44);
    // La treizième écrit sa première ligne — en disant les quatre répétitions
    // tues de la douzième —, mais pas la deuxième.
    assert_eq!(
        plafond.observer(v4_rang(12), a(8)),
        Decision::Ecrire {
            tus_source: 0,
            tus_global: PAR_SOURCE - 1
        }
    );
    assert_eq!(plafond.observer(v4_rang(12), a(8)), Decision::Taire);
}
