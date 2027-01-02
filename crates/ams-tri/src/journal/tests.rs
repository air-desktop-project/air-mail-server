// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'une ligne du journal des exécutions écrit.

use core::num::{NonZeroU32, NonZeroU64};
use std::string::String;
use std::vec;
use std::vec::Vec;

use ams_api::{Event, Reader};

use super::{Action, Cible, Issue, Ligne, Regle, ecrire, taille};

fn un(valeur: u64) -> NonZeroU64 {
    NonZeroU64::new(valeur).expect("non nul")
}

fn un32(valeur: u32) -> NonZeroU32 {
    NonZeroU32::new(valeur).expect("non nul")
}

fn ecrite(ligne: &Ligne<'_>) -> String {
    let mut place = vec![0_u8; taille(ligne)];
    String::from_utf8(ecrire(ligne, &mut place).expect("assez de place").to_vec()).expect("utf-8")
}

fn ligne<'a>(cible: Cible<'a>, message_id: Option<&'a str>) -> Ligne<'a> {
    Ligne {
        quand: 1_798_675_200,
        regle: Regle::nouvelle("r-7", un(3)).expect("identifiant"),
        cible,
        message_id,
        action: Action::Deplacer,
        issue: Issue::Fait,
    }
}

#[test]
fn un_rangement_au_depot() {
    let cible = Cible::par_nom_unique("Archives", "1798675200.M1P2.ici").expect("cible");
    assert_eq!(
        ecrite(&ligne(cible, Some("m1@example.net"))),
        r#"{"at":1798675200,"rule":"r-7","version":3,"mailbox":"Archives","uidValidity":null,"uid":null,"unique":"1798675200.M1P2.ici","messageId":"m1@example.net","action":"move","outcome":"fait"}"#
    );
}

#[test]
fn un_message_designe_par_son_uid() {
    let cible = Cible::par_uid("INBOX", un32(1_700_000_000), un32(42)).expect("cible");
    let mut une = ligne(cible, None);
    une.action = Action::Notifier;
    une.issue = Issue::Retenu;
    assert_eq!(
        ecrite(&une),
        r#"{"at":1798675200,"rule":"r-7","version":3,"mailbox":"INBOX","uidValidity":1700000000,"uid":42,"unique":null,"messageId":null,"action":"notify","outcome":"retenu"}"#
    );
}

#[test]
fn chaque_action_et_chaque_issue_a_son_nom() {
    let noms: Vec<&str> = Action::TOUTES.iter().map(|action| action.nom()).collect();
    assert_eq!(noms, ["move", "mark", "label", "notify"]);
    let noms: Vec<&str> = Issue::TOUTES.iter().map(|issue| issue.nom()).collect();
    assert_eq!(noms, ["fait", "retenu", "suspendu", "echec"]);
}

#[test]
fn chaque_combinaison_s_ecrit_et_se_relit() {
    let cible = Cible::par_nom_unique("Junk", "u").expect("cible");
    for action in Action::TOUTES {
        for issue in Issue::TOUTES {
            let mut une = ligne(cible, Some("m@x"));
            une.action = action;
            une.issue = issue;
            let texte = ecrite(&une);
            assert!(texte.contains(&std::format!(r#""action":"{}""#, action.nom())));
            assert!(texte.ends_with(&std::format!(r#""outcome":"{}"}}"#, issue.nom())));
            relire(texte.as_bytes());
        }
    }
}

#[test]
fn un_identifiant_vide_n_est_pas_une_regle() {
    assert_eq!(Regle::nouvelle("", un(1)), None);
    let regle = Regle::nouvelle("a", un(9)).expect("identifiant");
    assert_eq!(regle.id(), "a");
    assert_eq!(regle.version().get(), 9);
}

#[test]
fn une_boite_ou_un_nom_vides_ne_designent_rien() {
    assert_eq!(Cible::par_uid("", un32(1), un32(1)), None);
    assert_eq!(Cible::par_nom_unique("", "u"), None);
    assert_eq!(Cible::par_nom_unique("INBOX", ""), None);
    let cible = Cible::par_uid("INBOX", un32(1), un32(1)).expect("cible");
    assert_eq!(cible.boite(), "INBOX");
    let cible = Cible::par_nom_unique("Archives", "u").expect("cible");
    assert_eq!(cible.boite(), "Archives");
}

#[test]
fn un_tampon_trop_petit_se_refuse_a_chaque_etape() {
    let par_nom = Cible::par_nom_unique("Archives", "u.1").expect("cible");
    let par_uid = Cible::par_uid("INBOX", un32(7), un32(8)).expect("cible");
    for (cible, message_id) in [
        (par_nom, Some("m@example.net")),
        (par_nom, None),
        (par_uid, Some("m@example.net")),
        (par_uid, None),
    ] {
        let une = ligne(cible, message_id);
        let entier = ecrite(&une).len();
        for longueur in 0..entier {
            let mut place = vec![0_u8; longueur];
            assert!(ecrire(&une, &mut place).is_err(), "{longueur}");
        }
    }
}

/// Relit une ligne écrite avec le lecteur de l'API, et rend ses chaînes
/// désechappées dans l'ordre : c'est la preuve que la ligne est un document
/// JSON que l'API sait rendre tel quel.
fn relire(octets: &[u8]) -> Vec<String> {
    let mut lecteur = Reader::new(octets);
    let mut chaines = Vec::new();
    while let Some(evenement) = lecteur.read().expect("JSON valide") {
        if let Event::Text(texte) = evenement {
            let mut place = vec![0_u8; texte.raw().len()];
            chaines.push(String::from(texte.unescape(&mut place).expect("place")));
        }
    }
    chaines
}

/// Un générateur déterministe : les essais de propriété de ce dépôt n'ont pas
/// de dépendance, et leur graine est fixe pour qu'un échec se rejoue.
struct Alea(u64);

impl Alea {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Un texte non vide, tiré d'un alphabet hostile : contrôles, guillemets,
    /// barre oblique inverse, renversement de sens, invisibles, nul.
    fn texte(&mut self) -> String {
        const ALPHABET: &[char] = &[
            'a', 'f', '0', '9', 'Z', '.', '@', '\n', '\r', '\u{1b}', '"', '\\', 'é', '\u{202e}',
            '\u{200b}', ' ', '%', '{', '}', '\u{0}', '\u{1f}', '\u{7f}', '\u{fffd}', '𝒜',
        ];
        let longueur = usize::try_from(self.suivant() % 80).unwrap_or(0).max(1);
        let taille_alphabet = u64::try_from(ALPHABET.len()).unwrap_or(1);
        (0..longueur)
            .map(|_| {
                let tire = self.suivant().checked_rem(taille_alphabet).unwrap_or(0);
                let rang = usize::try_from(tire).unwrap_or(0);
                ALPHABET[rang]
            })
            .collect()
    }
}

/// **QUOI QUE L'EXPÉDITEUR AIT MIS DANS SON `Message-ID`**, et quoi que
/// portent les noms, la ligne tient dans [`taille`], se relit, et rend
/// chaque chaîne telle qu'elle a été donnée : aucun texte ne s'échappe de son
/// champ pour en fabriquer un autre.
#[test]
fn aucun_texte_ne_sort_de_son_champ() {
    let mut alea = Alea(0x5eed_7a1b_2c3d_4e5f);
    for tour in 0..2_000_u64 {
        let id = alea.texte();
        let boite = alea.texte();
        let unique = alea.texte();
        let message_id = alea.texte();
        let cible = if tour % 2 == 0 {
            Cible::par_nom_unique(&boite, &unique).expect("non vides")
        } else {
            Cible::par_uid(&boite, un32(1), un32(u32::MAX)).expect("non vide")
        };
        let une = Ligne {
            quand: alea.suivant(),
            regle: Regle::nouvelle(&id, un(alea.suivant().max(1))).expect("non vide"),
            cible,
            message_id: (tour % 3 != 0).then_some(message_id.as_str()),
            action: Action::TOUTES[usize::try_from(tour % 4).unwrap_or(0)],
            issue: Issue::TOUTES[usize::try_from((tour / 4) % 4).unwrap_or(0)],
        };
        let mut place = vec![0_u8; taille(&une)];
        let octets = ecrire(&une, &mut place).expect("la taille suffit");
        assert!(octets.starts_with(br#"{"at":"#));
        let chaines = relire(octets);
        let mut attendues: Vec<&str> = vec![&id, &boite];
        if tour % 2 == 0 {
            attendues.push(&unique);
        }
        if tour % 3 != 0 {
            attendues.push(&message_id);
        }
        attendues.push(une.action.nom());
        attendues.push(une.issue.nom());
        assert_eq!(chaines, attendues, "tour {tour}");
    }
}

/// Le pire cas de [`taille`] : chaque octet de chaque texte s'écrit en six.
#[test]
fn la_taille_couvre_le_pire_echappement() {
    let pire: String = std::iter::repeat_n('\u{1}', 300).collect();
    let cible = Cible::par_nom_unique(&pire, &pire).expect("non vides");
    let une = Ligne {
        quand: u64::MAX,
        regle: Regle::nouvelle(&pire, un(u64::MAX)).expect("non vide"),
        cible,
        message_id: Some(&pire),
        action: Action::Etiqueter,
        issue: Issue::Suspendu,
    };
    let mut place = vec![0_u8; taille(&une)];
    let octets = ecrire(&une, &mut place).expect("la taille suffit");
    assert_eq!(relire(octets).len(), 6);
    let cible = Cible::par_uid(&pire, un32(u32::MAX), un32(u32::MAX)).expect("non vide");
    let une = Ligne { cible, ..une };
    let mut place = vec![0_u8; taille(&une)];
    assert!(ecrire(&une, &mut place).is_ok());
}
