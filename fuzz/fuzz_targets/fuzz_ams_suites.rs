// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Cible : les suites — répondeur d'absence et renvoi** (0.2.89).
//!
//! # Pourquoi celle-ci
//!
//! Deux surfaces y lisent ce qu'un inconnu a écrit : l'en-tête d'un message
//! reçu, que n'importe quel expéditeur compose, et le corps JSON d'un `PUT`,
//! que n'importe quel détenteur d'un jeton envoie. Et ce qui en sort part au
//! dehors sous le nom du serveur : une réponse composée de travers serait un
//! en-tête injecté dans un message que nous signons.
//!
//! # Les propriétés
//!
//! 1. **Rien ne panique**, ni la lecture des indices, ni la décision, ni la
//!    composition, ni la lecture du JSON.
//! 2. **CE QUI SE LIT EST BORNÉ** : le sujet retenu, les destinataires, les
//!    traces, les références.
//! 3. **UNE RÉPONSE COMPOSÉE N'A QUE DES LIGNES COURTES, EN CRLF, SANS OCTET
//!    NU** : aucune ligne de plus de 998 octets, aucun `CR` ni `LF` isolé, rien
//!    hors de l'ASCII dans l'en-tête — c'est ce qui empêche un sujet reçu de
//!    devenir un champ de plus.
//! 4. **CE QUI SE LIT ET SE VALIDE SE RÉÉCRIT, ET SE RELIT À L'IDENTIQUE.**
//! 5. **UN MESSAGE QUI PORTE `Auto-Submitted` AUTRE QUE `no` NE REÇOIT JAMAIS
//!    DE RÉPONSE**, quels que soient le reste de l'en-tête et le répondeur.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use ams_suites::regles::{Repondeur, Texte};
use ams_suites::{Contexte, Provenance};

/// Ce qu'on soumet.
#[derive(Arbitrary, Debug)]
struct Entree<'a> {
    /// Un message reçu, ou son début.
    message: &'a [u8],
    /// Un corps de `PUT`.
    corps: &'a [u8],
    /// Le sujet et le texte du répondeur.
    sujet: &'a str,
    texte: &'a str,
    /// Le chemin de retour.
    retour: &'a str,
    /// Le compte est-il authentifié, le message écarté ?
    authentifie: bool,
    ecarte: bool,
}

fuzz_target!(|entree: Entree| {
    let indices = ams_suites::indices::lire(entree.message);
    // PROPRIÉTÉ 2.
    assert!(indices.sujet.len() <= ams_suites::indices::SUJET_LU_OCTETS_MAX);
    assert!(indices.references.len() <= ams_suites::indices::REFERENCES_MAX);
    assert!(indices.destinataires.len() <= 100);
    assert!(indices.traces.len() <= 8);

    let repondeur = Repondeur {
        actif: true,
        premier: Texte {
            langue: String::from("fr"),
            sujet: String::from(entree.sujet),
            corps: String::from(entree.texte),
        },
        ..Repondeur::eteint()
    };
    let adresses = [String::from("marie@example.com")];
    let contexte = Contexte {
        retour: Some(entree.retour),
        adresses: &adresses,
        ecarte: entree.ecarte,
        provenance: Provenance {
            retour_authentifie: entree.authentifie,
            usurpation: false,
        },
        trop_grand: false,
    };
    let decision = ams_suites::decision::repondre(&repondeur, &indices, &contexte);
    // PROPRIÉTÉ 5.
    if indices.auto_soumis {
        assert!(
            decision.is_err(),
            "une réponse automatique a reçu une réponse"
        );
    }
    let _ = ams_suites::decision::renvoyer(&ams_suites::Renvoi::eteint(), &indices, &contexte);

    if let Ok(correspondant) = decision {
        let reponse = ams_suites::compose::composer_reponse(&ams_suites::compose::Reponse {
            de: "marie@example.com",
            a: &correspondant,
            repondeur: &repondeur,
            recu: &indices,
            date: 1_798_675_200,
            message_id: "suite.1@example.com",
        });
        if let Some(octets) = reponse {
            // PROPRIÉTÉ 3.
            let fin = octets
                .windows(4)
                .position(|f| f == b"\r\n\r\n")
                .expect("un en-tête fermé");
            let entete = octets.get(..fin).unwrap_or_default();
            assert!(entete.is_ascii(), "un octet non ASCII dans l'en-tête");
            for (rang, octet) in octets.iter().enumerate() {
                if *octet == b'\n' {
                    assert!(rang > 0 && octets.get(rang - 1) == Some(&b'\r'), "un LF nu");
                }
                if *octet == b'\r' {
                    assert_eq!(octets.get(rang + 1), Some(&b'\n'), "un CR nu");
                }
            }
            for ligne in octets.split(|o| *o == b'\n') {
                assert!(ligne.len() <= 999, "une ligne de plus de 998 octets");
            }
        }
    }

    // PROPRIÉTÉ 4 : l'aller-retour du JSON.
    if let Ok(lu) = ams_suites::json::lire_repondeur(entree.corps)
        && ams_suites::regles::valider_repondeur(&lu).is_ok()
    {
        let mut place = vec![0_u8; ams_suites::json::taille_repondeur(Some(&lu))];
        let ecrit = ams_suites::json::ecrire_repondeur(Some(&lu), 0, &mut place)
            .expect("la taille annoncée suffit");
        let relu = ams_suites::json::lire_repondeur(ecrit).expect("ce qu'on écrit se relit");
        assert_eq!(
            relu.premier, lu.premier,
            "un texte a changé à l'aller-retour"
        );
        assert_eq!(relu.periode, lu.periode);
        assert_eq!(relu.intervalle_jours, lu.intervalle_jours);
    }
    if let Ok(lu) = ams_suites::json::lire_renvoi(entree.corps)
        && ams_suites::regles::valider_renvoi(&lu.renvoi).is_ok()
    {
        let mut place = vec![0_u8; ams_suites::json::taille_renvoi(Some(&lu.renvoi))];
        let ecrit = ams_suites::json::ecrire_renvoi(Some(&lu.renvoi), false, 0, &mut place)
            .expect("la taille annoncée suffit");
        let relu = ams_suites::json::lire_renvoi(ecrit).expect("ce qu'on écrit se relit");
        assert_eq!(relu.renvoi.destinations, lu.renvoi.destinations);
        assert_eq!(relu.renvoi.periode, lu.renvoi.periode);
    }
});
