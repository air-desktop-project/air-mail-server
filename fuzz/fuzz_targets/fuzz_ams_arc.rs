// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Cible : une chaîne ARC (RFC 8617), lue, vérifiée, et crue — ou non.**
//!
//! Tout ce qu'elle mange vient d'autrui : les champs `ARC-*` d'un message, les
//! enregistrements de clé que le DNS rend, le corps, et l'`ARC-Authentication-
//! Results` qu'un scelleur a écrit et que l'on relit pour décider.
//!
//! # Les propriétés
//!
//! 1. **Rien ne panique**, quels que soient les champs, leur ordre et les clés.
//! 2. **Les bornes tiennent** : jamais plus de 50 instances, jamais plus de
//!    [`ams_arc::KEYS_MAX`] clés demandées au DNS.
//! 3. **Un verdict dit sa raison** : `fail` en porte une, `pass`, `none` et
//!    `temperror` n'en portent pas.
//! 4. **LE DÉCOUPAGE DU CORPS NE CHANGE RIEN** au verdict.
//! 5. **UN RATTRAPAGE N'EST ACCORDÉ QU'À UNE CHAÎNE `pass`** dont le dernier
//!    scelleur est dans la liste — jamais à une liste vide.
//! 6. **CE QU'ON SCELLE SE VÉRIFIE.** Un ensemble posé par le compositeur sur
//!    un message sans chaîne se relit en `pass` avec la clé qui l'a signé, et
//!    le moindre octet de corps en plus le fait échouer.
//!
//! # Ce que cette cible NE fuzze PAS
//!
//! **RSA**, pour la raison que donne `fuzz_ams_dkim` : la clé du scelleur est
//! Ed25519, et ce qui est à nous est ce qui entre dans la signature.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use ams_arc::{
    Answer, INSTANCES_MAX, KEYS_MAX, Key, Override, Reading, SealRequest, Validation,
    dmarc_override, passes_for, read, seal,
};
use ams_dkim::SigningKey;

/// Les noms que l'entrée peut donner à un champ : tout ce qu'ARC lit, plus
/// deux qu'il ne lit pas.
const NOMS: [&[u8]; 8] = [
    b"ARC-Seal",
    b"ARC-Message-Signature",
    b"ARC-Authentication-Results",
    b"arc-seal",
    b"From",
    b"Subject",
    b"DKIM-Signature",
    b"X-Liste",
];

#[derive(Debug, Arbitrary)]
struct Entree<'a> {
    /// Les champs : un nom pris dans `NOMS`, une valeur quelconque.
    champs: Vec<(u8, &'a [u8])>,
    /// Le corps, et la façon dont il est découpé.
    corps: Vec<&'a [u8]>,
    /// Ce que le DNS répond, clé par clé, dans l'ordre demandé.
    reponses: Vec<Option<Vec<Vec<u8>>>>,
    /// Les scelleurs crus, et le domaine du `From:`.
    crus: Vec<&'a [u8]>,
    from: &'a [u8],
    /// Ce que le scelleur de la propriété 6 a constaté.
    constate: &'a [u8],
}

fuzz_target!(|entree: Entree| {
    let champs: Vec<(&[u8], &[u8])> = entree
        .champs
        .iter()
        .map(|(rang, valeur)| (NOMS[usize::from(*rang) % NOMS.len()], *valeur))
        .collect();
    let entier: Vec<u8> = entree.corps.concat();

    // ── 1 à 4 : la lecture et la vérification ───────────────────────────────
    match read(&champs) {
        Reading::Absent => {}
        Reading::Failed(issue) => {
            assert_eq!(issue.validation, Validation::Fail);
            assert!(issue.failure.is_some(), "un échec sans raison");
        }
        Reading::Chain(chaine) => {
            assert!((1..=INSTANCES_MAX).contains(&chaine.instances()));
            if let Ok(noms) = chaine.keys() {
                assert!(noms.len() <= KEYS_MAX, "trop de clés demandées");
                let cles: Vec<Key<'_>> = noms
                    .iter()
                    .zip(entree.reponses.iter().chain(core::iter::repeat(&None)))
                    .map(|(nom, reponse)| Key {
                        name: *nom,
                        answer: match reponse {
                            Some(textes) if textes.is_empty() => Answer::TempFail,
                            Some(textes) => Answer::Records(textes),
                            None => Answer::Absent,
                        },
                    })
                    .collect();
                let mut entier_h = chaine.body_hasher();
                entier_h.update(&entier);
                let (condensat, ecrits) = entier_h.finish();
                let issue = chaine.verify(&champs, &condensat, ecrits, &cles);
                assert_eq!(
                    issue.failure.is_some(),
                    issue.validation == Validation::Fail,
                    "{issue:?}"
                );

                let mut morceaux = chaine.body_hasher();
                for morceau in &entree.corps {
                    morceaux.update(morceau);
                }
                assert_eq!(
                    morceaux.finish(),
                    (condensat, ecrits),
                    "le découpage a changé le condensat"
                );

                // ── 5 : le rattrapage ───────────────────────────────────────
                let decision = dmarc_override(&issue, &entree.crus, entree.from, |a, b| a == b);
                if decision == Override::Granted {
                    assert_eq!(issue.validation, Validation::Pass);
                    assert!(!entree.crus.is_empty());
                    assert!(ams_arc::sealer_is_trusted(issue.sealer, &entree.crus));
                }
                let liste_vide: [&[u8]; 0] = [];
                assert_ne!(
                    dmarc_override(&issue, &liste_vide, entree.from, |_, _| true),
                    Override::Granted
                );
            }
        }
    }
    let _ = passes_for(entree.constate, entree.from, |a, b| a == b);

    // ── 6 : ce qu'on scelle se vérifie ──────────────────────────────────────
    let sans_arc: Vec<(&[u8], &[u8])> = champs
        .iter()
        .copied()
        .filter(|(nom, _)| ams_arc::Kind::of(nom).is_none())
        .collect();
    let cle = SigningKey::ed25519_from_seed(&[7; 32]);
    let Ok(ensemble) = seal(
        &sans_arc,
        &entier,
        &SealRequest {
            key: &cle,
            domain: b"liste.example.org",
            selector: b"s1",
            authserv_id: b"mx.liste.example.org",
            results: entree.constate,
            signed_headers: &[b"from", b"subject", b"dkim-signature"],
            chain_value: b"none",
            timestamp: 1_798_448_400,
        },
    ) else {
        return;
    };
    let mut scelle: Vec<(&[u8], &[u8])> = vec![
        (b"ARC-Seal", &ensemble.seal),
        (b"ARC-Message-Signature", &ensemble.message),
        (b"ARC-Authentication-Results", &ensemble.results),
    ];
    scelle.extend_from_slice(&sans_arc);
    let Reading::Chain(chaine) = read(&scelle) else {
        // Un `ARC-Authentication-Results` que le scelleur écrit illisible
        // (un `;` dans ce qu'il a constaté, par exemple) : refusé à la lecture.
        return;
    };
    let publiee = [cle.public_record()];
    let noms = chaine.keys().expect("une seule clé");
    let cles: Vec<Key<'_>> = noms
        .iter()
        .map(|nom| Key {
            name: *nom,
            answer: Answer::Records(&publiee),
        })
        .collect();
    let mut h = chaine.body_hasher();
    h.update(&entier);
    let (condensat, ecrits) = h.finish();
    let issue = chaine.verify(&scelle, &condensat, ecrits, &cles);
    assert_eq!(issue.validation, Validation::Pass, "{issue:?}");

    let mut h = chaine.body_hasher();
    h.update(&entier);
    h.update(b"x\r\n");
    let (condensat, ecrits) = h.finish();
    let issue = chaine.verify(&scelle, &condensat, ecrits, &cles);
    assert_eq!(issue.validation, Validation::Fail, "un corps changé passe");
});
