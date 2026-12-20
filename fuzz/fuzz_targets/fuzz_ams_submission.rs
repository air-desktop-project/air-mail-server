// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! **Cible : le passage obligé d'un message soumis.**
//!
//! Un compte authentifié n'est pas un compte de confiance : il peut être volé.
//! `ams_auth::Gate` décide si son message s'écrit.
//!
//! # Les quatre propriétés
//!
//! 1. **Rien ne panique**, quels que soient les octets et leur découpage.
//! 2. **Le découpage ne change rien** : ni le verdict, ni un octet.
//! 3. **Ce qui passe désigne UN auteur**, que ce compte peut affirmer, et ce
//!    sont les octets reçus, à la ligne vide manquante près.
//! 4. **Le transit est l'identité.**

#![no_main]

use libfuzzer_sys::fuzz_target;

use ams_auth::{Gate, Refusal, Step};
use ams_mime::{Limits, Message, submission_author};

/// Le seul auteur que le compte d'épreuve puisse affirmer.
const AUTEUR: &[u8] = b"jean@d.test";

/// Ce que ce passage laisse écrire, ou son refus.
fn passer(mut porte: Gate, message: &[u8], taille: usize) -> Result<Vec<u8>, Refusal> {
    let permis = |_: &str, auteur: &[u8]| auteur == AUTEUR;
    let mut ecrit = Vec::new();
    for morceau in message.chunks(taille) {
        match porte.admit(morceau, permis)? {
            Step::Waiting => assert!(porte.pass().is_none()),
            Step::Opened { header, body, .. } => {
                ecrit.extend_from_slice(&header);
                ecrit.extend_from_slice(body);
            }
            Step::Through { octets, .. } => ecrit.extend_from_slice(octets),
        }
    }
    if let Some((_, entete)) = porte.conclude(permis)? {
        ecrit.extend_from_slice(&entete);
    }
    Ok(ecrit)
}

fuzz_target!(|data: &[u8]| {
    let Some((&taille, message)) = data.split_first() else {
        return;
    };
    let taille = usize::from(taille).max(1);
    let jean = || Gate::submission(String::from("jean"));

    let entier = passer(jean(), message, message.len().max(1));
    assert_eq!(passer(jean(), message, taille), entier);
    assert_eq!(
        passer(Gate::transit(), message, taille).as_deref(),
        Ok(message)
    );

    let Ok(ecrit) = entier else {
        return;
    };
    let ajoute = ecrit.strip_prefix(message).expect("rien n'est retiré");
    assert!(matches!(ajoute, b"" | b"\r\n" | b"\r\n\r\n"));
    let lu = Message::parse(&ecrit, &Limits::DEFAULT).expect("ce qui passe se relit");
    assert_eq!(submission_author(&lu), Ok(AUTEUR));
});
