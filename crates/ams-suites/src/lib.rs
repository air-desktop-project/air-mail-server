// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le répondeur d'absence et le renvoi : ce qu'air-mail-server fait d'un
//! message reçu au nom d'un compte, **sans entrée-sortie**.
//!
//! # CE QUE CETTE CRATE DÉCIDE, ET CE QU'ELLE NE FAIT PAS
//!
//! Elle dit ce qu'une règle a le droit d'être ([`regles`]), ce que l'en-tête
//! d'un message dit de lui ([`indices`]), s'il est sensible ([`sensible`]), si
//! le répondeur répond et si le renvoi fait suivre ([`decision`]), ce que la
//! réponse et l'avis écrivent ([`compose`]), ce que l'API lit et rend
//! ([`json`]), et ce que le journal consigne ([`journal`]).
//!
//! Elle ne lit aucun fichier, n'ouvre aucune connexion, ne lit pas l'horloge :
//! l'instant lui est donné. C'est le serveur qui tient les magasins, la
//! mémoire des correspondants, les débits, la file sortante et la signature.
//!
//! La spécification est `docs/repondeur-renvoi/specification.md`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

// Les essais allouent comme ils veulent : `format!` se lit mieux qu'un tampon.
#[cfg(test)]
extern crate std;

pub mod adresse;
pub mod compose;
pub mod decision;
pub mod indices;
pub mod journal;
pub mod json;
pub mod regles;
pub mod sensible;

pub use decision::{Contexte, Exclusion, Provenance};
pub use indices::Indices;
pub use regles::{Faute, Periode, Regles, Renvoi, Repondeur, Texte};
