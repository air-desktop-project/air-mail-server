//! ARC (RFC 8617) : la vérification d'une chaîne reçue, **sans entrée-sortie**
//! (C1, C9).
//!
//! # Ce qu'ARC prétend, et ce qu'il ne prétend pas
//!
//! Une chaîne ARC valide dit : *chaque intermédiaire a consigné ce qu'il a
//! constaté à l'entrée, et personne ne l'a altéré depuis*. Elle ne dit RIEN de
//! l'honnêteté de ces intermédiaires. Un scelleur malveillant peut écrire
//! `dmarc=pass` dans son `ARC-Authentication-Results` et sceller le tout : la
//! chaîne vaudra `pass`.
//!
//! **Honorer un ARC est donc une décision de confiance locale**, et c'est
//! [`dmarc_override`] qui la porte : rien n'est rattrapé sans une liste de
//! scelleurs que l'administrateur a nommés.
//!
//! # Le partage du travail
//!
//! La crate ne va PAS chercher les clés : elles vivent dans le DNS, et une
//! résolution est une entrée-sortie. Le travail se fait en trois temps.
//!
//! 1. [`read`] lit les champs et tient les règles de STRUCTURE (§5.2,
//!    étapes 1 à 3) : rien n'y coûte une résolution ni une exponentiation ;
//! 2. l'appelant condense le corps selon [`Chain::body_canonicalization`], et
//!    résout les clés que [`Chain::keys`] nomme ;
//! 3. [`Chain::verify`] rend le verdict (étapes 4 à 7).
//!
//! La cryptographie et la canonicalisation sont celles d'`ams-dkim`, que
//! l'`ARC-Message-Signature` et l'`ARC-Seal` réemploient (§4.1.2, §4.1.3).
//!
//! # Une chaîne qu'on ne sait pas lire ÉCHOUE
//!
//! RFC 6376 §3.9, dont ARC hérite : elle ne se vérifie pas « au mieux ». Et
//! §5.2 : une chaîne en échec se traite **comme une absence de chaîne** — ce
//! qui n'est jamais, en soi, une raison de refuser un message.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

// Les essais allouent comme ils veulent : `format!` se lit mieux qu'un tampon.
#[cfg(test)]
extern crate std;

mod chain;
mod compose;
mod error;
#[cfg(test)]
mod essais;
mod results;
mod set;
mod trust;

pub use chain::{Answer, Chain, KEYS_MAX, Key, KeyName, Outcome, Reading, Validation, read};
pub use compose::{ArcSet, SealRequest, seal};
pub use error::Failure;
pub use results::passes_for;
pub use set::{INSTANCES_MAX, Kind};
pub use trust::{Override, Refusal, dmarc_override, sealer_is_trusted};
