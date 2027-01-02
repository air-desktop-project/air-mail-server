// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les règles de tri d'un compte, exécutées par le serveur au dépôt : la part
//! d'air-mail-server, **sans entrée-sortie**.
//!
//! # CE QUE CETTE CRATE PORTE AUJOURD'HUI, ET CE QU'ELLE NE PORTE PAS
//!
//! La décision est l'ADR-281 du projet Air (règles de tri exécutées par AMS,
//! acceptée le 2027-01-01). Elle fixe **un seul modèle et un seul moteur**,
//! ceux d'une crate d'Air sans entrée-sortie que le client et ce serveur
//! consomment ensemble (D2, QRS-2). **Cette crate-là n'existe pas encore**
//! (lot R0), ni le modèle étendu (lot R1) : le modèle d'une règle, ses
//! conditions, ses actions détaillées et leur évaluation **ne sont pas ici**,
//! et ne doivent pas y naître — un second modèle propre au serveur est
//! l'alternative que l'ADR écarte.
//!
//! Ce qui est ici ne dépend pas du modèle : ce qu'une exécution consigne au
//! **journal des exécutions** ([`journal`], D8 et QRS-13) — quand, quelle
//! règle, dans quelle version écrite par qui, quel message, quelle action,
//! quelle issue et pourquoi.
//!
//! Elle ne lit aucun fichier, n'ouvre aucune connexion, ne lit pas l'horloge :
//! l'instant lui est donné. Le magasin du journal, sa rotation et sa lecture
//! par l'API sont au serveur.

#![no_std]
#![forbid(unsafe_code)]

// Les essais allouent comme ils veulent : `format!` se lit mieux qu'un tampon.
#[cfg(test)]
extern crate std;

pub mod journal;

pub use journal::{
    AGENT_OCTETS_MAX, Action, Auteur, Cible, IDENTIFIANT_OCTETS_MAX, Issue, Ligne,
    MESSAGE_ID_OCTETS_MAX, MessageId, Motif, Regle,
};
