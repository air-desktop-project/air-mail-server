// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le passage obligé d'un message, entre ce qu'on reçoit et ce qu'on écrit.
//!
//! # ÉCHOUER FERMÉ, PAR CONSTRUCTION
//!
//! Un compte n'écrit qu'en son nom (RFC 6409 §6.1). La règle ne vaut que si
//! AUCUN chemin ne l'évite ; un test de plus à chaque chemin en laisserait
//! toujours un sans test. Ici, c'est l'inverse : écrire demande un [`Pass`], et
//! un [`Pass`] ne s'obtient que d'une [`Gate`] qui a conclu. Ne pas contrôler,
//! c'est ne pas en avoir.
//!
//! Une [`Gate`] neuve, refermée, ou qui vient de refuser n'en rend aucun.
//!
//! # LE COURRIER EN TRANSIT PASSE SANS ÊTRE REGARDÉ
//!
//! [`Gate::transit`] ouvre le passage sans rien retenir ni toucher : ce
//! courrier-là se juge par SPF, DKIM et DMARC, et le retoucher casserait la
//! signature de son expéditeur. Le [`Pass`] obtenu le DIT
//! ([`Pass::is_submission`]), et rien ne s'émet avec lui.
//!
//! # SEUL LE BLOC D'EN-TÊTE EST RETENU (C3)
//!
//! Au plus [`HEADER_MAX`] octets. Le corps traverse sans être copié.

use alloc::string::String;
use alloc::vec::Vec;

use ams_mime::{AuthorFault, Limits, Message, submission_author};

/// Ce qu'un bloc d'en-tête soumis peut peser, ligne vide comprise.
pub const HEADER_MAX: usize = Limits::DEFAULT.max_header_octets;

/// La fin d'un bloc d'en-tête : la fin du dernier champ, puis la ligne vide.
const SEPARATEUR: &[u8; 4] = b"\r\n\r\n";

/// Le droit d'écrire ce message. **Seule une [`Gate`] en délivre.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    soumission: bool,
}

impl Pass {
    /// Ce message vient-il d'un déposant dont l'auteur a été contrôlé ?
    ///
    /// Faux pour un message en transit : il se remet ici, et ne s'émet pas.
    #[must_use]
    pub const fn is_submission(self) -> bool {
        self.soumission
    }
}

/// Pourquoi un message ne passe pas. **Toujours définitif.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Aucune transaction n'est ouverte, ou celle-ci a déjà été refusée.
    Closed,
    /// Le bloc d'en-tête dépasse [`HEADER_MAX`].
    HeaderTooLong,
    /// Le bloc d'en-tête ne se lit pas (RFC 5322).
    Unreadable,
    /// Il ne désigne pas UN auteur.
    Author(AuthorFault),
    /// Le déposant n'a pas le droit d'écrire au nom de cet auteur.
    NotEntitled,
}

/// Ce qu'il faut faire d'un morceau reçu.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'c> {
    /// Rien : l'en-tête n'est pas complet, et il est retenu.
    Waiting,
    /// L'en-tête est complet et contrôlé : l'écrire, puis ce début de corps.
    Opened {
        /// Le droit de l'écrire.
        pass: Pass,
        /// Le bloc d'en-tête, ligne vide comprise.
        header: Vec<u8>,
        /// Ce qui le suit dans ce morceau.
        body: &'c [u8],
    },
    /// Écrire ces octets tels quels.
    Through {
        /// Le droit de les écrire.
        pass: Pass,
        /// Les octets.
        octets: &'c [u8],
    },
}

/// Où en est la transaction.
#[derive(Debug, Default)]
enum Etat {
    /// Rien ne passe. **C'EST L'ÉTAT PAR DÉFAUT**, et celui d'après un refus.
    #[default]
    Ferme,
    /// Du courrier venu du monde : tout passe, rien n'est retenu.
    Transit,
    /// Une soumission dont l'auteur n'est pas encore contrôlé.
    Retenu { compte: String, entete: Vec<u8> },
    /// Une soumission dont l'auteur a été contrôlé.
    Controle,
}

/// Le passage d'une transaction. Voir le module.
#[derive(Debug, Default)]
pub struct Gate(Etat);

impl Gate {
    /// Ouvre une transaction en TRANSIT : personne ne s'est authentifié.
    #[must_use]
    pub const fn transit() -> Self {
        Self(Etat::Transit)
    }

    /// Ouvre une SOUMISSION de ce compte.
    ///
    /// Un nom vide — un compte que l'appelant n'a pas su nommer — n'a le droit
    /// d'écrire au nom de personne.
    #[must_use]
    pub const fn submission(login: String) -> Self {
        Self(Etat::Retenu {
            compte: login,
            entete: Vec::new(),
        })
    }

    /// Est-ce une soumission, contrôlée ou non ?
    #[must_use]
    pub const fn is_submission(&self) -> bool {
        matches!(self.0, Etat::Retenu { .. } | Etat::Controle)
    }

    /// Le droit d'écrire, s'il est acquis.
    #[must_use]
    pub const fn pass(&self) -> Option<Pass> {
        match self.0 {
            Etat::Transit => Some(Pass { soumission: false }),
            Etat::Controle => Some(Pass { soumission: true }),
            Etat::Ferme | Etat::Retenu { .. } => None,
        }
    }

    /// Présente un morceau du message.
    ///
    /// `entitled(compte, auteur)` dit si ce compte peut écrire au nom de cette
    /// adresse. Il est appelé une fois au plus par message.
    ///
    /// **LE RÉSULTAT NE DÉPEND PAS DU DÉCOUPAGE** : la ligne vide peut tomber à
    /// cheval sur deux morceaux, et la borne est celle du bloc, non de ce qu'une
    /// lecture a rapporté.
    ///
    /// # Errors
    ///
    /// [`Refusal`]. Plus rien ne passe ensuite.
    pub fn admit<'c>(
        &mut self,
        chunk: &'c [u8],
        entitled: impl FnOnce(&str, &[u8]) -> bool,
    ) -> Result<Step<'c>, Refusal> {
        if let Some(pass) = self.pass() {
            return Ok(Step::Through {
                pass,
                octets: chunk,
            });
        }
        // **L'ÉTAT RESTE FERMÉ TANT QUE RIEN NE L'A ROUVERT** : tout retour
        // anticipé d'ici à la fin est un refus qui tient.
        let Etat::Retenu { compte, mut entete } = core::mem::take(&mut self.0) else {
            return Err(Refusal::Closed);
        };
        let deja = entete.len();
        // On ne copie jamais au-delà de la borne, quelle que soit la taille du
        // morceau.
        let place = HEADER_MAX.saturating_sub(deja);
        entete.extend_from_slice(chunk.get(..place).unwrap_or(chunk));
        // Trois octets de recouvrement : la ligne vide peut être coupée. Et pas
        // davantage, sans quoi un message venu octet par octet ferait relire
        // l'en-tête entier à chaque octet.
        let depuis = deja.saturating_sub(SEPARATEUR.len().saturating_sub(1));
        let Some(fin) = fin_du_bloc(&entete, depuis) else {
            if entete.len() >= HEADER_MAX {
                return Err(Refusal::HeaderTooLong);
            }
            self.0 = Etat::Retenu { compte, entete };
            return Ok(Step::Waiting);
        };
        entete.truncate(fin);
        let pass = self.controler(&compte, &entete, entitled)?;
        Ok(Step::Opened {
            pass,
            header: entete,
            body: chunk.get(fin.saturating_sub(deja)..).unwrap_or_default(),
        })
    }

    /// Le message est entier : rend l'en-tête encore retenu, s'il en reste un.
    ///
    /// # UN MESSAGE SANS LIGNE VIDE N'EST QU'UN EN-TÊTE
    ///
    /// §2.1 de RFC 5322 admet un message sans corps. On ajoute alors la ligne
    /// vide qui manque, et l'on contrôle comme les autres : ce qui est écrit est
    /// ce qui a été contrôlé, et chaque lecteur y verra le même en-tête.
    ///
    /// # Errors
    ///
    /// [`Refusal`]. Plus rien ne passe ensuite.
    pub fn conclude(
        &mut self,
        entitled: impl FnOnce(&str, &[u8]) -> bool,
    ) -> Result<Option<(Pass, Vec<u8>)>, Refusal> {
        if self.pass().is_some() {
            return Ok(None);
        }
        let Etat::Retenu { compte, mut entete } = core::mem::take(&mut self.0) else {
            return Err(Refusal::Closed);
        };
        if !entete.ends_with(b"\r\n") {
            entete.extend_from_slice(b"\r\n");
        }
        entete.extend_from_slice(b"\r\n");
        if entete.len() > HEADER_MAX {
            return Err(Refusal::HeaderTooLong);
        }
        let pass = self.controler(&compte, &entete, entitled)?;
        Ok(Some((pass, entete)))
    }

    /// Contrôle ce bloc, et n'ouvre le passage que s'il est en règle.
    fn controler(
        &mut self,
        compte: &str,
        entete: &[u8],
        entitled: impl FnOnce(&str, &[u8]) -> bool,
    ) -> Result<Pass, Refusal> {
        let message = Message::parse(entete, &Limits::DEFAULT).map_err(|_| Refusal::Unreadable)?;
        let auteur = submission_author(&message).map_err(Refusal::Author)?;
        if compte.is_empty() || !entitled(compte, auteur) {
            return Err(Refusal::NotEntitled);
        }
        self.0 = Etat::Controle;
        Ok(Pass { soumission: true })
    }
}

/// Où finit le bloc d'en-tête, ligne vide comprise, cherché à partir de `depuis`.
fn fin_du_bloc(octets: &[u8], depuis: usize) -> Option<usize> {
    octets
        .get(depuis..)
        .unwrap_or_default()
        .windows(SEPARATEUR.len())
        .position(|fenetre| fenetre == SEPARATEUR)
        .map(|rang| depuis.saturating_add(rang).saturating_add(SEPARATEUR.len()))
}

#[cfg(test)]
mod tests;
