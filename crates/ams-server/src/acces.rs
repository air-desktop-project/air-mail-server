// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les adresses permises par compte, **appliquées** (voir
//! `ams_config::AccessRule`).
//!
//! # CE CONTRÔLE VIENT APRÈS LA PREUVE, JAMAIS AVANT
//!
//! On vérifie le mot de passe en entier, puis l'adresse. Refuser plus tôt
//! répondrait plus vite, et cette vitesse dirait qu'un compte est restreint.
//! Le refus est celui d'un mauvais mot de passe, mot pour mot, et le garde le
//! compte pareil. Ce qui le distingue ne s'écrit que chez nous : au journal du
//! service, par un fil à part, et au journal d'audit.
//!
//! # UN FICHIER ILLISIBLE N'OUVRE RIEN
//!
//! - **illisible en marche**, ou disparu : on garde les dernières règles lues.
//!   Un fichier qui s'efface n'est pas un ordre ; `access remove` en est un ;
//! - **illisible au démarrage, absence comprise** : on ne sait pas QUI est
//!   restreint. La configuration nomme ce fichier ; qu'il n'y soit pas veut
//!   dire qu'on l'a perdu, ou qu'`access init` manque. Le serveur démarre — le
//!   courrier entrant n'a pas à s'arrêter pour cela — et n'ouvre aucun compte
//!   jusqu'à ce que le fichier se lise. Il se relit chaque seconde où quelqu'un
//!   se présente, sans redémarrage.
//!
//! Ce dernier cas se décide, lui, **avant toute preuve**
//! ([`Acces::disponible`]) : le pair n'y est pour rien. Il lit une erreur
//! temporaire, la même pour tous ; rien n'est vérifié, et le garde ne compte
//! aucune faute — sans quoi une panne d'ici ferait bannir nos propres clients.
//!
//! # LE SERVEUR N'ÉCRIT JAMAIS CE FICHIER
//!
//! Seul `air-mail-admin` l'écrit, depuis la machine : ni un jeton
//! d'administration ni un compte ne peut lever une restriction par le réseau.

use std::path::{Path, PathBuf};
use std::string::String;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use std::vec::Vec;

use ams_auth::Account;
use ams_config::{AccessMode, AccessRule};
use ams_guard::Source;

use crate::audit::{Audit, Evenement};
use crate::magasin::{Marque, REGARD, marque_de};
use crate::recentes::Recentes;

/// Combien de lignes peuvent attendre le fil qui les écrit.
const LIGNES_MAX: usize = 256;

/// Ce qu'il faut répondre à qui vient de prouver son identité.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// Laisser passer.
    Passe,
    /// Refuser : l'adresse n'est pas permise. C'est déjà journalisé.
    Adresse,
    /// Refuser : on ne sait pas lire les règles. [`Acces::disponible`] l'a déjà
    /// dit avant la preuve ; ceci ne sert qu'à qui l'aurait oublié.
    Illisible,
}

/// Ce que les règles disent d'un compte et d'une adresse.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Jugement {
    Permise,
    /// Hors des réseaux permis : le compte, et ce que vaut sa règle.
    Dehors(String, AccessMode),
    Illisible,
}

/// Les règles, et le fichier dont elles sont la vue.
#[derive(Debug)]
pub struct Acces {
    chemin: PathBuf,
    etat: Mutex<Etat>,
    recentes: Recentes,
    /// Les lignes du journal partent par un fil : écrire sur la sortie
    /// d'erreur peut attendre, et cette attente se verrait dans la réponse.
    lignes: SyncSender<String>,
}

#[derive(Debug)]
struct Etat {
    /// `None` : aucune lecture n'a encore abouti.
    regles: Option<Arc<Vec<AccessRule>>>,
    marque: Option<Marque>,
    dernier_regard: Instant,
    /// La dernière panne dite, pour ne la dire qu'une fois.
    panne: Option<String>,
}

impl Acces {
    /// Ouvre le fichier. **N'échoue que si le fil d'écriture ne se lance pas** :
    /// un fichier illisible se dit, et ferme les comptes — voir l'en-tête.
    ///
    /// # Errors
    ///
    /// Le fil qui ne se lance pas.
    pub fn ouvrir(chemin: PathBuf) -> std::io::Result<Self> {
        let (lignes, reception) = std::sync::mpsc::sync_channel::<String>(LIGNES_MAX);
        std::thread::Builder::new()
            .name(String::from("air-mail-acces"))
            .spawn(move || {
                while let Ok(ligne) = reception.recv() {
                    eprintln!("{ligne}");
                }
            })?;
        let marque = marque_de(&chemin);
        let (regles, panne) = match lire(&chemin) {
            Ok(regles) => (Some(Arc::new(regles)), None),
            Err(cause) => (None, Some(cause)),
        };
        match (&regles, &panne) {
            (Some(regles), _) => eprintln!("{}", resume(&chemin, regles)),
            (None, cause) => eprintln!(
                "{}air-mail-server : ALERTE acces-illisible — `{}` : {}. ON NE SAIT PAS QUELS \
                 COMPTES SONT RESTREINTS : AUCUN COMPTE NE S'OUVRE jusqu'à ce que ce fichier se \
                 lise. Le courrier entrant, lui, est reçu. `air-mail-admin access list {}` dit \
                 ce qui ne va pas ; aucun redémarrage ne sera nécessaire.",
                priorite(1),
                chemin.display(),
                cause.as_deref().unwrap_or_default(),
                chemin.display()
            ),
        }
        Ok(Self {
            chemin,
            etat: Mutex::new(Etat {
                regles,
                marque,
                dernier_regard: Instant::now(),
                panne,
            }),
            recentes: Recentes::default(),
            lignes,
        })
    }

    /// Les comptes que les règles nomment et qui n'existent pas : une règle
    /// posée sur un nom disparu ne restreint personne.
    #[must_use]
    pub fn sans_compte(&self, comptes: &[Account]) -> Vec<String> {
        let regles = self.etat().regles.clone().unwrap_or_default();
        regles
            .iter()
            .filter(|regle| !comptes.iter().any(|compte| compte.login == regle.login))
            .map(|regle| regle.login.clone())
            .collect()
    }

    /// Sait-on quels comptes sont restreints ? **À demander avant de vérifier
    /// quoi que ce soit** : à `false`, aucun compte ne s'ouvre.
    pub fn disponible(&self) -> bool {
        if self.regles().is_some() {
            return true;
        }
        self.dire_la_panne(crate::maintenant());
        false
    }

    /// Rappelle, au plus toutes les dix minutes, que rien ne s'ouvre.
    fn dire_la_panne(&self, quand: u64) {
        if self.recentes.a_dire(String::from("illisible"), quand, 600) {
            self.dire(format!(
                "{}air-mail-server : ALERTE acces-illisible — aucun compte ne s'ouvre tant que \
                 `{}` ne se lit pas",
                priorite(1),
                self.chemin.display()
            ));
        }
    }

    /// Cette identité, qui vient de se prouver, peut-elle entrer d'ici ?
    ///
    /// `preuve` dit ce qui a été présenté — `smtp`, `imap`, `pop3`, `password`,
    /// `device`, `session`, `enrol` — et va aux journaux.
    pub fn decider(
        &self,
        audit: Option<&Audit>,
        comptes: &[Account],
        identite: &[u8],
        source: Option<Source>,
        preuve: &'static str,
    ) -> Issue {
        self.decider_a(
            audit,
            comptes,
            identite,
            source,
            preuve,
            crate::maintenant(),
        )
    }

    /// Cette identité peut-elle entrer d'ici ? **Sans rien écrire** : c'est la
    /// question qu'on pose d'une session qui ne vaut déjà plus.
    pub fn permet(&self, comptes: &[Account], identite: &[u8], source: Source) -> bool {
        let regles = self.regles();
        matches!(
            juger(
                regles.as_deref().map(Vec::as_slice),
                comptes,
                identite,
                Some(source),
            ),
            Jugement::Permise | Jugement::Dehors(_, AccessMode::Observe)
        )
    }

    fn decider_a(
        &self,
        audit: Option<&Audit>,
        comptes: &[Account],
        identite: &[u8],
        source: Option<Source>,
        preuve: &'static str,
        quand: u64,
    ) -> Issue {
        let regles = self.regles();
        match juger(
            regles.as_deref().map(Vec::as_slice),
            comptes,
            identite,
            source,
        ) {
            Jugement::Permise => Issue::Passe,
            Jugement::Illisible => {
                self.dire_la_panne(quand);
                Issue::Illisible
            }
            Jugement::Dehors(login, mode) => {
                let texte = source.map(crate::api::texte_de_source);
                let vue = texte.as_deref().unwrap_or("inconnue");
                let refuse = mode == AccessMode::Enforce;
                let suite = if refuse { "refusee" } else { "observee" };
                if self
                    .recentes
                    .a_dire(format!("{login}\0{preuve}\0{suite}\0{vue}"), quand, 3_600)
                {
                    self.dire(ligne(&login, vue, preuve, refuse));
                }
                if let Some(audit) = audit {
                    let (evenement, intervalle) = match refuse {
                        true => (Evenement::AdresseRefusee { preuve }, 60),
                        false => (Evenement::AdresseObservee { preuve }, 3_600),
                    };
                    audit.noter_au_plus(&login, evenement, texte.as_deref(), quand, intervalle);
                }
                match refuse {
                    true => Issue::Adresse,
                    false => Issue::Passe,
                }
            }
        }
    }

    /// Une file pleine perd la ligne plutôt que de faire attendre le pair ; le
    /// journal d'audit, lui, a sa propre file.
    fn dire(&self, ligne: String) {
        let _ = self.lignes.try_send(ligne);
    }

    /// Les règles telles qu'elles sont maintenant, ou `None` si aucune lecture
    /// n'a jamais abouti.
    fn regles(&self) -> Option<Arc<Vec<AccessRule>>> {
        let mut etat = self.etat();
        if etat.dernier_regard.elapsed() >= REGARD {
            etat.dernier_regard = Instant::now();
            self.relire(&mut etat);
        }
        etat.regles.clone()
    }

    fn relire(&self, etat: &mut Etat) {
        let marque = marque_de(&self.chemin);
        if marque == etat.marque && etat.panne.is_none() {
            return;
        }
        let cause = match lire(&self.chemin) {
            Ok(regles) => {
                self.dire(resume(&self.chemin, &regles));
                etat.regles = Some(Arc::new(regles));
                etat.marque = marque;
                etat.panne = None;
                return;
            }
            Err(cause) => cause,
        };
        if etat.panne.as_ref() != Some(&cause) {
            self.dire(format!(
                "{}air-mail-server : ALERTE acces-illisible — `{}` : {cause}. {}",
                priorite(1),
                self.chemin.display(),
                match etat.regles {
                    Some(_) =>
                        "Les dernières règles lues restent appliquées ; un redémarrage, \
                                lui, ne les retrouverait pas.",
                    None => "Aucun compte ne s'ouvre.",
                }
            ));
            etat.panne = Some(cause);
        }
    }

    fn etat(&self) -> MutexGuard<'_, Etat> {
        self.etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Ce que les règles disent, sans rien écrire.
///
/// # LA RÈGLE SUIT LE COMPTE, ET NON LE NOM TAPÉ
///
/// `identite` est ce que le pair a écrit : un nom, ou n'importe laquelle de ses
/// adresses, dans n'importe quelle casse. On le traduit par la fonction même
/// qui a ouvert le compte. Si deux comptes y répondaient, la plus stricte de
/// leurs règles vaut.
fn juger(
    regles: Option<&[AccessRule]>,
    comptes: &[Account],
    identite: &[u8],
    source: Option<Source>,
) -> Jugement {
    let Some(regles) = regles else {
        return Jugement::Illisible;
    };
    let mut observee = None;
    for regle in regles {
        let visee = regle.login.as_bytes() == identite
            || comptes.iter().any(|compte| {
                compte.login == regle.login && ams_auth::est_ce_compte(compte, identite)
            });
        // UNE SOURCE INCONNUE N'EST DANS AUCUN RÉSEAU.
        if !visee || source.is_some_and(|source| regle.allows(source)) {
            continue;
        }
        match regle.mode {
            AccessMode::Enforce => return Jugement::Dehors(regle.login.clone(), regle.mode),
            AccessMode::Observe => observee = Some(regle.login.clone()),
        }
    }
    observee.map_or(Jugement::Permise, |login| {
        Jugement::Dehors(login, AccessMode::Observe)
    })
}

/// La ligne que l'exploitant filtre. **SA FORME EST STABLE** : le mot
/// `adresse-non-permise`, puis `compte=`, `source=`, `preuve=` et `suite=`.
///
/// Un refus est une ALERTE (priorité 1) : la preuve était juste, et le secret
/// de ce compte est peut-être en d'autres mains. Une règle qu'on observe ne
/// fait qu'avertir (4) — c'est souvent une machine qu'on avait oubliée.
fn ligne(login: &str, source: &str, preuve: &str, refuse: bool) -> String {
    let (niveau, mot, suite, sens) = match refuse {
        true => (
            1,
            "ALERTE",
            "refusee",
            "la preuve était juste : le secret de ce compte a peut-être fui",
        ),
        false => (
            4,
            "AVERTISSEMENT",
            "observee",
            "la règle observe : rien n'a été refusé",
        ),
    };
    format!(
        "{}air-mail-server : {mot} adresse-non-permise compte={login:?} source={source} \
         preuve={preuve} suite={suite} — {sens}",
        priorite(niveau)
    )
}

/// Le préfixe que journald lit comme une priorité (`sd-daemon(3)`) — et rien
/// quand la sortie n'est pas la sienne, où il ne serait qu'un bruit.
fn priorite(niveau: u8) -> String {
    match std::env::var_os("JOURNAL_STREAM") {
        Some(_) => format!("<{niveau}>"),
        None => String::new(),
    }
}

fn resume(chemin: &Path, regles: &[AccessRule]) -> String {
    let refusent = regles
        .iter()
        .filter(|regle| regle.mode == AccessMode::Enforce)
        .count();
    format!(
        "air-mail-server : adresses permises — {} compte(s) sous `{}`, dont {refusent} où la \
         règle refuse ; les autres s'observent.",
        regles.len(),
        chemin.display()
    )
}

fn lire(chemin: &Path) -> Result<Vec<AccessRule>, String> {
    match std::fs::read(chemin) {
        Ok(octets) => ams_config::decode_access(&octets).map_err(|erreur| erreur.to_string()),
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "ce fichier n'existe pas — s'il n'a jamais existé, `air-mail-admin access init {}` \
             le crée",
            chemin.display()
        )),
        Err(erreur) => Err(erreur.to_string()),
    }
}

#[cfg(test)]
mod tests;
