// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les suites qu'un compte donne au courrier qu'il reçoit : son répondeur
//! d'absence et son renvoi (0.2.89).
//!
//! # CE QUI EST ICI, ET CE QUI EST DANS `ams-suites`
//!
//! `ams-suites` décide, sans entrée-sortie et à 100 % : ce qu'une règle a le
//! droit d'être, ce que l'en-tête dit, s'il faut répondre ou renvoyer, ce que
//! la réponse écrit. Ici vit ce qui touche au disque et au temps : les deux
//! magasins (règles, mémoire du répondeur), les débits par compte, le journal
//! des suites, et l'émission — signature, file sortante, ou boîte d'ici.
//!
//! La spécification est `docs/repondeur-renvoi/specification.md`.
//!
//! # UNE SUITE NE FAIT JAMAIS ÉCHOUER LE MESSAGE
//!
//! Le message est déjà remis quand ses suites s'examinent. Une suite qui ne
//! part pas se consigne au journal des suites (`undeliverable`) et se dit au
//! journal du serveur ; le pair a déjà, ou aura, son `250`.
//!
//! # UNE SUITE REMISE ICI NE DÉCLENCHE RIEN
//!
//! Une réponse ou un renvoi vers un autre compte du même serveur est écrit
//! directement dans sa boîte, sans passer par la remise qui examine les
//! suites. C'est ce qui rend impossible une boucle entre deux comptes d'ici,
//! et ce qui empêche deux répondeurs de se répondre.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ams_suites::Exclusion;
use ams_suites::journal::{Evenement, Ligne};
use ams_suites::regles::{
    INTERVALLE_JOURS_MAX, MEMOIRE_PAR_COMPTE, RENVOIS_PAR_HEURE, REPONSES_PAR_HEURE, Regles,
};

use crate::magasin::{Contenu, Faute, Magasin};

/// Le contenu du magasin des règles.
#[derive(Debug)]
pub struct DesRegles;

impl Contenu for DesRegles {
    type Element = Regles;

    const INTROUVABLE: &'static str = "ces règles";

    fn lire(octets: &[u8]) -> Result<Vec<Regles>, ams_config::Error> {
        ams_config::decode_suites(octets)
    }

    fn ecrire(entrees: &[Regles]) -> Result<Vec<u8>, ams_config::Error> {
        ams_config::encode_suites(entrees)
    }
}

/// Le contenu de la mémoire du répondeur.
#[derive(Debug)]
pub struct DeLaMemoire;

impl Contenu for DeLaMemoire {
    type Element = ams_config::Souvenir;

    const INTROUVABLE: &'static str = "ce souvenir";

    fn lire(octets: &[u8]) -> Result<Vec<ams_config::Souvenir>, ams_config::Error> {
        ams_config::decode_memoire(octets)
    }

    fn ecrire(entrees: &[ams_config::Souvenir]) -> Result<Vec<u8>, ams_config::Error> {
        ams_config::encode_memoire(entrees)
    }
}

/// Ce qu'un débit compte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Genre {
    /// Une réponse d'absence.
    Reponse,
    /// Un message renvoyé.
    Renvoi,
}

impl Genre {
    /// Combien par heure.
    const fn plafond(self) -> usize {
        match self {
            Self::Reponse => REPONSES_PAR_HEURE,
            Self::Renvoi => RENVOIS_PAR_HEURE,
        }
    }
}

/// Une heure, en secondes.
const HEURE: u64 = 3_600;

/// Les suites d'un serveur : règles, mémoire, débits, journal.
#[derive(Debug)]
pub struct Suites {
    /// Les règles, un enregistrement par compte qui en a.
    regles: Magasin<DesRegles>,
    /// À qui chaque répondeur a répondu, et quand.
    memoire: Magasin<DeLaMemoire>,
    /// Le journal des suites, s'il y a un journal d'audit.
    journal: Option<Arc<crate::audit::Audit>>,
    /// Les instants des dernières suites, par compte et par genre.
    ///
    /// **EN MÉMOIRE, ET C'EST ASSEZ** : un redémarrage remet les compteurs à
    /// zéro, et ce qu'il permet de plus — une heure de suites — reste borné.
    debits: Mutex<BTreeMap<(String, Genre), VecDeque<u64>>>,
}

impl Suites {
    /// Les suites sur ces deux magasins, sans journal.
    #[must_use]
    pub fn new(regles: Magasin<DesRegles>, memoire: Magasin<DeLaMemoire>) -> Self {
        Self {
            regles,
            memoire,
            journal: None,
            debits: Mutex::new(BTreeMap::new()),
        }
    }

    /// Ouvre les deux magasins sur ces chemins ; un fichier absent est un
    /// magasin vide.
    ///
    /// # Errors
    ///
    /// Un fichier présent qui ne se lit pas, ou que le décodeur refuse.
    pub fn ouvrir(regles: PathBuf, memoire: PathBuf) -> Result<Self, String> {
        let lues = lire::<DesRegles>(&regles)?;
        let souvenirs = lire::<DeLaMemoire>(&memoire)?;
        Ok(Self::new(
            Magasin::new(regles, lues),
            Magasin::new(memoire, souvenirs),
        ))
    }

    /// Lui donne son journal.
    #[must_use]
    pub fn avec_journal(mut self, journal: Arc<crate::audit::Audit>) -> Self {
        self.journal = Some(journal);
        self
    }

    /// Les règles de ce compte, ou celles de défaut.
    #[must_use]
    pub fn regles(&self, login: &str) -> Regles {
        self.regles
            .vue()
            .iter()
            .find(|regles| regles.login == login)
            .cloned()
            .unwrap_or_else(|| Regles {
                login: String::from(login),
                ..Regles::default()
            })
    }

    /// Combien de comptes ont des règles.
    #[must_use]
    pub fn combien(&self) -> usize {
        self.regles.vue().len()
    }

    /// Les règles de ce compte, si l'une d'elles vaut à cet instant.
    #[must_use]
    pub fn en_vigueur(&self, login: &str, maintenant: u64) -> Option<Regles> {
        self.regles
            .vue()
            .iter()
            .find(|regles| regles.login == login)
            .filter(|regles| {
                regles
                    .repondeur
                    .as_ref()
                    .is_some_and(|r| r.en_vigueur(maintenant))
                    || regles
                        .renvoi
                        .as_ref()
                        .is_some_and(|r| r.en_vigueur(maintenant))
            })
            .cloned()
    }

    /// Modifie les règles de ce compte, et rend ce qu'elles sont devenues.
    ///
    /// Un compte qui n'a plus rien perd son enregistrement.
    ///
    /// # Errors
    ///
    /// [`Faute`] — le magasin qui en résulterait, ou le disque.
    pub fn modifier(&self, login: &str, quoi: impl FnOnce(&mut Regles)) -> Result<Regles, Faute> {
        let mut apres = Regles::default();
        self.regles.modifier(|tenues| {
            let mut regles = tenues
                .iter()
                .position(|regles| regles.login == login)
                .map_or_else(
                    || Regles {
                        login: String::from(login),
                        ..Regles::default()
                    },
                    |rang| tenues.remove(rang),
                );
            quoi(&mut regles);
            apres = regles.clone();
            if !regles.est_vide() {
                tenues.push(regles);
            }
            Ok(())
        })?;
        Ok(apres)
    }

    /// Oublie tout de ce compte : ses règles, ses correspondants, son journal
    /// des suites. C'est ce que fait le retrait du compte.
    pub fn retirer(&self, login: &str) {
        if let Err(quoi) = self.regles.modifier(|tenues| {
            tenues.retain(|regles| regles.login != login);
            Ok(())
        }) {
            eprintln!(
                "air-mail-server : suites — les règles de `{login}` ne se retirent pas ({quoi})"
            );
        }
        self.oublier_les_correspondants(login);
        if let Some(journal) = &self.journal {
            journal.oublier(login);
        }
    }

    /// Ce correspondant a-t-il reçu une réponse de ce compte depuis cet instant ?
    #[must_use]
    pub fn deja_repondu(&self, login: &str, correspondant: &str, depuis: u64) -> bool {
        self.memoire.vue().iter().any(|souvenir| {
            souvenir.login == login
                && souvenir.correspondant == correspondant
                && souvenir.quand >= depuis
        })
    }

    /// Retient que ce compte a répondu à ce correspondant à cet instant.
    ///
    /// # LA MÉMOIRE S'OUBLIE D'ELLE-MÊME
    ///
    /// Un souvenir plus vieux que le plus long intervalle permis ne peut plus
    /// rien empêcher : il part à chaque écriture. Et un compte ne garde que ses
    /// [`MEMOIRE_PAR_COMPTE`] correspondants les plus récents.
    pub fn se_souvenir(&self, login: &str, correspondant: &str, quand: u64) {
        let horizon = quand.saturating_sub(u64::from(INTERVALLE_JOURS_MAX).saturating_mul(86_400));
        if let Err(quoi) = self.memoire.modifier(|souvenirs| {
            souvenirs.retain(|souvenir| {
                souvenir.quand >= horizon
                    && !(souvenir.login == login && souvenir.correspondant == correspondant)
            });
            let siens = souvenirs.iter().filter(|s| s.login == login).count();
            if siens >= MEMOIRE_PAR_COMPTE
                && let Some(plus_ancien) = souvenirs
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.login == login)
                    .min_by_key(|(_, s)| s.quand)
                    .map(|(rang, _)| rang)
            {
                souvenirs.remove(plus_ancien);
            }
            souvenirs.push(ams_config::Souvenir {
                login: String::from(login),
                correspondant: String::from(correspondant),
                quand,
            });
            Ok(())
        }) {
            eprintln!(
                "air-mail-server : suites — la mémoire du répondeur de `{login}` ne s'écrit pas \
                 ({quoi}) ; ce correspondant pourrait recevoir une seconde réponse"
            );
        }
    }

    /// Oublie les correspondants de ce compte : un répondeur réécrit est un
    /// répondeur neuf (§4.2 de RFC 5230).
    pub fn oublier_les_correspondants(&self, login: &str) {
        if !self
            .memoire
            .vue()
            .iter()
            .any(|souvenir| souvenir.login == login)
        {
            return;
        }
        if let Err(quoi) = self.memoire.modifier(|souvenirs| {
            souvenirs.retain(|souvenir| souvenir.login != login);
            Ok(())
        }) {
            eprintln!(
                "air-mail-server : suites — la mémoire de `{login}` ne s'efface pas ({quoi})"
            );
        }
    }

    /// Prend une place dans le débit de ce compte, s'il en reste une.
    #[must_use]
    pub fn prendre(&self, login: &str, genre: Genre, maintenant: u64) -> bool {
        let Ok(mut debits) = self.debits.lock() else {
            // Un verrou empoisonné ne dit plus rien du débit : on refuse.
            return false;
        };
        let instants = debits.entry((String::from(login), genre)).or_default();
        while instants
            .front()
            .is_some_and(|premier| premier.saturating_add(HEURE) <= maintenant)
        {
            instants.pop_front();
        }
        if instants.len() >= genre.plafond() {
            return false;
        }
        instants.push_back(maintenant);
        true
    }

    /// Consigne cette décision au journal des suites de ce compte.
    pub fn consigner(&self, login: &str, ligne: &Ligne<'_>) {
        let Some(journal) = &self.journal else {
            return;
        };
        let mut place = vec![0_u8; ams_suites::journal::taille(ligne)];
        if let Ok(ecrite) = ams_suites::journal::ecrire(ligne, &mut place) {
            journal.noter_ligne(login, ecrite.to_vec());
        }
    }

    /// Le journal des suites, s'il est tenu.
    #[must_use]
    pub fn journal(&self) -> Option<&crate::audit::Audit> {
        self.journal.as_deref()
    }
}

/// Lit un magasin ; absent, il est vide.
fn lire<C: Contenu>(chemin: &std::path::Path) -> Result<Vec<C::Element>, String> {
    match std::fs::read(chemin) {
        Ok(octets) => {
            C::lire(&octets).map_err(|erreur| format!("`{}` : {erreur}", chemin.display()))
        }
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(erreur) => Err(format!("`{}` : {erreur}", chemin.display())),
    }
}

// ── L'ÉMISSION ──────────────────────────────────────────────────────────────

/// Ce qu'il faut pour faire partir une suite : la remise le prête.
pub struct Emission<'a> {
    /// Les boîtes d'ici.
    pub boites: &'a crate::delivery::Boites,
    /// Les comptes, tels qu'ils sont maintenant.
    pub comptes: &'a [ams_auth::Account],
    /// La file sortante, si l'émission est ouverte.
    pub file: Option<&'a ams_loop_tokio::Spool>,
    /// De quoi signer.
    pub dkim: Option<&'a ams_loop_tokio::DkimSigner>,
    /// Les domaines pour lesquels on signe.
    pub domaines: &'a [String],
    /// Le réveil des appareils.
    pub reveil: Option<&'a crate::reveil::Reveil>,
}

/// Ce que la remise sait du message, pour un compte.
pub struct Recu<'a> {
    /// Le compte.
    pub login: &'a str,
    /// L'adresse par laquelle il est arrivé (`RCPT TO`).
    pub arrivee: &'a str,
    /// Le chemin de retour, ou `None` pour `<>`.
    pub retour: Option<&'a str>,
    /// Le message tel que les boîtes l'ont reçu, ou son début.
    pub message: &'a [u8],
    /// Le message n'a pas tenu entier dans ce qui a été retenu.
    pub trop_grand: bool,
    /// Le message a été mis en quarantaine.
    pub ecarte: bool,
    /// Ce que l'authentification a établi.
    pub provenance: ams_suites::Provenance,
}

/// Où une suite part.
enum Cible<'a> {
    /// Vers la boîte de ce compte d'ici.
    Ici(&'a str),
    /// Vers la file sortante.
    Dehors,
}

impl Suites {
    /// Examine et donne les suites de ce message pour ce compte.
    pub fn donner(&self, emission: &Emission<'_>, recu: &Recu<'_>, maintenant: u64) {
        let Some(regles) = self.en_vigueur(recu.login, maintenant) else {
            return;
        };
        let Some(compte) = emission.comptes.iter().find(|c| c.login == recu.login) else {
            return;
        };
        let indices = ams_suites::indices::lire(recu.message);
        let contexte = ams_suites::Contexte {
            retour: recu.retour,
            adresses: &compte.addresses,
            ecarte: recu.ecarte,
            provenance: recu.provenance,
            trop_grand: recu.trop_grand,
        };
        let correspondant = recu
            .retour
            .map(ams_suites::adresse::normaliser)
            .unwrap_or_default();
        let message_id = indices.message_id.as_deref();
        if let Some(repondeur) = regles
            .repondeur
            .as_ref()
            .filter(|r| r.en_vigueur(maintenant))
        {
            let issue = self.repondre(emission, recu, repondeur, &indices, &contexte, maintenant);
            let vers = [correspondant.clone()];
            self.consigner(
                recu.login,
                &Ligne {
                    quand: maintenant,
                    evenement: if issue.is_ok() {
                        Evenement::Repondu
                    } else {
                        Evenement::PasRepondu
                    },
                    correspondant: &correspondant,
                    vers: &vers,
                    exclusion: issue.err(),
                    message_id,
                },
            );
        }
        if let Some(renvoi) = regles.renvoi.as_ref().filter(|r| r.en_vigueur(maintenant)) {
            let (partis, ecartes) = self.renvoyer(
                emission, recu, &regles, renvoi, &indices, &contexte, maintenant,
            );
            if !partis.is_empty() {
                // **UN RENVOI SE DIT AUSSI AU JOURNAL DU SERVICE** : c'est du
                // courrier qui sort au nom d'un compte, et l'exploitant doit le
                // lire sans ouvrir le journal de chacun.
                eprintln!(
                    "air-mail-server : renvoi — `{}` fait suivre {} vers {}",
                    recu.login,
                    message_id.unwrap_or("(sans identifiant)"),
                    partis.join(", ")
                );
                self.consigner(
                    recu.login,
                    &Ligne {
                        quand: maintenant,
                        evenement: Evenement::Renvoye,
                        correspondant: &correspondant,
                        vers: &partis,
                        exclusion: None,
                        message_id,
                    },
                );
            }
            for (exclusion, vers) in ecartes {
                self.consigner(
                    recu.login,
                    &Ligne {
                        quand: maintenant,
                        evenement: Evenement::PasRenvoye,
                        correspondant: &correspondant,
                        vers: &vers,
                        exclusion: Some(exclusion),
                        message_id,
                    },
                );
            }
        }
    }

    /// Le répondeur : décide, compose, signe, émet.
    fn repondre(
        &self,
        emission: &Emission<'_>,
        recu: &Recu<'_>,
        repondeur: &ams_suites::Repondeur,
        indices: &ams_suites::Indices,
        contexte: &ams_suites::Contexte<'_>,
        maintenant: u64,
    ) -> Result<(), Exclusion> {
        let correspondant = ams_suites::decision::repondre(repondeur, indices, contexte)?;
        let depuis = maintenant.saturating_sub(repondeur.intervalle_secondes());
        if self.deja_repondu(recu.login, &correspondant, depuis) {
            return Err(Exclusion::DejaRepondu);
        }
        let de = ams_suites::decision::adresse_de_reponse(indices, recu.arrivee, contexte.adresses)
            .ok_or(Exclusion::Injoignable)?;
        let identifiant = identifiant(ams_suites::adresse::domaine(&de));
        let compose = ams_suites::compose::composer_reponse(&ams_suites::compose::Reponse {
            de: &de,
            a: &correspondant,
            repondeur,
            recu: indices,
            date: maintenant,
            message_id: &identifiant,
        })
        .ok_or(Exclusion::Injoignable)?;
        let cible = cible(emission, &correspondant);
        if matches!(cible, Cible::Dehors) && emission.file.is_none() {
            return Err(Exclusion::Injoignable);
        }
        if !self.prendre(recu.login, Genre::Reponse, maintenant) {
            return Err(Exclusion::Debit);
        }
        let signe = signer(emission, compose, &de, maintenant);
        if !emettre(
            emission,
            &cible,
            &de,
            std::slice::from_ref(&correspondant),
            &signe,
            maintenant,
        ) {
            return Err(Exclusion::Injoignable);
        }
        self.se_souvenir(recu.login, &correspondant, maintenant);
        Ok(())
    }

    /// Le renvoi : décide, puis fait suivre destination par destination.
    ///
    /// Rend les destinations atteintes, et celles qui ne l'ont pas été, avec
    /// pourquoi.
    #[expect(
        clippy::too_many_arguments,
        reason = "le message, la règle et ce qu'on en sait : chacun sert à une exclusion"
    )]
    fn renvoyer(
        &self,
        emission: &Emission<'_>,
        recu: &Recu<'_>,
        regles: &Regles,
        renvoi: &ams_suites::Renvoi,
        indices: &ams_suites::Indices,
        contexte: &ams_suites::Contexte<'_>,
        maintenant: u64,
    ) -> (Vec<String>, Vec<(Exclusion, Vec<String>)>) {
        if let Err(exclusion) = ams_suites::decision::renvoyer(renvoi, indices, contexte) {
            return (Vec::new(), vec![(exclusion, renvoi.destinations.clone())]);
        }
        let mut ecartes: Vec<(Exclusion, Vec<String>)> = Vec::new();
        let mut retenues: Vec<(&String, Cible<'_>)> = Vec::new();
        for destination in &renvoi.destinations {
            // **LES ADRESSES D'UN COMPTE CHANGENT** : une destination devenue
            // l'une des siennes ferait revenir le message à son point de départ.
            if ams_suites::decision::est_l_une_de(destination, contexte.adresses) {
                ecartes.push((Exclusion::Boucle, vec![destination.clone()]));
                continue;
            }
            let cible = cible(emission, destination);
            match cible {
                Cible::Dehors if !regles.renvoi_externe_permis => {
                    ecartes.push((Exclusion::ExterneFerme, vec![destination.clone()]));
                }
                Cible::Dehors if emission.file.is_none() => {
                    ecartes.push((Exclusion::Injoignable, vec![destination.clone()]));
                }
                _ => retenues.push((destination, cible)),
            }
        }
        if retenues.is_empty() {
            return (Vec::new(), ecartes);
        }
        if !self.prendre(recu.login, Genre::Renvoi, maintenant) {
            ecartes.push((
                Exclusion::Debit,
                retenues.iter().map(|(d, _)| (*d).clone()).collect(),
            ));
            return (Vec::new(), ecartes);
        }
        // **LE CHEMIN DE RETOUR DU RENVOI EST L'ADRESSE DU COMPTE** : un avis
        // de non-remise revient à qui a posé le renvoi, et SPF se juge sur un
        // domaine d'ici. Le message lui-même n'est pas touché — sa signature
        // DKIM d'origine survit, et c'est sur elle que DMARC s'alignera.
        let compte =
            ams_suites::decision::adresse_de_reponse(indices, recu.arrivee, contexte.adresses)
                .unwrap_or_else(|| String::from(recu.arrivee));
        let Some(trace) = ams_suites::compose::trace_de_renvoi(&compte) else {
            ecartes.push((
                Exclusion::Injoignable,
                retenues.iter().map(|(d, _)| (*d).clone()).collect(),
            ));
            return (Vec::new(), ecartes);
        };
        let mut renvoye = trace;
        renvoye.extend_from_slice(sans_return_path(recu.message));
        let mut partis = Vec::new();
        for (destination, cible) in retenues {
            if emettre(
                emission,
                &cible,
                &compte,
                std::slice::from_ref(destination),
                &renvoye,
                maintenant,
            ) {
                partis.push(destination.clone());
            } else {
                ecartes.push((Exclusion::Injoignable, vec![destination.clone()]));
            }
        }
        (partis, ecartes)
    }
}

/// Où cette adresse se trouve : chez un compte d'ici, ou au-dehors.
fn cible<'a>(emission: &Emission<'a>, adresse: &str) -> Cible<'a> {
    match ams_auth::route(emission.comptes, adresse.as_bytes()) {
        Some(compte) => Cible::Ici(&compte.login),
        None => Cible::Dehors,
    }
}

/// Signe ce message pour l'adresse qui l'écrit, si l'on tient son domaine et
/// qu'une clé est nommée.
fn signer(emission: &Emission<'_>, message: Vec<u8>, de: &str, maintenant: u64) -> Vec<u8> {
    let domaine = ams_suites::adresse::domaine(de);
    match emission.dkim {
        Some(signataire)
            if emission
                .domaines
                .iter()
                .any(|notre| notre.eq_ignore_ascii_case(domaine)) =>
        {
            signataire.sign(message, de, maintenant)
        }
        _ => message,
    }
}

/// Fait partir ce message : dans la boîte d'un compte d'ici, ou dans la file.
fn emettre(
    emission: &Emission<'_>,
    cible: &Cible<'_>,
    retour: &str,
    vers: &[String],
    message: &[u8],
    maintenant: u64,
) -> bool {
    match cible {
        Cible::Ici(login) => remettre_ici(emission.boites, login, message, emission.reveil),
        Cible::Dehors => emission.file.is_some_and(|file| {
            tokio::task::block_in_place(|| file.deposer(retour, vers, &[], "", message, maintenant))
                .is_ok()
        }),
    }
}

/// Écrit ce message dans la boîte de réception de ce compte d'ici.
///
/// **SANS PASSER PAR LA REMISE** : ce qui arrive ainsi ne déclenche pas les
/// suites de son destinataire. Voir l'en-tête du module.
pub fn remettre_ici(
    boites: &crate::delivery::Boites,
    login: &str,
    message: &[u8],
    reveil: Option<&crate::reveil::Reveil>,
) -> bool {
    let Some(boite) = boites.get(login) else {
        return false;
    };
    let ecrit = tokio::task::block_in_place(|| {
        let mut arrivee = boite.deliver().ok()?;
        if arrivee.write(message).is_err() {
            arrivee.abort();
            return None;
        }
        arrivee.commit().ok()
    });
    if ecrit.is_some()
        && let Some(reveil) = reveil
    {
        reveil.signaler(login);
    }
    ecrit.is_some()
}

/// Le message sans son `Return-Path:` de tête, s'il en a un : il n'appartient
/// qu'à la remise finale (§4.4 de RFC 5321), et le prochain saut posera le
/// sien.
fn sans_return_path(message: &[u8]) -> &[u8] {
    let entete = b"return-path:";
    let commence = message
        .get(..entete.len())
        .is_some_and(|debut| debut.eq_ignore_ascii_case(entete));
    if !commence {
        return message;
    }
    message
        .windows(2)
        .position(|fenetre| fenetre == b"\r\n")
        .and_then(|fin| message.get(fin.saturating_add(2)..))
        .unwrap_or(message)
}

/// Un identifiant de message neuf, dans ce domaine.
pub fn identifiant(domaine: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SUITE: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |depuis| depuis.as_nanos());
    let rang = SUITE.fetch_add(1, Ordering::Relaxed);
    format!("suite.{nanos:x}.{rang:x}@{domaine}")
}

#[cfg(test)]
mod tests;
