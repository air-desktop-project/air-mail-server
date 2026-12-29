// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les routes des suites : `…/vacation`, `…/forwarding`, `…/followups`
//! (0.2.89).
//!
//! # LE TITULAIRE ET L'ADMINISTRATION N'ONT PAS LES MÊMES DROITS
//!
//! Les deux posent un répondeur et un renvoi. **Seule l'administration ouvre
//! le renvoi vers l'extérieur** (`externalAllowed`) : un jeton volé au
//! titulaire ne doit pas suffire à faire suivre sa boîte n'importe où.
//!
//! # CHAQUE ÉCRITURE SE CONSIGNE, ET UN RENVOI SE DIT AU TITULAIRE
//!
//! Au journal d'audit du compte, avec la source ; et, pour un renvoi, par un
//! avis déposé dans sa boîte de réception — un renvoi posé à son insu se voit
//! à la prochaine relève.

use ams_loop_tokio::http::Served;
use ams_proto_http::{Method, StatusCode};

use ams_api::JSON_MEDIA_TYPE;

use super::{
    ApiMaildir, absente, corps_refuse, dire_la_faute, notre_faute, pas_encore, probleme,
    sans_contenu, servir_un_journal, texte_de_source,
};
use crate::audit::Evenement;

/// Qui écrit la règle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Par {
    /// Le titulaire, par `/v1/me/…`.
    Titulaire,
    /// L'administration, par `/v1/accounts/{compte}/…`.
    Administration,
}

impl Par {
    /// Ce que le journal et l'avis écrivent.
    const fn nom(self) -> &'static str {
        match self {
            Self::Titulaire => "self",
            Self::Administration => "admin",
        }
    }
}

impl ApiMaildir {
    /// `…/vacation` : lire, poser ou retirer le répondeur de ce compte.
    pub(super) fn repondeur<'o>(
        &self,
        login: &str,
        method: Method,
        corps: &[u8],
        par: Par,
        source: ams_guard::Source,
        sortie: &'o mut [u8],
    ) -> Served<'o> {
        let Some(suites) = self.suites.as_ref() else {
            return pas_encore(sortie);
        };
        if !self
            .comptes
            .vue()
            .iter()
            .any(|compte| compte.login == login)
        {
            return absente(sortie);
        }
        let maintenant = crate::maintenant();
        match method {
            Method::Get | Method::Head => {
                let regles = suites.regles(login);
                servir_le_repondeur(regles.repondeur.as_ref(), maintenant, sortie)
            }
            Method::Put => {
                let Ok(mut repondeur) = ams_suites::json::lire_repondeur(corps) else {
                    return corps_refuse(sortie);
                };
                if ams_suites::regles::valider_repondeur(&repondeur).is_err() {
                    return probleme(
                        ams_api::Reason::RuleRefused,
                        StatusCode::UNPROCESSABLE_CONTENT,
                        sortie,
                    );
                }
                repondeur.modifie = maintenant;
                let pose = repondeur.clone();
                if let Err(quoi) = suites.modifier(login, |regles| regles.repondeur = Some(pose)) {
                    return dire_la_faute(&quoi, sortie);
                }
                // **UN RÉPONDEUR RÉÉCRIT EST UN RÉPONDEUR NEUF** (§4.2 de
                // RFC 5230) : ses correspondants recevront le nouveau texte.
                suites.oublier_les_correspondants(login);
                self.noter(
                    login,
                    Evenement::RepondeurPose { par: par.nom() },
                    Some(source),
                );
                servir_le_repondeur(Some(&repondeur), maintenant, sortie)
            }
            Method::Delete => {
                if let Err(quoi) = suites.modifier(login, |regles| regles.repondeur = None) {
                    return dire_la_faute(&quoi, sortie);
                }
                suites.oublier_les_correspondants(login);
                self.noter(
                    login,
                    Evenement::RepondeurRetire { par: par.nom() },
                    Some(source),
                );
                sans_contenu()
            }
            _ => pas_encore(sortie),
        }
    }

    /// `…/forwarding` : lire, poser ou retirer le renvoi de ce compte.
    pub(super) fn renvoi<'o>(
        &self,
        login: &str,
        method: Method,
        corps: &[u8],
        par: Par,
        source: ams_guard::Source,
        sortie: &'o mut [u8],
    ) -> Served<'o> {
        let Some(suites) = self.suites.as_ref() else {
            return pas_encore(sortie);
        };
        let comptes = self.comptes.vue();
        let Some(compte) = comptes.iter().find(|compte| compte.login == login) else {
            return absente(sortie);
        };
        let maintenant = crate::maintenant();
        match method {
            Method::Get | Method::Head => {
                let regles = suites.regles(login);
                servir_le_renvoi(
                    regles.renvoi.as_ref(),
                    regles.renvoi_externe_permis,
                    maintenant,
                    sortie,
                )
            }
            Method::Put => {
                let Ok(demande) = ams_suites::json::lire_renvoi(corps) else {
                    return corps_refuse(sortie);
                };
                let mut renvoi = demande.renvoi;
                // **UNE DESTINATION QUI EST LE COMPTE LUI-MÊME** est une boucle
                // posée à la main : elle se refuse comme une règle fausse.
                let boucle = renvoi.destinations.iter().any(|destination| {
                    ams_suites::decision::est_l_une_de(destination, &compte.addresses)
                });
                if boucle || ams_suites::regles::valider_renvoi(&renvoi).is_err() {
                    return probleme(
                        ams_api::Reason::RuleRefused,
                        StatusCode::UNPROCESSABLE_CONTENT,
                        sortie,
                    );
                }
                let avant = suites.regles(login).renvoi_externe_permis;
                let permis = match par {
                    Par::Administration => demande.externe.unwrap_or(avant),
                    // Envoyé par le titulaire, `externalAllowed` est ignoré.
                    Par::Titulaire => avant,
                };
                let externe = renvoi
                    .destinations
                    .iter()
                    .any(|destination| ams_auth::route(&comptes, destination.as_bytes()).is_none());
                if externe && !permis {
                    return probleme(
                        ams_api::Reason::ExternalForwardingClosed,
                        StatusCode::FORBIDDEN,
                        sortie,
                    );
                }
                renvoi.modifie = maintenant;
                let pose = renvoi.clone();
                if let Err(quoi) = suites.modifier(login, |regles| {
                    regles.renvoi = Some(pose);
                    regles.renvoi_externe_permis = permis;
                }) {
                    return dire_la_faute(&quoi, sortie);
                }
                let liste = renvoi.destinations.join(",");
                self.noter(
                    login,
                    Evenement::RenvoiPose {
                        par: par.nom(),
                        destinations: &liste,
                    },
                    Some(source),
                );
                if permis != avant {
                    self.noter(
                        login,
                        Evenement::RenvoiExterne { ouvert: permis },
                        Some(source),
                    );
                }
                self.aviser(
                    compte,
                    &renvoi.destinations,
                    renvoi.actif,
                    par,
                    source,
                    maintenant,
                );
                servir_le_renvoi(Some(&renvoi), permis, maintenant, sortie)
            }
            Method::Delete => {
                if let Err(quoi) = suites.modifier(login, |regles| regles.renvoi = None) {
                    return dire_la_faute(&quoi, sortie);
                }
                self.noter(
                    login,
                    Evenement::RenvoiRetire { par: par.nom() },
                    Some(source),
                );
                self.aviser(compte, &[], false, par, source, maintenant);
                sans_contenu()
            }
            _ => pas_encore(sortie),
        }
    }

    /// `…/followups` : le journal des suites de ce compte.
    pub(super) fn journal_des_suites<'o>(
        &self,
        login: &str,
        limite: Option<u16>,
        sortie: &'o mut [u8],
    ) -> Served<'o> {
        let journal = self.suites.as_ref().and_then(|suites| suites.journal());
        servir_un_journal(journal, login, limite, sortie)
    }

    /// Dépose dans la boîte du titulaire l'avis que son renvoi a changé.
    ///
    /// **UN AVIS QUI NE PART PAS NE DÉFAIT PAS LA RÈGLE** : elle est posée, et
    /// le journal d'audit la dit déjà. L'échec se dit au journal du service.
    fn aviser(
        &self,
        compte: &ams_auth::Account,
        destinations: &[String],
        actif: bool,
        par: Par,
        source: ams_guard::Source,
        maintenant: u64,
    ) {
        let Some(adresse) = compte.addresses.first() else {
            return;
        };
        let domaine = ams_suites::adresse::domaine(adresse);
        let de = format!("postmaster@{domaine}");
        let identifiant = crate::suites::identifiant(domaine);
        let texte = texte_de_source(source);
        let avis = ams_suites::compose::composer_avis(&ams_suites::compose::Avis {
            de: &de,
            a: adresse,
            destinations,
            actif,
            par: par.nom(),
            source: &texte,
            date: maintenant,
            message_id: &identifiant,
        });
        let depose = avis.is_some_and(|avis| {
            crate::suites::remettre_ici(&self.remise, &compte.login, &avis, self.reveil.as_deref())
        });
        if !depose {
            eprintln!(
                "air-mail-server : suites — l'avis de renvoi de `{}` n'a pas pu être déposé",
                compte.login
            );
        }
    }
}

/// Rend la représentation de ce répondeur.
fn servir_le_repondeur<'o>(
    repondeur: Option<&ams_suites::Repondeur>,
    maintenant: u64,
    sortie: &'o mut [u8],
) -> Served<'o> {
    if ams_suites::json::taille_repondeur(repondeur) > sortie.len() {
        return notre_faute();
    }
    match ams_suites::json::ecrire_repondeur(repondeur, maintenant, sortie) {
        Ok(corps) => servi(corps),
        Err(_) => notre_faute(),
    }
}

/// Rend la représentation de ce renvoi.
fn servir_le_renvoi<'o>(
    renvoi: Option<&ams_suites::Renvoi>,
    permis: bool,
    maintenant: u64,
    sortie: &'o mut [u8],
) -> Served<'o> {
    if ams_suites::json::taille_renvoi(renvoi) > sortie.len() {
        return notre_faute();
    }
    match ams_suites::json::ecrire_renvoi(renvoi, permis, maintenant, sortie) {
        Ok(corps) => servi(corps),
        Err(_) => notre_faute(),
    }
}

/// Un `200` portant ce document.
fn servi(corps: &[u8]) -> Served<'_> {
    Served {
        status: StatusCode::OK,
        media: JSON_MEDIA_TYPE,
        body: corps,
        ..Served::default()
    }
}

#[cfg(test)]
mod tests;
