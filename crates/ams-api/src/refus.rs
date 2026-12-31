// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'on écrit au journal d'un refus d'authentification de l'API — et ce
//! qu'on n'y écrit jamais.
//!
//! # LE DÉFAUT QUE CE MODULE FERME
//!
//! Le 2026-12-30, une session par clef d'appareil était refusée en `401` sur
//! un serveur en service, et **rien n'en restait** : le journal d'audit n'écrit
//! pas pour un compte inconnu, et aucune ligne ne partait au journal du
//! service. La cause — un nom de compte que l'application envoyait à tort — ne
//! s'est trouvée qu'en rejouant l'échange à la main.
//!
//! Le client, lui, ne doit toujours rien apprendre : il reçoit le même `401`,
//! avec le même corps, pour toutes les causes. **Ce qui change, c'est ce que
//! l'exploitant peut lire.**
//!
//! # CE QUE LA LIGNE PORTE, ET CE QU'ELLE NE PEUT PAS PORTER
//!
//! Une ligne se compose d'un [`Refus`], et un [`Refus`] ne CONTIENT que des
//! valeurs fermées : une méthode, un gabarit de route tiré du catalogue, un
//! [`Motif`], un [`Compte`] à trois états, et un [`Appareil`] qui ne garde que
//! douze chiffres hexadécimaux. **Aucun champ ne peut recevoir un défi, une
//! signature, un jeton, une invitation, un corps, ni le nom de compte qu'un
//! inconnu a tapé** — le type ne le permet pas, et c'est plus sûr qu'une
//! consigne de ne pas le faire.
//!
//! Le nom de compte n'y figure jamais, connu ou non : connu, il est déjà au
//! journal d'audit du compte ; inconnu, c'est un texte hostile — il peut porter
//! des retours à la ligne, des séquences de terminal ou un mot de passe tapé
//! dans le mauvais champ.

use core::fmt;
use core::net::IpAddr;

use ams_proto_http::Method;

use crate::catalogue::CATALOGUE;
use crate::error::Reason;
use crate::path::split_query;
use crate::route::{Resource, resolve};

/// Pourquoi une authentification a été refusée — **une liste fermée**.
///
/// Chaque variante dit ce que le code DISTINGUE réellement, et rien de plus :
/// là où deux causes rendent la même faute sans qu'on sache laquelle, elles
/// partagent une variante qui le dit (voir [`Motif::EnrolementRefuse`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motif {
    /// Le compte nommé n'existe pas.
    CompteInconnu,
    /// Le compte existe, mais aucun de ses appareils ne porte cet identifiant
    /// — ou l'appareil a disparu entre la lecture et l'écriture.
    AppareilInconnu,
    /// Le défi a été émis avant la dernière session de cet appareil.
    Rejeu,
    /// La signature n'est pas du base64url de la bonne longueur.
    SignatureIllisible,
    /// Le serveur n'a pas de domaine : rien ne se vérifie.
    DomaineAbsent,
    /// La signature est lisible, mais ne correspond pas à la clef de l'appareil.
    NeCorrespondPas,
    /// La preuve était bonne, mais l'adresse du pair n'est pas permise.
    AdresseRefusee,
    /// Les règles d'adresses ne se lisent pas : on refuse par prudence.
    ReglesIllisibles,
    /// Le magasin d'appareils a refusé l'écriture qui tue le défi.
    Magasin,
    /// Ce serveur n'a pas de magasin d'appareils : aucune clef ne s'y vérifie.
    AppareilsNonServis,
    /// Le compte existe (sous son nom ou une de ses adresses), et ce mot de
    /// passe ne l'ouvre pas — `ams_auth` ne dit pas pourquoi, et ce journal
    /// non plus.
    MotDePasseRefuse,
    /// Le corps d'un échange d'identifiants ne se lit pas.
    IdentifiantsIllisibles,
    /// Le défi présenté n'est pas un défi de ce serveur (sceau, version,
    /// écriture).
    DefiRefuse,
    /// Le défi est authentique, et ses soixante secondes sont passées.
    DefiExpire,
    /// Le défi d'un appairage a été émis pour un autre compte que celui du
    /// jeton.
    DefiDUnAutreCompte,
    /// Un enrôlement refusé par la session : **corps illisible OU invitation
    /// non vérifiée**. La session rend la même faute aux deux, et ce journal ne
    /// prétend pas les distinguer.
    EnrolementRefuse,
    /// Le jeton porteur manque, ne se lit pas, ou n'est pas scellé par ce
    /// serveur.
    JetonRefuse,
    /// Le jeton porteur est authentique, et son heure est passée.
    JetonExpire,
    /// Le jeton est authentique, et sa session a été fermée (révocation,
    /// compte retiré, appareil révoqué).
    SessionFermee,
}

impl Motif {
    /// Toutes les variantes, pour que les essais n'en oublient aucune.
    pub const TOUS: [Self; 19] = [
        Self::CompteInconnu,
        Self::AppareilInconnu,
        Self::Rejeu,
        Self::SignatureIllisible,
        Self::DomaineAbsent,
        Self::NeCorrespondPas,
        Self::AdresseRefusee,
        Self::ReglesIllisibles,
        Self::Magasin,
        Self::AppareilsNonServis,
        Self::MotDePasseRefuse,
        Self::IdentifiantsIllisibles,
        Self::DefiRefuse,
        Self::DefiExpire,
        Self::DefiDUnAutreCompte,
        Self::EnrolementRefuse,
        Self::JetonRefuse,
        Self::JetonExpire,
        Self::SessionFermee,
    ];

    /// Le nom que le journal écrit : un mot fixe, en ASCII.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::CompteInconnu => "compte-inconnu",
            Self::AppareilInconnu => "appareil-inconnu",
            Self::Rejeu => "rejeu",
            Self::SignatureIllisible => "signature-illisible",
            Self::DomaineAbsent => "domaine-absent",
            Self::NeCorrespondPas => "ne-correspond-pas",
            Self::AdresseRefusee => "adresse-refusee",
            Self::ReglesIllisibles => "regles-illisibles",
            Self::Magasin => "magasin",
            Self::AppareilsNonServis => "appareils-non-servis",
            Self::MotDePasseRefuse => "mot-de-passe-refuse",
            Self::IdentifiantsIllisibles => "identifiants-illisibles",
            Self::DefiRefuse => "defi-refuse",
            Self::DefiExpire => "defi-expire",
            Self::DefiDUnAutreCompte => "defi-d-un-autre-compte",
            Self::EnrolementRefuse => "enrolement-refuse",
            Self::JetonRefuse => "jeton-refuse",
            Self::JetonExpire => "jeton-expire",
            Self::SessionFermee => "session-fermee",
        }
    }

    /// Le motif d'un refus que la SESSION a rendu, avant que le serveur ait eu
    /// à consulter quoi que ce soit — `None` si ce n'est pas un refus
    /// d'authentification (tout ce qui n'est pas un `401`).
    ///
    /// **LA RESSOURCE DIT CE QUE LA RAISON NE DIT PAS** : `BadToken` sur
    /// `/v1/tokens` est un corps d'identifiants illisible, sur
    /// `/v1/sessions` un défi forgé, sur `/v1/devices` un enrôlement refusé, et
    /// partout ailleurs un jeton porteur refusé.
    #[must_use]
    pub const fn de_la_session(raison: Reason, resource: Resource<'_>) -> Option<Self> {
        let expire = match raison {
            Reason::BadToken => false,
            Reason::TokenExpired => true,
            Reason::SessionClosed => return Some(Self::SessionFermee),
            _ => return None,
        };
        Some(match (resource, expire) {
            (Resource::Tokens, _) => Self::IdentifiantsIllisibles,
            (Resource::Sessions, false) => Self::DefiRefuse,
            (Resource::Sessions, true) => Self::DefiExpire,
            (Resource::Devices, _) => Self::EnrolementRefuse,
            (_, false) => Self::JetonRefuse,
            (_, true) => Self::JetonExpire,
        })
    }
}

/// Ce qu'on sait du compte nommé — **jamais son nom**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compte {
    /// Le compte existe.
    Connu,
    /// Aucun compte ne porte ce nom.
    Inconnu,
    /// On ne l'a pas cherché : le refus est tombé avant (jeton illisible,
    /// corps illisible, session fermée).
    NonVerifie,
}

impl Compte {
    /// Le mot que le journal écrit.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Connu => "connu",
            Self::Inconnu => "inconnu",
            Self::NonVerifie => "non vérifié",
        }
    }
}

/// Ce que le serveur rend quand il refuse une preuve : le motif, et ce qu'il
/// sait du compte. **Pour le journal seulement** : le client, lui, reçoit le
/// même `401` dans tous les cas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echec {
    /// Pourquoi.
    pub motif: Motif,
    /// Le compte existait-il.
    pub compte: Compte,
}

/// Combien de chiffres hexadécimaux d'un identifiant d'appareil le journal
/// garde.
///
/// Un identifiant est le SHA-256 d'une clef publique, en hexadécimal : douze
/// chiffres (48 bits) suffisent à le reconnaître parmi les appareils d'un
/// serveur, et ne reconstituent rien.
pub const APPAREIL_HEX: usize = 12;

/// L'appareil nommé par une demande, **réduit à ce qu'on peut écrire**.
///
/// La seule façon d'en construire un est [`Appareil::lire`] ou
/// [`Appareil::AUCUN`] : il ne peut donc contenir que douze chiffres
/// hexadécimaux minuscules, quoi que le pair ait envoyé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appareil<'a>(Option<Option<&'a str>>);

impl<'a> Appareil<'a> {
    /// Aucun appareil n'est en jeu (mot de passe, jeton porteur).
    pub const AUCUN: Self = Self(None);

    /// Garde les [`APPAREIL_HEX`] premiers caractères de cet identifiant,
    /// **s'il en a au moins autant et qu'ils sont tous des chiffres
    /// hexadécimaux minuscules**. Sinon — vide, plus court que
    /// [`APPAREIL_HEX`], majuscules, tout autre signe, ou un caractère
    /// multi-octet coupé à la douzième position —, l'appareil est dit
    /// « illisible » et rien de ce qu'il portait n'est gardé.
    #[must_use]
    pub fn lire(identifiant: &'a str) -> Self {
        let tete = identifiant.get(..APPAREIL_HEX).filter(|tete| {
            tete.bytes()
                .all(|octet| matches!(octet, b'0'..=b'9' | b'a'..=b'f'))
        });
        Self(Some(tete))
    }
}

impl fmt::Display for Appareil<'_> {
    fn fmt(&self, sortie: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => sortie.write_str("aucun"),
            Some(None) => sortie.write_str("illisible"),
            Some(Some(tete)) => sortie.write_str(tete),
        }
    }
}

/// Le gabarit de la route que cette ressource sert, tel que le catalogue le
/// publie (`/v1/me/devices/{id}`) — **jamais le chemin reçu**, qui porte des
/// noms de compte et des identifiants.
#[must_use]
pub fn gabarit_de(resource: Resource<'_>) -> &'static str {
    CATALOGUE
        .iter()
        .find(|entree| entree.exemplaire.rang() == resource.rang())
        .map_or(HORS_CATALOGUE, |entree| entree.gabarit)
}

/// Ce que [`gabarit`] rend d'un chemin qui ne désigne aucune ressource.
pub const HORS_CATALOGUE: &str = "(route inconnue)";

/// La place qu'un chemin décodé occupe — **une seule constante** pour la
/// session, qui la découpe dans son tampon, et pour [`ressource`], qui relit
/// le chemin d'un refus. Deux valeurs pourraient diverger : un chemin que la
/// session résout, et que le journal dirait « route inconnue ».
///
/// Le chemin le plus long qu'on serve fait quelques dizaines d'octets ; deux
/// kibioctets laissent la place à des noms de boîte entiers.
pub const CHEMIN_OCTETS: usize = 2 * 1024;

/// La ressource qu'un chemin désigne, s'il en désigne une.
///
/// **LE CHEMIN EST RELU** plutôt que transporté depuis la session : on ne le
/// relit que pour un refus, et la session n'a pas à porter, sur chacune de ses
/// réponses, de quoi écrire un journal qu'elle ne tient pas.
#[must_use]
pub fn ressource(method: Method, chemin_et_requete: &[u8]) -> Option<Resource<'static>> {
    let mut place = [0_u8; CHEMIN_OCTETS];
    let (chemin, _) = split_query(chemin_et_requete);
    let resolu = resolve(method, chemin, &mut place).ok()?;
    // **ON NE GARDE QUE LA VARIANTE** : ses champs pointent dans `place`, qui
    // meurt ici, et le gabarit n'en dépend pas.
    CATALOGUE
        .iter()
        .find(|entree| entree.exemplaire.rang() == resolu.resource.rang())
        .map(|entree| entree.exemplaire)
}

/// Le gabarit de la route qu'un chemin désigne, ou [`HORS_CATALOGUE`].
#[must_use]
pub fn gabarit(method: Method, chemin_et_requete: &[u8]) -> &'static str {
    ressource(method, chemin_et_requete).map_or(HORS_CATALOGUE, gabarit_de)
}

/// Un refus d'authentification, tel qu'il s'écrit au journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refus<'a> {
    /// La méthode de la requête.
    pub method: Method,
    /// Le gabarit de sa route — voir [`gabarit`].
    pub gabarit: &'static str,
    /// Ce qu'on sait du compte.
    pub compte: Compte,
    /// L'appareil nommé, réduit.
    pub appareil: Appareil<'a>,
    /// Pourquoi.
    pub motif: Motif,
}

/// Le début de toute ligne de ce journal : `journalctl -g` la retrouve.
pub const PREFIXE: &str = "air-mail-server : API refus d'authentification — ";

impl<'a> Refus<'a> {
    /// La ligne de ce refus, venu de `source`.
    #[must_use]
    pub const fn ligne(&self, source: IpAddr) -> Ligne<'_, 'a> {
        Ligne {
            refus: self,
            source,
        }
    }
}

/// Une ligne de journal, prête à écrire.
#[derive(Debug, Clone, Copy)]
pub struct Ligne<'r, 'a> {
    refus: &'r Refus<'a>,
    source: IpAddr,
}

impl fmt::Display for Ligne<'_, '_> {
    fn fmt(&self, sortie: &mut fmt::Formatter<'_>) -> fmt::Result {
        let refus = self.refus;
        // **LA MÉTHODE EST UN MOT DE LA LISTE FERMÉE**, donc de l'ASCII : la
        // conversion ne peut pas échouer, et un échec écrirait un mot vide.
        let methode = core::str::from_utf8(refus.method.as_bytes()).unwrap_or_default();
        write!(
            sortie,
            "{PREFIXE}{methode} {}, compte {}, appareil {}, motif {}, source {}",
            refus.gabarit,
            refus.compte.nom(),
            refus.appareil,
            refus.motif.nom(),
            self.source,
        )
    }
}

/// La ligne qui dit combien de refus le plafond a tus.
///
/// `source` désigne la source dont on a tu les refus ; `None`, ce que le
/// plafond GLOBAL a tu, ou une source chassée de la table avant d'avoir pu le
/// dire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tus {
    /// Combien.
    pub nombre: u32,
    /// De qui, quand on le sait.
    pub source: Option<IpAddr>,
}

impl fmt::Display for Tus {
    fn fmt(&self, sortie: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.source {
            Some(source) => write!(
                sortie,
                "{PREFIXE}{} refus de plus tus pour la source {source}",
                self.nombre
            ),
            None => write!(
                sortie,
                "{PREFIXE}{} refus de plus tus (plafond global, ou source chassée de la table)",
                self.nombre
            ),
        }
    }
}

#[cfg(test)]
mod tests;
