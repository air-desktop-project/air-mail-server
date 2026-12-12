//! **L'aléa et l'horloge du système**, que les configurations d'`air-tls`
//! reçoivent au lieu de les lire elles-mêmes.
//!
//! # Pourquoi cette crate existe
//!
//! Jusqu'à 0.2.71, `ams-tls` lisait l'aléa du système (par `rustls-rustcrypto`
//! et `getrandom`) et l'horloge du système (par `builder_with_provider`). Sa
//! reprise par Air sous le nom `air-tls` (ADR-206 d'Air) l'a rendue **sans
//! entrée-sortie** : chaque fonction qui monte une configuration prend
//! désormais une [`Cryptography`] — le fournisseur et le groupe hybride montés
//! sur UNE source d'aléa — et une horloge. C'est à l'appelant de les brancher,
//! et c'est ici qu'AMS le fait, **une fois** : la boucle, les deux binaires et
//! le client QUIC des essais prennent les mêmes.
//!
//! Elle est hors du périmètre sans entrée-sortie (C1) : son métier est de lire
//! `/dev/urandom` et l'heure.
//!
//! # L'aléa : `/dev/urandom`, ouvert une fois
//!
//! Le choix est celui que ce dépôt fait déjà pour les identifiants de requête
//! DNS et pour `air-mail-admin` : un fichier que Linux et macOS portent tous
//! deux, sans `unsafe`, sans crate de plus. Le descripteur s'ouvre une fois et
//! reste ouvert : un serveur qui changerait de racine ou se restreindrait
//! ensuite garde sa source. **`air-mail-server` l'ouvre au démarrage**
//! ([`AleaSysteme::amorcer`]) : un serveur qui découvrirait à la première
//! poignée de main qu'il n'a pas d'aléa n'aurait plus que de mauvaises options
//! — la même règle que l'aléa des identifiants DNS de `ams-loop-tokio`.
//!
//! **Un échec ne se masque pas** : si le fichier ne s'ouvre pas ou ne se lit
//! pas, le tirage rend `GetRandomFailed`, et `rustls` fait échouer la poignée
//! de main. Aucun repli sur une source plus faible.
//!
//! # L'horloge : celle de `rustls`
//!
//! [`horloge`] rend `DefaultTimeProvider`, l'heure du système que `rustls`
//! lisait de lui-même avant l'import — le comportement d'AMS ne change donc
//! pas. Elle juge la validité des certificats (MTA-STS, `DANE-TA`, Web Push)
//! et l'âge des tickets de reprise.

use std::fs::File;
use std::io::Read;
use std::sync::{Arc, OnceLock};

pub use air_tls::Cryptography;
use rustls::crypto::{GetRandomFailed, SecureRandom};
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};

/// Le chemin de la source d'aléa.
const SOURCE: &str = "/dev/urandom";

/// La source d'aléa du système : `/dev/urandom`, ouvert au premier tirage.
#[derive(Debug)]
pub struct AleaSysteme {
    /// Le descripteur, ou `None` si l'ouverture a échoué — l'échec est alors
    /// définitif pour ce processus, et chaque tirage le rend.
    fichier: OnceLock<Option<File>>,
}

impl AleaSysteme {
    /// Une source dont le fichier n'est pas encore ouvert.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fichier: OnceLock::new(),
        }
    }
}

impl AleaSysteme {
    /// Ouvre la source maintenant, et dit si elle s'ouvre.
    ///
    /// Sans cet appel, elle s'ouvre au premier tirage. Après un échec — ici ou
    /// à un tirage —, elle ne se rouvre plus, et chaque tirage échoue.
    ///
    /// # Errors
    ///
    /// L'erreur d'ouverture de `/dev/urandom`, ou une erreur qui dit que
    /// l'ouverture a déjà échoué.
    pub fn amorcer(&self) -> std::io::Result<()> {
        if self.fichier.get().is_none() {
            let ouvert = File::open(SOURCE)?;
            // Une autre tâche a pu l'ouvrir entre-temps : la sienne est gardée.
            let _ = self.fichier.set(Some(ouvert));
        }
        match self.fichier.get() {
            Some(Some(_)) => Ok(()),
            _ => Err(std::io::Error::other(
                "/dev/urandom : l'ouverture a déjà échoué dans ce processus",
            )),
        }
    }
}

impl Default for AleaSysteme {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureRandom for AleaSysteme {
    fn fill(&self, octets: &mut [u8]) -> Result<(), GetRandomFailed> {
        let fichier = self
            .fichier
            .get_or_init(|| File::open(SOURCE).ok())
            .as_ref()
            .ok_or(GetRandomFailed)?;
        // `read_exact` reprend de lui-même une lecture interrompue (`EINTR`)
        // ou courte ; toute autre erreur est un échec du tirage.
        let mut lecteur: &File = fichier;
        lecteur.read_exact(octets).map_err(|_| GetRandomFailed)
    }
}

/// La source d'aléa du processus.
pub static ALEA: AleaSysteme = AleaSysteme::new();

/// La cryptographie du processus : le fournisseur d'`air-tls` et son groupe
/// hybride, sur [`ALEA`]. **Une seule** : deux sources feraient de la plus
/// faible celle de la connexion, sans que rien ne le dise.
pub static CRYPTOGRAPHIE: Cryptography = Cryptography::new(&ALEA);

/// L'horloge du système, telle que `rustls` la lit.
#[must_use]
pub fn horloge() -> Arc<dyn TimeProvider> {
    Arc::new(DefaultTimeProvider)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deux_tirages_different() {
        let mut premier = [0_u8; 32];
        let mut second = [0_u8; 32];
        ALEA.fill(&mut premier).expect("/dev/urandom se lit");
        ALEA.fill(&mut second).expect("/dev/urandom se lit");
        assert_ne!(premier, second);
        assert_ne!(premier, [0_u8; 32]);
    }

    #[test]
    fn amorcer_ouvre_la_source() {
        let source = AleaSysteme::new();
        source.amorcer().expect("/dev/urandom s'ouvre");
        source.amorcer().expect("une seconde fois, sans rouvrir");
        let mut octets = [0_u8; 8];
        source.fill(&mut octets).expect("tirage");
    }

    #[test]
    fn une_source_en_echec_le_reste() {
        let source = AleaSysteme {
            fichier: OnceLock::from(None),
        };
        assert!(source.amorcer().is_err());
        assert!(source.fill(&mut [0_u8; 4]).is_err());
    }

    #[test]
    fn un_tirage_vide_reussit() {
        ALEA.fill(&mut []).expect("rien à lire");
    }

    #[test]
    fn l_horloge_donne_l_heure() {
        assert!(horloge().current_time().is_some());
    }

    #[test]
    fn le_fournisseur_se_monte() {
        let fournisseur = air_tls::provider(&CRYPTOGRAPHIE);
        assert!(!fournisseur.cipher_suites.is_empty());
        assert!(fournisseur.secure_random.fill(&mut [0_u8; 16]).is_ok());
    }
}
