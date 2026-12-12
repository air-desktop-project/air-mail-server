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
//! # L'aléa : `/dev/urandom`, ouvert une fois, et vérifié
//!
//! Le choix est celui que ce dépôt fait déjà pour les identifiants de requête
//! DNS et pour `air-mail-admin` : un fichier que Linux et macOS portent tous
//! deux, sans `unsafe`, sans crate de plus. Le descripteur s'ouvre une fois et
//! reste ouvert : un serveur qui changerait de racine ou se restreindrait
//! ensuite garde sa source. **`air-mail-server` l'ouvre au démarrage**, et
//! **`air-mail-admin` avant son enrôlement ASL**, seul endroit où il fait du
//! TLS ([`AleaSysteme::amorcer`]) : un processus qui découvrirait à la
//! première poignée de main qu'il n'a pas d'aléa n'aurait plus que de
//! mauvaises options — la même règle que l'aléa des identifiants DNS de
//! `ams-loop-tokio`.
//!
//! **Ce qui s'ouvre est vérifié, sur le descripteur ouvert** (`fstat`, non le
//! chemin : rien ne peut s'intercaler entre la vérification et la lecture) :
//! un périphérique caractère, et sous Linux **celui-là**, 1:9. Une racine
//! changée, un conteneur mal monté ou un fichier ordinaire posé à cette place
//! donneraient sinon des octets lisibles, et peut-être constants — un aléa
//! qui ne se distinguerait pas d'un vrai par ce qu'il rend.
//!
//! **Un échec ne se masque pas** : si le fichier ne s'ouvre pas, n'est pas le
//! bon ou ne se lit pas, le tirage rend `GetRandomFailed`, et `rustls` fait
//! échouer la poignée de main. Aucun repli sur une source plus faible.
//!
//! **Un échec d'ouverture ne se fige pas** : seule une ouverture RÉUSSIE est
//! gardée. Une ouverture refusée pour une raison passagère (`EMFILE`, plus de
//! descripteur libre sous charge) est retentée au tirage suivant, au lieu de
//! condamner toutes les poignées de main du processus jusqu'à son redémarrage.
//!
//! # L'horloge : celle de `rustls`
//!
//! [`horloge`] rend `DefaultTimeProvider`, l'heure du système que `rustls`
//! lisait de lui-même avant l'import — le comportement d'AMS ne change donc
//! pas. Elle juge la validité des certificats (MTA-STS, `DANE-TA`, Web Push)
//! et l'âge des tickets de reprise.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::FileTypeExt as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt as _;
use std::sync::{Arc, OnceLock};

pub use air_tls::Cryptography;
use rustls::crypto::{GetRandomFailed, SecureRandom};
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};

/// Le chemin de la source d'aléa.
const SOURCE: &str = "/dev/urandom";

/// Le numéro de périphérique de `/dev/urandom` sous Linux : majeur 1, mineur 9
/// (`Documentation/admin-guide/devices.txt` du noyau).
#[cfg(target_os = "linux")]
const URANDOM_LINUX: (u64, u64) = (1, 9);

/// La source d'aléa du système : `/dev/urandom`, ouvert au premier besoin.
#[derive(Debug)]
pub struct AleaSysteme {
    /// Le chemin ouvert — [`SOURCE`] hors des essais.
    chemin: &'static str,
    /// Le descripteur, posé à la première ouverture RÉUSSIE et vérifiée. Vide
    /// tant qu'aucune n'a réussi : un échec n'y est jamais gardé.
    fichier: OnceLock<File>,
}

impl AleaSysteme {
    /// Une source dont le fichier n'est pas encore ouvert.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chemin: SOURCE,
            fichier: OnceLock::new(),
        }
    }

    /// Ouvre la source maintenant, et dit si elle s'ouvre.
    ///
    /// Sans cet appel, elle s'ouvre au premier tirage. Après un échec — ici ou
    /// à un tirage —, la prochaine demande retente l'ouverture.
    ///
    /// # Errors
    ///
    /// L'erreur d'ouverture ou de `fstat` de `/dev/urandom`, ou
    /// `InvalidData` si ce qui s'est ouvert n'est pas le périphérique attendu.
    pub fn amorcer(&self) -> io::Result<()> {
        self.descripteur().map(|_| ())
    }

    /// Le descripteur ouvert, en l'ouvrant s'il ne l'est pas encore.
    fn descripteur(&self) -> io::Result<&File> {
        if let Some(fichier) = self.fichier.get() {
            return Ok(fichier);
        }
        let ouvert = ouvrir(self.chemin)?;
        // Une autre tâche a pu l'ouvrir entre-temps : la sienne est gardée, et
        // celle-ci se referme en sortant de portée.
        let _ = self.fichier.set(ouvert);
        self.fichier
            .get()
            .ok_or_else(|| io::Error::other("la source vient d'être posée"))
    }
}

/// Ouvre `chemin`, et vérifie sur le descripteur que c'est bien la source.
fn ouvrir(chemin: &str) -> io::Result<File> {
    let fichier = File::open(chemin)?;
    verifier(chemin, &fichier.metadata()?)?;
    Ok(fichier)
}

/// Un périphérique caractère, et sous Linux celui de `/dev/urandom`.
fn verifier(chemin: &str, meta: &Metadata) -> io::Result<()> {
    if !meta.file_type().is_char_device() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{chemin} n'est pas un périphérique caractère : ce n'est pas la source d'aléa"),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let numero = majeur_mineur(meta.rdev());
        if numero != URANDOM_LINUX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{chemin} est le périphérique {}:{}, non {}:{} (/dev/urandom)",
                    numero.0, numero.1, URANDOM_LINUX.0, URANDOM_LINUX.1
                ),
            ));
        }
    }
    Ok(())
}

/// Le majeur et le mineur d'un `st_rdev`, dans le codage de la glibc
/// (`gnu_dev_major`, `gnu_dev_minor`) — celui que `std` recompose à partir de
/// `statx`.
#[cfg(target_os = "linux")]
const fn majeur_mineur(rdev: u64) -> (u64, u64) {
    let majeur = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xffff_f000);
    let mineur = (rdev & 0xff) | ((rdev >> 12) & 0xffff_ff00);
    (majeur, mineur)
}

impl Default for AleaSysteme {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureRandom for AleaSysteme {
    fn fill(&self, octets: &mut [u8]) -> Result<(), GetRandomFailed> {
        let fichier = self.descripteur().map_err(|_| GetRandomFailed)?;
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
    fn un_echec_d_ouverture_ne_se_fige_pas() {
        let source = AleaSysteme {
            chemin: "/nulle/part/urandom",
            fichier: OnceLock::new(),
        };
        assert!(source.amorcer().is_err());
        assert!(source.fill(&mut [0_u8; 4]).is_err());
        // Rien n'est gardé : la prochaine demande rouvre.
        assert!(source.fichier.get().is_none());
    }

    #[test]
    fn un_fichier_ordinaire_n_est_pas_une_source() {
        let source = AleaSysteme {
            chemin: concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
            fichier: OnceLock::new(),
        };
        let erreur = source.amorcer().expect_err("un fichier ordinaire");
        assert_eq!(erreur.kind(), io::ErrorKind::InvalidData);
        assert!(source.fill(&mut [0_u8; 4]).is_err());
        assert!(source.fichier.get().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn un_autre_peripherique_caractere_n_est_pas_une_source() {
        // `/dev/null` (1:3) est un périphérique caractère, et ses lectures
        // réussissent — sans rien rendre. `/dev/zero` (1:5) rendrait des zéros.
        for chemin in ["/dev/null", "/dev/zero"] {
            let erreur = ouvrir(chemin).expect_err(chemin);
            assert_eq!(erreur.kind(), io::ErrorKind::InvalidData, "{chemin}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn le_codage_du_numero_de_peripherique() {
        assert_eq!(majeur_mineur(0x109), (1, 9));
        assert_eq!(majeur_mineur(0x103), (1, 3));
        // Au-delà de 255 et de 4 095, les bits hauts.
        assert_eq!(
            majeur_mineur((0x1_000 << 32) | (0x100 << 12) | 0x109),
            (0x1001, 0x109)
        );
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
