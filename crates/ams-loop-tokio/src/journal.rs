// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Une ligne de journal par connexion, écrite à sa fermeture.
//!
//! # POURQUOI UNE SEULE LIGNE, ET À LA FIN
//!
//! Un journal qui écrit à l'ouverture ne sait rien encore : ni ce qui a été
//! négocié, ni qui s'est authentifié, ni ce qui a été remis. Il faudrait alors
//! deux lignes par connexion, que l'exploitant devrait recoller lui-même —
//! et elles s'entrelaceraient, puisque le serveur sert des milliers de
//! connexions à la fois.
//!
//! **La ligne part donc quand tout est su**, et elle porte tout : d'où vient
//! le pair, ce que TLS a négocié, sous quel mécanisme il s'est authentifié et
//! au nom de quel compte, ce qu'il a fait, et combien de temps cela a pris.
//!
//! # CE QU'ELLE NE PORTE PAS, ET C'EST DÉLIBÉRÉ
//!
//! - **Aucun secret** : ni mot de passe, ni preuve SCRAM, ni octets de
//!   liaison. Le mécanisme se nomme ; ce qu'il a transporté, non.
//! - **Aucune adresse d'enveloppe ni objet de message.** Un journal
//!   d'exploitation dit QUI s'est connecté et CE QU'IL A OBTENU ; il n'est pas
//!   une copie du courrier, et le laisser le devenir ferait des sauvegardes de
//!   `journald` un second magasin de messages que personne n'a décidé.
//! - **Rien que le pair ait écrit**, à trois exceptions près, toutes
//!   ASSAINIES à l'ASCII imprimable avant d'être écrites :
//!   - le nom du compte, et seulement APRÈS que la politique l'a reconnu et
//!     canonisé ;
//!   - le DOMAINE du destinataire d'une remise sortante (0.2.77), écrit par le
//!     déposant dans l'enveloppe — le domaine seul, jamais l'adresse ;
//!   - le nom du `MX` joint (0.2.77), qui vient du DNS, donc d'un tiers.
//!
//!   Recopier au journal ce qu'un inconnu a tapé, sans l'assainir, y laisserait
//!   écrire n'importe quoi.
//!
//! # LE NOM DU COMPTE EST ASSAINI AVANT D'ÊTRE ÉCRIT
//!
//! `journald` reçoit des lignes ; un octet de contrôle dans l'une d'elles la
//! coupe en deux, et une fausse ligne se lit comme une vraie. Le nom passe
//! donc par [`Compte`], qui ne laisse sortir que de l'ASCII imprimable.

use core::fmt;
use core::time::Duration;
use std::net::SocketAddr;
use std::string::String;

use ams_session::Mecanisme;
use rustls::ProtocolVersion;

/// La longueur maximale d'un nom de compte au journal.
///
/// C'est celle que les sessions retiennent — au-delà, la politique aurait déjà
/// refusé le nom.
pub const COMPTE_MAX: usize = 64;

/// Ce que TLS a négocié sur une connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chiffrement {
    /// La version, telle qu'on l'écrit au journal : `TLS1.3`, `TLS1.2`.
    pub version: &'static str,
    /// La suite négociée, sous son nom IANA.
    pub suite: &'static str,
}

impl fmt::Display for Chiffrement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.version, self.suite)
    }
}

/// Ce que `rustls` dit de la session, ou `None` s'il ne dit rien.
///
/// **`None` NE VEUT PAS DIRE « EN CLAIR »** : la poignée de main peut avoir
/// abouti sans que la version ou la suite soient lisibles. L'appelant sait par
/// ailleurs si la connexion était chiffrée, et les deux ne se déduisent pas
/// l'une de l'autre.
///
/// Elle prend l'état COMMUN aux deux côtés (0.2.77) : la remise sortante, qui
/// est cliente, écrit sa version TLS avec les mêmes mots que les sessions
/// servies.
pub(crate) fn chiffrement_de(connexion: &rustls::CommonState) -> Option<Chiffrement> {
    let version = match connexion.protocol_version()? {
        ProtocolVersion::TLSv1_3 => "TLS1.3",
        ProtocolVersion::TLSv1_2 => "TLS1.2",
        // C4 n'en autorise pas d'autres. Si une version inattendue arrivait
        // ici, la nommer par son ordinal vaut mieux que de la taire.
        autre => autre.as_str().unwrap_or("TLS?"),
    };
    let suite = connexion
        .negotiated_cipher_suite()?
        .suite()
        .as_str()
        .unwrap_or("suite inconnue");
    Some(Chiffrement { version, suite })
}

/// Un nom de compte prêt à écrire : de l'ASCII imprimable, et borné.
///
/// **IL EST `Copy`**, pour que les résumés de connexion le restent : ils
/// traversent les boucles par valeur, et y glisser une allocation ferait payer
/// un tas à chaque connexion pour une ligne de journal.
#[derive(Clone, Copy)]
pub struct Compte {
    octets: [u8; COMPTE_MAX],
    len: usize,
}

impl Default for Compte {
    fn default() -> Self {
        Self {
            octets: [0; COMPTE_MAX],
            len: 0,
        }
    }
}

impl Compte {
    /// Retient un nom, **en n'en gardant que l'ASCII imprimable**.
    ///
    /// Tout le reste — octet de contrôle, séquence UTF-8, retour à la ligne —
    /// devient `?`. Un nom plus long que [`COMPTE_MAX`] est tronqué : au
    /// journal, un nom coupé se reconnaît, là où une ligne coupée ment.
    #[must_use]
    pub fn neuf(nom: &[u8]) -> Self {
        let mut compte = Self::default();
        for octet in nom.iter().take(COMPTE_MAX) {
            let propre = if octet.is_ascii_graphic() {
                *octet
            } else {
                b'?'
            };
            if let Some(place) = compte.octets.get_mut(compte.len) {
                *place = propre;
                compte.len = compte.len.saturating_add(1);
            }
        }
        compte
    }

    /// Le nom est-il vide ?
    #[must_use]
    pub const fn est_vide(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for Compte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl PartialEq for Compte {
    fn eq(&self, autre: &Self) -> bool {
        self.octets.get(..self.len) == autre.octets.get(..autre.len)
    }
}

impl Eq for Compte {}

impl fmt::Display for Compte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Les octets ont été filtrés à l'ASCII imprimable : ils sont de l'UTF-8
        // valide par construction, et `from_utf8` ne peut pas échouer ici.
        let lisible =
            core::str::from_utf8(self.octets.get(..self.len).unwrap_or_default()).unwrap_or("?");
        f.write_str(lisible)
    }
}

/// Ce qu'une connexion laisse au journal.
///
/// Les trois protocoles servis la remplissent chacun à leur façon, et la ligne
/// rendue a la même forme pour les trois : c'est ce qui permet de les lire
/// ensemble.
pub struct Trace<'a> {
    /// `SMTP`, `IMAP` ou `POP3`.
    pub protocole: &'static str,
    /// D'où venait le pair.
    pub pair: &'a dyn fmt::Display,
    /// Ce que TLS a négocié, si la connexion a été chiffrée.
    pub chiffrement: Option<Chiffrement>,
    /// La connexion a-t-elle été chiffrée ? **Indépendant du précédent.**
    pub tls: bool,
    /// Sous quel mécanisme le pair s'est authentifié, s'il l'a fait.
    pub mecanisme: Option<Mecanisme>,
    /// Au nom de quel compte.
    pub compte: Compte,
    /// Ce que la connexion a produit, dit en clair par l'appelant : « 1 message
    /// accepté », « 12 messages remis », « banni ».
    pub issue: &'a dyn fmt::Display,
    /// Combien de commandes ont été traitées.
    pub commandes: u64,
    /// Combien de temps la connexion a duré.
    pub duree: Duration,
}

impl fmt::Display for Trace<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} — ", self.protocole, self.pair)?;
        match (self.chiffrement, self.tls) {
            (Some(chiffrement), _) => write!(f, "{chiffrement}")?,
            // Chiffré, mais `rustls` n'a pas dit quoi : ne pas écrire « en
            // clair » serait faux, l'inventer le serait aussi.
            (None, true) => f.write_str("TLS (non renseigné)")?,
            (None, false) => f.write_str("EN CLAIR")?,
        }
        match (self.mecanisme, self.compte.est_vide()) {
            (Some(mecanisme), false) => {
                write!(f, ", AUTH {} `{}`", mecanisme.nom(), self.compte)?;
            }
            // Authentifié, mais le nom n'a pas tenu : le dire vaut mieux que de
            // laisser croire à une session anonyme.
            (Some(mecanisme), true) => write!(f, ", AUTH {} (compte illisible)", mecanisme.nom())?,
            (None, _) => f.write_str(", sans authentification")?,
        }
        write!(
            f,
            ", {}, {} commande(s), {} s",
            self.issue,
            self.commandes,
            self.duree.as_secs()
        )
    }
}

/// Ce que DANE ou MTA-STS a décidé pour l'hôte retenu d'une remise sortante.
///
/// **Ce n'est que la DÉCISION** : ce qu'elle a donné se lit en la croisant avec
/// la poignée de main (voir [`RemiseSortante`]). Une politique `Dane` dont la
/// poignée de main a réussi est un pair AUTHENTIFIÉ ; la même, poignée de main
/// ratée, est un échec de DANE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Politique {
    /// Remise directe, et le domaine ne publie ni `TLSA` authentique ni
    /// politique MTA-STS en `enforce` (ou on ne l'évalue pas).
    #[default]
    Aucune,
    /// Remise par le relais de sortie : DANE et MTA-STS ne s'appliquent pas,
    /// puisque ce n'est pas nous qui joignons le destinataire.
    SansObjet,
    /// Un jeu `TLSA` authentique et utilisable : la poignée de main l'EXIGE.
    Dane,
    /// Un jeu `TLSA` authentique dont aucun enregistrement n'est utilisable :
    /// chiffrement exigé, sans authentification (§2.2 de RFC 7672).
    DaneInutilisable,
    /// La question `TLSA` a échoué, ou son jeu est refusé : on ne remet pas à
    /// cet hôte. Le mot est le type de résultat de RFC 8460.
    DanePanne(&'static str),
    /// MTA-STS en `enforce`, et l'hôte figure dans la politique : la poignée de
    /// main vérifie le certificat contre la WebPKI.
    MtaSts,
    /// MTA-STS en `enforce`, et l'hôte n'y figure PAS : on n'y remet pas.
    MtaStsHorsPolitique,
}

/// Ce qu'un essai de remise sortante a appris de l'hôte qu'il a joint.
///
/// [`crate::Relay::send_rapporte`] la remplit. Quand une tournée essaie plusieurs
/// hôtes, c'est celui dont l'issue est RENDUE qui est retenu — à rang égal
/// d'issue, le dernier essayé. `candidats` est alors le TOTAL de la tournée, et
/// non le rang de l'hôte retenu : `send_rapporte` le pose sur ce qu'il rend.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tentative {
    /// La remise est-elle partie par le relais de sortie ?
    pub relais: bool,
    /// Le nom de l'hôte joint (relais ou `MX`), `None` si on n'en a retenu
    /// aucun — `MX` nul, panne de résolution, adresse sans domaine.
    ///
    /// **Il vient du DNS**, donc d'un tiers : il est assaini à l'écriture.
    pub hote: Option<String>,
    /// L'adresse où l'on a frappé, si l'on a frappé.
    pub adresse: Option<SocketAddr>,
    /// La connexion TCP a-t-elle abouti ?
    pub connecte: bool,
    /// La poignée de main TLS a-t-elle abouti ? **Indépendant de `chiffrement`**,
    /// pour la même raison que dans [`Trace`].
    pub tls: bool,
    /// Ce que TLS a négocié, si `rustls` l'a dit.
    pub chiffrement: Option<Chiffrement>,
    /// Ce que DANE ou MTA-STS a décidé pour cet hôte.
    pub politique: Politique,
    /// Le code de la DERNIÈRE réponse lue de cet hôte, quelle qu'elle soit.
    pub dernier_code: Option<u16>,
    /// Combien de candidats la tournée a comptés en tout (voir `CANDIDATS_MAX`),
    /// et non le rang de l'hôte retenu. Pendant la tournée, une tentative y
    /// porte son rang ; `send_rapporte` y pose le total avant de la rendre.
    pub candidats: usize,
}

/// La ligne qu'une remise sortante laisse au journal : une par destinataire,
/// réussie ou non (décision du 2026-12-17, 0.2.77).
///
/// # CE QU'ELLE PORTE
///
/// L'identifiant de l'entrée de file, le numéro de l'essai, le rang du
/// destinataire et son DOMAINE, l'hôte joint et son adresse, la version TLS,
/// ce que DANE ou MTA-STS a donné, le code SMTP, l'issue, et la durée.
///
/// # CE QU'ELLE NE PORTE PAS, ET C'EST LA RÈGLE DE [`Trace`]
///
/// - **Aucune adresse d'enveloppe** : ni l'expéditeur, ni la partie locale du
///   destinataire. Le domaine suffit à dire OÙ l'on remettait — il est d'ailleurs
///   lisible dans le nom du `MX` —, et le rang distingue deux destinataires d'un
///   même message. Les adresses vivent dans le registre de réception, qui est
///   gardé comme une donnée personnelle ; le journal ne l'est pas.
/// - **Ni objet, ni corps, ni texte du pair.** Le texte d'un refus cite
///   souvent l'adresse refusée (« `<marie@…>`: user unknown ») : le code et
///   l'état étendu disent la cause sans la recopier.
pub struct RemiseSortante<'a> {
    /// L'identifiant de l'entrée de file.
    pub identifiant: &'a str,
    /// Le numéro de cet essai, à partir de 1.
    pub essai: u32,
    /// Le rang du destinataire dans l'enveloppe, à partir de 1.
    pub rang: usize,
    /// Le nombre de destinataires de l'enveloppe.
    pub total: usize,
    /// Le domaine du destinataire. **Écrit par le déposant**, donc assaini.
    pub domaine: &'a str,
    /// Ce que l'essai a appris de l'hôte.
    pub tentative: &'a Tentative,
    /// L'issue, ou `None` quand l'adresse n'avait pas de domaine et que rien
    /// n'a été tenté.
    pub issue: Option<&'a crate::relay::RelayOutcome>,
    /// Combien de temps cette remise a pris, résolution comprise.
    pub duree: Duration,
}

/// Écrit `texte` en n'en laissant passer que l'ASCII imprimable, comme
/// [`Compte`] : un octet de contrôle couperait la ligne en deux.
fn assaini(f: &mut fmt::Formatter<'_>, texte: &str) -> fmt::Result {
    for caractere in texte.chars() {
        let propre = if caractere.is_ascii_graphic() {
            caractere
        } else {
            '?'
        };
        write!(f, "{propre}")?;
    }
    Ok(())
}

impl fmt::Display for RemiseSortante<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::relay::RelayOutcome;
        let tentative = self.tentative;
        write!(
            f,
            "REMISE {} essai {}, destinataire {}/{} @",
            self.identifiant, self.essai, self.rang, self.total
        )?;
        assaini(f, self.domaine)?;
        f.write_str(" — ")?;
        // ── L'hôte ──────────────────────────────────────────────────────────
        f.write_str(if tentative.relais { "relais " } else { "MX " })?;
        match tentative.hote.as_deref() {
            Some(hote) => assaini(f, hote)?,
            None => f.write_str("(aucun hôte retenu)")?,
        }
        if let Some(adresse) = tentative.adresse {
            write!(f, " [{adresse}]")?;
        }
        if tentative.candidats > 1 {
            write!(f, " ({} candidats)", tentative.candidats)?;
        }
        // ── Le chiffrement ──────────────────────────────────────────────────
        match (tentative.chiffrement, tentative.tls, tentative.connecte) {
            (Some(chiffrement), _, _) => write!(f, ", {chiffrement}")?,
            (None, true, _) => f.write_str(", TLS (non renseigné)")?,
            (None, false, true) => f.write_str(", EN CLAIR")?,
            (None, false, false) => f.write_str(", sans connexion")?,
        }
        // ── DANE et MTA-STS ─────────────────────────────────────────────────
        let sans_chiffrement = matches!(self.issue, Some(RelayOutcome::NoEncryption));
        let verdict = |nom: &str| -> String {
            if tentative.tls {
                std::format!("{nom} valide")
            } else if sans_chiffrement {
                std::format!("{nom} en échec")
            } else {
                std::format!("{nom} exigé, non atteint")
            }
        };
        match tentative.politique {
            Politique::Aucune => f.write_str(", ni DANE ni MTA-STS")?,
            Politique::SansObjet => f.write_str(", DANE et MTA-STS sans objet (relais)")?,
            Politique::Dane => write!(f, ", {}", verdict("DANE"))?,
            Politique::DaneInutilisable => {
                f.write_str(", DANE : TLSA inutilisable, chiffrement exigé")?;
            }
            Politique::DanePanne(genre) => write!(f, ", DANE en panne ({genre})")?,
            Politique::MtaSts => write!(f, ", {}", verdict("MTA-STS"))?,
            Politique::MtaStsHorsPolitique => f.write_str(", MTA-STS : hôte hors politique")?,
        }
        // ── Le code SMTP ────────────────────────────────────────────────────
        match self.issue {
            Some(RelayOutcome::Rejected(refus) | RelayOutcome::Deferred(refus)) => {
                write!(f, ", code {}", refus.code)?;
                if let Some(etat) = refus.status {
                    let mut place = [0_u8; 16];
                    if let Ok(ecrit) = etat.write(&mut place) {
                        write!(f, " {}", String::from_utf8_lossy(ecrit))?;
                    }
                }
            }
            Some(RelayOutcome::Delivered { .. }) => match tentative.dernier_code {
                Some(code) => write!(f, ", code {code}")?,
                None => f.write_str(", sans code")?,
            },
            // Ailleurs, le dernier code n'est le résultat que s'il refuse : un
            // `220` suivi d'une poignée de main ratée n'est pas une réponse à
            // la remise.
            _ => match tentative.dernier_code {
                Some(code) if code >= 400 => write!(f, ", code {code}")?,
                _ => f.write_str(", sans code")?,
            },
        }
        // ── L'issue et la durée ─────────────────────────────────────────────
        let issue = match self.issue {
            None => "adresse sans domaine (définitif)",
            Some(RelayOutcome::Delivered { .. }) => "remis",
            Some(RelayOutcome::Rejected(_)) => "refusé (définitif)",
            Some(RelayOutcome::Deferred(_)) => "refusé temporairement (ajourné)",
            Some(RelayOutcome::NullMx) => "MX nul (définitif)",
            Some(RelayOutcome::Unreachable) => "injoignable (ajourné)",
            Some(RelayOutcome::NoEncryption) => "chiffrement impossible (ajourné)",
            Some(RelayOutcome::RelayAuth) => "authentification au relais refusée (ajourné)",
            Some(RelayOutcome::Protocol) => "protocole non suivi (ajourné)",
            Some(RelayOutcome::PolicyMismatch) => "hors politique MTA-STS (ajourné)",
            Some(RelayOutcome::Unsendable) => "inémettable tel quel (définitif)",
        };
        write!(f, ", {issue}, {} ms", self.duree.as_millis())
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use ams_session::Mecanisme;

    use super::{Chiffrement, Compte, Politique, RemiseSortante, Tentative, Trace};
    use crate::relay::{Refus, RelayOutcome};

    fn trace<'a>(
        chiffrement: Option<Chiffrement>,
        tls: bool,
        mecanisme: Option<Mecanisme>,
        compte: Compte,
        pair: &'a dyn core::fmt::Display,
        issue: &'a dyn core::fmt::Display,
    ) -> Trace<'a> {
        Trace {
            protocole: "SMTP",
            pair,
            chiffrement,
            tls,
            mecanisme,
            compte,
            issue,
            commandes: 6,
            duree: Duration::from_secs(3),
        }
    }

    #[test]
    fn la_ligne_complete_porte_tout_ce_qui_a_ete_negocie() {
        let chiffrement = Chiffrement {
            version: "TLS1.3",
            suite: "TLS13_AES_256_GCM_SHA384",
        };
        let ligne = trace(
            Some(chiffrement),
            true,
            Some(Mecanisme::Plain),
            Compte::neuf(b"ofrou-sierre"),
            &"178.197.196.110",
            &"1 message accepté",
        )
        .to_string();
        assert_eq!(
            ligne,
            "SMTP 178.197.196.110 — TLS1.3 (TLS13_AES_256_GCM_SHA384), AUTH PLAIN \
             `ofrou-sierre`, 1 message accepté, 6 commande(s), 3 s"
        );
    }

    #[test]
    fn une_connexion_en_clair_et_anonyme_le_dit() {
        let ligne = trace(
            None,
            false,
            None,
            Compte::default(),
            &"2001:db8::1",
            &"rien",
        )
        .to_string();
        assert_eq!(
            ligne,
            "SMTP 2001:db8::1 — EN CLAIR, sans authentification, rien, 6 commande(s), 3 s"
        );
    }

    #[test]
    fn un_chiffrement_que_rustls_ne_decrit_pas_ne_se_lit_pas_en_clair() {
        let ligne = trace(None, true, None, Compte::default(), &"192.0.2.1", &"rien").to_string();
        assert!(ligne.contains("TLS (non renseigné)"), "{ligne}");
    }

    #[test]
    fn un_compte_qui_n_a_pas_tenu_se_distingue_d_une_session_anonyme() {
        let ligne = trace(
            None,
            true,
            Some(Mecanisme::ScramSha256Plus),
            Compte::default(),
            &"192.0.2.1",
            &"rien",
        )
        .to_string();
        assert!(
            ligne.contains("AUTH SCRAM-SHA-256-PLUS (compte illisible)"),
            "{ligne}"
        );
    }

    #[test]
    fn un_nom_de_compte_ne_peut_pas_couper_la_ligne_en_deux() {
        // Un retour à la ligne, une tabulation, un octet nul et de l'UTF-8 :
        // `journald` lirait deux lignes là où il n'y a qu'une connexion.
        let compte = Compte::neuf("a\nb\tc\0dé".as_bytes());
        let rendu = compte.to_string();
        assert!(!rendu.contains('\n'), "{rendu}");
        assert!(!rendu.contains('\t'), "{rendu}");
        // `é` fait deux octets en UTF-8, et les deux sont remplacés.
        assert_eq!(rendu, "a?b?c?d??");
    }

    #[test]
    fn un_nom_trop_long_est_tronque_et_non_refuse() {
        let compte = Compte::neuf(&[b'x'; super::COMPTE_MAX + 40]);
        assert_eq!(compte.to_string().len(), super::COMPTE_MAX);
    }

    #[test]
    fn le_compte_vide_se_reconnait() {
        assert!(Compte::default().est_vide());
        assert!(!Compte::neuf(b"contact").est_vide());
        assert_eq!(Compte::neuf(b"contact"), Compte::neuf(b"contact"));
        assert_ne!(Compte::neuf(b"contact"), Compte::neuf(b"support"));
        assert_eq!(format!("{:?}", Compte::neuf(b"contact")), "contact");
    }

    // ── LA LIGNE DE REMISE SORTANTE (0.2.77) ────────────────────────────────

    const TLS13: Chiffrement = Chiffrement {
        version: "TLS1.3",
        suite: "TLS13_AES_256_GCM_SHA384",
    };

    fn ligne(domaine: &str, tentative: &Tentative, issue: Option<&RelayOutcome>) -> String {
        RemiseSortante {
            identifiant: "19b2c-7f",
            essai: 2,
            rang: 1,
            total: 3,
            domaine,
            tentative,
            issue,
            duree: Duration::from_millis(412),
        }
        .to_string()
    }

    #[test]
    fn une_remise_par_le_relais_dit_l_hote_tls_le_code_et_la_duree() {
        let tentative = Tentative {
            relais: true,
            hote: Some(String::from("smtp.resend.com")),
            adresse: Some("192.0.2.10:465".parse().expect("adresse")),
            connecte: true,
            tls: true,
            chiffrement: Some(TLS13),
            politique: Politique::SansObjet,
            dernier_code: Some(250),
            candidats: 1,
        };
        let issue = RelayOutcome::Delivered {
            accepted: 1,
            refused: 0,
            encrypted: true,
            authenticated: false,
            dsn_forwarded: false,
        };
        assert_eq!(
            ligne("ailleurs.test", &tentative, Some(&issue)),
            "REMISE 19b2c-7f essai 2, destinataire 1/3 @ailleurs.test — relais \
             smtp.resend.com [192.0.2.10:465], TLS1.3 (TLS13_AES_256_GCM_SHA384), \
             DANE et MTA-STS sans objet (relais), code 250, remis, 412 ms"
        );
    }

    #[test]
    fn un_refus_dit_son_code_et_son_etat_mais_pas_le_texte_du_pair() {
        let tentative = Tentative {
            hote: Some(String::from("mx.eux.test")),
            adresse: Some("192.0.2.25:25".parse().expect("adresse")),
            connecte: true,
            dernier_code: Some(550),
            candidats: 1,
            ..Tentative::default()
        };
        let issue = RelayOutcome::Rejected(Refus {
            code: 550,
            status: ams_proto_smtp::Status::new(5, 1, 1),
            diagnostic: String::from("<marie@eux.test>: user unknown"),
        });
        let rendu = ligne("eux.test", &tentative, Some(&issue));
        assert_eq!(
            rendu,
            "REMISE 19b2c-7f essai 2, destinataire 1/3 @eux.test — MX mx.eux.test \
             [192.0.2.25:25], EN CLAIR, ni DANE ni MTA-STS, code 550 5.1.1, \
             refusé (définitif), 412 ms"
        );
        // **LE TEXTE DU PAIR CITE L'ADRESSE**, et il ne passe pas.
        assert!(!rendu.contains("marie"), "{rendu}");
        assert!(!rendu.contains("user unknown"), "{rendu}");
    }

    #[test]
    fn dane_se_dit_valide_en_echec_ou_non_atteint() {
        let base = Tentative {
            hote: Some(String::from("mx.eux.test")),
            politique: Politique::Dane,
            connecte: true,
            ..Tentative::default()
        };
        let valide = Tentative {
            tls: true,
            chiffrement: Some(TLS13),
            ..base.clone()
        };
        let remis = RelayOutcome::Delivered {
            accepted: 1,
            refused: 0,
            encrypted: true,
            authenticated: true,
            dsn_forwarded: false,
        };
        assert!(ligne("eux.test", &valide, Some(&remis)).contains(", DANE valide,"));
        let echec = ligne("eux.test", &base, Some(&RelayOutcome::NoEncryption));
        assert!(echec.contains(", DANE en échec,"), "{echec}");
        assert!(
            echec.contains("chiffrement impossible (ajourné)"),
            "{echec}"
        );
        let loin = ligne("eux.test", &base, Some(&RelayOutcome::Unreachable));
        assert!(loin.contains(", DANE exigé, non atteint,"), "{loin}");
    }

    #[test]
    fn mta_sts_et_les_pannes_de_dane_se_nomment() {
        let cas = [
            (Politique::MtaSts, true, "MTA-STS valide"),
            (Politique::MtaSts, false, "MTA-STS en échec"),
            (
                Politique::MtaStsHorsPolitique,
                false,
                "MTA-STS : hôte hors politique",
            ),
            (
                Politique::DanePanne("dnssec-invalid"),
                false,
                "DANE en panne (dnssec-invalid)",
            ),
            (
                Politique::DaneInutilisable,
                false,
                "DANE : TLSA inutilisable, chiffrement exigé",
            ),
        ];
        for (politique, tls, attendu) in cas {
            let tentative = Tentative {
                hote: Some(String::from("mx.eux.test")),
                politique,
                tls,
                ..Tentative::default()
            };
            let rendu = ligne("eux.test", &tentative, Some(&RelayOutcome::NoEncryption));
            assert!(rendu.contains(attendu), "{attendu} manque : {rendu}");
        }
    }

    #[test]
    fn un_code_qui_n_est_pas_un_refus_ne_passe_pas_pour_le_resultat() {
        // Un `220` à `STARTTLS`, puis une poignée de main ratée.
        let tentative = Tentative {
            hote: Some(String::from("mx.eux.test")),
            connecte: true,
            dernier_code: Some(220),
            ..Tentative::default()
        };
        let rendu = ligne("eux.test", &tentative, Some(&RelayOutcome::NoEncryption));
        assert!(rendu.contains(", sans code,"), "{rendu}");
        // Un `535` à `AUTH`, lui, est la réponse qui a tout arrêté.
        let refuse = Tentative {
            relais: true,
            dernier_code: Some(535),
            ..tentative
        };
        let rendu = ligne("eux.test", &refuse, Some(&RelayOutcome::RelayAuth));
        assert!(
            rendu.contains(", code 535, authentification au relais refusée"),
            "{rendu}"
        );
    }

    #[test]
    fn rien_de_joint_se_dit_sans_connexion() {
        let rendu = ligne("", &Tentative::default(), None);
        assert_eq!(
            rendu,
            "REMISE 19b2c-7f essai 2, destinataire 1/3 @ — MX (aucun hôte retenu), \
             sans connexion, ni DANE ni MTA-STS, sans code, adresse sans domaine \
             (définitif), 412 ms"
        );
        let nul = ligne(
            "eux.test",
            &Tentative::default(),
            Some(&RelayOutcome::NullMx),
        );
        assert!(nul.contains("MX nul (définitif)"), "{nul}");
    }

    #[test]
    fn un_nom_venu_du_dns_ne_peut_pas_couper_la_ligne() {
        let tentative = Tentative {
            hote: Some(String::from("mx.eux.test\nair-mail-server : faux")),
            candidats: 4,
            ..Tentative::default()
        };
        let rendu = ligne("eux.test\r\n", &tentative, Some(&RelayOutcome::Unreachable));
        assert!(!rendu.contains('\n'), "{rendu}");
        assert!(!rendu.contains('\r'), "{rendu}");
        assert!(rendu.contains("@eux.test??"), "{rendu}");
        assert!(rendu.contains("(4 candidats)"), "{rendu}");
    }

    #[test]
    fn chaque_issue_a_son_mot() {
        let refus = Refus {
            code: 451,
            status: None,
            diagnostic: String::new(),
        };
        let cas = [
            (
                RelayOutcome::Deferred(refus),
                "code 451, refusé temporairement (ajourné)",
            ),
            (RelayOutcome::Protocol, "protocole non suivi (ajourné)"),
            (
                RelayOutcome::PolicyMismatch,
                "hors politique MTA-STS (ajourné)",
            ),
            (RelayOutcome::Unsendable, "inémettable tel quel (définitif)"),
        ];
        for (issue, attendu) in cas {
            let rendu = ligne("eux.test", &Tentative::default(), Some(&issue));
            assert!(rendu.contains(attendu), "{attendu} manque : {rendu}");
        }
        let sans = Tentative {
            tls: true,
            ..Tentative::default()
        };
        let remis = RelayOutcome::Delivered {
            accepted: 1,
            refused: 0,
            encrypted: true,
            authenticated: false,
            dsn_forwarded: false,
        };
        let rendu = ligne("eux.test", &sans, Some(&remis));
        assert!(rendu.contains("TLS (non renseigné)"), "{rendu}");
        assert!(rendu.contains(", sans code, remis"), "{rendu}");
    }
}
