//! Le garde, partagé entre toutes les connexions.

use std::sync::{Mutex, PoisonError};
use std::time::Instant as SystemInstant;

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ams_guard::{Decision, Event, Guard, Instant, Key, Plafond, Slot, Source, Thresholds, Verdict};

/// L'état que les connexions se partagent.
struct Etat {
    slots: Vec<Slot>,
    thresholds: Thresholds,
}

/// Un [`Guard`] utilisable depuis plusieurs connexions.
///
/// # Un verrou de la bibliothèque standard, et pas celui de tokio
///
/// La section critique est un parcours de table borné, **sans aucun `await`** :
/// un verrou asynchrone n'y apporterait qu'une file d'attente de tâches et un
/// point de suspension de plus. Le verrou standard, lui, ne peut pas être tenu à
/// travers un `await` — le compilateur l'interdit — ce qui est exactement la
/// garantie qu'on veut ici.
///
/// # C'est lui qui lit l'heure
///
/// Le garde ne consulte jamais d'horloge (C1) : on la lui donne. Elle est donc
/// lue ici, à l'étage 3, et elle est **monotone** — `std::time::Instant` ne
/// recule pas, là où une horloge murale le peut. Un pair qui contrôlerait un
/// recul y verrait un moyen de ne jamais franchir un seuil.
pub struct SharedGuard {
    origine: SystemInstant,
    etat: Mutex<Etat>,
    /// Le plafond du journal des refus d'authentification : voir
    /// [`SharedGuard::refus_d_authentification`].
    ///
    /// **UN VERROU À PART** : écrire une ligne au journal ne doit pas faire
    /// attendre le videur, que chaque connexion consulte.
    plafond: Mutex<Plafond>,
    /// Le plafond du journal des écarts de protocole HTTP/2 : voir
    /// [`SharedGuard::ecart_de_protocole`].
    ///
    /// **UN PLAFOND À PART, ET NON CELUI DES REFUS D'AUTHENTIFICATION** : un
    /// client qui ouvre quatre flux de front en voit trois refusés à chaque
    /// connexion, et ces lignes-là ne doivent pas faire taire celles qui disent
    /// qu'un mot de passe a été essayé.
    plafond_h2: Mutex<Plafond>,
}

impl SharedGuard {
    /// Ouvre un garde d'au plus `capacity` sources suivies.
    ///
    /// La capacité borne la mémoire du garde ; au-delà, il cesse d'apprendre
    /// plutôt que d'oublier une peine en cours.
    #[must_use]
    pub fn new(capacity: usize, thresholds: Thresholds) -> Self {
        Self {
            origine: SystemInstant::now(),
            etat: Mutex::new(Etat {
                slots: vec![Slot::EMPTY; capacity],
                thresholds,
            }),
            plafond: Mutex::new(Plafond::new(
                thresholds.ipv4_prefix_bits,
                thresholds.ipv6_prefix_bits,
            )),
            plafond_h2: Mutex::new(Plafond::new(
                thresholds.ipv4_prefix_bits,
                thresholds.ipv6_prefix_bits,
            )),
        }
    }

    /// Le verdict pour une source, **sans rien compter**.
    #[must_use]
    pub fn verdict(&self, source: Source) -> Verdict {
        let maintenant = self.maintenant();
        let mut etat = self.verrou();
        let thresholds = etat.thresholds;
        // `Guard::new` N'EFFACE PAS la table : c'est ce qui permet de le rouvrir
        // à chaque appel sur un état qui doit survivre aux connexions.
        Guard::new(&mut etat.slots, thresholds).verdict(source, maintenant)
    }

    /// Enregistre un événement et rend le verdict.
    pub fn observe(&self, source: Source, event: Event) -> Verdict {
        let maintenant = self.maintenant();
        let mut etat = self.verrou();
        let thresholds = etat.thresholds;
        Guard::new(&mut etat.slots, thresholds).observe(source, event, maintenant)
    }

    /// Les sources bannies en ce moment, et pour combien de temps encore.
    ///
    /// **RENDU EN SECONDES RESTANTES, ET NON EN DATE** : l'instant du garde compte
    /// depuis l'ouverture du serveur, et n'a de sens que pour lui. Un exploitant,
    /// lui, veut savoir combien de temps il reste.
    #[must_use]
    pub fn banned(&self) -> Vec<(Key, u64)> {
        let maintenant = self.maintenant();
        let mut etat = self.verrou();
        let thresholds = etat.thresholds;
        Guard::new(&mut etat.slots, thresholds)
            .banned(maintenant)
            .map(|(cle, jusqu_a)| {
                let reste = jusqu_a.as_millis().saturating_sub(maintenant.as_millis());
                (cle, reste.saturating_div(1_000))
            })
            .collect()
    }

    /// Lève le bannissement d'une source, et oublie ce qu'elle a fait.
    ///
    /// Rend `true` s'il y avait quelque chose à lever.
    pub fn lift(&self, source: Source) -> bool {
        let mut etat = self.verrou();
        let thresholds = etat.thresholds;
        Guard::new(&mut etat.slots, thresholds).lift(source)
    }

    /// Le nombre de sources suivies.
    #[must_use]
    pub fn tracked(&self) -> usize {
        let mut etat = self.verrou();
        let thresholds = etat.thresholds;
        Guard::new(&mut etat.slots, thresholds).tracked()
    }

    /// Écrit au journal du service la ligne de ce refus d'authentification —
    /// **si le plafond de sa source le permet**, précédée de ce qu'il a tu.
    ///
    /// # CE QUI PART SUR LE RÉSEAU N'EN DÉPEND PAS
    ///
    /// Le client reçoit le même `401`, avec le même corps, que la ligne
    /// s'écrive ou non. Le journal est pour l'exploitant.
    ///
    /// # LA SORTIE D'ERREUR, C'EST LE JOURNAL
    ///
    /// Sous systemd, la sortie d'erreur du service va à journald : c'est là
    /// que le serveur écrit déjà ce qui doit se lire (`air-mail-server : …`).
    pub fn refus_d_authentification(&self, source: Source, refus: &ams_api::Refus<'_>) {
        // **`eprintln!` PANIQUE SI L'ÉCRITURE ÉCHOUE** (sortie d'erreur fermée,
        // `EPIPE`) : un journal perdu ne doit pas faire tomber la connexion qui
        // refusait. L'erreur est donc ignorée, sciemment.
        let mut sortie = std::io::stderr().lock();
        for ligne in self.lignes_du_refus(source, refus) {
            let _ = writeln!(sortie, "{ligne}");
        }
    }

    /// Les lignes que [`Self::refus_d_authentification`] écrit, dans l'ordre.
    #[must_use]
    pub fn lignes_du_refus(&self, source: Source, refus: &ams_api::Refus<'_>) -> Vec<String> {
        let maintenant = self.maintenant();
        let decision = self
            .plafond
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observer(source, maintenant);
        let adresse = adresse(source);
        let Decision::Ecrire {
            tus_source,
            tus_global,
        } = decision
        else {
            return Vec::new();
        };
        let mut lignes = Vec::with_capacity(3);
        if tus_global > 0 {
            lignes.push(
                ams_api::Tus {
                    nombre: tus_global,
                    source: None,
                }
                .to_string(),
            );
        }
        if tus_source > 0 {
            lignes.push(
                ams_api::Tus {
                    nombre: tus_source,
                    source: Some(adresse),
                }
                .to_string(),
            );
        }
        lignes.push(refus.ligne(adresse).to_string());
        lignes
    }

    /// Écrit au journal du service la ligne d'un écart de protocole HTTP/2 —
    /// un flux refusé ou malformé, une connexion congédiée — **si le plafond de
    /// sa source le permet**, précédée de ce qu'il a tu.
    ///
    /// # QUI, QUAND, D'OÙ — ET RIEN D'AUTRE
    ///
    /// La date est celle de journald, la source est l'adresse du pair. Le
    /// « qui » n'existe pas encore à cet étage : aucun en-tête n'a été lu, et
    /// c'est voulu. `ecart` ne porte que des valeurs fermées — un numéro de
    /// flux, un code, une cause —, jamais un octet venu du pair : ni chemin, ni
    /// jeton, ni corps.
    ///
    /// # CE QUI PART SUR LE RÉSEAU N'EN DÉPEND PAS
    ///
    /// Comme pour les refus d'authentification : le pair reçoit les mêmes
    /// cadres, que la ligne s'écrive ou non.
    pub fn ecart_de_protocole(&self, source: Source, ecart: &dyn core::fmt::Display) {
        // `eprintln!` panique si l'écriture échoue : voir plus haut.
        let mut sortie = std::io::stderr().lock();
        for ligne in self.lignes_de_l_ecart(source, ecart) {
            let _ = writeln!(sortie, "{ligne}");
        }
    }

    /// Les lignes que [`Self::ecart_de_protocole`] écrit, dans l'ordre.
    #[must_use]
    pub fn lignes_de_l_ecart(&self, source: Source, ecart: &dyn core::fmt::Display) -> Vec<String> {
        let maintenant = self.maintenant();
        let decision = self
            .plafond_h2
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observer(source, maintenant);
        let adresse = adresse(source);
        let Decision::Ecrire {
            tus_source,
            tus_global,
        } = decision
        else {
            return Vec::new();
        };
        let mut lignes = Vec::with_capacity(3);
        if tus_global > 0 {
            lignes.push(format!(
                "{PREFIXE_H2}{tus_global} écart(s) de plus tus (plafond global, ou source \
                 chassée de la table)"
            ));
        }
        if tus_source > 0 {
            lignes.push(format!(
                "{PREFIXE_H2}{tus_source} écart(s) de plus tus pour la source {adresse}"
            ));
        }
        lignes.push(format!("{PREFIXE_H2}{ecart}, source {adresse}"));
        lignes
    }

    /// Combien de sources le journal des refus suit en ce moment — ce qui dit,
    /// sans lire la sortie d'erreur, qu'un refus y est passé.
    #[must_use]
    pub fn sources_des_refus(&self) -> usize {
        self.plafond
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .suivies()
    }

    /// L'instant courant, en millisecondes depuis l'ouverture du garde.
    fn maintenant(&self) -> Instant {
        let ecoule = self.origine.elapsed().as_millis();
        Instant::from_millis(u64::try_from(ecoule).unwrap_or(u64::MAX))
    }

    /// Le verrou, en récupérant d'un empoisonnement.
    ///
    /// Une tâche qui panique en tenant le verrou laisse une table dont les cases
    /// sont, au pire, à demi mises à jour — jamais invalides, puisque ce sont des
    /// entiers et des booléens. Refuser de servir tout le monde parce qu'une
    /// connexion a paniqué serait une panne bien plus grave que la table qu'on
    /// récupère.
    fn verrou(&self) -> std::sync::MutexGuard<'_, Etat> {
        self.etat.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Le début de chaque ligne du journal des écarts HTTP/2.
const PREFIXE_H2: &str = "air-mail-server : API HTTP/2 — ";

/// L'adresse qu'une source désigne, pour l'écrire.
fn adresse(source: Source) -> IpAddr {
    match source {
        Source::V4(octets) => IpAddr::V4(Ipv4Addr::from(octets)),
        Source::V6(octets) => IpAddr::V6(Ipv6Addr::from(octets)),
    }
}

#[cfg(test)]
mod tests {
    use ams_api::{Appareil, Compte, Motif, Refus};
    use ams_guard::{PLAFOND_PAR_SOURCE, Source, Thresholds};
    use ams_proto_http::Method;

    use super::SharedGuard;

    const ICI: Source = Source::V4([203, 0, 113, 9]);

    fn refus(appareil: &str, motif: Motif) -> Refus<'_> {
        Refus {
            method: Method::Post,
            gabarit: ams_api::gabarit(Method::Post, b"/v1/sessions"),
            compte: Compte::Inconnu,
            appareil: Appareil::lire(appareil),
            motif,
        }
    }

    /// **LES ÉCARTS HTTP/2 ONT LEUR PLAFOND, ET IL NE TOUCHE PAS À CELUI DES
    /// REFUS** : trois flux refusés à chaque connexion d'un client pressé ne
    /// doivent pas faire taire le mot de passe essayé qui suit.
    #[test]
    fn les_ecarts_h2_ont_leur_propre_plafond() {
        let garde = SharedGuard::new(16, Thresholds::default());
        let ecart = "flux 3 refusé";
        for _ in 0..PLAFOND_PAR_SOURCE {
            assert_eq!(
                garde.lignes_de_l_ecart(ICI, &ecart),
                ["air-mail-server : API HTTP/2 — flux 3 refusé, source 203.0.113.9"]
            );
        }
        assert!(garde.lignes_de_l_ecart(ICI, &ecart).is_empty(), "plafonné");
        let un = refus("3fa2b4c5d6e7f809", Motif::CompteInconnu);
        assert_eq!(
            garde.lignes_du_refus(ICI, &un).len(),
            1,
            "le journal des refus n'a rien perdu"
        );
    }

    /// **UNE LIGNE PAR REFUS, PUIS LE PLAFOND, PUIS LE COMPTE DE CE QUI A ÉTÉ
    /// TU** — à la fenêtre suivante, que cet essai n'attend pas : il vérifie que
    /// le sixième refus se tait.
    #[test]
    fn le_journal_ecrit_puis_se_tait() {
        let garde = SharedGuard::new(16, Thresholds::default());
        let un = refus("3fa2b4c5d6e7f809", Motif::CompteInconnu);
        for _ in 0..PLAFOND_PAR_SOURCE {
            let lignes = garde.lignes_du_refus(ICI, &un);
            assert_eq!(
                lignes,
                [
                    "air-mail-server : API refus d'authentification — POST /v1/sessions, compte \
                  inconnu, appareil 3fa2b4c5d6e7, motif compte-inconnu, source 203.0.113.9"
                ]
            );
        }
        assert!(garde.lignes_du_refus(ICI, &un).is_empty());
        // Une autre source, IPv6, n'en souffre pas.
        let ailleurs = Source::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let lignes = garde.lignes_du_refus(ailleurs, &un);
        assert_eq!(lignes.len(), 1);
        assert!(lignes[0].ends_with("source 2001:db8::1"), "{lignes:?}");
    }

    /// **CE QUI A ÉTÉ TU SE DIT AVANT LA LIGNE SUIVANTE** : le compte global,
    /// puis celui de la source, puis le refus.
    #[test]
    fn les_tus_precedent_la_ligne() {
        let mut garde = SharedGuard::new(16, Thresholds::default());
        // **UNE MINUTE ET DEMIE PLUS TÔT**, sans l'attendre : l'horloge du garde
        // part de son origine, qu'on recule.
        garde.origine = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(90))
            .expect("l'horloge monotone remonte à 90 s");
        {
            let mut plafond = garde.plafond.lock().expect("verrou");
            let avant = ams_guard::Instant::from_millis(0);
            // Cette source : cinq lignes, puis deux refus tus.
            for _ in 0..PLAFOND_PAR_SOURCE + 2 {
                let _ = plafond.observer(ICI, avant);
            }
            // D'autres sources épuisent le global, et trois refus de plus s'y
            // taisent.
            let reste = ams_guard::PLAFOND_GLOBAL - PLAFOND_PAR_SOURCE + 3;
            for rang in 0..reste {
                let octets = u16::try_from(rang).expect("petit").to_be_bytes();
                let _ = plafond.observer(Source::V4([10, 0, octets[0], octets[1]]), avant);
            }
        }
        let lignes = garde.lignes_du_refus(ICI, &refus("", Motif::Rejeu));
        assert_eq!(
            lignes,
            [
                "air-mail-server : API refus d'authentification — 3 refus de plus tus (plafond \
                 global, ou source chassée de la table)",
                "air-mail-server : API refus d'authentification — 2 refus de plus tus pour la \
                 source 203.0.113.9",
                "air-mail-server : API refus d'authentification — POST /v1/sessions, compte \
                 inconnu, appareil illisible, motif rejeu, source 203.0.113.9",
            ]
        );
    }

    /// **PROPRIÉTÉ : RIEN DE CE QUE LE PAIR A ÉCRIT N'ENTRE AU JOURNAL**, hormis
    /// douze chiffres hexadécimaux de l'identifiant d'appareil.
    #[test]
    fn propriete_aucun_texte_hostile_au_journal() {
        let mut alea = 0xD1B5_4A32_D192_ED03_u64;
        let mut suivant = move || {
            alea ^= alea << 13;
            alea ^= alea >> 7;
            alea ^= alea << 17;
            alea
        };
        const SIGNES: &[char] = &[
            'a', '0', 'f', 'Z', '\n', '\r', '\u{1b}', '"', 'é', '\u{202e}', '%', '/', ' ',
        ];
        for tour in 0..5_000_u32 {
            // Une source neuve par tour, pour ne pas buter sur le plafond.
            let garde = SharedGuard::new(4, Thresholds::default());
            let longueur = usize::try_from(suivant() % 70).unwrap_or(0);
            let hostile: String = (0..longueur)
                .map(|_| SIGNES[usize::try_from(suivant() % 13).unwrap_or(0)])
                .collect();
            let motif = Motif::TOUS[usize::try_from(suivant() % 19).unwrap_or(0)];
            let lignes = garde.lignes_du_refus(ICI, &refus(&hostile, motif));
            assert_eq!(lignes.len(), 1);
            let ligne = &lignes[0];
            assert!(
                ligne
                    .chars()
                    .all(|signe| !signe.is_control() && signe != '\u{202e}'),
                "tour {tour} : {ligne:?}"
            );
            if hostile.chars().count() > ams_api::APPAREIL_HEX {
                assert!(!ligne.contains(hostile.as_str()), "tour {tour}");
            }
        }
    }
}
