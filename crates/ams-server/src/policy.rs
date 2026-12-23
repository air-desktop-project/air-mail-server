//! Qui a le droit de recevoir du courrier ici.

use std::sync::{Condvar, Mutex};

use ams_proto_smtp::Path;
use ams_sasl::Credentials;
use ams_session::{Authenticator, Policy, RecipientVerdict};

/// Combien de vérifications Argon2id peuvent avoir lieu EN MÊME TEMPS.
///
/// # Ce chiffre est une borne de mémoire, pas un réglage de confort
///
/// Une vérification coûte 19 Mio et quelques dizaines de millisecondes. C'est
/// **le but** : voilà ce qui rend une attaque par dictionnaire coûteuse. C'est
/// aussi une amplification offerte à qui envoie des `AUTH` — quelques octets sur
/// le fil deviennent 19 Mio chez nous.
///
/// Sans borne, deux cent cinquante-six connexions simultanées demanderaient
/// **cinq gibioctets**. Avec quatre, le pire cas tient dans 76 Mio, et les
/// tentatives excédentaires attendent leur tour sur un fil bloquant plutôt que
/// d'étouffer le serveur.
///
/// Quatre, et pas plus : au-delà, on n'accélère plus rien qu'une attaque.
const VERIFICATIONS_SIMULTANEES: usize = 4;

/// Un compteur de places, bloquant.
///
/// # Pourquoi un verrou de la bibliothèque standard dans un serveur asynchrone
///
/// Parce qu'on l'attend **sous `block_in_place`**, c'est-à-dire sur un fil que
/// tokio a déjà sorti de son ordonnanceur. Un sémaphore asynchrone ne servirait
/// à rien ici : la vérification qui suit est bloquante de toute façon, et c'est
/// justement pour cela qu'elle a quitté le fil de l'ordonnanceur.
pub struct Places {
    libres: Mutex<usize>,
    liberee: Condvar,
}

impl Places {
    pub fn new(total: usize) -> Self {
        Self {
            libres: Mutex::new(total),
            liberee: Condvar::new(),
        }
    }

    /// Attend une place, l'occupe, et la rend à la fin du bloc.
    pub fn occuper<T>(&self, travail: impl FnOnce() -> T) -> T {
        {
            let mut libres = self
                .libres
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while *libres == 0 {
                libres = self
                    .liberee
                    .wait(libres)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            *libres = libres.saturating_sub(1);
        }
        let resultat = travail();
        {
            let mut libres = self
                .libres
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *libres = libres.saturating_add(1);
        }
        self.liberee.notify_one();
        resultat
    }
}

/// N'accepte que les adresses qu'un compte déclare.
///
/// # Elle n'implémente PAS `Debug`, et c'est voulu
///
/// Elle porte les empreintes des comptes. Un `{:?}` dans une trace les
/// déposerait dans un journal, un rapport d'incident, un ticket. Le plus sûr
/// est qu'il n'y ait rien à imprimer.
///
/// # C'est ici que le relais ouvert se ferme, aussi
///
/// C6 l'exclut, et `ams-session` refuse de se construire sans politique
/// justement pour qu'on ne puisse pas l'oublier. Celle-ci répond `RelayDenied`
/// pour tout ce qui n'est pas hébergé — **y compris quand la liste est vide**,
/// auquel cas le serveur n'accepte de courrier pour personne. C'est le seul
/// défaut qui ne relaie rien.
///
/// # ET LE RELAIS QUI S'OUVRE, LUI, EXIGE DEUX CHOSES
///
/// Depuis que la file de réémission existe, une adresse qui n'est pas d'ici peut
/// être acceptée. Il faut pour cela que **l'exploitant l'ait demandé**
/// ([`BoitesConnues::qui_relaie`]) ET que **ce pair-ci se soit authentifié**.
///
/// L'une sans l'autre est un relais ouvert : sans le drapeau, on émettrait sans
/// que personne l'ait décidé ; sans l'authentification, on émettrait pour
/// n'importe qui. La conjonction est écrite à UN SEUL endroit — deux
/// vérifications à deux endroits finissent par ne plus dire la même chose.
pub struct BoitesConnues {
    comptes: std::sync::Arc<crate::comptes::Comptes>,
    /// Les vérificateurs SCRAM, si l'exploitant les a demandés.
    ///
    /// `None` est le cas ordinaire : sans `--scram-key` et `--scram`, ce
    /// serveur n'annonce pas le mécanisme et ne le sert pas.
    scram: Option<std::sync::Arc<crate::scram::Verificateurs>>,
    /// Les mots de passe applicatifs, quand la configuration en nomme le
    /// magasin. `None` : seul le mot de passe principal ouvre.
    applicatifs: Option<std::sync::Arc<crate::applicatifs::Applicatifs>>,
    /// Le journal d'audit, où SMTP, IMAP et POP3 écrivent leurs ouvertures et
    /// leurs refus (0.2.38). `None` : rien ne s'écrit.
    audit: Option<std::sync::Arc<crate::audit::Audit>>,
    /// Les adresses permises par compte. `None` : aucun n'est restreint.
    acces: Option<std::sync::Arc<crate::acces::Acces>>,
    /// L'adresse du postmaster de ce serveur, composée une fois.
    postmaster: String,
    /// Les domaines que ce serveur DÉCLARE servir, en minuscules.
    ///
    /// # CE N'EST PAS UNE LISTE D'ACCEPTATION, C'EST UNE LISTE DE RESPONSABILITÉ
    ///
    /// Ce qui accepte reste le magasin de comptes, adresse par adresse. Cette
    /// liste-ci ne sert qu'à savoir COMMENT REFUSER : une adresse d'un domaine
    /// qu'on héberge et qui ne route nulle part est une boîte qui n'existe pas
    /// (`5.1.1`) ; une adresse d'ailleurs est un relais qu'on nie (`5.7.1`).
    ///
    /// La différence n'est pas cosmétique. Le rebond qui remonte à un être
    /// humain porte l'un ou l'autre : « cette personne n'est pas ici », qui
    /// invite à vérifier l'adresse, ou « vous n'avez pas le droit d'envoyer
    /// ici », qui envoie chercher une autorisation qui n'a jamais manqué.
    heberges: std::vec::Vec<String>,
    places: Places,
    /// L'exploitant a-t-il demandé qu'on émette ? Voir
    /// [`BoitesConnues::qui_relaie`].
    relaie: bool,
}

impl BoitesConnues {
    /// Construit la politique.
    ///
    /// `postmaster` est l'adresse que `<Postmaster>` désigne — composée par
    /// l'appelant, qui connaît le domaine annoncé.
    #[must_use]
    pub fn new(
        comptes: std::sync::Arc<crate::comptes::Comptes>,
        postmaster: String,
        heberges: &[String],
    ) -> Self {
        Self {
            comptes,
            // **ON N'OUVRE PAS SCRAM DANS LE CONSTRUCTEUR.** Un argument de plus
            // se passe à l'envers sans que le compilateur bronche, et celui-ci
            // décide d'un mécanisme d'authentification. `avec_scram` le pose.
            scram: None,
            // Pas de mots de passe applicatifs tant qu'on ne les donne pas :
            // voir `avec_applicatifs`.
            applicatifs: None,
            audit: None,
            acces: None,
            postmaster,
            // **EN MINUSCULES UNE FOIS**, plutôt qu'à chaque `RCPT` : un nom de
            // domaine se compare sans égard à la casse (RFC 5321 §2.4), et le
            // faire à la volée referait le même travail pour chaque
            // destinataire de chaque message.
            heberges: heberges.iter().map(|nom| nom.to_lowercase()).collect(),
            places: Places::new(VERIFICATIONS_SIMULTANEES),
            // ON N'ÉMET PAS, SAUF DEMANDE EXPRESSE. Le constructeur ne prend pas
            // ce drapeau : un argument booléen de plus se passe à l'envers sans
            // que le compilateur bronche, et celui-ci ouvre un relais.
            relaie: false,
        }
    }

    /// Ouvre l'émission vers l'extérieur, POUR LES COMPTES AUTHENTIFIÉS.
    ///
    /// # C'EST LA SEULE FAÇON D'OUVRIR CE RELAIS, ET ELLE SE VOIT
    ///
    /// Une politique se construit fermée. L'ouvrir demande d'appeler ceci, ce qui
    /// laisse une ligne à lire dans le démarrage du serveur — là où un champ posé
    /// dans un constructeur à sept arguments se serait glissé sans qu'on le
    /// remarque.
    ///
    /// **Elle n'ouvre rien à un pair anonyme** : `accepts_recipient` exige les
    /// deux, le drapeau ET l'authentification.
    #[must_use]
    pub fn qui_relaie(mut self) -> Self {
        self.relaie = true;
        self
    }

    /// Ce serveur se déclare-t-il responsable de ce domaine ?
    ///
    /// **La comparaison porte sur le domaine SEUL**, celui qui suit la dernière
    /// arobase. Une adresse sans arobase n'a pas de domaine, et n'est donc
    /// hébergée nulle part — la session l'a déjà refusée, et ce chemin est la
    /// ceinture de cette bretelle.
    fn est_heberge(&self, adresse: &str) -> bool {
        let Some((_, domaine)) = adresse.rsplit_once('@') else {
            return false;
        };
        self.heberges
            .iter()
            .any(|connu| connu.eq_ignore_ascii_case(domaine))
    }

    /// Y a-t-il des comptes ?
    ///
    /// **Ce n'est PAS « `AUTH` est-il annoncé »** : l'annonce demande aussi du
    /// chiffrement, et c'est l'appelant qui compose les deux. Le nom précédent
    /// disait `authentifie`, et le message de démarrage annonçait `AUTH PLAIN
    /// offert` sur un serveur en clair qui ne l'offrait pas.
    #[must_use]
    pub fn a_des_comptes(&self) -> bool {
        !self.comptes.vue().is_empty()
    }
}

impl BoitesConnues {
    /// Donne à cette politique de quoi conduire SCRAM.
    ///
    /// Tant qu'on ne l'appelle pas, `scram_first` rend `None` et la session
    /// n'annonce que `PLAIN`.
    pub fn avec_scram(
        mut self,
        verificateurs: std::sync::Arc<crate::scram::Verificateurs>,
    ) -> Self {
        self.scram = Some(verificateurs);
        self
    }

    /// Lui donne le journal d'audit.
    #[must_use]
    pub fn avec_audit(mut self, audit: std::sync::Arc<crate::audit::Audit>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Lui donne les adresses permises.
    #[must_use]
    pub fn avec_acces(mut self, acces: std::sync::Arc<crate::acces::Acces>) -> Self {
        self.acces = Some(acces);
        self
    }

    /// Cette identité, qui vient de se prouver, entre-t-elle d'ici ? Le refus
    /// est journalisé.
    ///
    /// **LE PAIR N'EN VOIT RIEN** : même réponse qu'un mauvais mot de passe, et
    /// même travail — la même ligne au journal, la même file d'audit.
    ///
    /// **LA RÈGLE SE CHERCHE SOUS LE COMPTE RÉSOLU**, celui que la preuve a
    /// ouvert ; le nom tapé ne sert plus qu'à la ligne du journal.
    fn entre_d_ici(&self, comptes: &[ams_auth::Account], mecanisme: &str, identite: &[u8]) -> bool {
        use crate::acces::Issue;
        let Some(acces) = self.acces.as_ref() else {
            return true;
        };
        let pair = ams_loop_tokio::current_peer();
        let issue = acces.decider(
            self.audit.as_deref(),
            comptes,
            designe(comptes, identite).map_or(identite, |compte| compte.login.as_bytes()),
            pair.map(|(source, _)| source),
            pair.map_or("inconnue", |(_, porte)| porte.name()),
        );
        match issue {
            Issue::Passe => return true,
            Issue::Adresse => self.dire_le_refus(mecanisme, identite),
            Issue::Illisible => {
                self.dire_le_refus(mecanisme, identite);
                self.temoigner_du_refus(identite, pair);
            }
        }
        false
    }

    /// Donne à cette politique les mots de passe applicatifs.
    ///
    /// Tant qu'on ne l'appelle pas, seul le mot de passe principal ouvre.
    #[must_use]
    pub fn avec_applicatifs(
        mut self,
        applicatifs: std::sync::Arc<crate::applicatifs::Applicatifs>,
    ) -> Self {
        self.applicatifs = Some(applicatifs);
        self
    }
}

/// Le pair d'une connexion de courrier, tel que la boucle le pose — voir
/// `ams_loop_tokio::current_peer`. `None` hors d'une connexion : rien ne
/// s'écrit alors à l'audit.
type Pair = Option<(ams_guard::Source, ams_loop_tokio::Porte)>;

impl BoitesConnues {
    /// Note au journal d'audit qu'une session de courrier s'est ouverte pour ce
    /// compte (0.2.38) — au plus une fois par heure pour ce compte, ce
    /// protocole, cette adresse et ce mot de passe.
    ///
    /// L'adresse et le protocole viennent de la boucle (voir
    /// `ams_loop_tokio::current_peer`) : la politique est partagée, et ne sait
    /// pas qui appelle. Hors d'une connexion, rien ne s'écrit.
    fn temoigner_de_l_ouverture(&self, identite: &[u8], applicatif: Option<&str>, pair: Pair) {
        let (Some(audit), Some((source, porte))) = (self.audit.as_ref(), pair) else {
            return;
        };
        let Some(login) = self.compte_designe(identite) else {
            return;
        };
        audit.noter_au_plus(
            &login,
            crate::audit::Evenement::ConnexionCourrier {
                porte: porte.name(),
                applicatif,
            },
            Some(&crate::api::texte_de_source(source)),
            crate::maintenant(),
            3_600,
        );
    }

    /// Note au journal d'audit un refus pour ce compte — au plus une fois par
    /// minute pour ce compte, ce protocole et cette adresse.
    ///
    /// **UN IDENTIFIANT QUI NE DÉSIGNE AUCUN COMPTE NE S'ÉCRIT PAS** : ce
    /// serait écrire ce qu'un inconnu a tapé — parfois son mot de passe, tapé
    /// dans le mauvais champ.
    fn temoigner_du_refus(&self, identite: &[u8], pair: Pair) {
        let (Some(audit), Some((source, porte))) = (self.audit.as_ref(), pair) else {
            return;
        };
        let Some(login) = self.compte_designe(identite) else {
            return;
        };
        audit.noter_au_plus(
            &login,
            crate::audit::Evenement::Refus {
                porte: porte.name(),
            },
            Some(&crate::api::texte_de_source(source)),
            crate::maintenant(),
            60,
        );
    }

    /// Note au journal d'audit l'abandon d'un échange SCRAM après une preuve
    /// juste — au plus une fois par minute pour ce compte, ce protocole et
    /// cette adresse, comme un refus.
    ///
    /// Même règle que [`Self::temoigner_du_refus`] : une identité qui ne
    /// désigne aucun compte ne s'écrit pas.
    fn temoigner_de_l_abandon(&self, identite: &[u8], pair: Pair) {
        let (Some(audit), Some((source, porte))) = (self.audit.as_ref(), pair) else {
            return;
        };
        let Some(login) = self.compte_designe(identite) else {
            return;
        };
        audit.noter_au_plus(
            &login,
            crate::audit::Evenement::Abandon {
                porte: porte.name(),
            },
            Some(&crate::api::texte_de_source(source)),
            crate::maintenant(),
            60,
        );
    }

    /// Le compte que cette identité désigne — son nom, ou l'une de ses
    /// adresses —, s'il existe.
    fn compte_designe(&self, identite: &[u8]) -> Option<String> {
        designe(&self.comptes.vue(), identite).map(|compte| compte.login.clone())
    }

    /// Dit au journal qu'une authentification est refusée.
    ///
    /// # POURQUOI CETTE LIGNE EXISTE
    ///
    /// Le 2026-09-27, Apple Mail n'envoyait plus rien pour un compte : son mot
    /// de passe SMTP était resté celui d'avant la bascule. Le journal ne disait
    /// que « sans authentification, aucun message » — rien d'un REFUS, rien de
    /// l'identifiant —, et il a fallu lire les journaux du client pour trouver
    /// le `535`. Cette ligne le dit côté serveur.
    ///
    /// # L'IDENTIFIANT NE S'ÉCRIT QUE S'IL DÉSIGNE UN COMPTE
    ///
    /// Le journal ne recopie pas ce qu'un inconnu a tapé (voir
    /// `ams_loop_tokio::journal`) : un octet de contrôle y fabriquerait une
    /// fausse ligne, et surtout, **qui tape son mot de passe dans le champ de
    /// l'identifiant le verrait écrit en clair dans `journald`**. Un identifiant
    /// qui désigne un compte — son nom, ou l'une de ses adresses — n'est pas un
    /// secret, et il est écrit sous sa forme connue ; tout autre se dit
    /// « identifiant inconnu ». Le mot de passe, jamais.
    fn dire_le_refus(&self, mecanisme: &str, identite: &[u8]) {
        eprintln!("{}", self.texte_de_l_issue(mecanisme, identite, "refusée"));
    }

    /// La ligne que le journal du service écrit sur l'issue d'une
    /// authentification — `quoi` est un texte FIXE du serveur (« refusée »,
    /// « abandonnée après une preuve juste »), jamais une donnée du pair.
    ///
    /// Même règle que [`Self::dire_le_refus`] : l'identifiant ne s'écrit que
    /// s'il désigne un compte.
    fn texte_de_l_issue(&self, mecanisme: &str, identite: &[u8], quoi: &str) -> String {
        let vue = self.comptes.vue();
        let connu = vue
            .iter()
            .find(|compte| compte.login.as_bytes() == identite)
            .map(|compte| (compte.login.clone(), compte.login.clone()))
            .or_else(|| {
                let compte = ams_auth::route(&vue, identite)?;
                let adresse = compte
                    .addresses
                    .iter()
                    .find(|adresse| adresse.as_bytes().eq_ignore_ascii_case(identite))?;
                Some((adresse.clone(), compte.login.clone()))
            });
        match connu {
            Some((ecrit, login)) if ecrit == login => {
                format!("air-mail-server : AUTH{mecanisme} {quoi} pour `{login}`")
            }
            Some((ecrit, login)) => {
                format!(
                    "air-mail-server : AUTH{mecanisme} {quoi} pour `{ecrit}` (compte `{login}`)"
                )
            }
            None => format!("air-mail-server : AUTH{mecanisme} {quoi} — identifiant inconnu"),
        }
    }

    /// Le témoignage d'un échange SCRAM dont la preuve était juste, pour ce
    /// pair — voir [`Authenticator::scram_conclu`], qui l'appelle avec le pair
    /// de la connexion en cours. Rend la ligne du journal du service, s'il y en
    /// a une : une ouverture n'y écrit rien, elle n'est qu'à l'audit.
    ///
    /// **LE PAIR EST UN ARGUMENT** pour que l'audit s'éprouve sans connexion :
    /// la variable de tâche que la boucle pose n'est pas accessible d'ici.
    fn conclure_scram(
        &self,
        bare: &[u8],
        issue: ams_session::IssueScram,
        pair: Pair,
    ) -> Option<String> {
        let mut nom = [0_u8; 128];
        let taille = ams_sasl::desechapper(nom_du_bare(bare), &mut nom).ok()?;
        let login = nom.get(..taille)?;
        match issue {
            ams_session::IssueScram::Ouverte => {
                self.temoigner_de_l_ouverture(login, None, pair);
                None
            }
            ams_session::IssueScram::Refusee => {
                self.temoigner_du_refus(login, pair);
                Some(self.texte_de_l_issue(" SCRAM", login, "refusée"))
            }
            ams_session::IssueScram::Abandonnee => {
                self.temoigner_de_l_abandon(login, pair);
                Some(self.texte_de_l_issue(" SCRAM", login, "abandonnée après une preuve juste"))
            }
        }
    }
}

impl Authenticator for BoitesConnues {
    fn available(&self) -> bool {
        self.acces.as_ref().is_none_or(|acces| acces.disponible())
    }

    /// # Deux précautions, et aucune n'est facultative
    ///
    /// 1. **`block_in_place`** : Argon2id est délibérément lent. L'exécuter sur
    ///    un fil de l'ordonnanceur y bloquerait toutes les autres connexions
    ///    pendant des dizaines de millisecondes. `block_in_place` sort le fil
    ///    courant de l'ordonnanceur, qui en promeut un autre — c'est déjà ce que
    ///    la remise Maildir fait pour ses `fsync`.
    /// 2. **Une borne sur le nombre de vérifications simultanées** : sans elle,
    ///    chaque connexion pourrait réclamer 19 Mio en même temps. Voir
    ///    [`VERIFICATIONS_SIMULTANEES`].
    ///
    /// Le reste — le compte inconnu qui coûte le même temps, l'identité
    /// d'autorisation étrangère qu'on refuse — vit dans `ams-auth`, qui est
    /// couvert à 100 %.
    ///
    /// # ET UN MOT DE PASSE APPLICATIF OUVRE AUSSI, PAR CE CHEMIN SEUL
    ///
    /// C'est ici, et nulle part ailleurs, qu'un mot de passe applicatif est
    /// admis : SMTP, IMAP et POP3 passent par cette méthode, l'API REST non.
    /// Quand il a servi, sa date de dernière utilisation se note — à l'heure
    /// près, et sans jamais refuser la session si le disque ne suit pas.
    fn authenticate(&self, credentials: &Credentials<'_>) -> bool {
        // **UNE SEULE VUE DES COMPTES** pour la preuve et pour l'adresse : deux
        // vues pourraient désigner deux comptes par le même nom.
        let comptes = self.comptes.vue();
        let ouverture = tokio::task::block_in_place(|| {
            self.places.occuper(|| match self.applicatifs.as_ref() {
                Some(applicatifs) => {
                    ams_auth::authenticate_all(&comptes, &applicatifs.vue(), credentials)
                }
                None => match ams_auth::authenticate(&comptes, credentials) {
                    true => ams_auth::Ouverture::Principal,
                    false => ams_auth::Ouverture::Refusee,
                },
            })
        });
        let identite = credentials.authentication_identity;
        match ouverture {
            ams_auth::Ouverture::Refusee => {
                self.dire_le_refus("", identite);
                self.temoigner_du_refus(identite, ams_loop_tokio::current_peer());
                false
            }
            _ if !self.entre_d_ici(&comptes, "", identite) => false,
            ams_auth::Ouverture::Principal => {
                self.temoigner_de_l_ouverture(identite, None, ams_loop_tokio::current_peer());
                true
            }
            ams_auth::Ouverture::Applicatif(id) => {
                if let Some(applicatifs) = self.applicatifs.as_ref() {
                    applicatifs.noter_l_usage(&id, crate::maintenant());
                }
                self.temoigner_de_l_ouverture(identite, Some(&id), ams_loop_tokio::current_peer());
                true
            }
        }
    }

    /// Le `server-first`, avec un nonce tiré du noyau.
    ///
    /// # POURQUOI LE NONCE EST TIRÉ ICI
    ///
    /// La session ne sait pas tirer au sort : le hasard est une entrée-sortie,
    /// et C1 le garde hors des machines à états. C'est donc la politique, qui
    /// vit du côté du système, qui le fournit — comme elle fournit déjà le
    /// magasin.
    ///
    /// **UN NONCE PAR ÉCHANGE, ET JAMAIS DEUX FOIS LE MÊME.** §5.1 de RFC 5802 :
    /// c'est lui qui empêche de rejouer une preuve écoutée. Vingt-quatre octets
    /// tirés d'`/dev/urandom`, encodés en base64 — le `r=` ne tolère ni virgule
    /// ni octet non imprimable.
    fn scram_first(
        &self,
        client_first: &[u8],
        sortie: &mut [u8],
    ) -> Option<ams_session::ScramFirst> {
        let verificateurs = self.scram.as_ref()?;
        let lu = ams_sasl::parse_client_first(client_first).ok()?;
        // Le nom arrive échappé (`=2C`, `=3D`) : on le rend tel qu'il se compare
        // aux noms de comptes, qui ne portent ni virgule ni égal.
        let mut nom = [0_u8; 128];
        let taille = ams_sasl::desechapper(lu.username, &mut nom).ok()?;
        let login = nom.get(..taille)?;

        let mut graine = [0_u8; 24];
        {
            use std::io::Read as _;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut source| source.read_exact(&mut graine))
                .ok()?;
        }
        let mut encode = [0_u8; 64];
        let nonce = ams_mime::encode_base64_line(&graine, &mut encode).ok()?;

        let comptes = self.comptes.vue();
        let sel_de = nom_du_sel(&comptes, login);
        let ecrits = verificateurs.server_first(
            &sel_de,
            comptes
                .iter()
                .find(|connu| connu.login.as_bytes() == sel_de.as_slice())
                .map(|connu| connu.hash.as_str()),
            lu.nonce,
            nonce,
            sortie,
        )?;
        // Le rang où commence le `client-first-bare` : la session le retiendra
        // sans le recopier.
        let debut_bare = client_first.len().checked_sub(lu.bare.len())?;
        Some(ams_session::ScramFirst {
            ecrits,
            debut_bare,
            gs2: lu.gs2,
        })
    }

    fn scram_final(
        &self,
        bare: &[u8],
        first: &[u8],
        client_final: &[u8],
        sortie: &mut [u8],
    ) -> Option<usize> {
        let verificateurs = self.scram.as_ref()?;
        let mut liaison = [0_u8; ams_sasl::MESSAGE_MAX];
        let lu = ams_sasl::parse_client_final(client_final, &mut liaison).ok()?;

        // **LE NONCE DOIT ÊTRE CELUI QU'ON A ENVOYÉ.** §5.1 : sans ce contrôle,
        // une preuve calculée sur un autre `server-first` passerait — c'est
        // exactement ce que le nonce existe pour empêcher.
        let attendu = first
            .get(2..)
            .and_then(|reste| reste.split(|octet| *octet == b',').next())?;
        if !ams_sasl::egales(lu.nonce, attendu) {
            return None;
        }

        // Le `AuthMessage` de §3 : les trois parts, séparées par des virgules.
        let mut message = [0_u8; ams_sasl::MESSAGE_MAX];
        let mut ecrits = 0_usize;
        for part in [bare, b",", first, b",", lu.sans_preuve] {
            let fin = ecrits.checked_add(part.len())?;
            message.get_mut(ecrits..fin)?.copy_from_slice(part);
            ecrits = fin;
        }

        let mut nom = [0_u8; 128];
        let taille = ams_sasl::desechapper(nom_du_bare(bare), &mut nom).ok()?;
        let login = nom.get(..taille)?;
        // **LE COMPTE SE RÉSOUT UNE FOIS**, et sert à la preuve, à la règle
        // d'adresses et au journal. Sans compte, rien ne s'ouvre.
        let comptes = self.comptes.vue();
        let compte = designe(&comptes, login);
        let issue = verificateurs.server_final(
            compte.map_or(login, |compte| compte.login.as_bytes()),
            compte.map(|compte| compte.hash.as_str()),
            message.get(..ecrits)?,
            &lu.proof,
            sortie,
        );
        match issue {
            None => {
                self.dire_le_refus(" SCRAM", login);
                self.temoigner_du_refus(login, ams_loop_tokio::current_peer());
            }
            Some(_) if !self.entre_d_ici(&comptes, " SCRAM", login) => return None,
            // **PAS DE TÉMOIGNAGE ICI** : une preuve juste n'ouvre pas encore
            // la session en SMTP, où le `server-final` attend son acquittement
            // (RFC 4954 §4). C'est `scram_conclu` qui le dit, une fois, quelle
            // que soit la suite : ouverture, refus ou abandon.
            Some(_) => {}
        }
        issue
    }

    /// Le témoignage d'un échange SCRAM dont la preuve était juste : ouverture,
    /// refus de l'acquittement, ou abandon avant lui.
    ///
    /// **LE MÊME NOM QUE `scram_final`** — le `client-first-bare` désechappé —,
    /// donc le même compte au journal et à l'audit.
    ///
    /// **L'ABANDON A SA PROPRE ENTRÉE** (`auth.abandoned`), et non celle d'un
    /// refus : le secret présenté était juste, et le titulaire doit pouvoir
    /// distinguer « quelqu'un s'est trompé » de « quelqu'un a vérifié mon mot
    /// de passe, et s'est retiré ». Regroupée à la minute comme un refus : une
    /// rafale se voit sans écrire chaque essai.
    fn scram_conclu(&self, bare: &[u8], issue: ams_session::IssueScram) {
        if let Some(ligne) = self.conclure_scram(bare, issue, ams_loop_tokio::current_peer()) {
            // `writeln!` et non `eprintln!` : appelée aussi depuis le `Drop` de la session,
            // une écriture impossible sur stderr (EPIPE) ne doit pas paniquer — une seconde
            // panique pendant un déroulement ferait avorter tout le serveur.
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "{ligne}");
        }
    }

    /// Le nom du compte que cette identité désigne.
    ///
    /// Un pair peut s'authentifier sous son nom nu ou sous n'importe laquelle
    /// de ses adresses (voir `ams_auth::authenticate`) ; c'est le NOM qui
    /// désigne sa boîte. Sans cette traduction, `jean@narro.ch` relèverait un
    /// répertoire `jean@narro.ch` vide, à côté de `jean`.
    ///
    /// Une identité inconnue se recopie telle quelle : cette méthode n'est
    /// appelée qu'après un succès, et ne décide de rien.
    fn canonical_login(&self, identity: &[u8], sortie: &mut [u8]) -> usize {
        let comptes = self.comptes.vue();
        let nom = designe(&comptes, identity).map_or(identity, |compte| compte.login.as_bytes());
        let longueur = nom.len().min(sortie.len());
        sortie
            .get_mut(..longueur)
            .unwrap_or_default()
            .copy_from_slice(nom.get(..longueur).unwrap_or_default());
        longueur
    }
}

/// Le compte que cette identité désigne : son nom, ou l'une de ses adresses.
///
/// **LE MÊME CHOIX QU'`ams_auth::authenticate`**, le premier qui réponde : la
/// preuve, la règle d'adresses, la boîte et le journal parlent d'un seul compte.
pub(crate) fn designe<'a>(
    comptes: &'a [ams_auth::Account],
    identite: &[u8],
) -> Option<&'a ams_auth::Account> {
    comptes
        .iter()
        .find(|compte| ams_auth::est_ce_compte(compte, identite))
}

/// Le nom sous lequel chercher, ou fabriquer, le sel que SCRAM rend.
///
/// # LE SEL NE DOIT PAS DIRE SI LE COMPTE EXISTE
///
/// `jean` et `jean@example.com` désignent un même compte, donc rendent un même
/// sel. Pour un inconnu, deux sels factices différents diraient l'inverse, et la
/// comparaison suffirait à distinguer les comptes. Ce qui ne désigne aucun
/// compte répond donc **comme sa partie locale**, la sienne s'il n'a pas de
/// domaine : le sel du compte qui porte ce nom, ou une adresse de cette partie
/// locale, ou le sel factice de ce nom. Cela n'ouvre rien pour autant :
/// `scram_final` exige un compte désigné.
///
/// # CE QUE LE SEL DIT TOUT DE MÊME
///
/// Deux adresses d'UN compte rendent UN sel, quand leurs parties locales
/// diffèrent ; deux inconnues en rendraient deux. Qui les essaie toutes deux
/// apprend donc qu'elles vont au même compte. C'est inhérent à SCRAM : le client
/// dérive sa preuve du sel du compte, quelle que soit l'adresse tapée.
fn nom_du_sel(comptes: &[ams_auth::Account], identite: &[u8]) -> std::vec::Vec<u8> {
    let locale = partie_locale(identite);
    designe(comptes, identite)
        .or_else(|| {
            comptes
                .iter()
                .find(|compte| compte.login.as_bytes().eq_ignore_ascii_case(locale))
        })
        .or_else(|| {
            comptes.iter().find(|compte| {
                compte
                    .addresses
                    .iter()
                    .any(|adresse| partie_locale(adresse.as_bytes()).eq_ignore_ascii_case(locale))
            })
        })
        .map_or_else(
            || locale.to_ascii_lowercase(),
            |compte| compte.login.as_bytes().to_vec(),
        )
}

/// Ce qui précède le dernier `@`, ou tout s'il n'y en a pas.
fn partie_locale(identite: &[u8]) -> &[u8] {
    match identite.iter().rposition(|octet| *octet == b'@') {
        Some(arobase) => identite.get(..arobase).unwrap_or_default(),
        None => identite,
    }
}

/// Le `n=` d'un `client-first-bare`, encore échappé.
fn nom_du_bare(bare: &[u8]) -> &[u8] {
    let apres = bare
        .get(..2)
        .filter(|debut| *debut == b"n=")
        .and_then(|_| bare.get(2..))
        .unwrap_or_default();
    match apres.iter().position(|octet| *octet == b',') {
        Some(rang) => apres.get(..rang).unwrap_or_default(),
        None => apres,
    }
}

impl Policy for BoitesConnues {
    /// # Ce n'est plus « le domaine est-il hébergé », mais « la boîte
    /// existe-t-elle »
    ///
    /// Accepter tout ce qui arrive dans un domaine hébergé faisait de ce serveur
    /// un **fourre-tout** : `n.importe.qui@example.com` était accepté, écrit sur
    /// le disque, et jamais lu par personne. C'est ainsi qu'on remplit un disque
    /// avec du courrier que rien n'attend.
    ///
    /// La liste des domaines hébergés n'a pas disparu : elle est vérifiée **au
    /// démarrage**, où chaque adresse de compte doit s'y rattacher. Ce qui était
    /// une seconde règle d'acceptation est devenu une déclaration contrôlée une
    /// fois, ce qui est exactement ce qu'elle voulait dire.
    fn accepts_recipient(&self, forward_path: &Path<'_>, submitter: bool) -> RecipientVerdict {
        let adresse = match forward_path {
            // RFC 5321 §4.1.1.3 : `<Postmaster>` sans domaine désigne le
            // postmaster de CE serveur. L'adresse composée vient de l'appelant,
            // qui la compose une fois — la session en fait autant de son côté
            // pour la remise, et les deux doivent dire la même chose.
            Path::Postmaster => self.postmaster.clone(),
            Path::Mailbox(boite) => format!(
                "{}@{}",
                String::from_utf8_lossy(boite.local_part().as_bytes()),
                String::from_utf8_lossy(boite.domain().as_bytes())
            ),
            // `<>` n'est pas un destinataire ; la session le refuse déjà, et ce
            // bras est la ceinture de cette bretelle.
            Path::Null => return RecipientVerdict::RejectPermanent,
        };

        if ams_auth::route(&self.comptes.vue(), adresse.as_bytes()).is_some() {
            return RecipientVerdict::Accept;
        }
        // **LES DEUX CONDITIONS, ET PAS UNE SEULE.** Le drapeau dit que cet
        // exploitant a demandé à émettre ; l'authentification dit que ce pair-ci
        // en a le droit. L'une sans l'autre est un relais ouvert : sans le
        // drapeau, on émettrait sans que personne l'ait décidé ; sans
        // l'authentification, on émettrait pour n'importe qui.
        //
        // Le `&&` est écrit ici, à un seul endroit, et c'est voulu : deux
        // vérifications à deux endroits finissent par ne plus dire la même chose.
        if self.relaie && submitter {
            return RecipientVerdict::Accept;
        }
        // **DEUX REFUS, ET ILS NE DISENT PAS LA MÊME CHOSE.** Les deux rendent
        // `550`, mais l'état étendu diffère — et c'est lui que le rapport de
        // non-remise porte jusqu'à un être humain.
        //
        // Ce bras rendait `RelayDenied` pour TOUT, y compris pour une adresse
        // d'un domaine qu'on héberge. Le pair recevait alors « Relay access
        // denied » (`5.7.1`) pour `inconnu@essai.test` : « vous n'avez pas le
        // droit d'envoyer ici », quand la vérité est « cette personne n'est pas
        // ici ». L'expéditeur cherchait une autorisation qui ne lui a jamais
        // manqué, au lieu de relire l'adresse.
        match self.est_heberge(&adresse) {
            true => RecipientVerdict::RejectPermanent,
            false => RecipientVerdict::RelayDenied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BoitesConnues, nom_du_sel};
    use ams_auth::{Account, DUMMY_HASH};
    use ams_proto_smtp::{Command, Limits, Path};
    use ams_session::{Policy, RecipientVerdict};
    use std::sync::Arc;

    /// Le chemin d'un `RCPT TO:` réel, décodé par le codec.
    fn destinataire(ligne: &[u8]) -> Path<'_> {
        match Command::parse(ligne, &Limits::DEFAULT).expect("recevable") {
            Command::Rcpt { forward_path, .. } => forward_path,
            autre => panic!("attendu `RCPT`, obtenu {autre:?}"),
        }
    }

    /// **LE SEL NE DIT PAS SI LE COMPTE EXISTE** : un nom et la même partie
    /// locale sous un domaine rendent le même sel, que le compte existe ou non.
    #[test]
    fn un_nom_et_son_adresse_rendent_le_meme_sel_connu_ou_non() {
        let comptes = [Account {
            login: String::from("jean"),
            hash: String::from(DUMMY_HASH),
            addresses: vec![
                String::from("jean@example.com"),
                String::from("contact@example.com"),
            ],
        }];
        for (tape, attendu) in [
            ("jean", "jean"),
            ("jean@example.com", "jean"),
            ("JEAN@EXAMPLE.COM", "jean"),
            ("Jean@ailleurs.example", "jean"),
            ("contact@example.com", "jean"),
            // Le nom nu d'une adresse répond comme elle.
            ("contact", "jean"),
            ("Contact", "jean"),
            ("contact@ailleurs.example", "jean"),
            ("JEAN", "jean"),
            ("Paul", "paul"),
            ("paul", "paul"),
            ("paul@example.com", "paul"),
            ("Paul@Example.com", "paul"),
        ] {
            assert_eq!(nom_du_sel(&comptes, tape.as_bytes()), attendu.as_bytes());
        }
    }

    fn politique(adresses: &[&str]) -> BoitesConnues {
        let comptes = if adresses.is_empty() {
            Vec::new()
        } else {
            vec![Account {
                login: String::from("jean"),
                hash: String::from(DUMMY_HASH),
                addresses: adresses.iter().map(|a| (*a).to_string()).collect(),
            }]
        };
        // Le chemin ne sert pas : cet essai ne modifie rien, il interroge.
        BoitesConnues::new(
            Arc::new(crate::comptes::Comptes::new(
                std::path::PathBuf::from("/nulle-part/comptes.bin"),
                comptes,
            )),
            String::from("postmaster@mail.example.com"),
            // Les deux domaines que ce serveur déclare servir. `ailleurs.example`
            // n'en est PAS, et c'est ce qui distingue les deux refus.
            &[
                String::from("example.com"),
                String::from("mail.example.com"),
            ],
        )
    }

    #[test]
    fn seule_une_adresse_declaree_est_acceptee() {
        // CE N'EST PLUS UN FOURRE-TOUT. Avant, tout ce qui arrivait dans un
        // domaine hébergé était accepté, écrit sur le disque, et jamais lu par
        // personne.
        let politique = politique(&["jean@example.com"]);
        assert_eq!(
            politique.accepts_recipient(&destinataire(b"RCPT TO:<jean@example.com>\r\n"), false),
            RecipientVerdict::Accept
        );
        // **UN DOMAINE QU'ON HÉBERGE : LA BOÎTE N'EXISTE PAS** (`5.1.1`), et
        // non un relais nié (`5.7.1`). Le rebond qui remonte à un humain porte
        // l'un ou l'autre, et « vous n'avez pas le droit d'envoyer ici » est
        // faux quand la vérité est « cette personne n'est pas ici ».
        assert_eq!(
            politique
                .accepts_recipient(&destinataire(b"RCPT TO:<personne@example.com>\r\n"), false),
            RecipientVerdict::RejectPermanent
        );
        assert_eq!(
            politique
                .accepts_recipient(&destinataire(b"RCPT TO:<jean@ailleurs.example>\r\n"), false),
            RecipientVerdict::RelayDenied
        );
    }

    #[test]
    fn la_comparaison_ignore_la_casse_des_deux_cotes() {
        let politique = politique(&["Jean@Example.COM"]);
        assert_eq!(
            politique.accepts_recipient(&destinataire(b"RCPT TO:<jean@example.com>\r\n"), false),
            RecipientVerdict::Accept
        );
    }

    #[test]
    fn le_postmaster_nu_suit_la_meme_regle_que_les_autres() {
        // RFC 5321 §4.5.1 : il DOIT être joignable, et c'est par là qu'on
        // signale qu'un serveur va mal. Mais l'accepter sans boîte reviendrait à
        // dire `250` pour un message qu'on n'a nulle part où mettre : le serveur
        // avertit au démarrage plutôt que de mentir à chaque message.
        // Et le refus dit LA BOÎTE, non le relais : `<Postmaster>` désigne le
        // postmaster de CE serveur, dont le domaine est évidemment le nôtre.
        // Répondre « Relay access denied » à qui écrit à notre propre postmaster
        // serait absurde.
        let sans = politique(&["jean@example.com"]);
        assert_eq!(
            sans.accepts_recipient(&destinataire(b"RCPT TO:<Postmaster>\r\n"), false),
            RecipientVerdict::RejectPermanent
        );

        let avec = politique(&["postmaster@mail.example.com"]);
        assert_eq!(
            avec.accepts_recipient(&destinataire(b"RCPT TO:<Postmaster>\r\n"), false),
            RecipientVerdict::Accept
        );
        // Et sous sa forme complète, évidemment.
        assert_eq!(
            avec.accepts_recipient(
                &destinataire(b"RCPT TO:<postmaster@mail.example.com>\r\n"),
                false
            ),
            RecipientVerdict::Accept
        );
    }

    #[test]
    fn sans_compte_rien_n_est_accepte() {
        // Le seul défaut qui ne relaie rien — et qui ne remplit aucun disque.
        let politique = politique(&[]);
        assert_eq!(
            politique.accepts_recipient(&destinataire(b"RCPT TO:<jean@example.com>\r\n"), false),
            RecipientVerdict::RejectPermanent
        );
        // Et hors de nos domaines, c'est bien un relais qu'on nie.
        assert_eq!(
            politique
                .accepts_recipient(&destinataire(b"RCPT TO:<jean@ailleurs.example>\r\n"), false),
            RecipientVerdict::RelayDenied
        );
        assert!(!politique.a_des_comptes());
    }

    #[test]
    fn un_chemin_nul_n_est_pas_un_destinataire() {
        let politique = politique(&[]);
        assert_eq!(
            politique.accepts_recipient(&Path::Null, false),
            RecipientVerdict::RejectPermanent
        );
    }

    #[test]
    fn la_politique_ne_se_debogue_pas_et_c_est_voulu() {
        // Ce test n'est qu'un commentaire exécutable : il n'y a rien à appeler,
        // puisque `Debug` n'existe pas. Elle porte les empreintes des comptes,
        // et un `{:?}` dans une trace les y déposerait — dans un journal, dans
        // un rapport d'incident, dans un ticket. Le plus sûr est qu'il n'y ait
        // rien à imprimer.
        assert!(politique(&["jean@example.com"]).a_des_comptes());
    }

    // ── Le relais, et les DEUX conditions qui l'ouvrent ─────────────────────

    /// **NI L'UNE NI L'AUTRE SEULE.**
    ///
    /// Sans le drapeau, on émettrait sans que personne l'ait décidé ; sans
    /// l'authentification, on émettrait pour n'importe qui. Ce test énumère les
    /// quatre cas plutôt que les deux qui arrangent.
    #[test]
    fn le_relais_exige_le_drapeau_et_l_authentification() {
        let ailleurs = destinataire(b"RCPT TO:<marie@ailleurs.example>\r\n");
        for (relaie, authentifie, attendu) in [
            (false, false, RecipientVerdict::RelayDenied),
            (false, true, RecipientVerdict::RelayDenied),
            (true, false, RecipientVerdict::RelayDenied),
            (true, true, RecipientVerdict::Accept),
        ] {
            let politique = politique(&["jean@example.com"]);
            let politique = if relaie {
                politique.qui_relaie()
            } else {
                politique
            };
            assert_eq!(
                politique.accepts_recipient(&ailleurs, authentifie),
                attendu,
                "drapeau {relaie}, authentifié {authentifie}"
            );
        }
    }

    /// **UNE ADRESSE D'ICI RESTE D'ICI**, relais ou non.
    ///
    /// Elle ne doit surtout pas partir sur le réseau parce qu'on a ouvert
    /// l'émission : elle a une boîte, et c'est là qu'elle va.
    #[test]
    fn une_adresse_d_ici_ne_passe_pas_par_le_relais() {
        let politique = politique(&["jean@example.com"]).qui_relaie();
        assert_eq!(
            politique.accepts_recipient(&destinataire(b"RCPT TO:<jean@example.com>\r\n"), true),
            RecipientVerdict::Accept
        );
        // Et sans authentification non plus : recevoir n'a jamais demandé de
        // s'authentifier, et l'exiger fermerait le courrier entrant.
        assert_eq!(
            politique.accepts_recipient(&destinataire(b"RCPT TO:<jean@example.com>\r\n"), false),
            RecipientVerdict::Accept
        );
    }

    /// **UN CHEMIN NUL N'EST PAS UN DESTINATAIRE**, même pour un déposant
    /// authentifié sur un serveur qui relaie.
    #[test]
    fn le_relais_n_accepte_pas_un_chemin_nul() {
        let politique = politique(&["jean@example.com"]).qui_relaie();
        assert_eq!(
            politique.accepts_recipient(&Path::Null, true),
            RecipientVerdict::RejectPermanent
        );
    }

    // ── Le témoignage d'une preuve SCRAM juste : trois issues ───────────────

    /// Une politique qui connaît `jean` (et son adresse), avec un journal
    /// d'audit dans un répertoire à elle.
    fn politique_auditee(nom: &str) -> (BoitesConnues, Arc<crate::audit::Audit>) {
        let racine =
            std::env::temp_dir().join(format!("ams-policy-scram-{}-{nom}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine);
        let audit = crate::audit::Audit::ouvrir(racine).expect("le journal s'ouvre");
        let politique = politique(&["jean@example.com"]).avec_audit(Arc::clone(&audit));
        (politique, audit)
    }

    /// Le pair d'une connexion SMTP, adresse de documentation (RFC 5737).
    fn pair_smtp() -> super::Pair {
        Some((
            ams_guard::Source::V4([192, 0, 2, 7]),
            ams_loop_tokio::Porte::Smtp,
        ))
    }

    /// Attend que le fil d'écriture ait écrit `combien` entrées pour `jean`, et
    /// les rend en texte.
    fn entrees(audit: &crate::audit::Audit, combien: usize) -> Vec<String> {
        for _ in 0..500 {
            let lues = audit.lire("jean", 100);
            if lues.len() >= combien {
                return lues
                    .iter()
                    .map(|ligne| String::from_utf8(ligne.clone()).expect("UTF-8"))
                    .collect();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("le fil d'écriture n'a pas écrit {combien} entrée(s)");
    }

    #[test]
    fn l_ouverture_scram_s_audite_sans_ligne_au_journal() {
        let (politique, audit) = politique_auditee("ouverte");
        let dit = politique.conclure_scram(
            b"n=jean,r=nonce-du-client",
            ams_session::IssueScram::Ouverte,
            pair_smtp(),
        );
        assert_eq!(
            dit, None,
            "une ouverture n'écrit rien au journal du service"
        );
        let lues = entrees(&audit, 1);
        assert_eq!(lues.len(), 1, "{lues:?}");
        let ligne = lues.first().expect("une entrée");
        assert!(ligne.contains(r#""event":"session.opened""#), "{ligne}");
        assert!(ligne.contains(r#""detail":"smtp""#), "{ligne}");
        assert!(ligne.contains(r#""source":"192.0.2.7""#), "{ligne}");
        // Rien de l'échange : ni nonce, ni `client-first-bare`.
        assert!(!ligne.contains("nonce"), "{ligne}");
    }

    #[test]
    fn le_refus_de_l_acquittement_s_audite_comme_un_refus() {
        let (politique, audit) = politique_auditee("refusee");
        let dit = politique.conclure_scram(
            b"n=jean,r=nonce-du-client",
            ams_session::IssueScram::Refusee,
            pair_smtp(),
        );
        assert_eq!(
            dit.as_deref(),
            Some("air-mail-server : AUTH SCRAM refusée pour `jean`")
        );
        let lues = entrees(&audit, 1);
        assert_eq!(lues.len(), 1, "{lues:?}");
        let ligne = lues.first().expect("une entrée");
        assert!(ligne.contains(r#""event":"auth.refused""#), "{ligne}");
        assert!(ligne.contains(r#""detail":"smtp""#), "{ligne}");
        assert!(!ligne.contains("nonce"), "{ligne}");
    }

    #[test]
    fn l_abandon_apres_une_preuve_juste_a_sa_propre_entree() {
        // **LE CAS QUI MANQUAIT** : `334 v=` puis `*`, ou la connexion qui
        // tombe. Une entrée DISTINCTE d'un refus — le secret était juste.
        let (politique, audit) = politique_auditee("abandonnee");
        let dit = politique.conclure_scram(
            b"n=jean@example.com,r=nonce-du-client",
            ams_session::IssueScram::Abandonnee,
            pair_smtp(),
        );
        assert_eq!(
            dit.as_deref(),
            Some(
                "air-mail-server : AUTH SCRAM abandonnée après une preuve juste pour \
                 `jean@example.com` (compte `jean`)"
            )
        );
        let lues = entrees(&audit, 1);
        assert_eq!(lues.len(), 1, "{lues:?}");
        let ligne = lues.first().expect("une entrée");
        assert!(ligne.contains(r#""event":"auth.abandoned""#), "{ligne}");
        assert!(ligne.contains(r#""detail":"smtp""#), "{ligne}");
        assert!(ligne.contains(r#""source":"192.0.2.7""#), "{ligne}");
        assert!(!ligne.contains("nonce"), "{ligne}");
    }

    #[test]
    fn un_nom_inconnu_ne_s_ecrit_nulle_part() {
        // Une issue n'est dite qu'après une preuve juste, donc pour un compte ;
        // mais si le nom ne désigne rien, rien de ce que le pair a tapé ne
        // s'écrit — ni au journal, ni à l'audit.
        let (politique, audit) = politique_auditee("inconnu");
        let dit = politique.conclure_scram(
            b"n=mot-de-passe-tape-ici,r=x",
            ams_session::IssueScram::Abandonnee,
            pair_smtp(),
        );
        assert_eq!(
            dit.as_deref(),
            Some(
                "air-mail-server : AUTH SCRAM abandonnée après une preuve juste — \
                 identifiant inconnu"
            )
        );
        // Un nom mal échappé (`=` seul) ne s'écrit pas non plus.
        assert_eq!(
            politique.conclure_scram(
                b"n=a=zz,r=x",
                ams_session::IssueScram::Abandonnee,
                pair_smtp()
            ),
            None
        );
        // Sans pair, rien à l'audit ; et l'audit de `jean` reste vide.
        let _ = politique.conclure_scram(b"n=jean,r=x", ams_session::IssueScram::Abandonnee, None);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(audit.lire("jean", 10).is_empty());
        assert!(audit.lire("mot-de-passe-tape-ici", 10).is_empty());
        // Le chemin réel, hors connexion : le pair est `None`, rien ne casse.
        ams_session::Authenticator::scram_conclu(
            &politique,
            b"n=jean,r=x",
            ams_session::IssueScram::Abandonnee,
        );
    }
}
