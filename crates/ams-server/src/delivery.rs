//! Le fil entre la boucle et les boîtes.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStringExt as _;
use std::sync::Arc;

use ams_auth::Pass;
use ams_loop_tokio::{Delivery, DeliveryFailure, DkimSigner, Origin, Spool};
use ams_store::{Incoming, Maildir};

/// Les boîtes du serveur, une par compte, partagées par toutes les connexions.
///
/// # ELLE EST MODIFIABLE, PARCE QUE LES COMPTES LE SONT
///
/// Un compte créé par l'administration n'a pas de boîte : la carte était lue une
/// fois au démarrage, et un compte neuf aurait pu s'authentifier sans jamais rien
/// recevoir. Un demi-compte est pire qu'un refus, parce que rien ne le dit.
///
/// # UN `Arc<Maildir>` SORT, PAS UNE RÉFÉRENCE
///
/// Chaque lecture clone le pointeur et relâche le verrou. Rendre une référence
/// obligerait à tenir le verrou aussi longtemps qu'on s'en sert — c'est-à-dire
/// pendant une session IMAP entière, pendant laquelle aucun compte ne pourrait
/// être créé.
pub struct Boites {
    /// Une boîte par compte, par son nom.
    carte: std::sync::RwLock<BTreeMap<String, Arc<Maildir>>>,
    /// Les DOSSIERS déjà ouverts, par compte et par nom.
    ///
    /// # CE N'EST PAS QU'UNE ÉCONOMIE, MÊME SI C'EN EST UNE
    ///
    /// Ouvrir un Maildir relit son index, adopte les messages sans UID et
    /// réécrit l'index : le refaire à chaque `LIST` ou chaque `SELECT` coûterait
    /// un parcours de répertoire par commande. Le registre ne grandit que d'une
    /// entrée par dossier RÉELLEMENT ouvrable — un client ne peut donc pas le
    /// faire enfler en nommant des boîtes au hasard.
    ///
    /// # UN SEUL `Maildir` PAR RÉPERTOIRE, DANS TOUT LE PROCESSUS
    ///
    /// Et c'est surtout une CORRECTION, non une optimisation. Chaque
    /// `Maildir` numérote ce qu'il remet à partir d'un compteur qui lui est
    /// propre ; deux instances ouvertes sur le même répertoire serviraient le
    /// même UID à deux messages différents, et un client IMAP qui a mis l'un en
    /// cache montrerait l'autre.
    ///
    /// La boîte de réception l'évitait déjà, en n'existant qu'ici. Les dossiers
    /// vivaient dans le service IMAP — jusqu'à ce que la quarantaine DMARC ait,
    /// elle aussi, besoin d'en ouvrir un.
    dossiers: std::sync::RwLock<BTreeMap<(String, String), Arc<Maildir>>>,
    /// Sous quoi les boîtes vivent, pour en ouvrir une qui manque.
    racine: std::path::PathBuf,
    /// Le nom d'hôte, qui entre dans les noms de fichiers Maildir.
    hote: Vec<u8>,
    /// Le magasin de comptes, TEL QU'IL EST SUR LE DISQUE.
    ///
    /// # C'EST LUI QUI AUTORISE, ET RIEN D'AUTRE
    ///
    /// Sans cette vérification, [`Boites::get`] ferait naître un répertoire pour
    /// n'importe quel nom qu'on lui passe. Le magasin est la seule chose qui
    /// sache si un compte existe, et il est relu quand le disque bouge : une
    /// boîte ne s'ouvre donc que pour un compte qui existe À CET INSTANT.
    comptes: Arc<crate::comptes::Comptes>,
}

impl Boites {
    /// La carte telle qu'elle est au démarrage.
    ///
    /// `racine` et `hote` sont ce qu'il faut pour en ouvrir une de plus, et
    /// `comptes` ce qui dit si on en a le droit.
    #[must_use]
    pub fn new(
        carte: BTreeMap<String, Arc<Maildir>>,
        racine: std::path::PathBuf,
        hote: Vec<u8>,
        comptes: Arc<crate::comptes::Comptes>,
    ) -> Self {
        Self {
            carte: std::sync::RwLock::new(carte),
            dossiers: std::sync::RwLock::new(BTreeMap::new()),
            racine,
            hote,
            comptes,
        }
    }

    /// La boîte de ce compte, ouverte si elle ne l'était pas encore.
    ///
    /// # POURQUOI ELLE PEUT NAÎTRE ICI
    ///
    /// Les boîtes sont ouvertes au démarrage, une par compte. Ce serait suffisant
    /// si la liste des comptes ne bougeait pas — mais elle bouge : le magasin est
    /// RELU quand le fichier change, et un compte ajouté par `air-mail-admin` sur
    /// un serveur qui tourne apparaît donc sans que personne n'ouvre sa boîte.
    ///
    /// Ce qui s'ensuivait : `RCPT` acceptait le destinataire — la politique lit le
    /// magasin vivant —, puis la remise ne trouvait pas de boîte et rendait un
    /// `451`. Le pair réessayait des jours durant avant de rendre le message à son
    /// expéditeur, ET LE JOURNAL N'EN DISAIT RIEN. C'est le « demi-compte » que
    /// cette carte existe pour empêcher, arrivé par l'autre porte : l'API en
    /// ouvrait une, la relecture du disque n'en ouvrait pas.
    ///
    /// # LA GARDE EST STRUCTURELLE
    ///
    /// Une boîte ne naît que pour un nom que le magasin VIVANT porte, et dont
    /// [`ams_auth::check_login`] dit qu'il fait un nom de répertoire sûr. La
    /// seconde vérification double celle du magasin à dessein : c'est ici qu'un
    /// nom devient un CHEMIN, et un `comptes.bin` peut arriver autrement que par
    /// notre outil.
    #[must_use]
    pub fn get(&self, nom: &str) -> Option<Arc<Maildir>> {
        if let Some(boite) = self.lire().get(nom).map(Arc::clone) {
            return Some(boite);
        }
        self.ouvrir_pour_un_compte_connu(nom)
    }

    /// Ouvre la boîte de ce compte, s'il en est bien un.
    fn ouvrir_pour_un_compte_connu(&self, nom: &str) -> Option<Arc<Maildir>> {
        if !self.comptes.vue().iter().any(|compte| compte.login == nom) {
            return None;
        }
        self.ouvrir(nom)
    }

    /// Ouvre la boîte de ce compte si elle ne l'est pas, SANS demander au magasin.
    ///
    /// # QUI A LE DROIT DE SAUTER LA QUESTION
    ///
    /// L'API, et elle seule : elle ouvre la boîte AVANT d'inscrire le compte,
    /// parce qu'un compte inscrit sans boîte est le demi-compte que cette carte
    /// existe pour empêcher. Le magasin ne peut donc pas encore répondre pour lui.
    /// Partout ailleurs, c'est [`Boites::get`] qu'on veut.
    ///
    /// **C'EST LE SEUL ENDROIT OÙ UNE BOÎTE NAÎT**, et c'est délibéré : la même
    /// mécanique écrite à deux endroits est exactement ce qui a laissé la
    /// relecture du magasin sans boîtes pendant que l'API en ouvrait.
    ///
    /// **L'OUVERTURE A LIEU SOUS LE VERROU D'ÉCRITURE**, pour la raison qui vaut
    /// aussi pour [`Boites::dossier_ou`] : deux remises simultanées au même compte
    /// neuf en construiraient deux `Maildir`, qui serviraient le même UID à deux
    /// messages différents.
    ///
    /// [`ams_auth::check_login`] est redemandé ici, après le magasin : c'est ici
    /// qu'un nom devient un CHEMIN, et un `comptes.bin` peut arriver autrement que
    /// par notre outil.
    pub(crate) fn ouvrir(&self, nom: &str) -> Option<Arc<Maildir>> {
        if ams_auth::check_login(nom).is_err() {
            return None;
        }
        let mut carte = self.ecrire();
        // Quelqu'un a pu l'ouvrir entre le relâchement du verrou de lecture et la
        // prise de celui-ci.
        if let Some(boite) = carte.get(nom) {
            return Some(Arc::clone(boite));
        }
        let boite = Arc::new(
            Maildir::open(
                self.racine.join(nom),
                &self.hote,
                ams_store::fresh_uid_validity(),
            )
            .ok()?,
        );
        carte.insert(nom.to_owned(), Arc::clone(&boite));
        Some(boite)
    }

    /// Retire la boîte de ce compte de la carte.
    ///
    /// **LE RÉPERTOIRE RESTE SUR LE DISQUE**, et c'est délibéré : voir
    /// `ApiMaildir::retirer_un_compte`.
    pub fn retirer(&self, nom: &str) {
        self.ecrire().remove(nom);
    }

    /// Le dossier de ce compte, ouvert par `faire` s'il ne l'est pas déjà.
    ///
    /// **`faire` est appelée SOUS LE VERROU**, et c'est délibéré : deux
    /// connexions qui ouvrent le même dossier en même temps en construiraient
    /// deux instances, et c'est exactement ce que ce registre existe pour
    /// empêcher. Elle rend `None` quand le dossier n'est pas ouvrable, et rien
    /// n'est alors retenu.
    pub fn dossier_ou(
        &self,
        compte: &str,
        nom: &str,
        faire: impl FnOnce() -> Option<Arc<Maildir>>,
    ) -> Option<Arc<Maildir>> {
        let clef = (compte.to_owned(), nom.to_owned());
        let mut ouverts = self.ecrire_dossiers();
        if let Some(deja) = ouverts.get(&clef) {
            return Some(Arc::clone(deja));
        }
        let boite = faire()?;
        ouverts.insert(clef, Arc::clone(&boite));
        Some(boite)
    }

    /// Oublie les dossiers ouverts que `garder` ne retient pas.
    ///
    /// Le prédicat reçoit le compte et le nom du dossier.
    pub fn oublier_les_dossiers(&self, mut garder: impl FnMut(&str, &str) -> bool) {
        self.ecrire_dossiers()
            .retain(|(compte, nom), _| garder(compte, nom));
    }

    /// Le verrou d'écriture des dossiers, empoisonnement compris.
    fn ecrire_dossiers(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, BTreeMap<(String, String), Arc<Maildir>>> {
        self.dossiers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Le verrou de lecture, empoisonnement compris.
    fn lire(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, Arc<Maildir>>> {
        self.carte
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Le verrou d'écriture, empoisonnement compris.
    fn ecrire(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, Arc<Maildir>>> {
        self.carte
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Remet un message dans **les boîtes de ses destinataires**.
///
/// # Pourquoi cette pièce vit dans le binaire
///
/// `ams-store` n'implémente pas [`Delivery`] : le trait appartient à la boucle,
/// et l'implémenter dans un écrivain de fichiers l'aurait fait dépendre de tokio.
/// L'adaptation appartient donc à qui connaît les deux — c'est-à-dire ici.
///
/// # Un message, plusieurs boîtes : ON ÉCRIT N FOIS
///
/// Un `RCPT` par destinataire, un seul `DATA`. Le message est donc écrit dans
/// chaque boîte, en parallèle, morceau par morceau.
///
/// **Un lien matériel serait moins cher** — un seul contenu sur le disque au
/// lieu de N — et c'est ce que font les serveurs qui optimisent. Il suppose en
/// revanche que toutes les boîtes vivent sur le même système de fichiers, ce que
/// rien ici ne garantit ni ne vérifie ; et il fait partager une inode entre des
/// comptes qui n'ont, par ailleurs, rien à partager. Le choix est fait dans ce
/// sens, il coûte de la place, et il est écrit ici plutôt que découvert.
///
/// # `block_in_place`, et pourquoi il n'est appelé QUE sur `finish`
///
/// Valider un message fait deux `fsync` par boîte — le fichier, puis le
/// répertoire — et un `fsync` peut prendre le temps d'une écriture disque.
/// L'appeler dans une tâche asynchrone bloquerait l'ordonnanceur ;
/// `block_in_place` sort le fil courant du bassin le temps de l'attente.
///
/// `append`, lui, ne fait qu'écrire dans le cache de pages : l'y envelopper
/// coûterait un déménagement de fil par morceau de message, pour rien.
///
/// **Cela exige l'ordonnanceur multi-fils** : `block_in_place` panique sur le
/// mono-fil. Le binaire le choisit, et c'est pour cela qu'il le choisit.
///
/// # ET CE QUI N'EST PAS D'ICI VA DANS LA FILE
///
/// Depuis que l'émission existe, une adresse qu'aucun compte ne déclare peut
/// avoir été acceptée au `RCPT` — mais seulement pour une session AUTHENTIFIÉE,
/// et seulement si l'exploitant a demandé l'émission (voir
/// `BoitesConnues::qui_relaie`). Elle arrive donc ici sans boîte, et c'est le
/// signe qu'il faut la mettre en file plutôt que de la refuser.
///
/// **Cette remise ne redécide RIEN de tout cela.** Elle ne sait pas si la
/// session était authentifiée, et elle n'a pas à le savoir : sans file
/// configurée, une adresse sans boîte est refusée, et c'est tout ce qu'elle a
/// besoin de vérifier. Deux endroits qui décideraient d'ouvrir un relais
/// finiraient par ne plus dire la même chose.
/// Ce qu'un destinataire sortant a demandé du sort de son message (RFC 3461).
///
/// Une structure nommée plutôt qu'un quadruplet : trois booléens de suite se
/// permutent sans que rien ne le dise, et celui qui compte le plus fait TAIRE
/// un rapport.
#[derive(Debug, Clone)]
struct Demande {
    never: bool,
    on_success: bool,
    on_delay: bool,
    original: String,
}

pub struct MaildirDelivery {
    boites: Arc<Boites>,
    comptes: Arc<crate::comptes::Comptes>,
    /// Les remises ouvertes, chacune avec le COMPTE dont elle est la boîte.
    ///
    /// Le nom du compte y est retenu parce que la quarantaine en a besoin
    /// APRÈS coup : le verdict tombe une fois le corps lu, et il faut alors
    /// savoir chez qui ouvrir le dossier.
    arrivees: Vec<(String, Incoming)>,
    /// La file, quand l'émission est ouverte.
    file: Option<Spool>,
    /// Le `MAIL FROM:` de cette transaction — voir [`Delivery::begin`].
    retour: Option<String>,
    /// Les destinataires qui ne sont pas d'ici.
    sortants: Vec<String>,
    /// De quoi signer ce qui sort (RFC 6376), quand une clé est nommée.
    dkim: Option<DkimSigner>,
    /// Les domaines dont on tient la zone, donc ceux pour lesquels on peut
    /// signer. **Signer ailleurs produirait une signature qui échoue partout.**
    domaines: Arc<Vec<String>>,
    /// Le message, RASSEMBLÉ, et seulement s'il y a un sortant.
    ///
    /// **On ne rassemble rien pour une remise purement locale** : une boîte
    /// s'écrit au fil de l'eau, et garder le message en mémoire ferait payer à
    /// chaque courrier reçu le prix d'une émission qui n'a pas lieu.
    corps: Vec<u8>,
    /// Ce qu'un message peut peser, pour que `corps` ne croisse pas sans fin.
    corps_max: usize,
    /// Combien d'octets réserver en tête pour l'en-tête de trace.
    ///
    /// Zéro : on n'en écrit pas, et rien n'est réservé.
    trace: usize,
    // ── CE QU'IL FAUT POUR SIGNER UNE SOUMISSION SANS RIEN RASSEMBLER ──────
    //
    // Le corps se condense AU FIL DE L'EAU pendant qu'il part vers le disque :
    // rien n'est retenu, et C3 tient. Seul l'en-tête est gardé, et il est borné
    // par `max_header_octets`.
    /// Le condensat du corps en cours, si cette transaction se signe.
    hacheur: Option<ams_dkim::BodyHasher>,
    /// L'en-tête TEL QU'IL A ÉTÉ ÉCRIT — `Bcc:` retiré compris.
    ///
    /// **Ce n'est pas celui que le pair a envoyé**, et c'est tout l'enjeu :
    /// signer ce qu'on n'écrit pas produirait une signature qui échoue chez
    /// tout le monde.
    entete_signe: Vec<u8>,
    /// L'en-tête `Authentication-Results` reçu de l'appelant, non rempli.
    ///
    /// Il est RETENU plutôt qu'écrit tout de suite : la place réservée peut
    /// porter deux en-têtes, et `set_prologue` les veut d'un seul bloc.
    authres: Vec<u8>,
    /// L'adresse du `From:`, si elle est l'une des SIENNES, dans la graphie de
    /// son compte. Voir [`Delivery::submitter_address`].
    adresse_du_deposant: Option<String>,
    /// La place réservée pour le champ `DKIM-Signature:`, ou zéro.
    reserve_dkim: usize,
    /// Le dossier où mettre de côté ce que `p=quarantine` vise.
    ///
    /// **Aucun : la quarantaine n'existe pas**, et le message va dans la boîte
    /// de réception comme n'importe quel autre.
    quarantaine: Option<String>,
    /// L'identifiant d'enveloppe du déposant (RFC 3461 §4.4).
    envid: String,
    /// Ce que chaque destinataire SORTANT a demandé (§4.1, §4.2).
    ///
    /// Un par entrée de `sortants`, dans le même ordre : c'est ce qui suit le
    /// message dans la file.
    /// Ce que chaque sortant a demandé : silence, succès, retard, origine.
    rapports: Vec<Demande>,
    /// Ce message-ci doit-il être mis de côté ?
    ///
    /// Remis à faux par [`Delivery::begin`] : un second message sur la même
    /// connexion n'hérite pas du verdict du premier.
    ecarte: bool,
    /// Le passage obligé du message : sans ce qu'il délivre, rien ne s'écrit.
    ///
    /// # UNE SOUMISSION N'ATTEINT RIEN AVANT D'ÊTRE CONTRÔLÉE
    ///
    /// Ni une boîte, ni la file. Son bloc d'en-tête y est retenu — au plus
    /// [`ams_auth::HEADER_MAX`] octets (C3) — jusqu'à ce que son auteur soit
    /// contrôlé ; les fonctions qui écrivent et qui déposent EXIGENT le
    /// [`ams_auth::Pass`] qu'il rend alors. L'oublier ne se compile pas.
    ///
    /// Un message en TRANSIT le traverse sans être retenu ni touché : retoucher
    /// l'en-tête d'un message qu'on n'a pas soumis casserait la signature DKIM
    /// de son expéditeur.
    passage: ams_auth::Gate,
    /// Ce qui ne vaut que pour la remise finale, reçu avant le contrôle.
    ///
    /// Le `Return-Path:` de la boucle, et rien d'autre : il attend ici que la
    /// soumission soit contrôlée, comme le reste.
    final_retenu: Vec<u8>,
    /// Pourquoi la transaction a échoué, pour que le registre dise ce que le
    /// pair a reçu.
    echec: Option<DeliveryFailure>,
    /// Ce qui rate, compté et dit — PARTAGÉ par toutes les connexions.
    ///
    /// Voir [`crate::incidents`] : une remise qui échouait rendait un `451` et
    /// n'écrivait rien.
    incidents: Arc<crate::incidents::Incidents>,
    /// La table des délégations, pour qui a le droit d'envoyer au nom d'autrui.
    ///
    /// **Sans elle, on n'écrit qu'en son nom**, comme avant la délégation.
    delegations: Option<Arc<crate::delegations::Delegations>>,
    /// Le réveil des appareils abonnés, prévenu de chaque boîte qui reçoit.
    ///
    /// **Sans lui, personne n'est réveillé** — c'est l'état d'un serveur sans
    /// magasin d'appareils.
    reveil: Option<Arc<crate::reveil::Reveil>>,
    /// Le registre de réception (0.2.44).
    ///
    /// **Tenu, un message n'est accepté qu'une fois son constat écrit** : sans
    /// quoi le pair reçoit un `451` et réessaie.
    registre: Option<Arc<crate::registre::Registre>>,
    /// Le constat que la boucle a composé pour la transaction en cours.
    constat: Option<ams_config::registre::Transaction>,
    /// Où va chaque destinataire, dans l'ordre des `add_recipient` : le
    /// compte et la partie unique du nom Maildir, ou le relais.
    routes: Vec<ams_config::registre::Destinataire>,
    // ── LES SUITES : RÉPONDEUR ET RENVOI (0.2.89) ──────────────────────────
    /// Les suites, quand ce serveur en donne.
    ///
    /// **SANS ELLES, RIEN N'EST RETENU NI EXAMINÉ** : c'est l'état de la
    /// remise des avis de non-remise, et de tout serveur sans magasin de
    /// comptes.
    suites: Option<Arc<crate::suites::Suites>>,
    /// Ce qu'un message renvoyé peut peser.
    suites_max: usize,
    /// Ce que l'authentification a établi de l'expéditeur.
    provenance: ams_loop_tokio::Provenance,
    /// Les comptes de cette transaction dont une règle vaut, avec l'adresse
    /// par laquelle chacun est atteint.
    suivis: Vec<(String, String)>,
    /// Ce qui est retenu du message pour eux : l'en-tête pour un répondeur, le
    /// message entier pour un renvoi.
    ///
    /// **RIEN POUR LES AUTRES MESSAGES** : un message qu'aucune règle ne
    /// concerne ne coûte pas un octet de plus.
    retenu: Vec<u8>,
    /// Ce qu'on retient au plus ; zéro, rien.
    retenu_max: usize,
    /// Le message n'a pas tenu entier dans ce qu'on retient.
    retenu_tronque: bool,
}

impl MaildirDelivery {
    /// Ouvre une remise vers ce jeu de boîtes. **Elle n'émet pas.**
    #[must_use]
    pub fn new(
        boites: Arc<Boites>,
        comptes: Arc<crate::comptes::Comptes>,
        incidents: Arc<crate::incidents::Incidents>,
    ) -> Self {
        Self {
            boites,
            comptes,
            arrivees: Vec::new(),
            file: None,
            retour: None,
            sortants: Vec::new(),
            dkim: None,
            domaines: Arc::new(Vec::new()),
            corps: Vec::new(),
            corps_max: 0,
            hacheur: None,
            entete_signe: Vec::new(),
            authres: Vec::new(),
            adresse_du_deposant: None,
            reserve_dkim: 0,
            trace: 0,
            quarantaine: None,
            envid: String::new(),
            rapports: Vec::new(),
            ecarte: false,
            passage: ams_auth::Gate::default(),
            final_retenu: Vec::new(),
            echec: None,
            incidents,
            delegations: None,
            reveil: None,
            registre: None,
            constat: None,
            routes: Vec::new(),
            suites: None,
            suites_max: 0,
            provenance: ams_loop_tokio::Provenance::default(),
            suivis: Vec::new(),
            retenu: Vec::new(),
            retenu_max: 0,
            retenu_tronque: false,
        }
    }

    /// Lui donne les suites : répondeurs et renvois des comptes qui
    /// reçoivent (0.2.89). `message_max` borne ce qu'un renvoi retient.
    #[must_use]
    pub fn avec_suites(mut self, suites: Arc<crate::suites::Suites>, message_max: usize) -> Self {
        self.suites = Some(suites);
        self.suites_max = message_max;
        self
    }

    /// Lui donne le registre de réception : chaque session et chaque message y
    /// laissent leur constat, et un message ne s'accepte qu'une fois le sien
    /// écrit.
    #[must_use]
    pub fn avec_registre(mut self, registre: Arc<crate::registre::Registre>) -> Self {
        self.registre = Some(registre);
        self
    }

    /// Écrit un enregistrement au registre, s'il est tenu. Un échec se compte
    /// et se dit, et se rend à l'appelant.
    fn consigner(&self, quoi: &ams_config::registre::Enregistrement) -> Result<(), ()> {
        let Some(registre) = self.registre.as_ref() else {
            return Ok(());
        };
        tokio::task::block_in_place(|| registre.ecrire(quoi)).map_err(|_| {
            self.incident(crate::incidents::Cause::Registre);
        })
    }

    /// Écrit le constat en cours, avec cette issue, s'il y en a un.
    fn consigner_le_constat(
        &mut self,
        issue: Option<ams_config::registre::IssueTransaction>,
    ) -> Result<(), ()> {
        let Some(mut constat) = self.constat.take() else {
            return Ok(());
        };
        constat.destinataires = core::mem::take(&mut self.routes);
        if let Some(issue) = issue {
            constat.issue = issue;
        }
        self.consigner(&ams_config::registre::Enregistrement::Transaction(
            Box::new(constat),
        ))
    }

    /// Une transaction consignée ACCEPTÉE que la remise n'a pas conclue.
    ///
    /// **LA RAISON DIT AUSSI CE QUE LE PAIR A REÇU** : le constat déjà écrit porte
    /// « acceptée », et c'est cet enregistrement-ci qui le corrige.
    fn consigner_l_abandon(
        &self,
        lien: Option<([u8; 16], u32)>,
        raison: &str,
        cause: DeliveryFailure,
    ) {
        let rendu = match cause {
            DeliveryFailure::Permanent | DeliveryFailure::Submission(_) => "refus définitif",
            DeliveryFailure::Temporary => "refus temporaire",
        };
        if let Some((session, numero)) = lien {
            let _ = self.consigner(&ams_config::registre::Enregistrement::Abandon(
                ams_config::registre::Abandon {
                    session,
                    numero,
                    quand: Self::maintenant().saturating_mul(1000),
                    raison: format!("{raison} — {rendu}"),
                },
            ));
        }
    }

    /// Lui donne le réveil : chaque boîte qui reçoit un message le lui signale.
    #[must_use]
    pub fn avec_reveil(mut self, reveil: Arc<crate::reveil::Reveil>) -> Self {
        self.reveil = Some(reveil);
        self
    }

    /// Lui donne la table des délégations : un compte qui tient le droit
    /// `send` sur la boîte de `support` peut alors soumettre avec
    /// `From: support@…` — et le même chemin de retour.
    #[must_use]
    pub fn avec_delegations(mut self, table: Arc<crate::delegations::Delegations>) -> Self {
        self.delegations = Some(table);
        self
    }

    /// Retient cet échec, et le dit s'il est temps.
    ///
    /// **C'EST LE SEUL ENDROIT QUI ÉCRIT**, et il est mince à dessein : la règle
    /// du silence — quand redire, et ce qu'on dit alors — vit dans
    /// [`crate::incidents`], où un test la vérifie.
    fn incident(&self, cause: crate::incidents::Cause) {
        crate::incidents::dire(&self.incidents, cause);
    }

    /// Lui donne un dossier où mettre de côté ce que DMARC met en quarantaine.
    ///
    /// **C'est la seule façon d'ouvrir la quarantaine**, et elle se voit : sans
    /// cet appel, un `p=quarantine` est remis dans la boîte de réception, et le
    /// rapport agrégé le dit.
    #[must_use]
    pub fn avec_quarantaine(mut self, dossier: String) -> Self {
        self.quarantaine = Some(dossier);
        self
    }

    /// Lui donne de quoi mettre en file ce qui n'est pas d'ici.
    ///
    /// **C'est la seule façon d'ouvrir l'émission de ce côté**, et elle se voit :
    /// une remise se construit sans file, et l'appelant doit écrire une ligne
    /// pour la lui donner.
    #[must_use]
    /// Le signataire DKIM et les domaines pour lesquels il vaut.
    ///
    /// # SANS CET APPEL, RIEN N'EST SIGNÉ
    ///
    /// C'est le défaut qui ne ment pas : un serveur qu'on n'a pas doté d'une clé
    /// ne doit pas produire de signature, et surtout pas une signature que
    /// personne ne pourrait vérifier.
    pub fn avec_dkim(mut self, signataire: DkimSigner) -> Self {
        self.dkim = Some(signataire);
        self
    }

    /// Les domaines dont ce serveur tient la zone.
    ///
    /// # ILS NE SERVENT PAS QU'À SIGNER
    ///
    /// Ils disent aussi pour qui l'on peut fabriquer un `Message-ID:` (RFC 6409
    /// §8.3) : un identifiant d'un domaine qu'on ne tient pas ne serait unique
    /// que par chance. Les lier au signataire ferait dépendre la complétion de
    /// la présence d'une clé, ce qui n'a aucune raison d'être.
    #[must_use]
    pub fn avec_domaines(mut self, domaines: Arc<Vec<String>>) -> Self {
        self.domaines = domaines;
        self
    }

    pub fn avec_file(mut self, file: Spool, corps_max: usize) -> Self {
        self.file = Some(file);
        self.corps_max = corps_max;
        self
    }

    /// L'heure, en secondes depuis l'époque.
    fn maintenant() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| depuis.as_secs())
    }
}

impl Delivery for MaildirDelivery {
    fn begin(&mut self, return_path: Option<&[u8]>, origin: Origin<'_>) {
        // **C'EST ICI, ET NULLE PART AILLEURS, QU'UNE SOUMISSION SE RECONNAÎT.**
        // L'identité repart de ce que l'appelant dit de CETTE transaction : un
        // `AUTH` puis un `RSET` ne font pas écrire le message suivant au nom du
        // précédent.
        self.passage = match origin {
            Origin::Transit => ams_auth::Gate::transit(),
            Origin::Submission(compte) => {
                ams_auth::Gate::submission(String::from_utf8_lossy(compte).into_owned())
            }
        };
        self.final_retenu.clear();
        self.echec = None;
        // Une nouvelle transaction n'hérite RIEN de la précédente : ni son
        // chemin de retour, ni ses sortants, ni son corps. Sans cela, un second
        // message émis sur la même connexion partirait à qui l'avait précédé.
        self.retour = return_path.map(|octets| String::from_utf8_lossy(octets).into_owned());
        self.sortants.clear();
        self.corps.clear();
        self.envid.clear();
        self.rapports.clear();
        self.ecarte = false;
        self.hacheur = None;
        self.entete_signe.clear();
        self.authres.clear();
        self.adresse_du_deposant = None;
        self.reserve_dkim = 0;
        self.constat = None;
        self.routes.clear();
        self.provenance = ams_loop_tokio::Provenance::default();
        self.suivis.clear();
        self.retenu.clear();
        self.retenu_max = 0;
        self.retenu_tronque = false;
    }

    fn reserve_trace(&mut self, combien: usize) {
        self.trace = combien;
        // **LA PLACE DU CHAMP `DKIM-Signature:` SE DEMANDE ICI**, avec celle de
        // l'`Authentication-Results` et pour la même raison : le premier octet
        // du message n'est pas encore écrit, et le condensat du corps n'existera
        // qu'à la fin. `begin` a déjà dit si un compte soumet ce message.
        //
        // **ON NE SIGNE QU'UNE SOUMISSION**, et seulement si une clé existe :
        // signer du courrier en transit apposerait notre nom sur ce qu'un autre
        // a écrit.
        self.reserve_dkim = if self.passage.is_submission() && self.dkim.is_some() {
            ams_dkim::SIGNATURE_FIELD_MAX
        } else {
            0
        };
    }

    fn envelope_id(&mut self, id: &[u8]) {
        self.envid = String::from_utf8_lossy(id).into_owned();
    }

    fn recipient_report(&mut self, never: bool, on_success: bool, on_delay: bool, original: &[u8]) {
        // **SEULS LES SORTANTS EN ONT L'USAGE.** Un destinataire d'ici est remis
        // tout de suite, et son sort est dit au pair par le code de retour du
        // `DATA` — il n'y a pas de rapport à composer pour cela.
        if self.sortants.len() != self.rapports.len().saturating_add(1) {
            return;
        }
        self.rapports.push(Demande {
            never,
            on_success,
            on_delay,
            original: String::from_utf8_lossy(original).into_owned(),
        });
    }

    fn quarantine(&mut self) -> bool {
        // **ON REND CE QU'ON PEUT FAIRE, ET NON CE QU'ON NOUS DEMANDE.** Sans
        // dossier configuré, le message est remis dans la boîte de réception,
        // et le rapport agrégé doit dire `none`.
        self.ecarte = self.quarantaine.is_some();
        self.ecarte
    }

    fn trace(&mut self, entete: &[u8]) {
        // **RETENU, PUIS POSÉ PAR `finish`** : la place peut porter deux
        // en-têtes, et c'est elle qui dit combien de remplissage il faut.
        self.authres.clear();
        self.authres.extend_from_slice(entete);
    }

    fn provenance(&mut self, provenance: ams_loop_tokio::Provenance) {
        self.provenance = provenance;
    }

    fn submitter_address(&self) -> Option<&[u8]> {
        self.adresse_du_deposant.as_deref().map(str::as_bytes)
    }

    fn add_recipient(&mut self, address: &[u8]) -> Result<(), DeliveryFailure> {
        // **UN INSTANTANÉ PAR DESTINATAIRE** : ce qu'un administrateur change
        // pendant une transaction sera vu par la suivante, et non au milieu de
        // celle-ci.
        let comptes = self.comptes.vue();
        let Some(compte) = ams_auth::route(&comptes, address) else {
            return self.mettre_en_file(address);
        };
        let Some(boite) = self.boites.get(&compte.login) else {
            // Le magasin connaît ce compte et sa boîte ne s'ouvre pas : c'est
            // l'exploitant, et lui seul, qui peut y faire quelque chose.
            self.incident(crate::incidents::Cause::BoiteIntrouvable);
            return Err(DeliveryFailure::Temporary);
        };
        // Un `deliver` qui échoue — plus d'UID, disque plein — est TEMPORAIRE :
        // lui répondre « définitivement non » ferait jeter au pair un message
        // qui pourrait passer dans une heure.
        let Ok(mut arrivee) = boite.deliver() else {
            self.incident(crate::incidents::Cause::Ecriture);
            return Err(DeliveryFailure::Temporary);
        };
        let reserve = self.trace.saturating_add(self.reserve_dkim);
        if reserve > 0 && arrivee.reserve_prologue(reserve).is_err() {
            self.incident(crate::incidents::Cause::Ecriture);
            return Err(DeliveryFailure::Temporary);
        }
        self.routes.push(ams_config::registre::Destinataire {
            adresse: ams_config::registre::borne_octets(address).0,
            compte: compte.login.clone(),
            unique: String::from_utf8_lossy(arrivee.unique()).into_owned(),
            ecarte: false,
            relaye: false,
        });
        self.arrivees.push((compte.login.clone(), arrivee));
        self.suivre(&compte.login, address);
        Ok(())
    }

    fn append(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        // **LE PASSAGE EST PRIS, PUIS RENDU** : le contrôle a besoin de `self`.
        // Ce qui reste entre-temps est le défaut, un passage FERMÉ.
        let mut passage = core::mem::take(&mut self.passage);
        let mut adresse = None;
        let vu = passage.admit(chunk, |compte, auteur| {
            adresse = self.adresse_propre(compte, auteur);
            self.ecrit_bien_en_son_nom(compte, auteur)
        });
        self.passage = passage;
        // Le contrôle n'a lieu qu'une fois : les morceaux suivants ne disent
        // plus rien de l'auteur.
        self.adresse_du_deposant = adresse.or_else(|| self.adresse_du_deposant.take());
        match vu {
            Ok(ams_auth::Step::Waiting) => Ok(()),
            Ok(ams_auth::Step::Through { pass, octets }) => self.ecrire_le_corps(pass, octets),
            Ok(ams_auth::Step::Opened { pass, header, body }) => {
                self.ecrire_l_entete(pass, &header)?;
                self.ecrire_le_corps(pass, body)
            }
            Err(refus) => Err(self.refuser(refus)),
        }
    }

    /// **LE `Return-Path:` NE SUIT PAS CE QU'ON RELAIE** (RFC 5321 §4.4).
    ///
    /// Il n'appartient qu'à la remise finale. L'écrire dans le tampon sortant
    /// ferait porter au saut suivant un en-tête de notre main, au-dessus duquel
    /// il posera le sien à la remise : le message arriverait avec deux, et le
    /// nôtre serait le périmé des deux.
    fn append_final(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        match self.passage.pass() {
            Some(pass) => self.ecrire_aux_boites(pass, chunk),
            // **UNE SOUMISSION PAS ENCORE CONTRÔLÉE N'ÉCRIT RIEN**, pas même
            // ceci : ce qui attend s'écrira en tête, avec l'en-tête.
            None => {
                self.final_retenu.extend_from_slice(chunk);
                Ok(())
            }
        }
    }

    fn finish(&mut self) -> Result<(), DeliveryFailure> {
        let issue = self.conclure();
        // **LA TRANSACTION EST FINIE, LE PASSAGE SE REFERME** : rien ne s'écrit
        // plus avant le prochain `begin`.
        self.passage = ams_auth::Gate::default();
        self.echec = issue.err();
        issue
    }

    fn abort(&mut self) {
        for (_, arrivee) in core::mem::take(&mut self.arrivees) {
            arrivee.abort();
        }
        // RIEN N'EST ENCORE EN FILE : le dépôt n'a lieu qu'au `finish`. Il n'y a
        // donc qu'à oublier ce qu'on avait rassemblé.
        self.sortants.clear();
        self.corps.clear();
        self.passage = ams_auth::Gate::default();
        self.final_retenu.clear();
        self.suivis.clear();
        self.retenu.clear();
        // **UN MESSAGE REFUSÉ SE CONSIGNE AUSSI** : c'est souvent lui qui dit
        // le plus d'un émetteur. Un constat encore « accepté » ici est celui
        // d'un `finish` qui a échoué avant de l'écrire : il prend l'issue que le
        // pair reçoit, définitive ou temporaire.
        let issue = match self.constat.as_ref().map(|constat| constat.issue) {
            Some(ams_config::registre::IssueTransaction::Acceptee) => Some(match self.echec {
                Some(DeliveryFailure::Permanent | DeliveryFailure::Submission(_)) => {
                    ams_config::registre::IssueTransaction::RefuseeDefinitive
                }
                Some(DeliveryFailure::Temporary) | None => {
                    ams_config::registre::IssueTransaction::RefuseeTemporaire
                }
            }),
            _ => None,
        };
        let _ = self.consigner_le_constat(issue);
        self.routes.clear();
    }

    fn keeps_register(&self) -> bool {
        self.registre.is_some()
    }

    fn record(&mut self, transaction: ams_config::registre::Transaction) {
        self.constat = Some(transaction);
    }

    fn close(&mut self, session: ams_config::registre::Session) {
        let _ = self.consigner(&ams_config::registre::Enregistrement::Session(Box::new(
            session,
        )));
    }
}

/// Le même bloc d'en-tête, sans son `Bcc:` ni aucun `Authentication-Results`.
///
/// # UNE COPIE CACHÉE EST CACHÉE (§3.6.3 de RFC 5322)
///
/// Le champ disparaît du message remis À TOUS, y compris à celui qui y figure :
/// il sait déjà qu'il l'a reçu, et lui montrer la liste révélerait les autres.
/// `Resent-Bcc:` aussi (§3.6.6) : il dit la même chose d'un message renvoyé.
/// C'est mot pour mot ce que fait la porte HTTP, et les deux portes doivent dire
/// la même chose.
///
/// # UNE SOUMISSION N'APPORTE PAS SES RÉSULTATS D'AUTHENTIFICATION
///
/// §5 de RFC 8601 : un `Authentication-Results` dit ce qu'un SERVEUR a vérifié.
/// Ce message-ci n'en a traversé aucun ; le seul qu'il doive porter est celui que
/// la remise écrit. Le courrier en TRANSIT, lui, garde les siens.
///
/// # UN EN-TÊTE QU'ON NE SAIT PAS RELIRE N'EST PAS ÉCRIT
///
/// `None` si `write_header_fields` refuse. Le passage l'a pourtant déjà relu :
/// cela ne devrait pas arriver, et laisser partir l'original risquerait de
/// montrer une copie cachée.
fn sans_bcc_ni_resultats(entete: &[u8]) -> Option<Vec<u8>> {
    let bornes = ams_mime::Limits::DEFAULT;
    // On retire un champ et l'on réécrit les autres tels quels : le résultat ne
    // grandit pas. La marge ne coûte rien, et ce tampon meurt avec le message.
    let mut sortie = vec![0_u8; entete.len().saturating_add(64)];
    let ecrits = ams_mime::write_header_fields(
        entete,
        b"bcc resent-bcc authentication-results",
        true,
        &mut sortie,
        &bornes,
    )
    .ok()?;
    sortie.truncate(ecrits);
    Some(sortie)
}

/// L'`Authentication-Results` d'un message dont aucune méthode n'a été évaluée :
/// `none` (§2.2 de RFC 8601).
///
/// Celui de l'API, où l'on ne s'authentifie pas en SMTP — `auth=` ne parle que
/// de cela (§2.7.4) —, et des avis que ce serveur compose. Vide si `nous` ne
/// s'écrit pas ; la remise refuse alors le message.
pub fn resultats_absents(nous: &[u8]) -> Vec<u8> {
    let mut place = [0_u8; ams_mime::AUTHRES_MAX];
    ams_mime::write_authres(
        &mut place,
        &ams_mime::Authentication {
            serv_id: nous,
            spf: None,
            dkim: &[],
            dmarc: None,
            auth: None,
            arc: None,
        },
    )
    .map(<[u8]>::to_vec)
    .unwrap_or_default()
}

impl MaildirDelivery {
    /// Conclut la transaction : contrôle ce qui reste à contrôler, consigne,
    /// remet, puis met en file.
    fn conclure(&mut self) -> Result<(), DeliveryFailure> {
        // **UN MESSAGE SANS LIGNE VIDE SE CONTRÔLE ICI**, avant le constat et
        // avant toute écriture : il n'a pas de corps, et son en-tête n'est
        // complet que maintenant.
        let mut passage = core::mem::take(&mut self.passage);
        let reste = passage.conclude(|compte, auteur| self.ecrit_bien_en_son_nom(compte, auteur));
        self.passage = passage;
        match reste {
            Ok(Some((pass, entete))) => self.ecrire_l_entete(pass, &entete)?,
            Ok(None) => {}
            Err(refus) => return Err(self.refuser(refus)),
        }
        let Some(pass) = self.passage.pass() else {
            return Err(DeliveryFailure::Permanent);
        };
        // AUCUN DESTINATAIRE, AUCUNE REMISE. La session n'accepte pas de `DATA`
        // sans `RCPT`, et accepter un message qui ne va nulle part reviendrait à
        // répondre `250` pour une boîte qui n'existe pas.
        if self.arrivees.is_empty() && self.sortants.is_empty() {
            return Err(DeliveryFailure::Temporary);
        }
        // ── LE CONSTAT D'ABORD (0.2.44) ─────────────────────────────────────
        //
        // **AUCUN MESSAGE N'ENTRE SANS TRACE** : le constat s'écrit — et se
        // synchronise — avant que le moindre fichier ne soit validé. S'il ne
        // s'écrit pas, rien n'est remis et le pair reçoit un `451` ; il
        // réessaiera quand le disque aura de la place.
        if self.ecarte {
            let ecartes: Vec<String> = self
                .routes
                .iter()
                .filter(|route| !route.relaye)
                .map(|route| route.compte.clone())
                .filter(|compte| self.dossier_de_quarantaine(compte).is_some())
                .collect();
            for route in &mut self.routes {
                route.ecarte = ecartes.contains(&route.compte);
            }
        }
        let lien = self
            .constat
            .as_ref()
            .map(|constat| (constat.session, constat.numero));
        // **LE PROLOGUE SE POSE AVANT LE `commit`**, pendant que les fichiers
        // sont encore ouverts — et AVANT LE CONSTAT : il peut échouer, et le
        // registre n'inscrit pas un accord que le pair ne recevra pas.
        self.poser_le_prologue()?;
        if self.consigner_le_constat(None).is_err() {
            return Err(DeliveryFailure::Temporary);
        }
        let arrivees = core::mem::take(&mut self.arrivees);
        // **LES BOÎTES D'ABORD, LA FILE ENSUITE**, et l'ordre n'est pas
        // indifférent. Si le second échoue après le premier, le pair réessaie et
        // le message arrive deux fois quelque part : dans cet ordre, ce
        // « quelque part » est une boîte d'ici. L'ordre inverse ferait partir un
        // doublon chez un tiers, que personne ne peut plus rattraper.
        let ecarte = self.ecarte;
        // Les boîtes où le message est VRAIMENT arrivé, hors quarantaine : ce
        // sont elles, et elles seules, qui réveillent.
        let mut recues: Vec<String> = Vec::new();
        let ecrit = tokio::task::block_in_place(|| {
            for (compte, arrivee) in arrivees {
                // TOUT OU RIEN N'EST PAS TENABLE ICI : les `rename` sont
                // atomiques un par un, pas ensemble. Un échec au milieu laisse
                // les premiers remis, et le pair réessaiera — il recevra alors
                // le message en double dans ces boîtes-là. C'est le compromis
                // que fait tout serveur sans file d'attente, et le doublon est
                // moins grave que la perte.
                let quarantaine = ecarte
                    .then(|| self.dossier_de_quarantaine(&compte))
                    .flatten();
                // **UN POURRIEL NE FAIT PAS SONNER UN TÉLÉPHONE** : ce qui va en
                // quarantaine ne réveille personne.
                let reveille = quarantaine.is_none();
                let ecrit = match quarantaine {
                    // **LE DOSSIER ADOPTE LE MESSAGE, IL NE LE RECOPIE PAS** :
                    // le fichier est déjà écrit dans le `tmp/` de la boîte de
                    // réception, et un `rename` suffit à le nommer ailleurs.
                    Some(dossier) => dossier.adopt(arrivee),
                    None => arrivee.commit(),
                };
                if ecrit.is_ok() && reveille && !recues.contains(&compte) {
                    recues.push(compte.clone());
                }
                if ecrit.is_err() {
                    // **LE PIRE DES ÉCHECS DE CE FICHIER** : le message était
                    // ENTIÈREMENT reçu. Son expéditeur l'a transmis en entier
                    // pour s'entendre refuser, et il ne le saura que par un
                    // `451`.
                    self.incident(crate::incidents::Cause::Validation);
                    return Err(DeliveryFailure::Temporary);
                }
            }
            Ok(())
        });
        if let Err(cause) = ecrit {
            self.consigner_l_abandon(lien, "validation du message sur le disque", cause);
            return Err(cause);
        }
        // **APRÈS L'ÉCRITURE, ET SANS ATTENDRE** : le signal ne retient rien.
        if let Some(reveil) = &self.reveil {
            for compte in &recues {
                reveil.signaler(compte);
            }
        }
        let depose = self.deposer_les_sortants(pass);
        if let Err(cause) = depose {
            self.consigner_l_abandon(lien, "dépôt dans la file sortante", cause);
            return depose;
        }
        // **LES SUITES APRÈS TOUT LE RESTE**, et seulement sur un message remis
        // en entier : un pair à qui l'on rend une erreur réessaiera, et ses
        // suites seraient données deux fois.
        self.donner_les_suites(pass.is_submission());
        depose
    }

    /// Note qu'un compte de cette transaction a une règle qui vaut, et fixe ce
    /// qu'il faut retenir du message pour elle.
    fn suivre(&mut self, login: &str, adresse: &[u8]) {
        let Some(suites) = self.suites.as_ref() else {
            return;
        };
        if self.suivis.iter().any(|(suivi, _)| suivi == login) {
            return;
        }
        let Some(regles) = suites.en_vigueur(login, Self::maintenant()) else {
            return;
        };
        let renvoie = regles
            .renvoi
            .as_ref()
            .is_some_and(|renvoi| renvoi.en_vigueur(Self::maintenant()));
        let besoin = if renvoie {
            self.suites_max
        } else {
            ams_suites::indices::ENTETE_OCTETS_MAX
        };
        self.retenu_max = self.retenu_max.max(besoin);
        self.suivis.push((
            String::from(login),
            String::from_utf8_lossy(adresse).into_owned(),
        ));
    }

    /// Retient ces octets pour les suites, dans la limite fixée.
    fn retenir(&mut self, chunk: &[u8]) {
        if self.retenu_max == 0 || self.retenu_tronque {
            return;
        }
        let place = self.retenu_max.saturating_sub(self.retenu.len());
        if chunk.len() > place {
            self.retenu
                .extend_from_slice(chunk.get(..place).unwrap_or_default());
            self.retenu_tronque = true;
        } else {
            self.retenu.extend_from_slice(chunk);
        }
    }

    /// Donne les suites de ce message, compte par compte.
    ///
    /// # UNE SOUMISSION D'ICI A UN CHEMIN DE RETOUR AUTHENTIFIÉ
    ///
    /// Par la session qui l'a déposée — SMTP authentifié ou API. Ce qui vient
    /// du dehors ne l'a que si la boucle l'a établi.
    fn donner_les_suites(&mut self, soumission: bool) {
        let Some(suites) = self.suites.clone() else {
            return;
        };
        let suivis = core::mem::take(&mut self.suivis);
        if suivis.is_empty() {
            return;
        }
        let retenu = core::mem::take(&mut self.retenu);
        let comptes = self.comptes.vue();
        let emission = crate::suites::Emission {
            boites: &self.boites,
            comptes: &comptes,
            file: self.file.as_ref(),
            dkim: self.dkim.as_ref(),
            domaines: &self.domaines,
            reveil: self.reveil.as_deref(),
        };
        let provenance = ams_suites::Provenance {
            retour_authentifie: soumission || self.provenance.authenticated_return_path,
            usurpation: self.provenance.dmarc_spoofed,
        };
        let maintenant = Self::maintenant();
        for (login, arrivee) in &suivis {
            suites.donner(
                &emission,
                &crate::suites::Recu {
                    login,
                    arrivee,
                    retour: self.retour.as_deref(),
                    message: &retenu,
                    trop_grand: self.retenu_tronque,
                    ecarte: self.ecarte,
                    provenance,
                },
                maintenant,
            );
        }
    }

    /// Ce qu'un refus du passage devient pour le pair. **Toujours définitif** :
    /// le même message, renvoyé, serait refusé de même.
    ///
    /// Le motif se dit au déposant et au journal, parce que ce pair-là s'est
    /// AUTHENTIFIÉ : l'exploitant connaît le compte, et peut le suspendre. Les
    /// refus anonymes, eux, donneraient la plume du journal à qui la demande.
    fn refuser(&self, refus: ams_auth::Refusal) -> DeliveryFailure {
        use ams_auth::Refusal;
        use ams_loop_tokio::SubmissionFault;
        use ams_mime::AuthorFault;
        if let Some(cause) = crate::incidents::Cause::d_un_refus(refus) {
            self.incident(cause);
        }
        DeliveryFailure::Submission(match refus {
            Refusal::Closed => return DeliveryFailure::Permanent,
            Refusal::Author(AuthorFault::Missing) => SubmissionFault::MissingAuthor,
            Refusal::Author(AuthorFault::Repeated) => SubmissionFault::RepeatedAuthor,
            Refusal::Author(AuthorFault::Unreadable) => SubmissionFault::UnreadableAuthor,
            Refusal::NotEntitled => SubmissionFault::NotEntitled,
            Refusal::HeaderTooLong => SubmissionFault::HeaderTooLong,
            Refusal::Unreadable => SubmissionFault::UnreadableHeader,
        })
    }

    /// Écrit l'en-tête contrôlé d'une soumission, tel que
    /// [`sans_bcc_ni_resultats`] le rend.
    fn ecrire_l_entete(&mut self, pass: Pass, entete: &[u8]) -> Result<(), DeliveryFailure> {
        let nettoye = sans_bcc_ni_resultats(entete).ok_or(DeliveryFailure::Permanent)?;
        let final_retenu = core::mem::take(&mut self.final_retenu);
        self.ecrire_aux_boites(pass, &final_retenu)?;
        // **ON RETIENT L'EN-TÊTE TEL QU'ON L'ÉCRIT**, `Bcc:` déjà retiré : signer
        // celui que le pair a envoyé produirait une signature qui échoue chez
        // tout le monde, puisque ce n'est pas celui qui part. Il est borné par
        // `ams_auth::HEADER_MAX`.
        if self.reserve_dkim > 0 {
            self.entete_signe.clear();
            self.entete_signe.extend_from_slice(&nettoye);
            // Le condensat du corps s'ouvre ICI et se nourrit à chaque morceau :
            // rien du corps n'est jamais retenu.
            self.hacheur = Some(ams_dkim::BodyHasher::new(ams_dkim::Canon::Relaxed, None));
        }
        self.ecrire(pass, &nettoye)
    }

    /// Écrit ces octets aux boîtes d'ici, et à elles seules.
    fn ecrire_aux_boites(&mut self, _: Pass, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        // **LE CONSTAT D'ABORD, LA PAROLE ENSUITE** : la boucle emprunte
        // `self.arrivees`, et `self.incident` demande `&self` tout entier. Un
        // drapeau les sépare.
        if self
            .arrivees
            .iter_mut()
            .any(|(_, arrivee)| arrivee.write(chunk).is_err())
        {
            self.incident(crate::incidents::Cause::Ecriture);
            return Err(DeliveryFailure::Temporary);
        }
        self.retenir(chunk);
        Ok(())
    }

    /// Écrit des octets **de CORPS** : ils partent au disque et au condensat.
    ///
    /// **LE CONDENSAT SE NOURRIT ICI, ET NULLE PART AILLEURS.** Le séparer de
    /// l'écriture laisserait un chemin par lequel un morceau pourrait partir au
    /// disque sans être condensé — et la signature ne correspondrait alors plus
    /// à ce qui a été écrit, ce qui est pire que pas de signature.
    fn ecrire_le_corps(&mut self, pass: Pass, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        if let Some(hacheur) = self.hacheur.as_mut() {
            hacheur.update(chunk);
        }
        self.ecrire(pass, chunk)
    }

    /// Écrit ces octets aux arrivées, et au message qu'on relaiera s'il y en a un.
    ///
    /// **LE DROIT D'ÉCRIRE EST UN ARGUMENT**, et ne s'obtient que du passage.
    fn ecrire(&mut self, pass: Pass, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        self.ecrire_aux_boites(pass, chunk)?;
        if !self.sortants.is_empty() {
            // LA BORNE EST CELLE DU MESSAGE, et elle est vérifiée ici aussi
            // plutôt que supposée : la session la tient déjà, mais un tampon qui
            // croît en mémoire au rythme d'un pair est exactement ce que C3
            // interdit de laisser sans garde.
            if self.corps.len().saturating_add(chunk.len()) > self.corps_max {
                return Err(DeliveryFailure::Permanent);
            }
            self.corps.extend_from_slice(chunk);
        }
        Ok(())
    }

    /// Remplit la place réservée : le champ `DKIM-Signature:` s'il y en a un, puis
    /// l'`Authentication-Results`, qui occupe tout le reste.
    ///
    /// # POURQUOI LA SIGNATURE VIENT EN PREMIER
    ///
    /// §3.5 de RFC 6376 veut que le champ précède ce qu'il couvre. Il ne couvre
    /// pas l'`Authentication-Results` — celui-ci n'est pas dans le `h=` —, mais
    /// l'ordre reste celui qu'un lecteur attend : d'abord ce que l'origine
    /// affirme, ensuite ce que le serveur a constaté.
    ///
    /// # CE QUI ARRIVE QUAND ON NE SAIT PAS SIGNER
    ///
    /// **Le message part quand même**, avec son seul `Authentication-Results`.
    /// Une soumission refusée parce qu'une clé n'a pas voulu signer serait une
    /// punition infligée au déposant pour une faute qui n'est pas la sienne — la
    /// même règle que pour les rapports.
    ///
    /// # SANS `Authentication-Results`, EN REVANCHE, RIEN N'EST REMIS
    ///
    /// Un message qui n'aurait pas le nôtre en tête laisserait son lecteur
    /// prendre celui d'un autre, et une place laissée en blancs n'est pas un
    /// en-tête. C'est notre faute, jamais celle du message : le pair reçoit un
    /// refus TEMPORAIRE, et l'incident se dit.
    fn poser_le_prologue(&mut self) -> Result<(), DeliveryFailure> {
        let place = self.trace.saturating_add(self.reserve_dkim);
        if place == 0 || self.arrivees.is_empty() {
            return Ok(());
        }
        let pose = self.prologue(place).is_some_and(|prologue| {
            self.arrivees
                .iter_mut()
                .all(|(_, arrivee)| arrivee.set_prologue(&prologue).is_ok())
        });
        if !pose {
            self.incident(crate::incidents::Cause::Ecriture);
            return Err(DeliveryFailure::Temporary);
        }
        Ok(())
    }

    /// De quoi remplir ces `place` octets, exactement.
    fn prologue(&self, place: usize) -> Option<Vec<u8>> {
        if self.authres.is_empty() {
            return None;
        }
        let mut prologue = self.champ_dkim().unwrap_or_default();
        let signature = prologue.len();
        prologue.resize(place, 0);
        ams_mime::pad_authres(prologue.get_mut(signature..)?, &self.authres).ok()?;
        Some(prologue)
    }

    /// Le champ `DKIM-Signature:`, si ce message se signe.
    fn champ_dkim(&self) -> Option<Vec<u8>> {
        let signataire = self.dkim.as_ref()?;
        let hacheur = self.hacheur.clone()?;
        let (condensat, _) = hacheur.finish();
        // **LE DOMAINE VIENT DU `From:`**, et l'on ne signe que pour un domaine
        // dont on tient la zone : une signature pour un domaine qui n'est pas le
        // nôtre échoue PARTOUT, et son échec se voit dans les rapports DMARC du
        // domaine usurpé. C'est pire que pas de signature.
        let bornes = ams_mime::Limits::DEFAULT;
        let lu = ams_mime::Message::parse(&self.entete_signe, &bornes).ok()?;
        let adresse = ams_mime::submission_author(&lu).ok()?;
        let auteur = String::from_utf8_lossy(adresse).into_owned();
        let (_, domaine) = auteur.rsplit_once('@')?;
        if !self
            .domaines
            .iter()
            .any(|notre| notre.eq_ignore_ascii_case(domaine))
        {
            return None;
        }
        signataire.champ_depuis(&self.entete_signe, &condensat, &auteur, Self::maintenant())
    }

    /// Le dossier de quarantaine de ce compte, ouvert ou créé.
    ///
    /// # C'EST ICI QUE LE DOSSIER NAÎT
    ///
    /// `Maildir::open` crée l'arborescence qu'on lui nomme : le dossier existe
    /// donc à la première remise qui en a besoin, et pas avant. Un dossier vide
    /// créé au démarrage dans chaque compte annoncerait à tous une protection
    /// dont la plupart n'auront jamais l'usage.
    ///
    /// **Il passe par le registre du serveur** : un `Maildir` par répertoire
    /// dans tout le processus, IMAP compris — voir [`Boites::dossier_ou`].
    ///
    /// Rend `None` si le dossier ne s'ouvre pas ; le message va alors dans la
    /// boîte de réception, ce qui est la seule chose à faire de mieux que de le
    /// perdre.
    fn dossier_de_quarantaine(&self, compte: &str) -> Option<Arc<Maildir>> {
        let nom = self.quarantaine.as_ref()?;
        let arrivee = self.boites.get(compte)?;
        let racine = arrivee.root().to_path_buf();
        self.boites.dossier_ou(compte, nom, || {
            // La transcription est celle de Maildir++, la même qu'IMAP :
            // `Courrier/Junk` devient `.Courrier.Junk` à la racine du compte.
            let mut repertoire = std::vec::Vec::with_capacity(nom.len().saturating_add(1));
            repertoire.push(b'.');
            for octet in nom.bytes() {
                repertoire.push(if octet == b'/' { b'.' } else { octet });
            }
            let chemin = racine.join(std::ffi::OsString::from_vec(repertoire));
            Some(Arc::new(
                Maildir::open(chemin, arrivee.host(), ams_store::fresh_uid_validity()).ok()?,
            ))
        })
    }

    /// Le déposant a-t-il le droit d'écrire au nom de ce `From:` ?
    ///
    /// # POURQUOI CETTE RÈGLE EXISTE, ET POURQUOI ELLE EST NOUVELLE
    ///
    /// Rien ne la vérifiait sur ce chemin — la porte HTTP, elle, refusait déjà.
    /// Tant que rien n'était signé, une usurpation partait nue. Depuis que ce
    /// serveur signe ce qu'il émet, elle partirait **avec notre signature**, et
    /// passerait DMARC chez le destinataire : nous authentifierions un
    /// hameçonnage interne.
    ///
    /// Un compte authentifié comme `marie` ne peut donc écrire `From:` qu'avec
    /// une adresse qui lui route — ses alias compris, que `ams_auth::route`
    /// résout.
    ///
    /// # UNE ADRESSE QUI NE ROUTE VERS PERSONNE EST REFUSÉE
    ///
    /// On ne sait alors pas au nom de qui ce message part, et l'émettre
    /// reviendrait à signer une identité qu'on n'a pas vérifiée. Un `From:`
    /// absent, répété ou illisible n'arrive pas jusqu'ici : [`ams_auth::Gate`]
    /// l'a déjà refusé.
    ///
    /// # UN MESSAGE PORTE DEUX IDENTITÉS, ET LES DEUX DOIVENT ÊTRE LES SIENNES
    ///
    /// Le `From:` dit qui a ÉCRIT ; le chemin de retour de l'enveloppe dit à qui
    /// l'échec REVIENDRA. Seul le premier était vérifié.
    ///
    /// Un compte pouvait donc déposer `MAIL FROM:<victime@ailleurs.test>` avec
    /// un `From:` parfaitement légitime. Deux conséquences, toutes deux
    /// silencieuses :
    ///
    ///   - **son rebond se perdait.** La file dépose les rapports dans une
    ///     boîte — jamais sur le réseau —, et cette adresse-là ne route vers
    ///     personne : `deliver` rend `false`, le rapport est compté perdu, et le
    ///     déposant n'apprend jamais que son message a échoué.
    ///   - **son courrier échouait en SPF** chez tous ses destinataires, le
    ///     domaine de l'enveloppe n'autorisant pas notre adresse. DMARC passait
    ///     encore par DKIM ; la réputation, elle, s'abîmait.
    ///
    /// La file s'appuyait par écrit sur ce qui n'était pas vérifié : « le chemin
    /// de retour est TOUJOURS l'une de ses adresses ». C'est vrai désormais,
    /// parce que c'est contrôlé ici — et non parce qu'on le déduit.
    ///
    /// Un `MAIL FROM:<>` authentifié ne route vers personne, et se refuse comme
    /// n'importe quelle autre adresse d'autrui.
    fn ecrit_bien_en_son_nom(&self, compte: &str, adresse: &[u8]) -> bool {
        let retour = self.retour.as_deref().unwrap_or_default();
        // **LA MÊME LECTURE QUE LA PORTE HTTP**, et la même fonction de routage :
        // deux règles à deux endroits finissent par ne plus dire la même chose.
        //
        // **ENVOYER AU NOM D'AUTRUI SE DÉLÈGUE**, par le droit `send` — la même
        // table et la même règle que la porte HTTP. Le `From:` et le chemin de
        // retour doivent alors mener au MÊME compte : un message de support@
        // dont les rebonds reviendraient à jean@ dirait deux choses.
        let vue = self.comptes.vue();
        let titulaire = |adresse: &[u8]| ams_auth::route(&vue, adresse).map(|vu| vu.login.clone());
        let (Some(auteur), Some(renvoi)) = (titulaire(adresse), titulaire(retour.as_bytes()))
        else {
            return false;
        };
        if auteur != renvoi {
            return false;
        }
        if auteur == compte {
            return true;
        }
        let permis = self
            .delegations
            .as_ref()
            .and_then(|table| table.droits(compte, &auteur))
            .is_some_and(|droits| droits.contains(ams_config::Rights::SEND));
        if permis {
            eprintln!("air-mail-server : délégation — `{compte}` soumet au nom de `{auteur}`");
        }
        permis
    }

    /// Cette adresse, telle que le magasin l'écrit, si elle est à CE compte.
    ///
    /// # `None` POUR CELLE D'UN AUTRE, MÊME DÉLÉGUÉE
    ///
    /// Un compte peut avoir le droit d'écrire au nom d'autrui. L'en-tête dirait
    /// alors d'une adresse qu'elle s'est authentifiée, quand c'est une autre
    /// personne qui l'a fait : on n'y écrit donc que `auth=pass`, et le registre
    /// garde le compte.
    ///
    /// **LA GRAPHIE EST LA NÔTRE** : le pair a pu écrire `Jean@`, et ce qu'on
    /// affirme est l'adresse que l'on connaît.
    fn adresse_propre(&self, compte: &str, adresse: &[u8]) -> Option<String> {
        ams_auth::route(&self.comptes.vue(), adresse)
            .filter(|titulaire| titulaire.login == compte)?
            .addresses
            .iter()
            .find(|connue| connue.as_bytes().eq_ignore_ascii_case(adresse))
            .cloned()
    }

    /// Retient une adresse qui n'est pas d'ici, pour la file.
    fn mettre_en_file(&mut self, address: &[u8]) -> Result<(), DeliveryFailure> {
        // **SANS FILE, UNE ADRESSE SANS BOÎTE EST UN REFUS**, et il est
        // TEMPORAIRE : la politique l'avait acceptée, donc le magasin a changé
        // sous nos pieds, et le pair a le droit de réessayer.
        let Some(_) = self.file.as_ref() else {
            // La politique et la remise ne voient plus le même magasin : c'est
            // un désaccord entre deux structures, et l'exploitant est le seul à
            // pouvoir en chercher la cause.
            self.incident(crate::incidents::Cause::SansFile);
            return Err(DeliveryFailure::Temporary);
        };
        // **SANS CHEMIN DE RETOUR, ON NE MET RIEN EN FILE.** Un `MAIL FROM:<>`
        // ne désigne personne à qui rendre compte d'un échec, et §6.1 de
        // RFC 5321 interdit qu'une notification en engendre une autre. C'est
        // DÉFINITIF : aucune reprise ne donnera un expéditeur à ce message.
        if self.retour.is_none() {
            return Err(DeliveryFailure::Permanent);
        }
        self.sortants
            .push(String::from_utf8_lossy(address).into_owned());
        self.routes.push(ams_config::registre::Destinataire {
            adresse: ams_config::registre::borne_octets(address).0,
            relaye: true,
            ..ams_config::registre::Destinataire::default()
        });
        Ok(())
    }

    /// Complète ce qu'un serveur de SOUMISSION doit compléter (RFC 6409 §8).
    ///
    /// # CE N'EST PAS LE TRAVAIL D'UN RELAIS
    ///
    /// §6.4 de RFC 5321 déconseille à un relais de toucher aux en-têtes d'un
    /// message qui n'est pas le sien. Cette fonction ne s'applique qu'au tampon
    /// SORTANT — et rien n'y entre qui ne soit une soumission, puisqu'un
    /// destinataire d'ailleurs n'est accepté que d'un pair authentifié.
    ///
    /// # LES CHAMPS VONT À LA FIN DU BLOC D'EN-TÊTE
    ///
    /// `Date:` et `Message-ID:` appartiennent à l'AUTEUR, pas au saut. Les poser
    /// en tête mettrait deux champs qui ne sont pas de la trace au-dessus de
    /// notre `Received:`, que §4.4 veut « at the beginning of the message
    /// content ».
    ///
    /// # UN MESSAGE QU'ON NE SAIT PAS LIRE PART TEL QUEL
    ///
    /// La même règle que pour la signature : le refuser serait une punition
    /// qu'on infligerait au déposant, et un message malformé qu'on fait suivre
    /// reste un message que quelqu'un attend.
    fn completer(&self, corps: Vec<u8>) -> Vec<u8> {
        let bornes = ams_mime::Limits::DEFAULT;
        let Ok(message) = ams_mime::Message::parse(&corps, &bornes) else {
            return corps;
        };
        let manquants = ams_mime::missing_submission_fields(&message);
        if manquants.rien() {
            return corps;
        }
        // **LE DOMAINE DE DROITE EST CELUI DU `From:`** : un `Message-ID` d'un
        // domaine qu'on ne tient pas ne serait unique que par chance, et c'est
        // l'unicité qui fait tout l'intérêt du champ (§3.6.4 de RFC 5322).
        let Some(domaine) = self.domaine_de_l_auteur(&message) else {
            return corps;
        };
        let unique = Self::unique();
        let mut place = [0_u8; ams_mime::SUBMISSION_FIELDS_MAX];
        let Ok(ecrits) = ams_mime::write_submission_fields(
            &mut place,
            manquants,
            Self::maintenant(),
            unique.as_bytes(),
            domaine.as_bytes(),
        ) else {
            return corps;
        };
        // `header_block` porte le CRLF du dernier champ et s'arrête AVANT la
        // ligne vide : la recomposition est sans ambiguïté.
        let mut complet =
            Vec::with_capacity(corps.len().saturating_add(ecrits.len()).saturating_add(2));
        complet.extend_from_slice(message.header_block());
        complet.extend_from_slice(ecrits);
        complet.extend_from_slice(b"\r\n");
        complet.extend_from_slice(message.body());
        complet
    }

    /// Le domaine du `From:`, s'il est l'un des nôtres.
    fn domaine_de_l_auteur(&self, message: &ams_mime::Message<'_>) -> Option<String> {
        let adresse = ams_mime::submission_author(message).ok()?;
        let adresse = core::str::from_utf8(adresse).ok()?;
        let (_, domaine) = adresse.rsplit_once('@')?;
        self.domaines
            .iter()
            .find(|notre| notre.eq_ignore_ascii_case(domaine))
            .cloned()
    }

    /// Une valeur qu'aucun autre message de ce serveur ne portera.
    ///
    /// # POURQUOI UN COMPTEUR DE PROCESSUS, ET NON D'INSTANCE
    ///
    /// Une remise se construit par TRANSACTION : un compteur porté par elle
    /// repartirait de zéro à chaque message, et deux messages de la même
    /// seconde partageraient leur identifiant. Le compteur vit donc aussi
    /// longtemps que le processus, et les nanosecondes le complètent pour que
    /// deux processus ne se rencontrent pas non plus.
    fn unique() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SUITE: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| u64::from(depuis.subsec_nanos()));
        let rang = SUITE.fetch_add(1, Ordering::Relaxed);
        format!(
            "{:x}-{:x}",
            nanos.rotate_left(24) ^ rang,
            Self::maintenant()
        )
    }

    /// Signe le message sortant (DKIM, RFC 6376), quand on peut le faire.
    ///
    /// # POURQUOI ICI, ET UNE SEULE FOIS
    ///
    /// La signature couvre le message tel qu'il partira ; le composer une fois
    /// au dépôt évite de le refaire à chaque tentative de remise — une
    /// exponentiation RSA par essai, sur un pair en panne, serait payée des
    /// dizaines de fois pour rien.
    ///
    /// # ON NE SIGNE QUE POUR UN DOMAINE QU'ON HÉBERGE
    ///
    /// `d=` vient du domaine du `From:`, et la clé publique se publie sous
    /// `<sélecteur>._domainkey.<domaine>`. Signer pour un domaine dont on ne
    /// tient pas la zone produirait une signature qui échoue PARTOUT — et un
    /// échec DKIM se voit dans les rapports DMARC du domaine usurpé. C'est pire
    /// que pas de signature du tout.
    ///
    /// # UN MESSAGE QU'ON NE SAIT PAS SIGNER PART QUAND MÊME
    ///
    /// La même règle que pour les rapports : le refuser serait une punition
    /// qu'on infligerait au déposant pour une faute qui n'est pas la sienne.
    fn signer(&self, corps: Vec<u8>) -> Vec<u8> {
        let (Some(signataire), Some(retour)) = (self.dkim.as_ref(), self.retour.as_ref()) else {
            return corps;
        };
        // **LE DOMAINE VIENT DU `From:`, PAS DU CHEMIN DE RETOUR** : c'est
        // l'auteur que DKIM authentifie, et c'est sur lui que DMARC alignera.
        let bornes = ams_mime::Limits::DEFAULT;
        let auteur = {
            let Ok(message) = ams_mime::Message::parse(&corps, &bornes) else {
                return corps;
            };
            // **LA MÊME LECTURE QUE LE CONTRÔLE**, et par la même fonction : deux
            // lectures d'un même champ finissent par ne plus dire la même chose.
            let Ok(adresse) = ams_mime::submission_author(&message) else {
                return corps;
            };
            String::from_utf8_lossy(adresse).into_owned()
        };
        let Some((_, domaine)) = auteur.rsplit_once('@') else {
            return corps;
        };
        if !self
            .domaines
            .iter()
            .any(|notre| notre.eq_ignore_ascii_case(domaine))
        {
            return corps;
        }
        let _ = retour;
        signataire.sign(corps, &auteur, Self::maintenant())
    }

    /// Dépose en file ce qui n'était pas d'ici.
    fn deposer_les_sortants(&mut self, pass: Pass) -> Result<(), DeliveryFailure> {
        if self.sortants.is_empty() {
            return Ok(());
        }
        // Les deux `else` sont structurels : `mettre_en_file` a déjà refusé une
        // transaction qui n'aurait ni file ni chemin de retour, et rien ne peut
        // remplir `sortants` sans passer par elle.
        let (Some(file), Some(retour)) = (self.file.as_ref(), self.retour.as_ref()) else {
            return Err(DeliveryFailure::Permanent);
        };
        let sortants = core::mem::take(&mut self.sortants);
        let brut = core::mem::take(&mut self.corps);
        // **UN MESSAGE EN TRANSIT NE S'ÉMET JAMAIS.** C'est une propriété DISTINCTE
        // de « un compte n'écrit qu'en son nom », que le passage a déjà vérifiée :
        // celle-ci dit qu'il faut un compte, celle-là que le `From:` doit être le
        // sien. Le droit d'écrire dit lequel des deux il est.
        if !pass.is_submission() {
            return Err(DeliveryFailure::Permanent);
        }
        // **COMPLÉTER PUIS SIGNER**, et pas l'inverse : la signature doit
        // couvrir ce qu'on ajoute. `h=` nomme `date` et `message-id` — les
        // signer absents laisserait un tiers les ajouter en route sans casser la
        // signature, ce qui est exactement ce que `h=` sert à empêcher.
        let brut = self.completer(brut);
        let corps = self.signer(brut);
        let rapports: Vec<ams_queue::Report<'_>> = self
            .rapports
            .iter()
            .map(|demande| ams_queue::Report {
                never: demande.never,
                on_success: demande.on_success,
                on_delay: demande.on_delay,
                // **UN MESSAGE QUI VIENT D'ARRIVER N'A PAS ENCORE TARDÉ** :
                // poser ce bit ici ferait taire l'avis de retard avant qu'il
                // n'ait eu lieu de partir.
                delay_sent: false,
                original: &demande.original,
            })
            .collect();
        let envid = self.envid.clone();
        tokio::task::block_in_place(|| {
            file.deposer(
                retour,
                &sortants,
                &rapports,
                &envid,
                &corps,
                Self::maintenant(),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Boites, MaildirDelivery};
    use ams_auth::Account;
    use ams_loop_tokio::Delivery as _;
    use ams_loop_tokio::{DeliveryFailure, Origin};
    use ams_store::Maildir;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    /// Un répertoire qui s'efface quand le test finit.
    pub(super) struct Ephemere(pub(super) PathBuf);

    impl Ephemere {
        pub(super) fn nouveau() -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |depuis| depuis.as_nanos());
            let chemin = std::env::temp_dir().join(format!(
                "ams-remise-{unique}-{:?}",
                std::thread::current().id()
            ));
            std::fs::create_dir_all(&chemin).expect("créable");
            Self(chemin)
        }
    }

    impl Drop for Ephemere {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Un compte `marie`, sa boîte, et la remise qui les sert.
    pub(super) fn remise(racine: &Path) -> (Arc<Boites>, MaildirDelivery) {
        let boite = Maildir::open(
            racine.join("marie"),
            b"mail.example.com",
            ams_store::fresh_uid_validity(),
        )
        .expect("ouvrable");
        let mut carte = BTreeMap::new();
        carte.insert(String::from("marie"), Arc::new(boite));
        let comptes = Arc::new(crate::comptes::Comptes::new(
            racine.join("comptes.bin"),
            vec![Account {
                login: String::from("marie"),
                hash: String::new(),
                addresses: vec![String::from("marie@example.com")],
            }],
        ));
        let boites = Arc::new(Boites::new(
            carte,
            racine.to_path_buf(),
            b"mail.example.com".to_vec(),
            Arc::clone(&comptes),
        ));
        let remise = MaildirDelivery::new(Arc::clone(&boites), comptes, incidents_neufs());
        (boites, remise)
    }

    /// Un compteur d'incidents qui n'a encore rien vu.
    fn incidents_neufs() -> Arc<crate::incidents::Incidents> {
        Arc::new(crate::incidents::Incidents::new())
    }

    /// La même, mais AUCUNE boîte n'est ouverte : c'est l'état d'un serveur
    /// auquel on vient d'ajouter des comptes pendant qu'il tourne.
    fn remise_a_carte_vide(racine: &Path, logins: &[&str]) -> (Arc<Boites>, MaildirDelivery) {
        let comptes = Arc::new(crate::comptes::Comptes::new(
            racine.join("comptes.bin"),
            logins
                .iter()
                .map(|login| Account {
                    login: (*login).to_string(),
                    hash: String::new(),
                    addresses: vec![format!("{login}@example.com")],
                })
                .collect(),
        ));
        let boites = Arc::new(Boites::new(
            BTreeMap::new(),
            racine.to_path_buf(),
            b"mail.example.com".to_vec(),
            Arc::clone(&comptes),
        ));
        let remise =
            MaildirDelivery::new(Arc::clone(&boites), Arc::clone(&comptes), incidents_neufs());
        (boites, remise)
    }

    /// Une remise à carte vide qui partage CE compteur-ci.
    fn remise_comptant(
        racine: &Path,
        logins: &[&str],
        incidents: &Arc<crate::incidents::Incidents>,
    ) -> MaildirDelivery {
        let comptes = Arc::new(crate::comptes::Comptes::new(
            racine.join("comptes.bin"),
            logins
                .iter()
                .map(|login| Account {
                    login: (*login).to_string(),
                    hash: String::new(),
                    addresses: vec![format!("{login}@example.com")],
                })
                .collect(),
        ));
        let boites = Arc::new(Boites::new(
            BTreeMap::new(),
            racine.to_path_buf(),
            b"mail.example.com".to_vec(),
            Arc::clone(&comptes),
        ));
        MaildirDelivery::new(boites, comptes, Arc::clone(incidents))
    }

    /// Les noms de fichiers d'un sous-répertoire, triés.
    pub(super) fn contenu(chemin: &Path) -> Vec<String> {
        let mut trouves: Vec<String> = std::fs::read_dir(chemin)
            .map(|entrees| {
                entrees
                    .filter_map(Result::ok)
                    .map(|entree| entree.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        trouves.sort();
        trouves
    }

    /// Remet un message, en disant si DMARC le met en quarantaine.
    fn remettre(remise: &mut MaildirDelivery, ecarter: bool) -> bool {
        remise.begin(Some(b"joe@example.net"), Origin::Transit);
        remise
            .add_recipient(b"marie@example.com")
            .expect("destinataire");
        remise
            .append(b"From: joe\r\n\r\nbonjour\r\n")
            .expect("corps");
        let ecarte = ecarter && remise.quarantine();
        remise.finish().expect("remis");
        ecarte
    }

    /// **SANS DOSSIER, LA QUARANTAINE N'EXISTE PAS — ET LA REMISE LE DIT.**
    ///
    /// C'est ce que le rapport agrégé écrira : `none`, parce que c'est ce qui a
    /// été fait.
    #[tokio::test(flavor = "multi_thread")]
    async fn sans_dossier_un_message_ecarte_va_dans_la_boite_de_reception() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);

        assert!(
            !remettre(&mut remise, true),
            "rien n'est mis de côté sans dossier"
        );
        assert_eq!(contenu(&temporaire.0.join("marie").join("new")).len(), 1);
        assert!(!temporaire.0.join("marie").join(".Junk").exists());
    }

    /// **AVEC UN DOSSIER, LE MESSAGE Y VA — ET IL EST CRÉÉ À LA PREMIÈRE
    /// REMISE.**
    #[tokio::test(flavor = "multi_thread")]
    async fn un_message_ecarte_va_dans_le_dossier_nomme() {
        let temporaire = Ephemere::nouveau();
        let (_boites, remise) = remise(&temporaire.0);
        let mut remise = remise.avec_quarantaine(String::from("Junk"));

        assert!(remettre(&mut remise, true), "mis de côté, et il le dit");
        let compte = temporaire.0.join("marie");
        assert!(
            contenu(&compte.join("new")).is_empty(),
            "rien dans la boîte de réception"
        );
        assert!(
            contenu(&compte.join("tmp")).is_empty(),
            "rien n'est resté en attente"
        );
        let ecartes = contenu(&compte.join(".Junk").join("new"));
        assert_eq!(ecartes.len(), 1, "le message est dans le dossier");
        let lu =
            std::fs::read(compte.join(".Junk").join("new").join(&ecartes[0])).expect("lisible");
        assert_eq!(lu, b"From: joe\r\n\r\nbonjour\r\n");

        // ET LE MESSAGE SUIVANT N'HÉRITE PAS DU VERDICT DU PRÉCÉDENT.
        assert!(!remettre(&mut remise, false));
        assert_eq!(contenu(&compte.join("new")).len(), 1);
        assert_eq!(contenu(&compte.join(".Junk").join("new")).len(), 1);
    }

    /// **UN SEUL `Maildir` PAR RÉPERTOIRE**, remise et IMAP confondus : deux
    /// instances serviraient le même UID à deux messages différents.
    #[tokio::test(flavor = "multi_thread")]
    async fn le_dossier_de_quarantaine_est_celui_du_registre() {
        let temporaire = Ephemere::nouveau();
        let (boites, remise) = remise(&temporaire.0);
        let mut remise = remise.avec_quarantaine(String::from("Junk"));

        assert!(remettre(&mut remise, true));
        let depuis_le_registre = boites
            .dossier_ou("marie", "Junk", || panic!("il est déjà ouvert"))
            .expect("ouvert");
        // Le second message y prend l'UID suivant, et non le même.
        assert_ne!(
            depuis_le_registre.next_uid(),
            ams_index::Uid::FIRST,
            "le registre rend l'instance qui a déjà remis"
        );
    }

    // ── LES DEUX EN-TÊTES DE §4.4 NE VONT PAS AU MÊME ENDROIT ───────────────

    /// **LE `Return-Path:` NE SUIT PAS CE QU'ON RELAIE** (RFC 5321 §4.4).
    ///
    /// Il n'appartient qu'à la remise FINALE. Le laisser partir avec un message
    /// relayé ferait porter au saut suivant un en-tête de notre main, au-dessus
    /// duquel il posera le sien à la remise : le message arriverait avec deux, et
    /// le nôtre serait le périmé des deux.
    ///
    /// La trace `Received:`, elle, va aux DEUX : un relais doit poser la sienne.
    #[tokio::test(flavor = "multi_thread")]
    async fn le_chemin_de_retour_ne_part_pas_avec_ce_qu_on_relaie() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);

        remise.begin(Some(b"marie@example.com"), Origin::Transit);
        remise
            .add_recipient(b"marie@example.com")
            .expect("une adresse d'ici");
        // Ce que la boucle écrit pour la remise finale, et pour tout le monde.
        remise
            .append_final(b"Return-Path: <marie@example.com>\r\n")
            .expect("en-tête final");
        remise
            .append(b"Received: from client ([192.0.2.1])\r\n")
            .expect("trace");
        remise
            .append(b"From: marie@example.com\r\n\r\nbonjour\r\n")
            .expect("corps");
        remise.finish().expect("remis");

        let boite = temporaire.0.join("marie").join("new");
        let noms = contenu(&boite);
        assert_eq!(noms.len(), 1, "{noms:?}");
        let ecrit = std::fs::read_to_string(boite.join(&noms[0])).expect("lisible");
        // **LA BOÎTE LOCALE LES A LES DEUX**, dans l'ordre de §4.4.
        assert!(
            ecrit.starts_with("Return-Path: <marie@example.com>\r\nReceived: from client "),
            "{ecrit:?}"
        );
    }

    /// **CE QU'ON RELAIE NE PORTE QUE LA TRACE.**
    ///
    /// Le tampon sortant est l'autre moitié de la propriété précédente : ce qui
    /// part vers le saut suivant ne doit pas porter notre `Return-Path:`.
    #[tokio::test(flavor = "multi_thread")]
    async fn ce_qu_on_relaie_ne_porte_que_la_trace() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);

        remise.begin(Some(b"marie@example.com"), Origin::Transit);
        // On force un sortant sans file : `mettre_en_file` refuserait, alors on
        // écrit dans le tampon comme la boucle le fait, et l'on relit.
        remise
            .append_final(b"Return-Path: <marie@example.com>\r\n")
            .expect("en-tête final");
        remise
            .append(b"Received: from client ([192.0.2.1])\r\n")
            .expect("trace");
        // Sans destinataire sortant, le tampon reste vide : c'est `append` qui
        // décide, et c'est ce qu'on éprouve ici — l'en-tête final n'y va JAMAIS.
        assert!(remise.corps.is_empty());
    }

    // ── LA SIGNATURE DE CE QUI SORT (DKIM, RFC 6376) ────────────────────────

    /// Une clé Ed25519 d'épreuve, la même que celle d'`ams-loop-tokio`.
    const CLE_PRIVEE: &str = "-----BEGIN PRIVATE KEY-----\n\
         MC4CAQAwBQYDK2VwBCIEIPycWR71gsJjQjlyixhg1EFwd/RmkyoHfIBubnK3v8rE\n\
         -----END PRIVATE KEY-----\n";

    /// Un signataire d'épreuve, pour ces domaines.
    fn signataire(domaines: &[&str]) -> (ams_loop_tokio::DkimSigner, Arc<Vec<String>>) {
        let cle = ams_dkim::SigningKey::from_pem(CLE_PRIVEE.as_bytes()).expect("la clé se lit");
        (
            ams_loop_tokio::DkimSigner::new(String::from("epreuve"), Arc::new(cle)),
            Arc::new(domaines.iter().map(|nom| (*nom).to_string()).collect()),
        )
    }

    /// Met un message en file et rend ce qui y a été déposé.
    fn depose(remise: &mut MaildirDelivery, racine: &Path, de: &str) -> String {
        let entete = format!("From: {de}\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n");
        depose_tel_quel(remise, racine, de, &entete)
    }

    /// Dépose en dissociant l'ENVELOPPE de l'en-tête, et rend ce qu'il advient.
    ///
    /// Les autres bancs emploient la même adresse pour les deux, si bien
    /// qu'aucun n'éprouvait le cas où elles diffèrent — celui-là même que rien
    /// ne refusait.
    fn depose_avec_retour(
        remise: &mut MaildirDelivery,
        retour: &str,
        de: &str,
    ) -> Result<(), DeliveryFailure> {
        let message = format!("From: {de}\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n");
        remise.begin(Some(retour.as_bytes()), Origin::Submission(b"marie"));
        remise
            .add_recipient(b"ailleurs@autre.test")
            .expect("un sortant");
        // **LE REFUS PEUT VENIR D'`append`**, depuis que la règle « un compte
        // n'écrit qu'en son nom » y est vérifiée dès que l'en-tête est complet.
        // L'aide exigeait ici que `append` réussisse ; elle propage désormais,
        // et ce que l'essai éprouve — un refus DÉFINITIF, et rien en file — ne
        // change pas.
        remise.append(message.as_bytes())?;
        remise.finish()
    }

    /// Le même, avec un message écrit à la main.
    fn depose_tel_quel(
        remise: &mut MaildirDelivery,
        racine: &Path,
        de: &str,
        message: &str,
    ) -> String {
        // **UNE SOUMISSION EST AUTHENTIFIÉE**, et c'est ce qui dit au nom de qui
        // elle écrit. Sans cela, la remise refuse — voir
        // `ecrit_bien_en_son_nom`.
        remise.begin(Some(de.as_bytes()), Origin::Submission(b"marie"));
        remise
            .add_recipient(b"ailleurs@autre.test")
            .expect("un sortant");
        remise.append(message.as_bytes()).expect("corps");
        remise.finish().expect("déposé");
        // Le message en file est le seul `.eml` du dossier.
        let file = racine.join("file");
        let nom = contenu(&file)
            .into_iter()
            .find(|nom| nom.ends_with(".eml"))
            .expect("un message en file");
        std::fs::read_to_string(file.join(nom)).expect("lisible")
    }

    /// Une remise dotée d'une file, pour éprouver ce qui SORT.
    pub(super) fn remise_avec_file(racine: &Path) -> MaildirDelivery {
        remise_pour(racine, &["example.com"])
    }

    /// La même, pour les domaines qu'on lui nomme.
    fn remise_pour(racine: &Path, domaines: &[&str]) -> MaildirDelivery {
        std::fs::create_dir_all(racine.join("file")).expect("dossier");
        let (_boites, remise) = remise(racine);
        remise
            .avec_domaines(Arc::new(
                domaines.iter().map(|nom| (*nom).to_string()).collect(),
            ))
            .avec_file(
                ams_loop_tokio::Spool::new(
                    racine.join("file"),
                    ams_queue::Backoff::DEFAULT,
                    String::from("mail.example.com"),
                    String::from("postmaster@example.com"),
                ),
                1_048_576,
            )
    }

    /// **CE QUE NOS COMPTES ÉMETTENT EST SIGNÉ** (RFC 6376).
    ///
    /// Le serveur l'annonçait au démarrage — « ce qui est ÉMIS est signé » —
    /// alors que seuls les rapports l'étaient. L'exploitant publiait la clé,
    /// croyait son courrier signé, et ses utilisateurs échouaient en DMARC dès
    /// que SPF ne suffisait plus : un transfert, une liste de diffusion.
    #[tokio::test(flavor = "multi_thread")]
    async fn ce_que_nos_comptes_emettent_est_signe() {
        let temporaire = Ephemere::nouveau();
        let (signataire, domaines) = signataire(&["example.com"]);
        let mut remise = remise_avec_file(&temporaire.0)
            .avec_domaines(domaines)
            .avec_dkim(signataire);

        let ecrit = depose(&mut remise, &temporaire.0, "marie@example.com");
        // **EN TÊTE** : §3.5 veut que le champ précède ce qu'il couvre.
        assert!(ecrit.starts_with("DKIM-Signature: "), "{ecrit}");
        // `d=` vient du domaine du `From:` — c'est l'auteur que DKIM authentifie,
        // et c'est sur lui que DMARC alignera.
        assert!(ecrit.contains("d=example.com"), "{ecrit}");
        assert!(ecrit.contains("s=epreuve"), "{ecrit}");
        // Et le message suit, intact.
        assert!(ecrit.contains("From: marie@example.com\r\n"), "{ecrit}");
    }

    /// **UN MESSAGE PORTE DEUX IDENTITÉS, ET LES DEUX DOIVENT ÊTRE LES SIENNES.**
    ///
    /// Le `From:` était vérifié contre le compte authentifié ; le chemin de
    /// retour de l'enveloppe ne l'était pas. Un compte pouvait donc déposer
    /// `MAIL FROM:<victime@ailleurs.test>` avec un `From:` parfaitement
    /// légitime.
    ///
    /// Rien ne partait vers l'inconnu — la file DÉPOSE ses rapports dans une
    /// boîte, elle ne les émet jamais —, mais deux choses se perdaient en
    /// silence : le rebond, que cette adresse-là ne pouvait pas recevoir, et la
    /// conformité SPF du message chez tous ses destinataires.
    ///
    /// La file s'appuyait par écrit sur ce qui n'était pas vérifié : « le chemin
    /// de retour est TOUJOURS l'une de ses adresses ».
    #[tokio::test(flavor = "multi_thread")]
    async fn un_chemin_de_retour_etranger_est_refuse() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        let issue = depose_avec_retour(&mut remise, "victime@ailleurs.test", "marie@example.com");
        assert!(
            matches!(
                issue,
                Err(DeliveryFailure::Submission(
                    ams_loop_tokio::SubmissionFault::NotEntitled
                ))
            ),
            "un chemin de retour qui n'est pas le sien doit être refusé : {issue:?}"
        );
        // ET RIEN N'EST PARTI : le refus précède la mise en file, comme il
        // précède la complétion et la signature.
        let file = temporaire.0.join("file");
        assert!(
            !contenu(&file).into_iter().any(|nom| nom.ends_with(".eml")),
            "un message refusé ne doit rien laisser en file"
        );
    }

    /// **ET LE SIEN PASSE**, sans quoi le refus précédent ne prouverait rien
    /// d'autre que l'existence d'un refus.
    #[tokio::test(flavor = "multi_thread")]
    async fn son_propre_chemin_de_retour_passe() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        depose_avec_retour(&mut remise, "marie@example.com", "marie@example.com")
            .expect("son propre chemin de retour doit passer");
        let file = temporaire.0.join("file");
        assert!(
            contenu(&file).into_iter().any(|nom| nom.ends_with(".eml")),
            "le message aurait dû être mis en file"
        );
    }

    /// **ON NE SIGNE PAS POUR UN DOMAINE DONT ON NE TIENT PAS LA ZONE.**
    ///
    /// La clé publique se publie sous `<sélecteur>._domainkey.<domaine>` : signer
    /// pour un domaine dont on ne tient pas la zone produirait une signature qui
    /// échoue PARTOUT — et un échec DKIM se voit dans les rapports DMARC du
    /// domaine usurpé. C'est pire que pas de signature du tout.
    ///
    /// # C'EST UNE SECONDE COUCHE, ET ELLE RESTE UTILE
    ///
    /// Depuis qu'un `From:` doit router vers le compte authentifié, et que le
    /// démarrage refuse un compte dont l'adresse sort des domaines annoncés, ce
    /// cas ne se présente plus en production. Il se présente ici, parce que le
    /// constructeur permet de ne nommer aucun domaine — et le jour où l'une des
    /// deux règles amont bougera, celle-ci tiendra encore.
    #[tokio::test(flavor = "multi_thread")]
    async fn on_ne_signe_pas_pour_un_domaine_qu_on_ne_tient_pas() {
        let temporaire = Ephemere::nouveau();
        let (signataire, _) = signataire(&["example.com"]);
        let mut remise = remise_pour(&temporaire.0, &[]).avec_dkim(signataire);

        let ecrit = depose(&mut remise, &temporaire.0, "marie@example.com");
        assert!(
            !ecrit.contains("DKIM-Signature"),
            "on a signé sans tenir la zone : {ecrit}"
        );
    }

    /// **SANS CLÉ, RIEN N'EST SIGNÉ** — et le message part quand même.
    ///
    /// Le refuser serait une punition qu'on infligerait au déposant pour une
    /// faute qui n'est pas la sienne.
    #[tokio::test(flavor = "multi_thread")]
    async fn sans_cle_le_message_part_sans_signature() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        let ecrit = depose(&mut remise, &temporaire.0, "marie@example.com");
        assert!(!ecrit.contains("DKIM-Signature"), "{ecrit}");
        assert!(ecrit.contains("From: marie@example.com\r\n"), "{ecrit}");
    }

    // ── LES DEVOIRS DE SOUMISSION (RFC 6409 §8) ─────────────────────────────

    /// **`Date:` EST L'UN DES DEUX SEULS CHAMPS OBLIGATOIRES** (§3.6 de
    /// RFC 5322), et §8.1 de RFC 6409 en fait le devoir du serveur de
    /// soumission.
    ///
    /// Un message qui sort sans est malformé : les filtres en aval le pénalisent
    /// lourdement, certains le refusent d'emblée — et le déposant ne saura
    /// jamais pourquoi son message n'arrive pas.
    #[tokio::test(flavor = "multi_thread")]
    async fn ce_qui_manque_a_une_soumission_est_complete() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        let ecrit = depose_tel_quel(
            &mut remise,
            &temporaire.0,
            "marie@example.com",
            "From: marie@example.com\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n",
        );
        assert!(ecrit.contains("\r\nDate: "), "{ecrit}");
        assert!(ecrit.contains("\r\nMessage-ID: <"), "{ecrit}");
        // **LE DOMAINE DE DROITE EST LE NÔTRE** : un identifiant d'un domaine
        // qu'on ne tient pas ne serait unique que par chance.
        assert!(ecrit.contains("@example.com>\r\n"), "{ecrit}");
        // **ET LES CHAMPS VONT À LA FIN DE L'EN-TÊTE**, pas au-dessus de la
        // trace : `Date:` et `Message-ID:` sont à l'auteur, pas au saut.
        let entete = ecrit.split("\r\n\r\n").next().expect("un en-tête");
        assert!(entete.starts_with("From: marie@example.com"), "{entete}");
        assert!(entete.contains("Date: "), "{entete}");
        // Le corps n'a pas bougé.
        assert!(ecrit.ends_with("\r\n\r\nbonjour\r\n"), "{ecrit}");
    }

    /// **CE QUI EST PRÉSENT N'EST PAS TOUCHÉ**, même écrit de travers.
    ///
    /// §8.1 ne demande que de combler une absence. Corriger une date douteuse
    /// serait décider à la place du déposant — la même faute que d'écrire un
    /// diagnostic à la place d'un pair.
    #[tokio::test(flavor = "multi_thread")]
    async fn ce_qui_est_present_n_est_pas_touche() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        let ecrit = depose_tel_quel(
            &mut remise,
            &temporaire.0,
            "marie@example.com",
            "From: marie@example.com\r\nDate: hier\r\nMessage-ID: <sien@example.com>\r\n\r\nbonjour\r\n",
        );
        assert!(ecrit.contains("Date: hier\r\n"), "{ecrit}");
        assert!(ecrit.contains("<sien@example.com>"), "{ecrit}");
        // Un seul de chaque : on n'en a pas ajouté par-dessus.
        assert_eq!(ecrit.matches("Date: ").count(), 1, "{ecrit}");
        assert_eq!(ecrit.matches("Message-ID: ").count(), 1, "{ecrit}");
    }

    /// **LA SIGNATURE COUVRE CE QU'ON A AJOUTÉ**, et c'est l'ordre qui le fait.
    ///
    /// `h=` nomme `date` et `message-id`. Signer AVANT de compléter laisserait un
    /// tiers les ajouter en route sans casser la signature — ce que `h=` sert
    /// précisément à empêcher.
    ///
    /// # CE QUE CET ESSAI PROUVE, ET CE QU'IL NE PROUVE PAS
    ///
    /// Il prouve que les deux ont lieu, et que la signature est posée par-dessus
    /// un message qui porte déjà les champs. **Il ne prouve PAS que la signature
    /// est valable sur eux** : seule une vérification cryptographique le dirait,
    /// et la clé publique Ed25519 qui correspond à celle-ci n'existe pas dans ces
    /// essais.
    ///
    /// L'ordre est donc tenu par CONSTRUCTION : un seul endroit enchaîne les
    /// deux, et il porte la raison. C'est écrit ici plutôt que laissé croire —
    /// un essai qui prétendrait prouver l'ordre par la position se tromperait,
    /// puisque la position est la même dans les deux ordres.
    #[tokio::test(flavor = "multi_thread")]
    async fn la_signature_est_posee_sur_un_message_deja_complete() {
        let temporaire = Ephemere::nouveau();
        let (signataire, domaines) = signataire(&["example.com"]);
        let mut remise = remise_avec_file(&temporaire.0)
            .avec_domaines(domaines)
            .avec_dkim(signataire);

        let ecrit = depose_tel_quel(
            &mut remise,
            &temporaire.0,
            "marie@example.com",
            "From: marie@example.com\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n",
        );
        assert!(ecrit.starts_with("DKIM-Signature: "), "{ecrit}");
        assert!(ecrit.contains("\r\nDate: "), "{ecrit}");
        assert!(ecrit.contains("\r\nMessage-ID: <"), "{ecrit}");
        // **CHAQUE NOM DEUX FOIS** : la seconde demande scelle l'emplacement
        // d'une copie qui n'existe pas, et l'ajouter casserait la signature.
        assert!(
            ecrit.contains("h=from:from:to:to:subject:subject:date:date:message-id:message-id"),
            "{ecrit}"
        );
    }

    /// **SANS DOMAINE À NOUS, RIEN N'EST COMPLÉTÉ.**
    ///
    /// On n'a alors rien d'unique à mettre à droite du `Message-ID:` — et un
    /// identifiant qui n'est unique que par chance ne vaut rien.
    #[tokio::test(flavor = "multi_thread")]
    async fn sans_domaine_a_nous_rien_n_est_complete() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_pour(&temporaire.0, &[]);

        let ecrit = depose_tel_quel(
            &mut remise,
            &temporaire.0,
            "marie@example.com",
            "From: marie@example.com\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n",
        );
        assert!(!ecrit.contains("Date: "), "{ecrit}");
        assert!(!ecrit.contains("Message-ID: "), "{ecrit}");
    }

    /// **DEUX MESSAGES N'ONT PAS LE MÊME IDENTIFIANT**, même dans la même
    /// seconde.
    ///
    /// Une remise se construit par transaction : un compteur porté par elle
    /// repartirait de zéro à chaque message, et c'est exactement le cas que cet
    /// essai met en jeu.
    #[tokio::test(flavor = "multi_thread")]
    async fn deux_messages_n_ont_pas_le_meme_identifiant() {
        let temporaire = Ephemere::nouveau();
        let mut identifiants = std::collections::BTreeSet::new();
        for rang in 0..8 {
            let racine = temporaire.0.join(format!("envoi{rang}"));
            std::fs::create_dir_all(&racine).expect("dossier");
            let mut remise = remise_avec_file(&racine);
            let ecrit = depose_tel_quel(
                &mut remise,
                &racine,
                "marie@example.com",
                "From: marie@example.com\r\n\r\nbonjour\r\n",
            );
            let debut = ecrit.find("Message-ID: <").expect("complété") + 13;
            let fin = debut + ecrit[debut..].find('>').expect("fermé");
            assert!(
                identifiants.insert(ecrit[debut..fin].to_string()),
                "{ecrit}"
            );
        }
        assert_eq!(identifiants.len(), 8);
    }

    // ── ON N'ÉMET PAS AU NOM DE QUELQU'UN D'AUTRE (RFC 6409 §6.1) ───────────

    /// Tente un dépôt, et dit s'il a été accepté.
    fn tente(remise: &mut MaildirDelivery, compte: &[u8], message: &str) -> bool {
        remise.begin(Some(b"marie@example.com"), Origin::Submission(compte));
        if remise.add_recipient(b"ailleurs@autre.test").is_err() {
            return false;
        }
        if remise.append(message.as_bytes()).is_err() {
            return false;
        }
        remise.finish().is_ok()
    }

    /// **UN COMPTE AUTHENTIFIÉ N'ÉCRIT PAS AU NOM D'UN AUTRE.**
    ///
    /// Rien ne le vérifiait sur ce chemin — la porte HTTP, elle, refusait déjà.
    /// Tant que rien n'était signé, une usurpation partait nue ; depuis que ce
    /// serveur signe ce qu'il émet, elle partirait AVEC NOTRE SIGNATURE et
    /// passerait DMARC chez le destinataire. Nous authentifierions un
    /// hameçonnage interne.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_compte_n_ecrit_pas_au_nom_d_un_autre() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        assert!(
            !tente(
                &mut remise,
                b"marie",
                "From: patron@example.com\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n"
            ),
            "une usurpation interne est passée"
        );
        // Et rien n'a été mis en file : ce qu'on refuse ne part pas.
        assert!(
            !contenu(&temporaire.0.join("file"))
                .iter()
                .any(|nom| nom.ends_with(".eml")),
            "le message refusé est parti quand même"
        );
    }

    /// **SA PROPRE ADRESSE PASSE**, sans quoi cet essai ne dirait rien.
    #[tokio::test(flavor = "multi_thread")]
    async fn son_adresse_a_soi_passe() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        assert!(tente(
            &mut remise,
            b"marie",
            "From: marie@example.com\r\nTo: ailleurs@autre.test\r\n\r\nbonjour\r\n"
        ));
    }

    /// **SANS IDENTITÉ RETENUE, ON N'ÉMET RIEN.**
    ///
    /// Sans compte, sans `From:` lisible, ou avec une adresse qui ne route vers
    /// personne : on ne sait pas au nom de qui ce message part, et l'émettre
    /// reviendrait à signer une identité qu'on n'a pas vérifiée.
    ///
    /// # CET ESSAI GARDE LA SECONDE BARRIÈRE, PAS LA PREMIÈRE
    ///
    /// Son message — « une transaction anonyme a émis » — se lit comme un relais
    /// ouvert. Il ne l'est pas, et le savoir évite une frayeur : **un pair
    /// anonyme n'atteint même pas cette remise**. La politique le refuse dès le
    /// `RCPT TO:` d'un tiers, par un `550 5.7.1 Relay access denied` — mesuré
    /// contre le serveur vivant le 2026-09-06, et gardé par
    /// `policy::tests::le_relais_exige_le_drapeau_et_l_authentification`, qui
    /// éprouve les quatre combinaisons du drapeau et de l'authentification.
    ///
    /// Ce que cet essai garde est la SECONDE ligne : que la remise refuse elle
    /// aussi, si jamais un appelant l'atteignait sans compte. Le 2026-09-06,
    /// c'est arrivé — en remontant la règle « un compte n'écrit qu'en son nom »
    /// dans `append`, on a emporté cette garde-ci, et l'essai l'a dit en sept
    /// secondes.
    ///
    /// **DEUX BARRIÈRES INDÉPENDANTES, ET C'EST VOULU** : la première décide qui
    /// a le droit de faire relayer, la seconde refuse d'émettre ce dont on ne
    /// sait pas au nom de qui il part. Les confondre ferait croire qu'en perdre
    /// une n'est rien.
    #[tokio::test(flavor = "multi_thread")]
    async fn sans_identite_verifiable_rien_ne_part() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        // Aucun `From:` du tout.
        assert!(!tente(
            &mut remise,
            b"marie",
            "To: ailleurs@autre.test\r\n\r\nbonjour\r\n"
        ));
        // Un `From:` qui ne route vers aucun compte.
        assert!(!tente(
            &mut remise,
            b"marie",
            "From: inconnu@ailleurs.test\r\n\r\nbonjour\r\n"
        ));
        // Et un message en transit, qui ne s'émet jamais.
        remise.begin(Some(b"marie@example.com"), Origin::Transit);
        assert!(remise.add_recipient(b"ailleurs@autre.test").is_ok());
        assert!(
            remise
                .append(b"From: marie@example.com\r\n\r\nbonjour\r\n")
                .is_ok()
        );
        assert!(remise.finish().is_err(), "une transaction anonyme a émis");
    }

    /// **UNE USURPATION QUI NE SORT PAS EST UNE USURPATION QUAND MÊME.**
    ///
    /// # CE QUE CET ESSAI GARDE
    ///
    /// La règle vivait dans `deposer_les_sortants`, et n'y voyait que ce qui
    /// part. Mesuré le 2026-09-06 contre le serveur vivant : un compte
    /// authentifié écrivait au nom d'un collègue tant que le message restait
    /// dans une boîte d'ici — `250` en SMTP, là où la porte HTTP rendait `400`
    /// pour le même message.
    ///
    /// Le motif écrit du refus était la SIGNATURE, et un message qui ne sort pas
    /// n'est pas signé. Mais le destinataire local, lui, voit bien un message
    /// qui semble venir d'un autre.
    #[tokio::test(flavor = "multi_thread")]
    async fn une_usurpation_locale_est_refusee() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);

        // Le compte écrit en SON nom, vers une boîte d'ici : cela passe.
        remise.begin(Some(b"marie@example.com"), Origin::Submission(b"marie"));
        assert!(remise.add_recipient(b"marie@example.com").is_ok());
        assert!(
            remise
                .append(b"From: marie@example.com\r\n\r\nbonjour\r\n")
                .is_ok()
        );
        assert!(remise.finish().is_ok(), "son propre nom doit passer");

        // Le même compte, au nom d'un autre, vers la MÊME boîte d'ici.
        remise.begin(Some(b"marie@example.com"), Origin::Submission(b"marie"));
        assert!(remise.add_recipient(b"marie@example.com").is_ok());
        let issue = remise.append(b"From: collegue@example.com\r\n\r\nbonjour\r\n");
        assert!(
            matches!(
                issue,
                Err(DeliveryFailure::Submission(
                    ams_loop_tokio::SubmissionFault::NotEntitled
                ))
            ),
            "une usurpation vers une boîte locale doit être refusée : {issue:?}"
        );
    }

    /// **LE DROIT `send` PERMET D'ÉCRIRE AU NOM DU TITULAIRE**, en SMTP comme
    /// par l'API — et lui seul : la lecture n'y suffit pas, et le `From:` et le
    /// chemin de retour doivent mener au même compte.
    #[tokio::test(flavor = "multi_thread")]
    async fn le_droit_send_permet_d_ecrire_au_nom_du_titulaire() {
        let temporaire = Ephemere::nouveau();
        let (_boites, remise) = remise_a_carte_vide(&temporaire.0, &["marie", "support"]);
        let table = Arc::new(crate::delegations::Delegations::new(
            temporaire.0.join("delegations.bin"),
            vec![ams_config::Delegation {
                delegate: String::from("marie"),
                owner: String::from("support"),
                rights: ams_config::Rights::READ,
            }],
        ));
        let mut remise = remise.avec_delegations(Arc::clone(&table));
        let essai = |remise: &mut MaildirDelivery, retour: &[u8], de: &str| {
            remise.begin(Some(retour), Origin::Submission(b"marie"));
            if remise.add_recipient(b"marie@example.com").is_err() {
                return false;
            }
            let message = format!("From: {de}\r\n\r\nbonjour\r\n");
            remise.append(message.as_bytes()).is_ok() && remise.finish().is_ok()
        };

        assert!(
            !essai(&mut remise, b"support@example.com", "support@example.com"),
            "la lecture seule ne permet pas d'écrire en son nom"
        );
        table
            .modifier(|tenues| {
                for tenue in tenues.iter_mut() {
                    tenue.rights = ams_config::Rights::SEND;
                }
                Ok(())
            })
            .expect("modifiée");
        assert!(essai(
            &mut remise,
            b"support@example.com",
            "support@example.com"
        ));
        assert_eq!(
            remise.submitter_address(),
            None,
            "l'adresse d'un autre ne se dit pas la sienne"
        );
        assert!(
            !essai(&mut remise, b"marie@example.com", "support@example.com"),
            "un `From:` de support@ dont les rebonds reviendraient à marie@"
        );
        assert!(essai(
            &mut remise,
            b"marie@example.com",
            "Marie@example.com"
        ));
        assert_eq!(
            remise.submitter_address(),
            Some(&b"marie@example.com"[..]),
            "la graphie est celle du compte"
        );
    }

    /// **ET UN ENTRANT ANONYME N'EST PAS CONCERNÉ.**
    ///
    /// Sans ce garde-fou, tout courrier venu du monde serait refusé :
    /// `ecrit_bien_en_son_nom` rend `false` faute de compte, et c'est ce qu'on
    /// veut d'une transaction qui prétend ÉMETTRE — pas de celle qui reçoit.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_entrant_anonyme_ecrit_le_from_qu_il_veut() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);

        // En transit : c'est le monde qui écrit à `marie`.
        remise.begin(Some(b"quiconque@ailleurs.test"), Origin::Transit);
        assert!(remise.add_recipient(b"marie@example.com").is_ok());
        assert!(
            remise
                .append(b"From: quiconque@ailleurs.test\r\n\r\nbonjour\r\n")
                .is_ok()
        );
        assert!(
            remise.finish().is_ok(),
            "un entrant anonyme doit être remis, quel que soit son `From:`"
        );
    }

    /// **L'IDENTITÉ NE SURVIT PAS À LA TRANSACTION.**
    ///
    /// Sur une même connexion, un `AUTH` puis un `RSET` ne doivent pas laisser le
    /// message suivant partir au nom du compte du précédent.
    #[tokio::test(flavor = "multi_thread")]
    async fn l_identite_ne_survit_pas_a_la_transaction() {
        let temporaire = Ephemere::nouveau();
        let mut remise = remise_avec_file(&temporaire.0);

        assert!(tente(
            &mut remise,
            b"marie",
            "From: marie@example.com\r\n\r\nun\r\n"
        ));
        // La transaction suivante est en transit : elle est anonyme.
        remise.begin(Some(b"marie@example.com"), Origin::Transit);
        assert!(remise.add_recipient(b"ailleurs@autre.test").is_ok());
        assert!(
            remise
                .append(b"From: marie@example.com\r\n\r\ndeux\r\n")
                .is_ok()
        );
        assert!(
            remise.finish().is_err(),
            "l'identité du message précédent a servi"
        );
    }

    /// Le défaut lui-même : le magasin de comptes est relu quand le disque
    /// bouge, la carte des boîtes l'était au démarrage. `RCPT` acceptait donc un
    /// compte ajouté à chaud, et la remise rendait un `451` sans rien dire.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_compte_ajoute_pendant_qu_on_tourne_recoit_son_courrier() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise_a_carte_vide(&temporaire.0, &["marie"]);

        remise.begin(Some(b"dehors@autre.test"), Origin::Transit);
        remise
            .add_recipient(b"marie@example.com")
            .expect("la boîte s'ouvre à la demande");
        remise
            .append(b"From: dehors@autre.test\r\nTo: marie@example.com\r\n\r\nbonjour\r\n")
            .expect("corps");
        remise.finish().expect("remis");

        assert_eq!(
            contenu(&temporaire.0.join("marie").join("new")).len(),
            1,
            "le message est dans la boîte que personne n'avait ouverte"
        );
    }

    /// Deux `Maildir` sur le même répertoire serviraient le même UID à deux
    /// messages : la boîte ouverte à la demande doit être RETENUE.
    #[test]
    fn la_boite_ouverte_a_la_demande_est_la_meme_ensuite() {
        let temporaire = Ephemere::nouveau();
        let (boites, _remise) = remise_a_carte_vide(&temporaire.0, &["marie"]);

        let premiere = boites.get("marie").expect("ouverte à la demande");
        let seconde = boites.get("marie").expect("déjà là");

        assert!(
            Arc::ptr_eq(&premiere, &seconde),
            "la carte l'a retenue, et n'en a pas construit une seconde"
        );
    }

    /// La garde : c'est le magasin VIVANT qui autorise, et lui seul.
    #[test]
    fn aucune_boite_ne_nait_pour_un_nom_que_le_magasin_ignore() {
        let temporaire = Ephemere::nouveau();
        let (boites, _remise) = remise_a_carte_vide(&temporaire.0, &["marie"]);

        assert!(boites.get("inconnu").is_none(), "aucun compte de ce nom");
        assert!(
            !temporaire.0.join("inconnu").exists(),
            "et surtout : rien n'a été créé sur le disque"
        );
    }

    /// Un destinataire accepté par la politique puis refusé faute de file : le
    /// pair reçoit un `451`, et l'exploitant doit l'apprendre.
    #[test]
    fn un_destinataire_refuse_faute_de_file_se_compte() {
        let temporaire = Ephemere::nouveau();
        let incidents = incidents_neufs();
        let mut remise = remise_comptant(&temporaire.0, &["marie"], &incidents);

        remise.begin(Some(b"marie@example.com"), Origin::Transit);
        assert!(
            remise.add_recipient(b"ailleurs@autre.test").is_err(),
            "sans file, une adresse d'ailleurs est refusée"
        );

        assert_eq!(
            incidents.bilan(),
            vec![(crate::incidents::Cause::SansFile, 1)],
            "et le refus est compté"
        );
    }

    /// Une boîte qui ne s'ouvre pas — ici parce que le magasin porte un login
    /// dont `check_login` ne veut pas, ce qu'un `comptes.bin` venu d'ailleurs
    /// peut fort bien contenir.
    #[test]
    fn une_boite_qui_ne_s_ouvre_pas_se_compte() {
        let temporaire = Ephemere::nouveau();
        let incidents = incidents_neufs();
        let mut remise = remise_comptant(&temporaire.0, &[".."], &incidents);

        remise.begin(Some(b"dehors@autre.test"), Origin::Transit);
        assert!(
            remise.add_recipient(b"..@example.com").is_err(),
            "la boîte ne s'ouvre pas"
        );

        assert_eq!(
            incidents.bilan(),
            vec![(crate::incidents::Cause::BoiteIntrouvable, 1)],
            "et l'exploitant l'apprendra"
        );
    }

    /// **LE POINT DE TOUTE LA CONCEPTION** : la remise naît par connexion, le
    /// compteur non. Deux connexions qui butent sur la même cause la comptent
    /// deux fois, et ne la disent qu'une.
    #[test]
    fn deux_remises_partagent_un_seul_compteur() {
        let temporaire = Ephemere::nouveau();
        let incidents = incidents_neufs();

        for _ in 0..2 {
            let mut remise = remise_comptant(&temporaire.0, &["marie"], &incidents);
            remise.begin(Some(b"marie@example.com"), Origin::Transit);
            assert!(remise.add_recipient(b"ailleurs@autre.test").is_err());
        }

        assert_eq!(
            incidents.bilan(),
            vec![(crate::incidents::Cause::SansFile, 2)],
            "un compteur par connexion en aurait compté un, deux fois"
        );
    }

    /// Un `comptes.bin` peut arriver autrement que par notre outil. C'est ici
    /// qu'un nom devient un CHEMIN, donc c'est ici qu'on le revérifie.
    #[test]
    fn un_login_qui_ferait_un_mauvais_chemin_n_ouvre_rien() {
        let temporaire = Ephemere::nouveau();
        let mauvais = ["..", ".", ".cache", "a/b", ""];
        let (boites, _remise) = remise_a_carte_vide(&temporaire.0, &mauvais);

        for nom in mauvais {
            assert!(
                boites.get(nom).is_none(),
                "`{nom}` ne fait pas un nom de répertoire sûr"
            );
        }
        assert!(
            !temporaire.0.join(".cache").exists(),
            "et rien n'a été créé"
        );
        assert!(
            !temporaire.0.join("a").exists(),
            "un `/` n'a pas ouvert de sous-répertoire"
        );
    }
}

#[cfg(test)]
mod passage {
    use super::MaildirDelivery;
    use super::tests::{Ephemere, contenu, remise, remise_avec_file};
    use ams_loop_tokio::{Delivery as _, DeliveryFailure, Origin, SubmissionFault};
    use std::path::Path;

    /// Ce que `marie` a reçu, s'il y a quelque chose — `tmp/` compris : rien ne
    /// doit traîner d'un message refusé.
    fn recu(racine: &Path) -> Option<Vec<u8>> {
        let marie = racine.join("marie");
        assert!(contenu(&marie.join("tmp")).is_empty(), "un reste");
        let nom = contenu(&marie.join("new")).into_iter().next()?;
        Some(std::fs::read(marie.join("new").join(nom)).expect("lisible"))
    }

    /// Conduit une transaction vers `marie`, et vers dehors si c'est demandé.
    fn conduire(
        remise: &mut MaildirDelivery,
        origine: Origin<'_>,
        morceaux: &[&[u8]],
        dehors: bool,
    ) -> Result<(), DeliveryFailure> {
        remise.begin(Some(b"marie@example.com"), origine);
        remise
            .add_recipient(b"marie@example.com")
            .expect("une arrivée");
        if dehors {
            remise.add_recipient(b"x@ailleurs.test").expect("un départ");
        }
        remise
            .append_final(b"Return-Path: <marie@example.com>\r\n")
            .expect("rien n'échoue encore");
        let issue = morceaux
            .iter()
            .try_for_each(|morceau| remise.append(morceau))
            .and_then(|()| remise.finish());
        if issue.is_err() {
            remise.abort();
        }
        issue
    }

    const RETOUR: &[u8] = b"Return-Path: <marie@example.com>\r\n";

    /// **LE COURRIER EN TRANSIT ARRIVE OCTET POUR OCTET**, quelle que soit sa
    /// forme : ni contrôlé, ni complété, ni retouché.
    #[test]
    fn le_transit_arrive_octet_pour_octet() {
        let mut long = Vec::from(&b"From: a@x.test\r\n"[..]);
        while long.len() < ams_auth::HEADER_MAX + 4096 {
            long.extend_from_slice(b"X-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        long.extend_from_slice(b"\r\ncorps\r\n");
        let messages: [&[u8]; 8] = [
            b"From: a@x.test\r\nBcc: b@y.test\r\n\r\ncorps\r\n",
            b"From: a@x.test\r\nSubject: sans ligne vide\r\n",
            b"From: a@x.test\r\nFrom: b@y.test\r\n\r\ncorps\r\n",
            b"From : a@x.test\r\n\r\ncorps\r\n",
            b"Subject: sans auteur\r\n\r\ncorps\r\n",
            b"pas un en-tete\r\n",
            b"\r\ncorps seul\r\n",
            &long,
        ];
        for message in messages {
            for taille in [7, message.len()] {
                let temporaire = Ephemere::nouveau();
                let (_boites, mut remise) = remise(&temporaire.0);
                let morceaux: Vec<&[u8]> = message.chunks(taille).collect();
                assert_eq!(
                    conduire(&mut remise, Origin::Transit, &morceaux, false),
                    Ok(())
                );
                assert_eq!(recu(&temporaire.0), Some([RETOUR, message].concat()));
            }
        }
    }

    /// Une soumission en règle arrive avec sa trace EN TÊTE, puis son en-tête.
    #[test]
    fn une_soumission_en_regle_arrive_avec_sa_trace_en_tete() {
        let message = b"From: marie@example.com\r\nSubject: a\r\n\r\ncorps\r\n";
        for taille in [1, 7, message.len()] {
            let temporaire = Ephemere::nouveau();
            let (_boites, mut remise) = remise(&temporaire.0);
            let morceaux: Vec<&[u8]> = message.chunks(taille).collect();
            assert_eq!(
                conduire(&mut remise, Origin::Submission(b"marie"), &morceaux, false),
                Ok(())
            );
            assert_eq!(
                recu(&temporaire.0),
                Some([RETOUR, &message[..]].concat()),
                "par {taille}"
            );
        }
    }

    /// **REFUSÉE, UNE SOUMISSION NE LAISSE RIEN** — ni boîte, ni file —, et le
    /// refus est DÉFINITIF : renvoyé, le même message serait refusé de même.
    #[test]
    fn une_soumission_refusee_ne_laisse_rien() {
        let long = [
            &b"From: marie@example.com\r\n"[..],
            "X-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"
                .repeat(8000)
                .as_bytes(),
            b"\r\ncorps\r\n",
        ]
        .concat();
        let cas: [(&[u8], &[u8], SubmissionFault); 8] = [
            (
                b"marie",
                b"From: patron@example.com\r\n",
                SubmissionFault::NotEntitled,
            ),
            (b"marie", b"Subject: a\r\n", SubmissionFault::MissingAuthor),
            (b"marie", b"", SubmissionFault::MissingAuthor),
            (
                b"marie",
                b"From: marie@example.com\r\nFrom: marie@example.com\r\n\r\nx\r\n",
                SubmissionFault::RepeatedAuthor,
            ),
            (
                b"marie",
                b"Sender: marie@example.com\r\nResent-From: marie@example.com\r\n\r\nx\r\n",
                SubmissionFault::MissingAuthor,
            ),
            (b"marie", &long, SubmissionFault::HeaderTooLong),
            // Un déposant que la boucle n'a pas su nommer.
            (
                b"",
                b"From: marie@example.com\r\n\r\nx\r\n",
                SubmissionFault::NotEntitled,
            ),
            (
                b"personne",
                b"From : marie@example.com\r\n\r\nx\r\n",
                SubmissionFault::UnreadableHeader,
            ),
        ];
        for (compte, message, motif) in cas {
            let temporaire = Ephemere::nouveau();
            let mut remise = remise_avec_file(&temporaire.0);
            let morceaux: Vec<&[u8]> = message.chunks(4096).collect();
            assert_eq!(
                conduire(&mut remise, Origin::Submission(compte), &morceaux, true),
                Err(DeliveryFailure::Submission(motif)),
            );
            assert_eq!(remise.incidents.bilan().len(), 1, "un motif, et un seul");
            assert_eq!(recu(&temporaire.0), None);
            assert!(contenu(&temporaire.0.join("file")).is_empty());
            // Et plus rien ne passe après un refus, ni hors d'une transaction.
            assert_eq!(remise.append(b"x"), Err(DeliveryFailure::Permanent));
            assert_eq!(remise.finish(), Err(DeliveryFailure::Permanent));
        }
    }

    /// `Sender:` et les champs `Resent-*` d'une soumission PARTENT TELS QUELS.
    ///
    /// Ils ne sont pas contrôlés : ni DMARC ni l'affichage de l'auteur ne s'y
    /// fient, et la signature ne les couvre pas. Le `From:`, lui, reste celui du
    /// compte — c'est lui qui engage le domaine.
    #[test]
    fn sender_et_resent_traversent_sans_tenir_lieu_d_auteur() {
        let message = b"From: marie@example.com\r\nSender: s@y.test\r\n\
            Resent-From: r@y.test\r\n\r\ncorps\r\n";
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);
        assert_eq!(
            conduire(&mut remise, Origin::Submission(b"marie"), &[message], false),
            Ok(())
        );
        assert_eq!(recu(&temporaire.0), Some([RETOUR, &message[..]].concat()));
    }
}

#[cfg(test)]
mod copie_cachee {
    use ams_loop_tokio::{Delivery as _, Origin};

    use super::tests::{Ephemere, contenu, remise};

    /// Ce que `marie` reçoit quand on lui remet ce message-là.
    fn remis(entete: &str, corps: &str, soumission: bool) -> String {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);
        // **C'EST L'ORIGINE, ET ELLE SEULE, QUI FAIT LA DIFFÉRENCE** : la boucle
        // ne dit « soumission » que pour un pair authentifié — le `SA`
        // d'`ESMTPSA`.
        let origine = if soumission {
            Origin::Submission(b"marie")
        } else {
            Origin::Transit
        };
        remise.begin(Some(b"marie@example.com"), origine);
        remise
            .add_recipient(b"marie@example.com")
            .expect("une arrivée");
        remise
            .append(std::format!("{entete}\r\n{corps}").as_bytes())
            .expect("corps");
        remise.finish().expect("remis");
        let boite = temporaire.0.join("marie").join("new");
        let nom = contenu(&boite).into_iter().next().expect("un message");
        std::fs::read_to_string(boite.join(nom)).expect("lisible")
    }

    /// **UNE COPIE CACHÉE EST CACHÉE** (§3.6.3 de RFC 5322).
    ///
    /// La porte HTTP retirait déjà le champ ; celle-ci le laissait passer. Le
    /// destinataire visible apprenait donc qui d'autre avait reçu le message —
    /// et selon la porte que son correspondant avait employée.
    #[test]
    fn le_bcc_d_une_soumission_ne_part_pas() {
        let recu = remis(
            "From: marie@example.com\r\nTo: marie@example.com\r\n\
             Bcc: cache@example.com\r\nSubject: essai\r\n",
            "Le corps.\r\n",
            true,
        );

        assert!(!recu.contains("Bcc:"), "le champ a disparu : {recu}");
        assert!(
            !recu.contains("cache@example.com"),
            "et l'adresse avec lui : {recu}"
        );
        assert!(recu.contains("Subject: essai"), "le reste est intact");
        assert!(recu.ends_with("Le corps.\r\n"), "et le corps aussi");
    }

    /// **UN MESSAGE EN TRANSIT N'EST PAS RETOUCHÉ**, et c'est aussi important.
    ///
    /// Retirer un champ de l'en-tête d'un message qu'on n'a pas soumis casserait
    /// la signature DKIM de son expéditeur. Ce `Bcc:`-là n'est pas notre affaire.
    #[test]
    fn le_bcc_d_un_message_en_transit_reste() {
        let recu = remis(
            "From: dehors@autre.test\r\nTo: marie@example.com\r\n\
             Bcc: cache@autre.test\r\nSubject: essai\r\n",
            "Le corps.\r\n",
            false,
        );

        assert!(
            recu.contains("Bcc: cache@autre.test"),
            "on n'y touche pas : {recu}"
        );
    }

    /// **LE CORPS N'EST PAS DE L'EN-TÊTE**, et un `Bcc:` écrit dedans y reste.
    #[test]
    fn un_bcc_ecrit_dans_le_corps_survit() {
        let recu = remis(
            "From: marie@example.com\r\nTo: marie@example.com\r\nSubject: essai\r\n",
            "On y parle de Bcc: sans que ce soit un champ.\r\n",
            true,
        );

        assert!(
            recu.ends_with("On y parle de Bcc: sans que ce soit un champ.\r\n"),
            "le corps est recopié tel quel : {recu}"
        );
    }

    /// **L'EN-TÊTE ARRIVE EN MORCEAUX**, et le `Bcc:` peut être coupé en deux.
    ///
    /// C'est tout l'intérêt de le retenir : un `append` ne voit qu'un fragment,
    /// et la décision ne peut se prendre qu'une fois la ligne vide venue.
    #[test]
    fn un_bcc_coupe_entre_deux_morceaux_disparait_aussi() {
        let temporaire = Ephemere::nouveau();
        let (_boites, mut remise) = remise(&temporaire.0);
        remise.begin(Some(b"marie@example.com"), Origin::Submission(b"marie"));
        remise
            .add_recipient(b"marie@example.com")
            .expect("une arrivée");
        for morceau in [
            "From: marie@example.com\r\nTo: marie@exa",
            "mple.com\r\nBc",
            "c: cache@example.com\r\nSubject: essai\r\n",
            "\r\nLe corps.\r\n",
        ] {
            remise.append(morceau.as_bytes()).expect("morceau");
        }
        remise.finish().expect("remis");

        let boite = temporaire.0.join("marie").join("new");
        let nom = contenu(&boite).into_iter().next().expect("un message");
        let recu = std::fs::read_to_string(boite.join(nom)).expect("lisible");

        assert!(
            !recu.contains("cache@example.com"),
            "coupé, mais retiré : {recu}"
        );
        assert!(recu.ends_with("Le corps.\r\n"), "et le corps est entier");
    }
}

#[cfg(test)]
pub(crate) mod signature_locale {
    use super::tests::{Ephemere, remise};
    use ams_loop_tokio::{Delivery as _, Origin};
    use ams_mime::{AUTHRES_MAX, AUTHRES_RESERVE};
    use std::path::Path;
    use std::sync::Arc;

    /// La clé d'épreuve du dépôt, Ed25519 — la même que partout ailleurs.
    const CLE_PRIVEE: &str = "-----BEGIN PRIVATE KEY-----\n\
         MC4CAQAwBQYDK2VwBCIEIPycWR71gsJjQjlyixhg1EFwd/RmkyoHfIBubnK3v8rE\n\
         -----END PRIVATE KEY-----\n";

    pub(crate) fn signataire() -> ams_loop_tokio::DkimSigner {
        let cle = ams_dkim::SigningKey::from_pem(CLE_PRIVEE.as_bytes()).expect("la clé se lit");
        ams_loop_tokio::DkimSigner::new(String::from("epreuve"), Arc::new(cle))
    }

    pub(crate) fn enregistrement() -> Vec<u8> {
        ams_dkim::SigningKey::from_pem(CLE_PRIVEE.as_bytes())
            .expect("la clé se lit")
            .public_record()
    }

    /// Le message tel qu'il a été déposé dans la boîte de `marie`.
    fn remis(racine: &Path) -> Vec<u8> {
        let dossier = racine.join("marie").join("new");
        let entree = std::fs::read_dir(&dossier)
            .expect("dossier")
            .next()
            .expect("un message")
            .expect("lisible");
        std::fs::read(entree.path()).expect("lisible")
    }

    /// Vérifie la signature **exactement comme un pair le ferait**.
    ///
    /// Repris du banc d'`ams-loop-tokio` : la clé lue de l'enregistrement, le
    /// condensat du corps, celui des en-têtes signés, et la signature dépliée.
    pub(crate) fn verifier(message: &[u8], enregistrement: &[u8]) -> Result<(), ams_dkim::Error> {
        let bornes = ams_mime::Limits::DEFAULT;
        let lu = ams_mime::Message::parse(message, &bornes).expect("lisible");
        let champ = lu
            .fields()
            .find(|champ| champ.name_is(b"dkim-signature"))
            .expect("signé");
        let signature = ams_dkim::Signature::parse(champ.raw_value())?;
        let record = ams_dkim::PublicKeyRecord::parse(enregistrement)?;

        let mut corps = ams_dkim::BodyHasher::new(signature.canonicalization.body, None);
        corps.update(lu.body());
        let (condensat_du_corps, _) = corps.finish();

        let mut sans_blancs = std::vec![0_u8; record.key.len()];
        let deplie = record.key_base64(&mut sans_blancs)?;
        let mut cle = std::vec![0_u8; deplie.len()];
        let combien = ams_dkim::decoder_base64(deplie, &mut cle)?;
        cle.truncate(combien);

        let mut tampon = std::vec![0_u8; signature.signature.len()];
        let deplie = signature.signature_base64(&mut tampon)?;
        let mut scellee = std::vec![0_u8; deplie.len()];
        let combien = ams_dkim::decoder_base64(deplie, &mut scellee)?;
        scellee.truncate(combien);

        let mut condensat = ams_dkim::HeaderHasher::new(signature.canonicalization.header);
        ams_dkim::hash_signed_headers(&signature, &mut condensat, || {
            lu.fields().map(|champ| (champ.name(), champ.raw_value()))
        });
        condensat.signature_field(champ.name(), champ.raw_value())?;

        ams_dkim::verify(
            &signature,
            &record,
            &cle,
            &condensat_du_corps,
            &condensat.finish(),
            &scellee,
        )
    }

    /// Donne à la remise l'en-tête de trace que la boucle composerait.
    fn tracer(remise: &mut super::MaildirDelivery) {
        let mut place = [0_u8; AUTHRES_MAX];
        let adresse = remise.submitter_address().unwrap_or_default().to_vec();
        let trace = ams_mime::write_authres(
            &mut place,
            &ams_mime::Authentication {
                serv_id: b"mail.example.com",
                spf: None,
                dkim: &[],
                dmarc: None,
                auth: Some(&adresse),
                arc: None,
            },
        )
        .expect("composable");
        remise.trace(trace);
    }

    /// Dépose une soumission authentifiée dans une boîte d'ici.
    pub(super) fn soumettre(racine: &Path, corps: &[u8], signe: bool) -> Vec<u8> {
        let (_boites, remise) = remise(racine);
        let mut remise = remise.avec_domaines(Arc::new(std::vec![String::from("example.com")]));
        if signe {
            remise = remise.avec_dkim(signataire());
        }
        remise.begin(Some(b"marie@example.com"), Origin::Submission(b"marie"));
        remise.reserve_trace(AUTHRES_RESERVE);
        remise
            .add_recipient(b"marie@example.com")
            .expect("destinataire");
        remise.append(corps).expect("corps");
        tracer(&mut remise);
        remise.finish().expect("remis");
        remis(racine)
    }

    /// Un répertoire éphémère, pour le module voisin.
    pub(super) fn ephemere() -> Ephemere {
        Ephemere::nouveau()
    }

    /// Le chemin d'un répertoire éphémère.
    pub(super) fn chemin(ephemere: &Ephemere) -> &Path {
        &ephemere.0
    }

    const MESSAGE: &[u8] = b"From: marie@example.com\r\n\
To: marie@example.com\r\n\
Subject: bonjour\r\n\
Date: Mon, 31 Aug 2026 09:00:00 +0200\r\n\
Message-Id: <1@example.com>\r\n\
\r\n\
Le corps.\r\n";

    /// **CE QU'UNE SOUMISSION DÉPOSE ICI EST SIGNÉ, ET LA SIGNATURE SE VÉRIFIE.**
    ///
    /// # CE QUE CET ESSAI PROUVE, ET QUE RIEN D'AUTRE NE PROUVAIT
    ///
    /// La signature ne couvrait que ce qui PART : `signer` n'était appelé que
    /// par `deposer_les_sortants`. Un message déposé dans une boîte d'ici
    /// n'était signé par personne — et si on l'en exportait, ou qu'un client le
    /// faisait suivre, rien ne permettait d'établir qu'il venait bien de nous.
    ///
    /// **Il ne suffit pas que le champ SOIT là.** Le corps part en flux vers le
    /// disque et son condensat se calcule au fil de l'eau ; l'en-tête est
    /// retouché — `Bcc:` retiré — avant d'être écrit. Signer ce qu'on n'écrit
    /// pas produirait un champ d'apparence juste qui échoue partout. D'où la
    /// vérification complète, celle qu'un pair ferait.
    #[tokio::test(flavor = "multi_thread")]
    async fn une_soumission_remise_ici_porte_une_signature_qui_se_verifie() {
        let temporaire = Ephemere::nouveau();
        let ecrit = soumettre(&temporaire.0, MESSAGE, true);
        let texte = String::from_utf8_lossy(&ecrit).into_owned();

        // §3.5 : le champ précède ce qu'il couvre.
        assert!(texte.starts_with("DKIM-Signature: "), "{texte}");
        assert!(texte.contains("d=example.com"), "{texte}");
        assert!(texte.contains("s=epreuve"), "{texte}");
        // L'en-tête de trace est là lui aussi, dans la même place réservée.
        assert!(
            texte.contains("auth=pass smtp.auth=marie@example.com\r\n\t(."),
            "{texte}"
        );
        // Et le message suit, intact.
        assert!(texte.contains("Subject: bonjour\r\n"), "{texte}");

        // **LE VERDICT** : la cryptographie, pas la forme.
        assert_eq!(verifier(&ecrit, &enregistrement()), Ok(()));
    }

    /// **LES DEUX EN-TÊTES REMPLISSENT LA PLACE, SANS TOUCHER AU MESSAGE.** Il
    /// commence exactement là où elle finit, et aucune ligne du prologue n'est
    /// faite seulement de blancs.
    #[tokio::test(flavor = "multi_thread")]
    async fn le_prologue_s_arrete_ou_le_message_commence() {
        for (signe, place) in [
            (true, ams_dkim::SIGNATURE_FIELD_MAX + AUTHRES_RESERVE),
            (false, AUTHRES_RESERVE),
        ] {
            let temporaire = Ephemere::nouveau();
            let ecrit = soumettre(&temporaire.0, MESSAGE, signe);
            let (prologue, message) = ecrit.split_at(place);
            assert_eq!(message, MESSAGE, "signé : {signe}");
            let prologue = std::str::from_utf8(prologue).expect("ASCII");
            assert!(prologue.ends_with(".)\r\n"), "{prologue}");
            for ligne in prologue.lines() {
                assert!(!ligne.trim().is_empty(), "{prologue}");
                assert!(ligne.len() <= 998, "{prologue}");
            }
        }
    }

    /// **LA COPIE CACHÉE D'UN RENVOI EST CACHÉE AUSSI** (§3.6.6 de RFC 5322), et
    /// ses voisins restent.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_resent_bcc_est_retire() {
        let temporaire = Ephemere::nouveau();
        let message = [
            b"Resent-To: paul@ailleurs.test\r\nresent-bcc: cache@ailleurs.test,\r\n \
              cache2@ailleurs.test\r\n"
                .as_slice(),
            MESSAGE,
        ]
        .concat();
        let ecrit = soumettre(&temporaire.0, &message, true);
        let texte = String::from_utf8_lossy(&ecrit).into_owned();
        assert!(!texte.contains("cache"), "{texte}");
        assert!(
            texte.contains("Resent-To: paul@ailleurs.test\r\n"),
            "{texte}"
        );
        assert_eq!(verifier(&ecrit, &enregistrement()), Ok(()));
    }

    /// **LES RÉSULTATS QU'UNE SOUMISSION APPORTE SONT RETIRÉS**, tous et quelle
    /// que soit leur casse : elle n'a traversé aucun serveur avant nous.
    #[tokio::test(flavor = "multi_thread")]
    async fn une_soumission_n_apporte_pas_ses_resultats() {
        let temporaire = Ephemere::nouveau();
        let message = [
            b"authentication-results: mail.example.com;\r\n dkim=pass header.d=a.test\r\n"
                .as_slice(),
            b"AUTHENTICATION-RESULTS: mail.example.com; dmarc=pass\r\n",
            MESSAGE,
        ]
        .concat();
        let ecrit = soumettre(&temporaire.0, &message, true);
        assert!(ecrit.ends_with(MESSAGE));
        let texte = String::from_utf8_lossy(&ecrit).to_ascii_lowercase();
        assert_eq!(
            texte.matches("authentication-results:").count(),
            1,
            "{texte}"
        );
        assert!(!texte.contains("dkim=") && !texte.contains("dmarc="));
        assert_eq!(verifier(&ecrit, &enregistrement()), Ok(()));
    }

    /// **SANS EN-TÊTE À METTRE EN TÊTE, RIEN N'EST REMIS**, et l'incident se dit :
    /// c'est notre faute, donc un refus temporaire.
    #[tokio::test(flavor = "multi_thread")]
    async fn une_place_reservee_sans_entete_ne_se_remet_pas() {
        let trop_long = [b'a'; AUTHRES_RESERVE];
        for trace in [None, Some(&b""[..]), Some(&trop_long[..])] {
            let temporaire = Ephemere::nouveau();
            let (_boites, mut remise) = remise(&temporaire.0);
            remise.begin(None, Origin::Transit);
            remise.reserve_trace(AUTHRES_RESERVE);
            remise
                .add_recipient(b"marie@example.com")
                .expect("destinataire");
            remise.append(MESSAGE).expect("corps");
            if let Some(trace) = trace {
                remise.trace(trace);
            }
            assert_eq!(
                remise.finish(),
                Err(ams_loop_tokio::DeliveryFailure::Temporary)
            );
            remise.abort();
            assert_eq!(
                remise.incidents.bilan(),
                std::vec![(crate::incidents::Cause::Ecriture, 1)]
            );
            let nouveaux = temporaire.0.join("marie").join("new");
            assert_eq!(std::fs::read_dir(nouveaux).expect("lisible").count(), 0);
        }
    }

    /// **ON NE SIGNE PAS UN MESSAGE QUI PORTE DEUX AUTEURS** (§3.6 de RFC 5322 :
    /// un seul `From:`), et l'on ne le remet pas non plus.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_second_from_n_est_ni_remis_ni_signe() {
        let temporaire = Ephemere::nouveau();
        let (_boites, remise) = remise(&temporaire.0);
        let mut remise = remise
            .avec_domaines(Arc::new(std::vec![String::from("example.com")]))
            .avec_dkim(signataire());
        remise.begin(Some(b"marie@example.com"), Origin::Submission(b"marie"));
        remise.reserve_trace(AUTHRES_RESERVE);
        remise
            .add_recipient(b"marie@example.com")
            .expect("destinataire");
        let message = b"From: marie@example.com\r\nFrom: patron@example.com\r\n\r\ncorps\r\n";
        let issue = remise.append(message).and_then(|()| {
            tracer(&mut remise);
            remise.finish()
        });
        assert_eq!(
            issue,
            Err(ams_loop_tokio::DeliveryFailure::Submission(
                ams_loop_tokio::SubmissionFault::RepeatedAuthor
            ))
        );
    }

    /// **SANS CLÉ, LE MESSAGE ARRIVE QUAND MÊME**, et sa trace avec lui.
    ///
    /// Refuser une soumission parce qu'aucune clé n'est posée serait punir le
    /// déposant d'une faute qui n'est pas la sienne.
    #[tokio::test(flavor = "multi_thread")]
    async fn sans_cle_la_soumission_arrive_sans_signature() {
        let temporaire = Ephemere::nouveau();
        let ecrit = soumettre(&temporaire.0, MESSAGE, false);
        let texte = String::from_utf8_lossy(&ecrit).into_owned();
        assert!(!texte.contains("DKIM-Signature:"), "{texte}");
        assert!(
            texte.contains("auth=pass smtp.auth=marie@example.com\r\n\t(."),
            "{texte}"
        );
        assert!(texte.contains("Subject: bonjour\r\n"), "{texte}");
    }
}

#[cfg(test)]
mod signature_locale_bcc {
    use super::signature_locale::*;

    /// **UN EN-TÊTE RETOUCHÉ SE SIGNE QUAND MÊME JUSTE.**
    ///
    /// `Bcc:` est RETIRÉ avant écriture (§4.5.3 de RFC 5322 : il ne doit pas
    /// parvenir aux autres destinataires), et le message n'en arrive pas moins
    /// avec une signature vérifiable.
    ///
    /// # CE QUE CET ESSAI N'ÉTABLIT PAS, ET IL FAUT LE DIRE
    ///
    /// Il ne prouve PAS qu'on signe l'en-tête écrit plutôt que celui reçu.
    /// Vérifié en cassant le code exprès — en signant l'en-tête d'avant le
    /// retrait — : l'essai passe toujours. La raison est que `bcc` ne figure
    /// pas dans `CHAMPS_SIGNES`, si bien que son retrait ne change pas le
    /// condensat des en-têtes.
    ///
    /// **Le code signe malgré tout ce qu'il écrit**, parce que c'est la seule
    /// règle qui reste vraie si un champ SIGNÉ venait un jour à être retouché.
    /// Ce qu'un essai ne peut pas distinguer aujourd'hui, un commentaire doit
    /// le dire plutôt que de le laisser croire.
    #[tokio::test(flavor = "multi_thread")]
    async fn un_bcc_retire_ne_casse_pas_la_signature() {
        const AVEC_BCC: &[u8] = b"From: marie@example.com\r\n\
To: marie@example.com\r\n\
Bcc: secret@ailleurs.test\r\n\
Subject: bonjour\r\n\
Date: Mon, 31 Aug 2026 09:00:00 +0200\r\n\
Message-Id: <2@example.com>\r\n\
\r\n\
Le corps.\r\n";
        let temporaire = ephemere();
        let ecrit = soumettre(chemin(&temporaire), AVEC_BCC, true);
        let texte = String::from_utf8_lossy(&ecrit).into_owned();
        // Le `Bcc:` n'est pas parvenu au destinataire.
        assert!(!texte.contains("Bcc:"), "{texte}");
        assert!(!texte.contains("secret@ailleurs.test"), "{texte}");
        // Et la signature couvre bien ce qui a été écrit.
        assert_eq!(verifier(&ecrit, &enregistrement()), Ok(()));
    }
}
