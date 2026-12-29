//! Où va le message.

/// Pourquoi une remise a échoué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailure {
    /// Définitif : réessayer à l'identique n'a aucun sens.
    Permanent,
    /// Temporaire : réessayer plus tard en a un.
    Temporary,
    /// Définitif aussi, et pour un motif que le déposant peut corriger : sa
    /// soumission n'est pas en règle.
    Submission(ams_session::SubmissionFault),
}

/// D'où vient le message d'une transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin<'a> {
    /// Du monde : personne ne s'est authentifié. Il se remet ici, et une remise
    /// n'émet rien en son nom.
    Transit,
    /// D'un compte AUTHENTIFIÉ, sous son nom canonique.
    ///
    /// # POURQUOI LE NOM, ET NON UN BOOLÉEN
    ///
    /// « Authentifié » suffit à décider si l'on relaie. Il ne suffit pas à
    /// décider au nom de QUI : un compte n'écrit qu'en son nom (RFC 6409 §6.1),
    /// et la remise doit pouvoir confronter le `From:` à celui-ci.
    ///
    /// **UN NOM VIDE EST UN DÉPOSANT QU'ON N'A PAS SU NOMMER**, et non un
    /// inconnu : il ne peut rien affirmer, et son message se refuse.
    Submission(&'a [u8]),
}

/// Ce que l'authentification a établi de l'expéditeur d'un message reçu,
/// pour les suites qu'un compte peut y donner — son répondeur d'absence, son
/// renvoi.
///
/// # DEUX FAITS, ET AUCUN INDICE
///
/// Rien de ce qui est ici ne vient d'un en-tête que l'expéditeur écrit : ce
/// sont des verdicts de SPF, de DKIM et de DMARC, rendus par la boucle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Provenance {
    /// Le chemin de retour est authentifié : SPF `pass` sur l'identité
    /// `MAIL FROM`, une signature DKIM `pass` de son domaine ou d'un parent,
    /// ou une soumission authentifiée.
    ///
    /// **C'EST À LUI QU'UN RÉPONDEUR ÉCRIT** (RFC 3834 §4). Répondre à un
    /// chemin que rien n'authentifie, c'est écrire à quelqu'un dont un tiers a
    /// emprunté l'adresse.
    pub authenticated_return_path: bool,
    /// DMARC a condamné le message (`fail`), et aucune chaîne ARC de confiance
    /// ne l'a rattrapé.
    pub dmarc_spoofed: bool,
}

/// Ce qui reçoit un message.
///
/// # Elle est appelée depuis la tâche de connexion, et ne doit pas s'attarder
///
/// Un `append` qui bloque bloque l'ordonnanceur, et mille connexions qui bloquent
/// ensemble sont un déni de service. Une écriture Maildir — un tampon, puis un
/// `rename()` — est assez brève pour cela ; tout ce qui l'est moins doit passer
/// par `spawn_blocking`, et c'est à l'implémentation de le savoir.
///
/// # Elle voit les octets DÉ-ÉCHAPPÉS
///
/// Les points échappés ont déjà été retirés et le terminateur n'est pas transmis :
/// ce qui arrive est le message, pas ce qui est passé sur le fil. Le ré-émettre
/// demandera de le ré-échapper.
pub trait Delivery {
    /// Le message qui commence, et l'adresse à laquelle en rendre compte.
    ///
    /// Appelée **une fois par transaction**, avant le premier
    /// [`Delivery::add_recipient`]. `return_path` est le `MAIL FROM:` tel que le
    /// pair l'a écrit, ou `None` pour un chemin nul — une notification, qui n'en
    /// engendre pas une autre.
    ///
    /// # LE DÉFAUT NE FAIT RIEN, ET IL NE PEUT QUE FERMER DES PORTES
    ///
    /// Une remise qui ne fait que déposer localement n'a que faire d'un chemin
    /// de retour : c'est le pair d'en face qui rend compte, pas nous. Ne pas
    /// l'implémenter revient donc à ne rien pouvoir mettre en file de
    /// réémission — puisqu'on ne saurait à qui rendre compte d'un échec — et
    /// c'est le bon sens du défaut.
    ///
    /// # L'ORIGINE SE DIT ICI, ET NE PEUT PAS S'OUBLIER
    ///
    /// Elle tenait dans un second appel, que chaque appelant devait penser à
    /// faire. Un argument ne s'oublie pas : toute transaction dit si elle est en
    /// transit ou si un compte la soumet.
    fn begin(&mut self, return_path: Option<&[u8]>, origin: Origin<'_>) {
        let _ = (return_path, origin);
    }

    /// Combien d'octets réserver en tête pour un en-tête de trace.
    ///
    /// Appelée **avant** le premier [`Delivery::add_recipient`], et suivie d'un
    /// [`Delivery::trace`] avant [`Delivery::finish`].
    ///
    /// # POURQUOI RÉSERVER, PLUTÔT QU'ÉCRIRE DANS L'ORDRE
    ///
    /// Un en-tête de trace doit précéder ce que le pair écrit. Or DKIM ne se
    /// juge qu'une fois le CORPS entier lu — son condensat porte dessus — et
    /// DMARC en dépend : le verdict arrive APRÈS que le message a été diffusé.
    ///
    /// Rassembler le message coûterait sa taille en mémoire par connexion, ce
    /// que C3 interdit ; le recopier coûterait une seconde écriture disque par
    /// message. Réserver coûte une taille FIXE, une fois.
    ///
    /// **LE DÉFAUT NE RÉSERVE RIEN**, et ne peut donc que priver d'un en-tête —
    /// jamais en fabriquer un faux.
    fn reserve_trace(&mut self, combien: usize) {
        let _ = combien;
    }

    /// L'en-tête de trace, une fois les verdicts connus.
    ///
    /// **IL ARRIVE NON REMPLI**, avec son `CRLF` final, et tient dans
    /// `ams_mime::AUTHRES_MAX`. C'est à la remise de le compléter à la place
    /// qu'elle a réservée, EXACTEMENT (`ams_mime::pad_authres`) : elle seule sait
    /// ce qu'elle y écrit d'autre.
    fn trace(&mut self, entete: &[u8]) {
        let _ = entete;
    }

    /// Ce que l'authentification a établi de l'expéditeur (0.2.89).
    ///
    /// Appelée **une fois par transaction**, juste avant [`Delivery::trace`],
    /// quand les verdicts sont connus. Une transaction où rien n'a été vérifié
    /// la reçoit aussi, avec ce qu'elle établit : rien.
    ///
    /// **LE DÉFAUT L'OUBLIE** : une remise qui ne donne aucune suite n'en a que
    /// faire.
    fn provenance(&mut self, provenance: Provenance) {
        let _ = provenance;
    }

    /// L'adresse sous laquelle le déposant écrit, si elle est la SIENNE.
    ///
    /// Lue après le dernier [`Delivery::append`], pour composer
    /// `smtp.auth=` : c'est la remise qui tient les comptes, et qui a lu le
    /// `From:`. `None` pour un message en transit, pour une adresse déléguée, et
    /// pour un message sans ligne vide, dont l'auteur ne se contrôle qu'à
    /// [`Delivery::finish`].
    ///
    /// **LE DÉFAUT N'AFFIRME AUCUNE ADRESSE.**
    fn submitter_address(&self) -> Option<&[u8]> {
        None
    }

    /// **Met ce message de côté** : une politique DMARC le met en quarantaine.
    ///
    /// Appelée entre le dernier [`Delivery::append`] et [`Delivery::finish`] —
    /// le verdict dépend de DKIM, dont la signature couvre le corps, et n'existe
    /// donc pas plus tôt.
    ///
    /// # ELLE REND CE QU'ELLE A FAIT, ET NON CE QU'ON LUI A DEMANDÉ
    ///
    /// `true` seulement si la remise a bien un endroit où mettre ce message de
    /// côté. C'est ce que le rapport agrégé écrira (RFC 7489 §7.2) : un message
    /// que `p=quarantine` visait et que ce serveur a remis dans la boîte de
    /// réception se rapporte `none`, parce que c'est la vérité. Écrire
    /// `quarantine` ferait croire à un domaine qu'il est protégé là où il ne
    /// l'est pas.
    ///
    /// **LE DÉFAUT NE MET RIEN DE CÔTÉ, ET LE DIT.**
    fn quarantine(&mut self) -> bool {
        false
    }

    /// L'identifiant d'enveloppe que le déposant a donné (RFC 3461 §4.4).
    ///
    /// Appelée après [`Delivery::begin`], et seulement si le pair en a donné un.
    /// Il ressort tel quel dans le rapport, en `Original-Envelope-Id` : c'est ce
    /// qui permet au déposant de rattacher un rapport à son envoi sans lire le
    /// message.
    ///
    /// **LE DÉFAUT L'OUBLIE**, et ne peut donc que priver d'un champ — jamais en
    /// fabriquer un faux.
    fn envelope_id(&mut self, id: &[u8]) {
        let _ = id;
    }

    /// Ce que le DERNIER destinataire accepté a demandé (RFC 3461 §4.1, §4.2).
    ///
    /// Appelée juste après un [`Delivery::add_recipient`] qui a réussi.
    ///
    /// # POURQUOI PAR DESTINATAIRE
    ///
    /// Deux `RCPT` d'une même transaction peuvent demander deux choses
    /// différentes — l'un le silence, l'autre un rapport de succès —, et c'est
    /// tout l'objet de §4.1. Une seule valeur par transaction ferait honorer
    /// celle du dernier `RCPT` pour tout le monde.
    ///
    /// **LE DÉFAUT NE RETIENT RIEN**, ce qui vaut le comportement de §4.1 en
    /// l'absence du paramètre : un rapport en cas d'échec, et rien d'autre.
    fn recipient_report(&mut self, never: bool, on_success: bool, on_delay: bool, original: &[u8]) {
        let _ = (never, on_success, on_delay, original);
    }

    /// Ouvre la remise vers **un** destinataire accepté.
    ///
    /// Appelée une fois par destinataire, juste avant le premier
    /// [`Delivery::append`], et avec l'adresse sous sa forme `locale@domaine` —
    /// le `<Postmaster>` nu a déjà été résolu par la session, qui est le seul
    /// endroit à connaître le domaine du serveur.
    ///
    /// # Pourquoi ici, et pas au `RCPT`
    ///
    /// Parce que la boucle ne voit pas les `RCPT` : elle ne connaît aucun
    /// protocole. C'est la session qui retient les destinataires acceptés — et
    /// qui les oublie sur `RSET`, sur `EHLO`, à la fin d'un message et après une
    /// poignée de main TLS. Une liste tenue ici survivrait à ces cinq
    /// événements, et livrerait le message suivant aux destinataires du
    /// précédent.
    ///
    /// # Errors
    ///
    /// [`DeliveryFailure`] — par exemple une boîte qu'on ne peut pas ouvrir. La
    /// boucle refuse alors le message ENTIER.
    ///
    /// # ET ELLE LE REFUSE ENCORE, MAINTENANT QUE LA FILE EXISTE
    ///
    /// L'argument était que rendre compte à l'expéditeur d'une remise partielle
    /// demanderait une file d'attente. Elle existe depuis le 2026-09-01, et ce
    /// n'est plus l'argument — mais la réponse ne change pas, pour une raison
    /// meilleure : **la file sert à ce qui SORT**, et un `4yz` rendu au pair
    /// laisse la responsabilité du message chez lui, où elle est bien. Prendre
    /// le message en charge pour le rendre en partie ferait porter à ce serveur
    /// un échec que le pair sait mieux traiter — c'est LUI qui a l'expéditeur au
    /// bout du fil.
    fn add_recipient(&mut self, address: &[u8]) -> Result<(), DeliveryFailure>;

    /// Reçoit un morceau du message.
    ///
    /// # Errors
    ///
    /// [`DeliveryFailure`]. La boucle **continue alors de lire** jusqu'à la fin du
    /// message avant de répondre : s'arrêter en cours laisserait la connexion
    /// désynchronisée, et le reste du message serait lu comme des commandes.
    fn append(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure>;

    /// Reçoit un en-tête qui ne vaut QUE pour la remise finale.
    ///
    /// # POURQUOI CE N'EST PAS UN `append`
    ///
    /// Une transaction peut à la fois remettre ici et relayer ailleurs. Ce que
    /// [`Delivery::append`] reçoit va aux DEUX — c'est ce qu'il faut pour la
    /// trace `Received:`, qu'un relais doit poser aussi.
    ///
    /// Le `Return-Path:` de §4.4, lui, appartient au serveur qui fait la remise
    /// FINALE. L'envoyer avec un message qu'on relaie ferait porter au saut
    /// suivant un en-tête de notre main, au-dessus duquel il posera le sien : le
    /// message arriverait avec deux, et le second serait périmé.
    ///
    /// **LE DÉFAUT L'ÉCRIT COMME LE RESTE**, ce qui vaut pour une remise qui
    /// n'est que locale — le cas le plus courant, et celui où la distinction ne
    /// change rien.
    ///
    /// # Errors
    ///
    /// [`DeliveryFailure`], comme [`Delivery::append`].
    fn append_final(&mut self, chunk: &[u8]) -> Result<(), DeliveryFailure> {
        self.append(chunk)
    }

    /// Le message est complet et doit être pris en charge.
    ///
    /// # Errors
    ///
    /// [`DeliveryFailure`].
    fn finish(&mut self) -> Result<(), DeliveryFailure>;

    /// La transaction est abandonnée : rien ne doit en subsister.
    fn abort(&mut self);

    /// Cette remise tient-elle un registre de réception (0.2.44) ?
    ///
    /// **VRAI, LA BOUCLE TRAVAILLE POUR LUI** : elle résout l'inverse de
    /// l'adresse du pair dès l'acceptation, vérifie le nom du `HELO`, et
    /// ATTEND ces réponses avant de rendre compte d'un message. Faux, elle ne
    /// pose aucune question de plus au DNS.
    ///
    /// **LE DÉFAUT N'EN TIENT PAS.**
    fn keeps_register(&self) -> bool {
        false
    }

    /// Ce que la boucle a constaté du message, pour le registre.
    ///
    /// Appelée **une fois par transaction**, juste avant [`Delivery::finish`]
    /// ou [`Delivery::abort`], avec l'issue déjà posée. Les destinataires n'y
    /// portent que leur adresse : où chacun est allé — le compte, la partie
    /// unique du nom Maildir —, c'est la remise qui le sait, et qui le
    /// complète.
    ///
    /// # UN MESSAGE ACCEPTÉ N'EST ACCEPTÉ QU'UNE FOIS CONSIGNÉ
    ///
    /// C'est [`Delivery::finish`] qui écrit le constat d'un message accepté,
    /// et qui rend [`DeliveryFailure::Temporary`] s'il ne le peut pas : le pair
    /// reçoit un `451` et réessaie. Un message qui entrerait sans trace ni
    /// verdict est ce que le registre existe pour empêcher.
    ///
    /// **LE DÉFAUT L'OUBLIE.**
    fn record(&mut self, transaction: ams_config::registre::Transaction) {
        let _ = transaction;
    }

    /// La connexion se ferme : ce qu'on en a vu, pour le registre.
    ///
    /// Appelée une fois, à la fin, que la connexion soit allée à son terme ou
    /// non — **sauf pour un pair banni**, qui n'a rien reçu : consigner chacune
    /// de ses tentatives lui donnerait le moyen de remplir le disque de qui
    /// l'a banni.
    ///
    /// **LE DÉFAUT L'OUBLIE.**
    fn close(&mut self, session: ams_config::registre::Session) {
        let _ = session;
    }
}
