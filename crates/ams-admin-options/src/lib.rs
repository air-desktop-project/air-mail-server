//! Les options de `config write`, et ce qu'elles produisent.
//!
//! # C'est ici que la ligne de commande s'arrête
//!
//! C11 veut un fichier de configuration **binaire**, et cet outil pour le
//! produire. La ligne de commande sert donc à ÉCRIRE une configuration, jamais à
//! régler un serveur : `air-mail-server` ne lit qu'un fichier.
//!
//! Deux sources de configuration seraient une de trop — c'est ainsi qu'un serveur
//! finit par tourner autrement que ce que son administrateur croit avoir demandé.

use core::time::Duration;
use std::net::SocketAddr;
use std::path::PathBuf;

use ams_config::{Configuration, Dkim, Dmarc, Enforcement, Spf, Timeouts, Tls};
use ams_guard::{Rate, Thresholds};
use ams_proto_smtp::Limits;

/// Une écoute SMTP : une adresse, et le mode TLS de ce port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ecoute {
    /// Où écouter.
    pub adresse: SocketAddr,
    /// Le TLS est-il implicite ici (RFC 8314 §3) ?
    ///
    /// **VRAI EXIGE UN CERTIFICAT** : un port qui promet le chiffrement avant le
    /// premier octet et n'en a pas ne peut pas se rabattre en clair — le client
    /// attend déjà une poignée de main, et n'obtiendra qu'un silence.
    pub tls_implicite: bool,
}

/// Ce dont le serveur a besoin pour démarrer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Les écoutes SMTP, chacune avec son mode TLS.
    ///
    /// Par défaut une seule, `127.0.0.1:2525` en `STARTTLS`, et **jamais un port
    /// privilégié** : C10 interdit d'exécuter le serveur en superutilisateur, et
    /// les ports sous 1024 s'atteignent par une règle de redirection du
    /// pare-feu.
    ///
    /// # POURQUOI PLUSIEURS, ET UN MODE PAR ÉCOUTE
    ///
    /// Un serveur de courrier réel en sert trois — le `25` où le monde remet, le
    /// `587` où les clients du domaine soumettent, le `465` où le TLS est
    /// IMPLICITE (RFC 8314 §3). Les deux premiers parlent le même dialogue ; le
    /// troisième fait sa poignée de main AVANT le premier octet de protocole, et
    /// n'a donc ni `STARTTLS` à annoncer ni à attendre.
    ///
    /// **Le mode ne se devine pas du numéro de port** : le déduire graverait
    /// `465` dans le code, et un exploitant qui déplace ce service derrière une
    /// redirection — ce que C10 lui impose — obtiendrait un port muet dont
    /// personne ne dirait pourquoi.
    pub listen: Vec<Ecoute>,
    /// La racine de la boîte Maildir.
    pub maildir: PathBuf,
    /// Le nom que le serveur annonce.
    pub domain: String,
    /// Les domaines pour lesquels il accepte du courrier.
    ///
    /// Vide, il n'en accepte pour **aucun** : un serveur qui accepterait tout
    /// serait un relais ouvert, que C6 exclut.
    pub hosted: Vec<String>,
    /// La taille maximale d'un message, annoncée par `SIZE`.
    pub max_message_octets: u64,
    /// Les connexions servies en même temps.
    pub max_connections: usize,
    /// La chaîne de certificats, au format PEM. Vide : pas de chiffrement.
    pub tls_cert: Option<PathBuf>,
    /// `s=` — le sélecteur DKIM publié dans le DNS.
    pub dkim_selector: Option<String>,
    /// La clé privée DKIM, en PEM.
    pub dkim_key: Option<PathBuf>,
    /// `--no-dkim` : retirer la signature DKIM explicitement. Refusé avec
    /// `--dkim-selector`/`--dkim-key`.
    pub no_dkim: bool,
    /// La clé privée, au format PEM. Vide : pas de chiffrement.
    pub tls_key: Option<PathBuf>,
    /// Le fichier de comptes. Vide : pas d'`AUTH`.
    pub accounts: Option<PathBuf>,
    /// La clé qui ouvre les vérificateurs SCRAM. Vide : SCRAM n'est pas servi.
    pub scram_key: Option<PathBuf>,
    /// Le magasin des vérificateurs SCRAM. Vide : SCRAM n'est pas servi.
    pub scram_store: Option<PathBuf>,
    /// Le magasin des appareils enrôlés. Vide : pas d'ouverture de session par
    /// clef, et le mot de passe reste seul.
    pub devices: Option<PathBuf>,
    /// Le magasin des mots de passe applicatifs. Vide : seul le mot de passe
    /// principal ouvre IMAP, SMTP et POP3.
    pub app_passwords: Option<PathBuf>,
    /// Le magasin des délégations. Vide : aucun compte n'atteint la boîte d'un
    /// autre.
    pub delegations: Option<PathBuf>,
    /// `--access` : le fichier des adresses permises par compte.
    pub access: Option<PathBuf>,
    /// Le répertoire des brouillons de l'API. Vide : ils ne sont pas servis.
    pub drafts: Option<PathBuf>,
    /// La clef VAPID de Web Push. Vide : Web Push n'est pas transmis.
    pub push_vapid_key: Option<PathBuf>,
    /// Où l'exploitant se joint, pour les services de push.
    pub push_contact: Option<String>,
    /// La clef `.p8` d'APNs. Vide : APNs n'est pas transmis.
    pub apns_key: Option<PathBuf>,
    /// Son identifiant (« Key ID »).
    pub apns_key_id: Option<String>,
    /// L'équipe du compte de développeur (« Team ID »).
    pub apns_team_id: Option<String>,
    /// L'identifiant de l'application (« bundle id »).
    pub apns_topic: Option<String>,
    /// L'environnement de développement d'Apple.
    pub apns_sandbox: bool,
    /// Le compte de service FCM. Vide : FCM n'est pas transmis.
    pub fcm_service_account: Option<PathBuf>,
    /// Le répertoire du journal d'audit. Vide : rien ne s'écrit.
    pub audit: Option<PathBuf>,
    /// L'attestation de clef d'Android : ignorée, jugée si présente, exigée.
    pub android_attestation: ams_config::AttestationMode,
    /// Le nom de paquet de l'application Android.
    pub android_package: Option<String>,
    /// Les empreintes SHA-256 admises du certificat qui signe l'application.
    pub android_signers: Vec<[u8; 32]>,
    /// Des racines admises en plus de celles de Google.
    pub android_roots: Option<PathBuf>,
    /// Une liste de révocation locale, au lieu de celle de Google.
    pub android_revocation: Option<PathBuf>,
    /// L'âge, en jours, au-delà duquel la liste ne se croit plus.
    pub android_revocation_max_days: u16,
    /// App Attest d'Apple : ignorée, jugée si présente, exigée.
    pub apple_attestation: ams_config::AttestationMode,
    /// L'identifiant de l'application iOS : `TeamID.bundleID`.
    pub apple_app_id: Option<String>,
    /// L'environnement de développement d'Apple, plutôt que la production.
    pub apple_development: bool,
    /// Le répertoire du registre de réception. Vide : rien ne s'y écrit.
    pub registre: Option<PathBuf>,
    /// `XABOUT` servi et présenté (0.2.45) — vrai par défaut.
    pub about: bool,
    /// Le répertoire où vit l'identité `air-service-locator` de cette machine.
    ///
    /// **ABSENT ÉTEINT TOUT**, comme le relais et comme l'API : on ne s'annonce
    /// pas, et rien n'est dit à un tiers que l'exploitant n'a pas choisi.
    pub asl_state: Option<PathBuf>,
    /// Ce qu'on annonce : un nom, et le port RÉELLEMENT écouté.
    ///
    /// L'exploitant choisit les NOMS et ce qu'il publie ; le port, lui, est
    /// celui où ce serveur écoute pour de bon — 9993, et non 993. C'est le
    /// propos d'ASL : affranchir un daemon des ports privilégiés, donc de la
    /// convention, en disant à ses clients où il écoute vraiment.
    pub asl_services: Vec<ams_config::AslService>,
    /// Les annuaires à joindre, sous la forme `hôte:port=n-…`.
    ///
    /// Vide prend les racines embarquées dans la bibliothèque, et aucun nom
    /// n'est résolu : l'annuaire fonctionne sans DNS.
    pub asl_directories: Vec<String>,
    /// Où écouter en POP3. Vide : POP3 n'est pas servi.
    pub listen_pop3: Option<SocketAddr>,
    /// Les écoutes POP3, chacune avec son mode TLS.
    ///
    /// Vide, il n'y en a pas. `listen_pop3` porte l'adresse de la première.
    pub pop3: Vec<Ecoute>,
    /// Où écouter en IMAP. Absente : IMAP n'est pas servi.
    pub listen_imap: Option<SocketAddr>,
    /// Les écoutes IMAP, chacune avec son mode TLS.
    ///
    /// **LE 143 ET LE 993 SE SERVENT ENSEMBLE**, depuis celle-ci. `listen_imap`
    /// porte l'adresse de la première, et `imap_implicit_tls` son mode.
    pub imap: Vec<Ecoute>,
    /// Le TLS est-il IMPLICITE sur l'écoute IMAP (RFC 8314 §3) ?
    ///
    /// Le `993` l'exige, et c'est le seul port IMAP que la plupart des serveurs
    /// déployés servent encore — le `143` y est souvent éteint.
    pub imap_implicit_tls: bool,
    /// Où servir l'API REST en HTTP/2. Absente : elle n'est pas servie.
    ///
    /// **ELLE EXIGE UN CERTIFICAT**, et le serveur le refuse sans : l'API porte
    /// des jetons porteurs, et un jeton qui traverse un réseau en clair est un
    /// jeton volé (C4).
    pub listen_http: Option<SocketAddr>,
    /// Où servir la même API en HTTP/3. Absente : seul HTTP/2 la sert.
    ///
    /// **ELLE EXIGE `--listen-http`**, et pas seulement un certificat :
    /// `Alt-Svc` est le seul moyen par lequel un client découvre un port
    /// HTTP/3 (RFC 7838, §3.1 de RFC 9114), et il s'annonce depuis les réponses
    /// HTTP/2. Sans elles, ce port UDP serait ouvert sans que personne ne le
    /// cherche jamais.
    pub listen_h3: Option<SocketAddr>,
    /// L'attente d'une ligne de commande, en secondes.
    pub command_timeout: u32,
    /// L'attente d'un morceau de message, en secondes.
    pub data_timeout: u32,
    /// L'inactivité annoncée aux pairs QUIC, en secondes.
    pub quic_idle: u32,
    /// Renouvelle le secret de scellement plutôt que de reprendre l'ancien.
    ///
    /// **CE N'EST PAS SANS CONSÉQUENCE** : les jetons frappés avant cessent de
    /// valoir. C'est ce qu'on veut d'une rotation, et c'est pourquoi elle se
    /// demande explicitement au lieu d'arriver à chaque écriture.
    pub rotate_token_key: bool,
    /// Les résolveurs DNS. Vide : SPF n'est pas vérifié.
    pub resolvers: Vec<SocketAddr>,
    /// Refuse-t-on un `fail`, ou se contente-t-on de le retenir ?
    pub spf_enforce: bool,
    /// Le temps accordé à une question DNS.
    pub spf_timeout_millis: u32,
    /// Le lien jusqu'aux résolveurs DISTANTS est-il déclaré de confiance ?
    ///
    /// **Il décide si le bit `AD` est cru, donc si DANE s'engage.** La boucle
    /// locale n'en a pas besoin. Voir `--resolver-trusted`.
    pub resolvers_trusted: bool,
    /// La liste des suffixes publics. Vide : DMARC n'est pas évalué.
    pub public_suffix_list: Option<PathBuf>,
    /// Oppose-t-on un `p=reject`, ou se contente-t-on de le retenir ?
    pub dmarc_enforce: bool,
    /// Où déposer les rapports agrégés. Vide : aucun n'est composé.
    pub dmarc_report_dir: Option<PathBuf>,
    /// Le nom sous lequel ce receveur se présente dans ses rapports.
    pub dmarc_org_name: Option<String>,
    /// L'adresse à laquelle le joindre à propos d'un rapport.
    pub dmarc_report_email: Option<String>,
    /// Tous les combien vider le journal des rapports.
    pub dmarc_report_interval: u32,
    /// Remet-on les rapports, ou se contente-t-on de les déposer ?
    pub dmarc_send: bool,
    /// Compose-t-on des rapports d'échec ?
    pub dmarc_failures: bool,
    /// Le dossier où mettre de côté ce que `p=quarantine` vise.
    ///
    /// **Vide, la quarantaine n'existe pas** : le message va dans la boîte de
    /// réception, et le rapport dit `none`, parce que c'est la vérité.
    pub dmarc_quarantine: Option<String>,
    /// Les scelleurs ARC dont on croit la parole, en minuscules.
    ///
    /// **Vide par défaut, et vide ne change aucune décision.**
    pub arc_trusted_sealers: Vec<String>,
    /// Les seuils du garde — le `x` et le `y` de C8, et le reste.
    ///
    /// **RIEN ICI N'EST UNE CONSTANTE**, dit C8 ; il fallait donc que l'outil
    /// qui écrit la configuration sache les écrire. Tant qu'il posait
    /// `Thresholds::DEFAULT`, la contrainte était vraie dans le format et
    /// fausse en pratique : personne ne pouvait desserrer un seuil qui se
    /// trompe, ni resserrer celui qui ne suffit plus.
    pub guard: Thresholds,
    /// L'émission pour les comptes authentifiés — voir [`Options::queue_spool`].
    ///
    /// **ÉTEINTE PAR DÉFAUT.** Émettre du courrier vers des tiers ne se décide
    /// pas à la place de celui qui exploite la machine.
    pub relay: bool,
    /// Exige-t-on un `HELO`/`EHLO` pleinement qualifié ?
    pub require_fqdn_helo: bool,
    /// Refuser un `MAIL FROM:` dont le domaine n'est pas pleinement qualifié.
    pub require_fqdn_sender: bool,
    /// Refuser un `RCPT TO:` dont le domaine n'est pas pleinement qualifié.
    pub require_fqdn_recipient: bool,
    /// Refuser un `MAIL FROM:` dont le domaine n'existe pas dans le DNS.
    pub require_sender_domain: bool,
    /// Le RELAIS DE SORTIE, sous la forme `hôte:port`.
    ///
    /// Vide veut dire « remise directe », et c'est le défaut.
    pub relayhost: Option<String>,
    /// Le TLS monte-t-il d'emblée (le 465) plutôt que par `STARTTLS` (le 587) ?
    pub relayhost_implicit_tls: bool,
    /// L'identité du compte qu'on a chez le relais.
    pub relayhost_user: Option<String>,
    /// Le secret, LU SUR L'ENTRÉE STANDARD et jamais sur la ligne de commande.
    pub relayhost_password: Option<String>,
    /// Le dossier de la file. **Exigé dès que quelque chose sort.**
    pub queue_spool: Option<PathBuf>,
    /// L'attente après le premier échec, en secondes. Zéro prend le défaut.
    pub queue_retry: u32,
    /// Le plafond de l'attente, en secondes. Zéro prend le défaut.
    pub queue_max_retry: u32,
    /// Le temps accordé à un message depuis son dépôt. Zéro prend le défaut.
    pub queue_expire: u32,
    /// Le retard à partir duquel on PRÉVIENT le déposant. Zéro prend le défaut.
    pub queue_warn: u32,
    /// Le fichier PEM des autorités pour MTA-STS. Absent : non évalué.
    pub mtasts_anchors: Option<PathBuf>,
    /// Le dossier du cache des politiques MTA-STS. **Exigé avec le premier.**
    pub mtasts_cache: Option<PathBuf>,
    /// Le dossier des rapports TLSRPT. Absent : aucun n'est composé.
    pub tlsrpt_dir: Option<PathBuf>,
    /// Remet-on les rapports TLSRPT ?
    pub tlsrpt_send: bool,
    /// Combien de sources la table du garde retient à la fois.
    ///
    /// C'est ce qui empêche la table d'être un épuisement de mémoire offert à
    /// qui dispose d'un `/64` : elle est bornée, et une fois pleine de peines
    /// en cours elle CESSE D'APPRENDRE plutôt que d'oublier un banni.
    pub tracked_sources: u32,
    /// Le débit d'un appareil sur l'API REST, une fois authentifié.
    pub api_rate: Rate,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            listen: std::vec![Ecoute {
                adresse: SocketAddr::from(([127, 0, 0, 1], 2525)),
                tls_implicite: false,
            }],
            maildir: PathBuf::from("maildir"),
            domain: String::from("localhost"),
            hosted: Vec::new(),
            max_message_octets: 10 * 1024 * 1024,
            max_connections: 256,
            // PAS DE CHIFFREMENT PAR DÉFAUT, et ce n'est pas un renoncement :
            // un défaut qui chiffrerait nommerait des fichiers qui n'existent
            // pas, et le serveur refuserait de démarrer sur une configuration
            // que personne n'a demandée.
            tls_cert: None,
            dkim_selector: None,
            dkim_key: None,
            no_dkim: false,
            tls_key: None,
            // PAS DE COMPTES PAR DÉFAUT : un serveur qui n'a personne à qui
            // répondre oui n'annonce pas `AUTH`.
            accounts: None,
            scram_key: None,
            scram_store: None,
            devices: None,
            app_passwords: None,
            delegations: None,
            access: None,
            drafts: None,
            push_vapid_key: None,
            push_contact: None,
            apns_key: None,
            apns_key_id: None,
            apns_team_id: None,
            apns_topic: None,
            apns_sandbox: false,
            fcm_service_account: None,
            audit: None,
            android_attestation: ams_config::AttestationMode::Off,
            android_package: None,
            android_signers: Vec::new(),
            android_roots: None,
            android_revocation: None,
            android_revocation_max_days: ams_config::ANDROID_REVOCATION_MAX_DAYS,
            apple_attestation: ams_config::AttestationMode::Off,
            apple_app_id: None,
            apple_development: false,
            registre: None,
            asl_state: None,
            asl_services: Vec::new(),
            asl_directories: Vec::new(),
            about: true,
            // PAS DE POP3 PAR DÉFAUT : un port ouvert qu'on n'a pas demandé est
            // une surface de plus, et celui-ci ne sert personne sans certificat.
            listen_pop3: None,
            pop3: Vec::new(),
            listen_imap: None,
            imap: Vec::new(),
            imap_implicit_tls: false,
            listen_http: None,
            listen_h3: None,
            // LES MÊMES VALEURS QU'AVANT, mais nommées ici plutôt que gravées
            // dans la conversion : §4.5.3.2 de RFC 5321 veut au moins cinq
            // minutes pour une commande et dix pour les données.
            command_timeout: 300,
            data_timeout: 600,
            quic_idle: ams_config::Timeouts::QUIC_IDLE_DEFAUT_SECONDES,
            rotate_token_key: false,
            // PAS DE RÉSOLVEUR PAR DÉFAUT, et surtout pas celui du système : le
            // lire dans `/etc/resolv.conf` ferait interroger, sans que personne
            // l'ait demandé, un serveur qui n'est peut-être pas de confiance —
            // et un `pass` SPF ne vaut que ce que vaut ce chemin-là.
            resolvers: Vec::new(),
            // ON REGARDE AVANT DE REFUSER. Une politique mal écrite chez un
            // partenaire refuserait du courrier légitime ; mieux vaut le
            // découvrir dans un journal que dans un appel téléphonique.
            spf_enforce: false,
            spf_timeout_millis: 5_000,
            // **NON DÉCLARÉ PAR DÉFAUT.** Le défaut va dans le sens sûr : on
            // perd DANE sur un résolveur distant, on n'ouvre pas de brèche.
            resolvers_trusted: false,
            // PAS DE LISTE PAR DÉFAUT : sans elle, DMARC n'est pas évalué. En
            // embarquer une la ferait vieillir avec le binaire, et personne ne
            // saurait de quand date la sienne.
            public_suffix_list: None,
            // **UN `p=reject` S'OPPOSE PAR DÉFAUT** (0.2.86). Le défaut était
            // l'observation, « plus longtemps qu'ailleurs », parce qu'un
            // domaine qui publie `p=reject` refuse aussi le courrier de ses
            // propres listes. Mais l'observation remet une usurpation pure —
            // `dmarc=fail` sous `p=reject`, sans DKIM, SPF en `softfail` — à
            // la boîte qu'elle vise, et c'est exactement ce que le domaine a
            // demandé de refuser. C'est à lui de répondre de ses listes, pas à
            // ce serveur de les deviner.
            dmarc_enforce: true,
            // PAS DE DOSSIER PAR DÉFAUT : composer des rapports est un service
            // qu'on rend à autrui, et il se demande. En choisir un d'office
            // ferait écrire un serveur là où l'administrateur ne l'attend pas.
            dmarc_report_dir: None,
            dmarc_org_name: None,
            dmarc_report_email: None,
            // Un jour, comme le défaut de `ri=` (RFC 7489 §6.3).
            dmarc_report_interval: 86_400,
            // ÉMETTRE DU COURRIER VERS DES TIERS NE SE DÉCIDE PAS À LA PLACE DE
            // CELUI QUI EXPLOITE LA MACHINE. On dépose ; il relève, ou il
            // demande qu'on remette.
            dmarc_send: false,
            // ILS PORTENT LE COURRIER DE QUELQU'UN. Le défaut n'en compose pas.
            dmarc_failures: false,
            dmarc_quarantine: None,
            // AUCUN SCELLEUR N'EST CRU PAR DÉFAUT : une chaîne ARC valide ne
            // prouve pas que son scelleur dit vrai.
            arc_trusted_sealers: Vec::new(),
            // PAS DE RELAIS PAR DÉFAUT. Un serveur qu'on met à jour ne devient
            // pas un émetteur sans que personne l'ait décidé — la même règle que
            // pour `--dmarc-send`, et pour la même raison.
            relay: false,
            queue_spool: None,
            // ZÉRO PARTOUT, QUI VEUT DIRE « LE DÉFAUT DE `ams-queue` ». Recopier
            // les durées ici ferait deux vérités pour une seule décision.
            queue_retry: 0,
            queue_max_retry: 0,
            queue_expire: 0,
            queue_warn: 0,
            require_fqdn_helo: false,
            require_fqdn_sender: false,
            require_fqdn_recipient: false,
            require_sender_domain: false,
            relayhost: None,
            relayhost_implicit_tls: false,
            relayhost_user: None,
            relayhost_password: None,
            // PAS DE MTA-STS PAR DÉFAUT, et pas de drapeau : l'absence de
            // valeur EST l'absence de service. Embarquer des racines les ferait
            // vieillir avec le binaire ; lire celles du système sans qu'on l'ait
            // dit serait une confiance héritée en silence.
            // PAS DE RAPPORT TLS PAR DÉFAUT, et pas de drapeau pour composer :
            // l'absence de dossier EST l'absence de service, comme pour les
            // rapports DMARC. Et PAS DE REMISE non plus : émettre du courrier
            // vers des tiers ne se décide pas à la place de l'exploitant.
            tlsrpt_dir: None,
            tlsrpt_send: false,
            mtasts_anchors: None,
            mtasts_cache: None,
            // LES SEUILS DU GARDE VIENNENT DE `ams-guard`, et pas d'ici : les
            // recopier ferait deux vérités pour une seule décision, et la
            // seconde vieillirait en silence.
            guard: Thresholds::DEFAULT,
            // Quatre mille sources : assez pour que la table apprenne, assez peu
            // pour qu'elle tienne dans un budget qu'on peut dire à l'avance.
            tracked_sources: 4096,
            // LE DÉBIT VIENT DE `ams-guard`, pour la même raison que les seuils.
            api_rate: Rate::DEFAULT,
        }
    }
}

impl Options {
    /// Compose la configuration que ces options décrivent.
    ///
    /// Les bornes du décodeur prennent leurs valeurs par défaut : les régler
    /// mérite ses propres options, et les inventer ici donnerait un fichier qui
    /// dit autre chose que ce qui a été demandé. Les seuils du garde, eux, ont
    /// désormais les leurs, parce que C8 l'exige.
    #[must_use]
    pub fn en_configuration(&self) -> Configuration {
        // `hôte:port`, découpé UNE FOIS. L'écrire deux fois — une pour l'hôte,
        // une pour le port — appelait la même fonction deux fois sur la même
        // valeur, et laissait une région qu'aucun essai n'atteignait.
        let relais = match self.relayhost.as_deref() {
            Some(adresse) => hote_du_relais(adresse),
            None => (String::new(), 0),
        };
        Configuration {
            domain: self.domain.clone(),
            // **`listen` PORTE LA PREMIÈRE, ET LA LISTE PORTE TOUT.** Un outil
            // qui ne lirait que `listen` y trouve encore quelque chose de vrai ;
            // le serveur, lui, lit la liste, qui seule dit les modes.
            listen: self
                .listen
                .first()
                .map(|ecoute| ecoute.adresse.to_string())
                .unwrap_or_default(),
            smtp_listeners: en_ecoutes(&self.listen),
            imap_implicit_tls: self.imap_implicit_tls,
            maildir: self.maildir.display().to_string(),
            hosted: self.hosted.clone(),
            max_recipients: 100,
            // **L'API REST N'EST PAS SERVIE PAR DÉFAUT** : l'absence d'adresse
            // EST l'absence de service, comme partout ailleurs ici.
            listen_http: adresse(self.listen_http.as_ref()),
            listen_h3: adresse(self.listen_h3.as_ref()),
            // **LE SECRET DE SCELLEMENT NE SE DÉCIDE PAS ICI**, et c'est la
            // seule valeur de cette structure dans ce cas. Il se TIRE du noyau,
            // ou se REPREND du fichier qu'on remplace — deux choses que cette
            // fonction ne peut pas faire, C1 lui interdisant toute
            // entrée-sortie. C'est `air-mail-admin` qui le pose, juste après.
            token_key: String::new(),
            max_message_octets: self.max_message_octets,
            max_connections: u32::try_from(self.max_connections).unwrap_or(u32::MAX),
            limits: Limits::DEFAULT,
            guard: self.guard,
            tracked_sources: self.tracked_sources,
            api_rate: self.api_rate,
            timeouts: Timeouts {
                command_seconds: self.command_timeout,
                data_seconds: self.data_timeout,
                quic_idle_seconds: self.quic_idle,
            },
            tls: Tls {
                certificate_chain_path: chemin(self.tls_cert.as_ref()),
                private_key_path: chemin(self.tls_key.as_ref()),
            },
            spf: Spf {
                resolvers: self
                    .resolvers
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect(),
                enforcement: if self.spf_enforce {
                    Enforcement::Enforce
                } else {
                    Enforcement::Observe
                },
                timeout_millis: self.spf_timeout_millis,
                resolvers_trusted: self.resolvers_trusted,
            },
            dmarc: Dmarc {
                public_suffix_list: chemin(self.public_suffix_list.as_ref()),
                enforcement: if self.dmarc_enforce {
                    Enforcement::Enforce
                } else {
                    Enforcement::Observe
                },
                report_directory: chemin(self.dmarc_report_dir.as_ref()),
                report_org_name: self.dmarc_org_name.clone().unwrap_or_default(),
                report_email: self.dmarc_report_email.clone().unwrap_or_default(),
                report_interval_seconds: self.dmarc_report_interval,
                send_reports: self.dmarc_send,
                failure_reports: self.dmarc_failures,
                quarantine_folder: self.dmarc_quarantine.clone().unwrap_or_default(),
                arc_trusted_sealers: self.arc_trusted_sealers.clone(),
            },
            dkim: Dkim {
                selector: self.dkim_selector.clone().unwrap_or_default(),
                private_key_path: chemin(self.dkim_key.as_ref()),
            },
            accounts: chemin(self.accounts.as_ref()),
            scram_key: chemin(self.scram_key.as_ref()),
            scram_store: chemin(self.scram_store.as_ref()),
            devices: chemin(self.devices.as_ref()),
            app_passwords: chemin(self.app_passwords.as_ref()),
            delegations: chemin(self.delegations.as_ref()),
            access: chemin(self.access.as_ref()),
            drafts: chemin(self.drafts.as_ref()),
            push_vapid_key: chemin(self.push_vapid_key.as_ref()),
            push_contact: self.push_contact.clone().unwrap_or_default(),
            apns_key: chemin(self.apns_key.as_ref()),
            apns_key_id: self.apns_key_id.clone().unwrap_or_default(),
            apns_team_id: self.apns_team_id.clone().unwrap_or_default(),
            apns_topic: self.apns_topic.clone().unwrap_or_default(),
            apns_sandbox: self.apns_sandbox,
            fcm_service_account: chemin(self.fcm_service_account.as_ref()),
            audit: chemin(self.audit.as_ref()),
            android_attestation: self.android_attestation,
            android_package: self.android_package.clone().unwrap_or_default(),
            android_signers: self.android_signers.clone(),
            android_roots: chemin(self.android_roots.as_ref()),
            android_revocation: chemin(self.android_revocation.as_ref()),
            android_revocation_max_days: self.android_revocation_max_days,
            apple_attestation: self.apple_attestation,
            apple_app_id: self.apple_app_id.clone().unwrap_or_default(),
            apple_development: self.apple_development,
            registre: chemin(self.registre.as_ref()),
            asl: ams_config::Asl {
                state: chemin(self.asl_state.as_ref()),
                services: self.asl_services.clone(),
                directories: self.asl_directories.clone(),
            },
            about: self.about,
            tlsrpt: ams_config::Tlsrpt {
                directory: chemin(self.tlsrpt_dir.as_ref()),
                send: self.tlsrpt_send,
            },
            mtasts: ams_config::Mtasts {
                anchors: chemin(self.mtasts_anchors.as_ref()),
                cache: chemin(self.mtasts_cache.as_ref()),
            },
            require_fqdn_helo: self.require_fqdn_helo,
            require_fqdn_sender: self.require_fqdn_sender,
            require_fqdn_recipient: self.require_fqdn_recipient,
            require_sender_domain: self.require_sender_domain,
            relay: ams_config::Relay {
                enabled: self.relay,
                relayhost: relais.0,
                relayhost_port: relais.1,
                relayhost_implicit_tls: self.relayhost_implicit_tls,
                relayhost_user: self.relayhost_user.clone().unwrap_or_default(),
                relayhost_password: self.relayhost_password.clone().unwrap_or_default(),
            },
            queue: ams_config::Queue {
                spool: chemin(self.queue_spool.as_ref()),
                retry_seconds: self.queue_retry,
                max_retry_seconds: self.queue_max_retry,
                expire_seconds: self.queue_expire,
                warn_seconds: self.queue_warn,
            },
            listen_pop3: self
                .listen_pop3
                .map(|adresse| adresse.to_string())
                .unwrap_or_default(),
            listen_imap: self
                .listen_imap
                .map(|adresse| adresse.to_string())
                .unwrap_or_default(),
            // **LES DEUX LISTES PORTENT TOUT**, comme celle du SMTP : les champs
            // simples au-dessus ne gardent que la première, pour un outil qui ne
            // lirait qu'eux.
            imap_listeners: en_ecoutes(&self.imap),
            pop3_listeners: en_ecoutes(&self.pop3),
        }
    }
}

/// Ce que la ligne de commande demande.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Demande {
    /// Écrire une configuration avec ces paramètres.
    Ecrire(Box<Options>),
    /// Afficher l'aide.
    Aide,
    /// Afficher la version.
    Version,
}

/// Ce qui rend une ligne de commande irrecevable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgError {
    /// Ce qui n'allait pas.
    pub message: String,
}

impl ArgError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Un nom de dossier, ou la raison pour laquelle ce n'en est pas un.
///
/// # LA RÈGLE EST CELLE D'IMAP, PARCE QUE LE DOSSIER EN EST UN
///
/// Ce nom deviendra un répertoire Maildir++ à la racine d'un compte et une
/// boîte que `LIST` annonce. Écrire ici une seconde règle « à peu près
/// équivalente » ferait accepter un nom que le serveur refuserait ensuite de
/// montrer — et l'administrateur ne saurait pas lequel des deux a raison.
fn nom_de_dossier(brut: &str) -> Result<String, ArgError> {
    // Le `/` final est celui qu'IMAP tolère et ignore ; on l'ôte ICI plutôt que
    // de l'écrire dans le fichier, où il ferait un répertoire dont le nom se
    // termine par un point.
    let brut = brut.strip_suffix('/').unwrap_or(brut);
    if !ams_proto_imap::mailbox_name_is_safe(brut.as_bytes()) {
        return Err(ArgError::new(format!(
            "`{brut}` n'est pas un nom de boîte : chaque morceau séparé par `/` doit être en \
             ASCII visible, sans espace en bordure, et sans `.` `\\` `%` `*` `\"` `:` — ce \
             dossier devient une boîte IMAP"
        )));
    }
    Ok(String::from(brut))
}

/// Un scelleur ARC : un nom de domaine, mis en minuscules, sans point final.
///
/// **Au moins deux étiquettes** : `com` seul ferait croire tout scelleur d'un
/// suffixe entier — c'est-à-dire n'importe qui.
///
/// # Errors
///
/// [`ArgError`] si ce n'est pas un nom de domaine complet.
pub fn arc_sealer(brut: &str) -> Result<String, ArgError> {
    let domaine = brut.strip_suffix('.').unwrap_or(brut).to_ascii_lowercase();
    let etiquettes_valables = domaine.split('.').all(|etiquette| {
        !etiquette.is_empty()
            && etiquette.len() <= 63
            && !etiquette.starts_with('-')
            && !etiquette.ends_with('-')
            && etiquette
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-')
    });
    if domaine.len() > 253 || !domaine.contains('.') || !etiquettes_valables {
        return Err(ArgError::new(format!(
            "`{brut}` n'est pas un domaine de scelleur ARC : il en faut un nom complet, \
             comme `google.com` — au moins deux étiquettes, lettres, chiffres et tirets"
        )));
    }
    Ok(domaine)
}

/// Le texte des options de `config write`.
pub const OPTIONS_AIDE: &str = "\
OPTIONS DE `config write`
    --listen <adresse>     où écouter en SMTP, avec `STARTTLS`. RÉPÉTABLE, et la
                           PREMIÈRE remplace le défaut (127.0.0.1:2525) au lieu
                           de s'y ajouter — un port qu'on n'a pas demandé est une
                           surprise, et une surprise sur un port est un incident.
    --listen-smtps <adr>   où écouter en SMTP avec TLS IMPLICITE (RFC 8314 §3) :
                           la poignée de main a lieu AVANT le premier octet, et
                           il n'y a ni `STARTTLS` à annoncer ni à attendre. C'est
                           le mode du 465. RÉPÉTABLE. EXIGE UN CERTIFICAT — un
                           port qui promet le chiffrement d'emblée ne peut pas se
                           rabattre en clair, et le serveur refuse de démarrer
                           plutôt que d'ouvrir un port muet.

                           UN SERVEUR RÉEL EN SERT TROIS : le 25 où le monde
                           remet, le 587 où les clients soumettent, le 465 en
                           implicite. Le mode ne se devine PAS du numéro de port :
                           le déduire graverait 465 dans le code, et C10 oblige
                           justement à déplacer ces services derrière une
                           redirection.
    --maildir <chemin>     racine de la boîte  (défaut ./maildir)
    --domain <nom>         nom annoncé         (défaut localhost)
    --hosted <domaine>     domaine servi ; répétable. SANS AUCUN, le serveur
                           n'accepte de courrier pour personne — un serveur qui
                           accepterait tout serait un relais ouvert.
    --max-message <octets> taille maximale     (défaut 10485760)
    --max-connections <n>  connexions simultanées PAR SERVICE (défaut 256) :
                           SMTP, IMAP, POP3, HTTP/2 et HTTP/3 ont chacun ce
                           plafond, HTTP/3 compris.

    PAR SERVICE, ET NON PAR PORT. Les ports d'un même protocole — le 25, le 587
    et le 465 ; le 143 et le 993 ; le 110 et le 995 — puisent dans les MÊMES
    places : ils servent les mêmes clients, et un plafond posé par port se
    multiplierait par leur nombre. Cette ligne disait « les CINQ écoutes »
    jusqu'au 2026-09-06, alors qu'il y en avait sept et que chacune prenait le
    plafond pour elle : `--max-connections 1` servait deux sessions IMAP à la
    fois — mesuré.

    LES SERVICES, EUX, NE PARTAGENT PAS : une rafale sur le 25 ne doit pas
    affamer les clients IMAP. Au-delà du plafond, l'acceptation ATTEND qu'une
    place se libère — c'est de la contre-pression, pas un refus.

    LES DÉLAIS
    --command-timeout-seconds <n>  attente d'une commande (défaut 300).
                           §4.5.3.2 de RFC 5321 en veut au moins 300.
    --data-timeout-seconds <n>     attente d'un morceau de message (défaut 600).
    --quic-idle-seconds <n>        inactivité annoncée aux pairs QUIC
                           (défaut 30). §10.1 de RFC 9000 fait prendre le PLUS
                           PETIT des deux délais annoncés : un pair peut
                           raccourcir le sien, jamais l'allonger — contre un
                           attaquant, c'est donc cette valeur qui plafonne le
                           temps pendant lequel une connexion muette garde sa
                           place.

    AUCUN DES TROIS N'ACCEPTE ZÉRO : une attente nulle est échue à l'instant où
    elle commence, et le serveur couperait toutes ses connexions sans qu'aucune
    ait rien pu dire.
    --dkim-selector <s>    sélecteur DKIM publié dans le DNS
    --dkim-key <chemin>    clé privée DKIM, en PEM
    --no-dkim              retirer la signature DKIM (refusé avec les deux
                           options ci-dessus). Sur un fichier EXISTANT qui
                           signe, l'absence des deux options REPREND la
                           signature du fichier et le dit.
    --tls-cert <chemin>    chaîne de certificats, en PEM
    --tls-key <chemin>     clé privée, en PEM
    --accounts <chemin>    fichier de comptes (`air-mail-admin account add`)
    --scram-key <chemin>   la clé qui ouvre les vérificateurs SCRAM
    --scram <chemin>       le magasin des vérificateurs SCRAM
                        LES DEUX VONT ENSEMBLE, OU AUCUNE. Sans elles, SCRAM
                        n'est ni annoncé ni servi, et seul `PLAIN` l'est —
                        c'est le défaut, et il convient à qui n'a pas de
                        client qui sache faire mieux.
                        La clé se tire par `air-mail-admin scram init`, et se
                        range AILLEURS que le magasin : les deux au même
                        endroit ne valent pas mieux qu'un seul fichier en clair.
    --devices <chemin>     le magasin des appareils enrôlés
                        Il ne porte que des clefs PUBLIQUES : une fuite
                        n'ouvre aucune session. C'est pourquoi il est SÉPARÉ
                        du fichier de comptes, qui porte des empreintes.
                        Sans lui, aucun appareil ne peut ouvrir de session
                        par clef, et le mot de passe reste seul.
    --app-passwords <chemin>
                        le magasin des mots de passe applicatifs — un secret
                        par client de messagerie, révocable seul. Il porte
                        des condensats de SECRETS : même règle que le
                        fichier de comptes, lisible par tous il empêche de
                        démarrer. Sans lui, seul le mot de passe principal
                        ouvre IMAP, SMTP et POP3.
    --delegations <chemin>
                        le magasin des délégations — qui atteint la boîte de
                        qui (support@, contact@…), en lecture, écriture ou
                        envoi. Sans lui, aucun compte n'atteint la boîte d'un
                        autre.
    --access <chemin>
                        les adresses permises par compte : d'où chacun peut
                        s'authentifier. Sans cette option, aucun compte n'est
                        restreint. CRÉEZ-LE D'ABORD, par `air-mail-admin access
                        init` : ABSENT OU ILLISIBLE AU DÉMARRAGE, IL FERME TOUS
                        LES COMPTES jusqu'à ce qu'il se lise ; le courrier
                        arrive.
    --drafts <répertoire>
                        où l'API compose les messages avec pièces jointes :
                        le corps d'abord, les pièces jointes ensuite, par
                        morceaux écrits sur disque. Sans lui, un message avec
                        pièces jointes ne se soumet pas par l'API.
    --push-vapid-key <chemin>
                        la clef VAPID (RFC 8292) qui signe les réveils Web
                        Push — trente-deux octets bruts, lisibles du seul
                        compte de service (`air-mail-admin vapid <chemin>` la
                        crée). Sans elle, Web Push n'est pas transmis.
    --push-contact <mailto:…|https:…>
                        où l'exploitant se joint, pour un service de push qui
                        aurait à se plaindre. Exigé avec --push-vapid-key.
    --apns-key <chemin.p8> --apns-key-id <id> --apns-team-id <id>
    --apns-topic <bundle id> [--apns-sandbox]
                        APNs, pour les appareils Apple : la clef
                        d'authentification que livre le compte de développeur
                        (lisible du seul compte de service), ses identifiants,
                        et celui de l'application. `--apns-sandbox` vise
                        l'environnement de développement d'Apple. Sans clef,
                        APNs n'est pas transmis.
    --fcm-service-account <chemin.json>
                        FCM, pour les appareils Android : le fichier du compte
                        de service du projet Firebase (lisible du seul compte
                        de service). Sans lui, FCM n'est pas transmis.
    --android-attestation off|verify|require
    --android-package <nom> --android-signer <sha256> [--android-signer …]
    --android-attestation-roots <racines.pem>
    --android-revocation-list <liste.json> [--android-revocation-max-age <jours>]
                        l'attestation de clef d'Android, vérifiée ICI contre les
                        racines de Google — sans Google Play. `verify` juge celle
                        qu'un appareil présente et laisse passer qui n'en a pas
                        (iOS, les postes) ; `require` l'exige de tous. Le paquet
                        et l'empreinte du certificat qui SIGNE l'application
                        sont exigés dès qu'elle est jugée. Les racines en plus
                        (PEM de clefs publiques) servent aux essais. La liste de
                        révocation vient de Google, relue chaque jour ; un
                        fichier local la remplace pour un serveur sans accès au
                        dehors. Tant qu'aucune n'est chargée, rien ne passe ;
                        plus vieille que `--android-revocation-max-age` jours
                        (7 par défaut, 90 au plus), non plus.
    --apple-attestation off|verify|require
    --apple-app-id <TeamID.bundleID> [--apple-attestation-development]
                        App Attest, pour les appareils iOS : l'objet que rend
                        `DCAppAttestService`, vérifié ICI contre la racine
                        d'Apple. Les mêmes modes qu'Android ; `require` exige
                        une attestation de chaque appareil, de l'une ou de
                        l'autre plateforme. L'identifiant d'application est
                        exigé dès qu'elle est jugée ; les racines en plus
                        (`--android-attestation-roots`) valent aussi pour elle.
                        `--apple-attestation-development` admet les
                        applications signées pour le développement, et elles
                        seules.
    --about on|off      `XABOUT` (0.2.45) : le serveur répond `air-mail-server
                        version x.y.z`, l'annonce dans l'EHLO, et se présente —
                        sous TLS — aux serveurs qui l'annoncent, pour savoir
                        quand deux air-mail-server se parlent. `off` : il ne
                        dit à personne quel logiciel il est, et `XABOUT` se
                        refuse comme une commande inconnue. `on` par défaut.
    --registre <répertoire>
                        le registre de réception : un fichier par jour UTC,
                        scellé à minuit et chaîné au précédent, qui garde de
                        chaque session et de chaque message ce que le serveur
                        savait alors — DNS, TLS, SPF, DKIM, DMARC. Il se
                        CONSERVE. Tenu, un message n'est accepté qu'une fois
                        son constat écrit : sinon `451`. Il se lit par
                        `air-mail-admin registre`.
    --asl-state <répertoire>
                        OÙ VIT L'IDENTITÉ `air-service-locator` DE CETTE
                        MACHINE — le fichier `identite`, en 0600, qu'un
                        enrôlement y a posé. SANS LUI, RIEN NE S'ANNONCE, et
                        c'est le défaut : un serveur qui s'annoncerait de
                        lui-même publierait l'existence de ses écoutes à un
                        tiers que personne n'a choisi. Posé sans fiche
                        lisible, le serveur REFUSE DE DÉMARRER — annoncer est
                        un engagement envers des clients qui vont s'y fier.
                        La machine s'enrôle par `air-mail-admin asl enroll
                        <code>`, avec un code que l'application affiche.
    --asl-announce <nom>=<tcp|udp>:<port>
                        UN SERVICE À ANNONCER, répétable — un nom par point
                        d'écoute : `air-mail-imaps=tcp:9993`.
                        LE PORT EST CELUI OÙ CE SERVEUR ÉCOUTE VRAIMENT, et
                        non la convention qu'une redirection expose. ASL
                        existe POUR ÇA : qu'un daemon n'ait plus à être lancé
                        en `root` pour lier un port sous 1024 — il écoute où
                        il veut, et l'annuaire dit où. Un client qui résout
                        par ASL obtient l'adresse ET le vrai port. Annoncer
                        993 pour une écoute sur 9993 renverrait vers la
                        redirection `nftables` qu'ASL rend inutile.
                        L'ANNUAIRE SONDE chaque point TCP annoncé : avec le
                        vrai port, son verdict porte sur l'écoute et non sur
                        la redirection. Un point UDP ne se sonde pas, et son
                        verdict est `non_sonde`.
                        Le nom : minuscules, chiffres, `-`, `_`, `.`, ni `-`
                        ni `.` aux extrémités ; les majuscules sont REFUSÉES,
                        non repliées. `asl-directory` et `asl-echo` sont
                        refusés. Deux fois le même nom est refusé : une
                        réannonce REMPLACE la précédente, et la première
                        disparaîtrait en silence.
    --asl-directory <hôte:port>=<n-…>
                        UN ANNUAIRE À JOINDRE, répétable. SANS AUCUN, ce sont
                        LES RACINES EMBARQUÉES dans la bibliothèque, par leur
                        identité et leurs adresses — et aucun nom n'est
                        résolu : l'annuaire fonctionne sans DNS. L'identité
                        après le `=` n'est pas un ornement : c'est la SEULE
                        chose qui soit jugée. L'annuaire présente un
                        certificat auto-signé, et on le croit si sa clé se
                        déduit en cet identifiant — sans autorité, sans nom.
    --audit <répertoire>
                        le journal d'audit : un fichier par compte, où
                        s'ajoute ce qui touche à sa sécurité (sessions, refus,
                        appareils, secrets, délégations). Il se lit par
                        `/v1/me/audit` et `air-mail-admin audit`. Sans lui,
                        rien ne s'écrit.
    --listen-pop3 <adr>    où écouter en POP3 avec `STLS` — le 110. RÉPÉTABLE
                           (défaut : pas de POP3)
    --listen-pop3s <adr>   où écouter en POP3 avec TLS IMPLICITE — le 995.
                           RÉPÉTABLE, et cumulable avec la précédente.
    --listen-imap <adr>    où écouter en IMAP avec `STARTTLS` — le 143.
                           RÉPÉTABLE (défaut : pas d'IMAP)
    --listen-imaps <adr>   où écouter en IMAP avec TLS IMPLICITE — le 993.
                           RÉPÉTABLE, et cumulable avec la précédente.

    LES QUATRE SE CUMULENT, et c'est nouveau : `--listen-imap` et
    `--listen-imaps` étaient auparavant DEUX MODES D'UN MÊME PORT, la dernière
    écrite l'emportant. On ne pouvait donc servir que le 143 OU le 993.

    L'API REST
    --listen-http <adr>    où la servir en HTTP/2. EXIGE `--tls-cert` et
                           `--tls-key` : elle porte des jetons porteurs, et un
                           jeton qui traverse un réseau en clair est un jeton
                           volé (C4). Défaut : pas d'API.
    --listen-h3 <adr>      la même, en HTTP/3 sur QUIC. EXIGE `--listen-http` :
                           `Alt-Svc` est le seul moyen par lequel un client
                           découvre un port HTTP/3, et il s'annonce depuis les
                           réponses HTTP/2.
    --rotate-token-key     renouvelle le secret de scellement. LES JETONS
                           FRAPPÉS AVANT CESSENT DE VALOIR. Sans cette option,
                           le secret d'un fichier existant est REPRIS, et les
                           jetons en cours restent valables.

    LE SECRET DE SCELLEMENT NE SE DONNE PAS SUR LA LIGNE DE COMMANDE, et ne se
    lit nulle part : il est tiré du noyau à la première écriture qui ouvre
    l'API, puis repris tel quel à chaque écriture suivante. Ce que `ps` affiche,
    tout le monde le lit — et un secret que personne n'a besoin de connaître est
    un secret que personne ne doit avoir à garder.

    TLSRPT (RFC 8460)
    --tlsrpt-dir <chemin>               dossier des rapports (défaut : aucun)
    --tlsrpt-send                       les REMETTRE, et pas seulement les déposer

    MTA-STS (RFC 8461)
    --mta-sts-anchors <chemin>          les autorités, en PEM (défaut : non évalué)
    --mta-sts-cache <chemin>            le dossier des politiques (EXIGÉ avec le premier)

    LES CONTRÔLES D'ENVELOPPE — ce que Postfix refuse avant tout filtre
    --require-fqdn-helo                 REFUSER un `HELO`/`EHLO` qui n'est pas
                                        pleinement qualifié

    §4.1.4 de RFC 5321 demande au client d'annoncer son nom PRIMAIRE, et permet
    de refuser ce qui n'est pas acceptable : « If the EHLO command is not
    acceptable to the SMTP server, 501, 500, 502, or 550 failure replies MUST be
    returned as appropriate. » Un nom sans point — `localhost`, `mail` — n'est
    pas un nom primaire, et c'est ce que les robots annoncent.

    UN LITTÉRAL D'ADRESSE PASSE TOUJOURS. La même section le RECOMMANDE à qui
    n'a pas de nom : « an address literal SHOULD be substituted ». Refuser ce
    que la RFC conseille serait refuser les émetteurs les mieux intentionnés.

    ET L'ON NE COMPARE PAS LE NOM À L'IP. La même section l'INTERDIT : « if the
    verification fails, the server MUST NOT refuse to accept a message on that
    basis. » Ce contrôle est de forme, jamais de véracité.

    FAUX PAR DÉFAUT : un serveur qui se met à refuser ce qu'il acceptait hier
    doit le faire parce que quelqu'un l'a décidé.

    --require-fqdn-sender               REFUSER un `MAIL FROM:` dont le domaine
                                        n'est pas pleinement qualifié
    --require-fqdn-recipient            REFUSER un `RCPT TO:` dont le domaine
                                        n'est pas pleinement qualifié

    `reject_non_fqdn_sender` et `reject_non_fqdn_recipient` chez Postfix. Un
    `jean@localhost` ou un `paul@srv` n'est adressable de nulle part : rien n'y
    revient, ni la réponse, ni le rapport de non-remise.

    LES DEUX SONT INDÉPENDANTES, comme chez Postfix, où elles vivent dans deux
    listes distinctes.

    TROIS EXEMPTIONS, ET AUCUNE N'EST FACULTATIVE :
      - `<>`, l'expéditeur des avis de non-remise. Le refuser en provoquerait
        d'autres, qui seraient refusés à leur tour ;
      - `<Postmaster>` sans domaine. §4.1.1.3 de RFC 5321 l'autorise et §4.5.1
        exige que tout serveur accepte le courrier pour `postmaster` : le
        refuser violerait un MUST ;
      - un pair AUTHENTIFIÉ. Postfix n'applique pas ces contrôles sur
        `submission` ni `smtps`. Ce qu'un compte a le droit d'écrire est borné
        ailleurs, et plus sévèrement : son `From:` et son chemin de retour
        doivent tous deux router vers lui.

    Un littéral d'adresse est qualifié, ici comme au `HELO`. FAUX PAR DÉFAUT,
    toutes les deux.

    --require-sender-domain             REFUSER un `MAIL FROM:` dont le domaine
                                        N'EXISTE PAS dans le DNS

    `reject_unknown_sender_domain` chez Postfix. §5.1 de RFC 5321 dit où
    chercher : un `MX` d'abord, et à défaut le nom lui-même — « an implicit MX
    RR [...] pointing to that host ». Un domaine qui n'a ni l'un ni l'autre ne
    peut recevoir ni réponse ni rapport de non-remise.

    CE CONTRÔLE EST INDÉPENDANT DE SPF. Les deux voyagent par la même
    interrogation DNS, au même moment, mais ne se commandent pas : éteindre SPF
    n'éteint pas celui-ci.

    QUATRE RÉPONSES, ET ELLES NE SE REPLIENT PAS SUR DEUX :
      - un `MX`, ou à défaut un `A`/`AAAA` : le courrier passe ;
      - ni l'un ni l'autre : `550 5.1.8`, permanent ;
      - un `MX` NUL (RFC 7505) : `550 5.7.27`. Le domaine EXISTE et déclare ne
        rien recevoir ; cette RFC a enregistré ce code pour ce refus-là ;
      - une PANNE de résolution : `451 4.4.3`, temporaire. C'est NOTRE incident,
        pas celui de l'émetteur — refuser pour de bon perdrait du courrier
        légitime, quand ajourner le fait revenir.

    Les mêmes exemptions que ci-dessus : `<>` n'a pas de domaine d'expéditeur —
    son `HELO` n'en tient pas lieu —, un littéral d'adresse EST le système et ne
    se cherche pas, et un pair authentifié n'est pas concerné.

    IL FAUT UN RÉSOLVEUR : sans `--resolver`, la vérification ne peut pas avoir
    lieu, et tout message est AJOURNÉ plutôt qu'accepté sans contrôle.

    LA FILE DE RÉÉMISSION SORTANTE
    --relay                             émettre pour les comptes authentifiés


    LE RELAIS DE SORTIE (RFC 4954) — tout ce qui part passe par lui
    --relayhost <hôte[:port]>           le relais. SANS PORT, c'est le 465.
    --relayhost-user <nom>              le compte qu'on a chez lui
    --relayhost-implicit-tls            le TLS monte D'EMBLÉE (le 465). Sans
                                        cette option, on monte par `STARTTLS`
                                        (le 587).

    LE MOT DE PASSE SE LIT SUR L'ENTRÉE STANDARD, comme celui d'un compte, et
    jamais sur la ligne de commande : ce que `ps` affiche, tout le monde le lit.
    Il n'est demandé QUE si un relais est nommé.

        printf %s $SECRET | air-mail-admin config write serveur.conf
            --relay --queue-spool /var/spool/ams/file
            --relayhost smtp.example.com:465 --relayhost-implicit-tls
            --relayhost-user nous@example.com
            --mta-sts-anchors /etc/ssl/certs/ca-certificates.crt
            --mta-sts-cache /var/cache/ams/mtasts

    CE QU'UN RELAIS FAIT PERDRE, ET QUI SE DIT. DANE et MTA-STS protègent le
    chemin jusqu'au serveur du DESTINATAIRE. Avec un relais, ce chemin n'est plus
    parcouru par nous : les deux cessent de s'appliquer, et le `MX` du domaine
    visé n'est même plus interrogé. C'est le prix de la fonction — on troque une
    protection qu'on vérifie soi-même contre la réputation d'un tiers.

    CE QU'IL NE FAIT PAS PERDRE. Le chiffrement jusqu'au relais est EXIGÉ, sans
    réglage pour l'affaiblir : §4 de RFC 4954 interdit `PLAIN` en clair. Le
    certificat du relais est VÉRIFIÉ — chaîne, nom et dates — contre les
    autorités de `--mta-sts-anchors`, qui devient donc obligatoire. Postfix
    expédie par défaut sous `smtp_tls_security_level = encrypt`, qui chiffre sans
    vérifier ; c'est défendable entre MTA et pas quand on tend un secret. Et la
    signature DKIM est apposée AVANT : le relais reçoit un message déjà signé.

    LES REFUS. `--relayhost` sans `--relay` ne veut rien dire ; sans
    `--relayhost-user` non plus ; sans `--mta-sts-anchors` on ne saurait pas à
    qui l'on parle. Et `--relayhost-user` seul, sans relais, ne serait présenté à
    personne.

    LA FILE D'ATTENTE — tout ce qui sort passe par elle
    --queue-spool <chemin>              le dossier de la file (EXIGÉ dès qu'on émet)
    --queue-retry-seconds <n>           attente après le 1er échec  (défaut 900)
    --queue-max-retry-seconds <n>       plafond de l'attente        (défaut 21600)
    --queue-expire-seconds <n>          avant d'abandonner          (défaut 432000)
    --queue-warn-seconds <n>            avant de PRÉVENIR d'un retard (défaut 14400)

    LES SEUILS DU GARDE (C8)
    --connections-per-minute <n>        connexions par source   (défaut 60)
    --commands-per-minute <n>           commandes par source    (défaut 600)
    --invalid-frames-per-minute <n>     le `x` de C8            (défaut 20)
    --refused-recipients-per-minute <n> récolte d'adresses      (défaut 50)
    --ban-seconds <n>                   le `y` de C8            (défaut 3600)
    --ipv4-prefix-bits <n>              1 à 32                  (défaut 32)
    --ipv6-prefix-bits <n>              1 à 128                 (défaut 64)
    --tracked-sources <n>               sources retenues        (défaut 4096)

    LE DÉBIT D'UN APPAREIL SUR L'API REST, une fois authentifié
    --api-requests-burst <n>            rafale d'un seau plein   (défaut 600)
    --api-requests-per-second <n>       jetons rendus par seconde (défaut 20)

    LES DEUX OPTIONS DKIM VONT ENSEMBLE, ou aucune. Avec elles, le serveur SIGNE
    TOUT CE QU'IL ÉMET : le courrier des comptes authentifiés d'abord, et aussi les
    rapports DMARC et TLS. Cette page a longtemps dit « aujourd'hui les rapports
    DMARC », ce qui sous-estimait de beaucoup — corrigé le 2026-09-07, après avoir
    déposé un message par un compte et lu la signature dans la file.

    Sans elles, il émet non signé, ce qui reste recevable — mais un domaine qui
    publie DMARC ne s'aligne plus alors que par SPF. Il n'y a pas de troisième
    réglage : un sélecteur sans clé ne veut dire ni « signe » ni « ne signe pas ».

    **SUR UN FICHIER EXISTANT QUI SIGNE, L'ABSENCE DES DEUX OPTIONS NE RETIRE
    RIEN** : le sélecteur et le chemin de la clé sont REPRIS du fichier, et
    `config write` le dit (« DKIM : sélecteur `x` REPRIS du fichier existant »).
    `--no-dkim` retire la signature explicitement, et refuse les deux options
    ci-dessus.

    La clé se publie dans le DNS sous `<sélecteur>._domainkey.<domaine>`, et le
    serveur refuse de démarrer si elle est lisible par tout le monde. Les formats
    lus sont le PKCS#8 (`BEGIN PRIVATE KEY`, RSA ou Ed25519) et le PKCS#1
    (`BEGIN RSA PRIVATE KEY`).

    LES DEUX OPTIONS TLS VONT ENSEMBLE, ou aucune. Avec elles, le serveur annonce
    `STARTTLS` et chiffre ; sans elles, il sert en clair et ne l'annonce pas. Il
    n'y a pas de troisième réglage : « annoncer sans pouvoir » ferait mentir la
    bannière, et « pouvoir sans annoncer » ne chiffrerait rien.

    Le serveur refuse de démarrer si la clé privée est lisible par tout le monde.
    Le partage par groupe, lui, reste permis.

    POP3 ET IMAP EXIGENT UN CERTIFICAT POUR SERVIR À QUELQUE CHOSE : leurs
    sessions refusent l'authentification hors chiffrement, sans réglage possible.
    Un `--listen-pop3` ou un `--listen-imap` sans `--tls-cert` ouvre un port où
    personne ne pourra relever son courrier ; le serveur le dit au démarrage.

    TOUTES LES COMMANDES DE RFC 9051 RÉPONDENT : `SELECT`, `LIST`, `STATUS`, `FETCH`,
    `STORE`, `EXPUNGE`, `SEARCH`, `COPY`, `MOVE`, `APPEND`, `CREATE`, `DELETE`,
    `RENAME`, `SUBSCRIBE` et `UNSUBSCRIBE`. `FETCH` rend une `ENVELOPE`, une `BODYSTRUCTURE`, une partie
    désignée — `BODY[1]`, `BODY[1.MIME]` — et un choix de champs d'en-tête —
    `BODY[HEADER.FIELDS (FROM)]`. La recherche lit aussi DANS les messages —
    `SUBJECT`, `BODY`, `TEXT` — en défaisant les mots encodés et les encodages de
    transfert : on cherche le texte, pas les octets. `BINARY[…]` rend le contenu
    transfert-décodé d'une partie, et refuse par `NO [UNKNOWN-CTE]` un encodage
    qu'il ne sait pas défaire. `NAMESPACE` et `ENABLE` répondent. `IDLE` fait attendre
    la session et lui pousse un `* n EXISTS` quand du courrier arrive : seule la
    croissance se dit, parce qu'annoncer une disparition renumérote des rangs que
    le client a déjà retenus. LES ABONNEMENTS S'ÉCRIVENT DANS LA RACINE DU
    COMPTE, un nom par ligne, sous `ams-abonnements` — `LIST (SUBSCRIBED)` les
    filtre, `LIST … RETURN (SUBSCRIBED)` les signale, et un abonnement dont la
    boîte a disparu se rend `\\NonExistent` plutôt que d'être retiré d'office.

    LES OPTIONS QUE rev2 A ABSORBÉES SONT SERVIES AUSSI (RFC 9051 §E) : `STATUS`
    rend ce qu'on lui demande — `UNSEEN`, `DELETED` et `SIZE` compris —,
    `LIST … RETURN (STATUS (…))` en rend un par boîte listée,
    `SEARCH RETURN (MIN MAX ALL COUNT SAVE)` répond de quatre façons, et `$`
    désigne ce que la dernière recherche a retenu. Ce résultat se retient EN UID :
    un message effacé en sort de lui-même, là où des rangs demanderaient d'être
    décalés à chaque effacement.

    `SENTBEFORE`, `SENTON` et `SENTSINCE` comparent le champ `Date:` du message, là
    où `BEFORE`, `ON` et `SINCE` comparent sa date d'arrivée : un message écrit
    lundi et reçu vendredi répond à l'une et pas à l'autre.

    LES CINQ MOTS-CLEFS DE §E.15 SONT SERVIS — `$MDNSent`, `$Forwarded`, `$Junk`,
    `$NonJunk` et `$Phishing` —, avec `KEYWORD` et `UNKEYWORD`. Maildir les porte
    dans le nom du fichier, en minuscules, ce qui les fait survivre comme les
    autres drapeaux. L'ENSEMBLE EST FERMÉ : un mot-clef qu'on ne saurait pas faire
    survivre est refusé, plutôt que de répondre `OK` à une étiquette qu'on
    perdrait, et `PERMANENTFLAGS` n'annonce donc pas `\\*`.

    LE MAGASIN DE COMPTES SERT DEUX CHOSES, et il faut les distinguer :

      - le ROUTAGE — seules les adresses qu'un compte déclare sont acceptées, et
        chacune mène à la boîte de son compte. Cela ne demande aucun chiffrement.
        SANS `--accounts`, le serveur n'accepte de courrier pour PERSONNE.
      - l'AUTHENTIFICATION — `AUTH PLAIN`, qui n'est annoncé que sous
        chiffrement, donc jamais sans `--tls-cert`/`--tls-key`. C'est un refus
        que rien ne règle.

    Le port par défaut n'est pas 25 : le serveur refuse de s'exécuter en
    superutilisateur (C10), et les ports privilégiés s'atteignent par une règle
    de redirection du pare-feu.

    SPF (C9) NE SE VÉRIFIE QUE SI UN RÉSOLVEUR EST NOMMÉ. Il n'y a pas d'option
    pour « activer » : `--resolver` suffit, et son absence dit l'inverse. Le
    résolveur n'est PAS lu dans `/etc/resolv.conf` — ce serveur ne valide pas
    DNSSEC, un `pass` ne vaut donc que ce que vaut le chemin jusqu'au résolveur,
    et hériter en silence de celui du système serait hériter d'une confiance que
    personne n'a accordée. Nommez-en un local, ou joint par un lien que vous
    maîtrisez.

    --resolver-trusted     DÉCLARE que le lien jusqu'aux résolveurs DISTANTS est
                           de confiance. Sans cette déclaration, le bit `AD`
                           d'une réponse venue d'ailleurs que de la boucle
                           locale est JETÉ, et DANE ne s'engage pas.

    CE QUE CETTE DÉCLARATION ENGAGE. Le bit `AD` dit « j'ai validé DNSSEC ».
    Venant d'un résolveur qu'un tiers peut atteindre, il dit seulement
    « quelqu'un a écrit que quelqu'un a validé ». Le croire fait s'engager DANE,
    et DANE qui s'engage ÉCARTE MTA-STS (§2 de RFC 8461) : un tiers placé sur ce
    chemin peut donc forger un `MX` et un `TLSA`, faire remettre le courrier
    chez lui, et désarmer au passage la protection qui l'aurait arrêté. Croire
    ce bit à tort est PIRE que de l'ignorer.

    §2.1 de RFC 7672 laisse deux branches : valider DNSSEC soi-même, ou
    s'appuyer sur un résolveur valideur joint par un canal de confiance. Ce
    serveur prend la seconde, et cette option est l'endroit où vous dites que le
    canal en est un. La boucle locale n'a rien à déclarer.

    --spf-timeout-ms <n>   le temps accordé à UNE question DNS (défaut 5000).

    CE N'EST PAS LE TEMPS D'UNE ÉVALUATION : une politique SPF peut demander
    jusqu'à dix questions (§4.6.4 de RFC 7208). C'est le PRODUIT des deux qui
    borne ce qu'un domaine hostile peut faire attendre à un `MAIL FROM:`, et
    c'est ce produit-là qu'il faut regarder.

    ZÉRO EST REFUSÉ : un délai nul expire avant que la question ne parte. Toute
    interrogation échouerait, SPF ne rendrait plus que des pannes, et sous
    `--spf enforce` une panne s'ajourne — chaque message recevrait un `451`,
    sans qu'aucune ligne ne dise pourquoi.

    `--spf observe` (le défaut) vérifie et RETIENT sans rien opposer ; `--spf
    enforce` refuse un `fail` par un 550 et ajourne une panne de résolution par
    un 451. Commencez par `observe` : une politique mal écrite chez un
    partenaire refuse du courrier légitime, et il vaut mieux le lire dans un
    journal que l'apprendre au téléphone.

    DMARC (C9) N'EST ÉVALUÉ QUE SI UNE LISTE DE SUFFIXES PUBLICS EST NOMMÉE, et
    que des résolveurs le sont aussi — il faut aller chercher la politique du
    domaine de l'en-tête `From:`. La liste est celle de publicsuffix.org, telle
    quelle : `--public-suffix-list /chemin/public_suffix_list.dat`.

    Elle n'est PAS embarquée dans le binaire, et c'est délibéré : elle pèse
    quelques centaines de kibioctets, change toutes les semaines, et l'alignement
    relâché de DMARC en dépend. Embarquée, elle vieillirait sans que personne ne
    sache de quand date la sienne — et s'y tromper fait aligner deux domaines
    étrangers, ce que DMARC existe précisément pour empêcher.

    `--dmarc enforce` (le défaut depuis la 0.2.86) oppose un `550 5.7.1`, qui
    nomme le domaine, aux messages qu'un `p=reject` (ou `sp=reject` pour un
    sous-domaine) condamne, dans la part que `pct=` désigne. `--dmarc observe`
    évalue et retient sans rien refuser. Un message aligné par SPF OU par DKIM
    n'est jamais refusé.

    UNE PANNE NE FAIT JAMAIS REFUSER. Une politique qui ne se lit pas
    (`temperror`) laisse le message être remis, marqué `dmarc=temperror` et
    consigné au registre. Un `fail` sous `p=reject` alors que SPF ou une
    signature DKIM a rendu `temperror` est AJOURNÉ (`451 4.4.3`) : le mécanisme
    qui aurait aligné n'a peut-être pas pu répondre, et le pair réessaiera.

    ARC (RFC 8617) SE VÉRIFIE ET SE CONSIGNE, SANS RIEN DÉCIDER PAR DÉFAUT. Une
    liste ou une redirection qui casse DKIM et réémet sous le `From:` d'origine
    d'un domaine en `p=reject` est refusée — sauf si `--arc-trusted-sealer
    <domaine>` (RÉPÉTABLE) nomme son DERNIER scelleur, que la chaîne vaut `pass`,
    et que ce scelleur dit lui-même `dmarc=pass` ou un `dkim=pass` aligné pour le
    `From:`. Le domaine se compare EXACTEMENT : un sous-domaine peut avoir été
    délégué à un tiers. Une chaîne valide prouve que personne ne l'a altérée,
    pas que son scelleur dit vrai : c'est une décision de confiance, et elle se
    prend ici, nommément. Valeurs à envisager, après avoir lu le `d=` de leur
    `ARC-Seal` sur un message réel : `google.com`, `outlook.com`, `icloud.com`.
    Une liste qui réécrit le `From:` (ce que font les listes courantes) n'est
    pas concernée.

    LES RAPPORTS AGRÉGÉS (RFC 7489 §7.2) NE SONT COMPOSÉS QUE SI UN DOSSIER EST
    NOMMÉ : `--dmarc-report-dir /var/spool/ams/rapports`. Ils y sont DÉPOSÉS, pas
    envoyés — envoyer demande un client SMTP sortant que ce serveur n'a pas
    encore. Chaque rapport est accompagné d'un fichier `.destinations` qui dit à
    qui il revient, après la vérification de §7.1 : sans elle, n'importe qui
    publierait `rua=mailto:victime@banque.test` et ferait bombarder cette adresse
    par tous les receveurs du monde.

    `--dmarc-send` REMET les rapports au lieu de seulement les déposer. Ce n'est
    pas le défaut : émettre du courrier vers des tiers ne se décide pas à la
    place de celui qui exploite la machine. Sans lui, les rapports s'accumulent
    dans le dossier et un opérateur les relève. Avec lui, ils partent — aux
    destinations qui ont consenti (§7.1) et à elles seules, un rapport remis est
    effacé, un rapport refusé définitivement aussi, et un rapport de plus de sept
    jours est abandonné.

    `--dmarc-failure-reports` compose en plus des rapports d'ÉCHEC (`ruf=`,
    RFC 6591). ILS PORTENT LE COURRIER DE QUELQU'UN : un rapport agrégé est un
    dénombrement, celui-ci dit tout d'un message précis, et il part chez le
    domaine qu'on rapporte — c'est-à-dire, quand ça compte, chez celui qui
    usurpe. Ce serveur n'y met ni le corps, ni le destinataire, ni les en-têtes
    de routage : seule une liste blanche d'en-têtes en sort, et un même domaine
    n'en vaut que cent par période. Cela ne rend pas la décision anodine, et
    c'est pourquoi ce n'est pas le défaut.

    `--dmarc-quarantine-folder Junk` MET DE CÔTÉ ce qu'un `p=quarantine` vise, dans
    un dossier de ce nom, créé au besoin à la remise. C'est un dossier IMAP
    ordinaire, que tout client montre sans rien connaître de DMARC ; en POP3, où
    il n'y a qu'une boîte, il ne se voit pas — le message y est simplement absent,
    et l'en-tête `Authentication-Results` dit pourquoi.

    SANS CETTE OPTION, RIEN NE CHANGE : le message va dans la boîte de réception,
    et le rapport agrégé dit `none`, parce que c'est ce qui a été fait. Écrire
    `quarantine` sans dossier ferait croire à un domaine qu'il est protégé là où
    il ne l'est pas, et c'est le seul mensonge qu'un rapport ne peut pas se
    permettre.

    ELLE NE DÉPEND PAS DE `--dmarc enforce`. `observe` et `enforce` gouvernent le
    REFUS d'un `p=reject` — ce qui se perd si l'on se trompe. La quarantaine, elle,
    REMET : elle déplace, elle ne jette pas, et il n'y a donc rien à découvrir
    avant de l'ouvrir.

    `--dmarc-org-name` est le nom sous lequel ce receveur se présente (défaut :
    le nom annoncé), `--dmarc-report-email` l'adresse où le joindre (défaut :
    `postmaster@` suivi du nom annoncé), `--dmarc-report-interval` le nombre de
    secondes entre deux vidanges du journal (défaut : 86400, un jour).

    SANS `--relay`, RIEN NE SORT, et c'est le défaut. Un destinataire qui n'est pas
    d'ici est refusé par un `550`, même pour un compte authentifié : ce serveur
    reçoit, il n'émet pas. Émettre du courrier vers des tiers ne se décide pas à
    la place de celui qui exploite la machine — la même règle que
    `--dmarc-send` — et une mise à jour ne transforme donc personne en relais.

    AVEC `--relay`, ON NE RELAIE QUE POUR UN COMPTE AUTHENTIFIÉ. C'est la seule
    chose qui sépare un relais d'un relais ouvert, et ce n'est pas réglable.
    L'authentification n'étant annoncée que sous chiffrement, `--relay` sans
    `--tls-cert` n'ouvre l'émission à personne ; le serveur le dit au démarrage.

    `--queue-spool` EST EXIGÉ DÈS QUE QUELQUE CHOSE SORT — `--relay`,
    `--dmarc-send` ou `--tlsrpt-send`. TOUT ce qui sort passe par la même file :
    il y avait trois politiques de reprise dans ce produit, dont deux écrites à
    la main pour les rapports, et trois politiques sont trois vérités qui
    divergent. Il n'y en a plus qu'une.

    Le dossier est DISTINCT du Maildir : ce qui attend d'être émis n'est pas du
    courrier reçu, et les mélanger ferait apparaître dans une boîte ce qui n'y
    est jamais arrivé. Accepter un message qu'on n'a nulle part où poser serait
    le perdre en silence, et c'est pourquoi le manque est refusé ici plutôt qu'au
    démarrage.

    LES ANCIENS NOMS `--relay-spool` ET SES TROIS VOISINS SONT REFUSÉS, en
    disant le nouveau : la file n'appartient plus au relais, et les laisser
    passer ferait croire qu'ils ne gouvernent que lui.

    L'ATTENTE DOUBLE À CHAQUE ÉCHEC, jusqu'au plafond. Réessayer à intervalle fixe
    pendant cinq jours, c'est frapper des centaines de fois à une porte fermée —
    et si mille messages attendent pour ce même domaine, c'est le marteler pendant
    qu'il se relève. La péremption par défaut est de cinq jours, ce que
    §4.5.4.1 de RFC 5321 demande au moins.

    QUAND ON RENONCE, UN RAPPORT DE NON-REMISE (RFC 3464) PART — et il est remis
    LOCALEMENT, dans la boîte du compte qui avait déposé. Ce serveur n'envoie
    jamais de rebond à un inconnu : le chemin de retour est toujours l'une de ses
    propres adresses, puisqu'il ne relaie que pour ses comptes. C'est ce qui le
    tient hors de la rétro-diffusion — émettre un rebond vers une adresse qu'un
    tiers a écrite dans un `MAIL FROM:` usurpé ferait de nous l'instrument de son
    envoi.

    LES RAPPORTS TLS NE SONT COMPOSÉS QUE SI UN DOSSIER EST NOMMÉ, et ils sont
    DÉPOSÉS, pas remis. `--tlsrpt-send` les envoie. Deux crans, exactement comme
    les rapports DMARC : un exploitant peut lire ce qu'il enverrait avant de
    l'envoyer, et émettre du courrier vers des tiers ne se décide pas à sa place.

    C'EST LE SEUL MÉCANISME DE CE SERVEUR DONT LE BÉNÉFICIAIRE EST QUELQU'UN
    D'AUTRE. DANE et MTA-STS protègent VOTRE courrier ; TLSRPT rend au domaine
    d'en face ce que vous seul savez — que ses `TLSA` sont mal renouvelés, que sa
    politique nomme un serveur disparu, que son certificat a expiré. Un domaine
    qui publie `mode: testing` publie précisément pour l'apprendre.

    ON NE RAPPORTE QU'À QUI A DEMANDÉ (§3) : sans `_smtp._tls.<domaine>`, rien
    n'est composé pour lui. Et quand la destination `rua` est d'un AUTRE domaine,
    ce tiers doit avoir dit qu'il l'accepte, en publiant
    `<rapporté>._report._smtp._tls.<destination>` — sans quoi n'importe qui
    publierait `rua=mailto:victime@banque.test` et ferait bombarder cette adresse
    par tous les émetteurs du monde. C'est le même mécanisme que §7.1 de RFC 7489
    pour DMARC, et il n'est pas plus facultatif ici.

    LES DEUX TRANSPORTS DE §3 SONT SERVIS. `mailto:` passe par le client sortant,
    donc par DANE et MTA-STS comme n'importe quel message ; `https:` POSTE le
    rapport en `application/tlsrpt+gzip`, et VÉRIFIE LE CERTIFICAT contre les
    autorités de `--mta-sts-anchors` — sans elles, seul `mailto:` fonctionne, et
    le serveur le dit au démarrage.

    LE RAPPORT DIT AUSSI NOTRE ADRESSE D'ÉMISSION (`sending-mta-ip`, facultatif
    en §4.3). Elle est écrite : le destinataire la connaît déjà — c'est nous qui
    l'avons appelé — et elle lui permet de corréler avec ses propres journaux.

    MTA-STS N'EST ÉVALUÉ QUE SI DES AUTORITÉS SONT NOMMÉES. Il n'y a pas d'option
    pour « activer » : `--mta-sts-anchors` suffit, et son absence dit l'inverse.
    Un domaine qui publie une politique sur `https://mta-sts.<domaine>/` dit quels
    serveurs peuvent recevoir son courrier, et c'est la WebPKI qui atteste que la
    politique vient bien de lui.

    LES RACINES NE SONT PAS EMBARQUÉES, et ce n'est pas un oubli : embarquées,
    elles vieilliraient avec le binaire et personne ne saurait de quand datent les
    siennes — le même argument que pour la liste des suffixes publics. Les lire
    dans `/etc/ssl/certs` sans qu'on l'ait dit serait pire : une confiance héritée
    en silence, comme le `/etc/resolv.conf` que ce serveur refuse déjà de lire.
    Nommez celui de votre distribution :
    `--mta-sts-anchors /etc/ssl/certs/ca-certificates.crt`.

    LE CACHE EST LA PROTECTION, PAS UNE OPTIMISATION. §5 de RFC 8461 : un
    attaquant qui peut bloquer le `https://` obtiendrait, sans cache, une remise
    sans politique — c'est-à-dire le déclassement que MTA-STS existe pour fermer.
    Une politique en cache reste valable jusqu'à sa péremption, quoi qu'il arrive
    au réseau, et un cache en mémoire seule rouvrirait cette fenêtre à chaque
    redémarrage. C'est pourquoi les deux options vont ensemble.

    DANE L'EMPORTE quand un domaine publie les deux (§2 de RFC 8461) : sa
    confiance ne passe par aucun tiers, et MTA-STS n'est alors même pas consulté.

    `testing` CONSIGNE ET REMET QUAND MÊME. Un domaine qui s'installe publie
    `mode: testing` pour dire « ne refusez pas encore » ; on évalue, on écrit dans
    le journal ce qui aurait échoué, et l'on remet. `enforce`, lui, ajourne : le
    message reste en file et repartira.

    UNE LIMITE ASSUMÉE : l'hôte de politique est joint en TLS 1.3, comme tout le
    reste de ce serveur (C4, C6). Un domaine dont cet hôte ne sait faire que
    TLS 1.2 ne sera donc pas lu, et sa remise retombera sur le chiffrement
    opportuniste. Ce n'est pas une faille — on ne prétend rien qu'on n'a pas —
    mais c'est une protection qu'on n'obtient pas.

    LE GARDE SE RÈGLE ICI, ET NULLE PART AILLEURS. C8 demande que ce qui borne une
    source vienne de la configuration : un seuil gravé dans le code est un seuil
    qu'on ne peut pas desserrer le jour où il se trompe, ni resserrer le jour où
    il ne suffit plus. Ces huit options sont ce qui rend cette exigence vraie
    ailleurs que dans le format.

    `--connections-per-minute` et `--commands-per-minute` AJOURNENT ; les deux
    autres compteurs BANNISSENT. Ajourner ferme la connexion du moment ; bannir
    ferme la porte à la source pour `--ban-seconds`, sans un mot — pas même une
    bannière, parce que répondre confirmerait qu'il y a un serveur ici.

    `--max-connections` N'EST PAS `--connections-per-minute` : le premier dit
    combien de sessions le serveur mène EN MÊME TEMPS, toutes sources
    confondues ; le second, combien de fois UNE MÊME SOURCE a le droit de se
    présenter par minute.

    ZÉRO NE VEUT PAS DIRE LA MÊME CHOSE PARTOUT, et c'est ce qu'il faut lire
    avant de taper l'une de ces options :

      - `--refused-recipients-per-minute 0` ÉTEINT le comptage de la récolte
        d'adresses. C'est ce qui a permis d'ajouter ce seuil sans rien casser :
        une configuration écrite avant qu'il n'existe décode zéro, et se
        comporte comme avant. `config show` et le serveur au démarrage le disent
        tous les deux, parce qu'un compteur éteint qu'on croit allumé est pire
        qu'un compteur absent.
      - `--invalid-frames-per-minute 0` fait L'INVERSE : il bannit au premier
        écart. C'est une politique dure, mais elle se comprend d'elle-même, et
        l'interdire reviendrait à décider à la place de qui exploite la machine.
      - `--ban-seconds 0` dit « NE BANNIS PAS » : le garde ajourne au lieu de
        bannir. Une peine qui finit à l'instant où elle commence n'en est pas
        une, et le garde refuse de l'annoncer.
      - PARTOUT AILLEURS, zéro est REFUSÉ, parce qu'il ne veut rien dire :
        zéro connexion par minute ne sert personne, zéro commande ne laisse même
        pas dire `QUIT`, et une table de zéro source ne retient rien donc ne
        reproche rien.

    LES PRÉFIXES DÉCIDENT DE QUI PAIE POUR QUI. On ne compte pas une adresse mais
    un BLOC : bannir une IPv6 seule ne sert à rien, puisque le plus petit bloc
    qu'un fournisseur attribue est un `/64` et que le pair banni revient à
    l'adresse suivante. En IPv4 le défaut est `/32` — le bloc d'un abonné EST
    souvent une adresse, et élargir y punirait des voisins. Un préfixe de zéro
    bit est refusé : il mettrait tout l'Internet dans le même seau, et le premier
    banni bannirait tout le monde.

    `--tracked-sources` BORNE LA TABLE, et cette borne est ce qui l'empêche
    d'être un épuisement de mémoire offert à qui dispose d'un `/64`. Une table
    pleine de peines en cours CESSE D'APPRENDRE plutôt que d'oublier un banni :
    évincer « le bannissement qui expire le plus tôt » suffisait à s'en libérer
    en remplissant la table, et le fuzz l'a montré.

    Les bornes du décodeur, elles, prennent toujours leurs valeurs par défaut :
    les régler mérite ses propres options, et les inventer ici donnerait un
    fichier qui dit autre chose que ce qui a été demandé.
";

/// Lit une ligne de commande.
///
/// Ajoute une écoute SMTP, en écartant le défaut à la première nommée.
/// Lit une adresse, ou dit que ce n'en est pas une.
fn une_adresse(brute: String) -> Result<SocketAddr, ArgError> {
    brute
        .parse()
        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas une adresse")))
}

/// Ajoute une écoute à une liste, en refusant les doublons.
///
/// **DEUX ÉCOUTES SUR LA MÊME ADRESSE NE S'OUVRIRAIENT PAS.** La seconde
/// échouerait au démarrage, sur un message du noyau qui ne dit pas laquelle. On
/// le refuse ici, où l'on sait encore les nommer — et où l'on peut dire DE QUEL
/// protocole il s'agit, ce que le noyau ne dira jamais.
fn ajouter_a(
    liste: &mut Vec<Ecoute>,
    adresse: SocketAddr,
    tls_implicite: bool,
    protocole: &str,
) -> Result<(), ArgError> {
    if liste.iter().any(|deja| deja.adresse == adresse) {
        return Err(ArgError::new(format!(
            "`{adresse}` est demandée deux fois en {protocole} : une adresse ne s'écoute qu'une"
        )));
    }
    liste.push(Ecoute {
        adresse,
        tls_implicite,
    });
    Ok(())
}

/// Traduit des écoutes en ce que la configuration retient.
///
/// **UNE SEULE COPIE POUR LES TROIS PROTOCOLES.** Trois copies de trois lignes
/// se ressemblent assez pour qu'on n'en relise aucune, et divergent sur celle
/// qu'on relit le moins.
fn en_ecoutes(ecoutes: &[Ecoute]) -> Vec<ams_config::Listener> {
    ecoutes
        .iter()
        .map(|ecoute| ams_config::Listener {
            address: ecoute.adresse.to_string(),
            implicit_tls: ecoute.tls_implicite,
        })
        .collect()
}

fn ajouter_une_ecoute(
    options: &mut Options,
    premiere: &mut bool,
    brute: String,
    tls_implicite: bool,
) -> Result<(), ArgError> {
    let adresse: SocketAddr = brute
        .parse()
        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas une adresse")))?;
    // **DEUX ÉCOUTES SUR LA MÊME ADRESSE NE S'OUVRIRAIENT PAS.** La seconde
    // échouerait au démarrage, sur un message du noyau qui ne dit pas laquelle.
    // On le refuse ici, où l'on sait encore les nommer.
    if options
        .listen
        .iter()
        .any(|deja| !*premiere && deja.adresse == adresse)
    {
        return Err(ArgError::new(format!(
            "`{adresse}` est demandée deux fois : une adresse ne s'écoute qu'une"
        )));
    }
    if *premiere {
        options.listen.clear();
        *premiere = false;
    }
    options.listen.push(Ecoute {
        adresse,
        tls_implicite,
    });
    Ok(())
}

/// # Errors
///
/// [`ArgError`] pour une option inconnue, ou une valeur manquante ou illisible.
pub fn parse<I, S>(arguments: I) -> Result<Demande, ArgError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut options = Options::default();
    // **`--dmarc enforce` ÉCRIT N'EST PAS `enforce` PAR DÉFAUT** (0.2.86). Le
    // défaut est sûr sans résolveur : rien n'est évalué, donc rien n'est
    // refusé. Seule la demande EXPLICITE promet un refus, et c'est elle seule
    // que l'on confronte à ce qui manque pour évaluer.
    let mut dmarc_enforce_demande = false;
    // **LA PREMIÈRE ÉCOUTE NOMMÉE REMPLACE LE DÉFAUT ; LES SUIVANTES S'AJOUTENT.**
    // Sans ce drapeau, `--listen 0.0.0.0:25` ouvrirait AUSSI `127.0.0.1:2525` —
    // un port que personne n'a demandé, et une surprise sur un port est un
    // incident.
    let mut premiere = true;
    let mut arguments = arguments.into_iter();

    while let Some(argument) = arguments.next() {
        let argument = argument.as_ref();
        let mut valeur = || {
            arguments
                .next()
                .map(|brute| brute.as_ref().to_owned())
                .ok_or_else(|| ArgError::new(format!("`{argument}` attend une valeur")))
        };
        match argument {
            "--help" | "-h" => return Ok(Demande::Aide),
            "--version" | "-V" => return Ok(Demande::Version),
            // **RÉPÉTABLE, ET LE PREMIER REMPLACE LE DÉFAUT.** Sans cela, un
            // `--listen 0.0.0.0:25` s'AJOUTERAIT à `127.0.0.1:2525`, et le
            // serveur ouvrirait un port que personne n'a demandé — la surprise
            // exacte que C10 cherche à éviter.
            "--listen" => ajouter_une_ecoute(&mut options, &mut premiere, valeur()?, false)?,
            // Le `465` : la poignée de main AVANT le premier octet (RFC 8314 §3).
            "--listen-smtps" => ajouter_une_ecoute(&mut options, &mut premiere, valeur()?, true)?,
            "--maildir" => options.maildir = PathBuf::from(valeur()?),
            "--domain" => options.domain = valeur()?,
            "--hosted" => options.hosted.push(valeur()?),
            "--max-message" => {
                // **ZÉRO ANNONCERAIT L'INVERSE DE CE QU'IL FAIT.** §3 de RFC 1870
                // donne un sens à `SIZE 0` : « aucune taille maximale n'est en
                // vigueur ». Or ce serveur compare `> max_message`, si bien
                // qu'un plafond nul refuse TOUT message d'au moins un octet. Le
                // pair lirait « pas de limite » et se verrait refuser sur un
                // octet, sans rien à corriger chez lui.
                //
                // Et l'illimité n'est pas une option que ce serveur offre : C3
                // veut des longueurs bornées. Il n'y a donc pas de sens à donner
                // à ce zéro-là, seulement un refus.
                options.max_message_octets = pas_zero(
                    &valeur()?,
                    "un plafond nul annonce `SIZE 0` — « aucune limite » au sens de RFC 1870 \
                     §3 — et refuse pourtant tout message d'au moins un octet",
                )?;
            }
            "--tls-cert" => options.tls_cert = Some(PathBuf::from(valeur()?)),
            "--dkim-selector" => options.dkim_selector = Some(valeur()?),
            "--dkim-key" => options.dkim_key = Some(PathBuf::from(valeur()?)),
            "--no-dkim" => options.no_dkim = true,
            "--tls-key" => options.tls_key = Some(PathBuf::from(valeur()?)),
            "--accounts" => options.accounts = Some(PathBuf::from(valeur()?)),
            "--scram-key" => options.scram_key = Some(PathBuf::from(valeur()?)),
            "--scram" => options.scram_store = Some(PathBuf::from(valeur()?)),
            "--devices" => options.devices = Some(PathBuf::from(valeur()?)),
            "--app-passwords" => options.app_passwords = Some(PathBuf::from(valeur()?)),
            "--access" => options.access = Some(PathBuf::from(valeur()?)),
            "--delegations" => options.delegations = Some(PathBuf::from(valeur()?)),
            "--drafts" => options.drafts = Some(PathBuf::from(valeur()?)),
            "--push-vapid-key" => options.push_vapid_key = Some(PathBuf::from(valeur()?)),
            "--push-contact" => options.push_contact = Some(valeur()?),
            "--apns-key" => options.apns_key = Some(PathBuf::from(valeur()?)),
            "--apns-key-id" => options.apns_key_id = Some(valeur()?),
            "--apns-team-id" => options.apns_team_id = Some(valeur()?),
            "--apns-topic" => options.apns_topic = Some(valeur()?),
            "--apns-sandbox" => options.apns_sandbox = true,
            "--fcm-service-account" => {
                options.fcm_service_account = Some(PathBuf::from(valeur()?));
            }
            "--audit" => options.audit = Some(PathBuf::from(valeur()?)),
            "--registre" => options.registre = Some(PathBuf::from(valeur()?)),
            "--asl-state" => options.asl_state = Some(PathBuf::from(valeur()?)),
            "--asl-announce" => options.asl_services.push(lire_une_annonce(&valeur()?)?),
            // **AUCUNE VALIDATION ICI, ET C'EST DÉLIBÉRÉ.** La forme
            // `hôte:port=n-…` se juge en joignant : l'identité attendue est
            // vérifiée contre la clé que la poignée de main présente, et c'est
            // la bibliothèque qui le fait. L'analyser ici en ferait une seconde
            // lecture, qui divergerait le jour où la grammaire des locateurs
            // bougerait là-bas.
            "--asl-directory" => options.asl_directories.push(valeur()?),
            "--about" => {
                options.about = match valeur()?.as_str() {
                    "on" => true,
                    "off" => false,
                    autre => {
                        return Err(ArgError::new(format!(
                            "`--about` attend `on` ou `off`, pas `{autre}`"
                        )));
                    }
                };
            }
            "--android-attestation" => {
                options.android_attestation = mode_d_attestation(argument, &valeur()?)?;
            }
            "--apple-attestation" => {
                options.apple_attestation = mode_d_attestation(argument, &valeur()?)?;
            }
            "--apple-app-id" => {
                let nom = valeur()?;
                if !identifiant_apple(&nom) {
                    return Err(ArgError::new(format!(
                        "`{nom}` n'est pas un identifiant d'application Apple : `TeamID.bundleID`, \
                         dix lettres majuscules ou chiffres, un point, puis l'identifiant de \
                         paquet"
                    )));
                }
                options.apple_app_id = Some(nom);
            }
            "--apple-attestation-development" => options.apple_development = true,
            "--android-package" => {
                let nom = valeur()?;
                if !paquet_android(&nom) {
                    return Err(ArgError::new(format!(
                        "`{nom}` n'est pas un nom de paquet Android : des segments de lettres, \
                         chiffres et `_`, séparés par des points"
                    )));
                }
                options.android_package = Some(nom);
            }
            "--android-signer" => {
                let brute = valeur()?;
                let Some(empreinte) = empreinte_sha256(&brute) else {
                    return Err(ArgError::new(format!(
                        "`{brute}` n'est pas une empreinte SHA-256 : soixante-quatre chiffres \
                         hexadécimaux, avec ou sans `:` — ce que `keytool -list -v` ou \
                         `apksigner verify --print-certs` écrit"
                    )));
                };
                if !options.android_signers.contains(&empreinte) {
                    options.android_signers.push(empreinte);
                }
            }
            "--android-attestation-roots" => {
                options.android_roots = Some(PathBuf::from(valeur()?));
            }
            "--android-revocation-list" => {
                options.android_revocation = Some(PathBuf::from(valeur()?));
            }
            "--android-revocation-max-age" => {
                let jours: u32 = pas_zero(
                    &valeur()?,
                    "une liste qui ne vaut aucun jour ferait tout refuser",
                )?;
                options.android_revocation_max_days = u16::try_from(jours)
                    .ok()
                    .filter(|jours| *jours <= 90)
                    .ok_or_else(|| {
                        ArgError::new(
                            "`--android-revocation-max-age` : 90 jours au plus — au-delà, des \
                             révocations passeraient sans que rien ne le dise",
                        )
                    })?;
            }
            "--resolver" => {
                let brute = valeur()?;
                let adresse: SocketAddr = brute
                    .parse()
                    .map_err(|_| ArgError::new(format!("`{brute}` n'est pas une adresse")))?;
                options.resolvers.push(adresse);
            }
            // **UNE DÉCLARATION, PAS UN RÉGLAGE DE CONFORT.** Elle décide si le
            // bit `AD` d'une réponse est cru, donc si DANE s'engage — et DANE
            // qui s'engage écarte MTA-STS.
            "--resolver-trusted" => options.resolvers_trusted = true,
            "--spf" => {
                let mot = valeur()?;
                match mot.as_str() {
                    "observe" => options.spf_enforce = false,
                    "enforce" => options.spf_enforce = true,
                    autre => {
                        return Err(ArgError::new(format!(
                            "`{autre}` n'est ni `observe` ni `enforce`"
                        )));
                    }
                }
            }
            "--dmarc-report-dir" => {
                options.dmarc_report_dir = Some(PathBuf::from(valeur()?));
            }
            "--dmarc-send" => options.dmarc_send = true,
            "--dmarc-failure-reports" => options.dmarc_failures = true,
            "--dmarc-quarantine-folder" => {
                options.dmarc_quarantine = Some(nom_de_dossier(&valeur()?)?);
            }
            "--arc-trusted-sealer" => {
                let domaine = arc_sealer(&valeur()?)?;
                if !options.arc_trusted_sealers.contains(&domaine) {
                    options.arc_trusted_sealers.push(domaine);
                }
            }
            "--dmarc-org-name" => options.dmarc_org_name = Some(valeur()?),
            "--dmarc-report-email" => options.dmarc_report_email = Some(valeur()?),
            // ZÉRO EST LICITE ICI, ET IL VEUT DIRE « UN JOUR ». C'est la valeur
            // que la configuration substitue, et c'est ce qui rend ce champ
            // ajoutable sans rien casser : un fichier antérieur décode zéro.
            "--dmarc-report-interval" => {
                let brute = valeur()?;
                options.dmarc_report_interval = brute
                    .parse()
                    .map_err(|_| ArgError::new(format!("`{brute}` n'est pas un nombre")))?;
            }
            "--public-suffix-list" => {
                options.public_suffix_list = Some(PathBuf::from(valeur()?));
            }
            "--dmarc" => {
                let mot = valeur()?;
                match mot.as_str() {
                    "observe" => options.dmarc_enforce = false,
                    "enforce" => {
                        options.dmarc_enforce = true;
                        dmarc_enforce_demande = true;
                    }
                    autre => {
                        return Err(ArgError::new(format!(
                            "`{autre}` n'est ni `observe` ni `enforce`"
                        )));
                    }
                }
            }
            "--spf-timeout-ms" => {
                // **UN DÉLAI NUL EXPIRE AVANT QUE LA QUESTION PARTE.** Toute
                // interrogation du résolveur échoue alors, et SPF ne rend plus
                // que des pannes. Sous `--spf enforce`, une panne s'ajourne :
                // CHAQUE message reçoit un `451`, et le serveur n'accepte plus
                // rien — sans qu'aucune ligne ne dise pourquoi.
                options.spf_timeout_millis = pas_zero(
                    &valeur()?,
                    "un délai nul fait expirer la question avant qu'elle parte : SPF ne rend \
                     plus que des pannes, et `--spf enforce` ajourne alors chaque message",
                )?;
            }
            // Le `110` : `STARTTLS`. Le `995` : implicite (RFC 8314 §3).
            "--listen-pop3" | "--listen-pop3s" => {
                let adresse = une_adresse(valeur()?)?;
                ajouter_a(
                    &mut options.pop3,
                    adresse,
                    argument == "--listen-pop3s",
                    "POP3",
                )?;
                options.listen_pop3 = options.pop3.first().map(|ecoute| ecoute.adresse);
            }
            // Le `143` : `STARTTLS`, comme le `25`. Le `993` : implicite.
            //
            // # LES DEUX SE SERVENT ENSEMBLE, DEPUIS LE 2026-09-06
            //
            // `imaps` était « le même port avec un autre mode », et non une
            // seconde écoute. Le commentaire qui le justifiait affirmait
            // qu'« aucun serveur déployé ne sert `143` et `993` à la fois ».
            //
            // **C'était vrai d'UNE machine, pas du monde** : celle qu'on a
            // regardée porte bien `port = 0` sur son `143`, mais c'est un choix
            // que son exploitant a fait — Dovecot sert les deux par défaut.
            // Éteindre l'un pour servir l'autre était une limitation de ce
            // serveur, présentée comme une observation.
            "--listen-imap" | "--listen-imaps" => {
                let adresse = une_adresse(valeur()?)?;
                ajouter_a(
                    &mut options.imap,
                    adresse,
                    argument == "--listen-imaps",
                    "IMAP",
                )?;
                // `listen_imap` et `imap_implicit_tls` portent LA PREMIÈRE, pour
                // un outil qui ne lirait qu'eux.
                options.listen_imap = options.imap.first().map(|ecoute| ecoute.adresse);
                options.imap_implicit_tls = options
                    .imap
                    .first()
                    .is_some_and(|ecoute| ecoute.tls_implicite);
            }
            // ── L'API REST ─────────────────────────────────────────────────
            "--listen-http" => {
                let brute = valeur()?;
                options.listen_http = Some(
                    brute
                        .parse()
                        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas une adresse")))?,
                );
            }
            "--listen-h3" => {
                let brute = valeur()?;
                options.listen_h3 = Some(
                    brute
                        .parse()
                        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas une adresse")))?,
                );
            }
            "--rotate-token-key" => options.rotate_token_key = true,
            // ── LES DÉLAIS DE SESSION ──────────────────────────────────────
            //
            // **ZÉRO EXPIRE AVANT QUE LE PAIR AIT PU PARLER**, pour les trois :
            // un délai nul rend chaque attente échue à l'instant où elle
            // commence, et le serveur coupe alors toutes ses connexions sans
            // qu'aucune ait rien pu dire.
            "--command-timeout-seconds" => {
                options.command_timeout = pas_zero(
                    &valeur()?,
                    "une attente nulle coupe la connexion avant que le pair ait pu écrire sa \
                     première commande",
                )?;
            }
            "--data-timeout-seconds" => {
                options.data_timeout = pas_zero(
                    &valeur()?,
                    "une attente nulle coupe la remise avant que le premier octet du message \
                     n'arrive",
                )?;
            }
            "--quic-idle-seconds" => {
                options.quic_idle = pas_zero(
                    &valeur()?,
                    "une inactivité nulle ferait expirer chaque connexion QUIC à l'instant où \
                     elle s'établit",
                )?;
            }
            "--max-connections" => {
                // **C'EST LE MÊME REFUS QUE `--connections-per-minute`**, en plus
                // total : celui-là n'accepte personne pendant une minute,
                // celui-ci jamais. Le nombre devient le compte de jetons d'un
                // sémaphore, sur les quatre écoutes à la fois ; à zéro, aucune
                // connexion n'est jamais servie. Le refuser là et pas ici serait
                // garder la petite porte et laisser la grande.
                options.max_connections = pas_zero(
                    &valeur()?,
                    "un serveur qui n'accepte aucune connexion ne sert personne, sur aucune \
                     de ses écoutes",
                )?;
            }
            // ── TLSRPT (RFC 8460) ───────────────────────────────────────────
            "--tlsrpt-dir" => options.tlsrpt_dir = Some(PathBuf::from(valeur()?)),
            "--tlsrpt-send" => options.tlsrpt_send = true,
            // ── MTA-STS (RFC 8461) ──────────────────────────────────────────
            "--mta-sts-anchors" => {
                options.mtasts_anchors = Some(PathBuf::from(valeur()?));
            }
            "--mta-sts-cache" => options.mtasts_cache = Some(PathBuf::from(valeur()?)),
            // ── La file de réémission sortante ──────────────────────────────
            "--relay" => options.relay = true,
            "--require-fqdn-helo" => options.require_fqdn_helo = true,
            "--require-fqdn-sender" => options.require_fqdn_sender = true,
            "--require-fqdn-recipient" => options.require_fqdn_recipient = true,
            "--require-sender-domain" => options.require_sender_domain = true,
            "--relayhost" => options.relayhost = Some(valeur()?),
            "--relayhost-implicit-tls" => options.relayhost_implicit_tls = true,
            "--relayhost-user" => options.relayhost_user = Some(valeur()?),
            "--queue-spool" => options.queue_spool = Some(PathBuf::from(valeur()?)),
            "--queue-retry-seconds" => {
                options.queue_retry = pas_zero(
                    &valeur()?,
                    "une attente nulle ferait réessayer aussi vite que le disque tourne",
                )?;
            }
            "--queue-max-retry-seconds" => {
                options.queue_max_retry = pas_zero(
                    &valeur()?,
                    "un plafond nul ramènerait toutes les attentes à rien",
                )?;
            }
            "--queue-expire-seconds" => {
                options.queue_expire = pas_zero(
                    &valeur()?,
                    "une péremption nulle rendrait le message à son expéditeur sans avoir \
                     essayé une seule fois",
                )?;
            }
            "--queue-warn-seconds" => {
                options.queue_warn = pas_zero(
                    &valeur()?,
                    "un seuil nul avertirait d'un retard dès le premier essai, c'est-à-dire \
                     pour chaque message qui n'est pas parti du premier coup",
                )?;
            }
            // **LES ANCIENS NOMS SE REFUSENT EN DISANT LE NOUVEAU.**
            //
            // La file n'appartient plus au relais : les rapports DMARC et TLS
            // l'empruntent aussi. Les laisser passer sous leur ancien nom ferait
            // croire qu'ils ne gouvernent que le relais ; les traiter comme des
            // options inconnues laisserait chercher.
            ancien @ ("--relay-spool"
            | "--relay-retry-seconds"
            | "--relay-max-retry-seconds"
            | "--relay-expire-seconds") => {
                let neuf = ancien.replacen("--relay-", "--queue-", 1);
                return Err(ArgError::new(format!(
                    "`{ancien}` s'appelle désormais `{neuf}` : la file n'est plus celle du \
                     relais, les rapports DMARC et TLS l'empruntent aussi"
                )));
            }
            // ── Les seuils du garde (C8) ────────────────────────────────────
            //
            // **ZÉRO NE VEUT PAS DIRE LA MÊME CHOSE PARTOUT**, et c'est le piège
            // de cette famille d'options. Pour les destinataires refusés il
            // ÉTEINT le compteur ; pour les trames invalides il bannit au
            // premier écart ; pour les connexions il n'accepterait plus
            // personne. On refuse donc les zéros qui ne veulent rien dire, et on
            // documente ceux qui en veulent un.
            "--connections-per-minute" => {
                options.guard.connections_per_minute = pas_zero(
                    &valeur()?,
                    "un serveur qui accepte zéro connexion par minute ne sert personne",
                )?;
            }
            "--commands-per-minute" => {
                options.guard.commands_per_minute = pas_zero(
                    &valeur()?,
                    "une session qui n'a droit à aucune commande ne peut même pas dire `QUIT`",
                )?;
            }
            "--invalid-frames-per-minute" => {
                // ZÉRO EST LICITE ICI : il dit « bannis au premier écart ». Le
                // refuser interdirait une politique dure que quelqu'un peut
                // vouloir tenir, et qui se comprend d'elle-même.
                options.guard.invalid_frames_per_minute = nombre(&valeur()?)?;
            }
            "--refused-recipients-per-minute" => {
                // ZÉRO EST LICITE ICI AUSSI, et il veut dire l'INVERSE : il
                // éteint le comptage. C'est ce qui rend ce seuil ajoutable sans
                // rien casser, puisqu'un fichier antérieur au champ décode zéro.
                options.guard.refused_recipients_per_minute = nombre(&valeur()?)?;
            }
            "--ban-seconds" => {
                // ZÉRO EST LICITE : il dit « ne bannis pas ». Le garde ajourne
                // alors la source au lieu de la bannir — une peine qui finit à
                // l'instant où elle commence n'en est pas une.
                let secondes = nombre(&valeur()?)?;
                options.guard.ban_duration = Duration::from_secs(u64::from(secondes));
            }
            "--ipv4-prefix-bits" => {
                options.guard.ipv4_prefix_bits = prefixe(&valeur()?, 32)?;
            }
            "--ipv6-prefix-bits" => {
                options.guard.ipv6_prefix_bits = prefixe(&valeur()?, 128)?;
            }
            "--api-requests-burst" => {
                options.api_rate.burst = pas_zero(
                    &valeur()?,
                    "un seau sans contenance refuserait toute requête authentifiée",
                )?;
            }
            "--api-requests-per-second" => {
                options.api_rate.per_second = pas_zero(
                    &valeur()?,
                    "un seau qui ne se remplit jamais finirait par tout refuser",
                )?;
            }
            "--tracked-sources" => {
                options.tracked_sources = pas_zero(
                    &valeur()?,
                    "une table de capacité nulle ne retient rien, donc ne reproche rien : \
                     le garde laisse alors tout passer",
                )?;
            }
            inconnu => {
                return Err(ArgError::new(format!("option inconnue : `{inconnu}`")));
            }
        }
    }
    // On refuse ICI plutôt qu'au chargement du serveur : l'administrateur est
    // devant son terminal, et c'est le seul moment où lui dire coûte une seconde
    // plutôt qu'une astreinte.
    if options.tls_cert.is_some() != options.tls_key.is_some() {
        return Err(ArgError::new(
            "`--tls-cert` et `--tls-key` vont ENSEMBLE : l'un sans l'autre ne veut dire ni \
             « chiffre » ni « ne chiffre pas »",
        ));
    }
    // ── L'API REST NE S'OUVRE PAS EN CLAIR ──────────────────────────────────
    //
    // Elle porte des jetons PORTEURS : qui lit le jeton devient administrateur.
    // Un jeton qui traverse un réseau en clair est un jeton volé, et C4 ferme ce
    // port sans certificat. Le serveur le refuse déjà au démarrage ; le dire ici
    // coûte une seconde plutôt qu'une astreinte.
    if options.listen_http.is_some() && !(options.tls_cert.is_some() && options.tls_key.is_some()) {
        return Err(ArgError::new(
            "`--listen-http` demande `--tls-cert` et `--tls-key` : cette API porte des jetons \
             porteurs, et un jeton qui traverse un réseau en clair est un jeton volé",
        ));
    }
    // **`Alt-Svc` EST LE SEUL MOYEN DE TROUVER UN PORT HTTP/3** (RFC 7838, §3.1
    // de RFC 9114), et il s'annonce depuis les réponses HTTP/2. Un port H3 sans
    // port HTTP/2 est donc un port UDP que personne ne cherchera jamais : la
    // même faute que d'annoncer une alternative absente, dans l'autre sens.
    if options.listen_h3.is_some() && options.listen_http.is_none() {
        return Err(ArgError::new(
            "`--listen-h3` demande `--listen-http` : `Alt-Svc` est le seul moyen par lequel un \
             client découvre un port HTTP/3, et il s'annonce depuis les réponses HTTP/2",
        ));
    }
    // ── UNE ATTESTATION SANS APPLICATION NE PROUVE RIEN ─────────────────────
    //
    // Juger une attestation, c'est vérifier qu'elle nomme NOTRE application :
    // son paquet, et le certificat qui la signe. Sans eux, toute application
    // installée sur un téléphone intègre passerait — celle d'un attaquant
    // comprise.
    if options.android_attestation != ams_config::AttestationMode::Off
        && (options.android_package.is_none() || options.android_signers.is_empty())
    {
        return Err(ArgError::new(
            "`--android-attestation verify|require` demande `--android-package` et au moins un \
             `--android-signer` : sans eux, n'importe quelle application passerait",
        ));
    }
    if options.apple_attestation != ams_config::AttestationMode::Off
        && options.apple_app_id.is_none()
    {
        return Err(ArgError::new(
            "`--apple-attestation verify|require` demande `--apple-app-id` : sans lui, \
             n'importe quelle application passerait",
        ));
    }
    // UNE ROTATION QUI NE ROTATIONNE RIEN. Sans API, aucun jeton n'est scellé ni
    // vérifié : renouveler le secret ne changerait rien à rien, et laisserait
    // croire qu'on vient de révoquer quelque chose.
    if options.rotate_token_key && options.listen_http.is_none() {
        return Err(ArgError::new(
            "`--rotate-token-key` demande `--listen-http` : sans API, aucun jeton n'est scellé, \
             et renouveler le secret ne révoquerait rien",
        ));
    }

    // ── DMARC NE SE DEMANDE PAS À MOITIÉ ────────────────────────────────────
    //
    // L'évaluer exige DEUX choses, et pas une : une liste de suffixes publics,
    // pour savoir si deux domaines s'alignent, ET un résolveur, pour aller lire
    // la politique du domaine de l'en-tête `From:`. À défaut de l'une des deux,
    // AUCUN message n'est évalué — et tout ce qu'on aurait réglé par ailleurs ne
    // s'applique alors à rien, en silence.
    //
    // CE REFUS REMPLACE CELUI QUI NE VISAIT QUE LA QUARANTAINE, parce que le
    // défaut n'était pas propre à elle : `--dmarc enforce` promettait un refus
    // qui n'avait pas lieu, `--dmarc-report-dir` un dossier qui restait vide, et
    // `config show` annonçait « DMARC APPLIQUÉ » sur la ligne qui suit « SPF
    // AUCUN RÉSOLVEUR ». Un cas particulier corrigé seul laisse ses frères.
    //
    // UNE LISTE SEULE N'EST PAS REFUSÉE, pour la raison qui vaut déjà pour un
    // dossier de file sans émission : elle ne promet rien à personne, et permet
    // de la préparer avant.
    let demande = [
        (
            options.dmarc_enforce && dmarc_enforce_demande,
            "--dmarc enforce",
        ),
        (
            options.dmarc_quarantine.is_some(),
            "--dmarc-quarantine-folder",
        ),
        (options.dmarc_report_dir.is_some(), "--dmarc-report-dir"),
        (
            !options.arc_trusted_sealers.is_empty(),
            "--arc-trusted-sealer",
        ),
        (options.dmarc_send, "--dmarc-send"),
        (options.dmarc_failures, "--dmarc-failure-reports"),
    ]
    .into_iter()
    .find_map(|(demandee, nom)| demandee.then_some(nom));
    if let Some(option) = demande
        && let Some(manque) = manque_pour_evaluer_dmarc(&options)
    {
        return Err(ArgError::new(format!(
            "`{option}` demande que DMARC soit évalué, et il manque {manque} : sans cela aucun \
             message n'est évalué, et cette option ne s'appliquerait à rien"
        )));
    }

    // **UN RELAIS SANS DOSSIER PERDRAIT LE COURRIER EN SILENCE** : on aurait dit
    // `250` à un message qu'on n'a nulle part où poser. Le serveur le refuserait
    // aussi au démarrage ; le dire ici coûte une seconde plutôt qu'une astreinte.
    // **TOUT CE QUI SORT PASSE PAR LA FILE**, et pas seulement le relais : les
    // rapports DMARC et TLS l'empruntent aussi depuis qu'il n'y a plus qu'une
    // politique de reprise.
    let emet = options.relay || options.dmarc_send || options.tlsrpt_send;
    if emet && options.queue_spool.is_none() {
        return Err(ArgError::new(
            "il faut `--queue-spool` dès que quelque chose sort — `--relay`, `--dmarc-send` \
             ou `--tlsrpt-send` : un message accepté qu'on n'a nulle part où poser est un \
             message perdu",
        ));
    }
    valider_le_relais(&options)?;
    valider_les_controles_dns(&options)?;
    valider_scram(&options)?;

    // L'INVERSE N'EST PAS REFUSÉ, et c'est délibéré : nommer un dossier sans
    // rien émettre ne promet rien à personne, et permet de le préparer avant.
    // Le serveur le dit au démarrage.
    // **LES DEUX VONT ENSEMBLE, OU AUCUNE.** Sans autorités, on ne saurait pas à
    // qui l'on parle en allant chercher la politique ; sans cache, un
    // redémarrage rouvrirait la fenêtre de déclassement que §5 de RFC 8461
    // ferme. L'une sans l'autre ne veut dire ni « évalue » ni « n'évalue pas ».
    if options.mtasts_anchors.is_some() != options.mtasts_cache.is_some() {
        return Err(ArgError::new(
            "`--mta-sts-anchors` et `--mta-sts-cache` vont ENSEMBLE : sans autorités on ne \
             saurait pas à qui l'on parle, et sans cache un redémarrage rouvrirait la fenêtre \
             de déclassement que le cache existe pour fermer",
        ));
    }
    // ── `asl` : CE QU'ON DÉCLARE SANS POUVOIR LE TENIR ──────────────────────
    //
    // Annoncer demande une identité de machine, et elle vit dans le répertoire
    // d'état. Déclarer des services ou des annuaires sans ce répertoire, c'est
    // écrire une configuration dont la moitié ne sera jamais employée — et le
    // serveur démarrerait sans rien annoncer, sans que rien ne le dise.
    if options.asl_state.is_none()
        && !(options.asl_services.is_empty() && options.asl_directories.is_empty())
    {
        return Err(ArgError::new(
            "`--asl-announce` et `--asl-directory` demandent `--asl-state <répertoire>` :              sans identité de machine, rien ne s'annonce. Enrôlez-la d'abord —              `air-mail-admin asl enroll <code>`"
                .to_owned(),
        ));
    }

    // **LE JEU ENTIER SE JUGE ICI**, et non annonce par annonce : le doublon de
    // nom ne se voit que sur l'ensemble, et il ne pardonne pas — une réannonce
    // du même nom REMPLACE la précédente, si bien que deux déclarations
    // homonymes feraient disparaître la première en silence.
    //
    // La règle vit dans `ams-asl`, avec le protocole. La recopier ici en ferait
    // deux lectures dont une finirait par mentir.
    if let Err(quoi) = ams_asl::annonce::verifier_les_declarations(&declarations(&options)) {
        return Err(ArgError::new(format!("`--asl-announce` : {quoi}")));
    }

    if options.no_dkim && (options.dkim_selector.is_some() || options.dkim_key.is_some()) {
        return Err(ArgError::new(
            "`--no-dkim` refuse `--dkim-selector` et `--dkim-key` : on ne signe pas ET on ne \
             signe pas en même temps",
        ));
    }
    if options.dkim_selector.is_some() != options.dkim_key.is_some() {
        return Err(ArgError::new(
            "`--dkim-selector` et `--dkim-key` vont ENSEMBLE : l'un sans l'autre ne veut dire ni \
             « signe » ni « ne signe pas »",
        ));
    }
    Ok(Demande::Ecrire(Box::new(options)))
}

/// Ce qui manque pour que DMARC soit évalué, ou `None` s'il ne manque rien.
///
/// **LES DEUX MOITIÉS SE NOMMENT SÉPARÉMENT.** Dire « il manque quelque chose »
/// obligerait l'administrateur à relire la documentation pour savoir quoi ; dire
/// laquelle des deux manque lui coûte une seconde.
fn manque_pour_evaluer_dmarc(options: &Options) -> Option<&'static str> {
    match (
        options.public_suffix_list.is_none(),
        options.resolvers.is_empty(),
    ) {
        (true, true) => Some("`--public-suffix-list` ET `--resolver`"),
        (true, false) => Some("`--public-suffix-list`"),
        (false, true) => Some("`--resolver`"),
        (false, false) => None,
    }
}

/// Un nombre, ou ce qui n'en est pas un.
fn nombre(brute: &str) -> Result<u32, ArgError> {
    brute
        .parse()
        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas un nombre")))
}

/// Un nombre dont zéro ne voudrait rien dire, et `pourquoi` le dit.
/// # Pourquoi elle est GÉNÉRIQUE
///
/// Les nombres qu'elle garde ne sont pas du même type : un plafond de message se
/// compte en `u64`, un nombre de connexions en `usize`, un délai en `u32`. Trois
/// copies auraient laissé la règle s'appliquer à deux d'entre eux — c'est
/// exactement ce qui était arrivé, et le prix en a été trois zéros destructeurs
/// qu'aucun refus n'arrêtait.
/// Les quatre refus du relais de sortie.
///
/// # POURQUOI UNE FONCTION À PART
///
/// Chacun ferme une façon de se croire protégé sans l'être, et le troisième est
/// le plus important : sans autorités, on présenterait un mot de passe à un pair
/// qu'on n'a pas identifié.
///
/// # Errors
///
/// [`ArgError`] pour chacune des cinq configurations qui n'ont pas de sens.
/// Un contrôle qui ne peut pas AVOIR LIEU est une panne de courrier.
///
/// # POURQUOI CE REFUS, ET POURQUOI ICI
///
/// `--require-sender-domain` interroge le DNS à chaque `MAIL FROM:`. Sans
/// résolveur, l'interrogation n'a jamais lieu — et le produit AJOURNE plutôt que
/// d'accepter sans contrôle, ce qui est la bonne décision au détail près qu'elle
/// s'appliquerait alors à TOUT LE COURRIER.
///
/// Un serveur qui ajourne tout n'est pas un serveur durci, c'est un serveur en
/// panne, et rien dans son journal ne dirait qu'il manque une option. On refuse
/// donc ici, à l'écriture de la configuration, où le message peut encore nommer
/// ce qui manque.
///
/// # Errors
///
/// [`ArgError`] si l'exigence est posée sans résolveur.
fn valider_les_controles_dns(options: &Options) -> Result<(), ArgError> {
    if options.require_sender_domain && options.resolvers.is_empty() {
        return Err(ArgError::new(
            "`--require-sender-domain` demande `--resolver` : sans résolveur, l'existence du \
             domaine ne peut pas être vérifiée, et TOUT message serait ajourné (451)",
        ));
    }
    Ok(())
}

/// `off`, `verify` ou `require`, pour cette option.
fn mode_d_attestation(option: &str, brute: &str) -> Result<ams_config::AttestationMode, ArgError> {
    match brute {
        "off" => Ok(ams_config::AttestationMode::Off),
        "verify" => Ok(ams_config::AttestationMode::Verify),
        "require" => Ok(ams_config::AttestationMode::Require),
        autre => Err(ArgError::new(format!(
            "`{option}` attend `off`, `verify` ou `require`, pas `{autre}`"
        ))),
    }
}

/// Un identifiant d'application Apple : l'identifiant d'équipe — dix lettres
/// majuscules ou chiffres —, un point, puis un identifiant de paquet d'au moins
/// deux segments de lettres ASCII, chiffres et `-`.
fn identifiant_apple(nom: &str) -> bool {
    let Some((equipe, paquet)) = nom.split_once('.') else {
        return false;
    };
    equipe.len() == 10
        && equipe
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && paquet.split('.').count() >= 2
        && paquet.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Un nom de paquet Android : au moins deux segments, séparés par des points,
/// chacun de lettres ASCII, de chiffres et de `_`, et commençant par une lettre.
fn paquet_android(nom: &str) -> bool {
    let segments: Vec<&str> = nom.split('.').collect();
    segments.len() >= 2
        && segments.iter().all(|segment| {
            segment.starts_with(|c: char| c.is_ascii_alphabetic())
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Une empreinte SHA-256 écrite en hexadécimal, avec ou sans `:` entre les
/// octets.
fn empreinte_sha256(brute: &str) -> Option<[u8; 32]> {
    let chiffres: Vec<u8> = brute.bytes().filter(|octet| *octet != b':').collect();
    // **DES CHIFFRES HEXADÉCIMAUX, ET RIEN D'AUTRE** : `from_str_radix` admet un
    // `+` de tête, et « +f » passerait pour un octet.
    if chiffres.len() != 64 || !chiffres.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut empreinte = [0_u8; 32];
    // Des chiffres déjà vérifiés : la conversion ne peut pas échouer.
    let valeur = |chiffre: u8| char::from(chiffre).to_digit(16).unwrap_or(0);
    for (octet, paire) in empreinte.iter_mut().zip(chiffres.chunks(2)) {
        let (fort, faible) = paire.split_at(1);
        let haut = fort.first().copied().map_or(0, valeur);
        let bas = faible.first().copied().map_or(0, valeur);
        *octet = u8::try_from((haut << 4) | bas).unwrap_or(0);
    }
    Some(empreinte)
}

/// Les deux options de SCRAM vont ensemble, ou aucune.
///
/// **REFUSER AU TERMINAL PLUTÔT QU'À L'OUVERTURE DE SESSION.** Une clé sans
/// magasin n'a rien à ouvrir ; un magasin sans clé ne s'ouvre pas. Dans les
/// deux cas, le serveur démarrerait, annoncerait — ou n'annoncerait pas — et le
/// défaut ne se verrait qu'au premier client qui essaie.
fn valider_scram(options: &Options) -> Result<(), ArgError> {
    match (&options.scram_key, &options.scram_store) {
        (Some(_), None) => Err(ArgError::new(
            "`--scram-key` sans `--scram` : la clé n'aurait aucun magasin à ouvrir",
        )),
        (None, Some(_)) => Err(ArgError::new(
            "`--scram` sans `--scram-key` : le magasin ne s'ouvrirait pas, et aucun compte \
             ne pourrait se connecter en SCRAM",
        )),
        _ => Ok(()),
    }
}

fn valider_le_relais(options: &Options) -> Result<(), ArgError> {
    // ── LE RELAIS DE SORTIE ─────────────────────────────────────────────────
    //
    // Quatre refus, et chacun ferme une façon de se croire protégé sans l'être.
    if options.relayhost.is_some() {
        // **SANS `--relay`, RIEN NE SORT**, et un relais nommé ne servirait à
        // rien : c'est une configuration qui dit deux choses contraires.
        if !options.relay {
            return Err(ArgError::new(
                "`--relayhost` sans `--relay` ne veut rien dire : ce serveur n'émet pas, et le \
             relais ne verrait jamais un message",
            ));
        }
        // **UN RELAIS SE PRÉSENTE**, sans quoi il refusera tout — ou pire,
        // acceptera du courrier sous une identité que personne n'a vérifiée.
        if options.relayhost_user.is_none() {
            return Err(ArgError::new(
                "`--relayhost` demande `--relayhost-user` : un relais de sortie n'accepte du \
             courrier que d'un compte qu'il connaît",
            ));
        }
        // **ET IL SE VÉRIFIE.** On lui présente un mot de passe ; un pair qu'on
        // n'a pas identifié peut être n'importe qui. Postfix expédie par défaut
        // sous `smtp_tls_security_level = encrypt`, qui chiffre SANS vérifier —
        // défendable entre MTA, et pas quand on tend un secret. Il n'y a pas de
        // mode dégradé, parce qu'un mode dégradé serait celui qu'on emploierait.
        if options.mtasts_anchors.is_none() {
            return Err(ArgError::new(
                "`--relayhost` demande `--mta-sts-anchors` : on présente un mot de passe à ce \
             relais, et sans autorités on ne saurait pas à qui. `--mta-sts-anchors \
             /etc/ssl/certs/ca-certificates.crt` convient",
            ));
        }
        // **UN HÔTE VIDE N'EST PAS UN HÔTE.** `--relayhost :465` se découpe en un
        // nom vide et un port ; le nom vide ne se résout pas, et la remise
        // échouerait à chaque message sans que rien ne dise pourquoi. Trouvé en
        // cherchant pourquoi la couverture ne retombait pas à 100 % : la garde qui
        // rejette ce cas n'était empruntée par aucun essai, parce qu'aucun essai ne
        // fournissait un tel hôte — et le produit l'acceptait donc.
        if options.relayhost.as_deref().is_some_and(|adresse| {
            let hote = hote_du_relais(adresse).0;
            hote.is_empty() || hote.starts_with(':')
        }) {
            return Err(ArgError::new(
                "`--relayhost` : le nom du relais est vide. Écrivez `relais.example.com:465`",
            ));
        }
        // Un port de zéro vient d'un `hôte:port` dont le port ne se lit pas.
        if options
            .relayhost
            .as_deref()
            .is_some_and(|adresse| hote_du_relais(adresse).1 == 0)
        {
            return Err(ArgError::new(
                "`--relayhost` : le port ne se lit pas. Écrivez `relais.example.com:465`, ou \
             omettez le port — c'est alors le 465, celui du TLS implicite",
            ));
        }
    }
    // **L'INVERSE AUSSI EST UN NON-SENS** : des identifiants sans relais ne
    // seraient présentés à personne, et resteraient dans la configuration.
    if options.relayhost.is_none()
        && (options.relayhost_user.is_some() || options.relayhost_implicit_tls)
    {
        return Err(ArgError::new(
            "`--relayhost-user` et `--relayhost-implicit-tls` ne veulent rien dire sans \
         `--relayhost`",
        ));
    }
    Ok(())
}

/// Découpe `hôte:port` en ses deux moitiés.
///
/// # SANS PORT, C'EST LE 465
///
/// Un relais de sortie qui s'authentifie parle presque toujours en TLS
/// implicite, et le 465 est son port (RFC 8314 §3). C'est le défaut qui expose
/// le moins : le 587 demande un `STARTTLS` qu'un intermédiaire peut effacer de
/// l'annonce, et le mot de passe ne partirait alors pas — mais l'exploitant
/// croirait que tout va bien.
///
/// Un port illisible vaut ZÉRO, et zéro fait refuser la configuration plus loin :
/// mieux vaut un refus au démarrage qu'un port silencieusement remplacé.
fn hote_du_relais(adresse: &str) -> (String, u16) {
    match adresse.rsplit_once(':') {
        // Une adresse IPv6 littérale porte des `:` partout ; on ne la coupe que
        // si ce qui suit le dernier est un nombre.
        Some((hote, port)) if !hote.is_empty() => match port.parse::<u16>() {
            Ok(numero) => (String::from(hote), numero),
            Err(_) => (String::from(adresse), 0),
        },
        _ => (String::from(adresse), 465),
    }
}

/// Lit `<nom>=<protocole>:<port>` — ce qu'une annonce déclare.
///
/// # POURQUOI UNE SEULE OPTION, ET NON TROIS
///
/// Trois options — un nom, un protocole, un port — devraient se correspondre
/// par leur ORDRE, et un oubli décalerait tout le reste sans rien dire. Ici, un
/// service est un mot : `air-mail-imaps=tcp:9993`.
///
/// # CE QUI EST VÉRIFIÉ ICI, ET CE QUI NE L'EST PAS
///
/// La FORME l'est : les deux séparateurs, le protocole parmi deux, le port
/// numérique et non nul. Le NOM ne l'est pas — son alphabet et les deux noms
/// réservés appartiennent au protocole, et `verifier_les_declarations` les juge
/// sur le jeu entier, une fois toutes les options lues.
fn lire_une_annonce(brute: &str) -> Result<ams_config::AslService, ArgError> {
    let faute = |quoi: &str| {
        ArgError::new(format!(
            "`{brute}` ne dit pas un service : {quoi}. La forme est              `<nom>=<tcp|udp>:<port>`, par exemple `air-mail-imaps=tcp:9993`"
        ))
    };

    let (nom, point) = brute
        .split_once('=')
        .ok_or_else(|| faute("il manque `=`"))?;
    let (protocole, port) = point
        .split_once(':')
        .ok_or_else(|| faute("il manque `:` entre le protocole et le port"))?;

    let protocole = match protocole {
        "tcp" => ams_config::AslProtocol::Tcp,
        "udp" => ams_config::AslProtocol::Udp,
        _ => return Err(faute("le protocole n'est ni `tcp` ni `udp`")),
    };

    // **ZÉRO EST REFUSÉ ICI, DEVANT L'ADMINISTRATEUR.** Le port zéro n'existe
    // pas, et l'annuaire refuserait l'annonce — mais il le dirait à un daemon
    // qui tourne déjà, dans un journal, et non à qui tape la commande.
    let port: u16 = port
        .parse()
        .map_err(|_| faute("le port n'est pas un nombre de 1 à 65535"))?;
    if port == 0 {
        return Err(faute("le port zéro n'existe pas"));
    }

    Ok(ams_config::AslService {
        name: nom.to_owned(),
        protocol: protocole,
        port,
    })
}

/// Les déclarations telles que `ams-asl` les juge.
///
/// **UNE CONVERSION, ET NON UNE SECONDE REPRÉSENTATION** : `ams_config` porte
/// la forme qui se range dans le fichier, `ams_asl` celle qui se valide, et
/// elles emprunteraient l'une à l'autre si l'on tentait de n'en avoir qu'une —
/// `ams-config` dépendrait du protocole, ou `ams-asl` du format binaire.
fn declarations(options: &Options) -> std::vec::Vec<ams_asl::Declaration<'_>> {
    options
        .asl_services
        .iter()
        .map(|service| ams_asl::Declaration {
            nom: service.name.as_str(),
            protocole: match service.protocol {
                ams_config::AslProtocol::Tcp => air_locator_protocol::Protocole::Tcp,
                ams_config::AslProtocol::Udp => air_locator_protocol::Protocole::Udp,
            },
            port: service.port,
        })
        .collect()
}

fn pas_zero<T>(brute: &str, pourquoi: &str) -> Result<T, ArgError>
where
    T: core::str::FromStr + PartialEq + From<u8>,
{
    let combien: T = brute
        .parse()
        .map_err(|_| ArgError::new(format!("`{brute}` n'est pas un nombre")))?;
    if combien == T::from(0) {
        // ON REFUSE ICI, PAS AU DÉMARRAGE DU SERVEUR : l'administrateur est
        // devant son terminal, et c'est le seul moment où le lui dire coûte une
        // seconde plutôt qu'une astreinte.
        return Err(ArgError::new(format!("`0` est refusé : {pourquoi}")));
    }
    Ok(combien)
}

/// Une longueur de préfixe, entre `1` et `maximum` bits.
///
/// **ZÉRO EST REFUSÉ, ET C'EST LE REFUS QUI COMPTE LE PLUS ICI** : un préfixe de
/// zéro bit met tout l'Internet dans le même seau, et le premier pair banni
/// bannirait alors tout le monde. `ams-guard` se contente de RABOTER ce qui
/// dépasse — c'est ce qu'une bibliothèque doit faire d'une entrée qu'elle ne
/// choisit pas —, mais un `/48` tapé pour de l'IPv4 et compté comme un `/32`
/// serait une configuration qui dit autre chose que ce qui a été demandé.
fn prefixe(brute: &str, maximum: u8) -> Result<u8, ArgError> {
    let bits = nombre(brute)?;
    if bits == 0 {
        return Err(ArgError::new(
            "`0` est refusé : un préfixe de zéro bit met toutes les adresses dans le même \
             seau, et le premier banni bannirait tout le monde",
        ));
    }
    if bits > u32::from(maximum) {
        return Err(ArgError::new(format!(
            "`{bits}` dépasse {maximum} bits : ce préfixe serait raboté en silence"
        )));
    }
    // **CETTE CONVERSION NE PEUT PAS ÉCHOUER, ET LE DIRE VAUT MIEUX QUE DE
    // FAIRE SEMBLANT DE S'EN GARDER.** Le refus juste au-dessus établit
    // `bits <= maximum`, et `maximum` est un `u8` — donc `bits` tient dans un
    // `u8` par construction. Le `map_err` qui vivait ici rendait une erreur que
    // rien ne pouvait produire : une garde qu'aucun essai ne peut éprouver n'est
    // pas une garde, c'est une branche morte qui fait croire à une vérification.
    Ok(u8::try_from(bits).expect("bits <= maximum, et maximum est un u8"))
}

/// Un chemin, ou la chaîne vide qui dit « rien ».
fn chemin(valeur: Option<&PathBuf>) -> String {
    valeur.map(|c| c.display().to_string()).unwrap_or_default()
}

/// Une adresse d'écoute, ou la chaîne vide qui dit « ce service n'est pas rendu ».
fn adresse(valeur: Option<&SocketAddr>) -> String {
    valeur.map(SocketAddr::to_string).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{ArgError, Demande, Ecoute, Options, Rate, Thresholds, parse};
    use core::time::Duration;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    /// **ON APPELLE `parse` SUR UNE TRANCHE, JAMAIS SUR UN TABLEAU.**
    ///
    /// `parse` est générique sur ce qu'on lui donne à parcourir, et un tableau de
    /// taille fixe porte SA TAILLE dans son type : `parse(["--a"])` et
    /// `parse(["--a", "b"])` sont deux fonctions différentes, chacune avec ses
    /// propres fermetures. `llvm-cov` compte les régions de chaque
    /// monomorphisation ; celles qu'un appel de taille 1 ne peut pas atteindre
    /// restent découvertes à jamais, quel que soit le nombre d'essais.
    ///
    /// C'est ce qui a tenu cette crate à 99,77 % avec toutes ses lignes et toutes
    /// ses fonctions à 100 % — trois régions introuvables, que la vue textuelle
    /// FUSIONNE et que seul `--show-instantiations` montre. Une tranche n'a
    /// qu'un type, donc qu'une instanciation.
    fn ecrire(arguments: &[&str]) -> Options {
        match parse(arguments).expect("recevable") {
            Demande::Ecrire(options) => *options,
            autre => panic!("attendu `Ecrire`, obtenu {autre:?}"),
        }
    }

    /// Le message d'un refus, pour l'examiner.
    fn refus(arguments: &[&str]) -> String {
        match parse(arguments) {
            Err(quoi) => quoi.message,
            Ok(autre) => panic!("attendu un refus, obtenu {autre:?}"),
        }
    }

    // ── `asl` : s'annoncer ──────────────────────────────────────────────────

    /// **LES HUIT ANNONCES D'USAGE TRAVERSENT LA LIGNE DE COMMANDE.**
    ///
    /// Un nom par point d'écoute, et le port est celui qu'un client doit
    /// joindre — 993, et non le 9993 que ce serveur lie.
    #[test]
    fn les_annonces_traversent_la_ligne_de_commande() {
        let options = ecrire(&[
            "--domain",
            "mail.example.com",
            "--asl-state",
            "/var/lib/air-mail/asl",
            "--asl-announce",
            "air-mail-smtp=tcp:2525",
            "--asl-announce",
            "air-mail-imaps=tcp:9993",
            "--asl-announce",
            "air-mail-api-h3=udp:8443",
            "--asl-directory",
            "[2001:db8::1dd4]:6630=n-0PWT8HZD80QMSPPDZ5CQXXYHQC",
        ]);

        let config = options.en_configuration();
        assert_eq!(config.asl.state, "/var/lib/air-mail/asl");
        assert_eq!(config.asl.services.len(), 3);
        assert_eq!(config.asl.services[1].name, "air-mail-imaps");
        assert_eq!(config.asl.services[1].port, 9993);
        assert_eq!(
            config.asl.services[1].protocol,
            ams_config::AslProtocol::Tcp
        );
        assert_eq!(
            config.asl.services[2].protocol,
            ams_config::AslProtocol::Udp,
            "le `udp` doit traverser : son verdict sera `non_sonde`, et ce n'est \
             pas une panne"
        );
        assert_eq!(config.asl.directories.len(), 1);
    }

    /// **SANS RIEN DIRE, ON NE S'ANNONCE PAS.**
    ///
    /// C'est le défaut, et c'est ce qu'un fichier écrit avant ce groupe décode.
    #[test]
    fn sans_rien_dire_on_ne_s_annonce_pas() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(config.asl.state.is_empty(), "éteint");
        assert!(config.asl.services.is_empty());
        assert!(config.asl.directories.is_empty());
    }

    /// **DÉCLARER SANS IDENTITÉ EST REFUSÉ, ET LE REFUS DIT QUOI FAIRE.**
    ///
    /// Sans répertoire d'état, il n'y a pas d'identité de machine, donc rien ne
    /// s'annoncerait — et le serveur démarrerait en ignorant la moitié de sa
    /// configuration, sans que rien ne le dise.
    #[test]
    fn declarer_sans_identite_est_refuse() {
        for argument in ["--asl-announce", "--asl-directory"] {
            let dit = refus(&[
                "--domain",
                "mail.example.com",
                argument,
                if argument == "--asl-announce" {
                    "air-mail-smtp=tcp:2525"
                } else {
                    "192.0.2.1:6630=n-0PWT8HZD80QMSPPDZ5CQXXYHQC"
                },
            ]);
            assert!(dit.contains("--asl-state"), "sur `{argument}` : {dit}");
            assert!(
                dit.contains("asl enroll"),
                "le refus dit quoi faire : {dit}"
            );
        }
    }

    /// **CINQ FAÇONS D'ÉCRIRE UNE ANNONCE QUI N'EN EST PAS UNE.**
    ///
    /// Chacune se refuse devant l'administrateur, et non dans le journal d'un
    /// daemon qui tourne déjà.
    #[test]
    fn les_cinq_formes_fautives_d_une_annonce() {
        let cas = [
            ("air-mail-smtp", "il manque `=`"),
            ("air-mail-smtp=tcp", "il manque `:`"),
            ("air-mail-smtp=sctp:25", "ni `tcp` ni `udp`"),
            ("air-mail-smtp=tcp:vingt-cinq", "n'est pas un nombre"),
            ("air-mail-smtp=tcp:0", "le port zéro n'existe pas"),
        ];
        for (brute, attendu) in cas {
            let dit = refus(&[
                "--domain",
                "mail.example.com",
                "--asl-state",
                "/var/lib/air-mail/asl",
                "--asl-announce",
                brute,
            ]);
            assert!(dit.contains(attendu), "sur `{brute}` : {dit}");
            assert!(
                dit.contains("air-mail-imaps=tcp:9993"),
                "le refus montre la forme attendue : {dit}"
            );
        }
    }

    /// **LA GRAMMAIRE DES NOMS EST CELLE DU PROTOCOLE, PAS LA NÔTRE.**
    ///
    /// Trois refus, et aucun n'est écrit ici : `ams-asl` les porte, avec le
    /// protocole. Ce qui est éprouvé ici est que la ligne de commande les
    /// oppose — devant l'administrateur, et non à la première annonce.
    #[test]
    fn la_ligne_de_commande_oppose_la_grammaire_du_protocole() {
        let cas = [
            ("Air-Mail-SMTP=tcp:25", "pas admis"),
            ("asl-echo=udp:6634", "réservé"),
            ("asl-directory=tcp:6630", "réservé"),
        ];
        for (brute, attendu) in cas {
            let dit = refus(&[
                "--domain",
                "mail.example.com",
                "--asl-state",
                "/var/lib/air-mail/asl",
                "--asl-announce",
                brute,
            ]);
            assert!(dit.contains("--asl-announce"), "sur `{brute}` : {dit}");
            assert!(dit.contains(attendu), "sur `{brute}` : {dit}");
        }
    }

    /// **DEUX FOIS LE MÊME NOM EST REFUSÉ.**
    ///
    /// Une réannonce du même nom REMPLACE la précédente : l'exploitant croirait
    /// avoir annoncé deux services, et l'annuaire n'en publierait qu'un.
    #[test]
    fn deux_annonces_du_meme_nom_sont_refusees() {
        let dit = refus(&[
            "--domain",
            "mail.example.com",
            "--asl-state",
            "/var/lib/air-mail/asl",
            "--asl-announce",
            "air-mail-imaps=tcp:9993",
            "--asl-announce",
            "air-mail-imaps=tcp:4465",
        ]);
        assert!(dit.contains("même nom"), "{dit}");
    }

    /// **LES TROIS OPTIONS `asl` SANS VALEUR SE REFUSENT.**
    ///
    /// Ce n'est pas la même faute qu'une valeur illisible : la première dit
    /// « je n'ai pas su lire », celle-ci « il manque un mot ». Les confondre
    /// enverrait relire ce qui n'a pas été écrit.
    #[test]
    fn les_options_asl_sans_valeur_se_refusent() {
        for option in ["--asl-state", "--asl-announce", "--asl-directory"] {
            assert!(parse([option]).is_err(), "{option} sans valeur");
            // Sous forme de TRANCHE aussi : `parse` est générique, et c'est
            // cette instanciation-là que le binaire emploie.
            let seule: &[&str] = &[option];
            assert!(parse(seule).is_err(), "{option} sans valeur, en tranche");
        }
    }

    /// **UN RÉPERTOIRE D'ÉTAT SEUL EST RECEVABLE.**
    ///
    /// Une machine peut vouloir une connexion authentifiée pour être joignable
    /// par l'annuaire, sans rien annoncer elle-même. Le serveur le DIT au
    /// démarrage, parce que c'est presque toujours un oubli — mais ce n'est pas
    /// une faute de configuration.
    #[test]
    fn un_repertoire_d_etat_seul_est_recevable() {
        let config = ecrire(&[
            "--domain",
            "mail.example.com",
            "--asl-state",
            "/var/lib/air-mail/asl",
        ])
        .en_configuration();
        assert_eq!(config.asl.state, "/var/lib/air-mail/asl");
        assert!(config.asl.services.is_empty());
    }

    /// **CE `panic!` N'EST PAS DÉCORATIF**, et c'est pourquoi il est éprouvé.
    ///
    /// Un essai qui demanderait l'aide en croyant écrire une configuration
    /// examinerait des options par défaut en pensant examiner les siennes, et
    /// conclurait n'importe quoi sans rien signaler. Le bras s'arrête donc net.
    #[test]
    #[should_panic(expected = "attendu `Ecrire`")]
    fn le_secours_des_essais_refuse_une_demande_qui_n_ecrit_pas() {
        let _ = ecrire(&["--help"]);
    }

    /// **ET CELUI DE `refus` NON PLUS**, pour la raison symétrique : un essai
    /// qui croirait examiner un message de refus examinerait une ligne de
    /// commande ACCEPTÉE, et conclurait que le refus ne dit pas ce qu'il faut —
    /// alors qu'il n'y a pas eu de refus du tout.
    #[test]
    #[should_panic(expected = "attendu un refus")]
    fn le_secours_des_refus_refuse_une_ligne_recevable() {
        let _ = refus(&["--domain", "mail.example.com"]);
    }

    #[test]
    fn les_deux_chemins_tls_traversent_jusqu_a_la_configuration() {
        let options = ecrire(&[
            "--domain",
            "mail.example.com",
            "--tls-cert",
            "/etc/ams/chaine.pem",
            "--tls-key",
            "/etc/ams/cle.pem",
        ]);
        let config = options.en_configuration();
        assert!(config.tls.est_configure());
        assert_eq!(config.tls.certificate_chain_path, "/etc/ams/chaine.pem");
        assert_eq!(config.tls.private_key_path, "/etc/ams/cle.pem");
    }

    #[test]
    fn sans_option_tls_la_configuration_ne_chiffre_pas() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(!config.tls.est_configure());
        assert!(config.tls.certificate_chain_path.is_empty());
    }

    #[test]
    fn l_adresse_pop3_traverse_jusqu_a_la_configuration() {
        let config = ecrire(&[
            "--domain",
            "mail.example.com",
            "--listen-pop3",
            "127.0.0.1:2110",
        ])
        .en_configuration();
        assert_eq!(config.listen_pop3, "127.0.0.1:2110");
        // Sans l'option, POP3 n'est pas servi — et l'absence se lit à une
        // chaîne vide, pas à un drapeau qui pourrait la contredire.
        let sans = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(sans.listen_pop3.is_empty());
    }

    #[test]
    fn l_adresse_imap_traverse_jusqu_a_la_configuration() {
        let config = ecrire(&[
            "--domain",
            "mail.example.com",
            "--listen-imap",
            "127.0.0.1:2143",
        ])
        .en_configuration();
        assert_eq!(config.listen_imap, "127.0.0.1:2143");
        let sans = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(sans.listen_imap.is_empty());
    }

    #[test]
    fn une_adresse_imap_illisible_est_refusee() {
        let erreur = parse(["--listen-imap", "pas-une-adresse"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("n'est pas une adresse"),
            "{}",
            erreur.message
        );
    }

    #[test]
    fn une_adresse_pop3_illisible_est_refusee() {
        let erreur = parse(["--listen-pop3", "pas-une-adresse"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("n'est pas une adresse"),
            "{}",
            erreur.message
        );
    }

    #[test]
    fn des_comptes_sans_chiffrement_sont_licites() {
        // Ils ne servent alors qu'au ROUTAGE, et `AUTH` n'est pas annoncé. Le
        // refuser interdirait un serveur qui reçoit du courrier en clair pour
        // des boîtes connues — ce qui est exactement ce que fait un serveur de
        // courrier entrant.
        let config = ecrire(&[
            "--domain",
            "mail.example.com",
            "--accounts",
            "/etc/ams/comptes.bin",
        ])
        .en_configuration();
        assert_eq!(config.accounts, "/etc/ams/comptes.bin");
        assert!(!config.tls.est_configure());
    }

    #[test]
    fn un_seul_des_deux_chemins_tls_est_refuse_tout_de_suite() {
        // Refusé DEVANT LE TERMINAL, et pas au démarrage du serveur : c'est le
        // seul moment où le dire coûte une seconde plutôt qu'une astreinte.
        for arguments in [
            ["--tls-cert", "/etc/ams/chaine.pem"].as_slice(),
            &["--tls-key", "/etc/ams/cle.pem"],
        ] {
            let erreur = parse(arguments).expect_err("refusé");
            assert!(erreur.message.contains("ENSEMBLE"), "{}", erreur.message);
        }
    }

    #[test]
    fn sans_argument_les_defauts_s_appliquent() {
        let options = ecrire(&[]);
        assert_eq!(options, Options::default());
        // LE PORT PAR DÉFAUT N'EST PAS PRIVILÉGIÉ : le serveur refuse de
        // s'exécuter en superutilisateur (C10).
        assert_eq!(options.listen.len(), 1);
        assert_eq!(options.listen[0].adresse.port(), 2525);
        assert!(!options.listen[0].tls_implicite);
        // ET IL N'HÉBERGE RIEN : un serveur qui accepterait tout serait un
        // relais ouvert.
        assert!(options.hosted.is_empty());
    }

    #[test]
    fn chaque_option_est_lue() {
        let options = ecrire(&[
            "--listen",
            "0.0.0.0:2626",
            "--maildir",
            "/var/mail/spool",
            "--domain",
            "mail.example.com",
            "--hosted",
            "example.com",
            "--hosted",
            "example.org",
            "--max-message",
            "1024",
            "--max-connections",
            "8",
        ]);
        assert_eq!(
            options.listen,
            [Ecoute {
                adresse: "0.0.0.0:2626".parse::<SocketAddr>().expect("adresse"),
                tls_implicite: false,
            }]
        );
        assert_eq!(options.maildir, PathBuf::from("/var/mail/spool"));
        assert_eq!(options.domain, "mail.example.com");
        assert_eq!(options.hosted, ["example.com", "example.org"]);
        assert_eq!(options.max_message_octets, 1024);
        assert_eq!(options.max_connections, 8);
    }

    #[test]
    fn l_aide_et_la_version_court_circuitent() {
        for argument in ["--help", "-h"] {
            assert_eq!(parse([argument].as_slice()), Ok(Demande::Aide));
        }
        for argument in ["--version", "-V"] {
            assert_eq!(parse([argument].as_slice()), Ok(Demande::Version));
        }
        // Même au milieu d'options qui suivraient.
        assert_eq!(
            parse(["--domain", "x", "--help"].as_slice()),
            Ok(Demande::Aide)
        );
    }

    #[test]
    fn une_ligne_de_commande_irrecevable_est_refusee() {
        for (arguments, extrait) in [
            (["--inconnue"].as_slice(), "option inconnue"),
            (&["--listen"], "attend une valeur"),
            (&["--listen", "pas-une-adresse"], "n'est pas une adresse"),
            // LES DEUX ADRESSES DE L'API AUSSI : une adresse illisible se
            // refuse avant que la cohérence ne se prononce, si bien que le
            // certificat manquant n'a pas encore à être signalé.
            (
                &["--listen-http", "pas-une-adresse"],
                "n'est pas une adresse",
            ),
            (&["--listen-h3", "pas-une-adresse"], "n'est pas une adresse"),
            (&["--max-message", "beaucoup"], "n'est pas un nombre"),
            (&["--max-connections", "-1"], "n'est pas un nombre"),
            // ── Les zéros qui ne veulent rien dire, et les préfixes absurdes ─
            (&["--connections-per-minute", "0"], "ne sert personne"),
            (
                &["--commands-per-minute", "0"],
                "ne peut même pas dire `QUIT`",
            ),
            (&["--tracked-sources", "0"], "ne retient rien"),
            (&["--api-requests-burst", "0"], "sans contenance"),
            (&["--api-requests-per-second", "0"], "ne se remplit jamais"),
            (&["--api-requests-burst", "beaucoup"], "n'est pas un nombre"),
            (&["--ipv4-prefix-bits", "0"], "le même seau"),
            (&["--ipv6-prefix-bits", "0"], "le même seau"),
            (&["--ipv4-prefix-bits", "33"], "dépasse 32 bits"),
            (&["--ipv6-prefix-bits", "129"], "dépasse 128 bits"),
            (&["--ban-seconds", "toujours"], "n'est pas un nombre"),
            (
                &["--invalid-frames-per-minute", "trop"],
                "n'est pas un nombre",
            ),
            (
                &["--refused-recipients-per-minute", "plein"],
                "n'est pas un nombre",
            ),
            (
                &["--connections-per-minute", "beaucoup"],
                "n'est pas un nombre",
            ),
            (&["--tracked-sources"], "attend une valeur"),
            // Les trois durées de la file : zéro n'y veut rien dire.
            (&["--queue-retry-seconds", "0"], "aussi vite que le disque"),
            (&["--queue-max-retry-seconds", "0"], "à rien"),
            (&["--queue-expire-seconds", "0"], "sans avoir essayé"),
            (&["--queue-spool"], "attend une valeur"),
            (&["--relayhost"], "attend une valeur"),
            (&["--relayhost-user"], "attend une valeur"),
            // Les anciens noms se refusent EN DISANT LE NOUVEAU.
            (&["--relay-spool", "/x"], "--queue-spool"),
            (&["--relay-expire-seconds", "1"], "--queue-expire-seconds"),
            (&["--mta-sts-anchors"], "attend une valeur"),
            (&["--mta-sts-cache"], "attend une valeur"),
            (&["--tlsrpt-dir"], "attend une valeur"),
            // LES DEUX CHEMINS DE SCRAM : un chemin vide ouvrirait un magasin
            // qui n'existe pas, et le serveur ne le dirait qu'au premier
            // client.
            (&["--scram-key"], "attend une valeur"),
            (&["--scram"], "attend une valeur"),
            // LE MAGASIN DES APPAREILS : un chemin vide ferait chercher les
            // clefs enrôlées dans un fichier sans nom, et chaque ouverture de
            // session par clef échouerait sans que rien ne dise pourquoi.
            (&["--devices"], "attend une valeur"),
            (&["--app-passwords"], "attend une valeur"),
            (&["--delegations"], "attend une valeur"),
            (&["--access"], "attend une valeur"),
            (&["--drafts"], "attend une valeur"),
            (&["--push-vapid-key"], "attend une valeur"),
            (&["--push-contact"], "attend une valeur"),
            (&["--apns-key"], "attend une valeur"),
            (&["--apns-key-id"], "attend une valeur"),
            (&["--apns-team-id"], "attend une valeur"),
            (&["--apns-topic"], "attend une valeur"),
            (&["--fcm-service-account"], "attend une valeur"),
            (&["--audit"], "attend une valeur"),
            (
                &["--android-attestation", "parfois"],
                "`off`, `verify` ou `require`",
            ),
            (
                &["--apple-attestation", "toujours"],
                "`--apple-attestation` attend `off`, `verify` ou `require`",
            ),
            (
                &["--apple-app-id", "org.airdesktop.mail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "TEAM12345.org.mail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "team123456.org.mail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "TEAM123456.mail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "TEAM123456.org..mail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "TEAM123456.org.m_ail"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-app-id", "TEAM123456"],
                "n'est pas un identifiant",
            ),
            (
                &["--apple-attestation", "verify"],
                "demande `--apple-app-id`",
            ),
            (&["--about", "peut-etre"], "`on` ou `off`"),
            (&["--android-revocation-max-age", "0"], "aucun jour"),
            (&["--android-revocation-max-age", "91"], "90 jours au plus"),
            (
                &["--android-revocation-max-age", "70000"],
                "90 jours au plus",
            ),
            (&["--android-package", "mail"], "n'est pas un nom de paquet"),
            (
                &["--android-package", "org.1air"],
                "n'est pas un nom de paquet",
            ),
            (
                &["--android-package", "org.air-desktop"],
                "n'est pas un nom de paquet",
            ),
            (&["--android-signer", "abcd"], "n'est pas une empreinte"),
            (
                &[
                    "--android-signer",
                    "+f0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                ],
                "n'est pas une empreinte",
            ),
            (
                &["--android-attestation", "verify"],
                "demande `--android-package`",
            ),
            (
                &[
                    "--android-attestation",
                    "require",
                    "--android-package",
                    "org.airdesktop.mail",
                ],
                "demande `--android-package`",
            ),
        ] {
            let erreur = parse(arguments).expect_err("refusé");
            assert!(
                erreur.message.contains(extrait),
                "{arguments:?} : « {} » ne mentionne pas « {extrait} »",
                erreur.message
            );
        }
    }

    #[test]
    fn les_options_deviennent_une_configuration() {
        let options = ecrire(&["--domain", "mail.example.com", "--hosted", "example.com"]);
        let config = options.en_configuration();
        assert_eq!(config.domain, "mail.example.com");
        assert_eq!(config.hosted, ["example.com"]);
        assert_eq!(config.listen, "127.0.0.1:2525");
        assert_eq!(config.limits, ams_proto_smtp::Limits::DEFAULT);
        assert_eq!(config.guard, ams_guard::Thresholds::DEFAULT);
        // Et elle se relit à l'identique une fois écrite.
        let octets = ams_config::encode(&config).expect("encodable");
        assert_eq!(ams_config::decode(&octets).expect("relisible"), config);
    }

    // ── TLSRPT (RFC 8460) ───────────────────────────────────────────────────

    /// **PAS DE DOSSIER, AUCUN RAPPORT ; PAS DE DRAPEAU, AUCUNE REMISE.**
    #[test]
    fn sans_dossier_aucun_rapport_tls() {
        let options = ecrire(&["--domain", "mail.example.com"]);
        assert!(options.tlsrpt_dir.is_none());
        assert!(!options.tlsrpt_send);
        let config = options.en_configuration();
        assert!(!config.tlsrpt.compose());
        assert!(!config.tlsrpt.envoie());
    }

    /// **DEUX CRANS, COMME LES RAPPORTS DMARC.**
    #[test]
    fn deposer_et_remettre_sont_deux_crans() {
        let depose = ecrire(&["--tlsrpt-dir", "/var/spool/ams/tlsrpt"]);
        let config = depose.en_configuration();
        assert!(config.tlsrpt.compose());
        assert!(!config.tlsrpt.envoie(), "déposé n'est pas remis");

        // **REMETTRE EXIGE LA FILE** : tout ce qui sort y passe.
        let remet = ecrire(&[
            "--tlsrpt-dir",
            "/var/spool/ams/tlsrpt",
            "--tlsrpt-send",
            "--queue-spool",
            "/var/spool/ams/file",
        ]);
        let config = remet.en_configuration();
        assert!(config.tlsrpt.compose() && config.tlsrpt.envoie());
        assert_eq!(config.tlsrpt.directory, "/var/spool/ams/tlsrpt");
        // Et le tout se relit à l'identique.
        let octets = ams_config::encode(&config).expect("encodable");
        assert_eq!(ams_config::decode(&octets).expect("relisible"), config);
    }

    /// **LE DRAPEAU SANS DOSSIER DE RAPPORTS NE REMET RIEN.**
    ///
    /// Il n'est pas refusé — le refuser interdirait de préparer une
    /// configuration —, mais il ne promet rien à personne : sans rapport
    /// composé, il n'y a rien à remettre. La FILE, elle, est exigée : le
    /// drapeau dit qu'on émettra, et tout ce qui sort passe par elle.
    #[test]
    fn le_drapeau_sans_dossier_de_rapports_ne_remet_rien() {
        let options = ecrire(&["--tlsrpt-send", "--queue-spool", "/var/spool/ams/file"]);
        assert!(options.tlsrpt_send);
        assert!(!options.en_configuration().tlsrpt.envoie());

        // Et sans file, il est refusé : c'est le contrôle qui compte.
        let erreur = parse(["--tlsrpt-send"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("--queue-spool"),
            "« {} » ne dit pas ce qui manque",
            erreur.message
        );
    }

    /// **`--dmarc-send` AUSSI EXIGE LA FILE.** Un rapport n'est pas moins un
    /// message qu'un autre.
    #[test]
    fn remettre_des_rapports_dmarc_exige_la_file() {
        // DMARC ÉVALUÉ D'ABORD, sans quoi le refus porterait sur la file — et
        // l'on préparerait un dossier pour des rapports qui n'existeraient
        // jamais. Cet essai isole donc bien l'exigence de file.
        let erreur = parse(
            [
                "--dmarc-send",
                "--public-suffix-list",
                "/etc/ams/psl.dat",
                "--resolver",
                "127.0.0.1:53",
            ]
            .as_slice(),
        )
        .expect_err("refusé");
        assert!(
            erreur.message.contains("--queue-spool"),
            "« {} » ne dit pas ce qui manque",
            erreur.message
        );
        assert!(
            ecrire(&[
                "--dmarc-send",
                "--queue-spool",
                "/var/spool/ams/file",
                "--public-suffix-list",
                "/etc/ams/psl.dat",
                "--resolver",
                "127.0.0.1:53",
            ])
            .dmarc_send
        );
    }

    // ── LA QUARANTAINE DMARC ────────────────────────────────────────────────

    /// **SANS L'OPTION, RIEN NE CHANGE.**
    #[test]
    fn sans_dossier_la_quarantaine_n_existe_pas() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(config.dmarc.quarantine_folder.is_empty());
        assert!(!config.dmarc.met_en_quarantaine(&config.spf));
    }

    #[test]
    fn un_dossier_de_quarantaine_traverse_jusqu_a_la_configuration() {
        let config = ecrire(&[
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
            "--dmarc-quarantine-folder",
            "Junk",
        ])
        .en_configuration();
        assert_eq!(config.dmarc.quarantine_folder, "Junk");
        assert!(config.dmarc.met_en_quarantaine(&config.spf));
        // La quarantaine ne change pas le mode : depuis 0.2.86, il est
        // `enforce` sans qu'on l'écrive, et un `p=quarantine` se remet quand
        // même — dans ce dossier.
        assert_eq!(config.dmarc.enforcement, ams_config::Enforcement::Enforce);
    }

    /// **UN DOSSIER SANS ÉVALUATION NE VERRAIT JAMAIS RIEN**, et le silence
    /// serait pris pour une protection.
    #[test]
    fn un_dossier_de_quarantaine_sans_liste_est_refuse() {
        let erreur = parse(["--dmarc-quarantine-folder", "Junk"].as_slice()).expect_err("refusé");
        // LES DEUX MOITIÉS MANQUENT ICI, et le message les nomme toutes les
        // deux : n'en dire qu'une ferait revenir l'administrateur deux fois.
        assert!(
            erreur.message.contains("--public-suffix-list")
                && erreur.message.contains("--resolver"),
            "« {} » ne dit pas ce qui manque",
            erreur.message
        );
    }

    // ── LES SCELLEURS ARC DE CONFIANCE ──────────────────────────────────────

    /// **SANS L'OPTION, AUCUN SCELLEUR N'EST CRU.**
    #[test]
    fn sans_option_aucun_scelleur_arc_n_est_cru() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(config.dmarc.arc_trusted_sealers.is_empty());
    }

    /// Répétable, en minuscules, sans point final, et sans doublon.
    #[test]
    fn les_scelleurs_arc_traversent_jusqu_a_la_configuration() {
        let config = ecrire(&[
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
            "--arc-trusted-sealer",
            "Google.com.",
            "--arc-trusted-sealer",
            "outlook.com",
            "--arc-trusted-sealer",
            "google.com",
        ])
        .en_configuration();
        assert_eq!(
            config.dmarc.arc_trusted_sealers,
            ["google.com", "outlook.com"]
        );
    }

    /// **UN SUFFIXE N'EST PAS UN SCELLEUR** : `com` ferait croire n'importe qui.
    #[test]
    fn un_scelleur_qui_n_est_pas_un_domaine_est_refuse() {
        for brut in [
            "com",
            "",
            ".",
            "a..b",
            "-a.example",
            "a-.example",
            "a_b.example",
            "exemple.example/",
            &std::format!("{}.example", "a".repeat(64)),
            &std::format!("{}example", "a.".repeat(127)),
        ] {
            let erreur = parse(
                [
                    "--public-suffix-list",
                    "/etc/ams/psl.dat",
                    "--resolver",
                    "127.0.0.1:53",
                    "--arc-trusted-sealer",
                    brut,
                ]
                .as_slice(),
            )
            .expect_err("refusé");
            assert!(
                erreur.message.contains("scelleur ARC"),
                "{brut} : {}",
                erreur.message
            );
        }
    }

    /// L'option sans valeur est refusée.
    #[test]
    fn un_scelleur_arc_sans_valeur_est_refuse() {
        assert!(parse(["--arc-trusted-sealer"].as_slice()).is_err());
    }

    /// **UN SCELLEUR SANS ÉVALUATION DMARC NE RATTRAPERAIT RIEN.**
    #[test]
    fn un_scelleur_arc_sans_dmarc_est_refuse() {
        let erreur = parse(["--arc-trusted-sealer", "google.com"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("--arc-trusted-sealer"),
            "{}",
            erreur.message
        );
    }

    /// **UNE LISTE SANS RÉSOLVEUR N'ÉVALUE RIEN**, et c'est la moitié de la
    /// règle que ce contrôle ignorait.
    ///
    /// Le serveur n'évalue DMARC que s'il a les DEUX : la liste dit si deux
    /// domaines s'alignent, le résolveur va chercher la politique. Sans l'un des
    /// deux, tout ce qu'on règle par ailleurs ne s'applique à aucun message.
    ///
    /// **LES CINQ OPTIONS SONT REFUSÉES, ET NON LA SEULE QUARANTAINE.** C'est
    /// tout l'objet de la correction : le contrôle précédent ne visait qu'elle,
    /// pendant que `--dmarc enforce` promettait un refus qui n'avait pas lieu.
    #[test]
    fn tout_ce_qui_demande_dmarc_exige_liste_et_resolveur() {
        for option in [
            ["--dmarc", "enforce"].as_slice(),
            &["--dmarc-quarantine-folder", "Junk"],
            &["--dmarc-report-dir", "/var/spool/ams/rapports"],
            &["--dmarc-send", "--queue-spool", "/var/spool/ams/file"],
            &["--dmarc-failure-reports"],
        ] {
            // SANS RIEN : les deux moitiés manquent, et se nomment.
            let erreur = parse(option).expect_err("refusé");
            assert!(
                erreur.message.contains("--public-suffix-list")
                    && erreur.message.contains("--resolver"),
                "« {} » ne dit pas les deux",
                erreur.message
            );
            // AVEC LA SEULE LISTE : il ne manque plus que le résolveur, et le
            // message ne réclame que lui — dire les deux enverrait chercher ce
            // qui est déjà là.
            let avec_liste: Vec<&str> = [option, &["--public-suffix-list", "/etc/ams/psl.dat"]]
                .concat()
                .to_vec();
            let erreur = parse(avec_liste.as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("--resolver")
                    && !erreur.message.contains("--public-suffix-list"),
                "« {} » réclame autre chose que le résolveur",
                erreur.message
            );
            // AVEC LE SEUL RÉSOLVEUR : symétriquement.
            let avec_resolveur: Vec<&str> =
                [option, &["--resolver", "127.0.0.1:53"]].concat().to_vec();
            let erreur = parse(avec_resolveur.as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("--public-suffix-list")
                    && !erreur.message.contains("--resolver`"),
                "« {} » réclame autre chose que la liste",
                erreur.message
            );
            // AVEC LES DEUX : plus rien à redire.
            let complet: Vec<&str> = [
                option,
                &[
                    "--public-suffix-list",
                    "/etc/ams/psl.dat",
                    "--resolver",
                    "127.0.0.1:53",
                ],
            ]
            .concat()
            .to_vec();
            parse(complet.as_slice()).expect("recevable");
        }
    }

    /// **UNE LISTE SEULE N'EST PAS REFUSÉE**, et c'est délibéré.
    ///
    /// Elle ne promet rien à personne, et permet de la préparer avant — la même
    /// raison qui fait accepter un dossier de file sans rien qui émette. C'est
    /// `config show` qui dit alors que DMARC n'est pas évalué.
    #[test]
    fn une_liste_de_suffixes_seule_se_prepare_sans_etre_refusee() {
        let options = ecrire(&["--public-suffix-list", "/etc/ams/psl.dat"]);
        assert_eq!(
            options.public_suffix_list.as_deref(),
            Some(std::path::Path::new("/etc/ams/psl.dat"))
        );
        let config = options.en_configuration();
        assert!(!config.dmarc.est_configure(&config.spf));
    }

    /// **LE REFUS D'ÉVALUATION PASSE AVANT CELUI DE LA FILE.**
    ///
    /// `--dmarc-send` sans rien d'autre manque des deux : d'une évaluation et
    /// d'une file. Réclamer la file d'abord enverrait préparer un dossier pour
    /// des rapports qui n'existeraient jamais.
    #[test]
    fn ce_qui_ne_s_applique_a_rien_se_dit_avant_ce_qui_manque_pour_le_poser() {
        let erreur = parse(["--dmarc-send"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("--public-suffix-list"),
            "« {} » parle d'autre chose",
            erreur.message
        );
        assert!(
            !erreur.message.contains("--queue-spool"),
            "« {} » réclame la file trop tôt",
            erreur.message
        );
    }

    /// **TOUTE OPTION QUI ATTEND UNE VALEUR LE DIT QUAND ELLE MANQUE.**
    ///
    /// Une option en fin de ligne dont la valeur manque est la faute de frappe la
    /// plus ordinaire — un `\` oublié, un argument coupé par le shell. Ce qu'il
    /// ne faut surtout pas, c'est qu'elle passe : une option muette laisserait
    /// écrire une configuration qui ne dit pas ce qui a été demandé.
    ///
    /// **CE TABLEAU N'A PAS BESOIN D'ÊTRE TENU À JOUR À LA MAIN**, et c'est ce
    /// qui le rend fiable : chaque `valeur()?` porte sa propre région de code, et
    /// C2 exige qu'elles soient toutes atteintes. Une option ajoutée sans être
    /// inscrite ici laisse sa région découverte, et le gate tombe. La liste ne
    /// peut donc pas dériver en silence.
    #[test]
    fn les_quarante_quatre_options_a_valeur_refusent_de_se_taire() {
        const A_VALEUR: [&str; 56] = [
            "--about",
            "--registre",
            "--apple-attestation",
            "--apple-app-id",
            "--android-revocation-max-age",
            "--android-revocation-list",
            "--android-attestation",
            "--android-package",
            "--android-signer",
            "--android-attestation-roots",
            "--listen",
            "--maildir",
            "--domain",
            "--hosted",
            "--max-message",
            "--tls-cert",
            "--tls-key",
            "--dkim-selector",
            "--dkim-key",
            "--accounts",
            "--resolver",
            "--spf",
            "--spf-timeout-ms",
            "--dmarc",
            "--dmarc-report-dir",
            "--dmarc-org-name",
            "--dmarc-report-email",
            "--dmarc-report-interval",
            "--dmarc-quarantine-folder",
            "--public-suffix-list",
            "--listen-pop3",
            "--listen-imap",
            "--max-connections",
            "--tlsrpt-dir",
            "--mta-sts-anchors",
            "--mta-sts-cache",
            "--queue-spool",
            "--queue-retry-seconds",
            "--queue-max-retry-seconds",
            "--queue-expire-seconds",
            "--queue-warn-seconds",
            "--connections-per-minute",
            "--commands-per-minute",
            "--invalid-frames-per-minute",
            "--refused-recipients-per-minute",
            "--ban-seconds",
            "--ipv4-prefix-bits",
            "--ipv6-prefix-bits",
            "--tracked-sources",
            "--api-requests-burst",
            "--api-requests-per-second",
            "--listen-http",
            "--listen-h3",
            "--command-timeout-seconds",
            "--data-timeout-seconds",
            "--quic-idle-seconds",
        ];
        for option in A_VALEUR {
            let erreur = parse([option].as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("attend une valeur"),
                "`{option}` se tait : {}",
                erreur.message
            );
        }
    }

    /// **CE QUI N'EST PAS UN NOMBRE, UNE ADRESSE OU UNE LONGUEUR SE REFUSE.**
    ///
    /// Chaque conversion porte son propre message, et chacun nomme ce qu'il
    /// attendait : « n'est pas une adresse » n'envoie pas chercher au même
    /// endroit que « n'est pas un nombre ».
    #[test]
    fn chaque_conversion_dit_ce_qu_elle_attendait() {
        for (arguments, extrait) in [
            (
                ["--resolver", "pas-une-adresse"].as_slice(),
                "n'est pas une adresse",
            ),
            (&["--ban-seconds", "longtemps"], "n'est pas un nombre"),
            (&["--ipv4-prefix-bits", "beaucoup"], "n'est pas un nombre"),
            // LE RABOTAGE EN SILENCE EST CE QU'ON REFUSE : un `/48` tapé pour de
            // l'IPv4 compterait comme un `/32`, et la configuration dirait autre
            // chose que ce qui a été demandé.
            (&["--ipv4-prefix-bits", "48"], "dépasse 32 bits"),
            (&["--ipv6-prefix-bits", "129"], "dépasse 128 bits"),
            (&["--ipv6-prefix-bits", "0"], "`0` est refusé"),
        ] {
            let erreur = parse(arguments).expect_err("refusé");
            assert!(
                erreur.message.contains(extrait),
                "« {} » n'attendait pas cela",
                erreur.message
            );
        }
        // Et les longueurs recevables traversent, aux deux bornes.
        assert_eq!(
            ecrire(&["--ipv4-prefix-bits", "32"]).guard.ipv4_prefix_bits,
            32
        );
        assert_eq!(
            ecrire(&["--ipv6-prefix-bits", "128"])
                .guard
                .ipv6_prefix_bits,
            128
        );
    }

    /// **CE QU'ON MET DANS UN RAPPORT SE RÈGLE**, et les deux valeurs vides ont
    /// chacune leur substitut : le nom annoncé du serveur, et `postmaster@`.
    #[test]
    fn le_nom_et_l_adresse_des_rapports_traversent() {
        let config = ecrire(&[
            "--domain",
            "mail.example.com",
            "--dmarc-org-name",
            "Example",
            "--dmarc-report-email",
            "dmarc@example.com",
        ])
        .en_configuration();
        assert_eq!(config.dmarc.report_org_name, "Example");
        assert_eq!(config.dmarc.report_email, "dmarc@example.com");
        // SANS EUX, LA CONFIGURATION PORTE DU VIDE, et c'est le serveur qui
        // substitue — l'inventer ici ferait un fichier qui dit autre chose que
        // ce qui a été demandé.
        let sans = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(sans.dmarc.report_org_name.is_empty());
        assert!(sans.dmarc.report_email.is_empty());
    }

    /// **`observe` RETIENT SANS RIEN OPPOSER**, et c'est le défaut de DMARC.
    #[test]
    fn dmarc_observe_se_demande_comme_enforce() {
        let options = ecrire(&[
            "--dmarc",
            "observe",
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
        ]);
        assert!(!options.dmarc_enforce);
    }

    // ── LES NOMBRES DONT ZÉRO NE VEUT RIEN DIRE ─────────────────────────────

    /// **TROIS ZÉROS QUE RIEN N'ARRÊTAIT.**
    ///
    /// La règle est écrite dans ce fichier, au-dessus des seuils du garde : « on
    /// refuse les zéros qui ne veulent rien dire, et on documente ceux qui en
    /// veulent un ». Elle était tenue dans le bloc du garde et dans celui de la
    /// file, et n'avait jamais été portée aux trois nombres qui vivent ailleurs.
    ///
    /// Chacun des trois éteint le serveur d'une façon différente, et aucun ne le
    /// dit : un plafond nul refuse tout message, un compte de connexions nul n'en
    /// sert aucune, un délai nul ajourne chaque message sous `--spf enforce`.
    #[test]
    fn les_zeros_qui_eteignent_le_serveur_sont_refuses() {
        for (option, attendu) in [
            ("--max-message", "SIZE 0"),
            ("--max-connections", "ne sert personne"),
            ("--spf-timeout-ms", "avant qu'elle parte"),
        ] {
            let erreur = parse([option, "0"].as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("`0` est refusé") && erreur.message.contains(attendu),
                "« {} » ne dit pas ce que zéro casserait",
                erreur.message
            );
            // ET CE QUI N'EST PAS UN NOMBRE RESTE REFUSÉ COMME AVANT : rendre
            // `pas_zero` générique ne devait pas perdre ce refus-là.
            let erreur = parse([option, "beaucoup"].as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("n'est pas un nombre"),
                "« {} »",
                erreur.message
            );
        }
        // Et une valeur non nulle traverse, pour les trois.
        let options = ecrire(&[
            "--max-message",
            "1000",
            "--max-connections",
            "4",
            "--spf-timeout-ms",
            "250",
        ]);
        assert_eq!(options.max_message_octets, 1000);
        assert_eq!(options.max_connections, 4);
        assert_eq!(options.spf_timeout_millis, 250);
    }

    /// **UN SEUIL D'AVERTISSEMENT NUL PRÉVIENDRAIT POUR TOUT.**
    #[test]
    fn un_seuil_d_avertissement_nul_est_refuse() {
        let erreur = parse(["--queue-warn-seconds", "0"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("dès le premier essai"),
            "{}",
            erreur.message
        );
        assert_eq!(ecrire(&["--queue-warn-seconds", "7200"]).queue_warn, 7_200);
    }

    // ── CE QU'ON FAIT D'UN VERDICT ──────────────────────────────────────────

    /// **`observe` ET `enforce` NE SE DEVINENT PAS**, et tout autre mot se
    /// refuse plutôt que de retomber en silence sur l'un des deux.
    #[test]
    fn spf_et_dmarc_n_acceptent_que_deux_mots() {
        for option in ["--spf", "--dmarc"] {
            let erreur = parse([option, "peut-etre"].as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("n'est ni `observe` ni `enforce`"),
                "« {} »",
                erreur.message
            );
        }
        assert!(!ecrire(&["--spf", "observe"]).spf_enforce);
        assert!(ecrire(&["--spf", "enforce"]).spf_enforce);
    }

    /// **CE QUI EST DEMANDÉ SE RETROUVE DANS LE FICHIER**, et pas seulement dans
    /// les options : c'est la conversion qui décide de ce que le serveur lira.
    #[test]
    fn appliquer_traverse_jusqu_a_la_configuration() {
        let config = ecrire(&[
            "--spf",
            "enforce",
            "--dmarc",
            "enforce",
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
        ])
        .en_configuration();
        assert_eq!(config.spf.enforcement, ams_config::Enforcement::Enforce);
        assert_eq!(config.dmarc.enforcement, ams_config::Enforcement::Enforce);
        // SPF, par défaut, RETIENT sans rien opposer : appliquer se demande.
        let defaut = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert_eq!(defaut.spf.enforcement, ams_config::Enforcement::Observe);
    }

    /// **PAR DÉFAUT, UN `p=reject` S'OPPOSE** (0.2.86).
    ///
    /// Un message `spf=softfail`, sans DKIM, `dmarc=fail` sous
    /// `p=reject; sp=reject` est une usurpation pure, et il était remis. La
    /// boucle savait le refuser depuis longtemps ; c'est la
    /// configuration écrite sans `--dmarc` qui la laissait en observation.
    /// Une configuration qui évalue DMARC sans rien demander de plus doit
    /// désormais l'opposer, et `--dmarc observe` reste là pour qui le veut.
    #[test]
    fn par_defaut_dmarc_oppose_un_p_reject() {
        let defaut = ecrire(&[
            "--domain",
            "mail.example.com",
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
        ]);
        assert!(defaut.dmarc_enforce);
        assert_eq!(
            defaut.en_configuration().dmarc.enforcement,
            ams_config::Enforcement::Enforce
        );
        let observe = ecrire(&[
            "--dmarc",
            "observe",
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
        ]);
        assert_eq!(
            observe.en_configuration().dmarc.enforcement,
            ams_config::Enforcement::Observe
        );
    }

    /// **ZÉRO EST LICITE POUR L'INTERVALLE, ET VAUT UN JOUR** — c'est ce que la
    /// configuration substitue, et ce qui rend le champ ajoutable sans rien
    /// casser.
    #[test]
    fn l_intervalle_des_rapports_se_regle_et_zero_y_est_licite() {
        assert_eq!(
            ecrire(&["--dmarc-report-interval", "3600"]).dmarc_report_interval,
            3_600
        );
        assert_eq!(
            ecrire(&["--dmarc-report-interval", "0"]).dmarc_report_interval,
            0
        );
        let erreur = parse(["--dmarc-report-interval", "souvent"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("n'est pas un nombre"),
            "{}",
            erreur.message
        );
    }

    // ── DKIM ────────────────────────────────────────────────────────────────

    /// **L'UN SANS L'AUTRE NE VEUT DIRE NI « SIGNE » NI « NE SIGNE PAS ».**
    ///
    /// Un sélecteur sans clé ne peut rien signer ; une clé sans sélecteur ne
    /// saurait pas sous quel nom publier. Les deux se refusent, et le refus dit
    /// lequel manque en les nommant tous les deux.
    #[test]
    fn un_selecteur_dkim_sans_cle_est_refuse_et_reciproquement() {
        for moitie in [
            ["--dkim-selector", "s1"].as_slice(),
            &["--dkim-key", "/etc/ams/dkim.pem"],
        ] {
            let erreur = parse(moitie).expect_err("refusé");
            assert!(
                erreur.message.contains("vont ENSEMBLE"),
                "« {} »",
                erreur.message
            );
        }
        let config = ecrire(&["--dkim-selector", "s1", "--dkim-key", "/etc/ams/dkim.pem"])
            .en_configuration();
        assert!(config.dkim.est_configure());
    }

    /// **`--no-dkim` RETIRE LA SIGNATURE, et refuse de la poser en même temps.**
    ///
    /// Retirer explicitement doit être possible — sans quoi une signature
    /// posée une fois ne pourrait plus partir — mais « retirer » et « poser »
    /// dans la même commande ne veulent rien dire.
    #[test]
    fn no_dkim_refuse_dkim_selector_et_dkim_key() {
        for arguments in [
            ["--no-dkim", "--dkim-selector", "s1"].as_slice(),
            &["--no-dkim", "--dkim-key", "/etc/ams/dkim.pem"],
            &[
                "--no-dkim",
                "--dkim-selector",
                "s1",
                "--dkim-key",
                "/etc/ams/dkim.pem",
            ],
        ] {
            let erreur = parse(arguments).expect_err("refusé");
            assert!(
                erreur.message.contains("`--no-dkim` refuse"),
                "« {} »",
                erreur.message
            );
        }
        // SEUL, il écrit une configuration qui ne signe pas.
        let config = ecrire(&["--no-dkim"]).en_configuration();
        assert!(!config.dkim.est_configure());
    }

    // ── LES DÉLAIS DE SESSION ───────────────────────────────────────────────

    /// **TROIS DÉLAIS QUE PERSONNE NE POUVAIT RÉGLER.**
    ///
    /// `command_seconds` et `data_seconds` étaient des champs de configuration
    /// que cette conversion écrivait TOUJOURS en dur, à 300 et 600 : le serveur
    /// les lisait, et aucune option ne les atteignait. Le troisième,
    /// l'inactivité QUIC, était pire — une constante qui se documentait « une
    /// défense autant qu'un RÉGLAGE ».
    ///
    /// C'est la faute que C8 a déjà consignée pour les seuils du garde : « la
    /// contrainte était vraie dans le format et fausse en pratique, puisque
    /// personne ne pouvait écrire autre chose que le défaut ».
    #[test]
    fn les_trois_delais_se_reglent_et_traversent() {
        let config = ecrire(&[
            "--command-timeout-seconds",
            "60",
            "--data-timeout-seconds",
            "120",
            "--quic-idle-seconds",
            "10",
        ])
        .en_configuration();
        assert_eq!(config.timeouts.command_seconds, 60);
        assert_eq!(config.timeouts.data_seconds, 120);
        assert_eq!(config.timeouts.quic_idle_seconds, 10);
    }

    /// **LES DÉFAUTS SONT CEUX QUI ÉTAIENT GRAVÉS**, et rien n'a bougé pour qui
    /// ne règle rien : §4.5.3.2 de RFC 5321 veut au moins cinq minutes pour une
    /// commande, dix pour les données, et l'inactivité QUIC valait trente
    /// secondes.
    #[test]
    fn sans_rien_regler_les_delais_ne_changent_pas() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert_eq!(config.timeouts.command_seconds, 300);
        assert_eq!(config.timeouts.data_seconds, 600);
        assert_eq!(
            config.timeouts.quic_idle_seconds,
            ams_config::Timeouts::QUIC_IDLE_DEFAUT_SECONDES
        );
    }

    /// **AUCUN DES TROIS N'ACCEPTE ZÉRO.**
    ///
    /// Une attente nulle est échue à l'instant où elle commence : le serveur
    /// couperait toutes ses connexions sans qu'aucune ait rien pu dire.
    #[test]
    fn un_delai_nul_couperait_tout_avant_le_premier_mot() {
        for (option, attendu) in [
            ("--command-timeout-seconds", "première commande"),
            ("--data-timeout-seconds", "premier octet"),
            ("--quic-idle-seconds", "à l'instant où"),
        ] {
            let erreur = parse([option, "0"].as_slice()).expect_err("refusé");
            assert!(
                erreur.message.contains("`0` est refusé") && erreur.message.contains(attendu),
                "« {} » ne dit pas ce que zéro casserait",
                erreur.message
            );
        }
    }

    // ── L'API REST ──────────────────────────────────────────────────────────

    /// **ELLE NE S'OUVRE PAS EN CLAIR**, et le refus le dit en toutes lettres.
    ///
    /// C'est le refus le plus important de cette crate : l'API porte des jetons
    /// PORTEURS, et qui lit un jeton devient administrateur. Le serveur ferme
    /// déjà ce port sans certificat ; le dire au terminal évite de découvrir au
    /// démarrage qu'on n'a pas ouvert ce qu'on croyait ouvrir.
    #[test]
    fn l_api_ne_s_ouvre_pas_sans_certificat() {
        let erreur = parse(["--listen-http", "127.0.0.1:8443"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("jeton volé"),
            "« {} » ne dit pas ce qu'on risque",
            erreur.message
        );

        // **LA MOITIÉ D'UN CERTIFICAT N'ARRIVE JAMAIS JUSQU'ICI**, et c'est une
        // bonne nouvelle : la règle qui veut `--tls-cert` et `--tls-key`
        // ENSEMBLE se déclenche d'abord. Ce refus-ci n'a donc à connaître qu'un
        // seul cas — le certificat entièrement absent —, et l'on ne peut pas
        // atteindre l'API avec un chiffrement à moitié réglé.
        for moitie in [
            ["--listen-http", "127.0.0.1:8443", "--tls-cert", "/c.pem"].as_slice(),
            &["--listen-http", "127.0.0.1:8443", "--tls-key", "/k.pem"],
        ] {
            let erreur = parse(moitie).expect_err("refusé");
            assert!(
                erreur.message.contains("vont ENSEMBLE"),
                "« {} » : ce n'est plus la règle du certificat qui tranche",
                erreur.message
            );
        }
        let config = ecrire(&[
            "--listen-http",
            "127.0.0.1:8443",
            "--tls-cert",
            "/c.pem",
            "--tls-key",
            "/k.pem",
        ])
        .en_configuration();
        assert_eq!(config.listen_http, "127.0.0.1:8443");
    }

    /// **UN PORT HTTP/3 SANS HTTP/2 EST UN PORT QUE PERSONNE NE CHERCHE.**
    ///
    /// `Alt-Svc` est le seul moyen par lequel un client découvre un port HTTP/3
    /// (RFC 7838, §3.1 de RFC 9114), et il s'annonce depuis les réponses
    /// HTTP/2. L'ouvrir seul serait la même faute qu'annoncer une alternative
    /// absente, dans l'autre sens.
    #[test]
    fn http3_seul_serait_introuvable() {
        let erreur = parse(
            [
                "--listen-h3",
                "127.0.0.1:8443",
                "--tls-cert",
                "/c.pem",
                "--tls-key",
                "/k.pem",
            ]
            .as_slice(),
        )
        .expect_err("refusé");
        assert!(erreur.message.contains("Alt-Svc"), "{}", erreur.message);

        let config = ecrire(&[
            "--listen-http",
            "127.0.0.1:8443",
            "--listen-h3",
            "127.0.0.1:8443",
            "--tls-cert",
            "/c.pem",
            "--tls-key",
            "/k.pem",
        ])
        .en_configuration();
        assert_eq!(config.listen_h3, "127.0.0.1:8443");
    }

    /// **UNE ROTATION QUI NE RÉVOQUE RIEN NE SE DEMANDE PAS.**
    #[test]
    fn renouveler_un_secret_que_rien_n_emploie_est_refuse() {
        let erreur = parse(["--rotate-token-key"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("ne révoquerait rien"),
            "{}",
            erreur.message
        );
        assert!(
            ecrire(&[
                "--listen-http",
                "127.0.0.1:8443",
                "--tls-cert",
                "/c.pem",
                "--tls-key",
                "/k.pem",
                "--rotate-token-key",
            ])
            .rotate_token_key
        );
    }

    /// **LE SECRET NE VIENT PAS DES OPTIONS**, et cette structure ne peut pas
    /// l'inventer : le tirer demanderait `/dev/urandom`, le reprendre
    /// demanderait de lire le fichier, et C1 interdit les deux ici. C'est
    /// `air-mail-admin` qui le pose, juste après.
    #[test]
    fn la_configuration_sort_d_ici_sans_secret_de_scellement() {
        let config = ecrire(&[
            "--listen-http",
            "127.0.0.1:8443",
            "--tls-cert",
            "/c.pem",
            "--tls-key",
            "/k.pem",
        ])
        .en_configuration();
        assert!(config.token_key.is_empty());
    }

    /// **SANS OPTION, PAS D'API** : l'absence de valeur est l'absence de
    /// service, comme partout ailleurs ici.
    #[test]
    fn sans_adresse_l_api_n_est_pas_servie() {
        let config = ecrire(&["--domain", "mail.example.com"]).en_configuration();
        assert!(config.listen_http.is_empty());
        assert!(config.listen_h3.is_empty());
    }

    /// **LA RÈGLE EST CELLE D'IMAP, PARCE QUE LE DOSSIER EN EST UN.**
    ///
    /// Un nom que l'administration accepterait et que `LIST` refuserait de
    /// montrer serait un dossier que personne ne pourrait ouvrir.
    #[test]
    fn un_nom_de_dossier_irrecevable_est_refuse() {
        for mauvais in ["", "..", "/", "a.b", "Junk:1", " Junk", "Junk\\x"] {
            let erreur = parse(
                [
                    "--public-suffix-list",
                    "/etc/ams/psl.dat",
                    "--dmarc-quarantine-folder",
                    mauvais,
                ]
                .as_slice(),
            )
            .expect_err("refusé");
            assert!(
                erreur.message.contains("n'est pas un nom de boîte"),
                "« {mauvais} » passe : {}",
                erreur.message
            );
        }
        // Le `/` final est celui qu'IMAP tolère : on l'ôte plutôt que d'en faire
        // un répertoire dont le nom se termine par un point.
        assert_eq!(
            ecrire(&[
                "--public-suffix-list",
                "/etc/ams/psl.dat",
                "--resolver",
                "127.0.0.1:53",
                "--dmarc-quarantine-folder",
                "Junk/",
            ])
            .en_configuration()
            .dmarc
            .quarantine_folder,
            "Junk"
        );
        // Une hiérarchie, elle, est un nom de boîte recevable.
        let config = ecrire(&[
            "--public-suffix-list",
            "/etc/ams/psl.dat",
            "--resolver",
            "127.0.0.1:53",
            "--dmarc-quarantine-folder",
            "Courrier/Junk",
        ])
        .en_configuration();
        assert_eq!(config.dmarc.quarantine_folder, "Courrier/Junk");
    }

    // ── MTA-STS (RFC 8461) ──────────────────────────────────────────────────

    /// **PAS DE DRAPEAU : L'ABSENCE DE VALEUR EST L'ABSENCE DE SERVICE.**
    #[test]
    fn sans_autorites_mtasts_n_est_pas_evalue() {
        let options = ecrire(&["--domain", "mail.example.com"]);
        assert!(options.mtasts_anchors.is_none());
        assert!(!options.en_configuration().mtasts.est_configure());
    }

    /// Les deux chemins traversent jusqu'au fichier.
    #[test]
    fn les_deux_chemins_mtasts_traversent_jusqu_au_fichier() {
        let options = ecrire(&[
            "--domain",
            "mail.example.com",
            "--mta-sts-anchors",
            "/etc/ssl/certs/ca-certificates.crt",
            "--mta-sts-cache",
            "/var/cache/ams/mtasts",
        ]);
        let config = options.en_configuration();
        assert!(config.mtasts.est_configure());
        assert_eq!(config.mtasts.anchors, "/etc/ssl/certs/ca-certificates.crt");
        assert_eq!(config.mtasts.cache, "/var/cache/ams/mtasts");
        // Et le tout se relit à l'identique.
        let octets = ams_config::encode(&config).expect("encodable");
        assert_eq!(ams_config::decode(&octets).expect("relisible"), config);
    }

    /// **LES DEUX VONT ENSEMBLE, OU AUCUNE.**
    ///
    /// Sans autorités, on ne saurait pas à qui l'on parle en allant chercher la
    /// politique ; sans cache, un redémarrage rouvrirait la fenêtre de
    /// déclassement que §5 de RFC 8461 ferme.
    #[test]
    fn l_une_sans_l_autre_est_refusee() {
        for arguments in [
            ["--mta-sts-anchors", "/etc/ssl/certs/ca.crt"].as_slice(),
            &["--mta-sts-cache", "/var/cache/ams/mtasts"],
        ] {
            let erreur = parse(arguments).expect_err("refusé");
            assert!(
                erreur.message.contains("ENSEMBLE"),
                "« {} » ne dit pas qu'elles vont ensemble",
                erreur.message
            );
        }
    }

    // ── La file de réémission sortante ──────────────────────────────────────

    /// **ÉTEINTE PAR DÉFAUT, ET LES DURÉES AU DÉFAUT DE `ams-queue`.**
    #[test]
    fn sans_option_rien_ne_sort() {
        let options = ecrire(&["--domain", "mail.example.com"]);
        assert!(!options.relay);
        assert!(options.queue_spool.is_none());
        let config = options.en_configuration();
        assert!(!config.relay.enabled);
        assert_eq!(config.queue.backoff(), ams_queue::Backoff::DEFAULT);
    }

    /// Les cinq réglages traversent jusqu'au fichier.
    #[test]
    fn les_reglages_de_la_file_traversent_jusqu_au_fichier() {
        let options = ecrire(&[
            "--domain",
            "mail.example.com",
            "--relay",
            "--queue-spool",
            "/var/spool/ams/file",
            "--queue-retry-seconds",
            "60",
            "--queue-max-retry-seconds",
            "3600",
            "--queue-expire-seconds",
            "172800",
        ]);
        assert!(options.relay);
        let config = options.en_configuration();
        assert!(config.relay.enabled);
        assert_eq!(config.queue.spool, "/var/spool/ams/file");
        let reprise = config.queue.backoff();
        assert_eq!(reprise.first, Duration::from_secs(60));
        assert_eq!(reprise.ceiling, Duration::from_secs(3_600));
        assert_eq!(reprise.expiry, Duration::from_secs(172_800));
        // AUCUNE N'EST LE DÉFAUT : un test qui passerait avec `DEFAULT` ne
        // prouverait rien de la traversée.
        assert_ne!(reprise, ams_queue::Backoff::DEFAULT);
        // Et le tout se relit à l'identique.
        let octets = ams_config::encode(&config).expect("encodable");
        assert_eq!(ams_config::decode(&octets).expect("relisible"), config);
    }

    /// **UN RELAIS SANS DOSSIER PERDRAIT LE COURRIER EN SILENCE.**
    ///
    /// On aurait dit `250` à un message qu'on n'a nulle part où poser. Le refus
    /// est devant le terminal, pas au démarrage.
    #[test]
    fn un_relais_sans_dossier_est_refuse() {
        let erreur = parse(["--relay"].as_slice()).expect_err("refusé");
        assert!(
            erreur.message.contains("--queue-spool"),
            "« {} » ne dit pas ce qui manque",
            erreur.message
        );
    }

    /// **L'INVERSE N'EST PAS REFUSÉ**, et c'est délibéré : nommer un dossier
    /// sans rien émettre ne promet rien à personne, et permet de le préparer
    /// avant. Le serveur le dit au démarrage.
    #[test]
    fn un_dossier_sans_emission_est_licite() {
        let options = ecrire(&["--queue-spool", "/var/spool/ams/file"]);
        assert!(!options.relay);
        assert!(!options.en_configuration().relay.enabled);
        assert_eq!(
            options.en_configuration().queue.spool,
            "/var/spool/ams/file"
        );
    }

    // ── Les seuils du garde (C8) ────────────────────────────────────────────

    /// **C8 EXIGE QUE RIEN NE SOIT UNE CONSTANTE**, et c'est ce test qui rend
    /// l'exigence vérifiable : chacun des huit réglages doit traverser la ligne
    /// de commande, la structure, l'encodage, et se relire à l'identique. Tant
    /// que `config write` posait `Thresholds::DEFAULT`, la contrainte était
    /// vraie dans le format et fausse en pratique.
    #[test]
    fn les_huit_seuils_du_garde_traversent_jusqu_au_fichier() {
        let options = ecrire(&[
            "--domain",
            "mail.example.com",
            "--connections-per-minute",
            "7",
            "--commands-per-minute",
            "70",
            "--invalid-frames-per-minute",
            "3",
            "--refused-recipients-per-minute",
            "11",
            "--ban-seconds",
            "1800",
            "--ipv4-prefix-bits",
            "24",
            "--ipv6-prefix-bits",
            "48",
            "--tracked-sources",
            "512",
            "--api-requests-burst",
            "40",
            "--api-requests-per-second",
            "4",
        ]);
        let attendus = Thresholds {
            connections_per_minute: 7,
            commands_per_minute: 70,
            invalid_frames_per_minute: 3,
            refused_recipients_per_minute: 11,
            ban_duration: Duration::from_secs(1800),
            ipv4_prefix_bits: 24,
            ipv6_prefix_bits: 48,
        };
        assert_eq!(options.guard, attendus);
        assert_eq!(options.tracked_sources, 512);
        // AUCUN N'EST LE DÉFAUT : un test qui passerait avec `DEFAULT` ne
        // prouverait rien de la traversée.
        assert_ne!(attendus, Thresholds::DEFAULT);

        let config = options.en_configuration();
        assert_eq!(config.guard, attendus);
        assert_eq!(config.tracked_sources, 512);
        let debit = Rate {
            burst: 40,
            per_second: 4,
        };
        assert_eq!(config.api_rate, debit);
        assert_ne!(debit, Rate::DEFAULT);
        let octets = ams_config::encode(&config).expect("encodable");
        let relue = ams_config::decode(&octets).expect("relisible");
        assert_eq!(relue.guard, attendus);
        assert_eq!(relue.tracked_sources, 512);
    }

    /// **ZÉRO NE VEUT PAS DIRE LA MÊME CHOSE PARTOUT**, et c'est le seul endroit
    /// du projet où deux options voisines lui donnent des sens opposés. Pour la
    /// récolte d'adresses il ÉTEINT le comptage — sans quoi ce seuil n'aurait
    /// pas pu s'ajouter sans bannir tout le monde chez ceux qui ne réécrivent
    /// pas leur fichier. Pour les trames invalides il bannit au PREMIER écart.
    /// Pour la peine, il dit « ajourne au lieu de bannir ». Les trois sont
    /// licites, et il fallait un test pour que l'un ne devienne pas l'autre.
    #[test]
    fn les_trois_zeros_licites_le_restent() {
        let options = ecrire(&[
            "--refused-recipients-per-minute",
            "0",
            "--invalid-frames-per-minute",
            "0",
            "--ban-seconds",
            "0",
        ]);
        assert_eq!(options.guard.refused_recipients_per_minute, 0);
        assert_eq!(options.guard.invalid_frames_per_minute, 0);
        assert_eq!(options.guard.ban_duration, Duration::ZERO);
        // Et ils traversent le format : un zéro que l'encodage remplacerait par
        // un défaut rallumerait en silence un compteur qu'on a éteint exprès.
        let config = options.en_configuration();
        let octets = ams_config::encode(&config).expect("encodable");
        let relue = ams_config::decode(&octets).expect("relisible");
        assert_eq!(relue.guard.refused_recipients_per_minute, 0);
        assert_eq!(relue.guard.invalid_frames_per_minute, 0);
        assert_eq!(relue.guard.ban_duration, Duration::ZERO);
    }

    /// Les bornes des préfixes sont ACCEPTÉES à leur maximum.
    ///
    /// `ams-guard` rabote ce qui dépasse, ce qu'une bibliothèque doit faire
    /// d'une entrée qu'elle ne choisit pas ; l'outil, lui, refuse plutôt que de
    /// raboter. Il ne fallait pas que ce refus morde la valeur maximale
    /// elle-même — un `/32` en IPv4 est le DÉFAUT.
    #[test]
    fn le_maximum_d_un_prefixe_est_recevable() {
        let options = ecrire(&["--ipv4-prefix-bits", "32", "--ipv6-prefix-bits", "128"]);
        assert_eq!(options.guard.ipv4_prefix_bits, 32);
        assert_eq!(options.guard.ipv6_prefix_bits, 128);
        // Et un seul bit aussi : c'est absurde, mais c'est une décision, pas une
        // faute de frappe qui ne veut rien dire.
        let étroit = ecrire(&["--ipv4-prefix-bits", "1", "--ipv6-prefix-bits", "1"]);
        assert_eq!(étroit.guard.ipv4_prefix_bits, 1);
        assert_eq!(étroit.guard.ipv6_prefix_bits, 1);
    }

    /// Sans une seule option de garde, les seuils sont ceux de `ams-guard`.
    ///
    /// **ILS NE SONT PAS RECOPIÉS ICI** : les recopier ferait deux vérités pour
    /// une seule décision, et la seconde vieillirait en silence.
    #[test]
    fn sans_option_de_garde_les_seuils_viennent_de_la_bibliotheque() {
        let options = ecrire(&["--domain", "mail.example.com"]);
        assert_eq!(options.guard, Thresholds::DEFAULT);
        assert_eq!(options.tracked_sources, 4096);
    }

    #[test]
    fn les_types_se_deboguent() {
        let erreur = ArgError::new("essai");
        assert!(!format!("{erreur:?}").is_empty());
        assert_eq!(erreur.clone(), erreur);
        let options = Options::default();
        assert!(!format!("{options:?}").is_empty());
        assert_eq!(options.clone(), options);
        assert_ne!(Demande::Aide, Demande::Version);
    }

    // ── LES ÉCOUTES SMTP, ET LEUR MODE TLS ──────────────────────────────────

    /// **LA PREMIÈRE ÉCOUTE NOMMÉE REMPLACE LE DÉFAUT.**
    ///
    /// Sans cela, `--listen 0.0.0.0:25` ouvrirait AUSSI `127.0.0.1:2525` — un
    /// port que personne n'a demandé, et une surprise sur un port est un
    /// incident.
    #[test]
    fn la_premiere_ecoute_remplace_le_defaut_et_les_suivantes_s_ajoutent() {
        let une = ecrire(&["--listen", "0.0.0.0:2626"]);
        assert_eq!(une.listen.len(), 1);
        assert_eq!(une.listen[0].adresse.port(), 2626);

        let trois = ecrire(&[
            "--listen",
            "0.0.0.0:2525",
            "--listen",
            "0.0.0.0:2587",
            "--listen-smtps",
            "0.0.0.0:2465",
        ]);
        assert_eq!(trois.listen.len(), 3);
        assert_eq!(
            trois
                .listen
                .iter()
                .map(|e| e.adresse.port())
                .collect::<Vec<_>>(),
            [2525, 2587, 2465]
        );
        // **LE MODE SUIT L'OPTION, ET NON LE NUMÉRO DE PORT.**
        assert_eq!(
            trois
                .listen
                .iter()
                .map(|e| e.tls_implicite)
                .collect::<Vec<_>>(),
            [false, false, true]
        );
    }

    /// **`--listen-smtps` SEUL SE SUFFIT** : un serveur qui ne servirait que le
    /// `465` doit pouvoir s'écrire, et c'est pourquoi la liste remplace
    /// `listen` au lieu de s'y ajouter.
    #[test]
    fn une_seule_ecoute_implicite_se_suffit() {
        let options = ecrire(&["--listen-smtps", "0.0.0.0:2465"]);
        assert_eq!(options.listen.len(), 1);
        assert!(options.listen[0].tls_implicite);

        let config = options.en_configuration();
        assert_eq!(config.smtp_listeners.len(), 1);
        assert!(config.smtp_listeners[0].implicit_tls);
        // `listen` PORTE LA PREMIÈRE : un outil qui ne lirait que lui y trouve
        // encore quelque chose de vrai.
        assert_eq!(config.listen, "0.0.0.0:2465");
    }

    /// **DEUX ÉCOUTES SUR LA MÊME ADRESSE NE S'OUVRIRAIENT PAS.** La seconde
    /// échouerait au démarrage sur un message du noyau qui ne dit pas laquelle ;
    /// on refuse ici, où on sait encore les nommer.
    #[test]
    fn une_adresse_demandee_deux_fois_se_refuse() {
        let faute = parse(["--listen", "0.0.0.0:2525", "--listen", "0.0.0.0:2525"])
            .expect_err("une adresse ne s'écoute qu'une");
        assert!(faute.message.contains("deux fois"), "{}", faute.message);

        // **ET LE MODE N'Y CHANGE RIEN** : c'est l'adresse qui ne peut pas se
        // lier deux fois, pas le dialogue qu'on y tient.
        //
        // ON PASSE UNE TRANCHE, ET NON UN TABLEAU, et ce n'est pas un détail de
        // style : `parse` est générique sur ce qu'on lui donne, et chaque forme
        // d'argument en produit une instanciation DISTINCTE. Le refus emprunté
        // par un tableau ne dit rien de celui qu'emprunte une tranche — et
        // c'est la tranche que le binaire lui passe.
        let arguments: &[&str] = &["--listen", "0.0.0.0:2525", "--listen-smtps", "0.0.0.0:2525"];
        let faute = parse(arguments).expect_err("une adresse ne s'écoute qu'une");
        assert!(faute.message.contains("deux fois"), "{}", faute.message);
    }

    #[test]
    fn une_adresse_illisible_se_refuse() {
        for option in ["--listen", "--listen-smtps"] {
            assert!(parse([option, "pas une adresse"]).is_err(), "{option}");
            // **ET UNE OPTION SANS VALEUR**, qui n'est pas la même faute : la
            // première dit « je n'ai pas su lire », la seconde « il manque un
            // mot ». Les confondre enverrait relire ce qui n'a pas été écrit.
            assert!(parse([option]).is_err(), "{option} sans valeur");
            // Sous forme de TRANCHE aussi — voir l'essai voisin : c'est une
            // instanciation distincte, et c'est celle que le binaire emploie.
            let seule: &[&str] = &[option];
            assert!(parse(seule).is_err(), "{option} sans valeur, en tranche");
        }
    }

    /// **LE 143 ET LE 993 SE SERVENT ENSEMBLE**, depuis le 2026-09-06.
    ///
    /// # CE QUE CET ESSAI AFFIRMAIT AVANT
    ///
    /// Que `--listen-imaps` était « le même port avec un autre mode, et non une
    /// seconde écoute : aucun serveur déployé ne sert 143 et 993 à la fois ».
    /// **C'était vrai d'UNE machine, pas du monde** : celle qu'on a regardée
    /// porte bien `port = 0` sur son 143, mais c'est un choix que son exploitant
    /// a fait — Dovecot sert les deux par défaut. Une limitation de ce serveur
    /// était présentée comme une observation.
    #[test]
    fn l_imap_choisit_son_mode_par_option_et_les_deux_se_cumulent() {
        let clair = ecrire(&["--listen-imap", "0.0.0.0:2143"]);
        assert_eq!(clair.listen_imap.map(|a| a.port()), Some(2143));
        assert!(!clair.imap_implicit_tls);
        assert!(!clair.en_configuration().imap_implicit_tls);

        let implicite = ecrire(&["--listen-imaps", "0.0.0.0:2993"]);
        assert_eq!(implicite.listen_imap.map(|a| a.port()), Some(2993));
        assert!(implicite.imap_implicit_tls);
        assert!(implicite.en_configuration().imap_implicit_tls);

        // **LES DEUX ENSEMBLE**, et chacune garde son mode.
        let deux = ecrire(&[
            "--listen-imap",
            "0.0.0.0:2143",
            "--listen-imaps",
            "0.0.0.0:2993",
        ]);
        let config = deux.en_configuration();
        assert_eq!(config.imap_listeners.len(), 2);
        assert_eq!(config.imap_listeners[0].address, "0.0.0.0:2143");
        assert!(!config.imap_listeners[0].implicit_tls);
        assert_eq!(config.imap_listeners[1].address, "0.0.0.0:2993");
        assert!(config.imap_listeners[1].implicit_tls);
        // Les champs simples portent LA PREMIÈRE, pour un outil qui ne lirait
        // qu'eux.
        assert_eq!(config.listen_imap, "0.0.0.0:2143");
        assert!(!config.imap_implicit_tls);
    }

    /// Les options qu'un texte CITE, dans l'ordre où il les cite.
    ///
    /// On découpe sur tout ce qui n'appartient pas à un nom d'option, puis on ne
    /// garde que les morceaux qui commencent par deux tirets. **Un `--` seul
    /// n'est pas une option** : il apparaît dans de la prose, et le pousser
    /// ferait chercher à l'analyseur une option qui n'a pas de nom.
    fn options_citees(texte: &str) -> Vec<&str> {
        texte
            .split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '-')
            .filter(|mot| mot.starts_with("--") && mot.len() > 2)
            .collect()
    }

    /// **UN `--` SEUL NE SE PREND PAS POUR UNE OPTION.**
    ///
    /// Cette garde n'est pas atteignable par le texte d'aide d'aujourd'hui ; elle
    /// l'est par celui de demain, et une garde qu'aucun essai n'exerce est une
    /// garde dont on ne sait rien.
    #[test]
    fn l_extraction_ne_prend_pas_un_double_tiret_pour_une_option() {
        assert_eq!(
            options_citees("voir `--listen`, et un -- tout seul, puis --spf-timeout-ms."),
            std::vec!["--listen", "--spf-timeout-ms"]
        );
        assert!(options_citees("aucune option ici").is_empty());
    }

    /// **TOUTE OPTION ACCEPTÉE EST DOCUMENTÉE, ET RÉCIPROQUEMENT.**
    ///
    /// # POURQUOI CET ESSAI LIT SA PROPRE SOURCE
    ///
    /// Une option s'ajoute en écrivant un bras de `match`. Écrire ensuite son
    /// paragraphe d'aide est un second geste, que rien n'obligeait — et le
    /// 2026-09-06 on a trouvé `--spf-timeout-ms` accepté depuis longtemps,
    /// soigneusement gardé contre la valeur zéro dans son code, et **absent de
    /// l'aide**. Personne ne pouvait le découvrir.
    ///
    /// L'inverse coûte autant : une option citée par l'aide et refusée par
    /// l'analyseur fait recopier à l'exploitant une commande qui échoue.
    ///
    /// Les deux sens se vérifient donc ici, en confrontant les bras de `match`
    /// de ce fichier — lu par [`include_str!`] — au texte d'[`OPTIONS_AIDE`].
    ///
    /// # L'EXCEPTION, ET ELLE EST LÉGITIME
    ///
    /// L'aide CITE des options qu'elle dit refusées : `--relay-spool` et ses
    /// voisins ont été renommés, et le serveur les refuse en nommant leur
    /// remplaçant plutôt qu'en disant « option inconnue ». Une citation pareille
    /// est un service rendu, pas une dérive — on exige seulement que le refus
    /// nomme bien le nouveau nom.
    /// **`--relayhost` REFUSE QUATRE CONFIGURATIONS QUI SE CROIRAIENT SÛRES.**
    ///
    /// Chacune ferme une façon de se tromper, et la troisième est la plus
    /// importante : sans autorités, on présenterait un mot de passe à un pair
    /// qu'on n'a pas identifié.
    #[test]
    fn le_relais_de_sortie_refuse_ce_qui_n_a_pas_de_sens() {
        // **DES TRANCHES, ET NON DES `Vec`.** `parse` est générique : chaque
        // forme d'argument produit une INSTANCIATION à elle, avec sa propre
        // couverture. Éprouver ces refus avec un `Vec` laissait la propagation
        // `valider_le_relais(&options)?` sans aucun essai dans l'instanciation
        // `&[&str]`, qui est celle que tout le reste de ce fichier emprunte.
        // La couverture l'a dit ; la relecture ne l'aurait pas dit.
        let cas: &[(&[&str], &str)] = &[
            (&["--relayhost", "relais.test:465"], "sans `--relay`"),
            (
                &[
                    "--relay",
                    "--queue-spool",
                    "/f",
                    "--relayhost",
                    "relais.test:465",
                ],
                "demande `--relayhost-user`",
            ),
            (
                &[
                    "--relay",
                    "--queue-spool",
                    "/f",
                    "--relayhost",
                    "relais.test:465",
                    "--relayhost-user",
                    "nous",
                ],
                "demande `--mta-sts-anchors`",
            ),
            (
                &[
                    "--relay",
                    "--queue-spool",
                    "/f",
                    "--relayhost",
                    "relais.test:pas-un-port",
                    "--relayhost-user",
                    "nous",
                    "--mta-sts-anchors",
                    "/a",
                    "--mta-sts-cache",
                    "/c",
                ],
                "le port ne se lit pas",
            ),
            (&["--relayhost-user", "nous"], "ne veulent rien dire sans"),
            // **LES DEUX MOITIÉS DU `||`.** Un `||` court-circuite : n'éprouver
            // que `--relayhost-user` laissait la seconde condition sans essai.
            (&["--relayhost-implicit-tls"], "ne veulent rien dire sans"),
            // Un hôte vide, sous ses deux formes : `:465` et la chaîne vide.
            (
                &[
                    "--relay",
                    "--queue-spool",
                    "/f",
                    "--relayhost",
                    ":465",
                    "--relayhost-user",
                    "nous",
                    "--mta-sts-anchors",
                    "/a",
                    "--mta-sts-cache",
                    "/c",
                ],
                "le nom du relais est vide",
            ),
            (
                &[
                    "--relay",
                    "--queue-spool",
                    "/f",
                    "--relayhost",
                    "",
                    "--relayhost-user",
                    "nous",
                    "--mta-sts-anchors",
                    "/a",
                    "--mta-sts-cache",
                    "/c",
                ],
                "le nom du relais est vide",
            ),
        ];
        for (arguments, attendu) in cas {
            let erreur = parse(*arguments).expect_err("doit refuser");
            let dit = &erreur.message;
            assert!(
                erreur.message.contains(attendu),
                "{arguments:?} : attendu « {attendu} », obtenu « {dit} »"
            );
        }
    }

    /// `--require-fqdn-helo` se pose, et n'est pas posé par défaut.
    ///
    /// **LE DÉFAUT EST LE SILENCE.** Ce drapeau fait refuser du courrier ; un
    /// serveur ne doit se mettre à en refuser que parce que quelqu'un l'a
    /// écrit. L'essai tient donc les deux moitiés : posé, il vaut vrai ; absent,
    /// il vaut faux, et la configuration écrite le porte jusqu'au fichier.
    /// **`--require-sender-domain` SANS `--resolver` EST REFUSÉ.**
    ///
    /// Sans résolveur, l'existence du domaine ne peut pas être vérifiée, et le
    /// produit ajourne plutôt que d'accepter sans contrôle. C'est la bonne
    /// décision — au détail près qu'elle s'appliquerait à TOUT le courrier.
    ///
    /// Un serveur qui ajourne tout n'est pas durci, il est en panne, et rien
    /// dans son journal ne dirait qu'il manque une option. Le refus a lieu ici,
    /// où le message peut encore nommer ce qui manque.
    #[test]
    fn les_deux_options_de_scram_vont_ensemble_ou_aucune() {
        // **REFUSER AU TERMINAL PLUTÔT QU'À L'OUVERTURE DE SESSION** : dans les
        // deux cas le serveur démarrerait, et le défaut ne se verrait qu'au
        // premier client qui essaie.
        let arguments: &[&str] = &["--scram-key", "/x/scram.key"];
        let faute = parse(arguments).expect_err("refusé");
        assert!(faute.message.contains("--scram"), "{}", faute.message);
        assert!(
            faute.message.contains("magasin"),
            "le message doit dire CE QUI MANQUE : {}",
            faute.message
        );

        let arguments: &[&str] = &["--scram", "/x/scram.bin"];
        let faute = parse(arguments).expect_err("refusé");
        assert!(faute.message.contains("--scram-key"), "{}", faute.message);
        assert!(
            faute.message.contains("ne s'ouvrirait pas"),
            "{}",
            faute.message
        );

        // Les deux ensemble passent, et se retrouvent dans la configuration.
        let arguments: &[&str] = &["--scram-key", "/x/scram.key", "--scram", "/x/scram.bin"];
        let options = ecrire(arguments);
        assert_eq!(options.scram_key, Some(PathBuf::from("/x/scram.key")));
        assert_eq!(options.scram_store, Some(PathBuf::from("/x/scram.bin")));
        let config = options.en_configuration();
        assert_eq!(config.scram_key, "/x/scram.key");
        assert_eq!(config.scram_store, "/x/scram.bin");

        // Et NI L'UNE NI L'AUTRE est le défaut : SCRAM ne s'invite pas.
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        let config = ecrire(arguments).en_configuration();
        assert!(config.scram_key.is_empty() && config.scram_store.is_empty());
    }

    /// **`--devices` SE POSE SEUL, ET SON ABSENCE EST LE DÉFAUT.**
    ///
    /// # POURQUOI IL N'EST LIÉ À RIEN, CONTRAIREMENT AUX DEUX DE SCRAM
    ///
    /// Une clé SCRAM sans magasin n'a rien à ouvrir, et un magasin sans clé ne
    /// s'ouvre pas : les deux se tiennent, donc `config write` refuse l'un sans
    /// l'autre. Le magasin des appareils, lui, se suffit — il ne porte que des
    /// clefs publiques, et il n'y a pas de second fichier à nommer.
    ///
    /// **SON ABSENCE N'EST PAS UNE PANNE NON PLUS** : sans lui, le serveur
    /// n'ouvre pas de session par clef, et le mot de passe reste seul. C'est
    /// l'état de tout serveur qui n'a pas encore enrôlé.
    #[test]
    fn le_magasin_des_appareils_se_pose_seul() {
        let arguments: &[&str] = &["--devices", "/x/appareils.bin"];
        let options = ecrire(arguments);
        assert_eq!(options.devices, Some(PathBuf::from("/x/appareils.bin")));
        assert_eq!(
            options.en_configuration().devices,
            "/x/appareils.bin",
            "le chemin doit traverser jusqu'à la configuration écrite"
        );

        // ABSENT PAR DÉFAUT : les sessions par clef ne s'invitent pas.
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        assert!(ecrire(arguments).en_configuration().devices.is_empty());
    }

    /// **`--app-passwords` SE POSE SEUL, ET SON ABSENCE EST LE DÉFAUT** : sans
    /// lui, seul le mot de passe principal ouvre IMAP, SMTP et POP3 — l'état de
    /// tout serveur d'avant la 0.2.17.
    #[test]
    fn le_magasin_des_mots_de_passe_applicatifs_se_pose_seul() {
        let arguments: &[&str] = &["--app-passwords", "/x/applicatifs.bin"];
        let options = ecrire(arguments);
        assert_eq!(
            options.app_passwords,
            Some(PathBuf::from("/x/applicatifs.bin"))
        );
        assert_eq!(
            options.en_configuration().app_passwords,
            "/x/applicatifs.bin"
        );
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        assert!(
            ecrire(arguments)
                .en_configuration()
                .app_passwords
                .is_empty()
        );
    }

    /// **`--delegations` SE POSE SEUL, ET SON ABSENCE EST LE DÉFAUT.**
    #[test]
    fn le_magasin_des_delegations_se_pose_seul() {
        let arguments: &[&str] = &["--delegations", "/x/delegations.bin"];
        let options = ecrire(arguments);
        assert_eq!(
            options.delegations,
            Some(PathBuf::from("/x/delegations.bin"))
        );
        assert_eq!(options.en_configuration().delegations, "/x/delegations.bin");
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        assert!(ecrire(arguments).en_configuration().delegations.is_empty());
    }

    /// **`--access` SE POSE SEUL, ET SON ABSENCE EST LE DÉFAUT.**
    #[test]
    fn le_fichier_des_adresses_permises_se_pose_seul() {
        let options = ecrire(&["--access", "/x/acces.bin"]);
        assert_eq!(options.access, Some(PathBuf::from("/x/acces.bin")));
        assert_eq!(options.en_configuration().access, "/x/acces.bin");
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        assert!(ecrire(arguments).en_configuration().access.is_empty());
    }

    /// **`--drafts` SE POSE SEUL, ET SON ABSENCE EST LE DÉFAUT.**
    #[test]
    fn le_repertoire_des_brouillons_se_pose_seul() {
        let arguments: &[&str] = &["--drafts", "/x/brouillons"];
        let options = ecrire(arguments);
        assert_eq!(options.drafts, Some(PathBuf::from("/x/brouillons")));
        assert_eq!(options.en_configuration().drafts, "/x/brouillons");
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        assert!(ecrire(arguments).en_configuration().drafts.is_empty());
    }

    /// **LA CLEF VAPID ET LE CONTACT SE POSENT**, et leur absence est le
    /// défaut.
    #[test]
    fn la_clef_vapid_et_le_contact_se_posent() {
        let arguments: &[&str] = &[
            "--push-vapid-key",
            "/x/vapid.key",
            "--push-contact",
            "mailto:postmaster@x.test",
        ];
        let configuration = ecrire(arguments).en_configuration();
        assert_eq!(configuration.push_vapid_key, "/x/vapid.key");
        assert_eq!(configuration.push_contact, "mailto:postmaster@x.test");
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        let configuration = ecrire(arguments).en_configuration();
        assert!(configuration.push_vapid_key.is_empty() && configuration.push_contact.is_empty());
    }

    /// **APNS SE POSE EN CINQ MORCEAUX**, et son absence est le défaut.
    #[test]
    fn apns_se_pose() {
        let arguments: &[&str] = &[
            "--apns-key",
            "/x/apns.p8",
            "--apns-key-id",
            "ABC123DEFG",
            "--apns-team-id",
            "DEF123GHIJ",
            "--apns-topic",
            "ch.narro.mail",
            "--apns-sandbox",
        ];
        let configuration = ecrire(arguments).en_configuration();
        assert_eq!(configuration.apns_key, "/x/apns.p8");
        assert_eq!(configuration.apns_key_id, "ABC123DEFG");
        assert_eq!(configuration.apns_team_id, "DEF123GHIJ");
        assert_eq!(configuration.apns_topic, "ch.narro.mail");
        assert!(configuration.apns_sandbox);
        let arguments: &[&str] = &["--domain", "mail.example.com"];
        let configuration = ecrire(arguments).en_configuration();
        assert!(configuration.apns_key.is_empty() && !configuration.apns_sandbox);
        assert!(configuration.fcm_service_account.is_empty());
        let arguments: &[&str] = &["--fcm-service-account", "/x/fcm.json"];
        assert_eq!(
            ecrire(arguments).en_configuration().fcm_service_account,
            "/x/fcm.json"
        );
        assert!(configuration.audit.is_empty());
        assert!(configuration.registre.is_empty());
        assert!(configuration.about, "XABOUT est servi par défaut");
        for (mot, attendu) in [("off", false), ("on", true)] {
            let arguments: &[&str] = &["--about", mot];
            assert_eq!(ecrire(arguments).en_configuration().about, attendu);
        }
        let arguments: &[&str] = &["--registre", "/x/registre"];
        assert_eq!(ecrire(arguments).en_configuration().registre, "/x/registre");
        let arguments: &[&str] = &["--audit", "/x/audit"];
        assert_eq!(ecrire(arguments).en_configuration().audit, "/x/audit");
        // L'attestation Android : le mode, le paquet, les empreintes — l'une
        // écrite comme `keytool` l'écrit, l'autre sans `:` et en minuscules —,
        // et les racines en plus.
        let arguments: &[&str] = &[
            "--android-attestation",
            "require",
            "--android-package",
            "org.airdesktop.mail_2",
            "--android-signer",
            "01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20",
            "--android-signer",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "--android-signer",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "--android-attestation-roots",
            "/x/racines.pem",
            "--android-revocation-list",
            "/x/liste.json",
            "--android-revocation-max-age",
            "3",
        ];
        let configuration = ecrire(arguments).en_configuration();
        assert_eq!(
            configuration.android_attestation,
            ams_config::AttestationMode::Require
        );
        assert_eq!(configuration.android_package, "org.airdesktop.mail_2");
        let premiere: Vec<u8> = (1..=32).collect();
        assert_eq!(
            configuration.android_signers.len(),
            2,
            "la même empreinte ne compte qu'une fois"
        );
        assert_eq!(
            configuration.android_signers[0].as_slice(),
            premiere.as_slice()
        );
        assert_eq!(configuration.android_signers[1], [0xFF; 32]);
        assert_eq!(configuration.android_roots, "/x/racines.pem");
        assert_eq!(configuration.android_revocation, "/x/liste.json");
        assert_eq!(configuration.android_revocation_max_days, 3);
        for (mode, attendu) in [
            ("off", ams_config::AttestationMode::Off),
            ("verify", ams_config::AttestationMode::Verify),
        ] {
            let arguments: &[&str] = &[
                "--android-attestation",
                mode,
                "--android-package",
                "org.airdesktop.mail",
                "--android-signer",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ];
            assert_eq!(
                ecrire(arguments).en_configuration().android_attestation,
                attendu
            );
        }
        let sans: &[&str] = &["--domain", "mail.example.com"];
        let configuration = ecrire(sans).en_configuration();
        assert_eq!(
            configuration.android_attestation,
            ams_config::AttestationMode::Off
        );
        assert!(configuration.android_package.is_empty() && configuration.android_roots.is_empty());
        assert_eq!(
            configuration.apple_attestation,
            ams_config::AttestationMode::Off
        );
        assert!(configuration.apple_app_id.is_empty() && !configuration.apple_development);
        // App Attest : le mode, l'identifiant, l'environnement.
        let arguments: &[&str] = &[
            "--apple-attestation",
            "require",
            "--apple-app-id",
            "TEAM123456.org.air-desktop.mail",
            "--apple-attestation-development",
        ];
        let configuration = ecrire(arguments).en_configuration();
        assert_eq!(
            configuration.apple_attestation,
            ams_config::AttestationMode::Require
        );
        assert_eq!(
            configuration.apple_app_id,
            "TEAM123456.org.air-desktop.mail"
        );
        assert!(configuration.apple_development);
    }

    #[test]
    fn le_controle_de_domaine_exige_un_resolveur() {
        // **UNE TRANCHE, ET NON UN TABLEAU LITTÉRAL.** `parse` est générique :
        // `parse(["…"])` l'instancierait sur `[&str; 1]`, une monomorphisation
        // NEUVE dont tout le corps compterait comme non couvert. Le 100 % de C2
        // tomberait, et pour une raison qui n'a rien à voir avec ce qu'on
        // éprouve ici. Les autres essais passent tous par `&[&str]`.
        let arguments: &[&str] = &["--require-sender-domain"];
        let faute = parse(arguments).expect_err("refusé");
        assert!(faute.message.contains("--resolver"), "{}", faute.message);
        assert!(
            faute.message.contains("ajourné"),
            "le message doit dire CE QUI ARRIVERAIT : {}",
            faute.message
        );

        // Avec un résolveur, il passe.
        let bon = ecrire(&["--require-sender-domain", "--resolver", "127.0.0.53:53"]);
        assert!(bon.require_sender_domain);
        assert!(bon.en_configuration().require_sender_domain);

        // Et sans l'exigence, l'absence de résolveur ne gêne personne.
        assert!(!ecrire(&[]).require_sender_domain);
    }

    /// Les deux exigences d'enveloppe se posent, séparément, et ne s'inventent
    /// pas.
    ///
    /// **SÉPARÉMENT EST LE POINT** : chez Postfix elles vivent dans deux listes
    /// distinctes, et un exploitant qui n'en pose qu'une doit obtenir exactement
    /// celle-là. Les lier serait un durcissement qu'il n'a pas demandé.
    #[test]
    fn les_exigences_d_enveloppe_se_posent_separement() {
        let expediteur = ecrire(&["--require-fqdn-sender"]);
        assert!(expediteur.require_fqdn_sender);
        assert!(!expediteur.require_fqdn_recipient, "l'autre ne suit pas");
        assert!(expediteur.en_configuration().require_fqdn_sender);

        let destinataire = ecrire(&["--require-fqdn-recipient"]);
        assert!(destinataire.require_fqdn_recipient);
        assert!(!destinataire.require_fqdn_sender, "l'autre ne suit pas");
        assert!(destinataire.en_configuration().require_fqdn_recipient);

        let tu = ecrire(&[]);
        assert!(!tu.require_fqdn_sender, "le défaut n'exige rien");
        assert!(!tu.require_fqdn_recipient);
    }

    #[test]
    fn l_exigence_de_helo_qualifie_se_pose_et_ne_s_invente_pas() {
        let pose = ecrire(&["--require-fqdn-helo"]);
        assert!(pose.require_fqdn_helo);
        assert!(pose.en_configuration().require_fqdn_helo);

        let tu = ecrire(&[]);
        assert!(!tu.require_fqdn_helo, "le défaut n'exige rien");
        assert!(!tu.en_configuration().require_fqdn_helo);
    }

    /// **ET IL ACCEPTE LA CONFIGURATION COMPLÈTE**, port par défaut compris.
    ///
    /// Sans port, c'est le 465 — celui du TLS implicite, où le mot de passe ne
    /// peut pas partir en clair parce qu'il n'y a pas de phase en clair.
    #[test]
    fn le_relais_de_sortie_se_configure_et_prend_le_465_par_defaut() {
        let config = ecrire(&[
            "--relay",
            "--queue-spool",
            "/f",
            "--relayhost",
            "relais.test",
            "--relayhost-user",
            "nous@example.com",
            "--relayhost-implicit-tls",
            "--mta-sts-anchors",
            "/a",
            "--mta-sts-cache",
            "/c",
        ])
        .en_configuration();
        assert_eq!(config.relay.relayhost, "relais.test");
        assert_eq!(config.relay.relayhost_port, 465, "sans port, c'est le 465");
        assert!(config.relay.relayhost_implicit_tls);
        assert_eq!(config.relay.relayhost_user, "nous@example.com");
        // **LE MOT DE PASSE N'EST PAS ICI**, et c'est le point : il se lit sur
        // l'entrée standard, dans `ams-admin`, et n'a jamais traversé `parse`.
        assert!(config.relay.relayhost_password.is_empty());

        // Un port explicite est repris tel quel.
        let autre = ecrire(&[
            "--relay",
            "--queue-spool",
            "/f",
            "--relayhost",
            "relais.test:587",
            "--relayhost-user",
            "nous",
            "--mta-sts-anchors",
            "/a",
            "--mta-sts-cache",
            "/c",
        ])
        .en_configuration();
        assert_eq!(autre.relay.relayhost_port, 587);
        assert!(
            !autre.relay.relayhost_implicit_tls,
            "587 monte par STARTTLS"
        );
    }

    #[test]
    fn toute_option_acceptee_est_documentee_et_reciproquement() {
        let source = include_str!("lib.rs");

        // Les bras de `match` : `"--x" =>` et `"--x" | "--y" =>`.
        let mut acceptees: Vec<&str> = Vec::new();
        for ligne in source.lines() {
            // **`split_once` PLUTÔT QU'UN `contains` PUIS UN `split`** : le
            // second ne rend jamais `None` sur une chaîne, si bien que sa garde
            // était une branche qu'aucune source ne pouvait atteindre.
            let Some((bras, _)) = ligne.split_once("=>") else {
                continue;
            };
            if !bras.trim_start().starts_with('"') {
                continue;
            }
            for morceau in bras.split('|') {
                let nom = morceau.trim().trim_matches('"');
                if nom.starts_with("--") && nom.len() > 2 {
                    acceptees.push(nom);
                }
            }
        }
        acceptees.sort_unstable();
        acceptees.dedup();
        // **UN MESSAGE SANS ARGUMENT** : un `{}` ne s'évalue qu'à l'échec, ce qui
        // laisse une région que rien n'exerce tant que l'essai passe.
        assert!(
            acceptees.len() > 30,
            "l'extraction des bras de `match` n'a presque rien trouvé : la forme \
             du fichier a changé, et cet essai ne garde plus rien"
        );

        // **`--help` ET `--version` NE SONT PAS DES OPTIONS DE `config write`** :
        // elles appartiennent à la commande elle-même, et l'aide qu'on inspecte
        // ici ne décrit que `config write`.
        for option in &acceptees {
            if matches!(*option, "--help" | "--version" | "-h" | "-V") {
                continue;
            }
            assert!(
                crate::OPTIONS_AIDE.contains(option),
                "`{option}` est acceptée mais n'apparaît nulle part dans l'aide : \
                 personne ne peut la découvrir"
            );
        }

        // L'autre sens : ce que l'aide cite doit être accepté, ou refusé EN
        // NOMMANT son remplaçant.
        let mut citees = options_citees(crate::OPTIONS_AIDE);
        citees.sort_unstable();
        citees.dedup();

        for option in citees {
            if acceptees.contains(&option) {
                continue;
            }
            let erreur = parse([option, "peu-importe"].as_slice())
                .expect_err("une option que l'analyseur ne connaît pas doit être refusée");
            assert!(
                erreur.message.contains("désormais"),
                "l'aide cite `{option}`, que l'analyseur refuse sans nommer de \
                 remplaçant : « {} »",
                erreur.message
            );
        }
    }

    /// **LA DÉCLARATION DE CONFIANCE SE DIT, ET NE SE DEVINE PAS.**
    ///
    /// Elle décide si le bit `AD` d'une réponse est cru, donc si DANE s'engage
    /// — et DANE qui s'engage écarte MTA-STS. Son défaut va donc dans le sens
    /// sûr : sans elle, on perd DANE sur un résolveur distant, on n'ouvre pas
    /// de brèche.
    #[test]
    fn le_lien_de_confiance_se_declare_et_ne_se_devine_pas() {
        // Sans rien dire : non déclaré, jusque dans la configuration écrite.
        let muet = ecrire(&["--resolver", "192.0.2.53:53"]);
        assert!(!muet.resolvers_trusted);
        assert!(!muet.en_configuration().spf.resolvers_trusted);

        // Et une boucle locale ne le déclare pas non plus : elle n'en a pas
        // besoin, c'est le résolveur qui le sait.
        let local = ecrire(&["--resolver", "127.0.0.1:53"]);
        assert!(!local.resolvers_trusted);

        // Déclaré : l'exploitant l'engage.
        let dit = ecrire(&["--resolver", "192.0.2.53:53", "--resolver-trusted"]);
        assert!(dit.resolvers_trusted);
        assert!(dit.en_configuration().spf.resolvers_trusted);
    }

    /// **LE 110 ET LE 995 AUSSI**, et le 995 n'était pas servable du tout.
    #[test]
    fn le_pop3_sert_ses_deux_ports() {
        let deux = ecrire(&[
            "--listen-pop3",
            "0.0.0.0:2110",
            "--listen-pop3s",
            "0.0.0.0:2995",
        ]);
        let config = deux.en_configuration();
        assert_eq!(config.pop3_listeners.len(), 2);
        assert!(!config.pop3_listeners[0].implicit_tls);
        assert!(config.pop3_listeners[1].implicit_tls);
        assert_eq!(config.listen_pop3, "0.0.0.0:2110");
    }

    /// **UNE ADRESSE NE S'ÉCOUTE QU'UNE**, et le refus NOMME le protocole.
    ///
    /// Le noyau, lui, dirait « adresse déjà utilisée » sans dire laquelle ni
    /// pour quoi — et il le dirait au démarrage, pas à l'écriture.
    #[test]
    fn une_adresse_demandee_deux_fois_se_refuse_en_nommant_le_protocole() {
        for (options, protocole) in [
            (
                [
                    "--listen-imap",
                    "0.0.0.0:2143",
                    "--listen-imaps",
                    "0.0.0.0:2143",
                ],
                "IMAP",
            ),
            (
                [
                    "--listen-pop3",
                    "0.0.0.0:2110",
                    "--listen-pop3s",
                    "0.0.0.0:2110",
                ],
                "POP3",
            ),
        ] {
            let erreur = parse(options.as_slice()).expect_err("refusé");
            let dit = erreur.message;
            assert!(dit.contains(protocole), "{dit}");
            assert!(dit.contains("deux fois"), "{dit}");
        }
    }
}
