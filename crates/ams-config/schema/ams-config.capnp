@0xd4576288f6eef740;

# Configuration d'air-mail-server (C11).
#
# CE FICHIER EST LA DÉFINITION NORMATIVE de ce qui est configurable. Le fichier
# de configuration en est une instance BINAIRE : pas de TOML, pas de YAML, pas de
# JSON. La conséquence est directe — la configuration n'est pas éditable à la
# main, et c'est ce qui rend `air-mail-admin` obligatoire plutôt que confortable
# (C12).
#
# POURQUOI DU BINAIRE PLUTÔT QUE DU TEXTE. Un format textuel se lit avec un
# analyseur, et un analyseur admet des variantes : espaces, guillemets, ordres,
# encodages. Chaque variante est un endroit où deux lecteurs peuvent diverger.
# Un format à schéma n'en admet aucune : un champ absent est absent, un entier
# est un entier, et il n'y a rien à interpréter.
#
# RÈGLE D'ÉVOLUTION (Cap'n Proto) : on n'enlève JAMAIS un champ et on ne réutilise
# JAMAIS un numéro. Un champ retiré devient obsolète et son numéro reste brûlé —
# sans quoi un ancien fichier serait relu comme s'il disait autre chose.

struct Configuration {
  # Le nom que le serveur annonce. Il franchit la même grammaire qu'un domaine
  # de client : deux validateurs pour une grammaire finissent par diverger.
  domain @0 :Text;

  # Où écouter, sous la forme « adresse:port ». JAMAIS un port privilégié : C10
  # interdit d'exécuter le serveur en superutilisateur, et les ports sous 1024
  # s'atteignent par une règle de redirection du pare-feu.
  #
  # LA PREMIÈRE ÉCOUTE, ET LA SEULE QU'UN ANCIEN FICHIER PORTE. Les suivantes
  # vivent dans `smtpListeners`, qui dit aussi leur mode TLS. Ce champ-ci reste
  # parce qu'on n'en retire jamais un — et il désigne toujours une écoute en
  # STARTTLS, mode qu'il a toujours eu.
  listen @1 :Text;

  # La racine de la boîte Maildir.
  maildir @2 :Text;

  # Les domaines pour lesquels du courrier est accepté. VIDE, le serveur
  # n'accepte pour personne : un défaut qui accepterait tout serait un relais
  # ouvert, que C6 exclut.
  hosted @3 :List(Text);

  maxRecipients @4 :UInt32;
  maxMessageOctets @5 :UInt64;
  maxConnections @6 :UInt32;

  limits @7 :Limits;
  guard @8 :Guard;
  timeouts @9 :Timeouts;
  tls @10 :Tls;

  # Le fichier de COMPTES, ou une chaîne vide.
  #
  # Séparé de ce fichier-ci, et pour trois raisons : les deux ne changent pas au
  # même rythme, ils ne méritent pas les mêmes permissions, et une fuite de l'un
  # n'est pas une fuite de l'autre. Voir `ams-accounts.capnp`.
  #
  # VIDE, le serveur n'annonce pas `AUTH` : il n'a personne à qui répondre oui.
  accounts @11 :Text;

  # Où écouter en POP3, ou une chaîne vide.
  #
  # VIDE, POP3 n'est pas servi. Et comme pour SMTP : JAMAIS un port privilégié —
  # C10 interdit d'exécuter le serveur en superutilisateur, et le 110 (ou le 995)
  # s'atteint par une règle de redirection du pare-feu.
  #
  # SANS CERTIFICAT, CE PORT NE SERT PERSONNE : la session POP3 refuse
  # `USER`/`PASS` hors chiffrement, sans réglage possible (C6). Le serveur le dit
  # au démarrage plutôt que de laisser le découvrir.
  listenPop3 @12 :Text;

  spf @13 :Spf;

  dmarc @14 :Dmarc;

  # Où écouter en IMAP (RFC 9051), ou une chaîne vide.
  #
  # Vide, IMAP n'est pas servi. Comme `listen` et `listenPop3`, cette crate ne
  # l'interprète pas : `core` ne sait pas lire une adresse de socket.
  #
  # SANS CERTIFICAT, CE PORT NE SERT PERSONNE : la session IMAP refuse `LOGIN`
  # et `AUTHENTICATE` hors chiffrement, sans réglage possible (C6).
  listenImap @15 :Text;

  # DKIM (RFC 6376) : de quoi SIGNER ce que ce serveur émet.
  dkim @16 :Dkim;

  # Où écouter en HTTP/2 (RFC 9113), ou une chaîne vide.
  #
  # Vide, l'API REST n'est pas servie. Comme les autres écoutes, cette crate ne
  # l'interprète pas : `core` ne sait pas lire une adresse de socket.
  #
  # SANS CERTIFICAT, CE PORT N'EXISTE PAS DU TOUT — et c'est la différence avec
  # les trois autres. SMTP, POP3 et IMAP montent en TLS par `STARTTLS` et servent
  # en clair sans certificat ; l'API, elle, porte des jetons porteurs, et un jeton
  # qui traverse un réseau en clair est un jeton volé. Le serveur refuse donc
  # d'ouvrir ce port plutôt que de servir sans chiffrement (C4).
  listenHttp @17 :Text;

  # Le secret qui scelle les jetons de l'API, en hexadécimal — trente-deux octets,
  # donc soixante-quatre caractères.
  #
  # VIDE, L'API N'EST PAS SERVIE, même si `listenHttp` est renseigné : sans clé,
  # aucun jeton ne peut être scellé ni vérifié, et le serveur le dit au démarrage
  # plutôt que de laisser le découvrir à la première requête.
  #
  # IL VIT ICI, ET NON DANS LE FICHIER DE COMPTES : ce n'est pas un secret de
  # compte, c'est un secret de serveur. Le changer révoque tous les jetons en
  # cours d'un seul coup — ce qui est parfois exactement ce qu'on veut.
  tokenKey @18 :Text;

  # L'adresse d'écoute de l'API en HTTP/3, sur UDP — vide pour ne pas la servir.
  #
  # # POURQUOI UNE ADRESSE À PART, ET NON LE MÊME PORT QUE `listenHttp`
  #
  # HTTP/3 se découvre par `Alt-Svc` et se sert conventionnellement sur le même
  # numéro de port, en UDP. On pourrait donc l'ouvrir tout seul dès que
  # `listenHttp` l'est — et ce serait ouvrir un port que l'exploitant n'a pas
  # demandé, derrière un pare-feu qu'il n'a pas ouvert. **UN PORT QUI S'OUVRE
  # SANS QU'ON L'AIT DIT EST UNE SURPRISE**, et une surprise sur un port est un
  # incident.
  #
  # Les mêmes conditions que `listenHttp` s'appliquent, et pour les mêmes
  # raisons : sans certificat ni secret de scellement, ce port ne s'ouvre pas.
  # QUIC chiffre toujours (§5 de RFC 9001) — il n'y a donc même pas de mode en
  # clair à refuser.
  listenH3 @19 :Text;

  # La file de réémission sortante — ce que ce serveur émet POUR SES COMPTES.
  #
  # **UN CHAMP AJOUTÉ APRÈS COUP DÉCODE ZÉRO**, et `enabled` à faux est
  # exactement ce qu'une configuration écrite avant lui doit signifier : rien ne
  # sort, comme avant.
  relay @20 :Relay;

  # Exige-t-on un `HELO`/`EHLO` PLEINEMENT QUALIFIÉ (RFC 5321 §4.1.4) ?
  #
  # **UN CHAMP AJOUTÉ APRÈS COUP DÉCODE FAUX**, et faux veut dire « on accepte
  # comme avant ». Une mise à jour ne se met donc à refuser personne.
  requireFqdnHelo @28 :Bool;

  # Exige-t-on un domaine d'EXPÉDITEUR pleinement qualifié ?
  # `reject_non_fqdn_sender` chez Postfix. Faux par défaut, pour la même raison.
  requireFqdnSender @29 :Bool;

  # Exige-t-on un domaine de DESTINATAIRE pleinement qualifié ?
  # `reject_non_fqdn_recipient` chez Postfix. Faux par défaut.
  requireFqdnRecipient @30 :Bool;

  # Exige-t-on que le domaine de l'EXPÉDITEUR existe dans le DNS ?
  # `reject_unknown_sender_domain` chez Postfix. Faux par défaut.
  requireSenderDomain @31 :Bool;

  # La clé qui ouvre les vérificateurs SCRAM. Vide : SCRAM n'est pas servi.
  #
  # ELLE N'EST PAS DANS CE FICHIER, ET C'EST TOUT LE POINT : ce champ porte un
  # CHEMIN. La clé vit où l'exploitant la range — un autre montage, un autre
  # support —, et ni la configuration ni le magasin ne la contiennent. Voir
  # `ams-scram.capnp`, qui dit pourquoi.
  scramKey @32 :Text;

  # Le magasin des vérificateurs SCRAM. Vide : SCRAM n'est pas servi.
  #
  # LES DEUX VONT ENSEMBLE, OU AUCUN : une clé sans magasin n'a rien à ouvrir,
  # un magasin sans clé ne s'ouvre pas. `config write` refuse l'un sans l'autre.
  scramStore @33 :Text;

  # Le magasin des APPAREILS enrôlés. Vide : aucun appareil ne peut ouvrir de
  # session par clef, et l'authentification par mot de passe reste seule.
  #
  # POURQUOI UN CHEMIN À PART, ET PAS LE FICHIER DES COMPTES. Celui des comptes
  # porte des empreintes de mots de passe ; celui-ci ne porte que des clefs
  # PUBLIQUES. Une fuite du second n'ouvre aucune session. Leur donner les mêmes
  # permissions ferait traiter l'un comme l'autre, dans un sens ou dans l'autre.
  #
  # Voir `ams-devices.capnp`, qui dit ce qu'il contient et ce qu'il ne contient
  # jamais.
  devices @34 :Text;

  # Le magasin des MOTS DE PASSE APPLICATIFS. Vide : aucun n'existe, et seul le
  # mot de passe principal ouvre IMAP, SMTP et POP3.
  #
  # Voir `ams-app-passwords.capnp`. Ce fichier porte des condensats de SECRETS :
  # le serveur refuse de démarrer s'il est lisible par tous, comme celui des
  # comptes.
  appPasswords @35 :Text;

  # Le magasin des DÉLÉGATIONS. Vide : aucun compte n'atteint la boîte d'un
  # autre. Voir `ams-delegations.capnp`.
  delegations @36 :Text;

  # Le répertoire des BROUILLONS de l'API : un message s'y compose, corps
  # d'abord, pièces jointes ensuite, par morceaux écrits sur disque. Vide : les
  # brouillons ne sont pas servis, et un message avec pièces jointes ne se
  # soumet pas par l'API.
  drafts @37 :Text;

  # WEB PUSH (RFC 8292) — la clef VAPID du serveur : un fichier de trente-deux
  # octets bruts, la clef privée P-256, lisible du seul compte de service. Vide :
  # les appareils abonnés par Web Push ne sont pas réveillés. Sa moitié publique
  # est ce que le navigateur reçoit pour s'abonner (`applicationServerKey`).
  pushVapidKey @38 :Text;

  # Où l'exploitant se joint, pour le service de push qui aurait à se plaindre :
  # `mailto:postmaster@…` ou une URL `https:` (§2.1 de RFC 8292). Exigé dès que
  # `pushVapidKey` l'est.
  pushContact @39 :Text;

  # APNs (Apple Push Notification service) — la clef d'authentification que le
  # compte de développeur Apple livre : un fichier `.p8`, lisible du seul compte
  # de service. Vide : les appareils Apple abonnés ne sont pas réveillés.
  apnsKey @40 :Text;
  # Son identifiant (« Key ID »), et celui de l'équipe (« Team ID ») : dix
  # lettres et chiffres chacun, tels qu'Apple les affiche.
  apnsKeyId @41 :Text;
  apnsTeamId @42 :Text;
  # Le sujet : l'identifiant de l'application (« bundle id »), qu'APNs exige
  # dans `apns-topic`.
  apnsTopic @43 :Text;
  # L'environnement de développement d'Apple (`api.sandbox.push.apple.com`)
  # plutôt que la production : pour les applications signées en développement.
  apnsSandbox @44 :Bool;

  # FCM (Firebase Cloud Messaging) — le fichier JSON du compte de service du
  # projet Firebase, tel que la console le livre (« Générer une nouvelle clé
  # privée »), lisible du seul compte de service. Vide : les appareils Android
  # abonnés ne sont pas réveillés.
  fcmServiceAccount @45 :Text;

  # Le répertoire du journal d'audit (phase 6) : un fichier par compte, où
  # s'ajoute ce qui a touché à sa sécurité — sessions, refus, appareils, mots de
  # passe, délégations, abonnements. Vide : rien ne s'écrit, et les routes
  # `…/audit` rendent 501.
  audit @46 :Text;

  # L'attestation de clef d'Android (0.2.39) : la clef d'un appareil Android
  # se prouve créée dans le matériel, sous notre application, sur un téléphone
  # verrouillé. `off` n'en lit aucune ; `verify` juge celle qu'on présente et
  # laisse passer qui n'en présente pas (iOS, les postes) ; `require` l'exige
  # de tous. Un fichier écrit avant ce champ décode `off`.
  androidAttestation @47 :AttestationMode;

  # Le nom de paquet de l'application Android, et les empreintes SHA-256 du
  # certificat qui la SIGNE — celui d'air-desktop.org, trente-deux octets
  # chacune.
  androidPackage @48 :Text;
  androidSigners @49 :List(Data);

  # Des racines admises EN PLUS de celles de Google : un fichier PEM de clefs
  # publiques (`-----BEGIN PUBLIC KEY-----`). Vide : Google seul. Sert aux
  # essais, et à une rotation de racine que Google annoncerait.
  androidRoots @50 :Text;

  # D'où vient la liste de révocation des clefs d'attestation (0.2.40) : vide,
  # de Google (`https://android.googleapis.com/attestation/status`), relue
  # chaque jour ; un chemin, d'un fichier local — pour un serveur sans accès
  # au dehors, et pour les essais. Tant qu'aucune liste n'est chargée, toute
  # attestation se refuse.
  androidRevocation @51 :Text;

  # L'âge, en jours, au-delà duquel la liste de révocation ne se croit plus
  # (0.2.42) : toute attestation se refuse alors, comme sans liste. ZÉRO PREND
  # LE DÉFAUT — sept jours —, ce qui rend le champ ajoutable sans rien casser.
  androidRevocationMaxDays @52 :UInt16;

  # App Attest d'Apple (0.2.43) : la clef d'un appareil iOS se prouve tenue par
  # notre application, sur un appareil Apple authentique. Les mêmes modes que
  # pour Android. L'identifiant d'application est `TeamID.bundleID`. Les racines
  # en plus (`androidRoots`) valent pour les deux plateformes.
  appleAttestation @53 :AttestationMode;
  appleAppId @54 :Text;
  # L'environnement de développement d'Apple, plutôt que la production.
  appleAttestationDevelopment @55 :Bool;

  # Le répertoire du REGISTRE DE RÉCEPTION (0.2.44) : un fichier par jour UTC,
  # scellé et chaîné, qui se CONSERVE. Vide : rien ne s'y écrit. Tenu, un
  # message n'est accepté qu'une fois son constat écrit — sinon `451`.
  registre @56 :Text;

  # `XABOUT` ÉTEINT (0.2.45). Faux — le défaut, y compris pour un fichier écrit
  # avant — : le serveur répond `air-mail-server version x.y.z`, l'annonce dans
  # l'EHLO, et se présente aux pairs qui l'annoncent. Vrai : il ne dit à
  # personne quel logiciel il est.
  aboutOff @57 :Bool;

  # S'ANNONCER AUPRÈS D'UN ANNUAIRE `air-service-locator` (0.2.57).
  #
  # **UN FICHIER ÉCRIT AVANT CE CHAMP DÉCODE UN RÉPERTOIRE D'ÉTAT VIDE**, et un
  # répertoire vide veut dire « on ne s'annonce pas ». Une configuration
  # existante se comporte donc exactement comme avant : éteint, comme le relais
  # et comme l'API. Un serveur qui s'annoncerait de lui-même publierait
  # l'existence de ses écoutes à un tiers que son exploitant n'a pas choisi.
  asl @58 :Asl;

  # Le fichier des ADRESSES PERMISES par compte. Vide : aucun compte n'est
  # restreint. Voir `ams-access.capnp`.
  access @59 :Text;

  enum AttestationMode {
    off @0;
    verify @1;
    require @2;
  }

  # MTA-STS (RFC 8461) — la politique qu'un domaine publie en HTTPS.
  #
  # **UN CHAMP AJOUTÉ APRÈS COUP DÉCODE DEUX CHAÎNES VIDES**, et deux chaînes
  # vides veulent dire « pas évalué ». Une configuration existante se comporte
  # donc exactement comme avant.
  mtasts @21 :Mtasts;

  # TLSRPT (RFC 8460) — ce qu'on rapporte du chiffrement sortant.
  #
  # **UN CHAMP AJOUTÉ APRÈS COUP DÉCODE UNE CHAÎNE VIDE ET UN FAUX**, et cela
  # veut dire « aucun rapport n'est composé, et rien n'est remis ».
  tlsrpt @22 :Tlsrpt;

  # La file d'attente du serveur — TOUT ce qui sort passe par elle.
  #
  # **UN FICHIER ÉCRIT AVANT CE CHAMP DÉCODE UN DOSSIER VIDE**, et le serveur
  # refuse alors de démarrer dès que quelque chose doit sortir. C'est délibéré :
  # les réglages ont déménagé de `Relay`, et reprendre l'ancienne valeur en
  # silence ferait déposer des rapports dans un répertoire que l'exploitant
  # croyait réservé au courrier.
  queue @23 :Queue;

  # LES ÉCOUTES SMTP, chacune avec son mode TLS.
  #
  # # POURQUOI PLUSIEURS, ET POURQUOI UN MODE PAR ÉCOUTE
  #
  # Un serveur de courrier réel en sert trois, et elles ne se ressemblent pas :
  #
  #   — le **25**, où le monde remet. Le chiffrement y est OPPORTUNISTE : un pair
  #     qui ne sait pas faire `STARTTLS` doit pouvoir remettre quand même, sans
  #     quoi on perd du courrier légitime pour une raison qui ne regarde que le
  #     transport ;
  #   — le **587**, où les clients du domaine SOUMETTENT. Même dialogue que le 25,
  #     mais l'authentification y est exigée — et elle est déjà refusée hors
  #     chiffrement (C6) ;
  #   — le **465**, où le TLS est IMPLICITE (RFC 8314 §3) : la poignée de main a
  #     lieu AVANT le premier octet de protocole, et il n'y a pas de `STARTTLS` à
  #     annoncer ni à attendre.
  #
  # **Le mode ne se devine pas du numéro de port.** Le déduire ferait de `465`
  # une constante gravée dans le code, et un exploitant qui déplace ce service
  # ailleurs — derrière une redirection, C10 l'y oblige — obtiendrait un port
  # muet dont personne ne dirait pourquoi.
  #
  # NON VIDE, CETTE LISTE EST LA LISTE — `listen` n'y ajoute rien. Vide, il n'y
  # a qu'une écoute, celle de `listen`, en `STARTTLS`.
  #
  # **C'est ce qui permet à la PREMIÈRE écoute d'être en TLS implicite.** Si
  # `listen` avait gardé son rang, il aurait fallu qu'une écoute sans champ de
  # mode vienne toujours en tête — et un serveur qui ne servirait QUE le 465
  # n'aurait pas pu s'écrire.
  #
  # `listen` continue d'être ÉCRIT, et porte l'adresse de la première : un outil
  # qui ne lirait que lui y trouve encore quelque chose de vrai.
  #
  # Et c'est ajoutable sans rien casser : un fichier écrit avant ce champ décode
  # une liste vide, donc une seule écoute en `STARTTLS` — exactement son
  # comportement d'alors.
  smtpListeners @24 :List(Listener);

  # Le TLS est-il IMPLICITE sur l'écoute IMAP ?
  #
  # Le **993** l'exige (RFC 8314 §3), et c'est le seul port IMAP que la plupart
  # des serveurs déployés servent encore — le 143 y est souvent éteint. Sans ce
  # champ, on ne pourrait servir que le 143.
  #
  # FAUX PAR DÉFAUT, donc un ancien fichier garde `STARTTLS` sur son écoute IMAP.
  #
  # **CE CHAMP NE DÉCRIT QUE LA PREMIÈRE ÉCOUTE**, depuis qu'`imapListeners`
  # existe : il porte le mode de `listenImap`, comme `listen` porte l'adresse de
  # la première écoute SMTP.
  imapImplicitTls @25 :Bool;

  # Les écoutes IMAP, chacune avec son mode TLS.
  #
  # # LE 143 ET LE 993 NE SE SERVAIENT PAS ENSEMBLE
  #
  # `listenImap` est UNE adresse et `imapImplicitTls` UN booléen : on servait
  # donc le 143 OU le 993, jamais les deux. Le SMTP, lui, portait déjà une liste
  # et tenait ses trois ports. Cette asymétrie n'était pas une décision — c'est
  # ce qui était sorti de la tranche qui n'avait besoin que du SMTP.
  #
  # Un serveur déployé sert les deux : le 993 pour les clients d'aujourd'hui, le
  # 143 pour ceux d'un réseau interne qui montent le chiffrement par `STARTTLS`.
  # Éteindre l'un pour servir l'autre était une limitation, pas un choix.
  #
  # NON VIDE, CETTE LISTE EST LA LISTE, comme pour le SMTP et pour les mêmes
  # raisons — dont celle-ci, qui décide : sans elle, la PREMIÈRE écoute ne
  # pourrait pas être en TLS implicite.
  imapListeners @26 :List(Listener);

  # Les écoutes POP3, chacune avec son mode TLS.
  #
  # **LE 995 N'ÉTAIT PAS SERVABLE DU TOUT** : `listenPop3` n'avait même pas de
  # champ de mode, là où l'IMAP en avait un. Un exploitant qui redirigeait le 995
  # obtenait un port qui répond EN CLAIR à un client ayant déjà commencé sa
  # poignée de main — mesuré, et le client y lit `WRONG_VERSION_NUMBER`.
  #
  # Vide, il n'y a qu'une écoute, celle de `listenPop3`, en `STARTTLS`.
  pop3Listeners @27 :List(Listener);
}

# Une écoute, et le mode TLS de ce port.
# S'ANNONCER AUPRÈS D'UN ANNUAIRE `air-service-locator`.
#
# # LE PROBLÈME, VU D'ICI
#
# Ce serveur ne lie pas les ports que ses clients attendent : il n'a aucune
# capacité de se lier sous 1024, et c'est une redirection du pare-feu qui expose
# 25, 587, 465, 993. Un client qui ne connaît que le nom de la machine ne sait
# pas où frapper, et l'exploitant est seul à détenir la correspondance.
#
# L'annuaire renverse la question : le serveur ANNONCE où le joindre, ses
# clients DEMANDENT.
struct Asl {
  # Le répertoire où vit l'identité de cette machine — le fichier `identite`,
  # en 0600, qu'`asl enroll` ou `air-mail-admin asl enroll` y a posé.
  #
  # **VIDE ÉTEINT TOUT**, et c'est le défaut. Non vide sans fiche lisible : le
  # serveur refuse de démarrer. Annoncer est un engagement envers des clients
  # qui vont s'y fier ; démarrer en silence sans pouvoir le tenir serait pire
  # que de ne pas démarrer.
  state @0 :Text;

  # CE QU'ON ANNONCE : un nom par point d'écoute.
  #
  # Vide avec un `state` posé : le serveur ouvre quand même sa connexion — une
  # machine peut vouloir être joignable par l'annuaire sans rien annoncer — mais
  # il le DIT au démarrage, parce que c'est presque toujours un oubli.
  services @1 :List(AslService);

  # LES ANNUAIRES À JOINDRE, s'il ne faut pas joindre les racines.
  #
  # **VIDE PREND LES RACINES EMBARQUÉES**, et c'est le cas normal : leur
  # identité et leurs adresses vivent dans la bibliothèque, et AUCUN NOM N'EST
  # RÉSOLU — l'annuaire fonctionne sans DNS (contrainte C20 du dépôt ASL).
  #
  # La forme est celle d'`asl --directory` : `hôte:port=n-…`. L'identité après
  # le `=` n'est pas un ornement — c'est la SEULE chose qui soit jugée : la
  # racine présente un certificat auto-signé, et on la croit si sa clé se déduit
  # en l'identifiant attendu, sans autorité ni nom. Un `hôte:port` seul est
  # refusé.
  directories @2 :List(Text);
}

# UN SERVICE ANNONCÉ : un nom, un protocole, un port.
struct AslService {
  # Le nom sous lequel les clients le chercheront : minuscules ASCII, chiffres,
  # `-`, `_`, `.`, et rien d'autre — ce nom voyage dans une URL. Ni `-` ni `.`
  # aux extrémités. Les majuscules sont REFUSÉES et non repliées : deux noms qui
  # ne diffèrent que par la casse feraient deux services que l'annuaire
  # distingue et qu'un humain lit comme un seul.
  #
  # `asl-directory` et `asl-echo` sont refusés : le premier est réservé par le
  # protocole, le second ferait conclure « injoignable » à tout qui sonde cette
  # machine.
  name @0 :Text;

  # TCP ou UDP. **UDP NE SE SONDE PAS** : une sonde n'y distingue pas « écoute
  # et ignore » de « rien n'écoute », et son verdict sera donc `non_sonde`. Ce
  # n'est pas une panne.
  protocol @1 :AslProtocol;

  # LE PORT QU'UN CLIENT DOIT JOINDRE, et non celui que ce serveur a lié.
  #
  # C'est la décision qui gouverne ce groupe (Thierry, 2026-10-08). Ce serveur
  # connaît ses propres écoutes ; il ne connaît pas la redirection qui les
  # expose, et il ne peut pas la mesurer. Annoncer ce qu'il a lié affirmerait
  # que 9993 est ce qu'un client doit joindre — vrai par accident, faux en
  # principe.
  #
  # L'exploitant écrit donc ce qui est joignable du dehors, puisque lui seul le
  # sait, et **l'annuaire le vérifie** : il sonde chaque point TCP annoncé et
  # rend un verdict. Une annonce fausse se voit, au lieu de se croire.
  port @2 :UInt16;
}

enum AslProtocol {
  tcp @0;
  udp @1;
}

struct Listener {
  # « adresse:port ».
  address @0 :Text;

  # Le TLS est-il IMPLICITE ici (RFC 8314 §3) ?
  #
  # **VRAI EXIGE UN CERTIFICAT.** Un port qui promet le chiffrement avant le
  # premier octet et n'en a pas ne sert personne : il ne peut pas se rabattre en
  # clair, puisque le client attend déjà une poignée de main. Le serveur refuse
  # donc de démarrer plutôt que d'ouvrir un port muet.
  implicitTls @1 :Bool;
}

# TLSRPT (RFC 8460) : ce qu'on rend au domaine d'en face.
#
# C'est le seul mécanisme de ce serveur dont le BÉNÉFICIAIRE EST QUELQU'UN
# D'AUTRE : un domaine qui publie une politique MTA-STS en `testing`, ou des
# `TLSA`, n'apprend qu'ainsi que ses remises échouent.
struct Tlsrpt {
  # Le dossier où DÉPOSER les rapports, ou une chaîne vide.
  #
  # VIDE, AUCUN RAPPORT N'EST COMPOSÉ. Pas de drapeau : l'absence de valeur EST
  # l'absence de service, comme le dossier des rapports DMARC.
  directory @0 :Text;

  # Remet-on les rapports, ou se contente-t-on de les déposer ?
  #
  # **FAUX PAR DÉFAUT**, comme `sendReports` de DMARC : émettre du courrier vers
  # des tiers ne se décide pas à la place de celui qui exploite la machine. Sans
  # ce drapeau, les rapports s'accumulent dans le dossier et un opérateur les
  # relève — ce qui lui permet aussi de lire ce qu'il enverrait.
  send @1 :Bool;
}

# MTA-STS (RFC 8461) : ce qu'un domaine exige de qui lui écrit.
#
# **DANE L'EMPORTE** quand un domaine publie les deux (§2). MTA-STS n'est
# consulté que lorsqu'aucun `TLSA` utilisable n'engage.
struct Mtasts {
  # Le fichier PEM des autorités, ou une chaîne vide.
  #
  # VIDE, MTA-STS N'EST PAS ÉVALUÉ. Pas de drapeau : l'absence de valeur EST
  # l'absence de service, comme la liste des suffixes publics pour DMARC.
  #
  # POURQUOI UN FICHIER ET NON DES RACINES EMBARQUÉES. Embarquées, elles
  # vieilliraient avec le binaire et personne ne saurait de quand datent les
  # siennes. Lues dans `/etc/ssl/certs` sans qu'on l'ait dit, ce serait une
  # confiance héritée en silence — ce que ce serveur refuse déjà pour
  # `/etc/resolv.conf`. Nommez celui de votre distribution.
  anchors @0 :Text;

  # Le dossier où les politiques récupérées sont gardées, ou une chaîne vide.
  #
  # EXIGÉ AVEC `anchors` : §5 fait du cache la PROTECTION, pas une
  # optimisation. Un attaquant qui peut bloquer le `https://` obtiendrait, sans
  # cache, une remise sans politique — c'est-à-dire le déclassement que MTA-STS
  # existe pour fermer. Un cache en mémoire seule rouvrirait cette fenêtre à
  # chaque redémarrage.
  #
  # Il est distinct de la file : une politique n'est pas du courrier, et elle ne
  # s'efface pas à la remise.
  cache @1 :Text;
}

# Ce que ce serveur émet pour ses comptes, et comment il insiste.
struct Relay {
  # Relaie-t-on, ou non ?
  #
  # **FAUX PAR DÉFAUT, ET C'EST UNE DÉCISION.** Émettre du courrier vers des
  # tiers ne se décide pas à la place de celui qui exploite la machine — la même
  # règle que pour les rapports DMARC. Sans ce drapeau, un destinataire qui n'est
  # pas d'ici reste refusé par un 550, y compris pour un compte authentifié.
  #
  # C'est aussi ce qui fait qu'une mise à jour ne transforme personne en relais :
  # un fichier écrit avant que ce champ n'existe décode faux.
  enabled @0 :Bool;

  # ── CINQ CHAMPS RETIRÉS, ET QUI NE PEUVENT PAS DISPARAÎTRE ────────────────
  #
  # La file d'attente était celle du RELAIS. Elle est devenue celle du serveur —
  # les rapports DMARC et TLS l'empruntent aussi — et ses réglages ont donc
  # déménagé dans `Queue`, hors de cette structure.
  #
  # Cap'n Proto identifie un champ par son NUMÉRO, jamais par son nom : les
  # retirer décalerait tout ce qui suit, et un fichier ancien se lirait de
  # travers. Ils restent donc ici, sous un nom qui dit ce qu'ils sont, et
  # **rien ne les lit**.
  #
  # Un fichier écrit avant ce déménagement décode donc `Queue.spool` À VIDE, et
  # le serveur REFUSE DE DÉMARRER en le disant : la nouvelle file ne sert plus
  # au seul relais, et laisser l'ancienne valeur en place ferait déposer des
  # rapports dans un répertoire que l'exploitant croyait réservé au courrier.
  spoolRetire @1 :Text;
  retrySecondsRetire @2 :UInt32;
  maxRetrySecondsRetire @3 :UInt32;
  expireSecondsRetire @4 :UInt32;
  # ── LE RELAIS DE SORTIE (RFC 4954) ────────────────────────────────────────
  #
  # **UN CHAMP AJOUTÉ APRÈS COUP DÉCODE DES CHAÎNES VIDES**, et un hôte vide veut
  # dire « pas de relais ». Une configuration écrite avant que ces champs
  # n'existent remet donc en direct, exactement comme avant.
  #
  # Le mot de passe vit ICI, dans un fichier binaire que l'exploitant protège.
  # Il ne passe jamais par la ligne de commande — ce que `ps` affiche, tout le
  # monde le lit — et l'outil le demande sur l'entrée standard.
  relayhost @5 :Text;
  relayhostPort @6 :UInt16;
  relayhostImplicitTls @7 :Bool;
  relayhostUser @8 :Text;
  relayhostPassword @9 :Text;
}

# La file d'attente du serveur — TOUT ce qui sort passe par elle.
#
# # POURQUOI ELLE N'APPARTIENT PLUS AU RELAIS
#
# Il y avait TROIS politiques de reprise dans ce produit : celle-ci, et deux
# écrites à la main pour les rapports DMARC et TLS — qui réessayaient à chaque
# tour de leur intervalle quotidien et s'effaçaient en silence au bout de sept
# jours. Trois politiques, c'est trois vérités qui divergent, et deux d'entre
# elles n'avaient jamais été éprouvées.
#
# Il n'y en a plus qu'une, couverte à 100 % dans `ams-queue` : une attente qui
# DOUBLE jusqu'à un plafond, une péremption, et un rapport de non-remise remis
# localement quand on renonce.
struct Queue {
  # Le dossier de la file, ou une chaîne vide.
  #
  # VIDE ALORS QUE QUELQUE CHOSE SORT — le relais, les rapports DMARC, les
  # rapports TLS —, le serveur refuse de démarrer : accepter un message qu'on
  # n'a nulle part où poser serait le perdre en silence.
  #
  # Il est distinct du Maildir : ce qui attend d'être émis n'est pas du courrier
  # reçu, et les mélanger ferait apparaître dans une boîte ce qui n'y est jamais
  # arrivé.
  spool @0 :Text;

  # L'attente après le PREMIER échec, en secondes.
  #
  # Elle DOUBLE ensuite, jusqu'à `maxRetrySeconds`. Zéro prend le défaut : une
  # attente nulle ferait réessayer aussi vite que le disque tourne.
  retrySeconds @1 :UInt32;

  # Le plafond de l'attente, en secondes. Zéro prend le défaut.
  maxRetrySeconds @2 :UInt32;

  # Le temps accordé à un message depuis son dépôt, en secondes.
  #
  # §4.5.4.1 de RFC 5321 demande au moins quatre à cinq jours avant d'abandonner.
  # Zéro prend le défaut. **Elle vaut pour TOUT ce qui sort** : un rapport n'est
  # pas moins un message qu'un autre, et lui accorder une durée à part
  # redonnerait deux vérités.
  expireSeconds @3 :UInt32;

  # Le retard à partir duquel on PRÉVIENT le déposant, en secondes.
  #
  # Il ne sert qu'à ceux qui l'ont demandé par `NOTIFY=DELAY` (RFC 3461 §4.1).
  # §4.5.4.1 de RFC 5321 recommande quelques heures, tout en continuant d'essayer
  # pendant des jours : PRÉVENIR N'EST PAS RENONCER, et les deux durées n'ont
  # aucune raison d'être liées. Zéro prend le défaut.
  warnSeconds @4 :UInt32;
}

# DKIM : SIGNER, et non vérifier.
#
# La vérification ne se règle pas : elle a lieu sur tout ce qui arrive, parce
# que DMARC en dépend. Signer, en revanche, demande une clé qu'un
# administrateur a publiée dans le DNS — c'est pourquoi cela se configure.
struct Dkim {
  # `s=` — le sélecteur qui nomme la clé dans le DNS, sous
  # `<sélecteur>._domainkey.<domaine>`.
  #
  # VIDE, ON NE SIGNE PAS. Comme partout ici, l'absence de valeur EST l'absence
  # de service : il n'y a pas de drapeau pour la contredire, et donc pas d'état
  # où l'on croirait signer sans le faire.
  selector @0 :Text;

  # Le chemin de la clé privée, en PEM (`PRIVATE KEY` ou `RSA PRIVATE KEY`).
  #
  # Un CHEMIN, et non la clé : recopiée ici, elle hériterait des permissions de
  # ce fichier — la même raison que pour TLS. Le serveur refuse de démarrer si
  # elle est lisible par tout le monde.
  privateKeyPath @1 :Text;
}

# TLS (C4, C14). Deux CHEMINS, et pas le matériel lui-même : une clé privée
# recopiée dans le fichier de configuration hériterait des permissions de
# celui-ci, et le renouvellement automatique d'un certificat — qui remplace un
# fichier — obligerait à réécrire la configuration entière.
#
# LE CHIFFREMENT EST OFFERT SI ET SEULEMENT SI LES DEUX CHEMINS SONT RENSEIGNÉS.
# Il n'y a pas de drapeau `enabled`, et c'est délibéré : un drapeau créerait deux
# états faux — « activé sans certificat », qui ferait mentir la bannière, et
# « certificat sans activation », qui ne chiffrerait rien en donnant l'inverse à
# lire. Un seul chemin sur deux est refusé au chargement.
struct Tls {
  # La chaîne de certificats, au format PEM.
  certificateChainPath @0 :Text;

  # La clé privée, au format PEM (PKCS#8, SEC1 ou RSA).
  #
  # Le serveur REFUSE DE DÉMARRER si ce fichier est lisible par tout le monde :
  # une clé privée que n'importe quel compte de la machine peut lire n'est plus
  # une clé privée. Le partage par GROUPE, lui, reste permis — c'est la façon
  # dont les certificats se partagent sur un système bien tenu.
  privateKeyPath @1 :Text;
}

# SPF (C9). Comme TLS : PAS DE DRAPEAU. La vérification a lieu si et seulement
# si des résolveurs sont nommés — un drapeau créerait « activé sans résolveur »,
# qui ajournerait tout le courrier, et « résolveurs sans activation », qui
# donnerait à lire le contraire de ce qui se passe.
struct Spf {
  # Les résolveurs à interroger, « adresse:port ». VIDE, SPF N'EST PAS VÉRIFIÉ.
  #
  # ILS DOIVENT ÊTRE DE CONFIANCE. Ce serveur ne valide pas DNSSEC : un `pass`
  # ne vaut que ce que vaut le chemin jusqu'au résolveur. Un résolveur local, ou
  # joint par un lien qu'on maîtrise, est ce que cette absence suppose.
  #
  # **CE N'EST PLUS UNE SIMPLE SUPPOSITION** depuis le 2026-09-06 : voir
  # `resolversTrusted`, qui décide si le bit `AD` d'une réponse est cru.
  #
  # Ils sont interrogés DANS L'ORDRE, et le premier qui répond décide : deux
  # résolveurs qui ne disent pas la même chose ne se départagent pas en prenant
  # celui qui plaît.
  resolvers @0 :List(Text);

  # Ce qu'on fait d'un `fail`.
  enforcement @1 :Enforcement;

  # Le temps accordé à UNE question, en millisecondes.
  #
  # Ce n'est pas le temps d'une évaluation : une politique peut en demander dix.
  # Le produit des deux borne ce qu'un domaine hostile peut faire attendre un
  # `MAIL FROM:`, et c'est ce produit-là qu'il faut regarder.
  timeoutMillis @2 :UInt32;

  # Le lien jusqu'aux résolveurs est-il DÉCLARÉ de confiance ?
  #
  # # CE QUE CE CHAMP GOUVERNE : LE BIT `AD`, DONC DANE
  #
  # §2.1 de RFC 7672 laisse DEUX branches : ou bien l'agent valide DNSSEC
  # lui-même, ou bien il s'appuie sur un résolveur valideur joint par un CANAL
  # DE CONFIANCE. Ce serveur prend la seconde — et jusqu'ici il la prenait sans
  # jamais vérifier qu'elle tenait.
  #
  # **CROIRE LE BIT `AD` D'UN RÉSOLVEUR LOINTAIN EST PIRE QUE DE L'IGNORER.**
  # Quand DANE s'engage, MTA-STS n'est plus consulté (§2 de RFC 8461). Un tiers
  # placé sur le chemin d'un résolveur distant peut donc forger un `MX` et un
  # `TLSA` avec `AD=1`, faire s'engager DANE contre SON PROPRE certificat, et
  # désarmer ainsi la protection qui l'aurait arrêté — MTA-STS, dont la
  # politique se récupère en HTTPS, hors du chemin DNS.
  #
  # # CE QUI EST DE CONFIANCE SANS RIEN DÉCLARER
  #
  # La boucle locale. Un résolveur sur `127.0.0.0/8` ou `::1` ne se joint par
  # aucun réseau, et rien ne peut se placer entre lui et nous.
  #
  # FAUX PAR DÉFAUT, donc un fichier écrit avant ce champ cesse d'appliquer DANE
  # si ses résolveurs sont distants — et RETOMBE SUR MTA-STS, qui est
  # exactement le comportement sûr.
  resolversTrusted @3 :Bool;

  enum Enforcement {
    # On vérifie, on retient, on n'oppose rien. L'état où l'on découvre ce
    # qu'une politique refuserait AVANT de la laisser refuser.
    observe @0;
    # Un `fail` est refusé (550), une panne de résolution ajournée (451).
    enforce @1;
  }
}

# DMARC (C9). Comme TLS et SPF : PAS DE DRAPEAU. DMARC est évalué si et
# seulement si une liste de suffixes publics est nommée — ET que des résolveurs
# le sont, puisqu'il faut aller chercher la politique.
struct Dmarc {
  # Le fichier de la liste des suffixes publics, ou une chaîne vide.
  #
  # Celui de <https://publicsuffix.org>, tel quel. VIDE, DMARC N'EST PAS ÉVALUÉ.
  #
  # POURQUOI UN FICHIER ET NON UNE LISTE EMBARQUÉE. Elle pèse quelques centaines
  # de kibioctets et change toutes les semaines : embarquée, elle vieillirait
  # avec le binaire, et personne ne saurait de quand date la sienne. L'alignement
  # relâché de DMARC en dépend — s'y tromper fait aligner deux domaines
  # étrangers, ce que DMARC existe précisément pour empêcher.
  publicSuffixList @0 :Text;

  # Ce qu'on fait d'un message que la politique condamne.
  enforcement @1 :Enforcement;

  # Le dossier où DÉPOSER les rapports agrégés (RFC 7489 §7.2), ou une chaîne
  # vide.
  #
  # VIDE, AUCUN RAPPORT N'EST COMPOSÉ. C'est la même règle que partout ailleurs
  # ici : pas de drapeau, l'absence de valeur EST l'absence de service.
  #
  # Les rapports sont DÉPOSÉS ici ; `sendReports` décide s'ils partent. Chaque
  # rapport est accompagné d'un fichier `.destinations` qui dit à qui il revient
  # — après la vérification de §7.1, sans laquelle DMARC serait un amplificateur.
  #
  # Quand ils partent, ils passent par la FILE D'ATTENTE du serveur (`Queue`),
  # comme n'importe quel message : un rapport n'est pas moins un message qu'un
  # autre, et il n'y a qu'une politique de reprise dans ce produit.
  reportDirectory @2 :Text;

  # Le nom sous lequel ce receveur se présente dans ses rapports (`<org_name>`).
  #
  # Il devient aussi le premier morceau du nom de fichier (§7.2.1.1), donc il ne
  # peut porter que des lettres, des chiffres, un tiret, un point ou un souligné.
  # Vide, le nom annoncé par le serveur (`domain`) en tient lieu.
  reportOrgName @3 :Text;

  # L'adresse à laquelle nous joindre à propos d'un rapport (`<email>`).
  #
  # Vide, `postmaster@` suivi du nom annoncé en tient lieu.
  reportEmail @4 :Text;

  # Tous les combien vider le journal, en secondes.
  #
  # C'est l'intervalle DU RECEVEUR, et il vaut pour tous les domaines. Le `ri=`
  # que chaque domaine publie est une demande (« au mieux », §7.2) : les honorer
  # un par un demanderait un journal par intervalle, pour une exactitude que
  # personne n'attend. Zéro vaut le défaut de `ri=` : un jour.
  reportIntervalSeconds @5 :UInt32;

  # Remet-on les rapports, ou se contente-t-on de les déposer ?
  #
  # ÉMETTRE DU COURRIER VERS DES TIERS NE SE DÉCIDE PAS À LA PLACE DE CELUI QUI
  # EXPLOITE LA MACHINE. Faux — le défaut — dépose les rapports dans le dossier
  # et n'en envoie aucun ; un opérateur peut les relever lui-même. Vrai les
  # remet, aux destinations qui ont consenti (§7.1) et à elles seules.
  sendReports @6 :Bool;

  # Compose-t-on des rapports d'ÉCHEC (`ruf=`, RFC 6591) ?
  #
  # ILS PORTENT LE COURRIER DE QUELQU'UN. Un rapport agrégé est un
  # dénombrement ; celui-ci dit tout d'un message précis, et il part chez le
  # domaine qu'on rapporte — c'est-à-dire, quand ça compte, chez celui qui
  # usurpe. Ce qu'on y met, on le lui donne.
  #
  # Ce serveur n'y met ni le corps, ni le destinataire, ni les en-têtes de
  # routage : seule une liste blanche d'en-têtes sort. Cela ne rend pas la
  # décision anodine, et c'est pourquoi le défaut est FAUX.
  failureReports @7 :Bool;

  # Le dossier où DÉPOSER un message que `p=quarantine` vise, ou une chaîne
  # vide.
  #
  # VIDE, LA QUARANTAINE N'EXISTE PAS : le message va dans la boîte de
  # réception, et le rapport dit `none` — parce que c'est la vérité. C'est la
  # même règle que partout ailleurs ici : l'absence de valeur EST l'absence de
  # service.
  #
  # Le nom est celui qu'un client IMAP montre (`Junk`, `Courrier-indesirable`) ; il
  # devient un dossier Maildir++ à la racine du compte, créé à la première
  # remise. Il obéit aux règles d'un nom de boîte IMAP, parce que c'est ce
  # qu'il devient.
  #
  # IL NE DÉPEND PAS DE `enforcement`. `observe` et `enforce` gouvernent le
  # REFUS d'un `p=reject` ; la quarantaine, elle, REMET — elle ne peut rien
  # perdre, et il n'y a donc rien à découvrir avant de l'ouvrir.
  quarantineFolder @8 :Text;

  # Les scelleurs ARC (RFC 8617) dont on croit la parole : un `dmarc=fail`
  # n'est passé outre que si la chaîne vaut `pass`, que son DERNIER scelleur
  # (`d=` de l'`ARC-Seal` de plus haute instance) figure ici au domaine exact,
  # et que son `ARC-Authentication-Results` dit le `From:` authentifié.
  #
  # VIDE PAR DÉFAUT, ET VIDE NE CHANGE AUCUNE DÉCISION : ARC se vérifie et se
  # consigne, sans plus. Une chaîne valide prouve que personne ne l'a altérée,
  # pas que son scelleur est honnête — c'est une décision de confiance, et elle
  # se prend ici, nommément. Un fichier écrit avant ce champ décode une liste
  # vide.
  arcTrustedSealers @9 :List(Text);

  enum Enforcement {
    # On évalue, on retient, on n'oppose rien. L'état où l'on découvre ce qu'une
    # politique refuserait AVANT de la laisser refuser — et il faut y rester
    # quelque temps : un domaine qui publie `p=reject` refuse aussi le courrier
    # de ses propres listes de diffusion.
    observe @0;
    # Un `p=reject` est opposé (550). `p=quarantine` ne l'est pas, et n'a pas à
    # l'être : refuser à la place ferait plus que ce que le domaine a demandé.
    # C'est `quarantineFolder` qui l'honore, et il ne passe pas par ici.
    enforce @1;
  }
}

# Les bornes du décodeur (C3). Six des sept viennent de la RFC 5321 §4.5.3.1.
struct Limits {
  maxCommandOctets @0 :UInt32;
  maxLocalPartOctets @1 :UInt32;
  maxDomainOctets @2 :UInt32;
  maxPathOctets @3 :UInt32;
  maxReplyOctets @4 :UInt32;
  maxTextLineOctets @5 :UInt32;
  maxParameters @6 :UInt32;
}

# Le garde anti-flooding (C8). Rien ici n'est une constante : c'est tout l'objet
# de cette contrainte.
struct Guard {
  connectionsPerMinute @0 :UInt32;
  commandsPerMinute @1 :UInt32;

  # Le « x » de C8 : trames invalides tolérées par minute.
  invalidFramesPerMinute @2 :UInt32;
  # Le « y » de C8 : durée du bannissement.
  banSeconds @3 :UInt32;

  # Les longueurs de préfixe sous lesquelles une source est comptée. Bannir une
  # adresse IPv6 SEULE ne sert à rien : le plus petit bloc attribué est un /64,
  # et le pair banni revient à l'adresse suivante.
  ipv4PrefixBits @4 :UInt8;
  ipv6PrefixBits @5 :UInt8;

  # Le nombre de sources suivies en même temps. La mémoire du garde est bornée
  # par construction : une table qui grandit avec le nombre de sources est un
  # épuisement de mémoire offert à qui dispose d'un /64.
  trackedSources @6 :UInt32;

  # Destinataires refusés DÉFINITIVEMENT, tolérés par minute et par source. Une
  # rafale de refus est la signature d'une récolte d'adresses : le pair ne cherche
  # pas à écrire, il cherche à savoir qui existe.
  #
  # ZÉRO ÉTEINT CE COMPTEUR, et ce n'est pas un oubli : ce champ a été AJOUTÉ, et
  # un fichier écrit avant lui décode zéro. L'inverse aurait banni tout le monde
  # chez tous ceux qui ne réécrivent pas leur configuration. Le serveur annonce au
  # démarrage quand il vaut zéro.
  refusedRecipientsPerMinute @7 :UInt32;

  # Le débit d'un APPAREIL sur l'API REST, une fois authentifié : un seau de
  # jetons par appareil (les sessions ouvertes par mot de passe partagent celui
  # de leur compte). La rafale, puis les jetons rendus par seconde.
  #
  # ZÉRO PREND LE DÉFAUT — six cents, vingt —, et c'est ce qui rend ces champs
  # ajoutables : un fichier écrit avant eux décode zéro, et deux zéros voudraient
  # sinon dire « rien ne passe ».
  apiRequestsBurst @8 :UInt32;
  apiRequestsPerSecond @9 :UInt32;
}

# Les délais appartiennent à la boucle : une machine à états qui n'attend jamais
# n'a pas d'horloge à consulter.
struct Timeouts {
  commandSeconds @0 :UInt32;
  dataSeconds @1 :UInt32;

  # L'inactivité annoncée aux pairs QUIC, en secondes.
  #
  # ZÉRO PREND LE DÉFAUT — trente secondes —, et c'est ce qui rend ce champ
  # ajoutable sans rien casser : un fichier écrit avant lui décode zéro, et se
  # comporte donc exactement comme avant.
  #
  # §10.1 de RFC 9000 fait prendre le PLUS PETIT des deux délais annoncés : un
  # pair peut donc raccourcir celui-ci pour sa propre connexion, jamais
  # l'allonger. Contre un attaquant, qui annonce ce qu'il veut, c'est notre
  # valeur qui plafonne — et c'est pourquoi l'exploitant doit pouvoir la baisser.
  quicIdleSeconds @2 :UInt32;
}
