# Installer air-mail-server

Ce document dit comment mettre ce serveur en service, dans l'ordre où les
décisions se prennent. Il ne répète pas le pourquoi : celui-ci vit dans
[`contraintes.md`](contraintes.md) et dans le code, qui porte ses raisons.

**Tout ce qui est écrit ici a été vérifié contre le binaire**, pas contre le
souvenir qu'on en a. Là où quelque chose n'est pas fait, c'est dit.

---

## Ce qu'il faut savoir avant de commencer

Trois décisions de ce serveur changent la façon de l'installer, et il vaut mieux
les connaître avant de taper la première commande.

**Il refuse de s'exécuter en superutilisateur** (C10), et il n'y a pas d'option
pour le forcer. Les ports 25, 465, 587, 110, 995, 143 et 993 sont donc
inaccessibles directement : ils s'atteignent par une redirection de pare-feu,
posée hors du serveur. C'est du travail en plus, et c'est le prix de ne jamais
avoir de code de privilèges à se tromper.

**Il ne se règle que par un fichier binaire**, produit par `air-mail-admin`
(C11). Il n'a aucune option de réglage en ligne de commande — deux sources de
configuration seraient une de trop.

**L'absence de valeur EST l'absence de service.** Il n'y a presque aucun drapeau
d'activation : pas de certificat, pas de `STARTTLS` ; pas de résolveur, pas de
SPF ; pas de dossier de file, pas d'émission. Le serveur annonce à chaque
démarrage ce qu'il sert et ce qu'il ne sert pas — **ces lignes sont la première
chose à lire**, et elles disent ce qui manque plutôt que de le taire.

---

## En un geste, si vous préférez

```sh
git clone https://github.com/air-desktop-project/air-mail-server
cd air-mail-server
sudo ./scripts/installer.sh
```

Il fait les gestes MÉCANIQUES des sections 1, 2, 6 et 7 : construire, le compte
Unix, l'arborescence et ses permissions, les binaires, l'unité systemd, et la
table du pare-feu ÉCRITE dans un fichier.

**Il n'écrit pas la configuration et n'ajoute aucun compte** — ces deux-là
demandent un domaine et des mots de passe, c'est-à-dire des décisions. Il
imprime les commandes exactes en terminant.

### Ou par un paquet Debian, sur Ubuntu

**LA CIBLE DE DÉPLOIEMENT EST UBUNTU**, et c'est ce qui décide du format : un
`.deb`, et rien d'autre. Debian et Ubuntu partagent `dpkg`, la charte, et
l'emplacement des unités systemd ; le paquet vaut donc pour les deux, mais c'est
la seconde qu'il vise.

```sh
./scripts/paquet.sh                       # produit air-mail-server_<version>_<arch>.deb
sudo dpkg -i air-mail-server_*.deb
```

**IL EST ÉPROUVÉ SUR LA DISTRIBUTION QU'IL VISE**, et pas seulement sur la
machine de développement : l'intégration continue tourne sur `ubuntu-latest`, où
`scripts/check-paquet.sh` construit le paquet, le déballe, et **exécute son
`postinst`** sous des doublures — onze contrôles, à chaque poussée.

Le paquet fait poser son arborescence **par `installer.sh` lui-même** : il n'y a
pas deux textes qui décrivent la même unité systemd, et donc pas deux textes qui
peuvent diverger.

Ce qu'il ajoute au script, et qui manquait :

| | `installer.sh` | le paquet |
|---|---|---|
| dépendances | supposées | calculées par `dpkg-shlibdeps` |
| mise à jour | à refaire à la main | `dpkg -i` de la version suivante |
| **désinstallation** | **impossible** | `dpkg -r`, et le service s'arrête d'abord |

**`dpkg --purge` N'EFFACE PAS VOTRE COURRIER.** `/var/lib/air-mail` porte les
boîtes en plus de la configuration, et un purge n'est pas une raison de perdre
du courrier. Le paquet le laisse en place et vous dit comment l'effacer
vous-même, si c'est ce que vous voulez.

Il n'active ni ne démarre le service : le serveur refuse de démarrer sans
configuration, et l'allumer ferait échouer le service à chaque démarrage de la
machine — ce qui apprendrait à le voir échouer sans s'en inquiéter.

**Il n'y a pas de `.rpm`**, et c'est une décision plutôt qu'un retard : voir
`docs/v1.md`, B6.

**Il n'applique aucune règle de pare-feu.** Poser des règles sur une machine
distante est précisément ce qui peut vous couper de la session par laquelle vous
lui parlez. Il écrit la table, vous la relisez, vous la chargez.

Pour voir ce qu'il ferait sans qu'il touche à rien :

```sh
./scripts/installer.sh --racine /tmp/essai
```

`--racine` préfixe TOUT chemin écrit, à la façon d'un `DESTDIR`. C'est ainsi que
`scripts/check-installation.sh` le fait tourner à chaque poussée — arborescence,
permissions, validité de l'unité, idempotence — plutôt que de le relire.

Les sections qui suivent décrivent les mêmes gestes à la main, et disent
pourquoi chacun.

---

## 1. Construire

La chaîne d'outils est épinglée à une version exacte (`rust-toolchain.toml`), et
`rustup` la prend seul :

```sh
git clone https://github.com/air-desktop-project/air-mail-server
cd air-mail-server
cargo build --release
```

Deux binaires en sortent, dans `target/release/` :

| binaire | rôle |
|---|---|
| `air-mail-server` | le serveur ; ne lit qu'un fichier de configuration |
| `air-mail-admin` | tout le reste : configuration, comptes, jetons |

Aucun outil C++ n'est nécessaire : le code dérivé des schémas Cap'n Proto est
committé.

---

## 2. Le compte Unix, et où vivent les fichiers

Un compte dédié, sans interpréteur de commandes ni mot de passe :

```sh
sudo useradd --system --home-dir /var/lib/air-mail --create-home \
             --shell /usr/sbin/nologin air-mail
```

Une disposition qui marche, et qu'on peut changer :

```
/var/lib/air-mail/
├── air-mail.conf      la configuration binaire
├── comptes.bin        les comptes et leurs empreintes
├── maildir/           le courrier
├── file/              la file de réémission (si l'on émet)
└── dkim.pem           la clé privée DKIM (si l'on signe)
```

**Les deux programmes resserrent leur masque de création** : ce qu'ils créent
naît en `0600`, leurs répertoires en `0700`. Il n'y a rien à faire pour cela — et
rien pour le desserrer, ce qui est voulu : tout ce que ce serveur pose sur le
disque est soit un secret, soit le courrier de quelqu'un.

> **Une installation antérieure au 2026-09-03 doit être resserrée à la main.**
> Un masque ne vaut que pour ce qui NAÎT après lui. Le serveur examine au
> démarrage le Maildir, la configuration et le magasin des comptes, et dit
> lesquels restent ouverts avec la commande qui les referme :
>
> ```sh
> chmod -R go= /var/lib/air-mail
> ```

---

## 3. La première configuration

Le minimum qui serve à quelque chose :

```sh
air-mail-admin config write /var/lib/air-mail/air-mail.conf \
    --domain mail.example.com \
    --hosted example.com \
    --maildir /var/lib/air-mail/maildir \
    --accounts /var/lib/air-mail/comptes.bin \
    --listen 127.0.0.1:2525
```

`--hosted` est **répétable**, et sans lui le serveur n'accepte de courrier pour
personne : un serveur qui accepterait tout serait un relais ouvert.

`config write` **refuse d'écraser un fichier qu'il ne reconnaît pas**. Un chemin
tapé de travers ne détruit donc pas le fichier de quelqu'un d'autre ; si vous
vouliez bien remplacer celui-là, effacez-le d'abord.

Pour relire ce qu'on vient d'écrire :

```sh
air-mail-admin config show /var/lib/air-mail/air-mail.conf
```

Cette sortie **dit aussi ce qui est absent** — « TLS AUCUN — le serveur sert EN
CLAIR », « SPF AUCUN RÉSOLVEUR », « API REST AUCUNE ». Une ligne manquante se
lirait « rien à signaler », or c'est l'inverse.

---

## 4. Les comptes

```sh
printf %s "$MOT_DE_PASSE" | air-mail-admin account add \
    /var/lib/air-mail/comptes.bin --login jean \
    --address jean@example.com --address contact@example.com
```

**Le mot de passe se lit sur l'entrée standard**, jamais en argument : ce que
`ps` affiche, tout le monde le lit.

`--address` est répétable et donne les adresses qui arrivent dans cette boîte.
Sans aucune, le compte se connecte mais ne reçoit rien.

Le nom du compte est aussi le nom de sa boîte : ni vide, ni `.`, ni `..`, sans
`/`, sans point en tête.

**Un compte ajouté pendant que le serveur tourne est vu sans redémarrage** — il
relit le magasin quand le fichier change, au plus une fois par seconde. Les deux
programmes se partagent ce fichier par un verrou, si bien que des ajouts
simultanés ne se perdent pas.

### SCRAM, si vous voulez que le mot de passe ne traverse jamais le fil

`PLAIN` sous TLS ne montre le mot de passe à personne sur le chemin — mais il le
montre au SERVEUR, qui doit le comparer. `SCRAM-SHA-256` (RFC 7677) ne le fait
pas traverser du tout : le client prouve qu'il le connaît sans l'envoyer.

Il demande **deux fichiers, et ils ne doivent pas vivre au même endroit** :

```sh
# 1. La clé de scellement, une fois pour toutes. `0600`, et AILLEURS que le magasin.
air-mail-admin scram init /etc/air-mail/scram.key

# 2. Un vérificateur par compte, dérivé du mot de passe.
printf %s "$MOT_DE_PASSE" | air-mail-admin account passwd \
    /var/lib/air-mail/comptes.bin --login jean \
    --scram-key /etc/air-mail/scram.key --scram /var/lib/air-mail/scram.bin
```

> **`scram init` N'ÉCRASE JAMAIS UNE CLÉ EXISTANTE.** Une clé perdue rend TOUS
> les vérificateurs illisibles d'un coup, et rien ne les reconstitue : il
> faudrait reposer chaque mot de passe. Un `init` lancé deux fois par distraction
> coûterait donc autant qu'une suppression du magasin.

**POURQUOI DEUX FICHIERS, ET DEUX ENDROITS.** Le vérificateur SCRAM n'est pas une
empreinte : §9 de RFC 5802 dit qu'il permet d'usurper le serveur auprès des
clients. Il est donc scellé, et la clé qui l'ouvre ne vit pas avec lui — les
mettre côte à côte ne vaudrait pas mieux qu'un seul fichier en clair. C'est à
cette condition, et à elle seule, que ce serveur sert SCRAM (`docs/v1.md`, B7).

Puis on nomme les deux chemins dans la configuration :

```sh
air-mail-admin config write /etc/air-mail/ams.conf \
    … \
    --scram-key /etc/air-mail/scram.key --scram /var/lib/air-mail/scram.bin
```

`config write` **refuse l'une sans l'autre** : une clé sans magasin n'a rien à
ouvrir, un magasin sans clé ne s'ouvre pas, et dans les deux cas le serveur
démarrerait sans que le défaut se voie avant le premier client qui essaie.

Ce qu'il faut savoir ensuite :

- **les comptes sans vérificateur restent joignables en `PLAIN`.** SCRAM leur
  répond comme à un compte inconnu — §7 de RFC 5802 l'exige, sans quoi le magasin
  s'énumérerait — et refuse à la preuve ;
- **`SCRAM-SHA-256-PLUS` s'ajoute tout seul aux connexions TLS 1.3**, et à elles
  seules. Il lie la preuve à la session TLS elle-même (RFC 9266), ce qui ferme le
  relais par un intermédiaire muni d'un certificat valide. En TLS 1.2, la liaison
  ne peut pas être prouvée unique, et n'est donc pas annoncée ;
- **le magasin se relit à chaud**, comme celui des comptes : un vérificateur
  ajouté pendant que le serveur tourne est vu au plus une seconde après.
- **un vérificateur est LIÉ au mot de passe dont il est dérivé** (depuis la
  0.2.16) : l'empreinte du compte entre dans son scellement. Changer le mot de
  passe — par l'API, par `account passwd`, par quoi que ce soit — éteint l'ancien
  vérificateur, et l'ancien mot de passe ne passe plus par SCRAM. L'API redérive
  elle-même le vérificateur du mot de passe qu'elle pose.

### Mettre à jour depuis une version antérieure à 0.2.16

Les vérificateurs écrits avant la 0.2.16 ne sont pas liés, et **ne s'ouvrent
plus** : leurs comptes ne passent qu'en `PLAIN` tant qu'on ne les a pas liés. Le
démarrage le signale. Une commande les lie, une fois pour toutes :

```sh
sudo -u air-mail air-mail-admin scram bind /var/lib/air-mail/comptes.bin \
    --scram-key /etc/air-mail/scram.key --scram /var/lib/air-mail/scram.bin
```

> **NE LA LANCEZ QUE SI AUCUN MOT DE PASSE N'A ÉTÉ CHANGÉ PAR L'API** depuis la
> dernière dérivation. Jusqu'en 0.2.15, l'API ne touchait pas le magasin SCRAM :
> un compte dont le mot de passe a été changé par elle porte encore le
> vérificateur de l'ANCIEN. Le lier à l'empreinte du nouveau rouvrirait
> exactement la porte qu'on ferme. En cas de doute sur un compte,
> `account passwd --scram …` le redérive depuis le mot de passe en clair.
>
> Le signe qui rassure : `comptes.bin` n'a pas été modifié depuis `scram.bin`.

### Les mots de passe applicatifs : un secret par client de messagerie

Thunderbird et Apple Mail ne connaissent que l'identifiant et le mot de passe.
Avec un seul secret par compte, révoquer le client d'un poste perdu oblige à
changer le mot de passe, donc à reconfigurer tous les autres. Un **mot de passe
applicatif** se révoque seul.

```sh
# Le magasin, nommé dans la configuration. Il porte des CONDENSATS DE SECRETS :
# `0600`, comme celui des comptes — lisible par tous, il empêche de démarrer.
air-mail-admin config write /etc/air-mail/ams.conf … \
    --app-passwords /var/lib/air-mail/applicatifs.bin

# En créer un. Le secret est écrit UNE FOIS sur la sortie standard : copiez-le.
sudo -u air-mail air-mail-admin app-password add /var/lib/air-mail/applicatifs.bin \
    --accounts /var/lib/air-mail/comptes.bin --login jean --name "Thunderbird — bureau"

# Les voir (jamais un secret), en révoquer un.
sudo -u air-mail air-mail-admin app-password list /var/lib/air-mail/applicatifs.bin
sudo -u air-mail air-mail-admin app-password remove /var/lib/air-mail/applicatifs.bin \
    --login jean --id 0123456789abcdef
```

L'utilisateur peut aussi les gérer lui-même par l'API (`/v1/me/app-passwords`).
Ce qu'il faut savoir :

- **ils ouvrent IMAP, SMTP et POP3, en `PLAIN`** — toujours sous TLS —, avec le
  nom de compte ou une de ses adresses. **Ni SCRAM, ni l'API REST** ;
- **le mot de passe principal reste valable** à côté d'eux ;
- la date de dernière utilisation est tenue **à l'heure près** ;
- `account remove … --app-passwords <magasin>` retire aussi ceux du compte :
  sans cela, un compte recréé sous le même nom en hériterait.

### Les brouillons : les messages avec pièces jointes par l'API

Par l'API, un message se soumet **corps d'abord** (texte, HTML, ≤ 1 Mio), et
ses **pièces jointes ensuite**, par morceaux que le serveur écrit sur le disque
puis rassemble. Il lui faut un répertoire :

```sh
air-mail-admin config write /etc/air-mail/ams.conf … \
    --drafts /var/lib/air-mail/brouillons
```

- le répertoire naît en `0700` au démarrage ; il porte du courrier en
  préparation, et rien d'autre ne doit y lire ;
- un brouillon vit **vingt-quatre heures** ; ce qui a expiré s'en va au
  démarrage et au premier regard ;
- sans ce répertoire, `/v1/drafts` rend `501`, et un message avec pièces
  jointes ne se soumet pas par l'API — SMTP et IMAP ne sont pas concernés.

### Les réveils Web Push : la clef VAPID

Un appareil abonné (`PUT /v1/me/push`) est réveillé quand du courrier arrive
dans sa boîte. Pour Web Push (RFC 8030) — navigateurs, UnifiedPush —, le
serveur signe chaque envoi avec **sa clef VAPID** (RFC 8292), et chiffre le
message pour le navigateur seul (RFC 8291). La clef se crée une fois :

```sh
sudo -u air-mail air-mail-admin vapid /var/lib/air-mail/vapid.key
# → écrit la clef en 0600, et affiche sa moitié PUBLIQUE (base64url)
air-mail-admin config write /etc/air-mail/ams.conf … \
    --push-vapid-key /var/lib/air-mail/vapid.key \
    --push-contact mailto:postmaster@exemple.fr
```

- **ne remplacez jamais la clef** : chaque navigateur abonné a reçu sa moitié
  publique, et une autre clef les désabonnerait tous. La commande refuse
  d'écraser un fichier existant ;
- le contact (`mailto:` ou `https:`) est ce qu'un service de push emploie pour
  joindre l'exploitant ; il est exigé ;
- l'envoi demande un **résolveur** (`--resolver`) et des **autorités**
  (`--mta-sts-anchors`) : les adresses du service se vérifient avant d'être
  contactées — jamais une adresse privée, locale ou réservée —, et son
  certificat en TLS 1.3 ;
- sans clef, les réveils Web Push sont décidés et comptés, mais ne partent pas.

### Les réveils APNs : iPhone, iPad, Mac

Pour les applications Apple, le serveur parle à APNs en HTTP/2, signé par la
**clef d'authentification** que livre le compte de développeur Apple
(Certificates, Identifiers & Profiles → Keys → « Apple Push Notifications
service ») — un fichier `.p8`, son Key ID, et le Team ID du compte :

```sh
sudo install -o air-mail -g air-mail -m 600 AuthKey_ABC123DEFG.p8 /var/lib/air-mail/apns.p8
air-mail-admin config write /etc/air-mail/ams.conf … \
    --apns-key /var/lib/air-mail/apns.p8 \
    --apns-key-id ABC123DEFG --apns-team-id DEF123GHIJ \
    --apns-topic ch.exemple.mail
```

- `--apns-topic` est l'identifiant de l'application (« bundle id ») ;
- `--apns-sandbox` vise l'environnement de développement d'Apple, pour une
  application signée en développement ; sans lui, la production ;
- les réveils sont des notifications **silencieuses** (`content-available`) :
  rien ne s'affiche, l'application se synchronise, et Apple ne voit ni sujet ni
  expéditeur ;
- la même exigence que Web Push : un résolveur et des autorités ; une clef
  nommée sans ses identifiants, ou lisible par d'autres, arrête le démarrage.

### Les réveils FCM : Android

Pour les applications Android, le serveur parle à FCM (API HTTP v1), avec le
**compte de service** du projet Firebase — le fichier JSON que la console livre
(Paramètres du projet → Comptes de service → « Générer une nouvelle clé
privée ») :

```sh
sudo install -o air-mail -g air-mail -m 600 projet-firebase.json /var/lib/air-mail/fcm.json
air-mail-admin config write /etc/air-mail/ams.conf … \
    --fcm-service-account /var/lib/air-mail/fcm.json
```

- le serveur échange une assertion signée par la clef du compte (RS256,
  RFC 7523) contre un jeton d'accès d'une heure, qu'il garde ; il ne demande
  que la portée `firebase.messaging` ;
- les réveils sont des messages de **données** (`{"account":"…"}`) : rien ne
  s'affiche, l'application se synchronise, et Google ne voit ni sujet ni
  expéditeur ; un jeton `UNREGISTERED` fait retirer l'abonnement ;
- ce fichier porte une clef privée : lisible par d'autres, il arrête le
  démarrage.

### Le journal d'audit : qui s'est connecté, et d'où

```sh
air-mail-admin config write /etc/air-mail/ams.conf … \
    --audit /var/lib/air-mail/audit
```

- le répertoire naît en `0700` au démarrage, un fichier `0600` par compte ; il
  dit d'où chacun se connecte, et rien d'autre ne doit y lire ;
- il doit vivre sous un chemin que l'unité systemd laisse écrire
  (`ReadWritePaths=/var/lib/air-mail`) ;
- l'API, SMTP, IMAP et POP3 y écrivent ; une ouverture de courrier répétée ne
  s'écrit qu'une fois par heure, un refus répété qu'une fois par minute ;
- chaque compte lit le sien par `GET /v1/me/audit`, l'administration par
  `GET /v1/accounts/{compte}/audit`, et l'exploitant par
  `air-mail-admin audit /etc/air-mail/ams.conf --login <compte>` ;
- sans ce répertoire, rien ne s'écrit et `…/audit` rend `501`.

### `XABOUT` : dire, ou taire, quel logiciel on est

- actif par défaut (0.2.45) : le serveur répond à `XABOUT` par
  `air-mail-server version x.y.z`, l'annonce dans l'`EHLO`, et se présente sous
  TLS aux serveurs qui l'annoncent ;
- **c'est une information pour un attaquant aussi** : qui connaît une faille
  d'une version saura qui la fait tourner. `config write … --about off` fait
  taire le serveur, qui refuse alors `XABOUT` comme une commande inconnue.

### Le registre de réception : ce que le serveur savait, conservé

```sh
air-mail-admin config write /etc/air-mail/ams.conf … \
    --registre /var/lib/air-mail/registre
```

- le répertoire naît en `0700`, les fichiers en `0600`, puis `0400` une fois
  scellés : **il contient des données personnelles** (adresses, IP des
  correspondants) et se garde en clair, sans limite de durée — ses copies hors
  machine demandent le même soin ;
- il doit vivre sous un chemin que l'unité systemd laisse écrire
  (`ReadWritePaths=/var/lib/air-mail`) ;
- **un message n'est accepté qu'une fois son constat écrit** : un disque plein
  fait répondre `451` à tout le courrier entrant, et le journal le dit ;
- un fichier par jour UTC, scellé à minuit et chaîné au précédent ; un arrêt
  brutal ne casse pas la chaîne — la trame coupée est retirée au redémarrage,
  et le sceau le dit ;
- le démarrage refuse un dernier fichier qu'il ne sait pas relire, plutôt que
  d'écrire à la suite d'une chaîne qu'il ne peut pas prolonger ;
- `air-mail-admin registre verifie <config>` vérifie la chaîne entière ;
  `registre cherche <config> --ip … | --domaine … | --message-id …` fouille.

### L'attestation des clefs Android : prouver où vit la clef

```sh
air-mail-admin config write /etc/air-mail/ams.conf … \
    --android-attestation verify \
    --android-package org.airdesktop.mail \
    --android-signer "$(apksigner verify --print-certs app.apk | sed -n 's/.*SHA-256 digest: //p')"
```

- le serveur vérifie la chaîne d'attestation contre les racines de Google,
  **sans Google Play ni appel réseau** — l'APK peut être signé par
  air-desktop.org et servi depuis ses serveurs ;
- `verify` laisse passer les appareils qui n'en présentent pas (iOS, postes) ;
  `require` l'exige de tous ;
- le démarrage refuse un mode qui juge sans paquet ni empreinte, et un fichier de
  racines en plus (`--android-attestation-roots`) sans clef lisible ;
- la liste de révocation de Google se relit chaque jour par HTTPS (il faut
  `--resolver` et `--mta-sts-anchors`) ; **tant qu'aucune n'est chargée, toute
  attestation se refuse**. Sans accès au dehors,
  `--android-revocation-list <fichier.json>` la lit sur le disque — relu chaque
  heure, et daté de sa dernière modification ;
- une liste plus vieille que sept jours (`--android-revocation-max-age`) ne se
  croit plus, et le journal prévient dès quarante-huit heures.

### App Attest : prouver qu'un appareil iOS est celui de notre application

```sh
air-mail-admin config write /etc/air-mail/ams.conf … \
    --apple-attestation verify \
    --apple-app-id ABCDE12345.org.airdesktop.mail
```

- le serveur vérifie l'objet d'App Attest contre la racine d'Apple épinglée,
  sans appel réseau ; l'application, elle, doit être signée par Apple ;
- `--apple-attestation-development` pour une application signée pour le
  développement — une application de production s'y refuse alors ;
- le démarrage refuse un mode qui juge sans `--apple-app-id` ;
- `require` — ici ou pour Android — exige une attestation de **tout** appareil,
  postes de travail compris : ne le poser qu'une fois toutes les applications
  prêtes.

### Un utilisateur a perdu son seul appareil : la voie de secours

Une invitation ne vaut que pour un compte **sans** appareil, et un utilisateur
qui a perdu son seul téléphone n'a plus rien pour en approuver un autre. On
révoque donc tout, puis on réinvite :

```sh
air-mail-admin device list /var/lib/air-mail/appareils.bin --login marie
air-mail-admin device revoke /var/lib/air-mail/appareils.bin --login marie --all
# puis une invitation neuve, par POST /v1/invitations (jeton d'administration)
```

- la même chose s'obtient par l'API : `GET` et `DELETE
  /v1/accounts/{compte}/devices`, et `DELETE …/devices/{id}` pour un seul ;
- **les sessions de l'appareil révoqué cessent de valoir à la requête
  suivante**, que la révocation vienne de l'API ou de l'outil — le serveur
  vérifie, à chaque requête, que l'appareil d'une session est toujours au
  magasin ;
- l'abonnement aux réveils part avec l'appareil, et le journal d'audit du compte
  dit `device.revoked` avec `"detail": "admin"`.

### La délégation : ouvrir une boîte à un autre compte

Une boîte partagée — `support`, `compta` — est un compte comme un autre, dont
d'autres comptes atteignent la boîte **par l'API**, sous
`/v1/accounts/support/mailboxes/…`. Qui y accède, et pour quoi faire, se décide
**par l'administration seule** : ni le titulaire ni le délégué ne peuvent
s'ouvrir un accès.

```sh
# Le magasin, nommé dans la configuration. `0600`, comme les autres.
air-mail-admin config write /etc/air-mail/ams.conf … \
    --delegations /var/lib/air-mail/delegations.bin

# Poser une délégation, avec un jeton d'administration (`admin:write`).
# Droits : read, write, send — écrire et envoyer impliquent lire.
curl --http2 -X PUT -H "Authorization: Bearer $JETON" \
    -d '{"rights":["write","send"]}' \
    https://mail.example.org:8443/v1/accounts/support/delegates/jean
```

- **la table se relit à chaque requête** : une délégation retirée
  (`DELETE …/delegates/jean`) cesse de valoir tout de suite, sans révoquer de
  jeton ;
- sans le droit, la réponse est `404`, comme pour un compte qui n'existe pas ;
- `send` permet d'envoyer avec pour `From:` une adresse du titulaire ;
- chaque écriture sur la boîte d'autrui est **journalisée avec son acteur** ;
- `account remove … --delegations <magasin>` retire celles du compte, dans les
  deux sens (l'API le fait d'elle-même en supprimant un compte) ;
- **IMAP les montre sous `Partagés/<titulaire>/…`** (0.2.22) : Thunderbird
  ou Apple Mail affichent un dossier « Partagés », et dessous les boîtes de
  `support`. Sans `write`, elles s'ouvrent en lecture seule. Un client qui
  n'affiche que ses abonnements demande qu'on s'y abonne une fois ;
- **`send` vaut aussi en SMTP** : Thunderbird peut répondre en tant que
  `support@`, pourvu que son identité utilise la même adresse pour le `From:`
  et pour l'enveloppe ;
- un dossier personnel qui s'appellerait `Partagés` est **masqué** : ce nom est
  réservé à l'espace des boîtes d'autrui.

### Les adresses permises : d'où un compte peut s'authentifier

Un compte que seules des machines connues emploient — une sonde, une
application — n'a pas à s'ouvrir depuis n'importe où. Une règle dit de quels
réseaux il le peut ; **un compte sans règle n'est pas restreint**.

```sh
# Le fichier D'ABORD, sans règle ; puis son nom dans la configuration.
air-mail-admin access init /var/lib/air-mail/acces.bin
air-mail-admin config write /etc/air-mail/ams.conf … \
    --access /var/lib/air-mail/acces.bin

# Poser une règle, ou lui ajouter un réseau.
air-mail-admin access add /var/lib/air-mail/acces.bin \
    --accounts /var/lib/air-mail/comptes.bin --login sonde \
    --network 192.0.2.0/24 --network 2001:db8::7 --audit /var/lib/air-mail/audit

# Une adresse a changé : la remplacer, sans toucher au mode.
air-mail-admin access replace /var/lib/air-mail/acces.bin --login sonde \
    --old 2001:db8::7 --new 198.51.100.9 --audit /var/lib/air-mail/audit

# Refuser pour de bon ; revenir à l'observation ; lister ; retirer.
air-mail-admin access enforce /var/lib/air-mail/acces.bin --login sonde \
    --audit /var/lib/air-mail/audit --accounts /var/lib/air-mail/comptes.bin
air-mail-admin access observe /var/lib/air-mail/acces.bin --login sonde
air-mail-admin access list    /var/lib/air-mail/acces.bin
air-mail-admin access remove  /var/lib/air-mail/acces.bin --login sonde
```

- **une règle naît en observation** : elle journalise ce qu'elle aurait refusé,
  et ne refuse rien tant qu'`access enforce` ne l'a pas dit ;
- **une adresse sans préfixe ne vaut que pour elle-même** — `/32` en IPv4,
  `/128` en IPv6. Chez certains hébergeurs, un même `/64` se partage entre
  plusieurs clients : l'autoriser autoriserait des inconnus. Écrivez le préfixe
  quand le réseau entier est à vous ;
- **tout changement vaut sans redémarrage**, en une seconde ;
- un préfixe plus court que `/8` (IPv4) ou `/16` (IPv6) se refuse, et un réseau
  dont l'adresse déborde du préfixe (`192.0.2.7/24`) aussi. De même un réseau
  IPv6 qui contient toute l'IPv4 traduite : `2002::/16`, `64:ff9b::/96`, ou
  plus large ;
- `--audit` montre d'où le compte s'est déjà connecté, et ce que la règle en
  dirait : c'est ce qui évite d'oublier une machine. Avec lui, **`enforce`
  refuse de changer quoi que ce soit** si une source vue depuis trente jours
  serait coupée ; `--cut-recent` dit que c'est voulu. Sans lui, rien n'est
  vérifié. Un journal d'audit peut porter le nom d'une **adresse** du compte :
  `--accounts` dit à qui elle est. Un tel journal qu'on ne sait pas attribuer se
  signale, et arrête `enforce` s'il porte une source qui serait coupée ;
- **un nom de compte ne peut pas être l'adresse d'un autre** : `account add` et
  l'API le refusent dans les deux sens. Un magasin plus ancien qui en porte se
  charge ; le serveur le dit au démarrage (`comptes-homonymes`), et une session
  est toujours celle du compte dont le secret a été présenté ;
- la règle borne **qui s'authentifie**. La boîte d'un compte restreint reste
  atteignable par ses délégués : `access list … --delegations <magasin>` les
  nomme. Et **un jeton d'administration de l'API peut la déléguer** à un autre
  compte, non restreint : il n'écrit pas la règle, mais il la contourne. Gardez
  ces jetons comme l'outil lui-même.

**Où la règle s'applique.** À chaque authentification du compte : mot de passe,
mot de passe applicatif, SCRAM, en SMTP, IMAP et POP3 ; ouverture d'une session
de l'API par mot de passe ou par clef d'appareil ; enrôlement sur invitation ; et
**à chaque requête** de l'API, en HTTP/2 comme en HTTP/3. Alias, casse et adresse
complète désignent le même compte, donc la même règle. Les jetons
d'administration n'en relèvent pas, et aucun ne peut la lever : seul l'outil,
sur la machine, écrit ce fichier.

**Ce que voit le pair : un mauvais mot de passe.** La réponse est la même, le
travail fait avant elle aussi, et le garde compte l'échec pareil.

**Ce que vous voyez, vous.** Une preuve juste venue d'ailleurs est peut-être un
secret qui a fui. Le journal du service la dit au niveau *alerte*, sous une
forme stable, au plus une fois par heure pour une même adresse :

```
air-mail-server : ALERTE adresse-non-permise compte="sonde" source=198.51.100.9 preuve=imap suite=refusee — …
```

```sh
journalctl -u air-mail-server -p alert                  # les alertes seulement
journalctl -u air-mail-server -g adresse-non-permise    # et ce qui s'observe
```

En observation, `suite=observee`, au niveau *warning*. Le journal d'audit du
compte porte `address.refused` et `address.observed`, distincts de
`auth.refused`.

**Les sessions déjà ouvertes** quand une règle est posée : celles de l'API
s'arrêtent à leur requête suivante ; celles de SMTP, IMAP et POP3 continuent
jusqu'à leur fin, car elles ne s'authentifient qu'une fois. Un client IMAP peut
rester connecté des jours : `systemctl restart air-mail-server` les ferme.

**Derrière un mandataire, la source est celle du mandataire.** Le serveur lit
l'adresse de la connexion — TCP, ou QUIC — et ne croit aucun en-tête
`Forwarded` ou `X-Forwarded-For`, que n'importe qui écrirait. Permettre
l'adresse d'un mandataire permet donc tous ceux qu'il sert.

**Si le fichier ne se lit pas :**

| Quand | Ce que fait le serveur |
|---|---|
| illisible ou effacé **en marche** | il garde les dernières règles lues, et le dit (`ALERTE acces-illisible`) |
| illisible, absent ou lien brisé **au démarrage** | il démarre et reçoit le courrier, mais **n'ouvre aucun compte** : il ne sait pas lesquels sont restreints |

Sans `--access` dans la configuration, rien de tout cela n'a lieu : aucun
compte n'est restreint.

Quand aucun compte ne s'ouvre, le serveur le dit **avant de regarder le moindre
secret**, et à tous pareil, par une erreur temporaire : `454 4.7.0` en SMTP,
`NO [UNAVAILABLE]` en IMAP, `-ERR [SYS/TEMP]` en POP3, `503` pour l'API. Les
clients réessaient, et aucun n'est banni pour cela.

Il relit le fichier chaque seconde où quelqu'un se présente : le remettre en
état suffit, sans redémarrage. Un droit de lecture perdu se rend
(`chown`, `chmod`). **Un contenu abîmé, lui, ne se répare pas** : refaites les
règles à côté, et mettez le fichier neuf en place d'un seul geste. Il n'y a
ainsi aucun moment où le serveur lirait un fichier sans règles.

```sh
cd /var/lib/air-mail
air-mail-admin access init acces.neuf
air-mail-admin access add  acces.neuf --accounts comptes.bin --login sonde \
    --network 192.0.2.0/24
air-mail-admin access enforce acces.neuf --login sonde --audit audit \
    --accounts comptes.bin
air-mail-admin access list acces.neuf
mv acces.neuf acces.bin
```

Pour lever une règle, employez `access remove` : effacer le fichier ne lève
rien en marche, et ferme tous les comptes au redémarrage suivant.

**Revenir à une version antérieure** (0.2.80 ou avant) laisse le fichier intact
mais **n'applique plus les règles, et le journal n'en dit pas un mot** : les
comptes redeviennent ouverts de partout. Avant de revenir en arrière :

1. `air-mail-admin access list /var/lib/air-mail/acces.bin` — notez quels
   comptes sont restreints ;
2. pour chacun, changez le mot de passe, révoquez ses mots de passe applicatifs
   s'il peut s'en passer, ou retirez le compte : son secret vaudra de nouveau
   de partout ;
3. n'écrivez pas la configuration avec l'ancien outil : son `config write`
   oublie `--access`. Au retour à la version récente, vérifiez-le par
   `config show`.

---

## 5. Le chiffrement

Sans certificat, le serveur sert en clair et ne l'annonce pas. C'est utilisable
pour une remise entrante ; ce ne l'est pas pour relever son courrier :

> **POP3 et IMAP exigent un certificat pour servir à quelque chose.** Leurs
> sessions refusent l'authentification hors chiffrement, sans réglage possible.
> Un `--listen-pop3` sans `--tls-cert` ouvre un port où personne ne pourra
> relever son courrier — le serveur le dit au démarrage.

```sh
air-mail-admin config write /var/lib/air-mail/air-mail.conf \
    --domain mail.example.com --hosted example.com \
    --maildir /var/lib/air-mail/maildir \
    --accounts /var/lib/air-mail/comptes.bin \
    --tls-cert /etc/letsencrypt/live/mail.example.com/fullchain.pem \
    --tls-key  /etc/letsencrypt/live/mail.example.com/privkey.pem \
    --listen 127.0.0.1:2525 \
    --listen-imap 127.0.0.1:1143 \
    --listen-pop3 127.0.0.1:1110
```

**Le serveur refuse de démarrer si la clé privée est lisible par tout le monde.**
Le partage par groupe reste permis — c'est ce dont Let's Encrypt a besoin :

```sh
sudo chgrp air-mail /etc/letsencrypt/live/mail.example.com/privkey.pem
sudo chmod 640      /etc/letsencrypt/live/mail.example.com/privkey.pem
```

Les deux options TLS vont **ensemble, ou aucune**. Il n'y a pas de troisième
réglage : « annoncer sans pouvoir » ferait mentir la bannière.

---

## 6. Les ports privilégiés

Le serveur **refuse de s'exécuter en superutilisateur** (C10), et ne peut donc
pas lier un port sous 1024. Les deux moitiés se mesurent :

```
# ip netns exec ams-srv air-mail-server --config … 
air-mail-server : le serveur refuse de s'exécuter en tant que superutilisateur
(C10) ; les ports privilégiés s'atteignent par une redirection de pare-feu

$ air-mail-server --config …   # avec `--listen 0.0.0.0:25`
air-mail-server : écoute sur 0.0.0.0:25 : Permission denied (os error 13)
```

La redirection n'est donc pas un confort : c'est le seul chemin.

```
table inet mail {
    chain prerouting {
        type nat hook prerouting priority dstnat;
        tcp dport 25  redirect to :2525
        tcp dport 587 redirect to :2525
        tcp dport 465 redirect to :4465
        tcp dport 143 redirect to :1143
        tcp dport 993 redirect to :9993
        tcp dport 110 redirect to :1110
        tcp dport 995 redirect to :9995
    }
}
```

avec la configuration qui lui répond :

```
air-mail-admin config write /var/lib/air-mail/air-mail.conf \
    --listen [::]:2525 --listen-smtps [::]:4465 \
    --listen-imap [::]:1143 --listen-imaps [::]:9993 \
    --listen-pop3 [::]:1110 --listen-pop3s [::]:9995 \
    --tls-cert … --tls-key … …
```

**`[::]`, ET NON `0.0.0.0`.** Le second est de l'IPv4 seule ; le premier couvre
les deux familles dès que `net.ipv6.bindv6only` vaut 0, ce qui est le défaut de
Linux. La table `inet mail` ci-dessus redirige déjà dans les deux familles — une
écoute en `0.0.0.0` derrière elle sert donc l'IPv4 et REFUSE l'IPv6, et rien ne
le dit : un émetteur qui résout la AAAA d'abord se rabat après délai, quand il
se rabat. Cette page a donné `0.0.0.0` en exemple, l'exemple a été suivi sur
`mail.air-desktop.org`, et le port 25 y a refusé l'IPv6 pendant quatre jours
(mesuré et corrigé le 2026-09-16). `ss -ltn` doit montrer `*:2525`, pas
`0.0.0.0:2525`.

**Cette table a été éprouvée**, dans deux espaces de noms réseau reliés par un
`veth` — l'un portant le serveur et la table, l'autre jouant le client. Ce qui
suit est ce qui en est sorti, et non ce qu'on en attendait.

| port | redirigé vers | mesuré |
|---|---|---|
| 25 | 2525 | `220 mail.essai.test ESMTP`, `STARTTLS` accepté |
| 587 | 2525 | `220 mail.essai.test ESMTP` |
| 465 | 4465 | poignée de main **TLS 1.3**, puis la bannière |
| 993 | 9993 | poignée de main **TLS 1.3**, puis `* OK [CAPABILITY IMAP4rev2 …]` |
| 110 | 1110 | `+OK POP3 server ready` |
| 143 | 1143 | **redirection NON éprouvée** — le port 1143 l'a été, directement |
| 995 | 9995 | **redirection NON éprouvée** — le port 9995 l'a été, directement |

Un message remis par le **465** a été relu par le **993**, sujet et corps
intacts, à travers la redirection.

**LES DEUX DERNIÈRES LIGNES DISENT MOINS QUE LES CINQ AUTRES**, et c'est
délibéré. Les ports 1143 et 9995 ont été éprouvés le 2026-09-06 — le premier
répond `* OK [CAPABILITY …]` en `STARTTLS`, le second une poignée de main
TLS 1.3 puis `+OK POP3 server ready` —, mais **pas à travers la table** : la
mesure `veth` demande des privilèges que la séance qui les a ajoutés n'avait
pas. Leur règle a la forme exacte des cinq autres, et rien ne distingue une
redirection de port d'une autre ; ce n'est pas une raison pour écrire qu'on l'a
vue marcher.

### L'adresse du client survit à la redirection

C'est ce qui compte pour le garde et pour la trace, et cela se vérifie dans
l'en-tête déposé :

```
Received: from client.essai.test ([10.99.0.2])
	by mail.essai.test with ESMTPS;
```

`redirect` change la DESTINATION, jamais la source.

### Les sept redirections, et deux qui sont récentes

Le 143 et le 995 ont été ajoutés le 2026-09-06 : avant cette date, le 995
n'était pas servable du tout, et le 143 ne pouvait pas l'être en même temps que
le 993. Chaque protocole porte désormais une LISTE d'écoutes, et chacune garde
son mode — d'où `--listen-imap` ET `--listen-imaps`, `--listen-pop3` ET
`--listen-pop3s` dans la commande ci-dessus.

### N'ajoutez PAS de chaîne `output`

Un port redirigé n'est joignable que **depuis l'extérieur**. Depuis la machine
elle-même, `127.0.0.1:25` ET son adresse publique sur le 25 sont refusés : le
trafic local ne passe pas par `prerouting`. Un contrôle local doit donc viser
le port haut — `127.0.0.1:2525`.

La correction qui vient à l'esprit est une chaîne `output`. **Elle est un
piège**, et voici la mesure. Avant :

```
srv → 10.99.0.2:25   '220 MTA-EXTERIEUR'
```

après avoir ajouté `chain output { type nat hook output priority dstnat; }`
avec `tcp dport 25 redirect to :2525` :

```
srv → 127.0.0.1:25   '220 mail.essai.test ESMTP'    ← ce qu'on voulait
srv → 10.99.0.2:25   '220 mail.essai.test ESMTP'    ← le MTA extérieur a disparu
```

La règle ne distingue pas « le 25 de cette machine » du « 25 de n'importe qui » :
**toute** connexion locale vers un port 25, où qu'il soit, revient au serveur
lui-même. Une sonde qui croit interroger un MTA distant s'interroge elle-même,
et n'a aucun moyen de s'en apercevoir.

---

## 7. L'unité systemd

**Elle est écrite par `scripts/installer.sh`**, et la voici telle qu'il la pose.
Les deux textes sont identiques, et c'est le script qui fait foi : deux copies
d'un même fichier finissent par diverger, et celle qui TOURNE doit gagner.

```ini
[Unit]
Description=air-mail-server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=air-mail
Group=air-mail
ExecStart=/usr/local/bin/air-mail-server --config /var/lib/air-mail/air-mail.conf
Restart=on-failure
RestartSec=5s

# Le serveur pose déjà 0077 lui-même ; le redire ici couvre ce qui serait
# créé avant qu'il n'ait la main.
UMask=0077

# Ce serveur n'a besoin d'aucun privilège : il refuse même de démarrer en root.
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

ReadWritePaths=/var/lib/air-mail
# SI LE MAGASIN DE COURRIER EST AILLEURS, IL FAUT L'AJOUTER ICI — ou dans un
# drop-in /etc/systemd/system/air-mail-server.service.d/*.conf. Sans cela,
# ProtectSystem=strict le rend illisible et le serveur refuse de démarrer :
# « boîte de … : Read-only file system ». Trouvé le 2026-09-22, au démarrage
# de la bascule de narro.ch, Postfix déjà arrêté : le serveur n'avait jamais été
# lancé PAR L'UNITÉ sur ce chemin, seulement à la main, qui n'a pas de
# cloisonnement. (Sans accent grave : ce texte traverse un heredoc du script.)

# Ce serveur n'a besoin d'AUCUNE capacité, et l'unité le DIT au noyau plutôt
# que de l'affirmer en commentaire.
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
RemoveIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid

# Les appels système d'un service ordinaire, et rien de plus.
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @obsolete
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

> **Cette unité a été éprouvée, et voici comment.** Elle a été installée telle
> qu'elle est écrite ci-dessus, avec un compte `air-mail` système, une racine en
> `0700` et les binaires sous `/usr/local/bin`. Le service démarre, sert le SMTP
> et l'IMAP sous `STARTTLS`, écrit son Maildir sous `ReadWritePaths`, et
> `systemctl` le relance après un `kill -9` — `Restart=on-failure` fait ce qu'il
> annonce. `systemd-analyze security` la note **1.5 (OK)**.
>
> **Les onze dernières directives ont été ajoutées à cette occasion**, parce que
> l'unité d'avant AFFIRMAIT en commentaire que « ce serveur n'a besoin d'aucun
> privilège » sans le faire respecter : ni capacités vidées, ni filtre d'appels
> système. Sa note était 5.6 (MEDIUM). Une intention écrite qu'aucun réglage
> n'applique n'est pas une intention.
>
> Le filtre d'appels système a été éprouvé AVEC le reste : un durcissement qui
> empêcherait le serveur de servir ne vaudrait rien. La remise, la lecture et les
> deux `STARTTLS` fonctionnent sous `@system-service`.

---

## 8. Ce qui s'ajoute ensuite

Chacune de ces fonctions est éteinte tant qu'on ne la demande pas, et le serveur
dit à chaque démarrage laquelle manque.

### SPF, DMARC — il faut un résolveur

```sh
    --resolver 127.0.0.1:53 \
    --public-suffix-list /var/lib/air-mail/public_suffix_list.dat
```

**SPF est vérifié dès qu'un résolveur est nommé.** DMARC exige les **deux** : la
liste des suffixes publics, pour savoir si deux domaines s'alignent, et le
résolveur, pour aller lire la politique. L'outil refuse une configuration qui
demanderait un travail à DMARC sans les avoir.

Ces résolveurs sont **crus sur parole** : ce serveur ne valide pas DNSSEC
lui-même, il lit le bit `AD` de la réponse. Un résolveur validant sur la machine
même est donc le bon choix — DANE en dépend entièrement.

### Émettre du courrier

```sh
    --relay --queue-spool /var/lib/air-mail/file
```

Éteinte par défaut : ce serveur reçoit, il n'émet pas. **Tout ce qui sort passe
par la file** — le relais, mais aussi les rapports DMARC et TLS —, si bien que
`--queue-spool` est exigé dès que quelque chose sort.

### Signer en DKIM

```sh
openssl genpkey -algorithm ed25519 -out /var/lib/air-mail/dkim.pem
chmod 600 /var/lib/air-mail/dkim.pem
```

puis `--dkim-selector s1 --dkim-key /var/lib/air-mail/dkim.pem`.

**Réécrire la configuration sans ces deux options ne retire pas la
signature** : sur un fichier existant qui signe, `config write` reprend le
sélecteur et le chemin du fichier et le dit ; `--no-dkim` les retire
explicitement. `config show` affiche le sélecteur et le chemin de la clé.

**Le serveur imprime au démarrage l'enregistrement à publier**, prêt à coller :

```
    s1._domainkey.example.com. IN TXT "v=DKIM1; k=ed25519; p=…"
```

Il vérifie ensuite ce qui est publié, et distingue quatre issues : conforme,
différente, absente, DNS injoignable. Une clé **différente** est la seule qui
appelle une correction immédiate — tout ce qu'on émet échoue déjà.

### L'API REST d'administration

```sh
    --listen-http 127.0.0.1:8443
```

Elle **exige un certificat** : elle porte des jetons porteurs, et un jeton qui
traverse un réseau en clair est un jeton volé. `--listen-h3` ajoute HTTP/3, et
exige `--listen-http` — `Alt-Svc`, seul moyen par lequel un client découvre un
port HTTP/3, s'annonce depuis les réponses HTTP/2.

Le secret qui scelle les jetons est **tiré du noyau** à la première écriture qui
ouvre l'API, puis repris à chaque écriture suivante. Personne n'a besoin de le
connaître, donc personne n'a à le garder.

```sh
air-mail-admin token /var/lib/air-mail/air-mail.conf --login thierry
```

Quinze minutes par défaut, douze heures au plus. **Aucun mot de passe n'ouvre
l'administration** : c'est ce qui fait qu'un compte compromis ne devient jamais
le serveur entier.

---

## 9. Vérifier que tout est en place

```sh
air-mail-admin config show /var/lib/air-mail/air-mail.conf
sudo -u air-mail air-mail-server --config /var/lib/air-mail/air-mail.conf
```

Lisez les lignes de démarrage jusqu'au bout. Elles disent, une par une, ce qui
est servi et ce qui ne l'est pas — et **ce qui manque y est écrit en clair**,
avec l'option qui le fournirait.

Pour regarder une boîte sans client :

```sh
air-mail-admin summary /var/lib/air-mail/maildir/jean
```

### Le journal : une ligne par connexion, à sa fermeture

Le serveur écrit sur la sortie d'erreur, que `systemd` verse dans `journald` :
aucune configuration de journalisation n'est à poser.

```sh
journalctl -u air-mail-server -f
journalctl -u air-mail-server --since today | grep 'AUTH PLAIN'
```

Chaque connexion servie laisse **une seule ligne, écrite quand elle se ferme** :

```
air-mail-server : SMTP 198.51.100.110 — TLS1.3 (TLS13_AES_256_GCM_SHA384), AUTH PLAIN `capteurs`, 1 message accepté, 6 commande(s), 3 s
air-mail-server : IMAP 2001:db8::42 — TLS1.2 (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384), AUTH LOGIN `contact`, session ouverte, 24 commande(s), 41 s
air-mail-server : SMTP 192.0.2.7 — EN CLAIR, sans authentification, aucun message, 2 commande(s), 0 s
air-mail-server : SMTP 192.0.2.7 — connexion interrompue : le pair n'a rien envoyé dans le délai imparti, 300 s
```

Elle porte, dans cet ordre : le protocole, **d'où vient le pair**, ce que TLS a
négocié — version ET suite —, **sous quel mécanisme il s'est authentifié** et au
nom de quel compte, ce que la connexion a produit, combien de commandes, et
combien de temps.

**Une ligne, et à la fin.** Écrire à l'ouverture ne dirait rien encore : ni ce
qui a été négocié, ni qui s'est authentifié. Il faudrait deux lignes à recoller
soi-même, et elles s'entrelaceraient, puisque le serveur sert des milliers de
connexions à la fois.

**Le mécanisme est ce qu'on vient y chercher.** `PLAIN` dit que le mot de passe
a traversé le tunnel tel quel ; `SCRAM-SHA-256` qu'il est resté chez le client ;
`SCRAM-SHA-256-PLUS` que la preuve était en plus LIÉE à ce canal TLS. Un
exploitant qui croit SCRAM posé chez tous ses clients n'apprend que là qu'un
seul d'entre eux ne le fait pas. IMAP ajoute `LOGIN` — sa commande d'origine,
qui n'est pas un mécanisme SASL —, et POP3 n'offre que `USER/PASS`.

### Le journal : une ligne par refus d'authentification de l'API (0.2.93)

**Jusqu'à 0.2.92, un `401` de l'API REST ne laissait aucune trace** : le journal
d'audit n'écrit pas pour un compte inconnu, et rien ne partait au journal du
service. Constaté en service le 2026-12-30 : une session par clef d'appareil
refusée, dont la cause — un nom de compte que l'application envoyait à tort —
ne s'est trouvée qu'en rejouant l'échange à la main.

Depuis 0.2.93, chaque `401` de l'API laisse **une ligne** — dans la limite du
plafond décrit plus bas —, sans rien changer à ce que le client reçoit (le même
`401`, avec le même corps, pour toutes les causes). Les refus d'une autre
nature (attestation refusée, appareil déjà enrôlé, clef d'enrôlement mal
formée) n'en laissent pas :

```
air-mail-server : API refus d'authentification — POST /v1/sessions, compte inconnu, appareil 3fa2b4c5d6e7, motif compte-inconnu, source 203.0.113.9
air-mail-server : API refus d'authentification — POST /v1/tokens, compte connu, appareil aucun, motif mot-de-passe-refuse, source 2001:db8::42
air-mail-server : API refus d'authentification — GET /v1/mailboxes, compte non vérifié, appareil aucun, motif jeton-expire, source 192.0.2.7
air-mail-server : API refus d'authentification — 12 refus de plus tus pour la source 192.0.2.7
```

```sh
journalctl -u air-mail-server -g "API refus d'authentification"
```

Elle porte : la **méthode** et le **gabarit** de la route (celui du catalogue,
`/v1/me/devices/{id}`, jamais le chemin reçu), si le compte nommé est **connu**,
**inconnu** ou **non vérifié**, les **douze premiers chiffres** de l'identifiant
d'appareil (`aucun`, ou `illisible` s'ils ne sont pas hexadécimaux), le
**motif**, et la **source**.

**Elle ne porte jamais** le nom de compte — connu, il est au journal d'audit ;
inconnu, c'est un texte hostile —, ni défi, ni signature, ni jeton, ni
invitation, ni corps de requête.

Les motifs, une liste fermée : `compte-inconnu`, `appareil-inconnu`, `rejeu`,
`signature-illisible`, `domaine-absent`, `ne-correspond-pas`, `adresse-refusee`,
`regles-illisibles`, `magasin`, `appareils-non-servis` (session par clef ou
appairage ; `adresse-refusee` et `regles-illisibles` aussi sur `/v1/devices`,
quand l'invitation est juste mais l'adresse non permise) ; `mot-de-passe-refuse`, `identifiants-illisibles` (`/v1/tokens`) ;
`defi-refuse`, `defi-expire`, `defi-d-un-autre-compte` (défis) ;
`enrolement-refuse` (`/v1/devices` : corps illisible **ou** invitation non
vérifiée — la session ne les distingue pas, la ligne non plus) ; `jeton-refuse`,
`jeton-expire`, `session-fermee` (jeton porteur sur toute autre route).

**Plafonné**, pour qu'un attaquant ne puisse pas inonder le journal, sur une
fenêtre **fixe** d'une minute :

- au plus **5 lignes par source** (un `/64` en IPv6, comme le videur) ;
- au plus **60 lignes en tout**, dont **20 réservées aux premières lignes**
  des sources : une source qui a déjà écrit ne peut plus écrire une fois 40
  lignes parties — douze sources bavardes ne font donc pas taire la treizième ;
- **256 sources suivies**, sans allocation. Une table pleine n'empêche pas une
  source neuve d'écrire : elle prend sur ce qui reste des 60 lignes.

Chaque refus tu est compté, et le compte se dit à la ligne suivante qui
s'écrit — « *n* refus de plus tus ». Une ligne de refus peut donc être précédée
de deux lignes de compte : **jusqu'à 180 lignes par minute**, et le double sur
deux fenêtres à cheval, puisque la fenêtre est fixe.

**Ce que le plafond ne garantit pas** : un pair qui tient au moins 60 sources
(des `/64` d'un même `/56`, des adresses IPv4 distinctes) épuise les 60 lignes,
réserve comprise ; les autres refus de la minute ne se disent alors que par
leur nombre. Et une source qui se tait pour de bon garde son compte jusqu'à
son retour, ou jusqu'à ce qu'une autre prenne sa place dans la table, qui le
verse alors au compte global.

### Le journal : une ligne par écart de protocole HTTP/2 (0.2.94)

**Jusqu'à 0.2.93, une connexion de l'API pouvait se fermer sans un mot.** Le
2027-01-01, Air Courrier a envoyé d'un coup, sur une connexion neuve, les
`POST /v1/sessions/challenge` de plusieurs comptes. Le serveur annonçait un
seul flux à la fois mais en acceptait cent vingt-huit, ne décodait le bloc
d'en-têtes d'une requête qu'à la fin de son corps, et laissait sans décodage les
blocs qu'un flux suivant écrasait. La table HPACK se décalait, la requête
servie partait en `RST_STREAM PROTOCOL_ERROR`, et la connexion se fermait —
sans qu'aucune ligne ne parte au journal.

Depuis 0.2.94, la limite annoncée se tient : un flux de trop reçoit
`RST_STREAM REFUSED_STREAM`, ce qui promet au client qu'il peut réémettre sans
risque (§8.7 de RFC 9113) ; son bloc d'en-têtes est quand même décodé, à son
rang ; son corps est ignoré en comptant pour la fenêtre de la connexion. Une
requête malformée n'annule plus que son flux, et la connexion continue. Chacun
de ces écarts laisse **une ligne**, comme la fermeture d'une connexion par
`GOAWAY` :

```
air-mail-server : API HTTP/2 — flux 3 refusé (RST_STREAM RefusedStream) : 1 flux de front annoncé(s), et le client peut réémettre sans risque (§8.7), source 203.0.113.9
air-mail-server : API HTTP/2 — flux 7 annulé (RST_STREAM ProtocolError) : la liste d'en-têtes ne fait pas une requête (flux, ProtocolError) ; la connexion continue, source 2001:db8::42
air-mail-server : API HTTP/2 — connexion fermée (GOAWAY CompressionError) : un index HPACK qui ne désigne rien (connexion, CompressionError), source 192.0.2.7
```

```sh
journalctl -u air-mail-server -g "API HTTP/2"
```

Elle ne porte que des **valeurs fermées** : le numéro du flux, le code de §7
envoyé, la cause (une liste fermée), et la source. **Jamais** un chemin, un
en-tête, un jeton ni un corps. Le compte n'y figure pas : à cet étage, aucun
en-tête n'a encore été lu.

**Plafonné comme les refus d'authentification** (5 lignes par source et 60 en
tout par minute, « *n* écart(s) de plus tus » ensuite), mais **sur un plafond
à part** : un client qui voit trois flux refusés à chaque connexion ne fait pas
taire les refus d'authentification de la même source.

Un client qui ouvre plusieurs flux de front avant d'avoir lu les réglages du
serveur en verra donc refuser tous sauf un à chaque connexion neuve, et ces
lignes sont **attendues** : c'est la réémission qui compte. Servir ces flux de
front plutôt que les refuser est une suite possible, pas encore faite.

### Le journal : une ligne par remise sortante, réussie ou non (0.2.77)

**Jusqu'à 0.2.76, une remise sortante ne laissait aucune trace.** Un message
soumis puis remis par un relais laissait la ligne de session « 1 message
accepté », et rien d'autre : ni succès, ni code, ni hôte. Constaté en
production le 2026-12-17, sur une remise par `smtp.resend.com:465`.

Depuis 0.2.77, la file écrit **une ligne par destinataire et par essai**, au
moment où l'issue est connue, que la remise réussisse ou non. Cela vaut pour le
premier essai comme pour les réessais, par le relais de sortie comme en direct
au `MX` :

```
air-mail-server : REMISE 19b2c4e1a-5f3a2c essai 1, destinataire 1/1 @ailleurs.test — relais smtp.resend.com [192.0.2.10:465], TLS1.3 (TLS13_AES_256_GCM_SHA384), DANE et MTA-STS sans objet (relais), code 250, remis, 412 ms
air-mail-server : REMISE 19b2c4e1a-5f3a2d essai 1, destinataire 1/2 @eux.test — MX mx.eux.test [192.0.2.25:25], TLS1.3 (TLS13_AES_128_GCM_SHA256), DANE valide, code 250, remis, 238 ms
air-mail-server : REMISE 19b2c4e1a-5f3a2d essai 1, destinataire 2/2 @eux.test — MX mx.eux.test [192.0.2.25:25], TLS1.3 (TLS13_AES_128_GCM_SHA256), DANE valide, code 550 5.1.1, refusé (définitif), 97 ms
air-mail-server : REMISE 19b2c4e1a-5f3a2e essai 3, destinataire 1/1 @loin.test — MX mx2.loin.test [192.0.2.40:25] (2 candidats), sans connexion, ni DANE ni MTA-STS, sans code, injoignable (ajourné), 10004 ms
```

Elle porte, dans cet ordre : l'**identifiant de l'entrée de file** (le nom de
son enveloppe dans le dossier de la file), le **numéro de l'essai**, le **rang
du destinataire** dans l'enveloppe et son **domaine**, la **voie** (`relais` ou
`MX`) avec l'**hôte joint** et son adresse, la **version TLS** et la suite, ce
que **DANE ou MTA-STS** a donné (`DANE valide`, `DANE en échec`, `DANE en panne
(dnssec-invalid)`, `MTA-STS valide`, `MTA-STS : hôte hors politique`…), le
**code SMTP**, l'**issue**, et la **durée**, résolution DNS comprise.

- **Quand la tournée essaie plusieurs hôtes**, la ligne nomme celui dont
  l'issue a été retenue (à issue égale, le dernier essayé), et `(N candidats)`
  dit combien la tournée en a comptés **en tout** — hôtes écartés sans
  connexion compris. Un `MX1` qui refuse de chiffrer suivi d'un `MX2`
  injoignable donne une ligne qui nomme `MX1`, avec `(2 candidats)`.
- **Le code n'est écrit que s'il est le résultat** : celui de la réponse finale
  pour une remise, celui du refus pour un refus, ou le dernier code `4yz`/`5yz`
  lu (un `535` à `AUTH`, par exemple). Un `220` suivi d'une poignée de main
  ratée n'est pas un résultat, et la ligne dit alors `sans code`.

**Ce que la ligne ne porte pas**, et c'est la règle ci-dessous :

- **ni l'expéditeur ni la partie locale du destinataire.** Le domaine suffit à
  dire où l'on remettait (il se lit d'ailleurs dans le nom du `MX`), et le rang
  distingue deux destinataires d'un même message ;
- **ni l'objet, ni le corps, ni le texte de la réponse du pair.** Ce texte cite
  souvent l'adresse refusée (`<marie@…>: user unknown`) : le code et l'état
  étendu disent la cause sans la recopier ;
- **et les noms venus du DNS sont assainis** : un `MX` qui porterait un retour à
  la ligne ne fabrique pas de fausse ligne.

**Ce qu'elle ne relie pas encore** : l'identifiant de file n'apparaît pas dans la
ligne de la session qui a accepté le message. Les deux se rapprochent par
l'heure, pas par un identifiant commun.

### Une soumission authentifiée n'est pas du courrier entrant

SPF, DKIM et DMARC répondent à une question : **ce message vient-il bien de qui
il prétend ?** Elle ne se pose que pour un inconnu. Quand le pair s'est
authentifié, ce serveur n'est pas le destinataire du message — il en est
l'ORIGINE, et il sait déjà qui parle.

Le serveur ne les évalue donc plus sur une soumission authentifiée. Il écrit à
la place ce qu'il a réellement vérifié, et au nom de qui (RFC 8601 §2.7.4) :

```
Authentication-Results: mail.example.org;
	auth=pass smtp.auth=alertes@example.org
	(......)
```

Depuis la 0.2.80, `smtp.auth` est **l'adresse du `From:`**, si elle appartient au
compte authentifié, écrite comme dans sa configuration — et non plus le nom du
compte, que seul le registre donne (`deposant`). Un message envoyé au nom d'un
autre compte, par délégation, porte `auth=pass` seul. Par l'API, où personne ne
s'authentifie en SMTP, l'en-tête dit `none`. Les points entre parenthèses sont un
commentaire : il remplit la place réservée avant que le message n'arrive.

**Ne vous fiez qu'au premier `Authentication-Results` d'un message**, celui que ce
serveur écrit. Une soumission n'en porte pas d'autre ; un message entrant garde,
plus bas, ceux qu'il avait.

**Pourquoi ce n'est pas un affaiblissement.** Ce qui empêche un compte
d'usurper une autre adresse n'est pas DMARC : c'est la règle « un compte
n'écrit qu'en son nom », que la remise vérifie sur chaque soumission
authentifiée et qui, elle, n'a pas bougé. Un `From:` qui n'appartient pas au
compte est refusé, et l'incident nommé. Depuis la 0.2.79, une soumission doit
porter **un seul** `From:`, avec une seule adresse, et un en-tête d'au plus
256 Kio ; `Sender:` et `Resent-*` sont transmis sans contrôle (`Resent-Bcc:`,
comme `Bcc:`, est retiré). Un nom d'affichage
qui contient une arobase se met entre guillemets
(`"jean@d.test (bureau)" <jean@d.test>`), sauf s'il est l'adresse elle-même.

**Ce que cela corrige.** Une passerelle qui se présente en `HELO 127.0.0.1` —
ce qu'on lui accorde — n'a rien d'aligné en SPF et n'est pas signée à la
soumission : elle recevait `dmarc=fail`, c'est-à-dire un verdict d'usurpation
contre un client qui venait de prouver son identité. Sans dossier de
quarantaine configuré, rien n'était écarté ; avec, ses alertes auraient été
mises de côté en silence.

### Ce qu'une soumission dépose ici est signé

**Depuis la 0.2.5, une soumission authentifiée est signée en DKIM même quand
elle ne sort pas.** Jusque-là, seul ce qui partait en file l'était : un message
déposé dans une boîte d'ici n'était signé par personne, et rien ne permettait
d'établir qu'il venait de nous si on l'exportait ou le faisait suivre.

```
DKIM-Signature: v=1; a=ed25519-sha256; d=narro.ch; s=ams202609; ...
Authentication-Results: mail.example.org;
	auth=pass smtp.auth=alertes@example.org
	(......)
```

**Rien n'est rassemblé en mémoire pour autant** (C3) : le condensat du corps se
calcule au fil de l'eau pendant qu'il part vers le disque, et seul l'en-tête —
borné — est retenu. La place des deux en-têtes est réservée avant le premier
octet, comme elle l'était déjà pour l'`Authentication-Results` seul.

**On ne signe que pour un domaine dont on tient la zone.** Une signature pour
un domaine qui n'est pas le nôtre échoue partout, et son échec se lit dans les
rapports DMARC du domaine usurpé : c'est pire que pas de signature. Et un
message qu'on ne sait pas signer **part quand même** — refuser serait punir le
déposant d'une faute qui n'est pas la sienne.

#### Ce que le journal ne porte pas, et c'est délibéré

- **Aucun secret** : ni mot de passe, ni preuve SCRAM, ni octets de liaison. Le
  mécanisme se nomme ; ce qu'il a transporté, non.
- **Aucune adresse d'enveloppe, aucun objet de message.** Un journal
  d'exploitation dit QUI s'est connecté et CE QU'IL A OBTENU. Le laisser devenir
  une copie du courrier ferait des sauvegardes de `journald` un second magasin
  de messages que personne n'a décidé.
- **Rien que le pair ait écrit**, à trois exceptions, toutes filtrées à
  l'ASCII imprimable — un octet de contrôle y couperait la ligne en deux, et une
  fausse ligne se lit comme une vraie :
  - le nom du compte, et seulement APRÈS que la politique l'a reconnu et
    canonisé ;
  - le **domaine** du destinataire d'une remise sortante (0.2.77), écrit par le
    déposant — le domaine seul, jamais l'adresse ;
  - le **nom du `MX`** joint (0.2.77), qui vient du DNS, donc d'un tiers.
- **Rien d'un pair banni.** Il n'a rien reçu, pas même une bannière ; consigner
  chacune de ses tentatives donnerait à qui frappe le moyen de remplir le disque
  de celui qui l'a banni.

---

## Ce que ce document ne couvre pas

- **L'interopérabilité a été éprouvée contre Postfix, Exim et OpenSMTPD**, dans
  les deux sens et sous `STARTTLS` de part et d'autre : ils remettent chez nous, nous
  remettons chez eux, la signature DKIM arrive intacte et un message de plusieurs
  centaines de kibioctets revient identique octet pour octet. Les deux n'ont pas
  emprunté le même chemin — Postfix envoie `DATA`, Exim prend `BDAT` —, et leurs
  conversations sont désormais rejouées par les essais, sans qu'aucun des deux
  n'ait à être installé.

  **Ce que cela ne dit pas** : aucun service commercial n'a été confronté, ni un
  envoi en masse. Et la première remise de production reste à faire.
- **La table `nftables` du §6 a été éprouvée**, dans deux espaces de noms réseau,
  et le §6 dit ce qui en est sorti. Ce qui n'a PAS été éprouvé : la même table
  sur une machine qui porte déjà d'autres règles, où l'ordre des priorités
  compte.
- **Les six ports se servent ensemble** depuis le 2026-09-06 : 25, 587 et 465 en
  SMTP, 143 et 993 en IMAP, 110 et 995 en POP3. Chaque écoute porte son mode.
- **Il n'y a pas de PAQUET** — ni `.deb`, ni `.rpm`. Il y a un script
  d'installation, `scripts/installer.sh`, qui tourne à chaque poussée dans un
  arbre jetable. Ce qu'un paquet ferait de plus : les dépendances, la mise à
  jour, la désinstallation.
- **La durée de vie des jetons ne se règle pas** : quinze minutes par défaut,
  douze heures au plus, gravées dans le code.
