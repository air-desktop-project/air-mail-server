# ARC (RFC 8617) — feuille de route

Rédigée le 2026-10-07, après avoir constaté qu'air-mail-server **n'implémente
pas ARC** : ni vérification, ni scellement, ni option. La seule chose qu'il en
fait est de noter au registre de réception si des en-têtes ARC étaient
*présents* — un booléen, `registre.rs:1421`, sans rien en conclure. RFC 8617
n'est pas dans le tableau des RFC du README, là où 8461, 8463 et 8601 le sont.

---

## Le problème qu'ARC résout

SPF et DKIM survivent mal au **transit**. Quand un message est réexpédié —
redirection d'adresse, liste de diffusion — l'intermédiaire casse les deux :

- **SPF** compare l'IP émettrice au domaine de l'enveloppe. L'intermédiaire
  émet depuis SA machine : l'échec est mécanique.
- **DKIM** signe des en-têtes et le corps. L'intermédiaire ajoute souvent une
  étiquette au `Subject`, un pied de page, ou réécrit le MIME : la signature ne
  vérifie plus.

DMARC exigeant qu'au moins l'un des deux passe **et** soit aligné, le receveur
final voit un `dmarc=fail` sur un message légitime, authentifié à son premier
saut. En `p=reject`, il le jette.

ARC fait consigner à chaque intermédiaire **ce qu'il a lui-même constaté** à
l'entrée, et le scelle. Trois en-têtes par saut, numérotés `i=1`, `i=2`… :

| En-tête | Ce qu'il porte |
|---|---|
| `ARC-Authentication-Results` | les résultats SPF/DKIM/DMARC tels que CE saut les a vus |
| `ARC-Message-Signature` | une signature du message, à la manière de DKIM |
| `ARC-Seal` | une signature de LA CHAÎNE, enchaînée aux instances précédentes |

Le receveur final valide la chaîne et obtient un `cv=` : `none`, `pass` ou
`fail`. Avec `cv=pass`, il peut lire dans l'instance `i=1` que SPF et DKIM
passaient AVANT le transit, et accepter malgré son propre `dmarc=fail`.

### Ce qu'ARC n'apporte pas, et qu'on oublie toujours

**AUCUNE AUTORITÉ.** Une chaîne valide prouve que personne ne l'a altérée —
pas que le scelleur est honnête. Honorer un ARC est une **décision de confiance
locale** envers l'intermédiaire qui a scellé. Sans liste de scelleurs de
confiance, la vérification ne sert à rien : c'est la décision d'exploitation,
et non la cryptographie, qui est le cœur du sujet.

---

## Phase 0 — mesurer avant de construire — **FAITE le 2026-10-07**

Aucun code. Trois gestes, dont le troisième décide de tout le reste.

### Ce qui a été fait

| Geste | Sur les deux serveurs |
|---|---|
| `--dmarc-quarantine-folder Junk` | un `p=quarantine` est MIS DE CÔTÉ au lieu d'être remis en boîte de réception |
| `--dmarc-report-dir .../rapports-dmarc` | les rapports agrégés se composent et se **déposent** |
| relevé du registre | le compte de départ, ci-dessous |

**`--dmarc-quarantine-folder` ÉTAIT DÉJÀ IMPLÉMENTÉ** : option analysée
(`ams-admin-options/src/lib.rs:1566`), portée par la configuration, câblée dans
la remise (`delivery.rs:1105`, `avec_quarantaine`), et éprouvée. La première
version de cette feuille de route le donnait à écrire — c'était faux, et vérifié
avant d'écrire une ligne de code. Il n'y avait qu'à le configurer.

La quarantaine **ne dépend pas de `--dmarc enforce`** : elle agit en `observe`,
ce qui est exactement ce qu'on veut ici — voir sans perdre.

Les rapports sont **déposés, pas remis** (`--dmarc-send` non posé) : composer un
rapport est une mesure, l'envoyer est un engagement envers les autres domaines.
C'est une décision à part.

### Le relevé de départ

Compté par `air-mail-admin registre cherche … | python3 docs/arc/mesure-arc.py` :

```
narro.ch          messages consignés 6   ARC 1   échec DMARC 0   ARC+échec 0
air-desktop.org   messages consignés 6   ARC 1   échec DMARC 0   ARC+échec 0
```

Les registres sont **jeunes** — posés les 2026-10-06 et 07 —, le relevé ne vaut
donc rien encore. L'unique message portant ARC est, dans les deux cas, celui
envoyé depuis Gmail pour éprouver la chaîne d'en-têtes.

### Comment relever la mesure

Depuis le Mac, dans ce dépôt. Le script lit l'entrée standard, les registres
vivent sur les serveurs :

```sh
# premier serveur (mx1)
ssh mx1 'sudo air-mail-admin registre cherche \
  /var/lib/air-mail/air-mail.conf --limit 100000' \
  | python3 docs/arc/mesure-arc.py

# second serveur (mx2)
ssh mx2 \
  'sudo -u air-mail air-mail-admin registre cherche \
   /var/lib/air-mail/air-mail.conf --limit 100000' \
  | python3 docs/arc/mesure-arc.py
```

**EN LECTURE SEULE** : `registre cherche` ne touche à rien, et le script ne fait
que compter.

### Le relevé part tout seul — un timer sur chaque serveur

Les deux serveurs portent `ams-releve-arc.timer`, posé le 2026-10-07 :
`OnCalendar=*-*-07 08:00:00`, `Persistent=true` — un relevé le 7 de chaque
mois, rattrapé si la machine dormait. Il lance `/usr/local/bin/ams-releve-arc`,
qui compte le registre et **remet le compte rendu dans la boîte locale** de
`releve`. Le premier arrive donc le 2026-11-07, sans rien à faire.

Le service est en `oneshot`, `ProtectSystem=strict`, `ProtectHome=yes`, et ne
voit du système que `/var/lib/air-mail` et son secret, **en lecture seule**.

Les trois fichiers sont ici, à côté de ce document : `ams-releve-arc`,
`ams-releve-arc.service` et `ams-releve-arc.timer`. **La copie versée est celle
du premier serveur, neutralisée** : son `ExecStart` porte des arguments fictifs (example.org) — configuration,
domaine, adresse de destination, compte, fichier du secret —, et sur un autre
serveur ce sont ces cinq arguments qu'il faut changer, rien d'autre. Le secret
n'est jamais dans l'unité : seulement son chemin.

Quatre choses ont dû être apprises en le posant, et elles valent pour tout
programme local qui veut déposer du courrier sur ces machines :

| Ce qui cassait | Pourquoi | Ce qu'il faut faire |
|---|---|---|
| `Connection refused` sur le 25 | la redirection `nftables` vit dans `prerouting`, qui ne voit QUE ce qui vient du dehors ; un paquet né sur la machine passe par `output` | viser le port d'écoute réel, **2525** |
| `554 5.6.0 Bare CR or LF in message data` | les en-têtes portaient des CRLF, le corps venait d'une chaîne Python et avait des fins de ligne nues | normaliser **tout** le message en CRLF (RFC 5321 §2.3.8) |
| `FileNotFoundError` sur le secret | `ProtectHome=yes` cache `/root` au service | le secret va dans `/etc/air-mail/`, pas dans `/root` |
| le MX de narro.ch en boucle de redémarrage, 20 h plus tard | le répertoire `/etc/air-mail` créé en `0700 root:root` pour y poser ce secret — voir ci-dessous | `chmod 0755 /etc/air-mail` ; les secrets se protègent par LEUR mode, pas par celui du répertoire |
| `535 Authentication credentials invalid` | voir ci-dessous — et c'est le piège qui coûte le plus cher |

### LE RÉPERTOIRE DU SECRET A COUPÉ LE COURRIER DE narro.ch

Poser le secret dans `/etc/air-mail/` a créé ce répertoire en **`0700
root:root`**. Or il en contenait déjà un autre : **`scram.key`**, la clé de
scellement du magasin SCRAM, que le serveur lit au démarrage. Le compte
`air-mail` ne pouvait plus **traverser** le répertoire.

**RIEN NE S'EST VU PENDANT VINGT HEURES.** Le serveur tournait : il avait lu la
clé à son démarrage précédent, et un processus vivant ne relit pas ses
fichiers. Le prochain redémarrage était une bombe armée, et c'est la pose de la
0.2.53, le lendemain matin, qui l'a déclenchée :

```
air-mail-server : clé SCRAM `/etc/air-mail/scram.key` : Permission denied (os error 13)
air-mail-server.service: Scheduled restart job, restart counter is at 421.
```

Quatre cent vingt et un redémarrages, et le courrier de `narro.ch` coupé —
IMAP, SMTP et la soumission. Le correctif tient en un mot : `chmod 0755
/etc/air-mail`. **Un secret se protège par SON mode** — `scram.key` est en
`0600 air-mail`, `releve-arc.secret` en `0600 root` —, jamais par celui du
répertoire qui le porte, car ce répertoire est partagé.

### ET LA VÉRIFICATION DE POSE N'A RIEN VU NON PLUS

Le script de pose a annoncé « service : active, 4 ports, idem » cinq secondes
après le `dpkg -i`. Les deux mesures étaient fausses, et pour une raison qui
vaut pour **toute** vérification de déploiement sur ce serveur :

**L'UNITÉ EST EN `Type=simple`.** systemd déclare le service `active` dès que le
processus est *lancé*, sans attendre aucun signal de disponibilité. Un serveur
qui démarre, annonce tout son journal, puis meurt sur la dernière ligne, est
`active` le temps de mourir — et l'écouteur qu'il a ouvert répond encore quand
on compte les ports.

Ce qui prouve qu'un MX est en service est **une connexion authentifiée de bout
en bout**, répétée après un délai :

```sh
# IMAPS, et la boîte s'ouvre vraiment
python3 - <<'FIN'
import imaplib, ssl
m = imaplib.IMAP4_SSL("mail.narro.ch", 993, ssl_context=ssl.create_default_context())
m.login("<compte>", "<secret>")
print(m.select("INBOX", readonly=True))
m.logout()
FIN
```

**Et un `systemctl show … -p NRestarts`** : un compteur qui grimpe dit la boucle
que `is-active` cache.

### LE PIÈGE DU MAGASIN DE MOTS DE PASSE APPLICATIFS

`air-mail-admin app-password add` **crée le magasin s'il n'existe pas**, et le
crée au nom de qui lance la commande. Lancé en `root`, le fichier naît
`root:root 0600` — et le serveur, qui tourne en `air-mail`, **ne peut plus le
lire**. Il ne dit rien : il répond `535 … credentials invalid` à chaque mot de
passe applicatif, exactement comme si le secret était faux. Le mot de passe
principal du compte, lui, continue de marcher — ce qui achève d'égarer.

```sh
# TOUJOURS, et pas seulement la première fois :
sudo -u air-mail air-mail-admin app-password add /var/lib/air-mail/applicatifs.bin \
  --accounts /var/lib/air-mail/comptes.bin --login <compte> --name <appareil>
```

Et pour s'en assurer : `stat -c '%U:%G' /var/lib/air-mail/applicatifs.bin` doit
dire `air-mail:air-mail`. **C'est le même geste pour un téléphone** : un secret
posé en `root` rend muette toute la messagerie de l'appareil.

### Pourquoi le relevé s'authentifie

La première version déposait sans s'authentifier sur la boucle locale. Sur
narro.ch, `p=quarantine` : `spf=fail`, `dmarc=fail`, et le relevé est parti au
`.Junk` — la quarantaine que la phase 0 venait de configurer a fonctionné sur
le premier message qui lui a été soumis, le sien. Le relevé s'authentifie donc
désormais par un mot de passe applicatif `releve-arc`, et arrive en boîte de
réception sur les deux serveurs.

Sur air-desktop, cela a demandé d'**ajouter `--app-passwords`** à la
configuration, qui n'en avait aucun — une réécriture complète de plus, menée
selon la procédure du bas de ce document, et dont le `diff` n'a bien montré que
cette ligne.

### LA PORTE DE DÉCISION

**À relire dans un mois.** La colonne qui décide est `ARC + échec DMARC` : c'est
le courrier qu'ARC sauverait, et rien d'autre.

- proche de zéro → **ne pas construire**. Le chantier n'achèterait rien.
- non négligeable → les phases 1 à 3 valent leur prix, et le chiffre dit
  combien.

---

## Phase 1 — `ams-arc`, vérification seule, bibliothèque pure

Une crate **feuille** : ni entrée-sortie, ni horloge, ni réseau — C1, que
`scripts/check-etages.sh` vérifie. Même étage qu'`ams-dkim` et `ams-dmarc`.

Ce qu'elle fait :

- lire les trois en-têtes et reconstruire les instances `i=1..N` ;
- tenir les règles structurelles de RFC 8617 : numérotation **contiguë**, 50
  instances au plus, `cv=none` obligatoire en `i=1` et `cv=pass` ensuite ;
- valider l'`ARC-Message-Signature` — un DKIM déguisé — et l'`ARC-Seal`, qui
  signe la chaîne ;
- rendre un verdict : le `cv`, les instances, et **le domaine de chaque
  scelleur** — c'est lui dont la phase 3 aura besoin.

### Ce qui se réutilise d'`ams-dkim`, et c'est beaucoup

`crates/ams-dkim/src/` porte déjà `canonical` (relaxed/simple), `body`
(condensat du corps), `key` (RSA et Ed25519), `signature` et `tag` (analyse des
couples), `base64`. 2 501 lignes qui couvrent la cryptographie ; ARC n'ajoute
que la logique de chaîne.

### Les portes du dépôt à franchir

| Porte | Ce qu'elle exige |
|---|---|
| `check-couverture.sh` | **100 %** (C2) |
| `check-fuzz.sh` | une cible de fuzz — un analyseur d'en-têtes venus du réseau en exige une |
| `check-sans-c.sh` | cryptographie **Rust pure**, comme `ams-dkim` |
| `check-etages.sh` | la crate reste une feuille |
| README | RFC 8617 ajoutée au tableau des RFC |

**Livrable seul**, sans aucun changement de comportement du serveur.

---

## Phase 2 — `arc=` dans `Authentication-Results`

Câblage dans la boucle de réception, après SPF et DKIM. Le serveur **constate**
sans rien changer à ses décisions.

### Le risque principal, et il est documenté dans le code

L'en-tête `Authentication-Results` occupe une place **réservée à l'octet** :
`connection.rs:1037` réserve, `connection.rs:1725` écrit. Le commentaire
prévient — « *un octet de trop écraserait le premier en-tête du pair, un de
moins laisserait un trou au milieu du message* ». Ajouter `arc=` oblige à faire
grandir la réservation **et** à la garder exacte.

**C'est là que ça casse, pas dans la cryptographie.**

### Le second point

Le registre passe de `arc: bool` à un verdict. C'est un **changement de format
du registre**, qui est scellé et chaîné : la compatibilité de relecture doit
être traitée explicitement, sans quoi `registre verifie` refusera les fichiers
d'avant.

---

## Phase 3 — la confiance, et l'effet sur DMARC

Le cœur du sujet, et ce n'est pas de la cryptographie.

- une option **`--arc-trusted-sealer <domaine>`**, répétable. **Sans elle, ARC
  ne change rien** — ce doit être le défaut, puisqu'une chaîne valide ne prouve
  pas que le scelleur est honnête ;
- dans `ams-dmarc::evaluate` : un rattrapage **seulement si** DMARC échoue,
  `cv=pass`, le scelleur le plus externe est dans la liste, **et** l'instance
  `i=1` montre un passage aligné ;
- le rattrapage se **consigne** — registre et `Authentication-Results` —, sinon
  le serveur accepterait du courrier sans trace de pourquoi.

C'est à ce moment-là, et pas avant, que `--dmarc enforce` devient tenable sans
sacrifier le courrier réexpédié.

> **Correction (0.2.86).** La phrase ci-dessus disait :
> « C'est à ce moment-là, et pas avant, que `--dmarc enforce` devient tenable
> sans sacrifier le courrier réexpédié. »
>
> `--dmarc enforce` est devenu le défaut AVANT ARC. Ce qui a décidé : en
> observation, une usurpation pure (`dmarc=fail` sous `p=reject; sp=reject`,
> sans DKIM, SPF `softfail`) est remise à la boîte qu'elle vise, alors que le
> domaine a demandé son rejet. Le raisonnement ci-dessus supposait un courrier
> réexpédié en échec assez fréquent pour peser plus lourd que ces usurpations ;
> les alias de ce serveur remettent en local, et le relevé (`ams-releve-arc`)
> dira si ce courrier existe.
>
> **Ce qui reste vrai** : une redirection d'un tiers vers une boîte d'ici, qui
> casserait DKIM sous un `From:` en `p=reject`, sera refusée tant que la
> phase 3 n'existe pas. Le relevé mensuel (`ams-releve-arc`) compte
> `arc_et_fail` ; c'est ce chiffre qui dira s'il faut la faire.

> **Mise à jour (phases 1 à 3, proposées).** La phrase « sera refusée tant que
> la phase 3 n'existe pas » est le motif du chantier : avec `enforce` appliqué,
> ce refus n'est plus hypothétique. Les phases 1 à 3 sont construites ensemble,
> sans attendre que le chiffre `arc_et_fail` décide : la crate `ams-arc`, le
> `arc=` d'`Authentication-Results`, la case `arc` du registre, et le
> rattrapage pour les seuls scelleurs nommés par `--arc-trusted-sealer` —
> liste **vide par défaut**, qui ne change alors aucune décision. Ce qui est
> fait, ce qui ne l'est pas et ce qui reste à trancher :
> [`specification.md`](specification.md).

---

## Phase 4 — sceller en réexpédition — **probablement jamais**

N'a d'intérêt que si ces serveurs réexpédient le courrier d'autrui : liste de
diffusion, alias vers un domaine tiers. Ce n'est pas le cas : les alias
remettent en local, et la sortie passe par Resend.

Réutiliserait la clé DKIM, ou une `--arc-key`/`--arc-selector` dédiée. Au plan
pour la complétude, avec l'avis franc qu'il ne faut pas la faire.

---

## Ce que la phase 0 a appris sur la réécriture d'une configuration

Deux pièges rencontrés en modifiant celle du premier serveur, qui valent pour **toute**
modification future. `config write` remplace le fichier ENTIER : il faut donc
reproduire tout le jeu d'options, et deux choses ne se voient pas dans un
`config show`.

1. **LE MOT DE PASSE DU RELAIS N'EST PAS AFFICHÉ.** Une candidate écrite avec un
   secret vide donne un `diff` parfaitement propre — et casserait l'émission en
   silence. Il se vérifie à part, par l'empreinte de ce que porte la
   configuration binaire.
2. **LE SECRET DE SCELLEMENT EST TIRÉ À NEUF SUR UN FICHIER NEUF.** Tous les
   jetons d'API en cours cesseraient de valoir. On écrit donc **sur une copie de
   la configuration vivante**, que `config write` reprend — il le dit :
   « *secret REPRIS du fichier existant* ».

La procédure sûre, et c'est celle qui a été suivie :

```
config show (vivante)            -> référence
cp vivante -> candidate           # pour que le scellement soit REPRIS
config write candidate …          # tout le jeu d'options, plus le nouveau
config show candidate | diff      # ne doit montrer QUE ce qu'on ajoute
empreinte du secret de relais     # identique des deux côtés
puis, seulement alors : bascule, redémarrage, et retour arrière si échec
```

Et la commande de référence du manuel de bascule (§0.4 — documentation d'exploitation privée, hors de ce dépôt), **était
périmée** : le serveur a gagné depuis SCRAM, appareils, délégations, brouillons,
registre et audit. Une commande de manuel vieillit sans prévenir — c'est
précisément ce que le script de répétition de la configuration existe pour attraper, et il
n'attrape que ce que le manuel prétend, pas ce que la production porte.

---

## Résumé pour décider

Le chantier utile est **1 à 3**, et son déclencheur n'est pas ARC : c'est la
décision de passer DMARC en `enforce`. Tant que les deux serveurs sont en
`observe`, aucun courrier légitime n'est perdu, et ARC n'achète rien.

La phase 0 est faite, et son relevé part tout seul le 7 de chaque mois. Elle
rendra son premier chiffre le 2026-11-07.
