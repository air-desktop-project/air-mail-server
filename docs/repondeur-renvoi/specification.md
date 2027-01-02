# Le répondeur d'absence et le renvoi — ce qu'air-mail-server fait d'un message reçu, au nom d'un compte

**Statut : RATIFIÉ le 2026-12-29** (questions QRR-1 à 18 ratifiées selon les recommandations ; proposition du 2026-12-29), livrée en 0.2.89 selon les
recommandations du §11. Les points marqués **QRR-n** sont des choix à
ratifier ; chacun porte une recommandation, et c'est elle que le code suit
tant qu'elle n'est pas tranchée autrement.

Ce document couvre deux fonctions qu'un compte règle lui-même, par l'API :

1. **le répondeur d'absence** — une réponse automatique, une fois par
   correspondant et par période ;
2. **le renvoi** — une copie de chaque message reçu vers une ou plusieurs
   autres adresses, la boîte gardant la sienne.

Les deux sont des **suites** que le serveur donne à un message après l'avoir
remis. Elles partagent une crate (`ams-suites`), un magasin, une API et un
journal ; elles ne partagent pas leurs exclusions.

**Références de comportement** : RFC 3834 (réponses automatiques), RFC 5230
(l'action `vacation` de Sieve). AMS n'implémente pas Sieve ; il en reprend les
règles qui protègent les tiers. RFC 5321 §6.3 pour les boucles, RFC 7208 et
RFC 7489 pour ce que le renvoi fait à SPF et DMARC.

---

## 1. Pourquoi c'est délicat

Les deux fonctions font **émettre** le serveur au nom d'un compte, sans que le
titulaire écrive le message. C'est précisément ce que le reste d'AMS évite :
la file ne rend compte d'un échec qu'en **déposant** un avis dans une boîte
d'ici, et jamais sur le réseau (`ams-loop-tokio::queue`, trait `Bounced`). La
rétrodiffusion — répondre à une adresse qu'un tiers a écrite dans un
`MAIL FROM:` usurpé — y est structurellement impossible.

Le répondeur rouvre cette porte : il répond à l'expéditeur d'enveloppe. Le
renvoi en ouvre une autre : il fait sortir vers l'extérieur ce qu'un autre a
écrit. Ce document dit, pour chacune, **ce qui la referme**.

## 2. Le modèle de données

Un enregistrement par compte, `Regles`, dans un magasin Cap'n Proto
(`schema/ams-suites.capnp`) :

| Champ | Type | Sens |
|---|---|---|
| `login` | texte | le compte (`ams_auth::check_login`) |
| `repondeur` | `Repondeur`, facultatif | le répondeur, s'il est posé |
| `renvoi` | `Renvoi`, facultatif | le renvoi, s'il est posé |
| `renvoiExternePermis` | booléen | l'exploitant a ouvert le renvoi vers l'extérieur pour ce compte (QRR-5) |

### `Repondeur`

| Champ | Borne | Défaut | Sens |
|---|---|---|---|
| `actif` | — | — | l'interrupteur du titulaire |
| `debut`, `fin` | secondes depuis l'époque ; `debut < fin` | aucun | la période ; hors d'elle, rien ne se passe |
| `langue` | 1 à 35 octets `[A-Za-z0-9-]` | aucune | l'étiquette de la première langue (`Content-Language`) |
| `sujet` | 200 octets, sans caractère de contrôle | `Auto: <sujet reçu>` | le sujet de la réponse |
| `texte` | 1 à 4 096 octets | — | le texte, exigé quand `actif` |
| `langueSeconde`, `sujetSecond`, `texteSecond` | mêmes bornes | aucun | la seconde langue, facultative (QRR-3) |
| `intervalleJours` | 1 à 30 | 7 | une réponse par correspondant et par intervalle (QRR-4) |
| `directSeulement` | — | vrai | ne répondre que si une adresse du compte figure dans `To`, `Cc` ou `Bcc` (QRR-17) |
| `modifie` | — | — | la dernière écriture |

### `Renvoi`

| Champ | Borne | Défaut | Sens |
|---|---|---|---|
| `actif` | — | — | l'interrupteur du titulaire |
| `debut`, `fin` | comme le répondeur | aucun | la période |
| `destinations` | 1 à 3 adresses `local@domaine`, sans doublon, aucune du compte lui-même | — | où renvoyer (QRR-11) |
| `garderCopie` | doit valoir vrai | vrai | la boîte garde sa copie (QRR-6) |
| `exclureListes` | — | vrai | ne pas renvoyer les listes et les envois en masse |
| `modifie` | — | — | la dernière écriture |

**Une règle « en vigueur »** est une règle `actif` dont la période contient
l'instant présent. Une règle hors période ne fait rien et n'écrit rien.

### La mémoire du répondeur

Un second magasin (`Memoire`) garde, par compte, **qui a reçu une réponse et
quand** : au plus 1 000 correspondants par compte, le plus ancien s'oubliant
d'abord. Il est vidé pour un compte à chaque écriture de son répondeur — un
texte nouveau est une réponse nouvelle, comme le `:handle` implicite de
RFC 5230 §4.2.

### Le stockage

Deux fichiers **dérivés du magasin des comptes**, à côté de lui :
`<comptes>.suites` et `<comptes>.suites-memoire`, mêmes permissions, même
machinerie (`crate::magasin` : veille du disque, verrou, écriture par
renommage, relecture avant publication). Aucune option de configuration
nouvelle (QRR-18). Sans magasin de comptes, la fonction n'existe pas et ses
routes rendent `501`.

## 3. Les routes de l'API

| Chemin | Méthodes | Portée | Sens |
|---|---|---|---|
| `/v1/me/vacation` | `GET`, `HEAD`, `PUT`, `DELETE` | `submit` (lecture, écriture) | son répondeur |
| `/v1/me/forwarding` | `GET`, `HEAD`, `PUT`, `DELETE` | `submit` | son renvoi |
| `/v1/me/followups` | `GET`, `HEAD` (`limit`) | `mail` (lecture) | le journal des suites données |
| `/v1/accounts/{compte}/vacation` | `GET`, `HEAD`, `PUT`, `DELETE` | `admin` | le répondeur d'un compte |
| `/v1/accounts/{compte}/forwarding` | `GET`, `HEAD`, `PUT`, `DELETE` | `admin` | le renvoi d'un compte ; seul chemin qui ouvre le renvoi externe |
| `/v1/accounts/{compte}/followups` | `GET`, `HEAD` (`limit`) | `admin` | le journal des suites d'un compte |

**La portée est `submit`, et non « aucune » comme pour `/v1/me/password`**
(QRR-13). Ces deux règles font émettre le serveur au nom du compte. Un jeton de
lecture seule — celui d'un agent d'IA de diagnostic, d'un tableau de bord — ne
doit pas pouvoir poser un renvoi, qui serait une fuite permanente de la boîte
obtenue avec un jeton de quinze minutes.

### Les représentations

`GET` rend toujours un document, même sans règle posée : les valeurs par
défaut, `updatedAt` à `null`. `PUT` remplace la règle entière et rend sa
nouvelle représentation (`200`). `DELETE` la retire (`204`). Un champ inconnu
fait refuser le corps (`400`, `bad-request`) ; `active` et `updatedAt`, que
`GET` écrit, sont admis et ignorés dans un `PUT`, pour qu'un client puisse
renvoyer ce qu'il a lu.

```json
{
  "enabled": true,
  "start": 1798761600,
  "end": 1799366400,
  "language": "fr",
  "subject": "Absent",
  "text": "Je suis absent jusqu'au 8 janvier.",
  "secondLanguage": "en",
  "secondSubject": "Away",
  "secondText": "I am away until 8 January.",
  "intervalDays": 7,
  "onlyDirect": true,
  "active": false,
  "updatedAt": 1798675200
}
```

```json
{
  "enabled": true,
  "start": null,
  "end": null,
  "destinations": ["alice@example.net"],
  "keepCopy": true,
  "excludeLists": true,
  "externalAllowed": false,
  "active": true,
  "updatedAt": 1798675200
}
```

`externalAllowed` n'est pris en compte que sous `/v1/accounts/{compte}/…` ;
envoyé par le titulaire, il est ignoré.

### Les refus

| Cas | Statut | `type` |
|---|---|---|
| JSON illisible, champ inconnu, type faux | `400` | `/problems/bad-request` |
| une valeur hors de ses bornes, une période inversée, un texte vide sous `enabled`, `keepCopy` à `false`, une destination qui est le compte lui-même | `422` | `/problems/rule-refused` |
| une destination hors des domaines hébergés quand le renvoi externe n'est pas ouvert | `403` | `/problems/external-forwarding-closed` |
| le compte n'existe pas (administration) | `404` | `/problems/not-found` |

Comme partout dans cette API, le refus ne dit pas **quelle** règle a été
touchée ; les bornes sont publiées ici et dans le document OpenAPI.

## 4. Quand une suite est examinée

**Après la remise, dans la même transaction**, une fois le message validé dans
la boîte (ou dans le dossier de quarantaine) et la file sortante servie :
`MaildirDelivery::conclure`. Pour chaque compte destinataire dont une règle
est en vigueur, le serveur décide, compose et met en file.

- **Un échec de suite n'est jamais un refus du message.** Le message est déjà
  remis ; une suite qui ne part pas se journalise et se compte, et le pair
  reçoit son `250` (QRR-16).
- **Ne déclenchent rien** : un message déposé par `APPEND` ou par
  `POST /v1/mailboxes/{boite}/messages` (ce n'est pas une réception), la copie
  dans « Envoyés », les avis de non-remise que la file dépose, et **une suite
  remise localement** — une réponse ou un renvoi vers un autre compte d'ici
  arrive dans sa boîte sans déclencher les règles de ce compte (QRR-12). C'est
  ce qui rend impossible une boucle entre deux comptes du même serveur.
- **Ce que la suite lit** est retenu pendant la remise, et seulement pour les
  comptes qui ont une règle en vigueur : l'en-tête (au plus 64 Kio) pour le
  répondeur, le message entier (au plus la taille maximale d'un message) pour
  le renvoi. Aucun autre message ne coûte un octet de plus.
- **Ce que l'authentification a établi** arrive par un appel de plus du trait
  `Delivery` (`provenance`), juste avant l'en-tête de trace : le chemin de
  retour est-il authentifié, DMARC a-t-il condamné sans rattrapage ARC.

## 5. Le répondeur

### Les exclusions, dans l'ordre où elles se vérifient

Chacune a un **code stable**, celui que le journal écrit.

| Code | Le message… | Référence |
|---|---|---|
| `unreadable` | n'a pas d'en-tête lisible dans ses 64 premiers Kio | RFC 5322 §2.1 |
| `quarantined` | a été mis en quarantaine | registre de réception §8 |
| `suspicious` | échoue en DMARC sans rattrapage ARC (QRR-10) | idem |
| `null-sender` | a un chemin de retour nul (`<>`) | RFC 3834 §2, RFC 5230 §4.6 |
| `auto-submitted` | porte `Auto-Submitted` autre que `no` | RFC 3834 §5 |
| `precedence` | porte `Precedence: bulk`, `list` ou `junk` | RFC 3834 §2 |
| `list` | porte `List-Id`, `List-Unsubscribe`, `List-Post` ou `List-Help` | RFC 2369, RFC 2919 |
| `report` | est un `multipart/report` (avis de remise, de lecture) | RFC 6522 |
| `suppressed` | porte `X-Auto-Response-Suppress` avec `OOF`, `AutoReply` ou `All` | usage établi |
| `robot-address` | vient d'une adresse de robot : `mailer-daemon`, `postmaster`, `listserv`, `majordomo`, `no-reply`, `noreply`, `no_reply`, `donotreply`, `do-not-reply`, `owner-…`, `…-request`, `…-bounces` | RFC 5230 §4.6 |
| `own-address` | a pour chemin de retour une adresse du compte lui-même | — |
| `unauthenticated-sender` | a un chemin de retour que rien n'authentifie (QRR-1) | RFC 3834 §2 |
| `not-addressed` | ne nomme aucune adresse du compte dans `To`, `Cc`, `Bcc`, `Resent-To`, `Resent-Cc`, `Resent-Bcc`, quand `onlyDirect` | RFC 5230 §4.5, RFC 3834 §2 |
| `already-replied` | vient d'un correspondant qui a reçu une réponse dans l'intervalle | RFC 5230 §4.1 |
| `rate` | dépasse vingt réponses par heure pour ce compte (QRR-11) | plan anti-abus |
| `undeliverable` | devait recevoir une réponse qui n'a pas pu partir : pas de file sortante vers l'extérieur, boîte qui ne s'ouvre pas, écriture en échec | — |

Les messages qu'AMS a lui-même composés — avis de non-remise, rapports DMARC
et TLS, réponses d'absence, avis de renvoi — portent tous `Auto-Submitted`, et
sont donc exclus à la cinquième ligne. Le serveur ne répond jamais à ce qu'il a
écrit.

**Le chemin de retour authentifié** (QRR-1) : SPF `pass` sur l'identité
`MAIL FROM` ; ou une signature DKIM `pass` dont le `d=` est le domaine du
chemin de retour ou l'un de ses parents ; ou une soumission authentifiée d'un
compte d'ici. Sans l'une des trois, on ne sait pas à qui l'on répondrait, et
répondre serait de la rétrodiffusion. Un serveur sur lequel SPF et DKIM ne
sont pas vérifiés ne répond donc qu'à ses propres comptes.

### La réponse

| En-tête | Valeur |
|---|---|
| `From:` | l'adresse du compte que le message nommait dans `To`/`Cc`, sinon celle du `RCPT TO`, sinon la première du compte |
| `To:` | le chemin de retour du message reçu (RFC 3834 §4) |
| `Subject:` | le sujet réglé, sinon `Auto: ` suivi du sujet reçu ; deux langues : `premier / second` ; encodé RFC 2047 hors ASCII |
| `Date:`, `Message-ID:` | composés ici, `Message-ID` dans le domaine du `From:` |
| `In-Reply-To:`, `References:` | le `Message-ID` reçu ; `References` reprend au plus dix identifiants (RFC 3834 §3.1.5) |
| `Auto-Submitted:` | `auto-replied` (RFC 3834 §5) |
| `X-Auto-Response-Suppress:` | `All` : demande aux répondeurs qui l'honorent de ne pas répondre à la réponse |
| `MIME-Version`, `Content-Type`, `Content-Transfer-Encoding` | `text/plain; charset=utf-8`, `base64` |
| `Content-Language:` | les étiquettes réglées, s'il y en a |

Le corps est le texte, puis, s'il y a une seconde langue, une ligne `--` et le
second texte. Les fins de ligne sont normalisées en `CRLF` avant l'encodage.

**L'enveloppe** (QRR-2) : RFC 3834 §3.3 recommande un chemin de retour nul. La
file sortante d'AMS ne sait pas aujourd'hui porter `<>` : son format
d'enveloppe exige une adresse. La v1 part donc **sous l'adresse du compte**
(celle du `From:`) : un éventuel avis de non-remise revient dans sa boîte, où
il est inoffensif, et la boucle avec un répondeur mal écrit est bornée par
`Auto-Submitted` et par la mémoire.

**Signée DKIM** comme toute soumission, quand le domaine du `From:` a une clé,
puis **déposée dans la file sortante existante**. Vers un compte d'ici, elle
est remise directement dans sa boîte (§4).

## 6. Le renvoi

### Les exclusions

| Code | Le message… | Désactivable |
|---|---|---|
| `unreadable` | n'a pas d'en-tête lisible dans ses 64 premiers Kio | non |
| `quarantined` | a été mis en quarantaine | non |
| `suspicious` | échoue en DMARC sans rattrapage ARC (QRR-10) | non |
| `sensitive` | est un message sensible (§6.1, QRR-9) | non |
| `loop` | porte déjà notre trace de renvoi pour ce compte, ou trois traces, ou plus de 30 `Received:` | non |
| `list` | porte `List-Id`, `List-Unsubscribe`, `List-Post`, `List-Help`, ou `Precedence: bulk`/`list`/`junk` | oui, `excludeLists` |
| `too-large` | dépasse la taille maximale d'un message | non |
| `rate` | dépasse cinquante renvois par heure pour ce compte (QRR-11) | non |
| `external-closed` | aurait dû sortir vers l'extérieur alors que l'exploitant ne l'a pas ouvert (une destination à la fois) | non |
| `undeliverable` | n'a pas pu partir vers cette destination : pas de file sortante, boîte qui ne s'ouvre pas, écriture en échec | non |

Une destination devenue entre-temps l'une des adresses du compte (les adresses
d'un compte changent) est écartée sous `loop`, destination par destination.
Un message exclu **reste dans la boîte** : la copie y est toujours (QRR-6).
C'est ce qui rend les exclusions sans risque dans le sens prudent — un faux
positif ne perd rien, il ne fait que ne pas suivre.

### 6.1 Les messages sensibles

Aucune notion de message sensible n'existait dans le code ni dans l'API. La
v1 la définit sur **le sujet décodé** (RFC 2047), ramené en minuscules et sans
diacritiques, confronté à une liste de formules en français, anglais,
allemand, italien et espagnol : codes de vérification, de confirmation, de
sécurité, à usage unique, double authentification, réinitialisation ou
changement de mot de passe, alertes de connexion ou de nouvel appareil.
`ams_suites::sensible::est_sensible` en porte la liste exacte, couverte par
ses essais.

C'est un filtre **par précaution** et non une classification : il préfère ne
pas renvoyer une lettre d'information qui parle de mot de passe plutôt que
renvoyer un code d'accès. Le corps n'est pas lu (QRR-9).

### 6.2 Ce qui part

Le message **tel qu'il a été remis**, sans le `Return-Path:` de la remise
finale, précédé d'un seul en-tête :

```
X-AMS-Forwarded: <adresse du compte>
```

Rien n'est retouché : ni le sujet, ni le corps, ni les en-têtes signés. La
signature DKIM de l'expéditeur **survit donc au renvoi**, et c'est elle qui
porte DMARC chez le destinataire.

- **L'enveloppe** (QRR-7) : `MAIL FROM:` est l'adresse du compte qui renvoie,
  comme l'option `recipient` de Pigeonhole, plutôt que le chemin de retour
  d'origine (que SPF ferait échouer chez le destinataire, puisque notre
  machine n'est pas autorisée par son domaine) ou une réécriture SRS (qui
  demande de reconnaître et de défaire les adresses réécrites au retour). Une
  non-remise revient au titulaire, qui apprend que son renvoi échoue.
- **SPF** passe donc chez le destinataire, pour notre domaine. **DMARC** passe
  si la signature DKIM de l'expéditeur est alignée et intacte ; sinon il
  échoue, comme pour tout renvoi sans ARC.
- **Pas de signature DKIM de notre part** ni de **sceau ARC** (QRR-8) : signer
  ce qu'un autre a écrit apposerait notre nom sur son message, et le sceau
  ARC sortant a été écarté par la question Q-6 de la spécification ARC
  (`docs/arc/specification.md`), qui renvoyait précisément à ce jour. Il est
  proposé pour une phase suivante, sur mesure des échecs DMARC des renvois.
- **Vers un compte d'ici**, la destination reçoit le message par remise
  locale : ni file, ni SPF, ni DMARC, ni règles de ce compte (QRR-12).

### 6.3 Les boucles

Trois gardes, indépendantes :

1. **notre trace** : un message qui porte déjà `X-AMS-Forwarded` avec une
   adresse de ce compte est passé par ici ; il ne repart pas ;
2. **le compte de traces** : trois `X-AMS-Forwarded`, quels qu'ils soient,
   suffisent — une chaîne de renvois entre serveurs AMS s'arrête là ;
3. **le compte de sauts** : plus de 30 `Received:` (RFC 5321 §6.3 laisse le
   seuil au serveur ; il en recommande au moins 100 pour **refuser** un
   message, et ce seuil-ci ne refuse rien, il ne fait que ne pas suivre).

Les suites remises localement ne déclenchent rien (§4) : deux comptes d'ici
qui se renvoient l'un à l'autre ne font qu'un aller.

### 6.4 Les plafonds anti-abus

Un compte compromis ne doit pas devenir un relais (`docs/plan-anti-abus.md`).

| Plafond | Valeur | Ce qu'il empêche |
|---|---|---|
| destinations | 3 | un renvoi en éventail |
| renvoi externe | **fermé par défaut** ; ouvert par l'exploitant, compte par compte (QRR-5) | qu'un jeton volé ouvre une fuite vers n'importe quel domaine |
| débit des renvois | 50 messages par heure et par compte | qu'une boîte inondée se déverse au-dehors |
| débit des réponses | 20 réponses par heure et par compte | qu'une rafale de correspondants fabrique une rafale de réponses |
| taille | celle d'un message | qu'un renvoi dépasse ce que le serveur accepte |

Les débits se comptent par fenêtre d'une heure, en mémoire : un redémarrage
les remet à zéro, ce qui ne laisse passer qu'une heure de plus au pire.

**Chaque écriture d'un renvoi dépose un avis dans la boîte de réception du
titulaire** (QRR-14) : quelles destinations, quand, depuis quelle adresse, par
lui-même ou par l'administration. L'avis est écrit par
`postmaster@<domaine du compte>`, en français et en anglais, porte
`Auto-Submitted: auto-generated`, et se remet directement dans la boîte. Un renvoi posé à son insu se voit à la
prochaine relève, sur tous ses appareils.

## 7. La sécurité, en résumé

- Qui peut poser une règle : le titulaire avec un jeton `submit:write`,
  l'administration avec `admin:write`. Une boîte déléguée ne se règle pas par
  délégation : les routes sont sous `/v1/me` et `/v1/accounts`, jamais sous la
  boîte d'autrui.
- Ce qui sort : vers les seuls domaines hébergés, sauf ouverture explicite de
  l'exploitant ; au plus trois destinations ; sous débit.
- Ce qui ne sort jamais : un message mis en quarantaine, un message qui
  échoue en DMARC, un message sensible, une boucle.
- Ce qui protège les tiers : aucune réponse à un chemin de retour non
  authentifié, aucune réponse aux listes, aux robots, aux réponses
  automatiques ; une réponse par correspondant et par intervalle.
- Toute entrée venue de l'extérieur — corps JSON, en-têtes du message reçu —
  se lit dans `ams-suites`, sans entrée-sortie (C1), couverte à 100 % (C2),
  bornée et fuzzée (C3, `fuzz_ams_suites`).

## 8. La traçabilité

**Chaque changement de configuration** s'écrit au journal d'audit du compte,
celui que `GET /v1/me/audit` rend : `vacation.set`, `vacation.removed`,
`forwarding.set` (avec les destinations), `forwarding.removed`, avec l'adresse
de qui a agi et `self` ou `admin`. L'avis du §6.4 le double dans la boîte.

**Chaque suite donnée ou écartée** s'écrit au **journal des suites**, un
fichier par compte sous `<audit>/.suites/`, une ligne JSON par entrée, la même
mécanique que le journal d'audit (fil d'écriture, file bornée, rotation à
256 Kio, deux fichiers) mais **séparé** de lui (QRR-15) : une rafale de
messages exclus ne doit pas pouvoir chasser du journal d'audit une connexion
suspecte.

```json
{"at":1798675200,"event":"forwarding.forwarded","correspondent":"bob@example.org","to":["alice@example.net"],"reason":null,"messageId":"abc@example.org","messageIdTruncated":false}
{"at":1798675260,"event":"vacation.skipped","correspondent":"news@example.com","to":[],"reason":"list","messageId":"x1@example.com","messageIdTruncated":false}
```

`event` vaut `vacation.replied`, `vacation.skipped`, `forwarding.forwarded`
ou `forwarding.skipped` ; `reason` est un code du §5 ou du §6, ou `null`.
Le `messageId` relie l'entrée au registre de réception, quand il est tenu.

> **Ratifié le 2027-01-02** (QRL1-11 (a), règles de tri de l'ADR-281 du projet
> Air) : la ligne n'écrit du `messageId` que 998 octets au plus, la longueur
> d'une ligne de RFC 5322, et `messageIdTruncated` dit `true` quand elle l'a
> coupé — la même borne qu'au journal des exécutions des règles
> (`crates/ams-tri`). Les entrées écrites avant ne portent pas ce champ. En
> pratique, la borne ne coupe rien aujourd'hui : les indices du message reçu
> écartent déjà un `Message-ID` de plus de 256 octets (`indices.rs`).
Chaque renvoi effectué s'écrit aussi au journal du service.

Sans journal d'audit configuré, ni l'un ni l'autre n'est tenu, et
`…/followups` rend `501`.

## 9. Ce qui se mesure

Le journal des suites dit, compte par compte, combien de réponses et de
renvois sont partis, et pourquoi les autres ne l'ont pas été. C'est sur ces
chiffres que se reverront les seuils du §6.4, la liste des formules sensibles
et la question du sceau ARC.

## 10. Hors périmètre

- Sieve et ManageSieve : aucune règle programmable.
- Le choix de la langue de la réponse selon celle du correspondant.
- Les règles de tri (dossier selon l'expéditeur) et les filtres.
  *Renvoi daté du 2027-01-02* : elles sont décidées par l'ADR-281 du projet Air
  (accepté le 2027-01-01), hors de ce module, qui ne change pas. Aucune action
  de règle n'envoie, ne répond ni ne transfère : le renvoi et le répondeur
  restent ceux de ce module, avec leurs exclusions et leurs plafonds (QRS-16).
  Un message qu'une règle range dans les Indésirables ou la Corbeille ne
  déclenchera ni répondeur ni renvoi (QRS-17) — non écrit à ce jour.
- La réécriture SRS et le sceau ARC sortant (QRR-7, QRR-8).
- Le verdict coloré du registre (lot 2) : quand il existera, `rouge` s'ajoutera
  à `quarantined` et `suspicious` sans rien changer d'autre (QRR-10).

## 11. Questions à ratifier

| | Question | Options | Recommandation |
|---|---|---|---|
| **QRR-1** | À qui le répondeur répond-il ? | (a) à tout chemin de retour non nul ; (b) au seul chemin de retour authentifié (SPF `pass` en `MAIL FROM`, DKIM `pass` du domaine ou d'un parent, ou soumission locale) | **(b).** Répondre à une adresse non authentifiée est de la rétrodiffusion, ce qu'AMS évite partout. Le prix : un correspondant sans SPF ni DKIM ne reçoit pas la réponse. |
| **QRR-2** | L'enveloppe de la réponse | (a) `<>` comme RFC 3834 §3.3 le recommande ; (b) l'adresse du compte | **(b) en v1**, faute de quoi la file ne la porte pas ; **(a) dans un lot suivant**, quand le format d'enveloppe de la file saura dire le chemin nul. |
| **QRR-3** | Deux langues | (a) les deux dans un même corps, sujet `A / B` ; (b) une seule, choisie selon le correspondant | **(a).** Deviner la langue d'un inconnu se trompe ; écrire les deux ne se trompe jamais. |
| **QRR-4** | La mémoire du répondeur | intervalle, borne, remise à zéro | **1 à 30 jours, 7 par défaut** (RFC 5230 §4.1) ; **1 000 correspondants** par compte ; **remise à zéro à chaque écriture** du répondeur. |
| **QRR-5** | Le renvoi vers l'extérieur | (a) permis à tout compte ; (b) fermé par défaut, ouvert par l'exploitant compte par compte (`externalAllowed`) ; (c) interrupteur global de configuration | **(b).** C'est le seul renvoi qui fasse sortir du courrier d'autrui ; un jeton volé ne doit pas suffire à l'ouvrir. (c) reste possible plus tard sans rien défaire. |
| **QRR-6** | La copie dans la boîte | (a) obligatoire en v1 ; (b) désactivable | **(a).** Elle rend toutes les exclusions sans risque, et une redirection sans copie ferait perdre le message à la première destination morte. `keepCopy: false` est refusé (`422`). |
| **QRR-7** | L'enveloppe du renvoi | (a) le chemin de retour d'origine ; (b) SRS ; (c) l'adresse du compte | **(c).** SPF passe, aucune machinerie de retour à écrire, et la non-remise revient au titulaire. SRS n'apporte rien de plus tant que le renvoi reste personnel. |
| **QRR-8** | Signer ou sceller ce qu'on renvoie | (a) rien ; (b) DKIM à notre nom ; (c) sceau ARC | **(a) en v1.** Le message part inchangé et garde la signature de son auteur. Le sceau ARC se rouvre sur mesure des échecs DMARC des renvois. |
| **QRR-9** | Le message sensible | (a) le sujet seul, liste de formules ; (b) le sujet et le corps ; (c) rien | **(a), non désactivable.** Le corps coûterait une lecture MIME complète et se tromperait davantage ; un faux positif ne perd rien, la copie reste. |
| **QRR-10** | Le verdict « rouge », qui n'existe pas encore | (a) attendre le lot 2 ; (b) s'en tenir à ce qui est mesuré : quarantaine, et DMARC en échec sans rattrapage | **(b)**, et y ajouter `rouge` le jour où le registre le calculera. |
| **QRR-11** | Les plafonds | destinations, débits | **3 destinations, 50 renvois et 20 réponses par heure et par compte**, au-delà écarté et journalisé, sans mise en attente. |
| **QRR-12** | Le chaînage | une suite remise localement déclenche-t-elle les règles de son destinataire ? | **Non.** C'est la garde la plus simple contre toute boucle interne. |
| **QRR-13** | Les portées | (a) aucune, comme `/v1/me/password` ; (b) `submit` pour les règles, `mail` pour le journal | **(b).** Un jeton de lecture seule ne doit pas pouvoir faire émettre le serveur. |
| **QRR-14** | L'avis au titulaire | déposer un avis dans sa boîte à chaque écriture d'un renvoi | **Oui.** La parade la moins chère contre le renvoi posé à son insu. |
| **QRR-15** | Le journal des suites | (a) dans le journal d'audit ; (b) à part, sous `<audit>/.suites/` | **(b).** Mêmes règles, mais une rafale d'exclusions ne doit pas chasser une ligne de sécurité. Les changements de configuration, eux, vont à l'audit. |
| **QRR-16** | Le moment | (a) après la validation, dans la transaction ; (b) par une tâche différée et une file à part | **(a) en v1.** Simple et sans état de plus ; un arrêt brutal entre la validation et la suite perd la suite, jamais le message. |
| **QRR-17** | Le destinataire direct | `onlyDirect` vrai par défaut ? | **Oui** : RFC 5230 §4.5 en fait une obligation pour Sieve. Le titulaire peut le lever. |
| **QRR-18** | Le stockage | (a) deux options de configuration ; (b) deux fichiers dérivés du magasin des comptes | **(b)** : aucun changement de schéma de configuration ni d'outil d'administration pour la v1 ; une option se posera si un déploiement en demande un autre emplacement. |
