# Le compte administrateur, l'annuaire de contacts — et le passage d'Air Courrier à l'API

*Conception, 2026-12-21. Suite de
[`analyse-a-la-reception.md`](analyse-a-la-reception.md), dont ce document
reprend la règle : **rien n'est écrit dans le code** sauf ce qui est cité avec
fichier et ligne. Ses étapes de mise en œuvre sont numérotées à la suite de
celles de ce document-là (§10 de ce document-là). Les questions de sa version
précédente sont tranchées : ce sont les **décisions du BDFL du 2026-12-21**, D5
et D7 à D13, dont le tableau est en tête de ce document-là.*

Décisions de l'auteur du projet prises comme acquises : Air Courrier devient le
client d'administration par l'API pour un compte administrateur, par étapes (D5),
et seulement depuis un appareil désigné sur la machine (D7) ; AMS héberge un
annuaire de contacts par compte ; les faits qu'Air Courrier montre viennent
d'abord de l'API, l'en-tête n'étant que le repli des clients IMAP ordinaires
(arbitrage QC-20 du 2026-12-21).

## 1. Le compte administrateur

> **Note datée du 2027-01-02 — voir [ADR-282 d'Air](https://github.com/air-desktop-project/air/blob/main/docs/adrs/ADR-282-administration-a-distance-d-ams-fr.md).** Ce § 1 dit
> les décisions D5, D7 et D8 du 2026-12-21 telles qu'elles étaient ce jour-là ;
> le texte en est gardé pour la trace. ADR-282 (accepté le 2027-01-01, questions
> QAA-1 à QAA-20 ratifiées par le BDFL) les **amende** :
>
> - **l'administrateur n'est plus un compte** (QAA-2) : c'est une **identité à
>   part**, inscrite au fichier des administrateurs, tenue par une **clef
>   d'administrateur** P-256 dédiée, distincte de toute clef d'appareil de
>   courrier, avec un lien facultatif vers un compte pour les alertes. Le rôle
>   porté par le compte (§ 1.2 point 1) et l'appareil de courrier désigné (§ 1.2
>   point 3) sont écartés. « Compte administrateur », dans ce document, se lit
>   désormais « identité d'administrateur ». La **première** inscription reste
>   sur la machine seule (ADR-282 D2) ;
> - **l'élévation** `POST /v1/sessions/admin` (§ 1.2 point 4) cède la place à
>   une session d'administration de 15 minutes non prolongeable, **liée à la
>   clef** et ouverte sous biométrie (ADR-282 D3, QAA-5, QAA-6 ; routes proposées
>   au § 2.1 de l'ADR) ;
> - **la confirmation des écritures** (§ 1.2 point 10) : chaque écriture reste
>   confirmée, mais sans nouvelle biométrie (QAA-9) ; seuls les **gestes graves**
>   d'une liste fermée (QAA-8) demandent une présence neuve signée (D4) ;
> - **la suppression d'un compte** (§ 1.3, D8) n'est plus réservée à la machine :
>   à distance, elle **suspend** la boîte et programme la purge à 7 jours,
>   annulable ; la purge immédiate reste à la machine seule (QAA-10) ;
> - **le secours** : un autre administrateur, ou une autre clef du même
>   administrateur, peut révoquer et réinviter à distance (QAA-13) ; le jeton de
>   l'outil local demeure, mais rejoint le registre des sessions et le journal
>   d'administration sous l'acteur `machine` (QAA-14) ;
> - **le journal d'administration** (§ 1.2 point 8) reçoit une entrée par
>   requête, lecture comprise ; un geste dont l'entrée ne s'écrit pas n'est pas
>   exécuté (ADR-282 D6) ; les adresses permises sont tenues **par
>   administrateur** (D7 de l'ADR).
>
> La liste du § 1.4 reste la liste des textes à réécrire ; la PR qui les
> réécrit n'est plus celle de l'étape 26, périmée (voir
> [`analyse-a-la-reception.md`](analyse-a-la-reception.md) § 10), et ADR-282 ne
> la nomme pas : point ouvert. Rien de ce qui précède n'est écrit dans le code
> de `main` au 2027-01-02 ; le jeton v2 (S0) est codé sur une branche, non
> fusionné.

### 1.1 La règle écrite, et où elle est tenue

- [`contraintes.md:12672-12675`](contraintes.md#ladministration-par-lapi-et-le-jeton-qui-louvre) :
  « Un mot de passe ouvre le courrier, la soumission et la supervision de SON
  compte. Il n'ouvre pas l'administration, et cette limite est dans le code, non
  dans une configuration ».
- `crates/ams-server/src/api.rs:4024-4037` : `PORTEE_DE_SESSION`, la même pour un
  mot de passe et pour une clef d'appareil — `Mail` écriture, `Submit` écriture,
  `Observe` lecture —, avec « ELLE N'OUVRE JAMAIS L'ADMINISTRATION ».
- `crates/ams-admin/src/main.rs:2569-2571` : `air-mail-admin token` scelle un
  jeton `Admin` écriture, et rien d'autre, avec le secret de la configuration ;
  [`contraintes.md:12683-12692`](contraintes.md) : un quart d'heure par défaut,
  douze heures au plus.
- `docs/api/ams-api-fr.html:303-304` le dit aux lecteurs de l'API : « Aucune
  combinaison d'identifiants […] ne produit un jeton d'administration par l'API ».

Trois faits du code conditionnent la suite :

- **le compte ne porte aucun rôle** : `ams-accounts.capnp` ne connaît que
  `login @0`, `hash @1`, `addresses @2` ;
- **un jeton qui porte `Admin` n'est pas présenté au registre des sessions**
  (`crates/ams-loop-tokio/src/http.rs:503`, garde `!scope.contains(Admin)`) : il
  vaut jusqu'à son expiration. C'est cohérent pour un jeton frappé sur la
  machine ; ce ne le serait plus pour un jeton délivré à un appareil ;
- **le journal d'audit est par compte et tourne** : deux fichiers de 256 Kio au
  plus (`crates/ams-server/src/audit.rs:19-26`, `:51`). Il dit les sessions et
  les appareils ; il n'a pas été conçu pour garder la trace d'une administration.

### 1.2 La règle réécrite, et sa mise en œuvre

**Décision du BDFL (D7, 2026-12-21).** La règle écrite au §1.1 est réécrite
ainsi :

> **Un mot de passe n'ouvre jamais l'administration. L'administration à distance
> ne s'ouvre que par une clef d'appareil désignée administrateur depuis la
> machine elle-même ; cet appareil administre ensuite à distance.** Le jeton
> `Admin` frappé sur la machine par `air-mail-admin token` demeure, comme accès
> de secours et pour ce qui reste à la machine (§1.3).

Ce qu'elle protège — « un compte compromis ne devient jamais le serveur entier »
— reste vrai : l'administration exige une clef qu'un voleur de mot de passe
n'obtient pas, et une désignation qu'on ne fait que sur la machine. La mise en
œuvre :

1. **Le rôle est porté par le compte, et ne se pose que sur la machine.**
   `air-mail-admin account role <compte> admin` (à faire). **Aucune route de
   l'API ne pose ni ne retire ce rôle**, pas même pour un administrateur : sinon
   un jeton d'administration volé se reproduirait sur d'autres comptes.
2. **L'administration ne s'ouvre que par une clef d'appareil** (phase 2 de la
   [feuille de route](api/feuille-de-route-auth.html), faite), **jamais** par un
   mot de passe, un mot de passe applicatif, une délégation ou un agent.
3. **L'appareil est désigné pour l'administration sur la machine** :
   `air-mail-admin device admin <compte> <appareil>` (à faire). Un appareil
   enrôlé par appairage croisé n'hérite pas de cette désignation.
4. **L'élévation est un acte distinct de la session** : `POST /v1/sessions/admin`
   (à faire), défi signé neuf, jeton à part, sans `Mail` ni `Submit` — c'est déjà
   le parti pris de `main.rs:2569-2570` (« Y ajouter le courrier ferait de ce
   jeton un passe-partout »).
5. **Durée courte** : 15 minutes, non prolongeable ; on resigne.
6. **Le jeton porte l'appareil** (jeton v2, §5 de la feuille de route) et **passe
   par le registre des sessions** : révoquer l'appareil révoque ses jetons
   d'administration. La garde de `http.rs:503` change donc de sens pour ces
   jetons-là ; ceux de l'outil local peuvent garder leur régime.
   **Ce n'est pas le cas aujourd'hui** : le jeton `Admin` de la machine n'ouvre
   aucune session et vaut jusqu'à son heure (`http.rs:503` ; manuel de l'API,
   « Un jeton d'administration, lui, reste irrévocable »).
7. **Portées d'administration séparées** dans le jeton v2 : lecture (comptes,
   compteurs, bannissements, registre) et écriture, au minimum. Huit bits sont
   pris (`scope.rs:75-79`) : c'est la même bascule que celle de l'appareil.
8. **Journal d'administration à part**, ajouté et jamais tourné en perdant :
   acteur, appareil, adresse, ressource, verbe, résultat — jamais un secret.
   Chaîné comme le registre (`crates/ams-server/src/registre.rs:8-13`) plutôt
   que tourné comme l'audit.
9. **Les adresses permises s'appliquent à l'élévation, d'abord en observation**
   (D8) : les règles par compte existent avec un mode `observe` qui calcule et
   journalise sans refuser (`ams-config/schema/ams-access.capnp`,
   `Evenement::AdresseRefusee`, `audit.rs:88`). Certains fournisseurs changent
   les préfixes IPv6 de leurs clients : on mesure avant d'appliquer. **La clef
   reste la vraie protection** ; l'adresse n'en est qu'une seconde.
10. **Chaque action d'écriture se confirme** (D5) : l'appareil signe le condensat
   de la requête avec un défi neuf (étape 37). Un jeton d'élévation volé ne
   suffit donc pas à écrire.

### 1.3 Ce que l'appareil administrateur peut faire, par étapes (D5)

| Étape | Ce qu'elle ouvre depuis l'appareil | Ce qui existe déjà | Étapes |
|---|---|---|---|
| 1 — consultation | état, files, registre, quotas, bannissements | `GET /v1/health`, `/v1/metrics` (`observe`) ; `GET /v1/bans` (`Admin`). **Aucune** route pour la file sortante ni pour le registre ; **aucun quota** dans le code | 34 ; quotas : 47 |
| 2 — gestion des comptes | créer un compte, mot de passe, adresses, délégations, appareils d'un compte — **chaque action confirmée** | les routes `/v1/accounts…` sous `Admin` (`ams-api/src/route.rs`, ressources `Accounts`, `Account`, `AccountPassword`, `AccountAddresses`, `Delegates`, `Delegate`, `AccountDevices`, `AccountDevice`) | 37 |

**Reste réservé à l'outil local** (D5, D8) — ce qui, pris par un voleur, lui
donne plus que les comptes, ou ne se rattrape pas :

- toute `config write` ; les clefs DKIM ; le secret de scellement des jetons, la
  clef de `scram.key`, les clefs TLS ;
- **la suppression d'un compte** (D8) : la route `DELETE /v1/accounts/{compte}`
  existe sous `Admin` ; elle reste servie au jeton de la machine et sera
  **refusée** à un jeton élevé depuis un appareil (étape 35) ;
- poser ou retirer le rôle administrateur, désigner un appareil d'administration,
  déclarer un pair de réputation (§7.5.1 du document frère) ;
- les opérations du registre : `verifie` (existe), `reindexe` (prévu, pas écrit)
  et toute restauration ;
- le jeton `Admin` de secours, frappé comme aujourd'hui — l'accès qui reste quand
  tous les appareils sont perdus.

### 1.4 Les documents existants qui devront changer

La règle de D7 contredit des textes en vigueur. Ils changent **dans la PR de
l'étape 26**, pas avant — tant que le code n'ouvre pas l'élévation, ils disent
vrai :

- [`contraintes.md`](contraintes.md), section « L'administration par l'API, et le
  jeton qui l'ouvre » (`:12670` et suivantes) et « Un compte ordinaire n'obtient
  jamais la portée d'administration » (`:13669`) ;
- `docs/api/ams-api-fr.html` et `ams-api-en.html` : l'encadré « Un mot de passe
  n'ouvre jamais l'administration » (« aucune combinaison d'identifiants […] ne
  produit un jeton d'administration par l'API », `:302-304` en français), le
  passage « un jeton d'administration se frappe sur la machine » (`:311`) et
  l'encadré sur son irrévocabilité (`:345-348`) ;
- [`api/feuille-de-route-auth.html`](api/feuille-de-route-auth.html) : la note
  sur les jetons d'administration hors session (`:426`) ;
- les commentaires d'en-tête de `crates/ams-server/src/api.rs` (`:18-37`), le
  commentaire de `PORTEE_DE_SESSION` (`:4024-4037`), celui de `:3663`, et celui
  d'`air-mail-admin token` (`crates/ams-admin/src/main.rs:2569-2571`) ;
- `docs/openapi.json`, pour la route d'élévation et les portées nouvelles.

Pour D2 (quarantaine toujours créée), changent aussi l'aide de
`--dmarc-quarantine-folder` (`ams-admin-options/src/lib.rs:1202-1208`) et les
manuels qui la reprennent ; pour D9, [`registre-de-reception.md`](registre-de-reception.md)
§8 (« authentifié et connu »).

## 2. L'annuaire de contacts

**Rien n'existe** : aucune ressource de contacts dans `ams-api/src/route.rs`,
aucun magasin dans `ams-config/schema/`, aucun code vCard dans `crates/`
(vérifié par recherche le 2026-12-21).

### 2.1 Le format interne (JSON, version 1)

Une fiche est un objet JSON lu par le lecteur strict existant
(`crates/ams-api/src/reader.rs` : clefs répétées, nombres à virgule et texte
après la racine refusés ; imbrication ≤ 8, `:48` ; ≤ 16 champs par objet, `:55`).

| Champ | Type | Borne | Note |
|---|---|---|---|
| `v` | entier | `1` | version du schéma ; inconnue → `422` |
| `id` | texte | UUID, 36 octets, minuscules | **choisi par le client** |
| `rev` | texte | ≤ 32 octets | rendu par le serveur, jamais écrit par le client |
| `nom` | objet | `affiche`, `prenom`, `famille` ; ≤ 256 octets chacun | `affiche` obligatoire |
| `adresses` | liste | ≤ 16 ; chaque adresse ≤ 254 octets | `{valeur, type?}`, `type` ∈ `perso`, `travail`, `autre` |
| `telephones` | liste | ≤ 8 ; ≤ 32 octets | `{valeur, type?}`, chiffres, `+`, espaces |
| `organisation` | texte | ≤ 256 octets | |
| `note` | texte | ≤ 4 Kio | |
| `autres` | liste de textes | ≤ 8 Kio au total | propriétés vCard que ce format ne connaît pas, **conservées telles quelles** (D11) ; jamais lues par le serveur |
| `modifie` | entier | µs depuis l'époque | rendu par le serveur |
| `supprime` | entier | µs | présent sur une fiche en suppression douce |

- **Une fiche ≤ 16 Kio, ≤ 10 000 fiches par compte** (valeurs proposées).
- **Validation stricte**, à l'entrée de l'API : UTF-8 valide ; caractères de
  contrôle, marques de direction et invisibles **refusés** (pas nettoyés) ;
  adresse lue par le même lecteur que `RCPT TO:` (lequel, **à identifier** à
  l'étape 28) ; champ JSON inconnu → `422`.
- **`autres` n'est pas un champ libre** : chaque élément est une ligne de
  propriété vCard (RFC 6350 §3.3), soumise aux mêmes refus (contrôles,
  marques de direction, invisibles), que le serveur stocke et rend octet pour
  octet sans l'interpréter ; il n'entre ni dans l'analyse ni dans l'index des
  adresses. Le plafond de 8 Kio tient dans celui de la fiche.
- **Pas de photo, pas de groupe** en version 1.

### 2.2 L'API

| Route | Verbe | Rôle |
|---|---|---|
| `/v1/contacts` | `GET` | lister, paginé, fiches supprimées exclues |
| `/v1/contacts/{id}` | `GET` | une fiche, avec `ETag` = `rev` |
| `/v1/contacts/{id}` | `PUT` + `If-None-Match: *` | créer, avec l'UUID du client ; rejouer est sans effet |
| `/v1/contacts/{id}` | `PUT` + `If-Match` | modifier ; `rev` périmé → `412` avec la fiche courante |
| `/v1/contacts/{id}` | `DELETE` + `If-Match` | suppression douce |
| `/v1/contacts/changes?since=<jeton>` | `GET` | changements et suppressions depuis le jeton |

- **`If-Match` est obligatoire** pour modifier et supprimer : sans lui, `428`.
  Aucune `ETag` d'objet n'existe aujourd'hui hors du document OpenAPI
  (`route.rs:397-404`) : le mécanisme est **à faire**.
- **Portée** : un domaine `contacts` (lecture, écriture) dans le jeton v2 ; la
  délégation et les agents se règlent dessus (§2.7). **Décision du BDFL (D10)** :
  les contacts attendent le jeton v2, et ne sont **pas** rangés sous `mail` en
  attendant.

### 2.3 L'export vCard est côté client

Air Courrier écrit la vCard (RFC 6350, version 4.0). L'API doit seulement fournir
de quoi la remplir sans perte : `nom` → `FN`/`N`, `adresses` → `EMAIL;TYPE=`,
`telephones` → `TEL;TYPE=`, `organisation` → `ORG`, `note` → `NOTE`,
`id` → `UID:urn:uuid:…`, `modifie` → `REV`, `autres` → recopié tel quel (D11).
Le serveur ne produit ni ne lit de VCF.

### 2.4 Un expéditeur connu : signal pour l'analyse

**Décision du BDFL (D9)** : le vert ne demande **pas** que l'expéditeur soit
connu — un DMARC `pass` aligné suffit
([`analyse-a-la-reception.md`](analyse-a-la-reception.md) §3.1). L'annuaire
apporte un **plus** (l'expéditeur connu) et un **signal d'alerte** (l'inconnu qui
imite le nom affiché d'un contact). Trois constats, **par destinataire**, à la
composition (étape 11 du §2.1 du document frère) :

| Code | Constat | Effet |
|---|---|---|
| `expediteur.connu` | L'adresse du `From:` est dans l'annuaire du destinataire **et** l'origine est authentifiée | un plus, affiché ; n'abaisse jamais un rouge ; donne priorité au contact sur la réputation partagée, pour ce destinataire |
| `expediteur.connu-non-authentifie` | Adresse dans l'annuaire, origine **non** authentifiée | orange au moins : c'est l'usurpation classique d'un proche |
| `expediteur.nom-usurpe` | Expéditeur inconnu dont le nom affiché est celui d'un contact | orange, **signal d'alerte** (D9) |

**La limite** : l'adresse du `From:` se forge. Elle ne compte comme connue que si
**DMARC passe** (l'alignement SPF ou DKIM est alors établi), ou, en l'absence de
politique DMARC publiée, si SPF passe **et** que le domaine du `MAIL FROM` est
aligné (relâché) sur celui du `From:` — `ams-dmarc/src/alignment.rs:85`
(`aligned`) le calcule ; qu'il puisse servir hors d'une évaluation DMARC est
**à vérifier**.

**Ce que le signal ne doit pas devenir** :

- **un oracle** : la réponse SMTP ne varie jamais selon l'annuaire (le rouge met
  en quarantaine, il ne refuse pas) ; un émetteur ne doit pas pouvoir sonder
  qui connaît qui ;
- **une donnée du registre** : on y écrit le code du constat, jamais la fiche ;
- **un verdict d'un destinataire écrit chez un autre** : le message est écrit une
  fois par boîte (`delivery.rs:239-249`), donc chaque copie **peut** porter son
  propre `AMS-Verdict` ; que la place réservée se remplisse boîte par boîte est
  **à vérifier**. Sinon, le constat ne vit qu'au registre et dans l'API.

La lecture de l'annuaire pendant la transaction se fait sur un **index des
adresses** par compte, chargé à part et borné ; le magasin des fiches n'est pas
ouvert sur le chemin SMTP.

### 2.5 Plusieurs comptes AMS, un annuaire local

Air Courrier tient l'annuaire de l'utilisateur ; pour chaque compte AMS, il choisit
**tous**, **certains** (à la fiche) ou **aucun**.

- **L'UUID est celui du client**, le même dans chaque compte : une fiche
  synchronisée vers deux comptes est reconnue comme la même.
- **`rev` est propre à chaque compte** : le client garde, par compte, le `rev` de
  chaque fiche et le dernier jeton de changement.
- **Synchronisation incrémentale** : `GET …/changes?since=` rend les fiches
  modifiées, les suppressions et un nouveau jeton. Jeton opaque (un numéro de
  séquence par compte, scellé) ; trop ancien → `410`, le client relit tout.
- **Conflits** : le serveur ne fusionne jamais. `412` rend la fiche courante ;
  **le client fusionne** champ par champ et réécrit avec le nouveau `rev`. Deux
  comptes divergents se réconcilient **dans le client**, jamais de serveur à
  serveur.
- **Suppression douce** : la fiche porte `supprime`, reste visible dans
  `changes` et restaurable par `PUT` + `If-Match` pendant **30 jours**, puis
  disparaît ; un jeton antérieur à la purge rend `410`.

### 2.6 CardDAV, plus tard

RFC 6352 pour les clients ordinaires ; l'`id` donne le chemin de la ressource,
`rev` l'`ETag`, le jeton de changement le `sync-token` de RFC 6578. **L'API reste
le contrat principal** : CardDAV en sera une traduction. Les propriétés vCard
hors du §2.1 **ne se perdent pas** : elles vivent dans `autres`, sous plafond
(D11) ; au-delà du plafond, l'écriture est refusée (`422`), jamais tronquée.

### 2.7 Données personnelles

**Ce qui est chiffré au repos aujourd'hui** : le vérificateur SCRAM seul,
`scram.bin`, scellé par ChaCha20-Poly1305, clef dans `scram.key` rangée ailleurs
([`v1.md:439-454`](v1.md)). Le registre est **scellé et chaîné** par condensat
(`registre.rs:8-13`), ce qui protège son intégrité, **pas** sa confidentialité. Les
messages et les brouillons sont écrits tels que reçus (`brouillons.rs:21`).

**Décision du BDFL (D12)** : l'annuaire est chiffré par une **clef du serveur,
propre à chaque compte**. Chaque fiche scellée comme `scram.bin`, par la clef de
son compte, rangée hors du magasin, l'`id` en donnée associée ; l'index des
adresses du §2.4 tenu en condensats à clef (HMAC), pas en clair. Cela protège
d'une sauvegarde volée, et une clef par compte borne ce qu'une clef perdue
expose ; **pas** d'un serveur compromis — qui doit lire les adresses pour
l'analyse. C'est le prix, accepté, du signal du §2.4 et de CardDAV.

**Un agent IA** (D4, [`analyse-a-la-reception.md`](analyse-a-la-reception.md) §7.4) —
**décision du BDFL (D13)** :

- **par défaut, une seule question** : « cette adresse est-elle un contact ? » →
  oui ou non, et le nom affiché ; ni téléphones, ni notes, ni liste ;
- **la liste entière** exige l'**accord explicite de l'utilisateur pour la
  session** de l'agent, inscrit au journal ; l'accord expire avec la session ;
- **aucune écriture** ;
- chaque question et chaque accord au journal des actions d'agent ; adresses
  pseudonymisées par défaut (arbitrage QC-23).

**L'export de toutes les données de l'utilisateur** : aucune route d'export
n'existe (`route.rs`). À concevoir à part — messages, contacts, appareils, audit —
mais l'annuaire y entre dès sa naissance : `GET /v1/contacts` paginé en est la
brique.

## 3. Le passage d'Air Courrier à l'API

**Règle : aucune bascule d'IMAP/SMTP vers l'API avant un audit d'équivalence
complet.** Chaque usage d'Air Courrier reçoit une ligne : l'appel d'API qui le
sert, ou le manque. Une seule ligne « manque » bloque la bascule de cet usage ;
un usage peut basculer seul quand sa ligne est pleine.

### 3.1 L'audit, et ce qui en a été corrigé

L'audit a été fait le 2026-12-21 sur l'arbre de la version 0.2.81 (inventaire
des usages d'Air Courrier, sa spécification, le code d'AMS), puis **relu contre
le code** : toutes les routes qui fondent le verdict de bascule (§3.4) et un
échantillon des autres ont été revues dans `crates/ams-api/src/route.rs`
(`designer`, `boites`, `scope`, `allowed`, `droit`), `crates/ams-server/src/api.rs`
et `crates/ams-session/src/http/render.rs`. « Existe » veut dire **présent dans
le code**, pas éprouvé contre un serveur. Les numéros de ligne sont ceux de cet
arbre ; ils bougeront.

**Corrections apportées à l'audit :**

1. **Les rôles de dossier ne manquent qu'au rendu.** L'audit disait l'API sans
   rôle ; c'est vrai de la réponse, pas du serveur : la vue de boîte que lit
   `GET /v1/mailboxes` porte déjà son usage RFC 6154 (`special`,
   `ams-session/src/imap.rs:636` ; `\Archive`, `\Drafts`, `\Junk`, `\Sent`,
   `\Trash`, `ams-proto-imap/src/special.rs`), et `Envoyés` le reçoit à la
   création. Le manque est un champ de `MailboxRow` (`render.rs`), plus le rôle
   `quarantine`, qu'aucun usage RFC 6154 ne décrit (étape 38).
2. **Le manuel de l'API n'est pas périmé en bloc : il se contredit.** Sa table
   « Ce que l'API ne fait pas » (§3.8) nie la clef d'idempotence, les paramètres
   autres que ceux de la liste des messages, et le journal d'audit accessible ;
   le même manuel documente `Idempotency-Key` (`ams-api-fr.html:836-837`),
   `?since=` (`:637`) et `/v1/me/audit` (`:1022`). L'audit n'avait relevé que les
   deux premiers (étape 48).
3. **Les brouillons ne se modifient pas : vérifié.** L'audit le laissait en
   doute ; `Draft` ne sert que `GET`, `HEAD`, `DELETE` (`route.rs:518`).
4. **Les quotas ne sont pas « contredits » par une décision.**
   Le manuel de bascule (documentation d'exploitation privée, hors de ce dépôt) décrit l'état présent à un
   migrant (« il n'y en aura plus ») ; c'est D5 (consulter les quotas) qui
   suppose une conception qui n'existe pas (étape 47).
5. **Les lignes que les décisions du 2026-12-21 ont tranchées** ne sont plus « à
   confirmer » : quarantaine (D2), lecture du verdict par l'API seule et en-tête
   scellé (D3), identité de l'agent (D4), portée des contacts (D10).
6. **Un commentaire du code dit le contraire du code** : le dépôt par l'API
   annonce « ce serveur ne relaie pas » (`api.rs:2356-2361`), alors que les
   adresses d'ailleurs passent quand la file sortante existe
   (`destinataires_de(…, self.file.is_some())`, `api.rs:2412`). Le comportement
   est celui de la ligne 26 ; le commentaire est à reprendre.

### 3.2 Le tableau

Abréviations : **R** = `crates/ams-api/src/route.rs`, **A** =
`crates/ams-server/src/api.rs`, **M** = `crates/ams-session/src/http/render.rs`.
Portée : `mail`, `submit`, `admin`, `observe`, en lecture (`GET`, `HEAD`) ou en
écriture (le reste), d'après `droit` (R:739-744).

| # | Usage | IMAP/SMTP aujourd'hui | Route qui existe | Manque | Étape |
|---|---|---|---|---|---|
| 1 | Transport sécurisé | TLS 993 | HTTP/2 et HTTP/3 sous TLS | non | |
| 2 | Capacités du serveur | `CAPABILITY` | `GET /v1/openapi.json` (sans jeton), `GET /v1/health` (`observe`) | **oui, mineur** : rien ne dit au compte si le relais sortant est ouvert, ni le réveil poussé | 43 |
| 3 | Mot de passe | `LOGIN` | `POST /v1/tokens` | non ; jeton de 15 min, pas de jeton de rafraîchissement | |
| 4 | SCRAM-SHA-256 | `AUTHENTICATE` | aucune ; le mot de passe passe sous TLS | non, par **substitution** : la clef d'appareil (5) est le vrai remplaçant | |
| 5 | Clef d'appareil | — | `POST /v1/devices`, `/v1/sessions/challenge`, `/v1/sessions`, `/v1/me/devices` ; l'invitation demande `admin` | non | |
| 6 | Lister les dossiers | `LIST` | `GET /v1/mailboxes` (`mail` lecture) : `name, messages, unseen, uidNext, uidValidity` (M:60-80) ; 256 boîtes au plus (A:73) ; espace `Partagés` et noms non UTF-8 omis (A:2174-2184) | **oui** : pas de rôle rendu (correction 1) | 38 |
| 7 | Compteurs | `STATUS` | même route | non ; un seul appel | |
| 8 | Noms non ASCII | mUTF-7 | UTF-8 en JSON | non | |
| 9 | Ouvrir une boîte | `SELECT`, `EXAMINE` | `GET /v1/mailboxes/{boite}` : `uidNext`, `uidValidity`, `highestModseq` | non | |
| 10 | Créer, supprimer un dossier | `CREATE`, `DELETE` | `PUT`, `DELETE /v1/mailboxes/{boite}` | non ; la suppression est définitive | |
| 11 | Liste paginée | `UID SEARCH` + `FETCH` | `GET …/messages?before=&limit=`, 50 par page (A:60) ; résumé `uid, size, flags, received, subject, from` (M:84-100) | **oui** : ni `to`, ni `messageId`/`references`, ni pièce jointe, ni verdict | 39, 20 |
| 12 | Enveloppe complète | `ENVELOPE` | `GET …/messages/{uid}` | non ; contenu exact de `structure` **non vérifié** | |
| 13 | Fils de conversation | local | ligne 12, message par message | **oui, coût** : une requête par message, sous le débit de l'appareil | 39 |
| 14 | Lire sans marquer lu | `BODY.PEEK[]` | `GET …/messages/{uid}/raw`, `Range` accepté | non ; aucune lecture ne touche les drapeaux | |
| 15 | Marquer lu | `STORE +FLAGS` | `PATCH …/messages/{uid}` | non ; mais pas d'`ETag`/`If-Match` | 42 |
| 16 | Drapeaux | `STORE` | même `PATCH`, vocabulaire fermé de dix (`ams-proto-imap/src/flags.rs`) | **oui** : pas de mot-clé libre, donc pas d'étiquette | 46 |
| 17 | Tout marquer lu | local | un `PATCH` par message | **oui, coût** | 42 |
| 18 | Déplacer | `UID MOVE` | `POST …/move`, groupé | non | |
| 19 | Copier | `UID COPY` | `POST …/copy`, groupé | non | |
| 20 | Vers la corbeille | `MOVE` | `move` vers la corbeille | **oui** : la corbeille n'est pas désignée (ligne 6) | 38 |
| 21 | Suppression définitive | `\Deleted` + `EXPUNGE` | `DELETE …/messages/{uid}`, en un geste | non | |
| 22 | `APPEND` | `APPEND` | `POST …/messages`, dépôt sans remise, 1 Mio | non ; date interne fournie par le client : **non vérifié** | |
| 23 | Brouillons | `APPEND \Draft` | `POST /v1/drafts`, `GET`/`HEAD`/`DELETE …/{id}`, `…/store`, `…/send` (`submit`) | **oui** : le corps ne se remplace pas (correction 3) | 41 |
| 24 | Pièces jointes à l'envoi | `BDAT` | `POST …/attachments`, `PUT …/attachments/{n}` par morceaux | non ; plafonds de taille **non vérifiés** | |
| 25 | Pièces jointes à la lecture | `BODY.PEEK[n]<o.l>` | `GET …/parts/{partie}` avec `Range` | non ; décodage du transfert **non vérifié** | |
| 26 | Envoi | `MAIL`, `RCPT`, `DATA` | `POST /v1/submissions`, `POST /v1/drafts/{id}/send` ; 64 destinataires (A:99) ; `Idempotency-Key` | **oui** : relais vers l'extérieur seulement si la file sortante existe, et non annoncé ; un destinataire refusé refuse tout le dépôt ; pas de DSN | 43, 45 |
| 27 | Copie dans Envoyés | `APPEND` | faite par le serveur (`copier_dans_envoyes`, A:2755) | non ; ne pas la doubler | |
| 28 | Nouveaux messages | `IDLE` | `GET …/changes?since=` (sondage) ; `/v1/me/push` (réveil APNs, FCM, Web Push, appareil enrôlé seulement) | **oui** : rien pour un client de bureau sans ces canaux | 44 |
| 29 | Synchronisation incrémentale | `CONDSTORE`, `QRESYNC` | `GET …/changes?since=`, `410` si trop ancien | non | |
| 30 | Recherche | `UID SEARCH` | `POST …/search` : critères en **et** seulement (`seen` … `text`, M:2184-2195), 256 résultats ; **portée `mail` écriture** parce que c'est un `POST` | **oui** : ni `or`/`not`, ni dates ; impossible avec un jeton de lecture | 40 |
| 31 | Boîtes d'autrui | `NAMESPACE`, ACL | `GET /v1/me/delegations` ; `/v1/accounts/{compte}/mailboxes/…` | non | |
| 32 | Quarantaine | — | dossier ordinaire, non désigné | **oui** : ni rôle, ni sortie avec effet au registre | 10, 21, 38 |
| 33 | Règles de tri | ManageSieve | aucune | **oui** : exécutées par le serveur au dépôt, décidé par l'ADR-281 du projet Air (renvoi daté du 2027-01-02 à l'étape 47 d'[`analyse-a-la-reception.md`](analyse-a-la-reception.md)) ; routes `/v1/me/rules` non écrites | 47 |
| 34 | Quotas | `GETQUOTA` | aucune ; aucun quota dans le code | **oui** : conception à part (correction 4) | 47 |
| 35 | Contacts | — | aucune | **oui** : conçus au §2, portée `contacts` du jeton v2 (D10) | 28-31 |
| 36 | Verdict du serveur | — | aucune | **oui** : conçu (§7.2 du document frère) ; lu **par l'API seulement** (D3) | 19, 20 |
| 37 | Contrôlé ou non par AMS | — | aucune | **oui** : un message sans entrée au registre rend `gris`, comme une soumission ; l'API doit dire lequel des deux | 20 |
| 38 | Transit `Received` décodé | — | `…/raw` seulement | **oui** : « sûr » n'est connu que du serveur ; le détail par étape reste à décrire dans `/analysis` | 20 |
| 39 | SPF, DKIM, DMARC | — | `Authentication-Results` dans `…/raw` | **oui** : par `/analysis` | 20 |
| 40 | En-tête de verdict | — | non écrit aujourd'hui | **oui** : en-tête scellé, repli des clients IMAP (D3) | 2, 5, 9 |
| 41 | Corriger un verdict | — | aucune | **oui** | 21 |
| 42 | Journal et appareils | — | `GET /v1/me/audit`, `/v1/me/devices`, `/v1/me/app-passwords` | non pour l'utilisateur ; **oui** pour l'agent (D4) | 23 |
| 43 | Garde-fous | — | débit par appareil, `429`, corps JSON 64 Kio, messages 1 Mio, 50 par page | non ; le client doit gérer `429` | |

**Décompte** : 43 lignes ; 22 portent un manque, dont 10 de route absente
(32 à 41) et 12 de forme ou de coût sur une route qui existe (2, 6, 11, 13, 16,
17, 20, 23, 26, 28, 30, 42) ; 21 sans manque, dont une substitution (4).

### 3.3 Les manques, par gravité

1. **Le verdict n'existe pas** (36 à 41) : c'est la promesse d'Air Courrier, et
   D3 rend l'API obligatoire pour le lire. Étapes 19 et 20, puis 21.
2. **Les dossiers n'ont pas de rôle** (6, 20, 32) : corbeille, quarantaine,
   indésirables ne se désignent pas, et le client ne doit pas deviner. Étape 38,
   la moins coûteuse : le serveur connaît déjà les usages.
3. **Le résumé de liste est maigre** (11, 13) : étape 39.
4. **Pas de réveil pour un client de bureau** (28) : étape 44.
5. **Soumission** (26) : étapes 43, 45.
6. **Brouillons non modifiables** (23) : étape 41.
7. **Recherche** (30) : étape 40.
8. **Concurrence** (15, 16, 17) : étape 42.
9. **Étiquettes, règles, quotas** (16, 33, 34) : conceptions à part, 46 et 47.
10. **Capacités** (2) : étape 43.

Toutes ces lignes ont une étape au §10 du document frère ; aucune n'était déjà
couverte par la conception, hors le verdict (19 à 21), la quarantaine (10) et
les contacts (28 à 31).

### 3.4 Le verdict de bascule

**Bascule partielle possible, usage par usage ; bascule totale impossible
aujourd'hui.** La lecture (liste, message, parties, changements, compteurs), le
classement (`copy`, `move`), la suppression, le dépôt, l'envoi simple et la clef
d'appareil sont couverts — et parfois mieux qu'IMAP (compteurs en un appel,
lecture partielle, synchronisation incrémentale, aucune lecture qui marque lu).
Air Courrier peut basculer ces usages un à un.

Il **ne peut pas basculer** le verdict avant les étapes 19 et 20, ni la corbeille
et la quarantaine avant l'étape 38. Ordre recommandé : **38** (rôles, peu
coûteux), **19 et 20** (verdict), **39** (résumé), puis 40, 41, 42 et 44 avant de
retirer IMAP du client.
