# L'analyse à la réception — et l'API qui en rend compte

*Conception, 2026-12-21. Décisions de l'auteur du projet prises comme acquises :
une API publique qui comble ce qu'IMAP, SMTP et POP3 ne savent pas faire ; une
réception **plus lente** acceptée si l'analyse est plus complète **avant le
dépôt**, dans la transaction SMTP, avec un budget d'environ une minute par
message ; un verdict rouge qui met **en quarantaine d'abord**, et ne refuse pas.
**Rien de ce document n'est écrit dans le code** sauf ce que la section 1 cite.*

Ce document prolonge deux autres, sans les remplacer :
[`plan-anti-abus.md`](plan-anti-abus.md) (les contrôles d'enveloppe) et
[`registre-de-reception.md`](registre-de-reception.md) (le registre et ses
couleurs). Là où il les contredit, il le dit, et la section 11 liste ce qui
reste à trancher. Le compte administrateur, l'annuaire de contacts et le passage
d'Air Courrier à l'API sont conçus dans un document frère,
[`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) ; ses étapes sont
numérotées ici, à la suite (§10), et ses décisions figurent dans le tableau
ci-dessous.

## Décisions du BDFL du 2026-12-21

Les treize questions de la version précédente de ce document (et de son document
frère) ont reçu réponse le 2026-12-21. Elles sont devenues des **décisions du
BDFL**, numérotées **D1 à D13** dans l'ordre des anciennes questions, et
reportées dans le texte à l'endroit qu'elles gouvernent. Le BDFL a aussi
tranché le même jour le principe du partage de réputation entre serveurs : ce
sont **D14 à D19** (§7.5.1). Le même jour encore, un hameçonnage reçu que ce
plan n'aurait pas vu a conduit à **D20 à D26** (§3.5, §3.6), puis à une base de
réputation persistante, **D27 à D30** (§7.6). Enfin, les questions et points
d'interprétation qui restaient ont reçu réponse le même jour : **D31 à D38**. Ce
qui reste ouvert est au §11.

| # | Décision du BDFL (2026-12-21) | Reportée en |
|---|---|---|
| D1 | Adresse listée en **SBL ou XBL** : refus `554` à la connexion. **Tout le reste** va en quarantaine | §2.1, §5.1, étape 12 |
| D2 | AMS crée **toujours** un dossier « Quarantaine » ; un rouge n'est **jamais** déposé dans la boîte de réception | §4.3, étape 10 |
| D3 | Air Courrier lit le verdict **uniquement par l'API** (registre), jamais dans l'en-tête ; l'en-tête, **scellé**, n'est que le repli d'affichage des clients IMAP ordinaires | §4.1, §4.2, étape 5 |
| D4 | Agent IA : une **clef enrôlée comme un appareil** ; droits restreints par défaut (**lecture et diagnostic**), **date d'expiration**, révocable seule | §7.4 |
| D5 | Administration depuis Air Courrier **par étapes** : (1) consultation — état, files, registre, quotas ; (2) gestion des comptes, **avec confirmation à chaque action**. Restent sur la machine au début : `config write`, DKIM, **suppression de compte**. Toujours depuis un **appareil enrôlé par clef** et désigné administrateur | §7.3 ; document frère §1 ; étapes 24 à 27, 34 à 37 |
| D6 | **Rouge à elles seules, quatre raisons** : domaine inexistant ; DMARC en échec avec `p=reject` ; pièce jointe exécutable déguisée ; formulation de paiement avec échec d'authentification. Les autres raisons **s'additionnent**. **D'abord deux semaines d'observation** : verdict calculé et enregistré, rien en quarantaine ; mesurer les erreurs, puis ajuster les seuils | §3.1, §3.2, étapes 4, 9, 10 |
| D7 | Administration à distance : **seulement** par une clef d'appareil **désignée administrateur depuis la machine elle-même** ; cet appareil administre ensuite à distance. La règle actuelle (jeton `Admin` réservé à la machine) est **réécrite** dans ce sens | §7.3 ; document frère §1.1 et §1.4 |
| D8 | Suppression de compte : **réservée à l'outil local** pour l'instant. Adresses permises pour obtenir le jeton d'administration : **oui, d'abord en observation** (préfixes IPv6 changeants chez certains fournisseurs) ; la clef reste la vraie protection | document frère §1.2, §1.3 ; étapes 26, 36 |
| D9 | **Vert : DMARC aligné suffit** ; être dans les contacts n'est pas requis. Un contact connu est un plus ; un inconnu qui imite le **nom affiché** d'un contact devient un signal d'alerte | §3.1, §3.2 ; document frère §2.4 ; étape 32 |
| D10 | Portée « contacts » : **attend le jeton v2** ; elle n'est **pas** rangée sous `mail` | document frère §2.2 ; étape 31 |
| D11 | vCard : les propriétés inconnues sont **conservées telles quelles**, avec un plafond de taille | document frère §2.1, §2.6 ; étape 28 |
| D12 | Chiffrement de l'annuaire : **clef du serveur, propre à chaque compte** (garde le signal d'analyse et CardDAV) | document frère §2.7 ; étape 29 |
| D13 | Agent IA et contacts : par défaut **seulement** « cette adresse est-elle un contact ? » → oui/non + nom. La liste entière exige **l'accord explicite de l'utilisateur pour la session**, inscrit au journal | document frère §2.7 ; étape 33 |
| D14–D19 | Réputation entre serveurs AMS : permise, tiers compris, **seulement** sur déclaration explicite des deux administrateurs, en commençant par les deux serveurs de l'exploitant ; accord révocable ; pairs authentifiés par clef, échange chiffré ; seulement des verdicts sur des identités authentifiées ; réputation reçue pondérée, jamais rouge seule, pair coupable ; journal des échanges | §7.5.1 ; étapes 55 à 60 |
| D20 | **Usurpation de marque par le nom affiché** : un nom affiché qui est celui d'une marque ou d'un fournisseur connu — registraire ou hébergeur du domaine du destinataire, banques, transporteurs, liste locale enrichie par l'administrateur — sur un domaine qui ne lui appartient pas. Orange, famille `marque` | §3.5.1, §3.2 ; étapes 61, 62 |
| D21 | **Âge du domaine par RDAP** : moins de six mois → orange, famille `domaine` ; cache, requête bornée dans le temps, débit des serveurs RDAP respecté ; échec = indéterminé, **jamais rouge**. Le numéro de série SOA n'est qu'un indice, jamais une source | §3.5.2, §2.1 ; étapes 63, 64 |
| D22 | **Domaine du destinataire dans l'objet, avec une formulation de paiement** (français, anglais, **allemand, italien**). Orange, famille `objet` | §3.5.3 ; étape 65 |
| D23 | **Gabarit non rempli** (`{{…}}`, `%FIRSTNAME%`, `[[…]]`…) : signal fort de campagne automatisée ; bornes ; faux positifs des messages techniques traités. Orange, famille `gabarit` | §3.5.4 ; étape 66 |
| D24 | **Absence de DMARC** sur le domaine de l'expéditeur : orange léger, **jamais seul**, famille `dmarc` — **interprétation changée par D28** | §3.5.5 ; étape 67 |
| D25 | **D20 + D21 + D22 réunies = rouge** : trois familles distinctes, selon le cumul déjà écrit (§3.1) | §3.5.6 ; étape 68 |
| D26 | Le cas qui a conduit à D20–D25 est reproduit par un **cas d'essai fabriqué**, verdict attendu raison par raison ; il devient un test | §3.6 ; étape 68 |
| D27 | **Base de réputation persistante** dans AMS, par entité (domaine, adresse d'expédition, IP ou préfixe) : faits relevés et datés, historique des verdicts, signalements, réputation reçue des pairs ; **note expliquée**, chaque facteur avec son poids et sa date ; les faits expirent puis sont revérifiés | §7.6 ; étapes 69 à 72 |
| D28 | **L'absence de DMARC abaisse la note** du domaine. Une note basse est une raison, famille `reputation`. L'absence de DMARC **seule** ne rend toujours pas orange ; elle fait baisser la note, qui est visible | §3.2, §3.5.5, §7.6.2 ; étapes 67, 70, 72 |
| D29 | **API** : un appel « réputation » par message (entités en jeu, note, facteurs) ; un appel par entité pour l'administrateur, avec **correction manuelle journalisée** ; portée du jeton v2 ; droits d'un agent IA | §7.6.3 ; étapes 73, 74 |
| D30 | Le bouton « Réputation » d'Air Courrier n'apparaît que pour un compte servi par AMS, via l'API | §7.6.3 |
| D31 | **L'objet, signal plus faible que le corps** : une formulation de paiement dans l'objet ne compte **qu'avec** un échec d'authentification ou un nom usurpé ; orange, jamais rouge seule. La règle du corps est inchangée. Vaut aussi pour le cœur d'Air Courrier (règles `client-0.11`, dépôt `air`) | §3.2, §3.4, §3.5.3 ; étape 65 |
| D32 | **Table des marques pré-remplie** avec les fournisseurs des domaines hébergés — registraire, hébergeur DNS, fournisseur `MX` —, puis complétée par l'administrateur | §3.5.1 ; étape 62 |
| D33 | Message **non authentifié sans aucune raison** : **gris « Non vérifié »**, jamais vert | §3.1 ; étape 4 |
| D34 | Échange entre serveurs : **par l'API, en tirage**, toutes les **15 minutes**, recul en cas d'échec ; **JSON strict, schéma versionné** | §7.5.1 ; étape 60 |
| D35 | Le refus **SBL/XBL** attend lui aussi les deux semaines d'observation | §5.1 ; étape 12 |
| D36 | Les mises en quarantaine **DMARC existantes restent rouges** | §3.1 |
| D37 | **N = 3** familles distinctes pendant l'observation, en plus de la règle de D25 | §3.1 ; étapes 4, 9 |
| D38 | Le nom du champ `AMS-Verdict` se **fige à l'étape 5** | §4.1 ; étape 5 |

Les garde-fous de la réputation partagée (§7.5) sont des **décisions proposées**,
notées R1 à R7 : elles ne sont pas encore celles du BDFL.

## 1. Ce qui existe déjà — vu dans le code

| Pièce | Où | Ce qu'elle fait |
|---|---|---|
| Existence du domaine de l'expéditeur | `ams-loop-tokio/src/spf.rs:189`, `ams-session/src/smtp.rs:388` | `MX`, repli `A`/`AAAA`, `MX` nul (RFC 7505), panne → `451`. Cinq états, jamais repliés sur deux |
| SPF | `ams-loop-tokio/src/spf.rs`, `ams-session/src/smtp.rs:1719` | Au `MAIL FROM:`, par `Action::CheckSender` |
| SPF **puis** domaine, l'un après l'autre | `ams-loop-tokio/src/connection.rs:1014-1015` | Deux `await` successifs : **pas en parallèle** |
| DKIM, puis DMARC | `ams-loop-tokio/src/connection.rs:1693-1760`, `dmarc.rs:174` | En fin de `DATA`, une fois le corps lu ; rien n'est évalué pour une soumission authentifiée |
| Quarantaine DMARC | `ams-loop-tokio/src/connection.rs:1745`, `ams-server/src/delivery.rs:664`, `:1172` | `--dmarc-quarantine-folder` ; le dossier **adopte** le fichier par `rename` ; un message écarté ne réveille personne (`delivery.rs:951`) |
| Place réservée en tête du message | `ams-store/src/maildir.rs:590-620`, `ams-mime/src/authres.rs:381` | 1 024 octets d'espaces, remplis par `write_all_at` une fois les verdicts connus |
| Retrait de champs d'en-tête | `ams-server/src/delivery.rs:836` | **Soumissions seulement** : `Bcc`, `Resent-Bcc`, `Authentication-Results`. Le courrier entrant n'est pas filtré |
| Registre de réception | `ams-config/schema/ams-registre.capnp:227`, `ams-config/src/registre.rs` | Transaction, SPF, DKIM, DMARC, destinataires (`ecarte`), en-têtes-indices (`EnTetes`, `:197`) |
| En-têtes-indices | `ams-config/src/registre.rs:1410` | `Message-ID`, `Date`, `From` (et leur nombre), `Reply-To`, `List-*`, ARC, condensat de l'objet, nombre de `Received` — **relevés, jamais jugés** |
| Résolution inverse | `ams-loop-tokio/src/connection.rs:551`, `registre.rs:77` | Lancée dès l'acceptation, attendue avant d'écrire |
| Résolveur | `ams-loop-tokio/src/resolver.rs:298-330` | Un délai **par question** (`--spf-timeout`, 5 s par défaut, `ams-admin-options/src/lib.rs:366`) ; **aucun cache** |
| Délais SMTP | `ams-loop-tokio/src/connection.rs:61-63` | Commande 300 s, `DATA` 600 s, poignée TLS 60 s |
| Lecture de structure MIME en flux | `ams-mime/src/structure.rs:141` | `BodyScanner`, sans retenir le message |
| Décodage QP/base64 par morceaux | `ams-mime/src/decode.rs:289` | `decode_chunk` |
| Lecture d'une `Date:` | `ams-mime/src/date.rs:141` | `read_date_time` |
| Liste des suffixes publics | `ams-dmarc/src/psl.rs:43` | Domaine organisationnel, donnée prêtée par l'appelant |
| Portées des jetons | `ams-api/src/scope.rs:23`, `:75-79` | Quatre domaines × lecture/écriture = **huit bits, tous pris** |
| Délégation | `ams-config/schema/ams-delegations.capnp:31` | Lecture, écriture, envoi ; consultée à chaque requête |

**Ce qui n'existe pas**, vérifié par recherche dans `crates/` : aucune liste
noire DNS (ni `dnsbl`, ni `client_checked`), aucun rappel SMTP, aucune analyse de
contenu (liens, texte caché, pièces jointes, paiement), aucun champ de verdict
dans le registre (`Transaction` s'arrête à `deposant @18`), aucune route d'API
qui rende un verdict, aucun quota, aucune règle, aucune notion d'agent.

## 2. L'architecture : un noyau pur, une boucle qui attend

La règle C1 ([`contraintes.md`](contraintes.md#c1--aucune-entrée-sortie-dans-les-protocoles-ni-dans-le-serveur))
décide de la forme. **L'analyse est une crate sans entrée-sortie** (`ams-analyse`,
à faire) : elle reçoit des morceaux d'octets, des réponses DNS déjà obtenues et
l'heure, et rend des constats. La boucle (`ams-loop-tokio`) résout, attend et
coupe ; la session compose les réponses SMTP. C'est le motif de
`Action::CheckSender`, et c'est le seul qui garde C2 (100 % de couverture)
atteignable.

**Un constat n'est pas un verdict.** Chaque étape rend un constat typé
(`Liste { zone, code }`, `Lien { affiche, cible }`…), et **une seule fonction
pure** compose le verdict à partir de tous. Les règles vivent là, versionnées, et
le registre garde les constats : on peut donc réévaluer un message ancien sous des
règles nouvelles, ce que [`registre-de-reception.md`](registre-de-reception.md) §1
demande.

### 2.1 Les étapes, dans l'ordre de la transaction

| # | Moment | Étape | Nature | Budget | En parallèle de |
|---|---|---|---|---|---|
| 0 | Au démarrage, puis une fois par jour — **hors transaction** | Registraire et hébergeur des domaines locaux : configuration, RDAP, `NS` (D20, §3.5.1) | réseau + pur | — | — |
| 1 | Acceptation, avant la bannière | Résolution inverse (**existe**) | DNS | 3 s | 2 |
| 2 | Idem | Listes DNS sur l'adresse du pair | DNS | 3 s | 1 |
| 3 | `MAIL FROM:` | SPF (**existe**) | DNS | 15 s | 4 |
| 4 | Idem | Existence du domaine (**existe**) | DNS | 5 s | 3 |
| 5 | Pendant `DATA` | Retrait des homonymes de l'en-tête AMS | pur, en flux | 0 | — |
| 6 | Idem | Cohérence des en-têtes ; **nom affiché contre les marques** (D20) ; **objet** : domaine du destinataire et formulation de paiement (D22) | pur, en flux | 0 | — |
| 6b | Idem, **dès la fin du bloc d'en-tête** | **Âge du domaine du `From:` par RDAP** (D21) : lancé ici, attendu en fin de `DATA` | HTTPS, cache d'abord | 5 s | 7, 8, 9 |
| 7 | Idem | Contenu : structure, pièces jointes, liens, texte caché, paiement, **gabarits non remplis** (D23) | pur, en flux | 0 | — |
| 8 | Fin de `DATA` | DKIM puis DMARC (**existe**) ; **absence de DMARC** relevée (D24) | DNS + calcul | 20 s | 6b, 9 |
| 9 | Idem | Listes DNS sur les domaines (`From`, `Reply-To`, liens) | DNS | 5 s | 6b, 8 |
| 10 | Idem, après 8 | Rappel SMTP, **seulement si** la condition du §6 tient | réseau | 20 s | — |
| 11 | Idem | Composition du verdict (note de réputation lue en mémoire, D27), en-tête, registre, base de réputation, remise | pur + disque | < 1 s | — |

**Pourquoi le contenu pendant `DATA` et non après.** Le message n'est jamais
gardé en mémoire (C3) : il part au disque morceau par morceau, et le condensat
DKIM se nourrit au passage (`delivery.rs:1056`). Les analyseurs de contenu se
nourrissent **au même endroit**, avec un état borné. Relire le fichier de `tmp/`
après coup coûterait une lecture disque par message pour rien.

**Pourquoi RDAP dès la fin de l'en-tête** (D21). Le domaine à dater est celui du
`From:`, qu'on ne connaît qu'en lisant l'en-tête ; le lancer là le fait courir
**pendant** que le corps arrive, au lieu de l'ajouter à la fin. Le plafond de
5 s est pris **dans** l'échéance de 60 s (§2.2), et une réponse en cache ne coûte
rien. Le registraire du domaine **du destinataire** (étape 0), lui, ne se cherche
jamais pendant une transaction : ce sont nos propres domaines, connus d'avance.

**Pourquoi le rappel après DMARC.** Il est coûteux et il touche un tiers : on ne
le lance que si rien d'autre n'a établi l'origine. DMARC `pass` le rend inutile,
et on ne le saura qu'en fin de `DATA`.

**L'étape 2 est la seule qui refuse avant le corps** (D1) : une adresse listée
en SBL ou XBL reçoit `554` avant la bannière, comme le prévoyait
[`plan-anti-abus.md`](plan-anti-abus.md) §3 ; tout autre code listé devient une
raison, et le message entre (§5.1). Deux refus antérieurs au corps existent déjà
et ne changent pas : le domaine de `MAIL FROM:` inexistant ou à `MX` nul sous
`--require-sender-domain` (`smtp.rs:2020-2040`, `550`), et DMARC `p=reject` sous
`--dmarc-enforce` (`connection.rs:1760-1761`, `usurpe`).

### 2.2 Le budget : une échéance, et non une somme de délais

**Une échéance unique de 60 s**, posée au premier octet de la réponse finale à
`DATA` attendue, et passée à chaque étape de la fin de transaction par
`timeout_at` — le motif que le résolveur emploie déjà (`resolver.rs:322`). Les
budgets du tableau sont des plafonds par étape **à l'intérieur** de cette
échéance, jamais au-delà.

Une minute est loin des limites du protocole : §4.5.3.2.6 de RFC 5321 laisse au
client **dix minutes** pour attendre la réponse à la fin des données. Le coût est
ailleurs : une connexion tenue une minute occupe une place de
`--max-connections`. Sur une petite machine, c'est **le** chiffre à mesurer avant
de fixer la valeur par défaut (étape 8 du §10).

Les étapes 1 à 4 ont leurs propres plafonds, hors de cette minute : elles
précèdent le corps.

### 2.3 La panne et le délai : jamais rouge par défaut de réponse

| Étape | Panne DNS ou délai dépassé |
|---|---|
| Existence du domaine | `451 4.4.3`, **comme aujourd'hui** (`smtp.rs:2045`) |
| SPF, DKIM | `temperror`, comme aujourd'hui |
| Listes DNS | constat `indetermine` — le message passe ; la zone est désarmée si la sonde échoue (§5.1) |
| Rappel SMTP | constat `indetermine` |
| RDAP (âge du domaine, D21) | constat `indetermine` ; **aucune** raison `domaine.recent`, et la règle de D25 ne s'applique pas |
| Échéance de 60 s atteinte | les étapes non finies rendent `indetermine`, la raison `analyse.incomplete` est posée |

**Une panne ne fait jamais rouge.** Transformer un incident DNS en quarantaine
générale, c'est le défaut que [`plan-anti-abus.md`](plan-anti-abus.md) a passé
toute la migration à rendre impossible.

**Mais une panne ne fait pas vert non plus.** Plusieurs de ces délais sont
**entre les mains de l'émetteur** : la clef DKIM se lit sur son domaine, le rappel
vise son `MX`. Un émetteur qui fait traîner ses propres réponses ne doit pas en
tirer avantage. Le vert exige donc un DMARC `pass` **constaté** ; un `indetermine`
ne le remplace jamais.

## 3. Le verdict

### 3.1 Les niveaux

Ceux de [`registre-de-reception.md`](registre-de-reception.md) §7, sans en
ajouter :

- **rouge** — mis en quarantaine (§4) ;
- **orange** — remis dans la boîte de réception, signalé ;
- **vert** — « authentifié », **jamais « sûr »** : un DMARC `pass` aligné
  **suffit** (D9). Être dans les contacts du destinataire n'est pas requis ; c'est
  un plus, qu'Air Courrier peut montrer (`expediteur.connu`), pas une condition ;
- **gris** — non évalué : soumission authentifiée, message antérieur, analyse
  désactivée ; **et** « **Non vérifié** » : message non authentifié qui ne porte
  **aucune** raison — ni vert, faute de DMARC `pass`, ni orange (D33). Le
  libellé distingue les deux cas ; aucun n'est jamais vert.

**Ce qui écarte la définition de [`registre-de-reception.md`](registre-de-reception.md) §8**,
qui disait « authentifié **et connu** » : D9 la remplace. Ce document-là sera à
réécrire en même temps que l'étape 4.

**Le rouge exige l'une des quatre raisons fortes, ou un cumul** (D6), jamais un
total de points pondérés. [`plan-anti-abus.md`](plan-anti-abus.md) refuse le
score parce qu'il rend le moteur impossible à déboguer et à couvrir : la
composition est une suite de règles écrites, chacune testée seule, et la première
qui conclut au rouge le dit.

- **Les quatre raisons rouges à elles seules** (D6) : `domaine.inexistant`,
  `dmarc.fail-reject`, `piece.executable-deguisee`, `paiement.non-authentifie`.
- **Les autres s'additionnent** (D6) : chaque raison orange compte **un**, sans
  poids ; à partir d'un seuil **N** de raisons orange de **familles distinctes**
  (`entete`, `lien`, `piece`…), le verdict est rouge et la raison `cumul` est
  posée, avec la liste de ce qui a été compté. Compter des familles et non des
  raisons empêche trois variantes d'un même défaut de faire un rouge. **N = 3**
  pendant l'observation, en plus de la règle de D25 (D37) ; la valeur durable
  sort des deux semaines d'observation (étape 9).
- **Les listes DNS et la réputation partagée** suivent leurs propres règles :
  D1 pour les listes (§5.1), R4 pour la réputation (§7.5), D28 pour la note
  d'une entité (§7.6). Les raisons `reputation.*` forment **une seule famille** :
  quelles qu'elles soient, elles comptent **une** fois dans le cumul.
- **Ce que le mécanisme DMARC existant met déjà de côté** (`p=quarantine`,
  `From:` illisible, `connection.rs:1745-1761`) continue de l'être, sans attendre
  l'observation : ce n'est pas un verdict nouveau, c'est la politique publiée par
  le domaine. Le verdict de ces messages **reste rouge** (D36), avec la raison qui les a
  écartés, pour que la quarantaine et la pastille ne se contredisent jamais.

**D'abord deux semaines d'observation** (D6) : le verdict est calculé, écrit
dans l'en-tête et au registre, et **rien n'est mis en quarantaine**. On mesure
les erreurs — faux rouges relevés par les corrections des utilisateurs et par
`registre explique` —, on ajuste les seuils, puis seulement on applique
(étape 10).

### 3.2 Les raisons stables

Des identifiants ASCII en minuscules, `famille.cas`. **Un code publié ne change
jamais de sens** : on en ajoute, on n'en recycle aucun — Air Courrier et les agents
s'y fient. Premier jeu :

| Code | Constat | Niveau minimal qu'il impose |
|---|---|---|
| `domaine.inexistant` | Le domaine du `From:`, ou celui du `MAIL FROM:` quand `--require-sender-domain` n'est pas posé, n'a ni `MX` ni `A`/`AAAA` (sous l'option, `MAIL FROM:` est déjà refusé, `550`) | **rouge à lui seul** (D6) |
| `dmarc.fail-reject` | DMARC échoue, le domaine publie `p=reject`, et le serveur n'oppose pas (sans `--dmarc-enforce`, sinon le message est déjà refusé) | **rouge à lui seul** (D6) |
| `piece.executable-deguisee` | Pièce exécutable sous un autre visage : double extension (`facture.pdf.exe`), ou type déclaré inoffensif sur une extension exécutable | **rouge à lui seul** (D6) |
| `paiement.non-authentifie` | Formulation de paiement ou coordonnées bancaires, **et** authentification en échec (DMARC `fail`, ou ni SPF ni DKIM alignés) | **rouge à lui seul** (D6) |
| `dmarc.fail-quarantine` | DMARC échoue, `p=quarantine` : déjà écarté par le mécanisme existant | rouge (politique du domaine, §3.1) |
| `dmarc.from-illisible` | `From:` inutilisable (existe déjà comme `permerror`), déjà écarté | rouge (mécanisme existant, §3.1) |
| `dmarc.fail` | DMARC échoue, `p=none`, hors liste de diffusion | orange |
| `dmarc.fail-liste` | DMARC échoue, `List-Id` présent | orange |
| `spf.fail` | SPF `fail` | orange |
| `dkim.fail` | Une signature présente échoue | orange |
| `entete.date-absente`, `entete.date-illisible` | RFC 5322 §3.6 exige `Date:` | orange |
| `entete.date-future`, `entete.date-ancienne` | Écart à la réception au-delà d'un seuil (§3.3) | orange |
| `entete.message-id-absent`, `entete.message-id-illisible` | | orange |
| `entete.from-multiple` | `nombreFrom` ≠ 1 | orange |
| `entete.reply-to-etranger` | Domaine organisationnel du `Reply-To` ≠ celui du `From` | orange |
| `entete.nom-affiche-adresse` | Le nom affiché contient une adresse autre que la vraie | orange |
| `entete.sauts-excessifs` | Plus de `Received:` qu'un seuil | orange |
| `liste.ip` | Adresse du pair listée, hors SBL/XBL (refusées, D1) ; la zone et le code suivent | le niveau que l'exploitant donne à la zone, §5.1 |
| `liste.domaine` | Un domaine du message est listé | orange |
| `lien.trompeur` | Texte d'un lien affichant un domaine ≠ sa cible | orange |
| `lien.ip-litterale`, `lien.punycode-melange` | | orange |
| `texte.cache` | Texte rendu invisible (§3.4) | orange |
| `piece.executable`, `piece.double-extension`, `piece.macro` | Exécutable qui ne se déguise pas ; double extension non exécutable ; format à macros | orange |
| `piece.type-incoherent` | Type déclaré ≠ extension, sans exécutable | orange |
| `paiement.coordonnees` | IBAN ou coordonnées bancaires, authentification réussie mais `Reply-To` étranger | orange |
| `rappel.inexistant` | Le `MX` de l'expéditeur refuse l'adresse | orange |
| `reputation.partagee` | Verdict de fraude posé ailleurs sur la même identité authentifiée (§7.5) | orange ; **jamais rouge seul** (R4) |
| `reputation.pair` | Verdict de fraude reçu d'un pair déclaré (§7.5.1) | orange ; **jamais rouge seul** (D18) ; compte une fois dans le cumul |
| `marque.nom-usurpe` | Le nom affiché du `From:` est celui d'une marque connue (registraire ou hébergeur du domaine du destinataire, banque, transporteur, liste locale), et le domaine organisationnel du `From:` n'est pas l'un des siens (§3.5.1) | orange (D20) ; **même avec DMARC `pass`** |
| `domaine.recent` | Le domaine organisationnel du `From:` a moins de six mois d'après RDAP (§3.5.2) | orange (D21) ; RDAP en échec → `indetermine`, jamais cette raison |
| `objet.paiement-domaine` | L'objet porte le domaine d'un destinataire **et** une formulation de paiement, en français, anglais, allemand ou italien (§3.5.3) | orange (D22) |
| `objet.paiement-non-authentifie` | Formulation de paiement dans l'objet, **et** authentification en échec (comme `paiement.non-authentifie`) **ou** nom usurpé (`marque.nom-usurpe`, `expediteur.nom-usurpe`) (§3.5.3) | orange (D31) ; **jamais rouge seul** ; famille `objet`, comptée une fois avec la précédente |
| `gabarit.non-rempli` | Un champ de publipostage laissé tel quel (`{{…}}`, `%FIRSTNAME%`, `[[…]]`…) dans l'objet, le nom affiché ou le texte visible (§3.5.4) | orange (D23) |
| `dmarc.absent` | Le domaine du `From:` ne publie aucune politique DMARC, ni lui ni son domaine organisationnel (§3.5.5) | **aucun seul** (D24) ; ne compte pas parmi les N familles du cumul ; **abaisse la note** du domaine (D28, §7.6.2) |
| `reputation.basse` | Une entité authentifiée du message, ou le domaine du `From:` par ses seuls faits publics, a une note sous le seuil (§7.6.2) | orange (D28) ; **jamais rouge seul** ; famille `reputation` |
| `cumul` | N raisons orange de familles distinctes (§3.1), **ou** `marque.nom-usurpe` + `domaine.recent` + `objet.paiement-domaine` réunies quel que soit N (D25, §3.5.6) | rouge |
| `analyse.incomplete` | Échéance atteinte | aucun ; interdit le vert |
| `expediteur.connu` | `From:` dans l'annuaire du destinataire, origine authentifiée ([`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §2.4) | aucun ; un plus affiché, **pas une condition du vert** (D9) |
| `expediteur.connu-non-authentifie` | `From:` dans l'annuaire, origine non authentifiée | orange |
| `expediteur.nom-usurpe` | Expéditeur **inconnu** qui porte le nom affiché d'un contact | orange — **signal d'alerte** (D9), montré comme tel |

Les seuils et la table exacte sont **la version 1 des règles**, écrite dans le
code et dans le registre. Les niveaux suivent D6 ; les seuils (dates, sauts, N du
cumul) sortent des deux semaines d'observation, et chaque ajustement est une
nouvelle version des règles.

### 3.3 La cohérence des en-têtes

Tout se juge sur `EnTetes` (`registre.rs:1410`), qu'on relève déjà, plus l'heure
de réception. **Rien ne compare un en-tête à l'adresse du pair** : `Received:` et
`Message-ID` sont des indices, et la RFC elle-même interdit de refuser sur ce
genre d'écart (§4.1.4 de RFC 5321 pour le `HELO`). On juge la **forme** et la
**cohérence interne** : `Date:` lisible et plausible (seuils proposés : 15 min
dans le futur, 7 jours dans le passé), `Message-ID` présent et lisible, un seul
`From:`, `Reply-To` du même domaine organisationnel (la PSL existe,
`psl.rs:43`).

Le décompte des `Received:` existe ; **leur analyse saut par saut n'existe pas**
(`ams-mime/src/received.rs` n'écrit que) et n'est pas demandée ici.

### 3.4 Le contenu

Quatre analyseurs, chacun pur, borné, fuzzé, nourri morceau par morceau :

- **Structure et pièces jointes** — sur `BodyScanner` (`structure.rs:141`) : nom
  de fichier (`filename`, `name`, mots encodés décodés), extension, type déclaré.
  Liste fermée d'extensions exécutables et de formats à macros. Un exécutable
  **déguisé** (double extension, type déclaré inoffensif) est rouge à lui seul
  (D6) ; un exécutable qui se donne pour tel est orange.
- **Liens** — dans `text/plain` (URL nues) et `text/html` (`<a href>`). Le HTML
  demande un **tokeniseur borné** qui n'existe pas : il est à écrire, et c'est la
  pièce la plus exposée du document (entrée hostile, aucune grammaire fiable).
  On compare le domaine **affiché** au domaine **visé** ; on ne suit **aucun**
  lien.
- **Texte caché** — caractères invisibles (U+200B–U+200F, U+2060–U+2064, U+FEFF),
  contrôles bidirectionnels, et dans le HTML les styles `display:none`,
  `visibility:hidden`, `font-size:0`. Pas de rendu, pas de calcul de couleurs :
  les règles de couleur (texte blanc sur blanc) sont écartées, §9.
- **Paiement** — motif IBAN (avec sa clef de contrôle, ISO 13616), mots d'un
  lexique court en français et en anglais, **étendu à l'allemand et à l'italien**
  par D22 (§3.5.3), pour le corps comme pour l'objet — l'objet étant un signal
  **plus faible** que le corps (D31, §3.5.3). **Seul, il ne monte
  jamais au rouge** : un IBAN dans une facture légitime est l'usage normal du courrier. **Avec un
  échec d'authentification, il est rouge** (D6, `paiement.non-authentifie`) :
  c'est la fraude au virement, et l'authentification réussie est ce qui sépare la
  facture du fournisseur de son imitation.

Chacun a une **borne d'octets examinés** (proposition : 2 Mio de texte décodé par
message) ; au-delà, il rend ce qu'il a vu et pose `analyse.incomplete` — un
message de 50 Mio ne doit pas acheter son passage par sa taille, ni faire tomber
la machine.

### 3.5 L'hameçonnage authentifié : ce que le plan ne voyait pas (D20 à D25)

**Décisions du BDFL du 2026-12-21**, prises après un hameçonnage reçu le même
jour, que ce document, tel qu'il était, aurait laissé passer. Sa **forme**, et
rien d'autre (aucune donnée réelle n'est reprise ici) :

- le **nom affiché** est celui du **registraire réel** du domaine du destinataire ;
- l'**adresse** est sur un **autre** domaine, qui **existe** : `NS`, `A`, `MX`,
  SPF en `~all`, **aucun DMARC** ; il a environ **quatre mois**, d'après son
  numéro de série SOA ;
- l'**objet** est « *domaine du destinataire* — facture impayée », **en allemand** ;
- le **corps** est fait de **gabarits non remplis** (`{{ai:salutation}}`…) ;
- `Reply-To` est l'expéditeur lui-même.

Résultat aujourd'hui : `dmarc=none`, rien de rouge. **Le contrôle d'existence du
domaine** (`domaine.inexistant`) **ne l'aurait pas attrapé** : le domaine existe,
publie ce qu'il faut, et ne ment sur rien de ce que SPF, DKIM et DMARC vérifient.
C'est la leçon : **l'authentification prouve le domaine, pas la marque.** Un
fraudeur qui achète un domaine et le configure correctement passe toutes les
vérifications d'origine ; ce qui le trahit est **l'écart entre ce qu'il affiche
et ce qu'il est**, l'âge de son domaine, et la négligence de sa campagne.

Chaque décision a **sa** famille de raisons, pour que le cumul (§3.1) compte
des défauts différents et non trois fois le même.

#### 3.5.1 L'usurpation de marque par le nom affiché (D20) — famille `marque`

**Le constat.** Le nom affiché du `From:` est celui d'une **marque connue**, et le
domaine organisationnel du `From:` (PSL, `psl.rs:43`) n'est **aucun** des
domaines de cette marque → `marque.nom-usurpe`, orange.

**Les marques connues**, une table locale, bornée (proposition : 1 000 entrées,
64 caractères par nom, 16 domaines par entrée), chaque entrée étant un **nom** et
**les domaines organisationnels** qui lui appartiennent :

1. **Le registraire, l'hébergeur DNS et le fournisseur `MX` de chaque domaine
   local** (D32) — ceux du destinataire. Ce sont **nos** domaines : ils se connaissent d'avance, à
   l'étape 0 du §2.1, jamais pendant une transaction. Trois sources, dans
   cet ordre de confiance :
   - **la configuration** : l'administrateur déclare, par domaine local, le nom
     de son registraire et de son hébergeur, et leurs domaines (`config write`).
     C'est la seule source qui fait foi ;
   - **RDAP** (RFC 9083) sur le domaine local, au démarrage puis une fois par
     jour : l'entité de rôle `registrar` donne son nom (`fn` de la jCard,
     RFC 7095) et, par son `url` et son `email`, un domaine organisationnel.
     Ce qui est lu là **complète** la configuration et s'affiche à
     l'administrateur ; il ne la remplace pas ;
   - **les `NS` et les `MX`** du domaine local : leur domaine organisationnel est
     celui de l'hébergeur DNS, ou du fournisseur de courrier. Ils donnent un
     **domaine**, pas un nom : ils ne servent qu'à compléter l'entrée déclarée.
2. **La liste locale** de l'administrateur, qui ajoute ou retire des entrées
   (D32).

**Aucune liste fournie** de banques ou de transporteurs (D32) : une telle liste
n'entrerait qu'avec une source dont la licence permet la redistribution,
inscrite comme donnée livrée.

**Comment on compare les noms.** Le nom affiché est **écrit par l'attaquant** :
c'est une entrée hostile, et sa comparaison se fait dans le sens qui **trouve
plus**, jamais dans celui qui accepte plus. Le dépôt n'a **pas** de règle écrite
sous le nom « texte = entrée hostile » ; la consigne la plus proche est le relevé
`m5` de [`contraintes.md`](contraintes.md) (homoglyphes qui inventent des
domaines, « laissé au lot 2 »). D20 l'écrit donc ici :

1. décoder les mots encodés (`decode_encoded_words`, `ams-mime/src/decode.rs:65`) ;
   un jeu de caractères qu'on ne décode pas (relevé `M2` de `contraintes.md`)
   rend le constat `indetermine`, jamais « pas de marque » ;
2. **retirer et signaler** les invisibles et les contrôles bidirectionnels : leur
   présence dans un nom affiché pose déjà `texte.cache` ;
3. replier la casse, retirer les diacritiques, ramener la chasse (pleine et demi)
   et les **confusables** à leur squelette (Unicode UTS #39) — par une **table
   fermée et versionnée**, et non par une bibliothèque de normalisation entière ;
4. ne garder que lettres et chiffres, les séparations comptant pour une : `Re
   gis-traire` se lit `registraire` ;
5. ignorer les formes juridiques d'une liste fermée (`SA`, `SARL`, `GmbH`, `AG`,
   `S.p.A.`, `Ltd`, `Inc`…) ;
6. **la marque doit apparaître en mots entiers**, en tête ou seule
   (« Registraire Fictif », « Registraire Fictif — Facturation ») ; un nom de
   moins de quatre lettres après repli n'est jamais cherché, pour qu'aucune
   marque courte ne frappe tous les messages.

**Ce que ce n'est pas.** Ce n'est **pas** `expediteur.nom-usurpe` (D9), qui compare
au carnet d'adresses du destinataire ; c'est la même idée, contre une table de
marques. Et ce n'est **pas** effacé par l'authentification : un DMARC `pass`
**sur le domaine du fraudeur** ne dit rien de la marque. `marque.nom-usurpe` est
donc posée **même avec DMARC `pass`**.

**Faux positifs attendus** : un vrai registraire qui écrit depuis un domaine que
ni la configuration ni RDAP ne lui connaissent ; une banque qui sous-traite ses
envois. La réponse est l'entrée de la table, enrichie par l'administrateur — et
les deux semaines d'observation (D6) les mesurent avant tout effet.

#### 3.5.2 L'âge du domaine par RDAP (D21) — famille `domaine`

**Le constat.** Le domaine organisationnel du `From:` a été enregistré il y a
**moins de six mois** (183 jours) → `domaine.recent`, orange. La source est
l'événement `registration` de la réponse RDAP (RFC 9083 §4.5), et **elle seule**.

**Le SOA n'est qu'un indice.** Le numéro de série prend souvent la forme
`AAAAMMJJnn` (une recommandation de RFC 1912 §2.2, pas une règle) : il dit quand
la zone a été modifiée, s'il suit cette forme, et rien de la naissance du
domaine. Il n'entre **ni** dans le constat **ni** dans le verdict ; il peut
figurer au registre comme indice, sous ce nom.

**Le serveur à interroger** se lit dans l'amorçage de l'IANA (RFC 9224, fichier
`dns.json`), relu une fois par jour, gardé sur disque, et seule source des
adresses interrogées : **HTTPS seulement**, aucune adresse privée ni locale
(les cibles interdites du rappel, §6.3), au plus **une** redirection, en HTTPS,
vers un nom public. Le motif de récupération existe déjà pour MTA-STS
(`ams-loop-tokio/src/mtasts.rs:148`, `:197`).

**La réponse est une entrée hostile** : corps lu jusqu'à **64 Kio**, imbrication
bornée, et l'on n'en extrait **que** les `events` dont l'`eventAction` vaut
`registration`, avec une date RFC 3339 lue par un lecteur strict. Tout le reste
est ignoré sans être interprété. Lecteur pur, fuzzé.

**Le cache**, par domaine organisationnel :

| Réponse | Gardée |
|---|---|
| Date d'enregistrement lue | **30 jours** — une date ne change pas, sauf domaine abandonné puis repris |
| Domaine de plus de six mois | 30 jours aussi, sans requête avant |
| Aucun serveur RDAP pour ce suffixe | **1 jour** |
| Réponse sans date d'enregistrement | **1 jour** |
| Délai, `429`, `5xx`, réponse illisible | **15 minutes** — pour ne pas marteler un serveur en difficulté |

**Le respect des serveurs RDAP.** Au plus **une** requête à la fois par serveur,
au plus **une par seconde** et un plafond **par heure** par serveur (proposition :
300) ; un `429` est honoré, son `Retry-After` compris, et coupe ce serveur pour
la durée dite (au moins 15 minutes) ; aucun renouvellement anticipé du cache ;
un en-tête `User-Agent` qui nomme le logiciel, pas l'exploitant. Au-delà du
plafond, la requête n'est **pas** faite : constat `indetermine`.

**La dégradation.** Délai dépassé (5 s, dans l'échéance de 60 s), plafond atteint,
suffixe sans RDAP, réponse sans date : **indéterminé**, jamais `domaine.recent`,
**jamais rouge** (§2.3). Désactivable (`--rdap off`) ; désactivé, tout est
`indetermine`.

**Ce que la requête révèle.** Le domaine d'un expéditeur, au registre de son
suffixe : jamais un destinataire, jamais un compte, jamais un contenu.

**Ce que D21 change ailleurs.** [`registre-de-reception.md`](registre-de-reception.md)
plaçait RDAP en **enrichissement différé** (§3.4 et lot 4) et proposait
« moins de 90 jours » (§8) : D21 le fait entrer dans la transaction et fixe six
mois. Ce document-là sera réécrit avec l'étape 4, comme pour D9.

**Limite écrite, non vérifiée** : tous les registres ne publient pas la date
d'enregistrement par RDAP, et plusieurs suffixes nationaux n'ont pas de serveur
RDAP inscrit à l'IANA. **Lesquels**, et en particulier si les suffixes allemand
et italien publient cette date, **n'a pas été vérifié** pour ce document. Sur un
tel suffixe, D21 rend toujours `indetermine` — et D25 ne s'applique pas (§3.5.6).

#### 3.5.3 Le domaine du destinataire dans l'objet (D22) — famille `objet`

**Le constat.** L'objet porte **le domaine d'un destinataire local** de la
transaction **et** une **formulation de paiement** → `objet.paiement-domaine`,
orange. Le constat se pose **par destinataire**, comme `expediteur.*` (étape 32).

- **L'objet** est décodé (mots encodés, mêmes limites qu'en §3.5.1) et lu pendant
  `DATA`, en flux. Seul son condensat va au registre
  ([`registre-de-reception.md`](registre-de-reception.md) §7) : le constat ne
  garde **pas** le texte.
- **Le domaine** se cherche en entier, en ASCII, casse ignorée, entre deux
  frontières de mot (`example.com`, pas `myexample.com`). Le seul libellé
  (`example`) **n'est pas** cherché : il frapperait toute marque homonyme.
- **La formulation de paiement** : un lexique **fermé**, en français, anglais,
  **allemand et italien** — facture, paiement, renouvellement ; impayé, en retard,
  refusé, échu ; « unbezahlt », « Rechnung », « Mahnung », « fattura »,
  « insoluta », « sollecito »… Le client d'Air (règles `client-0.10`) a un
  lexique de cette sorte dans les quatre langues ; **aligner** les deux est
  souhaitable, mais **rien ne vérifierait** qu'ils restent alignés.
- **Pourquoi l'objet, quand le client d'Air avait décidé de ne pas le lire**
  (règles `client-0.10` ; D31 l'y fait entrer, en signal faible, en `client-0.11`).
  Le client cherchait une formulation de paiement **seule**, et sa mesure montre que
  l'objet relève autant d'honnêtes que d'imitations. Ici, la formulation ne suffit
  pas : il faut **le domaine du destinataire écrit dans l'objet**, ce qu'une
  facture honnête fait rarement (elle nomme le client ou un numéro, pas son nom
  de domaine). Cette rareté est une **hypothèse**, que l'observation (D6)
  mesurera.
- **Ce qui n'est pas vu** : une autre langue ; un synonyme hors lexique ; le
  domaine écrit autrement (sans son suffixe, en Unicode quand le domaine local
  est en A-label, avec un homoglyphe) ; un objet dans un jeu de caractères non
  décodé.

**L'objet, signal plus faible que le corps (D31).** Une formulation de paiement
dans l'objet, **même sans** le domaine du destinataire, pose
`objet.paiement-non-authentifie` **seulement** avec un échec d'authentification
(la condition de `paiement.non-authentifie`) **ou** un nom usurpé
(`marque.nom-usurpe`, `expediteur.nom-usurpe`). Orange, **jamais rouge seule** :
le corps, lui, rend rouge par D6, inchangé. Elle est de la famille `objet`, comme
`objet.paiement-domaine` : un même objet ne compte qu'**une** fois au cumul.

#### 3.5.4 Le gabarit non rempli (D23) — famille `gabarit`

**Le constat.** Un champ de publipostage laissé tel quel → `gabarit.non-rempli`,
orange. C'est un **signal fort** de campagne automatisée : un expéditeur qui
écrit à une personne remplit ses champs, une machine qui écrit à dix mille
les oublie.

**Les formes cherchées**, une grammaire **fermée** :

| Forme | Exemple | Condition |
|---|---|---|
| `{{ identifiant }}`, `{{ préfixe:identifiant }}` | `{{ai:salutation}}`, `{{ first_name }}` | toujours |
| `{% … %}` | `{% if name %}` | toujours |
| `[[ identifiant ]]` | `[[Prenom]]` | toujours |
| `*\|IDENTIFIANT\|*` | `*\|FNAME\|*` | toujours |
| `${identifiant}` | `${firstName}` | toujours |
| `%IDENTIFIANT%` | `%FIRSTNAME%` | **seulement** si l'identifiant est d'une liste fermée de noms de champ (prénom, nom, société, adresse, civilité… en quatre langues) : `%APPDATA%` ou `%PATH%` ne comptent pas |

Un identifiant : 1 à 64 caractères parmi lettres ASCII, chiffres, `_`, `.`, `-`,
`:` ; espaces permis autour. Rien d'autre n'est reconnu.

**Où** : l'objet, le nom affiché, et le **texte visible** des parties
`text/plain` et `text/html` (après le tokeniseur de l'étape 15). **Pas** dans les
pièces jointes, **pas** dans `<pre>`, `<code>` ni les lignes citées (`>`), **pas**
dans une partie `text/x-diff` ou de code.

**Les faux positifs, et ce qu'on en fait.** Un message **technique** légitime peut
porter ces formes : une liste de développeurs qui parle de Jinja ou de Handlebars,
une notification d'intégration continue qui cite un modèle, une documentation.
Trois garde-fous :

- un message portant `List-Id` relève le constat **sans** poser la raison ;
- les exclusions de lieu ci-dessus (code, citation, pièce jointe) ;
- **une seule occurrence dans le corps ne suffit pas** : il en faut deux, **ou**
  une seule dans l'objet ou le nom affiché — là où aucun texte technique n'a de
  raison de l'écrire.

**Bornes** : lecture dans la borne de texte du §3.4 ; au plus 64 occurrences
comptées ; l'automate est linéaire, sans retour arrière, nourri morceau par
morceau (un `{{` coupé entre deux morceaux est vu).

#### 3.5.5 L'absence de DMARC (D24) — famille `dmarc`

**Le constat.** Ni le domaine du `From:` ni son domaine organisationnel ne
publient de politique DMARC → `dmarc.absent`. Le code la distingue déjà :
`DmarcVerdict::NoPolicy` (`ams-loop-tokio/src/dmarc.rs:262`, `:267`), qui donne
`dmarc=none` dans `Authentication-Results` (`connection.rs:1227`). **Deux écarts à
corriger** à l'étape 67 : le même `NoPolicy` sert aussi à un enregistrement
**illisible** (`dmarc.rs:287`), qui n'est pas une absence ; et le registre
n'écrit **rien** de DMARC quand il n'y a pas de politique (`connection.rs:1762-1765`,
`report` vide) — l'absence doit s'y lire.

**« Orange léger, jamais seul »**, lu ainsi (lecture confirmée le 2026-12-21),
**et complété par D28** :

- `dmarc.absent` **seul ne rend pas orange** : il est affiché, et il interdit déjà
  le vert de fait, puisque le vert exige un DMARC `pass` (D9) ;
- il **ne compte pas** parmi les N familles du cumul : quantité de petits domaines
  honnêtes ne publient pas de DMARC, et deux défauts bénins plus celui-là ne
  doivent pas faire un rouge ;
- il **accompagne** : avec au moins une autre raison orange, il figure dans la
  liste des raisons, et le message est orange par cette autre raison ;
- **il abaisse la note du domaine** (D28) : c'est un facteur daté de la base de
  réputation (§7.6.2), visible dans l'appel « réputation ». Son poids est borné
  de sorte qu'il ne fasse **jamais seul** passer la note sous le seuil : le
  garde-fou de D24 tient, et la baisse se voit.

#### 3.5.6 Le cumul nommé (D25)

**`marque.nom-usurpe` + `domaine.recent` + `objet.paiement-domaine` réunies =
rouge.** Trois familles distinctes (`marque`, `domaine`, `objet`) : c'est le cumul
du §3.1 à N = 3, la valeur de départ de l'observation. Pour que ce rouge ne
dépende pas de la valeur de N qui sortira des deux semaines d'observation, la
réunion des trois est une **règle écrite à part** de la composition : elle pose
`cumul`, avec ses trois raisons, **quel que soit N**. Ce n'est pas un poids :
c'est une règle nommée, testée seule, comme les autres.

- **Sans** `domaine.recent` (RDAP indéterminé, suffixe sans RDAP), la règle ne
  s'applique pas : le message tombe sous le cumul ordinaire, à N familles.
- `gabarit.non-rempli` et `dmarc.absent` **ne sont pas** dans la règle : le
  premier s'ajoute au cumul ordinaire ; le second n'y compte pas (D24).

### 3.6 Le cas d'essai fabriqué (D26)

La forme du §3.5, reproduite avec des noms **inventés** et des domaines
**réservés** (RFC 2606) : elle deviendra un test de bout en bout (étape 68).
Rien n'y vient du message réel.

**Le décor** (résolveur et serveur RDAP factices) :

| Élément | Valeur |
|---|---|
| Domaine local du destinataire | `example.com` |
| Destinataire | `alice@example.com` |
| Registraire d'`example.com` (configuration) | « Registraire Fictif SA », domaines `registraire-fictif.example` |
| Hébergeur DNS d'`example.com` (`NS`) | `ns1.hebergeur-fictif.example` |
| Domaine de l'expéditeur | `example.net` : `NS`, `A`, `MX` publiés ; SPF `v=spf1 ip4:192.0.2.25 ~all` ; **aucun** `_dmarc` ni sur lui, ni au-dessus |
| Adresse du pair | `192.0.2.25` (autorisée par SPF : le cas le plus difficile, l'origine **est** authentifiée) |
| RDAP d'`example.net` | `registration` = date de réception − **120 jours** |
| SOA d'`example.net` | série au format `AAAAMMJJnn`, de la même date (indice seul) |
| Listes DNS | rien de listé |
| Annuaire d'`alice` | vide |

**Le message** :

```
MAIL FROM:<rechnung@example.net>
RCPT TO:<alice@example.com>

From: "Registraire Fictif SA" <rechnung@example.net>
Reply-To: "Registraire Fictif SA" <rechnung@example.net>
To: <alice@example.com>
Subject: example.com - Unbezahlte Rechnung
Date: (date de réception)
Message-ID: <0001@example.net>
Content-Type: text/plain; charset=utf-8

{{ai:salutation}}

{{ai:einleitung}} {{ai:betrag}}

{{ai:grussformel}}
```

**Le verdict attendu, raison par raison** :

| Raison | Attendue | Pourquoi |
|---|---|---|
| `domaine.inexistant` | **non** | `example.net` publie `MX` et `A` |
| `spf.fail` | **non** | `192.0.2.25` est autorisée : SPF `pass` |
| `dkim.fail` | **non** | aucune signature ; l'absence n'est pas un échec |
| `dmarc.fail`, `dmarc.fail-*` | **non** | pas de politique : rien n'échoue |
| `dmarc.absent` | **oui** | ni `example.net` ni au-dessus ne publient — ne compte pas au cumul (D24) |
| `entete.*` | **non** | `Date:`, `Message-ID`, un seul `From:`, `Reply-To` du même domaine |
| `marque.nom-usurpe` | **oui** | « Registraire Fictif SA » est le registraire d'`example.com` ; `example.net` n'est pas `registraire-fictif.example` |
| `domaine.recent` | **oui** | 120 jours < 183 |
| `objet.paiement-domaine` | **oui** | l'objet porte `example.com` et « Unbezahlte Rechnung » |
| `objet.paiement-non-authentifie` | **oui** | formulation dans l'objet et nom usurpé (D31) ; même famille `objet` : le cumul n'en compte qu'une |
| `gabarit.non-rempli` | **oui** | quatre `{{ai:…}}` dans le corps |
| `paiement.non-authentifie` | **non** | SPF `pass` aligné : l'authentification ne manque pas ; et aucune formulation dans le corps |
| `paiement.coordonnees` | **non** | aucun IBAN |
| `lien.*`, `texte.cache`, `piece.*` | **non** | aucun lien, aucun invisible, aucune pièce |
| `liste.*`, `rappel.*` | **non** | rien de listé ; pas de rappel, puisque SPF a rendu `pass` (§6.1) |
| `reputation.*` | **non** | note d'`example.net` abaissée (DMARC absent, SPF `~all`, âge), mais l'âge compte déjà comme `domaine.recent` et les faits DNS seuls ne franchissent pas le seuil (§7.6.2) ; aucun historique. **Au second message** de la même campagne, l'historique des rouges pose `reputation.basse` |
| `expediteur.*` | **non** | annuaire vide |
| `cumul` | **oui** | règle de D25 (les trois réunies) ; et cumul ordinaire, quatre familles (`marque`, `domaine`, `objet`, `gabarit`) ≥ 3 |
| **Niveau** | **rouge** | en observation (étape 9) : rien n'est mis de côté, le registre dit « aurait été mis en quarantaine » |

**Les variantes, chacune son test** :

1. **RDAP en panne** (délai, `429`) : `domaine.recent` absent, constat
   `indetermine` ; la règle de D25 ne s'applique pas ; trois familles (`marque`,
   `objet`, `gabarit`) → **rouge à N = 3, orange à N = 4**. Le test fixe N.
2. **Sans les gabarits** (un corps rédigé) : **rouge** par D25 seule.
3. **Le fraudeur publie DMARC** (`p=none`, SPF aligné → DMARC `pass`) : plus de
   `dmarc.absent` ; **rouge** quand même par D25 — l'authentification prouve
   `example.net`, pas le registraire.
4. **Domaine de 200 jours** : pas de `domaine.recent`, D25 ne s'applique pas ;
   `marque`, `objet`, `gabarit` → comme la variante 1.
5. **Le vrai registraire** écrit depuis `registraire-fictif.example`, objet
   identique, DMARC `pass` : ni `marque.nom-usurpe` ni `domaine.recent` ;
   `objet.paiement-domaine` seul → **orange**, jamais rouge.
6. **Le domaine dans l'objet sans formulation** (« example.com - Bienvenue ») :
   pas d'`objet.paiement-domaine` ; D25 ne s'applique pas.
7. **Nom affiché en homoglyphes** (« Rеgistraire Fictif », `е` cyrillique) :
   `marque.nom-usurpe` quand même, par le repli des confusables (point 3 du
   §3.5.1) ; même verdict. Le même nom avec un U+200B pose en plus `texte.cache`.

## 4. L'en-tête AMS et la quarantaine

### 4.1 L'en-tête

```
AMS-Verdict: v=1; niveau=rouge; regles=1; raisons=dmarc.fail-reject;
	ref=4f1c…:3; sceau=…
```

- **Le nom ne porte pas `X-`** (RFC 6648). `AMS-Verdict` est le nom de travail ;
  il se fige à l'étape 5 (D38) et ne change plus une fois publié.
- **Il est scellé** (D3) : `sceau` est un HMAC-SHA-256 tronqué, par une clef du
  serveur rangée hors du magasin comme `scram.key`, sur les autres paramètres et
  sur un condensat des en-têtes qui identifient le message (`From`, `Date`,
  `Message-ID`). Un sceau recopié sur un autre message ne vaut donc pas
  (proposition ; forme exacte à l'étape 5).
- `ref` est l'identifiant de session du registre et le rang de la transaction :
  il relie le message à son constat.
- ASCII seul, codes du §3.2 seuls ; **une place réservée** à côté de celle
  d'`Authentication-Results` (proposition : 512 octets), remplie par le même
  `write_all_at`. Si les raisons débordent, on les tronque et on écrit
  `tronque=1` : le registre, lui, les a toutes.
- Écrit sur **tout** message entrant, `niveau=gris` compris : un en-tête absent
  laisserait croire qu'un autre, fabriqué, vient de nous — c'est l'argument qui
  vaut déjà pour `Authentication-Results`.

### 4.2 La protection : les homonymes sont retirés

Les champs `AMS-Verdict` présents à l'arrivée sont **supprimés** — en entrée
SMTP, en soumission (la liste de `delivery.rs:836`), et sur le chemin de remise
de l'API (`ams-server/src/api.rs:4867`).

**C'est un écart délibéré avec ce que le dépôt fait pour `Authentication-Results`**,
qu'il garde au motif de ne pas réécrire l'en-tête du pair. Ici l'auteur du projet
a tranché : on retire. Deux conséquences à écrire :

- **le filtre travaille en flux**, sur un en-tête qui arrive morceau par morceau
  et dont un nom de champ peut être coupé entre deux morceaux. Il tient un état
  borné (une ligne au plus en attente) et suit les lignes de continuation ;
- **DKIM est vérifié sur l'original**, puisque le vérificateur reçoit le morceau
  avant la remise (`connection.rs:1584-1590`). La copie rangée, elle, n'est plus
  l'original : un client qui revérifierait la signature d'un message dont le
  champ retiré était signé la verrait échouer. C'est le prix, et il est rare.

**Ce qui n'est pas protégé par le retrait** : un `APPEND` IMAP range ce que
l'utilisateur écrit, tel quel. Un message rangé ainsi peut porter un faux
`AMS-Verdict`. Deux réponses :

- **Air Courrier lit le verdict uniquement par l'API, qui le tire du registre,
  jamais de l'en-tête** (D3) ;
- **le sceau** sert les clients IMAP ordinaires, qui ne savent pas le vérifier :
  c'est donc le serveur qui le vérifie à l'`APPEND`, et retire un `AMS-Verdict`
  dont le sceau ne vaut pas (proposition, étape 2). Un en-tête présent dans une
  boîte est alors toujours un en-tête que ce serveur a écrit. L'en-tête reste un
  **repli d'affichage**, et la recherche IMAP.

### 4.3 La quarantaine

Le mécanisme existe pour DMARC (§1) : on l'**élargit**, on n'en écrit pas un
second. Un verdict rouge écarte le message dans le dossier de quarantaine par le
même `rename`, et ne réveille personne. Le registre note `ecarte` par
destinataire, comme aujourd'hui.

- **Un seul dossier** pour DMARC et pour le verdict : deux dossiers « suspects »
  seraient deux endroits à surveiller.
- **Rien n'est jamais supprimé** par la quarantaine.
- **Sortir de quarantaine** passe par l'API (§7) et s'inscrit au registre comme un
  enrichissement « faire confiance » ([`registre-de-reception.md`](registre-de-reception.md)
  §3.4), qui renvoie au constat d'origine.
- **Le dossier existe toujours** (D2) : AMS crée « Quarantaine » dans chaque
  compte, et **un rouge n'est jamais déposé dans la boîte de réception**.
  `--dmarc-quarantine-folder` ne fait plus que **nommer** ce dossier (un
  exploitant qui l'avait appelé `Junk` le garde) ; son absence ne veut plus dire
  « pas de quarantaine ». Cela change un comportement documenté — l'aide de
  l'option dit aujourd'hui « sans cette option, rien ne change »
  (`ams-admin-options/src/lib.rs:1208`) — et `delivery.rs:664-669`, qui rend
  `false` sans dossier : les deux changent à l'étape 10.
- **L'API désigne ce dossier** par un rôle (`quarantine`, §7.2) : aucun usage
  RFC 6154 ne le décrit, et Air Courrier ne devine aucun nom.
- **En POP3**, qui ne voit qu'une boîte, un message en quarantaine est absent,
  comme aujourd'hui pour DMARC (`lib.rs:1204-1206`).

## 5. Les listes DNS

### 5.1 Le mécanisme

Celui de [`plan-anti-abus.md`](plan-anti-abus.md) §3, inchangé : question `A`
sur l'adresse inversée, verdict seulement dans `127.0.0.0/24`, tout le reste —
`127.255.255.0/24` en particulier — vaut `indetermine` et se journalise ; sonde
`127.0.0.2` / `127.0.0.1` de RFC 5782 §5 au démarrage puis périodiquement, zone
désarmée si elle échoue. Le même codec sert aux listes de **domaines**, avec le
nom du domaine à la place de l'adresse inversée.

**Ce qui change, par D1** : le plan disait « une zone listée refuse, point »
(`554` avant la bannière). Désormais **seuls SBL et XBL refusent** (`554` à la
connexion) ; **tout autre code listé** fournit la raison `liste.ip` et le message
va en quarantaine — le niveau par défaut d'une zone armée est donc **rouge**,
sauf si l'exploitant en donne un autre (SpamCop, qui déconseille lui-même le
refus, est armée en orange, §5.2). Le refus SBL/XBL suit lui aussi les deux
semaines d'observation (D6) : pendant ce temps, la zone journalise « aurait
refusé » et ne refuse pas (D35).

### 5.2 Les listes retenues, et leurs conditions vérifiées

Vérifié le 2026-12-21 sur les pages citées.

**Spamhaus ZEN (adresse) et DBL (domaine)** — retenues.
Source : <https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/>.

- gratuit pour un **usage non commercial** par des organisations **petites et
  moyennes** (§1.1.1) ;
- volume : **aucun seuil chiffré** — « must not exceed volumes reasonably
  expected in circumstances of non-commercial use » (§1.1.2) ;
- les questions doivent venir **du résolveur récursif du réseau qui interroge**,
  ou d'un résolveur public **qui transmet ECS** (§1.1.3) ;
- les **grands hébergements mutualisés** sont refusés (§1.1.4), avec un renvoi
  vers une clef de requête gratuite (« Datafeed Query Key ») ;
- usage commercial, fournisseurs d'accès, services de filtrage : abonnement.

Codes, source <https://www.spamhaus.org/faqs/dnsbl-usage/> :
`127.0.0.2`/`.3` SBL, `.4` XBL (`.5`–`.7` réservés), `.9` DROP, `.10`/`.11` PBL ;
et `127.255.255.252` (nom de zone mal écrit), `.254` (**résolveur public**),
`.255` (volume excessif) — « must not be taken to imply that the object of the
query is listed ». La même page cite Google, Cloudflare, Quad9 et Amazon comme la
cause la plus courante d'une liste qui « liste tout Internet ».

Conséquences pour AMS :

- **un résolveur récursif local est un prérequis de déploiement**, pas un
  réglage ; le paquet ne l'installe pas, la documentation d'installation le dit,
  et la sonde de démarrage désarme la zone s'il manque ;
- **la PBL ne s'applique qu'au port 25.** Elle liste des adresses
  résidentielles : un client authentifié sur 587 ou 465 en vient normalement, et
  la soumission authentifiée n'est de toute façon pas analysée ;
- les codes DBL n'ont **pas** été relevés pour ce document (la page des codes
  lue ne couvre que ZEN) : **à vérifier** avant l'étape qui les emploie.

**SpamCop (`bl.spamcop.net`)** — retenue, **orange seulement**.
Source : <https://www.spamcop.net/fom-serve/cache/291.html>. Aucun coût, un appel
au don ; **aucune limite de volume écrite** sur cette page ; et SpamCop lui-même
déconseille le refus : « don't block the mail as documented here, but store it
in a separate mailbox », ou étiqueter. C'est exactement l'orange. La page renvoie
à un document de politique que je n'ai **pas** lu.

**PSBL (`psbl.surriel.com`)** — **non retenue** par défaut.
Source : <https://psbl.org/>. Inscription sur piège à pourriel ; **n'importe qui
peut retirer une adresse**, instantanément. Un signal qu'un émetteur peut effacer
lui-même ne vaut pas une raison. Coût et volume : **non dits** sur la page.

**Barracuda (`b.barracudacentral.org`)** — **non vérifiée** : la page des
conditions a répondu `403` le 2026-12-21. Elle n'est donc pas retenue ici, et
**rien de ce document ne dit ses conditions**.

**Aucune zone n'est armée par défaut** : le produit n'interroge pas un tiers que
l'exploitant n'a pas nommé. L'option reste `--dnsbl <zone>`, répétable, avec le
niveau qu'impose un code listé (`--dnsbl zen.spamhaus.org:rouge` par exemple) ;
la forme exacte est à fixer à l'étape 12.

### 5.3 Le cache

Le résolveur d'AMS n'en a aucun (§1). Pour les listes, **c'est le résolveur
récursif local qui cache**, selon les TTL des zones : AMS n'en écrit pas un
second, qui ne connaîtrait pas ces TTL mieux que lui.

## 6. Le rappel SMTP — optionnel, borné, éteint par défaut

**Ce que c'est** : se connecter au `MX` du domaine de l'expéditeur, et demander
s'il accepte l'adresse en `RCPT TO:`. Une adresse refusée par son propre domaine
est une adresse inventée.

**Pourquoi il faut s'en méfier** : chaque rappel est une connexion que **nous**
ouvrons chez un tiers **sur la parole d'un inconnu**. Un émetteur qui forge mille
adresses d'un domaine victime nous fait sonder ce domaine mille fois. Le rappel
est un amplificateur, comme l'est DMARC sans §7.1 ([`contraintes.md`](contraintes.md),
« SANS LE CONTRÔLE DE §7.1, DMARC EST UN AMPLIFICATEUR »). Que des destinataires
traitent ces sondes comme un abus et listent l'émetteur est un risque connu de la
pratique ; je n'ai **pas** de source normative à citer pour l'affirmer.

### 6.1 Quand

**Seulement si** toutes ces conditions tiennent :

- le rappel est activé (`--sender-callback`, absent par défaut) ;
- SPF n'a **pas** rendu `pass` pour le `MAIL FROM` — le domaine n'a pas autorisé
  l'envoi (décision de l'auteur du projet) ;
- DMARC n'a pas rendu `pass` (§2.1) ;
- le chemin n'est pas nul, le domaine n'est pas l'un des nôtres ;
- le verdict n'est pas **déjà** rouge : on ne dépense pas un tiers pour confirmer
  ce qu'on sait.

### 6.2 Comment

`EHLO`, `MAIL FROM:<>`, `RCPT TO:<adresse>`, `QUIT`. **Jamais `DATA`.** Sur le
client SMTP sans entrée-sortie qui existe (`ams-session/src/client.rs`), sans
TLS obligatoire. Deux `MX` au plus, par ordre de préférence. Une réponse
`250` vaut « existe », `550`/`551`/`553` valent `rappel.inexistant`, tout le
reste — `4xx`, délai, connexion refusée, `252` — vaut `indetermine`.

**On ne sonde pas une adresse aléatoire** pour détecter les domaines qui
acceptent tout : cela doublerait la charge imposée au tiers. Un domaine
« accepte-tout » rend donc toujours « existe », et c'est assumé.

### 6.3 Les bornes contre l'abus

| Borne | Valeur proposée |
|---|---|
| Cache par adresse | résultat gardé 24 h (positif) et 1 h (négatif ou indéterminé) |
| Plafond par domaine visé | 5 rappels par heure ; au-delà, `indetermine` sans connexion |
| Plafond global | 30 rappels par minute, 4 simultanés |
| Délais | connexion 5 s, échange 15 s, dans l'échéance de 60 s |
| Cibles interdites | toute adresse non publique : boucle locale, `10/8`, `172.16/12`, `192.168/16`, `fc00::/7`, lien local, documentation (`192.0.2.0/24`, `2001:db8::/32`) — **un `MX` qui pointe vers le réseau interne ne doit pas faire de nous une sonde interne** |
| Trace | chaque rappel s'écrit au registre, avec sa cible et sa réponse |

Les plafonds se comptent avec les compteurs d'`ams-guard`, qui savent déjà
plafonner par clef et par fenêtre (`ams-guard/src/rate.rs`).

## 7. Le registre et l'API

### 7.1 Le registre

Un champ `analyse @19` dans `Transaction` (`ams-registre.capnp:227`) :

- `niveau`, `raisons` (liste bornée de textes), `regles` (version) ;
- `constats` : un par étape, avec son issue (`fait`, `indetermine`, `saute`),
  sa durée en millisecondes, et ses données (zone et code d'une liste, cible et
  réponse d'un rappel, lien affiché et visé, nom de pièce jointe) — **jamais**
  le texte du message, conformément au point 4 de la section 7 du registre (l'objet ne se stocke
  pas : le corps non plus).

Les fichiers antérieurs se relisent : le champ y est absent, le niveau vaut
`gris`. C'est la règle déjà tenue pour `deposant` et `nombreFrom`.

**Pour servir l'API, il faut un index dérivé** — de la partie unique du nom
Maildir (`Destinataire.unique`, déjà au registre) vers la transaction. Il
n'existe pas ; il se reconstruit depuis les fichiers, comme les autres index
dérivés que le registre prévoit (`air-mail-admin registre reindexe`,
[`registre-de-reception.md`](registre-de-reception.md) §6 — **pas écrit** :
l'outil ne connaît aujourd'hui que `registre verifie`, `ams-admin/src/main.rs:197`).

### 7.2 Les routes envisagées

| Route | Verbe | Portée | Rôle |
|---|---|---|---|
| `/v1/mailboxes/{boite}/messages/{uid}/analysis` | `GET` | `mail` lecture | Niveau, raisons, version des règles, constats |
| `/v1/mailboxes/{boite}/messages` et `…/{uid}` | `GET` | `mail` lecture | **Ajout** d'un champ `verdict` (niveau seul) au résumé |
| `/v1/mailboxes/{boite}/messages/{uid}/analysis/correction` | `POST` | `mail` écriture | `trust` (sort de quarantaine, s'inscrit au registre) ou `report` |
| `/v1/accounts/{compte}/mailboxes/…/analysis` | `GET` | délégation | Même chose sur une boîte déléguée, droit de lecture de la table |
| `/v1/analysis/rules` | `GET` | `observe` lecture | Version des règles, table des codes et de leur sens |
| `/v1/mailboxes` | `GET` | `mail` lecture | **Ajout** d'un champ `role` par boîte : les usages RFC 6154 que le serveur connaît déjà, plus `quarantine` (§4.3) |

Le chemin suit le routage existant (`route.rs`, fonction `boites`) ; les noms de segment sont
anglais comme les autres. Le `404` pour ce qu'on n'a pas le droit de voir vaut
ici comme ailleurs.

La table des codes servie par `/v1/analysis/rules` est **la** documentation des
raisons : un client qui rencontre un code inconnu l'affiche tel quel et le traite
comme orange.

### 7.3 Le reste de l'API publique — ce que ce document ne conçoit pas

Quotas et règles de tri : conceptions à part (étape 47) ; rôles de dossier et
autres manques relevés par l'audit d'équivalence : étapes 38 à 48. Une remarque seulement, parce qu'elle conditionne tout : **les portées
tiennent dans huit bits, et les huit sont pris** (`scope.rs:75-79`). Tout domaine
nouveau — un agent, des quotas qu'on gère sans être administrateur — exige la
**version 2 du jeton**, que [la feuille de route](api/feuille-de-route-auth.html)
§5 prévoit déjà pour y loger l'appareil. Les deux changements doivent se faire
**en une seule bascule**, pas deux.

**Air Courrier en client d'administration** : la règle est réécrite par D7.
**Un mot de passe n'ouvre toujours pas l'administration ; l'administration à
distance ne s'ouvre que par une clef d'appareil désignée administrateur depuis
la machine elle-même**, après quoi cet appareil administre à distance. Le jeton
`Admin` frappé sur la machine demeure, comme accès de secours. L'ouverture se fait
par étapes (D5) — consultation d'abord, gestion des comptes ensuite, chaque
action confirmée — et certaines actions restent à la machine (D5, D8). La
conception, et la liste des documents existants à réécrire, sont dans
[`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §1.

> **Note datée du 2027-01-02 — voir [ADR-282 d'Air](https://github.com/air-desktop-project/air/blob/main/docs/adrs/ADR-282-administration-a-distance-d-ams-fr.md).** Le paragraphe
> ci-dessus dit D7 du 2026-12-21 tel qu'il était ; ADR-282 (accepté le
> 2027-01-01) l'amende (QAA-2) : l'administration à distance ne s'ouvre pas par
> une clef d'**appareil** désignée, mais par une **clef d'administrateur**
> dédiée, tenue par une **identité d'administrateur** à part (fichier des
> administrateurs), non par un compte ; la première inscription reste sur la
> machine. Le jeton `Admin` de la machine demeure, inscrit au registre des
> sessions et au journal d'administration sous l'acteur `machine` (QAA-14). La
> « seule bascule » du jeton v2 est l'incrément **S0** de l'ADR (§ 6), qui la
> fait avec l'étape 25. Le détail de ce qui change est en tête du § 1 de
> [`api-comptes-et-contacts.md`](api-comptes-et-contacts.md).

### 7.4 Les droits d'un agent IA

**Un agent n'est pas un utilisateur, et il lit de l'entrée hostile.** Un courrier
peut contenir des instructions écrites pour lui. Le droit qu'on lui donne est donc
ce qu'un attaquant obtient le jour où l'agent obéit à un message.

**Décision du BDFL (D4, 2026-12-21)** : un agent est une **clef enrôlée comme
un appareil**, avec des droits **restreints par défaut à la lecture et au
diagnostic**, une **date d'expiration**, et **révocable seule**. D'où, sur le
modèle de la délégation (qui se consulte à chaque requête et n'entre jamais dans
le jeton) :

- l'agent est un appareil du compte titulaire, **marqué agent** à l'enrôlement,
  révocable sans toucher aux autres appareils, et **nommé comme acteur** dans le
  journal d'audit de chaque requête qu'il fait ;
- **par défaut** : lecture des boîtes qu'on lui ouvre, et diagnostic (verdicts,
  `/analysis`, `/v1/analysis/rules`). Le reste — drapeaux, rangement, brouillon —
  ne s'obtient que par un octroi explicite du titulaire, journalisé ;
- **jamais l'envoi direct** : un agent prépare, un humain envoie ;
- **jamais `Admin`**, quel que soit le compte titulaire : la désignation
  administrateur (D7) est refusée à un appareil marqué agent ;
- **une expiration obligatoire** : un agent sans date d'échéance ne s'enrôle pas
  (durée maximale proposée : 90 jours, renouvelable par le titulaire) ;
- les boîtes qu'il voit sont une liste explicite ; **la quarantaine n'en fait pas
  partie** par défaut ;
- **le verdict lui est servi avec chaque message**, pour qu'il traite un message
  rouge comme une donnée et jamais comme une consigne ;
- ses droits sur les contacts suivent D13
  ([`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §2.7).

La portée qui décrit un agent vit dans le jeton v2 (étape 25) ; l'agent est
l'étape 23.

### 7.5 La réputation partagée

**Le principe, du BDFL** : un diagnostic de fraude posé pour une boîte sert à
toutes les boîtes du serveur. Le registre le prévoyait déjà — « juger la
réputation d'un MTA émetteur », par des tables **dérivées** qui se reconstruisent
([`registre-de-reception.md`](registre-de-reception.md) §1, §2, et `registre
reputation` au §6, **pas écrit**). Les garde-fous ci-dessous sont des
**décisions proposées**, R1 à R7.

**Ce n'est pas un score par message** (§9) : c'est un compteur par identité, qui
franchit ou non un seuil nommé, et rend un constat comme les autres.

- **R1 — La clef est une identité authentifiée, et rien d'autre.** Trois clefs
  possibles : le domaine organisationnel **aligné** d'un DMARC `pass` ; le domaine
  `d=` d'une signature DKIM **valide** ; l'adresse IP de connexion (l'adresse
  exacte en IPv4, le `/64` en IPv6). **Jamais le `From:` non authentifié**, ni un
  `MAIL FROM` sans SPF `pass` : un fraudeur qui usurpe un vrai correspondant le
  ferait sinon bloquer pour tous — c'est l'empoisonnement qu'on veut rendre
  impossible par construction. Nos propres domaines ne sont jamais des clefs.
- **R2 — Les autres boîtes ne voient qu'un verdict sur l'expéditeur.** Ni
  contenu, ni destinataire, ni objet, ni **qui** a signalé, ni combien de
  comptes exactement (`/analysis` dit « signalé sur ce serveur », pas plus).
- **R3 — Les signaux, et leur poids.** Deux sources : les verdicts automatiques
  (un rouge par l'une des quatre raisons de D6, ou par `cumul`) et les
  signalements des utilisateurs, « frauduleux » (`report`) ou « légitime »
  (`trust`), par la route de correction (§7.2).
  - **Un seul signalement ne rend jamais rouge, ni même orange, pour tous.**
    Une identité n'est « signalée » que si **au moins K comptes distincts** l'ont
    dite frauduleuse (proposé : K = 3), ou si des rouges automatiques l'ont
    frappée chez **au moins deux** comptes, **et** que les « frauduleux »
    l'emportent sur les « légitime ».
  - **Contre les comptes qui signalent en masse** : un compte vaut **une voix**
    par identité, quel que soit le nombre de ses signalements ; un délégué vote
    pour lui, pas pour la boîte d'autrui ; au-delà d'un plafond (proposé : 20
    identités par jour et par compte), les signalements sont journalisés mais
    **ne comptent plus** ; un compte créé depuis moins de 14 jours ne compte pas ;
    un compte dont les signalements sont contredits par les autres est signalé à
    l'administrateur, qui peut **neutraliser** ses voix. Un attaquant doit donc
    tenir K comptes anciens du même serveur — ce qui est déjà la compromission
    de K comptes.
- **R4 — L'effet.** Une identité signalée pose `reputation.partagee`, **orange,
  jamais rouge à elle seule** ; elle compte dans le `cumul` (§3.1). Un contact
  connu de l'utilisateur, d'origine authentifiée, **garde la priorité pour lui** :
  le constat est relevé, mais n'élève pas son verdict à lui.
- **R5 — La durée.** Chaque signal **décroît** (demi-vie proposée : 30 jours) et
  **expire** (90 jours sans signal nouveau). L'administrateur **consulte** et
  **annule** une entrée (machine, puis appareil administrateur, étape 2 de D5) ;
  une annulation s'inscrit au registre et ne se défait pas en silence.
- **R6 — L'observation d'abord** : deux semaines où le constat est calculé et
  enregistré sans effet sur le verdict, comme le reste (D6).
- **R7 — Stockage, bornes, place.** Les signaux sont des enregistrements du
  registre (verdicts, et enrichissements « corrections de l'utilisateur » de
  [`registre-de-reception.md`](registre-de-reception.md) §3.4) ; la **table** est
  un index dérivé, reconstruit depuis eux. Bornée (proposé : 100 000 identités,
  entrée de taille fixe, éviction de la plus ancienne sans signal), tenue en
  mémoire et lue **sans disque** sur le chemin SMTP, protégée comme le registre
  (`0700`/`0600` : une adresse IP est une donnée personnelle). Dans l'API : le
  constat dans `/analysis` ; une ressource d'administration en lecture (identité,
  état, nombre de signaux par tranche, dates) et en annulation, sous la portée
  administrateur du jeton v2 ; aucune route ne rend qui a signalé.

#### 7.5.1 Entre serveurs

**Décisions du BDFL du 2026-12-21** (D14 à D19) :

- **D14** — Le partage entre serveurs AMS est permis, **tiers compris**, mais
  **uniquement** si les administrateurs des deux serveurs le déclarent
  explicitement. On commence par les deux serveurs de l'exploitant.
- **D15** — L'accord est **mutuel, explicite, et révocable à tout moment** par
  l'un ou l'autre.
- **D16** — Chaque pair est **authentifié par une clef**, comme le reste de
  l'API, et l'échange est **chiffré**.
- **D17** — On n'échange **que des verdicts sur des identités authentifiées**
  (domaine aligné, DKIM, IP) : **jamais** de contenu, de destinataire, ni
  d'adresse d'utilisateur.
- **D18** — La réputation reçue est **pondérée par la confiance accordée au
  pair** ; elle n'est **jamais rouge à elle seule** ; un pair qui empoisonne peut
  être **coupé**.
- **D19** — Un **journal** de ce qui est reçu et envoyé, consultable par
  l'administrateur.

Ce que cela implique, proposé :

- **Ce qui part** : les identités **signalées** localement (R3 franchi), avec
  leur verdict (« fraude » ou « légitime ») et une force par tranche — jamais les
  signaux bruts, qui diraient combien de comptes, et quand. Les dates sont au
  jour près. Nos propres domaines n'en sortent jamais.
- **Ce qui entre** devient un constat `reputation.pair`, orange, jamais rouge
  seul (D18), qui ne compte qu'**une fois** dans le `cumul`, quel que soit le
  nombre de pairs. La confiance (faible, moyenne, forte), fixée par
  l'administrateur, pondère le constat ; même « forte », un pair ne pèse jamais
  autant que K comptes locaux, et un « légitime » local l'emporte toujours sur un
  « fraude » reçu.
- **Couper un pair** : par l'administrateur, à tout moment (D15, D18) ; et
  **suspension automatique** en attente de l'administrateur si ses verdicts sont
  contredits localement au-delà d'un taux (proposé : 20 % sur 7 jours, au moins
  20 identités). Couper efface ce qu'il a apporté, au cycle suivant.
- **La clef du pair** s'enregistre sur la machine, comme la désignation
  administrateur (D7) : un pair ne s'ajoute pas par l'API.
- **Observation d'abord** : deux semaines où ce qui est reçu est journalisé et
  calculé sans effet (D6, R6).

**L'échange lui-même (D34, 2026-12-21).**

- **Protocole : par l'API, en tirage.** Chaque serveur expose
  `GET /v1/peer/reputation?since=<curseur>` à ses seuls pairs déclarés, sous la
  portée `pair` (étape 56), sur le motif de `…/changes?since=` (curseur, `more`,
  `410` si trop ancien). Tirer n'ouvre **aucune surface d'écriture** à un pair :
  pousser ferait d'une route d'AMS une entrée où un pair dépose ses données.
  HTTP/2 ou HTTP/3 sous TLS, comme le reste de l'API (D16).
- **Fréquence : toutes les 15 minutes**, avec un délai aléatoire de quelques
  minutes, et un **recul exponentiel** en cas d'échec, jusqu'à une heure. Côté
  servi, un plafond de réponses par pair et par heure.
- **Format : JSON strict, schéma fixe et versionné**, lu par le lecteur existant
  (`crates/ams-api/src/reader.rs` : clefs répétées refusées, imbrication
  bornée), tout champ inconnu refusé :
  `{"v":1, "cursor":"…", "more":false, "entries":[{"kind":"domain|dkim|ip",
  "id":"…", "verdict":"fraud|legit", "strength":1|2|3, "since":"AAAA-MM-JJ",
  "expires":"AAAA-MM-JJ"}]}` ; au plus 500 entrées par page, corps sous la borne
  de 64 Kio de l'API. Ni nombre de comptes, ni heure, ni texte libre (D17).

### 7.6 La base de réputation (D27 à D30)

**Décisions du BDFL du 2026-12-21.** Le §7.5 compte des **voix** ; D27 veut une
**mémoire** : ce qu'on sait d'une entité, daté, et une note qui se justifie.
Ce qui suit, hors les décisions, est **proposé**.

#### 7.6.1 Les entités et ce qu'on retient d'elles (D27)

**Trois genres d'entités** : le domaine (organisationnel, ou `d=` DKIM) ;
l'adresse d'expédition ; l'adresse IP (exacte en IPv4) ou le préfixe (`/64` en
IPv6).

**Deux sortes de données, qui ne s'empoisonnent pas de la même façon :**

- **Les faits publics**, que **nous** relevons : âge du domaine (RDAP, §3.5.2),
  présence et politique DMARC, rigueur SPF (`-all`, `~all`, `?all`, absent),
  DKIM valide vu, `MX` présent, inscriptions aux listes DNS (zone et code), première
  et dernière vue. Un expéditeur ne peut pas les forger sur le domaine d'autrui :
  ils se relèvent pour **tout** domaine rencontré.
- **Les jugements** : historique des verdicts (par niveau et par jour, sur
  90 jours), signalements des utilisateurs (§7.5, R3), réputation reçue des pairs
  (§7.5.1). Ils ne s'attachent **qu'à une identité authentifiée** (R1) : domaine
  aligné d'un DMARC `pass`, `d=` DKIM valide, IP de connexion. **L'adresse
  d'expédition** n'est une entité de jugement que sous un DMARC `pass` aligné ;
  sinon un fraudeur ferait condamner l'adresse d'un vrai correspondant.

**Chaque fait porte sa date et sa durée de vie** ; périmé, il **ne compte plus**
et s'affiche « périmé, relevé le … », jusqu'à sa revérification :

| Fait | Durée de vie |
|---|---|
| DMARC, SPF, `MX` | 1 jour |
| Listes DNS | 1 heure |
| Âge RDAP | celle du cache du §3.5.2 |
| DKIM valide vu | 30 jours |

**Revérification : sans tâche de fond.** Les faits DNS sont déjà relevés **par
chaque transaction** (étapes 2 à 9 du §2.1) : la base enregistre ce que la
transaction a vu, à coût nul. Une entité qui n'écrit plus n'est **jamais**
interrogée — aucun balayage. Seule exception : l'administrateur peut demander une
revérification (§7.6.3), bornée à une par entité et par quart d'heure, soixante
par heure, et RDAP sous les limites du §3.5.2. **Un domaine dont la date
d'enregistrement RDAP change** (abandonné puis repris) perd ses jugements.

#### 7.6.2 La note expliquée (D27, D28)

**Une note de 0 à 100**, 50 pour une entité inconnue, calculée par une fonction
pure depuis une **table de poids versionnée** avec les règles (`regles`). Chaque
facteur est rendu avec **son poids et sa date** : la note est la somme affichée,
rien d'autre. Poids de départ, proposés, ajustés par l'observation (D6) :

| Facteur | Poids |
|---|---|
| DMARC absent (D28) / `p=none` / `p=quarantine` ou `reject` | −10 / −5 / +5 |
| SPF absent / `~all` ou `?all` / `-all` | −10 / −5 / +5 |
| Pas de `MX` | −10 |
| DKIM valide vu | +5 |
| **Plafond des faits DNS ci-dessus, réunis** | **−20** |
| Domaine de moins de six mois / de plus de deux ans | −15 / +5 |
| Inscrit à une liste DNS (par zone, au plus deux) | −20 |
| Rouge sur 30 jours : au moins un / au moins trois | −10 / −25 |
| Dix messages ou plus sur 30 jours, sans aucun rouge | +10 |
| Signalée « fraude » sur ce serveur (R3) / « légitime » | −25 / +15 |
| Reçue d'un pair (confiance faible, moyenne, forte) | −5 / −10 / −15 |
| **Plafond des facteurs positifs** | **+20** |

**L'effet (D28)** : une note **sous 25** pose `reputation.basse`, **orange**,
jamais rouge seule, famille `reputation` — qui compte **une** fois au cumul avec
`reputation.partagee` et `reputation.pair` (§3.1). Trois garde-fous :

- **les faits DNS seuls ne franchissent jamais le seuil** (plafond −20) :
  l'absence de DMARC abaisse la note, visiblement, mais ne rend pas orange (D24
  tenu) ;
- **pas de double compte** : pour le cumul, la note se recalcule **sans** les
  facteurs déjà posés comme raisons du même message (`domaine.recent`,
  `liste.*`, `reputation.partagee`, `reputation.pair`) ;
- **une bonne note n'efface rien** : elle ne baisse jamais un verdict, et ses
  facteurs positifs sont plafonnés — se « chauffer » une réputation n'achète
  pas un passage.

**Correction manuelle** (§7.6.3) : l'administrateur fixe la note d'une entité,
avec un motif et une échéance (90 jours au plus) ; elle s'affiche comme un
facteur nommé, et s'inscrit au journal d'administration et au registre.

#### 7.6.3 L'API (D29, D30)

| Route | Verbe | Portée (jeton v2) | Rôle |
|---|---|---|---|
| `/v1/mailboxes/{boite}/messages/{uid}/reputation` | `GET` | `mail` lecture | Les entités en jeu — domaine du `From:`, domaine d'enveloppe, IP de connexion, adresse — avec note, facteurs, dates, et « authentifiée ou non » |
| `/v1/reputation/{genre}/{entite}` | `GET` | admin lecture | Une entité, tous ses facteurs |
| `/v1/reputation/{genre}/{entite}/correction` | `PUT`, `DELETE` | admin écriture | Correction manuelle, motif et échéance obligatoires ; **journalisée** (étape 27) |
| `/v1/reputation/{genre}/{entite}/reverify` | `POST` | admin écriture | Revérification bornée (§7.6.1) |

- **Ce que voit l'utilisateur** obéit à R2 : faits publics en clair ; jugements
  **par tranche** (« plusieurs rouges ce mois-ci », « signalé sur ce serveur »,
  « signalé par un pair »), jamais un compte, un nombre exact, un pair nommé.
  L'administrateur voit les nombres et le pair, jamais qui a signalé.
- **Agent IA** (D4) : l'appel par message est du **diagnostic**, ouvert par
  défaut ; les routes `/v1/reputation/…` **jamais** (pas d'`Admin`, §7.4).
- **Client (D30)** : le bouton « Réputation » d'Air Courrier n'apparaît que pour
  un compte servi par AMS, qui sert cet appel.

#### 7.6.4 Stockage, confidentialité, bornes (D27)

- **Format** : un fichier Cap'n Proto, comme le registre, d'entrées **de taille
  bornée** (clef ≤ 255 octets, 16 faits, 90 jours d'historique par jour et par
  niveau). En mémoire, sur le chemin SMTP, **seulement** la clef condensée, la
  note et l'état : ~48 octets par entité, lus **sans disque** (R7). Le détail des
  facteurs se lit sur disque, pour l'API.
- **Bornes et croissance** : 100 000 entités par genre (proposé) ; au plafond,
  on évince l'entité vue le moins récemment, **jamais** une entité sous
  correction manuelle ; une entité non vue depuis 180 jours est purgée.
- **Reconstruction** : les jugements se reconstruisent depuis le registre et le
  journal des pairs (D19), les corrections depuis le journal d'administration ;
  les faits se revérifient. Perdre la base ne perd donc rien qui ne se retrouve.
- **Confidentialité** (§7.5) : **jamais** de contenu, d'objet, de destinataire,
  ni de compte — les voix de R3 restent dans leur table. Une adresse et une IP
  sont des données personnelles : fichier `0600` sous `0700`, chiffré au repos
  par une clef du serveur (proposé, §11), et **l'adresse ne sort jamais vers un
  pair** (D17).

## 8. Le comportement pour les soumissions

**Rien ne change** : une soumission authentifiée n'est pas analysée et porte
`niveau=gris`, pour la raison que le code donne déjà pour DMARC
(`connection.rs:1652-1673`) — le serveur en est l'origine, pas le destinataire.
Un compte compromis qui émet du pourriel relève d'une autre question, qu'on ne
traite pas ici.

## 9. Ce qu'on ne fera pas

- **Pas de score par message**, pas de filtre bayésien, pas d'apprentissage. Les
  seuls compteurs sont nommés et bornés : le `cumul` (une voix par famille,
  §3.1), la réputation (une voix par compte, §7.5), et la **note d'une entité**
  (D27, §7.6.2), expliquée facteur par facteur, qui n'agit sur un message que par
  une raison nommée, `reputation.basse`. Aucun ne pèse un message en points.
- **Pas de refus pour un rouge** : quarantaine. Les seuls refus sont antérieurs au
  corps : SBL/XBL (D1), et ceux qui existent déjà (§2.1).
- **Aucun lien n'est suivi**, aucune page n'est chargée, aucune image distante.
- **Aucune pièce jointe n'est exécutée ni décompressée** ; pas d'antivirus — ClamAV,
  le plus répandu des libres, est écrit en C, et `check-sans-c` le refuse.
- **Pas de rendu HTML** ni de calcul de couleurs pour le texte caché.
- **Aucune liste interrogée par un résolveur public.**
- **Pas de rappel avec `DATA`**, pas de sonde d'adresse aléatoire, pas de rappel
  par défaut.
- **Pas de confiance dans un `AMS-Verdict` lu dans un message** — l'API lit le
  registre.
- **Aucun texte du message au registre**, pas même un extrait.
- **Pas de réécriture des liens** ni du contenu.
- **Aucune requête RDAP ne porte autre chose qu'un nom de domaine** — celui d'un
  expéditeur, ou l'un des nôtres (D21) : ni destinataire, ni compte, ni contenu.
- **Le numéro de série SOA ne décide rien** (D21) : c'est un indice.
- **Pas de rapport de nos verdicts à des tiers**, hors des pairs que les deux
  administrateurs ont déclarés, et alors seulement des verdicts sur des
  identités authentifiées (§7.5.1).

## 10. Étapes de mise en œuvre

Chaque étape est petite, testable seule, et se termine par les barrières du dépôt
(`scripts/check-tout.sh`). Les étapes marquées **[SÉCURITÉ]** demandent une
relecture obligatoire par Opus avant fusion. Depuis les décisions D1 à D38,
aucune étape n'attend l'auteur du projet ; les questions du §11 n'en bloquent
aucune (elles portent sur des valeurs proposées, que l'étape concernée prend
par défaut).

1. **[SÉCURITÉ] Filtre d'en-tête en flux.** `ams-mime` : un type sans
   entrée-sortie qui reçoit des morceaux et rend les morceaux sans les champs
   d'un nom donné (casse ignorée, continuations comprises, nom coupé entre deux
   morceaux). *Tests* : découpes à chaque octet d'un même en-tête ; un champ en
   dernière ligne avant la ligne vide ; le corps n'est jamais touché ; propriété
   « filtrer en un morceau = filtrer en N ». Cible de fuzz. *Fin* : 100 %, fuzz
   une minute sans faute.
2. **[SÉCURITÉ] Retrait de `AMS-Verdict` sur les trois chemins.** Entrée SMTP
   (`connection.rs`, avant `delivery.append`, après le vérificateur DKIM),
   soumission (`delivery.rs:836`), remise de l'API (`api.rs:4867`) ; et à
   l'`APPEND` IMAP, retrait du seul champ dont le sceau ne vaut pas (§4.2, après
   l'étape 5). *Tests* : un message entrant porteur du champ arrive sans lui ;
   DKIM vérifié sur l'original reste `pass` ; un `APPEND` portant un sceau
   recopié d'un autre message le perd. *Fin* : essai de bout en bout dans
   `ams-loop-tokio/tests`.
3. **Crate `ams-analyse`, types seuls.** `Niveau`, `Raison` (énumération, code
   texte stable), `Constat`, `Issue`. Inscription dans le périmètre de
   `check-etages.sh` et `check-couverture.sh`. *Tests* : chaque code s'écrit et se
   relit ; aucun code en double. *Fin* : barrières vertes.
4. **Composition du verdict.** Une fonction pure `composer(&[Constat]) -> Verdict`
   qui applique la table du §3.2 et D6 : quatre raisons rouges seules, `cumul`
   à N familles distinctes, vert dès un DMARC `pass` aligné (D9) ; `regles = 1`.
   *Tests* : un par ligne de la table ; seules les quatre raisons de D6 (et les
   écarts DMARC existants) rendent rouge seules (propriété sur toutes les
   raisons) ; N − 1 familles → orange, N → rouge ; trois raisons d'une même
   famille → orange ; `indetermine` n'élève jamais au vert ; ordre des constats
   indifférent (propriété) ; non authentifié sans raison → gris « Non vérifié »,
   jamais vert (D33) ; N = 3 en observation (D37). *Fin* : 100 % ;
   `registre-de-reception.md` §8 réécrit (D9).
5. **[SÉCURITÉ] Écriture de l'en-tête.** `ams-mime` : `write_verdict` et `VERDICT_RESERVE`,
   sur le modèle d'`authres.rs`, avec le **sceau** (D3) : clef du serveur rangée
   hors du magasin, HMAC sur les paramètres et le condensat des en-têtes
   d'identité ; nom du champ figé ici. *Tests* : troncature avec `tronque=1` ;
   ligne ≤ 78 colonnes ; relu par le lecteur d'en-têtes existant ; un paramètre
   changé, ou un autre message, invalide le sceau. *Fin* : 100 %.
6. **Le registre.** `analyse @19` dans `ams-registre.capnp`, régénération,
   `registre.rs`, JSON. *Tests* : un fichier d'avant se relit, niveau `gris` ;
   aller-retour ; fuzz `fuzz_ams_registre` relancé. *Fin* : `registre verifie`
   passe sur un fichier ancien et un neuf.
7. **Cohérence des en-têtes.** `ams-analyse` : constats depuis `EnTetes` et
   l'heure de réception (§3.3), avec `read_date_time` et la PSL. *Tests* : un par
   raison `entete.*` ; dates aux bornes des seuils. *Fin* : 100 %.
8. **SPF et domaine en parallèle, et l'échéance.** `connection.rs:1014-1015` en
   `tokio::join!` ; échéance de 60 s en fin de `DATA`, passée aux étapes.
   *Tests* : deux résolveurs factices lents de 2 s chacun → réponse en moins de
   3 s ; un DKIM qui ne répond jamais → réponse avant l'échéance, constat
   `indetermine`. *Fin* : mesure de débit sur une petite machine consignée dans
   `contraintes.md`.
9. **Câblage en observation.** En fin de `DATA` : composer, poser l'en-tête dans
   la place réservée, écrire au registre ; **aucune quarantaine encore**
   (`--analysis observe`), **pendant deux semaines au moins** (D6). *Tests* :
   chaque message entrant porte un `AMS-Verdict` ; une soumission porte `gris`.
   *Fin* : essai contre le serveur qui tourne ; puis, après les deux semaines, un
   relevé des faux rouges et faux orange (par raison, sans aucune donnée de
   message) et les seuils ajustés en `regles = 2` si besoin.
10. **Quarantaine sur rouge.** **Ne commence pas avant la fin de l'observation
    de l'étape 9** (D6). Dossier « Quarantaine » **toujours créé** (D2),
    `--dmarc-quarantine-folder` réduit à le nommer ; `--analysis apply` : un
    rouge passe par `delivery.quarantine()`, qui rend toujours vrai. *Tests* :
    rouge → dossier, pas de réveil ; orange → boîte de réception ; compte sans
    dossier → dossier créé, **jamais** de rouge dans la boîte de réception
    (propriété). *Fin* : essai de bout en bout ; aide de l'option et manuels à
    jour.
11. **[SÉCURITÉ] Codec des listes DNS.** `ams-dns` ou `ams-analyse` : nom de
    question (IPv4 inversée, IPv6 en quartets, domaine), classement de la réponse
    (`127.0.0.0/24` seul ; `127.255.255.0/24` → `indetermine`), sonde RFC 5782.
    *Tests* : vecteurs de `plan-anti-abus.md` §4, adresses de documentation.
    *Fin* : 100 %, fuzz.
12. **[SÉCURITÉ] Listes sur l'adresse du pair.** Résolution à l'acceptation en
    parallèle de l'inverse ; `--dnsbl zone:niveau`, rouge par défaut ; **SBL et
    XBL → `554` avant la bannière** (D1), après l'observation (en observation :
    « aurait refusé » au registre) ; PBL ignorée hors port 25 ; zone désarmée si
    la sonde échoue, avec un message d'exploitation. *Tests* : résolveur factice
    qui répond `127.255.255.254` → zone désarmée ; `127.0.0.10` sur 587 → aucun
    constat ; `127.0.0.2` → `554` en application, entrée en observation ;
    `127.0.0.9` → raison, pas de refus. *Fin* : `config write` refuse `--dnsbl`
    sans résolveur.
13. **Listes sur les domaines.** `From`, `Reply-To`, domaines des liens (dix au
    plus), après vérification des codes DBL (§5.2). *Tests* : plafond de dix
    respecté ; doublons interrogés une fois.
14. **Pièces jointes.** Analyseur sur `BodyScanner`. *Tests* : `facture.pdf.exe`
    → `piece.executable-deguisee` ; `.exe` seul → orange ; `.docm` → orange ;
    nom en mot encodé ; type `application/pdf` sur `.js` → déguisée. *Fin* :
    100 %, fuzz.
15. **[SÉCURITÉ] Tokeniseur HTML borné.** Balises, attributs, entités ; aucun
    arbre, aucune récursion, mémoire fixe. *Tests* : HTML tronqué, commentaires
    non fermés, entités numériques hors plage, attributs sans guillemets. *Fin* :
    100 %, fuzz une heure sans faute.
16. **Liens et texte caché.** Sur l'étape 15 et le texte brut : `lien.*`,
    `texte.cache`. *Tests* : `<a href="https://example.net">example.com</a>` →
    `lien.trompeur` ; U+200B dans un mot ; `display:none`.
17. **Coordonnées de paiement.** IBAN avec clef de contrôle, lexique court.
    *Tests* : IBAN valide et invalide ; authentification réussie → jamais rouge
    (propriété) ; même message, DMARC `fail` → `paiement.non-authentifie`,
    rouge (D6).
18. **[SÉCURITÉ] Rappel SMTP.** Sur `ams-session/src/client.rs` ; conditions du
    §6.1, bornes du §6.3, cibles interdites. *Tests* : `MX` vers `127.0.0.1` →
    aucune connexion ; sixième rappel vers un même domaine dans l'heure → aucune
    connexion ; `DATA` jamais émis. *Fin* : essai contre un pair Postfix de la
    suite d'interopérabilité.
19. **Index dérivé du registre.** Partie unique Maildir → transaction ;
    `registre reindexe`. *Tests* : reconstruction identique après suppression.
20. **[SÉCURITÉ] Routes de lecture.** `…/analysis`, champ `verdict` au résumé,
    `/v1/analysis/rules`, ressources dans `route.rs` avec leur portée ; c'est la
    **seule** source du verdict pour Air Courrier (D3). *Tests* :
    `404` sans droit ; boîte déléguée sans lecture → `404` ; message antérieur →
    `gris`. *Fin* : `docs/openapi.json` et les deux manuels de l'API à jour.
21. **[SÉCURITÉ] Correction et sortie de quarantaine.** `POST …/correction`,
    enrichissement au registre, `rename` vers la boîte de réception. *Tests* :
    écriture exigée ; double appel idempotent ; l'acteur est journalisé.
22. **`registre explique`** montre l'analyse. *Tests* : sortie JSON stable.
23. **[SÉCURITÉ] L'agent IA** (D4, §7.4). Après le jeton v2 (25). Appareil
    marqué agent à l'enrôlement ; expiration obligatoire ; lecture et diagnostic
    par défaut, le reste par octroi journalisé ; jamais l'envoi, jamais `Admin` ;
    acteur nommé au journal d'audit. *Tests* : agent sans échéance → refus ;
    agent expiré → refus ; agent → `POST /v1/submissions` refusé ; agent désigné
    administrateur → refus ; révoquer l'agent laisse les autres appareils.
    *Fin* : 100 %, essai de bout en bout.

**Compte administrateur** ([`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §1).
Règle réécrite par D7 ; ouverture par étapes (D5) ; suppression de compte à la
machine (D8). Ordre : 24, 25, 26, 27, puis 34 et 35 (consultation), puis 36 et
37 (gestion des comptes).

> **Note datée du 2027-01-02 — voir [ADR-282 d'Air](https://github.com/air-desktop-project/air/blob/main/docs/adrs/ADR-282-administration-a-distance-d-ams-fr.md).** Les étapes 24
> à 27 et 34 à 37 disent D5, D7 et D8 du 2026-12-21 ; ADR-282 (accepté le
> 2027-01-01) les amende, et son § 6 fixe un autre découpage, en incréments S0
> à S5. Le texte des étapes est gardé pour la trace. Ce qui change :
>
> - **24** et **26** sont **périmées** (QAA-2) : ni rôle au compte, ni appareil
>   de courrier désigné, ni `POST /v1/sessions/admin`. À leur place : le fichier
>   des administrateurs et `air-mail-admin admin` (S1), l'enrôlement d'une clef
>   d'administrateur et la session liée à la clef (S2) ;
> - **25** est l'incrément **S0** de l'ADR, dans la même bascule ; « un v2 sans
>   appareil pour une portée admin → refusé » se lit, depuis QAA-2, « sans clef
>   d'administrateur » ;
> - **27** : le journal d'administration prend une entrée par **requête**,
>   lecture comprise, et non par seule écriture ; pas de trace, pas de geste
>   (D6 de l'ADR) ;
> - **35** : la suppression d'un compte devient à distance une **suspension**
>   avec purge programmée à 7 jours, annulable ; la purge immédiate reste à la
>   machine (QAA-10) ; « le rôle administrateur » et « la désignation d'un
>   appareil administrateur » n'existent plus — c'est l'inscription du premier
>   administrateur qui reste à la machine (D2 de l'ADR) ;
> - **36** : les adresses permises s'appliquent **par administrateur**, au défi,
>   à l'ouverture et à chaque requête, d'abord en observation (D7 de l'ADR,
>   QAA-12) ;
> - **37** : chaque écriture reste confirmée, sans biométrie, signée par la clef
>   de session (QAA-9) ; seuls les gestes graves de la liste fermée de QAA-8
>   demandent une présence neuve signée (D4 de l'ADR, S3) ;
> - **28 à 33** (l'annuaire de contacts) ne sont pas touchées par ADR-282.
>
> Aucune de ces étapes n'est écrite sur `main` au 2027-01-02 ; l'étape 25 (S0)
> est codée sur une branche, non fusionnée.

24. *(Périmée — note datée du 2027-01-02 : écartée par QAA-2 d'ADR-282 ; voir l'encadré ci-dessus.)*
    **[SÉCURITÉ] Le rôle au compte.** `role @3` dans `ams-accounts.capnp`, défaut
    « aucun » ; `air-mail-admin account role` ; **aucune route** ne l'écrit.
    *Tests* : un magasin ancien se relit sans rôle ; `PUT /v1/accounts/{compte}`
    portant un rôle → refusé. *Fin* : 100 %, fuzz du codec relancé.
25. **[SÉCURITÉ] Jeton v2.** Appareil dans le jeton, portées élargies (admin
    lecture/écriture, contacts), les deux versions vérifiées pendant la
    transition. *Tests* : un jeton v1 vaut encore ; un v2 sans appareil pour une
    portée admin → refusé ; propriété « lire(écrire(j)) = j ». *Fin* : 100 %,
    fuzz du lecteur de jeton.
26. *(Périmée — note datée du 2027-01-02 : écartée par QAA-2 d'ADR-282 ; voir l'encadré ci-dessus.)*
    **[SÉCURITÉ] Élévation par clef d'appareil** (D7). `air-mail-admin device
    admin`, sur la machine seulement ; `POST /v1/sessions/admin` (défi neuf,
    15 min, sans `Mail` ni `Submit`) ; le jeton passe par le registre des
    sessions ; adresses permises **en observation** (D8, étape 36). *Tests* : mot
    de passe, mot de passe applicatif, délégation, agent → refus
    indistinguables ; appareil non désigné → refus ; appareil révoqué → jeton
    refusé avant expiration. *Fin* : essai de bout en bout ; la règle réécrite
    dans les documents listés au §1.4 du document frère, **dans la même PR**.
27. **[SÉCURITÉ] Journal d'administration.** Fichier ajouté, chaîné comme le
    registre, jamais tourné en perdant ; une entrée par écriture d'administration.
    *Tests* : chaque route `Admin` en écriture laisse une entrée ; aucune ne
    contient de secret (propriété sur les représentations). *Fin* : 100 %.

**Annuaire de contacts** ([`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §2).
Les étapes 28 à 30 n'attendent rien ; 31 attend le jeton v2 (25), puisque la
portée `contacts` n'est **pas** rangée sous `mail` (D10).

28. **[SÉCURITÉ] Le format d'une fiche.** Type et lecteur sur `reader.rs`, bornes
    du §2.1, refus des contrôles, des marques de direction et des invisibles ;
    lecteur d'adresse partagé avec `RCPT TO:` ; propriétés vCard inconnues
    gardées telles quelles dans `autres`, sous plafond (D11). *Tests* : un par
    borne (à la borne, au-delà) ; champ JSON inconnu → refus ; `v` inconnue →
    refus ; `autres` au plafond et au-delà ; une propriété inconnue revient
    octet pour octet. *Fin* : 100 %, fuzz une heure sans faute.
29. **[SÉCURITÉ] Le magasin.** Par compte, fiche scellée par une **clef du
    serveur propre au compte** (D12), séquence de
    changements, suppression douce, purge à 30 jours. *Tests* : écrire puis relire ;
    coupure en cours d'écriture → état précédent intact ; purge au jour près.
    *Fin* : 100 %.
30. **L'index des adresses.** Condensats à clef par compte, reconstruit depuis le
    magasin. *Tests* : reconstruction identique ; casse du domaine ignorée, partie
    locale non. *Fin* : 100 %.
31. **[SÉCURITÉ] Les routes.** CRUD, `If-Match` obligatoire (`428`), `412` avec la
    fiche courante, `PUT` + `If-None-Match: *` idempotent, `changes` et `410`.
    Portée `contacts` du jeton v2 (D10). *Tests* : deux écrivains concurrents →
    un `412` ; jeton trop ancien → `410` ; `404` sans droit ; un jeton `mail` seul
    → refus. *Fin* : `docs/openapi.json` et les manuels de l'API à jour.
32. **[SÉCURITÉ] Le signal à l'analyse.** Constats `expediteur.*` par destinataire,
    à la composition (étape 4) ; la réponse SMTP ne dépend pas de l'annuaire.
    *Tests* : inconnu + DMARC `pass` aligné → vert (D9) ; contact + DMARC
    `pass` → vert, `expediteur.connu` relevé ; contact + DMARC `fail` → orange au
    moins ; inconnu portant le nom affiché d'un contact → `expediteur.nom-usurpe` ;
    même réponse SMTP avec et sans contact (propriété). *Fin* : 100 %.
33. **[SÉCURITÉ] Droits d'un agent sur les contacts** (D13). Par défaut, une
    seule question : « cette adresse est-elle un contact ? » → oui ou non, et le
    nom affiché. La liste entière exige l'accord explicite de l'utilisateur
    **pour la session** de l'agent, inscrit au journal. Après 23. *Tests* : un
    agent n'écrit jamais ; aucune liste sans accord ; l'accord expire avec la
    session ; chaque accord et chaque lecture au journal.

**Administration depuis Air Courrier, suite** (D5, D8 ; document frère §1.3).

34. **[SÉCURITÉ] Consultation, première étape de D5.** Routes de lecture sous la
    portée administrateur du jeton v2 : état (ce que `/v1/health` et
    `/v1/metrics` rendent déjà, sous `observe`), **files** (la file sortante,
    `ams-queue`, sans route aujourd'hui), **registre** (recherche et explication,
    sans le texte des messages), bannissements (`GET /v1/bans` existe). Les
    **quotas** n'existent pas (aucune occurrence dans `crates/`) : leur
    consultation attend l'étape 47. *Tests* : jeton élevé → lecture ; jeton de
    session → `404` ; aucune réponse ne contient un secret ni le texte d'un
    message (propriété). *Fin* : manuels et `openapi.json` à jour.
35. **[SÉCURITÉ] Refus des actions réservées à la machine.** Un jeton élevé depuis
    un appareil n'a **pas** : `DELETE /v1/accounts/{compte}` (D8), `config write`,
    les clefs DKIM, le rôle administrateur, la désignation d'un appareil
    administrateur (D5, D7). Le jeton `Admin` frappé sur la machine les garde.
    *Tests* : chacune → refus pour un jeton élevé, succès pour le jeton de la
    machine. *Fin* : 100 %.
36. **[SÉCURITÉ] Adresses permises pour l'élévation, en observation** (D8). Les
    règles d'adresses permises existent déjà par compte, avec un mode `observe`
    (`ams-config/schema/ams-access.capnp`) ; on les applique à
    `POST /v1/sessions/admin`, **en observation d'abord** : la décision se calcule
    et se journalise, rien n'est refusé. *Tests* : élévation hors réseau permis →
    entrée « aurait refusé », élévation accordée ; même cas en mode appliqué →
    refus. *Fin* : passage en mode appliqué consigné après mesure.
37. **[SÉCURITÉ] Gestion des comptes, deuxième étape de D5, confirmée action par
    action.** Créer un compte, changer un mot de passe, ses adresses, ses
    délégations, révoquer un appareil : chaque requête porte une **signature de
    l'appareil sur le condensat de la requête** et un défi neuf — la
    confirmation n'est pas qu'un écran, elle se vérifie. Après 34 et 35.
    *Tests* : requête sans signature, signature rejouée, signature d'une autre
    requête → refus ; chaque action au journal d'administration (27). *Fin* :
    essai de bout en bout depuis un appareil.

**Manques relevés par l'audit d'équivalence** ([`api-comptes-et-contacts.md`](api-comptes-et-contacts.md) §3).
Les étapes 38 et 39, avec 19 et 20 (le verdict), sont celles qui bloquent la
bascule d'Air Courrier.

38. **Rôles de dossier.** Champ `role` à `GET /v1/mailboxes` : les usages RFC 6154
    que la vue des boîtes porte déjà (`ams-session/src/imap.rs:636`, `special`),
    plus `quarantine` (D2). *Tests* : `Envoyés` rend `sent` ; la quarantaine rend
    `quarantine` ; une boîte ordinaire, aucun rôle.
39. **Résumé de liste enrichi.** `to`, `messageId`, `inReplyTo`, `references`,
    indicateur de pièce jointe, et `verdict` (étape 20). *Tests* : les fils se
    reconstruisent sur une page sans requête par message ; bornes de longueur.
40. **[SÉCURITÉ] Recherche.** Ouverte à une portée de **lecture** bien qu'elle
    soit un `POST` (aujourd'hui `droit(Post)` = écriture, `route.rs:739-744`) ;
    `or`, `not`, `since`, `before`, taille. *Tests* : jeton de lecture → recherche
    permise, aucune écriture ; imbrication bornée ; fuzz du lecteur de critères.
41. **Brouillon modifiable.** `PUT /v1/drafts/{id}` avec `If-Match` (aujourd'hui
    `GET`, `HEAD`, `DELETE`, `route.rs:518`). *Tests* : remplacement, `412` sur
    `rev` périmé, pièces jointes conservées.
42. **Contrôle de concurrence et drapeaux groupés.** `ETag` sur un message,
    `If-Match` sur `PATCH` ; `PATCH` groupé des drapeaux (« tout marquer comme
    lu »), sur le modèle de `copy`/`move`. *Tests* : deux clients → un `412` ;
    lot au plafond.
43. **Capacités du compte.** `GET /v1/me/capabilities` : relais sortant ouvert ou
    non, réveil poussé disponible, délégations, bornes (page, corps,
    destinataires, débit). *Tests* : chaque valeur suit la configuration.
44. **[SÉCURITÉ] Réveil sans APNs, FCM ni Web Push.** Attente bornée sur
    `…/changes` (long-poll : délai maximal, nombre d'attentes simultanées par
    appareil et global) pour un client de bureau. *Tests* : réveil à l'arrivée ;
    délai atteint → réponse vide ; plafond d'attentes → `429`.
45. **Soumission : réponse par destinataire.** Refus partiel nommé au lieu du
    refus de tout le dépôt quand la file sortante est fermée ; les accusés de
    remise (DSN, RFC 3461) sont une conception à part. *Tests* : un destinataire
    inconnu parmi trois → deux remises et un refus nommé.
46. **Étiquettes : conception à part.** Mots-clés libres au-delà des dix drapeaux
    du vocabulaire fermé (`ams-proto-imap/src/flags.rs`) ; elle doit dire comment
    IMAP et l'API les partagent.
47. **Quotas et règles de tri : conception à part.** Aucun des deux n'existe ;
    le manuel de bascule (documentation d'exploitation privée, hors de ce dépôt) dit aux migrants « il n'y en
    aura plus », et D5 prévoit de les consulter : la conception des quotas lève
    cet écart ; celle des règles de tri dit si le serveur les applique ou si Air
    Courrier le fait par `move`.

    > **Renvoi daté du 2027-01-02 — règles de tri : tranché par l'ADR-281 du
    > projet Air** (accepté le 2027-01-01). Le serveur les applique : au dépôt,
    > après SPF, DKIM et DMARC, avant le rangement, pour un compte en mode API ;
    > un compte IMAP d'un autre serveur garde les règles de l'application. Un
    > seul modèle et un seul moteur, partagés avec Air Courrier ; routes
    > `/v1/me/rules` sous une portée `rules` du jeton v2 ; un journal de chaque
    > exécution ; Sieve en import seulement. Lots R0 à R7. Dans ce dépôt, seule
    > la ligne du journal des exécutions existe (`crates/ams-tri`) ; le modèle,
    > l'évaluation au dépôt, le magasin et les routes ne sont pas écrits. Les
    > quotas restent une conception à part.
    >
    > **Ratifié le 2027-01-02** (questions QRL1) : la ligne du journal des
    > exécutions porte l'auteur de la version (`origin` `user` ou `agent`, le nom
    > de l'agent, `device`), une issue en anglais (`done`, `held`, `suspended`,
    > `failed`), un `reason` en liste fermée pour `held` et `failed` (elle
    > s'étendra avec R1 et R2), et un `Message-ID` borné à 998 octets avec
    > `messageIdTruncated` — la même borne au journal des suites. **Restent dus,
    > non écrits** : la rotation par âge unique de l'audit et des règles (lot P5
    > d'ADR-276, avant R2) ; le bit « authentifié » de `Provenance` (DMARC `pass`
    > aligné seulement, au lot R2) ; les garde-fous des règles serveur
    > (avant R2 et R3). L'ordre de QRS-21 est tenu : R0 et R1 dans Air
    > après T4a d'ADR-277.
48. **Manuels de l'API.** La table « Ce que l'API ne fait pas » (§3.8 de
    `docs/api/ams-api-fr.html` et `-en.html`) contredit le reste du manuel : elle
    dit qu'il n'y a ni clef d'idempotence ni journal d'audit accessible, et que
    seule la liste des messages prend des paramètres, alors que le manuel
    documente `Idempotency-Key`, `/v1/me/audit` et `?since=`. À corriger.

**Réputation partagée** (§7.5). Exécution confiée à Vibe Large 4 ; relecture par
Opus avant fusion pour les étapes **[SÉCURITÉ]**, comme partout.

49. **[SÉCURITÉ] Identités.** `ams-analyse` : type `Identite` (domaine aligné,
    domaine DKIM, IP ou `/64`), construit **seulement** depuis des résultats
    authentifiés (R1) ; nos domaines exclus. *Tests* : un `From:` non
    authentifié ne produit aucune identité (propriété) ; IPv6 rabattue au `/64`.
    *Fin* : 100 %, fuzz.
50. **[SÉCURITÉ] La table et ses voix.** Pure : une voix par compte et par
    identité, plafond par compte et par jour, comptes de moins de 14 jours sans
    voix, seuil K, décroissance et expiration (R3, R5). *Tests* : un seul compte
    ne fait jamais signaler (propriété) ; K − 1 comptes → rien, K → signalée ; un
    compte qui signale mille identités ne pèse que son plafond ; expiration au
    jour près. *Fin* : 100 %.
51. **Enregistrement et reconstruction.** Signaux au registre (verdicts,
    corrections) ; table dérivée reconstruite par `registre reindexe` (étape 19) ;
    bornes de R7. *Tests* : reconstruction identique ; éviction au plafond.
52. **[SÉCURITÉ] Le constat à l'analyse, en observation.** `reputation.partagee`
    calculé et enregistré sans effet pendant deux semaines (R6), puis orange
    (R4) ; priorité du contact connu. *Tests* : jamais rouge seul (propriété) ;
    contact connu authentifié → verdict inchangé pour lui ; aucune lecture disque
    sur le chemin SMTP.
53. **[SÉCURITÉ] Confidentialité dans l'API.** `/analysis` rend « signalé sur ce
    serveur » et rien d'autre (R2). *Tests* : aucune réponse ne contient un
    compte, un nombre exact, un objet ni un destinataire (propriété).
54. **[SÉCURITÉ] Consultation et annulation par l'administrateur.**
    `air-mail-admin registre reputation` (prévu par le registre, pas écrit), puis
    route d'administration (après 34 et 37) ; neutraliser les voix d'un compte.
    *Tests* : une annulation s'inscrit au registre ; une identité annulée cesse
    d'être signalée au cycle suivant.

**Réputation entre serveurs** (§7.5.1). Après 49 à 54 ; mêmes exécutant et
relecture.

55. **[SÉCURITÉ] Déclaration des pairs, sur la machine.** `air-mail-admin peer
    add|remove|trust` : clef publique du pair, confiance, état ; fichier à part,
    écrit par l'outil seul (D14, D15). *Tests* : pair sans clef → refus ; retirer
    coupe au cycle suivant ; un fichier ancien se relit.
56. **[SÉCURITÉ] Authentification du pair et chiffrement** (D16). Session de pair
    sur le modèle des sessions d'appareil (défi signé), sous TLS ; portée `pair`
    du jeton v2, qui n'ouvre rien d'autre. *Tests* : pair inconnu → `404` ; jeton
    de pair → aucune boîte, aucune administration (propriété).
57. **[SÉCURITÉ] Ce qui part.** Identités signalées, verdict, force par tranche,
    dates au jour (D17). *Tests* : aucune adresse d'utilisateur, aucun
    destinataire, aucun nombre exact de comptes (propriété sur la sortie) ; nos
    domaines n'en sortent jamais.
58. **[SÉCURITÉ] Ce qui entre.** `reputation.pair`, pondéré par la confiance,
    jamais rouge seul, une fois dans le cumul ; un « légitime » local l'emporte ;
    suspension automatique d'un pair contredit (D18) ; deux semaines
    d'observation. *Tests* : dix pairs de confiance forte → orange (propriété) ;
    pair contredit au-delà du taux → suspendu, administrateur prévenu.
59. **[SÉCURITÉ] Le journal des échanges** (D19). Ajouté, chaîné, consultable par
    l'administrateur : ce qui est reçu et envoyé, de quel pair, quand. *Tests* :
    chaque échange y figure ; aucun secret.
60. **[SÉCURITÉ] L'échange lui-même** (D34, §7.5.1). Tirage par l'API toutes
    les 15 minutes, recul exponentiel ; JSON strict, schéma versionné. *Tests* : curseur perdu → `410` et
    relecture complète ; corps au plafond ; champ inconnu → refus ; fuzz du
    lecteur ; deux serveurs de l'exploitant, de bout en bout.

**L'hameçonnage authentifié** (D20 à D26, §3.5 et §3.6). Exécution confiée à
Vibe Large 4 ; relecture par Opus avant fusion pour les étapes **[SÉCURITÉ]**,
comme partout. Après les étapes 3 et 4 (types et composition) ; 65 et 66 après
15 (tokeniseur) ; 68 en dernier. Aucune n'attend l'observation pour être
écrite : comme les autres raisons, celles-ci sont calculées sans effet pendant
les deux semaines de D6.

61. **[SÉCURITÉ] Le repli des noms affichés et la table des marques** (D20).
    `ams-analyse`, pur : décodage, retrait des invisibles et des contrôles bidi,
    repli de casse, de diacritiques, de chasse et des confusables par une table
    **fermée et versionnée** (UTS #39, provenance et licence inscrites),
    formes juridiques, recherche en mots entiers ; table des marques bornée
    (1 000 entrées, 64 caractères, 16 domaines). *Tests* : « Rеgistraire »
    cyrillique, `Registraire\u{200B}Fictif`, pleine chasse, `GmbH` retiré ;
    marque de trois lettres jamais cherchée ; domaine de la marque → aucune
    raison ; DMARC `pass` d'un autre domaine → raison posée (propriété) ; coût
    linéaire, compté. *Fin* : 100 %, fuzz une heure sans faute.
62. **[SÉCURITÉ] Registraire, hébergeur et `MX` des domaines locaux** (D20, D32, étape 0 du
    §2.1). Déclaration par `config write` (la seule qui fasse foi) ; RDAP du
    domaine local au démarrage et chaque jour (entité `registrar`, `fn`, `url`,
    `email`) ; domaine organisationnel des `NS` et des `MX` ; ce qui est lu, montré à
    l'administrateur, ne remplace jamais ce qui est déclaré. Liste locale de
    l'administrateur. *Tests* : déclaration seule ; RDAP qui contredit la
    déclaration → la déclaration gagne, l'écart est signalé ; RDAP en panne → la
    table garde l'état précédent. *Fin* : `config write` et les manuels à jour.
63. **[SÉCURITÉ] Lecteur RDAP et amorçage IANA** (D21). Pur : `dns.json`
    (RFC 9224) → serveur par suffixe ; réponse RDAP → date `registration` ou
    rien ; corps ≤ 64 Kio, imbrication bornée, date RFC 3339 stricte, tout le
    reste ignoré sans être interprété. *Tests* : deux événements
    `registration` → refus ; date illisible → rien ; URL non HTTPS dans
    l'amorçage → écartée ; suffixe absent → « pas de serveur ». *Fin* : 100 %,
    deux cibles de fuzz, une heure sans faute.
64. **[SÉCURITÉ] Client RDAP, cache et débit** (D21). Dans `ams-loop-tokio`, sur
    le motif de `mtasts.rs` : HTTPS seul, cibles interdites du §6.3, une
    redirection au plus ; lancé à la fin du bloc d'en-tête, plafond 5 s dans
    l'échéance ; cache du §3.5.2 sur disque ; une requête à la fois, une par
    seconde, plafond horaire par serveur ; `429` et `Retry-After` honorés ;
    `--rdap off`. *Tests* : serveur factice lent → `indetermine` avant 5 s ;
    `429` → aucune requête vers ce serveur avant l'échéance dite ; cent messages
    d'un même domaine → une requête ; redirection vers `127.0.0.1` → aucune
    connexion ; échec → jamais `domaine.recent` (propriété). *Fin* : essai de
    bout en bout contre un serveur RDAP factice.
65. **Le domaine du destinataire dans l'objet** (D22). Objet décodé, lu en flux ;
    domaine local entier entre frontières de mot, par destinataire ; lexique de
    paiement fermé en français, anglais, allemand et italien, partagé avec
    l'étape 17, qui l'étend au corps ; `objet.paiement-non-authentifie` (D31) :
    formulation dans l'objet avec échec d'authentification ou nom usurpé.
    *Tests* : formulation seule, authentification réussie → rien ;
    même objet, DMARC `fail` → orange, jamais rouge (propriété) ; avec
    `objet.paiement-domaine` → une seule famille au cumul ; `example.com - Unbezahlte
    Rechnung` → raison ; `example.com - fattura insoluta` → raison ;
    `myexample.com - facture impayée` → rien ; `example - facture impayée` →
    rien ; formulation sans domaine → rien ; deux destinataires de deux
    domaines → le constat pour le seul domaine nommé. *Fin* : 100 %, fuzz.
66. **Les gabarits non remplis** (D23). Automate en flux sur l'objet, le nom
    affiché et le texte visible ; grammaire fermée du §3.5.4 ; exclusions
    (`List-Id`, `<pre>`, `<code>`, citations, pièces jointes, `text/x-diff`) ;
    deux occurrences dans le corps, ou une dans l'objet ou le nom affiché.
    *Tests* : `{{ai:salutation}}` ×2 → raison ; un seul dans le corps → rien ;
    un seul dans l'objet → raison ; `%APPDATA%` → rien ; `%FIRSTNAME%` ×2 →
    raison ; `{{` coupé entre deux morceaux → vu ; même message sous `List-Id`
    → constat sans raison ; propriété « un morceau = N morceaux ». *Fin* :
    100 %, fuzz une heure sans faute.
67. **L'absence de DMARC** (D24). Séparer `NoPolicy` « aucun enregistrement » de
    « enregistrement illisible » (`dmarc.rs:287`) ; écrire l'absence au registre
    (aujourd'hui rien, `connection.rs:1762-1765`) ; constat `dmarc.absent`.
    *Tests* : aucun `_dmarc` → raison ; enregistrement illisible → pas cette
    raison ; `dmarc.absent` seul → pas orange ; avec une raison orange d'une
    autre famille → orange, `dmarc.absent` listé, cumul inchangé (propriété) ;
    le fait « DMARC absent » transmis à la base (étape 72). *Fin* : 100 % ;
    fichier de registre ancien relu sans erreur.
68. **[SÉCURITÉ] La règle de D25 et le cas d'essai** (D25, D26). Dans
    `composer` (étape 4) : la réunion `marque` + `domaine` + `objet` pose
    `cumul`, quel que soit N. Le cas du §3.6 en essai de bout en bout dans
    `ams-loop-tokio/tests`, avec résolveur et serveur RDAP factices, **et ses
    sept variantes**. *Tests* : chaque ligne du tableau du §3.6 vérifiée une à
    une ; N = 3 puis N = 4 pour la variante 1 ; la règle à N = 10 rend encore
    rouge (propriété) ; aucun domaine hors des noms réservés dans les données
    d'essai. *Fin* : le cas passe en observation (rouge écrit au registre, rien
    mis de côté) et en application (quarantaine).

**La base de réputation** (D27 à D30, §7.6). Exécution confiée à Vibe Large 4 ;
relecture par Opus avant fusion pour les étapes **[SÉCURITÉ]**. Après 49 à 54
(voix) et 67 ; 74 après 25, 27 et 34.

69. **[SÉCURITÉ] Entités et faits datés.** `ams-analyse`, pur : genres
    d'entités, faits avec date et durée de vie (§7.6.1) ; jugements construits
    **seulement** sur une identité authentifiée (R1). *Tests* : adresse sans
    DMARC `pass` aligné → aucun jugement (propriété) ; fait périmé → ne compte
    plus ; changement de date RDAP → jugements effacés. *Fin* : 100 %, fuzz.
70. **[SÉCURITÉ] La note expliquée.** Fonction pure, table de poids versionnée
    (§7.6.2). *Tests* : somme des facteurs affichés = note (propriété) ; faits
    DNS seuls, DMARC absent compris → jamais sous le seuil (propriété) ;
    positifs plafonnés ; note recalculée sans les raisons déjà posées ; une
    bonne note ne baisse jamais un verdict (propriété). *Fin* : 100 %.
71. **[SÉCURITÉ] Stockage persistant.** Fichier Cap'n Proto borné, chiffré au
    repos, `0600` ; résumé en mémoire ; éviction, purge à 180 jours,
    reconstruction depuis registre et journaux (§7.6.4). *Tests* : aller-retour ;
    reconstruction identique ; éviction au plafond sans toucher une correction ;
    aucun champ de contenu, d'objet ni de destinataire dans le schéma. *Fin* :
    100 %, fuzz du lecteur.
72. **[SÉCURITÉ] Alimentation et constat, en observation.** La transaction
    verse ses faits à la base ; `reputation.basse` calculé sans effet pendant
    deux semaines (D6), puis orange. *Tests* : jamais rouge seul (propriété) ;
    famille `reputation` comptée une fois ; aucune lecture disque sur le chemin
    SMTP ; le cas du §3.6 → pas de `reputation.basse`, son second message → oui.
73. **[SÉCURITÉ] L'appel par message** (D29). `GET …/{uid}/reputation`, portée
    `mail` ; agent IA autorisé. *Tests* : aucune réponse ne contient un compte,
    un nombre exact ni un pair nommé (propriété) ; entité non authentifiée →
    faits publics seuls. *Fin* : manuel de l'API à jour.
74. **[SÉCURITÉ] L'administration de la base** (D29). Routes `/v1/reputation/…`
    sous la portée admin du jeton v2 ; correction avec motif et échéance,
    journalisée ; revérification bornée. *Tests* : appareil marqué agent →
    refusé ; correction sans motif ou sans échéance → refus ; chaque correction
    au journal ; 61e revérification de l'heure → `429`. *Fin* :
    `air-mail-admin registre reputation` étendu à la base.

## 11. Ce qui demande l'avis de l'auteur du projet

Toutes les questions des versions précédentes sont tranchées (D1 à D38). Restent
**trois questions**, nées de D27 à D31 ; aucune ne bloque une étape. Chacune porte
une recommandation, qui n'est pas une décision.

1. **« La règle du corps garde l'exigence d'un lien » (D31) vaut-elle pour AMS ?**
   Dans ce document, `paiement.non-authentifie` (D6) n'exige **pas** de lien :
   une formulation ou un IBAN, avec un échec d'authentification, suffit.
   *Recommandation : la clause vise le cœur d'Air Courrier (`client-0.11`) ;
   AMS garde D6 tel quel* — la fraude au virement n'a besoin d'aucun lien.
2. **Chiffrer la base de réputation au repos** (§7.6.4), par une clef unique du
   serveur (et non par compte, comme l'annuaire, D12 : la base est commune).
   *Recommandation : oui* ; ce qu'elle contient — adresses et IP — est personnel,
   et le coût est celui d'un fichier.
3. **Les poids, le seuil et l'anti-double-compte de la note** (§7.6.2).
   *Recommandation : prendre la table proposée comme `regles = 1` et l'ajuster
   après les deux semaines d'observation, comme N (D37)* ; garder la règle qui
   recalcule la note sans les raisons déjà posées, faute de quoi un même fait —
   l'âge du domaine — compterait dans deux familles.
