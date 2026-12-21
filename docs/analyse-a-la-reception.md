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
sont **D14 à D19** (§7.5.1). **Ne restent ouvertes que trois questions sur la
forme de cet échange** — protocole, fréquence, format (§11).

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
| 1 | Acceptation, avant la bannière | Résolution inverse (**existe**) | DNS | 3 s | 2 |
| 2 | Idem | Listes DNS sur l'adresse du pair | DNS | 3 s | 1 |
| 3 | `MAIL FROM:` | SPF (**existe**) | DNS | 15 s | 4 |
| 4 | Idem | Existence du domaine (**existe**) | DNS | 5 s | 3 |
| 5 | Pendant `DATA` | Retrait des homonymes de l'en-tête AMS | pur, en flux | 0 | — |
| 6 | Idem | Cohérence des en-têtes | pur, en flux | 0 | — |
| 7 | Idem | Contenu : structure, pièces jointes, liens, texte caché, paiement | pur, en flux | 0 | — |
| 8 | Fin de `DATA` | DKIM puis DMARC (**existe**) | DNS + calcul | 20 s | 9 |
| 9 | Idem | Listes DNS sur les domaines (`From`, `Reply-To`, liens) | DNS | 5 s | 8 |
| 10 | Idem, après 8 | Rappel SMTP, **seulement si** la condition du §6 tient | réseau | 20 s | — |
| 11 | Idem | Composition du verdict, en-tête, registre, remise | pur + disque | < 1 s | — |

**Pourquoi le contenu pendant `DATA` et non après.** Le message n'est jamais
gardé en mémoire (C3) : il part au disque morceau par morceau, et le condensat
DKIM se nourrit au passage (`delivery.rs:1056`). Les analyseurs de contenu se
nourrissent **au même endroit**, avec un état borné. Relire le fichier de `tmp/`
après coup coûterait une lecture disque par message pour rien.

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
  désactivée.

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
  raisons empêche trois variantes d'un même défaut de faire un rouge. **N n'est
  pas fixé ici** : il sort des deux semaines d'observation (étape 9). Valeur de
  départ proposée pour l'observation : 3.
- **Les listes DNS et la réputation partagée** suivent leurs propres règles :
  D1 pour les listes (§5.1), R4 pour la réputation (§7.5).
- **Ce que le mécanisme DMARC existant met déjà de côté** (`p=quarantine`,
  `From:` illisible, `connection.rs:1745-1761`) continue de l'être, sans attendre
  l'observation : ce n'est pas un verdict nouveau, c'est la politique publiée par
  le domaine. Le verdict de ces messages est rouge, avec la raison qui les a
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
| `cumul` | N raisons orange de familles distinctes (§3.1) | rouge |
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
  lexique court en français et en anglais. **Seul, il ne monte jamais au rouge** :
  un IBAN dans une facture légitime est l'usage normal du courrier. **Avec un
  échec d'authentification, il est rouge** (D6, `paiement.non-authentifie`) :
  c'est la fraude au virement, et l'authentification réussie est ce qui sépare la
  facture du fournisseur de son imitation.

Chacun a une **borne d'octets examinés** (proposition : 2 Mio de texte décodé par
message) ; au-delà, il rend ce qu'il a vu et pose `analyse.incomplete` — un
message de 50 Mio ne doit pas acheter son passage par sa taille, ni faire tomber
la machine.

## 4. L'en-tête AMS et la quarantaine

### 4.1 L'en-tête

```
AMS-Verdict: v=1; niveau=rouge; regles=1; raisons=dmarc.fail-reject;
	ref=4f1c…:3; sceau=…
```

- **Le nom ne porte pas `X-`** (RFC 6648). `AMS-Verdict` est le nom de travail ;
  D3 ne l'a pas fixé, il se fige à l'étape 5 et ne change plus une fois publié.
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
refusé » et ne refuse pas. C'est la lecture retenue de D1 et D6 ensemble.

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

Les trois questions qui restent — protocole, fréquence, format — sont au §11,
avec une recommandation pour chacune.

## 8. Le comportement pour les soumissions

**Rien ne change** : une soumission authentifiée n'est pas analysée et porte
`niveau=gris`, pour la raison que le code donne déjà pour DMARC
(`connection.rs:1652-1673`) — le serveur en est l'origine, pas le destinataire.
Un compte compromis qui émet du pourriel relève d'une autre question, qu'on ne
traite pas ici.

## 9. Ce qu'on ne fera pas

- **Pas de score par message**, pas de filtre bayésien, pas d'apprentissage. Les
  seuls compteurs sont nommés et bornés : le `cumul` (une voix par famille,
  §3.1) et la réputation (une voix par compte, §7.5) ; aucun ne pèse un message
  en points.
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
- **Pas de rapport de nos verdicts à des tiers**, hors des pairs que les deux
  administrateurs ont déclarés, et alors seulement des verdicts sur des
  identités authentifiées (§7.5.1).

## 10. Étapes de mise en œuvre

Chaque étape est petite, testable seule, et se termine par les barrières du dépôt
(`scripts/check-tout.sh`). Les étapes marquées **[SÉCURITÉ]** demandent une
relecture obligatoire par Opus avant fusion. Depuis les décisions D1 à D19, plus
aucune étape n'attend l'auteur du projet, sauf l'échange entre serveurs (60),
dont le protocole, la fréquence et le format sont au §11.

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
   indifférent (propriété). *Fin* : 100 % ; `registre-de-reception.md` §8 réécrit
   (D9).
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

24. **[SÉCURITÉ] Le rôle au compte.** `role @3` dans `ams-accounts.capnp`, défaut
    « aucun » ; `air-mail-admin account role` ; **aucune route** ne l'écrit.
    *Tests* : un magasin ancien se relit sans rôle ; `PUT /v1/accounts/{compte}`
    portant un rôle → refusé. *Fin* : 100 %, fuzz du codec relancé.
25. **[SÉCURITÉ] Jeton v2.** Appareil dans le jeton, portées élargies (admin
    lecture/écriture, contacts), les deux versions vérifiées pendant la
    transition. *Tests* : un jeton v1 vaut encore ; un v2 sans appareil pour une
    portée admin → refusé ; propriété « lire(écrire(j)) = j ». *Fin* : 100 %,
    fuzz du lecteur de jeton.
26. **[SÉCURITÉ] Élévation par clef d'appareil** (D7). `air-mail-admin device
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
    [`migration/bascule.md`](migration/bascule.md) dit aux migrants « il n'y en
    aura plus », et D5 prévoit de les consulter : la conception des quotas lève
    cet écart ; celle des règles de tri dit si le serveur les applique ou si Air
    Courrier le fait par `move`.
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
60. **[SÉCURITÉ] L'échange lui-même.** Selon les réponses aux questions 1 à 3 du
    §11 (protocole, fréquence, format). *Tests* : curseur perdu → `410` et
    relecture complète ; corps au plafond ; champ inconnu → refus ; fuzz du
    lecteur ; deux serveurs de l'exploitant, de bout en bout.

## 11. Ce qui demande l'avis de l'auteur du projet

Les treize questions de la version précédente sont tranchées (D1 à D13), et le
principe du partage entre serveurs aussi (D14 à D19). Restent **trois questions**,
toutes sur l'échange entre serveurs (§7.5.1, étape 60). Chacune porte une
recommandation, qui n'est pas une décision.

1. **Le protocole : par l'API d'AMS, en tirant ou en poussant ?**
   *Recommandation : par l'API, en tirant.* Chaque serveur expose
   `GET /v1/peer/reputation?since=<curseur>` à ses seuls pairs déclarés, sous la
   portée `pair` (étape 56) ; chacun vient chercher chez l'autre. C'est le motif
   de `…/changes?since=` (curseur, `more`, `410` si trop ancien), qui existe et
   se teste déjà. Tirer laisse au receveur la maîtrise de son rythme et de sa
   charge, et **n'ouvre aucune surface d'écriture** venue de l'extérieur :
   pousser ferait d'une route d'AMS une entrée où un pair dépose des données, ce
   qui est précisément ce qu'un pair qui empoisonne voudrait. Pas de protocole
   nouveau : HTTP/2 ou HTTP/3 sous TLS, comme le reste de l'API (D16).
2. **La fréquence.** *Recommandation : toutes les 15 minutes, avec un délai
   aléatoire de quelques minutes, et un recul exponentiel en cas d'échec*
   (jusqu'à une heure). Une campagne de fraude dure des heures ; un quart d'heure
   suffit à en faire profiter le pair, sans trafic notable entre deux petits
   serveurs. Un plafond de réponses par pair et par heure, côté servi, borne un
   pair trop pressé.
3. **Le format.** *Recommandation : JSON lu par le lecteur strict existant*
   (`crates/ams-api/src/reader.rs` : clefs répétées refusées, imbrication
   bornée), **schéma fixe et versionné**, tout champ inconnu refusé :
   `{"v":1, "cursor":"…", "more":false, "entries":[{"kind":"domain|dkim|ip",
   "id":"…", "verdict":"fraud|legit", "strength":1|2|3, "since":"AAAA-MM-JJ",
   "expires":"AAAA-MM-JJ"}]}` ; au plus 500 entrées par page, et un corps sous
   la borne de 64 Kio des corps JSON de l'API. Pas de nombre de comptes, pas
   d'heure (le jour suffit), pas de texte libre : rien qui renseigne sur les
   utilisateurs du serveur qui envoie (D17). Cap'n Proto, que le dépôt emploie
   pour ses fichiers, serait plus compact, mais l'API publique parle JSON et a
   déjà son lecteur durci : un second format d'entrée serait un second parseur à
   fuzzer.
