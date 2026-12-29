# ARC (RFC 8617) — ce que fait air-mail-server d'une chaîne reçue

**Statut : RATIFIÉE le 2026-12-28** (voir §9), livrée en 0.2.87. Rédigée le
2026-12-28 comme proposition, après le passage
de DMARC en `enforce` par défaut (0.2.86). Elle couvre les phases 1 à 3 de
`feuille-de-route.md` : vérifier, consigner, et — sous conditions strictes —
passer outre un échec DMARC. Le sceau sortant (phase 4) reste hors périmètre.

Les points marqués **Q-n** sont des choix à trancher ; chacun porte une
recommandation. Rien n'en dépend pour la vérification elle-même : ils
gouvernent ce qu'on fait du verdict.

---

## 1. Pourquoi maintenant

Avec `p=reject` appliqué, un message légitime qui a traversé une liste de
diffusion ou une redirection — étiquette ajoutée au `Subject`, pied de page,
réécriture MIME — perd sa signature DKIM, échoue en SPF parce que
l'intermédiaire émet depuis sa propre machine, et ressort `dmarc=fail`. Sans
ARC, il est refusé en `550 5.7.1`.

ARC fait consigner à chaque intermédiaire ce qu'il a constaté à l'entrée, et
le scelle. **Une chaîne valide ne prouve rien de l'honnêteté du scelleur** :
elle prouve seulement que personne n'a altéré ce qu'il a écrit. Honorer un ARC
est donc une décision de confiance locale, et c'est elle, non la
cryptographie, qui porte le risque.

## 2. Ce que le serveur vérifie

La vérification suit RFC 8617 §5.2, dans cet ordre.

| Étape | Règle | Issue si elle n'est pas tenue |
|---|---|---|
| 1 | aucun des trois en-têtes ARC | `cv=none` |
| 1 | plus de **50 instances** (ou plus de 150 champs ARC) | `cv=fail` |
| 2 | l'`ARC-Seal` de plus haute instance porte `cv=fail` | `cv=fail`, on s'arrête |
| 3 | chaque instance `1..N` porte **exactement un** `ARC-Authentication-Results`, un `ARC-Message-Signature` et un `ARC-Seal` | `cv=fail` |
| 3 | numérotation **contiguë** de 1 à N, chaque `i=` entre 1 et 50 | `cv=fail` |
| 3 | `cv=none` en `i=1`, `cv=pass` au-delà | `cv=fail` |
| 3 | un `ARC-Seal` ne porte pas de `h=` (§4.1.3) | `cv=fail` |
| 3 | le `h=` d'un `ARC-Message-Signature` nomme `from` et ne nomme ni un en-tête ARC ni `Authentication-Results` (§4.1.2) | `cv=fail` |
| 4 | l'`ARC-Message-Signature` de **l'instance N** se vérifie : condensat du corps, puis signature — comme DKIM, avec les mêmes bornes de clé | `cv=fail` |
| 5 | les AMS plus anciennes (`oldest-pass`) | **non vérifiées** — facultatif, sans effet sur `cv` |
| 6 | chaque `ARC-Seal`, de N jusqu'à 1, se vérifie : canonicalisation `relaxed`, ensembles `1..i` dans l'ordre AAR, AMS, AS, le `b=` de l'AS `i` retiré | `cv=fail` |
| 7 | sinon | `cv=pass` |

L'ordre des en-têtes dans le message n'a pas d'importance : seules
comptent les valeurs de `i=`. Un champ ARC illisible (pas de `i=`, `i=0`,
`i=51`, étiquette en double) fait échouer la chaîne entière : RFC 6376 §3.9,
dont ARC hérite, ne vérifie pas « au mieux ».

### Les clés

Chaque `ARC-Message-Signature` et chaque `ARC-Seal` nomme une clé DKIM
ordinaire, `<s>._domainkey.<d>`, résolue par **le résolveur du serveur**, le
même que SPF, DKIM et DMARC. Les règles d'`ams-dkim` s'appliquent telles
quelles : `rsa-sha1` refusé, RSA entre 1 024 et 4 096 bits, Ed25519 en
`verify_strict`, clé révoquée (`p=` vide) refusée.

| Réponse DNS | Effet |
|---|---|
| la clé est trouvée | elle sert |
| aucune clé (`NXDOMAIN`, pas de `TXT` lisible) | `cv=fail` |
| **panne** (délai, `SERVFAIL`) | **`temperror`** — jamais un refus, voir §5 |

Une chaîne de 50 instances signées par 50 domaines différents ferait poser 51
questions au DNS pour un seul message : c'est une amplification. **Au-delà de
huit clés distinctes**, la chaîne n'est pas évaluée et vaut `fail` (Q-4).
Un échec définitif l'emporte sur une panne : une chaîne dont un sceau est faux
est `fail` même si une autre clé n'a pas répondu.

### La crate

`crates/ams-arc` : bibliothèque pure, `no_std` avec `alloc`, sans
entrée-sortie ni horloge (C1), couverte à 100 % (C2), fuzzée (C3). Elle reçoit
les champs d'en-tête, le condensat du corps et les clés **déjà résolues** ;
elle rend un verdict. La cryptographie et la canonicalisation sont celles
d'`ams-dkim`, réemployées sans copie.

## 3. Ce qui est consigné

### `Authentication-Results`

Une ligne `arc=` s'ajoute, entre `dkim=` et `dmarc=` :

```
Authentication-Results: mx.example.net;
	spf=fail smtp.mailfrom=liste.example.org;
	dkim=fail header.d=marque.com header.s=s1;
	arc=pass (i=1 d=liste.example.org);
	dmarc=fail (arc override) header.from=marque.com
```

- le résultat est `none`, `pass` ou `fail` (registre IANA de RFC 8617 §10.1),
  et `temperror` sur une panne DNS (Q-3) ;
- le commentaire nomme l'instance et le scelleur, quand ils ont pu être lus ;
- **le verdict DMARC reste celui qui a été mesuré** : `dmarc=fail`. Écrire
  `pass` mentirait à tout filtre en aval. Le commentaire `(arc override)` dit
  qu'il n'a pas été opposé, et pourquoi.

La place de l'en-tête est **réservée à l'octet** (`AUTHRES_RESERVE`). Rien ne
change à la réservation : quand tout ne tient pas, les signatures DKIM en trop
partent d'abord, comme aujourd'hui, puis les commentaires ARC ; le résultat
`arc=` lui-même tient toujours.

### Le registre de réception

Chaque transaction gagne une case `arc` : le résultat, le nombre d'instances,
le domaine du dernier scelleur, et si DMARC a été passé outre. C'est un champ
**ajouté** au schéma Cap'n Proto : un fichier d'avant se relit, sa case est
absente, et `registre verifie` ne change pas. Le booléen `entetes.arc` (des
en-têtes ARC étaient présents) reste, pour comparer les deux.

## 4. Quand DMARC est passé outre

**Seulement si toutes ces conditions tiennent :**

1. DMARC a rendu `fail`, et sa politique allait s'appliquer (refus ou
   quarantaine) ;
2. la chaîne vaut `cv=pass` ;
3. le **dernier scelleur** — le `d=` de l'`ARC-Seal` de plus haute instance —
   est dans la liste de confiance, comparé sans casse ni point final, au
   domaine exact (Q-2) ;
4. l'`ARC-Authentication-Results` **de ce même scelleur** dit, pour le
   domaine du `From:` :
   - `dmarc=pass header.from=<domaine du From>`, ou
   - `dkim=pass header.d=<d>` avec `d` aligné sur le `From:` selon le mode
     `adkim` que le domaine publie.

**Jamais** sur une chaîne `fail`, `none` ou `temperror` ; **jamais** pour un
scelleur absent de la liste ; **jamais** si la liste est vide. `spf=pass` seul
dans l'AAR ne suffit pas : l'identité SPF est celle de l'enveloppe, et
l'alignement ne se lit pas dans l'AAR avec certitude (Q-5).

Passer outre veut dire : **rien n'est refusé ni mis en quarantaine**, le message
est remis en boîte de réception. Le rapport DMARC agrégé dit `none`, parce que
c'est ce qui a été fait.

**Depuis la 0.2.91 (Q-7)**, la ligne du rapport agrégé porte en plus le motif
de §7.2 de RFC 7489, dans `policy_evaluated`, après les deux verdicts :

```xml
<disposition>none</disposition>
<dkim>fail</dkim>
<spf>fail</spf>
<reason>
  <type>trusted_forwarder</type>
  <comment>arc=pass d=liste.example.org</comment>
</reason>
```

Le domaine y lit que son `fail` n'a été ni refusé ni mis de côté, et par quel
intermédiaire. Un message rattrapé fait sa propre ligne : il ne se compte pas
avec un message remis pour une autre raison. **Tant que la liste de confiance
est vide, aucune ligne ne porte de motif** : rien ne peut être rattrapé, et
les rapports sont octet pour octet ceux de la 0.2.90.

### La liste de confiance

`air-mail-admin config write … --arc-trusted-sealer <domaine>`, répétable,
ou, sur une configuration existante et sans rien retaper,
`air-mail-admin config set <fichier> --arc-trusted-sealers a.example,b.example`
(une liste vide, `""`, n'en croit aucun). Un nom d'une seule étiquette
(`com`) est refusé : il ferait croire tout un suffixe. **Vide par défaut** :
sans elle, ARC se vérifie, se consigne, et ne change aucune décision.
`config show` et la ligne de démarrage du serveur disent la liste en vigueur.

Valeurs initiales recommandées, à poser par l'administrateur s'il les
ratifie : `google.com`, `outlook.com`, `icloud.com`. Ce sont des fournisseurs
de boîtes qui redirigent du courrier et scellent ce qu'ils redirigent ; leur
`d=` de sceau se vérifie sur un message réel avant d'être ajouté (Q-1).

## 5. Une panne ne fait jamais refuser

Une clé qui n'a pas répondu donne `arc=temperror`. Le rattrapage n'est pas
accordé — on ne sait pas si la chaîne vaut —, mais une panne ne doit pas non
plus rendre définitif un refus que la chaîne aurait évité. Le serveur
reprend donc la règle de la 0.2.86 : un `dmarc=fail` sous `p=reject` qui
serait refusé alors qu'**une chaîne scellée par un scelleur de confiance** n'a
pas pu être vérifiée pour panne est **ajourné en `451 4.4.3`**, comme le sont
déjà les pannes SPF et DKIM. Rien n'est remis, rien n'est perdu, et le pair
réessaie. Une panne sur une chaîne d'un scelleur inconnu ne change rien : elle
n'aurait pas été honorée de toute façon.

## 6. Hors périmètre

- **Le sceau sortant** (phase 4) : AMS ne scelle pas ce qu'il relaie ou fait
  suivre. La crate sait composer un ensemble ARC — les essais en ont besoin
  pour fabriquer leurs chaînes —, mais le serveur ne l'appelle nulle part
  (Q-6).
- `oldest-pass` (§5.2 étape 5) : non calculé.
- Le motif `trusted_forwarder` du rapport agrégé (RFC 7489 §7.2,
  `PolicyOverrideType`) : non écrit (Q-7).

  > **Écrit depuis la 0.2.91** (Q-7, ratifiée le 28.12.2026) : voir §4. La
  > ligne ci-dessus décrit la 0.2.87 à 0.2.90.

## 7. Questions à ratifier

| | Question | Recommandation |
|---|---|---|
| **Q-1** | La liste de confiance initiale : vide, ou `google.com`, `outlook.com`, `icloud.com` ? | Vide dans le code, comme proposé. Poser les trois sur le serveur **après** avoir relevé sur un message réel le `d=` exact de leur `ARC-Seal` — un `d=` qui ne correspond pas fait simplement que rien n'est rattrapé. |
| **Q-2** | Comparer le scelleur au domaine exact, ou admettre ses sous-domaines ? | **Exact.** Un sous-domaine peut être délégué à un tiers ; l'admettre étendrait la confiance à qui le domaine l'a confié. Ajouter un sous-domaine à la liste reste possible. |
| **Q-3** | Écrire `arc=temperror`, qui n'est pas au registre IANA d'ARC (seuls `none`, `pass`, `fail` y sont) ? | **Oui.** RFC 8601 définit `temperror` pour les autres méthodes, et un `fail` mentirait sur une chaîne peut-être bonne. Un lecteur qui ne connaît pas le mot l'ignore. |
| **Q-4** | Huit clés distinctes au plus par chaîne ? | **Huit.** Une chaîne réelle en compte une à trois ; au-delà, c'est une amplification DNS. Elle vaut `fail`, ce qui n'est jamais un refus en soi. |
| **Q-5** | Lire l'AAR **du dernier scelleur** seulement, et n'honorer que `dmarc=pass` ou un `dkim=pass` aligné ? | **Oui.** C'est ce scelleur qu'on croit ; les instances plus anciennes ont été écrites par des inconnus, et lire `i=1` reviendrait à croire le premier intermédiaire sur parole. `spf=pass` seul est écarté. |
| **Q-6** | Le sceau sortant : le construire ? | **Non, pas maintenant.** Les alias remettent en local et la sortie passe par un relais : AMS ne réexpédie pas le courrier d'autrui. À rouvrir le jour où une liste de diffusion ou un renvoi vers l'extérieur existera. |
| **Q-7** | Écrire `trusted_forwarder` dans le rapport agrégé quand ARC a rattrapé ? | **Oui, mais dans une PR suivante** : cela touche le format des rapports et leurs essais, pas la décision. |
| **Q-8** | La panne d'une chaîne de confiance ajourne-t-elle (`451`) un refus `p=reject` ? | **Oui**, par symétrie avec la règle de la 0.2.86 pour SPF et DKIM. |
| **Q-9** | Le rattrapage vaut-il aussi pour `p=quarantine` ? | **Oui.** Un message que la chaîne de confiance authentifie n'a rien à faire au dossier de quarantaine. |

## 8. Ce qui se mesure

Le relevé mensuel (`ams-releve-arc`) compte les messages entrants portant ARC
et ceux qui échouent aussi en DMARC. Avec cette version, le registre dit en
plus **quel scelleur** et **si la chaîne vaut** : la liste de confiance se
décide sur ces chiffres, pas sur une intuition.

## 9. Ratification du 28.12.2026

Les questions du §7 ont été tranchées le 2026-12-28. Le tableau du §7 est
conservé tel qu'il a été soumis ; ce qui suit fait foi.

| | Décision |
|---|---|
| **Q-1** | **Liste vide dans le code.** `google.com`, `outlook.com` et `icloud.com` seront ajoutés plus tard sur les serveurs, un par un, après relevé du `d=` réel de leur `ARC-Seal` sur un message reçu. La 0.2.87 se déploie sans aucun `--arc-trusted-sealer` : ARC est vérifié et consigné, aucune décision ne change. |
| **Q-2** | **Oui** : domaine exact, sans sous-domaines. |
| **Q-3** | **Oui** : `arc=temperror` est écrit sur une panne. |
| **Q-4** | **Oui** : huit clés distinctes au plus par chaîne. |
| **Q-5** | **Oui** : seule l'AAR du dernier scelleur est lue ; `dmarc=pass` ou `dkim=pass` aligné, `spf=pass` seul écarté. |
| **Q-6** | **Non** : pas de sceau sortant. |
| **Q-7** | **Oui, dans une PR suivante** : `trusted_forwarder` n'est pas écrit dans les rapports agrégés de la 0.2.87. |
| **Q-8** | **Oui** : la panne d'une chaîne de confiance ajourne en `451 4.4.3`. |
| **Q-9** | **Oui** : le rattrapage vaut aussi pour `p=quarantine`. |
