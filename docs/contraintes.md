# Contraintes d'air-mail-server

Ce document est le **registre des contraintes imposées au projet**. Il n'est pas
une note d'intention : chaque entrée dit la règle, ce qu'elle interdit, et — le
plus important — **ce qui la fait respecter aujourd'hui**.

Quand la réponse à cette dernière question est « rien », c'est écrit en toutes
lettres. Une règle qui se croit outillée et ne l'est pas est pire qu'une règle
absente : l'absente, on la respecte à la main en le sachant ; celle qui ment donne
une assurance que personne ne vérifie.

Les contraintes ci-dessous ont été **imposées par l'auteur du projet** à partir
du 2026-08-28. Elles ne se négocient pas au fil de l'eau : les amender demande une
décision explicite, consignée ici.

**Les numéros sont en ajout seul.** Une contrainte nouvelle prend le numéro
suivant, jamais une place dans l'ordre thématique : c'est ce qui garantit qu'un
`C4` cité dans un commentaire de code ou un message de commit désignera toujours
la même chose.

> **0.2.72 (2026-12-12) — TLS et DANE ne vivent plus dans ce dépôt.** `ams-tls` et
> `ams-dane` ont été reprises par le projet Air (ADR-206 d'Air, PR d'Air #1404 et
> #1410) sous les noms `air-tls` et `air-dane`, et ce serveur les consomme du dépôt
> d'Air à une révision épinglée. Là où ce registre nomme `ams-tls` ou `ams-dane`
> **comme outil** d'une contrainte (C4, C6, C14, DANE), lire `air-tls` et `air-dane`
> : leurs essais, leur couverture et leurs cibles de fuzz (`fuzz_air_tls_*`,
> `fuzz_air_dane_*`) tournent **dans la CI d'Air, et plus dans celle-ci** — le
> 100 % de C2 et le smoke-fuzz de C3 mesurés ici ne les comptent plus. Ce qui
> reste éprouvé ici, c'est leur emploi : les bancs de `ams-loop-tokio`
> (`tests/dane.rs`, `tests/mtasts.rs`, `tests/starttls.rs`…) les traversent. Les
> mentions historiques sont laissées telles qu'elles ont été écrites.

---

## C1 — Aucune entrée-sortie dans les protocoles, **ni dans le serveur**

Les crates `ams-proto-*` transforment des octets en commandes et des réponses en
octets. Elles ne connaissent ni socket, ni fichier, ni horloge.

**Et la contrainte remonte d'un cran** : la session serveur elle-même
(`ams-session`) est une machine à états sans entrée-sortie. Elle reçoit des octets
et l'heure ; elle rend des octets à émettre et des actions à exécuter. Ce sont les
boucles (`ams-loop-*`) qui lisent, écrivent et attendent.

**Ce que ce choix achète, et pourquoi il est structurant** : c'est la seule
disposition où [C2](#c2--100 %-de-couverture-sur-les-protocoles) reste atteignable
au-dessus des codecs. Une machine à états se pilote pas à pas depuis un test ; une
boucle `async` ne se pilote pas — on l'attend.

**Ce qu'il coûte** : une boucle par moteur, écrite deux fois.

**Et il a coûté une crate de plus, le 2026-08-29.** SPF (C9) ne conclut rien sans
résoudre des noms. Deux chemins s'offraient : prendre une bibliothèque de
résolution toute faite, ou écrire le codec. C1 tranche — le DNS est un protocole,
et un protocole s'écrit ici sous forme de codec sans entrée-sortie, couvert à
100 % et fuzzé. Une bibliothèque de résolution aurait apporté son propre modèle
d'exécution, ses propres délais et ses propres caches, c'est-à-dire exactement ce
que l'étage 3 doit décider — et elle ne se porterait pas telle quelle sur Air.
`ams-dns` tient en quelques centaines de lignes parce qu'on n'écrit **qu'un
client stub** : ce serveur pose des questions, il n'en répond aucune.

**Outillé par** : `scripts/check-etages.sh`, exécuté en CI avant même `clippy` —
il ne compile rien, dure une seconde, et dit ce que la compilation ne dira jamais.

Il refuse `std::net`, `std::fs`, `std::io`, `std::process`, `std::thread`,
`std::time::Instant`, `std::time::SystemTime` et toute dépendance à `tokio`, dans
les crates du périmètre. **`std::time::Duration` n'y est pas** : c'est un type, pas
une horloge. `Instant` et `SystemTime`, eux, rendent deux réponses différentes au
même appel — ce qu'une machine à états ne doit pas faire. C'est la distinction qui
compte, et non le nom du module.

**LA LISTE DES CRATES N'Y EST PAS ÉCRITE** : elle est lue dans
`check-couverture.sh`, qui en a besoin pour la même raison — le périmètre de C2
EST celui de C1. Deux listes auraient fini par différer, et une crate serait sortie
de l'une sans sortir de l'autre : couverte à 100 % et libre de faire des
entrées-sorties, ou l'inverse. Si l'extraction ne rend rien, le script ÉCHOUE
plutôt que de conclure — un contrôle qui n'a rien examiné n'est pas un contrôle qui
passe.

**Et il a été éprouvé en le faisant échouer** : un `use std::fs::File` glissé dans
un codec, puis une dépendance `tokio` déclarée sans être employée. Les deux sont
vus. Un gate qu'on n'a jamais vu refuser est un gate dont on ne sait rien.

*(Cette entrée disait « rien d'automatique […] c'est faisable et ce n'est pas
fait » depuis l'ouverture du registre.)*

## C2 — 100 % de couverture sur les protocoles

Les crates de protocole et les machines à états sans I/O doivent être couvertes
**intégralement**.

**Ce qui est réellement mesuré, et ce qui ne l'est pas.** Le seuil porte sur les
**régions** et les **lignes**. Il ne porte **pas** sur les branches : sur Rust
stable, `llvm-cov` ne les instrumente pas, et le rapport affiche `0 / 0`. Écrire
« lignes et branches » alors que le compteur de branches reste vide serait
exactement l'affirmation invérifiée que ce document existe pour proscrire.

La mesure par régions couvre l'essentiel de ce qu'on attendait des branches :
chaque bras d'un conditionnel est une région distincte. Éprouvé — une sonde à
deux bras dont un seul était exercé a fait tomber le gate à 8/9 régions, quand le
compteur de lignes affichait encore 100 %. C'est donc la mesure par régions qui
attrape ce que la mesure par lignes laisse passer.

Le périmètre est celui de C1 — ce qui ne fait pas d'entrée-sortie. Les boucles
(`ams-loop-*`) et le stockage (`ams-store`) en sont **hors**, non par indulgence
mais parce qu'y atteindre 100 % exigerait de simuler des pannes du noyau, ce qui
mesure la simulation et non le code.

**Outillé par** : `scripts/check-couverture.sh`, exécuté en CI (`cargo llvm-cov`).
Le gate est né à **zéro dette** — les crates concernées étaient vides — ce qui est
la seule circonstance où un seuil à 100 % peut être bloquant dès sa naissance sans
rien avoir à « résorber ». Il n'en a pas pris depuis : la première crate écrite
(`ams-mime`) est entrée à 100 %, sans dérogation.
Il **dit combien de régions il a mesurées** : un rapport à 100 % sur zéro région
n'est pas un succès, c'est un rapport vide, et il le déclare.

## C3 — Longueurs vérifiées, dépassement de tampon impossible

Toute longueur qui vient du réseau est vérifiée avant d'être employée. Un décodeur
qui lit un littéral IMAP `{4294967295}` ne doit ni allouer, ni indexer, ni boucler
sur cette valeur : il doit la **refuser**.

**C'est fait depuis le 2026-08-29** : cet exemple-là n'est plus une intention.
`ams_proto_imap::CommandReader` refuse ce littéral avant de lire un seul octet,
et le fuzz l'éprouve sur onze millions d'entrées. Voir « IMAP » plus bas pour ce
que le découpage d'une commande demande de plus.

Conséquences déjà gravées dans le workspace :

- `clippy::arithmetic_side_effects`, `cast_possible_truncation`, `cast_sign_loss`
  et `cast_lossless` sont en **`deny`**. Sur un serveur de courrier, une
  conversion qui tronque n'est pas une imprécision, c'est une faille.
- `unsafe_op_in_unsafe_fn` est en **`forbid`**.

**Outillé par** : les lints ci-dessus, qui font échouer la CI, et — depuis
`ams-mime` — l'absence d'allocation dans les décodeurs : ce qui n'alloue pas ne
peut pas allouer d'après un nombre venu du réseau. La crate est `#![no_std]`
**sans `alloc`**, ce qui rend la propriété structurelle et non disciplinaire.

**Et le fuzz existe** depuis le 2026-08-28 : `fuzz/`, crate `cargo-fuzz` **hors du
workspace**. La seconde toolchain que `cargo-fuzz` exige ne pouvait pas entrer
dans le workspace — deux LLVM produisent des profils de couverture mutuellement
illisibles, et le gate de C2 ne conclurait plus. Hors workspace, elle a son propre
`Cargo.lock`, n'entre ni dans la mesure ni dans le lock du produit, et rien de ce
qu'elle tire n'est livré.

Dix cibles éprouvant quarante-six propriétés, dont un **aller-retour** sur
l'encodeur de réponses, un **vocabulaire de sortie clos** sur la session, et
l'**indépendance au découpage** sur la phase de données : le même flux, lu d'un
seul tenant puis par tranches arbitraires, doit rendre le même verdict et les
mêmes octets. C'est exactement ce que la contrebande SMTP exploite quand ce n'est
pas le cas.

**Le fuzz a déjà payé six fois**, dont une en intégration continue, sur une
entrée qu'une campagne locale de deux millions d'exécutions avait manquée. `fuzz_ams_smtp_data` a trouvé, à sa première
campagne, une faute qui dépendait de l'endroit où la lecture avait été coupée — la
contrebande SMTP en miniature. Et `fuzz_ams_smtp_reply` avait trouvé, en soixante
secondes, un défaut réel : sous une borne de réponse inférieure à
l'enveloppe incompressible de six octets, un `saturating_sub` transformait « aucune
ligne ne tient » en « les lignes vides tiennent ». Corrigé, et l'entrée fautive est
versionnée en graine de non-régression.

La CI lance un smoke-fuzz borné à vingt secondes par cible. C'est un détecteur de
régression, **pas une campagne**, et `fuzz/README.md` le dit à l'endroit où
quelqu'un pourrait croire l'inverse.

Ce que cela ne couvre toujours PAS : les lints voient une conversion douteuse, pas
une borne oubliée ; et le fuzz ne voit que ce qu'il atteint.

## C4 — TLS 1.3 partout, TLS 1.2 toléré sur les seules écoutes de courrier

**AMENDÉE LE 2026-09-22**, et voici pourquoi. Elle disait : « Rien en dessous.
Pas de TLS 1.2, pas de repli négocié, pas d'option de compatibilité. Un client
qui ne sait pas faire TLS 1.3 n'est pas servi. » Ce jour-là, `mail.narro.ch` a
basculé sur ce serveur, y est resté quatre heures, et en est revenu : **Apple
Mail — sur Mac comme sur iPhone — ne parle que TLS 1.2.** Capturé sur la
machine, son `ClientHello` vers le 993 n'a pas d'extension `supported_versions`,
propose `secp256r1/384/521` et vingt-deux suites 1.2. Aucun réglage du client
n'y change rien : c'est sa pile IMAP/SMTP. « N'est pas servi » voulait donc dire
« aucun des cinq utilisateurs n'est servi », et la contrainte avait été posée
avant de savoir ce que les clients parlent.

Ce qui tient désormais :

- **TLS 1.3 reste la règle**, et la seule version acceptée par le relais de
  sortie, l'API, QUIC/HTTP/3 et la lecture des politiques MTA-STS — tout ce qui
  parle à des machines qu'on choisit. C'est `ams-tls::provider()`, qui **filtre**
  désormais les suites de l'amont pour n'en garder que les 1.3.
- **Les écoutes de courrier — SMTP, submission, IMAP — acceptent aussi TLS 1.2**,
  par `ams-tls::provider_tls12()` et `server_config_resolving_tls12()`. rustls
  choisit la version la plus haute que le pair propose : un client qui sait faire
  du 1.3 en fait, un client qui ne sait pas obtient du 1.2 au lieu d'une porte
  fermée. Tolérer n'est pas préférer.
- **Ce que le 1.2 apporte est borné** : six suites, toutes ECDHE avec un AEAD
  (AES-GCM, ChaCha20-Poly1305), signées ECDSA ou RSA. Aucune suite CBC, aucun
  RSA statique, aucun SHA-1 — l'amont ne les fournit pas. Ce qui manque au 1.2
  est structurel et ne se corrige pas par une suite.
- **Toujours rien en dessous de 1.2.** SSLv3, TLS 1.0 et 1.1 restent exclus
  (C6), et `rustls` ne sait de toute façon pas les parler.

**Outillé par** : `provider.rs` — un essai tient que `provider()` n'offre que
trois suites, toutes 1.3, et un autre que `provider_tls12()` en offre exactement
neuf, dans l'ordre de l'amont, toutes ECDHE+AEAD, groupe hybride en tête ;
`quic.rs` — une suite 1.2 donnée à QUIC arrête la compilation (panique dans une
fonction `const`), et un essai la déclenche ; `ams-loop-tokio/tests/starttls.rs`
— un `openssl s_client -tls1_2` est **servi** sur la configuration des écoutes,
un `s_client` sans contrainte y obtient **1.3**, et la configuration ordinaire
lui **refuse** le 1.2 par une alerte de version.

Le texte d'origine suit, pour ce qu'il dit du fournisseur et de ce qui a été
mesuré — tout y reste vrai, sauf « aucune suite TLS 1.2 » : il y en a six,
derrière la feature `tls12` désormais active, et c'est le filtre de
`provider()` qui les tient hors de tout ce qui n'est pas une écoute de courrier.

**Le fournisseur cryptographique est `rustls-rustcrypto`** (décision du
2026-08-28) : pur Rust, sans une ligne de C. `rustls` est sans entrée-sortie par
construction — il traite des tampons, pas des sockets — donc naturellement aligné
avec C1.

Configuration exacte, et elle n'est pas négociable :

```toml
rustls            = { version = "0.23", default-features = false, features = ["std"] }
rustls-rustcrypto = { git = "https://github.com/RustCrypto/rustls-rustcrypto",
                      rev = "cb967bd6427865f72e5619326c16080cbfd98e53",
                      default-features = false, features = ["std"] }
```

`default-features = false` applique C6 et gardait C4 : la feature `tls12` est
dans les défauts de `rustls-rustcrypto`. **Elle est réactivée explicitement
depuis le 2026-09-22** (`features = ["std", "tls12"]`, sur `rustls` aussi) —
non par la porte de derrière, mais par la porte de devant, avec le filtre de
`provider()` qui décide où elle s'applique.

### Ce qui a été mesuré, et non supposé

Vérifié le 2026-08-28 sur cette configuration exacte, par compilation et
exécution réelles :

- **Aucun C.** Ni `ring`, ni `cc`, ni la moindre crate `*-sys` sur la cible qu'on
  compile. Ces trois-là figurent bien au `Cargo.lock` — un lock enregistre les
  dépendances optionnelles même inactives — mais `cargo tree -i ring` ne les
  trouve pas dans le graphe, et aucune ne passe par `rustc` à la compilation.

  **Cette ligne annonçait « 74 crates compilées », et elles sont 131.** Le
  nombre datait du 2026-08-28 et rien ne le revérifiait ; il est retiré plutôt
  que corrigé, parce qu'un nombre qui change à chaque dépendance ajoutée ne se
  tient pas à jour dans un document. Ce qui se tient, c'est
  [`scripts/check-sans-c.sh`](../scripts/check-sans-c.sh), écrit à cette
  occasion : il le RÉCLAME à `cargo` et le rend, sans jamais l'opposer.
- **TLS 1.3 seulement.** Le fournisseur offre exactement trois suites :
  `TLS13_AES_128_GCM_SHA256`, `TLS13_AES_256_GCM_SHA384`,
  `TLS13_CHACHA20_POLY1305_SHA256`. **Aucune suite TLS 1.2**, C6 est donc tenue
  par la construction et pas seulement par une intention.
- Groupes d'échange de clés du fournisseur amont : X25519, secp256r1, secp384r1.
  `ams-tls` **préfixe** cette liste avec `X25519MLKEM768` ([C14](#c14--échange-de-clés-post-quantique-obligatoire)),
  qui devient donc le groupe préféré sans qu'aucun des trois autres disparaisse.

**Outillé par** : `air-tls::provider()` et ses tests, dans le dépôt d'Air depuis 0.2.72 (voir l'encadré en tête). Trois assertions y tiennent
C4 et C6 par la mesure, pas par l'intention : les suites offertes sont exactement
trois, **toutes de version TLS 1.3**, et le groupe hybride est en tête de liste.
Un jour où un défaut de `rustls-rustcrypto` ferait rentrer `tls12`, ces tests
échouent. Depuis le 2026-08-28, `crates/ams-loop-tokio/tests/starttls.rs` y
ajoute la preuve d'usage : une connexion SMTP réelle monte en **TLS 1.3** face à
un `openssl s_client`, sur la boucle du produit.

Ce qui reste non outillé : rien n'empêche un futur appelant de construire un
`ServerConfig` avec un autre fournisseur — la boucle reçoit celui qu'on lui
donne, et ne vérifie pas d'où il vient. C'est une revue, pas un gate.

### Les trois réserves, écrites plutôt que tues

1. **La version publiée sur crates.io est périmée.** `0.0.2-alpha`, publiée le
   2024-04-24 — plus de deux ans. Le dépôt amont, lui, est **vivant** (dernier
   push le 2026-08-27). D'où la dépendance `git` figée sur un SHA : c'est le seul
   moyen d'avoir la version maintenue, et le SHA est ce qui préserve la
   reproductibilité. Une dépendance `git` échappe en revanche à la couverture
   habituelle de `cargo audit` — à compenser par une revue à chaque changement de
   SHA.
2. **Ses auteurs la numérotent `0.0.2-alpha`.** C'est une déclaration de maturité,
   et elle vient d'eux. Le choix est fait les yeux ouverts : c'est le prix du pur
   Rust, seul `aws-lc-rs` et `ring` offrant l'alternative éprouvée — au prix du C,
   que le portage vers Air ne peut pas payer.
3. **Aucun échange de clés post-quantique.** Les trois groupes sont classiques ;
   il n'y a pas de `X25519MLKEM768`. Ce point était ouvert ; il a été **tranché le
   2026-08-28** et fait l'objet de [C14](#c14--échange-de-clés-post-quantique-obligatoire).
   La réserve est **levée le 2026-08-28** : le groupe est implémenté dans
   `ams-tls`, et le fournisseur le place en tête. La réserve garde sa place ici
   parce qu'elle décrit toujours `rustls-rustcrypto` seul — c'est nous qui
   comblons le manque, pas l'amont.

### La quatrième réserve : aucune suite ne savait chiffrer un paquet QUIC

Constaté le 2026-08-31, en cherchant à monter HTTP/3.

`rustls` sait conduire la poignée de main TLS 1.3 de QUIC, mais **seulement pour
les suites dont le fournisseur déclare savoir chiffrer un PAQUET QUIC** — ce qui
n'est pas la même chose que chiffrer un enregistrement TLS. §5 de RFC 9001
définit une protection de paquet distincte : un AEAD dont le nonce dérive du
numéro de paquet, et un masquage d'en-tête qui n'existe pas en TLS.

Les trois suites de `rustls-rustcrypto` portaient `quic: None`.
`rustls::quic::ServerConnection` refusait donc de se construire, avec le message
« at least one ciphersuite must support QUIC ». **HTTP/3 était bloqué avant sa
première ligne.**

La réserve est **levée le 2026-08-31**, par `crates/ams-tls/src/quic.rs` :

- `provider_quic()` rend le fournisseur ordinaire dont chaque suite porte en plus
  un algorithme QUIC. Les suites que ce module ne sait pas conduire sont
  **écartées** plutôt que laissées sans QUIC : les laisser passer les ferait
  échouer APRÈS la poignée de main, au premier paquet — un symptôme très loin de
  sa cause.
- Les trois traits de `rustls::quic` (`Algorithm`, `PacketKey`,
  `HeaderProtectionKey`) sont branchés sur **`ams-quic-crypto`**, vérifié contre
  les vecteurs de l'annexe A de RFC 9001. Rien n'est réimplémenté : une seconde
  implémentation de la même chose finit par diverger sur le cas que personne n'a
  éprouvé, et celle-ci n'aurait pas eu de vecteurs.
- Les suites capables de QUIC sont des **constantes de compilation**, pas des
  objets fuités à l'exécution. La première version employait `Box::leak` une fois
  par appel ; c'est `LeakSanitizer`, sous `cargo fuzz`, qui a compté les octets
  perdus. Un serveur n'appelle `provider_quic()` qu'au démarrage — mais une
  fonction publique ne choisit pas ses appelants.
- `ALPN_H3` et `alpn_h3()` annoncent `h3`, et rien d'autre. Même règle que `h2`
  sur TCP : annoncer un protocole qu'on refuse de servir est pire que de ne pas
  l'annoncer.

**Ce qui est mesuré, et non supposé** : `rustls` et `ams-quic-crypto` dérivent
les MÊMES clés initiales. L'essai `rustls_et_nous_derivons_les_memes_clefs_initiales`
fait chiffrer le même paquet par les deux chemins et compare les octets. Aucun
essai d'`ams-quic-crypto` ne pouvait l'établir : là-bas, notre dérivation
dialogue avec elle-même. La cible de fuzz `fuzz_ams_tls_quic` étend la même
comparaison à tout ce qui n'est pas dans l'annexe.

**Ce qui restait à faire, et ne reste plus** : le pont de poignée de main, le
tri des datagrammes, l'émission d'un paquet protégé, la détection de perte et le
conducteur de connexion ont suivi le 2026-08-31 ; l'écoute UDP, les flux et le
conducteur HTTP/3 depuis. `listenH3` ouvre un vrai port, `serve_quic` le sert, et
un essai bout à bout fait traverser une requête à toute la chaîne.

**Cette phrase-ci disait « restent l'écoute UDP, les flux, puis le conducteur »
longtemps après que ce fut faux.** C'est le second paragraphe de ce registre à le
commettre — voir « l'état réel » plus bas —, et le second à n'être corrigé que
parce qu'on est venu y chercher autre chose. Une section qu'on croit connaître
est une section qu'on ne relit pas.

### La poignée de main, et pourquoi elle occupe deux crates

Écrit le 2026-08-31. §4 de RFC 9001 décrit comment TLS et QUIC se parlent. Deux
crates s'en partagent le travail, et le partage n'est pas décoratif :

- **`ams-quic::handshake`** tient les RÈGLES : trois flux `CRYPTO` (un par
  niveau, `0-RTT` excepté), le réassemblage hors d'ordre, et les quatre refus que
  §4.1.3, §8.3 et §7.5 nomment. **Elle n'alloue pas** — comme le reste
  d'`ams-quic`, elle tient les décalages et laisse les octets à l'appelant.
- **`ams-quic-tls`** conduit `rustls::quic::ServerConnection` d'après ces règles,
  possède les trois fenêtres de quatre kibioctets, et traduit chaque refus en
  code de fermeture.

Pourquoi pas dans `ams-tls` ? Parce que son manifeste dit « TLS 1.3 :
établissement et chiffrement d'enregistrements », et qu'une machine de connexion
QUIC n'est pas cela. RFC 9001 est elle-même un document séparé de RFC 8446 et de
RFC 9000, pour la même raison.

#### Les quatre refus, et leurs codes

| Ce qui arrive | Où c'est écrit | Ce qu'on ferme avec |
| --- | --- | --- |
| Une trame `CRYPTO` dans un paquet `0-RTT` | §8.3 | `PROTOCOL_VIOLATION` |
| Du NEUF à un niveau déjà dépassé | §4.1.3 | `PROTOCOL_VIOLATION` |
| Des clés plus hautes, des octets non lus plus bas | §4.1.3 | `PROTOCOL_VIOLATION` |
| Plus de `CRYPTO` hors d'ordre qu'on n'en retient | §7.5 de RFC 9000 | `CRYPTO_BUFFER_EXCEEDED` |

Le dernier **n'est pas une faute interne**, contrairement à la fenêtre trop
courte d'un flux ordinaire : il n'y a pas de contrôle de flux sur `CRYPTO`, donc
rien n'avait annoncé de limite au pair — mais la RFC lui a quand même donné un
code, parce que la borne devait bien exister quelque part. La nôtre est de
**4096 octets par niveau**, le plancher que §7.5 impose.

#### Ce que le vrai client a trouvé, et qu'un faux n'aurait pas vu

L'essai monte un `rustls::quic::ClientConnection` en face, avec une autorité et
un certificat produits par `openssl`. Il a fait tomber deux choses :

1. **Lire et écrire n'avancent pas ensemble.** La première version installait le
   même niveau des deux côtés à chaque changement de clés. Or le serveur reçoit
   ses clés de `1-RTT` en même temps qu'il envoie son `Finished`, tandis que le
   `Finished` DU CLIENT arrive encore en `Handshake` : passer la lecture en
   `1-RTT` à ce moment-là faisait refuser, comme « du neuf à un niveau déjà
   dépassé », la seule chose qui termine la poignée de main. Un essai avec
   soi-même aurait fait la même faute des deux côtés.
2. **Un certificat auto-signé n'est pas un certificat serveur.** `openssl req
   -x509` produit `CA:TRUE`, et webpki refuse `CaUsedAsEndEntity` — à raison,
   puisqu'une autorité peut signer n'importe quel nom. Le matériel d'essai monte
   donc une autorité, puis une paire qu'elle signe.

Une troisième subtilité est consignée sans être corrigée, parce qu'elle ne nous
concerne pas : `write_hs` coupe le vol avant le premier message à chiffrer, **ce
qui ne se produit que s'il reste quelque chose à émettre en clair devant**. Côté
serveur, c'est toujours le cas — le `ServerHello` précède tout. Côté client, non :
son `Finished` est seul dans la file, et `write_hs` le rend dans le même appel
que les clés de `Handshake`, alors qu'il appartient au niveau `Handshake`. C'est
la raison pour laquelle `ams-quic-tls` n'offre pas de côté client : la règle
simple qui suffit ici ne suffirait pas là.

### Le tri des datagrammes, et pourquoi il ne tient pas de table

Écrit le 2026-08-31, dans `ams-quic::routing`. **C'est le tout premier code que
touche un octet venu du réseau**, et il le touche avant que quoi que ce soit soit
authentifié : les clés d'un `Initial` se dérivent d'un identifiant que le paquet
porte en clair (§5.2 de RFC 9001), donc tout le monde peut en fabriquer un.
Chacune de ses décisions doit être sûre pour un menteur.

Il **ne tient pas de carte** des identifiants. Associer un identifiant à une
connexion demande une structure qui grandit et rétrécit, et `ams-quic` n'alloue
pas — mais surtout, une carte n'est pas une décision : c'est du rangement. Ce qui
est une décision, c'est ce qu'on fait d'un datagramme SELON ce que la carte
répond. On lit donc d'abord ce que le datagramme dit de lui-même (`Incoming::read`),
l'appelant interroge sa carte, puis `Incoming::route` tranche. Le même partage que
`Recv`, qui tient les décalages et laisse les octets.

#### Les règles, et l'ordre dans lequel elles se posent

L'ordre n'est pas libre. §5.2.2 : « Packets with a supported version, or no
Version field, are matched to a connection using the connection ID. » **La version
se juge donc AVANT la carte** — l'inverse ferait remettre à une connexion en cours
un paquet d'une version qu'elle ne parle pas. Et le `Retry` se juge avant tout le
reste : c'est le seul paquet dont la seule présence est déjà une faute côté
serveur, et le laisser filer jusqu'à la carte lui donnerait une chance d'être
remis à quelqu'un.

| Ce qui arrive | Où c'est écrit | Ce qu'on en fait |
| --- | --- | --- |
| Une négociation de version | §6.1 | jeter — un serveur les émet, il n'en reçoit pas |
| Un `Retry` | §17.2.5 | jeter — idem |
| Une version qu'on ne sert pas, ≥ 1200 octets | §5.2.2 | négocier |
| Une version qu'on ne sert pas, < 1200 octets | §5.2.2 | jeter — répondre ferait un amplificateur |
| Un identifiant connu | §5.2 | à sa connexion |
| Un `Initial` ≥ 1200 octets | §14.1 | une connexion neuve |
| Un `Initial` < 1200 octets | §14.1 | jeter |
| Un `Handshake` sans connexion | §5.2.2 | jeter |
| Un `0-RTT` sans connexion | §5.2.2 | jeter |
| Un en-tête court inconnu | §5.2.2 | jeter |

Le plancher de 1200 octets **est la garde d'amplification au plus tôt**. §8.1
borne ce qu'on renvoie à trois fois ce qu'on a reçu ; §14.1 fixe le plancher de
ce « reçu ». Sans lui, un attaquant obtiendrait trois fois un tout petit
datagramme, autant de fois qu'il veut. La garde elle-même vit dans
`ams_quic::Connection` (`send_budget`, `amplification_limited`), écrite plus tôt.

> **0.2.73 (2026-12-13) — la garde était franchie par le bourrage, jusqu'à cette
> version.** `ams_quic_tls::Connection::poll_transmit` bourrait un datagramme
> portant un `Initial` sollicitant jusqu'à 1200 octets **du tampon de
> l'appelant**, et non de la place que `send_budget` laissait : un sondage sur une
> adresse non validée émettait 4800 octets pour 1469 reçus (trouvé par le fuzz de
> l'import de cette crate dans Air). Désormais, le bourrage ne dépasse jamais la
> place autorisée, et **un `Initial` ne sollicite que si la place atteint 1200
> octets** : en dessous, il ne porte que l'`ACK` (et une éventuelle fermeture),
> et le `CRYPTO` comme le sondage attendent que le budget se rouvre. Défendu par
> `le_bourrage_ne_franchit_pas_la_borne_d_amplification` et
> `sous_le_plancher_l_initial_ne_porte_que_des_acquittements`,
> `sous_le_plancher_le_bourrage_reste_borne_par_la_place` et
> `sous_la_bride_le_sondage_reste_du`
> (`crates/ams-quic-tls/src/connection/tests.rs`).
>
> **Côté client, § 14.1 n'était pas tenu non plus** : il bourre *tout* datagramme
> portant un `Initial`, même celui qui ne fait qu'acquitter, et notre client
> acquittait l'`Initial` du serveur dans un datagramme de 43 octets. Depuis
> 0.2.73, un datagramme client qui porte un `Initial` fait 1200 octets, et sous ce
> plancher le client n'émet pas d'`Initial` du tout (`un_client_bourre_meme_l_initial_qui_acquitte`,
> `un_client_n_emet_aucun_initial_sous_le_plancher`). Un datagramme à bourrer ne
> porte plus de paquet `1-RTT`, dont le chiffré absorberait le bourrage (§ 17.3) —
> garde reprise d'Air. Jusqu'à 0.2.74, **aucun essai ne la faisait échouer quand
> on la retirait** et seule la couverture la tenait ; depuis,
> `un_datagramme_bourre_s_ouvre_en_entier_chez_le_pair` ouvre chaque paquet du
> datagramme avec les clés du pair et vérifie que seul du bourrage suit le dernier.
>
> **0.2.74 (2026-12-13) — un acquittement dû faisait tourner l'appelant à vide.**
> Un client qui devait un `ACK` `Initial` sous une fenêtre de congestion de moins
> de 1200 octets n'émettait aucun `Initial` (§ 14.1 bourre même celui qui
> n'acquitte que) ; l'acquittement restait dû, son échéance restait passée, et
> `deadline` rendait `maintenant` sans fin jusqu'au sondage — 200 000 réveils sans
> émission comptés par la revue de sécurité. Deux corrections. **RFC 9002 § 7** :
> ce qui ne sollicite pas ne compte pas en vol ; quand la fenêtre a réduit la place
> et que rien n'a pu partir, `poll_transmit` recompose en ne posant que l'`ACK` et
> la fermeture, à la place hors fenêtre — § 8.1 borne toujours le serveur, et
> l'`Initial` du client part toujours bourré à 1200 octets. **`deadline`** ignore
> l'échéance d'un acquittement que le dernier `poll_transmit` a dû taire (budget de
> § 8.1 trop court pour un paquet, état `Draining`), jusqu'au prochain datagramme
> reçu. Défendu par `sous_une_fenetre_fermee_le_client_acquitte_son_initial`,
> `sous_une_fenetre_fermee_le_serveur_n_emet_que_l_acquittement`,
> `sous_une_fenetre_fermee_la_fermeture_part`,
> `sous_une_fenetre_fermee_le_crypto_attend` (le `CRYPTO` reste retenu hors fenêtre),
> `sous_la_borne_d_amplification_un_acquittement_tu_ne_reveille_pas` et
> `en_draining_l_acquittement_du_ne_reveille_pas`.
>
> **0.2.75 (2026-12-13) — sous pertes, une poignée de main restait bloquée
> jusqu'au délai d'inactivité.** Deux écarts relevés par la revue de sécurité, et
> qui se combinaient. **RFC 9000 § 12.2** : un paquet qu'on ne savait pas ouvrir
> arrêtait le parcours du datagramme, alors que la RFC exige de « process the
> remaining packets » ; le champ `Length` d'un en-tête long étant en clair,
> `Incoming::packet_len` rend désormais la frontière du suivant, et un paquet sans
> clés, en `0-RTT` ou qui ne se déchiffre pas est sauté, non plus terminal.
> **RFC 9001 § 4.9.1** : le client jetait ses clés `Initial` au premier `Handshake`
> *reçu* ; il les jette maintenant au premier `Handshake` *émis*, après avoir posé
> l'acquittement `Initial` qu'il doit encore — et `poll_transmit` passe enfin
> `Space::Handshake` à `State::on_packet_sent`, dont la branche client ne
> s'exécutait jamais. Combinés, ils faisaient ignorer au client chaque sondage
> `[Initial, Handshake]` du serveur. Défendu par
> `sous_pertes_la_poignee_de_main_aboutit_au_premier_sondage` (bout en bout, pertes
> choisies, inactivité de 10 s : avant, rien n'aboutissait ; après, la poignée
> aboutit au premier sondage), `le_client_garde_ses_clefs_initiales_jusqu_a_son_premier_handshake`,
> `un_paquet_qu_on_ne_sait_pas_ouvrir_n_arrete_pas_le_parcours`,
> `un_paquet_qui_ne_se_dechiffre_pas_n_arrete_pas_le_parcours` et
> `la_frontiere_du_premier_paquet_se_lit_en_clair` ; chacun échoue sans la
> correction qu'il garde. Le PTO anti-interblocage du client (RFC 9002 § 6.2.2.1)
> n'est **pas** armé : ce scénario se débloque sans lui.
>
> Une seconde revue de sécurité a fait ajouter, dans la même version, trois
> corrections. **M1**, introduit par § 4.9.1 : la congestion comptait le
> datagramme entier, alors que l'acquittement ne rend que ce que chaque paquet a
> enregistré ; le bourrage et les paquets d'acquittement restaient en vol à
> jamais (≈ 1100 octets par `[Initial ACK, Handshake]` bourré du client). Le
> bourrage est désormais rattaché au dernier paquet qui sollicite
> (`Sent::on_padded`), et la congestion prend l'écart des octets en vol des trois
> espaces. **M2** (RFC 9001 § 6.6) : les échecs d'authentification sont comptés,
> et au-delà de la limite d'intégrité de la suite la connexion ferme en
> `AEAD_LIMIT_REACHED` sans plus rien lire ; sans cela, § 12.2 offrait une
> falsification par paquet coalescé, sans borne. **m1** (RFC 9000 § 12.2,
> SHOULD) : un paquet dont l'identifiant de destination diffère de celui du
> premier arrête le parcours. Défendus par
> `la_congestion_ne_compte_que_ce_que_l_acquittement_rendra`,
> `la_limite_d_integrite_fait_fermer` et
> `un_autre_identifiant_de_destination_arrete_le_parcours`, qui ont chacun leur
> contre-épreuve (une variante du code qui le fait échouer), et par l'essai
> unitaire `le_bourrage_part_avec_le_paquet_qui_le_porte` (`ams-quic`), qui n'en a
> pas.
>
> Une contre-revue a fait ajouter, toujours dans 0.2.75 : **m-a** — jeter
> l'espace `Initial` « acquittait » ses octets en vol, ce qui faisait croître la
> fenêtre en démarrage lent (aggravé par M1 : le bourrage passait par là) ;
> `Congestion::on_discarded` les retire du vol sans toucher à la fenêtre
> (RFC 9002 § 6.4, § A.11). Défendu par
> `jeter_un_espace_vide_son_vol_sans_toucher_a_la_fenetre` et
> `un_espace_jete_sort_du_vol_sans_toucher_a_la_fenetre` (`ams-proto-quic`) ; le
> premier a sa contre-épreuve (retour à `on_acked`), le second non. **m-e** :
> `un_paquet_bourre_perdu_rend_ses_octets_et_rien_de_plus` (contre-épreuve :
> compter le datagramme entier) et
> `un_initial_qui_ne_fait_qu_acquitter_ne_met_rien_en_vol` (contre-épreuve :
> compter le datagramme entier sans la garde « sollicite »). **m-c** : le
> commentaire de `HandshakeDone` affirmait que les clés `Handshake` partaient à la
> confirmation (§ 4.9.2 de RFC 9001) ; elles ne sont jamais remises à `None`. Le
> commentaire dit désormais ce que fait le code ; **le comportement n'est pas
> corrigé**.
>
> **0.2.76 (2026-12-14) — la fenêtre ne baissait qu'une fois par connexion, et
> une poignée de main pouvait s'interbloquer à la borne d'amplification.** Deux
> défauts relevés par la revue de sécurité du 2026-12-14. **RFC 9002 § 7.3.2
> (annexes B.5 et B.8)** : `sur_les_pertes` appelait `on_lost(octets, 0, 0)`. La
> première perte ouvrait donc une période de récupération commencée à l'instant
> zéro, et toute perte suivante s'y voyait couverte : la fenêtre ne baissait plus,
> pendant que les acquittements la faisaient croître. La congestion reçoit
> désormais l'instant d'envoi du dernier perdu en vol (`Lost::last_sent`) et
> l'instant présent. Sans perdu en vol (perte d'un paquet d'`ACK` seul), il n'y a
> plus de division. Chaque paquet acquitté est jugé sur son instant d'envoi
> (`Sent::on_ack_each`), et non plus sur l'instant de l'`ACK`. **RFC 9002
> § 6.2.2.1** : le client arme un sondage tant que le serveur n'a pas validé son
> adresse (`ACK` reçu en `Handshake`, ou `HANDSHAKE_DONE`), même sans rien en
> vol. Le serveur, qui armait jusqu'ici son sondage quel que soit son budget,
> ne l'arme plus quand le reste du budget ne porte aucun paquet `Handshake`.
> Il le réarme dès qu'un datagramme du client arrive.
>
> Défendus par `deux_pertes_dans_deux_periodes_font_baisser_la_fenetre_deux_fois`,
> `un_paquet_parti_avant_la_recuperation_ne_fait_pas_croitre_la_fenetre`,
> `la_perte_d_un_acquittement_ne_divise_pas_la_fenetre`,
> `sans_rien_en_vol_le_client_sonde_tant_que_le_serveur_n_a_pas_valide`,
> `a_la_borne_d_amplification_la_poignee_de_main_aboutit_avant_l_inactivite` et
> `un_reliquat_de_budget_trop_court_n_arme_pas_le_sondage`. Chacun a sa
> contre-épreuve, une variante du code qui le fait échouer. L'essai de bout en
> bout (chaîne de seize copies, identifiants de vingt octets, inactivité de 10 s)
> n'aboutit pas sans le sondage du client ; avec lui, il aboutit en moins d'une
> seconde. Sous l'ancien prédicat du serveur, il n'échoue que sur sa précondition.
> N'ont **pas** de contre-épreuve : `le_sondage_anti_interblocage_a_ses_bornes`,
> `sous_le_plancher_le_sondage_tient_s_il_tient_en_handshake`, les deux essais de
> `ams-quic` (`on_ack_each`, `last_sent`) et les deux de `ams-proto-quic`.
> `sous_pertes_la_poignee_de_main_aboutit_au_premier_sondage` perd désormais aussi
> les datagrammes 3 à 11 du client, tous partis avant le premier sondage du
> serveur : sans cela, c'est le sondage du client, et non celui du serveur, qui
> débloque. Mesuré : avec des identifiants de 4 et 8
> octets, le vol du serveur s'arrête sur 56 octets de budget dès que la chaîne
> déborde la borne. C'est assez pour un `PING` `Handshake`, et ce serveur ne
> s'interbloque pas dans ce cas. **La congestion persistante (§ 7.6) n'est pas
> branchée** : `Lost::persistent_window` et `Congestion::on_persistent_congestion`
> existent, mais rien ne les appelle.
>
> **Seconde passe de la même revue** (verdict « apte avec réserves »), chaque
> point avec un essai qui échoue sous la variante du code qui le défait, **sauf
> m8**, qui ne change que de la documentation :
>
> - **m1** : en évitement de congestion, `on_acked` est appelé paquet par paquet,
>   et `1200 × octets / fenêtre` tronquait le gain à zéro au-delà de 1,44 Mo de
>   fenêtre. Un cumul (`acquittes_en_evitement`) ajoute un datagramme par fenêtre
>   acquittée (`l_evitement_croit_d_un_datagramme_par_fenetre`) ;
> - **m2** : le début de la récupération est borné par l'instant d'envoi
>   (`instant.max(envoye_a)`), et l'horloge doit être monotone
>   (`une_horloge_qui_recule_ne_divise_pas_deux_fois`). La borne limite le dégât
>   d'un recul ; l'horloge des appelants est rendue monotone à la troisième passe
>   (M-B, ci-dessous) ;
> - **m3** : un `ACK` d'un numéro jamais émis ferme en `PROTOCOL_VIOLATION`
>   (§ 13.1 de RFC 9000, `Reason::AckOfUnsentPacket` ;
>   `un_acquittement_d_un_paquet_jamais_emis_condamne`) ;
> - **m5** : le sondage `Initial` d'un serveur ne part qu'en `Initial` ; sous
>   1200 octets de budget, rien ne part à sa place et il reste dû, et le délai
>   `Initial` n'est armé qu'au plancher
>   (`le_sondage_initial_du_serveur_part_en_initial_ou_ne_part_pas`,
>   `jeter_les_initiales_efface_leur_sondage`) ;
> - **m6** : un `ACK` ne remet plus les sondages à zéro tant que l'adresse du
>   client n'est pas validée (annexe A.7), et le PTO des espaces `Initial` et
>   `Handshake` ne compte plus `max_ack_delay` (annexe A.8)
>   (`un_acquittement_initial_ne_remet_pas_les_sondages_a_zero`,
>   `le_pto_de_la_poignee_de_main_ne_compte_pas_le_delai_d_acquittement`) ;
> - **m8** : la doc du sondage anti-interblocage dit ce qui part avec les deux
>   jeux de clés (`Initial` et `Handshake` accolés, bourrés).
>
> **Troisième passe, après la contre-revue du même jour** (m1 à m8 jugés justes) :
>
> - **M-A** (majeur) : le délai d'inactivité suivait le recul des sondages
>   (`dernier_signe + max(inactivité, 3 × PTO × 2^n)`). Un pair qui se tait, des
>   données en vol, repoussait l'extinction à chaque sondage : la connexion ne
>   mourait jamais, et un pair qui ouvre des connexions puis disparaît épuisait
>   celles du serveur. L'inactivité et la période de fermeture (§ 10.1 et § 10.2
>   de RFC 9000) prennent désormais le PTO **sans recul** (`pto_de_l_etat`), et le
>   compte des sondages est plafonné à dix (`SONDAGES_MAX`) —
>   `un_pair_muet_avec_des_donnees_en_vol_s_eteint_a_l_inactivite`,
>   `la_fermeture_ne_suit_pas_le_recul`, `le_recul_des_sondages_est_plafonne` ;
> - **M-B** : la pile reçoit une horloge **monotone**. `ams-loop-tokio`
>   (`quic::maintenant`, que la fermeture HTTP/3 de `h3.rs` lit aussi) et
>   `ams-quic-dial` comptent en microsecondes depuis un `Instant` pris au premier
>   appel, et saturent à `u64::MAX` au lieu de deux replis différents. L'heure
>   murale ne reste que là où elle doit différer d'un lancement à l'autre :
>   l'amorce du tirage des identifiants. L'horloge d'HTTP (`http::maintenant`,
>   jetons de session) reste murale : elle ne touche pas QUIC ;
> - **m-i** : en fermeture, le sondage `Initial` est tenu pour fait, et aucun
>   `PING` ne part plus à côté du `CONNECTION_CLOSE` (§ 10.2.1 de RFC 9000) :
>   ce `PING` faisait solliciter le datagramme de fermeture, et un sondage dû se
>   croyait fait par lui (`en_fermeture_le_sondage_initial_est_tenu_pour_fait`) ;
> - **m-ii** : l'ancre du sondage anti-interblocage ne repart que sur un `ACK`
>   qui acquitte du neuf (annexe A.7 ;
>   `un_acquittement_sans_rien_de_neuf_ne_repousse_pas_le_sondage`).
>
> Chacun de ces cinq essais échoue sous la variante du code qui défait son
> point. **Sans contre-épreuve** : le PTO sans recul passé à la réception d'un
> `CONNECTION_CLOSE` (période de vidange), et l'horloge monotone de M-B, qui
> n'a pas d'essai — rien ne simule un recul de l'heure murale sous la boucle.
>
> **Quatrième passe, après la revue de la troisième** (« apte avec réserves ») :
>
> - **attente active au plafond**, introduite par `SONDAGES_MAX` : `deadline()`
>   armait le sondage aussi en `Closing` et en `Draining`, et, au plafond,
>   l'échéance d'un espace où le sondage n'émettait rien (fermeture, ou sondage
>   parti en `Initial` pendant que du `1-RTT` attendait) restait dans le passé —
>   `deadline()` rendait `maintenant` sans fin. Le sondage n'est plus armé hors
>   de `Handshaking` et `Confirmed`, et son échéance part du plus tard de l'envoi
>   et du dernier sondage échu (`echeance_du_sondage`). Essais servis à l'instant
>   EXACT de `deadline()` : `au_plafond_une_fermeture_ne_reveille_pas_a_vide`,
>   `au_plafond_un_sondage_parti_ailleurs_ne_reveille_pas_a_vide` ;
> - `SONDAGES_MAX` est documenté comme un **écart assumé** à RFC 9002 § 6.2.1 ;
>   son commentaire affirmait à tort que le plafond ne servait jamais (26 ms ×
>   1024 ≈ 26,6 s, moins que 30 s d'inactivité) ;
> - M-A côté serveur (`un_serveur_face_a_un_client_muet_s_eteint_a_l_inactivite`)
>   et pair muet sans rien en vol (`un_pair_muet_sans_rien_en_vol_s_eteint…`) ;
> - `close_with` remet `a_confirmer` à faux : un `HANDSHAKE_DONE` dû partait à
>   côté du `CONNECTION_CLOSE` (`en_fermeture_le_handshake_done_ne_part_plus`).
>
> Contre-épreuves : sans la garde d'état, le premier essai d'attente active
> échoue ; sans le départ au dernier sondage échu, le second ; sans les deux,
> les deux ; le recul réintroduit fait échouer l'essai du serveur muet ; sans la
> remise de `a_confirmer`, l'essai du `HANDSHAKE_DONE`. **Sans contre-épreuve** :
> l'essai du pair muet sans rien en vol (aucun correctif ne touche ce chemin).
> Le plafond y est posé directement, non atteint en servant les échéances.
>
> **Restent non faits** : le `max_ack_delay` annoncé par le pair n'est pas lu (le
> PTO `Application` et le plafond du délai annoncé prennent notre constante de
> 25 ms) ; pas de garde « limité par l'application » ni de plafond de fenêtre, pas
> de saut de numéros de paquet (§ 21.4 de RFC 9000) ; un délai d'inactivité nul
> laisse le serveur sans aucune échéance ; la congestion persistante (§ 7.6) ;
> l'ordre d'émission de `HANDSHAKE_DONE` et des `ACK` dans un même datagramme
> (m-iii de la contre-revue, relevé seulement) ; l'`ACK` qui part encore à côté
> du `CONNECTION_CLOSE` en fermeture (Air l'a retiré, § 10.2.1).

**Ce qu'on jette est nommé.** Le résultat est le même — rien ne part —, mais un
compteur par raison est la seule façon de distinguer, en exploitation, un réseau
qui perd des paquets d'un balayage de port, et un client mal réglé d'une attaque.
Un unique compteur « jetés » ne dirait rien de tout cela. En revanche, ce qu'on
**ne sait pas lire** n'a qu'un seul refus, délibérément : distinguer un bit fixe
absent d'une troncature apprendrait, à qui balaie le port, ce que nous savons
lire.

#### Deux décisions qui ne sont pas des réglages

- **Les identifiants qu'on distribue font huit octets**, et c'est une constante.
  §5.1 : leur longueur n'est pas sur le fil dans un en-tête court, donc un serveur
  ne peut lire ces paquets-là que s'il sait d'avance combien d'octets il a
  distribués. Une longueur qui varierait d'une connexion à l'autre rendrait ses
  propres paquets illisibles. Huit, c'est-à-dire soixante-quatre bits : §8.1
  ouvre la validation implicite d'adresse à partir de « at least 64 bits of
  entropy », et prendre plus court la fermerait.
- **Un paquet de négociation de version n'a pas de type**, et `Incoming::kind`
  rend `None` pour lui. §17.2.1 : la version zéro n'est pas une version, et les
  bits de type ne veulent alors rien dire. Leur donner une valeur laisserait un
  `match` prendre une décision sur des bits qui ne décrivent rien.

Une limite est écrite plutôt que tue : un en-tête qu'on ne sait pas lire se jette,
même quand il aurait mérité une négociation. §6.1 demande d'échouer en renvoyant
les deux identifiants du paquet reçu, et on ne peut pas les renvoyer si on ne sait
pas les lire — une version future dont les identifiants dépasseraient vingt octets
tomberait là.

### L'émission d'un paquet, et pourquoi son ordre est l'inverse de la lecture

Écrit le 2026-08-31, dans `ams-quic::emit`. **Une faute d'émission ne se voit
jamais chez nous** : elle se voit chez le pair, sous la forme d'un paquet
illisible, à un moment et pour une raison qui n'ont plus rien à voir avec
l'endroit où la faute a été commise. C'est ce qui rend ce module plus délicat que
son symétrique.

L'ordre est celui de `open_packet`, à l'envers :

1. écrire l'en-tête en clair, la longueur du numéro dans son premier octet ;
2. écrire le numéro tronqué (§17.1) ;
3. chiffrer la charge, **l'en-tête entier servant de données associées** ;
4. **alors seulement**, masquer l'en-tête.

La quatrième vient en dernier parce que le masque se calcule sur un échantillon
du CHIFFRÉ (§5.4.2 de RFC 9001). Masquer avant de chiffrer prendrait
l'échantillon dans du clair, et le pair — qui masque après avoir reçu —
n'obtiendrait pas le même.

#### Trois choses que le type rend impossibles

- **Pas de `0-RTT`.** `Plan` n'a pas de variante pour lui. Nous ne l'offrons pas
  (C6) : des données précoces ne sont pas protégées contre le rejeu (§17.2.3), et
  une requête rejouée est une requête traitée deux fois. Un champ « veut-on du
  `0-RTT` ? » finirait par être basculé ; une variante absente ne se bascule pas.
- **Pas de `Retry` ni de négociation de version.** Ceux-là ne portent ni numéro
  ni charge chiffrée : rien de ce module ne les concerne. Les faire entrer dans
  le même `Plan` obligerait chaque étape à écarter deux cas qui ne lui
  ressemblent pas — et une étape qui écarte est une étape qu'on peut oublier
  d'écrire.
- **Pas de champ sans effet.** Un jeton n'existe que dans un `Initial`, un
  identifiant de source que dans un en-tête long, une phase de clé que dans un
  en-tête court. Une structure unique laisserait renseigner un jeton pour un
  paquet `1-RTT` : **un réglage sans effet est pire qu'un réglage absent**, parce
  qu'on croit l'avoir posé.

#### Le plancher de charge, et d'où vient son nombre

§5.4.2 : l'échantillon de protection d'en-tête se prend seize octets, quatre
octets après le début du numéro — **comme si le numéro faisait toujours quatre
octets**, puisque le pair qui démasque ne connaît pas encore sa longueur réelle.
Il faut donc que le numéro, la charge et le tag atteignent ensemble vingt octets,
soit « at least 3 bytes of frames […] if the packet number is encoded on a single
byte, or 2 bytes for a 2-byte packet number encoding ».

La condition est écrite en toutes lettres dans le code plutôt que réduite à
`charge >= 3` : l'égalité ne tient que parce que le tag fait justement seize
octets, ce qui est vrai des suites de §5.4.2 et de nulle part ailleurs.

#### Ce que la couverture a fait retirer

Une seconde vérification de §5.4.2 « sur le paquet fini » avait été écrite par
prudence. Elle disait `numero_a + 4 + 16 <= total` — or `total` vaut
`numero_a + numero + charge + 16`, donc c'était mot pour mot la condition déjà
posée. **Une garde qui répète une garde n'ajoute rien : elle ajoute une branche
que rien ne peut emprunter.**

Le reste des gardes inatteignables a été remplacé par des `expect` qui DISENT
pourquoi elles ne peuvent pas se déclencher, plutôt que par des `?` que nul essai
n'emprunte. Le partage est net : `disposer` vérifie tout ce qui est vérifiable —
le numéro, l'échantillon, la borne d'un datagramme — et tout ce qui suit est
infaillible par construction, y compris l'écriture de l'en-tête, qui reçoit une
tranche de la taille exacte.

### Le conducteur de connexion, et ce que trois essais ont trouvé

Écrit le 2026-08-31, dans `ams-quic-tls::Connection`. **Toutes les pièces
existaient ; aucune ne savait ce qu'il fallait faire ensuite.** Ce qui se décide
là, et nulle part ailleurs : quelles trames vont dans quel paquet et à quel
niveau, combien on a le droit d'émettre, et quand se réveiller.

La portée est la poignée de main : `CRYPTO`, `ACK`, `PADDING`, `PING`,
`HANDSHAKE_DONE` et `CONNECTION_CLOSE`. **Pas de flux.** Une trame qu'on ne sait
pas encore traiter est ignorée plutôt que refusée — la refuser fermerait des
connexions qu'on servira demain, et §12.4 ne condamne que ce qu'on ne sait pas
LIRE.

#### Trois défauts trouvés par les essais

1. **Un drapeau emprunté à une autre question.** Le verrou « a-t-on déjà pris
   acte de la fin de la poignée de main ? » se servait de « l'adresse est-elle
   validée ? ». Or §8.1 la valide dès le premier paquet `Handshake` reçu,
   c'est-à-dire AVANT la fin de la poignée de main : le verrou était déjà fermé
   quand on en avait besoin, et rien de ce qu'il gardait ne se faisait — ni la
   vérification de l'ALPN, ni la lecture des paramètres du pair, ni le
   `HANDSHAKE_DONE`. **Un drapeau emprunté à une autre question finit toujours
   par répondre à celle-là.**
2. **`State::s_eteint()` couvre `Closing`.** La garde de `poll_transmit` s'en
   servait, ce qui empêchait la fermeture elle-même de partir. §10.2.2 ne fait
   taire qu'en `Draining` : en `Closing`, il reste précisément une chose à dire.
3. **Les acquittements comptaient dans la fenêtre de congestion.** §2 de RFC 9002
   l'interdit : « Packets that contain only ACK frames do not count toward
   congestion control limits. » Un serveur qui n'a plus que des acquittements à
   envoyer voyait sa fenêtre se remplir d'octets que personne n'acquitterait
   jamais — puisqu'un acquittement ne s'acquitte pas — et **finissait par se
   taire tout seul**. C'est un essai de tampon étroit qui l'a fait voir.

#### Ce que la retransmission fait, et ce qu'elle ne fait pas

Quand un paquet se perd, on ramène le curseur d'émission du flux `CRYPTO` au
décalage qu'il portait : tout ce qui suit repart. C'est parfois plus que
nécessaire — des octets déjà reçus repartent —, et c'est sans conséquence : le
pair les reconnaît comme des doublons (§7.5 de RFC 9000), et une poignée de main
tient dans quelques kibioctets. Tenir la liste exacte des trous demanderait un
ensemble d'intervalles de plus, pour économiser des octets sur un échange qui
n'a lieu qu'une fois par connexion.

#### Ce que l'essai principal prouve, et ce qu'il ne prouve pas

Une poignée de main QUIC complète aboutit, en vrais paquets, contre un
`rustls::quic::ClientConnection`. Elle aboutit **aussi lorsqu'un datagramme se
perd en chemin** — c'est l'essai qui compte le plus, puisque QUIC n'a pas de
retransmission automatique.

La moitié TLS du client ne partage rien avec nous : c'est elle qui refuserait un
`ServerHello` mal placé ou une transcription incomplète. **Sa moitié QUIC, en
revanche, est notre code** : cet essai ne prouve donc pas l'interopérabilité,
mais que le conducteur assemble correctement des pièces déjà éprouvées
séparément. L'interopérabilité demandera un client tiers.

Et il a fallu instrumenter deux fois pour trouver que la faute était dans le
client d'essai, non dans le serveur : la première fois parce qu'il n'installait
pas ses clés entre deux datagrammes, la seconde parce qu'une substitution de
texte avait échoué en silence et laissé l'ancienne version en place. **Le
symptôme désignait le serveur ; la cause était ailleurs, deux fois.**

### Les flux câblés au conducteur, et quatre manques que les essais ont montrés

Écrit le 2026-08-31. `ams-quic-tls::Connection` sert désormais `STREAM`,
`RESET_STREAM`, `STOP_SENDING`, `MAX_DATA`, `MAX_STREAM_DATA` et `MAX_STREAMS`,
émet des octets d'application, et offre à l'appelant `open_stream`, `write`,
`finish`, `read` et `read_reset`.

Les flux ne se bâtissent **qu'à la fin de la poignée de main** : §4.1 et §4.6 se
règlent sur des paramètres que §7.4 ne laisse croire qu'authentifiés. Les bâtir
plus tôt réglerait la connexion sur des limites que le pair n'a jamais annoncées,
et `Reason::PasEncoreDeFlux` dit à l'application qu'elle a parlé trop tôt plutôt
que de la laisser croire ses octets partis.

Ce qu'on annonce est ce qu'on tient : seize kibioctets par flux, quatre fois cela
pour la connexion, et les plafonds de la table. **La fenêtre par flux domine tout
le coût d'un flux** — l'état tient en trois kibioctets —, et elle ne s'alloue
qu'au premier octet reçu : un pair qui ouvre trente-deux flux sans rien y écrire
ne doit pas nous faire réserver un demi-mébioctet.

#### §12.4 n'était pas appliqué du tout

Une trame de flux dans un paquet de poignée de main était ignorée en silence.
« An endpoint MUST treat receipt of a frame in a packet type that is not
permitted as a connection error of type PROTOCOL_VIOLATION. » Ce n'est pas une
formalité : **sans ce contrôle, la trame atteignait une collection qui n'existe
pas encore**. Et l'ignorer ne valait pas mieux, le pair croyant avoir dit quelque
chose.

Le même contrôle porte §19.20 : un serveur qui reçoit un `HANDSHAKE_DONE` doit
fermer, puisque c'est lui qui l'émet. En recevoir un veut dire que le pair se
croit serveur, et rien de ce qui suivrait n'aurait le sens qu'on lui prêterait.

#### La fenêtre se rouvrait sur ce qui arrive, et non sur ce qui est lu

§4.1 : « A receiver … extends the limit as data is consumed. » L'asseoir sur
l'arrivée la laissait grande ouverte même si l'application ne lisait rien — et
**le crédit de connexion ne bornait plus la mémoire qu'un pair peut nous faire
retenir**, ce pour quoi il existe. `Streams` compte donc ce qui est consommé, et
y ajoute ce qu'un flux rendu n'avait pas livré : ces octets-là ne seront jamais
lus, et ne pas les compter perdrait leur crédit pour toujours.

#### Rien ne rendait jamais les places

Trente-deux flux, et plus jamais un de plus : la table se serait remplie de flux
morts, et le pair aurait vu ses ouvertures refusées **sans avoir rien fait de
mal**. La récolte passe donc à chaque datagramme reçu et avant chaque émission —
ce qui met le `MAX_STREAMS` dans le paquet courant plutôt que dans le suivant.

#### Le `FIN` chevauche les derniers octets

§19.8 le pose sur la trame qui porte la fin. L'attendre coûtait un paquet de plus
par flux, et un aller-retour de plus pour l'acquitter. Un détail de bande
passante, trouvé parce qu'un essai attendait l'acquittement d'un flux qui ne
venait jamais dans le tour prévu.

#### Et un défaut du CLIENT D'ESSAI, pour la troisième fois de suite

Il bourrait tout datagramme à 1200 octets, alors que §14.1 ne l'exige que pour
ceux qui portent un `Initial`. **Un en-tête court n'a pas de champ de longueur**
(§17.3) : sa charge va jusqu'au bout du datagramme, et les zéros entraient donc
dans le chiffré. Les paquets ne s'authentifiaient plus, et **aucun acquittement
applicatif n'était jamais parvenu au serveur** — ce qui se voyait comme un
conducteur qui ne terminait pas ses flux.

Le symptôme désignait le conducteur ; la faute était dans l'essai. C'est la
troisième fois, et les trois fois le symptôme a désigné le serveur.

#### Sept gardes inatteignables de plus

Toutes signalées par la couverture, dont une redondance introduite dans
`rang_ouvert` en écrivant cette tranche même. Elle est remplacée par
`Streams::can_send`, qui distingue « ce flux n'émet pas » de « son crédit est
nul » — deux choses que confondre aurait fait refuser un flux simplement bloqué.

### Les flux de requête d'HTTP/3

Écrit le 2026-09-01. **Une requête fait désormais l'aller-retour** : des champs
comprimés par QPACK arrivent, une application décide, et une réponse repart
comprimée.

#### `Service` : ce que le conducteur ne décide pas

`ams-h3` sait découper un flux en trames, décomprimer une section de champs et
réécrire une réponse. **Il ne sait pas ce qu'une requête veut dire**, et n'a ni
compte, ni jeton, ni magasin. L'étage qui assemble branchera `ams-session::http`
derrière cette interface, exactement comme il le fait pour HTTP/2.

Le corps arrive entier : §4.1 fait qu'une requête est complète quand le client a
fini d'écrire, et le conducteur n'appelle le service qu'à ce moment. **Une
requête tronquée n'atteint donc jamais le service**, qui n'a pas à s'en défendre.

#### Ce qui ne passe pas par le tampon

Les octets d'une trame vont directement dans leur bac — la section de champs, le
corps, ou rien pour une trame inconnue (§9). Un corps de soixante kibioctets n'a
rien à faire dans un tampon de quatre-vingts octets, et l'y faire transiter
n'apporterait qu'une recopie.

Les deux bacs sont bornés : la section de champs au
`SETTINGS_MAX_FIELD_SECTION_SIZE` qu'on annonce, le corps à soixante-quatre
kibioctets. **Au-delà, c'est `H3_EXCESSIVE_LOAD`** — §8.1 nomme exactement cela,
« the endpoint detected that its peer is exhibiting a behavior that might be
generating excessive load », et le pair le SAIT puisque nos réglages le lui ont
dit.

Ce serveur n'est d'ailleurs pas un dépôt : son API administre des boîtes, et ce
qui entre par une requête tient en quelques kibioctets. Un message de courrier
entre par SMTP, où il s'écoule sans être retenu.

#### Une réponse sans corps n'a pas de trame `DATA`

Une trame de zéro octet ne dit rien de plus que son absence, et coûte deux octets
à chaque réponse qui n'a rien à porter.

#### Trois codes que j'avais devinés, et que la grammaire savait

Un flux qui se termine sans section d'en-têtes rend `H3_REQUEST_INCOMPLETE` et
non `H3_FRAME_UNEXPECTED` : il n'y a pas eu de requête du tout. Un champ de
réponse que §4.2 interdit rend `H3_INTERNAL_ERROR` : **c'est notre service qui a
demandé l'impossible**, et l'imputer au pair rendrait son journal mensonger. Et
un flux de poussée venant d'un client rend `H3_ID_ERROR` : c'est l'emploi du
flux qui est faux, non sa création.

Les trois fois, l'essai que j'écrivais supposait un code, et les trois fois la
grammaire — écrite plus tôt, contre la RFC — avait raison.

#### Une cible de fuzz sur des octets, et non sur des types

`fuzz_ams_h3_connection` éprouve la machine d'état sur une suite de TYPES de
trames donnée à la main. `fuzz_ams_h3_driver` lui donne **des octets**, avec leur
découpage : c'est là qu'un tampon mal borné ou un pas qui n'avance pas se
verraient — non comme une réponse fausse, mais comme une boucle qui ne rend
jamais la main.

En l'ajoutant, j'ai d'abord écrasé la cible existante en réemployant son nom.
Elle a été restaurée depuis git, et la nouvelle porte le sien.

### L'écoute HTTP/3 du serveur (`listenH3`)

Écrite le 2026-09-01. Le serveur ouvre une socket UDP à côté de son port TCP, avec
les mêmes certificats, la même session, la même API et le même videur.

#### Une adresse à part, et non le même port qu'HTTP/2

HTTP/3 se découvre par `Alt-Svc` et se sert conventionnellement sur le même
numéro de port, en UDP. On pourrait donc l'ouvrir dès que `listenHttp` l'est.
**Ce serait ouvrir un port derrière un pare-feu que l'exploitant n'a pas
ouvert** — et une surprise sur un port est un incident. Le schéma porte donc
`listenH3`, et le code Cap'n Proto a été régénéré pour lui.

Les mêmes conditions que pour HTTP/2 s'appliquent : sans certificat ni secret de
scellement, ce port ne s'ouvre pas. QUIC chiffre toujours (§5 de RFC 9001) — il
n'y a même pas de mode en clair à refuser, seulement une configuration
incomplète.

#### La même session et la même API, ou rien

Un jeton scellé par HTTP/2 doit ouvrir HTTP/3, et une ressource servie d'un côté
doit être la même de l'autre. Les monter deux fois donnerait **deux clés de
scellement**, donc des jetons qui ne s'ouvriraient pas d'un côté à l'autre.
`listenH3` sans `listenHttp` n'est donc pas servi, et le serveur le dit plutôt
que de le laisser découvrir à la première requête.

La configuration TLS d'HTTP/3 n'est pas celle d'HTTP/2 : elle porte l'ALPN `h3`
seul, dont §3.1 de RFC 9114 fait la condition de la connexion.

#### Une course dans les essais, que ce travail a révélée

`lancer` rend la main dès l'annonce de l'écoute SMTP, écrite juste après le
`bind` — **donc avant que l'API, HTTP/3 et le reste ne se montent**. Lire le
journal à cet instant, c'est le lire au hasard de l'ordonnancement : l'essai passe
la plupart du temps et échoue sous charge sans rien apprendre.

Le nouvel essai a échoué tout de suite, et `attendre_le_journal` le rend stable.
**Les essais existants qui lisaient le journal de la même façon portaient la même
course** : ils passaient pour la même raison que celui-ci passait deux fois sur
trois. Ils ont été repris — deux lectures immédiates remplacées par l'attente, et
une attente écrite à la main qui refaisait l'aide.

Pour vérifier que l'attente n'a pas rendu ces essais complaisants, le message du
serveur a été changé volontairement : l'essai a échoué, **et il a mis les cinq
secondes de son délai à le faire**. Un essai qui attend sans jamais échouer ne
vaut pas mieux qu'un essai qui lit trop tôt.

`chiffrement.rs` ne lit le journal que dans sa propre attente de démarrage et dans
ses messages d'échec : il n'y avait rien à y reprendre.

### HTTP/3 branché sur l'écoute (`ams-loop-tokio::h3`)

Écrit le 2026-09-01. **Une requête HTTP/3 traverse désormais toute la chaîne sur
une vraie socket UDP** : QUIC, TLS, ALPN `h3`, flux de contrôle, réglages, QPACK,
session, jeton, API, et la réponse qui revient comprimée.

C'est ici, et nulle part ailleurs, que les étages se touchent. `ams-h3` conduit
HTTP/3 sans connaître QUIC autrement que par son interface `Transport` ;
`ams-quic-tls` conduit une connexion sans savoir ce qu'un octet veut dire ;
`ams-session::http` décide des requêtes sans rien émettre. **Aucun des trois ne
connaît les deux autres.**

Deux pièces, et rien de plus. Un pont — `Pont<'a>(&'a mut Connection)` — qui vit
ici parce que ni le trait ni `Connection` ne nous appartiennent, et que la règle
de l'orphelin interdit de les marier chez un tiers. Et un service qui reprend
**exactement** l'enchaînement d'HTTP/2 : `session.request`, puis selon `Next`
soit `api.authenticate` et `on_credentials`, soit `api.serve`. Une seconde façon
de décider ferait diverger les deux versions du protocole sur des règles qui
n'ont rien à voir avec le transport.

#### La couture ne disait pas QUI parle, et C8 l'exige

`Application` recevait une connexion et un flux, mais pas l'adresse du pair — que
l'écoute tenait pourtant. Or le videur range ses comptes par source, et **un refus
d'identifiants doit compter contre l'adresse qui l'a tenté**. Sans cela, HTTP/3
aurait servi sans aucune protection contre les essais répétés, là où HTTP/2 en a
une depuis toujours.

Ce n'était pas contournable dans l'adaptateur : l'information n'existait pas de ce
côté de la frontière. Les trois rendez-vous portent maintenant la `Source`, et
elle se pose **à chaque requête** — un service sert plusieurs connexions, et la
retenir à la construction ferait compter tous les refus contre la première adresse
qui a parlé.

#### Ce que l'essai de bout en bout a coûté à écrire, et pourquoi c'est bien

Trois refus successifs de la session, chacun juste :

- `/health` n'existe pas : les routes de cette API commencent par `/v1`.
- **L'index 22 de la table statique de QPACK vaut `:scheme: http`**, et non
  `https` — c'est 23. Ce serveur ne sert rien en clair (C4), et il l'a dit.
- Un corps sans `content-type` est refusé : §8.3 de RFC 9110 fait que sans lui la
  session ne sait pas ce qu'elle lit, et elle refuse plutôt que de deviner.

Les trois fois, le refus est arrivé **comprimé par QPACK, sur une vraie socket**,
avec son « problem detail » de RFC 9457 lisible dans le corps. Un essai qui aurait
passé du premier coup aurait prouvé moins que ces trois échecs.

La requête d'essai est composée à la main, préfixes de §5.1 de RFC 7541 compris :
la bâtir avec notre propre encodeur ne prouverait rien du fil — si l'ordre des
champs était faux des deux côtés, l'essai passerait quand même.

### Le conducteur HTTP/3 : l'ouverture de connexion (`ams-h3`)

Écrit le 2026-09-01. Un crate d'étage 2, sans entrée-sortie, dans le périmètre de
couverture. **Toutes les pièces existaient** — `ams-proto-h3` lit une tête de
flux, une trame, des réglages ; son module `qpack` lit et écrit une section de
champs ; `ams-session::http` décide déjà des requêtes pour HTTP/2. Aucune ne
savait quel flux ouvrir en premier, ce qu'il faut y écrire, ni à quoi rattacher
les octets qui arrivent.

Cette tranche fait l'ouverture : le flux de contrôle et ses `SETTINGS` (§6.2.1),
la lecture des têtes de flux unidirectionnels (§6.2), et les trames de contrôle
(§7.2). Les flux de requête viendront ensuite.

#### `Transport` : ce que HTTP/3 demande à QUIC, et rien de plus

Quatre choses : ouvrir un flux unidirectionnel, lire, écrire, savoir où en est la
réception. **Tout le reste — les clés, les numéros, la congestion, les
retransmissions — ne regarde pas HTTP/3**, et le lui laisser voir donnerait à un
conducteur d'étage supérieur les moyens de défaire ce que l'étage du dessous a
décidé.

Le pont vers `ams-quic-tls::Connection` vit à l'étage qui les assemble, et non
ici : c'est une pièce de montage, elle demande une vraie connexion pour être
éprouvée, et `ams-h3` ne connaît donc pas `ams-quic-tls` du tout.

Cela rend aussi les essais d'HTTP/3 indépendants de TLS : ils ne demandent ni
certificat ni poignée de main, et chacun dit une chose sur HTTP/3 plutôt que sur
TLS. **C'est une conséquence, et non le motif.**

#### Ce que la couverture a trouvé : un tampon trop petit d'un en-tête

`TAMPON_OCTETS_MAX` valait soixante-quatre, comme la charge de contrôle la plus
grande qu'on accepte. **Un `SETTINGS` de cette taille exacte remplissait donc le
tampon sans jamais tenir son en-tête**, et le flux de contrôle se figeait pour
toujours — sans erreur, sans trace, et sans que le pair ait rien fait de mal.

Rien ne l'aurait montré : aucun essai n'atteignait cette branche, et c'est la
couverture qui l'a signalée. Le tampon vaut désormais la charge PLUS l'en-tête le
plus long de §7.1, et un essai envoie une trame à la borne exacte — avec des
entiers de §16 écrits sur huit octets, puisque §16 n'impose pas la forme la plus
courte et qu'un pair conforme a le droit de le faire.

#### Un type de flux inconnu n'est pas une faute de connexion

§6.2 : « The recipient MUST NOT consider unknown stream types to be a connection
error of any kind. » On abandonne CE flux et rien d'autre — c'est ce qui laisse
une extension ouvrir les siens sans casser les pairs qui ne la connaissent pas.

**Mais on le CONSOMME**, plutôt que de l'ignorer : les octets non lus ne
rouvriraient jamais la fenêtre du flux (§4.1 de RFC 9000), et le pair finirait
bloqué sans comprendre pourquoi.

**Les flux QPACK, eux, ne se jettent plus.** Ils l'ont été tant que rien ne les
lisait ; leurs instructions sont désormais lues et jugées, et ce qu'on refuse se
dit. Voir « Une table dynamique QPACK de zéro octet » plus bas.

Une trame inconnue se saute de même **sans passer par le tampon** (§9) : elle peut
faire des mébioctets, et l'y mettre donnerait au pair le moyen de choisir combien
nous retenons.

#### Un générique multiplie les régions à couvrir

`on_established` est générique sur le transport, et chaque type qui le traverse
en fait recopier le code. Deux faux transports dans les essais demandaient donc
d'éprouver deux fois chaque branche pour n'en montrer aucune de plus. Il n'y en a
qu'un, avec un drapeau pour ce qu'il refuse.

### La couture applicative (`ams-loop-tokio::quic::Application`)

Écrite le 2026-09-01. C'est le point où une application reçoit les octets d'un
flux — **et c'est tout ce qu'elle reçoit** : l'écoute sait ouvrir un paquet,
compter un crédit et retransmettre ; elle ne sait pas ce qu'un octet veut dire,
et n'a pas à le savoir. Le même partage qu'entre `ams-session::http` et
`ams-loop-tokio::http`, et pour la même raison — ce qui décide et ce qui exécute
ne se vérifient pas de la même façon.

Trois rendez-vous, et pas un de plus :

- `on_established` — **le premier instant où l'on peut ouvrir un flux**, §7.4 ne
  laissant croire les limites du pair qu'authentifiées. HTTP/3 y ouvrira ses
  trois unidirectionnels, que le client attend sans les avoir demandés. Dit une
  fois et une seule : les rouvrir à chaque datagramme épuiserait le plafond de
  §4.6 en quelques tours.
- `on_readable` — appelé tant qu'il reste de quoi lire, **et borné à soixante-
  quatre appels par tour** (C3) : une application qui prendrait un octet à la
  fois ferait autrement tourner la boucle pendant que les autres connexions
  attendent.
- `on_closed` — ce qu'on tenait pour cette connexion ne sert plus.

L'écoute relit la table des flux à chaque tour plutôt que de tenir une file des
flux devenus lisibles. Cette file demanderait d'être juste à l'arrivée d'un
octet, à la lecture d'un autre et à l'annulation d'un flux, et un oubli s'y
verrait comme un flux qui se fige sans raison. **Trente-deux entrées se relisent
pour moins cher qu'une erreur.**

`SansApplication` n'est pas un bouchon : un serveur QUIC sans application sert
quand même la poignée de main, les acquittements et le contrôle de flux, ce qui
est exactement ce qu'il faut pour éprouver le transport seul.

#### Ce qu'un essai d'écho a prouvé, et deux fautes qu'il a montrées

`crates/ams-loop-tokio/tests/quic.rs` fait maintenant l'aller-retour complet : le
client ouvre un flux, écrit une requête, et reçoit la réponse d'une application
qui n'a jamais touché à une socket.

Le monter a montré deux fautes dans le client d'essai, toutes deux dans la
composition d'un datagramme :

**Le client rendait `false` et abandonnait le datagramme avant d'y poser ce
qu'il avait à dire.** Une requête seule, sans acquittement à joindre, ne partait
donc jamais.

**Et §17.3, pour la troisième fois.** Un en-tête court n'ayant pas de champ de
longueur, sa charge va jusqu'au bout du datagramme : **un paquet `1-RTT` est
toujours le dernier**, et il ne peut y en avoir qu'un. L'acquittement applicatif
et les trames de l'essai vont donc dans le MÊME paquet. La première version en
posait deux, et le premier était jeté sans un mot — ce qui se voyait comme un
serveur qui ne fermait pas sur une faute qu'on venait de lui envoyer.

Cette faute-là était **intermittente** : elle dépendait de la présence d'un
acquittement à joindre au même tour. Un essai qui passe quatre fois sur six ne
passe pas.

### Un flux sur la vraie socket, et son contrôle négatif

Écrit le 2026-08-31. `crates/ams-loop-tokio/tests/quic.rs` fait désormais ouvrir
au client un flux bidirectionnel, y écrire et le terminer — sur la pile réseau du
système.

**Ce que cet essai prouve** : §12.4, §4.1 et §4.6 sont servis de bout en bout, la
trame arrive au bon niveau, le crédit est compté, le flux est rangé dans sa part
de table. **Ce qu'il ne prouve pas** : qu'une application reçoive ces octets.
L'écoute n'a pas encore de couture applicative, et c'est le conducteur HTTP/3 qui
l'apportera ; l'inventer avant de connaître ses besoins reviendrait à deviner.

#### Un essai qui ne peut pas échouer ne prouve rien

« La connexion est restée ouverte » ne dirait rien d'une écoute qui jetterait
toutes les trames de flux en silence. Un second essai fait donc dépasser au
client le plafond de §4.6, et vérifie que le serveur le lui DIT plutôt que de
jeter. Sans ce contrôle négatif, le premier essai aurait été décoratif.

Il a d'ailleurs corrigé une attente fausse : `QuicStats::closed` ne compte pas
les connexions qu'on ferme, mais celles qui ont fini d'attendre. §10.2 garde une
connexion en fermeture trois PTO durant, pour redire son `CONNECTION_CLOSE` au
pair qui n'aurait pas entendu.

#### Le même défaut de bourrage, dans le second client d'essai

Il bourrait lui aussi tout datagramme à 1200 octets. Il n'échouait pas visiblement
tant que l'essai s'arrêtait à la poignée de main — les paquets à en-tête long ont
un champ de longueur —, mais aucun acquittement applicatif ne pouvait lui
parvenir. Corrigé de la même façon que l'autre, et pour la même raison (§17.3).

### La collection de flux, et ce que le fuzz a trouvé

Écrite le 2026-08-31, dans `ams-quic::streams`. **Toutes les machines par flux
existaient** — `Send` (§3.1), `Recv` (§3.2), `Flow` (§4.1), `Concurrences`
(§4.6) — et aucune ne savait à quel flux une trame s'adresse, avec quelle limite
il s'ouvre, ni quand sa place se libère. C'est le même vide qu'avant le
conducteur de connexion, et le module ne comble que celui-là.

#### Elle ne garde pas les octets

`Recv::on_stream` demandait déjà sa fenêtre en argument ; la collection se
contente de la lui passer, et rend en échange un rang de table stable par lequel
l'appelant retrouve ses tampons. **C'est ce qui garde `ams-quic` sans allocation
et sa taille bornée** : un flux y coûte quelques centaines d'octets d'état, et
non la taille de sa fenêtre.

La mesure qui a tranché : un flux pèse 3 184 octets d'état, dont 3 072 pour les
deux jeux d'intervalles de réassemblage. Ramener ceux-ci de 64 à 8 intervalles
les ferait tomber à 496 — mais `HOLES_MAX` porte déjà son argument, et il est
juste : soixante-quatre intervalles couvrent les vingt-huit paquets qu'un pair
peut avoir en vol sur un flux avec une fenêtre de 32 kibioctets. **Et surtout, la
fenêtre que l'appelant doit tenir domine tout le reste** : économiser 2,7 Ko
d'état devant 32 Ko de fenêtre ne valait pas la tolérance au désordre qu'on y
perdait.

#### Un plafond par famille, et non un seul pour la table

§4.6 compte quatre familles : deux sens d'ouverture, deux directionnalités. Si
les quatre puisaient dans le même crédit, **le pair pourrait remplir la table
avec une seule famille et rendre les trois autres inutilisables — sans jamais
dépasser aucune limite qu'on lui a annoncée**. Chaque famille a donc sa part de
table, et la somme des parts est la table entière. Le débordement devient
impossible par construction, et non gardé par un test qu'aucun essai
n'atteindrait.

Le plafond annoncé vaut « ce qu'on a rendu, plus une part ». Les deux termes
comptent : un pair qui nous avait annoncé peu nous laisse de la place dès le
départ, et chaque flux rendu en libère une de plus. §4.6 compte les flux ouverts
depuis toujours et jamais les vivants — sans ce compte, une connexion n'aurait
droit qu'à huit flux par famille pour toute sa vie, et une page HTTP/3 en demande
davantage.

**Une place libre n'est pas une promesse.** Tant que le `MAX_STREAMS` n'est pas
parti, le pair ne sait rien du crédit qu'une place rendue vient d'ouvrir : rendre
la place et relever le plafond sont donc deux gestes, `oublier` et
`set_max_streams`, et `grant_streams` propose entre les deux. Les confondre
accepterait des flux que le pair n'a pas le droit d'ouvrir.

#### Ce que le fuzz a trouvé, et par sa conséquence

`fuzz_ams_quic_streams` a fait tomber une propriété qui ne parlait pas de la
faute : **le rang d'un flux vivant avait bougé**. La cause était ailleurs — §19.8
exige de refuser une trame qui parle d'un flux à nous que nous n'avons pas
ouvert, et la collection l'ouvrait à la place du pair. Le jour où `open` prenait
ce rang, il en existait alors deux du même numéro, donc deux contrôles de flux
pour un seul flux, qui divergeaient en silence.

§2.1 donne à chaque côté ses propres numéros, et celui qui ouvre est le seul à
choisir quand. Un pair qui parle d'un numéro à nous ne prend pas de l'avance : il
désigne quelque chose dont nous n'avons aucune idée. D'où `Reason::StreamNotCreated`,
qui porte le `STREAM_STATE_ERROR` de §19.8.

**La faute ne s'est pas vue là où elle était commise**, et c'est le troisième
défaut de suite trouvé de cette façon : c'est la propriété d'ensemble qui l'a
révélée, longtemps après le geste fautif.

#### Trois défauts trouvés en relisant, avant toute compilation

`oublier` relevait le plafond que `grant_streams` était censé proposer ; `on_sent`
consommait le crédit de connexion avant de vérifier que le flux existe, laissant
un refus dépenser pour des octets jamais émis ; et deux gardes de `read` et
`credit` étaient inatteignables, `slot` ne rendant jamais que le rang d'un flux
vivant. Quatre autres gardes inatteignables ont été retirées ensuite, chacune
signalée par la couverture.

### L'écoute UDP (`ams-loop-tokio::quic`)

Écrite le 2026-08-31. C'est la troisième étape pour QUIC : les grammaires
décident sans entrée-sortie, `ams-quic-tls::Connection` conduit une connexion
sans savoir d'où viennent ses octets, et **ce module ne fait que tenir la socket
et la carte**. Le même partage que pour HTTP/2, où `ams-session::http` décide et
`ams-loop-tokio::http` exécute.

Depuis le 2026-08-31, `crates/ams-loop-tokio/tests/quic.rs` mène **une poignée
de main QUIC complète sur une vraie socket UDP de bouclage**, avec un certificat
fabriqué par `openssl` et un client bâti sur `rustls::quic::ClientConnection`.

#### Une seule tâche, et non une par connexion

Un serveur QUIC n'a qu'une socket : tout arrive au même endroit. Distribuer les
datagrammes à mille tâches demanderait mille files et mille réveils pour ce
qu'une boucle fait sans partage — et le partage est précisément ce qui coûte.
La conséquence assumée : une connexion lente retarde les autres. C'est
acceptable tant que le traitement d'un datagramme est borné, ce que la grammaire
garantit (C3).

#### Ce que l'écoute décide, et ce qu'elle ne décide pas

Elle décide de quatre choses, et de rien d'autre :

- **à qui appartient ce datagramme**, par la carte des identifiants que nous
  avons distribués (§5.2) ;
- **quand se réveiller**, par le plus proche des délais que les connexions
  annoncent — et `core::future::pending()` quand il n'y en a aucun, pour qu'un
  serveur au repos ne se réveille jamais pour rien ;
- **vers quelle adresse** partent les octets qu'une connexion produit ;
- **quand oublier** ce qui s'est éteint.

Tout le reste — les clés, les numéros, la fenêtre, les retransmissions — est
déjà décidé ailleurs, et l'écoute n'en sait rien.

#### Trois refus délibérés

**Une erreur de lecture n'arrête pas l'écoute.** Sur UDP, un `ECONNREFUSED`
remonte d'un datagramme précédent qu'un pair a rejeté : arrêter là fermerait le
service au premier pair discourtois.

**Une erreur d'émission ne ferme pas la connexion.** Le pair peut être
momentanément injoignable ; §13.3 prévoit déjà la retransmission de ce qui n'est
pas acquitté. Fermer sur un échec d'envoi transformerait une gêne passagère en
perte définitive.

**Un `Initial` au-delà de la capacité est jeté en silence.** §5.2.2 l'autorise,
et une réponse serait exactement l'amplification qu'on refuse d'offrir.

**La migration n'est pas suivie** (§9) : un datagramme reçu d'une autre adresse
est traité, mais les réponses continuent de partir vers l'adresse connue. Suivre
un changement d'adresse sans le valider (§8.2) donnerait un moyen simple de
rediriger un flot vers un tiers.

#### Ce que cet essai éprouve, et que les autres ne pouvaient pas

Les essais du conducteur passent les datagrammes de main en main dans le même
processus. Ici ils traversent la pile du système, ce qui met à l'épreuve les
quatre décisions ci-dessus — dont la carte : **l'essai vérifie que le client
finit par adresser ses paquets à l'identifiant que le serveur lui a donné**, et
non à celui qu'il avait choisi au départ. Si la carte rangeait mal, la poignée de
main s'arrêterait au deuxième aller-retour.

Le second essai écrit du bruit sur le port — un datagramme quelconque, un
`Initial` trop court, du texte HTTP — et vérifie qu'aucun n'ouvre de connexion et
qu'aucun n'arrête l'écoute. Le port est ouvert au monde ; c'est la première
chose qu'il faut prouver.

Deux ajouts au périmètre ont été nécessaires, et tous deux sont couverts :
`Incoming::source()`, parce que §7.2 fait choisir à chacun l'identifiant que
l'autre emploie — l'adresse de retour se LIT, elle ne se déduit pas ; et
`Connection::close_with(u64, u64)`, parce que `Error::close_code()` rend un code
qui n'est pas toujours un code de transport : §4.8 de la RFC 9001 loge les
alertes TLS dans une plage à part, et §20 garde les deux espaces distincts
exprès.

### La détection de perte, et ce que deux essais ont trouvé

Écrit le 2026-08-31, dans `ams-quic::sent`. QUIC n'a pas de retransmission
automatique : un paquet perdu est perdu, et c'est à l'émetteur de s'en
apercevoir. **Sans ce module, une poignée de main ne finit pas** dès qu'un seul
datagramme se perd.

Les trois pièces qui l'entourent existaient déjà : `Rtt` mesure le trajet (§5),
`Congestion` borne le débit (§7), `Received` fabrique les `ACK` que l'on ENVOIE
(§13.2 de RFC 9000). Manquait celle qui se souvient de ce qu'on a envoyé.

Il ne retient qu'un numéro, une date, une taille et deux drapeaux. **Retenir
aussi les trames doublerait la mémoire d'une connexion** et ferait de ce module
le propriétaire de données qu'il ne relit jamais. Quand il déclare un paquet
perdu, il en rend le NUMÉRO ; c'est l'appelant, qui a composé les trames, qui
sait ce qu'il faut recomposer.

Un objet par espace de numérotation (§12.3) : un seul pour les trois compterait
des seuils de réordonnancement entre des numéros qui n'ont rien à voir.

#### Deux défauts trouvés par les essais, et non par la relecture

1. **Un paquet émis à l'origine de l'horloge était perdu d'avance.** §A.10 pose
   `lost_send_time = now - loss_delay` ; la première version saturait cette
   soustraction à zéro, ce qui rendait `parti_a <= 0` vrai pour tout paquet émis
   à l'instant zéro. Une horloge monotone commence près de zéro : ce sont les
   tout premiers paquets d'une connexion — ceux de la poignée de main — qui
   auraient été retransmis pour rien. `checked_sub` dit ce que la RFC dit :
   quand l'horloge n'a pas atteint le délai, rien n'a pu être émis si tôt.
2. **Un même numéro de paquet était accepté deux fois.** §12.3 de RFC 9000 :
   « A QUIC endpoint MUST NOT reuse a packet number within the same packet
   number space. » Rien n'obligeait ce module à le vérifier — c'est l'appelant
   qui numérote. Mais deux entrées pour un même numéro font compter deux fois
   les mêmes octets à l'acquittement, et la comptabilité des octets en vol
   dérive **sans que rien ne le dise** : cela se verrait dans un débit qui
   s'écroule, et nulle part ailleurs. C'est la cible de fuzz qui l'a montré, en
   soumettant deux fois le même numéro.

#### Les bornes, et pourquoi elles ne se valent pas

- **256 paquets retenus par espace.** Refuser d'émettre au-delà ne perd rien :
  cela plafonne le débit, exactement comme le fait déjà le contrôleur de
  congestion. C'est l'inverse d'une borne en réception, où ce qu'on ne retient
  pas est perdu pour de bon.
- **32 intervalles lus dans un `ACK`** — le nombre qu'on écrit soi-même. Un pair
  qui en envoie davantage décrit un réseau plus troué que tout ce qu'on sait
  tenir ; le refuser vaut mieux que de lire à moitié un acquittement, ce qui
  ferait déclarer perdus des paquets qui ne le sont pas.

#### Ce que le seuil temporel doit à un détail d'écriture

§6.1.2 : `9/8 × max(smoothed_rtt, latest_rtt)`, jamais moins que la granularité
de l'horloge. Le multiplicateur est porté **en huitièmes, en entiers** : un
flottant introduirait un arrondi là où la RFC parle d'une fraction exacte. Et le
plancher n'est pas décoratif — un seuil plus fin que ce qu'on sait mesurer
déclarerait perdu ce qui vient d'arriver.

## C5 — Le moteur d'entrées-sorties, par cible

| Cible | Moteur |
| --- | --- |
| Unix (Linux glibc, BSD, macOS) | **tokio** |
| `*-linux-air` | le moteur asynchrone d'Air — `air-async` sur `air-uring` (io_uring) |

Les deux moteurs existent réellement : `air-async` (exécuteur mono-thread) et
`air-uring` (réacteur io_uring safe) sont implémentés dans le dépôt `air`.

Par C1, **aucun trait ne les abstrait** : chaque moteur porte sa propre boucle,
qui pilote la même machine à états. Il n'y a donc pas de couche d'adaptation
asynchrone à maintenir, et la logique du serveur n'est écrite qu'une fois.

**Coût de tokio : MESURÉ, et bien moindre qu'annoncé.** Cette contrainte tablait
sur « ~25 crates transitives ». Le graphe de build réel, sur la cible Linux et
avec les seules features qui servent, en compte **douze, dont sept seulement à
l'exécution** : `bytes`, `errno`, `libc`, `mio`, `pin-project-lite`,
`signal-hook-registry`, `socket2`. Les cinq autres — `tokio-macros` et son
outillage proc-macro — compilent pour l'hôte et n'entrent dans aucun binaire
livré.

`default-features = false` fait toute la différence. L'estimation est corrigée ici
plutôt que laissée en place : un registre qui garde ses approximations après la
mesure vaut moins que pas de registre du tout.

**Outillé par** : `ams-loop-tokio` accepte des connexions sur un port et les
sert. Ses tests jouent des conversations SMTP entières **en mémoire**
(`tokio::io::duplex`) et de vraies connexions sur la boucle locale, sur un port
que le noyau choisit. `ams-loop-air` n'est toujours pas créée : une crate vide
portant ce nom laisserait croire qu'un portage est entamé.

## C6 — Aucune version ancienne de protocole

On ne sert pas ce qui affaiblit. Sont **exclus d'emblée**, et la liste est
ouverte :

- SSLv2, SSLv3, TLS 1.0, TLS 1.1 — et TLS 1.2 partout sauf sur les écoutes de
  courrier, où il est toléré depuis le 2026-09-22 (cf. C4) ;
- l'authentification en clair hors TLS — `AUTH PLAIN` / `AUTH LOGIN` sur une
  connexion non chiffrée, `USER`/`PASS` POP3 idem ;
- `APOP` (MD5, exige le mot de passe en clair côté serveur) ;
- `CRAM-MD5` ;
- le relais ouvert, sous toutes ses formes.

**IMAP4rev1 A CESSÉ D'ÊTRE EXCLU LE 2026-09-05**, et cette liste le portait à
tort. La référence reste la RFC 9051, et rev1 était écarté « en tant que cible,
jamais accordé par défaut » ; ce que la mesure a dit ce jour-là a renversé la
décision : `imaplib` refusait la connexion faute de voir `IMAP4rev1` dans les
capacités, et **Dovecot, sur la machine que ce serveur doit remplacer, n'annonce
lui non plus que `IMAP4rev1`** — tous les clients qui y relèvent leur courrier
parlent donc rev1. Servir rev2 seul, c'était ne servir personne.

Les deux versions sont désormais annoncées, et §6.3.1 dit comment les tenir
ensemble : **le comportement rev2 ne s'allume pas tout seul**, il attend
`ENABLE IMAP4rev2`. Ce qui change entre les deux se compte sur une main —
`RECENT`, la forme de `* SEARCH`, `LSUB` et `CHECK` — et chacun de ces quatre
points a son essai.

**Outillé par** : pour TLS, deux `default-features = false` — sur
`rustls-rustcrypto` et sur `tokio-rustls` — retirent la feature `tls12` du
graphe, et un test de `ams-tls` vérifie que le fournisseur n'offre que trois
suites, **toutes en 1.3**.

Pour l'authentification, depuis le 2026-08-28 : `ams-sasl` ne connaît qu'un
mécanisme, `PLAIN`, et la session répond `504 Unrecognized authentication type`
à tout autre — `CRAM-MD5` et `LOGIN` compris, et c'est éprouvé. `AUTH` hors TLS
reste refusé par un `538` qui n'est réglable par rien. Le magasin refuse par
ailleurs toute empreinte qui n'est pas de l'`argon2id` aux paramètres du produit
(voir C11), ce qui ferme la porte à un fichier écrit par un outil plus ancien.

`CRAM-MD5` mérite sa phrase, parce que la raison de l'exclure n'est pas celle
qu'on croit : ce n'est pas seulement MD5, c'est que le mécanisme **oblige le
serveur à conserver le mot de passe en clair** pour calculer le condensat. Un
mécanisme qui interdit de stocker une empreinte aggrave la fuite qu'il prétend
éviter.

**`SCRAM-SHA-256` A ÉTÉ REFUSÉ LE 2026-09-06, PUIS SERVI LE 2026-09-22.** Le
refus tenait en une phrase : §2.2 de RFC 5802 impose PBKDF2 pour dériver son
vérificateur, on ne peut pas y substituer l'`argon2id` du magasin sans cesser
d'interopérer — c'est le CLIENT qui calcule le sien —, et §9 ajoute que
`ServerKey` permet d'usurper le SERVEUR auprès des clients. Ce vérificateur, en
cas de fuite du fichier de comptes, valait presque le mot de passe.

**C'EST LA TROISIÈME CONDITION DE `docs/v1.md` QUI L'A RENVERSÉ**, et elle y
était écrite d'avance : « un magasin où le vérificateur SCRAM vivrait
SÉPARÉMENT, chiffré par une clé que le fichier de comptes ne porte pas ». C'est
ce qui existe depuis : `scram.bin` ne vit pas dans `accounts.bin`, et chaque
vérificateur y est scellé par ChaCha20-Poly1305 sous une clé rangée AILLEURS —
`scram.key`, que le magasin ne nomme pas et que la sauvegarde des comptes
n'emporte pas. Une fuite du fichier de comptes ne livre donc plus rien de SCRAM ;
il faut les deux fichiers, et ils ne vivent pas ensemble.

Les comptes SANS vérificateur restent joignables en `PLAIN` : SCRAM leur répond
comme à un compte inconnu — §7 l'exige — et refuse à la preuve. L'`argon2id` du
magasin n'a pas bougé d'un octet ; ce qui a changé, c'est qu'un second secret,
plus faible par obligation, vit désormais sous une autre clé.

**ET LA LIAISON DE CANAL VA AVEC, DEPUIS LE 2026-09-22 ÉGALEMENT.**
`SCRAM-SHA-256-PLUS` (RFC 9266) est annoncé aux connexions TLS 1.3, et à elles
seules : §4.2 ne définit la liaison que si la poignée de main produit un secret
maître unique, ce qui suppose en TLS 1.2 l'extension de RFC 7627 — que `rustls`
n'expose pas. Une liaison qu'on ne peut pas PROUVER n'en a que l'apparence.

**`USER`/`PASS` hors chiffrement sont refusés depuis le 2026-08-29**, par la
session POP3 et sans réglage possible : le mot de passe y traverse le fil tel
quel. C'est le pendant exact du `538` d'`AUTH` en SMTP.

**`APOP` est refusé depuis le 2026-08-29**, et pour la même raison de fond que
`CRAM-MD5` : ce n'est pas MD5, c'est que le mécanisme **oblige le serveur à
conserver le mot de passe en clair** pour calculer le condensat. `ams-proto-pop3`
ne le reconnaît pas — il n'est même pas distingué d'un verbe inconnu, parce qu'un
pair à qui l'on apprendrait qu'il est « reconnu mais désactivé » réessaierait.

Le reste de la liste — le relais ouvert — reste une décision : rien ne l'empêche
mécaniquement, sinon que le code qui l'appliquerait n'est pas écrit.

**Le relais fermé n'est plus seulement une décision, depuis le 2026-09-01.** Il
l'était par défaut d'implémentation : `accepts_recipient` refusait toute adresse
qui n'était pas celle d'un compte, si bien qu'aucun message ne pouvait sortir. Un
relais fermé faute de savoir émettre n'est pas un relais fermé — c'est un serveur
qui ne sait pas émettre, et le jour où il l'apprend la protection disparaît sans
que personne l'ait décidé.

La file de réémission sortante est ce jour-là. Trois règles la tiennent, et elles
sont écrites AVANT le code qui émet :

1. **On ne relaie que pour un compte AUTHENTIFIÉ**, et l'authentification n'est
   annoncée que sous chiffrement. Un pair anonyme continue de recevoir un `550`.
2. **L'émission s'ouvre SUR DEMANDE**, et le défaut est éteint. Émettre du
   courrier vers des tiers ne se décide pas à la place de qui exploite la
   machine — la même règle que pour les rapports DMARC.
3. **Le rapport de non-remise se remet LOCALEMENT.** Puisque le chemin de retour
   est toujours l'adresse d'un de nos comptes, ce serveur n'envoie jamais de
   rebond à un inconnu. C'est ce qui le tient hors de la rétro-diffusion : émettre
   un rebond vers une adresse qu'un tiers a écrite dans un `MAIL FROM:` usurpé
   ferait de nous l'instrument de son envoi.

**Où les deux conditions se rejoignent** : `Policy::accepts_recipient` reçoit un
second argument, `submitter`, que la SESSION renseigne — elle seule a conduit
l'`AUTH`. La politique, elle, est partagée par toutes les connexions et n'a aucun
état propre à l'une d'elles ; le lui faire déduire d'autre chose serait la façon
d'ouvrir un relais sans s'en apercevoir. Le `&&` avec le drapeau de configuration
est écrit à UN SEUL endroit, dans `BoitesConnues`.

**Les deux portes de soumission appliquent la même règle**, et c'est délibéré :
SMTP authentifié et `/v1/submissions` mènent tous deux à la même file. N'en
ouvrir qu'une ferait deux règles pour un même geste, et l'utilisateur
découvrirait laquelle relaie en essayant.

**ET TOUT CE QUI SORT Y PASSE, depuis le 2026-09-02.** Il y avait TROIS
politiques de reprise dans ce produit : celle-ci, et deux écrites à la main pour
les rapports DMARC et TLS — qui réessayaient à chaque tour de leur intervalle
quotidien et s'effaçaient EN SILENCE au bout de sept jours. Trois politiques,
c'est trois vérités qui divergent, et deux d'entre elles n'avaient jamais été
éprouvées : leur reprise n'était couverte par aucun essai, et leur péremption non
plus.

Il n'y en a plus qu'une. Un rapport n'est pas moins un message qu'un autre : il
est composé, signé UNE FOIS, puis déposé en file, et c'est `ams-queue` — couvert
à 100 % — qui décide de recommencer et de renoncer. **Quand on renonce, un
rapport de non-remise arrive dans la boîte du postmaster** : le chemin de retour
d'un rapport est déjà son adresse, et l'exploitant apprend enfin qu'un domaine ne
reçoit pas ce qu'on lui envoie. Auparavant le fichier disparaissait sans un mot.

**La file a donc cessé d'appartenir au relais.** `Relay` ne garde que son
drapeau ; les réglages vivent dans `Queue`, sous de NOUVEAUX numéros de champ.
Un fichier de configuration écrit avant ce déménagement décode donc un dossier
VIDE, et le serveur refuse de démarrer en le disant — reprendre l'ancienne valeur
en silence ferait déposer des rapports dans un répertoire que l'exploitant
croyait réservé au courrier. Les cinq champs retirés restent dans le schéma sous
un nom qui dit ce qu'ils sont : Cap'n Proto identifie un champ par son NUMÉRO, et
les supprimer décalerait tout ce qui suit.

Côté ligne de commande, `--relay-spool` et ses trois voisins deviennent
`--queue-spool` et compagnie. **Les anciens noms sont refusés en disant le
nouveau** plutôt que traités comme des options inconnues : la file n'appartient
plus au relais, et les laisser passer ferait croire qu'ils ne gouvernent que lui.
`--queue-spool` est désormais exigé dès que quelque chose sort — `--relay`,
`--dmarc-send` ou `--tlsrpt-send`.

**Quatre décisions de la file elle-même**, consignées parce qu'elles ne se lisent
pas dans le code seul :

1. **L'état de la reprise tient dans le NOM du fichier** —
   `<prochain>!<dépôt>!<essais>!<identifiant>.eml`. Un index séparé serait un
   second endroit à tenir cohérent avec le premier, et une panne au mauvais
   moment les ferait diverger. Un `rename()` fait passer d'un état à l'autre en
   une opération que le système de fichiers rend atomique.
2. **L'enveloppe est un fichier voisin, nommé par le SEUL identifiant.** Les
   en-têtes ne disent pas à qui remettre — `To:` peut nommer une liste, `Bcc:` a
   disparu à la composition —, et c'est `MAIL FROM:` et `RCPT TO:` qui décident.
   Le nom de l'enveloppe ne change jamais, si bien qu'une reprise n'a JAMAIS deux
   renommages à réussir ensemble.
3. **La péremption se juge APRÈS l'essai, à un seul endroit.** Un message qui a
   dormi pendant une panne du serveur a droit à un dernier essai, plutôt qu'à un
   rapport écrit sans avoir rien tenté. Et le dernier essai tombe SUR l'échéance :
   renoncer dès que l'attente la dépasserait raccourcirait en silence les cinq
   jours que §4.5.4.1 de RFC 5321 demande.
4. **Un envoi par destinataire, et non par domaine.** `RelayOutcome::Delivered`
   COMPTE les destinataires refusés ; il ne les NOMME pas. Grouper rendrait donc
   un rapport qui devrait deviner qui a échoué, et un rapport qui devine se trompe
   sur l'adresse d'un tiers. Le coût — une transaction par destinataire — se paie
   en connexions ; l'autre se paierait en rapports faux.

**Et un rapport qui ne se compose pas se compose SANS les en-têtes d'origine.**
Ce sont les seules valeurs du rapport qui ne viennent pas de nous, donc les seules
qui puissent le faire refuser ; renoncer alors ferait disparaître le message en
silence, ce que cette file existe pour empêcher. Le cas s'est produit pendant
l'écriture : un tiret cadratin dans le texte français du rapport, que le composeur
refuse à juste titre, effaçait le message sans que son expéditeur l'apprenne. Le
repli est là, et l'échec se journalise.

**Le piège vaut d'être nommé** : les défauts de `tokio-rustls` sont
`["logging", "tls12", "aws-lc-rs"]`. Les laisser ferait entrer TLS 1.2 **et** du
C dans la boucle sans qu'une seule ligne du dépôt le demande — deux contraintes
tombées par une valeur par défaut, et personne pour s'en apercevoir.

## C7 — La sécurité prime sur la performance

Quand les deux s'opposent, c'est la sécurité qui tranche, et l'arbitrage est
consigné à l'endroit du code concerné. Cette règle n'est pas un slogan : elle
autorise explicitement à refuser une optimisation, et elle interdit d'en
introduire une dont la sûreté n'est pas démontrée.

**Outillé par** : rien d'automatique, et par nature — c'est un critère de revue.

## C8 — Détection de flooding et bannissement par source

Le serveur doit détecter :

1. les **tentatives de flooding** (débit de connexions ou de commandes par source) ;
2. les **trames invalides**, comptées **par source** ;
3. les **destinataires refusés définitivement**, comptés **par source** — la
   signature d'une récolte d'adresses.

Au-delà de *x* trames invalides par minute, la machine fautive n'est plus acceptée
pendant *y* heures. `x` et `y` sont des **paramètres de configuration**, pas des
constantes.

**Et ils se règlent, depuis le 2026-09-01.** Jusque-là `air-mail-admin config
write` posait `Thresholds::DEFAULT` sans jamais le dire : la contrainte était
vraie dans le format et fausse en pratique, puisque personne ne pouvait écrire
autre chose que le défaut. Huit options les portent désormais —
`--connections-per-minute`, `--commands-per-minute`,
`--invalid-frames-per-minute`, `--refused-recipients-per-minute`,
`--ban-seconds`, `--ipv4-prefix-bits`, `--ipv6-prefix-bits` et
`--tracked-sources` —, et un test les fait traverser la ligne de commande,
l'encodage et la relecture pour qu'aucune ne puisse redevenir une constante par
inadvertance.

**Le refus est devant le terminal, pas au démarrage** — la même discipline que
les paires TLS et DKIM. L'outil refuse un zéro qui ne veut rien dire (aucune
connexion par minute ne sert personne ; aucune commande ne laisse même pas dire
`QUIT` ; une table de zéro source ne retient rien donc ne reproche rien) et un
préfixe hors bornes. `ams-guard`, lui, continue de **raboter** ce qui dépasse :
c'est ce qu'une bibliothèque doit faire d'une entrée qu'elle ne choisit pas, mais
un `/48` tapé pour de l'IPv4 et compté comme un `/32` serait une configuration
qui dit autre chose que ce qui a été demandé.

**Trois zéros restent licites, et ils ne veulent pas dire la même chose** — c'est
le seul endroit du projet où deux options voisines donnent à zéro des sens
opposés, et c'est pourquoi l'aide, le README et deux tests le disent :
`--refused-recipients-per-minute 0` ÉTEINT le comptage (voir plus bas),
`--invalid-frames-per-minute 0` bannit au PREMIER écart, et `--ban-seconds 0`
fait ajourner au lieu de bannir. `config write` avertit sur les deux derniers
plutôt que de les taire.

Par C1, cette logique est une machine à états sans entrée-sortie (`ams-guard`) :
elle reçoit `(source, événement, instant)` et rend un verdict. Elle est donc
couverte à 100 % par C2, ce qui est le bon régime pour un composant dont un faux
positif coupe du courrier légitime.

**Outillé par** : `ams-guard` pour la logique, et `ams-loop-tokio` pour le
câblage — le garde est consulté **avant la bannière**, puis à chaque commande.

**Qui compte comme « trame invalide » est décidé par la SESSION**, pas par la
boucle : `Turn::peer_fault`. La boucle ne peut pas le déduire d'un code de
réponse, puisque `502` sanctionne un verbe retiré par la RFC — une faute — comme
un `EXPN` qu'on décline, qui n'en est pas une. Le lui faire deviner y remettrait
du protocole.

**Un refus légitime n'est pas une faute** : boîte inconnue, relais refusé, trop de
destinataires. Un expéditeur qui se trompe d'adresse n'est pas un attaquant. Le
revers est nommé : une rafale de destinataires refusés est la signature d'une
récolte d'adresses, et cela mérite un compteur à soi, avec son propre seuil.
**C'est fait le 2026-09-01**, et quatre décisions le tiennent :

1. **Un refus reste hors de `peer_fault`.** La session pose un SECOND signal,
   `Turn::refused_recipient`, et la boucle en tire un troisième événement. Les
   deux ne se confondent pas : `x` trames invalides par minute et `z`
   destinataires refusés par minute sont deux seuils, avec deux justifications.
   Quand les deux signaux sont levés, c'est la faute qui l'emporte — elle est
   plus grave, et un pair ne doit pas diluer une faute en la maquillant en refus.
2. **Seul un refus DÉFINITIF compte.** `550` boîte inconnue et `550` relais
   refusé apprennent au pair que l'adresse n'existe pas ici ; `450` dit que NOUS
   ne pouvons pas en ce moment, et n'apprend rien sur l'adresse. Compter un
   temporaire punirait un pair pour nos propres embarras, et un expéditeur
   légitime qui réessaie — ce que la RFC lui demande — serait banni pour cela.
3. **Zéro éteint le compteur, et c'est ce qui rend le champ ajoutable.** Le
   schéma Cap'n Proto gagne `refusedRecipientsPerMinute @7`, et un fichier de
   configuration écrit avant que le champ n'existe décode zéro (§ C11). Zéro
   devait donc signifier « comme avant », c'est-à-dire *aucun comptage* — et non
   « tolérance nulle », qui bannirait au premier refus toute installation
   existante à la première mise à jour. Le serveur l'ANNONCE au démarrage et
   `air-mail-admin config show` le dit aussi : un compteur éteint en silence
   serait pire qu'absent.
4. **Le défaut est généreux : 50 par minute et par source.** Un faux positif
   diffère du courrier légitime d'un serveur entier ; un faux négatif laisse
   partir une liste d'adresses valides. Une passerelle qui relaie pour un site
   peut légitimement se tromper plusieurs fois par minute ; personne n'a besoin
   d'essayer cinquante adresses inconnues à la minute.

**On ne dit pas un mot à un banni** : pas même une bannière. Répondre confirmerait
qu'il y a un serveur ici, et le texte du refus lui apprendrait qu'il est banni
plutôt que hors service.

**Trois décisions qui ne se devinent pas**, et que le registre consigne parce
qu'elles ne se lisent pas dans le code seul :

1. **La clé est un préfixe, pas une adresse.** Bannir une IPv6 seule ne sert à
   rien — le plus petit bloc attribué est un `/64`, et le pair banni revient à
   l'adresse suivante. Longueur configurable : `/64` en IPv6, `/32` en IPv4.
2. **La table est bornée et fournie par l'appelant.** Une table qui grandit avec
   le nombre de sources est un épuisement de mémoire offert à qui dispose d'un
   `/64`.
3. **Une peine en cours n'est jamais évincée.** Le fuzz a montré qu'évincer « le
   bannissement qui expire le plus tôt » suffisait à s'en libérer en remplissant
   la table. Une table pleine de peines **cesse d'apprendre** plutôt que
   d'oublier : c'est une dégradation, pas un déni.

**Le revers assumé de la fenêtre fixe** : « x par minute » se compte sur une
fenêtre qui s'ouvre au premier événement d'une source. À cheval sur deux fenêtres,
un pair peut donc atteindre **le double** du seuil. C'est le prix d'un comptage
entièrement en entiers, éprouvable sans approximation ; un test le vérifie plutôt
que de le taire.

## C9 — DKIM et DMARC

DKIM (RFC 6376) en signature et en vérification ; DMARC (RFC 7489) en évaluation
de politique.

**SPF (RFC 7208) en fait partie** — déduit de DMARC, puis **confirmé le
2026-08-28**. DMARC évalue l'alignement d'un message sur SPF **et/ou** DKIM ; sans
SPF, il ne conclut que sur le courrier aligné DKIM, ce qui écarte une part
importante des expéditeurs légitimes et rend une politique `p=reject`
inapplicable.

Ces trois crates sont **sans entrée-sortie** malgré leur besoin de DNS : une
résolution est une *action rendue* par la machine à états, exécutée par la boucle,
et dont le résultat lui est réinjecté. C'est ce qui les rend couvrables à 100 %
sans serveur DNS de test.

**Outillé par** : SPF l'est entièrement, depuis le 2026-08-29. `ams-spf` lit un
enregistrement `v=spf1` — termes, qualificateurs, préfixes CIDR —, développe les
macros du §7, et **évalue une politique jusqu'au verdict** : `include`,
`redirect=`, `a`, `mx`, `ptr`, `exists`, avec les sept issues de la RFC. Couvert
à 100 % (C2) et fuzzé sur onze propriétés réparties en deux cibles, dont
l'indivisibilité de la validation et la terminaison de l'évaluation.

**SPF est câblé dans la boucle SMTP depuis le 2026-08-29.** La session rend la
main au `MAIL FROM:` sans répondre, la boucle résout, et la session compose la
réponse : `550 5.7.23` pour un `fail`, `451 4.4.3` pour une panne de résolution
(RFC 7372 §3.2), `250` pour tout le reste. Trois états se règlent dans le fichier
de configuration — ne rien vérifier, vérifier et retenir, vérifier et opposer —
et le défaut, quand des résolveurs apparaissent, est **de regarder** : une
politique mal écrite chez un partenaire refuse du courrier légitime, et il vaut
mieux le lire dans un journal que l'apprendre au téléphone.

**Le verdict est écrit dans le message depuis le 2026-08-29**, sous la forme
d'un en-tête `Received-SPF` (RFC 7208 §9.1) posé EN TÊTE, avant les en-têtes du
pair. Un verdict qu'on n'écrit pas ne sert à rien : le message accepté ne
porterait aucune trace de ce qu'on a vérifié, et ni le lecteur, ni un filtre en
aval, ni DMARC ne pourraient le savoir.

L'en-tête porte deux valeurs **que le pair choisit**, et il est écrit DANS le
message qu'on remet. Deux règles le ferment, et aucune n'est facultative : tout
octet hors de l'ASCII imprimable fait refuser l'en-tête entier — pas
d'échappement de secours, pas de remplacement — et les quatre octets qui ont un
sens syntaxique sont préfixés d'une contre-oblique. La borne des 998 octets par
ligne (RFC 5322 §2.1.1) est **vérifiée à l'écriture**, pas supposée : un en-tête
plus long est refusé, car coupé en aval il se lirait comme un en-tête entier
disant autre chose. Une cible de fuzz éprouve nommément qu'aucun saut de ligne
n'y est autre chose qu'un repli.

**DKIM est commencé depuis le 2026-08-29**, par ce qu'une signature COUVRE : la
grammaire des listes `tag=valeur` (§3.2), le champ `DKIM-Signature` (§3.5),
l'enregistrement de clé publique (§3.6.1) et la canonicalisation (§3.4), `simple`
et `relaxed`, en-têtes et corps. Couvert à 100 % (C2) et fuzzé sur sept
propriétés, dont l'indépendance au découpage — le corps se canonicalise en flux,
et le condensat ne doit pas dépendre de la taille des paquets que le pair choisit.

Les épreuves de la canonicalisation sont **les vecteurs de la RFC 6376 §3.4.5**,
et non des exemples écrits ici. Ce n'est pas de la coquetterie : une erreur d'un
octet dans une canonicalisation ne produit aucun symptôme visible, elle rend
simplement toutes les signatures invalides — ou en valide qui ne devraient pas
l'être. Une épreuve inventée ici passerait ses propres tests et échouerait contre
le reste du monde.

**La vérification est là depuis le 2026-08-29** : condensat du corps en flux,
condensat des en-têtes signés, et signature `rsa-sha256` ou `ed25519-sha256`
(RFC 8463). Le condensat du corps se compare AVANT la signature — c'est gratuit,
là où une exponentiation modulaire ne l'est pas — et deux bornes encadrent les
clés RSA : moins de 1024 bits se factorise (RFC 8301 §3.2), plus de 4096 bits est
du calcul offert à qui le publie.

### D'où viennent les vecteurs, et pourquoi pas d'ici

Une épreuve écrite avec le code qu'elle éprouve passe toujours. Les deux ancrages
de la vérification viennent donc d'ailleurs : **le `bh=` que la RFC 6376 annexe A
publie**, recalculé sur son propre message sans qu'une ligne de ce projet y
serve ; et **des signatures produites par OpenSSL**, sur un condensat fixe pour
la cryptographie seule, et sur un bloc d'en-têtes canonicalisé par une
implémentation Python écrite séparément pour la chaîne entière. Si notre
canonicalisation dérivait d'un octet, cette dernière signature ne vérifierait
plus.

### La cryptographie n'a coûté aucun paquet de plus

`rsa`, `sha2` et `ed25519-dalek` étaient DÉJÀ dans l'arbre, tirées par
`rustls-rustcrypto` (C4). Les déclarer en direct a ajouté trois arêtes au
`Cargo.lock` et zéro paquet — c'est vérifiable dans son diff. `rsa` est épinglée
sur la version candidate qu'amont épingle : en prendre une autre mettrait deux
implémentations de la même arithmétique dans le binaire, dont une seule serait
revue le jour d'un avis de sécurité.

`ams-dkim` alloue désormais — `rsa` ne peut pas faire autrement. C'est la
deuxième crate de l'étage 2 dans ce cas, après `ams-config`, et la différence
compte : ce qui est alloué ici vient d'un pair. Les deux bornes sur les clés sont
ce qui empêche ce pair de choisir combien.

**Le câblage est là depuis le 2026-08-29.** La boucle retient le bloc d'en-tête
pendant que le corps s'écoule, condense en flux, va chercher la clé sous
`<sélecteur>._domainkey.<domaine>`, et verse le verdict dans le résumé de la
connexion — que le serveur annonce à l'arrêt. Éprouvé de bout en bout, jusqu'au
binaire : un message signé par OpenSSL, une clé servie par un vrai résolveur sur
une socket locale, et « 1 signature vraie » au journal.

### Le verdict n'arrive qu'après le corps — RÉSOLU le 2026-09-02

SPF conclut au `MAIL FROM:` — avant que le message existe. DKIM signe le corps :
son verdict ne peut pas être connu avant le dernier octet. Un en-tête de résultat
se pose EN TÊTE ; l'écrire demandait donc soit de garder tout le message en
mémoire, soit de le récrire sur le disque.

**Ni l'un ni l'autre : on RÉSERVE.** Mille vingt-quatre octets d'espaces sont
écrits en tête du fichier `tmp/` avant le premier octet du pair, et écrasés d'un
`pwrite` une fois les verdicts connus. Le coût est une taille FIXE, payée une
fois. Voir « `Authentication-Results` » plus bas.

### DKIM ne refuse aucun message, et c'est voulu

Une signature qui échoue ne dit pas qu'un message est faux : une liste de
diffusion qui ajoute un pied de page casse une signature parfaitement honnête.
RFC 7489 le pose — c'est DMARC qui rapproche un `pass` du domaine de l'en-tête
`From:`, et lui seul qui décide. Il n'y a donc **aucun réglage** à écrire ici :
la vérification a lieu dès qu'un résolveur est configuré, et n'oppose rien.

### Deux bornes contre l'amplification

Chaque signature coûte **une résolution DNS et une exponentiation modulaire**. Un
message qui en porterait cent ferait travailler la machine cent fois pour un seul
envoi : **cinq au plus sont vérifiées**. Et le bloc d'en-tête, qui doit être
retenu en entier pour condenser les champs que `h=` nomme, est borné à 256 Kio —
au-delà, on renonce à vérifier plutôt que de laisser un pair choisir combien de
mémoire il occupe. On ne vérifie pas non plus ce qu'on refuse : dépenser une clé
et une exponentiation pour un message qu'on jette offrirait de faire travailler
la machine sans rien livrer.

**La signature à l'émission est écrite depuis le 2026-08-29.** `Signer` compose
le champ, le relit avec le même analyseur que le vérificateur, condense ce qu'il
vient d'écrire, et le signe. Cette relecture est le seul endroit où l'on vérifie
que ce qu'on écrit est ce qu'on croit écrire — et c'est elle qui refuse une
signature qui ne couvrirait pas `from`.

Deux choses ne s'écrivent pas, et les deux sont des décisions : **`l=`**, parce
que la borne de corps laisse ajouter ce qu'on veut après les `n` premiers octets
(§8.2) ; et **l'heure**, qui vient de l'appelant parce que cette crate n'a pas
d'horloge (C1).

### Personne n'appelle encore le signataire, et c'est dit

Le relais entrant est refusé explicitement (`RelayDenied`), et une signature n'a
de sens qu'à l'émission. Le signataire est donc écrit, couvert et fuzzé, mais
**aucun chemin ne l'emprunte** — il attend qu'un message sorte d'ici. C9 demande
« DKIM en signature et en vérification » : la première moitié existe, la seconde
tourne.

Depuis le 2026-08-29, ce serveur SAIT ÉMETTRE : le client SMTP sortant est écrit
et éprouvé (voir plus bas). Ce qui manque au signataire n'est donc plus le
transport, mais un message à signer — c'est-à-dire une soumission, ou l'envoi des
rapports.

**DMARC est commencé depuis le 2026-08-29** : la grammaire de l'enregistrement
`_dmarc` (§6.3), l'alignement (§3.1) et le verdict (§6.6.2). Couvert à 100 % (C2)
et fuzzé sur six propriétés, dont la symétrie de l'alignement et le fait que le
mode strict est plus étroit que le relâché — l'inverse ferait qu'un domaine qui
durcit sa politique laisserait passer davantage.

### Ce que DMARC ajoute, et pourquoi il fallait les deux autres d'abord

SPF autorise un domaine d'ENVELOPPE ; DKIM en fait signer un autre. Ni l'un ni
l'autre ne parle du `From:` — la seule ligne que l'humain lira. Un message peut
donc passer les deux sans que rien ne dise quoi que ce soit de son auteur
affiché : il suffit d'émettre depuis un domaine qu'on détient, de le signer, et
d'écrire ce qu'on veut dans le `From:`.

### Le domaine organisationnel est DEMANDÉ, pas deviné

L'alignement relâché compare des domaines organisationnels, et il n'existe
aucune règle syntaxique pour les trouver : il faut la liste des suffixes
publics. Une implémentation naïve — « les deux dernières étiquettes » — ferait
aligner `attaquant.co.uk` avec `victime.co.uk`. La crate demande donc la réponse
par un trait, et n'en fournit aucune implémentation : **celui qui répond doit
savoir ce qu'il répond.** C'est le même partage que pour les questions DNS de
SPF, et pour la même raison.

**Le câblage est là depuis le 2026-08-29**, et il a demandé les trois choses qui
manquaient. Le domaine du `From:` : `ams_mime::author_domain` le lit, en
traversant les commentaires et en REFUSANT un champ qui porte plusieurs auteurs
(§6.6.1) — avec deux auteurs, il y a deux politiques et rien pour dire laquelle
s'applique. La liste des suffixes publics : un fichier nommé dans la
configuration. Et un endroit où refuser : le point final du `DATA`, où le verdict
arrive enfin.

C'EST LE SEUL ENDROIT DU SERVEUR OÙ UN MESSAGE EST REFUSÉ POUR CE QU'IL PRÉTEND
ÊTRE. SPF refuse une enveloppe, le garde refuse un débit, la session refuse une
syntaxe. La réponse le nomme — `550 5.7.1 … (DMARC)`, et non le `554` générique :
le pair n'a rien à corriger chez lui, et l'envoyer chercher la faute au mauvais
endroit ne sert personne. Éprouvé jusqu'au binaire : un message dont le `From:`
dit `banque.test` et dont rien ne s'aligne reçoit son 550 et n'est pas remis ;
le message aligné qui suit passe.

> **0.2.78 (2026-12-17) — un `From:` ambigu n'est plus jugé sur un autre domaine
> que celui affiché (revue de sécurité, défaut M1).** Sur
> `From: <victime@banque.test>pirate@attaquant.test>`, `sole_address` prenait le
> premier `<` et le dernier `>` : DMARC évaluait `attaquant.test` — qu'un
> attaquant peut signer et aligner —, pendant que l'`ENVELOPE` d'IMAP et le JSON
> des clients, qui s'arrêtaient au premier `>`, montraient `victime@banque.test`.
> Une seule fonction délimite désormais l'adresse pour les trois lecteurs
> (`address::delimiter_adresse`) ; elle REFUSE ce qu'elle ne sait pas délimiter
> sans ambiguïté — texte après le `>`, second chevron, `<` dans l'adresse, `>` ou
> `)` égarés, chevron, chaîne ou commentaire jamais fermés, deux arobases hors
> chaîne, groupe. L'affichage rend alors l'élément ENTIER comme adresse, sans
> nom. Un guillemet ou une contre-oblique dans le domaine font aussi refuser
> (`victime@ban"q"ue.test` : un client qui défait les guillemets montre
> `banque.test`, que DMARC n'aurait pas cherché), et l'`ENVELOPE` ne défait plus
> les guillemets de l'hôte.
>
> **Un refus n'est PAS une sortie de DMARC.** La première écriture de 0.2.78
> (`799ad9c5`) tenait tout refus pour un `From:` inutilisable, remis sans
> politique : des formes que la 0.2.77 jugeait sur `banque.test` et refusait
> sous `p=reject` — `Banque: victime@banque.test`, `Banque <victime@banque.test>
> x`, `victime@banque.test )` — passaient. Elle affirmait aussi que l'affichage
> ne montrait jamais nette une adresse que DMARC n'avait pas jugée, ce qui était
> faux : `amis: victime@banque.test;`, `victime@banque.test, x@y.test`, un
> domaine plié ou suivi d'une U+00A0, deux champs `From:` s'affichent comme la
> banque (revue du 2026-12-17). Désormais, le vérificateur (`ams-loop-tokio`,
> `dmarc.rs`) juge CHAQUE domaine qu'il lit dans les champs `From:`, selon les
> règles exactes ci-dessous, et retient le résultat le plus sévère — un seul
> `p=reject` désigné suffit à refuser, comme §6.6.1 de RFC 7489 le prévoit pour
> plusieurs auteurs. **Cela change aussi le sort d'un `From:` honnête à
> plusieurs auteurs** (`joe@example.com, marie@example.net`, ou deux champs
> `From:`) : jusqu'à 0.2.77 il était remis sans politique ; il est désormais
> refusé si l'un des domaines publie `p=reject` et que rien ne s'aligne sur lui
> — sans quoi ajouter un second auteur suffisait à sortir de `p=reject`. Un
> essai différentiel vérifie, forme par forme, que rien n'est jugé plus
> clémentement qu'en 0.2.77 (`tests/dmarc_from_ambigu.rs`).
>
> **La valeur entière, et non les adresses qu'on en découpe** (seconde revue,
> sur `751381d9`). La deuxième écriture lisait les adresses que
> `named_addresses` rend ; or celui-ci saute le nom d'un groupe, et
> `Banque <victime@banque.test>:x@attaquant.test;` était jugé sur
> `attaquant.test`, `Banque <victime@banque.test>:;` ne l'était sur rien. On lit
> désormais le domaine qui suit CHAQUE `@` ASCII — et chaque `＠` (U+FF20) —
> de la valeur, guillemets compris, sous trois formes : **dépliée** (CR et LF
> ôtés, blancs gardés : un blanc termine le domaine, et
> `"victime@banque.test Service client"` se lit `banque.test`) ; **sans
> blancs** (commentaires gardés : ce qu'un commentaire porte se lit, et
> `banque.\r\n test` se recolle) ; **sans commentaires** (`banque(x).test` se
> lit `banque.test`). Chaque forme est lue telle quelle — le domaine s'arrête
> au premier octet non ASCII — puis REPLIÉE : U+FF01 à U+FF5E ramenés à
> l'ASCII, U+3002 et U+FF61 à `.`, tout autre caractère non ASCII, tout octet
> qui n'est pas de l'UTF-8 valide et les contrôles ASCII ÔTÉS — sauf la
> tabulation, gardée comme le blanc
> (`victime@\u{200b}banque.test` et `victime@ｂａｎｑｕｅ.test` se lisent
> `banque.test`). Si la valeur porte un `=?`, sa forme DÉCODÉE (RFC 2047) se
> lit de la même façon : `=?utf-8?q?victime=40banque.test?=` se juge sur
> `banque.test`. Le domaine lu est fait de lettres, chiffres, `-`, `_` et `.`,
> guillemets et contre-obliques traversés, en minuscules, points de tête et de
> fin ôtés. Le prix, accepté : un nom d'affichage ou un commentaire qui
> portent une arobase font juger un domaine de plus — `"a@b"@d.test` fait
> juger `b`, `Jean <jean@d.test> (via liste@x.org)` fait juger `x.org` —, et
> un domaine plié fait aussi juger son début (`banque`). Un domaine de plus ne
> rend jamais plus clément.
>
> **L'adresse garde sa politique ; le reste est plafonné à `quarantine`**
> (troisième revue, sur `a496d5bb`). Un domaine lu dans l'ADRESSE — ce que
> `named_addresses` délimite (commentaires ôtés), ou l'intérieur d'un `<…>`
> hors chaîne citée et hors commentaire — est jugé sous sa politique entière.
> Un domaine lu SEULEMENT ailleurs (nom d'affichage, commentaire, nom de
> groupe sans `<…>`, mot encodé) voit un `p=reject` ramené à `quarantine` :
> `"'jean@yahoo.fr' via Liste" <liste@d.test>` est mis de côté, pas refusé,
> alors que `Jean <jean@yahoo.fr>` l'est. Les formes que la 0.2.77 jugeait sur
> la banque restent jugées sous `p=reject` — le différentiel l'exige : dans
> `Banque <victime@banque.test>:x@attaquant.test;`, la banque est dans un
> `<…>`. « Refusées » veut dire `policy = reject` désigné : le refus EFFECTIF
> (`550`) n'a lieu que si ce serveur oppose ses refus (`enforce`) ; en
> observation, rien n'est refusé. **En observation AVEC un dossier de
> quarantaine, un domaine plafonné va EN QUARANTAINE dès le déploiement**,
> puisque la quarantaine ne dépend pas d'`enforce` : les messages des listes
> qui écrivent `"'jean@yahoo.fr' via Liste" <liste@…>` y iront si `yahoo.fr`
> publie `p=reject` ou `p=quarantine` et que rien ne s'aligne sur lui.
>
> **L'en-tête se lit deux fois.** `Message::parse` refuse un LF nu, une ligne de
> plus de 998 octets, plus de 1024 champs, et la forme `obs-from` (`From :`,
> §4.5.1 de RFC 5322) — que des clients et des passerelles réels envoient. Une
> seconde lecture, TOLÉRANTE, retrouve leurs `From:` : toute ligne physique
> finit au LF, nu ou non ; une ligne qui commence par un blanc continue la
> précédente, et les lignes LOGIQUES sont recomposées avant de lire le nom
> (`From\r\n : …` se lit) ; le nom se compare sans casse et sans blancs de
> fin. Les domaines des deux lectures s'ajoutent. Ces messages sont donc jugés
> normalement. **Un en-tête de plus de 256 Kio, lui, n'est pas retrouvé** : le
> tampon qui le retient pour DKIM et DMARC est VIDÉ quand il déborde
> (`ENTETES_MAX`, `dkim.rs`), le vérificateur reçoit un en-tête vide, et le
> message est traité comme illisible (paragraphe suivant).
>
> **Fermé par défaut.** Un `From:` présent d'où AUCUN domaine ne se lit
> (`Banque`, `undisclosed-recipients:;`, `From:` vide), ou un en-tête que
> `Message::parse` refuse et où aucun domaine d'auteur ne se lit (dont l'en-tête
> vidé au-delà de 256 Kio), ne va plus dans la boîte de réception : la trace
> écrit `dmarc=permerror` sans `header.from`, et une QUARANTAINE est désignée.
> Si un dossier de quarantaine est configuré (`--dmarc-quarantine-folder`), le
> message y va — en observation aussi, puisque la quarantaine ne dépend pas
> d'`enforce`. Faute de dossier, il est REFUSÉ (`550`) si ce serveur oppose ses
> refus, et seulement en observation sans dossier il est remis, marqué. La
> quarantaine plutôt que le refus, parce que ces formes viennent aussi
> d'émetteurs honnêtes — un robot qui écrit `From: root`, une passerelle mal
> faite — et qu'un message mis de côté se retrouve, un message refusé non. Seul
> un message SANS champ `From:` (dans un en-tête lisible) reste remis sans
> politique, marqué `permerror` (décision du BDFL, 2026-12-17).
>
> **Les bornes.** Au plus 8 domaines distincts sont jugés (`DOMAINES_JUGES_MAX`),
> chacun par une ou deux questions `TXT` posées l'une après l'autre : seize au
> plus par message. La collecte S'ARRÊTE au neuvième domaine distinct : un
> `From:` de 187 Kio porteur de 46 656 domaines coûtait 5,7 s de calcul
> synchrone par message dans la boucle tokio (seconde revue, D1) ; il ne coûte
> plus qu'une lecture, linéaire, et un essai le vérifie en comptant les octets
> lus. Au-delà de la borne, le message reçoit `reject` désigné sans qu'aucun
> domaine soit jugé, et donc sans rapport agrégé ; en observation (`enforce`
> faux), rien n'est opposé : il est remis, marqué `permerror`. Quand plusieurs
> domaines sont jugés, le rapport agrégé ne part qu'au domaine RETENU — le plus
> sévère, et à égalité le premier lu.
>
> **Laissé au lot 2, et dit ici pour ne pas être oublié** :
> - la **route source** `<@relay.test:jean@d.test>` : la 0.2.77 la jugeait sur
>   `d.test`, `author_domain` la refuse désormais ; elle est jugée sur
>   `relay.test` et `d.test` par la règle ci-dessus. La lire comme §4.4 de RFC
>   5322 (obs-route, à ignorer) reste à faire ;
> - les **domaines EAI** (`jean@bücher.test`) : refusés par `author_domain` ;
>   le domaine lisible se lit `b` (arrêt au non-ASCII) et `bcher.test`
>   (traversée), qui ne publient rien. Aucune forme U-label n'est convertie en
>   A-label ;
> - `contient_sans_casse`, en O(n·m) : la recherche sans casse du `SEARCH` d'IMAP
>   n'est pas linéaire, comme `decode_encoded_words` ne l'était pas (M6) ;
> - **M2** : les mots encodés RFC 2047 en d'autres jeux que `us-ascii`, `utf-8`
>   et `iso-8859-1` (`windows-1252`, `iso-8859-15`, `utf-16be`…) sont recopiés
>   sans être décodés (`decode.rs`), et le domaine qu'un client y lirait ne se
>   lit pas ;
> - **m5** : la lecture repliée INVENTE des domaines à partir de l'EAI et des
>   homoglyphes (`bücher.test` donne `b` et `bcher.test`, `bаnque.test` en
>   cyrillique donne `bnque.test`) ; aucun n'est la banque, et cinq auteurs EAI
>   suffisent à atteindre `Trop` ;
> - `Sender:` et `Resent-From:` ne sont pas jugés quand `From:` est absent : le
>   message est remis sans politique ;
> - les **rebonds vers les listes** : en `enforce` et sans dossier de
>   quarantaine, un `From:` illisible venu d'une liste est refusé, et la liste
>   reçoit un rebond ;
> - un **mot encodé DANS l'adresse** (`<victime@=?utf-8?q?banque.test?=>`) :
>   sa forme décodée est lue comme hors de l'adresse, donc plafonnée ; elle
>   devrait compter comme adresse ;
> - des **chevrons dans un commentaire** (`(<victime@banque.test>)`) ne comptent
>   pas comme adresse ; ils le devraient peut-être, un client pouvant les
>   montrer ;
> - la **déduplication des parties lues** : une même partie est relue sous
>   chaque forme et dans les deux lectures de l'en-tête — jusqu'à 216 lectures
>   par octet mesurées, linéaires mais coûteuses ;
> - la **course de `main.rs`** que trahit `ams-server/tests/chiffrement.rs`
>   (`le_registre_de_reception_consigne_ou_refuse`) : le serveur annonce
>   « écoute sur » avant de créer le répertoire du registre de réception, et
>   l'essai, qui le rend inaccessible dès l'annonce, échoue parfois sous charge.
>
> **Même version, défaut M6** : `decode_encoded_words` relançait à chaque `=?` la
> recherche de `?=` jusqu'au bout de la valeur — `=?a?B?x` répété sur les 256 Kio
> d'un champ coûtait 2,8 s par lecture (mesuré en `release` sur un poste Linux, machine
> au repos), au `SEARCH` d'IMAP comme à l'affichage d'un nom. Le texte d'un mot
> encodé s'arrête maintenant au premier `?` ou au premier blanc (§2 de RFC 2047
> n'en admet aucun) : le coût est linéaire — de 1,6 à 2,3 ms sur la même entrée,
> sous une charge de 3 —, et un essai le vérifie en comptant les octets lus, non
> au chronomètre. Le résultat est identique sur toute entrée valide ; seul change
> un texte qui porte un `?` nu, comme `=?utf-8?Q?a?b?=`, désormais rendu tel quel
> (§6.3).

### La quarantaine, depuis le 2026-09-02

`p=quarantine` demande de traiter le message comme suspect. Il a maintenant un
endroit : `air-mail-admin config write --dmarc-quarantine-folder Junk` met ces
messages dans un dossier de ce nom, à la racine de chaque compte, créé à la
première remise qui en a besoin. C'est un dossier IMAP ordinaire, que tout client
montre sans rien connaître de DMARC.

**SANS L'OPTION, RIEN NE CHANGE** : le message va dans la boîte de réception, et
le rapport agrégé dit `none`. C'est la règle de tout le produit — l'absence de
valeur EST l'absence de service — et c'est aussi ce qui garde le rapport
véridique : la remise REND si elle a su mettre de côté, et c'est cette réponse-là
que le rapport écrit, jamais la demande du domaine.

ELLE NE DÉPEND PAS DE `--dmarc enforce`, et cette séparation est le cœur du
sujet. `enforce` gouverne le REFUS d'un `p=reject` — c'est-à-dire ce qui se PERD
si l'on se trompe, et c'est pourquoi on l'observe longtemps avant de l'opposer.
La quarantaine, elle, REMET : elle déplace, elle ne jette pas, et il n'y a rien à
découvrir avant de l'ouvrir. Le code porte les deux : `designated` dit ce que le
DOMAINE demande, `applies` ce que ce SERVEUR oppose, et le tirage de `pct=` est
fait une seule fois pour les deux — deux tirages feraient mettre de côté un
message qu'on n'aurait pas refusé.

Le message n'est pas RECOPIÉ dans le dossier. Le verdict n'existe qu'une fois le
corps entier lu — DKIM signe le corps, DMARC dépend de DKIM — et le fichier est
donc déjà écrit dans le `tmp/` de la boîte de réception quand on apprend qu'il
devait aller ailleurs. Le dossier l'ADOPTE : un `rename`, celui-là même que la
validation faisait déjà, et un UID pris chez lui. Celui que l'arrivée avait
réservé reste inutilisé — une boîte a le droit d'avoir des trous, et son
filigrane les couvre.

UN SEUL `Maildir` PAR RÉPERTOIRE, DANS TOUT LE PROCESSUS. Ce n'est pas un cache
d'optimisation, c'est une correction : chaque `Maildir` numérote ce qu'il remet à
partir d'un compteur qui lui est propre, et deux instances ouvertes sur le même
répertoire serviraient le même UID à deux messages différents. La boîte de
réception l'évitait déjà, en n'existant qu'à un endroit ; les dossiers vivaient
dans le service IMAP, jusqu'à ce que la quarantaine ait besoin d'en ouvrir un.
Ils vivent maintenant dans le même registre, IMAP compris.

### `Authentication-Results`, depuis le 2026-09-02

> **0.2.80 (2026-12-20) — une adresse, et non un nom de compte.** Cet encadré prime sur ce
> que la suite en dit autrement.
>
> - **Une soumission porte `auth=pass smtp.auth=<adresse>`** (RFC 8601 §2.7.4) : l'adresse
>   du `From:`, quand elle appartient au compte qui s'est authentifié, dans la graphie de sa
>   configuration. Envoyée au nom d'un autre compte (délégation), elle porte `auth=pass`
>   seul ; de même si l'adresse demanderait des guillemets, ou si le message n'a pas de ligne
>   vide. Le compte est toujours au registre (`deposant`).
> - **L'API écrit `none`** : `auth=` ne parle que d'une authentification SMTP. Ce qu'elle
>   remet à une boîte d'ici est désormais signé en DKIM, comme une soumission SMTP. Les avis
>   de non-remise et de retard portent `none` aussi.
> - **Le nôtre est toujours écrit, et toujours le premier.** Une valeur venue du message qui
>   ne peut pas s'écrire (un `d=` qui porte un blanc, une parenthèse…) se laisse, et sa
>   méthode se rapporte sans elle ; un `pass` qui ne dirait plus pour qui ne s'écrit pas. Si
>   l'en-tête ne peut pas se poser, le message n'est pas remis, et le pair reçoit un `451`.
> - **Une soumission n'apporte pas ses propres `Authentication-Results`** : ils sont retirés,
>   comme son `Bcc:` et son `Resent-Bcc:`. Le courrier ENTRANT garde les siens, sous le nôtre.
> - **Le remplissage est un commentaire de points**, plié à 78 colonnes, et non plus un pli
>   d'espaces : §3.2.2 de RFC 5322 interdit une ligne faite seulement de blancs. La
>   `DKIM-Signature:` garde sa taille naturelle ; le commentaire occupe tout le reste.
> - **Ce qui ne porte pas le nôtre** : ce qu'un utilisateur range lui-même (`APPEND`
>   d'IMAP, copie dans « Envoyés », brouillon rangé).

Un verdict que personne ne voit ne protège personne. En IMAP, un dossier de
quarantaine se voit ; en POP3, où il n'y a qu'une boîte, **rien** ne se voyait :
le message arrivait, et ce qu'on en avait pensé restait dans le journal du
serveur.

Chaque message qui arrive porte donc maintenant un champ `Authentication-Results`
(RFC 8601), écrit EN TÊTE, avec ce que SPF, DKIM et DMARC ont donné. Quand rien
n'a été vérifié, §2.2 prévoit le mot `none`, et c'est celui-là qu'on écrit : un
en-tête absent laisserait croire qu'un autre, fabriqué par le pair, vient de
nous.

ON ÉCRIT LE VERDICT, JAMAIS CE QU'ON EN A FAIT. `dmarc=fail` sur un message non
aligné, même en observation, même quand rien n'est opposé. Confondre les deux
ferait un en-tête qui ment à celui qui le lit.

**LA PLACE EST RÉSERVÉE, PUIS REMPLIE.** Le verdict arrive après que le message a
été diffusé sur le disque. Rassembler le message pour l'écrire ensuite dans le
bon ordre coûterait sa taille en mémoire par connexion, ce que C3 interdit ; le
recopier coûterait une seconde écriture disque par message. On réserve donc 1 024
octets d'espaces en tête du fichier `tmp/`, et on les écrase d'un `pwrite` une
fois les verdicts connus. Le remplissage est un pli RFC 5322 §3.2.2 : le champ
reste UN champ valable, du premier octet au dernier. Les signatures DKIM qui ne
tiennent pas dans cette place sont abandonnées — SPF et DMARC, eux, tiennent
toujours, leurs domaines étant bornés à 253 octets.

ÉCART ASSUMÉ AVEC §7.1 DE RFC 8601 : nous ne SUPPRIMONS pas les
`Authentication-Results` que le message portait déjà en arrivant. Un pair peut
donc en fabriquer un qui nous nomme. Ce que la RFC veut empêcher — qu'un lecteur
prenne un champ étranger pour le nôtre — est atténué autrement : **le nôtre est
toujours le premier**, puisqu'il est écrit dans une place réservée avant le
premier octet du pair, et un lecteur qui prend le premier prend le bon. Supprimer
les autres demanderait de réécrire le bloc d'en-têtes du pair, c'est-à-dire de
récrire le message que sa propre signature DKIM couvre.

### Les rapports agrégés, depuis le 2026-08-29

Sans rapports, un domaine durcit sa politique à l'aveugle : il découvre ses
propres prestataires oubliés en même temps que ses correspondants découvrent que
son courrier ne passe plus. C'est la raison pour laquelle tant de domaines
restent à `p=none` pour toujours. Les rapports agrégés (§7.2) sont maintenant
**comptés, composés, nommés, compressés et déposés**.

Un rapport est un DÉNOMBREMENT, jamais une copie : on n'y met aucun message,
seulement combien il en est venu de telle adresse et ce qu'on en a conclu. Deux
messages qui se ressemblent — même source, même conclusion, mêmes identifiants —
ne font qu'une ligne, et c'est ce qui garantit qu'un rapport ne dit jamais rien
d'un message en particulier.

ON RAPPORTE CE QU'ON A FAIT, JAMAIS CE QUI ÉTAIT DEMANDÉ. Un message que
`p=quarantine` visait et que ce serveur a remis se rapporte `none`, parce que
c'est la vérité. Écrire `quarantine` ferait croire à un domaine qu'il est protégé
là où il ne l'est pas, et c'est le seul mensonge qu'un rapport ne peut pas se
permettre.

### SANS LE CONTRÔLE DE §7.1, DMARC EST UN AMPLIFICATEUR

Un enregistrement DMARC est public, et personne ne vérifie qui le publie pour son
propre domaine. Rien n'empêche donc quiconque d'écrire, sous un domaine qu'il
détient, `rua=mailto:victime@banque.test`, puis d'émettre en masse du courrier
prétendant venir de là : chaque receveur du monde qui applique DMARC compose
alors un rapport et l'envoie — à la victime. Le coût est payé par des tiers de
bonne foi, et le volume est multiplié par le nombre de receveurs. Une attaque par
réflexion, montée avec un seul enregistrement DNS.

La parade tient en une phrase : *quand la destination n'est pas dans le domaine
qui l'a demandée, c'est à la DESTINATION de dire qu'elle accepte*. Elle le fait
en publiant `<domaine-demandeur>._report._dmarc.<sa-zone>` — un nom que
l'attaquant ne peut pas écrire, puisqu'il est chez la victime. Ce serveur le
vérifie une fois par période et par domaine, et **une panne de résolution ne vaut
pas un consentement**.

La comparaison se fait sur les domaines eux-mêmes, pas sur leurs domaines
organisationnels : se tromper dans le sens strict coûte une interrogation DNS ;
se tromper dans l'autre autorise un envoi que personne n'a accepté.

### La remise des rapports, depuis le 2026-08-29

Les rapports sont désormais **composés, déposés, puis remis** — et les deux
derniers gestes sont séparés par un dossier. Ce n'est pas une commodité : c'est
ce qui fait qu'un rapport composé survit à un redémarrage, à une panne de réseau,
à un serveur d'en face qui ne répond pas ce jour-là.

CE QUI EST REMIS EST RETIRÉ, ET CE QU'ON REFUSE AUSSI. Un `5yz` retire le
rapport : insister remplirait le dossier de messages que personne ne veut, et
harcèlerait un serveur qui a dit non. Un refus temporaire, lui, laisse le fichier
en place — c'est tout l'intérêt de l'avoir écrit sur un disque. Et **un rapport
de plus de sept jours s'efface** : sans cette borne, un domaine injoignable ferait
croître le dossier sans fin, et l'on réessaierait des années durant d'envoyer le
compte d'une journée que plus personne ne peut exploiter.

REMETTRE NE SE DÉCIDE PAS À LA PLACE DE CELUI QUI EXPLOITE LA MACHINE. Le défaut
dépose et n'envoie rien ; `--dmarc-send` remet. Émettre du courrier vers des
tiers en son nom est une décision, et elle se prend une fois, explicitement.

Le message qui porte un rapport est un `multipart/mixed` : un texte d'explication
et le XML gzippé en base64. Il est composé par `ams-mime`, qui a gagné pour
l'occasion **un troisième base64** — celui-ci replie en `CRLF` seul, là où celui
de DKIM replie en `CRLF` suivi d'une espace, parce qu'un corps MIME n'est pas un
en-tête et que l'espace de continuation ferait partie des données. Trois usages,
trois règles de pliage, trois analyseurs : les partager ferait qu'un jour, en
corrigeant l'un, on casserait les deux autres.

Le texte d'explication est **en anglais**, et c'est délibéré : ce message part
vers des systèmes et des opérateurs du monde entier, dont la seule langue commune
est celle-là — et le composeur n'admet que de l'ASCII, ce qui exclut d'écrire un
français correct.

### Les rapports d'échec, depuis le 2026-08-29

`ruf=` est servi (RFC 6591, sur RFC 5965), et c'est la partie de DMARC qu'il faut
approcher avec le plus de précautions.

UN RAPPORT AGRÉGÉ EST UN DÉNOMBREMENT ; UN RAPPORT D'ÉCHEC PORTE LE COURRIER DE
QUELQU'UN. Le premier ne dit rien d'un message en particulier ; le second dit
tout d'un message précis — d'où il vient, ce qu'il prétendait être, ce qu'on en a
fait — et il part chez le domaine qu'on rapporte, c'est-à-dire, quand cela
compte, **chez celui qui usurpe**. Ce qu'on y met, on le lui donne. C'est une des
raisons pour lesquelles tant de receveurs n'en envoient aucun.

Trois décisions découlent de là, et elles sont prises dans le code plutôt que
laissées à un réglage.

**On ne recopie pas le corps.** La partie jointe est un `text/rfc822-headers`
(RFC 6522 §4), pas un `message/rfc822`. Le corps d'un message est ce qu'une
personne a écrit ; il n'apprend rien sur une authentification.

**ON NE RECOPIE MÊME PAS TOUS LES EN-TÊTES.** `ams_mime::EXPOSES` est une liste
BLANCHE, et le reste tombe : ce qui reste sert à comprendre un échec
d'authentification — ce que le message prétendait être, et les traces de ce qu'on
a vérifié — ce qui tombe parle de tiers (`To`, `Cc`) ou de nos machines (chaque
`Received` décrit un chemin interne que personne n'a demandé à publier). Une
liste noire aurait été plus douce et se serait trompée : le jour où un en-tête
nouveau porte une donnée personnelle, une liste noire le laisse passer, une liste
blanche l'arrête sans qu'on ait rien à faire. Le champ `Original-Rcpt-To` de la
RFC 6591 §3.2 n'est pas écrit non plus : dire à celui qui usurpe QUI a reçu son
message serait lui livrer ce qu'il cherchait.

Le `Subject:`, lui, y est. Le rapport part chez le domaine du `From:` : si le
message est légitime et mal configuré, ce sujet est le sien ; s'il est usurpé, ce
sujet est celui de l'attaquant. Dans les deux cas il n'appartient pas à celui qui
a reçu le message — et il est ce qui permet à un domaine de reconnaître son
propre flux.

**SANS PLAFOND, UNE USURPATION EN MASSE DEVIENT UN DÉLUGE.** Un rapport d'échec
part par message : quelqu'un qui usurpe un domaine cent mille fois nous ferait
écrire cent mille messages à ce domaine, qui n'a rien demandé de tel et qui en
subirait les conséquences à notre place (RFC 6591 §5). Cent par période et par
domaine : assez pour comprendre un flux mal configuré, trop peu pour nuire.

`fo=` dit quand un rapport est dû, et son défaut est le plus étroit : sans lui,
un domaine n'en reçoit que si RIEN n'a réussi. Les quatre demandes se cumulent
(`fo=1:d:s`), et `d` comme `s` regardent le mécanisme lui-même, alignement mis à
part — une signature fausse sur un message par ailleurs aligné se rapporte, et
c'est tout leur intérêt. Une valeur qu'on ne comprend pas fait ÉCARTER
l'enregistrement : un domaine qui demande autre chose que `0`, `1`, `d` ou `s` ne
demande pas « ce qui était prévu par défaut ».

Et, comme pour les agrégés, une destination externe doit avoir consenti (§7.1)
avant de recevoir quoi que ce soit. Le défaut, enfin, n'en compose aucun :
`--dmarc-failure-reports` le demande.

## IMAP : le découpage, depuis le 2026-08-29

IMAP N'EST PAS UN PROTOCOLE DE LIGNES, et c'est ce qui le rend délicat. SMTP et
POP3 se lisent ligne par ligne : un `CRLF`, une commande. IMAP non — une commande
peut porter un LITTÉRAL, `{42}` suivi d'un `CRLF` puis de quarante-deux octets
bruts qui peuvent contenir tout ce qu'on veut, `CRLF` compris, et la commande
continue après. Chercher le premier `CRLF` pour découper cela, c'est offrir à un
client de faire lire n'importe quoi comme une commande.

Ce découpage est donc la première chose écrite, avant tout vocabulaire d'argument
— un serveur IMAP qui découpe mal est un serveur qu'on fait lire ce qu'on veut,
**avant toute authentification**.

### Deux formes de littéral, et une seule est sûre par construction

`{42}` est synchronisant : le client attend un `+` du serveur, qui peut donc
refuser avant de rien lire. `{42+}` (RFC 7888) ne l'est pas — les octets suivent
immédiatement, et le serveur n'a aucun moyen de dire non. C'est pourquoi la
RFC 9051 §6.3.11 les borne à quatre kibioctets, et pourquoi **cette borne-là
n'est pas la nôtre à choisir** : toutes les autres bornes de ce module sont
décidées ici, et les noms de champ ne prétendent pas le contraire — la RFC 9051
n'en donne qu'une, les 8192 octets d'une ligne (§4).

### L'accolade se cherche en dehors des guillemets

`a001 LOGIN "toto{5}" x` ne porte aucun littéral : l'accolade y est dans une
chaîne. La chercher sans suivre les guillemets — et sans traiter le guillemet
échappé — laisserait le client choisir où l'on découpe.

### LE TAG EST RECOPIÉ DANS LA RÉPONSE

IMAP entrelace les commandes ; c'est le tag qui dit à quelle commande une réponse
répond, et le serveur le recopie verbatim (§7). Un `CRLF` dedans écrirait une
réponse entière de la main du client ; un `*` en ferait une réponse non
sollicitée ; un `+` une demande de continuation, à laquelle le client répondrait
par des octets que le serveur lirait comme une commande. Ce ne sont pas des cas
particuliers : ce sont les trois formes que prend une réponse IMAP. La grammaire
de la RFC les exclut déjà du tag, et ce module l'applique à la lettre plutôt que
de faire confiance.

Le tag est aussi borné à trente-deux octets — il est recopié, donc un tag de deux
kibioctets ferait une réponse de deux kibioctets pour un client qui n'a rien
demandé de tel.

### Les arguments, sous leurs trois écritures

Un argument IMAP est un atome, une chaîne ou un littéral, et le client choisit. Un
serveur qui n'en lit que deux refuse du courrier légitime ; un serveur qui les
confond laisse le client décider de ce qu'il lit. La valeur ne se rend pas par
emprunt — `"a\"b"` vaut trois octets là où la source en porte cinq — et s'écrit
donc dans le tampon de l'appelant.

Un détail trouvé par un test avant que le fuzz n'ait à le chercher : **une faute
arrête la lecture**. Aucune des trois écritures ne sait où reprendre après ce
qu'elle n'a pas compris, et rendre la faute sans avancer faisait un itérateur qui
la répétait sans fin — un appelant qui collectait n'en voyait jamais la fin.

### La session, depuis le 2026-08-29

Quatre états (§3), et c'est l'état qui décide de tout. `SELECT` avant
authentification est une commande parfaitement FORMÉE : c'est l'état qui la
refuse, pas la grammaire.

UN MOT DE PASSE NE TRAVERSE PAS UNE CONNEXION EN CLAIR. `LOGIN` et `AUTHENTICATE
PLAIN` sont tous deux refusés hors chiffrement, avec le `[PRIVACYREQUIRED]` que
la RFC 9051 prévoit — annoncer `LOGINDISABLED` sans refuser laisserait un client
mal écrit envoyer le mot de passe quand même.

De cet invariant découle une simplification qui se lit dans le code : on ne peut
pas être authentifié sans être chiffré, donc `STARTTLS` n'a pas à vérifier
l'état. Une comparaison de plus serait une garde qu'aucune entrée ne peut faire
céder — et le fuzz éprouve l'invariant lui-même, sur des suites de commandes
arbitraires.

`STARTTLS` efface tout ce qui précède (§6.2.1) : ce qui a été dit en clair a pu
être dit par quelqu'un d'autre.

QUAND LE TAG EST ILLISIBLE, LA RÉPONSE EST NON SOLLICITÉE. Une réponse conclut la
commande que son tag désigne ; si le tag lui-même est irrecevable, il n'y a rien à
désigner — et le recopier pour le dire serait précisément l'injection que sa
validation ferme.

### Ce qui n'y est pas

**Les boîtes.** `SELECT`, `LIST`, `FETCH` et les autres sont reconnus, leur état
est vérifié, et la session répond `NO [UNAVAILABLE]` — `NO` et non `BAD`, parce
que la commande est correcte et permise et que c'est ce serveur qui ne la sert
pas. Les servir demande un magasin qui porte des UID stables et des marques
persistantes, ce que Maildir ne fait pas seul et ce à quoi `ams-index` existe.
`APPEND` demandera en plus un chemin qui écoule au fil de l'eau, comme le `DATA`
de SMTP : la borne d'un littéral est de soixante-quatre kibioctets, ce qui suffit
à un nom de boîte ou à une recherche, et pas à un message.

### La boucle, depuis le 2026-08-29

Le port 143 écoute (`--listen-imap`). Le pilote ne sait du protocole que trois
choses : qu'une commande ne se découpe pas au premier `CRLF`, qu'une réponse
s'écrit telle quelle, et que la session lui dit quoi faire ensuite.

LE TAMPON GRANDIT, ET IL EST BORNÉ PAR LA GRAMMAIRE. Les pilotes SMTP et POP3
lisent dans un tampon de taille fixe : une ligne y tient ou n'y tient pas. La
longueur d'une commande IMAP, elle, n'est connue qu'en la lisant. Ce qui empêche
le tampon de croître sans fin n'est donc pas une taille choisie dans le pilote,
mais les bornes du découpage — refusées **avant** que le moindre octet ne soit
lu. C'est la raison pour laquelle la borne d'un littéral est passée d'un
mébioctet à soixante-quatre kibioctets : ce que la grammaire admet, une connexion
doit pouvoir le retenir.

UNE COMMANDE INDÉCODABLE FERME LA CONNEXION. Quand la syntaxe est fautive, on ne
sait plus où la commande se termine ; reprendre la lecture laisserait le client
choisir ce qu'on lira comme une commande. Un tag illisible, lui, ne ferme rien :
la commande était lisible, c'est son tag qui ne l'était pas.

Après `STARTTLS`, le tampon est vidé lui aussi : ce qui restait à lire a été
envoyé en clair, donc peut-être par quelqu'un d'autre, et le traiter après la
poignée de main reviendrait à lui faire confiance.

Éprouvé jusqu'au binaire : bannière avec `LOGINDISABLED`, `LOGIN` refusé en
clair, `STARTTLS`, capacités qui deviennent `AUTH=PLAIN`, `LOGIN` par littéral
synchronisant avec sa demande de continuation, `LOGOUT`.

## Les boîtes IMAP, depuis le 2026-08-29

`SELECT`, `EXAMINE`, `CLOSE`, `UNSELECT`, `LIST`, `STATUS`, `FETCH` et `UID
FETCH` servent maintenant la boîte du compte. Une par compte, nommée `INBOX` — le
nom que la RFC 9051 §5.1 réserve pour cela.

> **CETTE ENTRÉE A ÉTÉ DÉPASSÉE LE JOUR MÊME.** `CREATE` est arrivé dans une
> tranche ultérieure du 2026-08-29 — son entrée s'intitule d'ailleurs « là où un
> nom de client DEVIENT UN CHEMIN » —, et un nom de boîte devient bel et bien un
> répertoire Maildir++ depuis. Mesuré le 2026-09-06 :
>
> ```
> maildir/jean/.Archive
> maildir/jean/.Travail
> maildir/jean/.Travail.Sous
> ```
>
> Ce qui suit décrit donc l'état d'un serveur qui n'avait qu'`INBOX`. La règle de
> fond, elle, n'a pas changé : un nom de client ne se concatène jamais tel quel à
> un chemin, il est VÉRIFIÉ puis transcrit — voir `mailbox_name_is_safe` et
> l'entrée sur l'UTF-7 modifié.
>
> **C'est la deuxième entrée de ce registre dont la prémisse est morte quelques
> heures après sa rédaction, et dont la conclusion restait juste.** On ne la
> réécrit pas : on dit qu'elle a été dépassée, et par quoi.

AUCUN CHEMIN N'EST CONSTRUIT À PARTIR D'UN NOM DE BOÎTE. Le nom vient du client.
`INBOX` est comparé à une constante, et la boîte qu'il désigne est celle que la
table des comptes a déjà ouverte au démarrage. Un nom qui n'est pas `INBOX`
n'ouvre rien : il ne devient jamais un morceau de chemin, et il n'y a donc aucune
traversée de répertoire à empêcher.

UN MESSAGE NE PASSE JAMAIS PAR LA SESSION (C1, C3). `FETCH` peut demander dix
mégaoctets ; les retenir pour les écrire ensuite donnerait au client le droit de
choisir combien de mémoire le serveur consomme. La session rend un *intervalle* —
« le message 3, de l'octet 0 à l'octet 4 812 » — et le pilote l'écoule par
tranches, en lisant par la boîte ouverte. ON A ANNONCÉ UNE LONGUEUR, ET ON LA
TIENT : si le magasin s'arrête plus tôt, le manque est comblé plutôt que de
désynchroniser un client qui compte les octets qu'on lui a promis.

LE COÛT D'UN `FETCH` EST BORNÉ DES DEUX CÔTÉS. Un ensemble de séquences ne rend
pas plus de `max_sequence_items` intervalles, une liste pas plus de
`max_fetch_items` éléments, et la boîte a un nombre fini de messages : le produit
que le client peut faire faire au serveur est donc borné avant toute lecture. La
lecture, elle, appartient à la BOÎTE OUVERTE et non au magasin — la demander au
magasin l'obligerait à retrouver le message à chaque tranche de quelques
kibioctets, c'est-à-dire à relire le répertoire, et un `FETCH 1:* BODY[]` sur dix
mille messages y deviendrait quadratique à la demande du client.

LA CONCLUSION ÉTIQUETÉE EST LE DERNIER MORCEAU. §7 veut que les réponses non
sollicitées précèdent la conclusion de leur commande. La rendre d'avance
obligeait le pilote à la retenir et à l'écrire après les données — un ordre
qu'aucun type ne lui rappelait. Il l'a inversé, et **c'est l'essai contre le vrai
binaire qui l'a montré**, pas les tests : ceux-ci lisaient les octets dans le
bon ordre parce qu'ils les lisaient tous d'un coup.

DEUX LECTURES D'UN MÊME ENSEMBLE DOIVENT S'ACCORDER. `contains` répond « ce
message est-il demandé ? » (chemin `UID FETCH`), `ranges` énumère lesquels le
sont (chemin de l'émission). Se contredire rendrait un message à qui ne l'a pas
demandé. Une cible de fuzz les confronte : quinze millions d'entrées, aucune
divergence. Les surprises de la §9 y sont — `*` vaut le dernier message, un
intervalle n'est pas ordonné (`25:*` sur trois messages vaut `3:25`), et sur une
boîte vide `1:*` ne rend rien plutôt que le message zéro.

IMAP NE VERROUILLE PAS, PARCE QU'IL N'ÉCRIT PAS. POP3 prend le verrou exclusif de
la boîte : il efface, et la RFC 1939 §3 le lui demande. Une session IMAP dure des
heures ; le même verrou interdirait toute relève POP3 pendant ces heures, et
s'interdirait à lui-même — `STATUS INBOX` sur une boîte déjà sélectionnée se
heurtait à son propre verrou et répondait qu'elle n'existe pas, ce que l'essai
contre le binaire a montré aussi. IMAP relève donc sans verrouiller, ce pour quoi
Maildir est fait : un message est un fichier qui ne change plus une fois déposé.
Ce qu'on accepte en échange est un message effacé en cours de session — cas qu'il
fallait tenir de toute façon, puisque rien n'empêchait sa disparition entre
l'annonce de sa taille et son écriture.

`[READ-WRITE]` EST UNE PROMESSE, ET C'EST LE MAGASIN QUI LA TIENT. Tant que rien
ne s'écrit — ni `STORE`, ni `APPEND`, ni `EXPUNGE` — `SELECT` répond
`[READ-ONLY]`, avec `PERMANENTFLAGS ()`. Une session qui affirmerait la
modifiabilité qu'elle ne peut pas connaître ferait une promesse que le client ne
verrait démentie qu'en essayant.

Ce qui n'était alors pas servi — une PARTIE désignée, `BODY[1]` et
`BODY[1.MIME]` — l'est depuis.

Éprouvé jusqu'au binaire, contre un vrai Maildir rempli par SMTP : `LIST`,
`SELECT INBOX` et ses sept réponses, `STATUS` sur la boîte sélectionnée,
`FETCH 1:* (UID FLAGS RFC822.SIZE INTERNALDATE)`, `FETCH 1 BODY.PEEK[]` dont les
octets sont ceux du fichier, `BODY.PEEK[HEADER]`, `UID FETCH 2 BODY.PEEK[TEXT]
<4.6>`, `CLOSE`, et un `FETCH` refusé une fois la boîte refermée.

## `STORE` : écrire dans un Maildir, depuis le 2026-08-29

Dans un Maildir, LES DRAPEAUX VIVENT DANS LE NOM DU FICHIER : les écrire, c'est
renommer. Trois questions qu'aucun protocole ne tranche, et qui se tranchent ici.

ON N'ÉCRIT PAS CE QU'ON CROIT SAVOIR, ON ÉCRIT CE QU'ON VIENT DE LIRE. Les
drapeaux sont relus dans le nom du fichier à l'instant du renommage, et non dans
l'instantané pris à l'ouverture. Deux `+FLAGS` concurrents se composent alors, au
lieu que le second efface ce que le premier venait de poser. Un `FLAGS` nu écrase
— mais c'est ce que le client a demandé : `+`/`-` fusionnent, `FLAGS` remplace.

LE NOM QU'ON LIT DOIT ÊTRE CELUI QUI EXISTE. Quand le renommage échoue, le
message a bougé : on le retrouve par son UID — le seul identifiant qui survive à
un changement de drapeaux — et l'on recommence, trois fois au plus. Trois échecs
de suite ne sont plus une course, c'est un autre programme qui remue la boîte, et
insister ne ferait que l'accompagner.

**Le piège n'était pas là où on l'attendait.** C'est le raccourci « rien à
écrire » qui mordait : il concluait à partir d'un nom disparu, et répondait `OK`
sans avoir rien écrit. Un `STORE` qui ment sur ce qu'il a fait est pire qu'un
`STORE` qui échoue. Le raccourci vérifie maintenant que le fichier est là, et le
défaut a été trouvé en renommant un message sous les pieds du binaire — aucun
test unitaire ne l'aurait vu, faute de système de fichiers.

`P` N'EST PAS DANS LE VOCABULAIRE D'IMAP, DONC IMAP NE PEUT PAS LE RETIRER.
Maildir a six lettres, IMAP cinq drapeaux, et `P` (*passed*) n'a pas
d'équivalent. Un `FLAGS (\Seen)` demande « exactement `\Seen` » dans le
vocabulaire du client, qui ne sait pas dire `P` : le lui faire effacer serait lui
prêter une intention qu'il ne pouvait pas former.

UN DRAPEAU INCONNU EST REFUSÉ : un client à qui l'on répond `OK` croit son
étiquette posée, et ne la reverra jamais.

UNE SEULE VÉRITÉ SUR CE QUI S'ÉCRIT. La boîte énumère les drapeaux qu'elle sait
faire survivre ; `PERMANENTFLAGS` les cite, `SELECT` répond `[READ-ONLY]` quand
il n'y en a aucun, et `STORE` refuse ce qui n'y figure pas. Une seconde méthode
« est-elle modifiable ? » aurait fini par ne plus dire la même chose.

CE QUI SE PERD, ET CE QUI NE SE PERD PAS. Deux sessions qui marquent le même
message ne s'effacent pas l'une l'autre — vérifié sur le binaire, deux connexions
IMAP simultanées, `+FLAGS (\Seen)` d'un côté et `+FLAGS (\Flagged)` de l'autre :
le fichier porte les deux lettres. En revanche une session ne VOIT pas ce qu'une
autre vient de poser : son instantané fixe les rangs et les noms pour toute la
sélection, et le relire à chaque `FETCH` coûterait un parcours de répertoire par
commande. Elle le verra à la prochaine sélection. C'est une limite, elle est dite,
et elle ne fait perdre aucune marque — seulement du retard à en rendre compte.

`STORE` emprunte la machine d'émission de `FETCH` : §6.4.6 veut qu'un `STORE` non
silencieux rende une réponse `FETCH` par message modifié — mêmes réponses, même
ordre, même ensemble. Les écrire deux fois aurait fait deux codes qui divergent.
Et l'implicite `\Seen` d'un `BODY[…]` sans `PEEK` (§6.4.5) est devenu un `STORE`
comme un autre, ce qui a retiré une méthode au lieu d'en ajouter une.

Éprouvé jusqu'au binaire, contre un vrai Maildir : les trois verbes, `.SILENT`,
`UID STORE`, le refus de `\Deleted`, la survie des drapeaux d'une session à
l'autre, la lecture du corps après renommage, un message renommé sous nos pieds
(deux fois, avec et sans changement à écrire), et un message effacé pendant la
commande — qui ne la fait pas échouer.

## `EXPUNGE` : effacer pour de bon, depuis le 2026-08-29

`\Deleted` n'est plus refusé, parce que quelque chose l'honore enfin. `EXPUNGE`
efface les messages qui le portent, `UID EXPUNGE` s'en tient à l'ensemble qu'on
lui nomme (§6.4.9), et `CLOSE` efface en refermant (§6.4.2) — là où `UNSELECT`
referme sans rien effacer, ce pour quoi il existe.

CHAQUE `* n EXPUNGE` RENUMÉROTE CE QUI SUIT (§7.5.1). Effacer les messages 1 et 3
d'une boîte de trois ne s'annonce pas « 1 puis 3 » mais « 1 puis 2 » : après le
premier, l'ancien troisième est devenu le deuxième. Un serveur qui annoncerait
les rangs d'origine ferait effacer au client un message qu'il voulait garder.

ON N'EFFACE PAS SUR UNE CROYANCE PÉRIMÉE. La session demande d'effacer ce que son
instantané dit marqué ; le magasin relit les lettres dans le nom du fichier à
l'instant d'effacer, et REFUSE si la marque n'y est plus. Le refus ne s'annonce
pas : annoncer un effacement qui n'a pas eu lieu ferait perdre au client le fil
des numéros. La dissymétrie est voulue — un courrier perdu ne se retrouve pas,
un courrier qui survit une session de trop s'efface au prochain `EXPUNGE`.

`NotFound` NE VEUT PAS DIRE « DÉJÀ PARTI ». Dans un Maildir, un message
introuvable sous son nom a le plus souvent changé de nom : quelqu'un a écrit ses
drapeaux. **Le prendre pour une disparition faisait oublier de la boîte un
message bien vivant** — et pire, le déclarait « effacé » sur la foi de lettres
lues dans un nom qui n'existait plus. On le retrouve par son UID, et l'on
recommence, trois fois au plus. Trouvé sur le binaire, en retirant une marque
sous ses pieds ; les tests unitaires ne pouvaient pas le voir, faute de système
de fichiers.

UNE BOUCLE QUI N'AVANCE PAS REMPLIT LA MÉMOIRE (C3, C7). L'effacement n'avance
pas le rang courant : ce qui suivait descend à sa place, et il faut l'examiner à
son tour. Le tour ne se termine donc que parce que la boîte rétrécit — ce que la
session ne peut pas vérifier. Elle ne compte pas dessus : elle n'efface jamais
plus de messages que la boîte n'en portait, et `CLOSE` porte la même borne. Ce
n'est pas de la prudence abstraite : un itérateur qui ne consommait pas son
entrée a déjà tué cette machine, 6 Gio en quelques secondes. La cible
`fuzz_ams_session_imap` en fait désormais une propriété — l'émission doit
CONCLURE, et une boîte d'épreuve qui rétrécit vraiment lui donne de quoi tourner.

Éprouvé jusqu'au binaire, contre un vrai Maildir : la renumérotation (les
fichiers 1 et 3 partent, les UID 2 et 4 restent), un `UID EXPUNGE` qui ne touche
que son ensemble, une marque retirée sous nos pieds qui fait survivre le message,
un message effacé par ailleurs qui s'annonce quand même effacé, `CLOSE` qui
efface sans rien annoncer, et `EXAMINE` puis `EXPUNGE` qui répond
`NO [CANNOT] Mailbox is read-only`.

## `SEARCH` : un arbre sans allocation, depuis le 2026-08-29

IMAP4rev2 A REMPLACÉ `* SEARCH` PAR `* ESEARCH` (§7.3.4). La réponse
`* SEARCH 2 4 5 6 7` de rev1 a disparu ; rev2 rend
`* ESEARCH (TAG "a001") ALL 2,4:7`, où les résultats sont un ENSEMBLE et non une
liste. Ce serveur n'annonce que `IMAP4rev2` : rendre l'ancienne forme à un client
qui a lu l'annonce serait le tromper.

ON COMPRIME EN AVANÇANT, SANS RIEN RETENIR. Savoir si le résultat suivant
prolonge le précédent tient dans deux entiers — la plage ouverte. Tout retenir
pour comprimer à la fin demanderait une mémoire que le client choisirait.

C'EST LA SEULE RÉPONSE QUI NE TIENNE PAS FORCÉMENT DANS UN MORCEAU. Une ligne
`ESEARCH` peut dépasser le tampon : elle se découpe, et le découpage ne change
pas ce que le client lit — éprouvé sur toutes les tailles de un à soixante-quatre
octets. Chaque morceau s'écrit d'un seul geste : composé dans un tampon fixe par
des routines qui ne peuvent pas échouer, puis poussé une fois. Découvrir le
manque de place au milieu d'une plage laisserait un résultat à moitié écrit, que
le client lirait comme un résultat faux. Et un tampon qui suffit à l'en-tête sans
suffire à la première plage le DIT, au lieu de rendre indéfiniment du vide — ce
qui serait une boucle sans fin chez l'appelant, née d'un tampon chez nous.

UN ARBRE SANS ALLOCATION, ET SANS CYCLE POSSIBLE (C1, C3). `NOT`, `OR` et les
parenthèses font de `SEARCH` une expression. Les nœuds vivent dans un tableau de
soixante-quatre places et se désignent par leur indice — et **un nœud ne
référence que des indices strictement inférieurs**, parce qu'un enfant est rangé
avant son parent. Ce n'est pas une convention qu'on espère tenir : c'est la seule
façon dont le tableau se remplit, et elle rend le cycle impossible. L'évaluation
descend donc toujours, et se termine sans compteur de tours. L'imbrication est
bornée à huit : sans quoi `NOT NOT NOT …` ferait descendre l'analyseur aussi
profond que le client le demande, et la pile n'est pas extensible.

Deux gardes inatteignables ont été retirées plutôt que couvertes : l'accès au
tableau de nœuds est devenu un PARCOURS TOTAL — soixante-quatre comparaisons
bornées, comme « vingt chiffres majorent tout `u64` » ailleurs — et l'indice des
nœuds est un `u16`, ce qui a fait disparaître une conversion qui ne pouvait pas
échouer.

CE QUI EST CHERCHÉ, ET CE QUI EST REFUSÉ. Tout ce qui se décide avec ce que la
boîte sait déjà : `ALL`, les cinq drapeaux et leurs formes `UN…`, `LARGER`,
`SMALLER`, `BEFORE`/`ON`/`SINCE`, `UID <ensemble>`, un ensemble de rangs, et
leurs combinaisons. RIEN qui demande de lire le message — `BODY`, `TEXT`,
`SUBJECT`, `FROM`, `HEADER` sont reconnus et REFUSÉS, parce qu'un
`SEARCH SUBJECT "facture"` répondant « aucun résultat » serait un mensonge exact.
Le jeu de caractères se lit et se refuse de même : chercher dans un encodage
qu'on ignore ferait rendre n'importe quoi, et `NO [BADCHARSET]` est le code que
la RFC prévoit.

Éprouvé jusqu'au binaire, contre un vrai Maildir : `ALL`, `LARGER`, `SMALLER`,
`UNSEEN`/`SEEN`, `NOT`, `OR`, les parenthèses, les trois formes de date, `UID
SEARCH`, la compression (`1,3:4` et `1:2,4`), une recherche sans résultat qui
omet `ALL`, trente-quatre messages dont un sur deux marqué — seize plages sur UNE
ligne — et les deux refus.

## `COPY` : tout ou rien, depuis le 2026-08-29

`COPY` et `UID COPY` copient dans la boîte nommée. `INBOX` est la seule qui
existe, donc la seule destination possible ; toute autre reçoit `NO [TRYCREATE]`,
le code qui apprend au client qu'un `CREATE` suivi du même `COPY` marcherait.

> **CETTE PHRASE A CESSÉ D'ÊTRE VRAIE LE JOUR MÊME.** `CREATE` est arrivé dans
> une tranche ultérieure du 2026-08-29 (voir plus bas), et toute boîte existante
> est depuis une destination valable. Le `NO [TRYCREATE]` ne vise plus que les
> boîtes ABSENTES. Mesuré le 2026-09-06, et corrigé dans le `README` — qui
> portait la même phrase, au présent, pendant huit jours.
>
> On ne réécrit pas l'entrée : elle dit ce qui était vrai quand elle a été
> écrite. On dit qu'elle a été dépassée, ce qu'aucune relecture n'aurait fait
> toute seule.

§6.4.7 : UN `COPY` N'EST PAS PARTIELLEMENT RÉUSSI. « If the server can't copy all
the messages, it should restore the destination mailbox to its state before the
COPY and return a tagged error. » Ce qui a été copié avant l'échec est donc
défait. Défaire ne demande rien à retenir : les UID attribués se suivent, donc ce
qu'il faut retirer est une plage — et l'on ne retire QUE cette plage, dont
personne d'autre ne détient les UID.

`COPYUID` DIT OÙ, OU NE DIT RIEN. L'ensemble de destination tient toujours en une
plage, puisque les UID sont attribués en croissant. Celui de source est ce que le
client a désigné, trous compris : sa longueur est choisie par le client. On
l'accumule dans un tampon borné, et s'il déborde on OMET `COPYUID` entièrement —
un ensemble tronqué désignerait d'autres messages que ceux qu'on a copiés, ce qui
est pire que de ne rien dire. C'est un `SHOULD` de la RFC, et un `SHOULD` tenu à
moitié ne vaut rien.

COPIER, C'EST DÉPOSER UN MESSAGE NEUF, avec la danse que Maildir impose et que la
remise SMTP connaît déjà : écrire dans `tmp/`, synchroniser, renommer. Les
drapeaux d'origine sont préservés en UN SEUL renommage — déposer puis renommer
laisserait la copie visible sans eux, et un client qui regarderait à cet instant
la croirait non lue. La date d'arrivée est celle de la copie : la reculer
demanderait une dépendance pour un `utimensat`, et §6.4.7 n'en fait qu'un
souhait. C'est dit ici plutôt que tu.

CE QU'ON PARCOURT NE DOIT PAS GRANDIR SOUS NOS PIEDS. Copier dans la boîte
ouverte l'agrandit ; relire le nombre de messages à chaque tour ferait de
`COPY 1:* INBOX` une boucle que le client n'aurait qu'à demander. Le nombre est
arrêté d'avance, comme pour `EXPUNGE`.

Éprouvé jusqu'au binaire, contre un vrai Maildir : `COPYUID` avec la validité de
la destination, des copies dont l'empreinte SHA-256 est celle de l'original, les
drapeaux préservés (`:2,FS` recopié, et le message sans drapeau resté dans
`new/`), `NO [TRYCREATE]` pour une boîte inconnue, et surtout **un message rendu
illisible en cours de commande** : la copie du précédent a bien été défaite, et
aucun UID neuf n'est resté.

## `MOVE` : copier puis retirer, depuis le 2026-08-29

§6.4.8 IMPOSE L'ORDRE DES RÉPONSES : d'abord `* OK [COPYUID …]`, non sollicité,
qui dit où les messages sont allés ; puis les `* n EXPUNGE` ; enfin la
conclusion. Le premier voyage comme réponse du tour et les autres comme morceaux
d'émission — c'est exactement l'ordre où l'appelant les écrit, sans qu'il ait
rien à se rappeler. Un premier essai les avait mis dans l'autre sens, et c'est
l'aide de test qui mentait : elle ajoutait la réponse du tour à la FIN, là où la
boucle l'écrit en tête. Corrigée, elle dit maintenant ce que le fil dit.

ON RETIRE PAR UID, MÊME QUAND LE CLIENT A DÉSIGNÉ DES RANGS. Retirer renumérote :
un ensemble de rangs cesserait de désigner ce qu'il désignait dès le premier
retrait. Les sources sont traduites en UID pendant la copie, et si cette
traduction ne tient pas dans ce qu'on sait nommer, le déplacement est REFUSÉ et
les copies défaites — retirer au hasard serait perdre du courrier.

RETIRER N'EST PAS EFFACER. `EXPUNGE` relit la marque `\Deleted` dans le nom du
fichier avant d'effacer ; `MOVE` n'a aucune marque à relire, puisqu'il retire un
message qu'il vient de copier sur ordre exprès. Le magasin porte donc deux
opérations distinctes, et le dit : les confondre ferait ou bien un `MOVE` qui ne
déplace rien, ou bien un `EXPUNGE` qui efface ce qu'on ne lui a pas demandé.

SI LA LIGNE `COPYUID` NE TIENT PAS, ELLE EST OMISE, et le déplacement a lieu
quand même. C'est un `SHOULD` ; échouer là laisserait les copies faites et les
retraits à faire, ce qui est bien pire que de ne pas dire où les messages sont
allés.

`si_selectionne` a disparu : plus aucune commande n'y menait, toutes les
commandes de boîte étant servies. Une fonction que rien n'appelle est une
affirmation que rien ne vérifie.

Éprouvé jusqu'au binaire, contre un vrai Maildir : le `COPYUID` non sollicité
avant deux `* 1 EXPUNGE` — le second vaut « 1 » parce que le premier a
renuméroté —, les UID d'origine disparus et les copies présentes, les drapeaux
préservés, `NO [TRYCREATE]` pour une destination inconnue, et **un message rendu
illisible en cours de commande** : rien n'a été retiré, et aucune copie n'est
restée.

## Les ensembles de numéros : 4096 octets, depuis le 2026-12-25 (0.2.85)

LA BORNE VALAIT 1024 OCTETS, ET SON COMMENTAIRE LA CONTREDISAIT. `SEQUENCE_TEXT_MAX`
(`ams-session`) est la longueur d'un ensemble que la session retient pour le
parcourir après avoir rendu la main. Elle valait 1024, sous un commentaire qui
disait « mille intervalles en font quelques milliers ». Air Courrier synchronise
par lots de cinq cents UID clairsemés — trois à quatre kibioctets — et recevait
`NO [CANNOT] Sequence set is too long` en boucle.

**4096, DÉCISION DE THIERRY DU 2026-12-25, RÉVISABLE.** RFC 9051 §4 recommande
d'accepter des lignes de commande d'au moins 8192 octets ; 4096 en est la moitié.
Ce que la borne coûte est la place retenue : deux tableaux de cette taille vivent
dans chaque session, l'émission en cours et le résultat `SAVE`. La session pèse
8 664 octets avec une borne de 1024 et 14 808 avec 4096 (mesuré par `size_of`) : six
kibioctets de plus par connexion IMAP, soit 1,5 Mio pour les 256 connexions du
plafond par défaut. Ces octets vivent dans la tâche de la connexion, au tas ;
sur la pile, un `MOVE` pose au plus quelques dizaines de kibioctets, loin des
deux mébioctets d'un fil de `tokio`.

LA CHAÎNE A ÉTÉ SUIVIE JUSQU'AU BOUT, et une seule borne coupait avant :

- **le découpeur de lignes** (`ams-proto-imap`, `max_line_octets`) admet 8192
  octets : une commande qui porte un ensemble de 4096 octets atteint la session.
  Une assertion à la compilation exige désormais que l'écart reste d'au moins un
  kibioctet ;
- **la boucle** (`ams-loop-tokio`) accumule sous la même borne de ligne, lit par
  morceaux de 4096 octets sans conséquence sur la longueur, et répond dans un
  tampon de `2 × max_response_octets + 64` octets, assez pour un `COPYUID` de
  quatre kibioctets ;
- **la source d'un `COPYUID`** (`COPYUID_SOURCE_MAX`) valait 192 octets. Pour un
  `COPY`, son débordement ne fait qu'omettre `COPYUID` ; pour un `MOVE`, qui
  retire ce qu'il a copié EN LE NOMMANT par cet ensemble, il le faisait refuser
  (`[CANNOT] Move set is too fragmented`) dès une trentaine d'UID clairsemés.
  Elle vaut désormais `SEQUENCE_TEXT_MAX` — la place où le `MOVE` la recopie,
  ce qui interdit à cette recopie de tronquer — et se mesure à l'octet près au
  lieu de réserver vingt-deux octets avant chaque plage.

Le NOMBRE d'éléments reste borné par `max_sequence_items` (1024). Un ensemble de
4096 octets fait d'éléments de deux octets (`1,1,1,…`) en compte 2048, et se
refuse donc comme mal formé (`BAD`) avant que la longueur ne soit examinée ;
c'est cette borne-là qui fait le coût d'un parcours, et elle n'a pas bougé.

UN `COPY` OU UN `MOVE` TROP LONG ÉTAIT TRONQUÉ, ET NON REFUSÉ. `FETCH`, `STORE` et
`UID EXPUNGE` vérifiaient la longueur ; `COPY` et `MOVE` recopiaient l'ensemble
dans la place retenue en coupant ce qui dépassait. `…,12345` devenait `…,12` :
on copiait un message que personne n'avait désigné — et `MOVE` le retirait de la
boîte source. Les deux répondent désormais `NO [CANNOT] Sequence set is too long`,
comme les autres.

LE PARCOURS NE RELIT PLUS L'ENSEMBLE À CHAQUE MESSAGE. La session parcourt la
boîte et demande, pour chaque message, si l'ensemble le désigne ; chaque question
relisait le texte entier, et un `FETCH` le revalidait en plus à chaque message
rendu. Avec quatre fois plus de texte, mesuré sur ce Mac en construction
optimisée, sur cent mille messages et huit cents UID isolés (3905 octets) :
925 ms pour un `UID FETCH`, 1,9 s pour un `UID MOVE`, passés sans rendre la main
au moteur. `SequenceSet::contains_until` répond pour toute une plage — un
intervalle entier, ou le trou jusqu'au suivant —, et la session (`Memoire`) ne
relit l'ensemble qu'aux frontières. Même mesure : 32 ms pour l'`UID FETCH`,
150 ms pour l'`UID MOVE`. La réponse reste exacte si les clefs ne croissent pas :
une clef hors de la plage retenue fait relire, rien de plus. `SEARCH` n'en
profite pas : une expression n'est pas un ensemble, et chaque message lui est
confronté entier.

Éprouvé : 4096 octets acceptés et 4097 refusés sur `FETCH`, `UID FETCH`,
`UID STORE`, `UID COPY`, `UID MOVE`, `UID EXPUNGE` et `UID SEARCH UID` ; le même
couple à travers une vraie socket, découpeur compris ; le pire cas sur cinq
commandes dans une boîte de cinquante mille messages, sous une borne de temps ;
`contains_until` confronté à `contains` sur tous les numéros d'une plage, et par
une propriété de `fuzz_ams_imap_fetch`.

## `APPEND` : un message qui ne séjourne nulle part, depuis le 2026-08-29

C'EST LA SEULE COMMANDE DONT UN ARGUMENT EST UN MESSAGE. Toutes les autres
tiennent dans ce qu'une connexion peut retenir ; celle-ci porte ce que le client
veut, et la retenir lui donnerait le droit de choisir combien de mémoire le
serveur consomme. Elle se lit en deux temps : la grammaire lit ce qui précède le
littéral, et le message s'écoule vers le magasin au fil de l'eau — exactement
comme le `DATA` de SMTP, et par la même danse Maildir.

`APPEND` NE PASSE DONC PAS PAR LE DÉCOUPAGE ORDINAIRE (C1, C3). Le pilote
reconnaît sa première ligne AVANT de découper, parce que découper voudrait dire
accumuler. Ce qui n'est pas de cette forme — un `APPEND` sans littéral, ou dont
le nom de boîte EST un littéral, ce qui est légal — retombe sur le chemin
ordinaire, qui le refuse en le disant : écouler ce littéral-là écrirait un nom de
boîte dans le courrier.

ON REFUSE AVANT D'INVITER. Un littéral synchronisant attend une invitation ; la
donner puis refuser ferait attendre le serveur pour des octets que le client
n'enverra jamais. **Le défaut a existé** : un test d'intégration a mis cinq
minutes au lieu d'une seconde, et c'est ce délai qui l'a montré. Une boîte
inconnue, une session non authentifiée, un message plus gros que la borne se
disent maintenant sans qu'un octet n'ait été lu. Un littéral NON synchronisant,
lui, part sans prévenir : ses octets arrivent quoi qu'on réponde, on les lit et
on les jette.

DEUX BORNES, ET CE NE SONT PAS LES MÊMES. `max_literal_octets` dit ce qu'une
connexion RETIENT ; `max_append_octets` dit ce qu'un MESSAGE pèse, et le serveur
lui donne la borne SMTP — un message qu'on refuserait de recevoir par un chemin
n'a pas de raison de passer par l'autre.

RIEN N'EST VISIBLE TANT QUE LE DÉPÔT N'EST PAS VALIDÉ, et un message tronqué ne
se dépose pas : si le pair raccroche au milieu, le dépôt est abandonné. Valider
ce qu'on a reçu déposerait du courrier que personne n'a envoyé.

LA DATE DEMANDÉE EST HONORÉE. §6.3.12 permet au client de donner la date-heure du
message ; `std::fs::File::set_times` la pose sur le fichier encore dans `tmp/`,
avant le renommage — donc avant que quiconque puisse le voir, et sans dépendance.
`INTERNALDATE` la relit à l'identique : lire ce qu'on écrit est la moindre des
cohérences, et c'est éprouvé dans les deux sens.

MESURÉ SUR LE BINAIRE, puisque c'est la question que cette commande pose : un
dépôt de neuf mébioctets ne coûte RIEN en mémoire résidente — quatre-vingts
dépôts laissent le serveur à 51,7 Mio, et la centaine de kibioctets qui s'ajoute
au fil des connexions est de la rétention d'allocateur, pas une fuite. Le message
ne séjourne nulle part : ni dans la session, ni dans le tampon du pilote.

## `CREATE` : là où un nom de client devient un chemin, depuis le 2026-08-29

Ce dépôt pouvait écrire en toutes lettres qu'AUCUN CHEMIN N'ÉTAIT CONSTRUIT À
PARTIR D'UN NOM DE BOÎTE : `INBOX` se comparait à une constante. `CREATE` met fin
à cette tranquillité, et la remplace par des règles qu'on peut lire.

ON REFUSE, ON NE TRANSFORME PAS. La RFC autorise beaucoup plus que ce serveur
n'accepte : de l'UTF-8, des points, des caractères qu'un système de fichiers lit
mal. Un nom qu'on ne saurait pas transcrire sans risque est refusé, jamais
adapté — rendre au client un nom qui n'est pas celui qu'il a demandé lui ferait
chercher longtemps, et transformer, c'est ouvrir la porte à ce qu'on ne voit pas.
Les règles tiennent en un endroit, `ams-proto-imap` : non vide et borné, découpé
sur `/` sans composant vide, profondeur bornée, AUCUN POINT — ce qui ferme `..` —
et de l'ASCII imprimable sans `\`, `%`, `*`, `"` ni `:`. L'espace est admis :
« Sent Messages » est un nom de dossier des plus ordinaires.

LA RÈGLE EST VÉRIFIÉE DEUX FOIS, par la session puis par le magasin. Non par
défiance de la première, mais parce que c'est le magasin qui touche le système de
fichiers : une vérification faite ailleurs est une vérification qu'on ne voit pas
en lisant l'endroit qui en dépend, et celle-ci survivra à un appelant qui
l'oublierait.

UN SEUL NIVEAU DE RÉPERTOIRES SUR LE DISQUE. `Archives/2026` devient
`.Archives.2026` dans la racine du compte, à la façon de Maildir++ : le chemin
n'a donc jamais plus d'un morceau venu du client. `fuzz_ams_imap_fetch` en fait
une propriété, vérifiée sur la TRANSCRIPTION elle-même — pas de séparateur, pas
de `..`, pas d'octet de contrôle — sur des noms arbitraires.

ON N'OUVRE QUE CE QUI EXISTE. `Maildir::open` crée l'arborescence qu'on lui
nomme : l'appeler sans regarder ferait de chaque `SELECT` sur une faute de frappe
une boîte de plus. Seul `CREATE` crée.

CRÉER `A/B/C` CRÉE AUSSI `A` ET `A/B` (§6.3.4) : en Maildir++ les parents sont
des répertoires frères, et les omettre ferait montrer par `LIST` une fille sans
sa mère.

LES NOMS SE CITENT DANS LES RÉPONSES, toujours plutôt que seulement quand c'est
nécessaire : ne citer que les noms qui en ont besoin demanderait une condition de
plus, qu'il faudrait avoir juste à chaque endroit.

Un cache borné par ce qui existe : ouvrir un Maildir relit son index et le
réécrit ; le refaire à chaque `LIST` coûterait un parcours de répertoire par
commande. Le cache ne grandit que d'une entrée par dossier RÉELLEMENT créé — un
client ne peut donc pas le faire enfler en nommant des boîtes au hasard.

Éprouvé jusqu'au binaire : `CREATE Archives`, puis `Archives/2026/Janvier` qui
crée bien ses deux parents, `"Sent Messages"` avec son espace, `LIST` qui les
rend tous cités, `STATUS` et `SELECT` qui les ouvrent, un `APPEND` dans un
dossier — et six noms dangereux (`../autrecompte`, `a/../../etc`, `Sent.2026`,
`/absolu`, un `%`) refusés sans qu'aucun répertoire n'apparaisse hors de la
racine du compte.

## `DELETE` : ce qui s'en va et ce qui reste, depuis le 2026-08-29

§6.3.5 : UNE BOÎTE QUI A DES FILLES NE DISPARAÎT PAS. Son courrier s'en va, son
NOM demeure, et il se marque `\Noselect`. Effacer le nom romprait la hiérarchie :
ses filles existeraient sans que personne puisse les atteindre.

SUR LE DISQUE, CELA SE DIT SANS MARQUEUR. Le répertoire reste, ses trois
sous-répertoires Maildir s'en vont : un nom sans `cur/` est `\Noselect`, et il le
reste tant qu'un `CREATE` ne le refait pas — ce que §6.3.4 autorise expressément.
C'est la même règle qui empêche `Maildir::open` de ressusciter une boîte effacée,
puisqu'il recrée ce qui manque : on n'ouvre que ce qui a un `cur/`.

L'INDEX PART AVEC LE COURRIER, et une boîte recréée reçoit une `UIDVALIDITY`
neuve. Le piège est la résolution de l'horloge : effacer puis recréer dans la
même seconde rendait la MÊME validité avec des UID repartis de un, et un client
qui a gardé ses UID aurait montré à son porteur des messages qui ne sont pas ceux
qu'il désigne — ce que §5.3.1 interdit précisément. `fresh_uid_validity` porte
donc un compteur : deux appels ne rendent jamais la même valeur, et l'horloge ne
sert qu'à faire avancer plus vite.

`INBOX` NE S'EFFACE PAS : c'est le seul endroit où le courrier arrive, et un
client qui la perdrait ne recevrait plus rien. La session le dit, le magasin le
redit — c'est lui qui ferait disparaître des fichiers.

ON NE GARDE PAS OUVERTE UNE BOÎTE QU'ON VIENT D'EFFACER. La session en tient un
instantané, des chemins, un état : tout cela désigne ce qui n'est plus. Le client
se retrouve authentifié sans sélection.

Éprouvé jusqu'au binaire : une boîte sans fille dont le répertoire disparaît, une
boîte avec fille dont le nom demeure marqué `\Noselect` — sa fille restant
ouvrable —, un `SELECT` sur le nom vidé refusé, un `CREATE` qui le rend ouvrable
de nouveau, `INBOX` refusée, et une boîte effacée puis recréée dans la même
seconde dont la validité a bien changé.

## `RENAME` : deux règles qu'on manque facilement, depuis le 2026-08-29

§6.3.6 : LES FILLES SUIVENT. Renommer `Vieux` renomme aussi `Vieux/2026` : les
laisser derrière ferait des boîtes dont le chemin ne mène plus nulle part. On
rassemble d'abord tout ce qui bouge, on vérifie que RIEN n'est déjà pris, puis on
renomme — et si l'un échoue, on défait les précédents. Un renommage à moitié
réussi laisserait la mère sous un nom et ses filles sous l'autre, ce qu'aucun
client ne saurait démêler.

§6.3.6 : RENOMMER `INBOX` LA VIDE SANS LA FAIRE DISPARAÎTRE. Son courrier s'en va
vers le nouveau nom ; elle reste. Les messages se déplacent par `rename` dans le
même système de fichiers : ils ne passent jamais par la mémoire, et n'existent à
aucun instant en deux exemplaires.

ET SON INDEX RESTE. C'est le détail qui coûte cher si on le manque — et je l'ai
manqué d'abord : l'index porte le prochain UID à servir, et la validité d'`INBOX`
NE CHANGE PAS en la renommant. Le retirer ferait repartir les UID de un après un
redémarrage, sous la même validité, c'est-à-dire réattribuer des numéros déjà
donnés — ce que §2.3.1.1 interdit. Un index qui compte des messages partis n'est
pas un problème : le parcours dit ce qui EST, l'index seulement ce qui A ÉTÉ, et
`reconcile` les confronte dans cet ordre.

Le même essai a montré un second défaut, plus ancien : `UIDNEXT` se calculait sur
l'INSTANTANÉ — le dernier message plus un — et redescendait donc dès qu'un
message était effacé. §2.3.1.1 veut qu'il ne recule jamais ; il se demande
désormais au compteur du Maildir, qui est le seul à le savoir.

Éprouvé jusqu'au binaire : `Vieux` et ses deux filles renommés d'un coup,
`INBOX` renommée dont les deux messages se retrouvent dans la destination pendant
qu'elle reste ouvrable et vide, son compteur d'UID intact, et `UIDNEXT` qui ne
recule pas après un effacement total.

## `ENVELOPE` : le message dit de lui-même, depuis le 2026-08-29

Un client qui affiche une liste de messages ne veut pas les messages : il veut
dix champs par message. `ENVELOPE` (§7.5.2) les lui donne sans qu'il ait à lire
quoi que ce soit.

**ON NE DÉCODE RIEN.** L'enveloppe porte le TEXTE DE L'EN-TÊTE, tel quel : un
`Subject:` en mots encodés (`=?utf-8?B?…?=`) se recopie encodé, et c'est au
client de le lire. Décoder ici lui rendrait autre chose que ce que le message
porte, et lui ôterait le moyen de le vérifier. Ce qui s'en va est la SYNTAXE de
la RFC 5322, pas le texte : les guillemets d'un nom cité et ses échappements, les
commentaires — traversés, jamais recopiés —, et les routes source, que la RFC
5322 a retirées et qu'`adl` rend donc toujours `NIL`. Les défauts de §7.5.2 sont
tenus : un `Sender:` ou un `Reply-To:` absent — ou vide — prend la valeur de
`From:`.

**UNE CHAÎNE NE PORTE PAS DE FIN DE LIGNE**, et c'est la propriété qui compte. Le
pliage disparaît partout, y compris à l'intérieur d'un nom cité — le cas qu'on
oublie, et celui que le fuzz a trouvé alors que les essais unitaires, écrits
pourtant en visant le pliage, ne l'avaient pas vu. Une chaîne IMAP qui porterait un `CR` ou un `LF`
ferait lire au client la fin de la réponse au milieu d'un nom, puis la suite du
dialogue comme du protocole : ce n'est pas une laideur d'affichage, c'est une
désynchronisation. Le pli s'EFFACE au lieu de devenir un blanc — celui qui suit
un `CRLF` appartient déjà à la chaîne, et le compter deux fois écarterait les
deux mots d'un espace de trop. Un nom qui n'est qu'un pli ne vaut rien : `NIL`,
et non `""`. Le contrôle qui précède l'écriture doit dire ce que la plume écrira,
sans quoi il ouvrirait des guillemets que rien ne viendrait remplir.

D'où la cible `fuzz_ams_mime_envelope` : ce qui part sur le fil est bien formé —
dix champs, parenthèses équilibrées, aucune fin de ligne dans une chaîne, et un
tampon trop court le dit au lieu d'écrire une enveloppe à moitié. 2 468 400
exécutions après le correctif, sans panne.

**L'ENVELOPPE NE SÉJOURNE PAS DANS LA SESSION** (C1), comme aucun message n'y
séjourne : elle se compose dans le tampon de l'appelant et s'écoule par morceaux.
Un défaut latent est tombé en l'écrivant : `FETCH 1 (BODY[] UID)` émettait
`BODY[] {100}` puis ` UID 1`, PUIS les cent octets — les données d'un élément
arrivaient après l'élément suivant, et aucun client n'aurait pu les recoller. La
session compte désormais les éléments déjà écrits et reprend où elle s'était
arrêtée, au lieu de rouvrir la ligne à chaque morceau.

Là où la composition échoue — en-tête illisible, enveloppe plus grande que son
tampon —, le serveur rend `(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)` plutôt que
rien : une enveloppe vide est une réponse, une enveloppe absente couperait la
réponse au milieu d'un élément.

Éprouvé jusqu'au binaire, sur un message déposé par `APPEND` portant un nom cité
à virgule, un groupe, un commentaire, un `Reply-To:` et un sujet en mots encodés :
le sujet reste encodé, `"Dupont, Jean"` survit, `Sender` reprend `From`, le groupe
s'ouvre et se referme, le commentaire tombe, et `In-Reply-To` est `NIL` quand
`Message-Id` est rendu verbatim.

## `BODYSTRUCTURE` : l'arbre du message, depuis le 2026-08-30

Un client qui affiche une liste de pièces jointes ne veut pas les pièces
jointes : il veut leur nom, leur type et leur taille, pour chaque partie et pour
chaque partie emboîtée. C'est ce que `BODYSTRUCTURE` (§7.5.2) lui donne.

**LE MESSAGE NE SÉJOURNE PAS, LA DESCRIPTION SEULE RESTE** (C1, C3). Une
enveloppe se lit dans l'en-tête ; une structure se lit dans TOUT le message,
parce que ce sont les frontières de la RFC 2046 qui la dessinent et qu'elles sont
semées d'un bout à l'autre. Retenir le message pour les trouver reviendrait à
réserver ce que l'expéditeur a choisi d'écrire — exactement ce que C3 interdit.
Le balayeur se fait donc POUSSER les octets, par morceaux, et ne retient qu'un
état borné : au plus soixante-quatre parties, huit niveaux d'emboîtement, une
arène d'en-têtes de seize kibioctets et une fenêtre de lecture de soixante-quatre.
Un message d'un gibioctet et un message de mille octets coûtent la même mémoire.

**LE DÉCOUPAGE NE CHANGE PAS LE RÉSULTAT**, et c'est la propriété que
`fuzz_ams_mime_structure` éprouve. Les morceaux ont la taille du tampon de celui
qui lit — une taille que le message ne choisit pas, et que rien ne garantit
stable. Une frontière tombant à cheval sur deux morceaux ne doit pas se voir.
C'est la même propriété que pour la phase de données de SMTP, et pour la même
raison : deux lecteurs qui découpent différemment doivent conclure pareil, faute
de quoi ce qu'un client voit dépend de la mémoire du serveur. 540 822 exécutions,
sans panne.

**RIEN DE CE QUI DÉBORDE NE FAIT ÉCHOUER.** Une structure absente couperait la
réponse au milieu d'un élément, ce qui est pire qu'une structure incomplète : au
delà des bornes, on décrit ce qu'on a pu voir, dans une forme que la grammaire
admet toujours. Un `multipart` qu'on n'a pas su ouvrir — sans frontière, ou sans
place pour l'emboîter — est décrit en `application/octet-stream`, ce que MIME
prescrit pour une entité qu'on ne sait pas interpréter (RFC 2049 §2) et ce qu'un
client ne lira pas de travers : un type `MULTIPART` suivi d'une taille n'existe
pas dans la grammaire de §7.5.2. Un `multipart` sans fille reçoit un corps vide,
que §7.5.2 exige (`1*body`).

Trois détails que l'on manque, et que l'écriture a coûtés :

- **Le `CRLF` qui précède une frontière lui appartient** (RFC 2046 §5.1.1) : il
  quitte donc la TAILLE du corps. Mais il ne quitte pas son nombre de LIGNES —
  ce qu'il terminait reste une ligne, simplement une ligne sans fin. Retrancher
  les deux faisait disparaître la dernière ligne de chaque partie.
- **Une ligne d'en-tête n'est pas dans le corps qu'elle ouvre**, mais elle est
  dans celui de tout ce qui la contient. C'est ce qui fait qu'un `message/rfc822`
  compte les lignes du message entier, en-tête compris, comme §7.5.2 le veut.
- **Les parties ouvertes sont exactement ce qui contient la ligne** : une fille
  est créée après ce qui la porte, donc son rang est plus grand. L'ordre de la
  table dit l'emboîtement, et il n'y a aucune chaîne de parents à remonter sans
  se tromper.

Éprouvé jusqu'au binaire, sur un message déposé par `APPEND` portant un
`multipart/mixed` de trois parties dont un `multipart/alternative` de deux, une
pièce jointe en base64 avec son `Content-Id` et un nom de fichier à apostrophe,
et un `message/rfc822` : les tailles, les lignes, les paramètres, la disposition,
l'enveloppe du message porté et sa structure sont toutes rendues, et exactes.

## `BODY[1]` : rendre une partie, et rien qu'elle, depuis le 2026-08-30

Dire la structure ne suffisait pas : un client qui voulait une pièce jointe
téléchargeait tout le message. `BODY[1]`, `BODY[1.2]`, `BODY[1.MIME]`,
`BODY[3.HEADER]` et `BODY[3.TEXT]` rendent maintenant la partie désignée.

**LE BALAYEUR SAVAIT OÙ SONT LES FRONTIÈRES ; IL LUI MANQUAIT DE DIRE OÙ CHAQUE
PARTIE COMMENCE.** Chaque partie retient désormais le rang de son premier octet
d'en-tête — ce qui donne `BODY[1.MIME]` sans relire le message une seconde fois.
Deux erreurs de découpe sont tombées en l'écrivant, et **aucune n'était visible
dans la structure** : c'est en servant les octets qu'elles se voient.

- **Une partie commence APRÈS sa frontière, jamais avant.** Le rang qu'on avait
  sous la main était celui où s'arrête ce qui PRÉCÈDE, `CRLF` de frontière
  déduit : deux octets et une ligne trop tôt.
- **La dernière frontière d'un `multipart` ne le ferme pas.** Son contenu, c'est
  ce que son propre parent délimite : son délimiteur de fin et l'épilogue qui le
  suit en font partie. Le clore sur lui-même rendait un `BODY[1]` amputé de sa
  dernière frontière — une entité que le client n'aurait pas su relire.

**UN `message/rfc822` NE COMPTE PAS POUR UN NIVEAU** (§6.4.5) : `3.1` est la
première partie du message qu'il porte, et non une partie de lui. `HEADER` et
`TEXT` ne veulent rien dire ailleurs que sur un message encapsulé — c'est SON
en-tête et SON corps qu'ils désignent, pas ceux de la partie qui le porte.

**CE QUI N'EXISTE PAS N'EST PAS UNE FAUTE.** `BODY[9]` sur un message qui n'a pas
neuf parties vaut `NIL`, ce que §6.4.5 admet : un client qui demande une partie
vue dans une structure devenue périmée ne fait rien de mal, et faire échouer sa
commande entière le punirait de rien. En revanche `BODY[0]` ou `BODY[1..2]` sont
des fautes de syntaxe — les confondre ferait chercher au client une erreur là où
il n'y en a pas, ou l'inverse.

**UN INTERVALLE DE PARTIE PART DROIT DANS UNE LECTURE DE FICHIER**, et le chemin
qui le désigne vient du réseau. C3 : le fuzz éprouve donc qu'il ne sort jamais du
message. 317 620 exécutions, sans panne.

**DEUX CORPS DANS UNE MÊME COMMANDE S'ÉCOULENT ENFIN L'UN APRÈS L'AUTRE.**
C'était refusé — « en rendre deux demanderait d'entrelacer deux intervalles de
fichier dans une même réponse ». Depuis que la session compte les éléments déjà
écrits, elle reprend où elle s'était arrêtée : le refus n'avait plus de raison, et
il est retiré. C'est aussi ce qui rend vérifiable la règle qui veut que la portée
de la partie SUIVANTE se redemande au magasin — sans quoi la seconde recevrait
l'intervalle de la première.

Éprouvé jusqu'au binaire, sur un message à trois niveaux : `[1.1]` et `[1.2]` des
deux formes d'un `multipart/alternative`, `[2]` de la pièce jointe, `[2.MIME]` de
ses lignes d'en-tête, `[3.HEADER]`, `[3.TEXT]` et `[3.1]` du message encapsulé,
`[9]` qui vaut `NIL` sans empêcher l'`UID` qui suit, une demande partielle sur une
partie, et deux parties dans une même commande.

Ce qui n'était alors pas servi — `IDLE`, `SUBSCRIBE` — l'est depuis.

## Les mots-clefs, depuis le 2026-08-30

**CINQ, ET L'ENSEMBLE EST FERMÉ.** §2.3.2 n'oblige aucun serveur à servir un
mot-clef ; §E.15 en recommande cinq. Ce serveur sert ceux-là, et refuse le reste.

Le refus est la partie qui compte. Un serveur qui accepte un mot-clef qu'il ne
sait pas faire survivre répond `OK` à un client qui pose une étiquette, et cette
étiquette ne se reverra jamais. C'est le même raisonnement que pour un drapeau
système inconnu — et c'est aussi pourquoi `PERMANENTFLAGS` n'annonce pas `\*` :
`\*` promet qu'on accepte tout mot-clef nouveau, et cette promesse-là ne se
tient pas.

**MAILDIR LES PORTE DANS LE NOM DU FICHIER**, en minuscules, ce qui les fait
survivre comme les autres drapeaux — par un `rename()`, sans verrou et sans
réécrire le message. La correspondance des cinq lettres est écrite dans le code,
une fois pour toutes : la convention répandue la met dans un fichier annexe, qui
ne servirait ici qu'à rendre variable ce qui ne l'est pas, donc à la rendre
fausse le jour où il manque. Les minuscules suivent les majuscules dans l'ordre
ASCII, si bien que la règle d'ordre du format tient sans rien changer.

**`$NonJunk` N'EST PAS L'INVERSE DE `$Junk`** : les deux peuvent manquer, et cela
veut dire « personne n'a tranché ». Les traiter comme un seul drapeau perdrait
cette troisième réponse, qui est la plus fréquente.

Avec eux, **toute la grammaire de §9 est servie** : chaque commande, chaque
option de retour, chaque `search-key`, chaque `status-att`, chaque `fetch-att`.
Cette affirmation-là a été fausse deux fois avant d'être vraie, et ce qui l'a
rendue vraie n'est pas une liste de plus : c'est la confrontation à l'ABNF, mot
par mot.

**CE QUI RESTE, CE SONT DES `SHOULD`, ET ILS SE NOMMENT AUSSI.** §6.2.2
recommande d'offrir un mécanisme SASL qui ne transporte pas le mot de passe en
clair : **c'est tenu depuis le 2026-09-22**, `AUTH=SCRAM-SHA-256` étant annoncé
dès qu'un magasin de vérificateurs est posé, et `AUTH=SCRAM-SHA-256-PLUS` en
TLS 1.3. `PLAIN` reste offert derrière, pour les clients qui ne savent rien
d'autre, et toujours sous chiffrement seul. Les attributs de SPECIAL-USE — `\Drafts`, `\Sent`, `\Trash` —
ne sont pas rendus non plus : ils désignent des boîtes que le serveur DÉSIGNE, et
celui-ci n'en désigne aucune. Un `SHOULD` qu'on ne tient pas se dit ; ne pas le
dire est la seule faute.

## `SENTBEFORE` : la date écrite, depuis le 2026-08-30

**CE N'EST PAS LA MÊME DATE.** `BEFORE` compare la date d'ARRIVÉE, `SENTBEFORE`
celle que le message porte dans son champ `Date:` (§6.4.4). Un message écrit
lundi et reçu vendredi répond à l'une et pas à l'autre.

§6.4.4 dit « disregarding time and timezone », et c'est ce qui rend la lecture
simple : on ne lit qu'un JOUR. Cela écarte toute la zoologie des fuseaux
obsolètes de RFC 5322 §4.3, qu'il faudrait sinon interpréter pour un résultat
qu'on jetterait.

**LE LECTEUR DE LA RECHERCHE EST DEVENU UN TRAIT.** Il y a maintenant deux
questions — « ce champ porte-t-il ce texte ? » et « quel jour ce message a-t-il
été écrit ? » —, et une fermeture n'en porte qu'une ; deux fermetures feraient
deux paramètres que chaque appelant devrait accorder. Ce n'est pas non plus une
fonction générique : elle serait recopiée pour chaque magasin, et chaque copie
porterait des chemins qu'aucun appelant n'emprunte (C2).

**UN JOUR HORS DU MOIS N'EST PAS UNE DATE** : `31 Feb` se lirait sinon comme le
3 mars. **Un message sans `Date:` lisible ne correspond à aucun critère
`SENT…`** : on ne compare pas ce qui n'est pas là, et tenir l'absence pour
l'époque le ferait répondre à tous les `SENTBEFORE`.

Le fuzz éprouve que ce qu'on lit se réécrit et se relit pareil : on repasse par
l'écriture, qui est l'inverse, plutôt que par une table de correspondance.

## Les options de rev2, depuis le 2026-08-30

**`STATUS` REND CE QUI EST DEMANDÉ** (§7.3.3), dans l'ordre demandé, et compte
`UNSEEN`, `DELETED` et `SIZE` en parcourant la boîte — mais SEULEMENT si on les
demande : les trois autres sont des propriétés que la boîte connaît sans
regarder ses messages, et un client qui surveille répète cette commande.
`RECENT` est refusé plutôt que rendu à zéro : rev2 l'a retiré avec le drapeau
qu'il comptait, et zéro ferait croire à une boîte sans arrivée.

**`LIST … RETURN (STATUS (…))`** est la seule forme de §6.3.9 qui emboîte des
parenthèses. La lecture compte donc les niveaux au lieu de chercher la première
fermante — qui refermerait le `STATUS` et laisserait la liste ouverte.

**`SEARCH RETURN (…)`** demande un parcours de plus : `MIN`, `MAX` et `COUNT`
s'écrivent AVANT la liste et ne peuvent pas s'écrire avant d'être connus. Ce
n'est pas cher — c'est le même parcours, sur une boîte déjà relevée.

**`$` SE RETIENT EN UID, JAMAIS EN RANGS.** §6.4.4.1 exige qu'un message effacé
sorte du résultat retenu, et — si l'on retenait des rangs — qu'on les décale à
chaque `EXPUNGE`. Un UID ne se décale pas : le message effacé cesse de
correspondre, et la règle est tenue par la NATURE de ce qu'on retient plutôt que
par un code qu'il faudrait penser à écrire. C'est le même choix que pour
l'`IDLE`, et pour la même raison.

Ce qui déborde est abandonné, pas tronqué : quatre cents UID espacés ne se
comprimant en aucune plage dépassent ce qu'une session retient, et le marqueur
ne désigne alors rien. Un ensemble tronqué désignerait d'autres messages que
ceux qu'on a trouvés.

**`* OK [CLOSED]` EST UNE FRONTIÈRE, PAS UNE POLITESSE** (§7.1) : tout ce qui la
précède parle de la boîte fermée, tout ce qui la suit parle de la nouvelle. Elle
paraît aussi quand la nouvelle sélection échoue — §6.3.2 ferme l'ancienne dans
ce cas-là aussi, et se taire laisserait le client croire qu'il la tient encore.

**UNE RÉPONSE CAUSÉE PAR UNE COMMANDE `UID` PORTE L'UID** (§6.4.9), la note de la
RFC nommant `UID FETCH` et `UID STORE`. Le commentaire qui justifiait l'absence
— « le client sait déjà de quel UID il parle » — était un raisonnement, pas une
lecture ; la RFC dit le contraire.

## `SUBSCRIBE` : les abonnements, depuis le 2026-08-30

**LE MÊME MOT NE DIT PAS LA MÊME CHOSE AUX DEUX PLACES.** `LIST (SUBSCRIBED)`
filtre ; `LIST … RETURN (SUBSCRIBED)` renseigne. La grammaire les sépare
(`ams-proto-imap/src/list.rs`), et la session ne les confond pas : le filtre
écarte, le renseignement marque.

**UNE OPTION QU'ON NE SERT PAS SE REFUSE.** `RECURSIVEMATCH`, `REMOTE`,
`RETURN (STATUS …)` : la lecture échoue plutôt que d'ignorer. Ignorer une option
de sélection rendrait une liste plus longue que ce qui a été demandé, et le client
la croirait filtrée — c'est-à-dire un mensonge silencieux, celui que ce projet
refuse partout ailleurs.

**ON VALIDE À L'ABONNEMENT, PAS APRÈS.** §6.3.7 laisse le choix de vérifier que
la boîte existe : on vérifie. Ce qui suit, en revanche, n'est pas un choix — la
même section INTERDIT de retirer de soi-même un abonnement dont la boîte a
disparu depuis. L'abonnement survit donc, et `LIST (SUBSCRIBED)` le rend marqué
`\NonExistent` (§6.3.9.6). C'est le seul endroit du serveur où l'on nomme une
boîte qui n'existe pas, et c'est le client qui l'a nommée avant nous.

**UN FICHIER DE TEXTE, ET C'EST COHÉRENT AVEC C11.** La configuration est binaire
parce qu'elle a un SCHÉMA — des champs, des types, une compatibilité à tenir. Une
liste d'abonnements n'en a pas : c'est une suite de noms, et un nom de boîte est
déjà de l'ASCII imprimable sans `LF`. Une ligne par nom ne peut pas être ambiguë.
Le fichier se réécrit à côté puis se renomme, pour qu'un `LIST` concurrent ne
lise jamais une liste à moitié écrite ; un verrou de processus ordonne les
écrivains de ce serveur, et le cache se relit sur la date du fichier — un `stat`
par question, aucune lecture tant que rien n'a changé.

**PLUSIEURS MOTIFS EN UNE FOIS**, ce que §9 admet, avec la règle qui va avec :
une boîte qui répond à deux motifs ne se rend qu'une fois. Et un motif VIDE
demande le séparateur de hiérarchie, pas une boîte.

## `IDLE` : l'attente, depuis le 2026-08-30

**C'est la seule commande où le serveur parle sans qu'on lui demande**, et c'est
ce qui la rend particulière à tenir : `+ idling` ouvre l'attente, et la conclusion
étiquetée ne vient qu'après le `DONE`. Le pilote attend alors deux choses à la
fois — la ligne du client et le changement de la boîte — par un `tokio::select!`
dont la lecture est annulable sans perte.

~~**SEULE LA CROISSANCE SE DIT.**~~ **Remplacé en 0.2.20** : la règle se
taisait sur les disparitions et sur les drapeaux changés ailleurs, et `NOOP` ne
regardait même pas la boîte. Un Thunderbird ouvert ne voyait donc jamais un
message lu sur le téléphone, ni un message effacé ailleurs, avant de
resélectionner la boîte.

**DÉSORMAIS, `NOOP` ET `IDLE` DISENT TOUT CE QUI A BOUGÉ**, dans cet ordre : les
disparitions (`* n EXPUNGE`, du plus grand rang au plus petit, pour que chaque
annonce laisse valides les rangs qui restent à annoncer), les arrivées
(`* n EXISTS`), puis les drapeaux changés ailleurs (`* n FETCH (FLAGS (…) UID
u)`) — §7.5.1 et §7.5.2 de RFC 9051. La crainte d'origine — renuméroter chez un
client qui a retenu des rangs — est tenue autrement : **le magasin ne retire un
message de son instantané qu'au moment où la session l'annonce**, jamais avant ;
et ces annonces ne se font qu'aux moments où RFC 9051 les permet, jamais au
milieu d'un `FETCH`, d'un `STORE` ou d'un `SEARCH`. Un message arrivé puis
effacé entre deux regards, que le client n'a jamais vu, disparaît sans bruit.
Chaque ligne ne se retire qu'une fois sa place assurée dans le tampon : ce qui
ne tient pas attend le regard suivant.

**DEUX `stat` PLUTÔT QU'UN PARCOURS.** La question se pose toutes les cinq
secondes, pour chaque session ouverte. Les dates de `new/` et `cur/` y répondent
sans lire le répertoire, et c'est la réponse dans l'immense majorité des cas.
`inotify` réveillerait plus vite, au prix d'une dépendance et d'un descripteur de
surveillance par session.

**ON RACCROCHE EN LE DISANT** : au bout de trente minutes (RFC 2177),
`* BYE Idle timeout`. Abandonner sans un mot laisserait le client croire qu'il
idle encore.

Éprouvé jusqu'au binaire : un message déposé dans `new/` pendant l'attente
ressort en `* 2 EXISTS`, et ne se redit pas au regard suivant.

## `HEADER.FIELDS` : quelques champs, depuis le 2026-08-30

`BODY[HEADER.FIELDS (FROM SUBJECT)]` est ce qu'un client demande pour peupler une
liste de messages sans tout télécharger. `.NOT` fait l'inverse, et les deux valent
aussi sur une partie qui encapsule un message.

**LES CHAMPS SORTENT TELS QU'ILS SONT ÉCRITS** : pliage, ordre du message,
doublons. Un client qui vérifie une signature DKIM sur ce qu'il a reçu condense
les octets du message, pas une version remise au propre. Et **la ligne vide est
toujours là**, même quand aucun champ ne correspond — un client qui recevrait
zéro octet ne saurait pas distinguer « aucun champ » de « pas de réponse ».

**LE DÉCOUPAGE DES ÉLÉMENTS RESPECTE LES CROCHETS**, et c'est ce qui manquait
d'abord : `BODY[HEADER.FIELDS (FROM TO)]` porte des blancs à l'intérieur d'un
élément, et couper dessus rendait deux morceaux dont aucun n'était lisible. C'est
exactement ce qui faisait refuser `HEADER.FIELDS` comme « non servi ».

**LES NOMS VOYAGENT À CÔTÉ DES ÉLÉMENTS.** Un élément de `FETCH` est retenu dans
un tableau de taille fixe ; y loger une liste de noms ferait porter à CHACUN des
soixante-quatre la place que le plus gourmand demanderait. Ils vivent donc dans
une réserve bornée, un intervalle par élément — et ce qu'on accepte doit tenir
dans ce qui le retient : au-delà, la commande est refusée par `NO [LIMIT]` plutôt
que servie amputée de ses derniers noms.

**UN CHOIX N'EST PAS UN INTERVALLE DU MESSAGE**, c'est une sélection : il ne peut
pas s'écouler comme un `BODY[]`, qui se lit dans le fichier. Le magasin le
compose, en annonce la longueur — le littéral `{n}` l'exige avant le premier
octet — puis le sert par morceaux. C'est pourquoi le trait porte deux méthodes et
non une : on ne peut pas commencer à écrire sans savoir combien il y en aura.

**UN NOM CITÉ EST RECEVABLE, ET ON NE LE SERT PAS.** `header-fld-name` est un
`astring` : `"From"` et un littéral annoncé sont licites. On ne sait pas les
déciter, et rendre le nom tel quel donnerait un choix qui ne désigne pas ce que le
client a demandé. C'est donc un REFUS de service, et non une faute — les
confondre ferait chercher au client une erreur là où il n'y en a pas, ou
l'inverse.

Éprouvé jusqu'au binaire, sur un message à pièce jointe et message encapsulé :
deux champs rendus dans l'ordre du message et non dans celui de la demande, le
choix inverse, `[2.HEADER.FIELDS]` qui rend le sujet du message porté sans son
`X-Interne`, `[1.HEADER.FIELDS]` qui vaut `NIL` sur une partie qui n'encapsule
rien, un choix mêlé à `UID` et `FLAGS`, et une demande partielle.

## Trois petites choses que la RFC exige, depuis le 2026-08-30

**`\HasChildren` ET `\HasNoChildren`** : §7.3.1 veut que TOUT `LIST` porte l'un
des deux. Sans eux, un client qui affiche une arborescence doit interroger chaque
boîte pour savoir s'il faut dessiner un triangle d'ouverture — une commande par
boîte, là où une seule suffit. Le magasin les calcule dans la liste qu'il tient
déjà : rouvrir le système de fichiers pour la même question coûterait un parcours
de répertoire PAR BOÎTE listée.

Et le `LIST` que rend `SELECT` les porte aussi. **En omettre un ferait dire au
serveur deux choses différentes de la même boîte**, selon la question qu'on lui
pose — exactement le genre d'incohérence qu'un client n'a aucun moyen de
détecter.

**`NAMESPACE`** (§6.3.10) dit où les boîtes vivent. Le premier espace est celui
du compte. Le second — « Other Users » de RFC 2342 — est `Partagés/` (en rev1 :
`Partag&AOk-s/`), et **il ne paraît qu'à un compte qui atteint au moins une
boîte d'autrui** : un espace vide ferait afficher un dossier où il n'y a rien à
ouvrir. Le troisième vaut `NIL` : `NIL` n'est pas « je ne sais pas », c'est « il
n'y en a pas ». Un client qui lirait une liste vide chercherait encore.

**`Partagés/<titulaire>/<boîte>` EST LA BOÎTE D'UN AUTRE** (0.2.22), atteinte
par délégation. Le magasin résout le nom en un seul endroit, et la table se
relit à chaque question : sans droit d'écrire, `permanent_flags` est vide — la
session en tire `[READ-ONLY]`, et refuse `STORE` et `EXPUNGE` —, et une
délégation retirée ferme l'écriture même dans une boîte déjà ouverte. Le
composant du titulaire admet le point (`thierry.delhaise`), parce qu'il ne
devient jamais un chemin. Un dossier personnel qui s'appellerait `Partagés` est
masqué.

**`ENABLE` N'ACTIVE RIEN, ET LE DIT.** Aucune extension de ce serveur ne se
négocie : tout ce qu'il sait faire, il le fait. La réponse liste ce qui a été
activé — rien —, ce que la grammaire admet (`enable-data = "ENABLED"
*(SP capability)`). Se taire laisserait le client se demander si la commande a été
comprise. **L'ÉTAT COMPTE** : §6.3.1 la réserve à l'état authentifié, AVANT toute
sélection, parce qu'une extension activée en cours de session changerait ce que
des réponses déjà en vol signifient.

## `BINARY` : ce que les octets veulent dire, depuis le 2026-08-30

`BODY[1]` rend les octets du message ; `BINARY[1]` rend ce qu'ils VEULENT DIRE,
transfert-décodé. `BINARY.SIZE[1]` en donne la taille décodée — celle du fichier
ne s'en déduit pas, puisque le pliage, les blancs et les coupures molles ne
rendent aucun octet, et c'est pourquoi le trait porte deux méthodes : un littéral
s'annonce avant ses octets.

**C'EST LA SEULE COMMANDE D'IMAP QUI ÉCHOUE POUR CE QU'UN MESSAGE PORTE.** Un
encodage qu'on ne sait pas défaire vaut `NO [UNKNOWN-CTE]` (§6.4.5) : rendre les
octets encodés en les faisant passer pour le contenu tromperait le client sans
qu'il puisse s'en apercevoir. Les données déjà émises restent sur le fil — le
`NO` lui dit de ne pas s'y fier.

**UN LITTÉRAL8, ET NON UN LITTÉRAL** : `~{n}` plutôt que `{n}`. `BINARY` rend des
octets quelconques, `NUL` compris, ce qu'un littéral ordinaire n'a pas le droit
de porter (§4.3). Le tilde le dit au client avant qu'il lise.

**UNE PIÈCE JOINTE DÉCODÉE NE TIENT PAS EN MÉMOIRE**, et redécoder depuis le
début à chaque morceau serait quadratique. `decode_chunk` s'arrête donc là où IL
N'Y A RIEN À RETENIR — un groupe complet de base64, un octet qui n'ouvre pas
d'échappement — et dit combien d'octets BRUTS il a lus. La session porte ce rang
d'un morceau à l'autre, comme elle porte le décalage d'un corps. Reprendre au
milieu d'un groupe demanderait de retenir les bits en cours, donc un état que
l'appelant finirait par perdre.

**LA DEMANDE PARTIELLE PORTE SUR LE CONTENU DÉCODÉ.** `BINARY[1]<100.50>` ne se
sert pas par un déplacement dans le fichier : le rang décodé et le rang brut ne
sont pas proportionnels. Il faut DÉCODER CE QU'ON JETTE, et l'étape d'écoulement
porte donc deux compteurs — où reprendre, et ce qu'il reste à jeter.

**LE DERNIER GROUPE DE BASE64 EST PARTIEL**, et le manquer coûte la fin de chaque
pièce jointe : `YQ==` porte deux caractères pour un octet, `YWI=` trois pour
deux. Seul l'appelant sait où le contenu s'arrête — le décodeur le lui demande
donc, plutôt que de le deviner. Le défaut a été trouvé par l'épreuve de reprise,
qui rendait « la facture de mars et d'avr » au lieu de « d'avril ».

Deux gardes qu'aucune entrée ne pouvait faire céder ont disparu au passage : les
écritures du décodeur passent par `zip` — la place a été vérifiée juste avant —,
et l'écoulement BOUCLE au lieu de se rappeler, ce qui faisait dépendre la pile de
ce qu'un message porte.

Éprouvé jusqu'au binaire : une pièce jointe de deux mille quarante-huit octets
portant tous les octets possibles, `NUL` compris, rendue IDENTIQUE à travers
plusieurs fenêtres de décodage ; un corps en quoted-printable dont la coupure
molle a disparu ; une demande partielle sur le décodé ; un `x-uuencode` qui vaut
`NIL` et conclut par `NO [UNKNOWN-CTE]` ; et une section absente dont la taille
vaut zéro, faute de pouvoir valoir `NIL`.

## Chercher DANS les messages, depuis le 2026-08-30

`SUBJECT`, `FROM`, `TO`, `CC`, `BCC`, `HEADER`, `BODY`, `TEXT` étaient refusés, et
LE REFUS ÉTAIT LE BON CHOIX tant qu'on ne savait pas décoder : un `SEARCH SUBJECT
"facture"` qui répondrait « aucun résultat » sur un message intitulé
`=?utf-8?B?ZmFjdHVyZQ==?=` serait un mensonge exact — et un mensonge qu'aucun
client ne peut détecter. Ce qui a changé, c'est qu'on sait décoder.

**ON CHERCHE DANS LE TEXTE, PAS DANS LES OCTETS.** C'est l'inverse de ce que rend
une `ENVELOPE`, et ce n'est pas une contradiction : rendre et chercher ne
demandent pas la même chose. L'un doit rendre ce que le message PORTE — le client
doit pouvoir le vérifier —, l'autre doit trouver ce qu'il VEUT DIRE.

Il a donc fallu deux décodeurs, tous deux dans `ams-mime`, sans allocation :

- **Les mots encodés** (RFC 2047), `B` et `Q`, avec `us-ascii`, `utf-8` et
  `iso-8859-1` — cette dernière se convertit sans table. Le blanc entre deux mots
  encodés disparaît (§6.2) : il ne sert qu'à les séparer, et le garder couperait
  en deux un texte que l'expéditeur a dû découper pour tenir dans une ligne. Un
  mot mal formé est du texte ordinaire (§6.3), et non une erreur.
- **Les encodages de transfert** (RFC 2045 §6) : base64 et quoted-printable,
  coupures molles comprises. Un mot coupé en deux par un `=` de fin de ligne se
  retrouve entier — l'oublier ferait apparaître des fins de ligne au milieu des
  mots, et manquer ce qu'on cherche.

`decoded_max` majore ce que le décodage occupera SANS LIRE L'ENTRÉE, parce que le
décodage GRANDIT : quatre caractères de base64 rendent trois octets
`iso-8859-1`, qui font six octets d'UTF-8. C'est la propriété que
`fuzz_ams_mime_decode` éprouve — 1 835 632 exécutions, sans panne — avec celle
qu'un encodage inconnu est l'identité.

**TROIS CHOSES NE SE FONT PAS, ET SE DISENT** : un jeu de caractères qu'on ne
sait pas convertir laisse son mot encodé tel quel — mieux vaut ne pas trouver que
de trouver autre chose ; la casse ne se replie que pour l'ASCII, faute des tables
qu'il faudrait ; et l'on ne cherche que dans du TEXTE, au plus un mébioctet par
partie — une pièce jointe binaire ne se cherche pas par son texte, et parcourir
vingt mébioctets coûterait à ce serveur ce qu'un client peut demander autant de
fois qu'il veut.

**NI LA GRAMMAIRE NI LA SESSION NE LISENT LE MESSAGE** (C1). Le nœud dit QUOI
chercher et OÙ ; celui qui a le message dit si ça s'y trouve. `Search::matches`
prend donc une fermeture — et une fermeture DYNAMIQUE : générique, elle serait
recopiée une fois par appelant, et chaque copie porterait des chemins que
personne n'emprunte. Le gate de couverture l'a montré avant qu'on l'écrive :
quinze régions apparues d'un coup dans une crate qu'on n'avait pas touchée.

Éprouvé jusqu'au binaire, sur deux messages : un sujet en base64 trouvé par son
texte, un sujet en `iso-8859-1` avec son `_` valant espace, un corps en
quoted-printable dont un mot est coupé par une coupure molle, une pièce jointe
base64 qui ne se trouve PAS par son contenu encodé, et la forme encodée du sujet
qui ne se trouve pas non plus — puisqu'on cherche le texte.

## Le signeur DKIM a un appelant, depuis le 2026-08-30

C9 demande « DKIM en signature ET en vérification ». La vérification tournait
depuis longtemps ; le signataire, lui, existait, était couvert à 100 %, comparé à
OpenSSL — et **n'était appelé par personne**. C'était la dette la plus visible du
produit : une fonctionnalité écrite qui ne servait à rien.

**CE QU'ON ÉMET PART SIGNÉ**, dès qu'une clé est nommée. Ce que ce serveur émet,
ce sont ses rapports DMARC — et c'est précisément ce qui devait être signé en
premier : un rapport arrive chez un domaine qui, par définition, se méfie de ce
qui n'est pas authentifié.

**PAS DE DRAPEAU** (C8, comme partout ici) : on signe si et seulement si un
sélecteur ET une clé sont nommés. Un sélecteur sans clé ne veut dire ni « signe »
ni « ne signe pas », et `air-mail-admin` le refuse devant l'opérateur — c'est le
seul moment où le lui dire coûte une seconde plutôt qu'une astreinte.

**LA CLÉ SE LIT AU DÉMARRAGE**, jamais à la première émission : un serveur qui
découvrirait alors qu'elle est illisible aurait déjà annoncé qu'il signe. Ce qui
ne peut pas marcher doit refuser de démarrer. Et une clé lisible par tout le
monde l'empêche, comme celle de TLS et pour la même raison — qui la vole signe en
notre nom, et rien ne le distingue de nous. Le partage par groupe reste permis.

**L'AVEUGLEMENT, PARCE QU'ON SIGNE À LA DEMANDE.** `Signer::sign` scellait sans
aveuglement, ce que la crate elle-même déconseille à un serveur : qui l'observe
obtient autant de mesures qu'il veut. `Signer::sign_with` a donc été écrit — même
champ, même signature, l'aveuglement ne protège que LA CLÉ —, et la signature
sort de la boucle asynchrone : une exponentiation RSA privée et une lecture
d'`/dev/urandom` sont bloquantes, et n'ont rien à faire dans un fil que d'autres
partagent.

**LA CLÉ N'APPARAÎT JAMAIS DANS UNE TRACE.** `SigningKey` n'a délibérément pas de
`Debug` ; le signataire de la boucle en a un, écrit à la main, qui montre le
sélecteur et rien d'autre. Une clé privée qui figure dans un journal n'est plus
une clé privée.

**UN MESSAGE QU'ON NE SAIT PAS SIGNER PART QUAND MÊME.** Il vaut mieux un rapport
non signé qu'un rapport qui n'arrive pas : le destinataire n'en a pas moins
besoin, et rien dans DMARC n'exige que nos propres rapports le soient. Le serveur
dit au démarrage s'il signe, plutôt que de laisser le découvrir chez le
destinataire.

Il a fallu, pour cela, apprendre à lire une clé : `SigningKey::from_pem` lit le
PKCS#8 (`BEGIN PRIVATE KEY`, RSA ou Ed25519) et le PKCS#1 (`BEGIN RSA PRIVATE
KEY`). **C'EST L'ÉTIQUETTE QUI DIT LE FORMAT, ET NON UNE DEVINETTE** : essayer
l'un puis l'autre marcherait aussi, et masquerait une clé abîmée derrière un
second essai qui échoue pour une autre raison.

## Le gate de couverture arrondissait vers le haut, depuis le 2026-08-29

`check-couverture` comparait un POURCENTAGE ARRONDI à son seuil. Sur deux
décimales, 23 580 régions couvertes sur 23 581 s'écrivent « 100,00 % » : le gate
a dit OK alors qu'il manquait une région, et c'est en écrivant `STORE` que
l'écart s'est vu. Il compare maintenant des COMPTES, et le rapport arrondit vers
le bas — un rapport qui affiche la perfection alors qu'il manque une région ment
poliment, et c'est ce chiffre-là qu'on lit avant de conclure.

La région manquante était une garde inatteignable de plus : `(Some(b'('),
Some(b')')) if liste.len() >= 2`, alors qu'un octet ne peut pas être à la fois
`(` et `)`.

## Le client SMTP sortant, depuis le 2026-08-29

Jusqu'ici, tout venait à ce serveur : des pairs frappaient, il répondait. Émettre
inverse la relation, et avec elle toutes les questions de confiance — **le
serveur qu'on joint est désigné par le destinataire**, c'est-à-dire par quiconque
publie un `MX`, et ce qu'il répond est une entrée hostile comme une autre.

Les trois étages y sont, comme partout (C1). L'étage 1 lit les réponses
(`ams-proto-smtp`) et point-farcit les corps ; l'étage 2 tient la session cliente
(`ams-session`) ; l'étage 3 résout, se connecte, chiffre et conduit
(`ams-loop-tokio`). Rien de tout cela ne partage une ligne avec le côté serveur :
lire une réponse n'est pas en écrire une, et les faire dériver d'un même code
ferait qu'un jour, en corrigeant l'un, on casserait l'autre.

> **0.2.77 (2026-12-17) — chaque remise sortante laisse une ligne au journal.**
> Décision du BDFL du 2026-12-17, après une remise de production par le relais
> `smtp.resend.com:465` qui n'avait laissé que la ligne de session « 1 message
> accepté ». `Spool::remettre_a` écrit désormais, pour chaque destinataire et
> chaque essai, réussi ou non, une ligne `REMISE` : identifiant de file, essai,
> rang et domaine du destinataire, hôte joint (relais ou `MX`) et son adresse,
> version TLS, résultat DANE ou MTA-STS, code SMTP, issue, durée. Le format et
> ce qu'il tait sont dans `docs/installation.md` (« Le journal : une ligne par
> remise sortante »). `Relay::send_rapporte` rend l'issue et ce qu'on a appris
> de l'hôte retenu (`journal::Tentative`) ; `Relay::send` en est la première
> moitié, inchangée.
>
> **Aucune adresse d'enveloppe** : la règle du journal (`journal.rs`,
> `docs/installation.md`) s'applique aussi ici, et la ligne porte le DOMAINE du
> destinataire, pas son adresse. **Ni objet, ni corps, ni texte du pair.** Le
> commentaire de `dire_la_presentation` (`relay.rs`) disait depuis 0.2.45 que
> « la remise se dit déjà ailleurs » ; ce n'était pas vrai jusqu'à cette
> version.
>
> Défendu par les essais unitaires de `journal.rs` (format, assainissement,
> chaque issue) et de `relay.rs` (`la_politique_dite_est_l_exigence_appliquee`),
> et de bout en bout par `relayhost.rs` (remise, `550`, `451`, `535`, relais
> injoignable, et la file jusqu'au relais), `dane.rs` (DANE valide, en échec,
> en panne, et le total des candidats), `mtasts.rs` (MTA-STS valide, deux
> candidats), `remise.rs` (`550` d'un `MX`) et `file.rs` (deux destinataires,
> deux essais ; une adresse sans domaine). Chacun de ces essais de bout en bout
> vérifie que la ligne ne porte ni l'objet, ni le corps, ni une adresse — par
> une liste de chaînes interdites, ou par l'égalité exacte de la ligne
> (`une_panne_tlsa_se_dit_par_son_type`). Ceux du relais interdisent en plus
> son mot de passe et l'identité du compte. Les six essais de la ligne dans
> `relayhost.rs` (0.2.77) passent par `commun::prerequis` : sous Linux, un
> `openssl` ou un `python3` absent les fait échouer au lieu de les sauter. Les
> cinq essais plus anciens du même fichier (authentification, certificat,
> `XABOUT`) se sautent encore en silence ; ils n'ont pas été touchés ici.
>
> **Contre-épreuves**, chacune vue échouer puis passer :
> - l'appel au journal retiré de `remettre_a` :
>   `chaque_essai_de_remise_laisse_une_ligne_sans_rien_du_message` et
>   `la_file_ecrit_une_ligne_par_remise_au_relais` échouent ;
> - celui de la branche « adresse sans domaine » retiré :
>   `une_adresse_sans_domaine_laisse_sa_ligne` échoue ;
> - le total des candidats non posé par `send_rapporte` :
>   `la_ligne_compte_tous_les_candidats_et_non_le_rang_du_retenu` échoue ;
> - un `TLSA` inutilisable dit à la place de MTA-STS `enforce` :
>   `la_politique_dite_est_l_exigence_appliquee` échoue.
>
> **Revue du 2026-12-17, dans la même version.**
> - `(N candidats)` donnait le RANG de l'hôte retenu, et non le total de la
>   tournée. `send_rapporte` pose désormais le total sur ce qu'il rend.
> - La ligne disait `DANE : TLSA inutilisable` quand MTA-STS `enforce`
>   gouvernait la poignée de main. Elle dit désormais l'exigence appliquée
>   (`politique_de`).
> - La ligne et les trois « … PERDU » s'écrivaient par `eprintln!`, qui panique
>   si la sortie d'erreur est fermée — APRÈS que le pair avait accepté le
>   message, ce qui l'aurait laissé en file pour une seconde remise. Elles
>   passent désormais par `writeln!` sur `stderr`, dont l'échec est ignoré. Même
>   correction pour les deux lignes de `relay.rs` (présentation `XABOUT`,
>   MTA-STS `testing`).
> - La règle « rien que le pair ait écrit » ne nommait que le nom du compte
>   comme exception. Elle nomme désormais aussi le domaine du destinataire et le
>   nom du `MX`, tous deux assainis.
>
> **Ce qui n'est pas couvert** : la ligne n'est pas reliée à la ligne de la
> session qui a accepté le message (pas d'identifiant commun) ; le mode
> MTA-STS `testing` n'y figure pas (il est déjà dit par sa propre ligne) ; et
> les lignes « RAPPORT … PERDU » de la file écrivent toujours le chemin de
> retour en clair, contrairement à la règle du journal.

### TROIS REFUS QUI SE RESSEMBLENT ET QUI NE SONT PAS LE MÊME

`4yz` : réessayer plus tard a un sens, et jeter ici perd du courrier qui serait
passé. `5yz` : réessayer n'en a aucun, et insister revient à harceler un serveur
qui a dit non. Le **`MX` nul** (RFC 7505) : le domaine déclare à l'avance ne
recevoir aucun courrier, et le confondre avec une panne ferait réessayer des
jours durant ce qu'il a explicitement fermé. Un serveur injoignable, lui, n'est
aucun des trois : c'est une panne, donc temporaire.

### LE CHIFFREMENT SORTANT N'AUTHENTIFIE PERSONNE, ET C'EST ÉCRIT

Le `MX` vient d'un DNS **non validé** (pas de DNSSEC, cf. plus haut). Un tiers
capable de détourner cette résolution peut aussi bien présenter un certificat
parfaitement valide pour le nom qu'il vient de fabriquer : **vérifier le
certificat contre le nom `MX` ne prouverait rien de plus que de ne pas le
vérifier**, puisque la chaîne de confiance s'arrête un cran plus tôt.

Ce qu'il faudrait pour authentifier vraiment, ce sont DANE (RFC 7672, qui demande
DNSSEC) ou MTA-STS (RFC 8461, qui demande HTTPS et une politique publiée). Aucun
des deux n'est ici, et les nommer vaut mieux que de laisser croire à une
protection qui n'existe pas.

Ce que le chiffrement apporte est réel et limité : on passe d'un espion passif à
un attaquant actif. Lire le courrier de tout le monde sur un lien devient
impossible ; il faut s'insérer dans chaque connexion, ce qui se voit et ce qui
coûte. C'est la thèse de la RFC 7435, et c'est aussi pourquoi elle ne doit
**jamais** être présentée comme une authentification.

**Le repli, lui, n'est pas opportuniste.** Un serveur qui annonce `STARTTLS` puis
refuse — la commande ou la poignée de main — ne nous fera pas parler en clair :
c'est exactement le levier d'une attaque par déclassement. Et TLS 1.3 reste le
plancher (C6), fût-ce au prix de quelques remises manquées.

### Ses deux appelants

Le client est écrit, couvert à 100 %, fuzzé et **éprouvé contre notre propre
serveur** — deux moitiés qui ne partagent aucun code, mises face à face. Son
premier appelant est arrivé le même jour : la remise des rapports DMARC.

**Le second est la file de réémission, le 2026-09-01** (voir C6). `send` lui-même
n'attend ni ne réessaie — il remet, ou il dit pourquoi il n'a pas pu —, et c'est
ce qui le garde éprouvable : la décision de recommencer vit ailleurs, dans
`ams-queue`, où elle est couverte à 100 %.

Les deux décisions qui manquaient — l'avis de non-remise et la politique de
reprise — ont été prises : un DSN de RFC 3464 remis LOCALEMENT, et une attente
qui double jusqu'à un plafond avec un abandon à cinq jours.

**Les deux portes de soumission y mènent** : SMTP authentifié et
`/v1/submissions`. La soumission par l'API remettait LOCALEMENT et refusait tout
destinataire d'ailleurs ; elle accepte désormais les mêmes que SMTP, et pas
d'autres. N'ouvrir qu'une des deux ferait deux règles pour un même geste, et
l'utilisateur découvrirait laquelle relaie en essayant.

### DANE (RFC 7672), depuis le 2026-09-01

Le chiffrement sortant n'authentifiait personne, et le registre disait pourquoi :
le `MX` vient d'un DNS non validé, et vérifier un certificat contre un nom qu'un
attaquant vient de choisir ne prouve rien. **DANE reprend la chaîne là où elle
s'arrêtait** : le domaine publie lui-même, dans son DNS signé, l'empreinte du
certificat qu'il présentera. Il n'y a plus de tiers à croire.

**LA CHAÎNE S'ARRÊTE AU RÉSOLVEUR, ET C'EST DIT.** Ce serveur ne valide aucune
signature DNSSEC : il pose le bit `AD` DANS LA QUESTION (§5.7 de RFC 6840) et
croit celui de la réponse. §2.1 de RFC 7672 l'autorise expressément pour un
résolveur valideur joint par un chemin sûr — et c'est **exactement l'hypothèse
que ce projet fait déjà pour SPF**, ni plus ni moins. Un résolveur qui ne valide
pas ne pose jamais ce bit, et DANE ne s'applique alors à personne ; le serveur
l'annonce au démarrage plutôt que de le laisser découvrir.

`DO` reste absent, et la distinction vaut d'être lue : `DO` demanderait les
SIGNATURES, qu'on ne saurait pas vérifier et qui grossissent chaque réponse ;
`AD` demande au résolveur de dire s'il a validé. On demande le verdict, pas de
quoi le refaire.

**DEUX USAGES SEULEMENT** (§3.1.3) : `DANE-TA(2)` et `DANE-EE(3)`. `PKIX-TA(0)`
et `PKIX-EE(1)` ne s'appliquent pas à SMTP — ils demanderaient une validation
WebPKI contre un nom qui vient du DNS, ce que DANE existe pour ne plus avoir à
faire. Ils sont traités comme INUTILISABLES, et non comme des refus.

Et les deux ne se vérifient pas pareil :

- **`DANE-EE(3)` : ni chaîne, ni nom, ni date** (§3.1.1, et §5.1 de RFC 7671). Le
  domaine a publié l'empreinte exacte de ce qu'il présente ; c'est plus fort que
  tout ce qu'une autorité pourrait attester. Un serveur qui sert dix domaines n'a
  pas à porter dix noms, et une horloge ne vaut pas mieux que le domaine.
- **`DANE-TA(2)` : la chaîne ET le nom.** L'autorité a pu signer pour d'autres.
  La chaîne se vérifie par `rustls`, avec l'autorité trouvée pour seule racine —
  **on n'écrit pas de validation X.509 ici**, un second vérificateur de chaîne
  dans ce dépôt finirait par diverger de celui qui sert partout ailleurs.

**UN JEU ENTIÈREMENT INUTILISABLE EXIGE LE CHIFFREMENT, SANS AUTHENTIFIER**
(§2.2 de RFC 7672, §4.1 de RFC 6698 ; corrigé le 2026-12-12 — ce paragraphe
disait jusque-là « opportuniste », ce qui laissait un tiers retirer `STARTTLS`).
Un domaine qui publie un algorithme de demain ne voit pas son courrier
s'arrêter : il part chiffré. Mais il ne part pas en clair. Un enregistrement
dont les données sont malformées compte comme inutilisable, pas comme absent.
**Un jeu qui porte au moins un enregistrement utilisable, lui, ENGAGE** : la
remise est authentifiée, ou elle n'a pas lieu par ce serveur.

**UNE PANNE DE LA QUESTION `TLSA` N'EST PAS UNE ABSENCE** (§2.1.2) : le serveur
est traité comme injoignable, et la panne figure au rapport TLSRPT
(`dnssec-invalid`).

**L'ÉCHEC FAIT PASSER AU `MX` SUIVANT, PUIS AJOURNE, ET RIEN NE L'AFFAIBLIT.**
Un serveur qui n'a pas chiffré ou pas authentifié comme il le devait cède au
suivant (§2.2 de RFC 7672, §5.1 de RFC 8461) ; quand aucun n'a abouti, la remise
est ajournée. Pas de mode « observe », contrairement
à SPF et à DMARC. La différence n'est pas un oubli : ces deux-là décident du
courrier de QUELQU'UN D'AUTRE, et un faux positif y refuse un message légitime
qu'on ne reverra pas. DANE décide de NOTRE émission, le message reste dans notre
file, et il repartira quand le domaine aura réparé. Rien n'est perdu, donc rien
n'excuse d'affaiblir.

**LES DEUX RÉPONSES DOIVENT ÊTRE AUTHENTIQUES**, celle du `MX` comme celle du
`TLSA` (§2.2). Un `MX` qu'un tiers a pu réécrire désignerait un serveur qu'il a
choisi, dont le `TLSA` serait le sien. Et **l'absence de `MX` n'active pas DANE** :
§2.2 demande que cette absence soit elle-même prouvée, ce que ce résolveur ne rend
pas — le bit `AD` d'une réponse vide ne dit pas de quoi il parle. On retombe alors
sur l'opportuniste, plutôt que de prétendre ce qu'on n'a pas.

**DEUX BORNES PAR TOURNÉE**, comme Postfix et à ses valeurs par défaut, dans le
code (`relay.rs`) et non dans la configuration — une défense, pas une
préférence :

- **cinq candidats** (`smtp_mx_address_limit`) : une adresse essayée, ou un
  serveur écarté sans qu'aucune le soit (panne `TLSA`, hors politique, aucune
  adresse). Un `MX` de cent noms ne fait donc poser ni cent questions, ni cent
  connexions ;
- **deux sessions conclues par `NoEncryption`** (`smtp_mx_session_limit`) :
  chiffrement exigé et absent, ou authentification manquée — **et aussi, en
  opportuniste**, un pair qui annonce `STARTTLS` puis le refuse ou rate la
  poignée de main. Le décompte DIFFÈRE de celui de Postfix, qui ne compte pas
  une poignée de main ratée : ici c'est elle qu'on compte, parce que c'est elle
  qui coûte et que toute session aboutie arrête déjà la tournée.

Au-delà, rien n'est tenté, et la remise est ajournée.

**UN SERVEUR HORS POLITIQUE COMPTE UN CANDIDAT, ET C'EST UN CHOIX ASSUMÉ.** Il
ne coûte pourtant aucune question DNS ni aucune connexion. Qui peut réécrire le
DNS non signé — y glisser des `MX` hors de la politique MTA-STS — peut donc
épuiser la borne et obtenir que la remise soit ajournée. Ce n'est pas un
déclassement : rien ne part en clair ni vers un serveur non autorisé, et le même
attaquant obtient le même report en faisant échouer la résolution (`SERVFAIL`).
Postfix compte de même. Le code n'en fait pas d'exception.

**LA PROTECTION SE COMPTE.** `RelayOutcome::Delivered` porte `authenticated`, et
l'arrêt du serveur dit combien de remises ont été authentifiées. Chiffré sans
authentifié écarte l'espion passif ; authentifié écarte l'attaquant actif. Une
protection qu'on ne voit pas est une protection qu'on croit avoir.

### MTA-STS (RFC 8461), depuis le 2026-09-01

DANE fait signer le DNS par le domaine ; MTA-STS déplace la question **hors du
DNS**. Le domaine publie une politique sur `https://mta-sts.<domaine>/`, et c'est
la WebPKI qui atteste qu'elle vient bien de lui. Le DNS n'y sert plus qu'à dire
que la politique a CHANGÉ, par un identifiant dans un `TXT`.

**DANE L'EMPORTE** (§2). Quand un domaine publie les deux, c'est celui dont la
confiance ne passe par aucun tiers qui décide, et MTA-STS n'est même pas
consulté. C'est pourquoi DANE est venu d'abord.

**CET IDENTIFIANT N'A PAS BESOIN D'ÊTRE AUTHENTIQUE**, et c'est la différence
avec DANE. Il ne dit pas ce qu'EST la politique — cela, c'est le `https://`
vérifié qui le dit — il dit seulement qu'elle a changé. Un tiers qui le réécrit
obtient au pire qu'on retélécharge une politique qu'on a déjà ; un tiers qui le
supprime n'obtient rien, parce que le cache reste valable. **On ne demande donc
pas le bit `AD` ici**, alors qu'on l'exige pour un `TLSA`.

**LES RACINES SE NOMMENT, ET NE S'EMBARQUENT PAS.** MTA-STS fait reposer sa
confiance sur la WebPKI, ce qui demande des autorités. Embarquées, elles
vieilliraient avec le binaire et personne ne saurait de quand datent les siennes
— c'est l'argument que ce registre oppose déjà à une liste de suffixes publics
embarquée. Lues dans `/etc/ssl/certs` sans qu'on l'ait dit, ce serait une
confiance héritée en silence, comme le `/etc/resolv.conf` que ce serveur refuse
déjà de lire. `--mta-sts-anchors` les nomme, et son absence dit l'inverse.

**LE CACHE EST LA PROTECTION, PAS UNE OPTIMISATION** (§5). Un attaquant qui peut
bloquer le `https://` obtiendrait, sans cache, une remise sans politique —
c'est-à-dire le déclassement que MTA-STS existe pour fermer. Une politique en
cache reste donc valable jusqu'à sa péremption, **quoi qu'il arrive au réseau** :
ni un `TXT` disparu, ni un `https://` injoignable ne la retirent. Un cache en
mémoire seule rouvrirait cette fenêtre à chaque redémarrage, et c'est pourquoi
`--mta-sts-cache` est exigé avec les autorités.

Le nom de fichier porte tout l'état — quel domaine, quelle version, quand — la
même discipline que la file de réémission et pour la même raison : ce que le nom
ne dit pas, un redémarrage l'oublie. Et **une entrée venue du FUTUR est traitée
comme périmée** : une horloge qu'on remet à l'heure ne prolonge pas un cache.

**AUCUNE REDIRECTION N'EST SUIVIE** (§3.3). Un `301` vers un autre hôte ferait
chercher la politique là où l'attaquant l'aura mise. Seul un `200` porte une
politique.

**`testing` CONSIGNE ET REMET QUAND MÊME** (§5.2). Un domaine qui s'installe dit
« ne refusez pas encore » ; on évalue, on écrit dans le journal ce qui aurait
échoué, et l'on remet. L'ignorer priverait l'exploitant de la seule trace qui lui
dirait que ses remises échoueront une fois la politique durcie. `enforce`, lui,
AJOURNE : le message reste en file, exactement comme pour DANE.

**DEUX TOLÉRANCES SONT ASSUMÉES.** Une clef inconnue se saute, parce que §3.2
réserve l'extension et qu'un champ de demain ne doit pas arrêter le courrier
d'aujourd'hui. Une politique `none` n'a pas besoin de `mx`, parce que c'est la
façon de dire « oubliez celle que vous aviez » et qu'exiger un serveur rendrait
le retrait impossible.

**UNE LIMITE ASSUMÉE : TLS 1.3 SEUL, ICI AUSSI** (C4, C6). L'hôte de politique
est joint comme tout le reste. Un domaine dont cet hôte ne sait faire que TLS 1.2
ne sera donc pas lu, et sa remise retombera sur le chiffrement opportuniste. Ce
n'est pas une faille — on ne prétend rien qu'on n'a pas — mais c'est une
protection qu'on n'obtient pas, et cela vaut d'être écrit plutôt que découvert.

**ET LE DÉCOUPAGE `chunked` N'EST PAS DÉFAIT.** On demande `Connection: close`,
et un `mta-sts.txt` est un fichier statique de quelques centaines d'octets : un
serveur qui le découpe tout de même n'est pas lu. Le défaiseur existe dans le
décodeur — la tête le reconnaît et le distingue — mais le corps n'est pas
rassemblé, faute d'un chemin qu'on n'exercerait qu'ici. C'est nommé plutôt que
tu ; la remise retombe alors sur ce qu'elle était.

### TLSRPT (RFC 8460), depuis le 2026-09-01

**C'est le seul mécanisme de ce serveur dont le bénéficiaire est quelqu'un
d'autre.** DANE et MTA-STS protègent NOTRE courrier ; TLSRPT rend au domaine d'en
face ce que nous seuls savons : que ses `TLSA` sont mal renouvelés, que sa
politique nomme un serveur disparu, que son certificat a expiré. Un domaine qui
publie `mode: testing` publie précisément pour l'apprendre.

**DEUX CRANS, COMME LES RAPPORTS DMARC.** `--tlsrpt-dir` compose et DÉPOSE ;
`--tlsrpt-send` REMET. Un exploitant peut lire ce qu'il enverrait avant de
l'envoyer, et émettre du courrier vers des tiers ne se décide pas à sa place. Pas
de drapeau pour composer : l'absence de dossier EST l'absence de service.

**ON NE RAPPORTE QU'À QUI A DEMANDÉ** (§3). Sans `_smtp._tls.<domaine>`, rien
n'est composé pour lui : un rapport non sollicité est du courrier non sollicité.

**ET UN RAPPORT QUI PART CHEZ UN TIERS SE VÉRIFIE.** Quand la destination `rua`
est d'un autre domaine que celui qu'on rapporte, ce tiers doit avoir publié
`<rapporté>._report._smtp._tls.<destination>`. Sans cela, n'importe qui
publierait `rua=mailto:victime@banque.test` et ferait bombarder cette adresse par
tous les émetteurs du monde. **C'est le même mécanisme que §7.1 de RFC 7489 pour
DMARC, et il n'est pas plus facultatif ici.** Une panne de résolution n'est pas un
consentement.

La comparaison qui décide de la dispense porte sur les ÉTIQUETTES, pas sur les
octets : `mauvaisexample.com` se termine par `example.com` sans en être un
sous-domaine, et le lire ainsi laisserait n'importe qui se dispenser de la
vérification en achetant le bon nom.

**LES DEUX TRANSPORTS DE §3 SONT SERVIS.** `mailto:` passe par le client sortant,
donc par DANE et MTA-STS comme n'importe quel message ; `https:` POSTE le rapport
en `application/tlsrpt+gzip` et **vérifie le certificat** contre les autorités de
`--mta-sts-anchors` — il n'y a aucune raison d'en avoir deux jeux. Sans elles,
seul `mailto:` fonctionne, et le serveur le dit au démarrage. Une redirection est
traitée comme un refus définitif : §3 n'en prévoit pas, et la suivre mènerait le
rapport là où on ne l'a pas adressé.

**ON REFUSE PLUTÔT QUE D'ÉCHAPPER.** Les valeurs d'un rapport viennent en partie
de tiers — le nom d'un `MX`, les lignes d'une politique publiée — et un guillemet
glissé dedans écrirait une structure JSON à notre place, dans un fichier qu'on
compose et qu'on remet nous-mêmes.

**LE JOURNAL EST BORNÉ**, et c'est une borne de C3 : il grandit avec le nombre de
domaines à qui l'on écrit. Au-delà, on cesse d'observer plutôt que d'oublier —
oublier laisserait choisir CE qu'on oublie à celui qui inonde. Ce qui reste au
journal se dépose à l'arrêt : le perdre reviendrait à ne rien rapporter d'une
journée entière parce que le serveur a redémarré à vingt-trois heures.

**LE CALENDRIER EST CELUI DE `ams-mime`**, et il n'y en a qu'un. §4.1 exige des
dates de RFC 3339 ; la conversion en date civile était déjà écrite pour les dates
de message, et deux crates qui compteraient les jours différemment finiraient par
ne pas dater la même chose de la même façon.

**`sending-mta-ip` EST ÉCRIT, BIEN QUE FACULTATIF** (§4.3). Le destinataire le
connaît déjà — c'est nous qui l'avons appelé — et il lui permet de corréler avec
ses propres journaux, ce qu'il attend d'un diagnostic. Il se déduit de l'adresse
d'écoute, faute de mieux : une machine peut sortir par une autre interface, et le
champ est facultatif précisément parce que personne ne peut le garantir.

**ON NE DEVINE PAS PLUS QUE CE QU'ON SAIT.** Un pair injoignable, un refus SMTP,
un message qu'on ne sait pas émettre : rien de cela ne dit quoi que ce soit du
chiffrement, et le rapporter comme un problème de certificat enverrait le domaine
chercher au mauvais endroit. Seuls l'échec de poignée de main, l'échec DANE et le
serveur hors politique sont rapportés.

### DNSSEC n'est pas validé, et depuis le 2026-09-06 la condition est CONTRÔLÉE

Le résolveur est cru sur parole. Un `pass` ne vaut donc que ce que vaut le chemin
jusqu'à lui, et c'est pourquoi le résolveur doit être **local, ou joint par un
lien de confiance**. Trois endroits le disaient plutôt qu'un : le schéma de
configuration, l'aide d'`air-mail-admin`, et une ligne au démarrage du serveur.
Une lacune qu'on nomme est une lacune ; une lacune qu'on tait est un mensonge.

**MAIS TROIS ENDROITS QUI LE DISENT NE VALENT PAS UN QUI LE VÉRIFIE**, et
pendant longtemps aucun ne le vérifiait. C'est la leçon de cette tranche : une
condition écrite partout et contrôlée nulle part se lit comme une garantie.

**DANE repose sur cette même hypothèse, et pas sur une plus forte** (voir
plus haut). Le bit `AD` dit ce que le résolveur A VALIDÉ ; le croire, c'est croire
le chemin jusqu'à lui, exactement comme pour SPF. La différence est que DANE
DÉCIDE — il refuse une remise —, et c'est pourquoi le serveur annonce la
condition au démarrage au lieu de la laisser dans un registre.

**ET IL FAIT PIRE QUE DÉCIDER : IL ÉCARTE MTA-STS** (§2 de RFC 8461). Un tiers
placé sur le chemin d'un résolveur distant pouvait donc forger un `MX` et un
`TLSA` avec `AD=1`, faire s'engager DANE contre son propre certificat, et
désarmer ainsi la protection qui l'aurait arrêté — MTA-STS, dont la politique se
récupère en HTTPS, hors du chemin DNS. **Croire ce bit à tort était donc pire que
de l'ignorer** : ce n'était pas une garantie manquante, c'était une garantie qui
en désarmait une autre.

Le bit est désormais EFFACÉ à l'entrée quand la réponse vient d'un résolveur hors
de la boucle locale que l'exploitant n'a pas déclaré (`--resolver-trusted`).
L'effacement a lieu au SEUL endroit qui sache de quel serveur une réponse vient :
`txt`, `mx`, `tlsa` et tout type qu'on ajoutera lisent un bit déjà dépouillé,
sans avoir à y penser. §2.1 de RFC 7672 laisse exactement ces deux branches —
valider soi-même, ou s'appuyer sur un canal de confiance —, et ce champ est
l'endroit où la seconde se déclare au lieu de se supposer.

**Valider DNSSEC nous-mêmes reste à faire**, et ce serait la seule façon de ne
plus rien emprunter : RRSIG, DNSKEY, DS, une ancre de confiance, NSEC et NSEC3
pour la négation. C'est une crate entière soumise au 100 % de C2, et elle
remplacerait cette confiance sans rien changer d'autre — `Message::authentic_data`
est le seul point par lequel elle entre.

Deux défenses accompagnent tout de même chaque question, et elles ne coûtent
rien : **un identifiant tiré de `/dev/urandom`** — pas un compteur, pas une
horloge — et **un port source neuf** par question, une socket étant ouverte pour
chacune. Trente-deux bits à deviner valent mieux que seize pour qui voudrait
répondre à notre place. Le fichier d'aléa s'ouvre au démarrage : un serveur qui
découvrirait à la première connexion qu'il n'a pas d'aléa n'aurait plus que de
mauvaises options.

### Ce que l'évaluation ne fait pas, et pourquoi c'est la bonne forme

Elle ne résout rien. `Evaluator::poll` rend soit un verdict, soit une
**question** — un nom, et ce qu'on veut en savoir — que l'appelant résout avant
de rendre la réponse. C'est ce qui rend la crate couvrable à 100 % sans serveur
DNS de test, et c'est surtout ce qui met **la limite des dix résolutions** (RFC
7208 §4.6.4) là où elle se vérifie. Cette limite n'est pas une commodité : sans
elle, un enregistrement hostile fait travailler le résolveur d'autrui, et un
message devient autant de requêtes payées par celui qui le reçoit. Elle est
éprouvée par une chaîne de onze `include`, et la **profondeur de la pile** l'est
séparément — car en desserrant les résolutions, c'est elle qui doit tenir.

Deux sous-limites appartiennent à l'appelant, parce que la question posée en
recouvre plusieurs : au plus dix enregistrements `MX`, au plus dix noms rendus
par une résolution inverse (§4.6.4). Elles sont écrites sur le type `Query` —
**un contrat qu'on ne peut pas vérifier doit au moins être lisible.**

## C10 — Le serveur ne s'exécute jamais avec les privilèges du superutilisateur

Jamais. Pas même le temps de se lier à un port, pas de `setuid` après coup, pas de
`CAP_NET_BIND_SERVICE`.

Les ports privilégiés (25, 465, 587, 110, 995, 143, 993, 80, 443) sont atteints
par une **règle de redirection du pare-feu** vers des ports non privilégiés, que
l'administrateur pose hors du serveur.

**Ce que cette contrainte simplifie** : il n'y a aucun code d'abandon de
privilèges à écrire, donc aucun à se tromper. Le chemin le plus sûr est celui qui
n'existe pas.

**Outillé par** : `ams_loop_tokio::refuse_root`, qui refuse de continuer sous UID
effectif 0. La **décision** (`is_root`) est séparée de l'appel système pour être
éprouvable sans être `root` ; l'appel, lui, ne l'est pas, et c'est l'une des
raisons pour lesquelles l'étage 3 est hors du périmètre de C2.

Et il n'y a **aucun** code d'abandon de privilèges dans le dépôt : ni `setuid`, ni
`capabilities`, ni séparation de privilèges. Ce n'est pas un manque, c'est ce que
la contrainte achète — on ne se trompe pas dans ce qu'on n'écrit pas.

## C11 — La configuration est un fichier binaire Cap'n Proto

Pas de texte, pas de TOML, pas de YAML, pas de JSON. Le schéma `.capnp` est la
définition normative de ce qui est configurable, et le fichier de configuration en
est une instance binaire.

Précédent direct : Air emploie déjà `capnp` (crate **pur Rust**, zéro dépendance
transitive, aucune surface C) pour son artefact de configuration.

Conséquence : la configuration **n'est pas éditable à la main**. C'est ce qui rend
C12 obligatoire plutôt que confortable.

**Outillé par** : `ams-config`. Le schéma `.capnp` est la définition normative ;
le code Rust qui en dérive est **généré et committé**, pour que le build et la CI
n'aient besoin d'aucun outil C++. Régénérer est une opération de mainteneur, rare
et hors CI (`crates/ams-config/regenerate.sh`).

**Et la conséquence est appliquée jusqu'au bout** : `air-mail-server` ne se règle
QUE par un fichier — il n'a aucune option de réglage, et `air-mail-admin config
write` est le seul moyen d'en produire un. Deux sources de configuration seraient
une de trop : c'est ainsi qu'un serveur finit par tourner autrement que ce que son
administrateur croit avoir demandé.

**Une dérogation, la première, et elle est nommée.** Le code dérivé du schéma est
GÉNÉRÉ : il porte un accesseur par champ et par sens, dont la plupart ne seront
jamais appelés. Exiger 100 % dessus (C2) reviendrait à écrire des tests qui
n'éprouvent aucune de nos décisions — et un test qui n'éprouve rien affaiblit la
mesure au lieu de la renforcer. Le gate exclut donc **un fichier**, pas une crate,
et l'annonce à chaque exécution : une dérogation qu'on ne voit plus est une
dérogation qui s'élargit. Le code écrit à la main d'`ams-config` reste à 100 %.

**`ams-config` alloue**, seule de l'étage 2 dans ce cas : construire un message
Cap'n Proto le demande. Ce n'est pas une entorse à C3, qui interdit d'allouer
d'après une longueur venue du RÉSEAU — ce qui est lu ici vient d'un fichier écrit
par l'administrateur. La lecture est en outre bornée par une limite de traversée
explicite, pour qu'un fichier corrompu ne fasse pas boucler le décodeur.

### La section TLS ne porte que des CHEMINS

Ajoutée le 2026-08-28. Deux champs, `certificateChainPath` et `privateKeyPath`,
et **pas le matériel lui-même** : une clé privée recopiée dans le fichier de
configuration hériterait des permissions de celui-ci, et le renouvellement
automatique d'un certificat — qui remplace un fichier — obligerait à réécrire la
configuration entière.

**Il n'y a pas de drapeau `enabled`, et c'est le point.** Le chiffrement est
offert si et seulement si les deux chemins sont renseignés. Un drapeau créerait
deux états faux : « activé sans certificat », qui ferait mentir la bannière, et
« certificat sans activation », qui donnerait le contraire à lire de ce qui se
passe. Un seul chemin sur deux est refusé — par `air-mail-admin` devant le
terminal, et de nouveau au chargement, parce qu'un fichier peut arriver
autrement.

Le serveur **refuse de démarrer si la clé privée est lisible par tout le monde** :
il suffirait d'un compte de service compromis pour repartir avec son identité,
sans laisser de trace. Le partage par GROUPE reste permis — c'est ainsi que les
certificats se partagent sur un système bien tenu, et punir cela punirait la
bonne pratique au lieu de la mauvaise.

### La relève verrouille la boîte, et le verrou est un `flock`

Écrit le 2026-08-29. La RFC 1939 §3 veut un accès exclusif pendant toute une
session POP3 : deux sessions qui effacent en même temps se marcheraient dessus,
et le second `QUIT` porterait sur des numéros qui ne désignent plus rien.

Un fichier témoin donnerait l'exclusion — mais il **survivrait à un arrêt
brutal**, et il faudrait alors décider au bout de combien de temps un verrou
devient « périmé ». Personne ne décide bien cela : trop court, on ouvre à deux ;
trop long, une boîte reste inaccessible après un simple redémarrage. `flock` est
relâché par le noyau à la mort du processus — il n'y a pas de verrou périmé, donc
pas de règle à se tromper.

Le fichier de verrou, lui, **reste en place** : l'effacer à la fin ouvrirait une
course où deux sessions verrouillent deux fichiers différents portant le même
nom.

### Un compte, une boîte — et la fin du fourre-tout

Écrit le 2026-08-29. Le nom du compte est **aussi le nom du répertoire de sa
boîte** (`<maildir>/<compte>/`), et ses adresses d'enveloppe sont une liste.

**Ce que cela change, et ce n'est pas mince** : accepter tout ce qui arrivait
dans un domaine hébergé faisait de ce serveur un fourre-tout —
`n.importe.qui@example.com` était accepté, écrit sur le disque, et jamais lu.
C'est ainsi qu'on remplit un disque avec du courrier que rien n'attend.
Désormais, une adresse qu'aucun compte ne déclare est refusée par un `550`.

`--hosted` ne sert donc plus à accepter : c'est la liste de ce que le serveur
déclare servir, confrontée aux adresses des comptes **une fois, au démarrage**.
Ce qui était une seconde règle d'acceptation est devenu une déclaration
contrôlée, ce qu'elle voulait dire depuis le début.

**Un seul champ pour l'identité et le répertoire**, et c'est une frontière de
sécurité : un login de `../../etc` ferait écrire hors de la racine. Le contrôle
(`ams_auth::check_login`) a lieu à l'écriture du magasin ET à sa lecture, parce
qu'un fichier peut arriver autrement que par notre outil.

**Un message, plusieurs boîtes** : un `RCPT` par destinataire, un seul `DATA`.
Le message est donc écrit dans chaque boîte, en parallèle. Un lien matériel
coûterait moins de place, mais suppose un même système de fichiers — ce que rien
ici ne garantit — et fait partager une inode entre des comptes qui n'ont rien à
partager. Le choix est fait dans ce sens et il coûte de la place.

Enfin, une limite honnête : les `rename` sont atomiques **un par un, pas
ensemble**. Un échec au milieu d'une remise à plusieurs laisse les premiers
remis, et le pair réessaiera — il recevra alors le message en double dans ces
boîtes-là. Le doublon est moins grave que la perte.

**La file de réémission ne change rien à cela, et ce n'est pas un oubli** : elle
sert à ce qui SORT. Un `4yz` rendu au pair laisse la responsabilité du message
chez lui, où elle est bien — c'est LUI qui a l'expéditeur au bout du fil. Prendre
en charge un message pour ne le remettre qu'en partie ferait porter à ce serveur
un échec que le pair sait mieux traiter.

### Le magasin d'identifiants est UN AUTRE fichier

Décidé le 2026-08-28. Le chemin est nommé dans la configuration
(`accounts @11`), le contenu vit ailleurs, sous son propre schéma
(`ams-accounts.capnp`). Trois raisons, et chacune suffirait : les deux ne
changent pas au même rythme, ils ne méritent pas les mêmes permissions, et une
fuite de l'un n'est pas une fuite de l'autre.

**Argon2id, m = 19456 Kio, t = 2, p = 1** — la première des configurations
équivalentes de l'OWASP *Password Storage Cheat Sheet*. `Argon2id` et non
`Argon2i` ni `Argon2d` : c'est l'hybride, celui que la RFC 9106 §4 recommande
quand on ne sait rien de l'attaquant, ce qui est notre cas. Ces chiffres sont
écrits ici parce qu'on les changera un jour, et qu'il faudra alors savoir ce
qu'on remplace.

#### Le coût est le sujet, et il se retourne contre nous

Dix-neuf mébioctets par vérification, c'est ce qui rend une attaque par
dictionnaire coûteuse. C'est aussi une **amplification** : quelques octets sur le
fil deviennent 19 Mio chez nous. Deux cent cinquante-six connexions simultanées
réclameraient cinq gibioctets.

Le serveur borne donc à **quatre vérifications simultanées** (`ams-server`,
`VERIFICATIONS_SIMULTANEES`), sous `block_in_place` : le pire cas tient dans
76 Mio, les tentatives excédentaires attendent leur tour sur un fil bloquant, et
l'ordonnanceur asynchrone n'est jamais bloqué. C'est la contrainte C7 dans les
deux sens à la fois — la sécurité prime, et elle ne doit pas devenir le levier.

#### Trois contrôles au chargement, plutôt que trois surprises plus tard

1. **Un nom en double est refusé.** Deux empreintes pour un nom, c'est une
   question sans réponse ; le premier arrivé l'emporterait en silence, et
   l'administrateur croirait avoir changé un mot de passe.
2. **Une empreinte sous le plancher est refusée, en nommant le compte.** Une
   vérification Argon2 emploie les paramètres inscrits DANS l'empreinte — c'est
   ce qui permet de les faire évoluer sans invalider les comptes. C'est aussi ce
   qui rend ce contrôle indispensable : un compte haché en `m=8,t=1` serait
   vérifié en `m=8,t=1`, et le magasin paraîtrait sain.
3. **Un magasin lisible par tout le monde empêche le démarrage.** Ce ne sont que
   des empreintes, mais c'est un **dictionnaire de noms** offert à qui a un
   compte sur la machine, et le matériel d'une attaque hors ligne qu'aucun garde
   ne compte.

#### Ce qu'un refus ne dit pas

Un compte inconnu passe tout de même par une vérification, contre une empreinte
de personne (`ams_auth::DUMMY_HASH`). Sans elle, l'écart de temps entre « ce
compte n'existe pas » et « ce mot de passe est faux » rendrait le magasin
énumérable **sans en connaître un seul mot de passe**. Un test vérifie que cette
empreinte porte bien les paramètres du produit : le jour où ils changeront sans
qu'elle suive, l'écart reviendrait.

Le mot de passe, lui, ne passe **jamais** par la ligne de commande :
`air-mail-admin account add` le lit sur l'entrée standard. Ce que `ps` affiche,
tout le monde le lit.

## C12 — Deux exécutables, aux noms distincts

| Binaire | Rôle |
| --- | --- |
| `air-mail-server` | le serveur |
| `air-mail-admin` | contrôle et configuration |

L'outil d'administration est le **seul** moyen de produire et de lire un fichier
de configuration (C11).

**Outillé par** : les deux binaires existent et servent.

`air-mail-server` assemble les pièces et ne contient **aucune logique de
protocole** — pas même le `421` qui refuse une source trop pressée, qui vient de
la session. Il refuse le superutilisateur avant d'ouvrir un port, et écoute par
défaut sur `2525` : un port privilégié serait inatteignable sans les privilèges
que C10 interdit.

`air-mail-admin summary` relit une boîte. Ce n'est pas une commodité : c'est la
reconstruction de C13 exécutée à la demande, celle qui prouve que les fichiers
suffisent à retrouver ce que l'index dirait.

**Depuis 0.2.20, elle ne fait QUE relire.** Elle ouvrait la boîte, donc adoptait
les fichiers sans UID et réécrivait l'index avec une nouvelle réserve — sur une
boîte que le serveur tenait ouverte, c'était donner des UID que le serveur, qui
garde son compteur en mémoire, donnerait à son tour. `ams_store::inspect` relit
les noms et l'index sans rien écrire.

**Les commandes de configuration n'existent pas**, parce que le format de C11
n'existe pas. Le serveur se règle en attendant par sa ligne de commande — ce qui
n'enfreint pas C11, qui parle d'un FICHIER, mais ne la satisfait pas non plus.

## C13 — Le courrier est stocké en fichiers bruts, disposition Maildir

Un fichier par message, contenu brut RFC 5322, atomicité par `rename()` de `tmp/`
vers `new/`, drapeaux portés par le nom du fichier. Aucun verrou.

### L'index : Cap'n Proto, et reconstructible depuis les fichiers

Maildir ne porte pas d'identifiant stable, alors qu'IMAP exige des UID stables et
croissants sous une `UIDVALIDITY` donnée. Un **index binaire Cap'n Proto** — même
format que la configuration (C11) — porte les UID, les drapeaux et la
`UIDVALIDITY`.

**Les fichiers restent la seule source de vérité. L'index est reconstructible
depuis eux** (décision du 2026-08-28). Un index qui ne le serait pas deviendrait
une seconde source de vérité, qui peut diverger de la première sans que rien ne le
signale.

### Ce que « reconstructible » exige vraiment, et ce n'est pas évident

Reconstruire un index, ce n'est pas le recalculer *d'une manière ou d'une autre* :
c'est retrouver **exactement les mêmes UID**. Un UID déduit d'un ordre — la date
de modification, l'ordre de lecture du répertoire — n'est pas stable : il change
au premier fichier restauré depuis une sauvegarde, et le client resynchronise
toute la boîte.

**Donc l'UID vit dans le nom du fichier**, pas seulement dans l'index. La partie
unique d'un nom Maildir est opaque et libre — hors `:` et `/` — ce qui suffit à
l'y porter.

La propriété qui en découle est vérifiable, et c'est elle qu'il faudra défendre
par un test : **perdre l'index coûte un parcours de répertoire, jamais une
resynchronisation client**. La `UIDVALIDITY` n'a alors aucune raison de changer —
et c'est bien ce qu'on veut, car la changer force chaque client à retélécharger
l'intégralité de la boîte.

### Où vit le code, et pourquoi pas dans `ams-store`

La logique de reconstruction — d'une liste de noms de fichiers vers un index — est
la partie critique, et elle ne fait **aucune entrée-sortie**. Elle vit donc dans
`ams-index` (étage 2), avec le codec Cap'n Proto de l'index, et relève du 100 % de
[C2](#c2--100--de-couverture-sur-les-protocoles).

`ams-store` (étage 3) ne fait que fournir les noms et écrire les octets. Ce
découpage n'est pas une élégance : le gate de couverture travaille **par crate**,
donc une logique critique laissée dans une crate d'entrée-sortie serait, de fait,
non couverte.

L'index s'écrit comme un message se dépose — par `rename()` atomique. Un index
douteux **se reconstruit plutôt que se répare** : c'est peu cher, et cela évite
d'avoir à faire confiance à des octets dont on doute.

**Outillé par** : `ams-index` pour les noms, les drapeaux, la reconstruction et
la **réconciliation** de l'index avec les fichiers — sans entrée-sortie, couvert
à 100 %, et fuzzé sur l'aller-retour de l'UID ; `ams-config` pour le codec du
fichier ; et `ams-store` pour la boîte elle-même, dont les tests éprouvent les
trois propriétés qui comptent : l'`UIDVALIDITY` survit à une réouverture, un
index perdu la fait changer sans perdre un seul UID, et un index illisible se
comporte exactement comme un index absent.

**Ce qui est fait** : arrivée par `rename()` atomique, UID dans le nom (`,U=`),
adoption des messages déposés par un autre outil, nettoyage de `tmp/` même quand
une remise est abandonnée, et **deux `fsync`** — le fichier avant le `rename`, le
répertoire après. La seconde est celle qu'on oublie : un `rename` n'est durable
que lorsque le répertoire qui le porte l'est, et un serveur qui répond `250` sans
cela n'a pas pris la responsabilité du message, il l'a promise (RFC 5321 §6.1).

### La persistance de l'index, et pourquoi elle tient en deux nombres

Écrite le 2026-08-28, en Cap'n Proto comme cette contrainte le veut
(`ams-index.capnp`). Le fichier vit dans la racine de la boîte — ni `cur/`, ni
`new/`, ni `tmp/`, où tout outil Maildir le compterait comme un courrier
illisible.

**Il ne porte QUE ce que les noms de fichiers ne portent pas**, et ce refus est
la décision de conception. Un index Maildir classique recopie la liste des
messages pour éviter un parcours de répertoire ; celui-ci s'en abstient, parce
que recopier ce que les noms disent déjà créerait une **seconde source de
vérité**, capable de diverger de la première sans que rien ne le signale. L'UID,
les drapeaux et la taille sont dans les noms : ils y restent.

Restent deux nombres qu'aucun nom ne peut porter :

1. l'`UIDVALIDITY`, qui appartient à la BOÎTE et non à un message ;
2. le **filigrane** des UID, qui doit survivre à l'effacement du message portant
   le plus grand. Sans lui, effacer le dernier message ferait recommencer la
   numérotation — et un client verrait, sous un numéro qu'il croit connaître, un
   message qui n'est pas celui-là.

**Le filigrane est écrit EN AVANCE, par tranches de 256.** Le réécrire à chaque
remise coûterait deux `fsync` de plus par message ; ne l'écrire qu'à l'ouverture
laisserait le trou décrit ci-dessus. La réservation ferme ce trou pour un
`fsync` toutes les 256 remises, au prix de **trous dans la numérotation** après
un arrêt brutal — jusqu'à 255 UID sautés. La RFC 9051 §2.3.1.1 les autorise
explicitement : un trou ne coûte rien à personne, un UID réattribué coûte cher.

**Un index illisible est un index ABSENT, pas une panne.** Fichier manquant,
octet retourné, message tronqué : les trois mènent au même endroit — on
reconstruit depuis les fichiers, et l'`UIDVALIDITY` change. Refuser d'ouvrir la
boîte transformerait un octet retourné en indisponibilité, alors que tous les
messages sont là et que leurs UID le sont aussi.

Le prix de cette reconstruction est nommé : **tous les clients resynchronisent
la boîte entière**. C'est ce que l'`UIDVALIDITY` sert à dire, et c'est pourquoi
elle ne doit changer QUE là.

**Ce qui n'est pas fait non plus** : `ams-store` n'implémente pas le trait
`Delivery` de la boucle — l'adaptation appartient au binaire, qui connaît les
deux. Et elle **bloque** : `commit` fait deux `fsync`, donc l'adaptation devra
passer par `spawn_blocking`.

## C14 — Échange de clés post-quantique obligatoire

Le serveur **doit toujours offrir `X25519MLKEM768`** (point de code `0x11ec`), et
le préférer à tout autre groupe. Des groupes classiques restent offerts derrière
lui, pour les pairs dont la pile TLS ne sait pas encore faire de post-quantique.

**QUATRE GROUPES, ET NON DEUX** — énumérés le 2026-09-06 depuis le fournisseur
lui-même, dans l'ordre où rustls les essaie :

    0. X25519MLKEM768     ← préféré, et c'est l'obligation
    1. X25519
    2. secp256r1
    3. secp384r1

Les trois derniers viennent de `rustls-rustcrypto` : ce dépôt place l'hybride en
tête et **garde la liste amont derrière**. Cette entrée disait « `X25519` reste
offert en second » et s'arrêtait là — vrai du second, muet sur les deux
suivants.

L'obligation porte sur le **serveur**, pas sur le client : ce groupe doit être
présent et préféré dans toute configuration ; aucune n'a le droit de le retirer.

### Le résidu accepté, et il est nommé

Un pair sans post-quantique obtient l'un des trois groupes classiques — celui
qu'il offre et que rustls rencontre en premier —, et cette connexion-là **n'est
pas protégée** contre « intercepter aujourd'hui, déchiffrer demain ». C'est le prix
de l'interopérabilité, il est payé les yeux ouverts, et il ne doit pas être
présenté autrement — notamment pas dans une documentation qui annoncerait « le
serveur est post-quantique » sans dire « quand le pair le veut bien ».

Décision du 2026-08-28, après avoir écarté l'option « seul groupe offert », qui
aurait fait échouer la poignée de main de tout pair sans PQ — y compris en SMTP
entrant, où le pair n'est pas de notre ressort.

### Ce qui a été écrit, parce que rien ne le fournissait

`rustls-rustcrypto` **n'a aucune trace de ML-KEM** : ni feature, ni une seule
occurrence dans son code (vérifié le 2026-08-28 sur le dépôt amont). Le seul
fournisseur `rustls` qui offre `X25519MLKEM768` est `aws-lc-rs`, qui embarque du
C — ce que [C4](#c4--tls-13-au-minimum) exclut.

La voie pure Rust existe, et elle a été vérifiée avant d'être décidée :

- `rustls` 0.23 **connaît déjà le point de code** — `X25519MLKEM768 => 0x11ec`
  dans `msgs/enums.rs` ;
- `rustls::crypto::SupportedKxGroup` et `ActiveKeyExchange` sont des traits
  **publics**, donc implémentables hors de la crate ;
- `ml-kem` 0.3.2 (RustCrypto) est pur Rust, `no_std`, sans dépendance C — et
  c'est **exactement la version qu'Air épingle**, qu'il a validée contre les
  vecteurs FIPS 203, mesurée en temps constant (dudect) et fuzzée en
  décapsulation ;
- `x25519-dalek` est déjà une dépendance de `rustls-rustcrypto`.

`ams-tls` porte donc une implémentation de `SupportedKxGroup` composant ces deux
primitives, **préfixée** aux `kx_groups` du fournisseur (`ams-tls::kx` et
`ams-tls::provider`, écrites le 2026-08-28).

### Ce que cela nous fait posséder — et ce n'est pas rien

Aucune primitive n'est inventée : ML-KEM-768 et X25519 viennent de crates
auditées. Mais **le combinateur hybride et son encodage sur le fil deviennent
notre code**, et c'est du code critique. Il ne suffit pas qu'il compile :

- l'ordre exact des octets (clé d'encapsulation, chiffré, et concaténation des
  deux secrets partagés) doit être **relevé dans la spécification**, jamais
  reconstitué de mémoire — deux moitiés interverties donnent un handshake qui
  échoue en interopérabilité et réussit contre soi-même ;
- des **vecteurs de test** et une **interopérabilité vérifiée contre une
  implémentation de référence** (OpenSSL 3.5+, `aws-lc-rs`) sont exigés avant que
  cette ligne quitte le statut « écrite » ;
- la crate étant sans entrée-sortie, elle relève du 100 % de
  [C2](#c2--100--de-couverture-sur-les-protocoles) — les deux branches, avec et
  sans PQ, sont à couvrir.

### La spécification a été lue, et elle avait un piège

La source est `draft-ietf-tls-ecdhe-mlkem`, **récupérée et lue le 2026-08-28**,
et non reconstituée. Son §3.1.3 dit que pour `X25519MLKEM768` le secret ML-KEM
vient **en premier** dans la concaténation — « pour des raisons historiques » —
alors que le même document met l'ECDH en premier pour `SecP256r1MLKEM768`. Deux
groupes du même brouillon, deux ordres opposés : c'est exactement le genre de
détail qu'une reconstitution de mémoire rend faux avec assurance.

Au passage, une leçon sur les sources : la RFC 9814 avait été citée de mémoire
comme étant ce hybride. Elle traite en réalité de SLH-DSA dans CMS. Une référence
plausible et fausse est pire qu'une référence absente.

### Interopérabilité : VÉRIFIÉE, avec sa date et ses limites

`crates/ams-tls/tests/interoperabilite.rs` monte un `ServerConfig` sur notre
fournisseur (TLS 1.3 seul, certificat P-256 auto-signé fabriqué à la volée) et
fait venir dessus un **`openssl s_client` réel** contraint à
`-groups X25519MLKEM768 -tls1_3`.

Résultat obtenu le **2026-08-28 contre OpenSSL 3.6.3** :

```
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
```

Ce que cette preuve vaut, exactement : la poignée de main ne se termine que si
les deux camps calculent **le même secret** — le MAC du message `Finished` en
dépend. Une inversion des deux moitiés du secret partagé passerait tous nos tests
internes (nous serions faux des deux côtés) et échouerait ici. C'est là toute la
raison d'être de ce test.

Ses limites, écrites plutôt que tues :

- **Ce n'est pas un gate de CI.** Les images GitHub livrent OpenSSL 3.0, qui
  ignore ce groupe. Le test se **saute bruyamment** — il annonce la version
  trouvée et pourquoi il ne conclut pas — au lieu de passer en silence, ce qui
  serait un vert mensonger. C'est donc une vérification **manuelle**, à rejouer
  sur une machine ayant OpenSSL 3.5+, et cette ligne dit sa date pour qu'on sache
  quand elle a été rejouée.
- **Pas encore de vecteurs FIPS 203 rejoués ici.** `ml-kem` les valide chez lui,
  et Air les a rejoués sur cette même version épinglée ; ce que nous n'avons pas,
  ce sont des vecteurs pour *le combinateur*, qu'aucune source normative ne
  publie encore.

**Outillé par** : `air-tls`, dans le dépôt d'Air depuis 0.2.72 (couverte par la CI d'Air, et non plus par le C2 d'ici),
ses tests unitaires — dont le refus d'un point X25519 d'ordre faible **des deux
côtés** (RFC 8446 §4.2.8.2) et la propagation d'une panne de la source d'aléa —
la cible de fuzzing `fuzz_air_tls_kx` (dans Air ; `fuzz_ams_tls_kx` ici jusqu'à 0.2.71), et le test d'interopérabilité ci-dessus,
**manuel**.

Depuis le 2026-08-28, `ams-loop-tokio` conduit `STARTTLS` (RFC 3207) et
`crates/ams-loop-tokio/tests/starttls.rs` fait monter en chiffrement un vrai
`openssl s_client -starttls smtp` **sur la boucle elle-même**. Celui-là tourne en
intégration continue : il n'exige aucun groupe post-quantique, un OpenSSL 3.0 y
négocie `X25519`. Sur une machine récente, il négocie `X25519MLKEM768` — observé
le 2026-08-28 avec OpenSSL 3.6.3.

**Depuis le 2026-08-28, le serveur livré chiffre.** Le schéma porte une section
`Tls` ([C11](#c11--la-configuration-est-un-fichier-binaire-capn-proto)), et
`crates/ams-server/tests/chiffrement.rs` lance le **vrai exécutable** sur une
vraie configuration binaire, puis y envoie un `openssl s_client -starttls smtp`.
C'était la marche qui manquait : la boucle savait chiffrer depuis la veille, et
le serveur servait pourtant en clair. Seul un test qui monte tout l'assemblage
pouvait voir la différence — et son jumeau vérifie l'autre moitié, à savoir
qu'un serveur SANS certificat n'annonce pas `STARTTLS`.

**Une paire dépareillée est refusée depuis le 2026-09-05**, au démarrage comme au
rechargement. Elle ne l'était pas : `rustls` documente que `with_single_cert`
refuse une clé qui ne correspond pas au certificat, mais avec
`rustls-rustcrypto` la clé de signature ne sait pas rendre sa clé publique, et
`keys_match` rend `Unknown` — que `from_der` traite comme un succès.

Ce n'est pas l'amont qui a appris : c'est ce serveur qui vérifie désormais
lui-même, en signant quelques octets et en vérifiant la signature CONTRE le
certificat. Voir [la tranche qui l'a fermée](#un-certificat-lu-une-fois-et-jamais-relu).

### Le binaire a porté DEUX X25519 pendant six semaines

Trouvé le 2026-10-08, en relisant le graphe pour une autre raison. Depuis
`b7e53e902` — le 2026-08-28, le commit même qui a posé l'échange de clés
hybride —, `Cargo.lock` portait `x25519-dalek` **deux fois** : la **2.0.1**, que
notre manifeste demandait pour la moitié classique du KEX, et la **3.0.0**, que
`rustls-rustcrypto` demande pour TLS. Notre exigence écrivait `"2"` quand celle
d'amont écrivait `"3"` ; cargo a résolu les deux, et c'est tout ce qu'il avait à
faire.

**Ce n'est pas de l'embonpoint.** C'est une version qu'on croit avoir montée et
qui tourne encore, sous la crate qui fait la moitié classique de l'échange de
clés que cette contrainte-ci rend obligatoire — et un avis de sécurité sur la
2.x qu'on lirait en se croyant couvert par la 3.0.

Le manifeste l'interdisait déjà, mais seulement à propos de `rsa`, et en prose :
« en prendre une autre mettrait DEUX `rsa` dans le binaire — deux
implémentations de la même arithmétique, dont une seule serait revue le jour
d'un avis de sécurité ». La règle était juste et **rien ne la vérifiait**.

Le passage en `"3"` n'a demandé aucun changement de code, et
`scripts/check-doublons.sh` compte désormais, dans les DEUX verrous, chaque
crate que nous déclarons nous-mêmes — le périmètre exact du défaut : notre
déclaration qui diverge de celle d'une dépendance qui la tire aussi.

---

## Ce que les contraintes ont changé dans le dépôt

`ams-rt` et `ams-rt-std` ont été **supprimées**. Elles offraient une abstraction
d'exécution — traits `Listener` / `Stream` / `Clock`, et une implémentation sur
`std::net` — que C1 et C5 rendent inutile : puisque chaque moteur porte sa propre
boucle et que la logique est une machine à états, il n'y a rien à abstraire.

C'étaient les deux seules crates implémentées et testées du dépôt. Les garder
aurait laissé dans l'arbre une couture que l'architecture retenue n'emprunte pas,
et une couture inutilisée finit par être utilisée.

## L'état réel, sans complaisance

**Trois protocoles sont servis, par un vrai binaire, contre de vrais fichiers** :
SMTP en réception (avec `STARTTLS`, `AUTH PLAIN`, SPF, DKIM, DMARC et remise
Maildir), SMTP à l'émission (rapports DMARC), POP3, et IMAP — `SELECT`,
`EXAMINE`, `CLOSE`, `UNSELECT`, `LIST`, `STATUS`, `FETCH`, `STORE`, `EXPUNGE`,
`SEARCH`, `COPY`, `MOVE`, `APPEND`, `CREATE`, `DELETE`, `RENAME` et leurs formes
`UID`. Chacun a été éprouvé de bout en bout contre le binaire, et pas
seulement en tests.

**HTTP est servi, en h2 et en h3** : `ams-proto-http` porte la sémantique de
RFC 9110, `ams-proto-h2` et `ams-proto-h3` le cadrage, et les deux ports
s'ouvrent — sur TLS, et seulement sur TLS. L'API REST y sert le courrier, les
jetons, la supervision, la soumission, et l'administration en lecture. HTTP/3
traverse une pile QUIC écrite ici, et l'extinction se dit en deux temps.

**Cette phrase disait « en cours, et aucun port HTTP n'est ouvert » longtemps
après que ce fut faux.** C'est le défaut que ce registre existe pour empêcher, et
il l'a commis sur lui-même : une section qui s'intitule « l'état réel » est celle
qu'on relit le moins, parce qu'on croit la connaître.

Sont outillées : C1 (les trois étages, et la couverture qui n'est exigible que
parce qu'ils sont séparés), C2 (le gate mesure 55 411 régions sur 29 crates,
toutes couvertes — et il compare des comptes, non un pourcentage arrondi), C3
(les lints, l'absence d'allocation dans les décodeurs, et 65 cibles de fuzz dont
la CI vérifie qu'elle les lance toutes), C4 (`ams-tls` n'offre que
TLS 1.3), C6 (les décodeurs refusent le CR et le LF isolés ; `AUTH`, `USER`/`PASS`
et `LOGIN` sont refusés hors chiffrement, sans réglage pour le rétablir), C8
(`ams-guard`, câblé sur les trois services), C9 (DKIM vérifié, SPF et DMARC
évalués, rapports agrégés et d'échec composés et émis), C10 (`refuse_root`,
appelé avant tout le reste), C11 (le serveur ne se règle QUE par un fichier
Cap'n Proto), C12 (les deux binaires aux noms distincts), C13 (Maildir, index
persistant, et lecture sans verrou côté IMAP), C14 (`X25519MLKEM768` en tête).

**La contrebande SMTP est fermée** : la phase de données n'accepte que
`<CRLF>.<CRLF>`, refuse tout `CR` ou `LF` isolé, et le fuzz éprouve que le
découpage des lectures ne change rien au verdict. **`BDAT` (RFC 3030) est servi
depuis le 2026-09-02**, et il ferme la même porte autrement : la longueur est
annoncée, il n'y a donc plus de délimiteur à chercher — donc plus d'endroit où
deux serveurs pourraient couper différemment. Le `CR` et le `LF` isolés y restent
refusés, parce que ce qu'on dépose repart un jour chez un voisin qui, lui, coupe
sur le point.

> **0.2.80 (2026-12-20) — un `DATA` refusé avant sa fin ferme la connexion.** Fin de ligne
> fautive, ligne ou message trop longs, trop de `Received:` : le refus part aussitôt, puis le
> serveur ferme son sens et jette ce qui arrive encore — une minute au plus, et au plus la
> taille du plus gros message accepté. Un pair qui finit d'envoyer dans ces bornes lit donc
> son code avant la coupure. Aucun message n'est perdu en silence : celui-ci a reçu son refus,
> et les suivants n'ont reçu aucun accord.
>
> **Un `BDAT` refusé se jette, ou ferme la connexion.** Si la taille annoncée tient sous la
> borne d'un message, exactement ces octets sont lus et jetés, la réponse part ensuite (§2 de
> RFC 3030), et la session continue. Si elle est illisible ou dépasse la borne, la réponse
> part aussitôt et la connexion se ferme comme pour `DATA`.
>
> **Deux commandes hors de leur place sont refusées (`503`)**, sans quitter la transaction :
> `AUTH` une fois `MAIL` accepté (§4 de RFC 4954), et `RCPT` après le premier `BDAT` — le
> message est déjà ouvert vers ses destinataires. Un client qui veut s'authentifier envoie
> `RSET` d'abord.

La file de réémission des messages sortants, elle, N'EST PLUS DE CETTE LISTE :
`ams-queue` retient ce qu'on ne peut pas remettre tout de suite, réessaie en
doublant l'attente, et rend compte au chemin de retour quand elle renonce.

L'interface HTTP, elle, N'EST PLUS DE CETTE LISTE : l'API REST se sert en HTTP/2
et en HTTP/3, avec ses jetons, sa soumission et son administration en lecture.
Ces deux phrases-ci disaient le contraire longtemps après que ce fut faux — et
c'est exactement ce que ce registre existe pour empêcher.

**Toutes les commandes de RFC 9051 répondent** — plus aucune ne reçoit un
`NO [UNAVAILABLE]`, et la méthode qui l'écrivait a disparu du code —, et les
options que §E dit absorbées dans le protocole de base le sont aussi :
NAMESPACE, UNSELECT, UIDPLUS, ESEARCH, SEARCHRES, ENABLE, IDLE, SASL-IR,
LIST-EXTENDED, LIST-STATUS, MOVE, LITERAL-, le côté FETCH de BINARY.

**Les MOTS-CLEFS y sont aussi**, ceux de §E.15 : `$MDNSent`, `$Forwarded`,
`$Junk`, `$NonJunk` et `$Phishing`, avec les critères `KEYWORD` et `UNKEYWORD`.
L'ensemble est FERMÉ, et `PERMANENTFLAGS` n'annonce donc pas `\*` : ce serait
promettre qu'on accepte tout mot-clef nouveau.

**LA MANIÈRE DONT ON S'EN EST APERÇU MÉRITE D'ÊTRE NOTÉE.** Deux fois de suite,
une énumération complète d'une chose a servi à conclure la complétude d'une
autre : les COMMANDES étaient toutes servies, donc le protocole l'était ; puis
les OPTIONS de §E l'étaient aussi, donc le protocole l'était. Il ne l'était
toujours pas. **Une liste complète d'une chose ne prouve rien d'une autre**, et
la seule vérification qui vaille est la confrontation à l'ABNF de §9, mot par
mot — pas à sa propre liste.

Ce qui reste hors du serveur : **rien de connu**. Cette ligne annonçait « la file
de réémission des messages sortants », et c'était faux — elle existe, elle est
câblée, et [la liste v1](v1.md) le mesure plutôt que de le croire.

## Un magasin qui n'accepte plus d'écriture, et ce que le pair en apprend

Tout exploitant de serveur de courrier finit par poser la même question : **que
se passe-t-il quand le disque est plein ?** La réponse a été mesurée le
2026-09-06, en rendant le maildir inécrivable — ce qu'un disque plein fait subir
au serveur, sans avoir à remplir un disque.

| état du magasin | ce que le pair reçoit |
|---|---|
| normal | `250 2.0.0 Message accepted` |
| **inécrivable** | **`451 4.3.2 Message not accepted, try again later`** |
| rétabli | `250` — le service repart seul |

### POURQUOI `451` EST LA SEULE BONNE RÉPONSE

Un `250` suivi d'une perte serait le pire : le pair efface sa copie, croit avoir
remis, et personne ne détrompe l'expéditeur.

Un `5xx` serait presque aussi mauvais : il est DÉFINITIF, et rejetterait du
courrier parfaitement légitime pour une panne de disque qui durera une heure. Le
pair renverrait un rapport de non-remise à un expéditeur qui n'y peut rien.

`451` dit « pas maintenant ». Le pair garde le message et réessaie — c'est
exactement ce que la file d'un MTA sert à faire.

### ET L'EXPLOITANT L'APPREND

    REMISE IMPOSSIBLE — le message ne s'écrit pas sous le maildir. Un disque
    plein ou des droits changés font ce refus, et il vaut pour TOUT le courrier
    entrant tant qu'il dure

Puis, à l'arrêt : « 1 message(s) qui n'ont pas pu être écrits sous le maildir ».
La ligne nomme les deux causes possibles sans se tromper de coupable — ce n'est
ni le pair, ni le message.

### CE QUE CETTE MESURE VAUT

Elle éprouve la propriété la plus coûteuse à découvrir en production : un serveur
qui perd du courrier en silence ne se remarque qu'après. Ici le refus est
temporaire, il est dit, il est compté, et le service repart de lui-même dès que
l'écriture redevient possible.

## Les quatorze contraintes, confrontées au serveur qui tourne

Ce registre promet, dans son préambule, de dire « ce qui la fait respecter
aujourd'hui ». Le 2026-09-06, chacune a été confrontée non à son code mais au
**serveur en marche**, ou au binaire livré.

| | ce qui a été mesuré | verdict |
|---|---|---|
| C1 | `check-etages` contre un `use std::fs` glissé dans un codec | tenue |
| C2 | deux régions inatteignables, refusées par le seuil | tenue |
| C3 | 66 cibles de fuzz, un `panic!` injecté, artefact écrit | tenue |
| C4 | TLS 1.2 reçoit l'alerte `protocol version` (70) ; 1.3 seul passe | tenue |
| C6 | `AUTH` non annoncé en clair, `AUTH PLAIN` → `538 5.7.1` ; ni `APOP` ni `CRAM-MD5` dans le code | tenue |
| C8 | 600 commandes par minute : la 200ᵉ remise est coupée net | tenue |
| C9 | le bit `AD` d'un résolveur non déclaré est effacé | tenue depuis ce jour |
| C11 | un fichier texte et un fichier tronqué, chacun refusé avec son diagnostic | tenue |
| C12 | `air-mail-admin` et `air-mail-server`, deux noms | tenue |
| C13 | `new/`, `cur/`, `tmp/`, et un message lisible tel quel | tenue |
| C14 | `X25519MLKEM768` négocié ; **mais la liste des groupes était sous-décrite** | corrigée |

### CE QUE C8 A DIT SANS QU'ON LE LUI DEMANDE

Un banc de mesure de débit s'est arrêté à **exactement 199 messages**. Trois
commandes par message, six cents commandes par minute : le garde avait fait son
travail, et le banc mesurait la protection au lieu du serveur.

C'est la meilleure façon de vérifier une limite — la rencontrer sans la chercher.

### CE QUE CETTE REVUE N'A PAS COUVERT

**C10** — le refus de démarrer en superutilisateur — n'a pas été éprouvé
directement : le faire demanderait de lancer ce serveur en root, ce qu'aucune
mesure ne justifie. Le code appelle `geteuid` et refuse ; c'est vérifié par ses
essais, pas par une exécution.

**C5** et **C7** ne se mesurent pas : la première dit quel moteur d'entrées-sorties
s'emploie par cible, la seconde arbitre entre sécurité et performance. Ce sont des
règles de conception, et ce qui les fait respecter est la revue.

### CE QUE LA REVUE A CHANGÉ

Une seule entrée sur quatorze était en écart, et l'écart était de PRÉCISION, non
de fond : C14 décrivait deux groupes de clés là où le serveur en offre quatre.
L'obligation — offrir et préférer le post-quantique — était tenue.

Onze contraintes confrontées au serveur vivant, une corrigée, deux hors de portée
d'une mesure et dites comme telles.

## Le `PIPELINING` qu'on annonçait coûtait quarante millisecondes par message

Ce serveur annonce `PIPELINING` dans son `EHLO` (RFC 2920) : le pair peut envoyer
`MAIL`, `RCPT` et `DATA` d'un trait, sans attendre chaque réponse. C'est ce que
font Postfix et Exim.

Mesuré le 2026-09-06, sur la même connexion et le même corps :

| mode | par message |
|---|---|
| commande par commande | 0,14 ms |
| **pipeliné — celui qu'on annonce** | **41,09 ms** |

**Deux cent quatre-vingt-treize fois plus lent dans le mode qu'on recommande
soi-même au pair.**

### CE QUE SONT CES QUARANTE MILLISECONDES

La signature de l'ACK retardé. Le pair envoie trois commandes d'un trait ; le
serveur écrit trois réponses courtes coup sur coup, et **Nagle retient les deux
dernières** jusqu'à l'acquittement de la première. Le pair attend un temporisateur
de TCP pour un travail que le serveur a expédié en cent microsecondes.

`TCP_NODELAY` n'était posé NULLE PART dans ce dépôt.

### POURQUOI LE DÉSACTIVER EST JUSTE ICI

Ce n'est pas une optimisation aveugle. **Ce serveur écrit des RÉPONSES, pas un
flot** : chacune est complète quand elle part, et il n'y a rien à agréger. Nagle
protège d'un tout autre usage — l'envoi octet par octet d'un client bavard — que
rien ici ne fait. Les quatre conducteurs qui acceptent des connexions le posent
donc : SMTP, IMAP, POP3 et l'API.

Après correctif : **0,11 ms** par message pipeliné, soit environ 9 400 par
seconde. Le pipeliné redevient plus rapide que le séquentiel, comme il doit
l'être.

### L'OBJECTION ÉVIDENTE, ET SA RÉPONSE

Désactiver Nagle multiplie-t-il les paquets ? On l'a vérifié plutôt que supposé :
le conducteur écrit `write_all(tour.reply())` puis `flush()` — **un seul appel par
réponse**. Une réponse est donc déjà un paquet, et rien n'est fragmenté par ce
changement.

Ce qui cesse, c'est la RÉTENTION des suivantes. Quand un pair pipeline, le
serveur lit ses trois commandes d'une traite — le commentaire de `connection.rs`
le dit : « plusieurs commandes peuvent tenir dans une seule lecture » — puis les
traite une par une, en répondant à chacune. Trois réponses, trois paquets, et
c'est le compte juste : une réponse de protocole EST une unité.

### CE QU'AUCUNE RELECTURE N'AURAIT TROUVÉ

Tout marchait. Les essais passaient, les quatre protocoles servaient, les clients
tiers relevaient leur courrier. **Il n'y avait pas de faute à voir dans le
code** — il y avait une option absente, et son absence ne se lit nulle part.

Ce défaut ne se voit qu'en mesurant, et seulement si l'on mesure le bon mode :
commande par commande, tout allait bien.

### CINQ INSTRUMENTS TROMPEURS AVANT D'Y ARRIVER

Un lecteur IMAP désynchronisé qui rendait l'état d'avant. Des surveillants
d'intégration continue qui accrochaient la mauvaise course. Une boucle de lecture
sans `recv`. Une recherche d'expression régulière quadratique. Une concaténation
quadratique. Et un sixième, après le correctif, qui jetait son tampon entre deux
attentes.

**Chaque fois, la même vérification a tranché** : comparer le temps de mur au
temps de CALCUL du sujet, lu dans `/proc`. Un sujet qui n'a rien consommé n'a rien
fait de lent. Et ici, il ne consommait rien parce qu'il attendait un temporisateur.

C'est la seule parade connue contre un banc menteur, et elle vaut d'être écrite :
**ne jamais rapporter une lenteur sans avoir mesuré ce que le sujet a consommé.**

## Le banc était quadratique, pas le serveur

Le 2026-09-06, une mesure d'échelle sur une boîte de 5 000 messages a donné ceci :

| plage | temps |
|---|---|
| `FETCH 1:1000 FLAGS` | 115 ms |
| `FETCH 1:2000 FLAGS` | 434 ms |
| `FETCH 1:4000 FLAGS` | 1 639 ms |
| `FETCH 1:5000 FLAGS` | 2 592 ms |

**Doubler le nombre de messages quadruplait le temps.** Médianes sur cinq
mesures, après chauffe, avec des écarts serrés : la donnée était propre, et le
diagnostic évident. Un `O(n²)` dans le cœur du `FETCH` — pour une boîte de
50 000 messages, la synchronisation initiale d'un client aurait pris des minutes.

### CE QUI A ÉVITÉ DE LE RAPPORTER

Une dernière vérification avant d'ouvrir la chasse : **le serveur CALCULE-T-IL,
ou attend-il ?** Le temps processeur du processus, lu dans `/proc`, pendant
chaque commande :

    1:1000   mur   114 ms   calcul serveur    0 ms   (0 %)
    1:2500   mur   669 ms   calcul serveur   10 ms   (1 %)
    1:5000   mur  2612 ms   calcul serveur    0 ms   (0 %)

**Zéro.** Le serveur ne faisait rien pendant ces 2,6 secondes : il attendait.

### CE QU'IL ATTENDAIT

Le banc. Le client d'essai relançait une recherche d'expression régulière sur
**tout le tampon accumulé** à chaque `recv` — un tampon qui grossit jusqu'à
124 Kio. La recherche coûtait donc `O(k × N)`, et c'est elle qui était
quadratique.

En bornant la recherche à la queue du tampon :

| plage | avant | après |
|---|---|---|
| `1:1000` | 115 ms | 77 ms |
| `1:2000` | 434 ms | 55 ms |
| `1:4000` | 1 639 ms | 105 ms |
| `1:5000` | **2 592 ms** | **154 ms** |

Un facteur dix-sept, et le comportement est LINÉAIRE — environ 30 µs par
message.

### CE QUE LE SERVEUR FAIT VRAIMENT, À 5 000 MESSAGES

    démarrage (index compris)          210 ms
    LOGIN (argon2id, 19 Mio)            39 ms
    SELECT INBOX                        17 ms
    STATUS INBOX (MESSAGES)              0 ms
    SEARCH ALL                          42 ms
    FETCH 1:* FLAGS                    187 ms
    SEARCH SUBJECT "…"                  83 ms
    FETCH <un message> BODY[]           42 ms

### LE MÊME PIÈGE À DIX FOIS L'ÉCHELLE, ET LE CORRECTIF NE SUFFISAIT PAS

Sur une boîte de **50 000** messages, `FETCH 1:* FLAGS` — 1,3 Mio de réponse —
prenait 4,4 secondes de temps de mur avec le banc CORRIGÉ. La même vérification
tranche encore :

    1:1000    mur   76 ms | serveur 10 ms | client   16 ms
    1:10000   mur  325 ms | serveur 20 ms | client  189 ms
    1:50000   mur 4409 ms | serveur 80 ms | client 4209 ms

**Quatre-vingts millisecondes de serveur pour cinquante mille messages** — 1,6 µs
par message. Les 95 % restants sont le client : borner la recherche d'expression
régulière ne suffisait pas, la concaténation `tampon += morceau` recopiant elle
aussi tout le tampon à chaque lecture.

Un banc a donc plusieurs façons d'être quadratique, et en corriger une ne prouve
rien sur les autres. Ce qui prouve, c'est de mesurer le CALCUL DU SUJET — et
cette mesure-là, elle, a dit deux fois la même chose.

### LA CONTRE-PRESSION EST RÉELLE, ET MESURÉE

`ServeOptions::max_connections` promet ceci : « Au-delà, l'acceptation attend
qu'une place se libère : le noyau garde les connexions en file, et le pair
patiente au lieu d'être refusé. C'est de la contre-pression, pas un refus. »

Éprouvé le 2026-09-06 avec un plafond de QUATRE :

    connexions 1 à 4   220 mail.essai.test ESMTP
    connexions 5 à 8   acceptées par le noyau, AUCUNE bannière — elles attendent

Et la moitié qui rend cette contre-pression correcte plutôt qu'un blocage : en
libérant une place, **la cinquième reçoit sa bannière en 0 ms**.

Les deux moitiés comptent. Sans la première, un pic de charge ferait refuser du
courrier légitime ; sans la seconde, le plafond serait un piège dont on ne sort
pas.

### CE QUE LE SERVEUR TIENT, À 50 000 MESSAGES

    démarrage (index compris)        1 295 ms
    LOGIN (argon2id)                    38 ms
    SELECT INBOX                       195 ms
    STATUS INBOX (MESSAGES)              0 ms
    SEARCH ALL                          50 ms
    FETCH 1:* FLAGS                     80 ms de calcul
    FETCH <un message> BODY[]           42 ms

Le démarrage et `SELECT` croissent linéairement — dix fois plus de messages,
six à onze fois plus de temps. `STATUS` et `SEARCH ALL` ne bougent presque pas.

### LA LEÇON, ET C'EST LA SECONDE DE LA JOURNÉE

Le registre porte déjà « un banc de mesure mal synchronisé invente des
défauts » — un lecteur à `sleep` fixe qui rendait l'état d'avant. Voici l'autre
moitié : **un banc peut être correct et rester trop lent pour ce qu'il mesure.**

La première espèce ment sur le CONTENU, la seconde sur le TEMPS. Contre la
seconde, une seule parade tient : comparer le temps de mur au temps de CALCUL du
sujet. Un sujet qui n'a rien consommé n'a rien fait de lent.

**Quatre instruments m'ont trompé le 2026-09-06** — un lecteur IMAP désynchronisé,
des surveillants d'intégration continue qui accrochaient la mauvaise course, une
boucle de lecture sans `recv`, et ce banc quadratique. Aucun n'a produit de
défaut rapporté à tort, mais le quatrième en était à une vérification près.

## Un banc de mesure mal synchronisé invente des défauts

Le 2026-09-06, en vérifiant que `STORE` fait bien ce que le `README` annonce —
« `+`/`-` fusionnent, `FLAGS` remplace » —, un banc d'essai a rendu ceci :

    STORE 1 FLAGS (\Seen)       puis FETCH →  (\Seen)
    STORE 1 +FLAGS (\Flagged)   puis FETCH →  (\Seen)        ← manquant
    STORE 1 FLAGS (\Answered)   puis FETCH →  (\Seen \Flagged)

Un décalage d'un cran, parfaitement régulier. **Cela ressemblait à un défaut
sérieux** : un drapeau posé qu'une lecture suivante ne voit pas.

### CE N'EN ÉTAIT PAS UN

Le banc lisait la socket après un `sleep` fixe, en prenant ce qui venait. Or
`STORE` répond lui-même par une ligne NON ÉTIQUETÉE — `* 1 FETCH (FLAGS …)` —
avant sa conclusion. Chaque lecture emportait donc un morceau de la réponse
précédente, et rendait l'état d'avant.

Avec un lecteur qui attend l'ÉTIQUETTE de la commande envoyée, la sémantique est
exactement celle qu'on annonce :

    FLAGS (\Seen)      →  (\Seen)
    +FLAGS (\Flagged)  →  (\Seen \Flagged)
    -FLAGS (\Seen)     →  (\Flagged)
    FLAGS (\Answered)  →  (\Answered)

### CE QUE CELA APPREND SUR LA MÉTHODE

Toute cette journée a consisté à MESURER plutôt qu'à relire — et c'est ce qui a
trouvé les défauts que la relecture ne voyait pas. Mais une mesure est un
instrument, et **un instrument mal réglé invente ce qu'il prétend constater**.

La règle qui en sort tient en une phrase : sur IMAP, un banc d'essai lit
jusqu'à l'étiquette, jamais pendant une durée. Les réponses non sollicitées
s'intercalent — c'est la conception du protocole, et §7 l'exige —, si bien qu'un
`sleep` ne délimite rien.

**Et la règle générale, elle, vaut au-delà d'IMAP** : avant de rapporter un
défaut mesuré, vérifier que c'est le sujet qu'on a mesuré et non l'instrument.
Ici, une seconde mesure a suffi ; sans elle, on aurait ouvert une chasse dans du
code correct.

## Le commentaire disait l'intention ; la configuration ne la tenait pas

`ci.yml` portait ceci, au-dessus de son groupe de concurrence :

> `main` est exclu de l'annulation — on ne veut pas perdre le verdict d'un
> commit intégré.

L'intention est juste. **Le réglage ne l'atteignait pas.**

`cancel-in-progress: false` protège la course QUI TOURNE. Il ne protège pas
celle QUI ATTEND : dans un même groupe, GitHub ne garde qu'une course en file, et
l'arrivée d'une troisième poussée annule la deuxième **avant que le moindre
travail ne démarre**.

### CE QUE CELA A COÛTÉ, ET QUAND ON S'EN EST APERÇU

Le 2026-09-06, `1e99bcd1` — la tranche qui cesse de croire le bit `AD` — a perdu
son verdict. Trois poussées rapprochées : la première tournait, la deuxième
attendait, la troisième l'a évincée. `gh run view` ne montrait aucun job, juste
`cancelled`.

**La consigne « lire la CI après chaque poussée » n'y pouvait rien** : elle
suppose qu'un verdict existe. Ici il n'y en avait pas, et c'est en le cherchant
qu'on a compris pourquoi.

Il a fallu relancer la course à la main. Puis, trois fois dans la même journée,
retenir une poussée en attendant que la file se vide — une contrainte de travail
née d'un réglage, pas d'une nécessité.

### LA CORRECTION, ET SON IRONIE

Sur `main`, chaque commit a désormais son propre groupe : rien ne fait la queue,
donc rien ne s'évince. Les PR ne changent pas — un groupe par branche, et
l'annulation qui va avec, puisque c'est le dernier état qui y compte.

**Le correctif lui-même n'a pas pu être poussé tout de suite** : une course
attendait, et le pousser l'aurait évincée. Il a fallu subir le défaut une
dernière fois pour le corriger.

### LA FORME, ENCORE

C'est la même que celle qui traverse toute cette journée : une prose exacte sur
ce qu'on VEUT, et un mécanisme qui fait autre chose. Elle s'est logée
successivement dans le code, dans la documentation, dans les scripts de contrôle
— et ici dans la configuration d'intégration continue, c'est-à-dire dans l'outil
censé attraper les autres.

## L'indice était écrit dans ce registre, et personne ne l'a lu comme tel

« La porte HTTP refusait l'usurpation sans le dire » disait ceci, en passant :

> `Usurpation` : un compte authentifié qui tente d'écrire au nom d'un autre
> (RFC 6409 §6.1). Elle avait été posée **sur le chemin de la remise seulement**.

La phrase était exacte. Elle servait à expliquer pourquoi la porte HTTP ne
comptait pas ses refus — et de là, on a corrigé le COMPTEUR.

**Personne n'a demandé ce que « sur le chemin de la remise seulement » laissait
dehors.** Mesuré le 2026-09-06 : un compte authentifié écrivait au nom d'un
collègue tant que le message restait dans une boîte d'ici. `250` en SMTP ; `400`
en HTTP pour le même message.

### CE QUE LES DEUX PORTES DISAIENT

| | porte HTTP | porte SMTP |
|---|---|---|
| où | entrée de `submissions` | `deposer_les_sortants` |
| quand | toujours | seulement si le message sort |
| local usurpé | `400` | **`250`** |

`ecrit_bien_en_son_nom` portait pourtant l'avertissement : « deux règles à deux
endroits finissent par ne plus dire la même chose ». C'est arrivé **un cran plus
loin que ce qu'il visait** : la LECTURE était bien la même — même fonction, même
routage —, c'est la PORTÉE qui a divergé. Une garde contre la duplication ne
protège pas d'une différence de placement.

### OÙ LA VÉRIFICATION POUVAIT ALLER, ET OÙ ELLE NE POUVAIT PAS

**Pas dans `finish`.** `self.corps` ne s'y remplit que pour les sortants, et
c'est délibéré : retenir en mémoire tout message entrant est ce que C3 interdit.
La première tentative l'y a posée et **refusait les soumissions légitimes**,
faute de corps à relire — le seul essai qui l'a dit fut le serveur vivant.

Elle vit dans `append`, là où l'EN-TÊTE se termine. Il est déjà retenu pour la
complétion de RFC 6409 §8, le `From:` n'est nulle part ailleurs, et c'est le plus
tôt possible : avant la remise, avant la file, avant la signature.

### UNE GARDE QUI EN FAISAIT DEUX, ET LA SECONDE A FAILLI PARTIR

En remontant l'appel, on a retiré celui du chemin sortant. Il portait DEUX
propriétés :

1. le `From:` doit router vers le compte ;
2. **il faut un compte.**

`ecrit_bien_en_son_nom` rend `false` faute de compte, et c'est ce `false`-là qui
interdisait à un pair NON AUTHENTIFIÉ de faire relayer son courrier. Le retirer
ouvrait un relais.

`sans_identite_verifiable_rien_ne_part` l'a dit en sept secondes : « une
transaction anonyme a émis ». C'est le meilleur argument de la journée pour cette
suite d'essais — elle a rattrapé une ouverture de relais écrite dans la minute.

**UNE GARDE QUI EN FAIT DEUX SE SÉPARE EN DEUX**, et chacune dit son nom. Sans
quoi la seconde disparaît avec la première, en silence, et rien ne la pleure.

## Ce que valent les onze barrières, éprouvé une à une

Le 2026-09-06, chaque barrière a été confrontée à un défaut qu'elle prétend
voir. **C'est la seule mesure qui dise quelque chose** : une barrière verte
depuis des mois prouve seulement qu'elle ne dit pas non.

`check-doublons` est née plus tard, le 2026-10-08, et elle a été éprouvée de la
même façon le jour même : **le verrou de `0850e42a1`, qui portait les deux
`x25519-dalek`, lui a été soumis tel quel**. Elle a nommé la crate, rendu les
deux versions, dit la commande de réparation, et sorti à 1. Le défaut n'était
pas injecté — il était réel, et vieux de six semaines.

| barrière | défaut injecté | verdict |
|---|---|---|
| `check-format` | une fonction mal indentée | attrapé |
| `check-etages` | `use std::fs` dans un codec | attrapé |
| `check-etages` | **une crate retirée du périmètre** | **PASSÉ** — corrigé |
| `check-compile` | un champ manquant dans une cible de fuzz | attrapé |
| `check-sans-c` | un `.o` déposé dans `target/debug/build` | attrapé |
| `check-couverture` | deux régions inatteignables | attrapé |
| `check-installation` | **un binaire `release` périmé** | **PASSÉ** — corrigé |
| `check-installation` | une option imprimée qui n'existe pas | attrapé |
| `check-paquet` | un `postrm` qui efface le courrier | attrapé |
| `check-paquet` | un `postinst` qui allume le service | attrapé |
| `check-paquet` | une racine de paquet en `0700` | attrapé |
| `check-paquet` | un `postinst` qui se répète à chaque montée | attrapé |
| `check-fuzz` | un `panic!` injecté dans une cible | attrapé |
| `check-dco` | pas de `Signed-off-by` | attrapé |
| `check-dco` | une attribution à un outil | attrapé |
| `check-dco` | un commit non signé | attrapé |

### LES DEUX QUI ONT LAISSÉ PASSER

Toutes deux portaient sur la DÉFINITION de ce qu'elles examinaient, jamais sur
l'examen lui-même :

- `check-etages` lisait son périmètre dans un tableau que rien n'épinglait ;
- `check-installation` éprouvait un binaire présent, sans regarder s'il était à
  jour.

**Une barrière a deux moitiés, et la seconde ne se garde pas toute seule.** Elle
n'échoue jamais — elle ne fait qu'imprimer un nombre, ou supposer un fichier.

### UNE VACUITÉ QUI SE DIT, ET QU'ON LAISSE

`check-dco` cherche sa base dans `origin/main`. Lancé APRÈS une poussée, la
plage est vide : il ne vérifie rien et sort à zéro.

Il le dit — « Aucun commit dans `origin/main..HEAD` — RIEN n'a été vérifié » —
et l'intégration continue lui passe une base explicite, si bien que le cas ne s'y
présente pas. **On le laisse tel quel** : une barrière qui annonce n'avoir rien
examiné ne ment pas. Ce qui mentirait serait un vert silencieux.

La consigne, elle, ne change pas : on le lance AVANT de pousser, jamais après.

## Le périmètre n'était épinglé par rien

`check-etages.sh` lit sa liste de crates dans `check-couverture.sh`. Mesuré le
2026-09-06 : **retirer une crate de cette liste est accepté en silence.**

Elle perd d'un coup son contrôle d'étage (C1) et son 100 % de couverture (C2).
Les dix barrières restent vertes. Le contrôle imprime seulement
« périmètre : 29 crates » au lieu de trente — une ligne que personne ne compare
à rien.

### CE N'EST PAS UNE FAILLE THÉORIQUE

C'est la manière la plus économique de faire taire les deux contraintes qui
gouvernent tout le dépôt. Pas en les contournant : en cessant de les appliquer,
sur une crate, par une ligne retirée d'un tableau.

Et l'oubli avait le même effet que la malveillance : une crate NEUVE, absente
des deux listes, échappait aux deux contraintes sans que quiconque l'ait décidé.

### CE QUI L'A TROUVÉ

La discipline appliquée aux contrôles NEUFS — les éprouver contre les défauts
qu'ils prétendent voir — n'avait jamais été appliquée aux ANCIENS. En la leur
appliquant, `check-etages` a passé la première épreuve (un `use std::fs` glissé
dans un codec : attrapé) et échoué à la seconde.

**Un contrôle peut avoir des dents pour ce qu'il examine, et aucune sur la
définition de ce qu'il examine.**

### DEUX CAMPS, ET RIEN ENTRE LES DEUX

Toute crate est désormais ou bien DANS le périmètre, ou bien nommée dans
`HORS_PERIMETRE` avec sa raison — les boucles, le magasin Maildir, l'écriture
atomique, les deux binaires, le client QUIC des essais. Il n'y a pas de
troisième cas.

Trois évasions ont été éprouvées :

| ce qu'on tente | ce qui l'attrape |
|---|---|
| retirer une crate du périmètre | le nouveau contrôle des camps |
| ajouter une crate sans la déclarer | le contrôle des tableaux du README, plus ancien |
| nommer une crate disparue | le nouveau contrôle des fantômes |

### CE QUE CELA DIT DES BARRIÈRES EN GÉNÉRAL

Une barrière a deux moitiés : ce qu'elle examine, et **la définition de ce
qu'elle examine**. La seconde ne se garde pas toute seule, et c'est la moins
regardée — elle n'échoue jamais, puisqu'elle ne fait qu'imprimer un nombre.

## « Présent » n'est pas « à jour » : une barrière qui interrogeait un fantôme

`check-installation.sh` ne construisait les binaires `release` que s'ils
**manquaient** :

    if [ ! -x target/release/air-mail-server ] || [ ! -x target/release/air-mail-admin ]; then
        cargo build --release --locked
    fi

Le 2026-09-06, on a découvert qu'il éprouvait depuis plusieurs tranches un
binaire vieux de plusieurs heures. `--resolver-trusted` avait été ajoutée,
documentée, éprouvée et poussée dans la journée — et le contrôle interrogeait un
`air-mail-admin` qui ne l'avait jamais connue.

**C'est pire qu'un contrôle absent.** Un contrôle absent ne dit rien ; celui-ci
rendait un verdict, sur autre chose que ce qu'on lui demandait.

### CE QUE CELA CONTAMINAIT

`check-paquet.sh` empaquette ce même `target/release`, et lui passait
`--sans-construire`. Un paquet pouvait donc être bâti, éprouvé en dix points, et
déclaré bon **en portant un binaire qui ne correspondait à aucune source**.

L'intégration continue, elle, partait d'un arbre neuf : ses binaires étaient
toujours frais. Le défaut ne vivait que sur la machine où l'on travaille — c'est
-à-dire là où l'on regarde le verdict avant de pousser.

### COMMENT IL S'EST TROUVÉ

En câblant un contrôle NEUF, sans rapport : celui qui vérifie que les options
imprimées par le SERVEUR existent dans `config write`. Il a échoué sur
`--resolver-trusted`, que la source documentait pourtant. Ce n'est qu'en
cherchant pourquoi qu'on a regardé la date du binaire.

**Un contrôle neuf trouve autant de défauts dans les anciens que dans le code.**

### LA CORRECTION, ET SON COÛT

`cargo build --release --locked`, sans condition. `cargo` est incrémental :
quand rien n'a changé, cela coûte une seconde. La condition ne faisait
économiser que ce qui n'était pas à économiser.

### UN CONTRÔLE QUE J'AI ÉCRIT, PUIS RETIRÉ

La première réponse fut de comparer le binaire empaqueté à `target/release`,
octet par octet. En l'éprouvant contre un défaut délibéré, il n'a rien vu — et
pour cause : `paquet.sh` COPIE depuis `target/release`, si bien que les deux
côtés viennent du même fichier. Abîmer l'un abîme l'autre.

**Une comparaison tautologique passe toujours, et rassure toujours.** Elle a été
remplacée par la seule qui dise quelque chose : le binaire empaqueté doit
connaître toutes les options que la SOURCE accepte. Un binaire périmé est
parfaitement valide, s'exécute, répond à `--version` — et ignore ce qui a été
ajouté depuis. Éprouvé en ajoutant une option à la source sans reconstruire :
attrapé.

## Une option que personne ne pouvait découvrir

`--spf-timeout-ms` était accepté depuis longtemps. Son code porte un
raisonnement soigneux sur la valeur zéro — un délai nul expire avant que la
question ne parte, SPF ne rend plus que des pannes, et sous `--spf enforce`
chaque message reçoit un `451` sans qu'aucune ligne ne dise pourquoi.

**Il n'apparaissait nulle part dans l'aide.** L'exploitant qu'il protège ne
pouvait pas le connaître.

### CE QUI L'A TROUVÉ

Le même fil que la fois d'avant : un compte périmé. En vérifiant que l'aide
disait vrai sur le nombre d'écoutes, on a comparé la LISTE des options acceptées
à celle des options citées. Deux écarts sont sortis.

### L'UN DES DEUX N'EN ÉTAIT PAS UN

`--relay-spool` est cité par l'aide et refusé par l'analyseur. Cela ressemble à
une dérive, et c'en est l'inverse : l'option a été renommée `--queue-spool`, et
le serveur refuse l'ancien nom **en nommant le nouveau** plutôt qu'en disant
« option inconnue ». L'aide le cite pour le dire.

Un contrôle naïf aurait condamné ce service rendu. C'est la deuxième fois de la
journée qu'un contrôle doit apprendre à distinguer **dire** de **faire** — après
le `postrm` qui cite `rm -rf` sans l'exécuter.

### UN ESSAI QUI LIT SA PROPRE SOURCE

Ajouter une option, c'est écrire un bras de `match`. Écrire son paragraphe
d'aide est un SECOND geste, que rien n'obligeait. L'essai confronte donc les deux
listes : les bras de `match` extraits de `lib.rs` par `include_str!`, et le texte
d'`OPTIONS_AIDE`.

Les deux sens comptent. Une option acceptée mais non documentée est invisible ;
une option documentée mais refusée fait recopier une commande qui échoue. Le
second sens tolère une exception, et une seule : que le refus nomme le
remplaçant.

### DEUX RÉGIONS QUE LA COUVERTURE A REFUSÉES, ET ELLE AVAIT RAISON

L'essai a d'abord fait tomber C2 de deux lignes.

La première était un `continue` dans un `let … else` sur `split("=>").next()` —
qui ne rend **jamais** `None` sur une chaîne. Une garde qu'aucune source ne peut
atteindre. `split_once` la remplace, et son `else` est pris par toutes les lignes
sans `=>`.

La seconde était l'argument d'un message d'assertion : `{}` ne s'évalue qu'à
l'échec. Un message qui porte une valeur laisse donc une région que rien
n'exerce tant que l'essai passe. Le message est devenu littéral.

**C2 ne demande pas de la couverture, elle demande du code atteignable.** Les
deux corrections ont retiré des branches, pas ajouté des essais.

## Un plafond qui se multipliait par le nombre de portes

`--max-connections 256` n'autorisait pas 256 connexions. Il en autorisait 256
**par écoute** — donc 768 dès que le SMTP servait ses trois ports, et 1 792 avec
la table à sept redirections du 2026-09-06.

Mesuré plutôt que déduit : un serveur à `--max-connections 1`, deux écoutes IMAP,
et **deux sessions servies en même temps**.

### CE QUI L'A RENDU VISIBLE

Rien dans le code. C'est en balayant la prose après une autre correction qu'une
ligne d'aide a accroché :

> `--max-connections <n>` connexions simultanées (défaut 256). Elle borne les
> CINQ écoutes, HTTP/3 compris.

« Les cinq écoutes » : le compte était devenu faux — il y en avait sept —, et
c'est en vérifiant ce compte qu'on a regardé ce que la borne bornait vraiment.
**Un nombre périmé dans une phrase a servi de fil.**

### LE DÉFAUT N'ÉTAIT PAS NEUF

Il n'est pas né avec les écoutes multiples d'IMAP et de POP3 : le SMTP portait
trois ports depuis bien plus longtemps, chacun avec son propre sémaphore. Les
tranches suivantes n'ont fait que l'aggraver, en ajoutant des portes.

C'est la marque de cette famille de défauts : ils ne cassent rien, ne font
échouer aucun essai, et grandissent à chaque fonctionnalité qu'on ajoute.

### PAR SERVICE, ET NON GLOBALEMENT

La correction évidente — un seul sémaphore pour tout le serveur — aurait été
mauvaise : une rafale sur le 25 aurait affamé les clients IMAP. **L'isolement
entre protocoles est une propriété qu'on veut garder.**

Ce qui n'a pas de sens, c'est de l'isolement entre les DEUX PORTES D'UN MÊME
SERVICE : le 143 et le 993 servent les mêmes clients, avec les mêmes boîtes. Le
plafond vaut donc par service, et les écoutes d'un protocole puisent aux mêmes
places.

### CE QUI SE PASSE AU-DELÀ DU PLAFOND

L'acceptation ATTEND. Le noyau garde les connexions en file, et le pair patiente
au lieu d'être refusé — c'est de la contre-pression, pas un refus, et c'était
déjà écrit. Vérifié après correction : la seconde session attend, puis passe dès
que la première rend sa place.

### CE QU'ON N'A PAS ÉPROUVÉ PAR UN ESSAI, ET POURQUOI

Le partage se prouve par trois essais unitaires déterministes : deux appels sans
partage rendent deux sémaphores, deux appels avec partage rendent le même, et le
plafond vaut ce qu'on demande.

Le comportement de bout en bout — « la seconde session attend » — est mesuré
CONTRE LE SERVEUR VIVANT, et non figé dans un essai. Un essai qui affirme qu'une
connexion attend dépend d'un temps, et **B10 a coûté assez cher** pour qu'on ne
rajoute pas un essai instable de plus. Ce qui se prouve sans horloge est prouvé
sans horloge ; le reste est mesuré et daté.

## Le seul code de ce dépôt qui s'exécute en root chez un inconnu

`installer.sh` posait ; il ne savait pas défaire. C'est ce qui manquait le plus —
un exploitant qui voulait retirer ce serveur devait effacer des fichiers à la
main, en espérant n'en oublier aucun, et deviner qu'un compte système restait.

Un `.deb` apporte les trois choses nommées en B6 : les dépendances, la mise à
jour, la désinstallation. Mais il apporte aussi un risque que rien d'autre dans
ce dépôt ne porte.

### CE QUI REND UN PAQUET DIFFÉRENT DU RESTE

Ses scripts de mainteneur tournent **en root, sur la machine de quelqu'un
d'autre, sans que personne les relise**. Tout le reste de ce dépôt s'exécute
sous un compte sans privilège, ou sous les yeux de celui qui l'a lancé.

Le plus coûteux des défauts possibles n'est donc pas un service qui ne démarre
pas : c'est un `postrm` qui efface `/var/lib/air-mail` sur un `dpkg --purge`.
Ce répertoire porte **les boîtes aux lettres** en plus de la configuration, et
`purge` veut dire « retire la configuration », pas « perds le courrier ».

Le paquet ne l'efface donc jamais — il dit à l'exploitant comment le faire
lui-même, en sachant ce qu'il efface.

### DIRE AU LIEU DE FAIRE, ET UN CONTRÔLE QUI SAIT LES DISTINGUER

Le `postrm` CITE `rm -rf /var/lib/air-mail` dans le texte qu'il imprime. Un
contrôle naïf qui chercherait cette commande condamnerait donc **exactement la
bonne conduite**.

Il faut dénuder les « here-documents » avant de chercher : ce qu'un script
imprime n'est pas ce qu'il fait. Le même dénudage sert au contrôle qui vérifie
que le `postinst` n'allume pas le service — il imprime `systemctl enable --now`
comme marche à suivre, et ne l'exécute pas.

### UNE SEULE UNITÉ, ET ON SAIT POURQUOI

`paquet.sh` n'écrit pas d'unité systemd : il APPELLE `installer.sh` pour poser
l'arborescence, puis l'empaquette. La tentation d'en écrire une seconde copie
était réelle — le paquet range ses fichiers ailleurs, et une copie « adaptée »
paraissait plus simple.

La leçon de la table `nftables` avait quelques heures : deux copies d'un même
texte divergent, et celle qu'on relit n'est pas celle qui tourne. Le contrôle 4
vérifie d'ailleurs que le paquet et l'installateur posent la MÊME unité, au
caractère près — c'est le §8 de `check-installation.sh`, appliqué un cran plus
loin.

### CE QU'UN `sh -n` NE DIT PAS

Que le script marche. Il dit que sa grammaire est bonne.

Le `postinst` s'exécute donc pour de vrai, chaque commande qui touche au système
étant remplacée par une doublure qui note son passage. Ce qu'on éprouve est le
cheminement : l'ordre des étapes, le code de sortie, et le fait que la marche à
suivre s'imprime à l'INSTALLATION sans se répéter à chaque mise à jour — un
paquet qui redonne ses quatre étapes à chaque montée de version apprend à ne
plus lire ce qu'il imprime.

### UNE RACINE À 0700

Trouvé en relisant `dpkg-deb --contents` : l'entrée `./` du premier paquet était
en `drwx------`. `installer.sh` crée son répertoire jetable ainsi, ce qui est
juste pour un répertoire jetable — et **ce mode se serait appliqué à `/`**.

C'est le genre de défaut qu'aucun essai de code ne trouve, parce qu'il ne vit
pas dans le code : il vit dans ce que le code EMPAQUETTE. Le contrôle 3 le
regarde maintenant.

### LES DIX CONTRÔLES ONT ÉTÉ ÉPROUVÉS CONTRE LES DÉFAUTS QU'ILS PRÉTENDENT VOIR

Un `postrm` qui efface vraiment, un `postinst` qui allume le service, une racine
à `0700`, un `postinst` qui répète sa marche à suivre. Les quatre sont attrapés,
et le contrôle repasse au vert une fois le défaut retiré.

**Un contrôle qui n'a jamais rien attrapé ne prouve rien** — il prouve seulement
qu'il ne dit pas non.

### ET LE `.rpm` EST REFUSÉ

`rpmbuild` n'est ni sur la machine de développement ni sur le coureur
d'intégration. `apt` peut l'y installer ; cela ne suffit pas. Un paquet construit
sur Debian et **jamais installé sur la distribution qu'il vise** est une promesse
qu'on ne peut pas tenir, et ses scriptlets ne sont pas ceux d'un `.deb` : la
propriété qui compte — le purge qui ne perd pas de courrier — devrait être
réécrite et rééprouvée sur un système que personne ici ne fait tourner.

Livrer un paquet que personne n'a installé serait pire que de n'en pas livrer :
le premier exploitant à s'y fier découvrirait seul ce qu'il vaut.

## Trois endroits qui le disent ne valent pas un qui le vérifie

Le dépôt affirmait, en trois endroits, que le résolveur devait être « local, ou
joint par un lien de confiance » : le schéma de configuration,
`ams-loop-tokio/src/resolver.rs`, et C9 ici même. Le registre s'en félicitait :
« une lacune qu'on nomme est une lacune ; une lacune qu'on tait est un
mensonge ».

**Aucun des trois ne la contrôlait.** Le bit `AD` était cru quelle que soit la
distance du résolveur.

### CE QUE CETTE CRÉDULITÉ COÛTAIT, ET POURQUOI C'EST PIRE QU'UNE LACUNE

`relay.rs` fait ce que §2 de RFC 8461 demande : quand DANE s'engage, MTA-STS
n'est **même pas consulté**. C'est juste, et c'est ce qui rend le défaut grave.

Un tiers placé sur le chemin d'un résolveur distant pouvait :

1. forger la réponse `MX` avec `AD=1` — son propre serveur ;
2. forger la réponse `TLSA` avec `AD=1` — son propre certificat ;
3. faire s'engager DANE, qui ne regardait que le bit ;
4. **et faire taire MTA-STS**, qui l'aurait arrêté.

MTA-STS récupère sa politique en HTTPS, validée par la WebPKI, hors du chemin
DNS : c'était exactement la protection qui tenait contre un attaquant du DNS. La
faire écarter par une réponse DNS forgée retourne la défense contre elle-même.

**Croire ce bit à tort n'était donc pas une garantie manquante : c'était une
garantie qui en désarmait une autre.** C'est la première fois que ce registre
note un défaut de cette forme.

### LE BLOCAGE NE DISAIT PAS CE QU'IL FALLAIT CRAINDRE

Il s'appelait « DNSSEC n'est pas validé », et se lisait comme une fonction
manquante — de celles qu'on ajoute un jour. Or §2.1 de RFC 7672 laisse DEUX
branches : valider DNSSEC soi-même, **ou** s'appuyer sur un résolveur valideur
joint par un canal de confiance. Ce serveur prenait la seconde, ce qui est
permis. Ce qui manquait n'était pas la validation : c'était la vérification que
la branche choisie tenait.

Un blocage mal nommé se traite mal — celui-ci appelait une crate entière quand
il fallait vingt lignes au bon endroit.

### LE BON ENDROIT, JUSTEMENT

Le bit s'efface dans `interroger_un`, **le seul endroit qui sache de quel serveur
une réponse vient** : plus haut, `interroger` ne rend que des octets. `txt`,
`mx`, `tlsa` — et tout type qu'on ajoutera un jour — lisent donc un bit déjà
dépouillé, sans avoir à y penser.

L'autre découpage possible aurait rendu la confiance à côté des octets et laissé
chaque appelant la combiner. Trois appelants aujourd'hui, un quatrième demain, et
c'est le quatrième qui aurait oublié.

### CE QUE LA BOUCLE LOCALE N'A PAS À DÉCLARER

Un résolveur sur `127.0.0.0/8` ou `::1` ne se joint par aucun réseau : il n'y a
pas de chemin où se placer. Le reste demande une déclaration explicite, et
`--resolver-trusted` est l'endroit où l'exploitant l'engage — le texte d'aide dit
ce qu'il engage, plutôt que de décrire un réglage.

**Le défaut va dans le sens sûr** : un exploitant qui oublie la déclaration PERD
DANE et retombe sur MTA-STS ; il n'ouvre pas de brèche. L'oubli inverse en
ouvrirait une.

### ÉPROUVÉ CONTRE UN RÉSOLVEUR QUI MENT

Un faux résolveur qui pose `AD` sur tout, joint par une adresse **non locale
réelle** de la machine — trouvée en demandant au noyau par où il sortirait, sans
qu'aucun paquet ne parte. Non déclaré, le bit tombe ; déclaré, il passe. L'essai
s'abstient là où la machine n'a que la boucle locale, et ce qu'il éprouve alors
est éprouvé par les essais unitaires.

## Une limitation présentée comme une observation

`--listen-imaps` n'était pas une seconde écoute : c'était **le même port avec un
autre mode**, la dernière des deux options écrites l'emportant. On servait donc
le 143 OU le 993, jamais les deux. Et le POP3 n'avait même pas de champ de mode :
le 995 n'était pas servable du tout.

Le commentaire qui justifiait cela disait :

> aucun serveur déployé ne sert `143` et `993` à la fois — le premier y est
> éteint (`port = 0`)

### C'ÉTAIT VRAI D'UNE MACHINE, PAS DU MONDE

Vérifié sur celle qu'on avait regardée :

```
inet_listener imap  { port = 0 }
inet_listener imaps { port = 993 }
```

Le 143 y est bien éteint. **Mais c'est un choix que son exploitant a fait** :
Dovecot sert les deux par défaut, et il a fallu écrire `port = 0` pour n'en
servir qu'un.

Une limitation de ce serveur était donc présentée comme une observation du
monde — et l'observation avait un échantillon d'une seule machine. C'est une
espèce que ce registre n'avait pas encore nommée : non pas une prose qui ment
sur le code, mais une prose qui **généralise une mesure juste**.

### CE QUI EN DÉCOULAIT

Le SMTP portait déjà une liste, et tenait ses trois ports. L'asymétrie n'était
pas une décision : c'est ce qui était sorti de la tranche qui n'avait besoin que
du SMTP. Les deux autres protocoles ont désormais la leur, avec la même règle —
non vide, la liste EST la liste ; vide, il n'y a que l'adresse simple, en
`STARTTLS`.

Six écoutes se servent maintenant ensemble, et c'est éprouvé contre le serveur
vivant :

| port | protocole | mode |
|---|---|---|
| 2525 | SMTP | `STARTTLS` |
| 4465 | SMTP | implicite |
| 1143 | IMAP | `STARTTLS` |
| 9993 | IMAP | implicite |
| 1110 | POP3 | `STLS` |
| 9995 | POP3 | implicite |

Et un port implicite n'annonce ni `STARTTLS` ni `STLS` : il est déjà chiffré, et
l'annoncer inviterait le client à demander une bascule qui n'a pas de sens.

### CE QUE LA FACTORISATION A ÉVITÉ

Trois protocoles, trois listes, et à chaque étage la tentation d'écrire trois
fois la même chose. Quatre endroits l'ont refusée : la lecture du format,
l'écriture du format, la traduction des options, et l'affichage de
`config show`. **Trois copies de vingt lignes se ressemblent assez pour qu'on
n'en relise aucune**, et la divergence tomberait sur le protocole qu'on relit le
moins — c'est-à-dire le POP3.

L'affichage en est le meilleur exemple : il montrait la liste SMTP en entier, et
les deux autres réduites à leur première adresse. Le défaut qu'on avait corrigé
pour un protocole était resté intact pour les deux autres, parce qu'ils avaient
chacun leur code.

### UN REFUS QUI NOMME LE PROTOCOLE

Deux écoutes sur la même adresse ne s'ouvriraient pas : la seconde échouerait au
DÉMARRAGE, sur un message du noyau qui ne dit ni laquelle ni pour quoi. Le refus
se fait donc à l'écriture de la configuration, où l'on sait encore nommer les
deux — et où l'on peut dire de quel protocole il s'agit, ce que le noyau ne dira
jamais.

### CE QUE LE POP3 A DEMANDÉ EN PLUS

Son pilote écrivait sa bannière aussitôt, sans savoir ce qu'était un port
implicite. Il a fallu lui donner le même chemin qu'à l'IMAP : bannissement,
poignée de main, garde, bannière, conversation — dans cet ordre, et **pas un
octet en clair avant la poignée de main**. Ce qu'on écrirait avant elle serait lu
par le client comme un enregistrement TLS mal formé.

## Deux versions, deux écritures d'un même nom

`CREATE "Créations"` rendait `BAD CREATE expects a mailbox name`, alors que §5.1
de RFC 9051 rend l'UTF-8 **obligatoire** en IMAP4rev2 — que ce serveur annonce.
C'est le quatrième défaut de la même espèce en autant de tranches : annoncer ce
qu'on ne sert pas.

### LE MOTIF ÉTAIT JUSTE, SA PORTÉE TROP LARGE

La règle refusait tout octet au-delà de `0x7E`, et son commentaire disait
pourquoi : « le nom va dans une réponse, et il vient du client ». C'est vrai. Mais
**un octet d'UTF-8 n'est pas un vecteur d'injection** : ce qui l'est, ce sont les
contrôles — `CR` et `LF` en tête —, le guillemet et la barre oblique inverse, qui
ferment la chaîne citée. Ceux-là restent exclus ; l'alphabet, non.

### LA CORRECTION NAÏVE AURAIT ÉCHANGÉ UN DÉFAUT CONTRE UN AUTRE

C'est ce qui rend cette tranche différente des trois précédentes. Élargir la
règle et s'arrêter là aurait cassé les clients rev1.

RFC 3501 §5.1.3 veut que leurs noms soient en **UTF-7 modifié** : de l'ASCII
seulement, où `Créations` s'écrit `Cr&AOk-ations`. Leur envoyer des octets bruts
d'UTF-8, c'est leur faire afficher du charabia — et leur faire redemander un nom
qu'ils ne sauraient plus écrire.

Or, aujourd'hui, **tous les clients déployés sont des clients rev1** : le Dovecot
de la machine à reprendre n'annonce que `IMAP4rev1`. On aurait donc échangé une
non-conformité que personne ne rencontre contre une régression que tout le monde
rencontrerait.

### LE CODEC, ET LE BORD

Un codec UTF-7 modifié transcrit dans les deux sens, **au bord du protocole** :
tout ce qui descend vers le magasin est de l'UTF-8, quelle que soit la version
qui l'a écrit ; tout ce qui remonte sort dans l'écriture de la version qui l'a
demandé.

Vérifié contre le serveur vivant :

| qui écrit | ce qu'il envoie | sur le disque | ce que l'autre voit |
|---|---|---|---|
| rev2 | `Créations` | `.Créations` | `Cr&AOk-ations` |
| rev1 | `Brouillons &AOk-t&AOk-` | `.Brouillons été` | `Brouillons été` |

**C'est la même boîte.** C'est toute la propriété.

### LE DISQUE, ET LE DERNIER MOMENT POUR EN DÉCIDER

Le nom retenu est celui de rev2. Ce choix n'est pas gratuit : un serveur DÉJÀ EN
SERVICE dont un client rev1 aurait créé `Créations` porterait sur son disque
`.Cr&AOk-ations`, et ne le retrouverait plus après cette tranche.

Aucune installation de production n'existe — la première remise reste à faire.
**C'est donc le dernier moment où ce choix ne coûte rien**, et c'est l'argument
qui a décidé de le faire maintenant plutôt que de le repousser.

### CE QU'UN CODEC DE NOMS DOIT REFUSER, ET POURQUOI

Un nom vient du réseau et finit dans un nom de répertoire. Quatre choses sont
donc des ERREURS, et non des approximations qu'on corrigerait en silence :

- une séquence `&…` qui ne se ferme pas — deviner sa fin, c'est inventer un nom ;
- des bits de remplissage non nuls ;
- un demi-substitut isolé, qui ne désigne aucun caractère ;
- une séquence qui code de l'ASCII imprimable, que §5.1.3 veut écrit
  directement.

**Les trois derniers ont la même raison** : ils donneraient DEUX ÉCRITURES pour
un même nom, donc deux boîtes que le client croirait une seule — et il ne s'en
apercevrait qu'en perdant du courrier.

### CE QUE LA COUVERTURE A REDRESSÉ

Six régions non couvertes, et deux natures qu'il fallait distinguer.

Les unes étaient des chemins d'épuisement de tampon, bien atteignables : ils ont
leurs essais, dont un qui balaie toutes les tailles de zéro à treize et vérifie
qu'aucune ne rend un nom coupé.

Les autres étaient des **gardes inatteignables**, et le registre les nomme
depuis longtemps : un `u16::try_from` sur une valeur déjà masquée, un
`char::from_u32` sur une paire de substituts déjà vérifiée, un `get_mut` sur un
rang qu'on vient d'écrire, une transcription qui ne peut pas déborder un tampon
de trois fois la longueur du nom. La première est devenue structurelle — les
quatre octets d'un `u32` se destructurent, et l'on ne garde que les deux du
bas ; les autres disent `expect` avec la raison pour laquelle elles ne peuvent
pas se déclencher.

### CE QUI A ÉTÉ ÉPROUVÉ CONTRE LA RFC ELLE-MÊME

L'exemple littéral de §5.1.3 — `~peter/mail/&U,BTFw-/&ZeVnLIqe-` pour
`~peter/mail/台北/日本語` — est un essai. C'est le seul contrôle qu'on ne puisse
pas se donner à soi-même : les autres éprouvent ce que ce code fait, celui-ci
éprouve ce que la RFC dit.

Une cible de fuzz s'y ajoute, dont la propriété centrale est l'aller-retour : un
nom qui reviendrait différent désignerait une autre boîte.

## L'essai instable, et pourquoi vingt exécutions n'ont rien appris

Le registre portait depuis des semaines un aveu : « une exécution de la suite a
rendu 2 543 essais et un échec, une fois sur environ six, jamais reproduite
depuis en plus de vingt exécutions — dont trois sous charge de fuzz ».

Il a été reproduit au seizième passage d'une chasse de quarante, et la cause
explique aussi pourquoi on la cherchait au mauvais endroit.

### CE QUE L'ÉCHEC DISAIT, ET CE QU'IL NE DISAIT PAS

Deux essais HTTP/3 échouaient ensemble :

```
la session doit avoir décidé :  — journal : …
un jeton :  — …
```

Du VIDE, aux deux endroits. Le journal du serveur, imprimé sur des lignes et des
lignes, montrait un démarrage parfaitement ordinaire — et c'est lui qu'on
relisait, puisque c'est lui que le message montrait.

### `attendre_la_reponse` COMPTAIT DES TOURS, PAS DU TEMPS

```rust
for _ in 0..10 {
    client.ecouter().await;
    if client.fin_recue(flux) { break; }
    client.parler().await;
}
```

`ecouter()` attend au plus une demi-seconde **un datagramme**. On lit donc
volontiers « dix tours, donc cinq secondes au pire ». C'est faux : un tour se
consomme dès qu'un datagramme arrive, quel qu'il soit.

Or le serveur ouvre d'abord ses **trois flux unidirectionnels** — le contrôle et
les deux flux QPACK de §4.2 de RFC 9204 —, et leurs datagrammes consomment des
tours sans faire avancer la réponse. Selon l'ordre d'émission, les dix tours
pouvaient être épuisés en quelques millisecondes.

**L'échec ne dépendait donc pas de la lenteur de la machine, mais de l'ORDRE
dans lequel le serveur émet.** C'est ce qui a fait échouer vingt tentatives de
reproduction : elles cherchaient sous charge, c'est-à-dire là où la cause n'est
pas. Cette tranche a commencé par faire la même erreur — le diagnostic annoncé
était « un délai de cinq secondes qui cède sous charge », et il portait sur une
autre fonction.

### QUATRE RENONCEMENTS, UN SEUL SYMPTÔME

La boucle épuisée rendait `Vec::new()`. L'en-tête illisible aussi. La trame
tronquée aussi. Le corps introuvable aussi.

**Quatre chemins d'échec, un seul résultat, et il était indistinguable d'une
réponse au corps vide.** L'appelant assertait alors sur une chaîne vide, et son
message n'avait aucune raison de nommer le client d'essai : il accusait la
session du serveur.

L'attente budgète désormais du TEMPS, et chacun des quatre cas dit lequel il est,
avec ce qui était arrivé jusque-là.

### LE QUATRIÈME ÉTAIT JUSTE, ET C'EST CE QUI CACHAIT LES TROIS AUTRES

En rendant les quatre bruyants d'un coup, un essai a échoué aussitôt :

```
le flux 16 n'a pas de trame `DATA` après ses en-têtes : []
```

Des en-têtes sans `DATA` sont une réponse au **corps vide**, et §4.1 de RFC 9114
l'autorise : une réponse est faite d'en-têtes puis de zéro ou plusieurs `DATA`.
Ce retour vide-là était donc correct — et c'est précisément ce qui rendait les
trois autres invisibles. Un cas légitime qui partage sa forme avec trois cas
fautifs les couvre tous les trois.

### CE QUE LA MESURE ÉTABLIT, ET CE QU'ELLE N'ÉTABLIT PAS

Douze passages des deux suites QUIC **en parallèle** — les conditions où elle
avait cédé — sans un échec. Avec l'explication mécanique, la cause est comprise
et retirée.

Ce que cela n'établit pas : qu'aucun autre essai ne soit instable. Un échec
qu'on ne sait pas reproduire n'est pas un échec qu'on a compris ; celui-ci l'est
désormais, et c'est tout ce qui est affirmé.

### L'AUTRE AIDE, CORRIGÉE EN CHEMIN

`attendre_le_journal`, dans les essais de l'API, rendait le journal au bout de
son délai **que le motif y soit ou non**, et trois essais assertaient aussitôt
derrière. Ce n'était pas la cause de celui-ci, mais c'est la même faute : sous
charge, l'échec aurait dit « le journal ne contient pas X » en montrant un
journal d'apparence normale.

Son propre commentaire décrivait le piège — « l'essai passe la plupart du temps,
et échoue sous charge sans rien apprendre » — sans l'avoir refermé. Elle panique
désormais en disant combien de temps elle a attendu, et écarte elle-même la
fausse piste : « ce n'est pas forcément un défaut du serveur ».

Ses deux aides sœurs, dans `chiffrement.rs` et `h3.rs`, ont été relues : elles
paniquaient déjà en le disant.

## Une suite de gestes n'est pas une installation

`docs/installation.md` le disait de lui-même, dans sa liste d'aveux : « il n'y a
pas de paquet, ni de script d'installation. Ce document décrit des gestes à
faire, pas une commande à lancer ».

Une suite de gestes qu'on recopie à la main est une suite de gestes qu'on rate
une fois sur dix, et dont personne ne sait, trois mois plus tard, lesquels ont
été faits. Elle a un autre défaut, plus grave pour ce dépôt : **elle ne tourne
jamais**. Elle vieillit comme la table `nftables` a vieilli — exacte le jour où
elle a été écrite, fausse le lendemain d'une tranche.

### CE QU'IL FAIT, ET CE QU'IL NE DÉCIDERA PAS

Il fait les gestes MÉCANIQUES : le compte Unix système, l'arborescence et ses
permissions, les deux binaires, l'unité systemd.

**Il n'écrit pas la configuration et n'ajoute aucun compte.** Ces deux-là
demandent un domaine et des mots de passe, c'est-à-dire des décisions ; un script
qui les inventerait poserait un serveur qui ne sert pas ce qu'on croit. Il
imprime les commandes exactes en terminant — et un contrôle vérifie que chaque
option qu'il imprime existe encore dans `config write --help`, parce que ce qu'un
script imprime est ce que l'exploitant recopie.

### IL N'APPLIQUE AUCUNE RÈGLE DE PARE-FEU

Il écrit la table dans un fichier, en `0600`, et donne la commande qui la charge.

Ce n'est pas de la prudence de façade : poser des règles sur une machine
distante est **précisément ce qui peut couper l'exploitant de la session par
laquelle il vous parle**. La tranche du pare-feu a montré qu'une chaîne `output`
ajoutée de bonne foi détourne aussi le courrier destiné à un MTA extérieur. Une
table se relit avant de se charger, et personne ne relit ce qu'un script a déjà
posé.

Un contrôle s'en assure autrement qu'en regardant `nft list ruleset` — ce qui
demanderait le superutilisateur : il vérifie que le script **n'appelle jamais
`nft`**, sauf dans le texte qu'il imprime.

### `--racine` : CE QUI REND UN INSTALLATEUR ÉPROUVABLE

Tout chemin écrit est préfixé, à la façon d'un `DESTDIR`. Avec
`--racine /tmp/essai`, le script pose l'arborescence entière dans un répertoire
jetable, **sans superutilisateur et sans toucher à la machine**.

C'est ce qui permet de le FAIRE TOURNER à chaque poussée plutôt que de le
relire. Sans cela, il aurait rejoint la table `nftables` d'avant : un texte juste
le jour de son écriture, que personne n'exécute jamais, et dont on découvre les
fautes un soir, sur la machine de quelqu'un, à mi-chemin.

### NEUF CONTRÔLES, ET CELUI QUI COMPTE

`check-installation.sh` l'exerce et vérifie :

1. qu'il s'analyse ;
2. qu'il REFUSE d'installer sur la machine sans privilège, plutôt que de poser
   la moitié d'une installation avant de buter ;
3. **les permissions** — c'est le contrôle qui compte. Tout ce que ce serveur
   pose sur le disque est soit un secret, soit le courrier de quelqu'un, et un
   `maildir` en `0755` est le défaut le plus coûteux que cette tranche pouvait
   introduire. Vérifié en le cassant : la barrière le nomme ;
4. que l'unité est valide, **selon systemd lui-même** ;
5. qu'elle porte ce que C10 exige — `User=`, `NoNewPrivileges`, un
   `CapabilityBoundingSet` VIDE ;
6. qu'il est IDEMPOTENT : on relance après une mise à jour ou un échec, et le
   second passage ne change rien ;
7. que la table est écrite et pas chargée ;
8. que le §7 du document et le script posent **la même unité, au caractère
   près** ;
9. que les options imprimées existent.

### LE HUITIÈME EST CELUI QUI ÉTAIT LE PLUS FACILE À OUBLIER

Deux copies d'un même texte divergent, et celle qu'on relit n'est jamais celle
qui tourne. Le document montre l'unité, le script l'écrit : les comparer est le
seul moyen que la première reste vraie.

Vérifié en changeant un `RestartSec` dans le document : la barrière échoue, et
**montre l'écart ligne à ligne** plutôt que d'annoncer qu'il y en a un.

### CE QUI RESTE, ET QU'UN PAQUET FERAIT

Il n'y a toujours ni `.deb` ni `.rpm`. Ce qu'un paquet ferait de plus : les
dépendances, la mise à jour, la désinstallation. C'est écrit dans les aveux du
document, à la place de celui qu'on vient de retirer.

## Douze extensions servies, aucune annoncée

La tranche précédente avait fait annoncer `IMAP4rev1`. Elle avait raison, et elle
était incomplète — d'une façon qui ne se voyait qu'en regardant la liste des
capacités à côté de ce que le serveur sait faire.

| extension | servie | annoncée |
|---|---|---|
| `SASL-IR` (4959) | oui | **non** |
| `ENABLE` (5161) | oui | **non** |
| `NAMESPACE` (2342) | oui | **non** |
| `UNSELECT` (3691) | oui | **non** |
| `MOVE` (6851) | oui | **non** |
| `UIDPLUS` (4315) | oui | **non** |
| `ESEARCH` (4731) | oui | **non** |
| `SEARCHRES` (5182) | oui | **non** |
| `LIST-EXTENDED` (5258) | oui | **non** |
| `LIST-STATUS` (5819) | oui | **non** |
| `STATUS=SIZE` (8438) | oui | **non** |
| `BINARY` (3516) | oui | **non** |

### C'ÉTAIT JUSTE HIER, ET FAUX AUJOURD'HUI

§E de RFC 9051 **absorbe ces extensions dans le protocole de base de rev2** : un
client rev2 sait qu'elles sont là sans qu'on le lui dise. Tant que ce serveur
n'annonçait qu'`IMAP4rev2`, les taire était donc exact.

Annoncer `IMAP4rev1` a renversé cela d'un coup, sans que rien dans le code ne
change : **un client rev1 n'emploie que ce qu'il voit**. Le défaut n'a pas été
introduit par une ligne fautive ; il est né de ce qu'une autre ligne, ailleurs,
est devenue vraie.

C'est une espèce que ce registre n'avait pas encore rencontrée. Les dix
précédentes opposaient une prose et un code qui ne disaient pas la même chose.
Ici, **les deux disaient vrai, et leur conjonction ne l'était plus**.

### CE QUE LE SILENCE COÛTAIT

Rien de cosmétique.

- Sans `MOVE`, un client déplace par `COPY`, `STORE \Deleted`, `EXPUNGE` : trois
  allers-retours, et un intervalle où le message existe **deux fois**.
- Sans `UNSELECT`, il ferme la boîte par `CLOSE` — **qui efface les messages
  marqués**. C'est la seule des douze dont l'absence puisse détruire du courrier.
- Sans `LIST-STATUS`, il interroge un dossier à la fois : la latence d'Internet
  multipliée par leur nombre. Le code de `LIST` déplore lui-même ce coût, dans
  le commentaire qui justifie l'option — celle que personne ne pouvait demander.
- Sans `UIDPLUS`, il ne sait pas quel UID son `APPEND` vient de créer, et doit
  rechercher son propre message pour le retrouver.
- Sans `SASL-IR`, un aller-retour de plus à chaque connexion. Il fonctionnait
  déjà : `AUTHENTICATE PLAIN <réponse>` était accepté sur une seule ligne, et
  RFC 4959 §3 veut qu'un serveur qui le sait faire l'annonce.

### `ID` MANQUE À DESSEIN

Dovecot l'annonce, ce serveur ne le sert pas, et c'est la règle qui gouverne
cette liste : **ce qui n'y est pas n'est pas servi**. RFC 2971 §3.3 rappelle par
ailleurs qu'`ID` donne à qui le demande de quoi reconnaître la version d'en
face — une surface qu'on n'ouvre pas pour une politesse.

### REDIRE À UN CLIENT rev2 N'EST PAS MENTIR

La liste est lue AVANT tout `ENABLE`, au moment où l'on ne sait pas encore à qui
l'on parle. La faire varier ensuite demanderait deux listes ; la garder unique
est redondant pour un client rev2, et jamais faux : ce serveur sert bien ces
douze choses, qu'on les lui demande sous un nom ou sous l'autre.

### L'ESSAI QUI FERME LA PORTE, DANS LES DEUX SENS

Le vrai livrable de cette tranche n'est pas la liste : c'est l'essai qui
l'oblige.

Pour **chaque** capacité annoncée, il envoie la commande qui la définit et exige
un `OK`. Et réciproquement : toute capacité annoncée qui n'est éprouvée ni là ni
dans un essai nommé fait échouer le contrôle. Une liste qui dérive d'un côté ou
de l'autre ne peut plus passer.

Vérifié en remettant l'ancienne liste : l'essai échoue, et **nomme** la capacité
manquante.

### CE QU'ON A TROUVÉ SANS LE CORRIGER

`CREATE "Créations"` en UTF-8 direct est refusé, alors que §5.1 de RFC 9051 le
rend obligatoire en rev2. Ce n'est pas un oubli : le magasin fait d'un nom de
boîte un RÉPERTOIRE, et n'accepte que ce qu'il sait transcrire sans risque.

L'UTF-7 modifié de rev1, lui, traverse : le serveur le tient pour une chaîne
opaque, la rend telle quelle, et le client la décode. Un dossier accentué
fonctionne donc pour un client rev1, et pas pour un client rev2 — ce qui mérite
d'être écrit plutôt que découvert.

## Servir n'est pas nommer : les trois `RFC822`

`FETCH 1 (RFC822)` rendait `NO [CANNOT] This FETCH item is not served yet`, et
la documentation de la crate le rangeait posément parmi « ce qui reste reconnu et
refusé ». Or §6.4.5 de RFC 3501 le définit dans le protocole de **base** — celui
que la tranche précédente venait d'annoncer. Annoncer `IMAP4rev1` et refuser
`RFC822`, c'était le péché même qu'on venait de corriger, à une commande près.

### CE QUE LA RFC DIT, ET QU'ON A SUIVI À LA LETTRE

§6.4.5 ne décrit pas ces trois éléments : il les DÉFINIT par équivalence.

| écrit | vaut |
|---|---|
| `RFC822` | `BODY[]` |
| `RFC822.HEADER` | `BODY.PEEK[HEADER]` |
| `RFC822.TEXT` | `BODY[TEXT]` |

Les traiter comme trois éléments de plus aurait obligé tout ce qui les traverse
— le choix de la portée, le découpage, la marque `\Seen`, l'écoulement — à les
traiter deux fois, et à diverger un jour sur l'un des deux chemins. Ils sont donc
LES MÊMES éléments.

**Le piège tient en un mot** : `RFC822.HEADER` est un `PEEK`, les deux autres non.
Le premier ne pose pas `\Seen`, les seconds le posent — et c'est mesuré, pas
supposé.

### CE QUI DIFFÈRE N'EST PAS CE QU'ON REND, C'EST LE NOM

§7.4.2 : la réponse porte le nom de la demande. Rendre `BODY[]` à qui a écrit
`RFC822`, c'est lui donner un élément qu'il n'a pas demandé — **il n'a rien à
apparier, et conclut qu'il n'a rien reçu**. Le message serait passé sur le fil
pour rien.

L'orthographe est donc une propriété du TEXTE de la commande, pas de ce qu'elle
désigne. Elle vit à côté des éléments, dans un masque de bits — au même endroit
et pour la même raison que la liste de noms d'un choix de champs, que ce fichier
range déjà « à côté, et non dans l'élément ».

Soixante-quatre bits pour soixante-quatre éléments : `FETCH_ITEMS_MAX` vaut
exactement cela, et le masque ne peut donc pas manquer de place. Un essai
éprouve la commande `(UID BODY.PEEK[] RFC822 FLAGS RFC822.TEXT)`, où les deux
orthographes cohabitent et où chacune se nomme comme elle a été écrite.

### LE MASQUE PLUTÔT QU'UN CHAMP, ET POURQUOI

Ajouter un booléen à `FetchItem::Body` était l'autre voie. Elle demandait de
toucher les **vingt** endroits qui construisent cette variante — onze dans les
essais de grammaire, sept dans la session, un dans une cible de fuzz — pour une
propriété qui ne dit rien de l'élément.

Le masque n'en touche aucun. Et il dit ce qu'il est : non pas « cet élément est
différent », mais « le client a écrit ceci autrement ».

### UNE GARDE QUI NE POUVAIT PAS CÉDER, ET LA COUVERTURE L'A DIT

L'accesseur de la session portait `item < 64 && …`. `item` est un rang
d'élément, et `FETCH_ITEMS_MAX` vaut soixante-quatre : la garde ne pouvait
jamais se déclencher, donc aucun essai ne pouvait l'atteindre. C'est la règle de
ce dépôt — une garde inatteignable n'est pas une garde —, et la mesure de
couverture l'a signalée avant qu'on ne la relise.

Le reste modulo soixante-quatre donne un sens à tout entier sans prétendre
protéger de rien, et c'est exactement ce que fait déjà le décalage qui POSE ce
bit, dans la grammaire.

L'accesseur PUBLIC de la grammaire, lui, garde sa borne : il est appelable avec
n'importe quel rang, et les trois façons d'être « au-delà » ont chacune leur
essai — un rang qui existe dans le masque mais pas dans la commande, un rang que
le masque ne peut pas porter, et un rang qui n'est même pas un `u32`.

### CE QUE rev2 EN FAIT

§A les a retirés. Une session qui a dit `ENABLE IMAP4rev2` et écrit `RFC822` se
contredit ; la session le lui dit, plutôt que de rendre une réponse dont rev2 nie
le nom. **`RFC822.SIZE`, lui, a survécu** et continue de répondre : c'est le mot
qu'on refuse, pas tout ce qui commence par ces sept lettres.

C'est le pendant exact du `RECENT` de `STATUS`, et la même répartition : la
grammaire lit, la session tranche — parce que la grammaire ne sait pas ce qui a
été activé, et prétendre le savoir mettrait la décision à deux endroits.

## « Ce n'est qu'une ligne de capacités » — et c'était faux

Ce dépôt n'annonçait qu'`IMAP4rev2`, et sa propre documentation expliquait
pourquoi ce n'était pas grave : « le clivage ne tient pas à ce que ce serveur
SAIT faire, mais à une ligne de capacités ». La phrase était rassurante, elle
était datée, elle était fausse.

### CE QUE LE PAIR A DIT, ET CE QUE LA MACHINE VISÉE A CONFIRMÉ

`imaplib`, de la bibliothèque standard de Python, refuse la connexion **avant
d'envoyer une seule commande** — `error: server not IMAP4 compliant` — parce
qu'il n'admet que `IMAP4REV1` et `IMAP4`.

Puis la machine que ce serveur doit remplacer a tranché :

```
* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+
      AUTH=PLAIN AUTH=LOGIN] Dovecot (Ubuntu) ready.
```

**Dovecot n'annonce que `IMAP4rev1`.** Tous les clients qui relèvent ce courrier
aujourd'hui parlent donc rev1, et rien d'autre. Servir rev2 seul, ce n'était pas
servir les clients modernes : c'était ne servir personne.

### AJOUTER LA LIGNE NE SUFFISAIT PAS

C'est le cœur de l'affaire. Une fois `IMAP4rev1` annoncé, `imaplib` se connecte —
et quatre choses manquaient encore, dont trois qu'un client rev1 emploie à
chaque session :

| ce que rev1 exige | ce que ce serveur faisait |
|---|---|
| `SELECT` rend `* n RECENT` (§6.3.1 : « MUST send ») | rien |
| `SEARCH` rend `* SEARCH 2 4 5` | `* ESEARCH (TAG "a") ALL 2,4:5` |
| `STATUS` admet `RECENT` (§6.3.10) | `BAD` sur toute la commande |
| `LSUB` et `CHECK` répondent | `BAD Command removed in IMAP4rev2` |

Le troisième est le plus vicieux : demander `RECENT` **en même temps que**
`MESSAGES` faisait refuser la commande ENTIÈRE. Le client ne perdait pas un
renseignement, il perdait la réponse.

Le quatrième aussi : `LSUB` est ce dont un client déployé se sert pour peupler
son panneau de dossiers. Sans lui, il n'en voit aucun.

### ON COMMENCE EN rev1, ET `ENABLE` BASCULE

§6.3.1 le prescrit pour un serveur qui annonce les deux, et la raison est
mécanique : **rev2 a RETIRÉ des réponses que rev1 rend obligatoires.** Un serveur
qui parlerait rev2 d'emblée supprimerait à un client ce qu'il n'a pas demandé de
perdre.

Rester en rev1 par défaut n'ôte rien à personne : qui veut rev2 le dit, et
l'obtient dans la même session.

Il fallait pour cela qu'`ENABLE` fasse quelque chose. Il répondait `* ENABLED`
tout nu, quoi qu'on lui demande — une réponse qui ne dit rien à qui doit savoir
s'il parle rev1 ou rev2, alors que la forme de `SEARCH` en dépend.

### `RETURN` DÉCIDE AUSSI, ET LA GRAMMAIRE NE SAVAIT PAS LE DIRE

`SEARCH ALL` et `SEARCH RETURN (ALL) ALL` demandent la même chose — §6.4.4 : sans
option, `ALL` est supposé — et **ne se répondent pas pareil**. Écrire `RETURN`,
c'est employer l'extension de RFC 4731, dont `ESEARCH` EST la réponse ; ne rien
écrire, c'est le `SEARCH` de RFC 3501.

Or `SearchReturn::parse` rendait le même `TOUT` dans les deux cas : la
distinction n'était pas dicible. Elle l'est, par un champ — et non par une
recherche de `RETURN` refaite dans la session, qui aurait dupliqué, moins bien,
le contrôle qui distingue `RETURN` de `RETURNED`.

### LA COMPRESSION EST UN PIÈGE QUAND ON CHANGE DE FORME

La machinerie d'`ESEARCH` comprime `5 6 7` en `5:7`, en avançant, sans rien
retenir. Écrire une plage à la façon de rev1 n'aurait rendu que son début : **les
résultats du milieu auraient disparu sans que rien ne le dise** — un résultat de
recherche perdu ne se voit pas, le client croit simplement que le message ne
correspondait pas.

La compression est donc coupée en rev1, à sa source : une plage ne s'ouvre
jamais. Un essai éprouve exactement cela sur trois UID contigus, et un autre
découpe la réponse en morceaux de vingt-trois à trente-quatre octets pour
vérifier qu'aucun résultat ne tombe entre deux.

### `RECENT` DIT QUELQUE CHOSE DE VRAI, ET RIEN DE PLUS

Un message naît dans `new/` et passe dans `cur/` à la première écriture de
drapeau — mesuré : poser `\Seen` déplace le fichier. Le compte de `new/` décroît
donc à mesure qu'on lit la boîte, ce qui est exactement ce qu'un client attend de
`RECENT`.

**Ce n'est pas tout à fait le `\Recent` de §2.3.2**, qui parle de la PREMIÈRE
SESSION à voir le message : le suivre demanderait un état par session écrit sur
le disque, et §2.3.2 admet lui-même qu'on puisse ne pas savoir. Ce qui est
rapporté est vrai, dit ce qu'il dit, et ne prétend pas davantage.

Rien de nouveau n'a été écrit pour le savoir : le relevé parcourt déjà `new/`
puis `cur/`, et il lui suffisait de retenir DE LAQUELLE des deux venait chaque
message — la vérité vient du répertoire parcouru, non d'une relecture du chemin.

### LES ESSAIS QUI GRAVAIENT rev2

Vingt-trois essais de session et trois de grammaire ont échoué. Aucun ne
signalait un défaut : ils affirmaient le comportement rev2, qui était le seul
existant. La plupart éprouvent la MÉCANIQUE — la compression des ensembles, le
découpage d'une réponse trop longue, l'épuisement du tampon — et non le choix de
version : ils disent maintenant `ENABLE IMAP4rev2` une fois, dans l'aide
partagée, et gardent leur objet intact.

C'est le pendant exact du travers que ce registre nomme depuis dix tranches. Ici,
la correction ne consiste pas à réécrire ce qu'ils affirment, mais à **nommer la
condition sous laquelle ils l'affirmaient sans le savoir**.

### CE QUI RESTE, ET QUI EST DIT

`FETCH (RFC822)` rend toujours `NO [CANNOT]`. RFC 3501 §6.4.5 le définit dans le
protocole de BASE, avec `RFC822.HEADER` et `RFC822.TEXT`. Leurs équivalents
exacts — `BODY[]`, `BODY.PEEK[HEADER]`, `BODY[TEXT]` — sont servis, et c'est par
eux que les clients modernes rapatrient ; `imaplib` a relevé toute la boîte par
là. Ce qui manque est la mécanique du NOM : une réponse doit se dire `RFC822`,
sinon le client n'apparie pas ce qu'il reçoit à ce qu'il a demandé.

Ce refus PRÉEXISTE à cette tranche — la grammaire les reconnaît et les refuse
depuis toujours. Il est désormais nommé dans la liste des bloquants, au lieu de
dormir dans un commentaire.

## Un pare-feu qu'on documentait sans l'avoir fait tourner

La table `nftables` de `docs/installation.md` portait un aveu : « **cette table
n'a pas été éprouvée par ce projet** ». Il était honnête, et il était le seul
endroit du document à l'être par défaut plutôt que par vérification.

Ce registre l'avait rangée « hors mandat », au motif qu'éprouver un pare-feu sur
la machine de quelqu'un peut le couper de ce dont il dépend. **Le raisonnement
confondait deux choses** : éprouver UN pare-feu, et éprouver LE pare-feu de
quelqu'un. Deux espaces de noms réseau reliés par un `veth` donnent le premier
sans jamais toucher au second — l'hôte est resté à zéro règle du début à la fin.

### CE QUE LA TABLE FAISAIT, ET NE FAISAIT PAS

Elle tenait pour le 25, le 587, le 143 et le 110. Elle échouait ailleurs :

| port | ce qui était écrit | ce qui a été mesuré |
|---|---|---|
| 465 | *absent de la table* | connexion refusée |
| 993 | redirigé vers l'écoute `STARTTLS` | `WRONG_VERSION_NUMBER` |
| 995 | redirigé vers le POP3 en clair | `WRONG_VERSION_NUMBER` |

Le document AVERTISSAIT pour le 993 et le 995 — « ce serveur ne sert que le
`STARTTLS` explicite » —, et cet avertissement était devenu faux la veille : la
tranche précédente avait ajouté le TLS implicite. **La prose ne mentait plus sur
le code, elle mentait sur elle-même**, en retard d'une tranche.

La table mesurée sert désormais 25, 587, 465, 993 et 110. Un message remis par
le 465 a été relu par le 993, sujet et corps intacts, à travers la redirection.

### DEUX LIMITES QUI N'ÉTAIENT ÉCRITES NULLE PART

- **Le 995 n'est pas servable** : il n'existe pas de `--listen-pop3s`.
- **Le 143 et le 993 ne peuvent pas tenir ensemble** : `listenImap` est UN champ
  et `imapImplicitTls` UN booléen. Le SMTP, lui, porte une LISTE d'écoutes, et
  c'est pourquoi 25, 587 et 465 cohabitent.

Cette asymétrie n'était pas une décision : c'est ce qui est sorti de la tranche
précédente, où seul le SMTP avait besoin de plusieurs écoutes. Elle ne gêne pas
la reprise de la machine visée — qui ne sert ni 143, ni 110, ni 995 — et serait
bloquante pour quelqu'un d'autre.

### L'ADRESSE DU CLIENT SURVIT

`redirect` change la destination, jamais la source, et l'en-tête déposé le
montre : `Received: from client.essai.test ([10.99.0.2])`. C'est ce qui compte
pour le garde, qui bannit par adresse, et pour la trace.

### LA CHAÎNE `output` EST UN PIÈGE, ET LA MESURE LE MONTRE

Un port redirigé n'est joignable que du dehors. Depuis la machine elle-même,
`127.0.0.1:25` est refusé — et **son adresse publique sur le 25 aussi** : le
trafic local ne passe pas par `prerouting`. La correction évidente est une
chaîne `output`. Avant de l'ajouter :

```
srv → 10.99.0.2:25   '220 MTA-EXTERIEUR'
```

après :

```
srv → 127.0.0.1:25   '220 mail.essai.test ESMTP'   ← ce qu'on voulait
srv → 10.99.0.2:25   '220 mail.essai.test ESMTP'   ← le MTA extérieur a disparu
```

La règle ne distingue pas « le 25 d'ici » du « 25 de n'importe qui » : toute
connexion locale vers un port 25 revient au serveur. Une sonde qui croit
interroger un MTA distant s'interroge elle-même, **et n'a aucun moyen de s'en
apercevoir**. Le document dit donc de viser le port haut.

### CE QUE LE LABORATOIRE A TROUVÉ CHEZ NOUS, EN PASSANT

Pour écrire la configuration d'essai, il a fallu la relire — et `config show`
était **aveugle à toute la tranche précédente** :

- la seconde écoute SMTP, le 465, n'apparaissait nulle part ;
- `--listen-imap` et `--listen-imaps` produisaient deux fichiers DIFFÉRENTS et
  un affichage IDENTIQUE, au caractère près.

Un exploitant ne pouvait donc pas relire ce qu'il avait écrit, sur le port même
où se tromper de mode ne se voit qu'au moment où un client refuse de se
connecter. La ligne de démarrage du serveur avait le même trou : elle disait le
mode pour le SMTP, et se taisait pour l'IMAP.

C'est la onzième fois que ce registre trouve un écart entre ce qui est fait et ce
qui est dit — et cette espèce-ci est neuve : **le code était juste, et c'est
l'outil qui sert à le VÉRIFIER qui était muet.** Un défaut qui ne se voit que
lorsqu'on cherche à s'assurer de quelque chose.

### `IMAP4rev2` SEUL : UN CLIENT COURANT REFUSE LA CONNEXION

Mesuré au passage, en confrontant `imaplib` : il n'ouvre PAS de session —
`error: server not IMAP4 compliant` —, parce qu'il n'admet que `IMAP4REV1` et
`IMAP4`. Le même écart se voit sur `SEARCH`, que RFC 9051 fait répondre en
`ESEARCH` : un client rev1 en conclut « aucun message ».

**Ce n'est pas une découverte** — `ams-proto-imap` le dit dans sa propre
documentation, et ce registre le rangeait déjà parmi les décisions. Mais la
décision n'était pas portée dans la liste des bloquants de la v1, alors qu'elle
décide de qui pourra relever son courrier. Elle y est désormais.

## Un certificat lu une fois et jamais relu

Un certificat Let's Encrypt vit **trois mois**, et se renouvelle tous les deux.
Ce serveur lisait le sien au démarrage et jamais plus : il aurait donc cessé de
servir le TLS **quatre-vingt-dix jours après son installation**, et
silencieusement — rien dans son fonctionnement ne change jusqu'à l'expiration,
où tout s'arrête d'un coup.

C'est le genre de panne qui se produit une nuit, trois mois après que la personne
qui a installé le serveur a cessé d'y penser.

### CE QUI CHANGE SOUS LA CONFIGURATION, ET NON LA CONFIGURATION

`ServerConfig` est immuable une fois bâtie. La remplacer obligerait chaque
écoute, chaque connexion en cours et chaque tampon à voir le changement —
c'est-à-dire à porter un verrou sur ce qui est aujourd'hui un `Arc` partagé sans
frais.

`ResolvesServerCert` résout cela : **la configuration reste UN objet, et ce
qu'elle présente change dessous.** Une poignée de main demande le matériel
courant ; une poignée de main EN COURS garde le sien, puisqu'elle en tient un
`Arc`. Une connexion ne change donc pas de certificat au milieu.

Le partage suit les étages : `ams-tls` — sans entrée-sortie, `no_std` — RÉSOUT le
matériel depuis du PEM ; `ams-loop-tokio` le TIENT, dans un `RwLock` qu'une
poignée de main lit et qu'un rechargement écrit deux fois par trimestre.

### PAS DE SIGNAL : LA DATE DES FICHIERS

`SIGHUP` est la convention, et elle se câble en une ligne dans un
`--deploy-hook` de certbot. **C'est justement le problème** : une ligne qu'il
faut penser à écrire, dont l'oubli ne se voit pas, et dont le prix se paie
quatre-vingt-dix jours plus tard.

Regarder la date des deux fichiers ne demande rien à personne. Deux `stat`
toutes les cinq minutes, et rien d'autre tant que les dates ne bougent pas.

Cinq minutes, et non cinq secondes : ce n'est pas une course. Un renouvellement a
lieu tous les deux mois, et `certbot` le fait des semaines avant l'expiration.
Cinq minutes de retard sur un certificat qui en a encore trente jours ne coûtent
rien ; interroger chaque seconde ferait cent fois ce travail pour la même
réponse.

### UN RECHARGEMENT QUI RATE NE CASSE RIEN — ET C'ÉTAIT FAUX

C'est la règle que ce module s'était donnée, et la mesure l'a démentie.

`certbot` écrit la chaîne et la clé l'une après l'autre. Un renouvellement
surpris à mi-chemin donne une chaîne neuve avec une clé ancienne. Mesuré le
2026-09-05, sur le serveur vivant :

1. la paire dépareillée était **acceptée** ;
2. elle était **installée** ;
3. et **toutes** les poignées de main échouaient ensuite, sur
   « bad signature ».

Autrement dit, la veille qu'on venait d'écrire pour éviter une panne
trimestrielle en aurait créé une autre — et le commentaire qui promettait le
contraire était, à ce moment-là, un mensonge de plus.

### POURQUOI RUSTLS NE LE VOYAIT PAS, ET CE QUE LE DÉPÔT EN SAVAIT DÉJÀ

`CertifiedKey::from_der` appelle `keys_match`, qui compare la clé publique de la
clé privée à celle du certificat. **Mais il n'échoue que s'il PEUT comparer** :

```rust
let Some(key_spki) = self.key.public_key() else {
    return Err(InconsistentKeys::Unknown.into());
};
```

et `from_der` traite `Unknown` comme un succès. `rustls-rustcrypto`
n'implémentant pas `public_key`, **toute paire dépareillée passait** — au
démarrage comme au rechargement.

**Ce dépôt le savait.** La documentation de `MaterialError::Rejected` le
décrivait, le registre le consignait, et un essai le MESURAIT — en assertant
`is_ok()`, avec pour message : « l'amont sait désormais comparer : très bien,
mais la documentation dit encore le contraire, à corriger ».

Cet essai a échoué pendant cette tranche. Ce n'est pas l'amont qui a appris :
c'est nous.

### ON SIGNE, ET ON VÉRIFIE

Comparer des clés publiques est impossible ici ; signer ne l'est pas. On signe
donc quelques octets avec la clé privée, et l'on vérifie la signature **contre le
certificat** — ce que fait exactement une poignée de main TLS 1.3 (§4.4.3 de
RFC 8446), avec les mêmes algorithmes.

C'est plus lent qu'une comparaison, et c'est payé **une fois par chargement** :
au démarrage, et à chaque renouvellement. Deux fois en trois mois.

`webpki` est déclarée pour cela. Elle était DÉJÀ dans l'arbre — `rustls` la tire
— et cette déclaration ne fait que la nommer là où on s'en sert.

Vérifié sur le serveur vivant : une chaîne neuve arrivée sans sa clé est
**refusée**, l'ancien certificat **reste en service**, le journal le dit en une
ligne qui distingue ce qui se corrigera tout seul de ce qui demande une
attention — et la paire complète est reprise au battement suivant.

### CE QUE LA COUVERTURE A COÛTÉ, ET CE QU'ELLE A APPRIS

Le 100 % de C2 a résisté longtemps sur ce fichier, et la cause vaut d'être
écrite : **une crate est compilée DEUX FOIS** — une fois pour ses essais
unitaires, une fois comme dépendance — et la couverture compte les deux
séparément.

Un chemin qu'un essai d'INTÉGRATION seul exerce laisse donc l'autre compilation à
découvert, et aucune quantité d'essais d'intégration n'y change rien.

Deux conséquences, désormais écrites :

- **`ams-tls` a son propre matériel d'essai**, versé dans le dépôt : une paire
  accordée, et une clé étrangère. Sans elles, ses essais unitaires ne pouvaient
  éprouver que des refus, jamais le chemin nominal. La clé privée y est publique
  et sans conséquence — le certificat nomme un domaine que RFC 2606 §2 réserve
  pour qu'il n'existe jamais, et aucune autorité ne l'a signé ;
- **`accorder` n'emploie aucune fermeture.** Les fermetures ne s'instancient pas
  de la même façon dans les deux compilations, et l'une présente d'un côté,
  absente de l'autre, ne peut pas être appariée : elle compte comme non couverte
  À JAMAIS, quoi qu'on éprouve. Des boucles explicites n'ont pas ce défaut.

Et une troisième, plus banale : `unwrap_or_else(|| panic!(…))` crée une fermeture
que rien n'appelle quand tout va bien. `expect` n'en crée pas.

## Une seule écoute, et pas de TLS implicite

L'inventaire d'un serveur de production réel — celui qui doit accueillir
air-mail-server — a montré ce qui manquait, et ce n'était pas ce qu'on croyait :

| port | rôle | TLS |
|---|---|---|
| 25 | le monde remet | `STARTTLS` facultatif |
| 465 | soumission | **implicite** |
| 587 | soumission | `STARTTLS` exigé |
| 993 | IMAP | **implicite** |

Ce serveur n'avait **qu'une écoute SMTP** — `listen` était un `SocketAddr`, pas
une liste — et **ne savait pas le TLS implicite**, ni en SMTP ni en IMAP. Deux
bloquants, dont le second n'avait pas été vu au premier examen.

### LE MODE NE SE DEVINE PAS DU NUMÉRO DE PORT

C'est la décision qui gouverne tout le reste. On aurait pu écrire « si le port
vaut 465, alors implicite » — c'est court, et c'est faux.

**C10 interdit à ce serveur de tourner en superutilisateur**, donc de lier un
port sous 1024. Le 465 réel se rejoint par une redirection du pare-feu vers un
port haut. Déduire le mode du numéro rendrait donc muet précisément le
déploiement que ce projet impose : un exploitant obtiendrait un port qui ne
répond pas, sans que rien ne dise pourquoi.

Le mode appartient à l'ÉCOUTE, et il s'écrit : `--listen` pour `STARTTLS`,
`--listen-smtps` pour l'implicite, et de même `--listen-imap` / `--listen-imaps`.
Ce sont les noms d'`/etc/services`, ceux que Postfix et Dovecot emploient dans
leur propre configuration — un exploitant les lit sans les apprendre.

### LA LISTE REMPLACE, ELLE NE COMPLÈTE PAS

Deux choix se présentaient, et le premier était un piège.

`listen` existait déjà, et Cap'n Proto interdit d'ôter un champ. On pouvait donc
garder `listen` comme PREMIÈRE écoute et ajouter les autres. Mais `listen` n'a
pas de champ de mode : la première écoute aurait toujours été en `STARTTLS`, et
**un serveur qui ne servirait que le 465 n'aurait pas pu s'écrire.**

La liste, quand elle existe, est donc LA liste. `listen` continue d'être écrit et
porte l'adresse de la première — un outil qui ne lirait que lui y trouve encore
quelque chose de vrai —, et une liste vide veut dire « une seule écoute, en
`STARTTLS` », ce qui est exactement le comportement d'un fichier écrit avant ce
champ.

### PAS UN OCTET EN CLAIR SUR UN PORT IMPLICITE

La bannière `220` part APRÈS la poignée de main, et le `421` du garde aussi. Un
octet écrit avant serait lu par le client comme un enregistrement TLS mal formé :
il ne verrait pas un serveur poli, il verrait une erreur de protocole.

L'ordre est donc : bannissement (avant la poignée de main — l'offrir à un banni
ferait du bannissement une dépense), poignée de main, `on_tls_established`,
bannière, débit, conversation.

**`on_tls_established` convient tel quel**, et c'est heureux : sa phase de
départ est `Greeted` — « la bannière est partie, on attend `EHLO` » —, qui est
exactement où l'on se trouve sur un port implicite. Rien à inventer.

### UN PORT IMPLICITE SANS CERTIFICAT NE DÉMARRE PAS

Le serveur refuse, avec la raison écrite. Un port qui promet le chiffrement avant
le premier octet **ne peut pas se rabattre en clair** : le client attend déjà une
poignée de main. Ouvrir ce port sans certificat produirait un service muet, et
personne ne dirait pourquoi.

C'est la différence avec `STARTTLS`, qui se dégrade proprement : sans certificat,
on ne l'annonce pas, et le pair remet en clair.

### CE QUE LA NOUVELLE BARRIÈRE A RATTRAPÉ, EN QUELQUES SECONDES

Le champ `Listing::special` de la tranche précédente et la signature de
`Mailboxes::create` avaient chacun coûté une campagne de fuzz de vingt-cinq
minutes. Cette fois, `check-compile.sh` a signalé `fuzz_ams_config.rs` **avant
même que la première cible ne soit bâtie** — et la cible a gagné les deux
nouveaux champs, si bien que l'aller-retour du format les éprouve désormais.

### CE QU'ON A TROUVÉ CHEZ SOI EN CHEMIN

Deux gardes inatteignables, écartées plutôt que tolérées :

- l'écriture de la liste tirait son rang d'un `enumerate` et le convertissait en
  `u32`, donc portait une garde pour un débordement qu'aucune configuration ne
  peut produire — quatre milliards d'écoutes. Un `zip` sur `0..combien` s'arrête
  sur la plus courte des deux, et il n'y a plus rien à garder ;
- l'option `--listen-imaps` avait été ajoutée aux options ET au format, **et
  personne ne la lisait**. Le serveur ouvrait le 993 en `STARTTLS`. C'est la
  couverture qui l'a dit — une option qui existe et que rien ne consomme est
  exactement le genre de mensonge que ce registre pourchasse.

### UNE LEÇON SUR LA COUVERTURE DES GÉNÉRIQUES

`parse` est générique sur ce qu'on lui donne, et **chaque forme d'argument en
produit une instanciation distincte**, avec ses propres compteurs. Un refus
éprouvé sur un tableau laissait la même ligne non couverte pour une TRANCHE — et
c'est la tranche que le binaire emploie.

Ce n'est pas un défaut de la mesure : c'est que le code compilé pour l'un n'est
pas celui compilé pour l'autre. Les essais nomment donc la forme, et disent
pourquoi.

## Un inconnu chez nous recevait « vous n'avez pas le droit d'envoyer ici »

OpenSMTPD est le troisième MTA confronté à ce serveur. **Il n'a apporté aucun
chemin de code neuf** : ni `ORCPT` comme Postfix, ni `BDAT` comme Exim. `EHLO`,
`MAIL FROM` sans paramètre, ses `RCPT` un par un, puis `DATA` — la forme la plus
dépouillée des trois. Sous `STARTTLS`, sa trace porte `ESMTPS`, et le message
arrive intact.

**Ce qu'il a montré est ailleurs.** En lui soumettant trois destinataires dont
un inconnu, sa conversation portait :

```
C> RCPT TO:<inconnu@essai.test>
S> 550 5.7.1 Relay access denied
```

`essai.test` est un domaine que ce serveur HÉBERGE. Le pair n'a pas été refusé
comme relais : la personne n'existe pas. Les deux refus rendent `550`, mais
**l'état étendu diffère, et c'est lui que le rapport de non-remise porte jusqu'à
un être humain** :

- `5.1.1` dit « cette adresse n'existe pas ici » — relisez-la ;
- `5.7.1` dit « vous n'avez pas le droit d'envoyer ici » — trouvez une
  autorisation.

Le second envoyait chercher une permission qui n'avait jamais manqué.

### Toute la machinerie était là, sauf une ligne

C'est le trait le plus instructif de ce défaut. Le type `RecipientVerdict`
distingue depuis toujours `RejectPermanent` (« la boîte n'existe pas ») de
`RelayDenied`, et sa documentation dit POURQUOI :

> Distinct de `RejectPermanent` alors que les deux rendent `550` : un expéditeur
> légitime qui se trompe de serveur doit pouvoir le comprendre sans lire les
> journaux d'en face.

La table `statut_de` associe déjà `"Mailbox unavailable"` à `5.1.1` et
`"Relay access denied"` à `5.7.1`. Les deux bras de la session écrivent chacun
le bon texte.

**Seule la politique ne rendait jamais `RejectPermanent`.** Son dernier bras
rendait `RelayDenied` pour tout ce qui ne route pas — et recopiait, juste
au-dessus, le commentaire qui explique la distinction, sans voir que le cas le
plus fréquent qui atteint cette ligne est précisément l'autre.

C'est la dixième fois que ce registre trouve une prose qui sait ce que le code ne
fait pas. Celle-ci est d'une espèce particulière : **le commentaire n'était pas
périmé, il était au mauvais endroit.** Il justifiait une distinction à l'endroit
même où on ne la faisait pas.

### Ce qui a été fait

La politique reçoit désormais **les domaines dont ce serveur répond**. Ce n'est
pas une liste d'acceptation — c'est le magasin de comptes qui accepte, adresse
par adresse — c'est une liste de RESPONSABILITÉ, qui ne sert qu'à savoir COMMENT
refuser.

**Le nom annoncé (`--domain`) en fait partie, en plus de `--hosted`.** Il n'y
était pas d'office : `--hosted` nomme les domaines dont on reçoit le courrier,
`--domain` le nom sous lequel on se présente. Mais §4.5.1 de RFC 5321 rend ce
serveur responsable de `postmaster@<son nom>` — et répondre « Relay access
denied » à qui écrit à NOTRE PROPRE postmaster était absurde : il n'y a pas de
relais à nier, on est déjà arrivé.

Vérifié contre le serveur vivant :

| destinataire | avant | après |
|---|---|---|
| `jean@essai.test` | `250` | `250` |
| `inconnu@essai.test` | `550 5.7.1` | **`550 5.1.1`** |
| `quelquun@ailleurs.test` | `550 5.7.1` | `550 5.7.1` |
| `postmaster@mail.essai.test` | `550 5.7.1` | **`550 5.1.1`** |
| `<Postmaster>` | `550 5.7.1` | **`550 5.1.1`** |

### Un essai affirmait le défaut, pour la troisième fois

`seule_une_adresse_declaree_est_acceptee` assertait `RelayDenied` pour
`personne@example.com`, et l'essai de bout en bout cherchait
`550 5.7.1 Relay access denied` dans la trace. Après
`le_mauvais_verbe_se_distingue_du_mauvais_chemin` et la propriété 4 de
`fuzz_ams_api_route`, c'est le troisième contrôle de cette série qui gravait le
comportement fautif.

**Ce n'est pas un hasard, et cela mérite d'être nommé.** Un essai écrit en même
temps que le code qu'il éprouve ne teste pas ce que le code DEVRAIT faire : il
teste ce qu'il FAIT. La seule chose qui rompt ce cercle est un pair extérieur —
un vrai MTA, un vrai client — qui n'a pas lu notre code.

### La politique d'essai partagée modélise maintenant les trois réponses

`tests/commun/mod.rs` rendait `Accept` pour tout `@example.com` et `RelayDenied`
pour le reste. Elle ne pouvait donc pas montrer ce qu'un vrai serveur distingue.
`inconnu@` y est désormais le nom réservé au cas « dans un domaine servi, et
connu de personne ».

### Ce qui a été fait à la machine, et défait

OpenSMTPD a été installé pour cette confrontation. Debian l'a activé et a
désactivé exim4 — un seul MTA peut tenir le port 25. **Tout a été remis en
place** : configuration d'origine restaurée, service arrêté et désactivé, exim4
réactivé et relancé, et rien du laboratoire ne tourne plus.

## `fuzz/` ne se compilait qu'au bout de vingt-cinq minutes

`fuzz/` vit hors du workspace, et pour une raison écrite dans son propre
`Cargo.toml` : `cargo-fuzz` exigeait alors un nightly, le workspace était épinglé
sur stable, et deux LLVM dans une même mesure de couverture ne se relisent pas.
*(Depuis le 2026-12-04, le fuzz tourne sur la toolchain épinglée sous
`RUSTC_BOOTSTRAP=1` — ADR-207 du projet Air ; la séparation demeure pour ses
autres raisons.)*

**La conséquence n'était écrite nulle part : aucune commande ordinaire ne le
compile.** Ni `cargo build --workspace`, ni `cargo clippy --workspace
--all-targets`, ni `cargo test --workspace`. Le seul contrôle qui bâtissait ces
soixante-cinq binaires était `check-fuzz.sh` — le DERNIER de la liste, et celui
qui dure vingt-cinq minutes.

### Ce que ce trou a coûté, deux fois le même jour

**Tranche du `405`.** La propriété 4 de `fuzz_ams_api_route` affirmait que
`resolve` ne réussit que pour une méthode servie — le contrat qu'on venait
précisément de changer. Campagne perdue.

**Tranche SPECIAL-USE.** La signature de `Mailboxes::create` et le champ
`Listing::special` avaient été portés dans les quatre implémenteurs du workspace,
et pas dans `fuzz_ams_session_imap.rs`. Campagne perdue.

Les deux fois, c'était une erreur de COMPILATION, que `cargo check` rend en une
seconde. Les deux fois, on l'a apprise vingt-cinq minutes plus tard.

### Pourquoi c'est structurel et non de la distraction

**Une erreur qu'on ne peut apprendre qu'en payant vingt-cinq minutes finit par se
payer plusieurs fois** : on relance, on attend, on découvre la suivante. Et la
seule chose qui la rattrapait — la campagne — est aussi celle qu'on lance en
dernier, quand tout le reste est vert et qu'on se croit prêt à committer.

Deux occurrences en un jour ne sont pas deux inattentions. C'est un contrôle
qui manquait à l'endroit où il aurait servi.

### Ce qui a été fait

`scripts/check-compile.sh` vérifie que **les deux portées compilent** — le
workspace et `fuzz/` — et se place AVANT clippy, pour la même raison qui met
`check-etages` en tête : ce qui répond vite doit répondre tôt. Une erreur de type
se lit en une seconde ; l'apprendre après trois minutes de lints ne l'apprend pas
mieux.

Éprouvé dans les deux sens, **portée par portée** : une constante mal typée sous
`crates/` fait échouer le workspace, la même sous `fuzz/fuzz_targets/` fait
échouer `fuzz/`, et le retrait des deux fait repasser.

**`cargo check` ET NON `clippy`, et c'est délibéré.** `fuzz/` n'hérite pas des
lints du workspace — hors du workspace, il n'a pas de `[lints] workspace = true`,
et l'y ajouter ferait entrer les règles du produit dans du code qui n'est jamais
livré. Ce qui manquait n'était pas du style, c'était la compilation. On vérifie ce
qui manquait, et rien de plus.

**Et cela ne demande ni nightly ni `cargo-fuzz`** *(ni, depuis le 2026-12-04,
`RUSTC_BOOTSTRAP=1`)* : leur nécessité tient à l'INSTRUMENTATION, pas au typage. `cargo check` tourne sur la toolchain épinglée,
en une seconde, et cette barrière peut donc vivre dans le job de vérification
ordinaire plutôt que dans celui du fuzz.

La liste passe de sept barrières à huit.

### Ce que cet épisode dit des barrières en général

`check-format.sh` avait déjà rencontré la même frontière, et pour la même raison :
`cargo fmt --all` n'atteint pas `fuzz/`. La CI avait alors DEUX étapes de
formatage, dans deux jobs différents, et l'on a fait une barrière qui couvre les
deux portées.

**Le motif se répète, et il vaut d'être nommé** : chaque fois qu'un outil dit
« tout » — `--workspace`, `--all`, `--all-targets` —, il faut demander *tout de
quoi ?* Ce dépôt a deux racines de code, et aucun de ces mots-là n'en couvre plus
d'une.

## SPECIAL-USE : le client désigne, le serveur retient

Sans les attributs d'usage de RFC 6154, un client qui range un brouillon ne sait
pas OÙ. Il n'a que le nom — et « Drafts », « Brouillons », « Entwürfe » ne se
devinent pas. Chaque client invente alors sa boîte : deux clients du même compte
rangent au même endroit sans le savoir, ou à deux endroits en le croyant.

C'était le blocage **B8** de la liste v1. Il est levé.

### LA DÉCISION QUI COMMANDE TOUT LE RESTE : QUI DÉSIGNE ?

§3 laisse le choix. Un serveur peut désigner ses boîtes lui-même, ou laisser le
client le faire par `CREATE … (USE (\Drafts))`.

Ce serveur ne crée aucune boîte de son cru — un compte neuf n'a qu'`INBOX` — et
**deviner un usage d'après un nom serait une heuristique qui ment** : une boîte
nommée « Sent » peut être un dossier d'archive, et rien dans le nom ne le dit.

Le client désigne donc, et le serveur **retient**, dans `ams-usages` à la racine
du compte. C'est exactement ce que la capacité `CREATE-SPECIAL-USE` annonce, et
c'est pourquoi il en faut DEUX : `SPECIAL-USE` dit qu'on rapporte les usages et
qu'on sait filtrer dessus ; `CREATE-SPECIAL-USE`, qu'un `CREATE` peut en
demander un. Un client qui ne verrait qu'une capacité pour les deux ne saurait
pas laquelle.

### CINQ ATTRIBUTS, ET L'ENSEMBLE EST FERMÉ

§2 en définit sept. Ce serveur en sert cinq : `\Archive`, `\Drafts`, `\Junk`,
`\Sent`, `\Trash`.

**`\All` et `\Flagged` sont écartés, et c'est une question d'honnêteté.** Tous
deux désignent une boîte VIRTUELLE — « tous les messages du compte », « ceux qui
portent `\Flagged` » —, c'est-à-dire une vue que le serveur CALCULE. Ce serveur
n'a pas de boîte virtuelle : il n'a que des Maildir. Les annoncer promettrait une
boîte qui n'existerait qu'à l'instant où quelqu'un l'ouvre, et qui ne s'ouvrirait
pas.

C'est le même choix que pour les mots-clefs de `Flags`, et pour la même raison :
on refuse ce qu'on ne sait pas tenir, plutôt que d'accepter et de décevoir.

### DEUX REFUS, ET ILS NE SE DISENT PAS PAREIL

C'est le point que la première écriture avait manqué, et qu'une session contre le
serveur vivant a révélé : `CREATE Tout (USE (\All))` répondait `BAD`.

Or `\All` est un `use-attr` **bien écrit** de §2. Le client ne s'est pas trompé —
il a demandé quelque chose qu'on ne sait pas donner. §3 veut donc `NO [USEATTR]`.
`BAD` enverrait relire sa grammaire quelqu'un qui l'a bien lue.

La distinction est désormais portée par la grammaire elle-même :

| ce que le client écrit | réponse | ce que cela veut dire |
|---|---|---|
| `(USE (\Drafts))` sur un usage déjà pris | `NO [USEATTR]` | c'est l'USAGE qu'on refuse, pas le nom |
| `(USE (\All))` | `NO [USEATTR]` | bien écrit, pas servi |
| `(USE (Drafts))` | `BAD` | ce n'est pas un `use-attr` |
| `(USAGE (\Drafts))` | `BAD` | ce n'est pas l'item de §3 |
| `(USE ())` | `BAD` | ne demande rien en ayant l'air de demander |

**Et un usage déjà pris se refuse AVANT que rien ne soit créé.** Créer d'abord et
refuser ensuite laisserait un répertoire que le client n'a pas demandé, et qu'il
ne saurait pas devoir effacer.

### UNE FINESSE D'ANALYSE QUI A COÛTÉ UN ESSAI

`(USE (\Drafts)) (X (1))` — deux items, que ce serveur ne sert pas — répondait
`NO [USEATTR]` au lieu de `BAD`. La cause : l'analyse retirait la parenthèse de
tête et celle de queue par simple préfixe/suffixe, si bien que le premier mot de
la liste devenait `\Drafts))`. Sa barre oblique inverse en tête le faisait
prendre pour un attribut bien écrit qu'on ne sert pas.

Le client aurait alors cherché un autre USAGE, là où il fallait corriger la
SYNTAXE. La liste d'usages ne porte donc plus aucune parenthèse, et c'est
vérifié.

### CE QUI TIENT LA FONCTION

Le fichier `ams-usages` suit la discipline des abonnements — deux fichiers plutôt
qu'un, parce qu'ils ne changent pas ensemble et qu'une coupure au mauvais moment
perdrait les deux au lieu d'un —, avec un cache sur la date du fichier : un
`LIST` pose la question une fois par boîte, et la poser en relisant ferait une
lecture par boîte pour une réponse identique.

**UNE TABULATION SÉPARE**, et c'est le seul octet qui le peut : les usages sont
séparés par des espaces, et un nom de boîte a le droit d'en porter — « Sent
Messages » est des plus ordinaires.

**CE QU'ON NE COMPREND PAS DANS CE FICHIER EST SAUTÉ, PAS DEVINÉ** : il vit dans
la racine du compte, où un administrateur peut l'ouvrir. Une ligne sans
tabulation, un usage qu'on ne sert pas, un nom qui remonte — on passe. Un usage
réclamé deux fois va à la première ligne : arbitraire, et c'est le seul choix
DÉTERMINISTE, puisque deux serveurs sur le même magasin doivent lire la même
chose.

### UNE GARDE INATTEIGNABLE, ÉCARTÉE PLUTÔT QUE TOLÉRÉE

La première écriture composait les usages dans un tampon local de 48 octets, puis
les recopiait. La branche « tampon trop court » ne pouvait jamais se déclencher —
cinq noms tiennent toujours — et la couverture l'a dit.

Elle a été rendue STRUCTURELLE, comme `Flags` juste à côté : on écrit
directement dans la sortie, et la seule borne qui puisse échouer est celle du
tampon de l'appelant — que l'essai exhaustif des tailles éprouve déjà.

### CE QUI EST ÉPROUVÉ

À trois étages. La grammaire : les cinq attributs, la casse, les deux refus, la
liste vide, les parenthèses. La session : le `LIST` qui rapporte, le filtre, le
cumul des deux filtres, `[USEATTR]`, et **un nom de boîte qui porte une
parenthèse** — `CREATE "Compte (perso)" (USE (\Sent))` —, parce que c'est le
lecteur d'arguments qui dit où le nom finit, et non une recherche de la première
parenthèse. Le magasin : l'usage SURVIT AU REDÉMARRAGE, un usage déjà pris ne
crée aucun répertoire, et un fichier abîmé ne fait rien deviner.

## Deux « ce qui reste » qui ne restaient plus

En dressant la liste de ce qui bloque une v1, la première rédaction a repris les
aveux du `README` et de ce registre. **Deux d'entre eux étaient faux.**

### La file de réémission « restait hors du serveur »

Le `README` écrivait « Hors d'IMAP : la file de réémission des messages
sortants », et ce registre « Ce qui reste hors du serveur : la file de réémission
des messages sortants ».

Elle existe depuis longtemps, et entière :

- `ams-queue` décide quand réessayer — une attente qui double — et quand
  renoncer ; couverte à 100 % au titre de C2, parce qu'une arithmétique qui se
  trompe là **perd du courrier** ;
- `ams_loop_tokio::Spool` — 1 151 lignes — écrit, relit, renomme et efface, en
  portant tout l'état de la reprise DANS LE NOM DU FICHIER, comme Maildir ;
- `ams-server/src/main.rs` la parcourt à chaque battement, et compte ce qu'elle
  a émis, rendu, différé ou perdu.

### L'échappement à l'émission « restait à écrire »

`ams_proto_smtp::Stuffer` double tout point en début de ligne (§4.5.2 de
RFC 5321), il vit dans le même module que son inverse — délibérément, « pour
qu'un jour, en corrigeant l'une, on ne casse pas l'autre » —, et
`ams-loop-tokio/src/relay.rs` l'emploie pour chaque message sortant.

### Ce que cette erreur enseigne

C'est la neuvième fois que ce registre trouve une prose qui ne dit pas ce que le
code fait. **C'est la première où elle SOUS-ESTIME.**

Les huit précédentes promettaient plus que le code ne tenait, et le danger était
évident : on croit protégé ce qui ne l'est pas. Celle-ci est l'inverse, et le
danger est moins visible mais du même ordre : **qui décide si ce serveur est prêt
lit ces lignes-là**. Une liste de manques qui invente deux manques fait remettre
un travail qui est fait, et détourne l'effort de ce qui manque vraiment.

*Une prose périmée ne trompe pas dans un sens. Elle trompe.*

### Ce qui a été fait

Les deux lignes sont corrigées, et disent en outre qu'elles ont menti — un aveu
qui coûte trois mots et qui évite qu'on les relise avec confiance.

`docs/v1.md` porte désormais la liste des blocages, et **chaque entrée dit
comment elle a été mesurée** : un fichier qui n'existe pas, une capacité que le
serveur n'annonce pas, un client qui refuse. C'est la règle qui empêche cette
liste-là de devenir à son tour une opinion vieillissante.

Huit blocages y figurent, dont **deux hors de portée** — la première remise de
production et la table `nftables` engagent un domaine et une machine qui ne sont
pas les nôtres à éprouver.

## Un `405` rendait ce qu'un `404` était là pour cacher

`crates/ams-api/src/error.rs`, dans la table qui traduit une raison en code
d'état :

```rust
// **LA MÊME RÉPONSE POUR « CELA N'EXISTE PAS » ET « VOUS N'AVEZ PAS
// LE DROIT DE SAVOIR »** : la différence entre les deux serait
// l'information elle-même.
Self::NoSuchResource | Self::Forbidden => StatusCode::NOT_FOUND,
MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
```

**Les deux lignes sont voisines, et la seconde défait la première.**
`MethodNotAllowed` était rendu par `resolve()` — le routage — c'est-à-dire
**avant que personne n'ait vérifié le moindre jeton**. Mesuré sur le serveur
vivant, avec un jeton qui n'ouvre que le courrier et la supervision :

| requête | avant | ce que cela apprend |
|---|---|---|
| `GET /v1/bans` | 404 | rien — la règle tient |
| `PATCH /v1/bans` | **405** + `Allow` | la ressource EXISTE, et voici ses verbes |
| `GET /v1/inconnu` | 404 | rien |
| `PATCH /v1/inconnu` | 404 | rien |

Un porteur de jeton de courrier lisait ainsi toute la surface d'administration
qu'il n'ouvre pas — et sans aucun jeton, `DELETE /v1/health` rendait `405` là où
`DELETE /v1/inconnu` rendait `404`. **L'arbre entier des ressources
s'énumérait, verbe par verbe.** `Allow` nommait par-dessus le marché les
méthodes servies.

### Un essai affirmait la fuite

Le plus instructif est le nom du contrôle qui a échoué quand la correction est
tombée :

```
le_mauvais_verbe_se_distingue_du_mauvais_chemin
```

Il assertait que `resolve()` rend `MethodNotAllowed` — c'est-à-dire, en toutes
lettres, la distinction que `Reason::status` s'interdit onze lignes plus bas. Son
intention était bonne et reste servie : §15.5.6 veut qu'un client apprenne qu'il
s'est trompé de verbe, sinon il réessaie les deux et double le trafic. **Ce qui
manquait, c'est de dire À QUI on l'apprend.** Une règle écrite sans son
bénéficiaire est une règle qui s'applique à tout le monde, l'attaquant compris.

### Ce qui a été fait

`resolve()` ne rend plus `MethodNotAllowed` : il rend `Resolved::serves`, et
**c'est la session qui en tire le `405`, une fois le jeton vérifié**. Ce qui
dépend de la ressource passe désormais après l'autorisation — le verbe, puis le
type du corps, qui distinguait lui aussi `/v1/submissions` du néant par un `400`.

**La portée exigée pour apprendre qu'un verbe n'est pas servi est celle de la
LECTURE**, et non celle du verbe demandé. Exiger la portée d'écriture pour un
`PATCH` rendrait `404` à un lecteur légitime qui s'est trompé de verbe, alors
qu'il peut déjà lire la ressource : ce serait cacher à quelqu'un ce qu'il voit
déjà.

`/v1/tokens` est le seul cas particulier, et il est traité comme tel : son
autorisation ne peut rien retarder puisqu'elle n'existe pas. Son verbe et le
type de son corps s'y vérifient donc immédiatement — **son existence n'est pas
le secret que le reste de cette fonction protège**, c'est la porte publique.

Après correction, le même tableau ne distingue plus rien : `PATCH /v1/bans` et
`PATCH /v1/inconnu` rendent le MÊME document, octet pour octet. Et le `405`
légitime demeure : sur une ressource que le jeton peut lire, `DELETE /v1/health`
rend bien `405`.

### Ce qui reste, et qui est dit plutôt que tu

**Sans aucun jeton, `401` distingue encore une ressource qui existe d'un chemin
qui n'existe pas** — `GET /v1/health` rend `401`, `GET /v1/inconnu` rend `404`.
Ce n'est pas la propriété que ce code déclare : celle-ci porte sur
`NoSuchResource` contre `Forbidden`, c'est-à-dire sur ce qu'un jeton VALIDE
apprend hors de sa portée. Répondre `404` à un client anonyme lui retirerait le
`WWW-Authenticate` par lequel il apprend comment s'authentifier, pour cacher des
chemins que le code source publie. **C'est une décision, et elle est écrite ici
plutôt que laissée à deviner.**

### La forme, pour la huitième fois

Une prose qui sait ce que le code ne fait pas. Mais celle-ci bat les sept
précédentes sur un point : **la règle et sa violation sont dans le même `match`,
à onze lignes l'une de l'autre.** Ce n'est pas un commentaire qui a vieilli loin
de son code — c'est une règle qu'on lit en écrivant la ligne qui la casse.

Ce que cela dit d'une revue : la proximité ne suffit pas. Une propriété de
sécurité tient à l'ORDRE des contrôles, et l'ordre ne se lit pas dans la table
qui les nomme — il se lit dans la fonction qui les appelle, ailleurs, dans une
autre crate.

## L'`Allow` de ce `405` n'existait pas, et `OPTIONS` rendait `501`

La table ci-dessus écrit « **405** + `Allow` », et le commentaire de
`Resource::allowed` annonce depuis l'origine : « **c'est ce qu'on écrit dans
`Allow`**, et §15.5.6 de RFC 9110 en fait une obligation sur un 405 ». Celui de
`resolve` ajoute : « `OPTIONS` s'applique à toute ressource qui existe (§9.3.7)
».

**AUCUN DES DEUX N'ÉTAIT TENU**, et cela a vécu jusqu'au 2026-10-09 :

- `champs_ordinaires` d'`ams-session` énumère ce que TOUTE réponse porte —
  `no-store`, `nosniff`, `www-authenticate` sur un 401, `alt-svc`. **`allow` n'y
  figurait pour aucun statut.**
- `Resource::serves` rend `true` pour `OPTIONS`, donc la requête échappait au
  `405` ; puis aucun bras du dispatch d'`ams-server::api` ne la reconnaissait, et
  elle tombait sur son `_ => pas_encore` : **`501`**. Le routeur disait oui,
  l'application disait « pas encore ».

### Comment cela s'est vu, et pourquoi pas plus tôt

En engendrant le document OpenAPI. Il décrit les méthodes servies en lisant
`allowed`, et il a donc décrit `OPTIONS` sur les quarante-cinq chemins et
l'en-tête `Allow` sur les refus — **sur la foi de ces commentaires**. Une requête
`curl -X OPTIONS` sur le banc d'intégration a rendu ceci :

```text
HTTP/2 204
content-type: application/problem+json
cache-control: no-store
x-content-type-options: nosniff
```

Trois choses d'un coup. Pas d'`allow`. Un `content-type` de document d'erreur sur
une réponse vide. Et un `204` qui venait de la correction en cours, non du code
d'avant — lequel rendait `501`.

**CE QUI A MASQUÉ LA FAUTE SI LONGTEMPS EST UN ACCESSEUR QUE SEULS LES ESSAIS
LISAIENT.** `Turn::fields` n'était appelé par AUCUN code de production : les deux
conducteurs rebâtissaient leur liste de champs, et celui d'HTTP/2 écrivait
`PROBLEM_MEDIA_TYPE` pour tout `Next::Respond`. Les essais de session
vérifiaient donc consciencieusement un jeu de champs que le fil ne voyait jamais.

### Ce qui a été fait

`Resource::allow` écrit la valeur de l'en-tête — `allowed`, plus `OPTIONS`, qui
y figure puisqu'elle est servie — sans allouer et sans jamais couper un nom en
deux. La session la pose sur le `405` et sur la réponse à `OPTIONS`, qu'elle
répond elle-même par un `204` sans corps : la table de routage est encore sous la
main, et il n'y a aucun magasin à consulter.

`Turn` gagne `media()` et `allow()`, et **les deux conducteurs les lisent au lieu
de deviner** : le type ne vient plus d'une supposition sur `Next::Respond`, et une
réponse sans corps n'annonce plus de type. C'est la troisième fois que ces deux
composeurs divergent, et la troisième fois que le remède est le même — une seule
source, que les deux lisent.

### Ce qui n'a PAS changé, et c'est voulu

`OPTIONS` **exige un jeton**, comme le reste. `Allow` dit quelles méthodes
existent sur un chemin : le rendre à un inconnu referait de ce routeur l'annuaire
public que la section précédente a fermé. Un sondage préalable CORS, lui, est par
définition sans identifiant — il recevra donc `401`, et **ouvrir CORS demandera
de trancher cela**, soit par une réponse de sondage qui ne révèle rien de la
ressource, soit en traitant le sondage avant l'autorisation. Ce n'est pas un
effet de bord à subir ici.

### La leçon, écrite pour la prochaine fois

Trois commentaires affirmaient un comportement ; trois essais vérifiaient une
structure interne ; une seule requête a montré la vérité. **Ce qui prouve qu'un
en-tête part, c'est une réponse lue sur le fil** — et c'est pourquoi l'assertion
qui garde cette tranche vit dans `crates/ams-server/tests/api.rs`, derrière un
vrai `curl`, et non dans les essais de la session.

## Découvrir n'est pas utiliser : `OPTIONS` et le document, sans jeton

`OPTIONS` exigeait un jeton, et le document OpenAPI n'était pas servi. Le motif
était celui de la section sur le `405` : `Allow` dit quelles méthodes existent
sur un chemin, et le rendre à un inconnu referait de ce routeur un annuaire
public.

**DEUX MESURES ONT MONTRÉ QUE CE REFUS NE PROTÉGEAIT RIEN**, et les deux sont
figées en essais plutôt qu'écrites ici seulement.

### Ce qu'`OPTIONS` révèle : le gabarit, jamais l'objet

`Resource::allowed` est un `match` sur la VARIANTE et ne consulte aucun magasin.

| ressource | `Allow` rendu |
|---|---|
| `Mailbox { "INBOX" }` | `GET, HEAD, PUT, DELETE, OPTIONS` |
| `Mailbox { "n-existe-pas" }` | `GET, HEAD, PUT, DELETE, OPTIONS` |
| `Account { "ada" }` | `GET, HEAD, PUT, DELETE, OPTIONS` |
| `Account { "fantome-total" }` | `GET, HEAD, PUT, DELETE, OPTIONS` |

Essai : `l_allow_ne_depend_jamais_de_l_objet`. **Le jour où cela cesserait d'être
vrai** — une boîte en lecture seule qui n'annoncerait pas `PUT`, ce qui paraît
raisonnable —, `OPTIONS` deviendrait un oracle d'existence. Cet essai est ce qui
l'empêche.

### Ce qui est DÉJÀ public : la liste des gabarits

Sans aucun jeton, aujourd'hui :

| chemin | GET | PATCH | DELETE | |
|---|---|---|---|---|
| `/v1/health` | 401 | 401 | 401 | gabarit **connu** |
| `/v1/accounts/ada` | 401 | 401 | 401 | gabarit **connu** |
| `/v1/inconnu` | **404** | **404** | **404** | gabarit **inventé** |
| `/v1/mailboxes/INBOX/zzz` | **404** | **404** | **404** | gabarit **inventé** |

L'écart entre `401` et `404` énumère donc la surface des routes en une boucle,
par n'importe qui. C'est inévitable dès que `resolve` tranche avant
l'autorisation, et ce n'est pas un défaut : **ce qui doit rester caché est
l'existence d'un OBJET**, et elle l'est — `/v1/accounts/<n'importe quoi>` rend
`401` que le compte existe ou non. Essai :
`ce_qu_un_inconnu_apprend_et_ce_qu_il_n_apprend_pas`.

### Ce qui a été décidé, et par quoi c'est borné

`OPTIONS` répond **sans jeton**, au point 4 ter de `decider` — avant
l'autorisation, et non après. `/v1/openapi.json` se rend **sans jeton** aussi.

Ce qui borne le coût d'une route publique de deux cent dix kibioctets :

- le garde (C8) compte la requête comme toute autre, donc les seuils par source
  s'y appliquent ;
- un **`ETag`** fait qu'un client qui revient coûte un `304` de quelques octets
  — et tout outil OpenAPI met le document en cache. L'`ETag` est **la version du
  serveur**, ce qui est exact plutôt que commode : le document porte
  `info.version`, donc deux versions égales décrivent le même document.

### Et une quatrième divergence entre les deux conducteurs, trouvée en chemin

Le document fait 210 Kio. `RENDU_OCTETS` valait **256 Kio en HTTP/2 et 64 Kio en
HTTP/3** : une réponse de 100 Kio était donc servie sur un transport et refusée
sur l'autre, la même requête et le même compte, pour un résultat qui dépendait du
protocole choisi par le client. Les deux bornes sont désormais la même constante,
et `const _: () = assert!(…)` l'exige à la compilation — comme pour les champs de
toute réponse et la borne d'un message. **Ce tampon est unique pour tout le
processus**, donc l'alignement coûte 192 Kio, une fois.

### Ce qui reste à décider, et ce n'est pas technique

**CORS.** Un sondage préalable est sans identifiant par définition ; `OPTIONS`
répondant désormais sans jeton, il aboutirait. Ce qui manque est la liste des
origines autorisées — et elle est vide aujourd'hui, aucun client de ce serveur ne
tournant dans un navigateur. Les trois fautes à ne pas commettre le jour où elle
ne le sera plus : `*` avec `Allow-Credentials` (inutile ici, l'API n'emploie
aucun cookie), renvoyer l'`Origin` reçue sans la valider, et oublier
`Vary: Origin`.

## POP3 répondait deux fois au `PASS`, et ne servait donc aucun client conforme

Le 2026-09-05, `poplib` — le client POP3 de la bibliothèque standard de Python —
a été branché sur ce serveur. Sa première commande après l'authentification a
échoué :

```
FAUTE STAT -> error_proto: Invalid STAT response data: non-numeric values
```

`STAT` n'avait rien reçu de mal formé. Il avait reçu **la réponse de la commande
précédente**. En drainant le tuyau, le compte est net :

```
USER jean     -> 1 ligne : [b'+OK Send PASS']
PASS <bon>    -> 2 lignes : [b'+OK', b'+OK Mailbox open']
```

RFC 1939 §3 : une commande, une réponse. Un client conforme lit une ligne et
passe à la suivante ; le `+OK` de trop le laissait **décalé d'un cran pour tout
le reste de la session**. Chaque réponse qu'il croyait lire était celle de la
commande d'avant. Autrement dit : **POP3 ne servait aucun client qui respecte la
RFC** — seuls des clients qui drainent le tampon avant chaque commande auraient
tenu.

### D'où venait la seconde réponse

`on_pass` répondait `+OK` ET demandait l'ouverture :

```rust
self.phase = Phase::OpeningMailbox;
return self.repondre(Status::Ok, b"", Action::OpenMailbox, false, out);
```

La boucle écrit `tour.reply()`, puis exécute l'action — qui appelle
`on_mailbox_opened`, lequel écrit `+OK Mailbox open`. Deux lignes.

Le `b""` trahit l'intention : on voulait n'émettre rien. Mais `repondre` compose
toujours une ligne d'état complète, et `+OK` sans texte reste `+OK\r\n`.

**Les autres actions différées, elles, sont justes.** Un `RETR` dit `+OK Message
follows` PUIS émet le corps : c'est une réponse MULTILIGNE, dont la première
ligne est l'état. `OpenMailbox` n'est pas de cette sorte — ce qui suit n'est pas
la suite d'une réponse, c'EST la réponse, et elle peut être un refus (`-ERR
Mailbox unavailable` quand une autre session tient le verrou). La distinction
n'avait pas été faite.

### Pourquoi ni la couverture ni l'essai de bout en bout ne l'ont vu

**L'essai unitaire regardait l'action, jamais la réponse.** Il écrivait
`assert_eq!(tour.action(), Action::OpenMailbox);` et rien sur `tour.reply()`. La
ligne fautive était donc EXÉCUTÉE — comptée dans les 100 % de C2 — et observée
par personne. *La couverture mesure ce qui s'exécute, pas ce qu'on observe.*

**L'essai de bout en bout n'employait que `contains`.** Il relève un vrai message
par POP3 sur TLS, avec `openssl s_client`, et vérifie que la trace contient
`+OK Mailbox open`, `+OK 1 `, le corps, le terminateur. Tout cela était bien
présent. Rien n'était aligné. **`contains` ne peut pas voir une réponse de
trop** : il cherche des présences, et une présence de plus lui ressemble à une
présence.

### Ce qui a été fait

`on_pass` rend désormais un tour SANS réponse — un `differer(Action)` explicite,
documenté par ce qu'il évite — et `on_mailbox_opened` écrit l'unique réponse,
`+OK` ou `-ERR` selon que la boîte s'ouvre.

Deux essais, à deux niveaux, et **tous deux échouent sur l'ancien code** :

1. `un_pass_ne_repond_qu_une_fois` (session) : `PASS` rend une réponse VIDE, et
   la réponse suivante est celle de l'ouverture — vérifié dans les deux cas,
   boîte ouvrable et boîte indisponible ;
2. `un_client_pop3_releve_puis_efface_son_courrier` (bout en bout) **COMPTE
   désormais** les lignes d'état de la trace : six commandes, six réponses. Sept
   avant le correctif.

Vérifié contre le serveur vivant : `poplib` déroule maintenant `STAT`, `LIST`,
`UIDL`, `TOP`, `RETR`, `NOOP`, `RSET`, `DELE` et `QUIT` sans une seule
désynchronisation.

### La leçon

Les deux barrières qui auraient dû voir ce défaut regardaient à côté, chacune à
sa manière. L'une a exécuté la ligne sans lire ce qu'elle produisait ; l'autre a
lu ce qu'elle produisait sans compter. **Un protocole se juge sur un compte, pas
sur une présence** — et la seule façon fiable de le savoir reste de brancher un
pair qui ne sait rien de nous.

## La CI était rouge depuis seize poussées, et on la déclarait verte

Le 2026-09-05, en préparant un commit, six fichiers modifiés sont apparus que
personne n'avait édités : `cargo fmt --all` venait de les reformater. L'état
**committé** ne passait donc pas `cargo fmt --check`. En remontant la piste :

- la CI échouait à **seize exécutions de suite**, du 2026-09-04 08:58 au
  2026-09-05, la dernière verte étant celle de 08:18 ;
- le défaut était entré par six commits distincts, tous des tranches de correction
  qui annonçaient chacune « les cinq barrières passent ».

**CE QUE CET ÉCHEC EMPORTAIT AVEC LUI EST PIRE QUE LE FORMATAGE.** `cargo fmt`
était la PREMIÈRE étape du job de vérification. Une étape qui échoue arrête celles
qui la suivent : `clippy`, `build`, `check-sans-c` et `cargo test` n'ont pas
tourné une seule fois pendant ces seize poussées. La barrière `check-sans-c`,
écrite et câblée la veille pour tenir « aucun C », **n'a jamais rendu de verdict
en CI**. Elle a été livrée, annoncée, et elle ne gardait rien là-bas.

### Les deux fautes, qui ne sont pas la même

**La première est une liste incomplète.** Les cinq barrières passées avant chaque
commit — `clippy`, `cargo test`, `check-couverture`, `check-etages`,
`check-fuzz` — ne contenaient pas `cargo fmt`. Celui-ci ne vivait QUE dans la CI.
Rien ne l'empêchait de tourner en local : c'est deux secondes. Il n'était
simplement pas dans la liste, et une liste ne se relit pas toute seule.

**La seconde est de n'avoir jamais lu le verdict.** Seize poussées, seize
rapports « les cinq barrières passent », et pas un regard sur ce que la machine
propre en disait. Les cinq barrières PASSAIENT VRAIMENT — l'affirmation n'était
pas fausse. Elle était incomplète, et présentée comme suffisante. *Dire vrai sur
ce qu'on a vérifié ne dit rien de ce qu'on n'a pas regardé.*

### Ce qui a été fait

`scripts/check-format.sh` couvre les **deux** portées : le workspace, et `fuzz/`
qui vit en dehors et que `cargo fmt --all` n'atteint pas. La CI en avait deux
étapes dans deux jobs différents ; une barrière locale qui n'en aurait couvert
qu'une aurait laissé l'autre se découvrir en intégration continue. Éprouvée dans
les deux sens, portée par portée.

**Le formatage passe EN DERNIER dans le job de vérification.** Il échoue toujours
le job — c'est une barrière, pas un avis — mais tout ce qui juge le CODE a déjà
parlé quand il le fait. `check-etages` reste en tête : son échec DIT quelque
chose, et le savoir en une seconde vaut l'arrêt. C'est la différence entre une
étape qui rapporte un fait et une étape qui rapporte une forme.

**Et le verdict de la CI se lit après chaque poussée**, sur consigne de l'auteur
du projet du 2026-09-05.

### La leçon, qui vaut au-delà du formatage

Une barrière ajoutée n'est pas une barrière qui tourne. `check-sans-c` a été
écrite avec soin, éprouvée dans les deux sens en local, câblée à la CI et
annoncée — et elle n'y a jamais tourné, parce qu'une étape morte trois lignes
plus haut l'en empêchait. **Rien, dans le fait d'ajouter un contrôle, ne prouve
qu'il s'exécute là où on l'a mis.** La seule preuve est le verdict, et il faut
aller le lire.

## Un `COPY` qui déposait dans la boîte qu'on venait de quitter

Le 2026-09-05, `crates/ams-server/src/imap.rs` portait ceci en tête :

> **Ce serveur en a une par compte, et elle s'appelle `INBOX`** […] Créer des
> dossiers demanderait `CREATE`, un endroit où les mettre, et une règle pour ce
> qu'un nom de dossier a le droit d'être ; rien de tout cela n'est écrit […]
> Un nom qui n'est pas `INBOX` n'ouvre rien — il ne devient jamais un morceau de
> chemin, et il n'y a donc aucune traversée de répertoire à empêcher.

Les trois affirmations étaient fausses. Le même fichier, mille lignes plus bas,
portait `chemin_du_dossier`, `mailbox_name_is_safe`, `create`, `rename` et
`delete` : les dossiers existaient, la règle était écrite, et un nom de client
devenait bel et bien un chemin.

**Mais ce n'est pas le commentaire qui coûtait — ce sont les deux commandes
restées sur sa prémisse.** `copy_to` et `undo_copies` comparaient encore le nom
de la destination à la constante `INBOX`, puis écrivaient dans la boîte
**ouverte**. Ce qui donnait, sur un serveur qui annonce `COPY` et `MOVE` à
chaque démarrage :

- destination autre qu'`INBOX` : `NO Copy failed; no messages were copied`,
  **après** que le serveur ait vérifié que la destination existe. Un client ne
  pouvait rien conclure de ce refus ;
- destination `INBOX` depuis un DOSSIER sélectionné : la comparaison réussissait,
  et le message était déposé **dans le dossier source**. Le serveur répondait
  `OK [COPYUID …]` en nommant l'`UIDVALIDITY` d'`INBOX` — c'est-à-dire une boîte
  que le message n'avait jamais atteinte ;
- le même cas en `MOVE` : la copie manquait sa destination, le retrait de la
  source réussissait, et **le message disparaissait**. Il restait sur le disque,
  dans le dossier d'origine, sous un UID neuf qu'aucune vue ne montrait au client
  qui venait de le voir partir ;
- ensemble vide : `OK COPY completed`, sans que rien n'ait été copié — le seul
  cas où l'ancienne version répondait juste, et pour la mauvaise raison.

### Comment on l'a trouvé, et pourquoi les barrières ne l'avaient pas vu

En confrontant IMAP à un client qui n'a rien à voir avec ce projet : `imaplib`,
de la bibliothèque standard de Python. Il n'a pas trouvé le défaut lui-même —
il a rendu `NO` sur un `COPY` que rien ne justifiait, et c'est cette réponse
inexplicable qui a fait ouvrir le code.

Les cinq barrières ne pouvaient pas le voir, et c'est instructif :

- **C2 ne couvre pas ce code.** `ams-server` fait des entrées-sorties ; les 100 %
  portent sur les trente crates qui n'en font pas. La session, elle, est couverte
  — mais elle ne voit qu'un `Option<u32>`, et un UID lui revenait bel et bien ;
- **les essais du protocole emploient un magasin d'essai**, qui recopie le
  contrat sans recopier le défaut ;
- **`ams-server/src/imap.rs` n'avait aucun essai unitaire**, alors que quatre
  autres modules du même binaire en ont.

**Ce qui manquait n'était pas une barrière de plus, mais un essai qui regarde le
DISQUE.** Les six ajoutés ne lisent aucune réponse : ils comptent les fichiers
dans `new/` et `cur/` de la destination et de la source. Quatre échouent sur
l'ancien code, dont celui qui constate qu'`INBOX` porte zéro message là où elle
devrait en porter un.

### Ce qui a été fait

`Magasin` — les boîtes ouvertes par leur nom — est extrait de `BoitesImap` et
**partagé avec chaque boîte ouverte**. `copy_to` et `undo_copies` y résolvent la
destination par le même chemin que `SELECT`, `APPEND`, `CREATE`, `DELETE` et
`RENAME` : une seule transcription d'un nom en chemin, un seul endroit où
`mailbox_name_is_safe` s'applique, et le registre du serveur qui rend le
`Maildir` déjà ouvert plutôt qu'un second sur le même répertoire — deux
compteurs d'UID sur une boîte donneraient le même UID à deux messages.

Vérifié contre le serveur vivant : `COPY` vers un dossier y arrive, `MOVE` y
déplace vraiment, `COPY` vers `INBOX` depuis un dossier arrive dans `INBOX`,
`COPY 1 Absente` et `COPY 1 ../../evade` rendent tous deux
`NO [TRYCREATE]` sans rien écrire.

### Deux autres affirmations périmées, relevées au passage

**Le `--help` du serveur.** Il portait « TLS et l'authentification ne sont pas
implémentés, donc ni STARTTLS ni AUTH ne sont annoncés. Le courrier reçu va dans
UNE SEULE boîte ». Les trois sont là depuis longtemps. Un `--help` se lit AVANT
d'essayer : celui-ci était le mieux placé pour décourager un usage que le serveur
rendait déjà. Il ne liste plus ce qui manque — **le démarrage le fait, et cette
liste-là est relevée à l'exécution.**

**Le périmètre d'`ams-proto-imap`.** Il annonçait « l'interopérabilité RFC 3501
(IMAP4rev1) que les clients déployés exigent encore ». Rien de tel n'est écrit,
et C6 dit exactement l'inverse. Ce que cela coûte est désormais MESURÉ plutôt que
supposé : `imaplib` refuse la connexion — « server not IMAP4 compliant » — avant
d'envoyer une seule commande, parce qu'il exige `IMAP4rev1` ou `IMAP4` dans les
capacités ; `curl` ne l'exige pas et sert la boîte sans rien remarquer. Le
clivage ne tient donc pas à ce que ce serveur sait faire, mais à une ligne de
capacités. **La décision reste ouverte** : C6 la réserve, et elle n'est pas prise
ici.

### La forme, pour la septième fois

C'est le septième cas où une prose sait ce que le code ne fait pas. Les six
premiers trompaient un lecteur. **Celui-ci a fait davantage : il a figé deux
commandes.** Le reste du fichier a évolué autour de lui, et personne n'est
retourné voir ce que son en-tête promettait encore.

Un commentaire qui décrit une LIMITE est plus dangereux qu'un commentaire qui
décrit un mécanisme : le mécanisme, on le relit en le modifiant ; la limite, on la
croit sur parole et on n'y touche jamais.

## Deux commentaires qui avaient posé eux-mêmes leur date de péremption

### « AUCUN C » ÉTAIT MESURÉ, NON TENU

Le registre l'écrit sous le titre « Ce qui a été mesuré, et non supposé », daté du
2026-08-28. C'était honnête — et c'était tout. Rien ne le revérifiait : un
`cargo add` suffisait à faire entrer `ring` ou une crate `*-sys`, et la propriété
serait tombée sans un mot, dans un document que personne ne relit à chaque commit.

Une dépendance en C n'est pas une dépendance comme une autre : elle échappe aux
garanties du compilateur, exige un `cc` sur la machine de qui construit, et rouvre
une classe de fautes — dépassements, doubles libérations — que ce dépôt s'est donné
du mal pour rendre impossible.

[`scripts/check-sans-c.sh`](../scripts/check-sans-c.sh) la tient désormais, et il
est câblé à la CI. Il vérifie trois choses sur la cible qu'on compile : que `ring`
et `cc` sont absents du graphe, qu'aucune crate `*-sys` n'y figure, et **qu'aucun
objet C n'a été produit** — pas un `.o`, pas un `.a`. Les deux premiers contrôles
lisent des NOMS ; le troisième regarde le disque, et c'est le seul qu'un nom bien
choisi ne contourne pas. Il tourne donc APRÈS la compilation.

**Il a été éprouvé dans les deux sens** : un `.o` posé à la main sous `target/` le
fait échouer, et son retrait le fait repasser. Une barrière qui ne peut pas
échouer ne garde rien.

Le nombre de crates, lui, est RENDU et jamais opposé : il change à chaque
dépendance ajoutée, et en faire un seuil ferait échouer la barrière pour une raison
qui n'est pas celle qu'elle garde.

### ET LA CI JUSTIFIAIT UN CHOIX PAR UNE PRÉMISSE DEVENUE FAUSSE

En tête de `ci.yml` :

> PAS DE CACHE CARGO, et c'est un choix : le workspace n'a **AUCUNE dépendance
> externe**. Il n'y a donc rien à mettre en cache que la compilation de nos **huit
> crates** […]. **Ce sera à reconsidérer le jour où le premier crate tiers
> entrera.**

Ce commentaire avait posé lui-même sa condition de péremption. Elle s'est
réalisée : **95 crates tierces** aujourd'hui, pour **36** crates à nous. Personne
ne l'a reconsidéré, parce que rien ne prévient quand une condition qu'on s'est
donnée se réalise.

La prémisse est corrigée. **Le cache n'est pas ajouté** : c'est un choix de temps
de construction, avec ses propres écueils, et il appartient à qui tient ce dépôt —
pas à qui corrige un commentaire. Ce qui est corrigé, c'est ce qui était faux.

### CE QUE CES DEUX-LÀ ONT EN COMMUN

Aucun n'est un défaut de code. Ce sont des affirmations qui ont cessé d'être vraies
sans que rien ne le signale — la cinquième et la sixième de cette série. Les quatre
précédentes vivaient dans des commentaires de code, une assertion de banc et une
unité systemd ; celles-ci, dans un document et une CI.

**La leçon se répète** : ce qui n'est pas vérifié par une machine finit par mentir,
et le plus dangereux n'est pas ce qui est faux dès l'écriture — c'est ce qui était
vrai.

### CE QUI RESTE

`check-sans-c.sh` attrape une crate `*-sys` par son NOM, et un objet C par sa
PRÉSENCE. Une crate qui lierait une bibliothèque système déjà compilée, sans nom
en `-sys` et sans produire d'objet, passerait entre les deux. C'est étroit, et ce
n'est pas nul.

## Une unité qui affirmait un privilège nul sans le faire respecter

### CE QUE LE MANUEL DISAIT DE LUI-MÊME

Deux sections y portaient l'aveu **« n'a pas été éprouvée par ce projet »** : la
table `nftables` et l'unité systemd. C'était honnête, et c'était une dette.

L'unité a été installée **telle qu'elle était écrite** — compte système
`air-mail`, racine en `0700`, binaires sous `/usr/local/bin` — puis retirée. Tout
ce qu'elle annonce est vrai : le service démarre sous un utilisateur non-root, sert
le SMTP et l'IMAP sous `STARTTLS`, écrit son Maildir sous `ReadWritePaths`, et
`systemctl` le relance après un `kill -9`.

### MAIS ELLE AFFIRMAIT CE QU'ELLE N'APPLIQUAIT PAS

En commentaire, dans l'unité elle-même :

> Ce serveur n'a besoin d'aucun privilège : il refuse même de démarrer en root.

Et pourtant : **aucune capacité n'était retirée** — `CapabilityBoundingSet` absent
— et **aucun appel système n'était filtré**. `systemd-analyze security` la notait
**5.6 (MEDIUM)**.

C'est la forme que ce registre rencontre pour la quatrième fois : *la prose sait,
ce qui s'exécute ne le fait pas.* Ici, ce qui s'exécute est un fichier de
configuration, et la prose est son propre commentaire.

### ONZE DIRECTIVES, CONFORMES À CETTE INTENTION MÊME

Capacités vidées, `RestrictSUIDSGID`, `RemoveIPC`, `ProtectClock`,
`ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`, et le filtre
`@system-service` moins `@privileged @resources @obsolete`. La note passe à
**1.5 (OK)**.

**Le filtre a été éprouvé AVEC le reste**, et c'est le point : un durcissement qui
empêcherait le serveur de servir ne vaudrait rien. La remise, la lecture et les
deux `STARTTLS` fonctionnent sous ce filtre — le chiffrement compris, qui demande
de l'entropie au noyau.

### CE QUI A ÉTÉ CORRIGÉ AU PASSAGE, ET QUI COMPTE AUTANT

Le §9 du manuel affirmait encore : « **Aucun essai d'interopérabilité contre un
autre MTA n'a été mené** […] jamais contre Postfix, Exim ou un service commercial.
C'est le dernier point bloquant connu avant une V1, et il n'est pas levé. »

Cette phrase était devenue **fausse** deux tranches plus tôt, et personne ne l'avait
relue. C'est exactement ce que ce registre pourchasse : une affirmation qui cesse
d'être vraie et que nul ne revisite. Elle dit désormais ce qui a été éprouvé — et
ce qui ne l'a pas été : aucun service commercial, ni OpenSMTPD, ni envoi en masse,
et la première remise de production reste à faire.

### CE QUI RESTE

**La table `nftables` garde son avertissement**, et elle seule. Elle n'a pas été
éprouvée, parce qu'éprouver un pare-feu sur la machine de quelqu'un peut le couper
de ce dont il dépend. Ce n'est pas une négligence : c'est un refus, et il est écrit.

## Un second MTA, et un chemin que le premier ne touchait pas

### CE QU'EXIM FAIT, ET QUE POSTFIX NE FAIT PAS

L'entrée précédente nommait son propre manque : « un seul MTA a été confronté, sur
un seul scénario ». Exim a été installé à la place de Postfix, en configuration
LOCALE — `dc_eximconfig_configtype='local'`, écoute bornée à `127.0.0.1` —, donc
sans pouvoir rien émettre vers le monde.

Il s'est comporté autrement, et sur le point qui compte :

| | Postfix | Exim |
|---|---|---|
| remise du corps | `DATA` | **`BDAT … LAST`** (CHUNKING, RFC 3030) |
| `ORCPT` | dès que `DSN` est annoncé | non, dans cette configuration |
| pipelining | tout d'un tenant | tout d'un tenant |

`BDAT` est **un autre chemin de code**, et Postfix ne l'avait jamais emprunté. Le
confronter à deux destinataires est exactement ce qu'un second MTA apporte.

### CE QUE L'ÉPREUVE A DONNÉ

Les deux sens fonctionnent, et les deux sont chiffrés :

- **Exim → nous** : `X=TLS1.3:ECDHE…AES_256`, deux destinataires servis par
  `BDAT`, et un message de 410 kibioctets arrivé **identique octet pour octet**
  dans les deux boîtes.
- **Nous → Exim** : `P=esmtps X=TLS1.3:ECDHE_X25519…`, deux destinataires remis, et
  notre signature DKIM intacte à l'arrivée.

**Aucun défaut.** Ce serveur interopère avec deux implémentations indépendantes.

### LA CONVERSATION D'EXIM EST FIGÉE, ELLE AUSSI

Comme celle de Postfix : ses octets, dans un essai qui n'exige pas qu'Exim soit
installé. Le manque que l'entrée précédente s'était reproché est comblé pour ce
MTA-là.

### UNE LEÇON DE MÉTHODE, PAYÉE UNE FOIS DE PLUS

Ce registre porte déjà la règle : **les littéraux à échappements ne s'écrivent pas
par script.** Elle a été enfreinte ici, et l'essai a échoué aussitôt : une
continuation de ligne avait absorbé l'indentation dans le littéral, si bien que le
serveur recevait `\r\n          MAIL FROM:` et répondait `500`. Réécrit à la main,
l'essai passe. La règle tient parce qu'on la vérifie, pas parce qu'on la cite.

### CE QUI RESTE

**Un échec d'essai NON REPRODUIT a été observé**, une fois sur six passages de la
suite complète, sans nom de test capturé — plusieurs serveurs d'épreuve tournaient
alors sur la machine. Cinq passages propres ont suivi, environnement nettoyé. Il
est consigné ici plutôt que tu : un essai qui échoue une fois sur six n'a pas été
expliqué, et cela reste vrai tant que personne ne l'explique.

OpenSMTPD et les envois en masse n'ont toujours pas été confrontés.

## Les octets d'un vrai MTA, figés dans une barrière

### CE QUE DEUX SÉANCES ONT ÉTABLI

Deux défauts graves n'ont été trouvés qu'en installant Postfix et en lui parlant :
le refus de tout courrier multi-destinataires (`ORCPT`), et un panic sur trame
retardataire. Aucune barrière ne pouvait les voir — ils ne vivaient pas dans une
fonction, mais dans des **combinaisons qu'aucun essai n'avait formées**, et qu'un
pair réel forme sans y penser.

Cette découverte était manuelle. **Rien n'empêchait le défaut de revenir.**

### LA CONVERSATION EST DÉSORMAIS DANS LES BARRIÈRES

Les octets exacts d'un Postfix remettant un message à deux destinataires sont
rejoués par un essai d'intégration : `EHLO`, puis `MAIL`, deux `RCPT` et `DATA`
**pipelinés en un seul envoi** (RFC 2920), avec `SIZE=` sur l'enveloppe et
`ORCPT=` sur chaque destinataire.

Il ne demande pas que Postfix soit installé : ce sont ses octets, figés. Il tourne
dans les barrières ordinaires, sur toute machine.

### CE QU'IL VÉRIFIE N'EST PAS LE CODE DE RETOUR

**Ce sont les ADRESSES QUE LA REMISE REÇOIT.** Un `250` n'aurait rien prouvé : le
défaut se voyait à ce que la seconde adresse arrivait avec l'`ORCPT` de la
première collé devant. La remise d'essai les retient, et l'essai les compare une à
une.

Un second essai place l'`ORCPT` sur le premier ET le dernier de trois
destinataires : il ne doit déteindre sur aucun voisin.

### ET IL ANNONCE `DSN`, COMME LE VRAI SERVEUR

C'est ce qui fait qu'un pair conforme envoie `ORCPT` — sans cette annonce, le banc
refuse le paramètre par `504` et n'éprouve rien. Un essai fidèle doit annoncer ce
que le serveur annonce.

Passé contre le code d'avant, en rétablissant l'ancien découpage : les deux
tombent.

### CE QUI RESTE

Un seul MTA a été confronté, sur un seul scénario. Exim, OpenSMTPD et les envois
en masse forment d'autres combinaisons, et rien ne les rejoue. Le registre le dit
plutôt que de le taire.

## Une trame retardataire faisait tomber un fil de travail

### CE QUE LE FUZZ A TROUVÉ, EN VALIDANT UNE AUTRE TRANCHE

La campagne s'est arrêtée à 46 cibles sur 65 :

```
panicked at crates/ams-quic/src/streams.rs:349
une famille a toujours une place sous son plafond
```

La sonde a dit l'état exact : famille entrante unidirectionnelle, rang 5, une
place rendue, plafond à neuf. Le rang était donc **sous** le plafond, et les huit
places étaient prises.

### LE RAISONNEMENT DE L'`expect` ÉTAIT ÉCRIT, ET FAUX

> **LA PLACE EXISTE FORCÉMENT** : le plafond de cette famille ne monte jamais
> au-delà de ce qu'elle a rendu plus ses huit places, et `seen` vient de le faire
> respecter. Un `?` ici serait une garde qu'aucun essai ne pourrait atteindre.

Il tient si **tout indice compté comme ouvert consomme une place**. §2.1 le défait :
ouvrir le rang N ouvre AUSSI tous ceux d'avant, qui avancent le compteur sans rien
prendre dans la table.

La suite qui l'exhibe : ouvrir un flux, le laisser finir et le RÉCOLTER — ce qui
relève le plafond —, remplir la table avec d'autres, puis renvoyer une trame pour
le premier. Un pair irréprochable peut le faire, et le fil de travail tombait.

### LA DOCUMENTATION DE LA FONCTION DISAIT DÉJÀ QUOI FAIRE

Quinze lignes plus haut, dans sa propre section `# Errors` :

> [`Reason::SendClosed`] si le flux est déjà fini et oublié — celui-là, §3.3 le
> range parmi les fautes seulement pour ce qu'on n'a jamais ouvert, et **une trame
> retardataire ne doit pas fermer la connexion**.

La prose savait. Le code paniquait. C'est la **troisième** fois que cette forme
exacte apparaît — après le panic QUIC de la poignée de main et l'assertion fausse
du banc de fuzz.

### LE CORRECTIF SUIT CETTE PROSE, DES DEUX CÔTÉS

`trouver_ou_ouvrir` rend `SendClosed` au lieu de paniquer ; et la couche
au-dessus **jette la trame** au lieu d'en faire une faute de connexion — sans quoi
le panic aurait seulement cédé la place à une condamnation injuste.

### CE QUI RESTE, ET QUI EST DIT PLUTÔT QUE TU

On ne distingue pas un flux **récolté** d'un flux **implicitement ouvert et jamais
employé** : les deux sont « sous le plafond et absents de la table ». Le premier
mérite le silence, le second aussi tant qu'il n'y a pas de place. Une table pleine
fait donc jeter une trame qu'on aurait pu servir si une place s'était libérée —
c'est une perte possible, préférable à un panic, et le pair réémettra.

## Tout courrier d'un vrai MTA à deux destinataires était refusé

### CE QUE LE PREMIER ESSAI D'INTEROPÉRABILITÉ A TROUVÉ

Postfix installé, en « local seulement » — `default_transport = error`, rien ne
peut sortir. Un message de Postfix vers ce serveur, à **deux destinataires
locaux** :

```
554 5.7.1 Message rejected (in reply to end of DATA command)
```

Les deux `RCPT` avaient pourtant été acceptés. Postfix a rendu le message à son
expéditeur.

### LA FORME EXACTE, ISOLÉE PAR SIX ÉPREUVES

| `ORCPT` sur | résultat |
|---|---|
| un seul destinataire | accepté |
| aucun, deux destinataires | accepté |
| **le premier de deux** | **refusé** |
| le second seulement | accepté |
| **les deux** | **refusé** |

Un destinataire porteur d'`ORCPT` **suivi d'un autre** perdait la transaction
entière. Postfix envoie `ORCPT` dès qu'on annonce `DSN` — c'est-à-dire toujours.

### LA CAUSE : UNE ARÈNE PARTAGÉE, ET UN DÉBUT QU'ON DEVINAIT

Les adresses vivent dans une arène sans allocation, avec `fins[i]` pour marquer la
fin de chacune. Le DÉBUT ne se stockait pas : il se déduisait de la fin de la
précédente.

C'était vrai tant que l'arène ne portait que des adresses. Elle porte aussi les
`ORCPT` (§4.2 de RFC 3461), écrits par `poser_le_rapport` **entre l'adresse qui
l'a demandé et la suivante**. L'adresse suivante ressortait donc avec l'`ORCPT`
collé devant.

Elle ne routait plus vers personne, partait en file comme une adresse d'ailleurs,
et le pair anonyme se voyait refuser pour « usurpation » — un diagnostic qui, cette
fois, décrivait une situation que le serveur avait lui-même fabriquée.

Le correctif garde l'arène partagée, comme la conception le voulait, et **cesse de
deviner** : chaque destinataire porte son début et sa fin.

### CE QUE LES BARRIÈRES NE POUVAIENT PAS VOIR

Ce défaut a survécu à 100 % de couverture, à 65 cibles de fuzz et à cinq cent vingt
essais de cette crate. Il ne vit pas dans une fonction : il vit dans l'ACCORD entre
deux écritures dans une même arène, et il ne se manifeste qu'avec **un `ORCPT`, puis
un second destinataire**. Aucun essai ne combinait les deux ; aucun ne pouvait y
penser sans un pair réel pour l'imposer.

C'est précisément ce que l'essai d'interopérabilité existait pour trouver, et il l'a
trouvé au premier message à deux destinataires.

### CE QUE L'INTEROPÉRABILITÉ A PAR AILLEURS ÉTABLI

Les deux sens fonctionnent, et sont chiffrés :

- **Postfix → nous** : `status=sent (250 2.0.0 Message accepted)`, et notre trace
  porte `with ESMTPS` — Postfix a monté STARTTLS.
- **Nous → Postfix** : `status=sent`, et la trace de Postfix porte `with ESMTPS`
  avec `starttls=1` dans son journal. Notre client chiffre donc en sortant, et
  notre signature DKIM arrive intacte.

Contenu accentué, sujet encodé, message de 270 kibioctets : tous remis sans
altération.

Le second sens a demandé un résolveur DNS minuscule, écrit pour l'occasion, qui ne
répond que pour un domaine d'essai et rend `NOERROR` sans réponse pour tout le
reste — jamais une adresse inventée.

## La porte HTTP ne comptait pas la première faute d'un hostile

### LES CINQ ÉCOUTES, MISES CÔTE À CÔTE

Le videur (C8) a été éprouvé sur chaque porte, avec un seuil abaissé à dix trames
invalides :

| porte | coupure | connexion suivante |
|---|---|---|
| SMTP | 13ᵉ trame | fermée sans un mot |
| POP3 | 13ᵉ trame | fermée sans un mot |
| IMAP | 13ᵉ trame | fermée sans un mot |
| **HTTP/2** | **jamais** | **servie normalement** |

Vingt préambules invalides d'affilée ne faisaient franchir aucun seuil.

### L'ÉCOUTE COMPTAIT QUATRE FAUTES SUR CINQ

`ams-loop-tokio::http` rapporte `InvalidFrame` pour un ALPN qui n'est pas `h2`,
pour un cadre malformé, pour des identifiants refusés et pour un en-tête illisible.
Le **préambule**, lui, faisait `map_err(|_| Error::Http)` sans rien dire au videur.

C'est la première chose qu'un pair hostile peut envoyer, et la seule qui n'était
pas comptée. Or le commentaire d'à côté dit exactement ce que cela coûte :

> **LE VIDEUR PARLE AVANT LA POIGNÉE DE MAIN** (C8) : chiffrer pour une source
> bannie coûte un échange de clés, ce qu'un attaquant obtiendrait gratuitement.

Le videur refusait donc les sources DÉJÀ bannies, mais rien ne pouvait bannir
celle qui se contentait d'ouvrir des connexions TLS pour y déverser n'importe quoi.

### POURQUOI COMPTER ICI EST SÛR, ET NE LE SERAIT PAS SUR QUIC

La source est **vérifiée** à ce point : le pair a terminé un `TCP` en trois temps
puis une poignée de main `TLS`. Sur QUIC, compter avant la validation d'adresse
laisserait usurper une source pour faire bannir un tiers — et c'est pourquoi
`quic.rs` ne compte rien à ce stade, ce qui est juste et n'a pas été touché.

### CE QUI N'A PAS ÉTÉ COMPTÉ, ET POURQUOI

Trois autres `Error::Http` de ce fichier restent muets pour le videur, et c'est
correct : ce sont **nos propres** échecs d'écriture, pas des fautes du pair. Punir
un pair pour un embarras qui nous appartient serait le contraire du but.

Le pair qui cesse d'envoyer avant que le préambule soit complet n'est pas compté
non plus : une connexion abandonnée n'est pas une faute de protocole, et elle est
déjà comptée comme connexion.

### CE QUE L'ESSAI TIENT

Un essai d'intégration, avec un seuil de trois : huit connexions portant un
préambule fautif, et la source finit refusée. Le banc d'essai a gagné au passage
une écoute à seuils choisis — sans quoi il aurait fallu des dizaines de connexions
pour franchir le défaut.

Passé contre le code d'avant, en retirant le décompte par édition : lui seul tombe.
Vérifié aussi sur le serveur réel — refus dès la douzième tentative, et un client
légitime toujours servi en HTTP/2 comme en HTTP/3.

## Une clé révoquée était annoncée comme « une autre clé »

### QUATRE ISSUES SOIGNEUSEMENT DISTINGUÉES, ET UNE CINQUIÈME QUI TOMBAIT DANS LA MAUVAISE

Au démarrage, ce serveur interroge la zone pour son sélecteur DKIM et distingue
quatre réponses — conforme, différente, absente, injoignable — avec, pour chacune,
la raison qu'elle appelle une action différente. C'est de l'ouvrage soigné.

Il en manquait une. Un enregistrement `v=DKIM1; p=` — **`p=` vide** — est, par
§3.6.1 de RFC 6376, une clé **RÉVOQUÉE** : le détenteur du domaine déclare que ce
sélecteur ne doit plus rien signer. Elle tombait dans « différente », et le serveur
annonçait :

> ATTENTION — `essai._domainkey.example.com` porte une **AUTRE clé** que celle qui
> signe.

La conséquence était juste — tout échoue en DKIM —, **le diagnostic était faux**.
Il n'y a pas d'autre clé : il n'y en a aucune. L'exploitant part chercher une clé
périmée à remplacer, et la correction n'est pas celle-là : ce sélecteur est retiré,
il faut en employer un autre, ou republier celui-ci si la révocation était une
erreur.

### LA COUCHE INFÉRIEURE SAVAIT, ET LE DISAIT

`ams-dkim` rend `Error::RevokedKey` — « clé RÉVOQUÉE : `p=` est vide (§3.6.1) » —
et sa documentation avertit **contre exactement ce qui se passait un étage plus
haut** :

> La traiter comme un enregistrement illisible reviendrait à ignorer une
> révocation.

`cle_publiee` ramenait pourtant toute erreur d'analyse à `None`, et l'appelant en
concluait « autre clé ». L'information existait, au bon endroit, correctement
nommée — et se perdait à la frontière.

### « DIFFÉRENTE » L'EMPORTE SUR « RÉVOQUÉE »

Un nom peut porter une révocation **à côté** d'une clé étrangère bien réelle — une
rotation à demi faite. Conclure à la révocation ferait alors manquer la clé qui,
elle, est là et n'est pas la nôtre. On ne conclut à la révocation que si RIEN
d'autre n'est publié. Un enregistrement illisible, lui, ne fait pencher ni d'un
côté ni de l'autre.

### LE JUGEMENT EST DEVENU PUR, PARCE QU'IL N'ÉTAIT ÉPROUVÉ PAR RIEN

`publication_dkim` interroge un résolveur : elle ne s'éprouve qu'avec un serveur
DNS sous la main, c'est-à-dire pas du tout — **ce module n'avait aucun essai**. Le
jugement, lui, est une fonction des octets reçus. Il a été extrait, et il en a six.

C'est le même geste que pour `Incidents::survenu` et pour les avertissements de
`air-mail-admin` : ce qui décide se sépare de ce qui écrit ou interroge, et devient
vérifiable.

### CE QUE L'AUDIT A PAR AILLEURS ÉTABLI

Cette tranche vient d'une vérification plus large qui n'a **rien trouvé d'autre** :

- **IMAP** : toutes les promesses de la ligne de démarrage tiennent, y compris les
  deux subtiles — `BINARY[…]` refuse par `NO [UNKNOWN-CTE]` ce qu'il ne sait pas
  défaire tandis que `BODY[…]` rend les octets bruts ; et la recherche défait les
  mots encodés (`SEARCH TEXT "=?utf-8?B?"` ne trouve rien, `SEARCH SUBJECT` sur le
  texte décodé trouve). Les noms de boîtes hostiles — `../evade`, `..`, `/absolu`,
  `a/../../b` — sont tous refusés, et rien n'apparaît hors de la racine du compte.
- **La signature DKIM se vérifie** : condensat du corps identique et signature RSA
  valide, contre une canonicalisation `relaxed/relaxed` écrite d'après la RFC pour
  l'occasion, indépendante de celle du serveur. Le sur-signage (`from:from:to:to`)
  est le procédé de §5.4.2 contre l'ajout d'un second `From:`.

## `RET=FULL` est accepté, et n'est pas honoré

### LE FAIT, MESURÉ

`MAIL FROM:<…> RET=FULL` reçoit un `250`. Le message part en file, échoue,
expire — et le rapport de non-remise rendu à l'expéditeur porte
`Content-Type: text/rfc822-headers`. Le corps du message d'origine n'y est pas :
vérifié en y glissant un témoin, absent du rapport.

`RET=HDRS` et `RET=FULL` donnent donc **le même résultat**, et le rapport ne dit
nulle part ce qui avait été demandé.

Dans le code, la valeur est analysée, validée, puis **jetée** : elle ne quitte pas
la session, et ni la remise ni la file ne la voient.

### LE REPLI SUR LES EN-TÊTES EST UN CHOIX, PAS UN OUBLI

Le composeur de rapports le dit :

> RFC 3462 permet les deux. Renvoyer le corps doublerait le volume d'un rapport
> écrit précisément parce qu'on n'arrivait pas à émettre — et un message de dix
> mégaoctets qu'on ne pouvait pas remettre ne se remet pas mieux quand il revient.

L'argument tient. Ce qui manquait n'est pas la décision : c'est qu'elle ne soit
écrite **nulle part du côté de `RET=`**, où le paramètre est accepté comme s'il
allait être suivi.

### CE QUE CETTE ENTRÉE COÛTE, ET POURQUOI ELLE EXISTE QUAND MÊME

Trois lignes au-dessus de l'endroit où `RET=` est accepté, ce serveur écrit :

> **UN PARAMÈTRE QU'ON N'ANNONCE PAS SE REFUSE.** Sans file, ce serveur ne peut
> émettre aucun rapport : accepter `RET=` reviendrait à promettre un rapport qui ne
> partira jamais.

Le même raisonnement vaudrait pour `RET=FULL` : l'accepter promet un retour entier
qui ne viendra pas. Trois issues étaient possibles, et **l'auteur du projet a
tranché pour la troisième** :

| | |
|---|---|
| honorer `FULL` | la file a le message entier sur disque, et le rebond est remis LOCALEMENT — rien ne fuirait. Mais cela contredit le choix ci-dessus, et double le volume d'un rapport d'échec |
| refuser `FULL` | conforme à la règle citée, mais un serveur qui annonce DSN et refuse `RET=FULL` casse des clients légitimes |
| **l'écrire** | le comportement ne change pas, et cesse d'être tu |

**Ce registre ne certifie pas que §4.3 de RFC 3461 autorise ce repli.** Elle le
permet dans certains cas — un message trop grand, notamment —, et la lecture n'a
pas été faite jusqu'au bout. C'est dit ainsi plutôt qu'affirmé dans un sens ou dans
l'autre.

### CE QUI RESTE

Rien ne relie `RET=` à ce que le rapport contient. Si le jour vient où l'on veut
honorer `FULL`, il faudra retenir la valeur de la session jusqu'à l'enveloppe de
file — elle ne s'y rend pas aujourd'hui.

Le reste de la machinerie d'émission, lui, a été exercé de bout en bout à cette
occasion et n'a rien montré : dépôt, reprises, avis de retard (`Action: delayed`,
`Status: 4.4.1`, `Will-Retry-Until`, conforme à §2.3.9 de RFC 3464), péremption, et
rapport final remis à l'expéditeur.

## Nous écrivions `Received-SPF: fail` sur le courrier de nos propres utilisateurs

### CE QUE L'ÉMISSION A RÉVÉLÉ

La file d'attente n'avait jamais été exercée. En la faisant tourner — soumission
authentifiée vers un domaine en `.invalid`, reprises, péremption, rapport de
non-remise —, le message mis en file portait ceci :

```
Received: from essai ([127.0.0.1]) by mail.example.com with ESMTPSA;
Received-SPF: fail (mail.example.com: domain of jean@example.com does not
              designate 127.0.0.1 as permitted sender);
```

`ESMTPSA` : c'est **notre propre compte authentifié**. Et cet en-tête PART AVEC LE
MESSAGE vers le destinataire.

### `fail` EST LE RÉSULTAT NORMAL D'UNE SOUMISSION LÉGITIME

SPF demande si l'adresse **qui se connecte** a le droit d'écrire pour ce domaine.
Celui qui soumet le fait depuis un portable, un téléphone, un hôtel — jamais
depuis une machine que sa propre politique nomme. Un `fail` n'y est donc pas une
anomalie : **c'est la règle**, pour tout utilisateur nomade.

Le résultat était que le serveur apposait, sur le courrier de ses propres
utilisateurs, un verdict d'échec **qu'il avait lui-même écrit**, et qu'un filtre
d'en face lit comme un signal contre eux. La vérification coûtait en outre une
interrogation DNS par transaction, pour un verdict connu d'avance.

Vérifié sur les deux portes avant de corriger : la copie remise LOCALEMENT le
portait aussi, entre deux comptes de la maison.

### CE QUI AUTORISE UN DÉPOSANT, C'EST `AUTH`

Et le `From:` qu'il a le droit d'affirmer est déjà borné ailleurs (RFC 6409 §6.1,
`ecrit_bien_en_son_nom`). SPF n'apportait rien qui ne fût déjà établi.

La garde s'ajoute donc **dans la fonction qui décide de vérifier**, et non au site
d'appel : elle porte déjà une liste documentée de « cas où l'on accepte sans
vérifier », qui en compte maintenant cinq au lieu de quatre. C'est là que ce
raisonnement se lit.

### CE QUI NE CHANGE PAS, ET QUI COMPTE AUTANT

**Le courrier en TRANSIT reste vérifié.** Vérifié en exécutant : un message
d'un `gmail.com` non authentifié arrive toujours avec `Received-SPF: softfail`.
C'est là que SPF sert, et rien n'y touche.

### L'ESSAI A DÛ ÊTRE ÉCRIT DEUX FOIS, ET C'EST INSTRUCTIF

Le premier montait sa propre politique d'essai. Il passait — mais la couverture
tombait à 99,98 % : une SECONDE INSTANCIATION de `SmtpSession` était née, et la
branche neuve restait vide dans celle des autres épreuves SPF. Réécrit sur la
politique existante, qui authentifie déjà `jean`, il couvre la branche là où elle
doit l'être. Un essai qui apporte son propre décor mesure son décor.

## Un avertissement qui reprochait une absence à qui n'en avait pas

### LA PHRASE, ET CE QUE LA CONFIGURATION DISAIT AU MÊME MOMENT

```
$ air-mail-admin config write … --relay --tls-cert ./cert.pem --tls-key ./cle.pem
ATTENTION  ÉMISSION OUVERTE : … Sans certificat TLS, l'authentification n'est pas
           annoncée et personne ne pourra s'en servir.

$ air-mail-admin config show …
TLS                STARTTLS offert
  certificat       ./cert.pem
```

La clause était **inconditionnelle** : elle s'imprimait dès que `--relay` était
posé, certificat ou non.

### LE PRÉJUDICE VA DANS LES DEUX SENS

Celui qui a fourni un certificat doute du sien et va chercher un problème qu'il n'a
pas. Et surtout, **l'avertissement qui compte se noyait** : sans certificat,
l'authentification n'est pas annoncée, donc `--relay` ouvre une émission dont aucun
compte ne peut se servir. Cela méritait sa propre ligne, et ne l'avait pas.

Les quatre avertissements voisins sont tous proprement conditionnels — aucun
domaine hébergé, compteur de récolte éteint, file sans `--relay`, bannissement nul.
**C'était un cas isolé, et cela a été vérifié avant de corriger** : pas une famille,
donc un correctif local.

### LA RÈGLE VAUT JUSQU'À L'INTÉRIEUR D'UNE PHRASE

Un avertissement ne parle que si sa condition tient. Une clause qui s'imprime quoi
qu'il arrive s'adresse aussi à ceux qu'elle ne concerne pas — et un outil qui
avertit toujours n'avertit jamais.

Le prédicat existait déjà : `Tls::est_configure()`. Il n'en a pas été écrit un
second, qui aurait fini par ne plus dire la même chose que le premier.

### POURQUOI PERSONNE NE L'AVAIT VU : RIEN NE LES ÉPROUVAIT

`ams-admin` n'avait **aucun essai**, et n'est pas dans le périmètre de couverture.
Ces cinq messages — la seule chose qu'un exploitant lit au moment où il décide
d'ouvrir une émission vers l'extérieur — n'étaient vérifiés par rien.

Les avertissements sont donc devenus une fonction **pure** : elle REND les lignes,
l'appelant les imprime. C'est le même choix que `Incidents::survenu` du côté
serveur, et pour la même raison — une fonction qui écrit ne se vérifie qu'en lisant
sa sortie, c'est-à-dire jamais.

Six essais suivent, les premiers de cette crate. Ils passent par l'ANALYSEUR RÉEL :
ce qu'ils éprouvent est ce qu'un exploitant obtient en tapant la ligne. Le dernier
vérifie qu'une configuration saine ne dit **rien** — c'est ce qui rend les autres
lisibles.

L'essai du certificat a été passé contre le code d'avant, en rendant la clause
inconditionnelle par édition : lui seul tombe.

### CE QUI RESTE

`ams-admin` reste hors du périmètre de couverture : ces six essais couvrent les
avertissements, et rien n'oblige les prochains à l'être.

## Une barrière qui affirmait une propriété fausse

### LE FUZZ A TROUVÉ UN DÉFAUT DANS LE FUZZ

La campagne s'est arrêtée à 41 cibles sur 65, avec un artefact. Le panic n'était
pas dans le serveur : il était **dans le banc**, sur cette assertion.

```rust
assert_ne!(portee, Scope::none(), "une portée vide n'ouvre aucune ressource servie");
```

L'entrée qui l'a mise en défaut : **`OPTIONS /v1/tokens/current`**, avec un jeton
valide et sans aucun droit.

### LE SERVEUR AVAIT RAISON

La table des portées dit exactement le contraire, et à dessein :

> `Self::CurrentToken => return Some(Scope::none())`
> — « Révoquer son propre jeton ne demande que de l'avoir. »

Une portée vide OUVRE donc une ressource, et c'est voulu. L'assertion niait une
règle documentée.

### LA PROSE DU BANC ÉNONÇAIT POURTANT LA BONNE PROPRIÉTÉ

En tête du même fichier :

> 2. **ON N'ATTEINT LE MAGASIN QU'AVEC UN JETON QUI OUVRE LA PORTÉE VOULUE.** […]
>    et sa portée **contenait celle que la route exige**.

« Contenait celle que la route exige » et « n'est pas vide » ne sont pas la même
chose. C'est la même forme que le panic QUIC de la tranche précédente : **ce qui
est écrit sait, ce qui s'exécute se trompe.**

### L'ASSERTION DIT MAINTENANT CE QUE LE MODULE ANNONCE

Elle demande la portée exigée **au routeur lui-même**, plutôt que de refaire son
travail : une seconde table des portées, écrite dans le banc, finirait par ne plus
dire la même chose que la vraie. Elle est aussi plus FORTE que celle qu'elle
remplace — un jeton de portée `Mail` sur une route `Admin` la déclenche, ce que
« non vide » laissait passer.

Un repli silencieux a été durci au passage : un `Serve` implique que la route s'est
résolue, et le taire masquerait une session qui sert ce que le routeur refuse.

### CE QUE CELA DIT DES BARRIÈRES

Ce registre écrit en tête qu'« une règle qui se croit outillée et ne l'est pas est
pire qu'une règle absente ». Une ASSERTION fausse est le même mal d'un cran plus
bas : elle a fait échouer une campagne pour un comportement correct, et elle aurait
pu, à l'inverse, endormir sur un comportement qui ne l'est pas.

Rien ne confronte les assertions d'un banc à la conception qu'elles prétendent
vérifier. Les quatre bancs les plus chargés en propriétés ont été relus à cette
occasion — celui de la session SMTP notamment, dont les assertions tiennent parce
que sa politique n'authentifie personne. Le reste ne l'a pas été.

## Une copie cachée ne l'était que par une porte sur deux

### LE MÊME MESSAGE, LE MÊME COMPTE, DEUX RÉSULTATS OPPOSÉS

| porte | `Bcc:` dans le message livré |
|---|---|
| `POST /v1/submissions` | **retiré** |
| soumission SMTP authentifiée | **conservé, et livré** |

Le destinataire visible apprenait donc qui avait reçu une copie cachée — selon la
porte que son correspondant avait employée. C'est une propriété de discrétion qui
dépendait du client, ce qu'aucun utilisateur ne peut deviner.

### LA RAISON DE L'ASYMÉTRIE ÉTAIT STRUCTURELLE, ET C'EST CE QUI LA RENDAIT INVISIBLE

Les deux portes ne tirent pas leurs destinataires du même endroit. L'API les lit
dans les EN-TÊTES — `To`, `Cc`, `Bcc` —, elle tient donc le message entier en
mémoire et doit retirer le champ avant de remettre. SMTP les tient de
l'ENVELOPPE : l'en-tête n'a jamais eu besoin d'être lu, et il s'écrivait au fil de
l'eau, tel qu'il venait.

Ce n'était donc pas un oubli, mais une conséquence. C'est aussi pourquoi rien ne
la signalait : chaque porte était cohérente avec elle-même.

§8.3 de RFC 6409 n'en fait qu'un **MAY**, et tout client courant retire le champ
lui-même. Ce qui tranche ici n'est pas la RFC, c'est la règle que ce dépôt se
donne : *deux portes, une seule règle*.

### ON TAMPONNE LE BLOC D'EN-TÊTE, ET LUI SEUL

Retirer un champ demande d'avoir vu l'en-tête ENTIER — il peut être n'importe où.
Tamponner le message coûterait sa taille par connexion, ce que C3 interdit et que
la réserve de `Authentication-Results` évite déjà. **Tamponner le seul bloc
d'en-tête** coûte au plus `max_header_octets`, tient en une passe, et n'ajoute
aucune écriture disque. Au-delà de la borne, la soumission est refusée : un
en-tête sans fin n'est pas un en-tête.

### C'EST L'ORIGINE QUI DÉCIDE, ET C'EST STRUCTUREL

La rétention ne s'ouvre que pour `Origin::Submission`, que la boucle ne donne à
`Delivery::begin` que pour un pair **authentifié** — le `SA` d'`ESMTPSA` dans la
trace. Un message en TRANSIT n'est ni retenu ni retouché.

> **0.2.79 (2026-12-20) — une soumission ne s'écrit qu'une fois son auteur contrôlé, et le
> code ne permet plus de l'oublier.** Le passage est une machine à états pure,
> `ams_auth::Gate`, fermée par défaut. La remise d'une SOUMISSION — écrire dans
> une boîte, déposer dans la file — demande un `Pass`, que seule une `Gate`
> délivre, et seulement après le contrôle. Cela vaut pour `DATA`, `BDAT`, l'API et
> l'envoi de ses brouillons. Les autres écritures ne sont pas des soumissions et
> n'y passent pas : ce qu'un utilisateur range dans ses propres boîtes (`APPEND`
> d'IMAP, copie dans « Envoyés », brouillon rangé), et les messages que le serveur
> compose lui-même (avis de non-remise ou de retard, rapports).
>
> - **Un auteur, un seul** (§3.6 de RFC 5322) : une soumission doit porter
>   exactement un `From:`, d'où se lit une seule adresse. Le contrôle, l'API et
>   la signature DKIM le lisent par la même fonction,
>   `ams_mime::submission_author`. Son nom d'affichage ne porte pas d'arobase
>   nue, à moins d'être l'adresse elle-même (`jean@d.test <jean@d.test>`, à la
>   casse près) ; entre guillemets ou en commentaire, elle reste du texte.
> - **En SMTP, un message sans corps** reçoit la ligne vide qui lui manque, puis
>   se contrôle et se signe comme les autres. L'API, elle, le refuse : son
>   contrat veut un message complet.
> - **Un refus dit son motif**, au déposant et au journal : aucun `From:`,
>   plusieurs, sans adresse unique, adresse que ce compte ne peut pas employer
>   (celle d'un autre compte ou de personne, sans dire laquelle), en-tête trop
>   long, en-tête illisible. Le motif ne cite rien du message. Exception : par
>   l'API, un brouillon à l'en-tête trop long ou sans corps est refusé sans ce
>   motif.
> - **Un en-tête de plus de 256 Kio, ou illisible, est refusé** (`554`). Un
>   en-tête soumis est donc toujours relu avant d'être écrit, et son `Bcc:`
>   toujours retiré.
> - **L'origine est un argument de `Delivery::begin`**, et non un second appel :
>   ne pas dire qui soumet ne se compile pas. Un déposant sans nom se refuse.
> - **Un message `BDAT` quitté avant sa fin est abandonné** — `RSET`, `EHLO`,
>   morceau refusé. Le message suivant ouvre toujours sa propre remise.
> - **Le registre inscrit l'issue que le pair a reçue**, définitive ou
>   temporaire.
>
> **`Sender:` et les champs `Resent-*` partent tels quels, sans contrôle.** Ils ne
> désignent pas l'auteur, DMARC ne s'aligne pas sur eux, et notre signature ne
> les couvre pas ; les refuser casserait des envois légitimes (secrétariat,
> listes). Ils ne tiennent jamais lieu de `From:`. Certains clients affichent
> « de la part de » d'après `Sender:` : ce nom-là n'est pas garanti par ce
> serveur.
>
> **Le courrier en transit ne change pas d'un octet**, ce qu'un essai de bout en
> bout vérifie sur les mêmes formes d'en-tête.

Cela compte autant que le retrait : retirer un champ de l'en-tête d'un message
qu'on n'a pas soumis casserait la signature DKIM de son expéditeur. **Ce `Bcc:`-là
n'est pas notre affaire.**

### CE QUE LES QUATRE ESSAIS TIENNENT

Le retrait sur soumission ; la préservation en transit ; un `Bcc:` écrit dans le
CORPS qui survit — l'en-tête s'arrête à la ligne vide ; et un `Bcc:` coupé entre
deux `append`, qui est tout l'intérêt de la rétention.

Les deux premiers ont été passés contre le code d'avant, en désactivant le
correctif par édition : les deux essais de soumission tombent, les deux essais « ne
pas toucher » restent verts. Une sensibilité exacte au correctif, et rien d'autre.

Vérifié aussi sur le serveur réel, par les deux portes et dans les deux sens.

### CE QUI RESTE

Rien depuis le 2026-12-20 : un en-tête soumis qui ne se relit pas est refusé, et
non plus écrit tel quel avec un `Bcc:` que rien ne garantissait retiré.

## La porte HTTP refusait l'usurpation sans le dire

### LA TRANCHE PRÉCÉDENTE AVAIT LAISSÉ UNE PORTE, ET C'EST DIT

« Le journal muet » a donné à ce serveur un compteur d'incidents et cinq causes,
dont `Usurpation` : un compte authentifié qui tente d'écrire au nom d'un autre
(RFC 6409 §6.1). Elle avait été posée **sur le chemin de la remise seulement**.

L'API a sa propre vérification de la même règle. Une usurpation déposée par
`POST /v1/submissions` partait donc en `400` **sans un mot** : pas de ligne, pas
de compteur, rien au bilan d'arrêt. L'exploitant n'apprenait pas qu'un compte
qu'il connaît — et qu'il peut suspendre — avait tenté d'écrire au nom d'un autre.

C'est la **onzième** occurrence de la forme dans ce dépôt, et la première dont
l'auteur est le correctif précédent. Une tranche qui ferme N portes en laisse une
douzième ouverte si elle ne les compte pas.

### LA RÈGLE EST ÉCRITE DEUX FOIS, ET CE REGISTRE MET EN GARDE CONTRE CELA

`ecrit_bien_en_son_nom` existe en deux exemplaires : `api.rs` et `delivery.rs`.
Le registre écrit ailleurs, à propos d'une autre règle : « deux vérifications à
deux endroits finissent par ne plus dire la même chose ». Ici elles disent encore
la même chose — mais une seule le disait à voix haute.

Les deux ne sont pas fusionnées, et c'est délibéré : celle de la remise vérifie
AUSSI le chemin de retour d'enveloppe, que l'API n'a pas. Ce qui pouvait être
unifié l'a été : **l'écriture du journal**.

### IL N'Y A PLUS QU'UN SEUL ENDROIT QUI ÉCRIVE UN INCIDENT

`incidents::dire` est désormais la seule fonction de ce serveur qui écrive un
incident. La remise avait la sienne ; la porte HTTP n'en avait pas, et lui en
donner une seconde aurait reproduit le défaut d'un cran plus loin. L'horloge s'y
lit, ce qui garde `Incidents::survenu` pure — donc la règle du silence vérifiable
par un essai plutôt que par la lecture d'un journal.

### VÉRIFIÉ SUR LE SERVEUR RÉEL, ET PAS SEULEMENT PAR DES ESSAIS

Deux usurpations déposées par `POST /v1/submissions` en HTTP/3 : deux `400`, **une
seule** ligne dans le journal — l'étranglement fait son office —, puis à l'arrêt
« 2 tentative(s) d'écrire au nom d'un autre, refusées ». Avant cette tranche, les
mêmes deux tentatives ne laissaient rien.

L'essai de non-régression a été passé contre le code d'avant, en désactivant le
correctif par édition : il tombe sur un bilan vide.

### CE QUE CETTE TRANCHE A OUVERT AU PASSAGE

Les essais de l'API ne montaient jusqu'ici que des fonctions libres ; aucun ne
construisait un `ApiMaildir`. C'est maintenant fait, et la porte HTTP peut donc
être éprouvée comme les autres. C'était le vrai motif de son silence : rien ne
l'exerçait.

## Un pair non authentifié faisait tomber un fil de travail

### `curl` EN HTTP/3, ET LE SERVEUR PANIQUE

```
thread 'tokio-rt-worker' panicked at crates/ams-quic-tls/src/connection.rs:1070:14:
§12.4 a refusé cette trame avant que les flux existent
```

Première poignée de main, client conforme, aucune malveillance. C'est un **déni de
service déclenchable par n'importe qui**, avant toute authentification — et le
videur (C8) n'y peut rien, puisque cela se produit dans la poignée de main
elle-même.

### CE QUE FAIT TOUT CLIENT RÉEL, ET QUE CE SERVEUR NE SUPPORTAIT PAS

Un client **coalesce** son `Finished` et sa première requête : un paquet
`Handshake` et un paquet `1-RTT` dans le même datagramme. Le serveur les traitait
dans l'ordre :

| paquet | ce qui arrivait |
|---|---|
| `Handshake` (`Finished`) | nourrit TLS — mais **ne bâtit pas les flux** |
| `1-RTT` (`STREAM`) | se déchiffre, §12.4 l'autorise, et trouve `self.flux` à `None` → **panic** |

Les flux ne naissaient que dans `avancer_la_poignee`, appelée **uniquement par
`poll_transmit`** — c'est-à-dire à l'ÉMISSION suivante, qui n'a pas encore eu lieu.

### LA JUSTIFICATION DE L'`expect` ÉTAIT FAUSSE, ET RÉPÉTÉE QUATRE FOIS

> « §12.4 a refusé cette trame avant que les flux existent »

§12.4 garantit le NIVEAU d'une trame, pas l'existence de la collection de flux.
Quatre sites portaient cette phrase. Et la documentation de
`sur_une_trame_de_flux` décrivait, elle, le bon traitement :

> **AVANT LA POIGNÉE DE MAIN, ON N'A PAS DE FLUX ET L'ON N'EN INVENTE PAS** : […]
> si les paramètres du pair ne sont pas encore lus, il n'y a rien à quoi les
> appliquer.

La prose savait. Le code paniquait.

### LE CORRECTIF TIENT EN DEUX GESTES

**La poignée avance là où les données arrivent.** `avancer_la_poignee` est appelée
après chaque paquet d'un datagramme, et **retirée de `poll_transmit`** : l'état de
TLS ne change qu'à la réception, et l'avancer aussi à l'émission laissait une
branche d'erreur que plus rien ne pouvait emprunter — une garde inatteignable
n'est pas une garde.

**Un paquet `1-RTT` qui devance vraiment la poignée se jette, et ne s'acquitte
pas.** §5.7 de RFC 9001 : le serveur PEUT le déchiffrer et ne doit pas le traiter.
L'acquitter reviendrait à dire « reçu » de ce qu'on jette ; sans acquittement, le
pair réémet. Cette garde est au niveau du PAQUET, en un seul endroit — ce qui rend
enfin vraies les quatre justifications, désormais réécrites.

### CE QUE LES ESSAIS PROUVENT, ET COMMENT ON LE SAIT

Trois essais neufs : une requête qui suit le `Finished` sans émission entre les
deux, un paquet `1-RTT` qui le devance, et un paquet d'un espace dont on n'a pas
les clés. Les deux premiers ont été **passés contre le code d'avant**, en
désactivant les correctifs par édition : tous deux paniquent, à la ligne exacte.
Un essai de non-régression qui ne tombe pas sur l'ancien code ne vaut rien.

Le `PING` sert de témoin dans deux d'entre eux : §19.2 en fait une trame qui
sollicite un acquittement, si bien que le silence du serveur se mesure.

Vérifié pour de bon : `curl --http3-only` rend `200`, cinq fois de suite, sans un
panic — et HTTP/2, SMTP et IMAP tiennent toujours.

### TROIS ESSAIS ONT DÛ CHANGER, ET C'EST DIT

Le refus d'une poignée de main a lieu un aller-retour plus tôt : `on_datagram` le
rend là où `poll_transmit` le rendait. La boucle de service traite les deux de la
même façon — `close_with(issue.close_code())` —, si bien que le pair reçoit le même
`CONNECTION_CLOSE`. Les trois essais concernés affirment désormais la RAISON sans
présumer de l'appel qui la rend.

### CE QUI RESTE

Rien ne confronte ce serveur à un client QUIC réel dans les barrières. Ce défaut a
survécu à 100 % de couverture, à 65 cibles de fuzz et à quatre-vingts essais de ce
fichier : il ne vivait pas dans une fonction, mais dans l'ORDRE de deux appels que
seul un vrai client met dans cet ordre-là.

## L'API REST ne parlait à personne

### UN RÉGLAGE, ET TOUTE UNE FONCTIONNALITÉ MORTE

`curl` sur l'API rendait ceci, et rien d'autre :

```
* ALPN: server accepted h2
* nghttp2 recv error -902: The user callback function failed
```

Le serveur annonçait `SETTINGS_ENABLE_PUSH = 1`. §6.5.2 de RFC 9113 est catégorique
dans les deux sens :

> A server MUST NOT explicitly set this value to 1. […] A client MUST treat receipt
> of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to 1 as a connection error
> (Section 5.4.1) of type PROTOCOL_ERROR.

Tout client conforme raccroche donc avant la première réponse : `curl`, les
navigateurs, tout ce qui repose sur nghttp2 ou sur la bibliothèque de Go. **L'API
REST — administration, soumission, supervision — n'était joignable par aucun.**

Que le reste fonctionnait a été établi avant de toucher au code : un client HTTP/2
écrit à la main pour l'occasion, qui n'applique pas cette règle-là, obtenait
`{"domains":["example.com"]}` sans difficulté. Le seul obstacle était ce réglage.

### LA CAUSE TIENT EN TROIS LIGNES

```rust
fn reglages() -> H2Settings {
    let mut nous = H2Settings::DEFAULT;      // enable_push: true
    nous.max_concurrent_streams = Some(1);
    nous
}
```

`Settings::DEFAULT` dit ce qui vaut **avant tout `SETTINGS`**, et §6.5.2 y donne
bien un à `ENABLE_PUSH` : c'est la valeur initiale d'un **client**. Ces valeurs
servent à juger le pair, et elles sont justes pour cela. Les reprendre pour ce
qu'on annonce SOI-MÊME était la faute — et elle ne se voit pas, puisque la ligne
qui la commet est celle qu'on n'a pas écrite.

### LA RÈGLE ÉTAIT ÉCRITE QUATRE FOIS, ET L'ESSAI INTERROGEAIT SON PROPRE DÉCOR

`frame.rs`, `connection.rs` et `stream.rs` affirment tous trois que « ce serveur
annonce `ENABLE_PUSH` à zéro ». Un essai le vérifiait :

```rust
assert_eq!(relus, nos_reglages());
// `ENABLE_PUSH` à zéro : ce serveur ne pousse pas, et le dit.
assert!(!relus.enable_push);
```

`relus` vient de `nos_reglages()` — **les réglages que l'essai a lui-même
fabriqués**, avec `enable_push: false`. Il prouvait la fidélité de l'aller-retour ;
il ne touchait jamais `ams_loop_tokio::http::reglages()`, la fonction qui alimente
la vraie écoute. Un essai qui affirme sur son propre décor, travers que ce registre
avait déjà consigné, et qu'on retrouve ici en train de couvrir un défaut.

C'est la **dixième** occurrence de la forme — une règle appliquée à N endroits,
oubliée au N+1ᵉ — et la première dont la conséquence est qu'une fonctionnalité
entière est morte.

### LA GARDE EST DANS LE TYPE, PAS DANS LA CONSIGNE

`Handshake` est le côté SERVEUR : il lit le préambule du client et écrit nos
`SETTINGS`. C'est donc lui qui possède l'invariant, et `Handshake::new` applique
désormais `Settings::pour_un_serveur()` **quoi qu'on lui donne**. Une règle que
chaque appelant doit se rappeler finit par être oubliée une fois ; un type qui ne
sait pas la briser ne l'oublie jamais.

`reglages()` part de `pour_un_serveur()` elle aussi — non par redondance, mais
pour que l'intention se LISE là où le choix se fait.

### LES DEUX ESSAIS NEUFS LISENT CE QUI PART SUR LE FIL

Le premier donne à `Handshake::new` des réglages qui ont `enable_push` à **vrai** —
exactement le piège — puis cherche l'identifiant `0x02` dans les OCTETS émis, à la
main plutôt que par le relecteur, dont un défaut cacherait ce qu'on veut voir. Le
second interroge `reglages()`, la vraie.

Vérifié pour de bon : `curl --http2` rend `401` sans jeton et
`{"domains":["example.com"]}` avec, en `http=2`.

### CE QUI RESTE

HTTP/3 est indemne, et pas par chance : son module de réglages traite les quatre
identifiants d'HTTP/2 — dont `0x02` — comme une faute de protocole, parce qu'ils
sont réservés par §11.2.2 de RFC 9114.

Rien ne confronte ce serveur à un client HTTP/2 réel dans les barrières. Ce défaut
n'est apparu qu'en lançant `curl` à la main, et il aurait survécu à n'importe quel
nombre d'essais internes.

## Le journal muet : une remise qui échouait ne disait rien

### CE QUE CE SERVEUR DISAIT UNE FOIS DÉMARRÉ : PRESQUE RIEN

Soixante-quinze lignes au démarrage, puis cinq sites de journal dans tout le
serveur — tous dans la file sortante et le relais. Le chemin **entrant** n'en
avait aucun.

Treize échecs de remise s'y produisaient en silence. Classés par ce qui les
provoque :

| classe | sites | qui les déclenche |
|---|---|---|
| **environnement** — disque, droits, boîte absente | 7 | la machine |
| **pair** — message trop gros, illisible, `From:` usurpé | 4 | un attaquant, à volonté |
| **structurel** — documentés comme inatteignables | 2 | — |

Le pire est celui de `finish` : le message est reçu **en entier**, puis échoue à
être validé sur le disque. Son expéditeur l'a transmis tout entier pour s'entendre
répondre `451`. Un disque plein ou des droits changés sur le maildir, et ce serveur
refuse **tout** le courrier, indéfiniment, avec un journal vide — l'exploitant voit
un service en parfaite santé.

### LA LEÇON ÉTAIT DÉJÀ APPRISE, AILLEURS

Le compteur de rapports perdus de la file sortante la porte dans sa
documentation :

> un serveur en parfaite santé pendant qu'il perdait du courrier en silence, et la
> seule trace était une ligne sur la sortie d'erreur qu'il fallait lire au bon
> moment.

Elle y avait été apprise, et appliquée **là seulement** : la file a une ligne ET un
compteur ; le chemin entrant n'avait ni l'un ni l'autre. **Neuvième** occurrence de
la forme dans ce dépôt — une règle appliquée à N endroits, oubliée au N+1ᵉ.

### LA RÈGLE DU SILENCE EST UNE VALEUR DE RETOUR, PAS UN `eprintln!`

`Incidents::survenu` **compte et rend la phrase à dire**, ou `None` s'il est trop
tôt. C'est l'appelant qui écrit. Ce n'est pas une coquetterie : c'est ce qui rend
la règle — quand redire, et ce qu'on dit alors — vérifiable par un test plutôt que
par la lecture d'un journal. Huit essais l'éprouvent, dont celui de l'horloge qui
recule : `checked_sub` fait alors **taire**, jamais bavarder.

`#[must_use]` y est structurel et non décoratif : jeter ce que rend `survenu`,
c'est compter l'échec et le taire — précisément le défaut qu'elle corrige. Le
compilateur le refuse, et il a **effectivement** attrapé cette faute dans un essai
écrit pour cette tranche.

### CE QU'ON DIT, ET CE QU'ON REFUSE DE DIRE

**La première occurrence de chaque cause se dit toujours**, sans attendre : c'est
elle qui avertit. Les suivantes se taisent pendant cinq minutes, puis une redite
dit que cela DURE et nomme le nombre de celles qu'on a tues. Dire chaque échec
ferait, sur un disque plein, une ligne par message — le journal qu'on cesse de
lire, que ce registre reproche ailleurs. Ne le dire qu'une fois ferait pire : une
panne de trois jours n'aurait qu'une ligne, au tout début.

À l'arrêt, le total par cause. **Zéro ne s'écrit pas**, comme pour les autres
compteurs de ce serveur.

**LES ÉCHECS VENUS DU PAIR NE SONT PAS COMPTÉS**, et c'est délibéré : un message
au-delà de la borne, un message illisible ne disent rien de l'état du serveur, et
un attaquant les déclenche à volonté. Les journaliser reviendrait à lui donner la
plume. `Usurpation` fait exception parce qu'elle vient d'un compte **authentifié** :
l'exploitant connaît cette identité et peut la suspendre, et un hameçonnage interne
refusé est exactement ce qu'il veut voir.

### LE COMPTEUR EST PARTAGÉ, PARCE QUE LA REMISE NE L'EST PAS

`MaildirDelivery` naît **par connexion**. Un compteur qui vivrait dedans redirait sa
première ligne à chaque connexion et ne compterait jamais rien. Celui-ci se partage
par `Arc`, comme la carte des boîtes, entre SMTP, l'API et les rapports locaux — un
seul compteur, un seul bilan, que l'exploitant n'a pas à additionner lui-même.

### VÉRIFIÉ EN PROVOQUANT LA PANNE

Droits retirés sur le `tmp/` d'une boîte, trois livraisons : trois `451`, **une
seule** ligne dans le journal, puis à l'arrêt « 3 message(s) qui n'ont pas pu être
écrits sous le maildir ». Un démarrage sans le moindre incident n'écrit aucune ligne
de bilan. Avant cette tranche, les mêmes trois échecs ne laissaient rien du tout.

### CE QUI RESTE

L'intervalle de redite est une **constante**, non un réglage.
[C8](#c8--détection-de-flooding-et-bannissement-par-source) fait des seuils
du garde des paramètres de configuration parce qu'ils dépendent du trafic ; celui-ci
en dépend beaucoup moins, puisque ce qui avertit est la première ligne, qui part
toujours. Le registre le dit plutôt que de le taire.

Rien ne vérifie qu'un nouvel échec de remise ajouté demain sera compté : la liste
des causes est tenue à la main.

## Un compte ajouté à chaud n'avait pas de boîte

### DEUX SOURCES QUI DÉCRIVENT LE MÊME MONDE, L'UNE VIVANTE ET L'AUTRE MORTE

Le magasin de comptes est **relu quand le fichier change** — c'est le `veille` de
`ams-server::comptes`, un `stat` par seconde au plus. La carte des boîtes, elle,
était lue **une seule fois, au démarrage**. Les deux décrivent la même chose : qui
a un compte sur ce serveur.

Ce qui s'ensuivait, sur un serveur qui tourne :

| étape | ce qui répondait | ce qu'il disait |
|---|---|---|
| `air-mail-admin account add … --login paul` | le magasin | compte ajouté |
| `RCPT TO:<paul@example.com>` | la politique, qui lit le magasin **vivant** | `250 Recipient ok` |
| le point final du `DATA` | la remise, qui lit la carte **figée** | `451 4.3.2` |

`add_recipient` n'est appelée qu'au `DATA` : l'expéditeur transmettait donc le
message ENTIER avant d'apprendre qu'on n'en voulait pas. Un pair conforme réessaie
des jours durant, puis rend le message. Le compte de `paul` ne recevrait rien
jusqu'à un redémarrage du serveur.

### LA RÈGLE ÉTAIT ÉCRITE, ET APPLIQUÉE À UNE PORTE SUR DEUX

La documentation de `Boites` la porte déjà, mot pour mot :

> **ELLE EST MODIFIABLE, PARCE QUE LES COMPTES LE SONT.** Un compte créé par
> l'administration n'a pas de boîte […] **Un demi-compte est pire qu'un refus,
> parce que rien ne le dit.**

Elle avait été appliquée à la porte de l'API, qui ouvre la boîte avant d'inscrire
le compte. Elle ne l'a pas été à la seconde porte — la relecture du disque —, qui
est arrivée après. C'est la **huitième** occurrence dans ce dépôt de la même forme :
*une règle écrite quelque part, appliquée à N endroits, oubliée au N+1ᵉ*.

Et le commentaire de POP3 énonçait l'invariant que la relecture avait brisé :
« c'est donc un compte connu, **et sa boîte a été ouverte au démarrage** ».

### LE CORRECTIF EST STRUCTUREL, PAS UN APPEL DE PLUS

Ajouter « ouvre la boîte » au chemin de la relecture aurait créé un N+2ᵉ endroit.
`Boites::get` ouvre désormais elle-même la boîte qui manque, et **c'est le seul
endroit où une boîte naît** : l'API délègue à `Boites::ouvrir`, dont `get` est la
version qui demande d'abord au magasin. Les trois portes — SMTP, IMAP, POP3 —
passent toutes par `get` et sont réparées d'un seul geste, parce qu'elles
partagent le même `Arc<Boites>`.

La garde ne repose sur aucune promesse en commentaire : une boîte ne naît que pour
un nom que le magasin **vivant** porte, et que `ams_auth::check_login` accepte comme
nom de répertoire. Ce second contrôle double celui du magasin à dessein — c'est ici
qu'un nom devient un CHEMIN, et un `comptes.bin` peut arriver autrement que par
notre outil.

La consolidation a rendu trois choses mortes, qui ont été retirées : `Boites::poser`,
et les champs `racine` et `domaine` d'`ApiMaildir` — deux arguments adjacents dont le
constructeur redoutait justement qu'ils « se passent à l'envers sans que le
compilateur bronche ».

### CE QUI L'A TROUVÉ, ET CE QU'AUCUNE BARRIÈRE NE VOYAIT

Aucune. Les cinq barrières étaient vertes, la couverture à 100 %, les 65 cibles de
fuzz muettes. Le défaut vit dans l'ACCORD entre deux structures que rien ne
confronte : chacune était correcte seule, et les essais de chacune passaient.

Il est apparu en ajoutant un compte à un serveur en marche — en EXÉCUTANT, comme
`--help`, `summary` et la ligne de démarrage illisible avant lui.

### CE QUI RESTE, ET QUI N'EST PAS CORRIGÉ ICI

**Une remise qui échoue n'écrit rien dans le journal.** Le `451` partait vers le
pair et le serveur n'en disait pas un mot : l'exploitant n'avait aucun moyen
d'apprendre que le courrier d'un compte n'arrivait pas, ni pourquoi. C'est ce qui a
rendu ce défaut invisible, et c'est un manque distinct — il n'est pas comblé par
cette tranche.

Rien ne vérifie non plus qu'une structure relue à chaud et une structure figée
décrivent le même monde. Le registre le dit plutôt que de le taire.

## Une ligne de démarrage qu'on ne pouvait pas lire

### MILLE NEUF CENT SOIXANTE-DIX-HUIT CARACTÈRES, SUR UNE LIGNE

La ligne d'IMAP énumérait tout IMAP4rev2 — de `SELECT` aux cinq mots-clefs de
§E.15 — d'un seul tenant. La plus longue AUTRE ligne du même démarrage en faisait
deux cent quatorze.

Un terminal la repliait en pavé ; `journalctl` la tronque selon la vue. Ce que ce
registre reproche ailleurs à un journal répétitif — qu'on cesse de le lire, et
qu'on manque alors la ligne qui compte — lui arrivait par EXCÈS plutôt que par
répétition.

### SEPT LIGNES QU'ON PEUT LIRE

Une affirmation par ligne, chacune préfixée d'une étiquette alignée qui dit de
quoi elle parle : `commandes`, `FETCH`, `SEARCH`, `§E`, `mots-clefs`,
`sur disque`. La plus longue tombe à 392 caractères.

**Rien n'a été retiré**, et c'est vérifié plutôt qu'affirmé : quatorze
affirmations repérables — `UNKNOWN-CTE`, `SENTBEFORE`,
`RETURN (MIN MAX ALL COUNT SAVE)`, `PERMANENTFLAGS`, `ams-abonnements`, le
mébioctet par partie… — sont présentes avant comme après.

### CE N'ÉTAIT PAS UN DÉFAUT, ET C'EST POURQUOI IL A DURÉ

Le compilateur ne mesure pas une ligne de journal, aucune barrière ne la lit, et
personne ne la relit après l'avoir écrite. Elle n'a été vue qu'en démarrant le
serveur pour éprouver le manuel d'installation — la même façon dont `--help` et
`summary` sont sortis de l'ombre.

C'est un outillage qui manque, et le registre le dit plutôt que de le taire : rien
ne borne la longueur d'une ligne de démarrage aujourd'hui.

## `summary` créait une boîte en croyant la lire

### UNE COMMANDE D'INSPECTION QUI ÉCRIT

L'aide dit « relit une boîte et rend ce que ses noms de fichiers portent ». Sur
un chemin qui n'existe pas, `air-mail-admin summary` :

  - créait le répertoire, plus `new/`, `cur/` et `tmp/` ;
  - y écrivait un `ams-index.bin` ;
  - **réussissait** — code de retour nul ;
  - affichait `messages 0`, comme une boîte vide légitime.

Qui tape un chemin de travers conclut donc que la boîte est VIDE alors qu'elle
n'existe pas. Le rapport affirme davantage que ce qui s'est passé.

Et un `UIDVALIDITY` naissait au passage. Si le chemin visé était le bon mais
momentanément absent — un montage pas encore monté —, la vraie boîte
réapparaîtrait ensuite à côté d'un index neuf portant une autre validité, ce que
§5.3.1 de RFC 9051 interdit précisément.

### LA RÈGLE ÉTAIT DÉJÀ ÉCRITE, À UN SEUL ENDROIT

La session IMAP la portait : « ON N'OUVRE QUE CE QUI EXISTE. `Maildir::open`
crée l'arborescence qu'on lui nomme : l'appeler sans regarder ferait de chaque
`SELECT` sur une faute de frappe une boîte de plus. » Elle vérifiait donc avant
d'ouvrir. L'outil, lui, ne le savait pas. Septième fois qu'une règle vaut à un
endroit et pas à l'autre.

### LA PORTE, ET NON L'APPELANT

`Maildir::open_existing` refuse un répertoire sans `cur/` — le test que ce dépôt
applique déjà pour `\Noselect` — avec une erreur NOMMÉE, `NotAMailbox`.
« Le fichier manque » et « ce n'est pas une boîte » n'appellent pas la même
réponse : un répertoire peut exister sans `cur/`, et un chemin tapé de travers
désigne souvent un répertoire bien réel.

Le contournement d'IMAP disparaît : il appelle la porte plutôt que de vérifier
avant elle.

### CE QUE CETTE CORRECTION NE FAIT PAS

Elle ne rend pas `summary` sans écriture. Sur une boîte qui EXISTE, l'ouverture
parcourt les fichiers puis réécrit l'index — c'est la réconciliation de C13, et
c'est justement ce que cette commande vient demander. Ce qui est fermé, c'est la
CRÉATION d'une boîte qui n'était pas là.

### LES 24 APPELS DE `open` RESTENT INTACTS

L'inversion — rendre `open` non créateur et nommer `open_or_create` — serait plus
fidèle au « ce qu'on exige, on ne peut pas oublier ». Elle n'est pas retenue : la
plupart des vingt-quatre veulent légitimement créer, et `delivery.rs` en fait son
sujet — « C'EST ICI QUE LE DOSSIER NAÎT ». Vingt-quatre modifications mécaniques
pour renommer le cas majoritaire coûteraient plus de relecture qu'elles n'en
épargnent.

### ET UN PIÈGE D'ÉDITION, RENCONTRÉ UNE TROISIÈME FOIS

L'insertion de `open_existing` a coupé en deux le commentaire de documentation de
`open` : la nouvelle fonction s'est glissée entre son `# Errors` et sa
signature. Le registre notait déjà ce piège pour les scripts ; il vaut AUSSI pour
un outil d'édition, et la règle exacte est plus large que celle qui y était
écrite :

**une insertion s'ancre sur une frontière d'élément, jamais sur une ligne INTÉRIEURE
à un bloc de documentation.**

Ni le compilateur ni clippy ne le voient — un commentaire mal placé reste un
commentaire valable.

## `--help` était pris pour un nom de fichier

### SEPT COMMANDES, SEPT RÉPONSES FAUSSES

Chaque commande de `air-mail-admin` prend un chemin en PREMIÈRE position, et le
dispatch le prenait tel quel :

| commande | ce que `--help` devenait | conséquence |
|---|---|---|
| `config write --help` | le nom du fichier | **écrivait une configuration dans `--help`** |
| `config show --help` | le nom du fichier | erreur de lecture |
| `summary --help` | la racine du Maildir | erreur de lecture |
| `token --help` | le nom du fichier | « `token` attend un `--login` » |
| `account list --help` | le nom du fichier | erreur de lecture |
| `account add --help` | ne correspondait à rien | « commande inconnue » |
| `account remove --help` | ne correspondait à rien | « commande inconnue » |

L'aide de l'outil promettait pourtant, mot pour mot : « `config write --help`
les liste ». Septième affirmation de cette série que le code ne tenait pas.

### CE QUI DISTINGUE CE DÉFAUT D'UN MESSAGE MALADROIT

Le fichier créé. `config write --help` annonçait son succès —
`écrit : --help (648 octets)` — et laissait derrière lui un fichier qu'on
n'efface pas sans savoir que `rm -- ./--help` est nécessaire : le tiret le fait
passer pour une option de `rm`.

Il passait aussi outre le refus d'écraser un fichier qu'on ne reconnaît pas,
posé à la tranche de l'API : celui-ci ne garde que les fichiers EXISTANTS, et
`--help` était créé de toutes pièces.

### UNE SEULE RÈGLE, ET NON SEPT BRAS

Sept bras se maintiennent mal : la huitième commande oublierait le sien, et
c'est exactement la forme de défaut que ce registre consigne six fois. La règle
est donc unique et vient AVANT le dispatch — `--help` demande l'aide, où qu'il
se trouve, et ne peut plus être pris pour autre chose.

### COMMENT IL A ÉTÉ TROUVÉ

En TAPANT la commande, pour rédiger un manuel d'installation — après cinq
audits à blanc consécutifs menés par lecture. C'est la leçon de méthode : lire
le code dit ce qu'il fait, l'exécuter dit ce qu'il fait VRAIMENT, et les deux ne
coïncident pas toujours là où l'on regarde le moins — la ligne de commande.

Le manuel d'installation, lui, reste à écrire.

## Un plantage trouvé une fois s'oubliait dès la fin du passage

### `artifacts/` N'ÉTAIT REGARDÉ PAR PERSONNE

libFuzzer écrit l'entrée fautive dans `artifacts/<cible>/` puis S'ARRÊTE. Il ne
l'ajoute PAS au corpus : la campagne suivante ne la rejoue donc jamais. Et le mot
`artifacts` n'apparaissait nulle part dans `check-fuzz.sh` — qui vérifie
pourtant que des trouvailles ne se sont pas glissées dans `seeds/`.

Un plantage y restait donc sans que rien ne le redise, pendant que le gate
repassait au vert au passage suivant.

### CE N'EST PAS UNE HYPOTHÈSE

Deux fichiers y dormaient depuis la veille — `fuzz_ams_session_http` et
`fuzz_ams_smtp_client` —, découverts PAR HASARD en regardant l'avancement d'une
campagne longue. Entre leur écriture et cette découverte, le gate était passé au
vert plusieurs fois.

Rejoués, ils ne se reproduisaient plus : ils dataient d'avant une correction.
Mais le mécanisme qui les a tus fonctionne aussi bien pour un plantage qui, lui,
tiendrait — et c'est cela qu'on ferme, pas ces deux-là.

### ON LES REJOUE AVANT LA CAMPAGNE, ET NON APRÈS

Une campagne verte par-dessus un plantage tu est exactement ce qu'on veut rendre
impossible. Le contrôle vient donc entre la compilation — les cibles y sont
bâties — et la première cible qui tourne.

### CE QUI NE PLANTE PLUS PART AU CORPUS, ET N'EST PAS EFFACÉ

Une entrée qui a fait tomber ce code un jour est la meilleure graine de
non-régression qui soit. La jeter perdrait ce qu'elle a coûté à trouver ; la
laisser dans `artifacts/` la ferait rejouer à chaque passage, pour une réponse
qu'on a déjà. Sa place est `corpus/`, qui est versionné — et le message le dit,
une ligne, seulement s'il y en a.

### CE QUE MESURE LA PREUVE

Les deux branches sont éprouvées. Pour celle qui compte, une sonde temporaire a
été posée dans une cible et **libFuzzer a produit lui-même** un plantage
reproductible — le fabriquer à la main n'aurait pas garanti qu'il décode. Le
gate refuse alors, nomme la cible et le fichier, et sort en erreur AVANT la
campagne.

## Le `From:` était vérifié, le chemin de retour ne l'était pas

### UN MESSAGE PORTE DEUX IDENTITÉS

Le `From:` dit qui a ÉCRIT ; le chemin de retour de l'enveloppe dit à qui
l'échec REVIENDRA. `ecrit_bien_en_son_nom` confrontait le premier au compte
authentifié — et rien ne confrontait le second.

Un compte pouvait donc déposer `MAIL FROM:<victime@ailleurs.test>` sous un
`From:` parfaitement légitime. C'est la sixième fois dans cette série qu'une
règle existe pour une chose et pas pour sa jumelle.

### CE QUI NE SE PERDAIT PAS, ET CE QUI SE PERDAIT

**Rien ne partait vers l'inconnu**, et c'est structurel : la file DÉPOSE ses
rapports dans une boîte, elle ne les émet jamais. La rétro-diffusion restait donc
fermée.

Deux choses se perdaient quand même, toutes deux en silence :

  - **le rebond du déposant.** L'adresse étrangère ne mène à aucune boîte,
    `deliver` rend `false`, et le rapport est compté perdu — depuis la tranche
    `reports_lost`, au moins il est compté. Le déposant, lui, n'apprend jamais
    que son message a échoué.
  - **la conformité SPF du message**, chez tous ses destinataires : le domaine
    de l'enveloppe n'autorise pas notre adresse. DMARC passait encore par DKIM ;
    la réputation, elle, s'abîmait.

### UNE AFFIRMATION QUI ÉTAIT UNE DÉDUCTION

La file s'appuyait dessus par écrit : « ce serveur ne relaie que pour ses propres
comptes, **si bien que** le chemin de retour est TOUJOURS l'une de ses
adresses ». Le « si bien que » était le défaut : la conclusion ne suivait pas,
faute du contrôle qui l'aurait rendue vraie. Elle l'est maintenant, et le
commentaire renvoie au contrôle plutôt qu'au raisonnement.

### LE CHEMIN DE RETOUR ARRIVE EN ARGUMENT

L'appelant vient de l'extraire, et une transaction sans chemin de retour
n'atteint jamais ce point — `mettre_en_file` l'a déjà refusée. Le relire depuis
`self` aurait créé une branche `None` que nul essai ne pourrait éprouver. C'est
le même choix que `submitter` dans `accepts_recipient` et que `&Spf` dans
`est_configure`.

## Un `git checkout --` a détruit du travail non commité, et je l'ai poussé

### CE QUI S'EST PASSÉ

Pour éprouver la correction de `check-couverture.sh`, j'avais ajouté une ligne
sonde à `codec.rs`, puis je l'ai retirée par `git checkout -- codec.rs`. Ce
fichier portait aussi, NON COMMITÉES, toutes les modifications de la tranche des
délais : le champ `quic_idle_seconds`, sa substitution, son encodage et ses deux
essais. La commande les a effacées avec la sonde.

### POURQUOI AUCUNE BARRIÈRE NE L'A VU

Parce qu'aucune de celles qui ont tourné ensuite ne COMPILE l'espace de travail :
`cargo fmt --check` lit, `check-etages.sh` lit, et le fuzz est un workspace
séparé. Le commit est parti avec un arbre où `ams-admin-options` référençait un
champ que `ams-config` ne définissait plus — il ne compilait pas.

### CE QU'IL FAUT EN RETENIR

**Une sonde se retire comme elle s'est posée** : par une édition, jamais par
`git checkout --`, qui ne distingue pas ce qu'on vient d'ajouter de ce qu'on
avait écrit avant. Et **rien ne se commite sans une compilation entre la
dernière modification et le commit** — l'ordre des barrières le supposait, et je
l'avais rompu en éditant après elles.

## Trois délais du serveur ne se réglaient pas

### DEUX CHAMPS QUE PERSONNE NE POUVAIT ÉCRIRE, ET UNE CONSTANTE QUI SE DISAIT UN RÉGLAGE

`command_seconds` et `data_seconds` sont des champs de configuration que le
serveur LIT — cinq endroits les consultent. `en_configuration` les écrivait
toujours en dur, à 300 et 600, et aucune option ne les atteignait.

C'est mot pour mot la faute que C8 consigne déjà pour les seuils du garde :
« la contrainte était vraie dans le format et fausse en pratique, puisque
personne ne pouvait écrire autre chose que le défaut ».

Le troisième était pire. `INACTIVITE_US` — trente secondes — se documentait
« **une défense AUTANT QU'UN RÉGLAGE** (C8) » en étant une `const`. Une
constante ne se règle pas : l'appeler ainsi laissait croire qu'un exploitant
pouvait l'abaisser sous une attaque qui garde des places sans rien dire.

### POURQUOI CELUI-LÀ COMPTE PLUS QU'IL N'EN A L'AIR

§10.1 de RFC 9000 fait prendre le PLUS PETIT des deux délais annoncés. Un pair
COOPÉRATIF peut donc raccourcir le sien ; un attaquant annonce ce qu'il veut, et
c'est alors notre valeur qui plafonne le temps pendant lequel une connexion
muette garde une des places que `--max-connections` compte.

### ZÉRO PREND LE DÉFAUT DANS LE FORMAT, ET SE REFUSE AU TERMINAL

Le champ neuf décode zéro dans tout fichier écrit avant lui : la substitution le
rend ajoutable sans rien casser. Sans elle, une mise à jour aurait fait annoncer
une inactivité NULLE, et chaque connexion QUIC aurait expiré à l'instant où elle
s'établit — une configuration parfaitement valable devenue un serveur qui ne
sert plus rien en HTTP/3.

La substitution vit dans `ams-config`, et non chez chaque appelant : la recopier
ferait deux vérités pour une seule décision.

L'outil, lui, refuse zéro pour les trois — c'est la même distinction que pour
les durées de file : dans le format, zéro veut dire « je n'ai rien dit » ; au
terminal, il veut dire zéro.

### UNE SEULE PORTE POUR LE DÉLAI QUI DESCEND

`Connection::accept` prend l'inactivité en argument. Une variante qui aurait
gardé le défaut aurait laissé l'oubli se reproduire — c'est la sixième fois dans
cette série qu'une règle tenue par répétition s'oublie quelque part. Dix-huit
sites d'essai ont été mis à jour ; aucun ne peut plus prendre la constante sans
le dire.

## `check-couverture.sh` mentait encore, et ma correction n'en fermait que la moitié

### MÊME SYMPTÔME, MÊME FICHIER, MÊME 71 %

La tranche du prédicat DMARC avait vu ce gate échouer à 71 % sur `codec.rs`,
pour cause de compteurs périmés ; il les efface depuis. Le symptôme est revenu à
l'identique en écrivant celle-ci.

### CE QUI MANQUAIT : LES OBJETS, PAS LES COMPTEURS

`--profraw-only` efface les compteurs et laisse les OBJETS INSTRUMENTÉS. Chacun
porte sa propre table de régions : quand la source change entre une mesure et la
suivante, l'ancien objet peut rester dans l'arbre et apporter SES régions, à
compte nul, par-dessus celles du neuf.

**Le compte total le disait**, et c'est ce qui a tranché : 57 723 régions au lieu
de 57 021, soit exactement les 702 « non couvertes ». Ce n'étaient pas des
régions oubliées — c'était une seconde copie du même fichier.

Une première tentative de reproduction a ÉCHOUÉ, et cela valait d'être noté : re-
salir l'arbre avec la MÊME source ne reproduit rien, puisque l'ancien objet et le
neuf sont identiques. Il faut éditer entre les deux — ce que j'avais fait les deux
fois sans le voir.

### CE QUE CELA COÛTE, ET POURQUOI ON LE PAIE

Une reconstruction instrumentée à chaque passage. C'est le bon prix : ce gate
n'existe que pour être cru, et un gate qui échoue au hasard cesse d'être lu bien
avant de cesser d'avoir raison. Éprouvé dans le scénario exact — mesurer, éditer,
mesurer — il tient.

## `--max-connections` gouvernait quatre écoutes sur cinq

### UNE CONSTANTE GRAVÉE LÀ OÙ C8 VEUT UN RÉGLAGE

SMTP, POP3, IMAP et HTTP/2 bornent leurs sessions par un sémaphore construit sur
`max_connections`. L'écoute QUIC employait `const CONNEXIONS_MAX: usize = 1_024`
— et invoquait C8 pour la justifier, alors que C8 dit sans ambiguïté que ces
seuils sont « des **paramètres de configuration**, pas des constantes ».

L'option, elle, se documente comme disant « combien de sessions le serveur mène
EN MÊME TEMPS, **toutes sources confondues** ». C'est une affirmation sur le
serveur entier, et elle était fausse d'une porte.

Un serveur réglé `--max-connections 16` pouvait donc tenir mille vingt-quatre
connexions QUIC — chacune portant trois fenêtres de réassemblage, trois tables
de paquets émis et une poignée de main TLS. **La borne de mémoire que
l'exploitant croyait avoir posée valait soixante-quatre fois ce qu'il avait
demandé.**

C'est le cinquième défaut de cette forme dans la série, et le second dans ce
fichier : la règle est écrite, appliquée à N endroits, oubliée au N+1.

### CE QUI EST DEMANDÉ EST APPLIQUÉ TEL QUEL

Pas de plafond `min(configuré, 1024)` qui viendrait raboter en silence une
valeur plus grande. C'est la règle que ce dépôt applique déjà aux longueurs de
préfixe — « ce préfixe serait raboté en silence » —, et pour la même raison : une
valeur qu'on réduit sans le dire est une configuration qui dit autre chose que ce
qui a été demandé.

**Le défaut par défaut se resserre**, et il faut le dire : 1 024 devient 256, la
valeur que `--max-connections` porte quand on ne la règle pas. Un exploitant qui
tenait à mille vingt-quatre doit désormais l'écrire — ce qui est exactement ce
que C8 demande.

### CE QUE MESURE LA PREUVE

Une seule place, deux clients : le premier entre, le second trouve porte close,
`accepted` vaut un, `refused` vaut un, et `banned` reste à zéro — le service
était plein, personne n'était banni, et les deux comptes le disent séparément.

C'est le plus petit dispositif qui distingue « la borne s'applique » de « la
borne est ignorée ». Le contrôle par mutation le confirme : en remettant la
constante, **le second client entre malgré la place unique**.

## Un pair banni était refusé sur quatre portes et servi sur la cinquième

### HTTP/3 COMPTAIT LES ÉCARTS SANS JAMAIS OPPOSER LE BANNISSEMENT

SMTP, POP3, IMAP et HTTP/2 consultent tous `guard.verdict(source)` avant de
servir. `h3.rs` ne contenait **aucun** `verdict` : il appelait bien `observe` —
les commandes et les trames invalides étaient comptées contre la bonne
adresse —, mais rien n'en tirait la conséquence. Une source bannie pour avoir
inondé le SMTP restait servie sur le port HTTP/3, celui de l'API
d'administration.

Ce n'est pas une omission discutable : la couche QUIC porte la `Source` du pair
EXPRESSÉMENT pour cela, et le dit —

> « Chaque rendez-vous porte la [`Source`] du pair. **Sans elle, aucune politique
> par source n'est possible** : un refus d'identifiants ne pourrait pas compter
> contre l'adresse qui l'a tenté, et HTTP/3 servirait sans la protection contre
> les essais répétés que HTTP/2 a déjà. »

C'est la quatrième fois dans cette série que la documentation énonce la règle
entière et que le code n'en applique que la moitié.

### LE REFUS EST DANS L'ÉCOUTE, ET NON DANS L'APPLICATION

En HTTP/2, il précède la poignée de main TLS, et le code dit pourquoi :
« chiffrer pour une source bannie coûte un échange de clés, ce qu'un attaquant
obtiendrait gratuitement ». En QUIC, cette poignée de main est DANS le
transport — refuser à `on_established` serait refuser APRÈS l'avoir payée.

Il vit donc dans `un_client_neuf`, à côté du refus qui existait déjà quand le
service est plein, et qui portait le même raisonnement : « répondre coûterait
autant que de servir, et c'est précisément ce qu'un attaquant cherche ».

### LE GARDE EST OBLIGATOIRE, ET NON FACULTATIF

`serve_quic` l'exige désormais en argument. Le rendre optionnel aurait laissé
exister exactement l'écoute qu'on vient de corriger — celle qui sert sans
consulter personne. C'est le choix qui vaut déjà pour la `Policy` d'une session :
ce qu'on exige ne s'oublie pas.

### ET UN SECOND COMPTEUR, PARCE QUE LE PREMIER DISAIT AUTRE CHOSE

`refused` est documenté « `Initial` refusés **faute de place** ». Y ajouter les
bannissements aurait rendu cette phrase fausse, et surtout aurait mêlé deux
faits qui appellent des gestes opposés : l'un demande d'agrandir le service,
l'autre dit qu'il fonctionne. Les additionner ferait lire une saturation là où
le garde travaille — et cacherait une saturation le jour où elle arriverait
vraiment. C'est la leçon de la tranche `bounced` / `reports_lost`.

Le démarrage ne l'annonce que s'il est non nul : un compte toujours à zéro est
une ligne qu'on cesse de lire.

### ON NE COMPTE QUE CE QU'ON A ACCEPTÉ

`observe(Connection)` n'a lieu qu'après l'admission. Compter une connexion qu'on
vient de refuser ferait grandir le compte d'une source déjà bannie à chaque
paquet qu'elle envoie, et repousserait indéfiniment la fin de sa peine — un
bannissement qui s'auto-prolonge n'en est plus un.

### CE QUE MESURE LA PREUVE

Un essai bannit `127.0.0.1` par le chemin ordinaire — en dépassant le seuil de
trames invalides, sans forcer le videur —, puis fait parler un vrai client QUIC
sur une vraie socket. Sa poignée de main reste en suspens, `accepted` vaut zéro,
`banned` vaut un, et `refused` reste à zéro : il restait de la place.

Le contrôle par mutation est net : en ôtant le refus, **le banni achève sa
poignée de main**.

## Une vérification qu'on ne peut pas rejouer n'est pas une garde

La tranche qui a ouvert l'API REST a été vérifiée À LA MAIN : neuf commandes
tapées, neuf sorties lues. C'était ce qu'il fallait pour l'écrire, et cela ne
gardait rien. Le lendemain, plus personne ne saurait que ces neuf choses ont été
vraies un jour.

### CE QUE `jeton.rs` N'ÉPROUVAIT PAS

Il vérifie un jeton CRYPTOGRAPHIQUEMENT, mais contre une clé que l'essai a posée
lui-même dans la configuration. Le chemin qui manquait était l'autre moitié : un
secret TIRÉ PAR L'OUTIL scelle-t-il un jeton que la clé relue DANS LE FICHIER
QU'IL A ÉCRIT sait vérifier ? C'est la boucle entière, et elle est désormais un
essai.

### CE QUE LE CONTRÔLE PAR MUTATION MONTRE

Deux mutations, deux paires d'essais qui tombent :

  - **Le secret n'est plus repris mais retiré à chaque écriture** : les deux
    essais qui établissent qu'une réécriture ne révoque rien tombent.
  - **Le secret fait un octet de moins** : celui de la boucle entière tombe, et
    celui de la rotation avec lui. C'est exactement la rupture silencieuse pour
    laquelle ces essais existent — `key_from_hex` refuse en deçà de trente-deux
    octets, et rien d'autre ne l'aurait dit.

### ET UN ESSAI QUI SE FAUSSAIT LUI-MÊME

L'un d'eux vérifiait que l'outil ne parle PAS de scellement quand il n'y en a
pas. Il cherchait le mot dans la sortie — or le répertoire d'essai s'appelait
`ams-scellement-…`, et l'outil affiche le chemin du fichier écrit. L'assertion
était donc vraie par construction de son propre décor. Elle cherche maintenant
la LIGNE, et non le mot.

## L'API REST ne pouvait être activée par aucun chemin supporté

### TROIS CHAMPS CÂBLÉS À VIDE

`listen_http`, `listen_h3` et `token_key` étaient écrits `String::new()` par
`air-mail-admin`, avec un commentaire qui l'assumait : « `air-mail-admin`
gagnera ses options quand on saura ce qu'elles doivent dire ». Or cet outil se
documente comme **le seul moyen de produire une configuration**. L'API ne
pouvait donc être servie par aucun chemin supporté, et la commande `token` ne
pouvait aboutir avec aucun fichier que l'outil sache écrire — alors que l'aide
la décrivait en détail, sans le dire.

C'est un manque assumé qui était devenu une affirmation fausse : la
documentation décrivait une commande utilisable, et elle ne l'était pas.

### CE QUE LE SERVEUR EXIGE, L'OUTIL LE REFLÈTE MAINTENANT

Le serveur refuse déjà ces trois choses au démarrage ; les refuser au terminal
coûte une seconde plutôt qu'une astreinte, et c'est la règle de ce fichier.

  - `--listen-http` DEMANDE un certificat. L'API porte des jetons PORTEURS :
    qui lit le jeton devient administrateur, et un jeton qui traverse un réseau
    en clair est un jeton volé (C4).
  - `--listen-h3` DEMANDE `--listen-http`. `Alt-Svc` est le seul moyen par
    lequel un client découvre un port HTTP/3 (RFC 7838, §3.1 de RFC 9114), et
    il s'annonce depuis les réponses HTTP/2 : un port H3 seul serait un port UDP
    que personne ne cherche — la même faute qu'annoncer une alternative absente,
    dans l'autre sens.
  - `--rotate-token-key` DEMANDE une API. Sans elle, aucun jeton n'est scellé :
    renouveler le secret ne révoquerait rien, tout en le laissant croire.

Un essai note au passage que **la moitié d'un certificat n'arrive jamais
jusqu'à ce refus** : la règle qui veut `--tls-cert` et `--tls-key` ensemble se
déclenche d'abord. Ce refus-ci n'a donc qu'un seul cas à connaître.

### LE SECRET NE SE DONNE PAS, NE SE LIT PAS, ET NE SE GARDE PAS

Il est TIRÉ du noyau à la première écriture qui ouvre l'API, puis REPRIS du
fichier qu'on remplace. `--rotate-token-key` le renouvelle explicitement, et dit
alors que les jetons frappés avant cessent de valoir.

Les deux autres façons de faire ont été écartées :

  - **En argument** : `ps` l'afficherait à tous les comptes de la machine, et
    l'historique du shell le garderait. C'est la règle que ce dépôt applique
    déjà au mot de passe d'un compte.
  - **Sur l'entrée standard** : il faudrait alors le CONSERVER quelque part pour
    le refournir à chaque écriture. Un secret que personne n'a besoin de
    connaître est un secret que personne ne doit avoir à garder.

C'est la seule valeur d'une configuration qui ne vienne pas des options, et
`en_configuration` ne peut pas la produire : la tirer demande `/dev/urandom`, la
reprendre demande de lire le fichier, et C1 interdit les deux à cette crate.
C'est donc le binaire qui la pose, juste après — un essai vérifie qu'elle sort
vide de la grammaire.

### CE QUE LA LECTURE DE LA CIBLE A DONNÉ EN PLUS

Puisque `config write` relit désormais le fichier qu'il va remplacer, il peut
**refuser d'écraser ce qu'il ne reconnaît pas**. Un chemin tapé de travers
désigne le fichier de quelqu'un d'autre, et `config write` l'écrasait sans un
mot. Le refus nomme le fichier, dit qu'il n'est pas une configuration, et se
lève en l'effaçant soi-même — ce qui demande de l'avoir regardé.

Vérifié sur un faux `/etc/passwd` : refusé, contenu intact.

### CE QUI RESTE DEHORS

Aucune option ne desserre le masque, ne choisit le mode des fichiers, ni ne
règle la durée de vie des jetons — quinze minutes par défaut, douze heures au
plus, gravées dans `token`. Ce sont des décisions que personne n'a encore eu
besoin de prendre autrement.

## Un compte ajouté pendant que le serveur tourne n'existait pas pour lui

### `Comptes` ÉTAIT UN INSTANTANÉ DU DÉMARRAGE, ET NE RELISAIT JAMAIS

Il n'y a ni `SIGHUP` ni rechargement : `authenticate` et `route` lisaient la vue
prise au lancement. `air-mail-admin account add jean` affichait « compte `jean`
ajouté », et jean ne pouvait ni s'authentifier ni recevoir jusqu'au redémarrage
suivant — sans que rien ne le dise, ni la sortie, ni l'aide, ni le README.

### ET LA PROCHAINE ÉCRITURE DU SERVEUR L'EFFAÇAIT

`modifier` clonait l'instantané mémoire, le mutait, et réécrivait le fichier
ENTIER. Une modification passée par l'API — un mot de passe, des adresses —
reposait donc l'état du démarrage : un compte ajouté au terminal entre-temps
disparaissait du disque, sans un mot. Latent aujourd'hui, l'API REST ne pouvant
pas être activée par un chemin supporté ; vivant le jour où elle le sera.

### LE DISQUE FAIT FOI, ET NON NOTRE MÉMOIRE

Trois gestes, qui vont ensemble :

  - **`vue()` relit quand le fichier a changé.** L'empreinte est
    `(inode, date, nanosecondes, taille)`. L'inode suffirait presque seul, et ce
    n'est pas un hasard : toute écriture passe par `ams_fichier::poser`, qui
    REMPLACE par renommage, si bien que chaque version porte un inode neuf. La
    date seule ne suffirait pas — deux écritures dans la même granularité
    d'horodatage porteraient la même.
  - **`modifier` repart du disque**, jamais de l'instantané.
  - **Un verrou sérialise la lecture-modification-écriture** entre les deux
    programmes.

### LE REGARD EST BRIDÉ, PARCE QUE `vue()` EST SUR LE CHEMIN CHAUD

Elle est consultée à chaque `AUTH` et à chaque destinataire. Un appel système par
destinataire serait un coût payé pour une réponse qui ne change presque jamais :
une seconde entre deux regards, assez courte pour qu'un `account add` prenne
effet le temps de rebasculer sur son client.

Ce rechargement **n'échoue jamais et n'attend jamais**. Un fichier momentanément
illisible laisse la vue en place — servir la dernière chose qu'on ait su lire
vaut mieux que refuser toute authentification parce qu'un `stat` a échoué — et un
`try_lock` fait passer son chemin à qui trouve la place occupée.

### LE VERROU PORTE À CÔTÉ, ET C'EST OBLIGATOIRE

`poser` remplace par renommage : le nouvel inode n'est pas l'ancien. Un `flock`
posé sur la cible ne protégerait rien, le second écrivain verrouillant un inode
que plus personne ne désigne. Le verrou vit donc dans `<chemin>.verrou`, n'est
jamais effacé — le supprimer ouvrirait une course où deux processus verrouillent
deux fichiers différents portant le même nom — et il ATTEND au lieu d'échouer :
un `account add` qui renoncerait parce que le serveur écrivait au même instant
serait une panne que rien ne justifie.

### CE QUE MESURE LA PREUVE

Dix `account add` simultanés : **huit comptes sur dix** survivaient sans verrou,
dix sur dix avec. Le contrôle par mutation montre les deux autres moitiés — en
faisant repartir `modifier` de la mémoire, l'essai qui vérifie qu'un compte posé
par un tiers n'est pas effacé tombe ; en ôtant le rechargement de `vue()`, celui
qui vérifie qu'une écriture extérieure finit par se voir tombe aussi.

### ET UN PIÈGE D'ÉCRITURE, RENCONTRÉ UNE TROISIÈME FOIS

En insérant `restreindre_le_masque` par script dans la tranche précédente, la
fonction s'est glissée ENTRE le commentaire de documentation de
`rendre_sigpipe_au_systeme` et sa signature. Résultat : la seconde perdait sa
documentation, et la première héritait d'une explication sur `SIGPIPE` qui ne la
concernait pas. Ni le compilateur ni clippy ne le voient — un commentaire mal
placé reste un commentaire valable.

C'est la troisième fois dans cette série qu'écrire du Rust par script l'abîme :
d'abord des `\r\n` devenus des sauts de ligne simples, puis une continuation `\`
mangée par le langage du script, maintenant un commentaire déplacé. **Le code se
pose avec un outil d'édition, pas avec un script**, dès qu'il s'agit d'insérer
près d'un commentaire ou de manipuler des échappements. Corrigé ici.

## `air-mail-admin` détruisait ce qu'il éditait s'il était interrompu

### UNE LECTURE-MODIFICATION-ÉCRITURE TRONQUÉE SUR PLACE

`account add` relit tous les comptes, en ajoute un, et réécrit le tout. La
réécriture ouvrait le fichier avec `truncate(true)`, sans temporaire, sans
renommage, sans `fsync`. Une coupure, un disque plein ou un `SIGTERM` entre la
troncature et la fin de l'écriture laissait un magasin illisible — et au
démarrage suivant, ce n'était pas le compte qu'on ajoutait qui manquait,
**c'étaient tous les autres**.

`config write` faisait de même par `std::fs::write`, qui vide le fichier avant
d'écrire : être interrompu laissait un serveur qui ne redémarre plus, alors que
l'ancienne configuration était parfaitement valable et qu'on n'avait rien
demandé de tel.

### ET UNE AFFIRMATION ABSOLUE QUI N'ÉTAIT PAS VRAIE

`ecrire_magasin` était documentée « Écrit le magasin, en `0600` », avec un
raisonnement soigné sur l'intervalle pendant lequel un fichier créé en `0644`
serait lisible. Mais `OpenOptions::mode` ne s'applique qu'à la CRÉATION : sur un
magasin déjà présent en `0644` — restauré d'une sauvegarde, ou créé par une
version antérieure —, l'appel ne faisait rien, et les empreintes des mots de
passe restaient lisibles pendant que le code affirmait le contraire.

Les deux défauts se ferment du même geste, ce qui est le signe qu'ils ont une
cause commune : en passant par un temporaire, le fichier qui survit est toujours
le NEUF, donc toujours celui dont on a choisi le mode.

### LA MÊME DÉCISION ÉTAIT PRISE CINQ FOIS, DE CINQ FAÇONS

| écriture | temporaire | `0600` | `fsync` fichier | `fsync` répertoire |
|---|---|---|---|---|
| index Maildir (`ams-store`) | dans `tmp/` | non | oui | oui |
| magasin des comptes (`ams-server`) | avec le PID | oui | oui | oui |
| cache MTA-STS (`ams-loop-tokio`) | `.tmp` fixe | oui | oui | **cassé si chemin relatif** |
| abonnements IMAP (`ams-server`) | `.tmp` fixe | **non** | **non** | **non** |
| **comptes et configuration (`air-mail-admin`)** | **aucun** | partiel | **non** | **non** |

La plus complète — celle du serveur — vit désormais dans `ams-fichier`, et les
autres l'appellent. Deux défauts se sont fermés en chemin :

- **Le cache MTA-STS était cassé pour tout chemin relatif.**
  `chemin.parent()` rend `Some("")` pour un chemin nu, et ouvrir `""` échoue :
  le renommage réussissait, la fonction rendait une erreur, l'appelant en
  concluait qu'il n'avait rien posé — et le déclassement que §5 de RFC 8461
  ferme se rouvrait à chaque démarrage. Son temporaire s'appelait aussi
  `<chemin>.tmp`, sans rien qui distingue deux processus.
- **Les abonnements IMAP n'avaient que le renommage** : aucune synchronisation,
  aucun mode. Une coupure pouvait laisser le nom désigner un fichier vide,
  c'est-à-dire une liste d'abonnements effacée.

### LA SEULE ÉCRITURE QUI N'EMPRUNTE PAS CE CHEMIN, ET POURQUOI

L'index d'une boîte garde son temporaire dans le `tmp/` du Maildir. Ce n'est pas
un oubli : les sous-dossiers sont des répertoires `.Nom` à la racine, à la façon
de Maildir++. Un temporaire nommé `.index.1234.0.tmp` y ressemblerait, le temps
d'un renommage, à un dossier nommé `index.1234.0.tmp` — qu'un `LIST` IMAP
concurrent pourrait montrer. `tmp/` est le répertoire que Maildir définit pour
exactement cela.

### CE QUI RESTE OUVERT

Deux `account add` simultanés se perdent encore l'un l'autre : c'est une
lecture-modification-écriture sans verrou, et l'outil dit « compte ajouté » aux
deux. Le renommage empêche la CORRUPTION, pas la PERTE. Le projet emploie déjà
`flock` pour les boîtes POP3 ; ce serait le même outil, et cela reste à faire.

## Le courrier de tout le monde naissait lisible par tout le monde

### RIEN NE POSAIT DE MASQUE DE CRÉATION

`File::create` crée en `0666` moins le masque hérité ; `create_dir_all` en
`0777` moins le même. Aucun `umask` n'était posé nulle part — ni dans le code,
ni dans une unité systemd, ni dans une documentation d'installation, dont ce
dépôt n'a d'ailleurs aucune. Le serveur héritait donc du masque de qui le
lançait, soit `0022` chez systemd et dans la plupart des shells.

Ce que cela donnait, sur une machine où le serveur partage l'hôte avec d'autres
comptes Unix :

  - **chaque message livré en `0644`**, dans des `new/`, `cur/` et `tmp/` en
    `0755` — donc traversables ;
  - l'index de chaque boîte, les abonnements IMAP, la configuration écrite par
    `air-mail-admin` ;
  - les rapports DMARC agrégés, et les rapports d'ÉCHEC, qui portent les
    en-têtes du courrier d'autrui (RFC 6591) ;
  - la configuration, qui porte le secret de scellement des jetons — alors que
    le modèle de sécurité du jeton repose mot pour mot sur « la machine du
    serveur, PAR QUI PEUT LIRE CE FICHIER ». Écrite en `0644`, cette phrase
    devient fausse.

### LA RÈGLE ÉTAIT APPLIQUÉE À QUATRE ENDROITS, ET OUBLIÉE À DIX

Le mode n'était posé qu'où quelqu'un y avait pensé : magasin des comptes (deux
fois), cache MTA-STS, file de réémission. C'est la forme que prend, pour la
troisième fois dans cette série, une règle tenue par répétition.

**Le masque a donc été préféré au mode à chaque appel**, et pour cette
raison-là : écrire le mode aux dix endroits restants le laisserait s'oublier au
onzième. Le masque est une propriété du PROCESSUS — il couvre ce que ce code
écrit aujourd'hui, et ce qu'il écrira sans y penser demain. Les modes explicites
déjà en place restent : les deux se cumulent, le masque est un plancher et non
une dispense.

### IL N'EST PAS RÉTROACTIF, ET C'EST DIT

Un masque ne touche pas aux fichiers déjà là. Une installation existante garde
ses `0755` et ses `0644`, et le courrier déjà livré reste lisible. Les corriger
à la place de l'exploitant serait pire — changer les permissions de ses fichiers
sans le lui demander —, mais se taire laisserait croire que le resserrement a
tout réglé. Le serveur examine donc, au démarrage, les trois chemins dont
l'ouverture coûterait le plus — le Maildir, la configuration, le magasin des
comptes — et dit lesquels restent ouverts, avec la commande qui les ferme.

La RACINE du Maildir suffit à décider : sans le bit `x` pour les autres, aucun
chemin ne la traverse, quels que soient les modes en dessous. Parcourir chaque
boîte coûterait un temps proportionnel au courrier stocké pour une réponse que
la racine donne déjà.

### CE QUI L'ÉTABLIT

Un essai d'INTÉGRATION, et non unitaire : `umask` est un état du processus, et
le poser depuis un essai unitaire le poserait pour tous les essais du même
binaire, qui tournent en parallèle. Il éprouve l'EFFET — un fichier créé avant
naît en `0644`, le même appel après naît en `0600`, et un répertoire en `0700` —
et non la valeur que l'appel système renvoie, qui ne dirait rien de ce qu'un
`File::create` en fait.

### ET LE PIÈGE DE L'ÉCRITURE PAR SCRIPT

Le message d'avertissement est sorti avec dix-huit espaces au milieu d'une
phrase. La continuation `\` d'un littéral Rust avait été mangée à l'écriture :
le script Python qui posait le fichier avait interprété `\` suivi d'un saut de
ligne comme SA PROPRE continuation, et l'indentation s'était retrouvée dans la
chaîne.

C'est la deuxième fois dans cette série qu'un littéral Rust est abîmé en passant
par un autre langage — la première portait sur des `\r\n` devenus des sauts de
ligne simples. **Un littéral qui contient des échappements ne se pose pas par
script.** Un balayage du dépôt n'a trouvé aucune autre occurrence : les autres
suites d'espaces sont des alignements de colonnes voulus.

## Trois zéros éteignaient le serveur sans que rien ne les refuse

### LA RÈGLE ÉTAIT ÉCRITE, ET APPLIQUÉE À DEUX BLOCS SUR TROIS

Au-dessus des seuils du garde, ce fichier porte la règle en toutes lettres :
« **On refuse donc les zéros qui ne veulent rien dire, et on documente ceux qui
en veulent un.** » Elle est tenue scrupuleusement dans le bloc du garde — chaque
zéro y est soit refusé avec sa raison, soit permis avec son sens — et dans celui
de la file, dont les quatre durées la respectent.

Trois nombres vivent ailleurs, et aucun n'y était passé :

| option | ce que zéro donnait |
|---|---|
| `--max-connections 0` | `Semaphore::new(0)` sur les quatre écoutes : aucune connexion n'est jamais servie |
| `--spf-timeout-ms 0` | toute question DNS expire ; sous `--spf enforce`, un `451` sur chaque message |
| `--max-message 0` | annonce `SIZE 0` et refuse tout message d'au moins un octet |

Le troisième est le pire, parce qu'il **annonce l'inverse de ce qu'il fait** : §3
de RFC 1870 donne à `SIZE 0` le sens « aucune taille maximale n'est en vigueur ».
Le pair lit « pas de limite » et se voit refuser sur un octet, sans rien à
corriger chez lui. Et l'illimité n'est pas une option que ce serveur offre — C3
veut des longueurs bornées —, si bien qu'il n'y avait aucun sens à donner à ce
zéro, seulement un refus.

`pas_zero` est devenue GÉNÉRIQUE pour cela. Les trois nombres n'ont pas le même
type — `u64`, `usize`, `u32` — et c'est précisément ce qui avait laissé la règle
s'arrêter aux `u32`.

### CE QUI LES AVAIT LAISSÉS PASSER

La grammaire vivait dans `ams-admin`, hors du périmètre de C2 : 1 689 lignes
sans la moindre entrée-sortie, exemptées du 100 % par le `main.rs` de la crate
qui les hébergeait — le seul fichier des deux qui lise et écrive. Elle est
désormais la crate `ams-admin-options`, et le gate l'exige à 100 %.

### CE QUE LE 100 % A TROUVÉ EN L'ATTEIGNANT

- Trente-neuf options prennent une valeur, et une seule éprouvait le cas où elle
  manque. Un essai les parcourt toutes ; **le tableau ne peut pas dériver**,
  puisque chaque `valeur()?` porte sa région et qu'une option ajoutée sans essai
  fait tomber le gate.
- `u8::try_from(bits)` dans `prefixe` rendait une erreur que rien ne pouvait
  produire : le refus juste au-dessus établit `bits <= maximum`, et `maximum`
  est un `u8`. Une garde qu'aucun essai ne peut éprouver n'est pas une garde ;
  elle est devenue un `expect` qui dit pourquoi.

### C1 JUGE DÉSORMAIS LA CAPACITÉ, ET NON LE MODULE

La grammaire emploie `std::net::SocketAddr` pour refuser une adresse au moment
où l'administrateur la tape. `check-etages.sh` interdisait `std::net` en bloc.

Or ce module porte deux choses de natures opposées : des TYPES D'ADRESSE, qui
sont des valeurs, et des SOCKETS, qui ouvrent et attendent. C'est exactement la
distinction que ce gate faisait DÉJÀ pour `std::time` — « `Duration` n'y est
pas : c'est un type, pas une horloge » — et qu'il écrivait en principe : « c'est
la distinction qui compte, et non le nom du module ».

Ce sont donc les sockets qui sont nommées, **et par leur nom seul** plutôt que
par leur chemin : `use std::net::{SocketAddr, TcpStream}` puis `TcpStream` tout
court se serait glissé sous un motif ancré sur `std::net::`. Vérifié en posant
une sonde qui fait exactement cela.

Ce que cela cède : une API de socket que le motif ne nomme pas encore passerait.
C'est le prix d'une règle qui juge la capacité, et il se paie en revenant ici le
jour où `std` en ajoute une.

### DEUX PIÈGES D'OUTILLAGE, RENCONTRÉS EN CHEMIN

**Le périmètre se lisait dans de la prose.** `check-etages.sh` extrait la liste
des crates par `grep -oE 'ams-[a-z0-9-]+'` sur le tableau de
`check-couverture.sh`. Écrire « elle vivait dans `ams-admin` » dans un
commentaire DU tableau y a ajouté `ams-admin` : le compte est passé de 30 à 31,
et le gate s'est mis à juger une crate que personne n'y avait mise. Ce qui suit
un `#` est désormais coupé avant l'extraction.

**Une fonction générique se monomorphise par TAILLE DE TABLEAU.** `parse` est
générique sur ce qu'elle parcourt, et un tableau de taille fixe porte sa taille
dans son type : `parse(["--a"])` et `parse(["--a", "b"])` sont deux fonctions
distinctes, chacune avec ses fermetures. `llvm-cov` compte les régions de chaque
monomorphisation, et celles qu'un appel de taille 1 ne peut pas atteindre
restent découvertes quel que soit le nombre d'essais.

Cela a tenu cette crate à 99,77 % avec toutes ses LIGNES et toutes ses FONCTIONS
à 100 % — trois régions introuvables, que la vue textuelle FUSIONNE et que seul
`--show-instantiations` montre. Les essais appellent donc `parse` sur une
tranche, qui n'a qu'un type.

## DMARC s'annonçait appliqué alors qu'il n'était pas évalué

### UN PRÉDICAT QUI RÉPONDAIT À UNE QUESTION QU'IL NE POUVAIT PAS TRANCHER

`Dmarc::est_configure()` portait pour toute documentation « Ce service
évalue-t-il DMARC ? », et rendait `!public_suffix_list.is_empty()`. Or l'évaluer
demande DEUX choses : la liste des suffixes, pour savoir si deux domaines
s'alignent, ET un résolveur, pour aller lire la politique du domaine de
l'en-tête `From:`. Les résolveurs vivent dans la section `Spf` — cette structure
ne pouvait donc **structurellement pas** répondre à la question que portait son
nom.

La documentation de la structure, elle, écrivait déjà la règle entière : « si et
seulement si une liste est nommée ET que des résolveurs le sont aussi ». C'est
le troisième défaut de cette série trouvé de la même façon : **la documentation
avait raison et le code appliquait la moitié**. Le README l'écrivait aussi, en
ne nommant que la liste.

### LA RÈGLE ÉTAIT TENUE PAR RÉPÉTITION, ET DONC OUBLIÉE QUELQUE PART

Chaque appelant devait se rappeler d'ajouter `&& !resolveurs.is_empty()`. Le
serveur y pensait à trois endroits — et l'oubliait au quatrième, celui qui
décide s'il faut une file de réémission. L'outil d'administration n'y pensait
nulle part, et les quatre prédicats dérivés — quarantaine, rapports, rapports
d'échec, remise — héritaient tous du même faux.

Ce que voyait l'administrateur qui relisait sa configuration :

    SPF                AUCUN RÉSOLVEUR — l'expéditeur n'est pas vérifié
    DMARC              APPLIQUÉ — un `p=reject` est opposé (550)
      quarantaine      Quarantaine

Deux lignes consécutives qui se contredisent. La seconde est fausse : sans
résolveur, aucun message n'est évalué, et tout ce qui prétend s'appliquer ne
s'applique à rien. Quelqu'un qui durcit sa configuration et la relit pour s'en
assurer y lisait exactement la protection qu'il n'avait pas.

### CE QU'ON RÉPÈTE, ON L'OUBLIE ; CE QU'ON EXIGE, ON NE PEUT PAS

Le prédicat prend désormais `&Spf` en ARGUMENT. On ne peut plus poser la
question sans avoir sous la main de quoi y répondre, et les trois compensations
manuelles du serveur ont disparu — celle qui manquait avec elles. C'est le même
choix que `submitter` dans `accepts_recipient`, et pour la raison que ce
registre y donne déjà : un champ, quelqu'un finit par oublier de le mettre à
jour.

### UN CAS PARTICULIER CORRIGÉ SEUL LAISSE SES FRÈRES

Un contrôle existait déjà, et ne visait que la quarantaine : « un dossier sans
évaluation ne verrait jamais rien ». Le raisonnement valait mot pour mot pour
`--dmarc enforce`, `--dmarc-report-dir`, `--dmarc-send` et
`--dmarc-failure-reports`, qu'il laissait passer. Il est remplacé par la règle
dont il n'était qu'un cas : **toute option qui demande un travail à DMARC exige
que DMARC soit évalué**, et le refus nomme laquelle des deux moitiés manque.

Une liste seule reste acceptée : elle ne promet rien à personne, et se prépare
avant — la même raison qui fait accepter un dossier de file sans rien qui
émette.

### ET CE REFUS PASSE AVANT CELUI DE LA FILE

`--dmarc-send` seul manque des deux. Réclamer la file d'abord enverrait préparer
un dossier pour des rapports qui n'existeraient jamais. L'objection la plus
fondamentale — « cette option ne s'applique à rien » — se dit en premier.

### CE QUE LA CORRECTION A RENDU INATTEIGNABLE

Deux messages de démarrage testaient le prédicat pour dire « une moitié est là,
l'autre manque ». Le prédicat répondant désormais « non » dans ce cas précis,
ces bras ne se seraient plus jamais déclenchés. Ils interrogent maintenant le
CHAMP, qui est ce qu'ils voulaient dire depuis le début. Une garde qui ne peut
plus se déclencher n'est pas une garde qu'on garde.

### COMMENT IL A ÉTÉ TROUVÉ

Par le périmètre de C2, et non par la lecture du code DMARC. Cinq crates sont
hors du 100 %, au motif qu'elles « lisent, écrivent et attendent » ; or
`ams-admin/options.rs` — 1 689 lignes — n'utilise `std::net::SocketAddr` que
comme TYPE, et ne fait aucune des trois. Une grammaire pure, exemptée par la
crate qui l'héberge, mesurée à 89,77 %. Les régions non couvertes ont désigné
l'endroit.

**Cette exemption tient toujours**, et c'est ce que ce registre doit dire : le
périmètre est énuméré par CRATE, et `options.rs` reste hors du 100 % après cette
correction. La règle qui la fait respecter aujourd'hui est : rien.

## Le corpus de fuzz était jeté à chaque campagne

### CE QU'UNE CAMPAGNE PRODUIT N'EST PAS SON VERDICT

« Aucun plantage » se rejette en vingt secondes. Ce qui se paie en heures de
calcul, c'est le CORPUS : l'ensemble d'entrées qui atteignent des chemins
qu'aucune graine écrite à la main n'atteint.

`fuzz/.gitignore` l'ignorait. Une campagne longue — le point bloquant n° 3 de la
liste V1 — aurait donc rendu un « OK » et tout jeté ; la suivante serait repartie
des mêmes graines, aux mêmes endroits, sur le même terrain. **On aurait payé le
temps sans capitaliser la découverte.**

Le `fuzz/README.md` écrivait d'ailleurs déjà « en partant du corpus versionné ».
La documentation avait pris de l'avance sur le fait — encore une affirmation qui
n'était pas vraie, trouvée en la vérifiant.

### IL SE MINIMISE, ET C'EST CE QUI LE REND VERSIONNABLE

libFuzzer garde TOUTE entrée qui apporte un chemin, y compris des milliers de
variantes qui couvrent le même. Treize campagnes de vingt secondes avaient laissé
**135 074 fichiers**. `cargo fuzz cmin` ne garde qu'un représentant par ensemble
de chemins couverts :

| | contenu | fichiers |
|---|---|---|
| avant | 45,7 Mo | 135 074 |
| après minimisation | 7,2 Mo | 31 241 |
| après retrait des orphelins | **5,4 Mo** | **25 765** |

`--minimiser` est désormais un mode du script, à passer AVANT de committer et
jamais après : un corpus qui enfle sans être réduit finit par coûter plus de
temps qu'il n'en fait gagner, et l'historique garde ce qu'on y met.

### `du -sh` NE RÉPONDAIT PAS À LA QUESTION

La première mesure annonçait **536 Mo**, et c'était l'occupation DISQUE. Un
fichier de corpus fait quelques dizaines d'octets ; avec des blocs de 4 Kio,
135 000 d'entre eux gonflaient 45 Mo de contenu en 536 Mo de blocs.

Git stocke le contenu. La mesure qui décide est `du -sb`, en octets — et la
première a failli faire renoncer à une décision que le vrai chiffre rendait
évidente.

### SIX RÉPERTOIRES QUI N'ÉTAIENT DES CIBLES DE RIEN

La minimisation a laissé intacts `quic-packet`, `h3-frame`, `h2-connection` et
trois autres : ce sont des noms de GRAINES, pas de cibles. Ils venaient d'une
campagne lancée avec les arguments dans le mauvais ordre — le piège que ce
script documente en tête, et qui s'était déjà produit ici.

5 476 fichiers qu'aucune cible n'aurait jamais lus, puisque le script ne passe
que `corpus/<nom-de-cible>`. Les verser dans l'historique aurait été y mettre du
contenu mort. Ils ont été supprimés.

### LE COÛT EST LE NOMBRE, PAS LE VOLUME

5,4 Mo ne pèsent rien dans un historique ; 26 000 objets ralentissent `status`,
`checkout` et `clone` de façon perceptible. C'est le prix de ne pas refaire le
même travail, et il se paie une fois.

### ET LE PIÈGE DE `pgrep`, RENCONTRÉ UNE SECONDE FOIS

Le script d'attente écrit pour enchaîner minimisation et campagne bouclait
indéfiniment : `pgrep -f "check-fuzz.sh --smoke"` matchait SA PROPRE ligne de
commande, le texte du script se trouvant dans l'`argv` du shell parent.

Ce registre consignait déjà exactement cela, pour l'avoir rencontré plus tôt dans
la même session. **Une note qu'on ne relit pas au moment où elle sert ne sert
pas** — et c'est un argument pour préférer une garde exécutable à une note, quand
la chose s'y prête.

## Une perte sèche que seule la sortie d'erreur consignait

### LE PIRE CAS, ET IL N'ÉTAIT COMPTÉ NULLE PART

Quand un message est abandonné, la file efface son fichier PUIS compose le
rapport de non-remise. Si la remise du rapport échouait — un disque plein, une
boîte disparue —, elle écrivait une ligne sur la sortie d'erreur et incrémentait
`bounced` **quand même**.

Trois conséquences qui se cumulent :

- **Le message est déjà effacé.** Il n'y a plus rien à réessayer.
- **Personne n'apprend rien.** Le déposant croit avoir écrit.
- **Le compteur dit le contraire.** `bounced` veut dire « abandonné, avec un
  rapport de non-remise » — et il comptait aussi les rapports que personne
  n'avait reçus.

Une supervision branchée sur ces comptes voyait un serveur en parfaite santé
pendant qu'il perdait du courrier en silence. C'est la même faute que celles des
tranches précédentes — un compte qui affirme plus que ce qui s'est passé — mais
portée sur la donnée que l'exploitant regarde en premier.

Les trois rapports étaient dans ce cas : non-remise, relais, avis de retard.
Aucun n'était compté.

### `bounced` NE COMPTE PLUS QUE CE QUI A ÉTÉ ANNONCÉ

Le contrôle par mutation montre l'ancien état sans détour :
`bounced: 1, reports_lost: 0` là où personne n'avait rien reçu.

### UNE PERTE SÈCHE NE SE MÊLE PAS AU RESTE

Les autres comptes disent ce qu'on a FAIT ; celui-ci dit ce qu'on n'a pas su
faire SAVOIR. Le noyer dans la même ligne le ferait lire comme une statistique de
plus ; il a donc sa ligne, et elle ne s'écrit que si le compte n'est pas nul —
un journal qui répète « aucune perte » est un journal qu'on cesse de lire.

### ON NE RÉESSAIE PAS, ET CE N'EST PAS CE QUI MANQUAIT

Le commentaire du code avait raison : « un rapport dont le rapport échouerait ne
finirait jamais ». Ajouter une reprise ouvrirait une récursion sans fond. Ce qui
manquait n'était pas une reprise — c'était que la perte soit VISIBLE autrement
qu'en lisant la sortie d'erreur au bon moment.

## Dire quoi publier ne dit pas si c'est publié

### LE SYMPTÔME EST SILENCIEUX ET DIFFÉRÉ

La tranche précédente donne à l'exploitant l'enregistrement TXT prêt à coller.
Rien ne lui dit s'il l'a effectivement publié, ni correctement. Or la faute que
cette information cherchait à éviter reste entièrement possible : un
copier-coller tronqué, un `p=` recollé de travers, un enregistrement posé sur le
mauvais nom, une propagation qui n'a pas eu lieu.

Et le symptôme ne se voit pas d'où l'on est : le courrier part signé, échoue en
DKIM chez TOUS les destinataires, et l'exploitant ne l'apprend que par les
rapports DMARC de son propre domaine — s'il les lit.

### LE SERVEUR PEUT TRANCHER TOUT SEUL

Il connaît sa clé privée, donc l'enregistrement attendu ; son sélecteur et ses
domaines, donc le nom à interroger ; et il tient déjà un résolveur — **la file en
exige un, et l'on ne signe que ce qui passe par elle**. Un serveur qui signe a
donc toujours de quoi vérifier.

### QUATRE ISSUES, PARCE QU'ELLES NE DEMANDENT PAS LA MÊME CHOSE

Une clé DIFFÉRENTE veut dire que tout ce qu'on émet échoue déjà : c'est la seule
qui appelle une correction immédiate. Une clé ABSENTE veut dire qu'elle n'est pas
encore publiée, ou pas encore propagée — attendre suffit peut-être. Un DNS
INJOIGNABLE ne dit RIEN, et le faire passer pour un problème de zone enverrait
chercher au mauvais endroit.

Les réduire à « bon » ou « mauvais » ferait perdre exactement ce qui distingue
une action urgente d'une attente.

### ON COMPARE LES OCTETS, JAMAIS LE TEXTE

C'est le point qui décide si cet avertissement sert ou nuit. Un hébergeur DNS
reformate volontiers un `TXT` : il replie une longue valeur en plusieurs chaînes,
normalise les espaces après les points-virgules, réordonne les étiquettes.

Comparer le texte signalerait « différente » sur un enregistrement PARFAITEMENT
CORRECT — et l'exploitant apprendrait à ignorer l'avertissement, ce qui vaut
moins que pas d'avertissement du tout. Ce qui compte est le couple `k=` et la clé
une fois dépliée et décodée : exactement ce qu'un vérificateur distant compare.

Le contrôle par mutation le montre : en comparant le texte, un enregistrement
reformaté ressort `Differente`.

### CELA NE FAIT JAMAIS ÉCHOUER LE DÉMARRAGE

Un DNS pas encore joignable au démarrage de la machine est ordinaire — l'ordre
des services, une interface qui monte. Refuser de démarrer pour cela
transformerait une aide en panne.

### ET CE QUI VA BIEN NE S'ÉCRIT PAS EN DÉTAIL

Un journal qui répète « conforme » à chaque domaine et à chaque démarrage est un
journal qu'on cesse de lire, et c'est alors la ligne qui compte qu'on manque.
Seul le compte est rendu ; les trois autres issues, elles, se nomment une par
une.

## Le serveur disait OÙ publier la clé, et pas QUOI

### CE N'ÉTAIT PAS UN MENSONGE, C'ÉTAIT UN SILENCE

La ligne de démarrage donnait le sélecteur et le nom à publier —
`<sélecteur>._domainkey.<domaine>` — et s'arrêtait là. À l'exploitant de dériver
la clé publique : `openssl pkey -pubout`, retirer l'en-tête PEM, recoller les
lignes, préfixer `v=DKIM1; k=…; p=`. Quatre étapes, quatre occasions de se
tromper.

**Et une erreur y est PIRE que l'absence de signature** : un enregistrement faux
fait échouer TOUTES nos signatures, ce qui se lit dans les rapports DMARC du
domaine comme un échec d'authentification. Le serveur détenait la seule
information qui rend l'étape sûre, et il la gardait.

C'est un genre de défaut nouveau dans cette série. Les précédents étaient des
affirmations fausses ; celui-ci est une information vraie mais retenue — et son
coût se paie chez quelqu'un qui n'a pas les moyens de le réduire.

### LES DEUX TYPES DE CLÉ NE SE PUBLIENT PAS PAREIL

§3.6.1 de RFC 6376 veut un `SubjectPublicKeyInfo` pour RSA : la clé ET son type,
encodés en DER. §3 de RFC 8463 veut au contraire la clé **NUE** pour Ed25519,
trente-deux octets et rien d'autre. Publier l'une à la façon de l'autre donne un
enregistrement qu'aucun vérificateur ne lira.

Le LECTEUR de clé publique de ce dépôt connaissait déjà la distinction — son
commentaire la dit. L'écrivain ne l'aurait pas connue si on ne l'avait pas lue
là. Les deux sont désormais côte à côte, et un essai les fait se répondre : ce
qu'on publie se relit par notre propre lecteur, qui ne partage aucun code avec
l'écrivain.

### L'ALLER-RETOUR QUI MANQUAIT DEPUIS TOUJOURS

Jusqu'ici, les essais de signature regardaient la FORME du champ produit — son
domaine, son sélecteur, sa place en tête. **Aucun ne calculait la
cryptographie**, faute d'avoir la clé publique correspondante : elle n'existait
nulle part.

Cela avait déjà coûté un essai, deux tranches plus tôt : celui qui devait établir
qu'on complète avant de signer comparait des positions, et les positions sont les
mêmes dans les deux ordres. Il a fallu le réécrire en disant franchement qu'il ne
prouvait pas ce qu'on aurait voulu.

Rendre la clé publique le débloque. L'essai assemble EXACTEMENT ce qu'un pair
assemblerait — clé lue de l'enregistrement, condensat du corps, condensat des
en-têtes signés, signature dépliée — et conclut. C'est la première preuve
cryptographique du dépôt que ce qu'il signe se vérifie, et elle relie les deux
moitiés : si l'enregistrement composé pour l'exploitant ne correspondait pas à la
clé qui signe, toutes nos signatures échoueraient, et rien ne l'aurait dit.

Le sur-scellement de la tranche précédente en profite : son essai comparait des
condensats, il vérifie maintenant que la signature devient INVALIDE — avec
l'erreur exacte.

### UNE COMPOSITION QUI NE PEUT PAS ÉCHOUER N'EN A PAS L'AIR

`public_record` rendait d'abord un `Result`. Ses deux branches d'erreur étaient
inatteignables : une clé privée que `from_pem` a acceptée porte une partie
publique qui s'encode, et le tampon de base64 est dimensionné par construction —
quatre tiers suffisent, on en prend quatre.

Elle rend donc directement sa valeur, avec deux `expect` qui portent la raison.
Cela supprime aussi une branche chez l'appelant : un `Result` qu'on ne peut pas
obtenir se propage en gardes que personne ne peut éprouver.

## Nos signatures n'interdisaient pas qu'on AJOUTE un champ

### CE QUE §5.4.2 REND POSSIBLE QUAND `h=` NE NOMME QU'UNE FOIS

Un vérificateur prend, pour chaque nom listé dans `h=`, l'instance la plus BASSE
du message — celle d'origine. Un tiers qui **préfixe** un second `From:` laisse
donc la signature valable, pendant que la plupart des clients affichent le
PREMIER.

Le message porte notre signature, s'aligne en DMARC sur notre domaine, et
s'affiche au nom de l'attaquant. C'est l'usurpation par `From:` multiple, connue
de longue date.

### POURQUOI CELA N'EXISTAIT PAS AVANT-HIER

Tant que ce serveur ne signait que **ses propres rapports** — qu'il compose
lui-même, avec un seul de chaque champ —, le cas ne pouvait pas se présenter.
Il est vivant depuis que le courrier des comptes est signé.

C'est le troisième défaut de cette série que la signature DKIM a réveillé plutôt
que créé : le `Return-Path:` qui fuyait vers le relais, le `From:` non vérifié, et
maintenant l'ajout de champs. Une fonction qui commence à s'exercer met en
lumière tout ce qui la bordait sans être éprouvé.

### LA PARADE ÉTAIT DÉJÀ ÉCRITE, ET INEMPLOYÉE

`hash_signed_headers` compte, pour chaque nom, combien de fois il a déjà été
demandé, et prend la suivante EN PARTANT DU BAS — en sautant celles qui manquent.
Nommer un champ deux fois scelle donc l'emplacement d'une seconde copie : elle
n'existe pas, la seconde demande porte sur du vide, et **l'ajouter casse la
signature**.

La fonction sert à la fois à signer et à vérifier : la symétrie est
structurelle, pas espérée. C'est ce qui rend le sur-scellement possible sans rien
ajouter au décodeur.

### TOUS, ET NON LE SEUL `from`

`from` est le vecteur d'usurpation. Mais un second `Subject:` change ce qu'on
lit, un second `Content-Type:` change comment on le lit, et un second `To:`
change qui l'on croit destinataire. La règle uniforme — **tout ce qu'on signe, on
le signe aussi contre l'ajout** — se tient sans décider cas par cas, et se garde
vraie sans effort.

### UN COMMENTAIRE QUI AFFIRMAIT LE CONTRAIRE

`CHAMPS_SIGNES` portait écrit qu'« un champ nommé mais absent fait échouer la
vérification chez le receveur ». C'était faux : §5.4.2 veut qu'un nom listé
qu'aucun champ ne porte se condense comme du VIDE, des deux côtés. La phrase
justifiait de ne nommer que ce qu'on écrit soi-même — un raisonnement qui ne
tenait plus dès lors qu'on signe le courrier d'autrui, et qui interdisait
justement la parade.

Encore une affirmation absolue, encore fausse, et encore trouvée en la vérifiant
plutôt qu'en la croyant.

### SEPT DOMAINES AUDITÉS SANS RIEN TROUVER

Cette tranche est sortie d'un audit qui, lui, n'a rien donné : application de
DMARC, symétrie de `h=` entre signature et vérification, affirmations du
démarrage, complétude du jeu de commandes IMAP4rev2, durabilité du magasin — deux
`fsync`, fichier puis répertoire —, verrou `flock` de la boîte POP3, et le chemin
sortant déjà épuisé par les trois tranches précédentes. Tout y était tenu.

**Le rendement d'un audit à blanc n'est pas nul** : il dit où ne plus chercher, et
c'est en vérifiant la dernière de ces sept affirmations que celle-ci est apparue.

## Un compte authentifié pouvait écrire au nom d'un autre — et on le signait

### LA TRANCHE PRÉCÉDENTE A RENDU CELLE-CI URGENTE

Le chemin SMTP ne vérifiait pas que le `From:` appartient au compte
authentifié. La porte HTTP, elle, le faisait depuis toujours —
`ecrit_bien_en_son_nom`, appelée d'un seul endroit : `api.rs`.

Tant que rien n'était signé, une usurpation partait NUE : un destinataire
attentif pouvait la voir. **Depuis que ce serveur signe ce qu'il émet, elle
partirait avec notre signature** et passerait DMARC. Nous authentifierions un
hameçonnage interne — un compte qui écrit `From: patron@example.com`, validé
cryptographiquement par le serveur de l'entreprise.

C'est la seule fois, dans cette série, où une tranche a **aggravé** un défaut
existant avant qu'on ne le voie. Le commit de la signature dit d'ailleurs « les
deux portes de soumission signent pareil » : elles signaient pareil, elles ne
vérifiaient pas pareil.

### LE BOOLÉEN OUVRE LA PORTE, LE NOM DIT CE QU'ON PEUT AFFIRMER

La session ne retenait qu'`authenticated: bool`. C'est assez pour décider si l'on
relaie ; ce n'est pas assez pour décider au nom de QUI. Le nom du compte est donc
retenu — dans un tampon borné, comme le reste — et remonte à la remise par une
méthode dédiée du trait `Delivery`, dont le défaut l'oublie : une remise qui ne
l'a pas vue ne saura affirmer aucune identité, ce qui ne peut que refuser
davantage.

### CE QU'ON REFUSE N'EST NI COMPLÉTÉ NI SIGNÉ

La vérification vient AVANT la complétion de RFC 6409 et avant la signature.
L'ordre n'est pas décoratif : ce qu'on refuse d'émettre n'a pas à être complété,
et surtout pas à être signé.

Le refus est DÉFINITIF — aucune reprise ne donnera au déposant le droit d'écrire
au nom d'un autre — et il vaut pour le message entier : il n'y a qu'un `From:`,
et il est faux ou il ne l'est pas.

### L'IDENTITÉ TOMBE AVEC LA TRANSACTION, ET AVEC LE CHIFFREMENT

Sur une même connexion, un `AUTH` puis un `RSET` ne doivent pas laisser le
message suivant partir au nom du compte du précédent. Et §4.2 de RFC 3207 veut
qu'une montée en chiffrement oublie TOUT ce qui précède : ce qu'un pair a dit en
clair a pu être dit par quelqu'un d'autre.

Les deux sont éprouvés, et le contrôle par mutation confirme que les essais
attrapent chacun des deux relâchements.

### UNE GARDE DEVENUE SECONDE COUCHE, ET GARDÉE POUR CELA

Le contrôle « on ne signe que pour un domaine dont on tient la zone » ne peut
plus se déclencher en production : un `From:` doit router vers le compte
authentifié, et le démarrage refuse déjà un compte dont l'adresse sort des
domaines annoncés. Il reste néanmoins, et deux essais l'atteignent par le
constructeur — parce que le jour où l'une des deux règles amont bougera, celle-ci
tiendra encore. Une seconde couche qu'on peut éprouver n'est pas une garde
inatteignable.

## Les devoirs de soumission : deux sur trois manquaient

### CE QUI ÉTAIT DÉJÀ TENU, ET CE QUI NE L'ÉTAIT PAS

RFC 6409 décrit ce qu'un serveur de soumission doit compléter dans un message
qu'un client lui confie. Le dépôt en tenait **un** :

| devoir | état avant |
|---|---|
| §8.6 — retirer `Bcc:` | **tenu**, sur le chemin HTTP |
| §8.1 — `Date:` s'il manque | absent |
| §8.3 — `Message-ID:` s'il manque | absent |

L'asymétrie du premier est justifiée et non une divergence : en HTTP les
destinataires sont DÉRIVÉS des en-têtes, donc laisser `Bcc:` révélerait la copie
cachée à tout le monde ; en SMTP ils viennent du `RCPT TO:`, et le client s'en
est chargé.

`Date:` est l'un des **deux seuls** champs que §3.6 de RFC 5322 rend
obligatoires, avec `From:`. Un message qui sort sans est malformé : les filtres
en aval le pénalisent lourdement, certains le refusent d'emblée — et le déposant
ne saura jamais pourquoi son message n'arrive pas. Sans `Message-ID:`, le fil de
discussion se casse chez le destinataire, la détection de doublons ne fonctionne
plus, et un rapport de non-remise ne se rattache à rien : c'est ce champ qu'un
rapport recopie pour dire DE QUEL message il parle.

### ON NE REGARDE QUE LA PRÉSENCE, JAMAIS LA VALEUR

Une `Date:` que le déposant a écrite de travers reste la sienne. §8.1 ne demande
que de combler une absence ; la corriger serait décider à sa place — la même
faute que d'écrire un diagnostic à la place d'un pair, corrigée deux tranches
plus tôt.

### LES CHAMPS VONT À LA FIN DU BLOC D'EN-TÊTE, PAS EN TÊTE

`Date:` et `Message-ID:` appartiennent à l'AUTEUR, pas au saut. Les poser en tête
mettrait deux champs qui ne sont pas de la trace au-dessus de notre `Received:`,
que §4.4 veut « at the beginning of the message content ».

`Message::header_block()` porte le CRLF du dernier champ et s'arrête AVANT la
ligne vide : la recomposition — bloc, nos champs, ligne vide, corps — est sans
ambiguïté. C'est une propriété qu'il fallait vérifier avant d'écrire, pas après.

### TROIS CARACTÈRES REFUSÉS DANS UN `Message-ID:`, DONT UN QUI N'EST PAS ÉVIDENT

`<` et `>` fermeraient le champ avant la fin. **Et `@`** : un de trop ferait deux
identifiants d'un seul champ, et un lecteur n'aurait aucun moyen de savoir lequel
désigne le message. Ces valeurs viennent de nous, et `ams-mime` ne croit pas son
appelant — c'est la règle qui a déjà attrapé deux injections dans ce dépôt.

### COMPLÉTER PUIS SIGNER, ET L'ESSAI QUI NE LE PROUVAIT PAS

`h=` nomme `date` et `message-id`. Signer AVANT de compléter laisserait un tiers
les ajouter en route sans casser la signature — ce que `h=` sert précisément à
empêcher.

**Le premier essai écrit pour cela ne prouvait rien.** Il comparait les positions
du champ de signature et de la `Date:` ; or la position est LA MÊME dans les deux
ordres, puisque la signature se pose toujours en tête et la complétion toujours à
la fin du bloc. Le contrôle par mutation l'a montré : en inversant les deux
appels, l'essai passait toujours.

Seule une vérification cryptographique distinguerait les deux, et la clé publique
Ed25519 qui correspond à celle des essais n'existe pas dans le dépôt. L'essai a
donc été réécrit pour ne prétendre que ce qu'il établit — les deux ont lieu, et
la signature est posée sur un message qui porte déjà les champs — et l'ordre est
tenu par CONSTRUCTION, à un seul endroit qui porte la raison. **Un essai qui
prétend prouver ce qu'il ne prouve pas est pire qu'un essai absent** : il fait
cesser de chercher.

### UN COMPTEUR DE PROCESSUS, ET NON D'INSTANCE

Une remise se construit par TRANSACTION : un compteur porté par elle repartirait
de zéro à chaque message, et deux messages de la même seconde partageraient leur
identifiant. Le compteur vit donc aussi longtemps que le processus, et les
nanosecondes le complètent pour que deux processus ne se rencontrent pas non
plus. Un essai dépose huit messages de suite et exige huit identifiants
distincts.

### UN COUPLAGE ACCIDENTEL, TROUVÉ PAR UN ESSAI QUI ÉCHOUAIT

Les domaines hébergés n'étaient renseignés que par `avec_dkim` : sans clé de
signature, la complétion ne trouvait aucun domaine à mettre à droite du
`Message-ID:` et ne faisait rien. Deux devoirs sans rapport liés par une seule
méthode. Ils ont chacun la leur désormais.

## Le serveur annonçait qu'il signait ce qu'il émet, et il ne le faisait pas

### LA LIGNE DE DÉMARRAGE ÉTAIT FAUSSE

Au démarrage, avec une clé configurée :

> `ce qui est ÉMIS est signé (DKIM, RFC 6376) — sélecteur « s1 », à publier sous
> « s1._domainkey.<domaine> »`

Seuls les **rapports** l'étaient — DMARC agrégés, TLSRPT. Le courrier des comptes
partait nu. `grep -rn "DkimSigner"` ne rendait que `reports.rs` et
`tlsreports.rs`.

Le commentaire posé juste au-dessus de cette ligne dit pourquoi elle existe :

> *ON DIT SI L'ON SIGNE. Un serveur qui n'annonce rien laisse croire qu'il
> signe : c'est ce que l'on attend d'un serveur de courrier, et le découvrir chez
> le destinataire coûte une réputation.*

**C'est exactement la faute commise, et contre son propre exploitant.** Il publie
la clé dans sa zone, lit cette ligne, et croit l'affaire réglée ; ce sont ses
utilisateurs qui échouent en DMARC dès que SPF ne suffit plus — un transfert, une
liste de diffusion — et personne ne le lui dit.

### CE QUI RENDAIT LE MANQUE INVISIBLE

Le signataire fonctionnait, était éprouvé, et couvert. Rien ne manquait dans
`ams-dkim` ni dans `DkimSigner`. **Ce qui manquait était un appel** — et un appel
absent ne laisse aucune trace : pas d'avertissement, pas de branche morte, pas de
région non couverte. La couverture était à 100 % avant comme après.

C'est la même famille que la porte que personne n'empruntait, une tranche plus
tôt : là, une défense gardait un chemin non branché ; ici, un outil attendait un
appelant. Dans les deux cas, la crate est irréprochable et le serveur ne fait pas
ce qu'il dit.

### ON NE SIGNE QUE POUR CE DONT ON TIENT LA ZONE

`d=` vient du domaine du `From:`, et la clé publique se publie sous
`<sélecteur>._domainkey.<domaine>`. Signer pour un domaine dont on ne tient pas
la zone produirait une signature qui échoue PARTOUT — et un échec DKIM se voit
dans les rapports DMARC **du domaine usurpé**. C'est pire que pas de signature du
tout : on dégraderait la réputation de quelqu'un d'autre.

La signature n'est donc posée que si le domaine du `From:` figure parmi les
domaines hébergés. Le contrôle par mutation montre ce qu'on évite : sans cette
règle, un `From: marie@ailleurs.test` ressortait avec `d=ailleurs.test`.

### LA LIGNE DE DÉMARRAGE NOMME MAINTENANT LES DOMAINES

« ce qui est émis » n'était pas vérifiable d'un coup d'œil ; la liste des
domaines l'est. Un exploitant qui lit `pour chacun de : example.com` sait
exactement ce qu'il doit publier, et voit tout de suite s'il en manque un.

### ET UNE RÉGRESSION DE LA TRANCHE PRÉCÉDENTE, CORRIGÉE ICI

Le `Return-Path:` ajouté la veille partait par `Delivery::append`, qui écrit **à
la fois** dans la boîte locale et dans le tampon sortant. §4.4 le réserve pourtant
au serveur de remise FINALE : un message relayé le portait de notre main, et le
saut suivant posait le sien au-dessus — deux en-têtes, dont le nôtre périmé.

Une méthode distincte, `append_final`, sépare désormais les deux, et son défaut
délègue à `append` — ce qui vaut pour une remise purement locale, le cas le plus
courant. La trace `Received:`, elle, va toujours aux deux : un relais doit poser
la sienne.

**La régression datait d'un commit.** Elle a été trouvée en préparant cette
tranche-ci, parce que celle-ci demandait de savoir exactement ce que le message
sortant porte. C'est un argument pour enchaîner les tranches sur un même chemin
plutôt que de sauter d'un bout à l'autre du serveur.

## §4.4 exige deux en-têtes, et ce serveur n'en écrivait qu'un

### CE QUI MANQUAIT, ET CE QUE LE COMMENTAIRE AFFIRMAIT

Le bloc de trace portait écrit : « **C'EST LE SEUL EN-TÊTE QUE LA NORME EXIGE
D'AJOUTER** ». C'était faux. §4.4 de RFC 5321 en demande deux, et le second
s'adresse au serveur de REMISE FINALE — ce que ce serveur est :

**La phrase figurait à TROIS endroits** — le bloc de la boucle, la méthode de la
session, et l'en-tête du module d'`ams-mime` —, et les deux premiers ont été
corrigés avant que le troisième ne soit vu. Une affirmation absolue recopiée est
une affirmation qu'on corrige à moitié : c'est en cherchant mécaniquement « le
seul », « toujours », « jamais » dans les commentaires qu'on a trouvé le
dernier.

> *When the delivery SMTP server makes the « final delivery » of a message, it
> inserts a return-path line at the beginning of the mail data. This use of
> return-path is required.*

`grep -rn "Return-Path"` sur les 34 crates ne rendait que deux choses : le
`Return-Path: <>` que NOS PROPRES rapports portent — donc la convention était
connue — et une entrée de la liste blanche des en-têtes recopiés dans un rapport
d'échec. Aucun message remis dans une boîte n'en recevait.

### CE QUE CELA COÛTAIT

**L'expéditeur d'ENVELOPPE était perdu à la remise.** `From:` ne le dit pas, et
cet écart est toute la base de SPF, de DMARC et du traitement des rebonds. Un
filtre, un répondeur d'absence ou un logiciel de liste n'avait plus aucun moyen
de le connaître.

**Un rebond entrant devenait indistinguable d'un message ordinaire.** §2 de
RFC 3834 veut qu'un répondeur automatique se taise devant `<>`. Nous écrivons
`Return-Path: <>` sur nos propres rapports pour cette raison exacte — et un
rapport reçu d'un tiers arrivait chez notre utilisateur sans cette marque.

### LE PIÈGE : `chemin_de_retour` NE DIT PAS LA MÊME CHOSE

La session gardait déjà un chemin de retour, et le réflexe était de s'en servir.
**Il aurait menti.** Ce tampon-là ne retient que ce à quoi un rapport pourrait
REVENIR : ni un chemin nul, ni un littéral d'adresse — un rebond ne peut
atteindre ni l'un ni l'autre. Le `Return-Path:`, lui, ne consigne pas où l'on
répondrait ; il consigne CE QUE LE PAIR A DIT.

Les confondre aurait écrit `<>` pour `jean@[192.0.2.1]`, c'est-à-dire « ceci est
un rapport, ne me réponds pas » sur un message ordinaire. Un mensonge silencieux,
et de ceux qui font TAIRE un répondeur. Un second tampon consigne donc le chemin
tel qu'il a été écrit, et un drapeau distingue `<>` de « aucun `MAIL FROM:` » —
les deux laissent le tampon vide, et un seul mérite un en-tête.

### UN `Return-Path:` FORGÉ PLUS BAS N'EST PAS RETIRÉ

C'est le même choix que pour un `Received:` forgé, et la même raison : la
frontière de confiance est « ce qui est au-dessus de ce que j'ai ajouté ». Le
nôtre s'écrivant EN TÊTE, une bibliothèque qui rend la première occurrence rend
la nôtre. Retirer un en-tête au fil de l'écoulement demanderait de réécrire le
bloc pendant que DKIM le condense, pour une menace que la position règle déjà.

C'est écrit ici plutôt que laissé implicite : une décision qu'on ne consigne pas
est une décision qu'on reprend par accident.

### UNE BORNE PLUS SERRÉE QU'ON NE LE CROYAIT

L'essai qui vérifie que le plus long chemin tient encore a d'abord été écrit avec
64 octets de partie locale (§4.5.3.1.1) et 255 de domaine (§4.5.3.1.2) : il a
échoué. **§4.5.3.1.3 borne le CHEMIN ENTIER à 256 octets**, chevrons compris —
donc 254 pour `locale@domaine`, et cette borne-là est plus serrée que la somme
des deux autres. C'est elle qui décide, et l'essai la nomme désormais.

La garde sur la place du tampon a été retirée en conséquence : `SENDER_MAX`
dépasse largement ce que la grammaire accepte, et une branche que rien n'atteint
n'est pas une garde.

## Le rapport disait ce que le pair n'avait pas dit

### ON JETAIT SA PAROLE, ET L'ON ÉCRIVAIT UNE PHRASE À SA PLACE

Quand un serveur distant refusait un message, sa réponse portait deux choses
utiles : un **état étendu** (RFC 3463, dès qu'il annonce `ENHANCEDSTATUSCODES`)
et un **texte** qui dit pourquoi. Les deux étaient perdus dès la session
cliente — `ClientOutcome::Rejected(Code)` ne gardait que le nombre.

La file composait alors `"{code} rejected by remote server"` et le posait dans
`Diagnostic-Code`, puis DEVINAIT l'état à partir du code seul. Pour un refus
`550 5.7.1 Message rejected: see https://exemple.fr/pourquoi`, le rapport rendu
au déposant disait :

| champ | ce qu'on écrivait | ce que le pair avait dit |
|---|---|---|
| `Status:` | `5.1.1` — « adresse de destination erronée » | `5.7.1` — refus de politique |
| `Diagnostic-Code:` | `550 rejected by remote server` | le motif, et l'URL qui l'explique |

On disait à l'utilisateur de corriger une adresse qui était **juste**, et l'on
détruisait la seule information exploitable.

**Ce n'était pas une omission discutable : c'était la documentation d'`ams-mime`
prise en défaut par son propre appelant.** Le champ `Failure::diagnostic` porte
écrit qu'il doit être « OMIS plutôt que rempli d'un texte inventé : un
diagnostic qu'on aurait écrit soi-même se lirait comme celui du pair ». C'est
exactement ce que la file faisait.

### LA DÉFENSE GARDAIT UNE PORTE QUE PERSONNE N'EMPRUNTAIT

`fuzz_ams_mime_bounce` existe depuis des tranches pour défendre le
`Diagnostic-Code` contre « le texte de refus d'un serveur qu'on n'a pas choisi ».
**Aucun texte de pair n'avait jamais franchi cette porte.** La cible éprouvait
une entrée hostile qui, en production, n'existait pas.

C'est une leçon en soi : une défense écrite pour un chemin qui n'est pas encore
branché est juste, et invérifiable. Elle sert enfin.

### CE QU'ON NE PEUT PAS RENDRE TOMBE ENTIER, ET N'EST PAS RAFISTOLÉ

`Reply::parse` laisse passer les octets HAUTS — des serveurs mettent des accents
dans leur bannière, et refuser une remise pour cela coûterait du courrier. Le
composeur de rapport, lui, n'écrit que de l'ASCII imprimable.

**Sans filtre, un pair qui refuse en français ferait échouer la composition
ENTIÈRE du rapport**, et le déposant n'apprendrait alors plus rien du tout.
Corriger l'octet reviendrait à faire passer notre réparation pour la parole du
pair. La ligne est donc écartée, entière ; si tout tombe, le champ est omis. Le
filtrage a lieu dans `ams-session`, sans entrée-sortie, donc couvert à 100 % — et
`write_bounce` vérifie quand même.

### UN ÉTAT QUI CONTREDIT SON CODE N'EST PAS UNE INFORMATION

§3.2 de RFC 3463 : un `550 4.x.x` ferait réessayer cinq jours durant ce qu'un
serveur a refusé pour de bon. `Status::agrees_with` existait déjà ; il fallait
seulement lire l'état pour pouvoir s'en servir. Un état qui ment est écarté, et
l'on retombe sur le code, qui est ce dont on est sûr.

De même, `5.7.1bis` n'est **pas** un état : §2 veut un espace ou la fin de ligne
derrière. Le lire quand même prêterait au pair un diagnostic qu'il n'a pas
écrit.

### NOTRE CONSTAT N'EST PAS SA PAROLE, ET LES DEUX ONT CHACUN LEUR PLACE

Le corollaire, trouvé en corrigeant le premier défaut : pour une panne de réseau
ou une péremption, **le pair n'a rien dit du tout**, et l'on écrivait pourtant
notre propre constat dans `Diagnostic-Code`. La même mauvaise attribution, dans
le cas le plus fréquent.

§2.3.6 de RFC 3464 veut là « le code rendu par le transport » : la parole du
pair, et rien d'autre. Notre constat a sa place — le texte LISIBLE du rapport,
qui est le nôtre et que personne ne prend pour autre chose. Un type nommé porte
désormais les deux séparément, parce qu'un quadruplet de chaînes ne dit pas
laquelle est laquelle.

## Trois composeurs pour une réponse, et le troisième avait divergé

### CE QU'ON CHERCHAIT, ET CE QU'ON A TROUVÉ

On cherchait pourquoi le port HTTP/3 n'était annoncé nulle part. On a trouvé que
la réponse servie sur ce port n'était pas la même que celle servie en HTTP/2.

`ams-session::http` compose les champs d'un tour, `ams-loop-tokio::http` ceux
d'une réponse HTTP/2, et `ams-loop-tokio::h3` ceux d'une réponse HTTP/3. Chacun
écrivait sa propre liste. **Celle d'HTTP/3 ne portait ni `cache-control:
no-store` (§5.2.2.5 de RFC 9111), ni `x-content-type-options: nosniff`, ni le
`www-authenticate` d'un 401 (§3 de RFC 6750).**

La même API, les mêmes données par compte, et deux niveaux de protection selon le
transport que le client avait choisi. Un intermédiaire pouvait garder une réponse
HTTP/3 et la servir au compte suivant ; un navigateur pouvait lire un JSON comme
du HTML ; un client honnête recevait un 401 sans savoir comment s'authentifier.

**Personne ne l'aurait vu en lisant l'un des trois** : chacun paraissait complet.
C'est la faiblesse propre à la duplication — elle ne se voit qu'en comparant, et
on ne compare pas ce qu'on lit séparément.

Un seul endroit dit désormais ce que toute réponse porte, et les trois le lisent.

### `Alt-Svc` : SERVIR N'EST PAS ÊTRE TROUVABLE

C'est le miroir des trois tranches précédentes. Elles annonçaient ce qu'elles ne
tenaient pas ; celle-ci tenait ce qu'elle n'annonçait pas.

§3.1 de RFC 9114 ne connaît que deux voies pour découvrir un point d'accès
HTTP/3 : `Alt-Svc` (RFC 7838), qui est le travail du serveur, et les
enregistrements DNS `HTTPS` de RFC 9460, qui sont celui de l'exploitant. Nous
n'assurions ni l'une ni l'autre — et le commentaire du champ `listenH3`, dans le
schéma de configuration, nommait pourtant `Alt-Svc` comme LE mécanisme de
découverte. Toute la pile HTTP/3, la plus grosse de ce dépôt, était du poids mort
pour un navigateur.

**Le port annoncé vient du socket LIÉ**, et non du texte de configuration :
`listenH3` peut dire `:0`, et le noyau choisit alors. C'est pourquoi le port UDP
se lie AVANT que la session ne se monte — l'ordre n'est pas décoratif.

Et l'alternative ne s'annonce que si elle existe, comme `DSN` ne s'annonce pas
sans file : un client qui essaie une alternative morte perd une connexion avant
de se rabattre.

### DEUX PIÈGES DE `zip`, DONT UN QUI PERDAIT UN CHAMP

`places.by_ref().zip(une_option)` **consomme une place même quand l'option est
vide** : `zip` tire d'abord du premier itérateur, puis découvre que le second est
épuisé, et ce qu'il a tiré est perdu. Le champ suivant tombe alors dans le trou.

C'est exactement ce qui est arrivé en écrivant cette tranche : `alt-svc` ne
sortait pas sur un 401, parce que le `www-authenticate` qui le précédait avait
mangé sa place. L'idiome était déjà là avant, et il ne marchait que par chance
d'ordonnancement. Un tableau littéral l'a remplacé.

### UN CHAMP ÉCRIT DEUX FOIS, ET LE COMPTE QUI LE VOIT

`www-authenticate` s'écrivait à deux endroits une fois les composeurs unifiés —
une fois comme champ de tout refus, une fois ajouté par le composeur d'un 401.
Un client qui en lit deux ne sait pas lequel croire.

La cible de fuzz compte désormais chaque nom de champ, et le contrôle par
mutation confirme qu'elle attrape le doublon en quelques secondes. C'est une
propriété qui ne coûte rien et qui vaut pour tout champ à venir.

### LA BORNE QUI PERDAIT EN SILENCE

`Reponse::avec_champ` jette ce qui dépasse `CHAMPS_MAX`, et son commentaire
disait « une réponse de ce serveur n'a jamais six champs ». Elle en a huit
maintenant. Un champ jeté ne se verrait que dans la réponse où il manque — c'est
la même famille de faute que la divergence elle-même.

La borne est donc dite à la compilation, du côté de l'appelant, plutôt que crue :
`const _: () = assert!(CHAMPS_MAX >= 2 + COMMUNS_MAX + 2);`.

## DSN (RFC 3461) : ce qu'un déposant demande du sort de son message

### ANNONCER `DSN` ENGAGE, ET C'EST POURQUOI IL NE S'ANNONCE PAS TOUJOURS

§4.2 est net : un serveur qui annonce l'extension DOIT émettre un rapport de
succès quand on lui en demande un. Émettre suppose la file — sans elle, ce
serveur ne remet rien à personne. `DSN` ne s'annonce donc que si `--queue-spool`
est réglé, comme `AUTH` ne s'annonce que sous chiffrement.

Sans file, `NOTIFY=SUCCESS` reçoit le `504` de la tranche précédente : le pair
sait à quoi s'en tenir, au lieu d'attendre un rapport qui ne viendrait jamais.

### `NEVER` EST LE PLUS DANGEREUX DES QUATRE, ET C'EST CONTRE-INTUITIF

Il ne demande rien : il demande qu'on se TAISE. Un serveur qui l'accepte sans
l'honorer laisse un expéditeur croire qu'il n'aura pas de rapport ; un serveur
qui l'honore sans le comprendre se tait quand il aurait dû parler. **Les deux
erreurs sont silencieuses**, ce qui est exactement ce qui les rend coûteuses.

§4.1 veut qu'il ne se combine avec aucun autre : « ne me dis rien, sauf en cas de
succès » n'est pas une demande cohérente, et l'accepter reviendrait à choisir
soi-même laquelle des deux moitiés honorer. Il est donc refusé.

Il vaut jusqu'au bout, péremption comprise : un `NEVER` oublié au deuxième essai
serait pire qu'un `NEVER` jamais lu.

### CE QU'UN DESTINATAIRE DEMANDE LUI EST PROPRE

`NOTIFY` et `ORCPT` sont PAR DESTINATAIRE (§4.1, §4.2) ; `RET` et `ENVID` sont
par message (§4.3, §4.4). Une seule valeur par transaction ferait honorer celle
du dernier `RCPT` pour tout le monde — et le premier destinataire, qui avait
demandé le silence, recevrait le rapport du dernier.

### LE FUZZ A TROUVÉ UNE INJECTION, À SA PREMIÈRE CAMPAGNE

`ENVID` et `ORCPT` sont encodés en **xtext** (§4) : de l'ASCII visible, où tout
le reste s'écrit `+XX` en hexadécimal. La première écriture décodait fidèlement
ces échappées — et `+0D+0A` décode en `CRLF`.

Ces valeurs ressortent dans un en-tête du rapport que NOUS composons —
`Original-Envelope-Id`, `Original-Recipient` — et que le client du déposant lira
comme un document officiel. Une fin de ligne y écrivait un champ entier à notre
place, sous notre nom. C'est la faille du `Diagnostic-Code` d'un serveur inconnu,
par une autre porte.

**Une échappée qui décode autre chose que de l'ASCII visible est refusée.** §4.4
l'exige d'ailleurs pour `ENVID` — la valeur décodée doit être imprimable — et
l'on est plus strict d'un cran, sans espace, parce que la file écrit ces valeurs
dans un fichier où l'espace sépare.

La cible a trouvé cela sur `a+B2b`, en quelques secondes, à la première campagne.

**ET UNE SECONDE FOIS, UN ÉTAGE PLUS HAUT.** Le composeur du rapport n'a pas à
croire son appelant : la session vérifie ces valeurs, mais `ams-mime` ne suppose
pas ce que son appelant a fait — c'est la même règle que pour le nom du `HELO`
dans le `Received:`. `write_bounce` refuse donc un `Original-Recipient` ou un
`Original-Envelope-Id` qui ne serait pas de l'ASCII visible, et la cible du
rapport de non-remise l'a rappelé dès que ces deux champs y sont entrés.

### L'ÉCART ASSUMÉ : `RET=FULL` NE REND QUE LES EN-TÊTES

§5.2.2 permet de ne rendre que les en-têtes plutôt que le message entier, et
c'est ce qu'on fait — `RET=FULL` est accepté, et n'est pas honoré à la lettre.

Un rapport qui recopie le message est un amplificateur : l'adresse de retour
n'est pas authentifiée, et renvoyer un mébioctet à qui n'a envoyé qu'une
enveloppe est exactement la rétrodiffusion que ce dépôt évite partout ailleurs.

### LE FICHIER DE FILE S'EST ÉTENDU SANS SE CASSER

Une adresse est de l'ASCII VISIBLE : elle ne porte jamais de tabulation. Ce qui
suit la première tabulation d'une ligne est donc, par construction, ce que cette
tranche a ajouté — et son absence vaut le défaut de §4.1. **Une enveloppe écrite
avant cette tranche se relit sans rien perdre.**

Un tableau de rapports trop court, lui, est un REFUS et non un silence : rendre
les destinataires sans leurs rapports ferait retomber chacun sur le défaut,
c'est-à-dire enverrait un rapport de non-remise à qui avait demandé le silence.

### LE RAPPORT DE SUCCÈS EST LE MÊME DOCUMENT

§2 de RFC 3464 n'en connaît qu'un : seuls le mot de `Action:` et le code d'état
distinguent un succès d'un échec. Deux composeurs pour un même format auraient
fini par écrire deux formats.

Il part AVANT toute décision de reprise : ceux qui sont remis le sont, quoi
qu'il advienne des autres. Attendre la fin de la file ferait dépendre un rapport
de succès de l'échec d'un voisin.

### `relayed` N'EST PAS `delivered`, ET LA NUANCE EST TOUT

Ce rapport disait `Action: delivered`. C'était faux. §2.3.3 de RFC 3464 réserve
ce mot au serveur de remise FINALE — celui qui dépose le message dans la boîte —
et ce serveur-ci n'est pas celui-là : il a **passé** le message au saut suivant,
qui peut encore le perdre.

Le déposant lisait donc « arrivé » là où il fallait lire « parti ». Ce n'est pas
une nuance de vocabulaire : c'est la différence entre une promesse qu'on peut
tenir et une promesse qu'on n'est pas en mesure de constater. Le mot est
désormais `relayed` (§6.2), et le rapport dit que le message a été transmis au
serveur responsable du domaine, non qu'il a été distribué.

### CE QUE LE DÉPOSANT A DEMANDÉ SUIT LE MESSAGE (§5.2.1)

Un serveur intermédiaire qui lit `NOTIFY=NEVER` et ne le transmet pas laisse le
saut suivant émettre le rapport que le déposant avait explicitement refusé —
**et c'est lui qui le lui aura permis.** La demande est donc passée au saut
suivant, aussi loin que des serveurs savent la lire.

Elle n'est passée QUE s'il annonce `DSN` : l'écrire à un serveur qui ne l'annonce
pas ferait refuser la transaction entière, et le message serait perdu pour une
demande facultative.

Et quand elle est passée, **nous nous taisons** : c'est lui qui rendra compte.
Deux rapports pour un même envoi laisseraient le déposant sans savoir lequel
croire, et le nôtre serait le moins informé des deux, puisque nous ne savons pas
ce qu'il adviendra ensuite. Un rapport de relais ne part donc que vers un pair
qui ne sait pas lire la demande — ce que §6.2 décrit exactement.

**Ne rien demander n'est pas une demande.** Un déposant qui n'a écrit ni `ENVID`,
ni `NOTIFY`, ni `ORCPT` n'a rien demandé ; lui inventer un `NOTIFY=FAILURE`
explicite dirait la même chose sur le fil, mais ferait croire au reste du code
qu'une demande a été transmise, donc qu'un rapport de relais est superflu. Or il
n'y en avait aucun à faire. La distinction ne se voit que là où elle compte :
dans ce qu'on décide de ne PAS émettre.

### LE `+` D'UNE ÉTIQUETTE AURAIT PERDU DES MESSAGES

La file garde `ENVID` et `ORCPT` **décodés** — c'est sous cette forme qu'ils
s'écrivent dans un rapport. Le fil, lui, veut du xtext. Les réécrire tels quels
au saut suivant aurait fait lire `marie+liste@x.test` comme l'échappée `+li`,
qui n'est pas de l'hexadécimal : le pair aurait refusé le `RCPT`, et le message
aurait été perdu.

Pour un `+`. C'est-à-dire pour l'adressage par étiquette, qui est partout.

`encode_xtext` referme donc l'aller-retour, et deux essais le prouvent là où
cela ne peut pas se compenser : un aller-retour sur tout l'ASCII visible, et un
échange BOUT À BOUT contre notre propre serveur, dont l'écrivain et le lecteur du
xtext ne partagent aucun code. Le second échoue bien si l'on retire l'encodage —
vérifié par mutation, plutôt que supposé.

**La borne du tampon de commande est structurelle, pas rattrapée.** Une valeur
faite de `=` triple en s'échappant ; `CLIENT_COMMAND_MAX` couvre ce pire cas, et
une assertion `const` le dit à la compilation. Dimensionner sur la valeur décodée
aurait laissé une commande refusée faute de place — c'est-à-dire un message perdu
pour une valeur que le déposant choisit.

Deux listes de longueurs différentes sont enfin un REFUS, et non un manque
silencieux : les derniers `RCPT` partiraient sans le `NOTIFY=NEVER` qu'on leur
avait écrit. C'est le même défaut que celui trouvé dans l'enveloppe une tranche
plus tôt, à l'autre bout du même chemin.

### `NOTIFY=DELAY` ÉTAIT ACCEPTÉ, ANALYSÉ, PUIS JETÉ

Le quatrième mot-clé de §4.1 traversait le décodeur — `Notify::on_delay()`
existait, et il était juste — puis s'arrêtait là. Le rapport que la file écrit
dans l'enveloppe ne portait que `never` et `on_success` ; `DELAY` se perdait à
l'écriture, sans erreur, sans trace, et sans qu'aucun essai ne le remarque.

Le pair, lui, recevait un `250`. Il avait donc toutes les raisons de croire qu'on
le préviendrait — c'est le même silence à double détente que `NOTIFY=NEVER`, et
il est aussi coûteux : ni le déposant ni nous n'aurions appris que la promesse
n'était pas tenue.

C'est la troisième fois de suite que la question « ce serveur fait-il ce qu'il
annonce ? » rend NON. Elle vaut mieux qu'une liste de fonctions à ajouter.

### PRÉVENIR N'EST PAS RENONCER

§4.5.4.1 de RFC 5321 recommande d'avertir l'expéditeur au bout de quelques
heures, tout en continuant d'essayer pendant des jours. Les deux durées n'ont
donc aucune raison d'être liées, et le seuil est un quatrième réglage plutôt
qu'une fraction de la péremption : le rapport entre les deux dépend de ce qu'un
exploitant veut annoncer, pas d'un nombre qu'on aurait choisi à sa place.

Un fichier de configuration écrit avant ce champ garde les quatre heures de
§4.5.4.1 — zéro prend le défaut, champ par champ, comme les trois autres.

### L'AVIS PART UNE FOIS, ET C'EST LA PROPRIÉTÉ QUI COMPTE

Un pair en panne une journée fait des dizaines de reprises. Un avis à chacune
serait une bombe dirigée vers un chemin de retour que **personne n'a
authentifié** — c'est-à-dire exactement la rétrodiffusion que ce dépôt évite
partout ailleurs.

La trace de l'avis émis est donc écrite dans l'enveloppe, seule chose qui
survive à un redémarrage, par la même extension à tabulations que la tranche
précédente. L'essai qui le vérifie repasse APRÈS le seuil comme le premier
passage : ce qui distingue les deux n'est donc pas l'heure, c'est le fichier. Un
contrôle par mutation le confirme — retirer la garde fait bien apparaître deux
avis là où l'essai en attend un.

**L'ordre entre l'émission et la réécriture est le seul qui perde peu.** Émettre
puis écrire risque un avis envoyé deux fois si la machine s'arrête entre les
deux ; écrire puis émettre risque un avis JAMAIS envoyé. Un doublon est une
gêne ; un avis perdu est la promesse de §4.1 rompue, sans que personne
l'apprenne.

### `delayed` PORTE SON ÉCHÉANCE, ET C'EST LE TYPE QUI L'EXIGE

§2.3.9 de RFC 3464 ne veut `Will-Retry-Until` que pour un retard : ailleurs, le
champ dirait qu'on réessaiera un message dont on a fini de s'occuper. L'échéance
vit donc DANS la variante `Action::Delayed`, ce qui rend la combinaison fautive
inexprimable — plutôt qu'une garde qu'il faudrait écrire, lire, et se rappeler.

Et l'avis dit la VRAIE raison du dernier ajournement : `Issue::Ajourne` porte
désormais son statut et son diagnostic, comme le refus définitif le faisait déjà.
Un code inventé vaudrait moins que pas d'avis du tout, parce qu'on le croirait.

Le sujet, le texte et le mot d'`Action:` disent tous les trois la même chose, qui
est « pas encore » : un expéditeur qui lirait « Undelivered » cesserait
d'attendre et renverrait par un autre chemin — donc deux fois le même courrier.

### UN CRLF LITTÉRAL DANS UN LITTÉRAL RUST N'EST PAS UN CRLF

Le texte de l'avis a d'abord été écrit avec de vraies fins de ligne CR-LF dans le
FICHIER SOURCE, et non avec les échappées `\r\n`. Rust normalise un CRLF littéral
en LF, et le composeur — qui a raison — refuse un `LF` isolé : l'avis n'était pas
composé, et le seul signe en était la ligne « AVIS DE RETARD PERDU » sur la
sortie d'erreur.

C'est le genre de faute qu'aucune relecture n'attrape, parce que le source a
l'air juste. Ce qui l'a trouvée est l'essai bout-à-bout, qui compose le document
pour de vrai plutôt que d'en vérifier les morceaux.

## Les paramètres ESMTP : ce qu'on annonce, on le tient

### `SIZE` ÉTAIT ANNONCÉ, ET JAMAIS LU

La session écartait les paramètres d'un `MAIL FROM:` — le motif disait
littéralement `{ reverse_path, .. }`. Trois conséquences, dont deux comptent.

**`SIZE` (RFC 1870) était annoncé à chaque `EHLO` et ignoré.** §6.2 veut qu'un
serveur qui l'offre refuse par `552` une taille au-delà de sa borne. Ce serveur
lisait donc le message jusqu'à ce que SA PROPRE borne se déclenche — de la bande
passante, du disque et du temps dépensés pour un courrier déjà condamné, que le
pair avait eu l'honnêteté d'annoncer.

C'est la règle que ce dépôt s'applique partout ailleurs, prise en défaut : on
n'annonce que ce qu'on tient.

### UN PARAMÈTRE ACCEPTÉ EN SILENCE EST UNE PROMESSE QU'ON N'A PAS FAITE

§4.1.1.11 de RFC 5321 veut qu'un paramètre inconnu soit refusé. Le laisser passer
n'est pas de la tolérance : c'est laisser le pair croire qu'on a compris.

`NOTIFY=NEVER` (RFC 3461) en est l'exemple qui coûte. Un expéditeur qui le pose
demande qu'aucun rapport de non-remise ne lui revienne — pour une liste de
diffusion, pour un envoi en masse. Accepté en silence, il croit avoir obtenu ce
silence ; il recevra les rapports quand même, et n'aura aucun moyen de
comprendre pourquoi. Un `504` franc lui dit la vérité tout de suite.

Ce serveur ne sert donc AUCUN paramètre de `RCPT`, et le dit.

### CE QU'ON COMPREND, ET POURQUOI

- **`SIZE=n`** : vérifié contre la borne du message, avant d'avoir lu un octet.
  Une taille illisible n'est pas une petite taille, et un débordement de `u64`
  est un refus et non une troncature — une taille tronquée passerait la
  vérification.
- **`BODY=8BITMIME` et `BODY=7BIT`** (RFC 6152), et **`8BITMIME` est désormais
  annoncé**. Il ne coûte rien : la phase de données ne touche à aucun octet, elle
  refuse un `CR` ou un `LF` isolé et laisse passer le reste tel quel. Ce serveur
  était DÉJÀ propre sur huit bits et ne le disait pas — les pairs recodaient en
  quoted-printable ce qu'on aurait pris tel quel.
- **`AUTH=`** (RFC 4954 §5) : accepté **sans qu'on s'y fie**. C'est l'identité que
  le pair prétend avoir authentifiée en amont, et rien ne l'atteste ; §5 veut
  qu'un serveur qui annonce `AUTH` l'accepte, et lui laisse le droit de ne pas la
  croire. Ce serveur ne la croit pas.

### LE TRI A LIEU AVANT D'OUVRIR LA TRANSACTION

Refuser après l'avoir ouverte laisserait une transaction entamée que le pair
croirait close — et le `RCPT` suivant s'y rattacherait.

## `ENHANCEDSTATUSCODES` : un état que la machine sait trier

### LE CODE À TROIS CHIFFRES NE DIT PAS ASSEZ

Un `550` peut être une boîte inconnue ou un refus de politique. Ce sont deux
choses différentes — l'une se corrige en changeant d'adresse, l'autre non — et
c'est précisément pour les distinguer que RFC 3463 existe. Sans cet état, un
lecteur automatique trie sur le TEXTE, c'est-à-dire sur une phrase en anglais que
chaque serveur écrit autrement.

Ce serveur en écrivait trois, à la main, dans le texte de ses réponses SPF et
DMARC. Les trente autres n'en avaient pas.

### UNE TABLE, ET UNE SEULE

Un même refus doit rendre le même état partout. Le composer sur place, aux
cinquante-cinq endroits qui répondent, aurait fini par donner deux états au même
sens — et les trois réponses qui en portaient déjà un le montraient : elles
l'écrivaient dans leur texte, hors de toute table, et personne n'aurait vu si
elles avaient divergé.

`statut_de` est donc le seul endroit qui décide, et les trois réponses de SPF et
de DMARC y sont passées comme les autres.

### CE QUI N'EST PAS NOMMÉ PREND LE SUJET « INDÉFINI »

`x.0.0` veut dire « autre, ou indéfini » (§3.3) : ce n'est pas un défaut
silencieux, c'est la réponse juste quand on n'a rien de plus précis à dire.

**LA CLASSE, ELLE, N'EST JAMAIS DEVINÉE.** Elle vient du code à trois chiffres,
et un état qui la contredirait est écarté : un `550 4.x.x` ferait réessayer un
pair qu'on refuse définitivement, et un `250 5.x.x` n'a aucun sens. C'est §3.2,
et c'est vérifié — par un essai, et par la cible de fuzz sur chaque réponse.

### LES `3xx` N'EN PORTENT PAS, ET C'EST STRUCTUREL

`334` et `354` sont des invitations à continuer, pas des verdicts, et RFC 3463
ne définit aucune classe `3`. [`Status::new`] la refuse : l'oubli est impossible
plutôt qu'improbable. La bannière non plus n'en porte pas — elle précède l'`EHLO`
donc la négociation, et n'est la réponse à rien.

### ON LES ÉCRIT MÊME POUR UN `HELO`

§4 lie l'extension à l'`EHLO`. Un code étendu est pourtant un PRÉFIXE DE TEXTE :
qui ne le comprend pas le lit comme le début du message, ce que §4 prévoit
lui-même. Deux formes de réponse selon le salut, ce serait deux vocabulaires de
sortie — et deux vocabulaires finissent par diverger, ce que la cible de fuzz
existe précisément pour empêcher.

### CE QUE LA CIBLE DE FUZZ A RÉVÉLÉ EN CHEMIN

Sa liste du vocabulaire clos était périmée **de trois tranches** : ni `CHUNKING`,
ni `PIPELINING`, ni les réponses de `BDAT`, ni celles de la garde anti-boucle.
Rien ne le disait, parce que le fuzz ne composait pas d'`EHLO` valable assez
souvent pour tomber dessus en vingt secondes.

Les graines nommées écrites deux tranches plus tôt en portent un — et la faute
est sortie au premier tour. Une graine qui dit ce qu'elle vise n'est pas une
commodité.

## `Received:` : le seul en-tête que la norme oblige à ajouter

### IL MANQUAIT, ET C'EST CELUI-LÀ QUI MANQUAIT

Ce serveur écrivait `Received-SPF` (RFC 7208 §9.1) et `Authentication-Results`
(RFC 8601) — deux en-têtes que personne n'oblige — et pas `Received:`, dont §4.4
de RFC 5321 dit qu'un serveur qui accepte un message **DOIT** le poser.

Ce n'est pas une formalité. Sans lui, le chemin d'un message est intraçable —
c'est la première chose qu'on regarde quand un courrier n'arrive pas —, la
boucle de §6.3 ne se détecte plus, et un filtre en aval se méfie d'un message
qui ne porte aucune trace.

Il vient AVANT les deux autres : un lecteur remonte un chemin de haut en bas, la
trace la plus récente d'abord, et c'est celle-ci qui date le saut.

### PAS DE CLAUSE `for`, JAMAIS

§4.4 la permet, et ce serveur ne l'écrit pas. Elle mettrait une adresse de
destinataire dans un en-tête qui voyage avec le message : sur une transaction à
plusieurs destinataires, chaque copie révélerait à son lecteur qu'il y en avait
d'autres, et lesquels. La norme s'en méfie elle-même — « a single FOR clause » au
plus — et ne jamais l'écrire évite d'avoir à s'en souvenir.

### LE MOT DE `with` DIT CE QUI S'EST PASSÉ (RFC 3848)

`SMTP` pour un `HELO`, `ESMTP` pour un `EHLO`, puis le `S` et le `A` quand le
saut était chiffré puis authentifié. C'est ce qu'on veut savoir en relisant le
chemin d'un message suspect, et ce serveur le sait sans rien deviner.

**Il n'y a pas d'`ESMTPA`**, que RFC 3848 prévoit pourtant — authentifié mais en
clair. Cette session refuse `AUTH` hors chiffrement (C6) : la variante serait une
branche que rien ne pourrait construire, donc un trou de couverture permanent.

### CE QUI VIENT DU PAIR EST VÉRIFIÉ UNE SECONDE FOIS

Le nom du `HELO` est ce que le pair a bien voulu dire. Un `CRLF` glissé dedans
écrirait un en-tête entier sous notre nom, **au-dessus de tous les autres**. La
grammaire SMTP l'a déjà validé ; le composeur le revérifie, parce que c'est LUI
qui écrit, et qu'une vérification faite ailleurs est une vérification qu'on ne
voit pas en lisant l'endroit qui en dépend.

### LA BOUCLE SE DÉTECTE EN COMPTANT (§6.3)

Deux serveurs mal réglés qui se renvoient un message le multiplient à chaque
tour, et chaque saut est licite. §6.3 donne la seule méthode qui marche sans
mémoire partagée : compter les `Received:`, et refuser au-delà d'un seuil large.
Trente, comme Postfix et Sendmail — la valeur exacte n'a jamais compté pour
personne ; ce qui compte est qu'il y en ait une.

**LE REFUS EST DÉFINITIF** (554). Réessayer ne fera pas disparaître les trente
sauts déjà écrits, et un `4xx` ferait tourner la boucle plus longtemps — c'est-
à-dire exactement ce qu'on cherche à arrêter.

Le compte se fait AU FIL DE L'EAU, dans la session, et non sur le bloc d'en-têtes
rassemblé : celui-ci n'existe que si DKIM ou DMARC sont réglés, et une garde de
sûreté qui ne s'appliquerait qu'aux serveurs qui vérifient les signatures n'est
pas une garde, c'est une option. Le compteur ne retient qu'une position dans une
ligne — **rien ne croît avec le message** (C3) — et le fuzz du découpage montre
que deux lectures d'un même flux donnent le même compte.

Ce qui est dans le CORPS ne compte pas : sans cela, un pair ferait refuser
n'importe quel message en écrivant trente lignes dans son texte.

## L'injection par `STARTTLS`, et pourquoi on REFUSE plutôt que de jeter

### LE DÉFAUT, EN UNE PHRASE

Un pair envoie `STARTTLS` **et la commande suivante dans le même segment**. Le
serveur répond, conduit la poignée de main, et trouve encore dans son tampon des
octets arrivés EN CLAIR. S'il les sert, il exécute sous chiffrement ce que
n'importe qui a pu écrire sur le fil : c'est la faille de RFC 3207 §4.2, celle
qui a frappé plusieurs MTA en 2011 puis de nouveau en 2021.

Le pipelining la rend banale plutôt qu'exotique : un client qui groupe ses
commandes envoie exactement cette forme-là.

### TROIS BOUCLES, TROIS RÉPONSES DIFFÉRENTES — CE QUI EST LA VRAIE FAUTE

SMTP refusait déjà la connexion par un `421`, en comptant une trame invalide.
**POP3 servait la commande injectée** : rien ne vidait son tampon, et l'essai le
montre. IMAP la jetait en silence, ce que §6.2.1 demande.

Trois écritures d'une même règle de sûreté, dont une fausse — et personne ne
pouvait le voir, parce qu'il n'y avait rien à quoi les comparer. C'est le même
défaut que les tableaux qui dérivent, appliqué à du code qui protège.

### ON REFUSE, ET LE GARDE L'APPREND

Jeter suffirait à fermer la faille. Refuser dit davantage : un client qui groupe
par-dessus la montée en chiffrement est fautif dans les trois protocoles —
RFC 2920 §3.1, RFC 2595 §4 et RFC 9051 §6.2.1 l'interdisent chacun —, et le
laisser continuer ferait passer une attaque en cours pour un client bavard.

Le garde compte donc une trame invalide, et le résumé de la connexion le dit
(`Outcome::Injected` en SMTP, `injected` en POP3 et en IMAP). Un exploitant qui
lit ses compteurs voit la tentative ; avec un rejet silencieux, il n'aurait rien
vu.

### ET LA TENTATIVE SE COMPTE, PARCE QU'UN COMPTE QUE PERSONNE NE LIT N'EXISTE PAS

Refuser ne suffisait pas encore. Le garde comptait une trame invalide — ce qui
noie l'injection parmi les lignes mal formées —, et l'issue de la connexion
s'en allait avec la tâche qui la portait : `server.rs` n'agrégeait que les
verdicts DKIM et DMARC. Un exploitant ne pouvait donc pas savoir qu'on essayait
cela chez lui.

Les trois boucles rassemblent maintenant leurs tentatives dans un compteur
partagé, comme les verdicts de signature, et le binaire les dit à l'arrêt. **Zéro
ne s'écrit pas** : un journal qui répète « rien » à chaque arrêt est un journal
qu'on cesse de lire, et c'est alors la ligne qui compte qu'on manque.

C'est la règle que ce dépôt s'était déjà donnée pour SPF et pour DKIM, appliquée
là où elle vaut le plus : une tentative d'injection le mérite plus qu'un verdict
de signature.

### `PIPELINING` PEUT ALORS S'ANNONCER

La boucle prend UNE LIGNE À LA FOIS dans son tampon : un lot arrivé en un seul
segment était déjà servi commande par commande, dans l'ordre. Ce qui manquait
était l'annonce — et un service qu'on rend sans le dire est un service que
personne n'emploie, donc que rien n'éprouve.

L'essai envoie une transaction ENTIÈRE en une seule écriture, message compris, et
vérifie qu'il revient une réponse par commande, dans l'ordre, et que le message
est remis.

## `BDAT` : la même porte, fermée autrement

### CHERCHER UNE FIN, C'EST DÉCIDER OÙ COUPER

La contrebande SMTP de 2023 ne tient pas à un débordement : elle tient à ce que
deux serveurs ne coupent pas le même flux au même endroit. `DATA` cherche
`<CRLF>.<CRLF>` ; chercher, c'est décider, et deux lecteurs qui décident
différemment se contredisent.

`BDAT` (RFC 3030 §2) ne cherche rien. Le pair ANNONCE combien d'octets suivent,
en chiffres décimaux sur la ligne de commande, et le morceau fait exactement ce
nombre d'octets. Il n'y a pas de délimiteur, donc pas de délimiteur à fabriquer,
et **pas de point à échapper** : un `.` en début de ligne est un point.

Ce qui remplace la recherche du délimiteur est une propriété de comptage : **on
ne lit ni un octet de plus, ni un de moins**. Un de plus, et le début de la
commande suivante est avalé comme du message ; un de moins, et la queue du
message est servie comme des commandes — c'est-à-dire un `MAIL FROM` que le pair
aura écrit lui-même. L'essai d'intégration met littéralement `RSET` et
`MAIL FROM:` DANS un morceau, et vérifie qu'aucun n'est servi.

### LE `CR` ET LE `LF` ISOLÉS RESTENT REFUSÉS, ET CE N'EST PAS POUR NOUS

C'est la décision qui coûte quelque chose, et elle mérite d'être écrite. `BDAT`
existe en partie pour transporter des octets quelconques ; refuser un `LF` nu lui
ôte cet usage. On le refuse quand même.

La raison n'est pas la fin de CE message — elle est comptée, et rien ne peut la
confondre. C'est celle du PROCHAIN SAUT. Ce qu'on dépose ici repart un jour par
la file de réémission, vers un voisin qui, lui, lit `<CRLF>.<CRLF>`. Un `LF` nu
accepté ici et réémis là-bas y ouvrirait la faille qu'on vient de fermer chez
nous : nous aurions blanchi la contrebande au lieu de la commettre, et la victime
ne verrait pas la différence.

**Une seule règle pour les deux phases**, donc, et un message stocké qui n'a
qu'une seule façon de finir ses lignes.

### UN `CRLF` PEUT ÊTRE COUPÉ EN DEUX PAR UNE FRONTIÈRE DE MORCEAU

`BDAT 4` puis `BDAT 4 LAST` peuvent livrer `abc\r` puis `\ndef`. L'état de
lecture vit donc dans le récepteur, qui traverse toute la transaction, et non
dans le morceau — l'inverse refuserait un message parfaitement légal.

Et un message qui se termine sur un `CR` pendant est refusé : plus rien ne
viendra le suivre.

### CE QUI PRÉCÈDE L'OCTET FAUTIF EST RENDU — TROUVÉ PAR LE FUZZ

La première écriture refusait le morceau ENTIER dès qu'un octet clochait. Le fuzz
l'a fait tomber sur trois octets, `T\nr` : lu d'un seul tenant, le récepteur ne
rendait rien ; lu octet par octet, il rendait `T`. Le nombre d'octets comptés
dépendait donc du découpage TCP, c'est-à-dire du réseau.

Un message refusé n'est jamais remis, si bien que la différence n'était pas
exploitable — mais `received_octets` est observable, et une valeur qui dépend de
la segmentation est une valeur sur laquelle on ne peut pas raisonner. Le
récepteur rend maintenant le préfixe valable, puis refuse à l'appel suivant :
même flux, même compte.

### ET LA RÉPONSE NE PART QU'APRÈS LES OCTETS

`DATA` répond `354` puis lit. `BDAT` lit d'abord et répond ensuite, parce qu'il
n'y a rien à annoncer — la taille est déjà connue des deux côtés. Le tour de la
session est donc MUET, comme celui qui diffère un verdict SPF.

**Une faute n'arrête pas la lecture**, elle arrête le message : les octets sont
annoncés, donc ils arrivent, et cesser de lire laisserait leur queue passer pour
des commandes. La session retient le refus et l'appelant continue d'avaler.

### `BDAT` ET `DATA` SE DISPUTENT LE MÊME MESSAGE

Celui qui a commencé le finit ; l'autre reçoit `503`. C'est une faute de
SÉQUENCE, et non de syntaxe — le pair n'a rien à corriger dans son texte, et lui
répondre `500` l'enverrait chercher au mauvais endroit.

`CHUNKING` est annoncé à l'`EHLO`, toujours, et sans réglage : un service qu'on
sert sans l'annoncer est un service que personne n'emploie, donc que rien
n'éprouve. Il ne dépend pas du chiffrement — `BDAT` ne porte aucun secret, et ce
serveur reçoit du courrier en clair de toute façon.

## Le littéral d'adresse : ce qu'on recopie, on doit l'avoir compris

### UNE FORME N'EST PAS UNE ADRESSE

`check_address_literal` ne vérifiait d'IPv6 que la FORME : le préfixe `IPv6:`,
puis des chiffres hexadécimaux, des deux-points et des points. Passaient donc
`[IPv6:2001:db8:::1]`, `[IPv6::::]`, `[IPv6:1:2:3:4:5:6:7:8:9]` — et
`[IPv6:192.0.2.1]`, une IPv4 qu'il aurait suffi de préfixer.

Ce n'est pas une négligence sans conséquence. Un littéral est ce qu'un pair écrit
dans son `EHLO` quand il n'a pas de nom, **avant toute authentification**, et il
finit recopié dans l'en-tête `Received:` que nous composons. Ce qu'on n'a pas
compris y est écrit tel quel — et le prochain lecteur, lui, le comprendra :
journal, filtre, liste d'accès. Deux lecteurs qui tirent deux adresses
différentes des mêmes octets, c'est exactement ce que le zéro de tête d'IPv4
exploite depuis vingt ans, et c'est pourquoi celui-là était déjà refusé.

### LA GRAMMAIRE, ET LA SEULE RÈGLE QUI LA TIENT

Huit groupes de un à quatre chiffres hexadécimaux. Deux choses peuvent les
remplacer : un `::`, **une fois au plus**, qui vaut autant de groupes de zéros
qu'il en manque ; et une adresse IPv4 en queue, qui vaut les deux derniers.

Deux `::` seraient ambigus — `1::2::3` ne désigne pas une adresse mais
plusieurs — et c'est la seule raison pour laquelle il n'y en a qu'un.

La queue IPv4 est vérifiée par LE MÊME CODE que `[192.0.2.1]`. Deux règles pour
une même notation finiraient par ne plus dire la même chose, et l'une des deux
accepterait le zéro de tête que l'autre refuse — soit exactement la divergence
qu'on cherche à fermer, réintroduite par la porte de service.

### UN ÉCART ASSUMÉ AVEC RFC 5321 §4.1.3

Son ABNF `IPv6-comp` limite à six groupes autour du `::`, ce qui l'oblige à
représenter au moins DEUX groupes de zéros : `1:2:3:4:5:6:7::` y serait interdit.
RFC 4291 §2.2 l'autorise, toute pile IP le lit, et le refuser vaudrait un `501` à
un pair dont l'adresse est parfaitement valable — sans qu'il puisse deviner
pourquoi.

Contrairement au zéro de tête, **un `::` ne se lit pas de deux façons** : le
nombre de groupes manquants est déterminé par ce qui l'entoure. L'écart ne
rouvre donc aucune divergence entre lecteurs, et c'est le seul critère qui
compte ici.

La zone de RFC 6874 (`fe80::1%25eth0`), elle, est refusée : elle ne veut rien
dire hors de la machine qui l'écrit, et la recopier dans un `Received:` y
mettrait le nom d'une interface d'ailleurs.

### ET C'EST ÉPROUVÉ CONTRE UNE AUTRE IMPLÉMENTATION

`fuzz_ams_smtp_literal` confronte chaque verdict à celui de `core::net` — deux
moitiés qui ne partagent aucun code, mises face à face. Un désaccord, quel qu'il
soit, fait échouer la cible : c'est la seule façon de savoir qu'on ne lit pas une
adresse autrement que le reste du monde, plutôt que de l'espérer.

Quinze millions d'exécutions à la première campagne, sans un seul désaccord.

## HTTP : h2 et h3, et pas HTTP/1.1

Décidé le 2026-08-30, et c'est une décision au sens de C6.

**LE CADRAGE D'HTTP/1.1 EST TEXTUEL, ET SA LONGUEUR SE DÉDUIT DE DEUX CHAMPS QUI
PEUVENT SE CONTREDIRE** — `Content-Length` et `Transfer-Encoding`. Toute la
famille des attaques par contrebande de requête vit dans cette contradiction, et
dans les désaccords d'analyse entre deux implémentations qui se relaient : l'une
lit une requête là où l'autre en lit deux, et la seconde n'a été envoyée par
personne.

HTTP/2 (RFC 9113) et HTTP/3 (RFC 9114) n'ont pas ce défaut. La longueur d'un
cadre est un nombre, écrit une fois ; `Transfer-Encoding` y est **interdit**
(§8.2.2) ; les noms de champs sont en minuscules, sans quoi la requête est mal
formée ; et un `CR` ou un `LF` dans une valeur la rend mal formée aussi. C'est le
même raisonnement, mot pour mot, que celui qui a fermé la contrebande SMTP dans
ce dépôt : **un octet de structure ne se transporte pas dans de la donnée**.

**LA CONSÉQUENCE EST RÉELLE ET SE DIT** : un client qui ne parle que HTTP/1.1 ne
pourra pas joindre ce serveur. La négociation passe par ALPN, donc explicitement,
et un client qui n'offre ni `h2` ni `h3` est refusé avant la première requête
plutôt qu'après. Certaines bibliothèques répandues — `requests` en Python, par
exemple — ne parlent aujourd'hui que HTTP/1.1 ; le choix des clients de l'API
REST devra en tenir compte, et c'est une question à trancher au moment de
définir cette API, pas avant.

### La sémantique ne s'écrit qu'une fois

`ams-proto-http` ne cadre RIEN, et c'est tout son objet. h2 et h3 ne partagent
aucun octet de cadrage, et leurs compressions d'en-têtes elles-mêmes diffèrent —
HPACK d'un côté, QPACK de l'autre. Ce qu'ils partagent, c'est le SENS : une
méthode, une cible, des champs, un code d'état, et les règles qui disent quelle
liste de champs est recevable. **Les écrire deux fois, c'est se donner deux
occasions de les écrire différemment** — et une différence entre les deux
versions du même serveur est exactement ce qu'un attaquant cherche.

### Ce que la grammaire refuse, et pourquoi chacun

- **`CONNECT`** demande un tunnel : c'est la méthode d'un mandataire, et ce
  serveur n'en est pas un. Sa forme est d'ailleurs à part — ni `:scheme` ni
  `:path` —, si bien que l'accepter ouvrirait un second jeu de règles pour une
  fonction qu'on ne rend pas. Le `CONNECT` étendu de RFC 8441, qui porte
  WebSocket, tombe par la même porte.
- **`TRACE`** renvoie la requête telle que reçue, en-têtes compris : c'est un
  miroir à jetons et à cookies.
- **Un nom de champ en majuscules** est mal formé, PAS corrigé. Le normaliser
  laisserait passer deux écritures du même nom là où un intermédiaire n'en
  accepte qu'une.
- **Une espace au bord d'une valeur** : c'est ainsi que s'écrivait le repliement
  d'en-tête d'HTTP/1.1, qu'un intermédiaire reconstituerait.
- **Un pseudo-en-tête après un champ ordinaire**, un pseudo-en-tête répété, un
  pseudo-en-tête inventé. Un intermédiaire qui ignorerait un nom inconnu et un
  serveur qui l'honorerait ne verraient pas la même requête.
- **`:authority` et `host` qui se contredisent** : deux autorités, c'est deux
  serveurs d'origine possibles — la contrebande, déplacée dans le nom d'hôte.
- **Deux `content-length` qui se contredisent** ; deux qui s'accordent sont
  licites, et le restent.

### Le cadrage : on ignore l'inconnu, on refuse le faux

`ams-proto-h2` porte les neuf octets de §4 et les réglages de §6.5.2. La règle
qui gouverne tout le module tient en une phrase, et elle se paie quand on
l'oublie dans un sens comme dans l'autre :

**Un cadre d'un type inconnu s'IGNORE** (§4.1), et un réglage d'un identifiant
inconnu aussi (§6.5.2). C'est ce qui permet aux extensions d'exister sans casser
les serveurs déployés — un serveur qui refuserait ce qu'il ne connaît pas serait
le maillon par lequel toute évolution devient impossible.

**Mais un `SETTINGS_MAX_FRAME_SIZE` à quarante-deux se REFUSE.** On sait ce qu'il
veut dire, et ce qu'il dit est hors de la plage que la RFC définit. Ignorer le
faux ferait tourner une connexion sur un réglage qu'on n'a pas retenu.

La borne de longueur, elle, s'applique à TOUS les types, inconnus compris : ce
qu'on ignore, il faut quand même le sauter, donc le retenir ou le lire. C'est la
seule borne qui protège la mémoire.

**LE BIT RÉSERVÉ EST IGNORÉ À LA LECTURE ET ÉCRIT À ZÉRO** (§4.1). Le refuser
casserait une extension future qui s'en servirait.

**LE REMPLISSAGE NON NUL EST REFUSÉ**, et c'est un choix : §6.1 dit qu'un
récepteur « MAY » le traiter comme une faute. Des octets qu'un pair choisit et
qu'on ne regarde pas sont un canal caché, et C7 tranche en faveur de la sécurité.

`PRIORITY` se lit et ne fait rien : §5.3.2 l'a déprécié. Le refuser casserait des
clients qui l'envoient toujours ; l'honorer demanderait de construire l'arbre de
priorités que la RFC a retiré, et dont la complexité a produit sa part de failles.
`PUSH_PROMISE` est refusé — §8.4 l'a déprécié, un client n'a jamais eu le droit
d'en envoyer, et ce serveur annonce `SETTINGS_ENABLE_PUSH` à zéro.

### HPACK : la table vient de la RFC, pas de la mémoire

Deux cent cinquante-sept codes de Huffman recopiés à la main, c'est deux cent
cinquante-sept occasions de se tromper d'un bit — et une erreur y est invisible :
elle décode un caractère pour un autre, sur une entrée précise, chez un client
précis. Les tables ont donc été **extraites du texte de la RFC**, et deux
propriétés vérifiées avant d'être écrites : le code est PRÉFIXE, et il est
CANONIQUE.

La seconde permet de décoder sans table de correspondance géante : par longueur
croissante, on compare le code accumulé au premier code de cette longueur. Une
table plate de 2^30 entrées serait plus rapide ; elle serait aussi impossible à
couvrir et à relire. C7 tranche.

**AUCUNE GARDE DE LONGUEUR DANS LE DÉCODEUR**, et c'est démontré plutôt que
supposé : la table est COMPLÈTE à trente bits — aucun nœud interne n'y subsiste —,
donc tout chemin de trente bits aboutit à un symbole. Un test le prouve. Écrire
un `if bits >= 30 { refuser }` aurait été une garde qu'aucune entrée ne peut
emprunter. Et si la table changeait, le contrôle de remplissage refuserait quand
même : le filet est là, il est simplement ailleurs.

**LE REMPLISSAGE EST FAIT DES BITS DE TÊTE DU CODE D'`EOS`**, et le code le dit
ainsi plutôt que « des uns ». Les deux formulations donnent le même octet ; seule
la seconde dit pourquoi.

### Un défaut écrit, puis trouvé par son propre test

Le décodeur d'entier HPACK accumulait les octets de continuation avec
`checked_shl`. **`checked_shl` ne rend `None` que si le DÉCALAGE dépasse la
largeur du type** : `127u32.checked_shl(28)` rend `Some`, et jette silencieusement
les bits qui débordent. La suite `ff ff ff ff ff 7f` se lisait donc comme la
valeur 255.

Un multiplicateur, lui, déborde AVANT — et c'est ce débordement-là qui refuse
l'entier. Il rend du même coup inutile la borne sur le NOMBRE d'octets de
continuation, qu'il atteint toujours le premier : une garde de moins, et c'est
la mesure de couverture qui l'a montrée inatteignable.

La leçon générale se range à côté de celle du `saturating_sub` de 2026-08-28 :
**les fonctions `checked_*` ne vérifient que ce que leur nom dit**, et `shl`
vérifie le décalage, pas la valeur.

### Les tables HPACK, et ce que le décompresseur ne fait PAS

La table statique est extraite de la RFC comme celle de Huffman : soixante et
une entrées dont l'index est un NOMBRE QUE LE PAIR ENVOIE. Se tromper d'une
ligne, c'est décoder `:method` là où le client a écrit `:path`, et router une
requête vers autre chose que ce qu'elle demandait.

**LA TABLE DYNAMIQUE EST L'ÉTAT PARTAGÉ D'UNE CONNEXION**, et trois conséquences
en découlent, chacune écrite dans le code :

1. **Une désynchronisation ne se rattrape pas.** Si l'encodeur et le décodeur
   cessent d'être d'accord sur le contenu de la table, tous les en-têtes suivants
   se lisent de travers, et rien ne le signale. C'est pourquoi une faute HPACK
   tue la connexion, jamais un seul flux.
2. **Insérer DÉCALE les index.** Un décodeur qui insère là où l'encodeur n'a pas
   inséré lira tout le reste avec un cran d'écart.
3. **La taille est bornée par CE QU'ON A ANNONCÉ**, pas par ce que le pair
   demande. `SETTINGS_HEADER_TABLE_SIZE` est notre chiffre ; une mise à jour qui
   le dépasse est une faute, et non une requête à honorer.

Une entrée plus grosse que la table la VIDE et n'entre pas (§4.4) : ce n'est pas
une faute, et un décodeur qui refuserait se désynchroniserait d'un encodeur qui,
lui, a vidé. Une mise à jour de taille doit venir AU DÉBUT d'un bloc (§4.2) ; la
tolérer ailleurs laisserait un encodeur changer la taille au milieu.

L'arène des octets est LINÉAIRE, et se recompacte quand la place manque en
queue : un anneau couperait un nom en deux au bord, et un nom coupé ne se compare
pas. La compaction est rare, et C7 préfère son coût à une lecture en deux
morceaux qu'il faudrait traiter partout.

**« JAMAIS INDEXÉ » N'EST PAS « SANS INDEXATION »** (§7.1.3). Le premier dit
qu'un intermédiaire ne doit JAMAIS mettre le champ dans sa table, même en
ré-encodant — c'est ce qu'un client pose sur un jeton d'autorisation, pour qu'il
ne finisse pas dans un état partagé où une attaque par compression pourrait le
deviner. Le second dit seulement « moi je ne l'indexe pas ». Les deux
représentations partagent leurs trois premiers bits, et **l'ordre de
reconnaissance est donc une règle** : tester le plus court motif d'abord
trahirait une promesse qu'on n'a pas faite mais qu'on relaie.

**LE DÉCOMPRESSEUR NE JUGE PAS LES CHAMPS.** Il rend des paires ; ce qui décide
qu'une LISTE est recevable vit dans `ams-proto-http`, et n'est écrit qu'une fois
pour h2 et h3. Cette frontière a été confirmée par le fuzz : une propriété
écrite à l'envers — « un nom décodé est un nom » — a été démentie en trois
secondes par un nom d'un seul octet nul. Le fuzz avait raison ; la propriété
éprouve maintenant la JOINTURE des deux étages, ce qui est la chose utile.

### Une fenêtre de contrôle de flux peut être NÉGATIVE

C'est le piège de ce module, et il n'est pas rare de le manquer. §6.9.2 : quand
`SETTINGS_INITIAL_WINDOW_SIZE` change, toutes les fenêtres de flux OUVERTS sont
ajustées de la différence. Si le pair réduit la fenêtre initiale alors qu'il a
déjà envoyé des données, l'ajustement rend la fenêtre négative — et la RFC le dit
en toutes lettres.

**Une fenêtre stockée dans un `u32` ne peut pas être négative.** Elle passerait
par zéro en soustrayant, ou déborderait par le haut ; dans les deux cas le pair
pourrait envoyer des données qu'on aurait dû refuser. La fenêtre est donc signée,
et sur soixante-quatre bits pour que l'arithmétique intermédiaire ne déborde
jamais.

Deux fenêtres, et il faut les deux : chaque `DATA` consomme celle de son FLUX
**et** celle de la CONNEXION (§5.2.1). N'en vérifier qu'une laisse un pair ouvrir
cent flux et envoyer cent fois la fenêtre — c'est la mémoire du serveur qu'il
choisit.

On refuse AVANT de consommer, jamais après : un récepteur qui soustrairait
d'abord aurait déjà accepté les octets, et sa fenêtre dirait le contraire de ce
qu'il a fait.

### Les flux : deux mots d'état pour deux milliards de numéros

§5.1.1 : un client ouvre des flux IMPAIRS, et chaque numéro doit être
STRICTEMENT supérieur à tous les précédents. Ce n'est pas de l'hygiène — un
numéro réemployé désignerait deux requêtes au même moment, et la réponse de l'une
pourrait partir vers l'autre.

La même section dit qu'ouvrir un flux **ferme implicitement** tous les flux
oisifs de numéro inférieur, et c'est ce qui permet de ne RIEN retenir des flux
fermés : au-delà du plus grand numéro reçu, un flux est oisif ; en deçà et hors
de la table, il est fermé. Deux mots d'état suffisent là où il faudrait sinon
retenir tout ce qu'un pair a ouvert — c'est-à-dire ce qu'il choisit.

**Les états « réservés » de §5.1 n'existent pas ici** : ils ne servent qu'à la
poussée serveur, que §8.4 a dépréciée et que ce serveur n'émet pas. Les porter
serait écrire deux états qu'aucune transition ne peut atteindre.

`REFUSED_STREAM` est une PROMESSE (§8.7) : un client peut réémettre sans risque
ce qui l'a reçu. Le rendre pour un flux qu'on a commencé à traiter ferait
exécuter deux fois ce qui ne devait l'être qu'une — c'est pourquoi il est rendu
au refus d'ouverture, et là seulement.

Un `RST_STREAM` sur un flux déjà fermé n'est PAS une faute : il a pu croiser
notre réponse sur le fil.

### Deux défauts trouvés par le fuzz, dans la même méthode

`Streams::set_initial_window` en portait deux, et le fuzz les a trouvés en
quelques secondes :

1. **Elle acceptait une taille au-delà de 2^31-1**, que §6.5.2 refuse. La lecture
   des `SETTINGS` l'appliquait déjà — mais cette méthode est PUBLIQUE, et un
   appelant qui l'oublierait fabriquait des fenêtres de quatre gibioctets. C'est
   le même raisonnement que « le magasin ne doit pas se fier à la session » :
   une vérification faite ailleurs est une vérification qu'on ne voit pas en
   lisant l'endroit qui en dépend.
2. **Elle appliquait à moitié.** Elle ajustait les fenêtres au fil d'une boucle
   et s'arrêtait à la première qui débordait, laissant la moitié déplacées et
   l'autre non — un état que ni nous ni le pair ne saurions décrire, et qui
   ferait diverger les deux comptes pour de bon. Elle vérifie maintenant TOUT
   avant d'appliquer QUOI QUE CE SOIT.

`Window::new` borne désormais elle aussi : **une structure qui garantit son
invariant vaut mieux qu'une qui le suppose**.

### Le flot de `CONTINUATION` : une borne que la RFC ne donne pas

Un bloc d'en-têtes peut s'étaler sur autant de cadres qu'on veut. Un `HEADERS`
sans `END_HEADERS`, puis des `CONTINUATION` — **et rien dans la RFC ne borne leur
nombre.** Un pair envoie donc un `HEADERS` puis des `CONTINUATION` sans fin,
chacun d'un octet, et un serveur qui accumule sans compter s'arrête quand sa
mémoire s'arrête.

C'est la faille dite « CONTINUATION flood », qui a touché la plupart des
implémentations en 2024. Ce n'est pas une erreur de code : c'est une borne que la
RFC ne donne pas et que chacun devait poser.

**ON EN POSE DEUX**, parce qu'aucune ne suffit seule : mille cadres d'un octet
passent sous une borne de taille, et un seul cadre de seize mébioctets passe sous
une borne de nombre.

§4.3 exige par ailleurs que les cadres d'un bloc se suivent **sans aucun autre
cadre entre eux, sur aucun flux**. Ce n'est pas une commodité : la table HPACK
est mise à jour dans l'ordre du bloc, et laisser un cadre s'intercaler rendrait
cet ordre dépendant de l'entrelacement — donc non reproductible.

### L'encodeur n'indexe JAMAIS, et c'est une décision

HPACK permet d'insérer dans une table dynamique pour que le champ suivant coûte
un octet. §7.1 de RFC 7541 décrit ce que cela ouvre : quand un attaquant peut
faire émettre par le serveur des en-têtes de son choix À CÔTÉ d'un secret, la
TAILLE du bloc comprimé lui dit si sa devinette coïncide. C'est CRIME et BREACH,
transposées à HPACK. La RFC recommande de ne pas indexer les champs sensibles —
ce qui suppose de savoir lesquels le sont.

**On renverse la question** : rien n'est indexé, donc rien ne fuit, et il n'y a
pas de liste de champs sensibles à tenir à jour. Le coût est quelques dizaines
d'octets par réponse ; C7 dit que la sécurité prime, et il n'y a même pas
d'arbitrage difficile ici. La table STATIQUE, elle, sert : elle est publique,
identique pour tous, et ne porte aucun secret — `:status 200` s'écrit en un
octet.

Corollaire : notre table dynamique d'émission reste vide, il n'y a rien à
évincer, et **un encodeur sans état ne peut pas se désynchroniser**.

### Un troisième défaut trouvé par le fuzz

Le décodeur HPACK coupait le tampon de l'appelant en DEUX PARTS ÉGALES, une pour
le nom et une pour la valeur. Un nom long avec une valeur vide échouait donc sur
un tampon pourtant suffisant, et l'appelant devait fournir deux fois le plus long
des deux au lieu de leur somme. Le nom et la valeur s'écrivent maintenant l'un
après l'autre dans le même tampon, et la coupure se fait à la longueur du nom.

Ce n'était pas une faille — c'était une interface qui mentait sur ce qu'elle
demandait, et le fuzz l'a trouvée en quelques secondes parce que la propriété
« ce qu'on écrit se relit » ne tenait pas.

### La bombe de décompression a sa propre borne

HPACK et QPACK compriment : mille champs identiques tiennent en quelques octets
sur le fil et en plusieurs mébioctets une fois décomprimés. **Aucune borne PAR
CHAMP ne l'arrête** — seule celle du TOTAL le fait. Elle se compte comme §6.5.2
de RFC 9113 : nom, valeur, plus trente-deux octets par champ. Ces trente-deux-là
ne sont pas sur le fil ; ils représentent ce qu'une entrée coûte à retenir, et
les omettre ferait passer pour gratuits dix mille champs vides.

Elle s'applique AVANT tout examen du champ : le coût d'un champ ne dépend pas de
sa validité, et une bombe faite de champs invalides passerait sinon entre les
gouttes.

`SETTINGS_MAX_HEADER_LIST_SIZE` d'HTTP/2 existe, et ne remplace pas cette
borne : c'est un RENSEIGNEMENT donné au pair, que rien n'oblige à respecter. Un
serveur qui n'aurait que ce réglage pour se protéger n'aurait rien du tout.

## La sonde qui fabriquait la panne qu'elle mesurait

`crates/ams-server/tests/chiffrement.rs` échouait environ une fois sur
vingt-cinq, toujours de la même façon : `Connection reset by peer`, **zéro octet
lu**, sur une connexion ouverte quelques microsecondes plus tôt. Le défaut a
tenu plusieurs semaines parce que le symptôme accusait le serveur, et qu'une
première tentative de correction — faire lire la bannière à la sonde — avait
remplacé un échec sur vingt-cinq par deux blocages sur vingt-cinq, et fut
annulée.

L'instrumentation a tranché. Au moment de l'échec, l'enfant était **vivant**, il
**écoutait** (`ss` le montrait en `LISTEN` sur son port), et il avait écrit ses
onze lignes de démarrage. Le serveur n'y était donc pour rien.

La panne venait de la fonction qui attendait le démarrage. Elle ouvrait une
connexion d'essai et la fermait aussitôt, sans rien lire :

1. le serveur accepte la sonde et lui écrit sa bannière ;
2. la sonde est déjà fermée : son noyau répond un `RST` ;
3. **un `RST` détruit la socket cliente sans passer par `TIME-WAIT`** — le port
   éphémère redevient libre sur-le-champ, au lieu des soixante secondes
   habituelles ;
4. le `connect` suivant peut reprendre ce port, donc le MÊME quadruplet, alors
   que le serveur n'a pas encore effacé l'ancienne connexion de sa table ;
5. le `SYN` tombe sur une connexion que le serveur croit établie, et la nouvelle
   connexion meurt sans qu'un octet ne l'ait traversée.

Sous charge — huit tests en parallèle sur quatre cœurs, plus `openssl` — la
fenêtre entre 4 et 5 s'élargit avec l'ordonnancement, et c'est là que le test
tombait. C'est aussi pourquoi il ne tombait JAMAIS lancé seul : quarante
exécutions isolées, aucune faute.

### Ce qu'on en retient

**Une sonde qui parle le protocole modifie ce qu'elle mesure.** Celle-ci
consommait une place de connexion, nourrissait le compteur du garde anti-flooding
(C8), et laissait derrière elle une connexion réinitialisée. Aucune de ces trois
choses n'était voulue, et la troisième cassait le test.

Le serveur ANNONCE son écoute sur son erreur standard, juste après le `bind` :
c'est cela qu'on attend maintenant, et l'attente ne touche plus au réseau. Rien
n'est perdu à ne plus sonder — entre le `bind` et le premier `accept`, le noyau
met les connexions en file, et un client n'y voit aucune différence.

### Et le journal se lit sans tuer

L'ancien code tuait le serveur pour lire son erreur standard, parce que
`read_to_string` sur le tuyau d'un enfant vivant n'atteint jamais la fin de
fichier. Rapporter l'état d'un serveur exigeait donc de le détruire d'abord —
et l'attente du démarrage, elle, ne pouvait rien lire du tout.

Un fil recopie maintenant ce tuyau dans un tampon partagé. Le journal est
lisible à tout instant sans jamais bloquer, le démarrage s'y adosse, l'échec
porte l'état RÉEL du serveur, et le tuyau ne se remplit plus au point d'arrêter
l'enfant qui écrit dedans.

## L'étage deux d'HTTP/2 : ce qu'une connexion ne peut pas devenir

Les cadres, les réglages, les flux et HPACK savaient chacun une chose. La
machine de connexion les noue : un cadre entre, l'état bouge, une réponse
s'écrit dans un tampon que l'appelant fournit, un événement remonte. Elle ne
lit ni n'écrit rien elle-même (C1).

### Le préambule est dans le type, pas dans une garde

Une connexion ne s'obtient qu'en lisant le préambule : `Handshake::open` rend
une `Connection`, ou rien. Il n'existe donc aucun état « connexion dont le
préambule n'est pas encore lu », et pas davantage la garde qui l'aurait vérifié
à chaque cadre.

C'est la même règle qu'ailleurs dans ce dépôt, et elle a encore servi ici :
**une garde inatteignable n'est pas une garde, c'est une affirmation non
vérifiée.** Le compte des régions couvertes la trouve à chaque fois, parce
qu'une branche qu'aucune entrée n'emprunte ne s'exécute jamais.

Quatre autres ont été retirées de la même façon en écrivant cet étage :

- `Settings::write` écrivait dans un tampon intermédiaire de la BONNE TAILLE,
  ce qui rendait son échec impossible — et il fallait quand même vérifier la
  place du tampon de sortie. Elle écrit maintenant directement dans celui-ci :
  une seule vérification, sur le seul tampon qui puisse manquer.
- `Streams::end_remote` rendait `STREAM_CLOSED` sur un flux qui avait déjà fini.
  Or tout `END_STREAM` est précédé de ce qui rend déjà cette faute — `consume`
  pour un `DATA`, `open` pour un `HEADERS`. Elle ne rend plus rien.
- La recharge de fenêtre AJOUTAIT un crédit qu'elle venait de calculer à partir
  de cette même fenêtre : le débordement était arithmétiquement impossible. Elle
  REMPLIT désormais, ce qui ne peut pas échouer. `Streams::credit` a disparu
  avec elle — personne ne crédite notre fenêtre de réception, c'est nous qui
  l'ouvrons.
- Les règles de taille et de flux de §4 étaient écrites deux fois : dans
  `FrameHeader::check`, et à nouveau dans chaque traitement de cadre. Deux
  vérités pour une règle. La machine appelle `check` en tête, et ne les redit
  plus.

### Deux inondations qu'aucune fenêtre n'arrête

Le contrôle de flux borne les DONNÉES. Il ne borne rien d'autre, et deux
familles de cadres passent donc à côté.

**Les cadres de service** — `PING`, `SETTINGS`, `PRIORITY`, `WINDOW_UPDATE`, les
types inconnus — coûtent un traitement, parfois une réponse, et ne font
progresser aucun flux. Un compteur les compte, et un `DATA` ou un bloc
d'en-têtes complet le remet à zéro : une connexion qui travaille ne l'approche
jamais.

**Les flux annulés** sont l'autre inondation, et **ce n'est pas la même borne**.
`HEADERS` puis `RST_STREAM`, aussitôt, sans relâche : le compteur de flux
simultanés ne les voit jamais, puisqu'ils sont fermés avant d'être comptés, et
le serveur travaille pour rien. C'est *Rapid Reset* (CVE-2023-44487), qui a mis
à genoux la moitié du web en octobre 2023.

Les compter avec les cadres de service ne servirait à RIEN : chaque `HEADERS`
est un progrès, et remettrait à zéro le compteur que le `RST_STREAM` suivant
vient d'incrémenter. Il faut donc un second compte, et **ce n'est pas un
compteur mais un budget** : chaque annulation en dépense un, chaque réponse
menée à son terme en rend un. Un client qui annule ce qu'il n'attend plus reste
sous la borne aussi longtemps qu'il consomme aussi ce qu'il demande ; un client
qui n'annule que pour faire travailler la remplit sans jamais la vider.

C'est aussi la couture avec l'étage qui émettra : `Connection::response_sent`
n'a pas d'autre raison d'exister.

### Un flux refusé se décode quand même

La table dynamique HPACK est **commune à toute la connexion**, et se met à jour
dans l'ordre des blocs. Sauter le décodage d'un bloc parce que son flux est
refusé décalerait la table pour tous les blocs suivants : le pair et nous ne
lirions plus les mêmes en-têtes, sans qu'un seul cadre soit fautif.

Un flux refusé — trop de flux de front, remorques, flux déjà fermé — remonte
donc son bloc à décoder, accompagné de la raison du refus, et son `RST_STREAM`
part avec. L'appelant décode, puis jette.

### Les remorques ne sont pas servies, et c'est une décision

§8.1 permet un second `HEADERS` en fin de message. Rien ne s'en sert pour une
REQUÊTE — gRPC les emploie dans l'autre sens — et les servir ferait passer un
second jeu d'en-têtes par toute la pile, après que la requête a été jugée sur
le premier. C7 tranche : ce qui n'apporte rien et ouvre un chemin de plus ne se
sert pas. Le flux est annulé, et lui seul.

### Deux fenêtres par flux, et elles ne se ressemblent pas

§5.2.1 en donne une par sens. Celle de réception dit ce que le pair peut encore
nous envoyer : c'est nous qui l'ouvrons, lui qui la consomme. Celle d'émission
dit ce que nous pouvons encore lui envoyer : c'est lui qui l'ouvre, nous qui la
consommons. N'en tenir qu'une reviendrait à croire son propre compte pour celui
du pair.

La conséquence la plus facile à manquer est dans §6.9.2 : quand le pair change
sa `SETTINGS_INITIAL_WINDOW_SIZE`, ce sont NOS fenêtres d'ÉMISSION qui bougent,
pas celles de réception. Les confondre ferait bouger les fenêtres du mauvais
côté, et les deux comptes divergeraient sans qu'un seul cadre soit fautif.

Et la fenêtre de la CONNEXION, elle, ne suit pas ce réglage du tout (§6.9.2) :
elle part de la valeur de §6.9.1, et seul un `WINDOW_UPDATE` la change. Lui
appliquer le réglage compterait deux crédits pour un.

### La recharge, et le crédit nul

Recharger à chaque cadre ferait un `WINDOW_UPDATE` par `DATA` — autant de cadres
que de données. Attendre l'épuisement complet arrêterait l'émission entre le
moment où la fenêtre se ferme et celui où notre crédit arrive. On recharge donc
à la moitié.

Une fenêtre annoncée à zéro est licite, et mènerait tout droit à fabriquer un
`WINDOW_UPDATE` de zéro — que §6.9 refuse. Le crédit se calcule donc avant de
décider d'écrire, et un crédit nul n'écrit rien.

## L'étage qui répond, et le quatrième état des flux

### Le demi-fermé qui manquait

Un serveur qui refuse une requête n'attend pas d'en avoir lu le corps : il
répond `413`, et le client peut encore être en train d'envoyer. Le flux n'est
pas fermé pour autant — ce qui arrive après compte toujours dans les fenêtres,
et l'oublier ferait diverger notre contrôle de flux de celui du pair.

`half-closed (local)` de §5.1 porte donc son poids : c'est le seul état où l'on
accepte encore des données sur un flux dont on n'écrira plus rien. Les deux
moitiés d'une fermeture sont symétriques, et **c'est la seconde qui rend la
place** — un flux dont les deux côtés ont dit leur dernier mot ne compte plus
dans les flux simultanés de §5.1.2.

Les deux états réservés de §5.1, en revanche, restent absents : ils ne servent
qu'à la poussée serveur, que §8.4 a dépréciée et que ce serveur n'émet pas. Les
porter serait écrire deux états qu'aucune transition ne peut atteindre.

### Une tête de réponse tient dans un cadre, ou elle ne part pas

§6.10 permettrait de l'étaler sur des `CONTINUATION`. On ne le fait pas. Le pair
annonce au moins seize kibioctets de charge (§6.5.2), une tête de réponse qui
n'y tient pas n'existe pas dans un service qui va bien, et **n'émettre jamais de
`CONTINUATION` nous retire de la liste de ceux qui peuvent en inonder un
autre** : on refuse cette inondation à la réception, il serait étrange de se
réserver le droit de la produire.

### Ce qu'on refuse de recevoir, on refuse de l'écrire

§8.2.2 interdit les champs propres à la connexion, et §8.3 réserve le `:` aux
pseudo-en-têtes. Un serveur qui vérifie ces règles à la RÉCEPTION mais pas à
l'ÉMISSION laisse l'intermédiaire suivant recevoir ce qu'il vient de refuser —
et `transfer-encoding` est justement la moitié de la contradiction dont vit la
contrebande de requête.

La faute est donc `INTERNAL_ERROR` : c'est notre code qui a proposé le champ,
pas le pair.

### Trois bornes pour un corps, et c'est la plus petite qui décide

La taille de cadre que le pair accepte, sa fenêtre de connexion, sa fenêtre de
flux — plus la place du tampon qu'on nous donne. En oublier une, c'est écrire un
cadre que le pair traitera comme une faute de contrôle de flux, et il aura
raison.

Écrire zéro octet n'est pas une faute : c'est une fenêtre fermée, et l'appelant
attend le `WINDOW_UPDATE`. Un cadre vide ne s'écrit que pour dire la fin.

### `take` plutôt que `consume`, et pourquoi ce n'est pas un relâchement

`Window::consume` sert à la RÉCEPTION : le pair a déjà envoyé, dépasser la
fenêtre est sa faute, et il faut le dire. À l'ÉMISSION il n'y a pas de faute
possible — on choisit combien envoyer, et jamais plus que ce qui est ouvert. Une
méthode qui rendrait une faute là la rendrait pour un appel que personne ne peut
écrire.

`Window::take` prend au plus ce qui est ouvert et rend ce qu'elle a pris. Elle
ne peut pas rendre une fenêtre négative, et elle ne fabrique pas de garde
inatteignable. `Streams::consume_send` a disparu au profit de `take_send` pour
la même raison.

C'est la sixième garde inatteignable retirée sur cet étage. Le compte des
régions couvertes les trouve toutes, et **c'est là son intérêt principal** :
bien plus que de prouver que les tests passent partout, il montre les endroits
où le code prétend se défendre contre ce qui ne peut pas arriver.

## La jointure : d'un bloc décodé à une requête

`Event::Head` désigne un bloc dans l'accumulateur ; `Connection::read_head` en
fait une `RequestHead`. C'est trois lignes de code et deux décisions.

### Une interface ne se juge pas sur ce qu'elle promet

Le décodeur HPACK rendait un champ qui EMPRUNTE le tampon fourni. L'appelant ne
pouvait donc décoder qu'UN champ par tampon : le second appel voulait le
réemprunter, et l'emprunt du premier n'était pas fini — il vivait dans le champ
qu'on venait de garder.

Le décodeur était ainsi inutilisable pour ce à quoi il sert, et **cela ne s'est
vu qu'en écrivant l'appelant**. Ni les tests ni le fuzz ne l'avaient montré : les
uns décodaient un champ à la fois avec un tampon neuf, l'autre recopiait chaque
paire avant de passer à la suivante. Tous deux contournaient le défaut sans le
nommer.

Il rend maintenant aussi CE QU'IL N'A PAS EMPLOYÉ, et tout un bloc se décode
dans un seul tampon.

### Deux familles de fautes, et elles ne se punissent pas pareil

Une faute de COMPRESSION condamne la connexion : la table est partagée, et un
décodeur qui s'est trompé une fois ne saura plus rien lire. Une liste bien
décomprimée mais qui ne fait pas une requête — un pseudo-en-tête manquant, deux
autorités qui se contredisent — ne condamne que son FLUX (§8.1.1).

Les confondre coûterait cher dans les deux sens. Fermer la connexion sur une
requête malformée, c'est offrir à un client maladroit d'emporter les requêtes
des autres. Ne fermer que le flux sur une faute HPACK, c'est continuer à lire
une table dont on ne sait plus rien.

## QUIC : ce qui change, et pourquoi cela nous regarde

QUIC n'est pas « TCP sur UDP ». Trois choses le distinguent, et toutes trois
déplacent du travail vers nos crates.

**Le cadrage n'a qu'une source.** Toute longueur est un entier de §16, écrit une
fois, borné à soixante-deux bits. Il n'y a pas de second champ qui pourrait dire
autre chose — donc pas de contrebande de requête, non parce que le protocole est
plus récent, mais parce qu'il n'y a plus deux façons de savoir où un message
s'arrête. C'est la même raison qu'en HTTP/2, et elle vaut d'être répétée.

**Tout est chiffré, en-tête compris.** Le numéro de paquet lui-même est masqué
(RFC 9001 §5.4) : un observateur ne relie pas deux paquets d'une même connexion
en les regardant passer. C'est ce qui distingue QUIC de TCP, dont le numéro de
séquence est en clair.

**La perte est notre affaire.** Le noyau ne retransmet rien : la détection de
perte, le contrôle de congestion et les temporisations (RFC 9002) sont du code,
ici, et non un réglage du système.

La protection des paquets, elle, ne vit PAS dans `ams-proto-quic` : elle demande
de l'AEAD, donc une bibliothèque de chiffrement, et un crate qui en dépendrait
ne serait plus `no_std`. Elle ira avec le reste du matériel TLS — les clés
viennent de la poignée de main, pas de la grammaire.

### L'écriture n'est pas canonique, et ce n'est pas un relâchement

§16 le dit en toutes lettres : la valeur 37 s'écrit sur un, deux, quatre ou huit
octets, et **les quatre écritures sont valides**. Un décodeur qui refuserait les
longues refuserait des paquets parfaitement conformes.

C'est l'exact contraire de HPACK, où une écriture non canonique est une attaque
— on y a d'ailleurs mis une borne pour cela. La différence tient en une ligne :
ici la longueur est ANNONCÉE et bornée à huit octets ; là-bas elle était
implicite et non bornée. **Ce n'est pas la canonicité qui protège, c'est la
borne.**

Notre écriture à nous, en revanche, est toujours la plus courte. Non par
conformité — rien ne l'exige — mais parce que c'est ce qui fait tenir un paquet
dans un datagramme, et un datagramme dans un chemin dont on ne connaît pas la
MTU.

### Le numéro de paquet, et la fenêtre qui glisse

Un numéro va jusqu'à 2^62 - 1, et l'écrire en entier coûterait huit octets sur
des paquets qui en font parfois quarante. On n'écrit donc que les bits de poids
faible, et le receveur reconstruit le reste.

Si l'écrivain tronque trop court, deux numéros se réduisent aux mêmes bits, le
receveur en choisit un — le mauvais —, le paquet est déchiffré avec le mauvais
nonce, l'authentification échoue, et le paquet est jeté. **Cela ne casse pas la
sécurité ; cela casse la connexion, en silence.** C'est pourquoi l'annexe A.2
demande d'écrire assez pour distinguer DEUX FOIS le nombre de paquets non
acquittés : la fenêtre de reconstruction est centrée sur le numéro attendu, une
moitié devant, une moitié derrière.

### Deux défauts trouvés par le fuzz, sur la même ligne

La reconstruction pouvait rendre un numéro **hors de l'espace de soixante-deux
bits** — trouvé en trois minutes.

Le premier cas était un `largest` hors borne : rien dans le calcul ne ramenait le
résultat dans ses bornes, parce que rien ne vérifiait l'entrée. **Une borne
qu'on ne vérifie qu'à la sortie n'est pas une borne : c'est une espérance.**

Le second est plus intéressant, et il est apparu APRÈS la première correction :
avec `largest` valant exactement 2^62 - 1, le numéro attendu vaut 2^62, hors de
l'espace, et le candidat qu'on en tire aussi. Le pseudo-code de l'annexe A.3 ne
s'en garde pas — parce que §12.3 exige d'avoir fermé la connexion avant d'en
arriver là. La garde est donc à nous, et son absence ne se serait vue qu'après
2^62 paquets, ou jamais.

Une différence d'une unité s'est glissée au passage : la RFC compare à `2^62`, et
la première écriture comparait à `2^62 - 1`. Un seul numéro s'en trouvait
reconstruit autrement — le tout dernier que la connexion puisse porter. C'est
assez pour justifier une constante nommée `ESPACE`, plutôt qu'un `MAX` qu'on
croit interchangeable.

## Les en-têtes de paquet : ce qu'on lit avant d'avoir la moindre clé

### On ne lit que la moitié, et c'est le protocole qui l'exige

La protection d'en-tête (RFC 9001 §5.4) masque **les bits réservés, la longueur
du numéro de paquet, et le numéro lui-même**. Le module d'en-têtes s'arrête donc
exactement là où le masque commence, et rend l'endroit où il commence.

Cette coupure n'est pas une commodité de mise en œuvre. C'est l'ordre imposé par
le protocole : pour ôter le masque il faut la clé, pour trouver la clé il faut
l'identifiant de destination, pour lire l'identifiant il faut avoir lu l'en-tête
jusque-là. **Un module qui prétendrait tout lire d'un coup mentirait sur ce
qu'il sait.**

C'est aussi la partie de QUIC qu'on traite sans savoir à qui l'on parle : le
port est ouvert au monde entier, et ces octets-là ont été choisis par un
inconnu.

### La longueur de l'identifiant court n'est pas sur le fil

Un en-tête long annonce la longueur de chaque identifiant. Un en-tête COURT
n'annonce rien : le receveur la connaît parce que c'est LUI qui a choisi cet
identifiant et l'a donné au pair.

La même suite d'octets, lue avec deux longueurs différentes, désigne donc deux
connexions différentes. **Un serveur qui ne se souviendrait pas des longueurs
qu'il émet ne saurait lire aucun paquet court** — ce n'est pas un détail de mise
en œuvre, c'est ce que le protocole demande de retenir.

### Zéro à vingt octets, et la borne n'est pas décorative

La longueur vient du fil, et un octet peut en annoncer deux cent cinquante-cinq.
Sans la borne de §17.2, un pair choisirait combien on retient de lui. Et un
identifiant VIDE est parfaitement légal : un pair qui n'a qu'une adresse n'a
rien à router, et vingt octets par paquet valent d'être économisés.

Un identifiant hors borne fait JETER le paquet, et ne ferme pas la connexion :
il peut venir de n'importe qui, et une connexion qu'on ferme sur un paquet
égaré est une connexion qu'un tiers peut fermer.

### Le bit fixe, et ce qu'il sert à distinguer

§17.2 : le bit 0x40 vaut un, et un paquet où il vaut zéro n'est pas un paquet de
cette version. C'est ce qui permet de distinguer QUIC d'autres protocoles sur le
même port UDP — et le vérifier tôt évite de déchiffrer ce qui n'est pas à nous.

### Trois formes qui ne se lisent pas de la même façon

- Un `Initial` porte un jeton, et lui seul (§17.2.2).
- Un `Retry` n'a **ni longueur ni numéro de paquet** (§17.2.5) : tout ce qui suit
  les identifiants est le jeton, sauf les seize derniers octets, qui
  l'authentifient. Il se lit donc à l'envers, par la queue.
- La version ZÉRO n'est pas une version (§17.2.1) : le reste du paquet est une
  liste de versions, et les bits de type du premier octet ne veulent alors plus
  rien dire. Un serveur n'en reçoit jamais — il est celui qui les émet — mais un
  paquet qu'on ne sait pas nommer se jette sans qu'on puisse dire pourquoi.

## Les trames de QUIC, et l'inverse d'HTTP/2

### Ce qu'on ne connaît pas est une FAUTE

§12.4 : « An endpoint MUST treat the receipt of a frame of unknown type as a
connection error of type FRAME_ENCODING_ERROR. » En HTTP/2, un cadre inconnu
s'IGNORE ; ici, il condamne la connexion.

Ce n'est pas une incohérence entre deux protocoles voisins : ce sont deux façons
différentes d'étendre. HTTP/2 laisse un émetteur essayer et voir. QUIC exige que
toute extension soit NÉGOCIÉE d'abord, par un paramètre de transport. Un type
inconnu veut donc dire qu'on n'a pas négocié ce qu'on croyait — et continuer à
lire un flux qu'on ne comprend plus serait deviner.

Les deux règles se ressemblent au point qu'on pourrait les confondre en écrivant
les deux crates l'un après l'autre. Elles sont écrites ici pour qu'on ne le
fasse pas.

### Une trame ne porte pas sa longueur

Son type dit sa forme, et sa forme dit sa fin. Rien n'annonce « la trame
suivante commence à tel octet ». Un décodeur qui se tromperait d'un octet lirait
donc le reste du paquet comme des trames imaginaires — et c'est exactement
pourquoi tout se refuse au premier doute plutôt que de tenter de se rattraper.

C'est aussi pourquoi la cible de fuzz vérifie qu'une trame lue consomme **au
moins un octet et jamais plus qu'on ne lui en a donné** : un décodeur qui
n'avance pas boucle sans fin, et un décodeur qui avance trop lit le paquet
suivant comme le sien.

### Les intervalles d'un `ACK` restent sur le fil

Leur nombre vient du pair, et rien ne le borne d'utile : les retenir tous
demanderait une table dont il choisirait la taille. On garde donc les octets, et
un parcours les lit à la demande — l'appelant décide combien il en veut.

Une faute arrête ce parcours définitivement. Continuer après un intervalle
illisible lirait les octets suivants comme des intervalles, et il n'y a plus
aucune raison de croire qu'ils en sont.

### Trois bornes que la RFC pose et qu'on aurait pu manquer

- **2^60 pour un compte de flux** (§19.11), et non 2^62 : un numéro de flux est
  fait d'un compte et de deux bits de type, et un compte plus grand ferait un
  numéro hors de l'espace des entiers.
- **La somme du décalage et de la longueur** d'un `STREAM` ou d'un `CRYPTO` ne
  peut pas dépasser 2^62 - 1 (§19.8), sans quoi le flux désignerait des octets
  qu'aucun décalage ne pourrait nommer.
- **Le rang de retrait d'un `NEW_CONNECTION_ID`** ne peut pas dépasser le rang
  annoncé (§19.15) : il retirerait l'identifiant qu'on vient de donner.

### Un identifiant vide est licite dans un en-tête, et pas dans une trame

§17.2 admet zéro octet : un pair qui n'a rien à router économise vingt octets par
paquet. §19.15, elle, exige de un à vingt — un identifiant qu'on DONNE au pair
pour qu'il s'en serve doit désigner quelque chose.

La borne haute, en revanche, n'est écrite qu'une fois : c'est le type
`ConnectionId` qui la porte, et la redire dans la trame ferait deux vérités pour
une règle.

### Sans `LEN`, une trame `STREAM` va jusqu'au bout du paquet

C'est ce qui permet de n'écrire aucune longueur pour la dernière trame d'un
paquet — quelques octets gagnés sur chaque paquet de données. La conséquence
pour l'appelant est stricte : **il ne doit présenter QUE le paquet**, et rien de
ce qui suit dans le datagramme. Un datagramme peut porter plusieurs paquets
coalescés (§12.2), et se tromper de frontière ferait lire les paquets suivants
comme la charge du premier.

## Les flux QUIC, et deux bits qui suppriment une négociation

Le bit de poids faible d'un numéro de flux dit QUI l'a ouvert ; le suivant dit
s'il est bidirectionnel. Le reste est un compteur.

Personne n'a donc à demander la permission d'ouvrir un flux, ni à s'accorder sur
qui prend les numéros pairs : le numéro lui-même le dit. En HTTP/2, la même
question se réglait par la convention « le client prend les impairs », et les
flux poussés par le serveur ont fini par être dépréciés parce que cette
convention ne suffisait pas.

Un flux unidirectionnel ne va que dans un sens, et c'est le sien : celui qui
l'ouvre est le seul à y écrire. Recevoir des données sur un flux unidirectionnel
qu'on a ouvert soi-même est une faute d'état — pas un cas qu'on tolérerait.

Et `MAX_STREAMS` borne le RANG, pas le numéro : §4.6 compte les flux d'un type,
et les quatre types ont leurs comptes séparés.

## La perte est notre affaire

Le noyau ne retransmet rien. C'est nous qui décidons qu'un paquet est perdu, et
quand réessayer. Une estimation trop courte fait retransmettre ce qui était en
route — et l'on inonde un réseau déjà chargé. Une estimation trop longue fait
attendre une seconde ce qui aurait pu partir en dix millisecondes.

### Le pair dit combien de temps il a attendu, et il peut mentir

Un `ACK` porte un délai d'acquittement, qu'on RETIRE de l'échantillon — sans
quoi on prendrait la politesse du pair pour de la latence. Mais ce délai vient
de lui. §5.3 pose donc deux gardes :

- le délai est borné par ce que le pair a **annoncé pouvoir attendre** ;
- il n'est retiré que si l'échantillon reste **au-dessus du minimum observé**.

Un pair qui annoncerait un délai énorme ferait sinon croire à un réseau
instantané, et l'on retransmettrait tout, tout le temps.

L'ordre des opérations compte aussi : le minimum se met à jour sur l'échantillon
BRUT, avant toute correction. L'inverse ferait juger une correction avec un
minimum qu'elle vient elle-même d'abaisser, et l'estimation s'effondrerait.

### Une borne qu'on PARCOURT n'est pas une borne

Le délai de retransmission double à chaque essai. La première écriture doublait
`essais` fois dans une boucle ; avec `u32::MAX`, elle tournait quatre milliards
de fois pour un résultat connu d'avance, et le test de saturation mettait
**soixante-treize secondes**. Au-delà de soixante-quatre doublements, toute base
a saturé.

Le défaut n'était pas dans le résultat — il était juste — mais dans le temps
qu'il mettait à l'être. C'est le genre de chose qu'un test qui mesure trouve, et
qu'un test qui vérifie ne voit pas.

### Deux façons de dire qu'un paquet est perdu, et il faut les deux

§6.1 : un paquet est perdu si un paquet suffisamment plus RÉCENT a été acquitté
— trois d'écart —, ou s'il a été envoyé assez LONGTEMPS avant le plus récent
acquitté — neuf huitièmes d'aller-retour.

Aucun ne suffit seul. Le seuil de paquets ne voit rien quand il n'y a plus rien
à envoyer : le dernier paquet d'un échange n'a aucun successeur pour le déclarer
perdu. Le seuil de temps, lui, attend une fraction d'aller-retour même quand la
preuve est déjà là.

Les deux chiffres — trois, et neuf huitièmes — ne sont pas des réglages de
confort. Ils disent ce qu'on accepte de voir arriver dans le désordre avant
d'appeler cela une perte, et **déclarer perdu ce qui n'était qu'en retard fait
ralentir un chemin qui va bien**.

### Une rafale perdue est UN événement de congestion, pas dix

§7.3.2. Diviser la fenêtre une fois par paquet perdu la ramènerait au minimum
sur la première rafale venue, et l'on ne s'en relèverait qu'après plusieurs
secondes. La période de récupération dure jusqu'à ce que tout ce qui était en vol
soit acquitté ou perdu ; pendant ce temps, les pertes suivantes ne divisent plus
rien, et les acquittements ne font plus croître — ces paquets-là étaient déjà en
vol quand la congestion s'est produite, et ne prouvent rien du nouveau régime.

Le contrôle de congestion n'est pas une optimisation : §7 en fait une
obligation. Un émetteur QUIC sans contrôle de congestion n'est pas un émetteur
rapide, c'est un émetteur qui écroule le chemin qu'il partage — et le noyau ne
l'en empêchera pas.

## Les paramètres de transport, et la règle qui explique l'autre

§18.1 : « An endpoint MUST ignore transport parameters that it does not
understand. » Les paramètres inconnus s'IGNORENT — c'est exactement l'inverse
des trames, où §12.4 fait d'un type inconnu une faute de connexion.

Les deux règles vont ensemble, et ne se comprennent qu'ensemble : **on ignore ce
qu'on ne connaît pas là où l'on NÉGOCIE, et on refuse ce qu'on ne connaît pas là
où l'on EXÉCUTE.** Un pair qui veut une extension l'annonce dans ses paramètres ;
s'il n'obtient pas de réponse, il sait qu'il ne doit pas s'en servir. Une trame
inconnue veut donc dire que cette négociation n'a pas eu lieu, ou qu'elle a été
mal comprise.

C'est la troisième fois dans ce dépôt que deux protocoles voisins traitent
l'inconnu de deux façons opposées, et la troisième fois que la raison en vaut la
peine. Il fallait l'écrire quelque part.

### Les défauts sont des valeurs, pas des absences

§18.2 donne à presque chaque paramètre une valeur par défaut, qui vaut dès le
premier paquet — avant même que les paramètres du pair n'arrivent. Traiter un
paramètre absent comme « pas de limite » plutôt que comme sa valeur par défaut
ouvrirait exactement les portes que ces défauts ferment.

### Un paramètre deux fois est une faute, et ce n'est pas de la pédanterie

§7.4. Sans cette règle, deux valeurs pour un même paramètre laisseraient chaque
mise en œuvre choisir la sienne — et deux pairs n'auraient plus les mêmes
limites, sans qu'aucun sache lequel a tort. Un bit par paramètre connu suffit à
le refuser : dix-sept paramètres tiennent dans un `u32`.

### Une valeur occupe tout ce qu'elle annonce, et rien de plus

Des octets en trop derrière un entier voudraient dire qu'on n'a pas lu ce que le
pair a écrit — et l'on prendrait sa limite pour une autre. La vérification tient
en une comparaison, et il faut la faire pour CHAQUE paramètre entier : un seul
oublié laisserait passer une limite lue de travers.

### Ce qu'un client ne peut pas annoncer

Quatre paramètres n'appartiennent qu'au serveur : l'identifiant de destination
d'origine, le jeton de réinitialisation, l'adresse préférée, et l'identifiant de
source d'un `Retry`. Un client qui les enverrait prétendrait avoir émis ce
`Retry` ou choisi cet identifiant d'origine — c'est-à-dire **réécrire ce qui
prouve que la poignée de main n'a pas été détournée**.

## HTTP/3 : ce qui disparaît, et pourquoi c'est l'essentiel

HTTP/2 devait construire des flux au-dessus d'une connexion TCP unique :
numéros de flux, machine d'états par flux, contrôle de flux par flux,
`WINDOW_UPDATE`, `RST_STREAM`, `PRIORITY`. Tout cela est descendu dans QUIC, et
n'a plus à être écrit.

**Ce qui disparaît avec, et qui compte davantage** : le blocage de tête de
ligne. En HTTP/2, un paquet perdu arrêtait TOUS les flux, parce que TCP livre
dans l'ordre ou ne livre pas. En HTTP/3, il n'arrête que le flux auquel il
appartenait.

Ce qui reste ici tient en peu de chose, et c'est voulu : le cadrage, les types
de flux unidirectionnels, trois réglages, et QPACK.

### Une trame porte sa longueur, et c'est l'inverse de QUIC

Une trame QUIC se lit jusqu'au bout ou pas du tout : son type dit sa forme, et
sa forme dit sa fin. Une trame HTTP/3 annonce un type PUIS une longueur.

La raison tient à ce qu'elles servent : QUIC cadre ce qu'il COMPREND, HTTP/3
cadre ce qu'il TRANSPORTE. Un type inconnu doit pouvoir être sauté, et l'on ne
saute que ce dont on connaît la taille.

### Troisième règle, troisième protocole

HTTP/2 ignore ce qu'il ne connaît pas. QUIC le refuse. HTTP/3 l'ignore à
nouveau. Ce n'est pas de l'inconstance :

- **QUIC refuse** parce que ses extensions se négocient dans les paramètres de
  transport, et qu'une trame inconnue y signale une négociation manquée ;
- **HTTP/3 ignore** parce que ses trames portent leur longueur, et qu'une
  extension peut donc traverser un pair qui ne la connaît pas.

Trois protocoles, trois traitements de l'inconnu, et chacun est juste dans son
cadre. C'est le genre de chose qu'on confond en écrivant les crates l'un après
l'autre — d'où ce paragraphe.

### Les types réservés sont un piège, et il est voulu

§11.2.1 réserve 0x02, 0x06, 0x08 et 0x09 — ceux que RFC 7540 donnait à
`PRIORITY`, `PING`, `WINDOW_UPDATE` et `CONTINUATION`. §11.2.2 fait de même pour
quatre identifiants de réglage.

Les recevoir n'est pas une trame inconnue qu'on ignore : c'est un pair qui parle
HTTP/2 sur une connexion HTTP/3, et **ce qui suit ne sera pas ce qu'on croit**.
La RFC en fait donc une faute, et non un silence. C'est une trappe posée exprès,
et la respecter est ce qui empêche une confusion de protocoles de passer pour
une extension.

### Un flux critique ne se ferme pas

Le flux de contrôle et les deux flux QPACK ne se ferment pas : §6.2.1 en fait
une faute `H3_CLOSED_CRITICAL_STREAM`. La connexion n'aurait plus par où
s'entendre.

Un flux de type INCONNU, en revanche, s'abandonne sans que la connexion en
souffre — c'est ce qui permet à une extension d'ouvrir ses propres flux sans
casser les pairs qui ne la connaissent pas.

### La poussée n'est pas servie, et c'est une décision

Un flux de poussée est ouvert par le SERVEUR (§4.6). Un client qui en ouvrirait
un prétendrait pousser vers nous — ce qui n'existe pas. Et ce serveur n'en émet
pas : la poussée serveur a été retirée d'HTTP/2 faute d'usage, et rien ne
justifie de la réintroduire.

### Zéro est la valeur par défaut de la table QPACK

Et ce n'est pas rien : sans annonce, aucune table dynamique n'existe, et
l'encodeur ne peut employer que la table statique. C'est le contraire d'HPACK,
dont la table faisait quatre kibioctets d'office.

De même, zéro flux bloqué par défaut — et c'est tout l'intérêt de QPACK. Un flux
bloqué attend une insertion qu'un autre flux n'a pas encore livrée ; zéro veut
dire « ne me fais jamais attendre », et c'est ce qui rend QPACK utilisable sur un
transport qui livre dans le désordre.

## Un socle pour HPACK et QPACK, et pourquoi il fallait l'extraire

QPACK réemploie **la table de Huffman de RFC 7541 Appendice B** et **les entiers
à préfixe de son §5.1**, à l'identique : RFC 9204 §4.1.1 renvoie à RFC 7541
plutôt que de les redéfinir.

Les recopier dans deux crates ferait deux vérités pour une table de deux cent
cinquante-sept entrées. Mais ce n'est pas le pire.

**Le pire serait deux occasions d'écrire le même défaut.** Le décodeur d'entiers
de ce dépôt en a déjà eu un : `checked_shl` ne dit rien du débordement de
VALEUR, et faisait lire `ff ff ff ff ff 7f` comme la valeur 255. Il a été trouvé
par son propre test, corrigé, et documenté. Le réimplémenter pour QPACK serait
offrir l'occasion de le réécrire — et cette fois, peut-être, sans le test qui
l'avait vu.

### Ce que le socle ne sait pas

Il ne connaît ni HTTP/2 ni HTTP/3, et ne nomme donc **aucun code de fil** :
HPACK ferme avec `COMPRESSION_ERROR`, QPACK avec
`QPACK_DECOMPRESSION_FAILED`. Un socle qui nommerait le premier obligerait le
second à le traduire — ou pire, à s'en accommoder. Il rend ce qui a mal tourné,
et la traduction est le travail de celui qui a une connexion à fermer.

Il ne connaît pas non plus les TABLES : la statique de HPACK a soixante et une
entrées, celle de QPACK quatre-vingt-dix-neuf, et leurs tables dynamiques n'ont
ni les mêmes règles ni le même ordre. **Seul ce qui est vraiment commun y vit** —
extraire ce qui se ressemble sans être identique aurait fait un socle plein de
conditions, et c'est exactement ce qu'on voulait éviter.

### Et ce que l'extraction a retiré au passage

HPACK réexportait Huffman, sans s'en servir autrement qu'à travers les chaînes.
Un enrobage que personne n'appelle est une interface qu'on entretient sans s'en
servir : il est parti avec le reste. Qui veut Huffman prend le socle.

## QPACK : le problème que HPACK n'avait pas

HPACK suppose que les blocs d'en-têtes arrivent DANS L'ORDRE : sa table
dynamique se met à jour au fil des blocs, et le décodeur doit avoir vu le bloc
`n` pour lire le bloc `n+1`. Sur TCP, c'est acquis.

**Sur QUIC, ce ne l'est plus** : deux flux avancent indépendamment, et le bloc du
flux 8 peut arriver avant celui du flux 4. Employer HPACK tel quel rendrait le
blocage de tête de ligne qu'HTTP/3 venait justement de retirer — non plus dans
le transport, mais dans la compression.

QPACK y répond en séparant les INSERTIONS des RÉFÉRENCES. Les insertions
voyagent sur un flux à part, ordonné ; chaque section dit de combien
d'insertions elle dépend, et le décodeur ne bloque que si elles ne sont pas
encore arrivées. **Un encodeur qui ne référence rien de dynamique ne bloque
jamais personne** — et c'est le mode que ce serveur emploie par défaut.

### Une table qui ressemble à celle de HPACK, et qui n'est pas la même

HPACK avait soixante et une entrées choisies en 2013 ; QPACK en a
quatre-vingt-dix-neuf, « generated by analyzing actual Internet traffic in
2018 ». **Elle commence à zéro**, là où celle de HPACK commençait à un.

Les deux se ressemblent assez pour qu'on les confonde, et diffèrent assez pour
que la confusion soit indétectable : l'index 2 désigne `:method GET` dans l'une
et `age 0` dans l'autre, et le message décodé serait faux sans qu'aucune faute ne
se voie. C'est pourquoi cette table est ENGENDRÉE depuis la RFC, et non recopiée
à la main — la mise en page de l'appendice coupe d'ailleurs dix valeurs en deux,
et c'est exactement là qu'une transcription se serait trompée.

L'appendice prévient aussi que les entrées se répètent : `content-type` y figure
dix-neuf fois, `:status` vingt-deux. Un décodeur qui s'attendrait à des noms
uniques se tromperait.

### Le compte d'insertions est écrit modulo, comme un numéro de paquet

§4.5.1.1 n'écrit pas le compte tel quel : il l'écrit modulo deux fois le nombre
d'entrées que la table peut porter. C'est la même idée que le numéro de paquet
tronqué de QUIC, avec la même conséquence : **une reconstruction fausse ne se
voit pas, elle décale simplement toute la table.**

Et les deux gardes de bord de l'algorithme ne sont pas décoratives : sans elles,
une section reconstruirait un compte que le pair n'a pas écrit. Un compte
reconstruit à zéro, en particulier, veut dire qu'on s'est trompé de tour — le
zéro écrit ayant son propre sens, « cette section ne dépend de rien ».

### Deux façons de désigner la table dynamique

HPACK n'en avait qu'une. QPACK en a deux : relative au rang de la section, et
APRÈS ce rang.

La raison est dans le désordre. Un encodeur qui insère une entrée pendant qu'il
écrit une section doit pouvoir la référencer ; mais l'index relatif se compte
depuis un rang fixé au DÉBUT de la section, et cette entrée n'existait pas
encore. Sans le second mode, l'encodeur devrait choisir entre ne pas insérer
pendant qu'il écrit, ou refaire son préfixe après coup — c'est-à-dire écrire la
section deux fois.

### Le fanion de Huffman d'un nom littéral n'est pas où on l'attend

§4.5.6 : le premier octet est `001NHxxx`. Les trois bits de bas sont le préfixe
de la LONGUEUR DU NOM, et `H` la précède — dans le même octet que les bits de
type. En HPACK, le nom était une chaîne ordinaire, avec son propre octet.

Lire cette longueur avec un préfixe de sept bits, comme le ferait une chaîne
ordinaire, la lirait de travers. C'est le genre de différence qu'on ne voit pas
en relisant, et qu'on voit en écrivant le test.

## Une table dynamique QPACK de zéro octet, et ce que cela ferme

§3.2.3 : « When the maximum table capacity is zero, the encoder MUST NOT insert
entries into the dynamic table and MUST NOT send any encoder instructions on the
encoder stream. » Annoncer zéro ferme **trois choses d'un coup** :

- **le blocage de compression.** Une section ne peut dépendre d'aucune
  insertion, donc ne peut jamais attendre. Le blocage de tête de ligne qu'on a
  retiré du transport ne revient pas par la compression.
- **CRIME et BREACH à la réception.** Une table dynamique partagée entre des
  champs d'origines différentes est ce qui rend l'attaque possible ; sans table,
  il n'y a rien à mesurer. C'est le pendant, côté décodage, de l'encodeur HPACK
  qui n'indexe jamais.
- **tout un étage de code.** Une table qu'on annonce inutilisable serait un
  chemin qu'aucune entrée ne peut emprunter — et la couverture le dirait.

Le coût est quelques dizaines d'octets par requête, que le client aurait
économisés en indexant. C7 tranche, et il n'y a pas d'arbitrage difficile : une
API REST n'envoie pas mille requêtes identiques par connexion.

**On lit quand même les instructions.** Un pair qui en envoie doit s'entendre
dire pourquoi on refuse — et non voir sa connexion se fermer sans un mot. C'est
aussi ce qui permettra d'annoncer une table plus tard sans réécrire la lecture.

### On refuse une insertion sur son TYPE, sans lire sa charge

§4.3.3 ne borne ni le nom ni la valeur d'une insertion. Attendre de les avoir
pour refuser une instruction qu'on refusera de toute façon donnerait au pair le
moyen de choisir combien nous retenons — c'est-à-dire précisément ce que C3
interdit.

§4.3 met le type dans les bits de tête du premier octet. Il suffit :
`encoder_instruction_kind` classe, `check_encoder_instruction_kind` juge, et
aucune charge n'entre dans un tampon. Le classement est total — les quatre motifs
couvrent les deux cent cinquante-six valeurs —, donc il n'y a pas de type inconnu
à prévoir.

**`Set Dynamic Table Capacity` à zéro fait exception, et c'est délibéré.** §3.2.3
demande à la lettre de n'envoyer AUCUNE instruction quand la table est nulle.
Celle-ci ne demande pourtant rien qu'on refuse, et fermer la connexion d'un pair
qui annonce renoncer à la table serait le punir de nous avoir obéi.

### Accuser ce qu'on n'a pas envoyé est une faute de compte

Notre encodeur n'insère rien : aucune section que nous émettons ne déclare un
compte d'insertions non nul. §4.4.1 fait alors de TOUT accusé de section une
faute — « every encoded field section with a non-zero Required Insert Count has
already been acknowledged » est vrai à vide —, et §4.4.3 de tout incrément, qu'il
soit nul ou qu'il dépasse ce qu'on a envoyé.

Ce n'est pas du formalisme : un pair qui accuse ce qui n'existe pas ne tient pas
la même table que nous, et plus rien ne se lira ensuite.

§4.4.2 en revanche **n'a aucune condition d'erreur**. Une annulation de flux dit
qu'on peut relâcher ce qu'une section référençait ; sans table il n'y a rien à
relâcher, et rien à refuser non plus. Elle passe donc — et se compte comme une
trame de service, parce qu'un flux critique n'est borné par rien d'autre et
qu'une annulation répétée sans fin est le travail gratuit de *Rapid Reset* par
une autre porte.

### Nos deux flux QPACK s'ouvrent, et ne portent que leur type

§4.2 dit « at most one », et non « exactly one » : les ouvrir n'est pas dû. On le
fait quand même, et l'on n'y écrira jamais rien — notre encodeur n'emploie que la
table statique, notre décodeur n'a aucun accusé à rendre.

**La raison est qu'un flux absent et un flux muet ne se distinguent pas d'un flux
qui tarde.** Un pair qui attend ceux de son vis-à-vis pour commencer attendrait
indéfiniment, et rien dans ce qu'il verrait ne le lui dirait. Deux octets à
l'ouverture d'une connexion suppriment la question.

Le prix est **trois flux unidirectionnels de crédit au lieu d'un**. §6.2 de
RFC 9114 demande justement au pair d'en donner assez pour ces trois-là ; un pair
plus avare ne verra pas la connexion s'ouvrir, et on le lui dit plutôt que de
servir à moitié.

### Une borne de représentation qui empêche un flux de se figer

Les instructions de §4.4 et le `Set Dynamic Table Capacity` de §4.3.1 sont un
motif de bits suivi d'un entier à préfixe, et rien d'autre. `decode_integer`
s'arrête à 2^32-1 : son multiplicateur déborde après cinq octets de continuation.
Six octets, donc, et jamais un de plus.

**Cette borne tranche entre deux choses que la lecture confond** : « il en
manque » et « cet entier ne se reconstruira jamais » rendent la même faute. Sans
elle, on attendrait pour toujours la suite d'une instruction que le pair
n'achèvera pas — un flux figé, sans erreur et sans trace. C'est exactement le
défaut qu'avait eu le tampon du flux de contrôle, et c'est pourquoi il est nommé
ici plutôt que découvert deux fois.

### Lire et juger sont deux choses

La lecture dit ce que le pair a écrit ; le jugement dit si nous l'acceptons, et
cela dépend de ce que NOUS avons annoncé. Les mêmes octets sont licites pour un
serveur qui tient une table et fautifs pour celui-ci.

Une lecture qui refuserait d'elle-même ne pourrait plus servir aux deux — et le
jour où l'on voudrait une table, il faudrait la réécrire. C'est pourquoi
`read_encoder_instruction` et `check_encoder_instruction` sont deux fonctions.

### Un code par flux, et non un code par faute

§6 de RFC 9204 nomme `QPACK_ENCODER_STREAM_ERROR` et
`QPACK_DECODER_STREAM_ERROR` séparément. Le pair doit savoir LEQUEL de ses deux
flux QPACK a fauté, et non seulement que l'un des deux l'a fait — il n'a pas les
mêmes choses à corriger.

### La borne d'une représentation n'est pas celle du protocole

Les entiers à préfixe de RFC 7541, que QPACK réemploie, s'arrêtent à 2^32-1. Un
numéro de flux QUIC va jusqu'à 2^62-1. Un accusé de réception pour un flux
au-delà de quatre milliards ne peut donc pas s'écrire.

On le dit plutôt que de tronquer : un accusé tronqué désignerait un AUTRE flux,
et l'encodeur du pair évincerait des entrées qu'une section en vol référence
encore.

## La jointure QPACK, et une règle qui a trouvé sa place

`read_section` fait d'une section de champs une `RequestHead` ; `write_section`
fait d'un statut et de champs une section. C'est le pendant exact de
`Connection::read_head` et `write_head` en HTTP/2 — et cela devait l'être :
les deux protocoles servent la même sémantique.

### Sans table dynamique, une section ne dépend de rien

Une section qui réclamerait des insertions n'attendrait pas : **elle attendrait
pour toujours**, puisque nous avons annoncé zéro et que §3.2.3 interdit au pair
d'en faire. On le dit plutôt que de le subir.

De même, un index qui désigne la table dynamique ne désigne rien — le pair
n'aurait pas pu l'y mettre. Les quatre représentations qui la référencent sont
donc refusées d'un bloc.

### Une règle qui vivait à deux endroits

« Ce qu'on refuse de recevoir, on refuse de l'écrire » était écrite dans HTTP/2.
RFC 9114 §4.2 la reprend mot pour mot pour HTTP/3. L'écrire une seconde fois
aurait fait deux vérités pour une règle — et le jour où l'une changerait, l'autre
laisserait passer ce que la première refuse.

Elle vit maintenant dans `ams-proto-http`, avec le reste de la sémantique
commune. C'est le troisième morceau qui remonte là : les champs propres à la
connexion, les pseudo-en-têtes, et maintenant ce que l'on s'autorise à écrire.

### Deux familles de fautes, pour la troisième fois

Une faute de DÉCOMPRESSION condamne la connexion ; une liste bien décomprimée
qui ne fait pas une requête ne condamne que son flux (§4.1.2 de RFC 9114). C'est
la même distinction qu'en HTTP/2 §8.1.1, avec des codes différents — et c'est
elle qui empêche un client maladroit d'emporter les requêtes des autres.

## La protection des paquets QUIC : le seul endroit où une erreur fuit

Partout ailleurs dans ce dépôt, une erreur se traduit par un refus. Ici, elle se
traduit par une FUITE :

- un nonce réemployé livre la clé d'authentification de GCM, et donc la capacité
  de forger n'importe quel message ;
- un masque d'en-tête mal calculé laisse le numéro de paquet en clair, et permet
  de suivre un utilisateur qui change de réseau ;
- un déchiffrement qui accepte ce qu'il ne devrait pas ouvre la connexion à qui
  sait envoyer un datagramme.

C'est pourquoi ce crate est le seul dont **chaque valeur est comparée aux
vecteurs de la RFC**, et non seulement à elle-même : l'annexe A de RFC 9001
donne les cinq secrets, les six clés, les trois masques, le chiffré d'un paquet
et le jeton d'un `Retry`. Tous se retrouvent, à l'octet près.

### Ce sont les STRUCTURES qu'on compare, pas seulement les résultats

L'annexe A.1 écrit `HkdfLabel` en toutes lettres :
`00200f746c73313320636c69656e7420696e00` pour « client in ». Ce sont ces
octets-là que les tests comparent d'abord.

La raison est méthodologique : une structure fausse avec un secret faux peut
donner un résultat juste par accident, et l'on ne saurait pas lequel des deux
est en cause. Comparer la structure sépare les deux questions.

### Le préfixe `tls13 ` sépare les univers

Sans lui, une clé dérivée pour QUIC et une clé dérivée pour autre chose à partir
du même secret et de la même étiquette seraient la même clé. Et le contexte vide
s'écrit quand même : l'omettre ferait une structure d'un octet plus courte, donc
une clé différente de celle que le pair a calculée.

### Les clés des paquets `Initial` sont publiques, et c'est assumé

Le sel est dans la RFC, l'identifiant de destination voyage en clair. N'importe
qui peut calculer ces clés ; elles ne cachent rien. **Elles empêchent un
intermédiaire de modifier un paquet sans que cela se voie** — ce que l'histoire
de TCP a montré être un problème réel, et non théorique.

Le jeton d'un `Retry` a la même nature : sa clé est publique, et ce qui rend la
forge impossible n'est pas le secret de la clé mais le fait que le calcul inclue
**l'identifiant de destination d'origine**, que seul un témoin du paquet
`Initial` connaît.

### L'échantillon se prend à quatre octets du numéro, toujours

§5.4.2. Quelle que soit la longueur RÉELLE du numéro de paquet, on échantillonne
comme s'il en faisait quatre — parce que le receveur ne connaît pas cette
longueur : elle est justement sous le masque qu'il cherche à ôter.

C'est un serpent qui se mord la queue, et la RFC le coupe en fixant le point
d'échantillonnage. Un décodeur qui échantillonnerait selon la longueur qu'il
croit lire obtiendrait un masque sans rapport.

Et quatre bits sont masqués sur un en-tête long, cinq sur un court. Se tromper
laisse le bit de phase de clé en clair, ce qui permet à un observateur de
compter les mises à jour.

### Une borne de paquet qui sert de garde de sûreté

Les trois AEAD ne refusent qu'au-delà de leur propre limite de longueur —
soixante-quatre gibioctets pour GCM. Ces refus-là sont inatteignables, et donc
invérifiables.

On borne donc le clair à 65 527 octets, la plus grande charge UDP que §18.2 de
RFC 9000 permet d'annoncer. Cette borne est réelle, elle se vérifie, et **elle
met les AEAD hors d'atteinte de leurs propres limites** — ce qui permet de
traiter leur refus comme l'impossibilité qu'il est.

### Une garde qu'on ne peut pas atteindre est une garde qu'on ne peut pas vérifier

Les bornes d'usage de §6.6 valent 2^23 paquets chiffrés et 2^36 à 2^52 paquets
refusés. Une première écriture les comparait directement : c'était juste, et
aucun test ne pouvait le montrer.

Elles vivent maintenant dans le compteur, et l'on peut en poser de plus basses.
§6.6 l'autorise explicitement, un opérateur prudent peut le vouloir, et les
tests s'en servent — **on peut descendre, jamais monter** : l'annexe B démontre
ces bornes, elles ne sont pas des préférences.

### La borne d'intégrité existe parce que QUIC jette au lieu de fermer

TLS ferme au premier enregistrement qui ne s'authentifie pas. QUIC JETTE le
paquet et continue — sans quoi n'importe qui fermerait une connexion en envoyant
un datagramme. Mais cela donne à un adversaire autant d'essais qu'il veut, et
c'est ce compte-là qui les borne.

Une mise à jour de clé remet à zéro le compte des paquets CHIFFRÉS, et jamais
celui des refusés : les essais d'un adversaire ne s'oublient pas parce qu'on a
changé de clé.

## L'écriture des trames, et l'aller-retour qui la vérifie

Un décodeur sans encodeur ne se vérifie que sur des exemples. Avec lui, il se
vérifie sur **tout ce qu'on peut fabriquer** — c'est la propriété d'aller-retour,
et c'est la seule qui couvre les combinaisons auxquelles personne n'a pensé.

Deux détails valent d'être écrits :

- **une trame `STREAM` lue sans champ de longueur se réécrit AVEC.** La forme
  sans longueur n'a de sens qu'en dernière position d'un paquet, et l'écrivain ne
  sait pas s'il y est. C'est à l'appelant de choisir cette économie, et
  `write_last` la lui donne.
- **un décalage nul ne s'écrit pas** : il se déduit, et l'écrire coûterait un
  octet sur la première trame de chaque flux.

Et ce qu'on refuse de lire, on refuse de l'écrire : un rang de retrait au-delà du
rang annoncé, un identifiant de connexion vide dans un `NEW_CONNECTION_ID`, un
compte de flux au-delà de 2^60. Les mêmes bornes, aux deux bouts.

## Les acquittements, et un défaut que seul le fuzz pouvait trouver

### Trois espaces de numéros, et ils ne se mélangent jamais

§12.3 : `Initial`, `Handshake` et les données applicatives ont chacun leur
numérotation. Ce n'est pas une commodité : les trois emploient des CLÉS
différentes, et le numéro de paquet entre dans le nonce. Partager la numérotation
ferait réemployer un nonce entre deux espaces — et un nonce réemployé livre la
clé d'authentification de GCM.

La seule exception est `0-RTT` et `1-RTT`, qui partagent un espace : un paquet
précoce peut être retransmis en `1-RTT`, et c'est la même donnée sous une autre
protection.

### On ne répond pas à un acquittement par un acquittement

§13.2.1 : un paquet qui ne sollicite rien ne fait rien envoyer, **même s'il laisse
un trou**. Sans cette règle, deux pairs qui n'ont plus rien à se dire
s'acquitteraient mutuellement sans fin, et la connexion ne deviendrait jamais
oisive.

En revanche, un paquet sollicitant qui arrive DANS LE DÉSORDRE s'acquitte sans
attendre : c'est ce qui évite au pair de croire à une perte et de retransmettre
ce qui était en route.

### On oublie les plus anciens, jamais les plus récents

§13.2.3 permet d'oublier des intervalles. Un pair qui enverrait des paquets aux
numéros très espacés obligerait sinon à en retenir autant qu'il en choisit. Ce
sont les récents qui empêchent une retransmission inutile — ce sont donc les
anciens qui tombent.

### L'ordre des deux côtés d'un `zip` décide lequel perd un élément

`Zip::next` interroge le PREMIER itérateur, puis le second ; si le second est
épuisé, **l'élément déjà tiré du premier est jeté**. Une première écriture de la
réunion des intervalles mettait la destination en premier : chaque écriture
consommait donc deux places de la table et n'en remplissait qu'une, laissant un
trou.

La table restait triée, les trous ne se voyaient pas, et l'on continuait d'y
ranger — jusqu'à ce qu'un intervalle se retrouve du mauvais côté d'un autre.
L'`ACK` acquittait alors **un paquet jamais reçu**, et l'émetteur, le croyant
arrivé, ne le retransmettait jamais.

C'est le pire défaut de cette famille : la connexion ne se ferme pas, rien ne se
plaint, et des données disparaissent. Il a fallu cinq numéros dans un ordre
précis pour qu'il se voie — **le fuzz l'a trouvé, et aucun test écrit à la main
ne serait tombé dessus**.

Deux leçons. La première : `zip` n'est pas symétrique, et l'employer pour éviter
une branche demande de savoir de quel côté mettre quoi. La seconde : l'invariant
qui a été violé — *la table ne prend jamais de trou* — se vérifie mieux
directement que par ses conséquences, et il a maintenant son test.

## L'ouverture d'un paquet : six étapes dont l'ordre n'est pas négociable

1. lire l'en-tête EN CLAIR, jusqu'à l'identifiant de destination ;
2. y trouver les clés ;
3. ôter la protection d'en-tête, ce qui découvre la longueur du numéro ;
4. reconstruire le numéro, qui entre dans le nonce ;
5. déchiffrer, l'en-tête servant de données associées ;
6. **alors seulement**, vérifier les bits réservés.

Chaque étape a besoin de la précédente. La sixième est celle qu'on met au mauvais
endroit : §17.2 dit « after removing both packet and header protection », et §9.5
de RFC 9001 explique pourquoi. **Refuser un paquet après n'avoir ôté que la
protection d'EN-TÊTE dit à un attaquant que son masque était bon**, et lui donne
un oracle pour le deviner.

C'est aussi pourquoi ce crate existe séparément : la grammaire ne connaît pas les
clés, le chiffrement ne connaît pas la grammaire, et ni l'un ni l'autre ne sait
ouvrir un paquet. La séparation suit l'ordre des opérations, elle n'est pas une
élégance.

### Deux façons de refuser, et elles ne se valent pas

Un paquet se JETTE, ou il condamne la connexion. La distinction n'est pas de
degré : le port est ouvert au monde entier, et **fermer une connexion sur un
paquet qu'on n'a pas pu authentifier l'offrirait à qui sait envoyer un
datagramme**.

On ne condamne donc que ce qu'on découvre APRÈS avoir déchiffré — c'est-à-dire ce
qui vient d'un pair authentifié. Les bits réservés, et l'espace de numéros
épuisé. Tout le reste se jette.

Et la question se pose une seule fois : `code()` rend `None` pour ce qui se
jette, et `se_jette()` est défini comme `code().is_none()`. Deux réponses
séparées auraient pu diverger, et c'est exactement le genre de divergence qui ne
se voit pas.

### Les charges se rendent par leurs rangs, et non par des tranches

Le déchiffrement se fait en place. Rendre une tranche du datagramme
l'emprunterait pour toute la durée du paquet, et l'appelant ne pourrait plus
ouvrir le suivant — or §12.2 en met plusieurs dans un datagramme.

Des rangs le laissent libre, et c'est lui qui découpe, puisque c'est lui qui
possède le tampon. La contrainte du protocole a donc dicté la forme de
l'interface, et non l'inverse.

### Un en-tête court ne peut être que le dernier

§12.2 : il ne porte pas de longueur. Les paquets à en-tête long, eux, disent où
ils s'arrêtent — c'est ce qui permet d'en coaliser plusieurs.

### Ce que les vecteurs de l'annexe A prouvent

Les deux `Initial` de RFC 9001 font mille deux cents et cent trente-cinq octets,
chiffrés et masqués. Les ouvrir met en jeu toute la chaîne, et **une seule des
six étapes fausse fait tout échouer**. C'est ce qu'aucun test écrit à la main ne
remplace : chaque morceau pris séparément peut être juste sans que le tout le
soit.

Le paquet du client rend sa trame `CRYPTO` de 245 octets suivie de 917 octets de
remplissage — soit exactement les 1162 que l'annexe annonce.

## Les flux QUIC (RFC 9000 §3, §4.1, §4.5, §4.6)

Un flux arrive dans le désordre et se lit dans l'ordre. Tout le reste de ce
module n'est que le moyen de tenir cette promesse-là.

### La fenêtre appartient à l'appelant, et sa taille EST la limite annoncée

`ams-quic` n'alloue pas. La fenêtre de réassemblage est donc fournie par
l'appelant, et les deux ne peuvent pas diverger : annoncer plus qu'on ne peut
retenir ferait perdre des octets qu'on a déjà acquittés, et annoncer moins ferait
attendre un pair qui a le droit d'envoyer.

### On ne peut pas retirer un acquittement

C'est la contrainte qui décide de tout dans le réassemblage. Une fois un paquet
acquitté, son contenu est à nous : le pair ne le renverra plus. Un réassembleur
qui jetterait ce qu'il ne peut pas ranger perdrait donc des octets **en
silence**, et le flux se figerait sans que rien ne l'explique.

D'où le refus explicite (`TooManyHoles`) plutôt que l'oubli, et une borne —
soixante-quatre intervalles — qu'un pair honnête ne peut pas atteindre : un
intervalle par paquet en vol au pire, et une fenêtre de trente-deux kibioctets
n'en laisse pas plus de vingt-huit sur un même flux.

### On réunit en insérant, et non après

Insérer d'abord puis réunir demande une place de plus le temps d'un appel — et
cette place-là manque exactement quand on comble le dernier trou, c'est-à-dire au
moment où le désordre DIMINUE. Un flux honnête se voyait fermer pour avoir rangé
ce qui manquait.

Défaut écrit, puis trouvé par le test qui comble les trous. Il n'aurait pas été
trouvé par le fuzz avant longtemps : il demande d'atteindre la borne, puis de
descendre.

### Une fenêtre trop courte se refuse

La règle — fenêtre aussi grande que la limite annoncée — est celle de
l'appelant. Une contrainte qu'on ne vérifie pas n'en est pas une : elle se
saurait en production, sous la forme d'un flux qui se fige. Et c'est le pire des
manquements possibles ici, puisqu'il fait exactement ce que ce module existe pour
empêcher.

### On range avant de compter

Si la place manque, rien ne doit avoir bougé. Un refus qui aurait déjà fait
monter le plus grand décalage laisserait le contrôle de connexion désaccordé de
ce que le flux dit — et l'écart ne se rattrape pas.

### C'est la somme des plus grands décalages, non le nombre d'octets

§4.1 : « the maximum of the sum of the absolute byte offsets of all streams ».
Compter les octets reçus ferait payer deux fois une retransmission, et un pair
honnête finirait par se voir fermer la connexion pour avoir renvoyé ce qu'on
n'avait pas reçu.

C'est pourquoi `Recv::on_stream` et `Recv::on_reset` rendent une PROGRESSION, et
non une longueur : le contrôle de connexion ne peut consommer que cela.

### La même arithmétique, deux fautes différentes

Dépasser la limite qu'on a annoncée est la faute du PAIR, et se dit par un
`FLOW_CONTROL_ERROR`. Dépasser celle qu'il nous a annoncée est la NÔTRE, et ne se
dit à personne : le pair fermerait la connexion sans explication. `Flow` porte
donc un côté, et la même opération rend deux fautes.

Rendre la nôtre plutôt que de la saturer en silence est ce qui la fait voir en
essai plutôt qu'en production.

### Une limite plus basse n'est pas une faute

§4.1 : « it is not an error to advertise a smaller limit, but the smaller limit
has no effect ». La refuser fermerait des connexions pour deux `MAX_DATA` arrivés
dans le désordre — ce qui arrive sans que personne n'ait tort. Il en va de même
pour `MAX_STREAMS` (§4.6), qui « MUST be ignored » s'il n'augmente pas.

### Une taille finale ne change pas

§4.5. C'est la même contradiction qu'une double longueur en HTTP/1.1 : deux
façons de savoir où un flux s'arrête, et rien pour les départager. QUIC la refuse
plutôt que de choisir, et ce module aussi — y compris APRÈS la fin du flux, car
§4.5 ne s'arrête pas à `Data Recvd`.

### Un flux annulé compte quand même sa taille finale

§4.5 : le receveur la compte dans son contrôle de connexion **même s'il n'a
jamais reçu ces octets**. C'est pourquoi `Send::reset` déclare exactement ce
qu'on a émis : moins se contredirait avec ce que le pair a déjà, plus lui ferait
réserver du crédit pour des octets qui ne viendront jamais.

### `Reset Read` est un état séparé

§3.2. Entre `Reset Recvd` et `Reset Read`, on sait que le flux est mort mais
l'application ne le sait pas encore, et c'est elle qui décide quand libérer ce
qui va avec. Lire ce qui était arrivé avant l'annulation ne ramène pas le flux
dans un état où il se terminerait normalement.

### Un `STOP_SENDING` n'est pas une fermeture, c'est une demande

§3.5 : on DEVRAIT répondre par un `RESET_STREAM`, mais rien n'oblige à le faire
dans l'instant — un `STOP_SENDING` peut croiser sur le fil le `FIN` qui rendait
la demande sans objet. C'est à l'appelant de décider, et `Send::stop_sending` lui
dit seulement qu'il y a une décision à prendre.

### On compte les flux par rang, et non par flux vivants

§4.6 : « Only streams with a stream ID less than (max_streams * 4 +
first_stream_id_of_type) can be opened ». Un flux fermé n'a pas rendu son rang ;
c'est un `MAX_STREAMS` qui rend du crédit, et lui seul.

Et ouvrir le rang N ouvre aussi tous ceux d'avant (§2.1) : les flux d'un type ne
s'ouvrent pas dans l'ordre, et un rang qui saute des numéros les crée
implicitement. Compter autrement laisserait des rangs jamais consommés, et le
plafond ne bornerait plus rien.

### Les quatre comptes sont indépendants

Deux types de flux, deux sens d'ouverture. Les confondre laisserait un pair
épuiser un crédit qu'on avait accordé pour autre chose.

### Les deux côtés d'un flux posent la même question

À la réception : « qu'est-ce qui est arrivé, et qu'est-ce qui manque ? » À
l'émission : « qu'est-ce qui est acquitté, et qu'est-ce qu'il faut renvoyer ? »
C'est le même calcul, sur les mêmes décalages, avec les mêmes façons de se
tromper. Il vit donc dans un seul ensemble d'intervalles, `Plages` : l'écrire
deux fois donnerait deux occasions de le rater.

## La machine d'état d'une connexion (RFC 9000 §8.1, §10 ; RFC 9001 §4.1, §4.9)

### Une connexion QUIC ne se ferme pas, elle s'éteint

Il n'y a pas de `FIN` à acquitter, pas de poignée de main de fermeture : un
`CONNECTION_CLOSE` part, et l'émetteur reste encore trois délais de
retransmission à répondre aux paquets en retard.

Disparaître tout de suite ferait répondre par un `Stateless Reset` au prochain
paquet retardé — c'est-à-dire dire à un pair qui n'a rien fait de mal que sa
connexion n'a jamais existé.

### La borne d'amplification est une propriété de sécurité, non de service

§8.1 : un serveur qui répond librement à une adresse qu'il n'a pas validée est
une machine à amplifier. L'attaquant écrit l'adresse de sa victime dans un
datagramme de mille deux cents octets, et le serveur envoie à cette victime ce
qu'il croit être une réponse.

D'où la borne de trois. Elle ne se règle pas : la monter donnerait un meilleur
levier à l'attaquant, la descendre empêcherait des poignées de main honnêtes
d'aboutir — un certificat ne tient pas dans 1200 octets.

Et le compte porte sur TOUS les octets reçus et attribués à la connexion, y
compris ceux des paquets qu'on a jetés. Ne compter que ce qu'on sait lire
donnerait moins de crédit à un pair honnête dont un paquet s'est perdu qu'à
celui qui n'envoie que du bruit.

### Un `Handshake` valide l'adresse, et c'est gratuit

§8.1 : ses clés ne se dérivent qu'après avoir lu les trames `CRYPTO` de
l'`Initial`, ce qu'un attaquant qui usurpe une adresse ne peut pas faire — il ne
voit pas la réponse. La preuve est donc dans le fait même d'avoir su déchiffrer,
et ne coûte aucun aller-retour supplémentaire.

### Les clés se jettent, et pas au même moment des deux côtés

§4.9.1 de RFC 9001 : le client jette ses clés `Initial` quand il ÉMET son premier
`Handshake`, le serveur quand il en TRAITE un. La différence n'est pas
cosmétique : elle vient de ce que chacun sait avec certitude de l'autre.

Les clés de l'espace applicatif, elles, n'ont pas de champ dans cette machine —
§4.9.3 ne parle que des clés `0-RTT`, qu'on n'offre pas (C6), et celles de
`1-RTT` vivent aussi longtemps que la connexion. Un booléen de plus serait un
état qu'aucun événement ne peut changer.

### Le délai effectif est le plus petit des deux NON NULS

§10.1. Prendre le minimum tout court ferait qu'un pair qui n'annonce rien —
c'est-à-dire qui accepte de rester indéfiniment — annulerait le délai de celui
qui en voulait un.

Et le plancher de trois délais de retransmission existe pour qu'un pair ne puisse
pas annoncer une milliseconde et faire expirer toute connexion avant la première
retransmission.

### Le délai ne repart à l'émission que pour le premier paquet

§10.1 : « if no other ack-eliciting packets have been sent since last receiving
and processing a packet ». Le remettre à chaque envoi laisserait un pair muet
nous retenir indéfiniment, à la seule condition qu'on parle.

### L'inactivité ferme en silence

§10.1 : pas de `CONNECTION_CLOSE`. Si le pair est parti, personne ne le lira ;
s'il est encore là, son propre délai vient d'expirer aussi.

### En fermeture, on répond de moins en moins souvent

§10.2.1 : « an endpoint could wait for a progressively increasing number of
received packets ». Sans cela, un pair qui continue d'émettre — parce qu'il n'a
pas reçu notre fermeture, ou parce qu'il le fait exprès — obtiendrait une réponse
par paquet, et l'on amplifierait au moment précis où l'on n'a plus rien à dire.

On répond au premier, au deuxième, au quatrième, au huitième : l'écart double, et
le coût total reste logarithmique.

### En drainage, on ne répond jamais

§10.2.2 : sans cette règle, deux pairs qui se répondent échangeraient des
`CONNECTION_CLOSE` jusqu'à ce que l'un des deux abandonne.

Et venant de `Closing`, l'échéance ne bouge pas : « the draining state ends when
the closing state would have ended ». La repousser laisserait un pair prolonger
notre état en fermant après nous.

### Le temps vient de l'appelant

Ce crate ne lit pas d'horloge (C1). Tous les instants et toutes les durées sont
en microsecondes, et c'est l'appelant qui les fournit. La machine dit quand il
faudra la rappeler ; elle ne se réveille pas toute seule.

### Ce que le fuzz vérifie ici, et qu'un test ne peut pas

Deux des invariants sont des propriétés d'ORDRE : elles ne tiennent pas dans un
appel, mais dans une suite d'appels quelconque. Un crédit qui dépasserait la
borne après une séquence particulière d'événements, une clé qui reviendrait, un
état qui remonterait la pente — un test les vérifie sur les séquences qu'on a
imaginées, le fuzz sur celles qu'on n'a pas imaginées.

## La machine de connexion HTTP/3 (§4.1, §5.2, §6.2, §7.2.4 de RFC 9114)

### Nous sommes le serveur, et cela simplifie beaucoup

Ce serveur ne pousse pas, ne promet pas, et n'ouvre aucun flux bidirectionnel.
Les états qu'un client aurait — attendre une promesse, tenir un compte de
poussées à soi — n'existent donc pas, et pas davantage les gardes qui les
auraient protégés.

### Une connexion HTTP/3 tient à trois flux, et ils ne se ferment pas

Le flux de contrôle et les deux flux QPACK sont critiques : §6.2.1 et §4.2 de
RFC 9204 disent que les fermer est une faute, et non un adieu. Il n'y en a qu'un
de chaque par sens, et un second est une faute aussi.

La raison est la même dans les deux cas : ces flux portent l'état que les autres
présupposent. Un flux de contrôle qui se ferme emporte le seul canal par où la
connexion s'entend ; un second prétendrait décrire le même état deux fois, et
rien ne dirait lequel croire.

`on_critical_stream_closed` ne rend jamais `Ok`, et c'est voulu : son type dit ce
que la RFC dit, plutôt que de laisser l'appelant croire qu'il existe une
fermeture bénigne.

### Un type de flux inconnu n'est pas une faute de connexion

§6.2 : « The recipient MUST NOT consider unknown stream types to be a connection
error of any kind. » On abandonne le flux, et rien de plus — c'est ce qui permet
à une extension d'ouvrir les siens sans casser les pairs qui ne la connaissent
pas.

### La règle de §6.2.1 passe avant celle de §7.2

« If the first frame of the control stream is any other frame type, this MUST be
treated as a connection error of type H3_MISSING_SETTINGS. » *Any other* ne fait
pas d'exception pour les trames qui n'avaient de toute façon pas leur place là.

Les deux règles ferment la connexion, mais pas avec le même code — et c'est le
code que le pair lira dans son journal pour comprendre ce qu'il a fait de
travers. Lui dire « trame inattendue » quand il a simplement oublié ses réglages
l'enverrait chercher au mauvais endroit.

Le premier jet vérifiait la place d'abord ; la divergence a été trouvée par le
fuzz, sur un `DATA` en première trame.

### Aucune fenêtre ne borne le flux de contrôle

§6.2.1 nous demande même de lui donner assez de crédit pour qu'il ne bloque
jamais. Un pair peut donc y écrire des `MAX_PUSH_ID`, des trames inconnues et des
`CANCEL_PUSH` sans fin : chacune coûte un traitement, et aucune ne fait
progresser quoi que ce soit.

C'est la même famille de défaut que *Rapid Reset* en HTTP/2 — un travail gratuit
qu'aucun compteur existant ne voit. Seul un progrès remet le compteur à zéro.

### Un `GOAWAY` ne remonte jamais, dans les deux sens

§5.2 en fait une faute `H3_ID_ERROR` à la réception, parce qu'un client a pu
réémettre ailleurs les requêtes qu'un `GOAWAY` précédent avait déclarées perdues.
Les réaccepter les ferait exécuter deux fois — pour un serveur de courrier, un
message livré deux fois.

Et la même règle vaut pour le nôtre, où c'est nous qu'elle protège de nous-mêmes.
§5.2 décrit l'extinction en deux temps qu'elle rend possible : d'abord le maximum,
pour que le client cesse d'ouvrir ; puis, une fois les requêtes en vol arrivées,
le rang réel de ce qu'on servira.

### Un `MAX_PUSH_ID` qui recule contredit ce qu'il a déjà autorisé

§7.2.7 ne parle que de l'augmenter. On ne pousse pas, et ce plafond ne sert donc
qu'à une chose : vérifier que le client ne se contredit pas. Le garder sans
l'employer serait inutile ; l'ignorer laisserait passer une contradiction qu'on a
le devoir de voir.

### La séquence d'un message est courte, et c'est tout l'intérêt

§4.1 : une section d'en-têtes, puis des `DATA`, puis au plus une section
terminale. Un `DATA` avant les en-têtes ou quoi que ce soit après la section
terminale est une faute de CONNEXION, et non de flux — parce qu'une telle suite
ne vient pas d'un pair qui s'est trompé sur une requête, mais d'un pair qui ne
sait pas ce qu'il fait.

Les trames inconnues, elles, ne font pas avancer la séquence et ne la rompent pas
(« before, after, or interleaved with other frames »).

Un flux qui se termine sans en-têtes, en revanche, ne condamne que lui-même : un
client qui abandonne sa requête en route n'a pas cassé la connexion.

## L'administration par l'API, et le jeton qui l'ouvre

Un mot de passe ouvre le courrier, la soumission et la supervision de SON compte.
Il n'ouvre pas l'administration, et cette limite est dans le code, non dans une
configuration : un réglage finirait par être basculé, et un compte compromis
deviendrait alors le serveur entier.

Restait une contradiction : les ressources d'administration existaient dans le
routage, exigeaient une portée `Admin`, et **aucun jeton que ce serveur sait
émettre ne la portait**. Elles étaient donc du code qu'aucune requête ne pouvait
atteindre.

### Le jeton se frappe là où vit déjà le secret

`air-mail-admin token <config> --login <nom>` scelle un jeton `Admin` avec le
secret que la configuration porte. C'est donc depuis la machine du serveur, par
qui peut lire ce fichier — **la même autorité que celle qui peut arrêter le
service ou lire les boîtes**. On n'en ajoute aucune, et l'affirmation de
l'en-tête d'`api.rs` reste vraie mot pour mot.

Un quart d'heure par défaut, douze heures au plus. C'est court, et c'est le
point : ce jeton ouvre le serveur entier, et un jeton qui traîne dans un
historique de terminal est un jeton volé. Le refrapper coûte une commande.

Le nom de compte n'a pas besoin d'exister : il ne désigne pas une boîte, il dit
QUI AGIT. Exiger un compte existant ferait croire que le jeton en ouvre la boîte.

### Le secret hexadécimal se lit à un seul endroit

Le serveur le lit pour vérifier les jetons, l'outil pour en frapper. Deux lectures
de la même chaîne auraient fini par différer — l'une acceptant une longueur
impaire, l'autre non — et un secret réputé bon d'un côté n'aurait plus été la même
clé de l'autre. `ams_api::key_from_hex` est donc unique, et rend **trois cas
distincts** : longueur impaire, caractère non hexadécimal, clé trop courte.

Trois cas, et non une faute unique, parce que celui qui lit ce refus a écrit la
configuration : il a le droit de savoir ce qu'il doit corriger. C'est l'exact
contraire de ce qu'on dit à un client de l'API, et pour la même raison — ce qui
apprend à qui sonde ne doit pas se dire, ce qui aide qui répare doit se dire.

### Une représentation de compte ne porte aucun secret

§3.2 de RFC 9110 : elle dit l'état d'une ressource. Le mot de passe est une
ressource à part, qui ne se lit pas — et la séparation n'est pas une question de
présentation : c'est ce qui rend **impossible** de fuir une empreinte en lisant un
compte.

### Voir et lever un bannissement

C8 punit sans que personne ne décide, et c'est tout l'intérêt. Mais un garde qui
punit sans qu'on puisse voir qui il punit est un garde qu'on ne peut pas corriger :
un exploitant dont le propre réseau se fait bannir n'aurait que le redémarrage pour
s'en sortir, et redémarrer effacerait aussi les peines méritées.

**Lever, c'est oublier — et non raccourcir la peine.** Effacer la seule date de fin
laisserait les compteurs qui l'ont déclenchée : le premier événement suivant
rebannirait la source, et l'exploitant croirait sa levée sans effet. C'est aussi ce
qui rend la place : une table pleine de peines cesse d'apprendre, et lever en
libère une.

La levée répond `204` qu'il y ait eu quelque chose à lever ou non. Une source non
bannie EST dans l'état demandé, et répondre `404` ferait de cette ressource un
moyen de SONDER qui est banni sans avoir à lister.

Le bannissement se dit en **temps restant**, et non en date : l'horloge du garde
compte depuis l'ouverture du serveur et n'a de sens que pour lui. Il dit aussi la
longueur du préfixe — sans elle, « 2001:db8:: » ne dirait pas qu'un `/64` entier
est puni, et un exploitant croirait n'avoir banni qu'une machine. Cette longueur
voyage dans un champ à part : une barre oblique dans un chemin ferait deux segments
d'un seul (§3.3 de RFC 3986), et le routage y verrait une autre ressource.

### Le magasin de comptes est modifiable pendant qu'on sert

Les comptes étaient un `Arc<Vec<Account>>` lu une fois au démarrage. C'était juste
tant que rien ne les changeait ; ouvrir l'administration en écriture le rend faux.

**UN INSTANTANÉ PAR OPÉRATION, ET NON UN VERROU TENU.** La vue rend un `Arc` et
relâche le verrou aussitôt. Une remise en cours garde donc la vue qu'elle avait au
début — un `RCPT` accepté ne doit pas devenir un `RCPT` refusé au milieu du `DATA`
parce qu'un administrateur passait par là. Tenir le verrou pendant une transaction
ferait l'inverse : une écriture d'administration attendrait qu'un pair lent finisse
de parler.

**ON ÉCRIT D'ABORD, ON PUBLIE ENSUITE.** Si l'écriture échoue, la vue en mémoire
n'a pas bougé et le serveur continue de servir la vérité qui est sur le disque.
L'ordre inverse ferait servir un compte qui disparaîtrait au prochain démarrage,
sans que rien ne l'ait dit.

**ET CE QU'ON PUBLIE EST CE QU'ON A RELU.** Toute modification est réencodée puis
relue par le décodeur du démarrage. S'il la refuse, la modification est refusée :
il devient **impossible** d'écrire un magasin sur lequel le serveur refuserait de
redémarrer. C'est aussi ce qui donne gratuitement toutes les invariantes — nom
licite, pas de nom en double, empreinte au-dessus du plancher, pas d'adresse
partagée entre deux comptes. Les redire ici en aurait fait une seconde liste, qui
divergerait le jour où l'une changerait.

Le remplacement du fichier passe par `rename`, avec deux `fsync` : le premier met
les octets sur le disque avant que le nom ne les désigne, le second met le `rename`
lui-même sur le disque. C'est la discipline du Maildir, pour la même raison.

### La carte des boîtes a dû devenir modifiable aussi

Conséquence qu'on ne voit qu'en écrivant : un compte créé n'a pas de boîte. La
carte était lue une fois au démarrage, et un compte neuf aurait pu s'authentifier
sans jamais rien recevoir. **Un demi-compte est pire qu'un refus, parce que rien ne
le dit.**

La boîte s'ouvre donc AVANT que le compte ne soit écrit : si elle ne peut pas
s'ouvrir, le compte n'est pas écrit et rien n'a changé. L'ordre inverse laisserait
un compte inscrit sans boîte, à réparer à la main. Un répertoire qui survit à un
échec n'est pas un problème : une boîte vide ne se distingue pas d'une boîte neuve.

**RETIRER UN COMPTE NE SUPPRIME PAS SA BOÎTE.** Effacer des messages est
irréversible, et rien dans « retirer un compte » ne demande cela — un administrateur
qui se trompe doit pouvoir revenir. C'est aussi ce que fait déjà
`air-mail-admin account remove`, et deux outils qui feraient deux choses du même mot
seraient un piège.

### Ce qu'on refuse se dit ICI, contrairement à une soumission

Un dépôt refusé rend toujours la même réponse, pour que la soumission ne serve pas à
énumérer les comptes. Un compte refusé, lui, DIT pourquoi : qui le lit tient un jeton
d'administration, donc l'autorité qui peut déjà lire la liste des comptes. Lui cacher
la cause ne protégerait rien et l'enverrait chercher au hasard.

C'est la même règle que pour le secret de scellement mal écrit, et le même critère :
ce qui apprend à qui sonde ne se dit pas, ce qui aide qui répare se dit.

### `POST` crée, `PUT` pose un état

`POST /v1/accounts` refuse un compte qui existe déjà — `409`, parce que la demande
est bien formée et que c'est l'ÉTAT qui l'empêche (§15.5.10 de RFC 9110) ; un `400`
enverrait le client relire un corps qui n'a rien à corriger.

`PUT /v1/accounts/{compte}` crée ou remplace, et redemander le même état deux fois
donne le même résultat (§9.3.4). Un `login` dans le corps qui contredirait le chemin
est refusé : §3.4 fait de l'URI l'identité de la ressource, et deux noms poseraient
la question de savoir lequel nomme le compte.

**CE QU'UNE RESSOURCE N'EMPLOIE PAS, ELLE LE REFUSE.** Un `PUT` sur le secret qui
accepterait un champ `addresses` en silence ferait croire au client qu'on a changé
ses adresses. Et l'absence d'un champ n'est pas une liste vide : l'un ne touche pas
aux adresses, l'autre les efface toutes.

## La soumission par l'API (`POST /v1/submissions`)

La ressource répondait `501`. Elle remet désormais **localement**, par le même
chemin que SMTP : `MaildirDelivery`, les mêmes écritures, le même magasin. Une
seconde façon de remettre aurait fini par diverger, et deux messages identiques
n'auraient pas eu le même sort selon la porte d'entrée.

### Un compte n'écrit qu'en son nom

Le `From:` doit être une adresse que le compte authentifié déclare. Sans ce
contrôle, un compte ouvert suffirait à écrire au nom de n'importe qui d'autre sur
ce serveur — et le destinataire n'aurait aucun moyen de le voir, puisque le
message serait par ailleurs parfaitement authentique.

**Les adresses de RÉCEPTION servent d'identités d'émission**, et c'est une
équivalence qu'on pose : un compte peut écrire depuis ce qu'il peut recevoir. Elle
est conventionnelle, et elle évite un second champ dans le magasin de comptes qui
pourrait diverger du premier.

### Ce serveur ne relaie pas, et le dit en refusant tout

Un destinataire qui ne mène à aucun compte d'ici fait refuser le dépôt ENTIER.
L'accepter à moitié laisserait l'expéditeur croire que son message est parti là où
il ne partira jamais. Même chose pour un destinataire qu'on ne sait pas lire :
l'écarter en silence remettrait le message à moins de monde que l'expéditeur ne
l'a demandé, et rien dans la réponse ne le lui dirait.

### Une seule réponse pour toutes les raisons de refus

En-tête illisible, `From:` qui n'est pas à soi, destinataire illisible,
destinataire d'ailleurs : la même. Les distinguer ferait de la soumission un moyen
d'**énumérer les comptes locaux** — « celui-ci passe, celui-là non » —, et un seul
compte ouvert suffirait alors à dresser la liste de tous les autres. C'est la même
règle que pour un refus d'identifiants, et elle vaut pour la même raison.

### Le `Bcc` ne part pas

§3.6.3 de RFC 5322 : une copie cachée est cachée. Le message remis est écrit sans
ce champ — **à tous**, y compris à celui qui y figure : il sait déjà qu'il l'a
reçu, et lui montrer la liste révélerait les autres. Rien d'autre ne change :
l'en-tête se réécrit champ par champ dans l'ordre où il est venu, et le corps se
recopie tel quel. Un message qu'on remanierait davantage ne serait plus celui que
l'expéditeur a signé.

`Bcc` reste en revanche un champ de DESTINATAIRES : ce qui le distingue est qu'il
ne figure pas dans le message remis, et non qu'il ne serait pas remis.

### Le type du corps se vérifie APRÈS le routage, et l'autre contrôle avant

Ce qu'un corps a le droit d'être dépend de la ressource, et la ressource n'est
connue qu'une fois le chemin résolu. Une soumission porte un message (§5.2.1 de
RFC 2046) ; tout le reste porte du JSON — et **pas l'inverse** : accepter un
message là où l'on attend du JSON ferait lire un message comme une représentation.

Ce qui ne dépend pas de la ressource — un corps sur un `GET`, un corps trop long —
se refuse toujours **avant** le routage : c'est de là que vient toute la famille de
la contrebande de requête, et on ne la laisse pas entrer le temps de savoir où elle
allait.

### Le découpage d'une liste d'adresses vit à un seul endroit

Une liste se coupe sur les virgules — mais une virgule entre guillemets, dans un
commentaire ou entre chevrons n'en est pas une. C'est la seule règle difficile, et
elle tient dans trois lecteurs qui disent où s'arrête ce qui n'est pas une adresse.

L'`ENVELOPE` d'IMAP et les destinataires d'une soumission coupent la même chose.
**Deux copies de cette règle auraient fini par différer**, et deux vues d'un même
message auraient alors désigné des destinataires différents. Les trois lecteurs ont
donc déménagé dans `ams-mime::address` ; le squelette de boucle, lui, se réécrit
sans danger — c'est ce qu'il parcourt qui est délicat, pas la façon de le
parcourir.

### Ce que l'essai de bout en bout a montré

Un essai lance le binaire, échange un jeton en HTTP/3, dépose un message en
`message/rfc822`, puis relit la boîte : le message est là, son sujet revient
décodé, et le fichier écrit sur le disque n'a plus son `Bcc`. C'est le maillon que
rien ne traversait.

Il a aussi rappelé deux choses au passage. Le serveur refuse de démarrer sur un
magasin de comptes lisible par tout le monde — un essai qui écrirait en `0644`
n'éprouverait donc pas le serveur qu'on livre. Et `cargo fmt` recolle les lignes
d'un littéral coupé par `\` : les espaces d'indentation deviennent alors un
repliement, l'en-tête ne se termine plus, et l'essai n'éprouve plus ce qu'il croit.
`concat!` ne se laisse pas faire.

## Le résumé d'un message, et pourquoi ce n'est pas une enveloppe

La liste de messages de l'API rendait `null` pour le sujet et l'expéditeur, et un
commentaire disait pourquoi : `Mailbox::info` doit rester **bon marché**, car la
session IMAP l'appelle pour chaque message qu'un ensemble pourrait désigner, y
compris ceux qu'il ne désigne pas. Y mettre la lecture d'un en-tête aurait défait
cette promesse pour les deux protocoles à la fois.

### Deux besoins contraires sur les trois points qui comptent

L'`ENVELOPE` de §7.5.2 de RFC 9051 et le résumé d'une liste REST ne demandent pas
la même chose :

- **le décodage.** L'une rend les octets tels quels — un client IMAP doit
  recevoir ce que le message porte, et pouvoir le vérifier. L'autre rend le sens,
  parce qu'un client REST affiche sans rien savoir de MIME.
- **la longueur.** Une enveloppe porte tous les destinataires, donc elle est aussi
  longue que son auteur l'a voulu — d'où l'écoulement par morceaux. Un résumé
  tient dans deux tampons dont on connaît la taille avant de lire.
- **le coût.** Une enveloppe se compose une fois par message affiché ; un résumé,
  pour toute une page.

Vouloir une seule fonction pour les deux donnerait à chacun les contraintes de
l'autre. D'où deux chemins, et `ams_mime::write_digest` à côté de
`write_envelope`.

### Ce qui borne cette voie n'est pas ce qu'on croit

La borne d'en-tête est **la même que celle de l'enveloppe**, et c'est délibéré :
une borne plus courte ferait diverger deux vues d'un même message — un sujet
visible en IMAP, absent de l'API, sans que rien ne dise pourquoi.

Ce qui borne, c'est le NOMBRE d'appels — une page de cinquante, jamais une boîte
entière — et la taille des tampons de sortie, qui viennent des RFC : §2.1.1 de
RFC 5322 pour une ligne, §4.5.3.1.3 de RFC 5321 pour un chemin.

### Le nom d'affichage n'est pas rendu, et c'est une décision

`"Votre banque" <pirate@example.test>` est un message dont le nom ment, et rien
dans la RFC 5322 ne l'interdit — c'est la forme ordinaire de l'hameçonnage.
L'adresse est la seule partie qu'un lecteur peut recouper avec ce qu'il connaît.
Un client qui veut le nom a l'`ENVELOPE` d'IMAP, ou le message lui-même.

De même, `sole_address` sert d'abord à trouver un DOMAINE : sans chevrons, elle
rend la valeur entière — blanc, plis et commentaires compris —, et le découpage du
domaine écarte ensuite ce qui traîne. C'est juste pour ce qu'elle sert, et
insuffisant pour ce qu'on affiche : ce qu'on rend doit porter une arobase et aucun
des octets qui ne font que l'entourer.

### Ce qui n'est pas rendu entier n'est pas rendu

Un sujet trop long pour son tampon rend `null`, et non sa moitié : le tronquer
ferait afficher un texte qui n'est pas celui du message — et, pire, un texte qu'on
aurait choisi de couper là. Même chose pour ce qui n'est pas de l'UTF-8 : §6.2 de
RFC 2047 laisse un mot encodé nommer un jeu qu'on ne sait pas convertir, et l'on
recopie alors tel quel plutôt que d'inventer une conversion. Ces octets-là ne sont
pas du texte JSON.

**Mais l'absence et le vide restent distincts** : un message sans `Subject:` rend
`null`, un `Subject:` vide rend `""`. Les confondre ferait mentir la liste dans
les deux sens.

### Un pli s'efface, il ne devient pas un blanc

Le blanc qui suit un `CRLF` appartient déjà à la valeur (§2.2.3 de RFC 5322) :
`Jean<CRLF> Dupont` vaut `Jean Dupont`, et remplacer le pli par une espace en
mettrait deux. C'est la règle que suit déjà l'`ENVELOPE`, et deux règles pour un
même pli donneraient deux textes pour un même message.

L'espace qui suit le deux-points, lui, appartient à la syntaxe et non au sujet :
`Subject: facture` a pour sujet « facture ». Le garder ferait trier et afficher de
travers chez tous les clients à la fois.

**Outillé par** : `fuzz_ams_mime_digest`, cinquante-quatrième cible. Elle éprouve
qu'on n'écrit jamais au-delà des tampons, qu'un texte rendu ne porte pas de fin de
ligne, qu'une adresse rendue en est une, et que le résultat ne dépend pas de la
place qu'on laisse.

## L'extinction en deux temps (§5.2 de RFC 9114)

Le signal d'arrêt lâchait chaque connexion sans un mot : le client attendait son
délai d'inactivité pour découvrir qu'il n'y avait plus personne, et n'apprenait
jamais lesquelles de ses requêtes n'avaient pas été traitées. §5.2 décrit
exactement la manœuvre qui manquait.

### D'abord l'identifiant maximal, puis le rang réel

« An endpoint MAY send multiple GOAWAY frames indicating different identifiers,
but the identifier in each frame MUST NOT be greater than the identifier in any
previous frame. » Le premier `GOAWAY` porte donc le maximum : il dit « n'ouvre
plus rien » **sans condamner une seule requête en vol**. Le second, après le délai
de grâce, porte le rang qui suit la dernière requête servie.

L'ordre inverse serait faux, et c'est la raison de la règle : un client a pu
rejouer ailleurs ce qu'un premier `GOAWAY` avait déclaré perdu, et réaccepter ces
requêtes les ferait exécuter deux fois.

Le délai de grâce vaut cinq secondes — un plafond, pas une attente : dès que
toutes les connexions se sont tues, on n'attend plus. Pendant ce temps on ne
répond plus aux clients neufs : monter une poignée de main complète pour envoyer
un `GOAWAY` dans la seconde ferait perdre du temps aux deux.

### Le refus d'une requête est une PROMESSE

§8.1 : `H3_REQUEST_REJECTED` dit que la requête n'a pas été traitée. C'est ce qui
permet au client de la rejouer ailleurs sans risquer de la faire exécuter deux
fois — un `H3_REQUEST_CANCELLED` ne dirait pas cela, et un flux qu'on laisserait
pendre ne dirait rien du tout.

Le refus arrive **avant la lecture** : retenir les octets d'une requête qu'on ne
servira pas, au moment même où l'on s'éteint, serait absurde. Mais on continue de
CONSOMMER ce que le pair écrit — un `RESET_STREAM` n'arrête que notre sens (§3.3
de RFC 9000), et ne pas lire figerait sa fenêtre.

### Ce qui a dû être construit dans le transport

`ams-quic` savait annuler un flux — `Send::reset` existait, et sa taille finale
comptait déjà pour le contrôle de flux —, mais **`ams-quic-tls` n'émettait jamais
la trame**. Il a fallu la poser dans le paquet, la retenir dans l'enveloppe qui
sert à la retransmission, et la terminer à l'acquittement.

Trois choses s'y sont apprises :

- **Une annulation ne se refait pas, elle se redit.** Les octets d'un flux se
  retransmettent en reculant un curseur ; celle-ci porte une taille finale qui ne
  changera plus, donc perdue elle repart identique (§13.3 de RFC 9000).
- **Elle ne s'efface qu'à l'acquittement**, et non à l'émission. S'effacer plus
  tôt laisserait un paquet perdu emporter l'annulation en silence, et le pair
  tiendrait pour ouvert un flux que nous croirions clos.
- **Un flux annulé n'émet plus un octet** (§3.3). Sans cette garde, l'assemblage
  du paquet aurait paniqué : il tient pour impossible le refus que `on_sent`
  oppose à un flux annulé.

### Un défaut que seul l'essai sur socket pouvait montrer

Le second `GOAWAY` était écrit, puis **jeté**. Une connexion en fermeture n'émet
plus que son `CONNECTION_CLOSE` : fermer dans le même geste que l'écriture
supprimait ce qu'on venait d'écrire. Les essais du conducteur ne pouvaient pas le
voir — leur transport de fer-blanc retient tout ce qu'on lui donne.

C'est l'essai qui lit les deux `GOAWAY` sur une vraie socket qui l'a montré, et
c'est la même leçon que la configuration TLS d'HTTP/3 : ce qui n'est éprouvé
qu'en pièces détachées laisse passer ce qui ne rate qu'à l'assemblage.

L'écoute émet donc entre les deux : elle écrit les `GOAWAY`, les fait partir,
ferme, puis fait partir les fermetures. Et le code de fermeture vient de
l'application — §20.2 de RFC 9000 garde l'espace applicatif au protocole qui
roule dessus, et le transport n'a pas à connaître `H3_NO_ERROR`.

## L'API REST : le routage (`ams-api`)

### C'est la première surface de ce serveur qu'aucune RFC ne décrit

SMTP, POP3, IMAP, HTTP, QUIC : jusqu'ici, chaque octet accepté ou refusé l'était
parce qu'un document le disait. Ici, c'est nous qui décidons — et c'est
précisément pour cela que les règles doivent être écrites d'un seul endroit, sous
une forme qui se vérifie.

### On ne normalise pas : on refuse

Presque toute faute d'autorisation d'une API vit dans l'écart entre deux
écritures d'un même chemin. `/v1/accounts/marc`, `/v1/accounts/./marc`,
`/v1//accounts/marc` : trois chaînes, une ressource. Si le contrôle d'accès
regarde la chaîne et le service regarde la ressource, il existe une écriture qui
passe l'un et atteint l'autre.

Normaliser ne résout pas cela, **cela le déplace** : il faut alors que tout le
monde normalise pareil, y compris les intermédiaires, y compris demain. Refuser
n'exige d'accord avec personne : une seule écriture est acceptée, et c'est la
plus simple.

### On découpe avant de décoder, et l'on juge après

Les deux moitiés se contredisent en apparence, et ne se contredisent pas : le
découpage regarde une SYNTAXE — où sont les séparateurs — et le jugement regarde
un SENS — que dit ce segment.

Découper après décoder ferait d'un `%2F` un séparateur, et `a%2F..%2Fb`
deviendrait trois segments dont un `..`. Juger avant décoder laisserait passer
`%2e%2e`, qui s'écrit avec six octets dont aucun n'est un point et se décode en
`..`.

**Le premier jet faisait la seconde faute**, et un test l'a trouvée.

### La longueur se mesure après décodage, pour la même raison

Un nom de 255 octets s'écrit sur 255 octets, ou sur 765 s'il est entièrement
encodé. Mesurer la forme reçue ferait accepter ce nom dans une écriture et le
refuser dans l'autre — deux réponses pour une ressource.

**Défaut écrit puis trouvé par le fuzz**, sur un aller-retour qui réencodait ce
qu'on venait de décoder.

### « Une seule écriture » aurait été une propriété fausse

§6.2.2.2 de RFC 3986 déclare équivalentes les écritures qui ne diffèrent que par
le percent-encodage des caractères non réservés. La propriété juste est
l'aller-retour : réencoder ce qu'on a décodé doit redonner la même ressource.
Sans elle, il existerait un nom que le serveur accepte mais ne sait pas
désigner — et les deux moitiés du serveur ne parleraient plus du même objet.

### La chaîne vide ne peut désigner qu'une absence

Un segment vide est refusé au décodage. Il n'existe donc AUCUN segment valide
égal à `""`, et un accesseur qui rend `""` hors des bornes ne peut pas se
confondre avec un segment réel.

C'est ce qui permet à la table de routage de n'avoir aucune garde sur l'absence.
Le premier jet en avait une par accès — une douzaine de branches qu'aucun chemin
ne pouvait emprunter, et que la couverture a signalées une à une.

### Une ressource, puis une méthode — et non l'inverse

Le chemin dit CE QU'ON DÉSIGNE ; la méthode dit CE QU'ON EN FAIT. Les confondre
en une seule table rendrait impossible la distinction que §15.5.6 de RFC 9110
exige : 404 quand la ressource n'existe pas, 405 avec un `Allow` quand elle
existe mais pas avec ce verbe.

Ce n'est pas de la politesse. Un client qui reçoit 404 sur un `PATCH` ne sait pas
s'il s'est trompé de chemin ou de verbe, et réessaiera les deux.

### Chaque ressource porte sa portée, dans le même `match`

Ajouter une ressource sans lui donner de portée **ne compile pas**. C'est
l'inverse d'une liste de contrôle tenue à part, qui se désynchronise au premier
ajout — et dont le premier symptôme est une ressource servie sans droit.

Le domaine ne dépend que du chemin, le droit ne dépend que du verbe. Une
ressource qui aurait besoin d'échapper à cette règle serait le signe qu'elle en
mélange deux.

### `HEAD` demande le même droit que `GET`

§9.3.2 : il rend les mêmes en-têtes. Le laisser passer plus facilement rendrait
lisible par sa longueur ce qu'on refusait de rendre.

### L'empreinte d'un compte n'a aucune méthode de lecture

`/v1/accounts/{compte}/password` ne sert que `PUT`. C'est ce qui permet à
`GET /v1/accounts/{compte}` d'exister sans jamais rendre une empreinte : il n'y a
pas de représentation du compte qui la contienne.

### 404 pour ce qui n'existe pas ET pour ce qu'on n'a pas le droit de voir

La différence entre les deux réponses **est** l'information « cette ressource
existe », et un client sans aucun droit pourrait la collecter en balayant. 403
reste pour ce qui est visible mais interdit.

Et le message ne nomme jamais la règle touchée : « le chemin est refusé », et non
« le segment 3 contient un `..` ». La seconde formulation apprend à qui sonde
laquelle contourner. Le journal du serveur, lui, a le droit d'être précis — il ne
va pas au client.

### Quatre domaines qui n'ont rien à voir entre eux

Lire son courrier, administrer les comptes, déposer un message, regarder les
compteurs. Le premier ne doit jamais donner le deuxième : un jeton de client de
messagerie qui pourrait créer un compte serait un jeton d'administration déguisé.

Et la lecture n'est pas l'écriture — la distinction coûte un bit et évite la
faute la plus commune : un jeton donné pour consulter et qui pouvait effacer.

La portée vide est le défaut, de sorte qu'un jeton mal construit n'ouvre rien
plutôt que tout.

### Un identifiant n'a qu'une écriture

« 12 », et ni « +12 », ni « 012 », ni « 0x0c ». Chacune désigne le même message,
et chacune est une seconde clé pour un cache ou pour un journal.

Et la vérification est sur CHAQUE route qui en porte un, pas seulement la plus
courte : chacune est une porte, et une porte oubliée suffit.

## L'API REST : les jetons porteurs

### Ce n'est pas un JWT, et c'est la décision principale

Un JWT porte son algorithme DANS le jeton, dans un champ `alg` que le
vérificateur est censé lire pour savoir comment vérifier. C'est demander à un
message non authentifié comment l'authentifier, et deux familles d'attaques
entières vivent dans cette question : `alg: none`, qui supprime la vérification,
et la confusion `RS256` → `HS256`, qui fait vérifier une signature avec la clé
publique prise pour un secret partagé.

Ce jeton n'a pas de champ d'algorithme. Sa version en fixe un seul, et il n'y a
qu'une version. Il n'existe donc rien à négocier, et par conséquent rien à
confondre.

### L'ordre de vérification est tout

1. on décode l'écriture — et l'on refuse ce qui a plusieurs formes ;
2. on découpe la structure, **sans rien en croire** ;
3. on vérifie le sceau, sans jamais s'arrêter plus tôt ;
4. **et alors seulement** on interprète les champs.

Intervertir 3 et 4 ferait agir sur une expiration, une portée ou un nom de compte
que personne n'a authentifiés — c'est-à-dire sur ce que l'attaquant a écrit.

### HMAC est écrit ici, et vérifié contre RFC 4231

HMAC n'est pas une primitive : c'est une construction de quinze lignes au-dessus
d'un hachage, et RFC 4231 en donne sept vecteurs d'essai. Ces vecteurs prouvent
le résultat, là où appeler une bibliothèque ne prouve que la provenance.

Et l'écrire ici rend infaillible ce qui ne l'était pas : le constructeur des
bibliothèques HMAC rend un `Result` qu'aucune clé ne peut faire échouer, donc une
branche qu'aucun essai ne peut atteindre.

**Les motifs des vecteurs se construisent, ils ne se transcrivent pas.** Le
premier jet les recopiait à la main ; deux des sept étaient faux — un compte
d'octets répétés, chaque fois. Un vecteur mal transcrit ne prouve plus rien : il
fait échouer un code juste, ou passer un code faux.

### La comparaison est la moitié qui compte

Un sceau juste vérifié avec un `==` ne protège rien. `==` s'arrête au premier
octet qui diffère, et le temps qu'il met dit combien d'octets étaient bons : on
devine alors le sceau octet par octet, en trente-deux fois deux cent cinquante-six
essais au lieu de deux à la puissance deux cent cinquante-six.

### Une seule écriture par jeton

§3.5 de RFC 4648 : « the pad bits MUST be set to zero by conforming encoders », et
un décodeur qui les ignore accepte plusieurs écritures d'une même valeur.

Pour un jeton porteur, ce n'est pas une subtilité d'encodage : c'est une liste de
révocation qui ne reconnaît plus le jeton qu'elle a révoqué, ou un compteur
d'usage qu'on remet à zéro en changeant un caractère.

**Le calcul de ces bits est plus subtil qu'il n'y paraît.** Un groupe de `n`
caractères porte `6n` bits, dont `8(n-1)` font des octets ; le reste est du
remplissage. Le premier jet comptait les bits des caractères ABSENTS — douze au
lieu de quatre — et le masque couvrait alors les données elles-mêmes : « Zg », le
vecteur de §10 de RFC 4648 pour « f », se refusait. Trouvé par les vecteurs.

### Un jeton ne se révoque pas tout seul

Il se vérifie sans consulter quoi que ce soit — c'est ce qui le rend utilisable
sans état. Sa seule fin garantie est donc son expiration, et plus il vit, plus
longtemps un vol reste utile. D'où la borne de douze heures, vérifiée **à
l'émission** : la vérifier seulement à la lecture laisserait circuler des jetons
qu'on refuserait ensuite sans que personne ne comprenne pourquoi.

Et l'identifiant qu'il porte est ce qui rend une révocation possible : sans lui,
deux jetons du même compte avec la même expiration seraient identiques, et
révoquer l'un révoquerait le compte.

### Un jeton expiré se distingue d'un jeton faux, et cela ne coûte rien

On ne l'atteint qu'après un sceau valide : le dire n'apprend donc rien à qui
forge. Et cela apprend au client honnête qu'il doit se réauthentifier plutôt que
de croire son jeton refusé.

### Une clé ne s'affiche pas

Pas de `PartialEq`, et un `Debug` qui écrit `Key(<secret>)`. Une clé qui apparaît
dans un journal n'est plus une clé.

### Un seul espace après `Bearer`

§11.1 de RFC 9110 rend le nom du schéma insensible à la casse — le refuser
écarterait des clients conformes. Mais §11.4 tolère des espaces supplémentaires,
et les accepter donnerait deux écritures d'un même en-tête : c'est la valeur
entière qu'un journal ou un cache retient. Un jeton ne porte de toute façon
aucune espace.

## L'API REST : les représentations JSON

### Échapper n'est pas une formalité, c'est la sécurité entière

Presque tout ce que cette API rend vient d'ailleurs : un nom de boîte qu'un
client a choisi, un sujet qu'un inconnu a écrit, une adresse qu'un serveur
distant a envoyée. Un seul guillemet non échappé dans l'un d'eux ferme la chaîne,
et ce qui suit devient de la STRUCTURE — des champs que personne n'a voulus, dans
un document que le client croira de nous.

C'est la même faute que l'injection SQL, avec le même remède : ne jamais
concaténer, toujours passer par un écrivain qui sait ce qu'il écrit.

On échappe au-delà de ce que §7 de RFC 8259 exige. `<`, `>` et `&`, parce qu'un
document JSON finit parfois dans une page HTML et qu'un `<` non échappé y ouvre
une balise. `U+2028` et `U+2029`, licites en JSON, parce qu'ils **terminent une
ligne en JavaScript** : ce n'est pas notre faute, mais c'est notre client qui
plante.

### La structure est tenue par le type, et `finish` refuse l'inachevé

Un écrivain qui laisserait poser `{` puis `]` produirait un document illisible qui
partirait tout de même avec un 200. Et un JSON tronqué servi avec un 200 est pire
qu'une erreur : le client le lit à moitié, et croit avoir tout.

### Pas de nombres à virgule, dans un sens comme dans l'autre

§6 laisse la précision à l'implémentation et prévient que seuls les entiers de
-(2^53)+1 à (2^53)-1 sont sûrs d'être interopérables. Un flottant écrit ici serait
relu ailleurs avec une autre précision. Cette API n'a de toute façon que des
entiers à rendre : ce qui n'existe pas ne peut pas diverger.

### Le type de problème vient du code d'état, et non de la raison

C'est la décision qui compte dans les documents d'erreur. `NoSuchResource` et
`Forbidden` répondent toutes deux 404, précisément pour que « cette ressource
existe » ne se lise pas dans la réponse. Si le `type` venait de la raison, il
rendrait immédiatement la distinction qu'on venait d'effacer.

En le dérivant du code, l'indiscernabilité devient **structurelle** : deux raisons
qui partagent un code partagent nécessairement un type. Il n'y a plus de règle à
maintenir, seulement une fonction — et un essai vérifie que les deux documents
sont identiques octet pour octet.

Par la même logique, toutes nos fautes internes disent la même phrase : les
distinguer apprendrait au client ce que notre code a fait de travers, ce à quoi
il ne peut rien. Le journal du serveur, lui, garde la raison exacte.

### On n'est jamais seul à lire un corps JSON

Un corps traverse souvent plus d'un logiciel : un mandataire qui journalise, une
passerelle qui filtre, et nous. Si deux d'entre eux ne lisent pas la même chose
dans les mêmes octets, le filtre protège un document que le serveur ne verra
jamais.

Le lecteur refuse donc tout ce sur quoi les analyseurs divergent, même quand la
RFC le tolère :

- **les clés répétées** — §4 dit seulement « SHOULD be unique », et chaque
  analyseur en fait ce qu'il veut. `{"admin":false,"admin":true}` est le cas
  d'école ;
- **ce qui suit la valeur racine** — `{"a":1}{"b":2}` fait un document pour nous
  et deux pour un lecteur en flux ;
- **les échappements dans les clés** — savoir lequel de deux noms équivalents
  gagne est une question qu'on préfère ne pas poser, et les refuser rend la
  détection des doublons exacte ;
- **les virgules finales, les zéros de tête, les moitiés de paire
  d'indirection** — chacune a au moins deux interprétations répandues, dont
  certaines silencieuses.

Aucun client honnête n'écrit rien de tout cela.

### Le lecteur ne récurse pas

La pile d'imbrication est un tableau de taille fixe. Un corps qui n'est que cent
mille crochets ouvrants ne fait donc pas grandir la pile d'appels : il se heurte à
une borne, et se refuse.

### On ne décode que ce que l'appelant demande

La plupart des chaînes d'un corps n'ont aucun échappement : les rendre telles
quelles évite de copier, et évite surtout d'exiger un tampon pour chacune. Ce qui
en a se décode à la demande.

Et le signe d'un nombre est séparé de sa grandeur : aucun type entier de Rust ne
porte à la fois `u64::MAX` et les négatifs, et en choisir un obligerait à refuser
à la LECTURE ce que l'appelant aurait peut-être accepté.

### Ce que le fuzz vérifie ici, et qu'aucune moitié ne pourrait prouver seule

C'est la seule cible où l'écriture et la lecture d'un même format se font face.
Cela permet l'aller-retour : **ce que l'écrivain produit, le lecteur le relit à
l'identique.** Si l'un échappe mal ou si l'autre décode mal, la propriété s'en
aperçoit — sur des chaînes qu'on n'a pas choisies.

S'y ajoutent quatre invariants qui ne tiennent pas dans un appel : un document
accepté est équilibré et fini, aucune de ses clés n'est répétée ni échappée,
chacune de ses troncatures se refuse, et le lecteur avance toujours — un corps de
`n` octets rend au plus `n` événements, donc la boucle de l'appelant se termine.

## Le raccordement HTTP : la session (`ams-session::http`)

### Écrite une fois, servie par deux protocoles

HTTP/2 et HTTP/3 ne partagent aucun octet de cadrage, mais ils produisent tous
deux un `RequestHead` : une méthode, une cible, des champs. Tout ce qui suit —
router, authentifier, autoriser, refuser — ne dépend que de cela.

L'écrire deux fois, ce serait se donner deux occasions de l'écrire différemment,
et une différence entre les deux moitiés d'un même serveur est exactement ce
qu'un attaquant cherche : il lui suffirait de choisir le protocole où la règle
manque.

### Elle ne touche à rien, et c'est tout son objet

Cette session ne lit aucune boîte, ne vérifie aucun mot de passe, n'écrit aucun
message. Elle décide, et rend à l'appelant ce qu'il reste à faire — la même forme
que les sessions SMTP, POP3 et IMAP, et pour la même raison : une machine qui
n'attend jamais n'a besoin ni d'horloge, ni de disque, ni de réseau (C1).

### Trois refus précèdent le routage

Ce qui vaut pour toute ressource se vérifie avant de savoir laquelle est visée :
sinon, il existerait une ressource dont le chemin, à lui seul, ferait sauter une
règle générale.

1. **Le schéma doit être `https`.** La grammaire d'`ams-proto-http` accepte les
   deux et dit elle-même que « que `http` soit recevable est une question de
   POLITIQUE ». C'est ici qu'on la tranche (C4).
2. **Un corps n'est permis que là où il a un sens.** §9.3.1 de RFC 9110 : « content
   received in a GET request has no generally defined semantics ». Ce qui n'a pas
   de sens défini se lit différemment d'un logiciel à l'autre, et c'est de là que
   vient toute la famille de la contrebande de requête.
3. **Le type d'un corps doit être celui qu'on lit.** Les paramètres sont admis
   (§8.3), la casse ne compte pas (§8.3.1), mais le type lui-même doit être
   exactement le nôtre.

### Le tampon se partage en trois, et c'est ce qui rend le compte utilisable

Le chemin décodé, le jeton déchiffré, la réponse. Le premier jet déchiffrait le
jeton dans un tampon local, et cherchait ensuite le nom de compte dans l'écriture
du jeton — qui est encodée, donc ne le contient pas. Trois parts disjointes du
tampon de l'appelant font vivre le nom aussi longtemps que la réponse, sans
qu'aucune n'écrase l'autre.

### Une durée de vie impossible se refuse au montage

Au-delà de ce qu'un jeton peut vivre, chaque échange d'identifiants répondrait
500 — une faute de configuration qui ne se verrait qu'en production, requête après
requête. `Http::new` la refuse une fois pour toutes.

### Ce qu'on n'écrit pas compte autant

Pas de `server` : nommer le logiciel et sa version à qui demande, c'est répondre à
la première question de tout balayage.

Et deux champs sur **toute** réponse :

- `cache-control: no-store`, parce que ce qu'on rend dépend du jeton présenté, et
  qu'un intermédiaire qui garderait une réponse la servirait au compte suivant ;
- `x-content-type-options: nosniff`, parce qu'un JSON servi à un navigateur qui
  devine le type peut se faire lire comme du HTML — et ce qu'il porte vient
  d'ailleurs.

Un 401 porte en plus un `WWW-Authenticate` (§3 de RFC 6750), sans quoi un client
honnête ne peut que deviner comment s'authentifier.

### Un refus d'identifiants ne dit pas ce qui cloche

Ni « ce compte n'existe pas », ni « ce mot de passe est faux », ni « ce corps est
mal formé » : les trois se répondent à l'identique, sans quoi la forme de la
réponse dirait laquelle des trois choses on a réussie. C'est la même règle que
pour `AUTH` en SMTP.

### La bonne formulation de « aucune réponse ne redit ce que le client a écrit »

Le premier jet de la cible de fuzz cherchait les octets du client dans la
réponse. C'était plus faible ET faux : un client peut copier notre propre document
d'erreur et l'envoyer comme corps, ce que le fuzz a trouvé en quelques secondes.

Ce qui compte n'est pas que la réponse DIFFÈRE de l'entrée, c'est qu'elle n'en
DÉPENDE pas. La propriété juste est donc : **un refus est tiré d'un vocabulaire
fini**, écrit d'avance — l'un des dix documents que les dix raisons produisent, et
rien d'autre. Ajouter une raison sans l'ajouter à ce vocabulaire fait échouer la
cible, ce qui est exactement ce qu'on veut : une réponse qu'on n'a pas prévue est
une réponse qu'on n'a pas relue.

## Les représentations des ressources (`ams-session::http::render`)

### Le magasin lit, ce module écrit

Rien ici n'ouvre un fichier. L'appelant a lu la boîte — c'est son travail, et il
a le droit d'attendre — puis il passe ce qu'il a lu sous une forme que cette
crate sait rendre. La séparation n'est pas une élégance : c'est ce qui permet à
ces représentations d'être éprouvées exhaustivement, sans disque et sans horloge
(C1).

### Un UID n'est pas un rang, et c'est la décision principale

IMAP a deux façons de désigner un message : son numéro de séquence — sa place
dans la boîte — et son UID. Le premier CHANGE quand un message est effacé : le
message numéro 4 d'hier est le numéro 3 d'aujourd'hui.

Une API où l'on agit par requêtes séparées ne peut pas s'en servir. Un client qui
lirait la liste puis effacerait « le troisième » effacerait un autre message si
une livraison s'est glissée entre les deux appels. **Cette API ne connaît donc que
des UID**, et le mot « rang » n'y apparaît nulle part.

### Et un UID ne vaut que sous son `uidvalidity`

§2.3.1.1 de RFC 9051 : quand une boîte ne peut plus garantir la stabilité de ses
UID, elle change d'`UIDVALIDITY`, et tous les UID connus deviennent caducs. Il
accompagne donc **toute** représentation qui porte un UID.

### La pagination est par UID, et non par décalage

Une page repérée par « les vingt suivants à partir du rang 40 » se déplace dès
qu'un message arrive ou disparaît : le client voit deux fois le même message, ou
en saute un, sans jamais s'en apercevoir. Un curseur sur l'UID ne bouge pas.

Et la fin d'une pagination s'écrit `null`, non par l'absence du champ : un client
qui cherche `next` doit trouver une réponse, et non avoir à distinguer « il n'y a
plus rien » de « ce serveur ne pagine pas ».

### Les dates sont des nombres

Des secondes depuis l'époque, et non une chaîne. Un nombre n'a qu'une écriture ;
une date en a autant que de fuseaux, de décalages et de conventions de secondes
intercalaires — et deux logiciels qui l'écrivent différemment ne trient plus
pareil. Le client la met en forme, puisque c'est lui qui sait pour qui.

### Les drapeaux portent leurs noms d'IMAP

Deux vocabulaires pour la même chose finiraient par diverger, et un client qui
parle les deux ne saurait plus lequel croire — alors que c'est le même serveur, et
souvent la même boîte, qu'il regarde par deux fenêtres.

**Conséquence qu'il a fallu apprendre :** cinq des dix noms commencent par une
barre oblique inverse, qu'aucun JSON ne peut écrire nue. Ils sont donc TOUJOURS
échappés, et un lecteur qui se contenterait des chaînes non échappées refuserait
`\Seen` — le drapeau le plus employé de tous. Défaut écrit, puis trouvé par le
premier essai qui a nommé un drapeau système.

### On pose et l'on ôte, on ne remplace pas

Un remplacement complet des drapeaux écrase ce qu'un autre client vient de
poser : deux fenêtres ouvertes sur la même boîte se défont mutuellement, et
personne ne voit passer le conflit. Poser et ôter ne touchent que ce qu'on nomme.

Et poser puis ôter le même drapeau se refuse : choisir lequel l'emporte serait
inventer une règle que le client ne connaît pas.

### Un champ inconnu se refuse, sur une modification

Ailleurs, ignorer ce qu'on ne comprend pas est la bonne façon de rester
compatible. Sur une MODIFICATION, non : l'ignorer ferait croire au client qu'on a
fait ce qu'il demandait.

### La santé ne dit que « oui »

Pas de version, pas de date de construction, pas de nom de machine. Ce serait un
champ `server` sous un autre nom — et cette ressource-ci est justement celle qu'un
balayage interroge en premier.

### On n'écrit pas ce qu'on ne sait pas lire

C'est le défaut que le fuzz a trouvé, et il valait le détour. L'écrivain JSON
pouvait produire deux clés identiques dans un objet, ou une clé échappée — deux
choses que notre propre lecteur refuse, à juste titre.

Un écrivain qui peut produire un document que notre lecteur rejette est une
asymétrie, et les asymétries de ce genre finissent chez le client : il reçoit un
document que son analyseur lit autrement que le nôtre, ou pas du tout.

L'écrivain refuse donc désormais, comme le lecteur : les clés répétées, plus de
champs qu'on n'en retient, et les noms de champ qui ne sont pas des identifiants
ASCII. **La borne des deux côtés est la même, et ce n'est pas une coïncidence.**

## L'ALPN : ce qu'on annonce, et où l'on l'assemble

### `h2`, et rien d'autre

HTTP/1.1 n'est pas servi (C6) : son cadrage est textuel et sa longueur se déduit
de deux champs qui peuvent se contredire, d'où toute la famille des attaques par
contrebande de requête. Il n'a donc rien à faire dans une liste ALPN.

§3.4 de RFC 9113 : un client qui veut parler HTTP/2 sur TLS l'annonce par ALPN,
et le serveur le confirme. Comme on n'annonce que `h2`, un client qui n'offre que
`http/1.1` voit sa poignée de main échouer — **c'est le bon endroit pour dire
non**, puisque refuser après coup obligerait à répondre dans un cadrage qu'on ne
sait pas écrire.

### Une fonction, et non un paramètre

Une liste passée par l'appelant se remplirait un jour de `http/1.1` — « juste pour
un client ancien ». Or annoncer un protocole qu'on refuse de servir est pire que
de ne pas l'annoncer : le client le négocie, croit avoir accordé, et se voit
refuser après la poignée de main. `ams_tls::alpn()` rend toujours la même liste,
et c'est la seule qui soit sanctionnée.

L'essai vérifie l'absence autant que la présence : ni `http/1.1`, ni `http/1.0`,
ni `h2c`, ni `http/0.9`. C'est cette absence-là qui porte la garantie.

### Et pourquoi l'assemblage ne vit pas dans `ams-tls`

Poser cette liste sur une configuration demande une configuration, donc un
certificat — que cette crate ne peut pas fabriquer sans matériel, et qu'on ne
versionne pas.

**Le seuil de couverture ne mesure que les crates du périmètre sans
entrée-sortie**, et il ne lance que leurs essais. Une ligne d'assemblage posée
dans `ams-tls` ne serait donc couverte que par un essai d'intégration qui n'y
compte pas — ou bien il faudrait fabriquer un certificat dans les essais
unitaires, et faire dépendre le seuil de la présence d'`openssl` sur la machine.
Une fragilité qu'on ne veut pas dans un gate.

La découpe suit donc ce que chaque morceau peut prouver seul : **ce qu'on annonce
se vérifie sans rien, l'assemblage demande de quoi assembler.** Le second vit dans
l'écoute qui s'en sert, avec un essai d'intégration qui fabrique un certificat à
la volée.

## L'écoute HTTP/2 (`ams-loop-tokio::http`)

### Il n'y a pas de HTTP en clair, et ce n'est pas un réglage

SMTP, POP3 et IMAP montent en TLS par `STARTTLS`, et servent en clair quand aucun
certificat n'est nommé. Cette écoute-ci ne le peut pas : elle porte des jetons
porteurs, et un jeton qui traverse un réseau en clair est un jeton volé. La
configuration TLS n'est donc **pas** un `Option` — sans certificat, il n'y a pas
d'écoute HTTP du tout (C4).

### L'ALPN se vérifie, même en n'annonçant que `h2`

Un client qui n'envoie aucune extension ALPN négocie « rien » **sans que la
poignée de main échoue**, et §3.4 de RFC 9113 en fait une faute. Le refus après
coup ne coûte rien de plus, mais il faut le poser explicitement : la seule
présence d'une liste d'un élément ne suffit pas.

Un client qui n'offre que `http/1.1`, lui, voit sa poignée de main échouer. C'est
le bon endroit pour dire non : refuser après obligerait à répondre dans un cadrage
qu'on ne sait pas écrire.

### Une requête à la fois, et c'est annoncé

`SETTINGS_MAX_CONCURRENT_STREAMS = 1`. Entrelacer sert plus vite, mais demande de
retenir autant de requêtes à demi lues que de flux ouverts — donc de laisser le
pair décider combien de mémoire on garde. C7 tranche, et le pair reçoit le réglage
avant sa première requête.

### La boucle conduit, une interface répond

Tout ce qui touche au magasin vit derrière le trait `Api` : la boucle n'ouvre
aucune boîte et ne connaît aucun compte. C'est la même séparation qu'entre une
session et sa politique, et pour la même raison — ce qui décide et ce qui exécute
ne se vérifient pas de la même façon.

L'autorisation est faite **avant** l'appel : recevoir `Api::serve` veut dire qu'un
jeton scellé par notre clé, non expiré, ouvrait la portée que la route exige.
Cette interface n'a donc rien à revérifier, et rien à décider sur l'identité de
qui appelle.

Et l'identifiant qui distingue un jeton des autres du même compte vient de
l'appelant, lui aussi : une source d'aléa est une dépendance, et les dépendances
entrent par l'appelant.

### Deux règles que la relecture a imposées

**Le bloc d'en-têtes se décode même quand le flux est refusé.** La table HPACK est
commune à toute la connexion : sauter un bloc décalerait tous les suivants, et le
pair et nous ne lirions plus les mêmes en-têtes sans qu'un seul cadre soit fautif.

**Un corps qui déborde ne se tronque pas.** On cesse d'écrire, et la session voit
un corps plus court que ce qui était annoncé — ce qu'elle refuse. Tronquer en
silence ferait agir sur ce que le client n'a pas demandé.

### Ce que l'essai de bout en bout prouve, et ce qu'il ne peut pas

Le client est écrit à la main et **n'emploie pas notre encodeur HPACK** : les
en-têtes partent en représentations littérales sans indexation, que §6.2.2 de
RFC 7541 impose à tout décodeur d'accepter. C'est donc bien notre décodeur qui est
mis à l'épreuve, par des octets qu'il n'a pas produits.

**L'autoréférence qui demeure est du côté des réponses** : pour lire un code
d'état il faudrait décoder du HPACK, et le seul décodeur à portée est le nôtre.
L'essai contourne le problème plutôt que de le masquer — il vérifie les CORPS, qui
ne sont pas comprimés, et nos documents d'erreur portent leur code d'état à
l'intérieur.

Ce qui reste hors de portée : qu'un vrai client tiers nous lise. Cela demande un
vrai client tiers, comme `starttls.rs` emploie un vrai OpenSSL.

## L'API adossée au magasin (`ams-server::api`)

### Une seule vue du magasin pour les deux protocoles

Ce module ne lit pas les Maildir : il interroge le MÊME `Mailboxes` qu'IMAP. Ce
n'est pas une économie de lignes.

Une seconde voie de lecture aurait sa propre idée de ce qu'est un message
lisible, de ce que vaut un `UIDVALIDITY`, de quels dossiers existent. Deux
fenêtres ouvertes sur la même boîte finiraient par ne plus montrer la même chose,
et personne ne saurait laquelle croire.

### Un compte ordinaire n'obtient jamais la portée d'administration

Un mot de passe ouvre le courrier, la soumission et la supervision de SON compte.
Il n'ouvre pas l'administration — créer un compte, en effacer un, lever un
bannissement.

**Cette limite est dans le code, et non dans une configuration** : un réglage
finirait par être basculé, et un compte compromis deviendrait alors le serveur
entier. Le serveur l'annonce au démarrage, plutôt que de le laisser découvrir.

### Le sujet et l'expéditeur ne sont pas dans une liste

`Mailbox::info` est décrite comme devant être **bon marché** : la session IMAP
l'appelle pour chaque message qu'un ensemble pourrait désigner, y compris ceux
qu'il ne désigne pas. Y ajouter la lecture d'une enveloppe ferait ouvrir un
fichier par message listé, et défairait cette promesse pour les deux protocoles à
la fois.

Les rendre demande donc une voie séparée, avec sa propre borne. **Elle existe
désormais** : voir « Le résumé d'un message, et pourquoi ce n'est pas une
enveloppe ».

### La recherche réemploie l'évaluateur d'IMAP

`ams-proto-imap` sait déjà décider si un message correspond à une expression de
§6.4.4, et `BoiteImap` sait déjà lui lire ce qu'il demande — c'est ce qui sert
`SEARCH`. Un second évaluateur aurait fini par répondre différemment de celui
d'IMAP sur le même message, et personne ne saurait lequel croire.

Les critères JSON se traduisent donc vers la syntaxe d'IMAP. **Cela demandait un
écrivain de chaîne citée**, que la crate n'exposait pas : un sujet portant un
guillemet aurait coupé l'expression en deux, et la recherche aurait porté sur la
moitié — sans faute de syntaxe, avec des résultats plausibles. `write_quoted` vit
donc là où l'expression se lit, et non chez celui qui la construit.

**LES CRITÈRES SE COMBINENT PAR « ET », ET IL N'Y A PAS D'AUTRE FAÇON.** §6.4.4
admet `OR` et `NOT` ; cette ressource ne les sert pas. Un arbre en JSON serait un
second langage de recherche à côté de celui d'IMAP, qui le sert déjà.

**DES UID, ET NON DES RANGS** (§2.3.1.1) : un rang change dès qu'un message
disparaît, et rendre des rangs ferait désigner au client, une seconde plus tard,
d'autres messages que ceux qu'il a trouvés. La réponse dit aussi si la liste est
complète — un client qui croirait avoir tous les résultats agirait sur une moitié.

### Le message brut et une partie MIME se lisent par PORTÉES

Un message fait la taille que son expéditeur a voulue ; une réponse de cette API
rend une tranche d'un tampon que la boucle a alloué. Sans les portées de §14 de
RFC 9110, un message entier ne se lirait pas du tout par HTTP — ce n'est pas un
confort qui manquerait, c'est la ressource.

**LE CONTRAT GAGNE UN CONCEPT, ET NON DES EN-TÊTES.** Ouvrir `Served` à des champs
de réponse quelconques laisserait une API poser ce qui contredit ce que la boucle
garantit — `cache-control: no-store`, `nosniff`. Elle porte donc deux choses
typées : la ressource se lit-elle par morceaux, et ce que ce corps couvre. Chaque
boucle écrit `Accept-Ranges` et `Content-Range` à sa façon ; aucune n'apprend un
en-tête nouveau.

**UNE SEULE PORTÉE, ET C'EST LA PREMIÈRE** (§14.2). Les servir toutes demanderait
une réponse `multipart/byteranges`, c'est-à-dire un cadrage MIME que cette API ne
produit nulle part ailleurs. Rendre la première est sans ambiguïté : `Content-Range`
dit exactement quels octets partent.

**CE QUI EST MAL FORMÉ S'IGNORE, CE QUI EST HORS BORNES SE REFUSE.** §14.2 :
« An origin server MUST ignore a Range header field that contains a range unit it
does not understand. » Un champ illisible n'est pas une faute du client — c'est un
champ qu'on n'a pas compris, et la réponse est celle qu'on aurait donnée sans lui.
Une portée qui commence au-delà, elle, a son propre code (§15.5.17), et la réponse
porte la taille par un `Content-Range` en forme `*` : c'est ce qui permet de
recommencer sans deviner.

### Un écart assumé : `413` quand on ne peut pas envoyer d'un coup

Sans `Range`, si la représentation ne tient pas dans une réponse, **il n'y a pas de
réponse conforme**. Envoyer l'entier est impossible ; un `206` qu'on n'a pas demandé
n'est pas conforme (§15.3.7) ; tronquer en silence serait mentir.

On répond `413` avec `Accept-Ranges: bytes`, ce qui veut dire : « je ne peux pas te
l'envoyer d'un coup, voici la porte ». C'est un écart, il est écrit ici, et sa cause
est que ce serveur ne sait pas ÉCOULER une réponse — le jour où il le saura, cet
écart disparaîtra.

### Un début et une fin ne sont pas un début et une longueur

`part_span` rend un intervalle. Les confondre faisait lire au-delà du fichier, la
lecture échouait, et une partie parfaitement présente rendait `404`. Le défaut a été
écrit, puis trouvé par l'essai qui demande la seconde partie d'un message à deux
parties — pas par la compilation, qui voyait deux `u64`.

### Trois conditions pour ouvrir le port, et aucune n'est facultative

Une adresse d'écoute, un certificat, et un secret de scellement.

**Le certificat n'est pas négociable, et c'est la différence avec les trois autres
écoutes.** SMTP, POP3 et IMAP servent en clair et refusent l'authentification ;
l'API porte des jetons porteurs, et un jeton qui traverse un réseau en clair est
un jeton volé. Ce port ne s'ouvre donc pas sans chiffrement (C4).

Chaque refus se dit **au démarrage**, avec sa raison. Un port qu'on ouvrirait pour
répondre 500 à chaque requête serait pire qu'un port fermé. Et un secret illisible
**arrête** le démarrage : une configuration qui dit vouloir l'API avec un secret
qu'on ne peut pas lire s'est trompée, et démarrer sans elle ferait croire que tout
va bien.

Les essais du binaire vérifient les trois refus **et le port fermé** : vérifier
l'annonce sans vérifier le port laisserait passer un serveur qui dit non et écoute
quand même.

### Le secret est de l'hexadécimal, et il vit dans la configuration du serveur

Pas de base64, pas de texte brut : l'hexadécimal a une seule écriture par octet,
se relit à l'œil, et ne se confond pas avec une phrase de passe — ce qui évite
qu'un secret de trente-deux octets soit renseigné avec huit caractères tapés au
clavier.

Il vit dans la configuration du serveur et non dans le fichier de comptes : ce
n'est pas un secret de compte, c'est un secret de serveur. Le changer révoque tous
les jetons en cours d'un seul coup — ce qui est parfois exactement ce qu'on veut.

### La configuration TLS de l'API n'est pas celle des autres écoutes

Elle porte l'ALPN `h2`, et rien d'autre. La partager telle quelle ferait annoncer
`h2` sur le port SMTP, où il ne veut rien dire.

## Une promesse qui ne dit pas son délai se lit comme une promesse d'immédiateté

`v1.md` annonçait « **le certificat se relit tout seul** quand ses fichiers
changent ». Rien n'y est faux : il se relit, et seul. Mais la formule décrit une
*réaction*, alors que le mécanisme est une *interrogation périodique* — `main.rs`
tient `VEILLE_DU_CERTIFICAT = 300 s`, et la veille ne sait rien du changement
avant de regarder.

L'écart n'est pas théorique : en éprouvant la ligne, j'ai remplacé les deux
fichiers, attendu trois secondes, constaté l'ancien sujet, et commencé à écrire un
défaut. Mon attente était cent fois trop courte. Un exploitant qui renouvelle son
certificat un vendredi soir ferait le même raisonnement, avec moins de patience et
un serveur en production : il conclurait à une panne du rechargement et irait
redémarrer le service — geste inutile, et coupure de service à la clé.

La correction n'est donc pas de changer le mécanisme, qui marche. Une reprise avec
320 secondes d'attente sert bien `CN=SECOND.essai.test` et journalise
`certificat rechargé`. La correction est de **dire le délai à l'endroit où la
promesse est faite**. Le README le disait déjà — « les dates des deux fichiers
sont regardées toutes les cinq minutes » ; `v1.md`, qui est la liste des promesses
tenues, était le seul document à le taire.

**La règle qu'on en tire** : une garantie automatique s'énonce avec sa latence.
Sans elle, le lecteur suppose l'instantané, et la première vérification qu'il fera
ressemblera à une panne. C'est la même exigence que la ligne voisine sur
`--max-connections`, corrigée pour dire « par service » plutôt que « par écoute ».

## La file de réémission, chronométrée contre le serveur qui tourne

`v1.md` promet « une file de réémission avec attente qui double et péremption »
et « des rapports de non-remise ». Les essais d'unité la couvrent ; personne
n'avait regardé un vrai message attendre.

**Comment on comprime cinq jours en quarante secondes.** Les quatre molettes se
règlent : `--queue-retry-seconds 2`, `--queue-max-retry-seconds 8`,
`--queue-warn-seconds 10`, `--queue-expire-seconds 40`. Un résolveur pointé sur
un port fermé (`--resolver 127.0.0.1:9`) rend toute remise impossible sans faire
attendre le moindre délai réseau. Le nom du fichier dans la file porte à lui seul
ce qu'on veut observer — `<prochain essai>!<première vue>!<essais>!<id>.eml` —
si bien qu'un `ls` toutes les trois dixièmes de seconde suffit, sans instrumenter
le serveur.

    t+9 s   essais=3  prochain=+15 s
    t+15 s  essais=4  prochain=+23 s
    t+23 s  essais=5  prochain=+31 s
    t+31 s  essais=6  prochain=+39 s
    t+39 s  essais=7  prochain=+40 s      ← l'échéance, pas +47 s
    t+41 s  file vide

**LE DERNIER ESSAI TOMBE SUR LA PÉREMPTION.** L'attente aurait porté l'essai
suivant à +47 s, au-delà de l'abandon ; elle est ramenée à +40 s. Le commentaire
de `backoff.rs` le dit et l'explique — renoncer plus tôt raccourcirait en silence
les cinq jours annoncés — et c'est la mesure qui l'a fait remarquer.

Le rapport de non-remise arrive à t+41 s dans la boîte de l'expéditeur, en
`multipart/report; report-type=delivery-status` (RFC 3464), avec
`Action: failed`, `Status: 4.4.7` et les en-têtes d'origine joints. La promesse
tient.

### Ce que l'avis de RETARD m'a coûté avant de tenir aussi

Au premier passage, aucun avis de retard n'est arrivé, seuil à 10 s et péremption
à 40 s. J'ai commencé à écrire un défaut. Le mécanisme existe pourtant :
`Backoff::is_late` est appelé dans `queue.rs`, et la branche `Issue::Ajourne`
compose l'avis — mais SOUS CONDITION que le déposant ait écrit `NOTIFY=DELAY`
(RFC 3461 §4.1, dont le défaut est `FAILURE` seul). Mon client n'avait rien
demandé. Reprise avec `rcpt_options=["NOTIFY=DELAY,FAILURE"]` : l'avis arrive au
premier essai qui échoue après le seuil, en `Action: delayed`, `Status: 4.4.1`,
et une seule fois — le bit `delay_sent` de l'enveloppe empêche les suivants.

Un détour de plus, en chemin : j'ai lu `"DSN" in s.esmtp_features` et conclu que
l'extension n'était pas annoncée. `smtplib` range ses clés en minuscules ; un
`EHLO` lu à la main la montre bien. C'est le dixième instrument de mesure fautif
de cette séance, et le même réflexe l'a arrêté : ne pas croire un instrument qui
accuse le sujet avant de l'avoir vérifié lui-même.

### L'écart réel : une molette qui ne laissait aucune trace

`config show` affichait « 1er essai à 2 s, plafond 8 s, abandon à 40 s », et la
ligne de démarrage du serveur les mêmes trois. `--queue-warn-seconds` se réglait
donc SANS APPARAÎTRE NULLE PART.

**Pourquoi cet oubli-là coûte plus cher que ses voisins.** Les trois autres
molettes se constatent en attendant : l'attente se chronomètre, la péremption
se voit arriver. Le seuil de retard, lui, ne produit rien d'observable tant que
personne n'écrit `NOTIFY=DELAY` — son silence est AMBIGU. Ne rien recevoir peut
vouloir dire « le seuil n'est pas atteint », « le seuil n'a pas été pris en
compte », ou « personne ne l'a demandé », et rien dans le produit ne permettait
de distinguer les trois. C'est exactement le raisonnement où je me suis perdu.

Les deux affichages la disent désormais, et celui du serveur ajoute la condition
qui manquait le plus : l'avis ne part QUE si `NOTIFY=DELAY` a été demandé.

**Deux essais le gardent, et aucun ne recopie la liste.**
`config_show_rend_compte_de_chaque_molette_de_la_file` lit les `--queue-…-seconds`
dans la source qui les ACCEPTE — pas dans le texte de l'aide, pour qu'une molette
retirée mais encore documentée ne soit pas exigée — donne à chacune une valeur
qui n'appartient qu'à elle, et exige de les retrouver.
`les_deux_affichages_de_la_file_disent_la_politique_entiere` lit les champs
`Duration` de `Backoff` et exige que la ligne de démarrage du serveur les cite
tous. Une cinquième molette ajoutée demain sans être affichée fera échouer les
deux. Chacun a été confronté au défaut qu'il prétend voir, en remettant
l'affichage dans son état d'origine.

## SPF et DMARC, éprouvés contre le serveur qui tourne — et ce que l'en-tête a révélé

`v1.md` promet « SPF, DKIM, DMARC, MTA-STS, DANE et TLSRPT évalués et composés ».
Les essais d'unité les couvrent ; personne n'avait lu l'en-tête qu'un vrai message
reçoit.

**Le montage.** Un résolveur DNS de cinquante lignes, en Python, qui ne répond
qu'à ce qu'on lui a dit — délibérément écrit HORS de ce dépôt, pour ne pas
éprouver le serveur avec le code du serveur. Il publie deux domaines : un
`essai-emetteur.test` dont le SPF autorise `127.0.0.1`, et un
`essai-menteur.test` dont le SPF n'autorise que `203.0.113.7`. Les deux publient
`_dmarc` en `p=reject`. Une liste de suffixes réduite à `test` suffit à faire du
domaine organisationnel ce qu'on veut.

Les deux verdicts sont justes, et l'en-tête les dit :

    Authentication-Results: mail.essai.test;
        spf=pass smtp.mailfrom=essai-emetteur.test;
        dmarc=pass header.from=essai-emetteur.test

    Authentication-Results: mail.essai.test;
        spf=fail smtp.mailfrom=essai-menteur.test;
        dmarc=fail header.from=essai-menteur.test

avec le `Received-SPF` détaillé de RFC 7208 §9.1 en prime. La promesse tient pour
ces deux-là.

### La quatrième ligne, et pourquoi elle n'est pas un défaut

Sous ces trois lignes vient une ligne de 890 espaces. Ce n'est pas une négligence
mais une RÉSERVATION : le verdict DKIM n'existe qu'une fois le corps entier lu —
son condensat porte dessus — et DMARC en dépend, si bien que le verdict arrive
APRÈS que le message a été diffusé sur le disque. Rassembler le message pour
l'écrire dans l'ordre coûterait sa taille en mémoire par connexion, ce que C3
interdit ; le recopier coûterait une seconde écriture. On réserve donc 1 024
octets en tête, et l'on remplit ce qui reste. `authres.rs` le dit et l'explique.

> **Depuis la 0.2.80**, ce remplissage est un commentaire de points, et non plus des espaces.

### L'écart réel : une validité qui tenait à la valeur d'une constante

Le bourrage se repliait UNE fois, puis occupait toute la place d'un trait.
§2.1.1 de RFC 5322 borne une ligne à 998 caractères — c'est un `MUST`. Mesuré :

    réserve  512 : ligne la plus longue  394 octets
    réserve 1024 : ligne la plus longue  906 octets
    réserve 1200 : ligne la plus longue 1082 octets   ← invalide
    réserve 4096 : ligne la plus longue 3978 octets

À 1 024, le produit est correct. À 1 200 il ne l'est plus, et **rien ne disait
que 1 024 était le maximum** : le commentaire qui cite 998 dans ce fichier
concerne les lignes de CONTENU, pas le bourrage. Un jour où l'on voudrait
rapporter une signature de plus, la constante monterait et tous les messages
sortiraient invalides — sans qu'aucune barrière le dise.

**Ce qui rendait l'angle mort possible.** Deux essais existaient, et chacun
regardait la moitié que l'autre voyait. `l_entete_rempli_occupe_exactement_la_place`
exerce DÉJÀ 4 096 octets, mais ne vérifie que la taille totale.
`le_remplissage_est_une_continuation_valide` vérifie bien la longueur des lignes,
mais à la seule réserve d'aujourd'hui. Aucun des deux ne pouvait le dire.

`remplir` pose désormais autant de plis que la place l'exige, et le nombre s'en
déduit plutôt que de dépendre d'une constante. On replie au `MUST` de 998 et non
au `SHOULD` de 78 : découper mille octets d'espaces en treize lignes vides ne
ferait gagner aucun lecteur, alors que la validité, elle, est en jeu.
`aucune_ligne_ne_depasse_la_borne_quelle_que_soit_la_reserve` l'éprouve de 64 à
9 999 octets, sur le cas le plus long comme sur le plus court — celui qui laisse
le plus à bourrer. Confronté au défaut : l'ancien remplissage lui rend une ligne
de 1 035 octets.

## Une barrière qui n'existe que dans une liste est un rappel, et un rappel se saute

Le 2026-09-06, la tranche `9e48e31c` est partie avec deux erreurs de lint dans un
essai neuf — `fin + 1` sous `arithmetic_side_effects`, `rang as u32` sous
`cast_possible_truncation` — et la CI l'a dit vingt-cinq minutes plus tard.

**Ce n'est pas de la distraction.** J'avais déroulé les barrières comme
d'habitude : `check-format`, `check-etages`, `check-sans-c`, `check-compile`,
`check-couverture`, `check-installation`, `check-paquet`, `check-dco`,
`check-fuzz`. Neuf scripts. La dixième, clippy, n'en avait pas : elle vivait dans
une liste et dans une étape de `ci.yml`, et se lançait en se souvenant d'une
commande. Ce qui se déroule et ce qui se rappelle ne sont pas de la même nature.

**Pourquoi `check-compile` ne pouvait pas la remplacer.** Les deux règles qui ont
manqué sont déclarées `deny` dans le `[lints]` du workspace, mais ce sont des
lints CLIPPY : `cargo check` ne les voit pas, et ne peut pas les voir. La
barrière qui compile et celle qui lint regardent deux choses différentes.

**Ce que ça répète.** `check-compile.sh` porte déjà cet argument, mot pour mot :
« une erreur qu'on ne peut apprendre qu'en payant vingt-cinq minutes finit par se
payer plusieurs fois ». Il avait été écrit pour `fuzz/`, qu'aucune commande du
job ordinaire ne compilait. Le même trou s'était rouvert un cran plus loin.

`scripts/check-clippy.sh` porte désormais la commande, **et `ci.yml` l'appelle
lui** plutôt que de la recopier. Une barrière locale plus indulgente que la CI ne
ferait que déplacer l'attente ; deux copies de la même commande finiraient par
diverger un jour où l'une seule serait modifiée. `fuzz/` en reste dehors pour la
raison déjà écrite : hors du workspace, il n'hérite pas de `[lints]`, et l'y
soumettre ferait entrer les règles du produit dans du code qui n'est pas livré.

**Ce que cela ne corrige pas.** Rien ne vérifie encore que les dix barrières ont
toutes tourné avant un commit. Le geste reste manuel, et cette séance montre
qu'un geste manuel de dix pas en oublie un. C'est le prochain trou, et il est
consigné ici plutôt que tenu pour comblé.

## Le trou consigné au commit précédent, et comblé au suivant

Le commit `5ed8ac16` finissait par une phrase : « rien ne vérifie encore que les
dix barrières ont toutes tourné avant un commit. Le geste reste manuel, et cette
séance montre qu'un geste manuel de dix pas en oublie un. C'est le prochain trou,
et il est consigné ici plutôt que tenu pour comblé. » Voici le suivant.

`scripts/check-tout.sh` les lance toutes, dans un ordre choisi — le plus rapide
d'abord, pour qu'un échec se sache en une seconde plutôt qu'en quarante minutes —
et rend un tableau. Il ne s'arrête PAS au premier refus : voir les dix verdicts
d'un coup vaut mieux que les découvrir un par un, en relançant.

### La liste ne se recopie pas, elle se dérive — et de trois côtés

`check-fuzz` et `check-paquet` s'étaient ajoutées au dépôt sans que la ligne qui
les compte bouge dans `v1.md`. Une liste écrite en dur ici aurait le même sort :
elle vieillirait en silence, et le script dirait « les dix » en en lançant huit.

Il lit donc le répertoire, et **arrête tout** si l'un des trois accords manque :

- une barrière présente que son ORDRE ne cite pas ;
- une barrière présente que `ci.yml` ne lance jamais — elle ne protégerait alors
  que la machine de qui la lance ;
- une barrière que `ci.yml` lance et que `scripts/` ne porte pas.

Les trois ont été confrontés au défaut qu'ils prétendent voir, en ajoutant un
`check-onzieme.sh`, en débranchant `check-paquet` de la CI, et en citant un
`check-fantome` dans l'ORDRE. Les trois refusent, sans rien lancer.

### Le mensonge que la première écriture allait dire

Elle lançait `check-fuzz.sh` NU. La CI lui passe `--smoke` — sans quoi la
barrière COMPILE les soixante-six cibles sans les faire tourner. Le runner aurait
donc annoncé « les dix passent » en en passant une plus faible que la CI, c'est
à-dire exactement le mensonge qu'il existe pour empêcher.

Les arguments viennent désormais de la ligne `run:` de `ci.yml`, expressions
`${{ … }}` retirées — elles n'ont de sens que chez GitHub, et leur absence fait
prendre à `check-dco` son défaut, `origin/main`, qui est ce qu'on veut en local.

**Et la première version de cette extraction lisait le fichier ENTIER**, si bien
qu'elle attrapait un commentaire citant `scripts/check-fuzz.sh` et en tirait
l'argument « ` fait ». Un fichier qui s'explique abondamment est une chance ; le
lire comme s'il ne contenait que des commandes est une faute. On ne lit plus que
les lignes `run:`.

### Ce que ce script ne peut pas dire, et le dit

`check-dco` examine `base..HEAD` : les commits qui EXISTENT DÉJÀ. Lancé avant de
commiter, il ne voit pas la tranche qu'on s'apprête à écrire. Il tourne quand
même — il coûte une seconde et rattrape un commit précédent mal formé — mais le
rappel est imprimé sous le tableau, plutôt que laissé à croire.

### Aucune option pour en sauter une

Un `--sans-fuzz` serait la première chose qu'on taperait un soir de hâte, et le
geste manuel qu'on remplace avait exactement cette forme. Ce qui est long l'est ;
on le lance et on fait autre chose.

### Un nom de variable qui a failli passer

`echec_de_cohérence=0` n'est pas une affectation en bash : un identifiant ne
porte pas d'accent, et le shell a lu la ligne comme une COMMANDE introuvable.
Le script continuait, et son compteur d'écarts restait vide — il aurait dit
« ARRÊT » sans arrêter, ou l'inverse. Ce n'est pas la relecture qui l'a trouvé,
c'est d'avoir lancé les trois confrontations : elles ont fait apparaître le
message d'erreur au milieu des verdicts attendus.

### Ce que les dix coûtent, mesuré

    check-format             2 s
    check-etages             0 s
    check-dco                0 s
    check-compile            1 s
    check-clippy             1 s
    check-sans-c             0 s
    cargo build              1 s
    cargo test              58 s
    check-couverture        69 s
    check-installation       0 s
    check-paquet            15 s
    check-fuzz --smoke   1 422 s
    ─────────────────────────────
    total               ~26 min

**Neuf barrières sur dix tiennent en deux minutes et demie**, caches chauds. La
dixième en coûte vingt-quatre à elle seule. Le chiffre dit deux choses : qu'il
n'y a aucune raison de sauter les neuf premières, et que la dixième est
exactement celle qu'on aurait envie de sauter — d'où l'absence d'option pour le
faire. On la lance, et on fait autre chose pendant qu'elle tourne.

Ces durées supposent un `target/` déjà rempli. À froid, `cargo test` et
`check-couverture` recompilent le monde, et les deux minutes et demie en font
plutôt dix.

## Une signature illisible n'est pas une absence de signature

§6.1.1 de RFC 6376, mot pour mot :

> Implementers MUST meticulously validate the format and values in the
> DKIM-Signature header field; any inconsistency or unexpected values MUST cause
> the header field to be completely ignored and the Verifier to return PERMFAIL
> (signature syntax error).

**Deux obligations, et ce serveur ne tenait que la première.** Une signature dont
la syntaxe est invalide était sautée en silence, et le message ressortait comme
s'il n'en portait aucune — pas de ligne `dkim=` du tout.

### Ce que cela cachait, et ce que cela ne cachait pas

Rien du côté de la REMISE : DMARC ne compte que les signatures qui passent, et
une signature illisible n'en est pas une. Le message était traité exactement
comme il devait l'être.

Tout du côté du DIAGNOSTIC. Un domaine dont le prestataire émet des signatures
malformées — un `h=` séparé par des espaces au lieu de deux-points, par exemple —
lisait `Authentication-Results` et ses rapports DMARC sans y voir la moindre
différence avec du courrier non signé. Il chercherait sa panne du côté de sa
publication DNS, ou de son alignement, et jamais du côté de son signeur.

C'est exactement ce que ce dépôt reproche ailleurs, dans `connection.rs` : « un
rapport qui ne nommerait que les signatures réussies cacherait au domaine le
prestataire dont la clé a expiré — c'est-à-dire exactement ce qu'il cherche à
apprendre. » La règle était écrite ; ce cas-là y échappait.

### Comment le défaut s'est montré

En signant un message à la main pour éprouver la promesse « DKIM est évalué ».
Mon `h=` portait des espaces — c'était MA faute, pas celle du serveur, et
RFC 6376 §3.5 veut des deux-points. Le serveur n'a alors même pas interrogé le
DNS, ce que le journal du résolveur d'épreuve a montré : la signature n'était pas
devenue candidate.

**Ce n'est donc pas le défaut que je cherchais qui est apparu, mais un autre**,
révélé par ma propre erreur de signeur. Une signature malformée est justement ce
qu'un signeur défaillant produit en production.

### Le correctif, et pourquoi il ne coûte rien

`DkimStream` compte désormais les signatures illisibles au lieu de les jeter, et
`finish` rend un `permerror` pour chacune. Le compte ne coûte NI résolution DNS,
NI condensat, NI exponentiation modulaire — c'est-à-dire rien de ce que la borne
`SIGNATURES_MAX` existe pour éviter. Une illisible ne prend donc pas la place
d'une bonne, et un essai le vérifie : vingt champs malformés suivis d'une
signature valable laissent bien passer le `pass`.

Le verdict n'a ni `d=` ni `s=` : ils n'ont pas pu être lus. §2.2 de RFC 8601 le
prévoit — « The "propspec" may be omitted if, for example, the method was unable
to extract any properties to do its evaluation yet still has a result to
report. » Le composeur écrit donc `dkim=permerror` seul, et REFUSE une moitié de
paire : `header.s` sans `header.d` ne désigne aucune clé, un sélecteur ne valant
que dans le DNS d'un domaine.

**Un second compte, borné à trois.** Chaque illisible coûte une ligne dans
l'en-tête de trace, dont la place est réservée et finie. Trois suffisent à dire
« ce domaine a un problème de signature », qui est tout ce que ce compte veut
faire savoir ; au-delà, les lignes seraient de toute façon retirées à la
composition, et un pair choisirait la taille d'un `Vec`.

### L'essai qui affirmait le défaut

`une_signature_illisible_ne_coute_aucune_resolution` asserait `is_empty()` — la
première obligation seule, prise pour la règle entière. Sa chute a été la
première preuve que la correction changeait quelque chose d'observable. Il
s'appelle désormais `une_signature_illisible_se_rapporte_sans_rien_couter`, et
dit les deux moitiés : aucune résolution, ET un verdict rendu.

**Une correction posée au mauvais endroit, d'abord.** `Signature::parse` est
appelé DEUX fois — une fois dans `demarrer`, qui retient les candidates, une fois
dans `finish`. J'ai corrigé la seconde, et l'épreuve contre le serveur qui tourne
n'a rien changé : la signature était écartée bien plus tôt. Le second appel ne
peut pas échouer, puisque seules les signatures déjà lues arrivent jusqu'à lui.
Sans la reprise de l'épreuve en conditions réelles, la correction serait partie
avec ses essais verts et son défaut intact.


### `check-tout.sh` a servi le jour même où il est né

La première tranche passée sous lui a échoué : un `use commun::materiel` devenu
inutile à force de réécritures, refusé par `-D warnings`. `cargo test` ne dit
rien d'un import inutilisé — il compile en mode test avec les avertissements
ordinaires — et les six épreuves passaient.

C'est exactement le défaut qui était parti en CI la veille, à un fichier près.
Cette fois il a été connu AVANT la poussée, et les onze autres barrières ont
tourné quand même : le tableau montrait d'un coup que seule celle-là refusait.

**La correction ne dispense pas de tout relancer.** Retirer un import inutilisé
d'un fichier d'essai ne peut affecter ni le fuzz, ni le paquet, ni la couverture
— et se le dire est déjà commencer à choisir ses barrières. Les vingt-six minutes
sont le prix du script ; les payer une seconde fois est ce qui le rend crédible.


## Un faux échec intermittent, que seul le fait de tout lancer ensemble a montré

`check-tout.sh` a refusé une seconde fois, sur `check-installation` cette fois :

    ÉCHEC : `--tls-key` est imprimée et n'existe pas

`--tls-key` existe, et l'aide la décrit ligne 60. Lancée seule, la barrière
passait. C'était donc une barrière INTERMITTENTE — et c'est pire qu'une barrière
absente, parce qu'elle apprend à relancer jusqu'au vert.

### La cause, mesurée et non supposée

Le patron fautif tient en une ligne, et il est utilisé cinq fois dans deux
barrières :

    "$binaire" config write --help 2>&1 | grep -q -- "$option" || rate "…"

`grep -q` SORT dès qu'il a trouvé. L'aide fait vingt-huit kibioctets et
`--tls-key` s'y trouve à 3 824 : il reste vingt-cinq kibioctets à écrire quand le
tuyau se ferme. L'écrivain reçoit alors un `SIGPIPE` et meurt en **141** — ce qui
a été relevé, et non déduit :

    statut de l'écrivain : 141

Sous `set -o pipefail`, 141 devient le statut du pipeline. Le `||` part donc
alors que la recherche avait RÉUSSI.

**Pourquoi il ne se montrait pas.** Machine au repos, l'écrivain finit ses quatre
écritures avant que `grep` ne soit ordonnancé : zéro échec sur quatre cents
essais. Sous charge, l'ordonnancement change : **treize échecs sur trente**. La
condition est un poste occupé.

### Ce que cela dit de `check-tout.sh`

Le défaut n'est pas né avec lui. Il dormait depuis que ce patron a été écrit, et
personne ne l'avait vu parce que les barrières se lançaient UNE À UNE, à la main,
sur une machine par ailleurs oisive. Les enchaîner toutes les douze occupe les
quatre cœurs pendant vingt-six minutes, et c'est cet état-là qui le réveille.

**Un outil qui change les conditions d'exécution découvre des défauts qui n'ont
rien à voir avec lui.** Celui-ci aurait fini par frapper en CI, où la machine est
toujours chargée, et il y aurait été pris pour une panne de l'agent.

### Les deux corrections

L'aide se lit désormais **une fois**, dans un fichier, et les dix-huit
recherches lisent ce fichier. Plus de tuyau, plus de course — et dix-sept
lancements de processus en moins par barrière. Vérifié sous la charge qui
produisait treize échecs : zéro sur trente pour `check-installation`, zéro sur
dix pour `check-paquet`.

Le journal de l'échec portait un second défaut, plus petit et plus vicieux :

    ÉCHEC : `--tls-key` est imprimée et n'existe pas
    OK — neuf options imprimées, et toutes reconnues par `config write --help`

Le « OK » était **inconditionnel**. Le contrôle voisin comptait déjà ses manques ;
celui-ci ne le faisait pas. Un lecteur pressé aurait cru à une trace parasite.
Le compteur ajouté est LOCAL, et pas le `$echec` global : s'appuyer sur ce
dernier ferait taire ce « OK » à cause d'un contrôle PRÉCÉDENT, ce qui serait le
même mensonge à l'envers.

## Le fichier dont toute la confiance MTA-STS dépend n'était exercé par rien

`ams-mtasts` — l'analyse d'une politique, la lecture d'un `id`, le nom de son
fichier de cache — est couvert à 100 %, et c'est la crate qu'on remarque. Ce qui
va CHERCHER la politique vit ailleurs, dans `ams-loop-tokio/src/mtasts.rs`, hors
du périmètre couvert parce qu'il fait des entrées-sorties. Et rien ne l'appelait :

    $ grep -rn 'policy_for' --include=*.rs crates/
    crates/ams-loop-tokio/src/relay.rs:410
    crates/ams-server/src/main.rs (par `with_mtasts`)

Deux appelants, aucun essai. Ni le `TXT` interrogé, ni la connexion `https`, ni
le cache, ni **la vérification du certificat**.

**Ce dernier point est le seul qui compte vraiment.** Une politique en `enforce`
est ce qui empêche un attaquant en coupure de faire retomber une remise en clair.
Elle ne devient digne de foi qu'au moment où le certificat de
`mta-sts.<domaine>` est vérifié, contre les autorités que l'exploitant a nommées
et POUR CE NOM-LÀ. Si ce contrôle cédait, la politique ne serait plus qu'un texte
que n'importe qui aurait écrit — et un attaquant y écrirait `mode: none`.

### Pourquoi il n'y avait pas d'essai, et ce que ça dit

§3.3 de RFC 8461 fixe le port à 443. Un essai ne peut pas l'ouvrir sans
privilège, et le port était en dur. `Sts::with_port` existe désormais, avec la
même mention « réservé aux tests » que `Relay::with_port`, qui existe pour
exactement la même raison et depuis plus longtemps.

**La leçon n'est pas « il manquait des essais »** — cela se voit sans rien
mesurer. Elle est qu'une constante en dur avait rendu un fichier INÉPROUVABLE, et
que personne ne s'en était aperçu parce que le vide ne se signale pas. La crate
voisine affichait 100 % ; c'est le chiffre qu'on regardait.

### Sept épreuves, et ce que chacune a coûté à vérifier

Une autorité fabriquée à la volée par `openssl`, un certificat qu'elle signe avec
le nom en `subjectAltName`, un hôte TLS qui sert une réponse choisie, et un
résolveur qui répond `TXT` **et** `A` — le seul montage du dépôt qui ait besoin
des deux genres à la fois, d'où une variante `Enregistrement::Txt` plutôt qu'un
troisième résolveur d'essai.

Trois défauts ont été injectés dans le produit pour voir si les épreuves les
voient :

- vérifier le certificat pour un AUTRE nom : quatre épreuves tombent ;
- ne plus interroger le `TXT` : celle du rechargement tombe ;
- accepter autre chose qu'un `200` : celle des redirections tombe.

La quatrième — l'autorité inconnue — ne se confronte pas en cassant le produit
mais en retournant l'épreuve : si le client croit l'autorité de l'USURPATEUR, la
politique passe. Le verdict dépend donc bien de l'autorité, et non d'une poignée
de main qui aurait échoué pour une autre raison.

### L'épreuve qui affirmait une règle inexistante

J'en avais écrit une huitième : « sans `TXT`, on ne va même pas chercher ». Le
raisonnement paraissait solide — §3.1 fait du `TXT` la DÉCLARATION qu'un domaine
implémente MTA-STS, et chercher quand même coûterait une connexion par domaine et
par message. Elle a échoué, et j'ai failli écrire un défaut.

§5.1 dit autre chose :

> Check for a cached policy whose time-since-fetch has not exceeded its
> "max_age".  If none exists, attempt to fetch a new policy (perhaps
> asynchronously, so as not to block message delivery).  **Optionally, Sending
> MTAs may unconditionally check for a new policy at this step.**

La récupération n'est pas conditionnée au `TXT`, et §6 le confirme à l'envers en
ne rendant rapportables que « HTTPS policy fetch failures **when a valid TXT
record is present** » — ce qui n'aurait aucun sens si l'absence de `TXT`
interdisait de chercher.

**Et le coût redouté n'était pas celui que je croyais.** Quand
`mta-sts.<domaine>` n'existe pas — le cas de la quasi-totalité du courrier — la
récupération s'arrête à la résolution du nom : une question DNS, pas une
connexion. Une épreuve le mesure, en pointant le port vers rien et en vérifiant
que la réponse revient en moins d'un quart du délai monté.

C'est la deuxième fois de la séance qu'une lecture de RFC empêche d'écrire un
défaut qui n'en est pas un. La première portait sur `NOTIFY=DELAY` ; celle-ci sur
§5.1. Dans les deux cas le produit avait raison, et c'est l'épreuve qu'il a fallu
corriger.

## DANE, de la question DNS jusqu'à la poignée de main

Même forme que MTA-STS, et trouvée en posant la même question. `ams-dane` —
l'analyse d'un `TLSA`, le choix d'un ensemble, l'extraction du
`SubjectPublicKeyInfo` — est couvert à 100 %, et `ams-tls` éprouve le
vérificateur en vingt et un essais. Ce qui DÉCIDE d'engager DANE, lui, n'était
exercé par rien : `Relay::dane_pour` interroge `_25._tcp.<hôte>`, exige que la
réponse ET le `MX` soient authentiques, puis n'engage que si l'ensemble le
permet.

Le résolveur d'épreuve ne savait pas même répondre un `TLSA`, ni poser le bit
`AD`. Il sait les deux depuis le 2026-09-07.

### Le condensat est calculé HORS de ce dépôt

Le `TLSA` publié porte un condensat du `SubjectPublicKeyInfo`, obtenu par
`openssl` seul :

    openssl x509 -inform DER -pubkey -noout | openssl pkey -pubin -outform DER \
        | openssl dgst -sha256 -binary

Le fabriquer avec NOTRE extraction de `SPKI` ferait une épreuve circulaire :
elle passerait aussi bien si cette extraction était fausse, du moment qu'elle
l'est deux fois.

### L'épreuve positive était faible, et le rapport TLSRPT l'a sauvée

« Le courrier passe avec un `TLSA` qui correspond » ne prouve rien : il
passerait tout autant si DANE ne s'était pas engagé et que le chiffrement était
redevenu opportuniste. Il fallait un signal de l'ENGAGEMENT lui-même.

`Relay::consigner` en fournit un : le rapport TLSRPT porte
`"policy-type": "tlsa"`, et il ne le porte que si `dane.is_some()`. L'épreuve
attache donc un journal, vide, décomprime, et lit ce champ. Son pendant — sans
`TLSA` — lit `no-policy-found` au même endroit.

Deux détours pour y arriver, tous deux dans l'épreuve et non dans le produit :
le journal restait vide tant que la zone ne publiait pas `_smtp._tls` (§3 de
RFC 8460 interdit de rapporter à qui n'a rien demandé), et le rapport déposé est
GZIPPÉ — lu tel quel, il rendait « mailto:tls@eux.test », ce qui n'est pas faux
mais ne dit rien du genre de politique.

### Le trou que seule la confrontation a montré

Quatre épreuves écrites, quatre vertes. Deux défauts injectés dans le produit :

- **DANE ne s'engage jamais** : deux épreuves tombent, dont la positive, et le
  rapport qu'elle imprime dit `no-policy-found` là où il devrait dire `tlsa`.
- **On n'exige plus que la réponse `TLSA` soit authentique** : AUCUNE ne tombe.

Le second est le plus intéressant. Mes quatre montages posaient une zone
ENTIÈREMENT signée ou ENTIÈREMENT non signée, si bien qu'ils ne distinguaient
pas les DEUX contrôles de `dane_pour` — celui du `MX` et celui du `TLSA`. Quand
rien n'est signé, la fonction sort au premier, et le second n'est jamais
atteint.

§2.1 de RFC 7672 exige pourtant les deux, et c'est une attaque réelle : un pair
capable de forger la réponse `TLSA` SEULE — sans toucher au `MX` — publierait un
condensat à lui, ou la retirerait.

`Enregistrement::TlsaNonSigne` permet désormais à une réponse de ne pas porter
`AD` alors que le reste de la zone l'a. La cinquième épreuve monte ce cas : le
`TLSA` ne correspond pas ET n'est pas authentique, donc la remise doit PASSER —
DANE ne s'engage pas. Retirer le contrôle la fait tomber, et elle seule.

**Ce n'est pas la relecture qui l'a trouvé.** Les quatre épreuves étaient
lisibles, motivées, et vertes. Il a fallu casser le produit pour découvrir
qu'elles ne regardaient qu'un des deux contrôles.

> **2027-01-02 — le manuel et les scripts de migration ne vivent plus dans ce
> dépôt.** `bascule.md`, `etude-narro.md`, `inventaire.sh`, `verifier.sh`,
> `rapatrier.sh`, `renommer-dossiers.py`, `repeter-la-configuration.sh`,
> `repetition-generale.sh`, `publier-dkim.sh` et leurs voisins, cités plus bas,
> étaient sous `docs/migration/` : ils décrivent une infrastructure réelle et
> relèvent désormais de la documentation d'exploitation privée, hors de ce dépôt.
> Le récit ci-dessous est conservé tel quel ; seuls les chemins ont été retirés.

## B3 : un blocage qu'on croyait logistique, et qui était technique

Le blocage B3 — « la première remise de production » — était classé HORS MANDAT
parce qu'il « engage un domaine et une machine ». C'était vrai, et c'était aussi
une façon de ne pas regarder.

La cible nommée le 2026-09-07 est `mail.narro.ch` : un VPS OVH qui sert Postfix
sur 25, 587 et 465, et Dovecot sur 993 seulement. Tout cela s'est établi **de
l'extérieur**, sans ouvrir une seule connexion sur la machine : des bannières,
des `EHLO`, et le DNS.

### Les deux défauts que personne n'aurait vus sans monter le montage

Je n'ai pas raisonné sur la faisabilité. J'ai fabriqué un Maildir aux noms que
Dovecot écrit RÉELLEMENT — `,S=<taille>` sur chaque message, `,W=<vtaille>`
souvent — et je l'ai servi.

**1. Le serveur refusait de démarrer.**

    air-mail-server : boîte de `alice` : nom de fichier :
                      la partie unique porte déjà un champ `U=` ou `S=`

`compose` se réserve `U=` et `S=`, et refuse une partie unique qui en porte déjà
— à juste titre : le nom en aurait deux, et si celui de l'autre est mal formé, la
relecture échouerait alors que le nôtre est parfait. Ce refus a été trouvé par
`fuzz_ams_index_name`, et il est BON.

Ce qui était faux, c'est qu'`adopter` lui passait la partie unique telle quelle.
Or l'adoption est précisément le chemin par lequel une boîte VENUE D'AILLEURS
entre. **La fonction qui existe pour reprendre le magasin d'un autre serveur
était la seule à ne pas pouvoir le faire.**

`sans_champs_reserves` dépouille `U=` et `S=` — dont ce serveur récrit la valeur
juste après, et dont le sens est le même partout — et PRÉSERVE le reste. Le `W=`
de Dovecot survit ; un champ qu'un outil futur poserait survivrait aussi. Un
essai le vérifie avec une taille déclarée FAUSSE : le nom composé porte la vraie,
relue sur le disque, et une seule.

**2. Un message au nom illisible disparaissait en silence.**

Les drapeaux Maildir se rangent dans l'ordre ASCII. Un `:2,RSF` — au lieu de
`:2,FRS` — n'est ni servi, ni adopté, ni effacé : le fichier reste sur le disque,
et `IMAP` répond `EXISTS 2` là où il y a trois messages. Le journal ne disait
rien.

`MailboxSummary.unreadable` comptait pourtant déjà ces noms. Personne ne les
imprimait. **Un compteur qu'on n'imprime pas ne compte pour personne.**

En fonctionnement normal cela n'arrive jamais : ce serveur écrit lui-même ses
noms. À une MIGRATION, c'est autre chose — le courrier vient d'un magasin qu'un
autre outil a rempli. Le défaut ne pouvait donc apparaître qu'ici, et il aurait
fait perdre du courrier sans que rien ne le dise.

### Ce que le compteur du démarrage ne dit pas, et qui le dit

Il ne porte que sur l'INBOX : les sous-dossiers sont des `Maildir` à eux, ouverts
à la première demande, et les parcourir tous à chaque démarrage coûterait un
`readdir` par dossier et par compte pour un contrôle qui n'a de sens qu'une fois.

C'est `verifier.sh` qui fait l'audit complet, dossier par dossier,
et qui compare l'ancien magasin au neuf. **Il refuse la bascule** sur un écart de
décompte comme sur un seul nom illisible.

Sa première écriture imprimait « OK : aucun écart » après avoir signalé un nom
illisible — le défaut exact que `check-installation.sh` portait le matin même. Un
« OK » inconditionnel y coûterait plus cher : on basculerait en croyant n'avoir
rien perdu.

### Ce qui reste, et qui n'est pas technique

Les empreintes de mots de passe ne se migrent pas. `account add` lit un mot de
passe en clair et le hache en argon2id ; il n'importe rien. Une empreinte Dovecot
ne se convertit pas — c'est tout l'objet d'une fonction de hachage.

Trois issues, et le choix revient à l'exploitant : réinitialiser, faire choisir
d'avance, ou apprendre au produit à lire les empreintes Dovecot. La troisième
serait un ajout, pas un réglage, et affaiblirait une propriété affichée.

### Deux régressions de compatibilité, mesurées et dites

Postfix annonce `AUTH LOGIN` et `SMTPUTF8` ; air-mail-server n'offre ni l'un ni
l'autre. Un client réglé explicitement sur `LOGIN` échouera, et une adresse
d'enveloppe non-ASCII sera refusée. Les deux sont dans le document destiné aux
utilisateurs, à l'endroit où ils se manifesteront.

En échange, `VRFY` est DÉCLINÉ là où Postfix l'offre : c'est un gain, `VRFY`
servant à moissonner des adresses.

### `pkill -f` a de nouveau tué mon propre shell

Déjà arrivé dans cette séance, déjà consigné, et refait quand même : le motif
`-f` correspond à la ligne de commande du shell qui l'invoque. `ps -C
air-mail-server` nomme le PROCESSUS et non la ligne, et ne peut pas se prendre
lui-même. **Une leçon consignée mais non outillée est une leçon à moitié
apprise** — c'est le même constat que pour clippy, qui comptait parmi les dix
barrières sans avoir de script.

### B4 s'appelait mal

« Les services commerciaux » ne désignait rien d'utile — le mot laissait croire à
une question de licence. Il s'agit des **grands hébergeurs** : Gmail,
Microsoft 365, Proton, Fastmail. Ce qu'ils exigent en plus n'est pas du
protocole, c'est de la réputation, et cela ne s'éprouve pas sans émettre.

B3 le lèvera donc, et c'est pourquoi les deux allaient ensemble sans qu'on l'ait
remarqué.


## Le courrier sortant de narro.ch sera-t-il accepté ? Mesuré, et oui

C'est la question qui décide de la migration : un serveur qui émet sans être
authentifié voit ses messages classés en indésirable, ou refusés. Éprouvé de bout
en bout le 2026-09-07 :

1. un compte authentifié dépose par `587` sous `STARTTLS` ;
2. le message part en file, **signé** — `d=narro.ch; s=mail`, `rsa-sha256`,
   `relaxed/relaxed`, avec **sur-signature** des en-têtes (`from:from:to:to:…`),
   qui interdit à un intermédiaire d'en ajouter un second exemplaire ;
3. réinjecté tel quel dans un serveur qui vérifie, contre un DNS publiant la clé
   sous `mail._domainkey.narro.ch` :

       Authentication-Results: mx.ailleurs.test;
           spf=pass smtp.mailfrom=narro.ch;
           dkim=pass header.d=narro.ch header.s=mail;
           dmarc=pass header.from=narro.ch

**« Signer » et « signer valablement » sont deux affirmations**, et seule la
seconde compte. La première se lit dans le code ; la seconde demande un
vérificateur qui ne soit pas le signataire.

### Une page d'aide qui sous-estimait de beaucoup

    LES DEUX OPTIONS DKIM VONT ENSEMBLE, ou aucune. Avec elles, le serveur SIGNE
    ce qu'il émet — aujourd'hui les rapports DMARC.

« Aujourd'hui les rapports DMARC » : la phrase datait d'un temps où c'était vrai.
Le courrier des comptes est signé depuis, et cette page ne l'avait pas suivi. Un
exploitant qui l'aurait lue aurait pu croire inutile de reprendre sa clé DKIM —
et son domaine, qui publie DMARC, ne se serait plus aligné que par SPF.

**Ce n'est pas la relecture qui l'a trouvé** : c'est d'avoir voulu vérifier une
affirmation avant de s'en servir dans une étude de migration.

### Deux refus salutaires, découverts en montant le banc

`--relay` SANS `--resolver` fait refuser le démarrage : sans résolveur aucun `MX`
ne serait trouvé, et tout message accepté reviendrait à son expéditeur après la
péremption. Accepter puis perdre serait pire que refuser tout de suite.

Et le serveur **imprime au démarrage l'enregistrement TXT à publier**, en entier.
C'est ce qui permet, le jour de la bascule, de comparer la clé reprise à celle
que le DNS publie déjà : si elles diffèrent, rien ne se vérifiera, et on l'aurait
appris par les plaintes des destinataires.


## Un retour en arrière qui dupliquait le courrier — trouvé en le répétant

`bascule.md` était écrit, relu, et n'avait jamais été exécuté. C'est exactement
ce que ce dépôt reproche ailleurs à une table `nftables` documentée pendant des
mois sans jamais tourner. J'ai donc monté un banc — deux comptes, quatre
sous-dossiers, dix-huit messages aux noms que Dovecot écrit — et j'ai répété la
manœuvre.

### Le compte tombe faux

Dix-huit messages avant la bascule. Pendant la fenêtre : deux arrivent, alice en
LIT un, alice en EFFACE un. Le nouveau magasin en porte donc dix-neuf. Après le
retour en arrière prescrit :

    rsync -aH --ignore-existing /var/vmail-ams/ /var/vmail/

l'ancien magasin en portait **vingt et un**. Attendu : vingt.

### La cause

`--ignore-existing` compare des CHEMINS. Or **lire un message change son nom ET
son dossier** : `new/1725000007.M7P100…,S=73,W=75` devient
`cur/1725000007.M7P100…,S=73,W=75:2,S`. Ce chemin-là n'existe pas dans l'ancien
magasin, donc `rsync` le copie — et le message s'y trouve deux fois :

    ancien/alice/new/1725000007.M7P100.mail.narro.ch,S=73,W=75
    ancien/alice/cur/1725000007.M7P100.mail.narro.ch,S=73,W=75:2,S

Une fois non lu, une fois lu. **Chaque message dont un drapeau a bougé pendant la
fenêtre était dupliqué.**

Et ma documentation annonçait autre chose : « un drapeau posé pendant la fenêtre
est perdu ». Ce n'était pas un drapeau perdu, c'était un DOUBLON visible par
l'utilisateur — pendant un retour en arrière, c'est-à-dire au pire moment, quand
personne n'a la tête à compter des messages.

### Le correctif

`rapatrier.sh` compare la **partie unique** du nom Maildir — ce
qui précède le premier `,` ou le premier `:`. Elle ne change ni quand on lit un
message, ni quand on l'étiquette, ni quand un serveur lui donne un UID : c'est la
seule chose qui identifie le message, et c'est pour cela que Maildir la réserve.

La comparaison se fait boîte par boîte, et non globalement : le même message peut
légitimement vivre dans `INBOX` et dans `Sent`.

Résultat sur le même banc : **vingt messages, et le message lu n'y figure
qu'une fois**. Le script est de plus IDEMPOTENT — relancé, il ne trouve plus rien
à faire —, ce qui compte pour un outil qu'on exécute sous pression et qu'on
relancera « pour être sûr ». Et il n'écrit RIEN sans `--pour-de-vrai`.

### Ce que la répétition a corrigé d'autre

`verifier.sh` affichait « alice 12 » puis « Sent 3, Trash 1 ». Les trois chiffres
étaient justes, mais le premier INCLUT les autres : on lisait seize. Un outil dont
le métier est de rendre confiant avant une bascule ne peut pas laisser cette
ambiguïté. Il imprime désormais « 12 au total », puis l'INBOX séparément.

**Une procédure écrite n'est pas une procédure éprouvée.** Celle-ci l'a été sur
un banc de dix-huit messages ; elle aurait échoué sur des milliers, et personne
ne l'aurait compris le jour même.


## Deux serveurs qui rangent en Maildir++ ne nomment pas leurs dossiers pareil

Le banc de la répétition portait des dossiers `Sent`, `Drafts`, `Trash` — tous
en ASCII. Une vraie boîte n'a pas cette politesse. J'en ai donc monté une comme
Dovecot la laisse : des espaces, des dossiers imbriqués, ses fichiers de service,
et des accents.

**Ce qui passe sans rien faire**, et c'est la bonne nouvelle : les noms à espaces
(`Mon Dossier`), la hiérarchie Maildir++ (`.Sent.2024` devient `Sent/2024`, avec
`\HasChildren` sur le parent), et les fichiers que Dovecot laisse traîner —
`dovecot-uidlist`, `dovecot.index.cache`, `maildirfolder` — qui ne gênent rien.

**Ce qui ne passe pas** : les accents.

    Dovecot          .&AMk-t&AOk--2025      UTF-7 modifié (RFC 3501 §5.1.3)
    air-mail-server  .Été-2025              UTF-8

Les deux conventions sont défendables, et l'IMAP des deux serveurs est juste :
c'est le STOCKAGE qui diffère. Copié tel quel, le dossier ressort chez le client
sous `&-AMk-t&-AOk--2025` — l'esperluette de Dovecot ayant été échappée une
seconde fois. Le courrier est là, le dossier est là, et l'utilisateur ne retrouve
plus ses affaires.

**Pour un domaine francophone, ce n'est pas un cas limite.** « Éléments
envoyés », « Reçus », « Archivé », « Indésirables » : la moitié des dossiers d'une
boîte réelle.

Mesuré des deux côtés, et pas déduit d'un seul : on a demandé au serveur de
CRÉER `&AMk-t&AOk--2025bis` par IMAP, et regardé ce qu'il écrivait — `.Été-2025bis`.

### Et les abonnements, qui se perdaient aussi

Même format — un nom par ligne — mais `subscriptions` chez Dovecot et
`ams-abonnements` ici, avec `.` comme séparateur d'un côté et `/` de l'autre.
Sans conversion, `LSUB` ne rend rien. Les clients réglés pour n'afficher QUE les
dossiers abonnés — c'est le défaut de plusieurs — les montrent tous disparus.

`renommer-dossiers.py` fait les deux. Son décodeur d'UTF-7 modifié
a été éprouvé contre un ENCODEUR écrit séparément, sur neuf noms dont
l'esperluette littérale (`&-`) : l'aller-retour tient. Éprouver un décodeur avec
son propre encodeur ne dirait rien — les deux se tromperaient ensemble.

**Un attendu de mon banc était faux**, et c'est le décodeur qui avait raison :
j'avais écrit que `Re&AME-us` donnait `Reçus`, alors que `&AME-` est `Á` et que
`ç` s'écrit `&AOc-`. C'est en calculant les cas plutôt qu'en les devinant que
l'épreuve est devenue une épreuve.

### Le piège d'ordonnancement que cela crée

`bascule.md` faisait, en phase 1 :

    rsync -aH --delete /var/vmail/ /var/vmail-ams/

Ce `--delete` EFFACE les répertoires renommés en UTF-8 et remet ceux de Dovecot.
Les traductions de la phase 0 sont défaites, et cela ne se voit qu'une fois les
clients reconnectés — c'est-à-dire trop tard.

La séquence porte donc une étape 3bis qui retraduit, et le script est fait pour
être relancé : il ne touche que ce qui reste à traduire. Un outil idempotent est
ce qui permet d'en remettre un appel « au cas où » sans y réfléchir.

### Et `pkill -f` a tué mon shell une TROISIÈME fois

Dans la commande même où je consignais que la leçon n'était « pas outillée ».
Le motif `-f` compare la LIGNE DE COMMANDE, et la ligne qui lance `pkill` porte
le motif : le shell se tue lui-même, la commande suivante ne s'exécute jamais, et
l'on croit avoir fait ce qu'on n'a pas fait.

`ps -C air-mail-server` compare le NOM DU PROCESSUS, qui est `air-mail-server`
pour le serveur et `bash` pour le shell. Il ne peut pas se prendre lui-même.

Trois occurrences, deux consignations, et la troisième pendant que j'écrivais la
deuxième. **Ce qu'il fallait, ce n'était pas une note de plus** : c'était cesser
d'employer la forme dangereuse. La règle tient en une ligne — pour arrêter un
processus qu'on a lancé, on le désigne par son NOM ou par le PID qu'on a gardé,
jamais par un motif qui décrit aussi la commande qui l'arrête.


## Ce que la migration coûte, et un vérificateur qui coûtait cinquante fois trop

Le banc de la répétition portait dix-huit messages. Une vraie boîte en porte
cinquante mille. J'en ai monté une — 200 Mo, noms Dovecot — et chronométré chaque
étape de `bascule.md`.

    copie initiale (rsync, 50 000 fichiers)      3,0 s
    delta de la fenêtre, rien n'a changé         0,5 s
    ADOPTION des 50 000 messages au démarrage    1,26 s   (1,07 s de CPU)
    démarrages suivants                          0,22 s
    SELECT INBOX / SEARCH ALL                    0,27 s / 0,01 s
    verifier.sh                                  228,9 s  ← ?!

**L'adoption ne coûte rien**, et c'était la question ouverte : renommer cinquante
mille fichiers pour leur donner un UID prend une seconde, et le `W=` de Dovecot
survit à chacun. La copie domine, donc le disque de l'exploitant.

### Le vérificateur, lui, coûtait quatre minutes

Et il tourne PENDANT LA COUPURE — phase 1, étape 4. Quatre minutes par tranche de
cinquante mille messages, c'est quarante minutes d'indisponibilité sur une boîte
d'un demi-million, pour un contrôle que la copie fait en trois secondes.

La cause : **quatre sous-processus par fichier**. Un `basename`, puis
`grep -o . | sort | tr` pour vérifier que les drapeaux étaient triés. Deux cent
mille processus lancés pour lire des noms de fichiers.

Tout se fait désormais par expansion de paramètres, et le tri se vérifie en un
seul parcours : une chaîne est triée si chaque caractère est inférieur ou égal au
suivant — on n'a pas besoin de la trier pour le savoir.

    228,9 s → 9,8 s

**Ce défaut n'existait pas sur le banc de dix-huit messages.** Il ne pouvait
apparaître qu'à l'échelle, et il serait apparu le jour J, sur la machine de
quelqu'un d'autre, pendant une coupure annoncée.

### Et une locale qui aurait faussé le verdict

`[[ a < b ]]` en bash emploie la COLLATION DE LA LOCALE. Sous `fr_FR.UTF-8`,
« a » précède « B » — c'est l'ordre du dictionnaire, pas celui des octets, où
« B » vaut 66 et « a » vaut 97. Or les drapeaux Maildir se rangent en ordre
ASCII.

Le script aurait donc accepté des noms que le serveur refuse, et refusé des noms
qu'il accepte — **sur la machine de l'exploitant, jamais sur la nôtre**. C'est la
pire forme de défaut : celle qui ne se reproduit pas chez soi.

`export LC_ALL=C` en tête du script, et la détection a été éprouvée en lançant le
vérificateur DEPUIS une locale française : il refuse toujours le `:2,RSF`.

### La date d'arrivée survit, et il fallait le vérifier

L'`INTERNALDATE` que le client affiche vient de la date du fichier. Le renommage
de l'adoption la conserve : un message de février 2023 reste daté de février
2023. Sans cela, toutes les boîtes auraient paru reçues le jour de la bascule, et
le tri chronologique de chaque client aurait été détruit — un désagrément que
personne n'aurait pu réparer après coup.


## La taille tient, la longueur des lignes est plus stricte

`bascule.md` prescrivait `--max-message 52428800` — la valeur que Postfix annonce
aujourd'hui — sans que personne l'eût vérifiée. C'est fait : `SIZE 52428800`
s'annonce, 30 Mio passent, 55 Mio sont refusés par `552 5.3.4 Message exceeds
maximum size`. Le défaut du produit est de 10 Mio, soit un cinquième : **oublier
cette option refuserait des pièces jointes qui passent depuis des années**, et
personne ne comprendrait pourquoi.

### Le premier essai a chuté, et ce n'était pas le serveur

Mon message de 30 Mio était fait de 31 millions de `X` SANS UN SEUL RETOUR À LA
LIGNE. La connexion est tombée, et j'ai commencé à écrire que le serveur tombait
sur les gros messages. Il n'en était rien : un vrai courrier a des lignes.

Repris avec des lignes de 76 octets — ce qu'un encodage base64 produit —, les
30 Mio passent. **Onzième instrument de mesure fautif de cette séance**, et le
même réflexe l'a arrêté : ne pas accuser le sujet avant d'avoir vérifié l'outil.

### Ce que la mesure a révélé pour de bon

    ligne de   998 octets : ACCEPTÉ
    ligne de   999 octets : 500 5.5.2 Line too long

C'est exactement la borne de §4.5.3.1.6 de RFC 5321, le refus est propre, et la
connexion ne tombe pas. Rien à redire sur la lettre.

Mais la même section dit que les receveurs DEVRAIENT savoir traiter plus long, et
Postfix le fait : son `line_length_limit` vaut 2048 par défaut, et il REPLIE au
lieu de refuser. Un émetteur qui produit des lignes de 1 500 octets — cela existe,
chez de vieux logiciels et dans du courrier non-MIME — est accepté par
`mail.narro.ch` aujourd'hui et ne le sera plus après la bascule.

C'est la troisième régression de compatibilité de cette migration, après
`AUTH LOGIN` et `SMTPUTF8`. Toutes trois sont dans l'étude, à l'endroit où elles
se manifesteront — c'est-à-dire chez un correspondant précis, quelques jours
après, quand plus personne ne fera le lien avec la bascule.


## `--relayhost` : ce qu'il a fallu ajouter, et ce que la couverture a trouvé

L'inventaire de `mail.narro.ch` a montré que tout le courrier sortant transite
par Resend :

    relayhost = [smtp.resend.com]:465
    smtp_sasl_auth_enable = yes

air-mail-server n'avait pas de relais de sortie. La fonction traverse cinq
crates : un encodeur base64 sans repli, `AUTH PLAIN` dans le client SMTP, cinq
champs de configuration, quatre options, et la route qui court-circuite le `MX`.

### Trois décisions, et leurs raisons

**Le mot de passe ne sort jamais en clair, et ce n'est pas un réglage.** §4 de
RFC 4954 l'interdit pour `PLAIN`. Il n'existe aucune branche qui l'écrive sans
chiffrement — pas même derrière une option —, et l'épreuve
`sans_chiffrement_le_secret_ne_part_pas` vérifie qu'aucun octet du secret, ni son
base64, n'apparaît dans ce qui a été écrit.

**Le certificat du relais est VÉRIFIÉ.** Postfix expédie par défaut sous
`smtp_tls_security_level = encrypt`, qui chiffre SANS vérifier. C'est défendable
entre MTA — mieux vaut du chiffre non vérifié que du clair — et ce ne l'est pas
quand on tend un secret : un pair qu'on n'a pas identifié peut être n'importe
qui. `--mta-sts-anchors` devient donc obligatoire avec `--relayhost`, et il n'y a
pas de mode dégradé, parce qu'un mode dégradé serait celui qu'on emploierait.

**Un refus d'authentification AJOURNE.** Le message n'y est pour rien : c'est
notre configuration, ou notre compte chez le relais. Rendre ces messages à leurs
expéditeurs ferait payer aux utilisateurs une faute qu'ils ne peuvent pas
corriger — et une fois rendus, ils ne reviennent pas.

### Ce que le base64 de MIME ne savait pas faire

`encode_base64` replie à 76 colonnes et termine par un `CRLF` : c'est ce qu'un
corps MIME veut. Un jeton SASL vit à l'intérieur d'une COMMANDE, où un `CRLF` la
terminerait au milieu et où le repli la couperait en deux commandes dont la
seconde n'aurait aucun sens.

**Cela ne se voit pas sur un identifiant court** — seize octets de secret tiennent
sous soixante-seize caractères. C'est un mot de passe LONG qui casserait,
c'est-à-dire un bon mot de passe, et le jour où quelqu'un en choisit un.

### La couverture a trouvé un défaut que la relecture n'aurait pas trouvé

`check-couverture` a refusé, et il a fallu longtemps pour comprendre où. Les
rapports détaillés de `llvm-cov` — texte, HTML, JSON, lcov — affirmaient tous
qu'aucune ligne ne manquait, tandis que le résumé en comptait vingt et une. Ce
sont les INSTANCIATIONS qui expliquent l'écart : `parse` est générique, chaque
forme d'argument en produit une, et le résumé agrège ce que les vues détaillées
montrent séparément.

Trois choses en sont sorties :

1. **Un bloc de validation en ligne dans une fonction longue était mal mesuré.**
   L'extraire dans `valider_le_relais` a rendu quatre régions et vingt lignes —
   et le code est plus lisible.
2. **`hote_du_relais` était appelé deux fois sur la même valeur**, une fois pour
   l'hôte et une fois pour le port. Un seul appel suffit.
3. **`--relayhost :465` et `--relayhost ""` étaient ACCEPTÉS**, avec un nom vide
   qui ne se résout pas : la remise aurait échoué à chaque message sans que rien
   ne dise pourquoi. La garde qui rejette ce cas n'était empruntée par aucun
   essai — parce qu'aucun essai ne fournissait un tel hôte, et que le produit
   l'acceptait donc. C'est un vrai défaut, trouvé par une barrière et non par une
   idée.

Et une leçon de méthode : **mes épreuves employaient un `Vec` là où tout le
fichier emploie des tranches**. `parse(&vec)` et `parse(&["--x"])` sont deux
instanciations, avec chacune sa couverture. La propagation
`valider_le_relais(&options)?` n'avait donc aucun essai dans celle que le reste
du fichier emprunte — cinq refus écrits, et pas un seul là où il fallait.

### Ce que le relais fait perdre, et qui se dit trois fois

DANE et MTA-STS protègent le chemin jusqu'au serveur du DESTINATAIRE. Avec un
relais, ce chemin n'est plus le nôtre : les deux cessent de s'appliquer, et le
`MX` du domaine visé n'est même plus interrogé.

Ce n'est pas un oubli, c'est ce qu'on accepte en confiant le courrier à un tiers.
Le serveur le dit au démarrage en toutes lettres, `config show` le dit, et l'aide
de `config write` le dit. Un exploitant qui a configuré MTA-STS doit apprendre
que le relais l'annule — et non par un rapport TLSRPT vide, trois semaines plus
tard.


### Une propriété de fuzz écrite trois fois avant d'être juste

La cible du client SMTP porte désormais : « aucune commande `AUTH` avant le
chiffrement ». C'est la seule propriété de cette cible dont la violation serait
une FUITE et non un défaut de protocole. Elle a mis trois écritures.

**Première : chercher le secret lui-même.** Une minute de fuzz :

    le secret est sorti EN CLAIR : "EHLO mail.nous.test\r\n"

Le fuzz avait choisi un mot de passe qui est par hasard une sous-chaîne de ce que
nous écrivons de toute façon. Et il choisit AUSSI l'identifiant d'enveloppe et
les adresses d'origine, qui partent sur le fil : un secret égal à l'un d'eux y
apparaîtrait légitimement. La recherche par sous-chaîne a donc des faux positifs
PAR CONSTRUCTION.

**Deuxième : chercher `AUTH` n'importe où.** Deuxième minute :

    une commande AUTH est sortie sans chiffrement :
    "MAIL FROM:<> ENVID=vvvvvAUTHvvvv"

Le fuzz avait glissé `AUTH` dans un identifiant d'enveloppe, qui part sur le fil
tel que le déposant l'a écrit.

**Troisième : la commande se reconnaît à son DÉBUT.** Huit millions
d'exécutions, rien.

Les deux entrées qui ont fait tomber les deux premières versions sont versées au
CORPUS plutôt que jetées : elles décrivent exactement les collisions qu'une
propriété trop large produit, et elles garderont la troisième version honnête.

**Une propriété qui crie au loup ne se lit plus.** Il valait mieux le découvrir
en deux minutes de fuzz qu'en production, où l'on aurait fini par la désactiver.


## Une marche à suivre qui aurait copié le courrier au mauvais endroit

`bascule.md` prescrivait, pour la copie :

    rsync -aH --delete /var/vmail/ /var/vmail-ams/

L'inventaire a montré ce que Dovecot range réellement :

    mail_location : maildir:/var/vmail/%d/%n/Maildir

C'est-à-dire `/var/vmail/narro.ch/<compte>/Maildir`. Or air-mail-server attend
`<racine>/<compte>`. La copie de racine à racine aurait donné
`/var/vmail-ams/narro.ch/<compte>/Maildir`, où le serveur n'aurait trouvé AUCUNE
boîte.

**Et il n'aurait rien dit.** Un compte sans boîte n'est pas une erreur : sa boîte
se crée à la première remise. Le serveur aurait donc démarré normalement, avec
cinq boîtes vides, et l'on ne s'en serait aperçu qu'au premier client qui se
connecte — pendant la fenêtre de bascule, avec Postfix déjà arrêté.

La copie se fait désormais COMPTE PAR COMPTE, aux trois endroits qui la font : la
copie initiale, le delta de la fenêtre, et le rapatriement du retour en arrière.
`verifier.sh`, lui, reçoit de l'ancien magasin une VUE — des liens symboliques —
qui a la même forme que le neuf, sans quoi il comparerait deux arborescences
différentes et trouverait zéro partout des deux côtés.

**Ce défaut ne pouvait pas apparaître sur mon banc** : je l'avais monté avec la
forme que le produit attend, parce que c'est celle que je connaissais. Il a fallu
l'inventaire d'une machine réelle pour que les deux formes se rencontrent.

C'est la troisième fois que cette marche à suivre est fausse d'une façon qui ne
se serait vue que le jour J : le retour en arrière qui dupliquait, le
vérificateur à quatre minutes de coupure, et maintenant la copie au mauvais
endroit. **Une procédure écrite n'est pas une procédure éprouvée**, et un
inventaire n'est pas un détail d'intendance.


## Refuser un `HELO` non qualifié, sans refuser ce que la RFC recommande

§4.1.4 de RFC 5321 dit deux choses dans la même section, et elles tirent en sens
contraire. La première autorise le refus : « If the EHLO command is not
acceptable to the SMTP server, 501, 500, 502, or 550 failure replies MUST be
returned as appropriate. » La seconde l'interdit sur un motif précis : « if the
verification fails, the server MUST NOT refuse to accept a message on that
basis » — la vérification en question étant la comparaison du nom annoncé à
l'adresse du pair.

`--require-fqdn-helo` ne tient donc que la FORME : un nom sans point n'est pas le
nom primaire que la section demande. L'adresse du pair n'est jamais regardée.

**Et un littéral d'adresse passe toujours**, parce que la même section le
RECOMMANDE à qui n'a pas de nom : « an address literal SHOULD be substituted for
the domain name ». Refuser ce que la RFC conseille reviendrait à refuser les
émetteurs les mieux intentionnés — l'inverse exact du but.

### Le refus précède tout effet, et c'est un MUST

« The SMTP server MUST stay in the same state after transmitting these replies
that it was in before the EHLO was received. » Or un `EHLO` accepté annule la
transaction en cours. La garde est donc placée AVANT `quitter_la_transaction()`,
et un essai vérifie qu'une transaction garde ses destinataires — et reste
remettable — après un refus. Déplacer la garde de trois lignes le fait tomber.

### Ce que l'essai du littéral a appris

`HELO [192.0.2.1]` ne répond pas `250`, et ce n'est pas la politique : la
grammaire de §4.1.1.1 dit `helo = "HELO" SP Domain CRLF` quand `ehlo` prend
`( Domain / address-literal )`. C'est un `501` de syntaxe, identique que le
drapeau soit posé ou non. L'essai le montre en comparant les deux sessions
plutôt qu'en l'affirmant — la première écriture assérait un `250` et avait tort.

### L'inventaire a retourné le sujet

Les `smtpd_*_restrictions` de Postfix, que je n'avais pas lues avant d'écrire le
plan anti-abus, nomment SIX contrôles d'enveloppe déjà actifs sur narro.ch. Ce ne
sont donc pas des durcissements à ajouter mais des refus à RESTAURER : sans eux,
le remplaçant serait PLUS PERMISSIF que le remplacé le jour de la bascule, et un
serveur plus permissif n'alerte personne — il encaisse.

Et il n'y a AUCUNE liste noire dans cette configuration. Les listes noires sont
donc la seule pièce du plan qui change vraiment le comportement du site, et la
seule qu'on posera après la bascule. L'ordre de `docs/plan-anti-abus.md` est
écrit là-dessus : ce qui restaure passe avant ce qui ajoute.


## Changer un mot de passe effaçait les adresses du compte

    $ printf 'neuf' | air-mail-admin account add comptes.bin --login jean
    comptes.bin : compte `jean` remplacé
    $ air-mail-admin account list comptes.bin
    jean  (aucune adresse — ce compte ne reçoit rien)

`account add` remplace le compte ENTIER, ce qui est le comportement voulu pour
`add`. Employé pour changer un mot de passe — le seul chemin qui existait — il
efface toute adresse qu'on n'a pas répétée. Le compte s'authentifie encore,
relève encore son courrier ancien, et ne reçoit plus rien. La sortie dit
« remplacé », ce qui est exact et ne prévient de rien.

Cinq comptes de production devaient passer par là le 19 septembre.

`account passwd` ne touche que l'empreinte : `addresses` n'est ni relu, ni
réécrit, ni même nommé, et **ce qu'on ne touche pas ne peut pas se perdre**. Il
refuse un compte inconnu, là où `add` en créerait un fantôme portant le secret
qu'on croyait poser ailleurs, pendant que le vrai compte garderait l'ancien.

Un des quatre essais CONSTATE le piège d'`add`, plutôt que de le décrire : le
jour où quelqu'un trouvera `passwd` redondant, l'essai dira pourquoi il ne l'est
pas.


## Personne ne pouvait changer son propre mot de passe

Un mot de passe n'ouvre que `Mail`, `Submit` et `Observe` — jamais `Admin`, et la
limite est dans le code, pas dans une configuration. Comme
`/v1/accounts/{compte}/password` exige `Admin`, un utilisateur devait confier son
secret choisi à l'administrateur, qui le posait à sa place. Le secret transitait
donc par un tiers, ce qu'un changement de mot de passe existe pour éviter.

`PUT /v1/me/password` n'exige AUCUNE portée, comme `/v1/tokens/current` : elle
agit sur soi, et le jeton présenté dit déjà de qui il s'agit. Le porteur vient du
jeton et de nulle part ailleurs — un champ `login` dans le corps est refusé —, ce
qui la rend incapable de toucher le compte d'un autre, quoi que le client écrive.

### `/v1/me/password` et non `/v1/accounts/me/password`

Le second aurait rendu inatteignable, par la route d'administration, un compte
réellement nommé `me` : `check_login` l'accepte, et rien n'interdit de le
choisir. Réserver un nom de compte pour faire tenir une route est un prix qu'on
ne paie pas quand un segment de tête libre existe. Un essai vérifie que
`/v1/accounts/me` et `/v1/accounts/me/password` désignent toujours ce compte-là.

### Le mot de passe actuel est exigé, et un refus COMPTE

Sans lui, un jeton ramassé dans le journal d'un intermédiaire suffirait à
verrouiller le propriétaire hors de sa boîte : un vol de jeton, qui expire,
deviendrait un vol de compte, qui n'expire pas.

Mais un refus poli répété six cents fois par minute est un oracle, et le mot de
passe vaut plus que le jeton pour exactement la même raison. Or `Served` n'avait
aucune notion de faute du pair, quand le `Turn` d'une session SMTP en a une
depuis toujours.

**Elle lui est ajoutée sous le même nom, et pas l'adresse du pair en paramètre.**
Le service ne connaît pas la source, et ne doit pas la connaître : elle est de la
boucle, comme le videur. Lui passer l'une et l'autre le rendrait capable de
bannir, ce qui n'est pas son travail. Il dit seulement « ce refus-ci vient d'une
tentative », et la boucle en fait ce qu'elle fait déjà d'un refus d'identifiants.

L'essai vérifie le bannissement RÉEL et non la forme du code : après dix-huit
mots de passe faux, le videur ferme la porte sans un mot, et `curl` rend `000`.

### 403, parce que 404 aurait menti

`Forbidden` répond 404 délibérément, pour que « cette ressource existe » ne se
lise pas dans la réponse. Ici il n'y a rien à cacher : le porteur agit sur SA
ressource, dont il connaît l'existence, et un 404 l'enverrait chercher une route
disparue. Ce n'est pas 401 non plus — le jeton est bon, c'est ce qui a permis
d'arriver ici, et un 401 ferait recommencer une authentification qui a réussi.

`BadPassword` répond donc 403 (§15.5.4 de RFC 9110), et `/problems/forbidden`
s'ajoute à la table des types : sans lui, un 403 serait retombé sur
`/problems/internal` et aurait accusé le serveur d'une faute qui est celle de qui
tape son ancien mot de passe.


## Un mode d'emploi qui n'aurait pas marché

Le document destiné aux utilisateurs disait `curl https://mail.narro.ch/v1/…`. Or
`bascule.md` n'ouvrait pas l'API, et elle ne peut pas passer derrière le nginx
qui tient déjà le 443 : elle ne parle QUE `h2`, délibérément (C6), quand
`proxy_pass` de nginx sort en HTTP/1.1.

Le manuel ouvre donc `--listen-http 0.0.0.0:8443`, avec le certificat existant.

**Et le pare-feu n'a pas été mesuré.** `inventaire.sh` ne le regarde pas. Une
vérification depuis l'extérieur est ajoutée en phase 0 — pas le jour J, où
découvrir le port fermé ferait accuser le serveur d'une panne qu'il n'a pas.

C'est la quatrième fois que la marche à suivre est fausse d'une façon qui ne se
serait vue que le jour J. À chaque fois, l'erreur était dans ce que je n'avais
pas mesuré, et non dans ce que j'avais écrit.


## Le temps d'un refus, OBSERVÉ et non plus seulement argumenté

`DUMMY_HASH` existe pour qu'un compte inconnu coûte le même temps qu'un compte
connu : sans lui, un nom absent répond en microsecondes et un nom présent après
des dizaines de millisecondes, ce qui rend le magasin de comptes **énumérable
sans connaître un seul mot de passe**. Un essai unitaire verrouille déjà ses
paramètres — `m=19456,t=2,p=1` — pour que durcir le coût sans mettre le leurre à
jour fasse échouer la construction plutôt que rouvrir l'écart en silence.

C'était une garantie STRUCTURELLE : mêmes paramètres, donc même travail. Elle ne
dit rien du jour où un court-circuit ajouté en amont rendrait la main sans rien
calculer, les paramètres restant parfaitement justes.

`crates/ams-auth/tests/temps.rs` l'observe. Un essai d'intégration, et non un
essai unitaire, pour deux raisons : `ams-auth` est `no_std`, et `check-etages`
interdit à tout `src/` du périmètre de LIRE L'HEURE (C1). Le harnais chronomètre,
le produit non.

### Il ne flotte pas, parce que le défaut est d'un facteur cinquante mille

Mesuré en retirant `DUMMY_HASH` : **725 nanosecondes** contre 36 millisecondes.
Le seuil peut donc être grossier, et il l'est — un plancher absolu d'une
milliseconde, et un rapport de trois dans les deux sens.

### La première écriture mesurait son propre biais

Elle chronométrait toujours le compte connu en premier dans chaque paire, et
rendait **1,86 s contre 1,15 s** pour deux chemins qui font le même travail. Le
premier de chaque paire payait ce que la paire coûte à démarrer. On aurait pu
lire ce 1,6× comme une fuite ; c'était le harnais.

L'ordre alterne désormais d'un tour à l'autre, les mesures sont entrelacées, on
prend la médiane, et une chauffe précède tout. L'écart tombe à sept pour cent.

### Et `argon2` est compilé optimisé, même en essai

Il est délibérément lent, mais sans optimisation il l'est **cinquante fois
trop** : une seconde et demie par vérification en `dev` contre une trentaine de
millisecondes en `release`. Cet essai seul en fait vingt-deux, et il coûtait
quarante secondes.

`[profile.dev.package.argon2] opt-level = 3` ne change rien au binaire livré, qui
est déjà `release`, ni à ce que le produit calcule — mêmes paramètres, même
empreinte. La suite entière passe d'environ cent secondes à soixante-quatre, et
l'essai de quarante secondes à une.


## Un mot de passe VIDE était accepté par l'API, refusé par l'outil

`air-mail-admin` refuse depuis toujours un secret vide sur l'entrée standard. Les
trois routes qui posent un secret — créer un compte, le poser en administrateur,
le poser soi-même — le hachaient sans rien dire. Le compte s'ouvrait ensuite avec
`""`, et rien dans le magasin ne le distinguait des autres.

**Le laxisme était donc du côté que des PROGRAMMES appellent, et la rigueur du
côté qu'un humain tape.** C'est l'inverse de ce qu'il faut : une faute de frappe
au terminal se voit, un champ vide dans un corps JSON ne se voit pas.

`secret_recevable` refuse le vide aux trois endroits. Il n'y a volontairement pas
de longueur minimale : refuser le vide écarte l'accident, poser un seuil serait
une politique — et une politique se règle (C8) plutôt qu'elle ne se grave.

Sur la route « moi », le contrôle précède la vérification de l'ancien secret :
refuser d'abord ce qui ne pourrait de toute façon pas être posé épargne un
Argon2id de dix-neuf mébioctets à qui se trompe de corps.


## Trois contrôles qui posent la même question, et une seule fonction

Le `HELO`, l'expéditeur et le destinataire demandent tous les trois : « ce nom
est-il pleinement qualifié ? » Et `Mailbox::domain()` rend précisément le
`ClientId` qu'annonce `EHLO` — le même type, sans conversion.

`nom_qualifie` est donc une fonction et trois appelants. Trois copies de ces
quatre lignes auraient fini par diverger, et **la divergence aurait été
invisible** : deux contrôles qui ne refusent pas tout à fait la même chose ne
font échouer aucun essai, ils font seulement passer un courrier ici et le
refuser là.

### Trois exemptions, et deux sont structurelles

`<>` et `<Postmaster>` sont des VARIANTES distinctes de `Path`, pas des cas
particuliers d'une adresse. L'exemption tient donc dans un bras de `match`
plutôt que dans une condition qu'on pourrait mal écrire :

    Path::Null | Path::Postmaster => true,

Ce n'est pas un raffinement. §4.5.1 de RFC 5321 exige que tout serveur accepte
le courrier pour `postmaster`, et §4.1.1.3 autorise `<Postmaster>` sans domaine :
le refuser comme « non qualifié » violerait un MUST, et priverait le serveur du
seul canal par lequel on lui signale qu'il fonctionne mal. `<>`, lui, est
l'expéditeur des avis de non-remise : le refuser en provoquerait d'autres, qui
seraient refusés à leur tour.

La troisième — **le pair authentifié** — est une condition, et elle vient de la
machine réelle : `submission` et `smtps` y écrasent `smtpd_sender_restrictions`
par `permit_sasl_authenticated`. Appliquer ces contrôles aux comptes refuserait
du courrier que narro.ch accepte aujourd'hui, ce qui est la régression qu'on
cherche à éviter, prise dans l'autre sens. Ce qu'un compte a le droit d'écrire
est d'ailleurs borné ailleurs, et plus sévèrement : son `From:` ET son chemin de
retour doivent tous deux router vers lui.

### Deux codes étendus qui manquaient

`ams-proto-smtp` n'avait que `5.1.1`, « Bad destination mailbox address » — juste
pour le destinataire, MENSONGER pour l'expéditeur. Deux constantes s'ajoutent :

- `5.1.8` (`SENDER_SYSTEM`) — « votre domaine ne peut rien recevoir » ;
- `5.1.3` (`RECIPIENT_SYNTAX`) — « l'adresse que vous visez ne désigne aucune
  boîte, où que ce soit », à distinguer de `1.1` qui dit « cette boîte-là
  n'existe pas ».

L'écart n'est pas décoratif : `1.1` invite à vérifier le compte auprès du
destinataire, `1.3` à relire ce qu'on a tapé. Envoyer l'émetteur chercher du
mauvais côté lui coûte des heures.

### Le refus précède tout effet, et l'ordre des refus compte

Celui de l'expéditeur est placé AVANT l'ouverture de la transaction : refuser
après l'avoir ouverte laisserait une transaction entamée que le pair croirait
close. Un essai le vérifie en constatant qu'un `RCPT` réclame encore un `MAIL`
après le refus, et déplacer la garde de quelques lignes le fait tomber.

Celui du destinataire est placé AVANT le compte de destinataires, et c'est
délibéré : « trop de destinataires » est un refus TEMPORAIRE qui invite à
recommencer, quand une adresse non qualifiée ne le sera jamais. Dire d'abord ce
qui est définitif épargne au pair une reprise inutile.

### Les deux exigences sont indépendantes

Chez Postfix elles vivent dans deux listes distinctes, et l'une s'applique sans
l'autre. Un exploitant qui n'en pose qu'une doit obtenir exactement celle-là ;
les lier serait un durcissement qu'il n'a pas demandé. Deux essais le gardent,
l'un sur la grammaire de la ligne de commande, l'autre sur le format binaire.

### Un message d'exploitation mal accordé se lit deux fois

La première écriture ne faisait varier que le sujet, et donnait « un EXPÉDITEUR
et un DESTINATAIRE non qualifié EST refusé ». C'est la proposition ENTIÈRE qui
varie désormais. Un message que l'exploitant doit relire pour s'assurer de ce
qu'il dit est un message qui a échoué.


## Deux politiques qui voyagent ensemble sans se commander

SPF et l'existence du domaine de l'expéditeur demandent le MÊME aller-retour DNS
au MÊME moment, celui du `MAIL FROM:`. Elles partagent donc une action —
`Action::CheckSender` —, et c'est tout ce qu'elles partagent.

**Le piège était déjà posé.** `retenir_l_expediteur` rendait `false` dès que la
politique SPF valait `SenderPolicy::Ignore`. Comme cette fonction décide seule si
l'action part, éteindre SPF aurait éteint le contrôle de domaine **en silence** :
l'exploitant aurait posé `--require-sender-domain`, lu sa configuration, vu son
message au démarrage — et rien n'aurait jamais été vérifié.

C'est le pire des états. Un contrôle absent se remarque le jour où l'on en a
besoin ; un contrôle qu'on croit posé fait cesser de chercher.

Il a été trouvé en LISANT la fonction avant de l'étendre, et non en éprouvant
quoi que ce soit — aucun essai existant ne pouvait le montrer, puisque le
contrôle n'existait pas encore.

### Deux champs, et non un seul

`domaine_verifie` porte l'identité SPF. Pour un chemin nul, elle vaut le `HELO`
(RFC 7208 §2.4) — ce qui est juste pour SPF, et faux pour l'existence : `<>` n'a
pas de domaine d'expéditeur, et son `HELO` n'en tient pas lieu.

Un seul champ pour les deux aurait donc fait vérifier l'existence du `HELO` d'un
avis de non-remise, et l'aurait refusé pour une faute qui n'est pas la sienne —
alors que c'est précisément le message qu'on ne doit jamais perdre. D'où
`verifier_le_domaine`, et `sender_domain()` à côté de `sender_identity()`.

### Quatre réponses, et elles ne se replient pas sur deux

    un `MX`, ou à défaut un `A`/`AAAA`  →  passe
    ni l'un ni l'autre                  →  550 5.1.8
    un `MX` NUL (RFC 7505)              →  550 5.7.27
    une PANNE de résolution             →  451 4.4.3

Le repli sur `A`/`AAAA` n'est pas facultatif : §5.1 de RFC 5321 le prescrit, et
la plupart des petits domaines n'ont pas de `MX`. Refuser sans avoir regardé
écarterait un courrier parfaitement remettable.

Le `MX` nul n'est ni une absence ni une panne : le domaine EXISTE et déclare ne
rien recevoir. RFC 7505 a enregistré `X.7.27` pour ce refus-là, avec son texte
d'exemple — « Sender address has null MX » —, et §4.2 avertit que publier un `MX`
nul sur un domaine qu'on emploie en `MAIL FROM:` « risks having its mail
rejected ».

Et confondre la panne avec l'un des deux coûterait cher dans les deux sens :
replier sur l'absence perdrait du courrier le jour où le résolveur bronche,
replier sur l'existence laisserait passer ce qu'on voulait refuser.

### Un contrôle qui ne peut pas avoir lieu est une panne de courrier

Sans résolveur, l'interrogation n'a jamais lieu, et le produit ajourne plutôt que
d'accepter sans contrôle. C'est la bonne décision, au détail près qu'elle
s'appliquerait à **tout le courrier**.

`config write` refuse donc `--require-sender-domain` sans `--resolver`, là où le
message peut encore nommer ce qui manque. Le contrôle vit dans sa propre
fonction : le poser dans `valider_le_relais` aurait fait valider à cette
fonction autre chose que ce que son nom annonce, ce qui est le début exact de la
dérive que ce document passe son temps à défaire.

### Et l'essai faussait sa propre mesure

`parse(["--require-sender-domain"])` instancie la fonction générique sur
`[&str; 1]` : une monomorphisation NEUVE, dont tout le corps compte comme non
couvert. La couverture est tombée à 99,99 % pour une raison sans aucun rapport
avec ce que l'essai éprouve.

C'est la deuxième fois que ce piège se referme sur nous — la première avait
demandé de réécrire une table d'essai de `Vec<&str>` en `&[&str]`. La règle tient
en une ligne : **dans ce fichier, on appelle `parse` avec une tranche**.


## La marche à suivre était fausse pour la QUATRIÈME fois

`--resolver 127.0.0.53`, sans port. L'option exige une adresse ET un port, et
`config write` aurait répondu « `127.0.0.53` n'est pas une adresse » le matin du
19 septembre, Postfix déjà arrêté.

Les trois précédentes : le `rsync` de racine à racine qui n'aurait laissé aucune
boîte, le retour en arrière qui dupliquait tout message dont un drapeau avait
bougé, le vérificateur qui coûtait quatre minutes de coupure. Chacune n'aurait
été visible que le jour J.

**Celle-ci a été trouvée en JOUANT la commande, pas en la relisant.** Je l'avais
relue quatre fois dans la journée en y ajoutant des options ; le port manquant y
était depuis le début.

### Le script EXTRAIT la commande, il ne la recopie pas

`repeter-la-configuration.sh` lit `bascule.md`, en tire le bloc
`config write`, remplace les chemins de production par un arbre jetable, joue la
commande, puis RELIT la configuration écrite pour vérifier qu'elle porte ce que
le manuel promet.

L'extraction est tout ce qui le rend utile. Une copie de la commande dériverait
du manuel sans que rien ne le dise, et l'on éprouverait alors une commande que
personne ne tapera — c'est le même défaut que le tableau de `README.md` qui
décrit les cibles de fuzz, et qui est confronté à la liste réelle pour cette
raison.

**Et il relit, parce qu'une commande acceptée n'est pas une commande qui fait ce
qu'on croit.** Une option retirée du produit deviendrait « option inconnue » ;
une option RENOMMÉE qui ne s'appliquerait plus passerait sans un mot.

### Il a été confronté à quatre défauts, dont le vrai

Le port retiré, une exigence supprimée du manuel, la commande renommée, et la
ligne vidée plutôt que supprimée — qui casse la continuation et tronque la
commande. Les quatre sont attrapés, et les deux moitiés du script servent : deux
défauts sont pris à l'exécution, un à l'extraction, un à la relecture.

### Où il vit, et pourquoi pas dans les barrières

Avec `inventaire.sh`, `verifier.sh` et `rapatrier.sh` : c'est un outil de
MIGRATION, qu'on lance en phase 0, et non une propriété du produit. La phase 0.4
du manuel le prescrit maintenant en toutes lettres — un contrôle que rien
n'appelle est un rappel, et un rappel se saute.


## Le décodeur qui décide du nom que l'utilisateur verra

`renommer-dossiers.py` traduit l'UTF-7 modifié de RFC 3501 §5.1.3, que Dovecot
écrit sur le disque, vers l'UTF-8 qu'air-mail-server écrit. Il était **écrit à la
main, sur un encodage tordu, et sans un seul essai**.

Une faute n'y produit aucune erreur : elle produit un dossier qui s'appelle
« &AMk-l&AOk-ments envoy&AOk-s » chez le client, et personne ne saura d'où ça
vient. Pour un domaine francophone — « Éléments envoyés », « Reçus », « Archivé »
— ce n'est pas un cas limite, c'est le cas courant.

**Le décodeur est juste.** Ce qui suit ne raconte donc pas un défaut du produit,
mais ce qu'il a fallu pour l'établir.

### La première écriture des essais était fausse, et elle accusait le bon code

Elle attendait `Re&AME-us` pour « Reçus » — un encodage écrit À LA MAIN plutôt
que calculé. `&AME-` vaut `Á` (U+00C1) ; « Reçus » s'écrit `Re&AOc-us`. Le
décodeur avait raison, l'essai avait tort, et l'essai disait « FAUX ».

C'est la même faute d'instrument que la journée a déjà produite plusieurs fois :
`smtplib` qui met les capacités en minuscules, un `h=` DKIM séparé par des
espaces au lieu de deux-points, `ls` sans `-a` qui cache les dossiers Maildir.
**Vérifier l'instrument avant d'accuser le produit** est une règle qui se paie à
chaque fois qu'on l'oublie.

### D'où l'aller-retour contre un encodeur écrit SÉPARÉMENT

Les essais n'écrivent plus aucun encodage à la main. Ils encodent vingt-quatre
noms — dont ceux qu'un domaine francophone porte réellement — et vérifient que
le décodeur rend l'original.

L'encodeur ne partage AUCUNE ligne avec le décodeur, et c'est ce qui donne sa
valeur à l'aller-retour : deux implémentations qui se tromperaient de la même
façon passeraient quand même si l'une dérivait de l'autre.

S'y ajoutent les deux exemples qu'on n'a PAS inventés — celui de la RFC
elle-même, et celui que Dovecot écrit réellement sur `mail.narro.ch` — et le
refus de deviner : une séquence non terminée ou du base64 illisible doit être
rendue TELLE QUELLE. Renommer sur une supposition ferait perdre le dossier ; un
nom laissé tel quel se voit.

### Trois mutations, trois essais qui tombent

Le `,` de l'alphabet base64 non traduit — attrapé par l'exemple de la RFC, et par
lui seul, ce qui justifie d'avoir mis du chinois à côté du français. Le `&-`
littéral cassé. Et une séquence illisible DEVINÉE au lieu d'être laissée.

`--essais` est prescrit par la phase 0.4bis du manuel, avant le passage à blanc.


## Le retour en arrière avait un banc, et personne ne pouvait le rejouer

`rapatrier.sh` existe à cause d'un défaut trouvé en montant une fenêtre de
bascule à la main : `rsync --ignore-existing` compare des CHEMINS, or lire un
message change son nom ET son dossier — `new/1725…` devient `cur/1725…:2,S`. Le
message lu pendant la fenêtre était donc recopié, et l'utilisateur le voyait
deux fois.

**Le banc qui l'a trouvé était manuel.** Un banc qu'on ne peut pas rejouer n'est
pas une garde : c'est un souvenir. Et ce script-ci se lance quand tout le reste a
déjà échoué, sous pression, Postfix arrêté et les utilisateurs qui attendent —
c'est le pire moment pour découvrir qu'il se trompe.

### Ce que `--essais` monte

Dix-huit messages communs, dont six LUS pendant la fenêtre et donc renommés par
Maildir ; deux arrivées ; un effacement ; et un message qui vit légitimement dans
`INBOX` ET dans `Sent` — celui-là est ce qui oblige la comparaison à se faire
boîte par boîte.

Puis quatre vérifications : deux messages exactement rapatriés, aucun doublon par
partie unique, l'effacé toujours dans l'ancien magasin, et **un second passage qui
n'ajoute rien**. Ce dernier compte le jour J, où l'on relance ce qui a l'air
d'avoir échoué.

### Confronté au défaut d'origine, et il tombe

Remplacer `unique()` par le nom entier — ce que fait `--ignore-existing` — et le
banc annonce aussitôt les six messages lus comme « à rapatrier ». C'est
exactement le compte qui était tombé faux : dix-huit plus deux moins un devait
faire vingt, il y en avait vingt et un.

La seconde mutation — une comparaison globale au lieu de boîte par boîte — est
attrapée par le message qui vit dans deux boîtes.

### Et un accent grave qui aurait exécuté une commande

Un message d'erreur portait `` `Sent` `` entre guillemets doubles. Le shell y
exécute ce qui est entre accents graves. La branche n'était pas empruntée, donc
rien ne s'est produit — mais elle ne l'est justement que le jour où le script
échoue, c'est-à-dire quand on a le moins besoin d'une surprise.

C'est la deuxième fois de la journée : la première avait fait échouer
`repeter-la-configuration.sh` à sa première exécution. **Dans une chaîne entre
guillemets doubles, un accent grave n'est pas une décoration.**


## L'audit qui décide de la bascule ne voyait pas un dossier vide perdu

`verifier.sh` parcourait les dossiers du NOUVEAU magasin seulement. Un dossier
présent dans l'ancien, absent du neuf et VIDE ne se voyait donc nulle part : le
total du compte ne bougeait pas — il est vide —, et le script annonçait « OK :
aucun écart ».

Aucun courrier n'est perdu dans ce cas. Mais l'utilisateur perd un dossier qu'il
avait créé, et l'outil dont le métier est de RENDRE CONFIANT lui avait dit que
tout allait bien. Un dossier NON vide, lui, était déjà attrapé par le total du
compte — ce qui rendait l'angle mort d'autant plus facile à ne pas voir.

La boucle parcourt désormais l'UNION des deux magasins, et un dossier absent du
neuf s'imprime `ABSENT` avec la mention « CE DOSSIER DISPARAÎT ».

### Et le banc, parce que ce script décide

`--essais` monte cinq situations : deux magasins identiques qui doivent passer,
un dossier vide perdu, un dossier non vide perdu, un message manquant dans un
dossier partagé, et un nom illisible. Les quatre derniers doivent tous faire
ÉCHOUER. Le dernier tient l'AUTRE défaut d'origine de ce script — « OK : aucun
écart » imprimé sous un avertissement.


## Un accent grave dans l'installateur, que rien ne pouvait voir

    dit "`$compte` existe déjà — inchangé"

Le shell exécute ce qui est entre accents graves. L'installateur aurait donc
imprimé, sur une machine réelle :

    ams : commande introuvable
     existe déjà — inchangé

Le nom du compte disparu, et une erreur qui accuse l'installateur de rien.

**AUCUNE BARRIÈRE NE POUVAIT LE VOIR**, et pour deux raisons qui se cumulent :
`bash -n` ne dit rien — la syntaxe est valide —, et les deux lignes sont dans la
branche « sur la machine réelle », que `check-installation.sh` n'emprunte jamais
puisqu'il installe dans un arbre jetable.

Il serait donc apparu le jour où quelqu'un installe pour de bon. C'est-à-dire le
19 septembre.

### La garde, et ce qu'elle ne couvre pas

`check-installation.sh` cherche désormais tout `` ` `` NON précédé d'une barre
oblique inverse à l'intérieur d'une chaîne entre guillemets doubles, dans
`scripts/*.sh` (et, à l'époque, dans les scripts de migration, sortis depuis du
dépôt), commentaires écartés.

**Ce fichier-là est exclu du balayage**, et c'est inévitable : il PORTE le motif,
donc il se signalerait lui-même. La contrepartie est dite plutôt que cachée — un
accent grave mal échappé dans le vérificateur ne serait pas vu.

### Le « OK » est dans le `else`

Sa première écriture imprimait « OK — et aucun accent grave » juste après avoir
imprimé « ÉCHEC ». C'est la TROISIÈME fois que ce dépôt produit un « OK »
inconditionnel sous un avertissement : dans `check-installation` un matin, dans
`verifier.sh`, et ici. Un rapport qui dit « OK » après avoir dit « ÉCHEC » se lit
en diagonale, et c'est le « OK » qu'on retient.

### Cinq occurrences dans la journée, dont trois de moi

Trois écrites aujourd'hui — dans `repeter-la-configuration.sh`, dans le banc de
`rapatrier.sh`, dans celui de `verifier.sh` — et deux qui dormaient dans
l'installateur. Les scripts existants du dépôt, eux, échappent correctement :
c'est la convention, elle était juste, et rien ne la tenait.


## Le serveur annonçait `SPECIAL-USE` et refusait ce qu'il promettait

    C> 75 list (subscribed) "" "*" return (special-use)
    S> 75 BAD LIST arguments are not well formed

C'est la PREMIÈRE commande de liste que Thunderbird envoie, sur CHACUNE de ses
connexions. Et la capture d'une session réelle montre ce qu'il fait ensuite :
plus rien. Il n'a listé que `INBOX` et `Trash`. Les dossiers de l'utilisateur —
`Sent`, `Drafts`, ceux qu'il a créés — n'apparaissaient **nulle part**.

Cinq personnes auraient ouvert leur logiciel le 19 septembre au matin et n'y
auraient vu que deux dossiers.

### Le commentaire qui gardait le défaut

    /// # IL N'Y A PAS DE `RETURN (SPECIAL-USE)` CORRESPONDANT, ET C'EST VOULU
    ///
    /// §5.2 ne définit qu'une option de SÉLECTION.

La prémisse était fausse. §2 de RFC 6154 : « this extension adds a new
capability string, a new selection option, and A NEW RETURN OPTION, all called
"SPECIAL-USE" », et §8.5 s'intitule « Registration of SPECIAL-USE Return
Option ».

Le raisonnement qui suivait, lui, était juste : les attributs d'usage sont écrits
sur chaque ligne d'un `LIST`, que le client les demande ou non — ce que la même
section AUTORISE. **Mais cette permission porte sur ce qu'on RÉPOND, jamais sur
le droit du client de DEMANDER.** Un raisonnement juste posé sur une prémisse
fausse donne une conclusion fausse, et il se relit sans qu'on le voie.

L'option est désormais lue et ignorée : conforme, et sans rien changer à la
réponse.

### Deux essais gardaient le mauvais comportement

`le_filtre_special_use_se_lit_et_n_a_pas_de_pendant` affirmait
`List::parse(b"\"\" * RETURN (SPECIAL-USE)").is_err()`, et
`une_option_qu_on_ne_sert_pas_se_refuse` la comptait parmi les options
inconnues. Les deux sont réécrits, avec la raison — un essai qui garde une faute
la rend plus difficile à corriger que s'il n'existait pas.

**Une option qu'on ANNONCE par sa capacité et qu'on refuse ensuite n'est pas une
prudence, c'est une promesse rompue** — et le client, lui, ne redemande pas
autrement.

### Ce qu'il a fallu pour le trouver

`imaplib` ne l'aurait jamais vu : il n'emploie aucune des dix-huit capacités que
ce serveur annonce. Il a fallu un VRAI client, et cela a demandé un détour :
Thunderbird est un snap, donc confiné — il ne lit pas `/tmp`, et son profil vit
dans le répertoire personnel, à côté de douze gigaoctets de courrier réel.

La voie retenue : un compte Unix jetable, `loginctl enable-linger` pour lui
donner une session, `systemd-run --uid` pour satisfaire le cgroup que snap
exige, un mandataire en clair d'un côté et en TLS de l'autre pour capturer sans
démêler du chiffrement, et `xdotool` pour saisir le mot de passe UNE fois — le
magasin de Thunderbird le garde ensuite.

### Ce que la capture a montré d'autre, et qui va bien

Trente-six réponses `OK`, zéro refus après correction. Thunderbird a listé les
quatre dossiers dont `&AMk-t&AOk--2025` — c'est `Été-2025`, encodé en UTF-7
modifié comme RFC 3501 §5.1.3 l'exige —, sélectionné chacun, rapatrié les
messages par `UID FETCH` avec une liste de quinze champs d'en-tête et un
`BODY.PEEK[]`, et ouvert plusieurs `IDLE`.

Il crée aussi `Trash` s'il ne le trouve pas, et le serveur refuse le second essai
d'une connexion concurrente par `NO [ALREADYEXISTS]` — ce qui est exactement ce
qu'il faut.


## Le banc qui fait parler un vrai client, et ce que la machine lui demande

`scripts/capture-client.sh` monte une boîte d'essai, lance le serveur, met un
mandataire qui note tout, et fait parler THUNDERBIRD au serveur.

**Ce n'est pas un raffinement.** `imaplib`, avec lequel B5ter avait été levé,
n'emploie aucune des dix-huit capacités que ce serveur annonce — et c'est
exactement là qu'était le défaut `SPECIAL-USE`.

### Le compte des commandes est le signal

Avec le défaut : **18 commandes, 1 refus**. Sans : **44 commandes, 0 refus**. Un
client qui ne sait pas qu'un dossier existe ne le sélectionne pas, ne le relève
pas, ne l'affiche pas — et fait donc moitié moins de travail. Le nombre suffit à
voir qu'il manque quelque chose, avant même de lire le refus.

### Quatre détours, tous imposés par le confinement du snap

1. **un compte Unix à part** — le snap ne lit pas `/tmp`, et son profil doit
   vivre dans un répertoire personnel. Celui de l'exploitant porte douze
   gigaoctets de courrier réel, auquel ce banc ne touche jamais ;
2. **`loginctl enable-linger`** — sans session, snap refuse de démarrer ;
3. **`systemd-run --uid`** avec `XDG_RUNTIME_DIR` et `DBUS_SESSION_BUS_ADDRESS`
   — snap exige un cgroup à lui, et `sudo -u` seul ne le lui donne pas ;
4. **`xdotool`** pour saisir le mot de passe UNE fois sous `Xvfb`. Thunderbird le
   garde ensuite, mais `--headless` seul ne sait pas le relire.

### Le mandataire est en clair d'un côté, en TLS de l'autre

Cela évite de faire accepter un certificat auto-signé à un client qui a de bonnes
raisons de le refuser, et ne change rien à ce qu'on mesure : le serveur voit une
vraie session TLS, et les commandes sont bien celles de Thunderbird.

### Et le serveur a corrigé le banc

La première écriture faisait `chmod -R o+rX` sur la boîte d'essai, « pour que le
compte jetable puisse lire ». Le serveur a REFUSÉ de démarrer :

    le Maildir est en 0775 — les autres comptes de cette machine y ont accès

Il avait raison, et le banc avait tort : le compte jetable n'a rien à lire, il ne
joint qu'un port. Une garde du produit a attrapé une faute de son propre banc.

### Ce que le script MONTRE, et ne juge pas

Il imprime les refus au lieu d'échouer dessus. `NO [ALREADYEXISTS]` sur un
`CREATE "Trash"` que deux connexions demandent en même temps est la BONNE
réponse. C'est à qui lit de juger — mais il faut qu'il les voie.


## Le banc client vérifie maintenant, au lieu de seulement montrer

La première écriture imprimait les commandes et comptait les refus. C'était une
capture, pas un contrôle : elle n'aurait rien dit d'un serveur qui répond `OK` à
tout et ne pousse jamais rien.

Le scénario ajouté est celui de la PRODUCTION, et le seul qui traverse la chaîne
entière : un message déposé par SMTP pendant que le client attend en `IDLE`,
écrit dans le Maildir, poussé par un `* EXISTS`, puis rapatrié.

    C> 89 IDLE
    S> * 3 EXISTS
    C> DONE
    S> 39 OK IDLE terminated
    C> 41 UID fetch 3:* (FLAGS)
    C> 42 UID fetch 3 (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (…)])
    C> 43 UID fetch 3 (UID RFC822.SIZE BODY.PEEK[])
    C> 44 UID fetch 3 (… BODY.PEEK[TEXT]<0.2048>)

Cette dernière — une portée d'octets sur une partie — est de celles qu'`imaplib`
ne forme jamais.

### Et le défaut qu'il attrape ne produit AUCUNE erreur

En portant l'intervalle de veille de cinq secondes à une heure, le banc rend :

    commandes du client : 44        (au lieu de 51)
    refus (BAD ou NO)   : 0
    arrivée poussée     : NON

Zéro refus. Aucune erreur nulle part. Le courrier n'arrive simplement jamais, et
le client ne s'en plaint pas — il attend, c'est son métier. C'est très exactement
le genre de panne qu'aucune barrière ne peut voir et qu'aucun journal ne dit.

### Trois assertions, et elles disent la conséquence

Le client a-t-il envoyé des commandes ; le serveur a-t-il poussé ; le client a-t-il
rapatrié. Chaque échec nomme ce qui arriverait à l'utilisateur — « un client qui
attend ne verra jamais son courrier » — plutôt que ce qui manque au protocole.

### Et la garde des accents graves a attrapé son auteur

Le message d'échec de ce banc portait `` `IDLE` `` entre guillemets doubles, dans
un texte Python à l'intérieur d'un « here-document ». Le shell ne l'y interprète
pas — le heredoc est CITÉ —, donc c'était un faux positif au sens strict.

**Mais dans le bon sens.** Un `<<'FIN'` est littéral, un `<<FIN` nu ne l'est pas,
et distinguer les deux demanderait de suivre l'état du script ligne à ligne. La
garde signale donc les deux, et sa limite est écrite dans son propre commentaire
plutôt que laissée à deviner : une garde dont on ne comprend pas le refus finit
désactivée.

La correction coûte de retirer deux accents graves d'un message destiné à un
humain, qui se lit aussi bien sans.


## La répétition générale, et les deux défauts qu'elle a trouvés d'emblée

Chaque pièce de la migration avait son banc : la commande du manuel, le décodeur
de noms de dossiers, le retour en arrière, l'audit. **Leur ENCHAÎNEMENT, lui,
n'avait jamais été joué.**

Or c'est là que les quatre défauts précédents du manuel se logeaient : le `rsync`
de racine à racine, le retour en arrière qui dupliquait, le vérificateur à quatre
minutes, le résolveur sans port. Aucun ne vivait DANS une pièce ; tous vivaient
entre deux.

`repetition-generale.sh` monte un magasin de forme Dovecot,
déroule les phases 0.4 à 1, vérifie **par une vraie session IMAP** que le serveur
sert ce que Dovecot rangeait — boîtes, sous-dossiers, comptes, drapeaux `\Seen`
et `\Answered` —, puis joue le retour en arrière.

Elle a trouvé deux défauts à sa PREMIÈRE exécution.

### `find` ne suit pas un lien symbolique

`bascule.md` donne de l'ancien magasin une VUE faite de liens symboliques, pour
que l'audit compare deux arborescences de même forme. Mais `find "$chemin"` sur
un lien SANS barre finale rend le lien lui-même, qui n'est pas un `-type f` :

    TOTAL nouveau : 30 message(s)
    TOTAL ancien  : 0 message(s)
    ÉCHEC : NE BASCULEZ PAS.

**L'audit aurait refusé la bascule le 19 au matin**, en donnant à croire que la
copie avait tout perdu. Il refusait dans le bon sens, pour une raison fausse — et
l'on aurait cherché la panne du mauvais côté, Postfix déjà arrêté.

La même faute dormait dans `rapatrier.sh`, où elle vidait la table de
correspondance des dossiers.

### Après le renommage, les deux magasins n'écrivent plus le même dossier pareil

`.&AMk-t&AOk--2025` d'un côté, `.Été-2025` de l'autre. C'est le même dossier, que
`renommer-dossiers.py` a traduit en 0.4bis.

Deux outils les comparent, et ni l'un ni l'autre ne le savait :

- **l'audit** annonçait « CE DOSSIER DISPARAÎT » d'un dossier parfaitement
  présent, et refusait une bascule saine ;
- **le retour en arrière** ne trouvait pas la destination, CRÉAIT un `.Été-2025`
  neuf dans l'ancien magasin, et y recopiait des messages qui s'y trouvaient déjà
  sous l'autre nom. L'utilisateur aurait vu deux dossiers et son courrier en
  double — pendant un retour en arrière.

**Une seule définition de « le même dossier ».** `renommer-dossiers.py` gagne un
mode `--traduire`, filtre de noms sur l'entrée standard, et les deux scripts y
passent les leurs. Deux décodeurs finiraient par ne plus dire la même chose, et
la divergence serait invisible.

### On DÉCODE les deux côtés, on n'encode pas

L'UTF-7 modifié n'a pas de forme canonique : deux encodages différents peuvent
désigner le même nom. Ré-encoder `Été-2025` ne redonnerait donc pas forcément les
octets que Dovecot a écrits, et la correspondance raterait sur un dossier dont le
nom se groupe autrement. On décode les deux côtés et on compare le résultat.

## 2026-09-08 — Publier une clé DKIM, et le seul contrôle qui la vérifie

Le manuel disait, en §0.1bis : « un découpage mal fait casse TOUTES les
signatures sans rien dire ». C'était vrai, et c'était insuffisant : **un
avertissement dans un document ne vérifie rien.** Il portait en outre deux
défauts de ma main.

### La faute que la liste de valeurs de l'hébergeur invite à commettre

La zone de `narro.ch` est chez Gandi. Son panneau et son API prennent une LISTE
de valeurs pour un nom donné, et cette liste veut dire « plusieurs ressources »,
jamais « plusieurs morceaux d'une seule ». Une clé de 2048 bits fait 392
caractères en base64 ; elle ne tient pas dans les 255 octets d'une chaîne DNS ;
et la façon la plus naturelle de la saisir dans un tel panneau — un morceau par
entrée — publie **deux ressources TXT au même nom**.

La zone se charge. Le panneau affiche deux lignes vertes. `dig` répond. Et tout
vérificateur DKIM abandonne : la RFC 6376 §3.6.2 lui interdit de choisir entre
deux clés. Le courrier part, il est accepté, il tombe dans les indésirables —
chez les autres, une semaine plus tard. **Aucun journal local ne s'en émeut.**

C'est le défaut le plus coûteux de toute la bascule, parce qu'il est le seul qui
soit à la fois silencieux, distant et différé.

### `tr -d '" '` cachait précisément la faute qu'on cherchait

Le manuel proposait `dig +short TXT … | tr -d '" '` pour relire la clé publiée.
Ce raccourci retire aussi les espaces INTÉRIEURS aux chaînes ; il donne la bonne
réponse sur `p=`, dont le base64 n'en contient jamais, et la mauvaise sur tout
le reste. Surtout, `+short` imprimant **une ligne par ressource**, il écrase
deux ressources en une seule chaîne d'apparence saine. Le contrôle recommandé
était donc aveugle au défaut qu'il aurait dû voir.

`publier-dkim.sh` retire exactement les frontières `" "`, et rien d'autre.

### Le banc vérifiait la bonne chose pour la mauvaise raison

Le banc est passé du premier coup, ce qui est toujours suspect. Six mutants lui
ont été présentés ; **deux ont survécu** — la suppression du comptage des
ressources, et celle du contrôle de taille.

Ils survivaient parce que chaque cas n'exigeait qu'un REFUS. Le cas « deux
ressources » refusait bien, mais en aval : la recomposition ne gardant que la
dernière ligne, la clé obtenue était tronquée et l'empreinte ne concordait pas.
Le cas « 1024 bits » refusait sur l'empreinte, jamais sur la taille. Les deux
contrôles pour lesquels ce script existe n'étaient donc éprouvés par rien.

**Un code de retour ne suffit pas : chaque cas nomme le motif qu'il attend dans
le rapport.** Et deux cas sont montés pour qu'aucun autre contrôle ne puisse les
rattraper — les deux ressources sont COMPLÈTES et JUSTES, et la clé courte est
vérifiée contre sa propre empreinte. Les six mutants meurent maintenant.

### Ce qu'on imprime doit être ce qu'on accepte

Un dernier essai part de la sortie RÉELLE de `--engendrer` et la fait relire par
`--verifier`. Sans lui, les deux moitiés pourraient diverger en se tenant
chacune pour juste, le banc restant vert. Il a trouvé son défaut à la première
exécution : le corps JSON de la section Gandi échappait les guillemets **deux
fois** (`\\"` au lieu de `\"`), et n'était pas du JSON.

### Ce que le script ne fait pas

Il ne touche jamais au DNS. Personne ne lui confie de mot de passe d'hébergeur,
et il ne recharge pas rspamd. **Publier reste un geste humain** — ce qu'on
automatise, c'est la vérification, parce que c'est elle qu'on saute quand tout a
l'air d'aller.

## 2026-09-08 — Le sélecteur est posé, et deux fautes de méthode

`ams202609` signe le courrier de `narro.ch` depuis ce matin. Le manuel §0.1bis
porte désormais la date, l'empreinte et le retour en arrière : il décrit une
procédure **exécutée**, non un projet.

### On ne remplace gratuitement qu'avant que ça serve

La clé avait d'abord été engendrée sur le poste, faute d'accès au serveur, et
publiée. Une heure plus tard l'accès existait — et la bonne clé, celle qui n'a
jamais quitté la machine qui signe, pouvait remplacer la première **sans rien
coûter** : aucun message n'avait encore été signé, aucun destinataire n'avait
mémorisé quoi que ce soit.

La même substitution demain aurait cassé la vérification de tout le courrier
émis entre-temps. **La fenêtre où une décision se défait pour rien est étroite
et elle se ferme toute seule** ; quand on la trouve encore ouverte, on l'utilise.

### Le banc a accusé le produit à tort

La première vérification de bout en bout a donné `R_DKIM_REJECT`. La tentation
était de conclure que la clé publiée ne correspondait pas.

Elle correspondait. C'est l'`awk` qui extrayait la signature du rapport de
`rspamc` qui la tronquait : l'en-tête est replié sur des tabulations, et la
condition de fin coupait au premier repli. Extraction corrigée, le même message
donne **`R_DKIM_ALLOW`**.

On le note parce que la faute symétrique — croire le banc quand c'est le produit
— est celle qui coûte cher, et qu'on ne se protège de l'une qu'en regardant
l'autre à chaque fois. Ici : la signature faisait 582 octets sur neuf lignes,
et une signature tronquée ne ressemble pas à une clé fausse quand on prend la
peine de la compter.

### L'accès n'était pas manquant, il était mal cherché

La veille, quatre clés SSH essayées sur l'IPv4 avaient valu un bannissement
fail2ban et la conclusion « je n'ai pas accès ». L'accès était dans
`~/.ssh/config` sous le nom **`box2`**, et Thierry l'avait dit en toutes lettres
plusieurs séances plus tôt. L'alias vise l'**IPv6** — la même machine, une autre
adresse, que le bannissement ne touchait pas.

**Chercher dans ce qui a déjà été dit avant de sonder quoi que ce soit.** Un
essai d'authentification n'est pas une lecture, et une machine bien tenue les
compte.

## 2026-09-08 — La phase 0 sur la vraie machine, et sept défauts du manuel

`air-mail-server` a servi les 573 messages de `narro.ch` sur les ports hauts,
à côté d'un Postfix qui n'en a rien su. L'audit du §0.5 : aucun écart, aucun nom
illisible. Ce qui suit est ce que la nuit a trouvé.

### Un garde-fou aveugle à ce qu'il remplaçait

Le manuel écrivait `sudo -u ams` et `/etc/ams/` ; l'installateur, le paquet et
l'unité systemd créent `air-mail` et `/var/lib/air-mail`. La PREMIÈRE commande de
la phase 0 aurait échoué sur « sudo: unknown user ams », Postfix déjà arrêté.

Ce manuel avait pourtant un garde-fou fait pour ça — `repeter-la-configuration.sh`
rejoue la commande, et il avait déjà trouvé quatre erreurs. **Il ne pouvait pas
trouver celle-ci : il SUBSTITUAIT `sudo -u ams air-mail-admin` par un jeton avant
de jouer.** Il était aveugle au nom du compte précisément parce qu'il le
remplaçait.

C'est la leçon de la nuit, et elle dépasse ce script : **ce qu'un banc neutralise
pour pouvoir tourner est exactement ce qu'il cessera de vérifier.** Chaque
substitution est un angle mort qu'on choisit, et qu'il faut donc nommer et
compenser ailleurs.

Compensé ici : le script compare désormais le compte que le manuel nomme à celui
que `installer.sh` crée. On ne peut pas éprouver le compte en le jouant — il
n'existe pas sur une machine de développement — mais on peut vérifier que les
deux moitiés du projet parlent du même. Éprouvé dans les deux sens : manuel qui
dérive, produit qui change.

### Un fichier lisible dans un répertoire qui ne se traverse pas

`/etc/letsencrypt/live` et `/archive` sont en `0700 root`. `fullchain.pem` a beau
être en 0644, il est inaccessible au compte de service — et le manuel ne
signalait que `privkey.pem`. Le crochet `deploy-hook` recopie les DEUX. Il fallait
un crochet et non un `chmod` : certbot réécrit ces fichiers à chaque
renouvellement, et sans lui le serveur aurait servi un certificat périmé soixante
jours après la bascule.

### Deux défauts dans l'outil censé éviter le désastre

`renommer-dossiers.py` traduit les abonnements pour qu'un client voie ses
dossiers. Il prenait l'en-tête de version `V<TAB>2` de Dovecot pour une boîte, et
il écrivait `ams-abonnements` sous l'identité qui lance — donc `root` en 0600,
ILLISIBLE par le compte de service. **Le client n'aurait affiché aucun dossier**,
ce qui est exactement le désastre que ce script existe pour prévenir.

Les deux ne se voyaient qu'en écrivant vraiment. Le banc n'éprouvait que le
décodeur. Il a maintenant un essai de bout en bout — et il a fallu deux passes :
la première version vérifiait l'appartenance sous le même utilisateur, si bien
qu'elle passait même sans le `chown`. **Une assertion que l'environnement rend
vraie d'office ne vérifie rien.** La boîte d'essai prend désormais un groupe qui
n'est pas celui du processus.

### Le rôle des dossiers, que personne ne pose

`air-mail-server` n'attribue aucun usage `SPECIAL-USE` de son cru, et c'est écrit
dans son code : c'est le client qui désigne. Défendable pour une installation
neuve ; pour une MIGRATION, c'est un trou, parce que Dovecot désignait `\Sent`,
`\Drafts`, `\Junk`, `\Trash` et `\Archive`. Sans eux, le client crée les siens et
l'utilisateur retrouve son courrier envoyé réparti entre deux dossiers.

Le manuel n'en disait rien. Il porte maintenant un §0.4bis-2, et le contrôle se
fait avec la commande que Thunderbird envoie vraiment — pas avec un `LIST` nu,
qui ne montre ni les abonnements ni les rôles.

### Et le compte du démarrage qui fait peur pour rien

Le serveur annonce 549 messages là où l'audit en compte 573 : les 549 sont la
somme des `INBOX`, les 24 manquants les `Sent`. Rien n'est perdu. C'est noté,
parce qu'un écart inexpliqué un samedi matin ferait chercher une copie ratée.

## 2026-09-08 — Un conseil qui menait dans le mur

Le serveur avertit, au démarrage, quand aucun compte ne reçoit
`postmaster@<domaine>` — la RFC 5321 §4.5.1 l'exige. Il disait quoi faire :

    air-mail-admin account add … --address postmaster@mail.example.org

En phase 0, sur la machine de narro.ch, on a suivi ce conseil à la lettre. Le
démarrage suivant a rendu **code 1** : l'adresse est dans `mail.narro.ch`, que
`--hosted` n'annonçait pas, et `verifier_les_domaines` refuse une adresse hors
des domaines servis — à raison, c'est presque toujours une faute de frappe.

**Le conseil menait donc à une configuration sur laquelle le serveur refuse de
démarrer.** La séquence complète : on démarre, on lit l'avertissement, on obéit,
on redémarre, et rien ne revient. Le jour d'une bascule, l'ancien serveur est
déjà arrêté à ce moment-là.

### Ce qui rend ce défaut particulier

Un message d'aide faux est pire qu'un message absent. Sans message, on cherche.
Avec un message qu'on vient de suivre, **on ne le soupçonne pas** : on tient la
cause pour écartée et on cherche ailleurs, pendant que la coupure dure.

C'est aussi une classe de code que rien n'éprouvait. Les essais couvrent ce que
le serveur FAIT ; personne ne pense à éprouver ce qu'il CONSEILLE. Le conseil est
pourtant du comportement : il est lu, il est suivi, et il a des conséquences.

### La correction, et la forme de son essai

Le message nomme désormais les deux gestes quand le domaine n'est pas annoncé, et
n'encombre pas quand il l'est. Il est sorti dans une fonction pure —
`conseil_postmaster` — pour pouvoir être éprouvé.

L'essai n'éprouve PAS la formulation, qui changera. Il éprouve **que ce que le
conseil prescrit fonctionne** : n'obéir qu'à moitié doit faire échouer le
démarrage — sans quoi l'essai ne prouverait rien — et obéir en entier doit le
faire passer. Les deux mutations le tuent, dont celle qui restaure exactement le
défaut d'origine.

**Le manuel écrit néanmoins les deux commandes**, plutôt que de renvoyer au
message du serveur. Un manuel qui dépend d'un texte d'aide pour être complet
n'est pas complet.

## 2026-09-08 — La bascule avancée au samedi 12

Le 19 septembre ne tenait qu'à une raison, écrite noir sur blanc dans le manuel :
« la clé DKIM a besoin de sa semaine sous Postfix ». **Cette semaine ne peut pas
avoir lieu** — Resend reconstruit le message et signe avec son propre sélecteur,
notre signature n'arrive jamais chez le destinataire. Le jalon « 9 → 17 » était
vide dès son écriture ; on ne le savait pas.

Ce qu'il devait prouver l'a été autrement, en une nuit et plus solidement :
`R_DKIM_ALLOW` contre l'enregistrement réellement servi, puis
`dkim=pass header.s=ams202609` chez Google en envoi direct. Une semaine d'attente
n'aurait rien ajouté.

### Ce qui a rendu l'avance possible, et ce qui l'a rendue prudente

La phase 0 a été menée sur la VRAIE machine dans la nuit du 7 au 8, et elle est
passée : 573 messages copiés et servis, audit sans écart ni nom illisible,
Postfix et Dovecot intacts. La porte que le plan fixait au mercredi soir s'est
ouverte quatre jours plus tôt.

Un chiffre a compté autant que le reste : **le courrier pèse 20 Mo**. La copie
prend des secondes, là où le plan budgétait vingt minutes de coupure pour elle.
La fenêtre est bien moins tendue que ce qu'on avait supposé.

### Mais neuf défauts en une nuit

Trois auraient tué la bascule : le compte `ams` qui n'existe pas, les abonnements
écrits à `root`, le conseil `postmaster` qui empêchait le redémarrage. Quand une
première répétition réelle en trouve neuf, l'hypothèse honnête n'est pas qu'on
les a tous eus.

**D'où une porte, datée plutôt que vague : le §0.6 — éprouver la copie avec un
VRAI client — doit être passé le mercredi 9 au soir.** Si un défaut de la même
classe y apparaît, on reprend le 19 : la courbe de découverte ne se sera pas
aplatie. Les deux défauts les plus graves de la nuit ont été trouvés par un
script IMAP ; un vrai client fait des choses qu'un script ne fait pas, et c'est
là que la prochaine surprise se trouve.

### Le raisonnement, pour la prochaine fois

Attendre ne trouve pas de défauts, éprouver en trouve. Une semaine de plus ne
vaut que si on l'emploie à tester — et on peut tester cette semaine de toute
façon. La question n'était donc pas « le 12 ou le 19 » mais « la découverte
s'est-elle aplatie ». C'est ce que la porte du mercredi mesure.

## 2026-09-08 — Le §0.6, et le défaut qui aurait vidé les cinq boîtes

Le §0.6 — éprouver la copie avec un vrai client — a trouvé deux défauts que
l'audit ne pouvait pas voir, parce qu'il compte des fichiers et ne les lit pas.

### Des lignes blanches, et un « OK : aucun écart »

Dovecot stocke les messages en `LF` nu ; air-mail-server en `CRLF`, et son
décodeur refuse un `LF` isolé — délibérément, la RFC 5322 impose CRLF sur le fil.
**Mais un fichier Maildir n'est pas du fil.** Le décodeur ne trouvait pas la ligne
vide qui sépare les en-têtes du corps :

    FETCH 1 (ENVELOPE)     → ENVELOPE (NIL NIL … NIL)
    FETCH 1 (BODY[TEXT])   → {0}
    FETCH 1 (BODY[HEADER]) → 101864 octets, soit le message ENTIER

Ni expéditeur, ni sujet, ni date, ni corps. **573 messages, cinq boîtes, cinq
utilisateurs, samedi matin** — et `verifier.sh` disant « OK, aucun écart ».

La preuve a demandé deux tentatives. La première comparait un message CRLF déposé
à la main à un message LF : les deux rendaient `NIL`, ce qui semblait innocenter
les fins de ligne. **L'expérience était fausse** — le serveur n'avait pas
rescanné, `EXISTS` valait toujours 33, et j'interrogeais un ancien message. Après
redémarrage, la même comparaison sépare nettement : enveloppe complète d'un côté,
`NIL` de l'autre. Une expérience dont on ne vérifie pas qu'elle porte sur ce
qu'on croit ne prouve rien, et innocente au lieu d'accuser.

### L'oracle était déjà là, écrit par l'autre serveur

Dovecot nomme chaque message `,S=<taille du fichier>,W=<taille RFC822>`. **`W=`
est exactement la taille qu'aura le fichier une fois converti en CRLF.** Le
convertisseur ne convertit donc pas en aveugle : il vérifie message par message
contre un nombre calculé par le serveur qu'on remplace, et un seul octet d'écart
arrête tout sans rien écrire. 573 messages, 573 oracles, aucun écart.

Chercher un oracle indépendant avant d'écrire une vérification à soi : celui-ci
était dans les noms de fichiers depuis le début.

### L'ordre des opérations, qui n'est pas un détail

air-mail-server réécrit les noms à l'adoption : il lit la taille par `stat` et
l'inscrit dans son `,S=`, et c'est ce nom qui fait foi ensuite. Convertir APRÈS
l'adoption laisserait un `S=` qui ment de la longueur d'un message. La séquence
est `rsync`, conversion, premier démarrage — et elle a été rejouée telle quelle.

### `0.0.0.0` n'est pas `[::]`

La configuration du jour J écoutait en `0.0.0.0` — IPv4 seulement — alors que
`mail.narro.ch` a une AAAA et que **Dovecot écoute aujourd'hui sur les deux
familles**. La bascule aurait été une régression. Mesuré sur l'API : `401` en
IPv4, rien du tout en IPv6.

Ce qui rend ce défaut vicieux est sa forme : les MTA se rabattent en IPv4 après
délai, les clients aussi. Cela n'aurait pas donné une panne, mais **un défaut
intermittent dépendant du réseau de chacun** — le pire à diagnostiquer un samedi
matin. Toutes les écoutes passent en `[::]`, et le rejeu de configuration le
vérifie désormais.

### Trois fois la même faute de banc dans la même nuit

Le banc du convertisseur est passé du premier coup ; trois de ses six mutations
ont survécu. La date de modification — le fichier temporaire naissait dans la
même seconde. Le propriétaire — l'essai tournait sous le même utilisateur. Le
compte des fichiers déjà convertis — rien ne le lisait.

C'est la troisième fois de la nuit qu'**une assertion était vraie par accident**.
Le remède est le même à chaque fois : forcer l'environnement à rendre l'assertion
FAUSSE si le code ne fait pas son travail — une date de 2020, un groupe qui n'est
pas le nôtre, un rapport qu'on lit. Une assertion qui ne peut pas échouer n'est
pas une assertion.
