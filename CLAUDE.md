# air-mail-server — consignes de travail

Ce fichier porte ce qui ne se déduit ni du code ni des documents. Le reste est dans `README.md`
(les barrières, l'installation, le portage) et `docs/`.

## Toolchain Rust commune à Air, AMS et ASL — IMPÉRATIF

**Version : Rust `1.100.1`**, stable, épinglée exactement ([ADR-207 d'Air](https://github.com/air-desktop-project/air/blob/main/docs/adrs/ADR-207-toolchain-rust-stable-epinglee-fr.md)). Les quatre dépôts
— `air`, `air-mail-server`, `air-service-locator-client`, `air-service-locator-server` — épinglent
**la même version**. Aucun nightly, ni daté ni roulant (seule exception nommée : Miri, dans
`docs/EXCEPTIONS.md` d'Air).

**Quand la version change dans UN dépôt, elle change dans les QUATRE, dans la même session**
(décision du BDFL, 2026-12-04) :

1. **Air d'abord** — sa PR porte la preuve sur les deux arches (ADR-207 D5) ;
2. puis **AMS** et les **deux dépôts d'ASL**, chacun par une PR qui cite celle d'Air ;
3. la version se lit dans `rust-toolchain.toml`, **jamais dans un second fichier** : une seconde
   copie de la version serait une seconde occasion de dériver.

Un dépôt laissé en arrière, ce sont deux compilateurs et deux LLVM : des profils de couverture
illisibles de l'un à l'autre, et des défauts de compilateur qu'un seul des projets porte.

**Rien ne compare automatiquement les quatre dépôts entre eux en CI.** Cette consigne est la
seule garantie entre dépôts ; les contrôles ci-dessous ne vérifient chacun que son propre dépôt.

Dans ce dépôt, la version est écrite à ces endroits, qui changent ensemble :

- `rust-toolchain.toml` ;
- `rust-version` du `Cargo.toml` racine ;
- la mention de la version dans `README.md` (section toolchain) et `fuzz/README.md`.

Ce qui le vérifie : **rien d'automatique** à ce jour — aucun contrôle ne compare `rust-version`
au canal épinglé. Le fuzz passe ses options instables sous `RUSTC_BOOTSTRAP=1`, posé par
`scripts/check-fuzz.sh` seulement.
