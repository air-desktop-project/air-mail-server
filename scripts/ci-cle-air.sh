#!/usr/bin/env bash
#
# ci-cle-air — ouvre à la CI la lecture du dépôt d'Air, sans rien écrire de la
# clé sur le disque.
#
# # POURQUOI
#
# Depuis 0.2.72, ce serveur tire `air-tls`, `air-dane` et les `air-locator-*`
# du dépôt d'Air (voir le `Cargo.toml` racine). Ce dépôt-là est PRIVÉ. La CI le
# lit par une clé de déploiement en LECTURE SEULE posée sur lui, « ams-ci (ro) »,
# dont la partie privée est le secret `AIR_DEPOT_CLE_LECTURE` de ce dépôt-ci.
#
# # CE QUE FAIT CE SCRIPT, ET CE QU'IL NE FAIT PAS
#
# - La clé passe de la variable d'environnement à `ssh-add -` par un tube :
#   elle n'est JAMAIS écrite sur le disque, ni affichée. Ce que `ssh-add` dit
#   n'est montré qu'en cas d'échec (sa raison, jamais la clé) ; en cas de succès
#   il nommerait le commentaire de la clé, et se tait.
# - **L'AGENT NE SURVIT PAS À CE SCRIPT.** Il sert à `cargo fetch --locked`,
#   pour le workspace ET pour `fuzz/`, puis il est tué (`ssh-agent -k`, posé
#   en `trap` : même sur un échec). Rien de ce qui ouvre l'agent —
#   `SSH_AUTH_SOCK`, `GIT_SSH_COMMAND` — n'entre dans `$GITHUB_ENV`. Les
#   étapes suivantes reçoivent `CARGO_NET_OFFLINE=true` et compilent depuis ce
#   qui a été rapatrié. Une action tierce, un `build.rs` ou une macro
#   procédurale, qui tournent après, ne trouvent donc plus aucune clé : avant
#   ce découpage, ils s'exécutaient tous avec l'agent chargé, et pouvaient lire
#   le dépôt d'Air (revue de sécurité de la PR #8, M1).
# - `cargo fetch` n'exécute ni `build.rs` ni macro : seul du code de cargo et de
#   git tourne pendant que la clé est chargée.
# - La clé d'hôte de github.com est posée EN DUR, telle que GitHub la publie
#   (`gh api meta`, `ssh_keys`, relevée le 2026-12-12 ; empreinte ED25519
#   `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`) — jamais apprise à
#   la première connexion. `StrictHostKeyChecking=yes` refuse tout autre hôte.
# - `CARGO_NET_GIT_FETCH_WITH_CLI=true`, pour le seul `cargo fetch` : cargo
#   passe par le `git` du système, seul à savoir parler à l'agent
#   (`.cargo/config.toml` le dit aussi).
# - La toolchain doit être installée AVANT : `cargo fetch` la réclame, et
#   l'installer pendant que la clé est chargée allongerait sa vie pour rien.
#
# # UNE PR VENUE D'UN FORK
#
# GitHub ne transmet pas les secrets à une PR ouverte depuis un fork. Le dépôt
# d'Air y est donc illisible, et la compilation ne peut pas avoir lieu. Ce
# script ÉCHOUE alors, en le disant : un job vert qui n'aurait rien compilé
# mentirait, et un échec de `cargo` sur « Permission denied (publickey) » ne
# dirait pas pourquoi.

set -euo pipefail

if [ -z "${AIR_DEPOT_CLE_LECTURE:-}" ]; then
    if [ "${PR_DEPUIS_UN_FORK:-false}" = "true" ]; then
        echo "::error title=Dépôt d'Air illisible depuis un fork::Cette PR vient d'un fork : GitHub ne lui transmet pas le secret AIR_DEPOT_CLE_LECTURE, et le dépôt d'Air (privé), dont ce serveur tire air-tls, air-dane et les air-locator-*, ne peut pas être lu. Rien n'a été compilé. Un mainteneur doit reprendre ces commits sur une branche de air-desktop-project/air-mail-server pour que la CI s'exécute."
    else
        echo "::error title=Secret absent::Le secret AIR_DEPOT_CLE_LECTURE est vide ou absent de ce dépôt : le dépôt d'Air (privé) ne peut pas être lu, et rien n'a été compilé. Voir scripts/ci-cle-air.sh."
    fi
    exit 1
fi

: "${RUNNER_TEMP:?RUNNER_TEMP absent : ce script ne sert qu'en CI}"
: "${GITHUB_ENV:?GITHUB_ENV absent : ce script ne sert qu'en CI}"

socket="$RUNNER_TEMP/ssh-agent-air.sock"
hotes="$RUNNER_TEMP/known_hosts_github"
eval "$(ssh-agent -a "$socket" -s)" > /dev/null
# L'agent meurt avec ce script, quelle qu'en soit l'issue.
trap 'ssh-agent -k > /dev/null 2>&1 || true; rm -f "$hotes"' EXIT
if ! refus=$(printf '%s\n' "$AIR_DEPOT_CLE_LECTURE" | ssh-add - 2>&1); then
    echo "::error title=Clé illisible::ssh-add refuse le secret AIR_DEPOT_CLE_LECTURE : $refus"
    exit 1
fi

# `-F /dev/null` et `IdentityFile=none` : SEULE la clé de l'agent sert — ni une
# configuration, ni une clé par défaut que la machine porterait. C'est ce qui
# rend la vérification ci-dessous probante : éprouvé sur une machine qui avait
# sa propre clé, sans ces deux options, une clé jetable « lisait » le dépôt.
ssh_air="ssh -F /dev/null -o IdentityFile=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$hotes"
cat > "$hotes" <<'HOTES'
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=
HOTES

# La preuve, avant de confier quoi que ce soit à cargo : le dépôt se lit.
if ! GIT_SSH_COMMAND="$ssh_air" git ls-remote --heads git@github.com:air-desktop-project/air.git main > /dev/null; then
    echo "::error title=Dépôt d'Air illisible::La clé AIR_DEPOT_CLE_LECTURE est chargée, mais le dépôt d'Air ne se lit pas (clé de déploiement retirée, ou clé d'hôte de github.com changée)."
    exit 1
fi
echo "OK : le dépôt d'Air se lit, par la clé de déploiement en lecture seule."

# Tout ce que les étapes suivantes compileront, rapatrié MAINTENANT, le temps
# que la clé est chargée. `--locked` : les verrous committés font foi, rien ne
# se résout ici.
export GIT_SSH_COMMAND="$ssh_air" CARGO_NET_GIT_FETCH_WITH_CLI=true
cargo fetch --locked
cargo fetch --locked --manifest-path fuzz/Cargo.toml
echo "OK : les dépendances du workspace et de fuzz/ sont rapatriées."

# Pour la suite du job : hors ligne. Une dépendance qui manquerait échoue
# bruyamment au lieu d'aller la chercher — et il n'y a plus de clé pour cela.
echo "CARGO_NET_OFFLINE=true" >> "$GITHUB_ENV"
ssh-agent -k > /dev/null
echo "OK : agent arrêté ; la suite du job compile hors ligne, sans clé."
