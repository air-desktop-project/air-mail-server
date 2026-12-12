#!/usr/bin/env bash
#
# check-etages — C1 est-elle tenue, ou seulement affirmée ?
#
# # Ce que C1 dit, et ce que rien ne vérifiait
#
# Les crates de protocole et les machines à états ne connaissent ni socket, ni
# fichier, ni horloge. Ce sont les boucles (`ams-loop-*`) qui lisent, écrivent
# et attendent.
#
# Le registre l'écrivait, et écrivait aussi que **rien ne le vérifiait** :
# « Aucun gate ne vérifie qu'une crate `ams-proto-*` ou `ams-session` n'importe
# pas `std::net` ou `std::fs`. C'est faisable (un `grep` sur les `use`) et ce
# n'est pas fait. » Le voici.
#
# # Pourquoi cela vaut un gate, et pas une revue
#
# C1 est la contrainte dont TOUT le reste dépend. C'est elle qui rend C2
# atteignable : une machine à états se pilote pas à pas depuis un test, une
# boucle `async` ne se pilote pas — on l'attend. Un seul `std::fs` glissé dans un
# codec, et le 100 % de couverture cesse d'être une mesure pour devenir une
# fiction qu'on entretient.
#
# Une revue attrape cela **quand elle regarde**. Un `use` ajouté dans un fichier
# de trois cents lignes, un jour de correction pressée, ne se regarde pas.
#
# # LA LISTE DES CRATES N'EST PAS ICI
#
# Elle vit dans `check-couverture.sh`, qui en a besoin pour la même raison : le
# périmètre de C2 EST le périmètre de C1. Deux listes auraient fini par différer,
# et une crate serait sortie de l'une sans sortir de l'autre — couverte à 100 %
# et libre de faire des entrées-sorties, ou l'inverse.
#
# Ce script la LIT donc là-bas. Si l'extraction ne rend rien, il ÉCHOUE plutôt
# que de conclure : un contrôle qui n'a rien examiné n'est pas un contrôle qui
# passe.

set -euo pipefail

# **L'ORDRE EST CELUI DES OCTETS.** `sort` et `comm` trient selon la locale ;
# en `fr_FR.UTF-8`, le trait d'union compte à peine, et `ams-tls-systeme` se
# range APRÈS `ams-tlsrpt` — ordre que `comm` juge ensuite non trié, et ce
# contrôle échouait sur une crate parfaitement rangée (2026-12-12). La locale
# `C` donne le même ordre partout : sur le Mac, sur carbon et en CI.
export LC_ALL=C

racine=$(cd "$(dirname "$0")/.." && pwd)
cd "$racine"

# ── Le périmètre, lu là où il vit ───────────────────────────────────────────
# LES COMMENTAIRES DU TABLEAU NE SONT PAS DES CRATES. Ce qui suit un `#` est de
# la prose, et la prose parle des crates par leur nom : sans cette coupe, écrire
# « elle vivait dans `ams-admin` » AJOUTE `ams-admin` au périmètre. C'est arrivé
# en documentant l'entrée d'une crate — le compte est passé de 30 à 31, et le
# gate s'est mis à juger une crate que personne n'y avait mise.
crates=$(sed -n '/^CRATES_SANS_IO=(/,/^)/p' scripts/check-couverture.sh \
    | sed 's/#.*//' \
    | grep -oE 'ams-[a-z0-9-]+' || true)

if [ -z "$crates" ]; then
    echo "ÉCHEC : impossible de lire le périmètre dans scripts/check-couverture.sh."
    echo "Ce contrôle n'a RIEN examiné ; il ne prétend pas le contraire."
    exit 1
fi

combien=$(wc -l <<< "$crates")
echo "périmètre : $combien crates sans entrée-sortie (lu de check-couverture.sh)"

# ── ET LE DÉCOUPAGE EST CELUI QUE LE README ANNONCE ─────────────────────────
#
# Les trois tableaux du README sont la seule description des étages qu'un
# lecteur rencontre avant le code. Une crate qui n'y figure pas n'existe pas
# pour lui : il la découvre en trébuchant dessus, sans savoir de quel étage elle
# est ni ce qu'elle a le droit de faire.
#
# C'est arrivé, et largement : le tableau en décrivait vingt-quatre sur
# trente-quatre. Toute la pile QUIC, HTTP/2 et HTTP/3 y manquait, ainsi que
# l'API REST — c'est-à-dire dix crates dont rien ne disait l'étage. Un tableau
# tenu à la main dérive à chaque tranche ; celui-ci est confronté.
# `-printf` est une extension GNU : sur le Mac de développement, `find` la
# refuse et ce gate rendait un écart au lieu d'un verdict (2026-09-22).
sur_disque=$(find crates -mindepth 1 -maxdepth 1 -type d | sed 's#.*/##' | sort)
au_tableau=$(grep -oE '^\| `ams-[a-z0-9-]+`' README.md | tr -d '|` ' | sort)

if [ "$sur_disque" != "$au_tableau" ]; then
    echo >&2
    echo "ÉCHEC : les tableaux du README et le contenu de \`crates/\` diffèrent." >&2
    diff -u <(echo "$au_tableau") <(echo "$sur_disque") >&2 || true
    echo >&2
    echo "Une crate absente des tableaux n'existe pas pour qui lit le README :" >&2
    echo "il ignore son étage, donc ce qu'elle a le droit de faire." >&2
    exit 1
fi

echo "découpage  : les tableaux du README nomment les $(wc -l <<< "$sur_disque") crates de \`crates/\`"

# ── CHAQUE CRATE EST DANS UN CAMP, ET C'EST ÉCRIT ───────────────────────────
#
# **LE PÉRIMÈTRE N'ÉTAIT ÉPINGLÉ PAR RIEN.** Mesuré le 2026-09-06 : retirer une
# crate de `CRATES_SANS_IO` était accepté EN SILENCE. Elle perdait d'un coup son
# contrôle d'étage (C1) et son 100 % de couverture (C2), et les dix barrières
# restaient vertes — ce contrôle-ci imprimait seulement « 29 crates » au lieu de
# trente, ligne que personne ne compare à rien.
#
# Une crate neuve avait le même sort : oubliée des deux listes, elle échappait
# aux deux contraintes sans que quiconque l'ait décidé.
#
# Désormais, toute crate est ou bien DANS le périmètre, ou bien NOMMÉE ici avec
# sa raison. Il n'y a pas de troisième cas, et l'oubli n'en est plus un.
HORS_PERIMETRE=(
    # Les boucles : c'est leur métier de lire, d'écrire et d'attendre (C1).
    ams-loop-tokio
    # Le magasin Maildir : il TOUCHE le disque, c'est sa raison d'être.
    ams-store
    # L'écriture atomique par renommage : du fichier, rien que du fichier.
    ams-fichier
    # L'aléa et l'horloge du système, que les configurations d'`air-tls`
    # reçoivent : elle lit `/dev/urandom` et l'heure, c'est tout son métier.
    ams-tls-systeme
    # Les deux binaires : ils ouvrent des sockets et lisent des fichiers.
    ams-server
    ams-admin
    # Le client QUIC des essais d'interopérabilité : il parle au réseau.
    ams-quic-client
    # La moitié cliente de la pile, en production : une socket, une horloge, et
    # la boucle qui fait parler les deux. C'est exactement ce que C1 appelle une
    # boucle, et c'est pourquoi elle est ici et non au périmètre.
    ams-quic-dial
)
oubliees=$(comm -23 <(echo "$sur_disque") \
    <(printf '%s\n' $crates "${HORS_PERIMETRE[@]}" | sort -u))
if [ -n "$oubliees" ]; then
    echo >&2
    echo "ÉCHEC : ces crates ne sont ni dans le périmètre, ni déclarées hors de lui :" >&2
    sed 's/^/    /' >&2 <<< "$oubliees"
    echo >&2
    echo "Une crate qu'aucune des deux listes ne nomme échappe à C1 ET à C2 sans" >&2
    echo "que personne l'ait décidé. Ajoutez-la au périmètre de" >&2
    echo "\`check-couverture.sh\`, ou à \`HORS_PERIMETRE\` avec sa raison." >&2
    exit 1
fi
fantomes=$(comm -13 <(echo "$sur_disque") \
    <(printf '%s\n' "${HORS_PERIMETRE[@]}" | sort -u))
if [ -n "$fantomes" ]; then
    echo >&2
    echo "ÉCHEC : \`HORS_PERIMETRE\` nomme des crates qui n'existent plus :" >&2
    sed 's/^/    /' >&2 <<< "$fantomes"
    exit 1
fi
echo "camps      : $combien dans le périmètre, ${#HORS_PERIMETRE[@]} déclarées hors — et rien entre les deux"
echo

# ── Ce qui est interdit, et pourquoi chaque entrée y est ────────────────────
#
# `std::time::Duration` n'y est PAS : c'est un type, pas une horloge. `Instant`
# et `SystemTime`, eux, LISENT l'heure — c'est-à-dire qu'ils rendent deux
# réponses différentes au même appel, ce qu'une machine à états ne doit pas
# faire. C'est la distinction qui compte, et non le nom du module.
#
# `tokio` est nommé pour la même raison qu'il l'est dans C1 : une crate d'étage 2
# qui en dépendrait aurait choisi un modèle d'exécution pour ses appelants.
#
# `std::net` N'Y EST PLUS EN BLOC, et c'est la même distinction que ci-dessus. Ce
# module porte deux choses de natures opposées : des TYPES D'ADRESSE —
# `SocketAddr`, `IpAddr` — qui sont des valeurs, et des SOCKETS — `TcpListener`,
# `TcpStream`, `UdpSocket` — qui ouvrent, lisent et attendent. Analyser
# « 127.0.0.1:53 » n'ouvre rien ; c'est de la grammaire, et une grammaire a le
# droit de refuser ce qui n'en est pas une.
#
# Ce sont donc les SOCKETS qui sont nommées, et par leur nom seul plutôt que par
# leur chemin : `use std::net::{SocketAddr, TcpStream}` puis `TcpStream` tout
# court se serait glissé sous un motif ancré sur `std::net::`. Nommer le type
# attrape les deux formes.
#
# Ce que cela cède : une API de socket que ce motif ne nomme pas encore passerait.
# C'est le prix d'une règle qui juge la capacité plutôt que le module, et il se
# paie en revenant ici le jour où `std` en ajoute une.
INTERDITS='std::fs|std::io|std::process|std::thread|std::time::Instant|std::time::SystemTime|(^|[^-a-z])tokio::|use tokio|\b(TcpListener|TcpStream|UdpSocket|ToSocketAddrs)\b'

violations=0

for crate in $crates; do
    src="crates/$crate/src"
    [ -d "$src" ] || continue

    # **LES FICHIERS D'ESSAIS SONT HORS PÉRIMÈTRE** : `src/**/tests.rs` est la
    # convention de ce dépôt, et un essai a le droit de lire un fichier de
    # vecteurs. Ce qui est jugé, c'est ce qu'on LIVRE.
    fichiers=$(find "$src" -name '*.rs' ! -name 'tests.rs')
    for fichier in $fichiers; do
        # Les commentaires ne comptent pas : `ams-loop-tokio` se cite en prose
        # dans la moitié des en-têtes, et une citation n'est pas une dépendance.
        trouve=$(sed 's://.*::' "$fichier" | grep -nE "$INTERDITS" || true)
        if [ -n "$trouve" ]; then
            echo "$fichier"
            sed 's/^/    /' <<< "$trouve"
            violations=$((violations + 1))
        fi
    done

    # ── ET LA DÉPENDANCE, PAS SEULEMENT L'USAGE ─────────────────────────────
    #
    # Une crate peut déclarer `tokio` sans encore l'employer. Le jour où elle
    # l'emploiera, la revue arrivera trop tard : la dépendance était déjà là, et
    # personne ne l'aura vue entrer.
    manifeste="crates/$crate/Cargo.toml"
    if [ -f "$manifeste" ] && sed -n '/^\[dependencies\]/,/^\[/p' "$manifeste" \
        | grep -qE '^\s*tokio\s*='; then
        echo "$manifeste"
        echo "    dépend de tokio, alors qu'elle est d'étage 2 (C1)"
        violations=$((violations + 1))
    fi
done

echo
if [ "$violations" -gt 0 ]; then
    echo "ÉCHEC : $violations fichier(s) touchent à une entrée-sortie ou à une horloge (C1)."
    echo "Ce qui lit, écrit ou attend appartient aux boucles (\`ams-loop-*\`)."
    exit 1
fi

echo "OK : les $combien crates du périmètre ne touchent ni socket, ni fichier, ni horloge."
