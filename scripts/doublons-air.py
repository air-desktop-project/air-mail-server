#!/usr/bin/env python3
"""Un doublon est-il HÉRITÉ D'AIR ? — appelé par `check-doublons.sh`.

Usage : doublons-air.py <Cargo.lock> <crate>

Rend 0 si, parmi les versions de <crate> que porte ce verrou, AU PLUS UNE est
atteinte depuis nos crates (les paquets sans `source`) par un chemin qui ne
traverse AUCUN paquet du dépôt d'Air. Les autres versions n'entrent alors que
par Air : c'est le graphe d'Air qui les porte, et c'est dans Air qu'elles se
corrigent (ADR-206 d'Air, D10). Rend 1 sinon, en nommant les versions que nous
tirons nous-mêmes.

Ce script ne juge PAS qu'un doublon d'Air est acceptable : il dit seulement
d'où il vient. `check-doublons.sh` l'écrit en toutes lettres à chaque passage.
"""

import sys
import tomllib

DEPOT_AIR = "github.com/air-desktop-project/air.git"


def cle(paquet):
    return (paquet["name"], paquet["version"], paquet.get("source", ""))


def main():
    verrou, crate = sys.argv[1], sys.argv[2]
    with open(verrou, "rb") as fichier:
        paquets = tomllib.load(fichier).get("package", [])
    par_nom = {}
    for paquet in paquets:
        par_nom.setdefault(paquet["name"], []).append(paquet)

    def resoudre(reference):
        # « nom », « nom version » ou « nom version (source) » (format v3/v4).
        morceaux = reference.split(" ", 2)
        candidats = par_nom.get(morceaux[0], [])
        if len(morceaux) >= 2:
            candidats = [p for p in candidats if p["version"] == morceaux[1]]
        if len(morceaux) == 3:
            source = morceaux[2].strip("()")
            candidats = [p for p in candidats if p.get("source", "") == source]
        if len(candidats) != 1:
            raise SystemExit(f"doublons-air : référence ambiguë « {reference} » dans {verrou}")
        return candidats[0]

    def est_air(paquet):
        return DEPOT_AIR in paquet.get("source", "")

    vus = set()
    pile = [p for p in paquets if "source" not in p]
    while pile:
        paquet = pile.pop()
        if cle(paquet) in vus or est_air(paquet):
            continue
        vus.add(cle(paquet))
        for reference in paquet.get("dependencies", []):
            pile.append(resoudre(reference))

    nos_versions = sorted({version for (nom, version, _) in vus if nom == crate})
    if len(nos_versions) <= 1:
        return 0
    print("    tirées par nos crates, hors d'Air : " + ", ".join(nos_versions))
    return 1


if __name__ == "__main__":
    sys.exit(main())
