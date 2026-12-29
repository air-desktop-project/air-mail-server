@0xe49afebf3b406660;

# Le RÉPONDEUR D'ABSENCE et le RENVOI d'air-mail-server
# (docs/repondeur-renvoi/specification.md).
#
# Deux racines dans ce schéma, et deux fichiers à côté du magasin des comptes :
#
# - `Suites`, les règles que les titulaires et l'administration posent ;
# - `Memoire`, à qui le répondeur a déjà répondu, et quand.
#
# POURQUOI DEUX FICHIERS : le second change à chaque réponse, le premier à
# chaque réglage. Les mêler ferait réécrire les règles à chaque message reçu.
#
# Un instant est en secondes depuis l'époque. Un début ou une fin absents se
# disent par leur drapeau `aDebut` / `aFin`, et non par zéro : une fin à zéro
# est une période qui ne commence jamais, pas une période sans fin.
#
# Même règle d'évolution que partout : on n'enlève JAMAIS un champ, et on ne
# réutilise JAMAIS un numéro.

struct Suites {
  comptes @0 :List(Regles);
}

struct Regles {
  # Le compte.
  login @0 :Text;

  # Son répondeur ; absent s'il n'en a pas posé.
  repondeur @1 :Repondeur;

  # Son renvoi ; absent s'il n'en a pas posé.
  renvoi @2 :Renvoi;

  # L'exploitant a ouvert le renvoi vers l'extérieur pour ce compte. Il
  # survit au retrait du renvoi : c'est sa décision, pas celle du titulaire.
  renvoiExternePermis @3 :Bool;
}

struct Repondeur {
  actif @0 :Bool;
  aDebut @1 :Bool;
  debut @2 :UInt64;
  aFin @3 :Bool;
  fin @4 :UInt64;
  langue @5 :Text;
  sujet @6 :Text;
  texte @7 :Text;

  # La seconde langue ; ses trois champs n'ont de sens que si `aSecond`.
  aSecond @8 :Bool;
  langueSeconde @9 :Text;
  sujetSecond @10 :Text;
  texteSecond @11 :Text;

  intervalleJours @12 :UInt16;
  directSeulement @13 :Bool;
  modifie @14 :UInt64;
}

struct Renvoi {
  actif @0 :Bool;
  aDebut @1 :Bool;
  debut @2 :UInt64;
  aFin @3 :Bool;
  fin @4 :UInt64;
  destinations @5 :List(Text);
  garderCopie @6 :Bool;
  exclureListes @7 :Bool;
  modifie @8 :UInt64;
}

struct Memoire {
  souvenirs @0 :List(Souvenir);
}

struct Souvenir {
  # Le compte qui a répondu.
  login @0 :Text;

  # Le correspondant, en minuscules.
  correspondant @1 :Text;

  # Quand il a reçu la réponse.
  quand @2 :UInt64;
}
