@0xd1a4c96be2f7305d;

# Les ADRESSES PERMISES d'air-mail-server : d'où un compte peut s'authentifier.
#
# UN FICHIER À PART, et non un champ du fichier des comptes : une version qui ne
# connaît pas ce champ réécrirait les comptes sans lui, et une restriction
# disparaîtrait au premier changement de mot de passe. Une version qui ne
# connaît pas CE fichier ne l'ouvre jamais.
#
# UN COMPTE SANS RÈGLE N'EST PAS RESTREINT. Une règle porte le NOM DU COMPTE,
# jamais une de ses adresses.
#
# SEUL `air-mail-admin` L'ÉCRIT ; le serveur le lit.
#
# Même règle d'évolution que partout : on n'enlève JAMAIS un champ, et on ne
# réutilise JAMAIS un numéro.

struct Access {
  rules @0 :List(Rule);
}

struct Rule {
  # Le compte dont on borne les adresses.
  login @0 :Text;

  # Ce que vaut la règle.
  mode @1 :Mode;

  # Les réseaux permis. Jamais vide : une règle qui ne permet rien fermerait le
  # compte, et ce n'est pas ainsi qu'on ferme un compte.
  networks @2 :List(Network);
}

# ZÉRO N'EST PAS UN MODE : un champ absent décode zéro, et une règle dont on ne
# sait plus si elle refuse ou si elle observe ne se devine pas.
enum Mode {
  unset @0;
  # La décision se calcule et se journalise, et RIEN N'EST REFUSÉ.
  observe @1;
  # Hors des réseaux permis, l'authentification est refusée.
  enforce @2;
}

struct Network {
  # L'adresse du réseau : quatre octets en IPv4, seize en IPv6. Les bits hors du
  # préfixe sont nuls, et une IPv4 ne s'écrit jamais en IPv6.
  address @0 :Data;
  # La longueur du préfixe.
  prefix @1 :UInt8;
}
