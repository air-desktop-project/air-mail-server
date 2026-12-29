// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que la chaîne de requête accepte, et tout ce qu'elle refuse.

use super::{Query, parse_query};
use crate::error::{Error, Reason};

#[test]
fn une_requete_vide_ne_dit_rien() {
    let lue = parse_query(b"").expect("lisible");
    assert_eq!(lue, Query::default());
    assert!(lue.is_empty());
}

#[test]
fn les_trois_parametres_se_lisent() {
    let lue = parse_query(b"before=1201&limit=50&since=0").expect("lisible");
    assert_eq!(
        lue,
        Query {
            before: Some(1201),
            limit: Some(50),
            since: Some(0),
            ..Query::default()
        }
    );
    assert!(!lue.is_empty());
    // Dans n'importe quel ordre, et seuls.
    assert_eq!(parse_query(b"limit=1").expect("lisible").limit, Some(1));
    assert_eq!(
        parse_query(b"since=18446744073709551615")
            .expect("lisible")
            .since,
        Some(u64::MAX)
    );
    assert_eq!(
        parse_query(b"before=4294967295").expect("lisible").before,
        Some(u32::MAX)
    );
    assert!(!parse_query(b"before=1").expect("lisible").is_empty());
    assert!(!parse_query(b"since=1").expect("lisible").is_empty());
}

/// **TOUT CE QUI N'EST PAS COMPRIS EST REFUSÉ**, et non ignoré : un `limt=10`
/// ignoré rendrait cinquante messages, et personne ne saurait pourquoi.
#[test]
fn tout_ce_qui_n_est_pas_compris_est_refuse() {
    for brut in [
        &b"limt=10"[..],
        b"limit",
        b"limit=",
        b"=10",
        b"limit=0",
        b"limit=65536",
        b"limit=010",
        b"limit=1e3",
        b"limit=-1",
        b"limit=10&limit=20",
        b"before=1&before=2",
        b"since=1&since=2",
        b"before=4294967296",
        // Le dépassement par l'ADDITION du dernier chiffre…
        b"since=18446744073709551616",
        // …et par la MULTIPLICATION, avant même lui : deux chemins distincts.
        b"since=99999999999999999999",
        b"limit=10&",
        b"&limit=10",
        b"limit=10&&since=1",
        b"LIMIT=10",
        b"limit=%31",
    ] {
        assert_eq!(
            parse_query(brut).err().map(Error::reason),
            Some(Reason::BadQuery),
            "`{}`",
            std::string::String::from_utf8_lossy(brut)
        );
    }
}

/// **LES PARAMÈTRES DES ACTIONS** (0.2.90) : `uidValidity` et `received` sont
/// des entiers comme les autres ; `flags`, une liste de noms d'IMAP.
#[test]
fn les_parametres_des_actions_se_lisent() {
    use ams_proto_imap::Flags;

    let lue = parse_query(b"uidValidity=1756900000").expect("lisible");
    assert_eq!(lue.uid_validity, Some(1_756_900_000));
    assert!(!lue.is_empty());
    assert_eq!(
        parse_query(b"uidValidity=4294967295")
            .expect("lisible")
            .uid_validity,
        Some(u32::MAX)
    );

    let lue = parse_query(b"received=1787994511&flags=%5CSeen,$Junk").expect("lisible");
    assert_eq!(lue.received, Some(1_787_994_511));
    assert_eq!(lue.flags, Some(Flags::SEEN.with(Flags::JUNK)));
    assert!(!lue.is_empty());
    assert_eq!(
        parse_query(b"received=0").expect("lisible").received,
        Some(0)
    );
    assert_eq!(
        parse_query(b"received=253402300799")
            .expect("lisible")
            .received,
        Some(super::RECEIVED_MAX)
    );
    // Les dix noms, sous leur seule écriture.
    let tous = parse_query(
        b"flags=%5CSeen,%5CAnswered,%5CFlagged,%5CDeleted,%5CDraft,\
          $MDNSent,$Forwarded,$Junk,$NonJunk,$Phishing",
    )
    .expect("lisible");
    assert_eq!(tous.flags.map(Flags::bits), Some(0b11_1111_1111));
    assert!(!parse_query(b"flags=$Junk").expect("lisible").is_empty());
    // **LE CODAGE-POURCENT D'UNE BIBLIOTHÈQUE ORDINAIRE SE LIT AUSSI** : `$`
    // en `%24`, `,` en `%2C`, l'hexadécimal en minuscules.
    assert_eq!(
        parse_query(b"flags=%5cSeen%2C%24Junk")
            .expect("lisible")
            .flags,
        Some(Flags::SEEN.with(Flags::JUNK))
    );
}

/// **CE QUE LES ACTIONS REFUSENT** : une `UIDVALIDITY` nulle, une date au-delà
/// de l'an 9999, un drapeau inconnu, en double, nu, ou une liste vide.
#[test]
fn les_parametres_des_actions_refusent_ce_qui_ne_s_ecrit_pas() {
    for brut in [
        &b"uidValidity=0"[..],
        b"uidValidity=4294967296",
        b"uidValidity=1&uidValidity=1",
        b"uidvalidity=1",
        b"received=253402300800",
        b"received=1&received=1",
        b"received=",
        b"flags=",
        b"flags=,",
        b"flags=%5CSeen,",
        b"flags=,%5CSeen",
        b"flags=%5C",
        b"flags=%5CPasUnDrapeau",
        b"flags=$PasUnMot",
        b"flags=%5CSeen,%5CSeen",
        b"flags=\\Seen",
        b"flags=Seen",
        b"flags=%5C%5CSeen",
        b"flags=%5CSeenSeenSeenSeenSeen",
        b"flags=$Junk&flags=$Junk",
        // Un codage-pourcent incomplet, ou qui n'est pas de l'hexadécimal.
        b"flags=%5",
        b"flags=%",
        b"flags=%ZZSeen",
        b"flags=%5ZSeen",
        // Un nom qui ne commence ni par `\` ni par `$`, une fois décodé.
        b"flags=%53een",
        // Un octet qu'aucune écriture de drapeau ne porte.
        b"flags=%5CSeen;$Junk",
        b"flags=%5CSe en",
        // Plus long que tous les dix réunis.
        b"flags=$JunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunkJunk",
    ] {
        assert_eq!(
            parse_query(brut).err().map(Error::reason),
            Some(Reason::BadQuery),
            "`{}`",
            std::string::String::from_utf8_lossy(brut)
        );
    }
}
