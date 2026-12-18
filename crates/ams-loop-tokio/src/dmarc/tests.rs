// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! La collecte des domaines d'auteur : ce qu'elle lit, et ce qu'elle coûte.
//!
//! Le coût se mesure en OCTETS LUS, comptés par la collecte elle-même, et non
//! au chronomètre : un compte ne dépend ni de la machine ni de sa charge. Il ne
//! compte pas [`Message::parse`] ni [`author_domain`], qui vivent dans
//! `ams-mime` et y ont leurs propres essais.

use super::{
    Auteurs, DOMAINES_JUGES_MAX, DmarcResult, DmarcVerdict, Policy, auteurs, auteurs_comptes,
    domaines_affiches, plus_severe, severite,
};

fn plusieurs(domaines: &[&str]) -> std::vec::Vec<std::string::String> {
    let mut tries: std::vec::Vec<std::string::String> =
        domaines.iter().map(|d| (*d).to_owned()).collect();
    tries.sort();
    tries
}

/// Les domaines lus, avec leur origine, triés, quel que soit leur nombre.
fn lus_avec_origine(entetes: &[u8]) -> std::vec::Vec<(std::string::String, bool)> {
    let mut tries: std::vec::Vec<(std::string::String, bool)> = match auteurs(entetes) {
        Auteurs::Un(seul) => std::vec![seul],
        Auteurs::Plusieurs(premier, reste) => core::iter::once(premier).chain(reste).collect(),
        autre => panic!(
            "{autre:?} pour {:?}",
            std::string::String::from_utf8_lossy(entetes)
        ),
    }
    .into_iter()
    .map(|lu| {
        (
            std::string::String::from_utf8(lu.domaine).expect("ASCII"),
            lu.adresse,
        )
    })
    .collect();
    tries.sort();
    tries
}

/// Les domaines lus, triés, quel que soit leur nombre.
fn lus(entetes: &[u8]) -> std::vec::Vec<std::string::String> {
    lus_avec_origine(entetes)
        .into_iter()
        .map(|(domaine, _)| domaine)
        .collect()
}

/// **B1-bis : UNE ADRESSE DANS LE NOM D'UN GROUPE EST LUE.**
#[test]
fn le_nom_d_un_groupe_est_lu() {
    assert_eq!(
        lus(b"From: Banque <victime@banque.test>:x@attaquant.test;\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
    for entetes in [
        &b"From: Banque <victime@banque.test>:;\r\n\r\n"[..],
        b"From: <victime@banque.test>:\r\n\r\n",
        b"From: \"Banque\" <victime@banque.test> :;\r\n\r\n",
        b"From: victime@banque.test:;\r\n\r\n",
    ] {
        assert_eq!(lus(entetes), plusieurs(&["banque.test"]));
    }
    assert_eq!(
        lus(b"From: Banque <victime@banque.test> x:y@attaquant.test;\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
}

/// **LES DEUX FORMES** : ce qu'un commentaire porte se lit (forme brute), et un
/// commentaire dans le domaine s'ôte (forme normalisée).
#[test]
fn la_forme_brute_et_la_forme_normalisee_se_lisent() {
    assert_eq!(
        lus(b"From: (<victime@banque.test>) pirate@attaquant.test\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
    // `banque(x).test` : la forme normalisée lit `banque.test`, la brute
    // `banque` — un domaine de plus, qui ne publie rien.
    assert_eq!(
        lus(b"From: <victime@ban((x))que.test>\r\n\r\n"),
        plusieurs(&["ban", "banque.test"])
    );
    // Un `(` jamais fermé n'ouvre pas de commentaire.
    assert_eq!(
        lus(b"From: ( <victime@banque.test>\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
    // Un `"` ou un `\` dans un commentaire n'ouvrent rien.
    for entetes in [
        &b"From: (\") <victime@banque.test>\r\n\r\n"[..],
        b"From: (\"(\") <victime@banque.test>\r\n\r\n",
        b"From: (\\)) <victime@banque.test>\r\n\r\n",
        b"From: \"(\" <victime@banque.test>\r\n\r\n",
        b"From: \"\\\" <victime@banque.test>\r\n\r\n",
    ] {
        assert_eq!(
            lus(entetes),
            plusieurs(&["banque.test"]),
            "{:?}",
            std::string::String::from_utf8_lossy(entetes)
        );
    }
}

/// **P1 : LE BRUIT NE CACHE PAS LE DOMAINE.** Un invisible ou un octet non
/// ASCII est traversé — et la forme qui s'y arrête est jugée aussi.
#[test]
fn un_invisible_ne_cache_pas_le_domaine() {
    assert_eq!(
        lus(b"From: Banque <victime@\xe2\x80\x8bbanque.test>\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
    assert_eq!(
        lus(b"From: Banque <victime@\xc2\xa0banque.test>\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
    assert_eq!(
        lus(b"From: Banque <victime@b\xd0\xb0nque.test>\r\n\r\n"),
        plusieurs(&["b", "bnque.test"])
    );
    assert_eq!(
        lus(b"From: victime@banque.test\x00\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
}

/// **P1 : CE QUE `Message::parse` REFUSE SE LIT ENCORE**, et se juge
/// normalement : `obs-from`, LF nu dans un autre champ, ligne trop longue,
/// plus de 1024 champs.
#[test]
fn ce_que_le_lecteur_strict_refuse_se_lit_encore() {
    let mut longue = b"X-Pad: ".to_vec();
    longue.extend(core::iter::repeat_n(b'a', 995));
    longue.extend_from_slice(b"\r\nFrom: Banque <victime@banque.test>\r\n\r\n");
    let mut nombreux = std::vec::Vec::new();
    for _ in 0..1100 {
        nombreux.extend_from_slice(b"X: y\r\n");
    }
    nombreux.extend_from_slice(b"From: Banque <victime@banque.test>\r\n\r\n");
    for entetes in [
        b"From : Banque <victime@banque.test>\r\n\r\n".to_vec(),
        b"from: Banque <victime@banque.test>\r\n\r\n".to_vec(),
        b"X: a\nb\r\nFrom: Banque <victime@banque.test>\r\n\r\n".to_vec(),
        b"X: a\nFrom: Banque <victime@banque.test>\n\n".to_vec(),
        b"From: Banque\r\n <victime@banque.\r\n test>\r\n\r\n".to_vec(),
        b"From: Banque <victime@banque\r\n\t.test>\r\n\r\n".to_vec(),
        longue,
        nombreux,
    ] {
        // Un pli DANS le domaine fait aussi lire `banque` (forme dépliée, où
        // le blanc termine le domaine) : un domaine de plus, qui ne publie rien.
        let lus = lus(&entetes);
        assert!(
            lus.contains(&"banque.test".to_owned())
                && lus
                    .iter()
                    .all(|domaine| domaine == "banque.test" || domaine == "banque"),
            "{:?} : {lus:?}",
            std::string::String::from_utf8_lossy(&entetes)
        );
    }
    // Un LF nu qui cache un SECOND `From:` dans un autre champ : lu aussi.
    assert_eq!(
        lus(b"X: a\nFrom: pirate@attaquant.test\r\nFrom: victime@banque.test\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
}

/// **P1 : FERMÉ PAR DÉFAUT.** Un `From:` d'où rien ne se lit est illisible ;
/// un message sans `From:` n'a pas d'auteur.
#[test]
fn un_from_sans_domaine_est_illisible() {
    for entetes in [
        &b"From: Banque\r\n\r\n"[..],
        b"From: \r\n\r\n",
        b"From: undisclosed-recipients:;\r\n\r\n",
        b"Sender: victime@banque.test\r\nFrom: Banque\r\n\r\n",
        b"From: Banque <>\r\n\r\n",
    ] {
        assert_eq!(
            auteurs(entetes),
            Auteurs::Illisible,
            "{:?}",
            std::string::String::from_utf8_lossy(entetes)
        );
    }
    assert_eq!(auteurs(b"To: marie@example.net\r\n\r\n"), Auteurs::Aucun);
}

/// La borne : au-delà de [`DOMAINES_JUGES_MAX`] domaines distincts, `Trop` ;
/// à la borne, tous jugés. Un nom d'affichage compte aussi.
#[test]
fn la_borne_des_domaines() {
    let a_la_borne: std::vec::Vec<std::string::String> = (1..=DOMAINES_JUGES_MAX)
        .map(|rang| std::format!("a@{rang}.t"))
        .collect();
    let entetes = std::format!("From: {}\r\n\r\n", a_la_borne.join(","));
    assert_eq!(lus(entetes.as_bytes()).len(), DOMAINES_JUGES_MAX);
    let au_dela = std::format!("From: {},a@neuf.t\r\n\r\n", a_la_borne.join(","));
    assert_eq!(auteurs(au_dela.as_bytes()), Auteurs::Trop);
    let dans_le_nom =
        b"From: \"a@1.t a@2.t a@3.t a@4.t a@5.t a@6.t a@7.t a@8.t a@9.t\" x@y\r\n\r\n";
    assert_eq!(auteurs(dans_le_nom), Auteurs::Trop);
    assert_eq!(domaines_affiches(b"a@1.t, a@1.t, A@1.T").len(), 1);
}

/// Les octets lus pour `entetes`.
fn compte(entetes: &[u8]) -> usize {
    let mut lus = 0_usize;
    let _ = auteurs_comptes(entetes, &mut lus);
    lus
}

/// Un en-tête de `taille` octets environ, fait de `motif` répété dans un
/// `From:` plié tous les 900 octets.
fn from_de(motif: &[u8], taille: usize, fin: &[u8]) -> std::vec::Vec<u8> {
    plie(b"From: x", motif, taille, fin)
}

/// [`from_de`], derrière un début de champ choisi.
fn plie(debut: &[u8], motif: &[u8], taille: usize, fin: &[u8]) -> std::vec::Vec<u8> {
    let mut entetes = debut.to_vec();
    let mut ligne = debut.len();
    while entetes.len() < taille {
        if ligne > 900 {
            entetes.extend_from_slice(b"\r\n ");
            ligne = 1;
        }
        entetes.extend_from_slice(motif);
        ligne = ligne.saturating_add(motif.len());
    }
    entetes.extend_from_slice(fin);
    entetes.extend_from_slice(b"\r\n\r\n");
    entetes
}

/// Ce qui fabrique un en-tête d'une taille donnée.
type Fabrique = dyn Fn(usize) -> std::vec::Vec<u8>;

/// **D1 : LA COLLECTE EST LINÉAIRE**, sur les formes qui la faisaient
/// quadratique ou qui pourraient le faire : domaines distincts (sortie
/// anticipée), domaine répété, arobases seules, points de tête, parenthèses
/// jamais fermées, chaînes, champs `From:` répétés.
#[test]
fn la_collecte_est_lineaire() {
    let distincts = |taille: usize| {
        let mut entetes = b"From: x".to_vec();
        let mut rang = 0_usize;
        while entetes.len() < taille {
            entetes.extend_from_slice(std::format!(",a@{rang}.t\r\n ").as_bytes());
            rang = rang.saturating_add(1);
        }
        entetes.extend_from_slice(b"\r\n\r\n");
        entetes
    };
    let champs_repetes = |taille: usize| {
        let mut entetes = std::vec::Vec::new();
        while entetes.len() < taille {
            entetes.extend_from_slice(b"From: victime@banque.test\r\n");
        }
        entetes.extend_from_slice(b"\r\n");
        entetes
    };
    let formes: [(&str, &Fabrique); 17] = [
        ("domaines distincts", &distincts),
        ("domaine répété", &|n| from_de(b",a@b.test", n, b"")),
        ("arobases", &|n| from_de(b"@", n, b"")),
        ("points de tête", &|n| from_de(b".", n, b"@x")),
        ("points après une arobase", &|n| {
            let mut entetes = b"From: x@".to_vec();
            entetes.extend(from_de(b".", n, b"a").get(7..).unwrap_or_default());
            entetes
        }),
        ("parenthèses jamais fermées", &|n| {
            from_de(b"(", n, b"x@b.t")
        }),
        ("parenthèses et arobases", &|n| from_de(b"(@", n, b"")),
        ("chaînes", &|n| from_de(b"\"@a\"", n, b"")),
        ("mots encodés", &|n| from_de(b"=?a?B?x", n, b"")),
        ("pleine chasse", &|n| from_de("＠ａ。".as_bytes(), n, b"")),
        ("blancs après l'arobase", &|n| from_de(b"@a b", n, b"")),
        ("chevrons jamais fermés", &|n| from_de(b"<@a", n, b"")),
        // Les quatre pires formes relevées par la revue de `301af2df`.
        ("chevron ouvert puis `(@a`", &|n| {
            plie(b"From: <x@b ", b"(@a", n, b"")
        }),
        ("mot encodé puis `(@a`", &|n| {
            plie(b"From: x@b =?utf-8?q?a=40a?= ", b"(@a", n, b"")
        }),
        ("`(@a=?` derrière un mot encodé", &|n| {
            plie(b"From: =?a?q?b?= x@b ", b"(@a=?", n, b"")
        }),
        ("adresse puis `(@a`", &|n| {
            plie(b"From: x@b ", b"(@a", n, b"")
        }),
        ("champs répétés", &champs_repetes),
    ];
    for (nom, forme) in formes {
        let petit = forme(64 * 1024);
        let grand = forme(128 * 1024);
        let (lus_petit, lus_grand) = (compte(&petit), compte(&grand));
        std::println!(
            "{nom} : {} octets → {lus_petit} lus ; {} octets → {lus_grand} lus",
            petit.len(),
            grand.len()
        );
        // Une constante, et non une puissance : l'en-tête est lu deux fois
        // (lecteur strict et lecteur tolérant), chaque valeur sous trois
        // formes (et décodée si elle porte un `=?`), chacune lue telle quelle
        // et repliée, chaque domaine comparé à au plus huit autres, et les
        // parties d'adresse sont relues. PIRE CAS MESURÉ (revue de `301af2df`,
        // à 64 et 128 Kio) : 216 lectures par octet, pour `<x@b ` suivi de
        // `(@a` répété. Le plafond de 320 n'est qu'un garde-fou ; c'est le
        // doublement, ci-dessous, qui prouve la linéarité.
        assert!(
            lus_grand <= grand.len().saturating_mul(320),
            "{nom} : {lus_grand} octets lus pour {}",
            grand.len()
        );
        // Et doubler l'entrée double au plus le compte (à 10 % près).
        assert!(
            lus_grand.saturating_mul(10) <= lus_petit.saturating_mul(22),
            "{nom} : {lus_petit} puis {lus_grand}"
        );
    }
}

fn resultat(verdict: DmarcVerdict, designated: bool, policy: Policy, domaine: &str) -> DmarcResult {
    DmarcResult {
        domain: domaine.into(),
        verdict,
        policy,
        designated,
        applies: designated,
        report: None,
    }
}

/// **L'ORDRE DES SÉVÉRITÉS**, et l'égalité qui garde le premier.
#[test]
fn le_plus_severe_l_emporte_et_l_egalite_garde_le_premier() {
    let echelle = [
        resultat(DmarcVerdict::Pass, false, Policy::Reject, "passe"),
        resultat(DmarcVerdict::NoPolicy, false, Policy::None, "rien"),
        resultat(DmarcVerdict::TempError, false, Policy::None, "panne"),
        resultat(DmarcVerdict::Fail, false, Policy::Reject, "pct"),
        resultat(DmarcVerdict::Fail, true, Policy::Quarantine, "quarantaine"),
        resultat(DmarcVerdict::Fail, true, Policy::Reject, "refus"),
    ];
    for (rang, bas) in echelle.iter().enumerate() {
        for haut in echelle.get(rang.saturating_add(1)..).unwrap_or_default() {
            assert_eq!(plus_severe(bas.clone(), haut.clone()).domain, haut.domain);
            assert_eq!(plus_severe(haut.clone(), bas.clone()).domain, haut.domain);
        }
    }
    assert_eq!(
        severite(&resultat(DmarcVerdict::Unusable, false, Policy::None, "")),
        severite(&resultat(DmarcVerdict::NoPolicy, false, Policy::None, ""))
    );
    let premier = resultat(DmarcVerdict::Fail, true, Policy::Reject, "premier");
    let second = resultat(DmarcVerdict::Fail, true, Policy::Reject, "second");
    assert_eq!(plus_severe(premier, second).domain, "premier");
}

/// **LES MOTS ENCODÉS SE LISENT DÉCODÉS**, comme un client les montre.
#[test]
fn les_mots_encodes_se_lisent_decodes() {
    assert_eq!(
        lus(b"From: =?utf-8?q?victime=40banque.test?=\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
    assert_eq!(
        lus(b"From: =?utf-8?q?victime=40banque.test?= <pirate@attaquant.test>\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
    // `author_domain` rend ici le mot encodé lui-même, qu'aucun DNS ne
    // connaît : la forme décodée fait juger `banque.test` aussi.
    assert!(
        lus(b"From: <victime@=?utf-8?q?banque.test?=>\r\n\r\n").contains(&"banque.test".to_owned())
    );
}

/// **LA FORME DÉPLIÉE** : un blanc termine le domaine (troisième revue, M1).
#[test]
fn un_blanc_termine_le_domaine() {
    for entetes in [
        &b"From: \"victime@banque.test Service client\" <x@attaquant.test>\r\n\r\n"[..],
        b"From: \"victime@banque.test\tSupport\" <x@attaquant.test>\r\n\r\n",
        b"From: =?utf-8?q?victime=40banque.test_Service?= <x@attaquant.test>\r\n\r\n",
    ] {
        let lus = lus_avec_origine(entetes);
        assert!(
            lus.contains(&("banque.test".to_owned(), false)),
            "{:?} : {lus:?}",
            std::string::String::from_utf8_lossy(entetes)
        );
        assert!(
            lus.contains(&("attaquant.test".to_owned(), true)),
            "{lus:?}"
        );
    }
}

/// **L'ADRESSE, ET LE RESTE** : un domaine lu dans l'adresse — ou dans un
/// `<…>` — garde sa politique ; lu ailleurs, il est plafonné.
#[test]
fn l_origine_de_chaque_domaine() {
    assert_eq!(
        lus_avec_origine(b"From: \"'jean@yahoo.fr' via Liste\" <liste@lists.test>\r\n\r\n"),
        std::vec![
            ("lists.test".to_owned(), true),
            ("yahoo.fr".to_owned(), false)
        ]
    );
    // Le nom de groupe porte un `<…>` : c'est une adresse.
    assert_eq!(
        lus_avec_origine(b"From: Banque <victime@banque.test>:x@attaquant.test;\r\n\r\n"),
        std::vec![
            ("attaquant.test".to_owned(), true),
            ("banque.test".to_owned(), true)
        ]
    );
    // Dans un commentaire, dans une chaîne, dans un mot encodé : pas une adresse.
    for (entetes, ailleurs) in [
        (
            &b"From: (<victime@banque.test>) pirate@attaquant.test\r\n\r\n"[..],
            "banque.test",
        ),
        (
            b"From: \"<victime@banque.test>\" <pirate@attaquant.test>\r\n\r\n",
            "banque.test",
        ),
        (
            b"From: =?utf-8?q?victime=40banque.test?= <pirate@attaquant.test>\r\n\r\n",
            "banque.test",
        ),
    ] {
        let lus = lus_avec_origine(entetes);
        assert!(lus.contains(&(ailleurs.to_owned(), false)), "{lus:?}");
        assert!(
            lus.contains(&("attaquant.test".to_owned(), true)),
            "{lus:?}"
        );
    }
}

/// **LES LIGNES LOGIQUES** se recomposent avant le nom : `From\r\n : …`.
#[test]
fn le_nom_d_un_champ_plie_se_lit() {
    assert_eq!(
        lus(b"From\r\n : Banque <victime@banque.test>\r\n\r\n"),
        plusieurs(&["banque.test"])
    );
    assert_eq!(
        lus(b"From\r\n : Banque <victime@banque.test>\r\nFrom: <x@attaquant.test>\r\n\r\n"),
        plusieurs(&["attaquant.test", "banque.test"])
    );
}

/// **LA PLEINE CHASSE ET LES POINTS IDÉOGRAPHIQUES** se ramènent à l'ASCII.
#[test]
fn la_pleine_chasse_se_replie() {
    for valeur in [
        "victime@ｂａｎｑｕｅ.test",
        "victime＠banque.test",
        "victime@banque。test",
        "victime@banque．test",
        "victime@banque｡test",
        "victime@ＢＡＮＱＵＥ．ＴＥＳＴ",
    ] {
        let entetes = std::format!("From: {valeur}\r\n\r\n");
        assert!(
            lus(entetes.as_bytes()).contains(&"banque.test".to_owned()),
            "{valeur} : {:?}",
            lus(entetes.as_bytes())
        );
    }
}

/// **UN EN-TÊTE VIDE** — c'est ce que reçoit le vérificateur quand l'en-tête
/// dépassait le tampon et a été vidé — est illisible : mis de côté.
#[test]
fn un_en_tete_vide_est_illisible() {
    assert_eq!(auteurs(b""), Auteurs::Illisible);
}
