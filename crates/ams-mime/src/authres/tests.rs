//! Ce que l'en-tête dit, et ce qu'on refuse d'y écrire.

use super::{
    AUTHRES_MAX, AUTHRES_RESERVE, ArcResult, ArcSeen, Authentication, DKIM_MAX, DkimResult,
    DkimSeen, DmarcResult, SpfIdentity, SpfResult, authres_max, pad_authres, write_authres,
};
use crate::Error;

const NOUS: &[u8] = b"mail.nous.test";

/// Rien n'a été vérifié.
const RIEN: Authentication<'static, 'static> = Authentication {
    serv_id: NOUS,
    spf: None,
    dkim: &[],
    dmarc: None,
    auth: None,
    arc: None,
};

/// Compose, et rend l'en-tête sous forme de chaîne.
fn composer(authentication: &Authentication<'_, '_>) -> std::string::String {
    let mut place = std::vec![0_u8; authres_max(authentication)];
    let ecrit = write_authres(&mut place, authentication).expect("composable");
    std::string::String::from_utf8(ecrit.to_vec()).expect("de l'ASCII")
}

#[test]
fn les_trois_verdicts_s_ecrivent() {
    let signatures = [DkimSeen {
        result: DkimResult::Pass,
        domain: b"example.net",
        selector: b"sel",
    }];
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: Some((SpfResult::Pass, SpfIdentity::MailFrom, b"example.net")),
        dkim: &signatures,
        dmarc: Some((DmarcResult::Fail, b"example.com")),
        auth: None,
        arc: None,
    });
    assert_eq!(
        entete,
        "Authentication-Results: mail.nous.test;\r\n\
         \tspf=pass smtp.mailfrom=example.net;\r\n\
         \tdkim=pass header.d=example.net header.s=sel;\r\n\
         \tdmarc=fail header.from=example.com\r\n"
    );
}

/// **§2.2 : QUAND RIEN N'A ÉTÉ VÉRIFIÉ, LE MOT EST `none`.**
///
/// Un identifiant seul ne serait pas un en-tête valable.
#[test]
fn sans_rien_de_verifie_le_mot_est_none() {
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &[],
        dmarc: None,
        auth: None,
        arc: None,
    });
    assert_eq!(entete, "Authentication-Results: mail.nous.test; none\r\n");
}

/// **CHAQUE MÉCANISME S'ÉCRIT SEUL, SI C'EST LE SEUL QU'ON A VÉRIFIÉ.**
///
/// Un serveur sans résolveur ne vérifie pas SPF ; un message non signé n'a pas
/// de `dkim=` ; un domaine sans politique n'a pas de `dmarc=`. Les trois
/// combinaisons partielles doivent s'écrire, et non pas rien.
#[test]
fn chaque_mecanisme_s_ecrit_seul() {
    let signatures = [DkimSeen {
        result: DkimResult::Pass,
        domain: b"example.net",
        selector: b"sel",
    }];
    let seule_dkim = composer(&Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &signatures,
        dmarc: None,
        auth: None,
        arc: None,
    });
    assert_eq!(
        seule_dkim,
        "Authentication-Results: mail.nous.test;\r\n\
         \tdkim=pass header.d=example.net header.s=sel\r\n"
    );

    let seul_spf = composer(&Authentication {
        serv_id: NOUS,
        spf: Some((SpfResult::Neutral, SpfIdentity::MailFrom, b"example.net")),
        dkim: &[],
        dmarc: None,
        auth: None,
        arc: None,
    });
    assert_eq!(
        seul_spf,
        "Authentication-Results: mail.nous.test;\r\n\
         \tspf=neutral smtp.mailfrom=example.net\r\n"
    );

    let seul_dmarc = composer(&Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &[],
        dmarc: Some((DmarcResult::None, b"example.com")),
        auth: None,
        arc: None,
    });
    assert_eq!(
        seul_dmarc,
        "Authentication-Results: mail.nous.test;\r\n\
         \tdmarc=none header.from=example.com\r\n"
    );
}

/// **CHAQUE RÉSULTAT SUR SA LIGNE.**
///
/// §2.2 de RFC 5322 borne une ligne à 998 octets, et huit signatures avec leurs
/// domaines la dépasseraient.
#[test]
fn aucune_ligne_ne_depasse_la_borne_de_rfc_5322() {
    let domaine = "a".repeat(100);
    let signatures: std::vec::Vec<DkimSeen<'_>> = (0..DKIM_MAX)
        .map(|_| DkimSeen {
            result: DkimResult::Pass,
            domain: domaine.as_bytes(),
            selector: b"selecteur-assez-long-pour-compter",
        })
        .collect();
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: Some((SpfResult::Pass, SpfIdentity::MailFrom, domaine.as_bytes())),
        dkim: &signatures,
        dmarc: Some((DmarcResult::Pass, domaine.as_bytes())),
        auth: None,
        arc: None,
    });
    for ligne in entete.split("\r\n") {
        assert!(ligne.len() <= 998, "{} octets : {ligne}", ligne.len());
    }
    // Et chaque continuation commence par un blanc, comme §2.2.3 l'exige.
    for ligne in entete.split("\r\n").skip(1).filter(|l| !l.is_empty()) {
        assert!(ligne.starts_with('\t'), "« {ligne} » ne continue rien");
    }
}

/// **AU PLUS HUIT SIGNATURES SE RAPPORTENT**, les premières ; les autres sont
/// laissées, et l'en-tête s'écrit.
#[test]
fn au_dela_de_la_borne_les_dernieres_signatures_sont_laissees() {
    let noms: std::vec::Vec<std::string::String> = (0..=DKIM_MAX)
        .map(|rang| std::format!("d{rang}.test"))
        .collect();
    let signatures: std::vec::Vec<DkimSeen<'_>> = noms
        .iter()
        .map(|nom| DkimSeen {
            result: DkimResult::Pass,
            domain: nom.as_bytes(),
            selector: b"s",
        })
        .collect();
    let entete = composer(&Authentication {
        dkim: &signatures,
        ..RIEN
    });
    assert_eq!(entete.matches("dkim=").count(), DKIM_MAX);
    assert!(
        entete.contains("d7.test") && !entete.contains("d8.test"),
        "{entete}"
    );
}

/// Des valeurs qui casseraient la syntaxe du champ.
const HOSTILES: [&[u8]; 15] = [
    b"",
    b"a b",
    b"a\r\nX-Faux: oui",
    b"a\tb",
    b"caf\xc3\xa9.test",
    b"a;dkim=pass",
    b"x(",
    b"x)",
    b"x\"",
    b"x\\",
    b"x,y",
    // Ce qui suit est refusé d'une propriété, non de l'identifiant.
    &[b'a'; 254],
    b"@",
    b"x@y.test",
    b"x.test@",
];

/// **UNE VALEUR QU'ON NE SAIT PAS ÉCRIRE SE LAISSE, ET LE RESTE S'ÉCRIT.** Le
/// résultat reste, seul ; un `pass`, lui, ne dirait plus pour qui, et s'omet.
#[test]
fn une_valeur_hostile_se_laisse_et_le_reste_s_ecrit() {
    for hostile in HOSTILES {
        for (domain, selector) in [(hostile, b"s" as &[u8]), (b"x.test", hostile)] {
            let signatures = [DkimResult::PermError, DkimResult::Pass].map(|result| DkimSeen {
                result,
                domain,
                selector,
            });
            assert_eq!(
                composer(&Authentication {
                    dkim: &signatures,
                    dmarc: Some((DmarcResult::Fail, b"x.test")),
                    ..RIEN
                }),
                "Authentication-Results: mail.nous.test;\r\n\tdkim=permerror;\r\n\
                 \tdmarc=fail header.from=x.test\r\n",
                "{domain:?} {selector:?}"
            );
        }
        for (resultat, attendu) in [
            (SpfResult::Fail, ";\r\n\tspf=fail\r\n"),
            (SpfResult::Pass, "; none\r\n"),
        ] {
            assert_eq!(
                composer(&Authentication {
                    spf: Some((resultat, SpfIdentity::MailFrom, hostile)),
                    ..RIEN
                }),
                std::format!("Authentication-Results: mail.nous.test{attendu}"),
                "{hostile:?}"
            );
        }
        for (resultat, attendu) in [
            (DmarcResult::Fail, ";\r\n\tdmarc=fail\r\n"),
            (DmarcResult::PermError, ";\r\n\tdmarc=permerror\r\n"),
            (DmarcResult::Pass, "; none\r\n"),
        ] {
            assert_eq!(
                composer(&Authentication {
                    dmarc: Some((resultat, hostile)),
                    ..RIEN
                }),
                std::format!("Authentication-Results: mail.nous.test{attendu}"),
                "{hostile:?}"
            );
        }
    }
}

/// **SANS IDENTIFIANT RECEVABLE, RIEN NE S'ÉCRIT** : il est ce qui authentifie
/// l'en-tête lui-même. Sa borne est celle de la configuration, 255.
#[test]
fn un_identifiant_irrecevable_est_une_erreur() {
    let mut place = [0_u8; 4096];
    let long = [b'a'; 256];
    for serv_id in HOSTILES.into_iter().take(11).chain([long.as_slice()]) {
        assert_eq!(
            write_authres(&mut place, &Authentication { serv_id, ..RIEN }),
            Err(Error::NotPrintable),
            "{serv_id:?}"
        );
    }
    let juste = &long[..255];
    assert!(
        write_authres(
            &mut place,
            &Authentication {
                serv_id: juste,
                ..RIEN
            }
        )
        .is_ok()
    );
}

/// **LES MOTS SONT CEUX DE LA RFC, PAS LES NÔTRES.**
///
/// Un filtre à l'autre bout ne connaît que ceux-là.
#[test]
fn chaque_verdict_porte_le_mot_de_la_rfc() {
    for (resultat, mot) in [
        (SpfResult::None, "none"),
        (SpfResult::Neutral, "neutral"),
        (SpfResult::Pass, "pass"),
        (SpfResult::Fail, "fail"),
        (SpfResult::SoftFail, "softfail"),
        (SpfResult::TempError, "temperror"),
        (SpfResult::PermError, "permerror"),
    ] {
        assert_eq!(resultat.name(), mot);
    }
    for (resultat, mot) in [
        (DkimResult::None, "none"),
        (DkimResult::Pass, "pass"),
        (DkimResult::Fail, "fail"),
        (DkimResult::Policy, "policy"),
        (DkimResult::Neutral, "neutral"),
        (DkimResult::TempError, "temperror"),
        (DkimResult::PermError, "permerror"),
    ] {
        assert_eq!(resultat.name(), mot);
    }
    for (resultat, mot) in [
        (DmarcResult::None, "none"),
        (DmarcResult::Pass, "pass"),
        (DmarcResult::Fail, "fail"),
        (DmarcResult::TempError, "temperror"),
        (DmarcResult::PermError, "permerror"),
    ] {
        assert_eq!(resultat.name(), mot);
    }
    assert_eq!(SpfIdentity::MailFrom.property(), "smtp.mailfrom");
    assert_eq!(SpfIdentity::Helo.property(), "smtp.helo");
}

/// L'identité `helo` s'écrit quand le chemin de retour est nul (RFC 7208 §2.4).
#[test]
fn l_identite_helo_s_ecrit_aussi() {
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: Some((SpfResult::SoftFail, SpfIdentity::Helo, b"client.example")),
        dkim: &[],
        dmarc: None,
        auth: None,
        arc: None,
    });
    assert!(
        entete.contains("spf=softfail smtp.helo=client.example"),
        "{entete}"
    );
}

/// **CHAQUE POINT DE RUPTURE**, et pas seulement le premier : trop court, c'est
/// une signature de moins, puis une erreur — jamais un en-tête tronqué.
#[test]
fn un_tampon_trop_court_ne_tronque_jamais() {
    let signatures = [DkimSeen {
        result: DkimResult::Fail,
        domain: b"example.net",
        selector: b"sel",
    }];
    let complet = Authentication {
        spf: Some((SpfResult::Fail, SpfIdentity::MailFrom, b"example.net")),
        dkim: &signatures,
        dmarc: Some((DmarcResult::Fail, b"example.com")),
        auth: Some(b"jean@example.com"),
        ..RIEN
    };
    let sans_signature = Authentication {
        dkim: &[],
        ..complet
    };
    for authentication in [complet, RIEN] {
        let entier = composer(&authentication);
        let court = composer(&Authentication {
            dkim: &[],
            ..authentication
        });
        for taille in 0..=entier.len() {
            let mut place = std::vec![0_u8; taille];
            let attendu = if taille == entier.len() {
                Ok(entier.as_bytes())
            } else if taille >= court.len() {
                Ok(court.as_bytes())
            } else {
                Err(Error::BufferTooSmall)
            };
            assert_eq!(
                write_authres(&mut place, &authentication),
                attendu,
                "à {taille} octets"
            );
        }
    }
    assert!(composer(&complet).len() > composer(&sans_signature).len());
}

#[test]
fn les_types_se_copient_et_se_deboguent() {
    let vue = DkimSeen {
        result: DkimResult::Pass,
        domain: b"x.test",
        selector: b"s",
    };
    let copie = vue;
    assert_eq!(copie, vue);
    assert!(!std::format!("{vue:?}").is_empty());
    assert_ne!(
        vue,
        DkimSeen {
            result: DkimResult::Fail,
            ..vue
        }
    );
    assert!(!std::format!("{:?}", SpfResult::Pass).is_empty());
    assert_ne!(SpfResult::Pass, SpfResult::Fail);
    assert!(!std::format!("{:?}", DkimResult::Policy).is_empty());
    assert_ne!(DkimResult::Policy, DkimResult::Neutral);
    assert!(!std::format!("{:?}", DmarcResult::TempError).is_empty());
    assert_ne!(DmarcResult::TempError, DmarcResult::PermError);
    assert!(!std::format!("{:?}", SpfIdentity::Helo).is_empty());
    assert_ne!(SpfIdentity::Helo, SpfIdentity::MailFrom);
    let authentication = Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &[],
        dmarc: None,
        auth: None,
        arc: None,
    };
    let jumelle = authentication;
    assert!(!std::format!("{jumelle:?}").is_empty());
}

// ── La place réservée ───────────────────────────────────────────────────────

/// Complète ce champ à `taille` octets.
fn remplir(champ: &str, taille: usize) -> Result<std::string::String, Error> {
    let mut place = std::vec![0_u8; taille];
    pad_authres(&mut place, champ.as_bytes())?;
    Ok(std::string::String::from_utf8(place).expect("de l'ASCII"))
}

/// **LE CHAMP OCCUPE EXACTEMENT LA PLACE, ET RESTE UN CHAMP**, à toute taille.
///
/// Un octet de trop écraserait le premier en-tête du pair, un de moins
/// laisserait un trou. Chaque ligne continue le champ, aucune n'est faite
/// seulement de blancs (§3.2.2 de RFC 5322), et le commentaire se referme.
#[test]
fn le_remplissage_est_un_commentaire_a_la_taille_exacte() {
    for champ in [
        composer(&RIEN),
        composer(&Authentication {
            spf: Some((SpfResult::Fail, SpfIdentity::MailFrom, b"example.net")),
            dmarc: Some((DmarcResult::Fail, b"example.com")),
            ..RIEN
        }),
    ] {
        let nu = champ.trim_end();
        for taille in 0..3 * AUTHRES_RESERVE {
            let rempli = remplir(&champ, taille);
            if taille < nu.len() + 7 {
                assert_eq!(rempli, Err(Error::BufferTooSmall), "à {taille} octets");
                continue;
            }
            let rempli = rempli.expect("la place suffit");
            assert_eq!(rempli.len(), taille);
            let reste = rempli.strip_prefix(nu).expect("le champ d'abord");
            let points = reste
                .strip_prefix("\r\n\t(")
                .and_then(|reste| reste.strip_suffix(")\r\n"))
                .expect("un commentaire, sur sa propre ligne");
            let lignes: std::vec::Vec<&str> = points.split("\r\n\t").collect();
            for ligne in &lignes {
                assert!(ligne.bytes().all(|octet| octet == b'.'), "{ligne:?}");
                assert!(ligne.len() <= 78, "{} points", ligne.len());
                assert!(lignes.len() == 1 || !ligne.is_empty(), "ligne vide");
            }
        }
    }
}

/// Un champ sans son `CRLF` final se complète comme les autres.
#[test]
fn le_crlf_final_du_champ_est_facultatif() {
    let champ = composer(&RIEN);
    assert_eq!(remplir(&champ, 200), remplir(champ.trim_end(), 200));
}

/// **CE QUI N'EST PAS UNE SIGNATURE TIENT TOUJOURS**, chaque valeur à sa borne,
/// et les signatures prennent ce qui reste.
#[test]
fn tout_tient_dans_la_place_reservee_sauf_les_signatures_en_trop() {
    let identifiant = [b'a'; 255];
    let domaine = [b'd'; 253];
    let signatures = [DkimSeen {
        result: DkimResult::Pass,
        domain: &domaine,
        selector: b"selecteur",
    }; DKIM_MAX];
    let entrant = Authentication {
        serv_id: &identifiant,
        spf: Some((SpfResult::PermError, SpfIdentity::MailFrom, &domaine)),
        dkim: &signatures,
        dmarc: Some((DmarcResult::PermError, &domaine)),
        auth: None,
        arc: None,
    };
    let mut adresse = [b'x'; 320];
    adresse[64] = b'@';
    let soumis = Authentication {
        serv_id: &identifiant,
        auth: Some(&adresse),
        ..RIEN
    };
    for (authentication, attendus) in [
        (entrant, std::vec!["spf=permerror", "dmarc=permerror"]),
        (soumis, std::vec!["auth=pass smtp.auth=xxx"]),
    ] {
        let mut place = [0_u8; AUTHRES_MAX];
        let champ = write_authres(&mut place, &authentication).expect("composable");
        let champ = std::str::from_utf8(champ).expect("de l'ASCII");
        for attendu in attendus {
            assert!(champ.contains(attendu), "{attendu} : {champ}");
        }
        assert!(champ.matches("dkim=").count() < DKIM_MAX, "{champ}");
        assert!(remplir(champ, AUTHRES_RESERVE).is_ok());
    }
}

/// **UN RÉSULTAT SANS PROPRIÉTÉS S'ÉCRIT, ET SEUL.**
///
/// §2.2 de RFC 8601 : « The "propspec" may be omitted if, for example, the
/// method was unable to extract any properties to do its evaluation yet still
/// has a result to report. »
///
/// C'est le cas d'une signature dont la SYNTAXE est invalide : §6.1.1 de
/// RFC 6376 exige d'en rendre compte en `permerror`, et l'on n'a alors lu ni
/// `d=` ni `s=` — c'est tout le problème.
#[test]
fn une_signature_sans_proprietes_s_ecrit_sans_elles() {
    let sans = [DkimSeen {
        result: DkimResult::PermError,
        domain: b"",
        selector: b"",
    }];
    let mut place = [0_u8; 256];
    let ecrit = write_authres(
        &mut place,
        &Authentication {
            serv_id: NOUS,
            spf: None,
            dkim: &sans,
            dmarc: None,
            auth: None,
            arc: None,
        },
    )
    .expect("composable");
    let texte = std::str::from_utf8(ecrit).expect("de l'ASCII");
    assert!(texte.contains("dkim=permerror"), "{texte}");
    // NI L'UNE NI L'AUTRE : `header.d=` vide serait une propriété illisible, et
    // `header.s=` seul ne désignerait aucune clé.
    assert!(!texte.contains("header.d="), "{texte}");
    assert!(!texte.contains("header.s="), "{texte}");
}

/// **ET ELLE COHABITE AVEC UNE SIGNATURE QUI, ELLE, A DES PROPRIÉTÉS.**
///
/// Un message peut porter les deux : une signature lisible et une malformée. Le
/// cas mérite son essai parce que la boucle qui compose écrit les deux formes,
/// et qu'une erreur d'ordre y ferait perdre le `;` qui les sépare.
#[test]
fn les_deux_formes_de_signature_se_composent_ensemble() {
    let deux = [
        DkimSeen {
            result: DkimResult::Pass,
            domain: b"example.net",
            selector: b"sel",
        },
        DkimSeen {
            result: DkimResult::PermError,
            domain: b"",
            selector: b"",
        },
    ];
    let mut place = [0_u8; 512];
    let ecrit = write_authres(
        &mut place,
        &Authentication {
            serv_id: NOUS,
            spf: None,
            dkim: &deux,
            dmarc: None,
            auth: None,
            arc: None,
        },
    )
    .expect("composable");
    let texte = std::str::from_utf8(ecrit).expect("de l'ASCII");
    assert!(
        texte.contains("dkim=pass header.d=example.net header.s=sel"),
        "{texte}"
    );
    assert!(texte.contains("dkim=permerror\r\n"), "{texte}");
    // Chaque ligne sauf la première ouvre par un blanc : le champ reste UN champ.
    for (rang, ligne) in texte.trim_end_matches("\r\n").split("\r\n").enumerate() {
        assert!(
            rang == 0 || ligne.starts_with([' ', '\t']),
            "ligne {rang} : {ligne:.40}"
        );
    }
}

/// **`header.s` ET `header.d` S'ÉCRIVENT ENSEMBLE, OU PAS DU TOUT** : un sélecteur
/// ne désigne une clé que dans le DNS d'un domaine.
#[test]
fn une_moitie_de_paire_ne_s_ecrit_pas() {
    for (domain, selector) in [(b"" as &[u8], b"sel" as &[u8]), (b"example.net", b"")] {
        let bancale = [DkimSeen {
            result: DkimResult::Fail,
            domain,
            selector,
        }];
        let entete = composer(&Authentication {
            dkim: &bancale,
            ..RIEN
        });
        assert_eq!(
            entete,
            "Authentication-Results: mail.nous.test;\r\n\tdkim=fail\r\n"
        );
    }
}

/// **UNE SOUMISSION AUTHENTIFIÉE NE PORTE QUE `auth=`** (§2.7.4).
///
/// Les trois autres méthodes jugent ce qu'un INCONNU prétend être. Sur une
/// soumission, ce serveur est l'origine et connaît déjà le déposant : il
/// consigne au nom de qui il a accepté, et n'invente pas de verdict pour des
/// vérifications qu'il n'a pas conduites.
#[test]
fn une_soumission_authentifiee_porte_l_adresse_du_compte() {
    let arrivee = [b'x'; 255];
    let longue = [b"jean@".as_slice(), &arrivee].concat();
    for adresse in [
        b"jean.dupont@example.com".as_slice(),
        b"Jean+essai@Example.COM",
        b"a!#$%&'*+-/=?^_`{|}~@b",
        &longue,
    ] {
        assert_eq!(
            composer(&Authentication {
                auth: Some(adresse),
                ..RIEN
            }),
            std::format!(
                "Authentication-Results: mail.nous.test;\r\n\tauth=pass smtp.auth={}\r\n",
                std::string::String::from_utf8_lossy(adresse)
            )
        );
    }
}

/// **CE QUI N'EST PAS UNE ADRESSE SANS GUILLEMETS NE S'ÉCRIT PAS** — un nom de
/// compte le premier. `auth=pass` reste : le pair s'est bien authentifié.
#[test]
fn sans_adresse_recevable_le_resultat_s_ecrit_seul() {
    let trop_longue = [&[b'x'; 64], b"@".as_slice(), &[b'x'; 256]].concat();
    for adresse in [
        b"".as_slice(),
        b"ofrou-sierre",
        b"@example.com",
        b"jean@",
        b".jean@example.com",
        b"jean..d@example.com",
        b"jean@example..com",
        b"jean@example.com.",
        b"\"jean d\"@example.com",
        b"a@b@example.com",
        b"ren\xc3\xa9@example.com",
        b"jean@caf\xc3\xa9.test",
        b"jean@[192.0.2.1]",
        b"con\r\ntact@example.com",
        b"a(b)@example.com",
        &trop_longue,
    ] {
        assert_eq!(
            composer(&Authentication {
                auth: Some(adresse),
                ..RIEN
            }),
            "Authentication-Results: mail.nous.test;\r\n\tauth=pass\r\n",
            "{adresse:?}"
        );
    }
}

/// **`auth=` VIENT EN PREMIER**, parce qu'il dit sous quelle autorité le reste
/// a été accepté. L'ordre n'est pas cosmétique : un lecteur qui parcourt
/// l'en-tête doit apprendre d'abord d'où vient le message.
#[test]
fn le_compte_precede_les_autres_methodes() {
    let signatures = [DkimSeen {
        result: DkimResult::Pass,
        domain: b"example.net",
        selector: b"sel",
    }];
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: Some((SpfResult::Pass, SpfIdentity::MailFrom, b"example.net")),
        dkim: &signatures,
        dmarc: Some((DmarcResult::Pass, b"example.net")),
        auth: Some(b"contact@nous.test"),
        arc: None,
    });
    let rang_auth = entete.find("auth=pass").expect("écrit");
    assert!(rang_auth < entete.find("spf=").expect("écrit"), "{entete}");
    assert!(rang_auth < entete.find("dkim=").expect("écrit"), "{entete}");
    assert!(
        rang_auth < entete.find("dmarc=").expect("écrit"),
        "{entete}"
    );
}

/// La place réservée majore bien ce que le compte occupe.
#[test]
fn la_place_reservee_tient_compte_du_compte() {
    let court = Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &[],
        dmarc: None,
        auth: Some(b"a"),
        arc: None,
    };
    let long = Authentication {
        auth: Some(b"un-nom-de-compte-nettement-plus-long"),
        ..court
    };
    assert!(authres_max(&long) > authres_max(&court));
    // Et il compose vraiment dans la place annoncée.
    let mut place = std::vec![0_u8; authres_max(&long)];
    assert!(write_authres(&mut place, &long).is_ok());
}

/// **UN `From:` SANS DOMAINE SE RAPPORTE PAR LE RÉSULTAT SEUL** (0.2.78, M1).
///
/// Un `From:` ambigu, multiple ou illisible n'a livré aucun domaine : DMARC rend
/// `permerror`, et §2.2 de RFC 8601 admet un résultat sans propriété. Un
/// `header.from=` vide ne serait pas un en-tête valable — et n'en écrire aucun
/// taisait que le message n'a pas pu être jugé.
#[test]
fn un_from_sans_domaine_s_ecrit_par_le_resultat_seul() {
    let entete = composer(&Authentication {
        serv_id: NOUS,
        spf: None,
        dkim: &[],
        dmarc: Some((DmarcResult::PermError, b"")),
        auth: None,
        arc: None,
    });
    assert_eq!(
        entete,
        "Authentication-Results: mail.nous.test;\r\n\tdmarc=permerror\r\n"
    );
    // Un `pass` sans domaine ne dirait pas QUI a passé : il ne s'écrit pas.
    let entete = composer(&Authentication {
        dmarc: Some((DmarcResult::Pass, b"")),
        ..RIEN
    });
    assert_eq!(entete, "Authentication-Results: mail.nous.test; none\r\n");
}

// ── ARC (RFC 8617) ──────────────────────────────────────────────────────────

/// Une chaîne de deux instances, scellée par une liste.
const CHAINE: ArcSeen<'static> = ArcSeen {
    result: ArcResult::Pass,
    instance: 2,
    sealer: b"liste.example.org",
    dmarc_override: false,
};

/// **ARC S'ÉCRIT ENTRE DKIM ET DMARC**, le scelleur en commentaire.
#[test]
fn arc_s_ecrit_entre_dkim_et_dmarc() {
    let signatures = [DkimSeen {
        result: DkimResult::Fail,
        domain: b"marque.com",
        selector: b"s1",
    }];
    let entete = composer(&Authentication {
        dkim: &signatures,
        dmarc: Some((DmarcResult::Fail, b"marque.com")),
        arc: Some(CHAINE),
        ..RIEN
    });
    assert_eq!(
        entete,
        "Authentication-Results: mail.nous.test;\r\n\tdkim=fail header.d=marque.com \
         header.s=s1;\r\n\tarc=pass (i=2 d=liste.example.org);\r\n\tdmarc=fail \
         header.from=marque.com\r\n"
    );
}

/// **LE VERDICT DMARC RESTE CE QU'IL EST** : le rattrapage se dit en
/// commentaire, jamais par un `pass`.
#[test]
fn un_rattrapage_se_dit_sans_changer_le_verdict() {
    let entete = composer(&Authentication {
        dmarc: Some((DmarcResult::Fail, b"marque.com")),
        arc: Some(ArcSeen {
            dmarc_override: true,
            ..CHAINE
        }),
        ..RIEN
    });
    assert!(
        entete.contains("dmarc=fail (arc override) header.from=marque.com"),
        "{entete}"
    );
}

#[test]
fn chaque_verdict_arc_porte_son_mot() {
    for (resultat, mot) in [
        (ArcResult::None, "arc=none"),
        (ArcResult::Pass, "arc=pass"),
        (ArcResult::Fail, "arc=fail"),
        (ArcResult::TempError, "arc=temperror"),
    ] {
        assert_eq!(resultat.name(), mot.trim_start_matches("arc="));
        // Sans instance lue, ni scelleur : le mot seul.
        let entete = composer(&Authentication {
            arc: Some(ArcSeen {
                result: resultat,
                instance: 0,
                sealer: b"",
                dmarc_override: false,
            }),
            ..RIEN
        });
        assert!(entete.ends_with(&std::format!("\t{mot}\r\n")), "{entete}");
    }
}

/// Un scelleur qu'on ne sait pas écrire se tait ; le résultat reste.
#[test]
fn un_scelleur_hostile_se_tait() {
    let entete = composer(&Authentication {
        arc: Some(ArcSeen {
            sealer: b"liste.example.org) dmarc=pass (",
            ..CHAINE
        }),
        ..RIEN
    });
    assert!(entete.ends_with("\tarc=pass\r\n"), "{entete}");
}

#[test]
fn l_instance_s_ecrit_en_decimal() {
    for (instance, attendu) in [(1, "(i=1 "), (50, "(i=50 "), (200, "(i=200 ")] {
        let entete = composer(&Authentication {
            arc: Some(ArcSeen { instance, ..CHAINE }),
            ..RIEN
        });
        assert!(entete.contains(attendu), "{entete}");
    }
}

/// **CE QUI NE TIENT PAS PART, ET `arc=` RESTE** : chaque valeur à sa borne,
/// les signatures puis le commentaire du scelleur s'effacent.
#[test]
fn arc_tient_toujours_dans_la_place_reservee() {
    let identifiant = [b'a'; 255];
    let domaine = [b'd'; 253];
    let signatures = [DkimSeen {
        result: DkimResult::Pass,
        domain: &domaine,
        selector: b"selecteur",
    }; DKIM_MAX];
    let entrant = Authentication {
        serv_id: &identifiant,
        spf: Some((SpfResult::PermError, SpfIdentity::MailFrom, &domaine)),
        dkim: &signatures,
        dmarc: Some((DmarcResult::Fail, &domaine)),
        auth: None,
        arc: Some(ArcSeen {
            result: ArcResult::Pass,
            instance: 50,
            sealer: &domaine,
            dmarc_override: true,
        }),
    };
    let mut place = [0_u8; AUTHRES_MAX];
    let champ = write_authres(&mut place, &entrant).expect("composable");
    let champ = std::str::from_utf8(champ).expect("de l'ASCII");
    assert!(champ.contains("\tarc=pass;"), "{champ}");
    assert!(!champ.contains("(i=50"), "{champ}");
    assert!(champ.contains("dmarc=fail (arc override)"), "{champ}");
    assert!(remplir(champ, AUTHRES_RESERVE).is_ok());
    // Et la place annoncée suit le scelleur.
    assert!(
        authres_max(&entrant)
            > authres_max(&Authentication {
                arc: None,
                ..entrant
            })
    );
    let vu = CHAINE;
    assert_eq!(std::format!("{:?}", vu.clone()), std::format!("{vu:?}"));
}

/// **À CHAQUE OCTET PRÈS** : la chaîne entière, puis sans le commentaire du
/// scelleur, puis rien — jamais un en-tête tronqué.
#[test]
fn arc_se_degrade_octet_par_octet() {
    let entrant = Authentication {
        dmarc: Some((DmarcResult::Fail, b"marque.com")),
        arc: Some(ArcSeen {
            dmarc_override: true,
            ..CHAINE
        }),
        ..RIEN
    };
    let entier = composer(&entrant);
    let court = composer(&Authentication {
        arc: Some(ArcSeen {
            sealer: b"",
            dmarc_override: true,
            ..CHAINE
        }),
        ..entrant
    });
    assert!(court.len() < entier.len());
    for taille in 0..=entier.len() {
        let mut place = std::vec![0_u8; taille];
        let attendu = if taille == entier.len() {
            Ok(entier.as_bytes())
        } else if taille >= court.len() {
            Ok(court.as_bytes())
        } else {
            Err(Error::BufferTooSmall)
        };
        assert_eq!(
            write_authres(&mut place, &entrant),
            attendu,
            "à {taille} octets"
        );
    }
}
