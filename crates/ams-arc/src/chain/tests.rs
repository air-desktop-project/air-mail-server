//! La chaîne : chaque règle de §5.2, sur des chaînes fabriquées.

use std::string::String;
use std::vec::Vec;

use super::{Answer, KEYS_MAX, Key, KeyName, Outcome, Reading, Validation, read};
use crate::Failure;
use crate::essais::{
    CLE_512_PUBLIQUE, CORPS, Champ, Entree, Reponse, Scelleur, message, sceller, verifier, vue,
};

/// Le DNS ordinaire : deux scelleurs, chacun sa clé.
fn dns() -> Vec<Entree> {
    std::vec![
        Entree::publiee("s1", "liste.example.org", 1),
        Entree::publiee("s2", "relais.example.net", 2),
    ]
}

/// Le second saut : un relais qui a trouvé la chaîne intacte.
fn second() -> Scelleur {
    Scelleur {
        domaine: "relais.example.net",
        selecteur: "s2",
        graine: 2,
        constate: "arc=pass; dmarc=fail header.from=marque.com",
        cv: "pass",
    }
}

/// Une chaîne d'une instance, scellée par la liste.
fn une() -> Vec<Champ> {
    sceller(&message(), CORPS, &Scelleur::premier("liste.example.org"))
}

/// Une chaîne de deux.
fn deux() -> Vec<Champ> {
    sceller(&une(), CORPS, &second())
}

/// Remplace `avant` par `apres` dans la valeur du `rang`-ième champ nommé `nom`.
fn retoucher(champs: &mut [Champ], nom: &str, rang: usize, avant: &str, apres: &str) {
    let (_, valeur) = champs
        .iter_mut()
        .filter(|(present, _)| present.eq_ignore_ascii_case(nom.as_bytes()))
        .nth(rang)
        .expect("le champ existe");
    let texte = String::from_utf8(valeur.clone()).expect("ASCII");
    assert!(texte.contains(avant), "{avant} dans {texte}");
    *valeur = texte.replacen(avant, apres, 1).into_bytes();
}

fn passe(champs: &[Champ]) {
    let verdict = verifier(champs, CORPS, &dns());
    assert_eq!(verdict.validation, Validation::Pass, "{verdict:?}");
}

fn echoue(champs: &[Champ], corps: &[u8], echec: Failure) {
    let verdict = verifier(champs, corps, &dns());
    assert_eq!(verdict.validation, Validation::Fail, "{verdict:?}");
    assert_eq!(verdict.echec, Some(echec), "{verdict:?}");
}

// ── CE QUI VAUT ─────────────────────────────────────────────────────────────

#[test]
fn sans_champ_arc_la_chaine_vaut_none() {
    let verdict = verifier(&message(), CORPS, &dns());
    assert_eq!(verdict.validation, Validation::None);
    assert_eq!(verdict.instances, 0);
    assert_eq!(Validation::None.name(), "none");
}

#[test]
fn une_instance_valide_vaut_pass_et_nomme_son_scelleur() {
    let verdict = verifier(&une(), CORPS, &dns());
    assert_eq!(verdict.validation, Validation::Pass);
    assert_eq!(verdict.echec, None);
    assert_eq!(verdict.instances, 1);
    assert_eq!(verdict.scelleur, "liste.example.org");
    assert!(
        verdict
            .constate
            .contains("dmarc=pass header.from=marque.com")
    );
    assert_eq!(Validation::Pass.name(), "pass");
}

#[test]
fn deux_instances_valent_pass_et_le_scelleur_est_le_dernier() {
    let verdict = verifier(&deux(), CORPS, &dns());
    assert_eq!(verdict.validation, Validation::Pass, "{verdict:?}");
    assert_eq!(verdict.instances, 2);
    assert_eq!(verdict.scelleur, "relais.example.net");
    assert!(verdict.constate.contains("arc=pass"));
}

/// **LA LISTE QUI CASSE DKIM** : le corps change APRÈS le premier sceau — un
/// pied de page — puis un second saut scelle. Seule l'AMS de plus haute
/// instance se vérifie, et la chaîne tient.
#[test]
fn un_corps_change_avant_le_dernier_sceau_n_empeche_rien() {
    let pied: &[u8] = b"Bonjour.\r\n--\r\nListe de diffusion\r\n";
    let chaine = sceller(&une(), pied, &second());
    let verdict = verifier(&chaine, pied, &dns());
    assert_eq!(verdict.validation, Validation::Pass, "{verdict:?}");
}

/// **L'ORDRE DES CHAMPS DANS LE MESSAGE NE COMPTE PAS** : seules comptent les
/// valeurs de `i=`.
#[test]
fn des_ensembles_meles_dans_le_message_valent_toujours() {
    let mut chaine = deux();
    chaine.reverse();
    passe(&chaine);
}

/// Une chaîne scellée en RSA-2048 se vérifie aussi.
#[test]
fn une_chaine_rsa_se_verifie() {
    let chaine = sceller(
        &message(),
        CORPS,
        &Scelleur {
            graine: 0,
            selecteur: "rsa",
            ..Scelleur::premier("liste.example.org")
        },
    );
    let verdict = verifier(
        &chaine,
        CORPS,
        &[Entree::publiee("rsa", "liste.example.org", 0)],
    );
    assert_eq!(verdict.validation, Validation::Pass, "{verdict:?}");
}

/// Cinquante instances : la borne, atteinte et tenue.
#[test]
fn cinquante_instances_valent_encore() {
    let mut chaine = une();
    for _ in 1..50 {
        chaine = sceller(&chaine, CORPS, &second());
    }
    let verdict = verifier(&chaine, CORPS, &dns());
    assert_eq!(verdict.validation, Validation::Pass, "{verdict:?}");
    assert_eq!(verdict.instances, 50);
}

// ── LA STRUCTURE (§5.2, ÉTAPES 1 À 3) ───────────────────────────────────────

#[test]
fn plus_de_cent_cinquante_champs_arc_font_echouer() {
    // Cent cinquante champs distincts — trois par instance —, puis un de trop.
    let mut chaine = message();
    for i in 1..=50 {
        for nom in [
            "ARC-Seal",
            "ARC-Message-Signature",
            "ARC-Authentication-Results",
        ] {
            chaine.push((
                nom.as_bytes().to_vec(),
                std::format!(" i={i}; x=y").into_bytes(),
            ));
        }
    }
    chaine.push((b"ARC-Seal".to_vec(), b" i=1".to_vec()));
    let Reading::Failed(issue) = read(&vue(&chaine)) else {
        panic!("échec attendu");
    };
    assert_eq!(issue.failure, Some(Failure::TooManySets));
}

#[test]
fn une_instance_hors_bornes_fait_echouer() {
    for i in ["0", "51", "x", "123"] {
        let mut chaine = une();
        retoucher(
            &mut chaine,
            "ARC-Seal",
            0,
            " i=1;",
            &std::format!(" i={i};"),
        );
        echoue(&chaine, CORPS, Failure::Malformed);
    }
}

#[test]
fn deux_champs_de_meme_instance_font_echouer() {
    let mut chaine = une();
    let sceau = chaine[0].clone();
    chaine.push(sceau);
    echoue(&chaine, CORPS, Failure::Duplicate);
}

#[test]
fn une_instance_manquante_fait_echouer() {
    // Le second ensemble, renuméroté 3 : l'instance 2 manque.
    let mut chaine = deux();
    for nom in [
        "ARC-Seal",
        "ARC-Message-Signature",
        "ARC-Authentication-Results",
    ] {
        retoucher(&mut chaine, nom, 0, " i=2;", " i=3;");
    }
    echoue(&chaine, CORPS, Failure::Incomplete);
    // Un champ retiré.
    let mut chaine = une();
    chaine.remove(1);
    echoue(&chaine, CORPS, Failure::Incomplete);
}

#[test]
fn un_cv_qui_ne_suit_pas_l_ordre_fait_echouer() {
    let mut chaine = une();
    retoucher(&mut chaine, "ARC-Seal", 0, "cv=none", "cv=pass");
    echoue(&chaine, CORPS, Failure::BadChainValue);
    let mut chaine = deux();
    retoucher(&mut chaine, "ARC-Seal", 0, "cv=pass", "cv=none");
    echoue(&chaine, CORPS, Failure::BadChainValue);
}

/// **UN SCELLEUR QUI A DIT `cv=fail`** : on s'arrête, et on garde son nom.
#[test]
fn un_dernier_sceau_en_fail_fait_echouer_sans_rien_verifier() {
    let chaine = sceller(
        &une(),
        CORPS,
        &Scelleur {
            cv: "fail",
            ..second()
        },
    );
    let verdict = verifier(&chaine, CORPS, &[]);
    assert_eq!(verdict.validation, Validation::Fail);
    assert_eq!(verdict.echec, Some(Failure::SealedFail));
    assert_eq!(verdict.scelleur, "relais.example.net");
    assert_eq!(verdict.instances, 2);
    assert_eq!(Validation::Fail.name(), "fail");
}

/// Un `cv=fail` PLUS BAS que le dernier sceau est une faute de structure.
#[test]
fn un_cv_fail_au_milieu_fait_echouer() {
    let mut chaine = deux();
    retoucher(&mut chaine, "ARC-Seal", 1, "cv=none", "cv=fail");
    echoue(&chaine, CORPS, Failure::BadChainValue);
}

#[test]
fn un_champ_illisible_fait_echouer_toute_la_chaine() {
    for (nom, avant, apres, echec) in [
        ("ARC-Seal", "; b=", "; h=from; b=", Failure::SealHasHeaders),
        (
            "ARC-Message-Signature",
            "h=from:",
            "h=",
            Failure::BadHeaderList,
        ),
        (
            "ARC-Authentication-Results",
            "; liste",
            " liste",
            Failure::Malformed,
        ),
        (
            "ARC-Message-Signature",
            "a=ed25519-sha256",
            "a=rsa-sha1",
            Failure::Malformed,
        ),
    ] {
        let mut chaine = une();
        retoucher(&mut chaine, nom, 0, avant, apres);
        echoue(&chaine, CORPS, echec);
    }
}

// ── LA CRYPTOGRAPHIE (ÉTAPES 4 ET 6) ────────────────────────────────────────

#[test]
fn un_corps_change_apres_le_dernier_sceau_fait_echouer() {
    echoue(&une(), b"Autre chose.\r\n", Failure::BodyHash);
}

#[test]
fn un_corps_plus_court_que_l_annonce_fait_echouer() {
    let mut chaine = une();
    retoucher(
        &mut chaine,
        "ARC-Message-Signature",
        0,
        "; bh=",
        "; l=99999; bh=",
    );
    echoue(&chaine, CORPS, Failure::BodyHash);
}

#[test]
fn un_en_tete_change_apres_le_dernier_sceau_fait_echouer() {
    let mut chaine = une();
    retoucher(&mut chaine, "Subject", 0, "Ordre", "Désordre");
    echoue(&chaine, CORPS, Failure::MessageSignature);
}

/// Sans `c=`, l'AMS se lit en `simple/simple` : la signature, posée en
/// `relaxed`, ne vérifie plus — le corps, lui, se condense ici pareil.
#[test]
fn une_ams_sans_c_se_lit_en_simple() {
    let mut chaine = une();
    retoucher(
        &mut chaine,
        "ARC-Message-Signature",
        0,
        " c=relaxed/relaxed;",
        "",
    );
    echoue(&chaine, CORPS, Failure::MessageSignature);
}

/// **UN SCEAU CASSÉ** : l'AAR de la première instance est retouché après le
/// second sceau, qui le couvre.
#[test]
fn un_aar_retouche_casse_le_sceau() {
    let mut chaine = deux();
    retoucher(
        &mut chaine,
        "ARC-Authentication-Results",
        1,
        "dmarc=pass",
        "dmarc=fail",
    );
    echoue(&chaine, CORPS, Failure::Seal);
    // Et l'AMS d'une instance plus basse, que seuls les sceaux couvrent.
    let mut chaine = deux();
    retoucher(&mut chaine, "ARC-Message-Signature", 1, "t=", "t=1");
    echoue(&chaine, CORPS, Failure::Seal);
}

#[test]
fn un_b_illisible_fait_echouer() {
    let mut chaine = une();
    retoucher(&mut chaine, "ARC-Message-Signature", 0, "; b=", "; b=!!");
    echoue(&chaine, CORPS, Failure::Malformed);
    let mut chaine = une();
    retoucher(&mut chaine, "ARC-Message-Signature", 0, "; bh=", "; bh=!!");
    echoue(&chaine, CORPS, Failure::Malformed);
}

// ── LES CLÉS ────────────────────────────────────────────────────────────────

fn avec(dns: Vec<Entree>, champs: &[Champ]) -> crate::essais::Verdict {
    verifier(champs, CORPS, &dns)
}

#[test]
fn une_cle_absente_ou_illisible_fait_echouer() {
    for reponse in [
        Reponse::Absent,
        Reponse::Textes(std::vec![b"pas une clef".to_vec()]),
        // Une clé RSA pour une signature Ed25519.
        Reponse::Textes(std::vec![b"v=DKIM1; k=rsa; p=AAAA".to_vec()]),
        // Ed25519, mais pas trente-deux octets.
        Reponse::Textes(std::vec![b"v=DKIM1; k=ed25519; p=AAAA".to_vec()]),
    ] {
        let verdict = avec(
            std::vec![Entree {
                selecteur: "s1",
                domaine: "liste.example.org",
                reponse,
            }],
            &une(),
        );
        assert_eq!(verdict.validation, Validation::Fail, "{verdict:?}");
        assert_eq!(verdict.echec, Some(Failure::KeyUnusable));
    }
}

/// Une clé RSA de 512 bits se lit, mais ne se croit pas.
#[test]
fn une_cle_rsa_trop_petite_fait_echouer() {
    let chaine = sceller(
        &message(),
        CORPS,
        &Scelleur {
            graine: 0,
            ..Scelleur::premier("liste.example.org")
        },
    );
    let verdict = avec(
        std::vec![Entree {
            selecteur: "s1",
            domaine: "liste.example.org",
            reponse: Reponse::Textes(std::vec![
                std::format!("v=DKIM1; k=rsa; p={CLE_512_PUBLIQUE}").into_bytes()
            ]),
        }],
        &chaine,
    );
    assert_eq!(verdict.echec, Some(Failure::KeyUnusable), "{verdict:?}");
}

/// La clé d'un autre : l'AMS ne vérifie pas.
#[test]
fn la_cle_d_un_autre_fait_echouer() {
    let verdict = avec(
        std::vec![Entree::publiee("s1", "liste.example.org", 9)],
        &une(),
    );
    assert_eq!(verdict.echec, Some(Failure::MessageSignature));
}

/// L'AMS et le sceau sous deux sélecteurs : seule la clé du sceau est fausse.
#[test]
fn un_sceau_signe_d_une_autre_cle_fait_echouer() {
    let mut chaine = une();
    retoucher(&mut chaine, "ARC-Seal", 0, "s=s1", "s=autre");
    // Le `s=` retouché casse aussi la signature du sceau : c'est elle qu'on
    // vérifie avec une clé qui, de toute façon, n'est pas la sienne.
    let verdict = avec(
        std::vec![
            Entree::publiee("s1", "liste.example.org", 1),
            Entree::publiee("autre", "liste.example.org", 9),
        ],
        &chaine,
    );
    assert_eq!(verdict.echec, Some(Failure::Seal));
}

/// **UNE PANNE DONNE `temperror`**, jamais `fail` — et un nom que l'appelant
/// n'a pas résolu vaut une panne.
#[test]
fn une_panne_donne_temperror() {
    for dns in [
        std::vec![Entree {
            selecteur: "s1",
            domaine: "liste.example.org",
            reponse: Reponse::Panne,
        }],
        std::vec![],
    ] {
        let verdict = avec(dns, &une());
        assert_eq!(verdict.validation, Validation::TempError, "{verdict:?}");
        assert_eq!(verdict.echec, None);
        assert_eq!(verdict.scelleur, "liste.example.org");
    }
    assert_eq!(Validation::TempError.name(), "temperror");
}

/// **UN ÉCHEC L'EMPORTE SUR UNE PANNE** : le second sceau en panne, le
/// premier faux.
#[test]
fn un_echec_l_emporte_sur_une_panne() {
    let mut chaine = deux();
    retoucher(
        &mut chaine,
        "ARC-Authentication-Results",
        1,
        "dmarc=pass",
        "dmarc=fail",
    );
    let verdict = avec(
        std::vec![
            Entree::publiee("s1", "liste.example.org", 1),
            Entree {
                selecteur: "s2",
                domaine: "relais.example.net",
                reponse: Reponse::Panne,
            },
        ],
        &chaine,
    );
    assert_eq!(verdict.validation, Validation::Fail, "{verdict:?}");
    assert_eq!(verdict.echec, Some(Failure::Seal));
}

/// **L'AMPLIFICATION** : neuf scelleurs distincts, rien n'est demandé.
#[test]
fn plus_de_huit_cles_distinctes_font_echouer_sans_resoudre() {
    const DOMAINES: [&str; 9] = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "h.example",
        "i.example",
    ];
    let mut chaine = message();
    for (rang, domaine) in DOMAINES.iter().enumerate() {
        chaine = sceller(
            &chaine,
            CORPS,
            &Scelleur {
                domaine,
                cv: if rang == 0 { "none" } else { "pass" },
                ..Scelleur::premier(domaine)
            },
        );
    }
    let vue = vue(&chaine);
    let Reading::Chain(lue) = read(&vue) else {
        panic!("structure valable");
    };
    let issue = lue.keys().expect_err("trop de clés");
    assert_eq!(issue.failure, Some(Failure::TooManyKeys));
    assert_eq!(issue.sealer, b"i.example");
    assert_eq!(KEYS_MAX, 8);
    // Et sans qu'aucune clé ne soit demandée : le faux DNS est vide.
    assert_eq!(
        verifier(&chaine, CORPS, &[]).echec,
        Some(Failure::TooManyKeys)
    );
}

/// Les clés se demandent une fois chacune, l'AMS d'abord.
#[test]
fn les_cles_se_demandent_sans_doublon() {
    let chaine = deux();
    let vue = vue(&chaine);
    let Reading::Chain(lue) = read(&vue) else {
        panic!("structure valable");
    };
    assert_eq!(lue.instances(), 2);
    assert_eq!(lue.sealer(), b"relais.example.net");
    assert_eq!(
        lue.keys().expect("deux clés"),
        [
            KeyName {
                selector: b"s2",
                domain: b"relais.example.net",
            },
            KeyName {
                selector: b"s1",
                domain: b"liste.example.org",
            },
        ]
    );
    assert_eq!(
        lue.body_canonicalization(),
        (ams_dkim::Canon::Relaxed, None)
    );
}

#[test]
fn les_types_se_copient_et_se_deboguent() {
    let issue = Outcome::NONE;
    let copie = issue;
    assert_eq!(std::format!("{copie:?}"), std::format!("{issue:?}"));
    let cle = Key {
        name: KeyName {
            selector: b"s",
            domain: b"d",
        },
        answer: Answer::Absent,
    };
    assert_eq!(cle, cle.clone());
    assert!(std::format!("{cle:?}").contains("Absent"));
    let chaine = une();
    let vue = vue(&chaine);
    let lue = read(&vue);
    assert!(std::format!("{:?}", lue.clone()).contains("Chain"));
    assert!(std::format!("{:?}", read(&[])).contains("Absent"));
}
