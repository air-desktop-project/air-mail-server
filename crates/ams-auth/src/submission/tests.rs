// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::string::String;
use std::vec::Vec;

use ams_mime::AuthorFault;

use super::{Gate, HEADER_MAX, Pass, Refusal, Step};

/// `jean` écrit au nom de `jean@d.test`, et de personne d'autre. Un compte sans
/// nom aussi : c'est à la porte de le refuser.
///
/// **LA SEULE RÈGLE DE CES ESSAIS** : `admit` et `conclude` sont génériques, et la
/// couverture se compte par règle.
fn en_son_nom(compte: &str, auteur: &[u8]) -> bool {
    matches!(compte, "jean" | "") && auteur == b"jean@d.test"
}

/// Tout ce que ce passage laisse écrire de ces morceaux, ou son refus.
fn passer(mut porte: Gate, morceaux: &[&[u8]]) -> Result<Vec<u8>, Refusal> {
    let mut ecrit = Vec::new();
    for morceau in morceaux {
        match porte.admit(morceau, en_son_nom)? {
            Step::Waiting => assert!(porte.pass().is_none()),
            Step::Opened { pass, header, body } => {
                assert_eq!(porte.pass(), Some(pass));
                assert!(pass.is_submission());
                ecrit.extend_from_slice(&header);
                ecrit.extend_from_slice(body);
            }
            Step::Through { pass, octets } => {
                assert_eq!(porte.pass(), Some(pass));
                ecrit.extend_from_slice(octets);
            }
        }
    }
    if let Some((pass, entete)) = porte.conclude(en_son_nom)? {
        assert_eq!(porte.pass(), Some(pass));
        ecrit.extend_from_slice(&entete);
    }
    Ok(ecrit)
}

fn jean() -> Gate {
    Gate::submission(String::from("jean"))
}

const BON: &[u8] = b"From: jean@d.test\r\nSubject: a\r\n\r\ncorps\r\n\r\nfin\r\n";

#[test]
fn un_message_en_regle_passe_tel_quel() {
    assert_eq!(passer(jean(), &[BON]).as_deref(), Ok(BON));
}

/// **LE TRANSIT NE CHANGE PAS UN OCTET**, quelle que soit la forme du message.
#[test]
fn le_transit_passe_octet_pour_octet() {
    let messages: [&[u8]; 5] = [
        BON,
        b"From: a@x.test\r\nSubject: sans ligne vide\r\n",
        b"From: a@x.test\r\nFrom: b@y.test\r\n\r\ncorps\r\n",
        b"pas un en-tete",
        b"",
    ];
    for message in messages {
        assert_eq!(passer(Gate::transit(), &[message]).as_deref(), Ok(message));
    }
    let long = std::vec![b'x'; HEADER_MAX * 2];
    assert_eq!(passer(Gate::transit(), &[&long]), Ok(long.clone()));
    assert_eq!(
        Gate::transit().pass(),
        Some(Pass { soumission: false }),
        "et son droit d'écrire n'est pas celui d'émettre"
    );
    assert!(!Gate::transit().is_submission());
}

/// **SANS LIGNE VIDE, ON L'AJOUTE ET L'ON CONTRÔLE** — dans cet ordre.
#[test]
fn la_ligne_vide_manquante_s_ajoute_puis_se_controle() {
    assert_eq!(
        passer(jean(), &[b"From: jean@d.test\r\n"]).as_deref(),
        Ok(&b"From: jean@d.test\r\n\r\n"[..])
    );
    assert_eq!(
        passer(jean(), &[b"From: jean@d.test"]).as_deref(),
        Ok(&b"From: jean@d.test\r\n\r\n"[..])
    );
    assert_eq!(
        passer(jean(), &[b"From: marie@d.test\r\n"]),
        Err(Refusal::NotEntitled)
    );
    assert_eq!(
        passer(jean(), &[b"From: jean@d.test\r"]),
        Err(Refusal::Unreadable),
        "un CR isolé ne se complète pas"
    );
}

#[test]
fn un_auteur_et_un_seul() {
    let refus = |message: &[u8]| passer(jean(), &[message]).expect_err("refusé");
    assert_eq!(refus(b""), Refusal::Author(AuthorFault::Missing));
    assert_eq!(
        refus(b"Sender: jean@d.test\r\nResent-From: jean@d.test\r\n\r\n"),
        Refusal::Author(AuthorFault::Missing),
        "`Sender:` et `Resent-From:` ne tiennent pas lieu de `From:`"
    );
    assert_eq!(
        refus(b"From: jean@d.test\r\nfrom: jean@d.test\r\n\r\n"),
        Refusal::Author(AuthorFault::Repeated),
        "deux champs, même identiques"
    );
    assert_eq!(
        refus(b"From: jean@d.test, marie@d.test\r\n\r\n"),
        Refusal::Author(AuthorFault::Unreadable)
    );
    assert_eq!(refus(b"From : jean@d.test\r\n\r\n"), Refusal::Unreadable);
    assert_eq!(refus(b"From: marie@d.test\r\n\r\n"), Refusal::NotEntitled);
}

/// Un compte qu'on n'a pas su nommer n'écrit au nom de personne, même si la
/// table disait oui.
#[test]
fn un_compte_sans_nom_est_refuse() {
    let mut porte = Gate::submission(String::new());
    assert!(porte.is_submission());
    assert_eq!(porte.admit(BON, en_son_nom), Err(Refusal::NotEntitled));
}

/// **UNE PORTE NEUVE, OU QUI A REFUSÉ, NE LAISSE RIEN PASSER.**
#[test]
fn le_defaut_et_le_refus_sont_fermes() {
    let mut neuve = Gate::default();
    assert_eq!(neuve.pass(), None);
    assert!(!neuve.is_submission());
    assert_eq!(neuve.admit(BON, en_son_nom), Err(Refusal::Closed));
    assert_eq!(neuve.conclude(en_son_nom), Err(Refusal::Closed));

    let mut porte = jean();
    assert_eq!(
        porte.admit(b"From: marie@d.test\r\n\r\n", en_son_nom),
        Err(Refusal::NotEntitled)
    );
    assert_eq!(porte.pass(), None);
    assert_eq!(porte.admit(BON, en_son_nom), Err(Refusal::Closed));
    assert_eq!(porte.conclude(en_son_nom), Err(Refusal::Closed));
}

/// Un en-tête en règle qui pèse exactement `total` octets, ligne vide comprise.
fn entete_de(total: usize) -> Vec<u8> {
    let mut entete = Vec::from(&b"From: jean@d.test\r\n"[..]);
    while total.saturating_sub(entete.len()) > 1200 {
        entete.extend_from_slice(b"X-Long: ");
        entete.extend_from_slice(&[b'x'; 590]);
        entete.extend_from_slice(b"\r\n");
    }
    let reste = total
        .checked_sub(entete.len().saturating_add("X-A: \r\n\r\n".len()))
        .expect("la place d'un champ");
    let premiere = reste / 2;
    entete.extend_from_slice(b"X-A: ");
    entete.extend(core::iter::repeat_n(b'y', premiere));
    entete.extend_from_slice(b"\r\n ");
    entete.extend(core::iter::repeat_n(
        b'y',
        reste.saturating_sub(premiere).saturating_sub(3),
    ));
    entete.extend_from_slice(b"\r\n\r\n");
    assert_eq!(entete.len(), total);
    entete
}

/// **LA BORNE EST EXACTE, ET LA MÊME QUEL QUE SOIT LE DÉCOUPAGE** : d'un seul
/// tenant, par morceaux, ou sans sa ligne vide.
#[test]
fn la_borne_de_l_en_tete_est_exacte() {
    for (total, attendu) in [
        (HEADER_MAX - 1, true),
        (HEADER_MAX, true),
        (HEADER_MAX + 1, false),
        (HEADER_MAX + 3, false),
        (HEADER_MAX * 2, false),
    ] {
        let entete = entete_de(total);
        let mut entier = entete.clone();
        entier.extend_from_slice(b"corps\r\n");
        let voulu = if attendu {
            Ok(entier.clone())
        } else {
            Err(Refusal::HeaderTooLong)
        };
        assert_eq!(passer(jean(), &[&entier]), voulu, "{total} d'un tenant");
        for taille in [4093, HEADER_MAX - 2, HEADER_MAX + 1] {
            let morceaux: Vec<&[u8]> = entier.chunks(taille).collect();
            assert_eq!(passer(jean(), &morceaux), voulu, "{total} par {taille}");
        }
        let sans = entete.strip_suffix(b"\r\n").expect("une ligne vide");
        assert_eq!(passer(jean(), &[sans]).is_ok(), attendu, "{total} sans");
    }
}

/// Un générateur reproductible : un échec se rejoue.
struct Graine(u64);

impl Graine {
    fn suivant(&mut self, borne: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let borne = u64::try_from(borne).expect("petite");
        usize::try_from(self.0.checked_rem(borne).expect("non nulle")).expect("petit")
    }
}

/// **LE DÉCOUPAGE NE CHANGE NI LE VERDICT, NI UN OCTET**, et rien n'est écrit
/// qui ne désigne un auteur, un seul, que ce compte peut affirmer.
#[test]
fn le_decoupage_ne_change_rien() {
    const BRIQUES: [&[u8]; 12] = [
        b"From: jean@d.test",
        b"From: marie@d.test",
        b"From:\r\n jean@d.test",
        b"From : jean@d.test",
        b"Sender: marie@d.test",
        b"Subject: a",
        b" suite",
        b"texte",
        b"\r\n",
        b"\r\n",
        b"\r\n\r\n",
        b"\r",
    ];
    let mut graine = Graine(0x5EED_0F20_0BAD_F00D);
    let mut admis = 0_u32;
    let mut refuses = 0_u32;
    for _ in 0..20_000 {
        let mut message = Vec::new();
        for _ in 0..graine.suivant(8) {
            message.extend_from_slice(BRIQUES[graine.suivant(BRIQUES.len())]);
        }
        let reference = passer(jean(), &[&message]);

        let mut morceaux: Vec<&[u8]> = Vec::new();
        let mut reste = &message[..];
        while !reste.is_empty() {
            let (tete, queue) = reste.split_at(graine.suivant(reste.len().min(9) + 1));
            morceaux.push(tete);
            reste = queue;
        }
        assert_eq!(passer(jean(), &morceaux), reference, "{message:?}");
        assert_eq!(
            passer(Gate::transit(), &morceaux).as_ref(),
            Ok(&message),
            "le transit"
        );

        let Ok(ecrit) = reference else {
            refuses += 1;
            continue;
        };
        admis += 1;
        let ajoute = ecrit.strip_prefix(&message[..]).expect("rien n'est retiré");
        assert!(matches!(ajoute, b"" | b"\r\n" | b"\r\n\r\n"), "{ajoute:?}");
        let lu = ams_mime::Message::parse(&ecrit, &ams_mime::Limits::DEFAULT).expect("lisible");
        assert_eq!(ams_mime::submission_author(&lu), Ok(&b"jean@d.test"[..]));
    }
    // Sans ces comptes, un tirage où rien ne passe ne prouverait rien.
    assert!(admis > 500, "{admis} admis");
    assert!(refuses > 500, "{refuses} refusés");
}
