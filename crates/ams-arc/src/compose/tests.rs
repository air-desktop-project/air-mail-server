//! Le composeur : ce qu'il écrit, et ce qu'il refuse de sceller.

use super::{SealRequest, seal};
use crate::Failure;
use crate::essais::{CORPS, Scelleur, cle, message, sceller, vue};

fn demande<'a>(cle: &'a ams_dkim::SigningKey, cv: &'a [u8]) -> SealRequest<'a> {
    SealRequest {
        key: cle,
        domain: b"liste.example.org",
        selector: b"s1",
        authserv_id: b"mx.liste.example.org",
        results: b"dmarc=pass header.from=marque.com",
        signed_headers: &[b"from"],
        chain_value: cv,
        timestamp: 42,
    }
}

#[test]
fn le_premier_ensemble_porte_l_instance_un() {
    let cle = cle(1);
    let ensemble = seal(&vue(&message()), CORPS, &demande(&cle, b"none")).expect("scellable");
    assert_eq!(ensemble.instance, 1);
    assert!(
        ensemble
            .results
            .starts_with(b" i=1; mx.liste.example.org; dmarc=pass")
    );
    let ams = std::str::from_utf8(&ensemble.message).expect("ASCII");
    assert!(ams.starts_with(" i=1; a=ed25519-sha256; c=relaxed/relaxed; d=liste.example.org; s=s1; t=42; h=from; bh="), "{ams}");
    let sceau = std::str::from_utf8(&ensemble.seal).expect("ASCII");
    assert!(
        sceau.starts_with(" i=1; a=ed25519-sha256; cv=none; d=liste.example.org; s=s1; t=42; b="),
        "{sceau}"
    );
    let lignes = std::string::String::from_utf8(ensemble.lines()).expect("ASCII");
    assert!(lignes.starts_with("ARC-Seal: i=1;"), "{lignes}");
    assert!(lignes.contains("\r\nARC-Message-Signature: i=1;"));
    assert!(lignes.ends_with("dmarc=pass header.from=marque.com\r\n"));
    assert_eq!(ensemble.clone(), ensemble);
    assert!(std::format!("{ensemble:?}").contains("instance: 1"));
}

#[test]
fn une_cle_rsa_s_annonce_rsa() {
    let cle = cle(0);
    let ensemble = seal(&vue(&message()), CORPS, &demande(&cle, b"none")).expect("scellable");
    assert!(ensemble.seal.windows(14).any(|f| f == b"a=rsa-sha256; "));
}

#[test]
fn on_ne_scelle_pas_ce_qu_on_ne_sait_pas_lire() {
    let mut champs = message();
    champs.push((b"ARC-Seal".to_vec(), b" i=0".to_vec()));
    let cle = cle(1);
    assert_eq!(
        seal(&vue(&champs), CORPS, &demande(&cle, b"pass")),
        Err(Failure::Malformed)
    );
}

#[test]
fn on_ne_scelle_pas_une_cinquante_et_unieme_fois() {
    let mut chaine = sceller(&message(), CORPS, &Scelleur::premier("liste.example.org"));
    for _ in 1..50 {
        chaine = sceller(
            &chaine,
            CORPS,
            &Scelleur {
                cv: "pass",
                ..Scelleur::premier("liste.example.org")
            },
        );
    }
    let cle = cle(1);
    assert_eq!(
        seal(&vue(&chaine), CORPS, &demande(&cle, b"pass")),
        Err(Failure::TooManySets)
    );
}

/// §5.1.2 : sur une chaîne cassée, le sceau ne couvre que son ensemble — il
/// se lit donc pareil quelle que soit la chaîne d'en dessous.
#[test]
fn un_sceau_en_fail_ne_couvre_que_son_ensemble() {
    let cle = cle(1);
    let une = sceller(&message(), CORPS, &Scelleur::premier("liste.example.org"));
    let mut autre = une.clone();
    autre[2].1.extend_from_slice(b" ; dkim=fail");
    let a = seal(&vue(&une), CORPS, &demande(&cle, b"fail")).expect("scellable");
    let b = seal(&vue(&autre), CORPS, &demande(&cle, b"fail")).expect("scellable");
    assert_eq!(a.seal, b.seal);
    let c = seal(&vue(&une), CORPS, &demande(&cle, b"pass")).expect("scellable");
    let d = seal(&vue(&autre), CORPS, &demande(&cle, b"pass")).expect("scellable");
    assert_ne!(c.seal, d.seal);
}
