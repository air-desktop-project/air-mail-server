//! La lecture de chaque champ, une règle à la fois.

use super::{ChainValue, Kind, MessageSignature, Seal, instance_of, results_prefix};
use crate::Failure;

#[test]
fn les_genres_se_reconnaissent_sans_casse() {
    assert_eq!(Kind::of(b"arc-seal"), Some(Kind::Seal));
    assert_eq!(Kind::of(b"ARC-MESSAGE-SIGNATURE"), Some(Kind::Message));
    assert_eq!(Kind::of(b"Arc-Authentication-Results"), Some(Kind::Results));
    assert_eq!(Kind::of(b"DKIM-Signature"), None);
    assert_eq!(
        [Kind::Results, Kind::Message, Kind::Seal].map(Kind::rank),
        [0, 1, 2]
    );
    let genre = Kind::Seal;
    assert_eq!(std::format!("{:?}", genre.clone()), "Seal");
}

#[test]
fn l_instance_se_lit_de_1_a_50() {
    for (valeur, attendu) in [
        (&b" i=1; cv=none"[..], Ok(1)),
        (b"i=50", Ok(50)),
        (b"i=07", Ok(7)),
        (b"i=0", Err(Failure::Malformed)),
        (b"i=51", Err(Failure::Malformed)),
        (b"i=100", Err(Failure::Malformed)),
        (b"i=1a", Err(Failure::Malformed)),
        (b"i=", Err(Failure::Malformed)),
        (b"cv=none", Err(Failure::Malformed)),
        (b"i=1; i=2", Err(Failure::Malformed)),
        (b"i=1;;x", Err(Failure::Malformed)),
    ] {
        assert_eq!(instance_of(Kind::Seal, valeur), attendu, "{valeur:?}");
    }
    assert_eq!(instance_of(Kind::Results, b" i=3; mx.example; none"), Ok(3));
    assert_eq!(
        instance_of(Kind::Results, b" i=3 mx.example; none"),
        Err(Failure::Malformed)
    );
    assert_eq!(instance_of(Kind::Results, b" i=3"), Err(Failure::Malformed));
}

#[test]
fn l_aar_se_coupe_au_premier_point_virgule() {
    assert_eq!(
        results_prefix(b" i=1; mx.example; spf=pass"),
        Ok((&b" i=1"[..], &b" mx.example; spf=pass"[..]))
    );
    assert_eq!(results_prefix(b"i=1"), Err(Failure::Malformed));
}

const AMS: &[u8] = b" i=1; a=ed25519-sha256; c=relaxed/simple; d=liste.example.org; \
    s=s1; t=1; h=From:To; l=12; bh=AAAA; b=BBBB";

#[test]
fn une_ams_complete_se_lit() {
    let lue = MessageSignature::parse(AMS).expect("lisible");
    assert_eq!(lue.domain, b"liste.example.org");
    assert_eq!(lue.selector, b"s1");
    assert_eq!(lue.headers, b"From:To");
    assert_eq!(lue.length, Some(12));
    assert_eq!(lue.signature, b"BBBB");
    assert_eq!(lue.body_hash, b"AAAA");
    assert_eq!(lue.algorithm, ams_dkim::Algorithm::Ed25519Sha256);
    assert_eq!(lue.canonicalization.body, ams_dkim::Canon::Simple);
    assert!(std::format!("{:?}", lue.clone()).contains("domain"));
}

#[test]
fn une_ams_fautive_est_refusee() {
    for (avant, apres, echec) in [
        ("h=From:To", "h=To", Failure::BadHeaderList),
        ("h=From:To", "h=From:ARC-Seal", Failure::BadHeaderList),
        (
            "h=From:To",
            "h=From:authentication-results",
            Failure::BadHeaderList,
        ),
        ("h=From:To; ", "", Failure::Malformed),
        ("d=liste.example.org", "d=", Failure::Malformed),
        ("a=ed25519-sha256", "a=rsa-sha1", Failure::Malformed),
        ("c=relaxed/simple", "c=bizarre", Failure::Malformed),
        ("l=12", "l=douze", Failure::Malformed),
        ("l=12", "l=", Failure::Malformed),
        ("l=12", "l=99999999999999999999999", Failure::Malformed),
        ("s=s1", "s=s1; s=s2", Failure::Malformed),
        ("t=1", "t", Failure::Malformed),
        ("a=ed25519-sha256; ", "", Failure::Malformed),
        ("s=s1; ", "", Failure::Malformed),
        ("bh=AAAA; ", "", Failure::Malformed),
        ("; b=BBBB", "", Failure::Malformed),
    ] {
        let texte = std::str::from_utf8(AMS)
            .expect("ASCII")
            .replacen(avant, apres, 1);
        assert_eq!(
            MessageSignature::parse(texte.as_bytes()),
            Err(echec),
            "{texte}"
        );
    }
}

const AS: &[u8] = b" i=2; a=rsa-sha256; cv=Pass; d=relais.example.net; s=s2; t=2; b=CCCC";

#[test]
fn un_sceau_se_lit_et_son_cv_aussi() {
    let lu = Seal::parse(AS).expect("lisible");
    assert_eq!(lu.chain, ChainValue::Pass);
    assert_eq!(lu.domain, b"relais.example.net");
    assert_eq!(lu.selector, b"s2");
    assert_eq!(lu.signature, b"CCCC");
    assert_eq!(lu.algorithm, ams_dkim::Algorithm::RsaSha256);
    assert!(std::format!("{:?}", lu.clone()).contains("Pass"));
    for (cv, attendu) in [("none", ChainValue::None), ("FAIL", ChainValue::Fail)] {
        let texte = std::str::from_utf8(AS).expect("ASCII").replacen(
            "cv=Pass",
            &std::format!("cv={cv}"),
            1,
        );
        assert_eq!(
            Seal::parse(texte.as_bytes()).map(|lu| lu.chain),
            Ok(attendu)
        );
    }
}

#[test]
fn un_sceau_fautif_est_refuse() {
    for (avant, apres, echec) in [
        ("cv=Pass", "cv=peut-etre", Failure::Malformed),
        ("cv=Pass; ", "", Failure::Malformed),
        ("; b=", "; h=from; b=", Failure::SealHasHeaders),
        ("a=rsa-sha256", "a=", Failure::Malformed),
        ("a=rsa-sha256", "a=rsa-sha1", Failure::Malformed),
        ("d=relais.example.net; ", "", Failure::Malformed),
        ("s=s2; ", "", Failure::Malformed),
        ("; b=CCCC", "", Failure::Malformed),
        ("d=relais.example.net", "d=a; d=b", Failure::Malformed),
    ] {
        let texte = std::str::from_utf8(AS)
            .expect("ASCII")
            .replacen(avant, apres, 1);
        assert_eq!(Seal::parse(texte.as_bytes()), Err(echec), "{texte}");
    }
}
