//! La décision : chaque condition, seule, suffit à refuser.

use super::{Override, Refusal, dmarc_override, sealer_is_trusted};
use crate::chain::{Outcome, Validation};

const CONFIANCE: [&str; 3] = ["google.com", "outlook.com", "icloud.com"];

fn chaine(
    validation: Validation,
    sealer: &'static [u8],
    results: &'static [u8],
) -> Outcome<'static> {
    Outcome {
        validation,
        failure: None,
        instances: 1,
        sealer,
        results,
    }
}

fn egal(d: &[u8], from: &[u8]) -> bool {
    d.eq_ignore_ascii_case(from)
}

const DIT_PASS: &[u8] = b" mx.google.com; dmarc=pass header.from=marque.com";

#[test]
fn un_scelleur_de_confiance_qui_dit_pass_rattrape() {
    assert_eq!(
        dmarc_override(
            &chaine(Validation::Pass, b"GOOGLE.com.", DIT_PASS),
            &CONFIANCE,
            b"marque.com",
            egal
        ),
        Override::Granted
    );
}

#[test]
fn chaque_condition_manquante_refuse() {
    for (issue, liste, attendu) in [
        (
            chaine(Validation::Fail, b"google.com", DIT_PASS),
            &CONFIANCE[..],
            Refusal::NotPass,
        ),
        (
            chaine(Validation::None, b"", b""),
            &CONFIANCE[..],
            Refusal::NotPass,
        ),
        (
            chaine(Validation::TempError, b"google.com", DIT_PASS),
            &CONFIANCE[..],
            Refusal::NotPass,
        ),
        (
            chaine(Validation::Pass, b"google.com", DIT_PASS),
            &[][..],
            Refusal::NoTrustedSealers,
        ),
        (
            chaine(Validation::Pass, b"liste.example.org", DIT_PASS),
            &CONFIANCE[..],
            Refusal::UntrustedSealer,
        ),
        (
            chaine(Validation::Pass, b"", DIT_PASS),
            &CONFIANCE[..],
            Refusal::UntrustedSealer,
        ),
        (
            chaine(
                Validation::Pass,
                b"google.com",
                b" mx.google.com; spf=pass smtp.mailfrom=marque.com",
            ),
            &CONFIANCE[..],
            Refusal::NoPassingResult,
        ),
    ] {
        assert_eq!(
            dmarc_override(&issue, liste, b"marque.com", egal),
            Override::Refused(attendu),
            "{issue:?}"
        );
    }
}

/// **LE DOMAINE EXACT** : un sous-domaine du scelleur n'est pas le scelleur.
#[test]
fn un_sous_domaine_n_herite_pas_de_la_confiance() {
    assert!(sealer_is_trusted(b"google.com", &CONFIANCE));
    assert!(!sealer_is_trusted(b"relais.google.com", &CONFIANCE));
    assert!(!sealer_is_trusted(b"google.com.example", &CONFIANCE));
    let refus = Override::Refused(Refusal::UntrustedSealer);
    assert_eq!(
        std::format!("{:?}", refus.clone()),
        "Refused(UntrustedSealer)"
    );
}
