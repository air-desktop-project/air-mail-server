//! Ce qui est sensible, et ce qui ne l'est pas.

use super::{FORMULES, MOTS, aplatir, est_sensible};

#[test]
fn les_codes_et_les_alertes_sont_sensibles() {
    for sujet in [
        "Votre code de vérification : 123456",
        "Réinitialisation de votre mot de passe",
        "Your verification code",
        "Security alert: new sign-in from Firefox",
        "Ihr Bestätigungscode",
        "Neue Anmeldung bei Ihrem Konto",
        "Il tuo codice di verifica",
        "Tu código de verificación",
        "Nouvelle connexion à votre compte",
        "Code d\u{2019}accès temporaire",
        "Your OTP is 4242",
        "2FA enabled",
        "Ihr neues Gerät",
        "STRASSE zurücksetzen",
    ] {
        assert!(est_sensible(sujet), "{sujet}");
    }
}

#[test]
fn le_courrier_ordinaire_ne_l_est_pas() {
    for sujet in [
        "Compte rendu de la réunion",
        "Re: déjeuner jeudi ?",
        "Shotput results",
        "Facture de décembre",
        "",
    ] {
        assert!(!est_sensible(sujet), "{sujet}");
    }
}

#[test]
fn aplatir_ramene_a_la_base_latine() {
    assert_eq!(aplatir("ÀÉÎÕÜÇÑÝß"), "aeioucnyss");
    assert_eq!(
        aplatir("àáâãäå çèêë ìíîï ñ òóôõö ùúûü ýÿ"),
        "aaaaaa ceee iiii n ooooo uuuu yy"
    );
    assert_eq!(
        aplatir("l\u{2018}a\u{b4}b \u{2010}\u{2011}\u{2013}"),
        "l'a'b ---"
    );
}

#[test]
fn les_listes_sont_deja_a_plat() {
    for formule in FORMULES.iter().chain(MOTS) {
        assert_eq!(aplatir(formule), *formule, "{formule}");
    }
}
