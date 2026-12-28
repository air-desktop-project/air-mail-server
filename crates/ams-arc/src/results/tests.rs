//! Ce qu'un AAR affirme, lu dans toutes les formes que RFC 8601 admet.

use super::{passes_for, same_domain};

/// L'alignement relâché des essais : même domaine, ou sous-domaine.
fn releche(d: &[u8], from: &[u8]) -> bool {
    let d = std::str::from_utf8(d).expect("ASCII").to_ascii_lowercase();
    let from = std::str::from_utf8(from)
        .expect("ASCII")
        .to_ascii_lowercase();
    from == d || from.ends_with(&std::format!(".{d}"))
}

fn dit(charge: &str) -> bool {
    passes_for(charge.as_bytes(), b"marque.com", releche)
}

#[test]
fn dmarc_pass_pour_le_from_suffit() {
    assert!(dit(" mx.example; dmarc=pass header.from=marque.com"));
    assert!(dit(" mx.example; DMARC=Pass header.from=MARQUE.COM."));
    assert!(dit(" mx.example; dmarc=pass header.from=\"marque.com\""));
}

#[test]
fn dkim_pass_aligne_suffit() {
    assert!(dit(
        " mx.example; dkim=pass header.d=marque.com header.s=s1"
    ));
    assert!(passes_for(
        b" mx.example; dkim=pass header.d=marque.com",
        b"lettres.marque.com",
        releche
    ));
    assert!(dit(" mx.example; dkim=pass header.i=@marque.com"));
    assert!(dit(" mx.example; dkim/1=pass header.i=auteur@marque.com"));
}

#[test]
fn rien_d_autre_ne_suffit() {
    for charge in [
        " mx.example; none",
        " mx.example; dmarc=fail header.from=marque.com",
        " mx.example; dmarc=pass header.from=autre.example",
        " mx.example; dkim=pass header.d=autre.example",
        " mx.example; dkim=fail header.d=marque.com",
        " mx.example; spf=pass smtp.mailfrom=marque.com",
        " mx.example; dmarc=pass",
        " mx.example; dmarc=pass reason header.from",
        // L'authserv-id n'est pas un résultat.
        " dmarc=pass header.from=marque.com",
        " mx.example;",
        "",
    ] {
        assert!(!dit(charge), "{charge}");
    }
}

#[test]
fn les_commentaires_et_les_blancs_ne_trompent_pas() {
    assert!(dit(
        " mx.example (le nôtre); dmarc (v1) = pass (p=reject) header.from = marque.com"
    ));
    assert!(dit(
        " mx.example; dkim=pass (a ((emboîté)) \\) b) header.d=marque.com"
    ));
    // Un résultat ENTIER dans un commentaire ne compte pas.
    assert!(!dit(
        " mx.example; spf=pass (dmarc=pass header.from=marque.com)"
    ));
    // Ni dans une chaîne.
    assert!(!dit(
        " mx.example; spf=pass reason=\"; dmarc=pass header.from=marque.com\""
    ));
    // Une parenthèse dans une chaîne n'ouvre rien ; un guillemet échappé n'en ferme pas.
    assert!(dit(
        " mx.example; spf=pass reason=\"(a \\\" b\"; dmarc=pass header.from=marque.com"
    ));
    // Le pli d'un en-tête.
    assert!(dit(
        " mx.example;\r\n\tdmarc=pass\r\n\theader.from=marque.com"
    ));
    // Une contre-oblique hors de tout.
    assert!(!dit(" mx.example; x\\y=pass"));
}

#[test]
fn deux_domaines_se_comparent_sans_casse_ni_point() {
    assert!(same_domain(b"Marque.com.", b"marque.COM"));
    assert!(!same_domain(b"", b""));
    assert!(!same_domain(b".", b""));
    assert!(!same_domain(b"a.marque.com", b"marque.com"));
}
