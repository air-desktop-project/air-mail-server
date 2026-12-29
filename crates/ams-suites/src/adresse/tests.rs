//! Les formes qu'une règle accepte, et celles qu'elle refuse.

use super::{
    ADRESSE_OCTETS_MAX, adresse_valide, domaine, meme_adresse, normaliser, partie_locale, releve_de,
};
use alloc::format;

#[test]
fn une_adresse_ordinaire_passe() {
    assert!(adresse_valide("alice@example.org"));
    assert!(adresse_valide("a.b+tri@mail.example.org"));
    assert!(adresse_valide("o'neil@example.org"));
}

#[test]
fn ce_qui_n_est_pas_un_dot_atom_est_refuse() {
    for mauvaise in [
        "",
        "alice",
        "@example.org",
        "alice@",
        ".alice@example.org",
        "alice.@example.org",
        "al..ice@example.org",
        "al ice@example.org",
        "\"alice\"@example.org",
        "alicé@example.org",
        "alice@localhost",
        "alice@-example.org",
        "alice@example-.org",
        "alice@exa_mple.org",
        "alice@example..org",
        "alice@[192.0.2.1]",
    ] {
        assert!(!adresse_valide(mauvaise), "{mauvaise}");
    }
}

#[test]
fn les_longueurs_sont_bornees() {
    let local = "a".repeat(65);
    assert!(!adresse_valide(&format!("{local}@example.org")));
    let etiquette = "b".repeat(64);
    assert!(!adresse_valide(&format!("a@{etiquette}.org")));
    let long = format!("a@{}.org", "c.".repeat(ADRESSE_OCTETS_MAX / 2));
    assert!(!adresse_valide(&long));
}

#[test]
fn les_parties_se_lisent() {
    assert_eq!(domaine("alice@example.org"), "example.org");
    assert_eq!(domaine("sans-arobase"), "");
    assert_eq!(partie_locale("alice@example.org"), "alice");
    assert_eq!(partie_locale("sans-arobase"), "sans-arobase");
    assert_eq!(normaliser("Alice@Example.ORG"), "alice@example.org");
    assert!(meme_adresse("Alice@Example.org", "alice@example.ORG"));
    assert!(!meme_adresse("alice@example.org", "bob@example.org"));
}

#[test]
fn un_sous_domaine_releve_de_son_parent_et_pas_l_inverse() {
    assert!(releve_de("example.org", "example.org"));
    assert!(releve_de("mail.Example.org", "example.ORG"));
    assert!(!releve_de("badexample.org", "example.org"));
    assert!(!releve_de("example.org", "mail.example.org"));
    assert!(!releve_de("example.org", ""));
    // Une coupure au milieu d'un caractère n'est pas une frontière.
    assert!(!releve_de("é.org", "x.org"));
}
