//! **LE DÉCODAGE DES MOTS ENCODÉS EST LINÉAIRE** (0.2.78).
//!
//! Revue de sécurité du 2026-12-17, défaut M6 : chaque `=?` relançait la
//! recherche de `?=` jusqu'au bout de la valeur. `=?a?B?x` répété sur 256 Kio
//! coûtait près de trois secondes par lecture.
//!
//! **ON COMPTE, ON NE CHRONOMÈTRE PAS.** Un chronomètre dirait la charge de la
//! machine de CI ; le compte des octets lus, lui, ne dépend que du code. Un coût
//! linéaire se voit en doublant l'entrée : le compte double, à quelques octets
//! près. Un coût quadratique le quadruplerait.

use super::{decode_encoded_words, decoded_max, decoder_les_mots};

/// Combien d'octets le décodage lit pour `motif` répété jusqu'à `taille`.
fn lus(motif: &[u8], taille: usize) -> usize {
    let mut entree = std::vec::Vec::with_capacity(taille);
    while entree.len().saturating_add(motif.len()) <= taille {
        entree.extend_from_slice(motif);
    }
    let mut sortie = std::vec![0_u8; decoded_max(entree.len())];
    let mut examines = 0_usize;
    decoder_les_mots(&entree, &mut sortie, &mut examines).expect("la borne majore");
    examines
}

/// Doubler l'entrée ne fait que doubler le travail — et il reste sous une
/// petite constante fois la taille.
fn lineaire(motif: &[u8]) {
    for taille in [16 * 1024, 64 * 1024, 128 * 1024] {
        let simple = lus(motif, taille);
        let double = lus(motif, taille.saturating_mul(2));
        assert!(
            simple <= taille.saturating_mul(5),
            "{:?} : {simple} octets lus pour {taille}",
            std::string::String::from_utf8_lossy(motif)
        );
        assert!(
            double
                <= simple
                    .saturating_mul(2)
                    .saturating_add(motif.len().saturating_mul(8)),
            "{:?} : {simple} lus pour {taille}, {double} pour le double",
            std::string::String::from_utf8_lossy(motif)
        );
    }
}

/// **L'ENTRÉE DE LA REVUE** : `=?a?B?x` répété, sans aucun `?=`.
#[test]
fn le_mot_jamais_ferme_de_la_revue_coute_lineairement() {
    lineaire(b"=?a?B?x");
}

/// Ses variantes : un texte long, un `Q`, un jeu sans fin, des ouvertures
/// seules, des `?` qui ne ferment rien, et la borne du champ (256 Kio).
#[test]
fn les_variantes_coutent_lineairement() {
    lineaire(b"=?utf-8?Q?xxxxxxxxxxxxxxxxxxxxxxxx");
    lineaire(b"=?a?Q?");
    lineaire(b"=?");
    lineaire(b"=?a");
    lineaire(b"=?a?B?x?y?z");
    lineaire(b"=?a*b?B?x=?");
    // Des mots VALIDES : le compte reste linéaire aussi.
    lineaire(b"=?utf-8?Q?la_facture?= ");
    lineaire(b"=?utf-8?B?ZmFjdHVyZQ==?=");
    let borne = lus(b"=?a?B?x", 256 * 1024);
    assert!(borne <= 5 * 256 * 1024, "{borne} octets lus à la borne");
}

/// **SUR UNE ENTRÉE VALIDE, RIEN NE CHANGE** : le premier `?` du texte d'un mot
/// valide est celui de `?=`.
#[test]
fn les_mots_valides_se_lisent_comme_avant() {
    let mut sortie = [0_u8; 256];
    let sujet = b"=?utf-8?Q?Facture_n=C2=B0_12?= =?utf-8?B?cG91ciBsJ8OpcXVpcGU=?= -- =?iso-8859-1?Q?=E9ch=E9ance?=";
    let ecrits = decode_encoded_words(sujet, &mut sortie).expect("tient");
    assert_eq!(
        core::str::from_utf8(&sortie[..ecrits]),
        Ok("Facture n° 12pour l'équipe -- échéance")
    );
}

/// **LE SEUL CHANGEMENT, SUR UNE ENTRÉE INVALIDE** : un texte qui porte un `?`
/// nu n'est plus un mot encodé (§2 de RFC 2047 l'interdit), et se rend tel
/// quel (§6.3). Jusqu'à 0.2.77, `=?utf-8?Q?a?b?=` se décodait en `a?b`.
#[test]
fn un_point_d_interrogation_nu_dans_le_texte_n_est_plus_un_mot() {
    let mut sortie = [0_u8; 64];
    for brut in [&b"=?utf-8?Q?a?b?="[..], b"=?utf-8?B?Y?Q=?="] {
        let ecrits = decode_encoded_words(brut, &mut sortie).expect("tient");
        assert_eq!(&sortie[..ecrits], brut);
    }
    // Un mot valide qui SUIT un tel texte se décode toujours.
    let ecrits = decode_encoded_words(b"=?a?Q?x?y =?utf-8?Q?z?=", &mut sortie).expect("tient");
    assert_eq!(&sortie[..ecrits], b"=?a?Q?x?y z");
}
