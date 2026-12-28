//! Ce qu'un `ARC-Authentication-Results` affirme (RFC 8617 §4.1.1, dont la
//! charge suit la grammaire de RFC 8601 §2.2).
//!
//! # ON NE LIT QUE CE QUI SERT À LA DÉCISION
//!
//! Un lecteur complet de RFC 8601 n'achèterait rien : la seule question posée
//! ici est « ce scelleur dit-il que le `From:` était authentifié à son
//! entrée ? ». Deux réponses valent oui, et deux seulement :
//!
//! - `dmarc=pass` avec `header.from` égal au domaine du `From:` ;
//! - `dkim=pass` avec un `header.d` (ou le domaine d'un `header.i`) **aligné**
//!   sur lui, selon la règle que l'appelant donne.
//!
//! `spf=pass` n'en fait pas partie : l'identité SPF est celle de l'enveloppe,
//! et son alignement ne se lit pas dans l'AAR avec certitude.

use alloc::vec::Vec;

/// Retire les commentaires — remplacés par un blanc — et rend le reste.
///
/// Les commentaires s'emboîtent, la contre-oblique échappe dans un
/// commentaire comme dans une chaîne, et une parenthèse DANS une chaîne n'en
/// ouvre aucun (RFC 5322 §3.2.2 et §3.2.4).
fn sans_commentaires(valeur: &[u8]) -> Vec<u8> {
    let mut sortie = Vec::with_capacity(valeur.len());
    let mut profondeur = 0_usize;
    let mut chaine = false;
    let mut echappe = false;
    for &octet in valeur {
        if echappe {
            echappe = false;
            if profondeur == 0 {
                sortie.push(octet);
            }
            continue;
        }
        match (octet, chaine, profondeur) {
            (b'\\', _, _) => {
                echappe = true;
                if profondeur == 0 {
                    sortie.push(octet);
                }
            }
            (b'"', _, 0) => {
                chaine = !chaine;
                sortie.push(octet);
            }
            (b'(', false, _) => profondeur = profondeur.saturating_add(1),
            (b')', false, 1..) => {
                profondeur = profondeur.saturating_sub(1);
                if profondeur == 0 {
                    sortie.push(b' ');
                }
            }
            (_, _, 0) => sortie.push(octet),
            _ => {}
        }
    }
    sortie
}

/// Coupe `valeur` sur `separe`, hors des chaînes entre guillemets.
fn couper(valeur: &[u8], separe: impl Fn(u8) -> bool) -> Vec<&[u8]> {
    let mut morceaux = Vec::new();
    let mut debut = 0_usize;
    let mut chaine = false;
    let mut echappe = false;
    for (rang, &octet) in valeur.iter().enumerate() {
        if echappe {
            echappe = false;
        } else if octet == b'\\' {
            echappe = true;
        } else if octet == b'"' {
            chaine = !chaine;
        } else if !chaine && separe(octet) {
            morceaux.push(&valeur[debut..rang]);
            debut = rang.saturating_add(1);
        }
    }
    morceaux.push(&valeur[debut..]);
    morceaux
}

/// Recolle `a = b` en `a=b` : RFC 8601 admet des blancs autour du signe égal.
fn recoller(valeur: &[u8]) -> Vec<u8> {
    let mut sortie: Vec<u8> = Vec::with_capacity(valeur.len());
    let mut apres_egal = false;
    for &octet in valeur {
        let blanc = matches!(octet, b' ' | b'\t' | b'\r' | b'\n');
        if blanc && apres_egal {
            continue;
        }
        if octet == b'=' {
            while sortie
                .last()
                .is_some_and(|dernier| matches!(dernier, b' ' | b'\t' | b'\r' | b'\n'))
            {
                sortie.pop();
            }
        }
        apres_egal = octet == b'=';
        sortie.push(octet);
    }
    sortie
}

/// Une valeur de propriété, guillemets ôtés.
fn nue(valeur: &[u8]) -> &[u8] {
    valeur
        .strip_prefix(b"\"")
        .and_then(|reste| reste.strip_suffix(b"\""))
        .unwrap_or(valeur)
}

/// Deux domaines égaux, sans casse ni point final.
pub(crate) fn same_domain(un: &[u8], autre: &[u8]) -> bool {
    let un = un.strip_suffix(b".").unwrap_or(un);
    let autre = autre.strip_suffix(b".").unwrap_or(autre);
    !un.is_empty() && un.eq_ignore_ascii_case(autre)
}

/// Le scelleur dit-il le `From:` authentifié à son entrée ?
///
/// `results` est la charge de l'AAR, après `i=N;` ; `from` le domaine du
/// `From:` ; `aligned(d, from)` dit si une signature `d=` s'aligne sur lui
/// (RFC 7489 §3.1.1) — c'est à l'appelant, qui connaît le mode `adkim` publié
/// et la liste des suffixes publics, d'en décider.
pub fn passes_for(results: &[u8], from: &[u8], aligned: impl Fn(&[u8], &[u8]) -> bool) -> bool {
    let propre = recoller(&sans_commentaires(results));
    // Le premier morceau est l'`authserv-id` du scelleur : il ne dit rien du
    // message.
    couper(&propre, |octet| octet == b';')
        .into_iter()
        .skip(1)
        .any(|resultat| {
            let jetons: Vec<&[u8]> = couper(resultat, |octet| {
                matches!(octet, b' ' | b'\t' | b'\r' | b'\n')
            })
            .into_iter()
            .filter(|jeton| !jeton.is_empty())
            .collect();
            let Some((methode, proprietes)) = jetons.split_first() else {
                return false;
            };
            let (nom, mot) = couper_egal(methode);
            // `dkim/1=pass` : la version de la méthode ne change rien ici.
            let nom = nom.split(|octet| *octet == b'/').next().unwrap_or(nom);
            if !mot.eq_ignore_ascii_case(b"pass") {
                return false;
            }
            proprietes.iter().any(|propriete| {
                let (cle, valeur) = couper_egal(propriete);
                let valeur = nue(valeur);
                match (
                    nom.to_ascii_lowercase().as_slice(),
                    cle.to_ascii_lowercase().as_slice(),
                ) {
                    (b"dmarc", b"header.from") => same_domain(valeur, from),
                    (b"dkim", b"header.d") => aligned(valeur, from),
                    (b"dkim", b"header.i") => {
                        let domaine = valeur
                            .rsplit(|octet| *octet == b'@')
                            .next()
                            .unwrap_or(valeur);
                        aligned(domaine, from)
                    }
                    _ => false,
                }
            })
        })
}

/// `cle=valeur`, ou `(jeton, rien)` sans signe égal.
fn couper_egal(jeton: &[u8]) -> (&[u8], &[u8]) {
    match jeton.iter().position(|octet| *octet == b'=') {
        Some(rang) => (&jeton[..rang], &jeton[rang.saturating_add(1)..]),
        None => (jeton, &[]),
    }
}

#[cfg(test)]
mod tests;
