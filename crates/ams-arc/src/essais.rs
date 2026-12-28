//! Ce que les essais de la crate partagent : des clés, un faux DNS, un
//! message, et de quoi le sceller puis le vérifier.
//!
//! Tout est fabriqué ici : RFC 8617 ne publie aucun vecteur vérifiable — son
//! annexe B donne des en-têtes sans les clés qui les ont signés.

use std::string::String;
use std::vec::Vec;

use ams_dkim::SigningKey;

use crate::{Answer, Failure, Key, KeyName, Reading, SealRequest, Validation, read, seal};

/// Un champ possédé.
pub(crate) type Champ = (Vec<u8>, Vec<u8>);

/// Une clé Ed25519 tirée d'une graine fixe — ou, pour la graine zéro, la clé
/// RSA-2048 des épreuves.
pub(crate) fn cle(graine: u8) -> SigningKey {
    if graine == 0 {
        return cle_rsa();
    }
    SigningKey::ed25519_from_seed(&[graine; 32])
}

/// Une entrée du faux DNS : sélecteur, domaine, et ce qu'il répond.
pub(crate) struct Entree {
    pub(crate) selecteur: &'static str,
    pub(crate) domaine: &'static str,
    pub(crate) reponse: Reponse,
}

/// Ce que le faux DNS répond.
pub(crate) enum Reponse {
    Textes(Vec<Vec<u8>>),
    Absent,
    Panne,
}

impl Entree {
    /// La clé publique d'une graine, publiée sous ce nom.
    pub(crate) fn publiee(selecteur: &'static str, domaine: &'static str, graine: u8) -> Self {
        Self {
            selecteur,
            domaine,
            reponse: Reponse::Textes(std::vec![cle(graine).public_record()]),
        }
    }
}

/// Le message de départ, tel que l'auteur l'a écrit.
pub(crate) fn message() -> Vec<Champ> {
    [
        ("From", " Auteur <auteur@marque.com>"),
        ("To", " liste@liste.example.org"),
        ("Subject", " Ordre du jour"),
        ("Date", " Mon, 28 Dec 2026 10:00:00 +0100"),
        ("Message-ID", " <1@marque.com>"),
    ]
    .into_iter()
    .map(|(nom, valeur)| (nom.as_bytes().to_vec(), valeur.as_bytes().to_vec()))
    .collect()
}

/// Le corps.
pub(crate) const CORPS: &[u8] = b"Bonjour.\r\n";

/// Emprunte les champs.
pub(crate) fn vue(champs: &[Champ]) -> Vec<(&[u8], &[u8])> {
    champs
        .iter()
        .map(|(nom, valeur)| (nom.as_slice(), valeur.as_slice()))
        .collect()
}

/// Un scelleur : son domaine, son sélecteur, sa graine, ce qu'il a constaté.
pub(crate) struct Scelleur {
    pub(crate) domaine: &'static str,
    pub(crate) selecteur: &'static str,
    pub(crate) graine: u8,
    pub(crate) constate: &'static str,
    pub(crate) cv: &'static str,
}

impl Scelleur {
    /// Un scelleur honnête de premier rang.
    pub(crate) fn premier(domaine: &'static str) -> Self {
        Self {
            domaine,
            selecteur: "s1",
            graine: 1,
            constate: "spf=pass smtp.mailfrom=marque.com; dkim=pass header.d=marque.com; dmarc=pass header.from=marque.com",
            cv: "none",
        }
    }
}

/// Scelle et préfixe l'ensemble au message.
pub(crate) fn sceller(champs: &[Champ], corps: &[u8], scelleur: &Scelleur) -> Vec<Champ> {
    let cle = cle(scelleur.graine);
    let ensemble = seal(
        &vue(champs),
        corps,
        &SealRequest {
            key: &cle,
            domain: scelleur.domaine.as_bytes(),
            selector: scelleur.selecteur.as_bytes(),
            authserv_id: scelleur.domaine.as_bytes(),
            results: scelleur.constate.as_bytes(),
            signed_headers: &[b"from", b"to", b"subject", b"date", b"message-id"],
            chain_value: scelleur.cv.as_bytes(),
            timestamp: 1_798_448_400,
        },
    )
    .expect("scellable");
    let mut tout = std::vec![
        (b"ARC-Seal".to_vec(), ensemble.seal),
        (b"ARC-Message-Signature".to_vec(), ensemble.message),
        (b"ARC-Authentication-Results".to_vec(), ensemble.results),
    ];
    tout.extend_from_slice(champs);
    tout
}

/// Ce qu'une vérification a rendu, possédé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) validation: Validation,
    pub(crate) echec: Option<Failure>,
    pub(crate) instances: u8,
    pub(crate) scelleur: String,
    pub(crate) constate: String,
}

/// Lit, résout sur le faux DNS, condense, et vérifie.
pub(crate) fn verifier(champs: &[Champ], corps: &[u8], dns: &[Entree]) -> Verdict {
    let vue = vue(champs);
    let issue = match read(&vue) {
        Reading::Absent => crate::chain::Outcome::NONE,
        Reading::Failed(issue) => issue,
        Reading::Chain(chaine) => match chaine.keys() {
            Err(issue) => issue,
            Ok(noms) => {
                let cles: Vec<Key<'_>> =
                    noms.iter().filter_map(|nom| resoudre(dns, *nom)).collect();
                let mut condensat = chaine.body_hasher();
                condensat.update(corps);
                let (corps, ecrits) = condensat.finish();
                chaine.verify(&vue, &corps, ecrits, &cles)
            }
        },
    };
    Verdict {
        validation: issue.validation,
        echec: issue.failure,
        instances: issue.instances,
        scelleur: String::from_utf8_lossy(issue.sealer).into_owned(),
        constate: String::from_utf8_lossy(issue.results).into_owned(),
    }
}

/// Ce que le faux DNS répond pour ce nom ; `None` s'il ne connaît pas le nom.
fn resoudre<'k>(dns: &'k [Entree], nom: KeyName<'k>) -> Option<Key<'k>> {
    let entree = dns.iter().find(|entree| {
        entree.selecteur.as_bytes() == nom.selector && entree.domaine.as_bytes() == nom.domain
    })?;
    Some(Key {
        name: nom,
        answer: match &entree.reponse {
            Reponse::Textes(textes) => Answer::Records(textes),
            Reponse::Absent => Answer::Absent,
            Reponse::Panne => Answer::TempFail,
        },
    })
}

/// Les clés RSA des épreuves d'`ams-dkim`.
/// La clé privée RSA-2048 des épreuves, au format PKCS#8.
pub(crate) const CLE_PRIVEE: &str = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDHpfVnxq2aHQeLpSEp6X+R\
     CM9WnMA1rKtTsJb4Ozws9B8eCce7bHKzpN6VvbY2K04RwgvcG58rXDOb7oBdTjZBtLEhc6XP\
     BuIzWvr/WfNot3SIautnIEiUCgAATmMz/seHXY+B/lYXJXV8B+h/U5w3n+Oqz88oifXbN6v6\
     cFfZcVEdRZ5P2YGYId7Yto/aZsSR6rfBqI6+UZDU30isc9h66I+UHfIDEGf34VcjWURqYXu7\
     iVUE1z3bV0YzENm8T1c80v2odFFTxEfCER5CM7jJVosbE2WY06ci6Qql2Jz9bLFyOIr3nUgS\
     NWPYQ7M/F343nvhuznt30DxGY5re5T05AgMBAAECggEAPs+hKhGRK4PHjHEawm9iQXR2msa9\
     GAXnbvCHRriIIZJ6Ob6U9ovTeF494vlpGpi8Oo0Eoy6TgJZE7GF4RCKnojthYOdb+oqtXr/Y\
     aL7ZfA//my2cOvkmrGCLCI2g20pkZtuSGzEzz5tq32czh997rephO6uefqAM1/enZSa0FMXp\
     dbGSWZYcdM4zY57EVQLF25M9P9aQtgUaZ0c2V5/Nz5utQuRsWdzwWcmqtkh+n91RYNXcvYL5\
     l3YTMD96M6ZF+hdELyl4DRL4KHcKMqXaN7S9/DFVMQj3LgcLOttv9q0pB//ST2aonUhppKiX\
     vE8zB68jWayWMxN/tJYtW52vAwKBgQD5F13Bq+Fl7vuIzeWk1m1QL4NLDkaeixdME5J9810V\
     YmdWs4nkwc667qAJjDoko8gftuC+n/gf92GFpRfgbpm7O4h+0wQz2Whl/Nqs9o5Ig7QDDcIm\
     BpzhRciXqK6mfR6F6AP6GU/xj0NGB9deIFL/JKfqQ5YEzV1+eZQscWEnNwKBgQDNL4ey+5VZ\
     stBNkHdvrwEGGdGT4n9dGZ8xeXWYfve3c1jKfdzDZQLZH2ezHennaKKeaTm2Gyxq7sjg9m7L\
     4lX6wntBiWNJZ8WYaTncdLlcnElxrEULeAn8UHs5zt/3LsLyTmFopNQjfRECK0GF+OfaYHhW\
     PXK1btx3dk8peMIXDwKBgBzEnxZsFHciV7igFwKnpS5anm4/stZCuCkYJZYYUkrS955i0+0w\
     mQCr6J3RrTFoHQfUpjY94XlHp+K4g35vJ6AhKw2Cr3yRgmYtAtBxFVO4qkSkBSVBJEM8PQOO\
     /sTJtInAlxz+aWY7pohjBXOghhVjlWUP8zaQxViDECLl4VOXAoGAJwqiMWY5dsXVaMzSTQfp\
     k/WZsR/pyBc1+T35KDkQfXGPNYhZVzyDHDkjjCtm9EcumiG/f20QOJCS3GtHjbfVUE9tEH1J\
     zQ/XwzZSciYrlvmN5/k1cgc3LzFJISjB6NCW+2/6jOTAELidYeJFJ27C/wRYIWCz0N31SS3T\
     xjpaA/UCgYBL5PzED2qYJGxVe5QGXKByyZGtE+FOapI57K7k/RtzQjEfCpfplrCNNMM4+URf\
     S7Ofkf+10hN8CYLN9lZ0Rn0/qHl/E4MablkY2PTLnlVigpHM/2Tdd7jU+9M+C+mn82uJI2Cu\
     44CL4CLJIfYDKVlcANMpFUjLdQDnX0ZBBzHpUg==";

/// Une clé publique RSA de 512 bits : trop petite pour être crue.
pub(crate) const CLE_512_PUBLIQUE: &str = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANAViFwl2MYomvNEPAa4mzHqv+XHsXU54pcf7oKH\
     nVVCdblSfQvwtA7amwo8WiacZvf2bPE+lK//pWd7r4PBi6kCAwEAAQ==";

/// Décode un base64 d'épreuve.
pub(crate) fn decode(base64: &str) -> Vec<u8> {
    let mut sortie = std::vec![0_u8; base64.len()];
    let ecrits = ams_dkim::decoder_base64(base64.as_bytes(), &mut sortie).expect("base64 lisible");
    sortie.truncate(ecrits);
    sortie
}

/// La clé RSA-2048 des épreuves.
pub(crate) fn cle_rsa() -> SigningKey {
    SigningKey::rsa_from_pkcs8_der(&decode(CLE_PRIVEE)).expect("clé lisible")
}
