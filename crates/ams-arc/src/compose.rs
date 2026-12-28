//! Composer un ensemble ARC (RFC 8617 §5.1).
//!
//! # LE SERVEUR NE L'APPELLE NULLE PART
//!
//! Sceller ce qu'on relaie est la phase 4 de la feuille de route, et elle est
//! hors périmètre : air-mail-server ne réexpédie pas le courrier d'autrui. Ce
//! module existe parce qu'**un vérificateur ne s'éprouve que sur des chaînes**,
//! et que des chaînes ne se fabriquent qu'avec un scelleur. Les essais de
//! cette crate et ceux de la boucle s'en servent ; le jour où le sceau sortant
//! sera décidé, il partira d'ici.
//!
//! # LE `cv=` EST DONNÉ PAR L'APPELANT
//!
//! Un scelleur honnête le tire de sa propre vérification de la chaîne reçue
//! (§5.1, étape 2). Le laisser choisir permet aux essais de fabriquer des
//! chaînes fausses ; un appelant de production devra le prendre de
//! [`crate::Chain::verify`].

use alloc::vec::Vec;

use ams_dkim::{
    Algorithm, BodyHasher, Canon, HeaderHasher, SigningKey, encoder_base64, hash_listed_headers,
};

use crate::Failure;
use crate::chain::{Reading, read};
use crate::set::INSTANCES_MAX;

/// Ce qu'il faut pour sceller.
pub struct SealRequest<'a> {
    /// La clé du scelleur.
    pub key: &'a SigningKey,
    /// `d=`.
    pub domain: &'a [u8],
    /// `s=`.
    pub selector: &'a [u8],
    /// L'`authserv-id` du scelleur, en tête de son AAR.
    pub authserv_id: &'a [u8],
    /// Ce qu'il a constaté, à la RFC 8601 : `spf=pass smtp.mailfrom=…; dkim=…`.
    pub results: &'a [u8],
    /// Les champs que l'AMS couvre (`h=`).
    pub signed_headers: &'a [&'a [u8]],
    /// `cv=` : `none`, `pass` ou `fail`.
    pub chain_value: &'a [u8],
    /// `t=`, en secondes depuis l'époque Unix.
    pub timestamp: u64,
}

/// Un ensemble ARC composé : les trois VALEURS, blanc de tête compris.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcSet {
    /// L'instance de cet ensemble.
    pub instance: u8,
    /// La valeur de l'`ARC-Authentication-Results`.
    pub results: Vec<u8>,
    /// La valeur de l'`ARC-Message-Signature`.
    pub message: Vec<u8>,
    /// La valeur de l'`ARC-Seal`.
    pub seal: Vec<u8>,
}

impl ArcSet {
    /// Les trois champs, prêts à préfixer au message : le sceau en haut,
    /// comme un intermédiaire les écrit.
    #[must_use]
    pub fn lines(&self) -> Vec<u8> {
        let mut sortie = Vec::new();
        for (nom, valeur) in [
            (&b"ARC-Seal:"[..], &self.seal),
            (b"ARC-Message-Signature:", &self.message),
            (b"ARC-Authentication-Results:", &self.results),
        ] {
            sortie.extend_from_slice(nom);
            sortie.extend_from_slice(valeur);
            sortie.extend_from_slice(b"\r\n");
        }
        sortie
    }
}

/// Le `a=` de cette clé.
fn algorithme(key: &SigningKey) -> &'static [u8] {
    match key.algorithm() {
        Algorithm::RsaSha256 => b"rsa-sha256",
        Algorithm::Ed25519Sha256 => b"ed25519-sha256",
    }
}

/// Un nombre décimal.
fn decimal(sortie: &mut Vec<u8>, nombre: u64) {
    sortie.extend_from_slice(alloc::format!("{nombre}").as_bytes());
}

/// Ajoute une signature en base64.
///
/// Une signature impossible — elle ne l'est que pour une clé RSA défectueuse,
/// qu'on n'aurait pas pu lire — laisse un `b=` vide, que tout vérificateur
/// refuse.
fn signer(sortie: &mut Vec<u8>, key: &SigningKey, condensat: HeaderHasher) {
    let signature = key.sign(&condensat.finish()).unwrap_or_default();
    base64(sortie, &signature);
}

fn base64(sortie: &mut Vec<u8>, octets: &[u8]) {
    let mut place = alloc::vec![0_u8; octets.len().saturating_mul(2).saturating_add(4)];
    sortie.extend_from_slice(encoder_base64(octets, 0, &mut place).unwrap_or_default());
}

/// Scelle un message : compose l'ensemble suivant de sa chaîne.
///
/// `fields` porte les champs du message tels qu'il arrive, du haut vers le
/// bas, ensembles ARC précédents compris ; `body` son corps.
///
/// # Errors
///
/// - l'échec de [`read`] si la chaîne reçue ne se lit pas : on ne scelle pas
///   par-dessus ce qu'on ne sait pas lire ;
/// - [`Failure::TooManySets`] si elle porte déjà cinquante instances.
pub fn seal(
    fields: &[(&[u8], &[u8])],
    body: &[u8],
    request: &SealRequest<'_>,
) -> Result<ArcSet, Failure> {
    let precedents = match read(fields) {
        Reading::Absent => Vec::new(),
        Reading::Failed(issue) => return Err(issue.failure.unwrap_or(Failure::Malformed)),
        Reading::Chain(chaine) => chaine.sets,
    };
    if precedents.len() >= usize::from(INSTANCES_MAX) {
        return Err(Failure::TooManySets);
    }
    let instance = u8::try_from(precedents.len().saturating_add(1)).unwrap_or(INSTANCES_MAX);
    let a = algorithme(request.key);

    // ── L'AAR ───────────────────────────────────────────────────────────────
    let mut results = b" i=".to_vec();
    decimal(&mut results, u64::from(instance));
    results.extend_from_slice(b"; ");
    results.extend_from_slice(request.authserv_id);
    results.extend_from_slice(b"; ");
    results.extend_from_slice(request.results);

    // ── L'AMS ───────────────────────────────────────────────────────────────
    let mut corps = BodyHasher::new(Canon::Relaxed, None);
    corps.update(body);
    let (condensat_du_corps, _) = corps.finish();
    let h = request.signed_headers.join(&b':');
    let mut message = b" i=".to_vec();
    decimal(&mut message, u64::from(instance));
    for (etiquette, valeur) in [
        (&b"; a="[..], a),
        (b"; c=", b"relaxed/relaxed"),
        (b"; d=", request.domain),
        (b"; s=", request.selector),
    ] {
        message.extend_from_slice(etiquette);
        message.extend_from_slice(valeur);
    }
    message.extend_from_slice(b"; t=");
    decimal(&mut message, request.timestamp);
    message.extend_from_slice(b"; h=");
    message.extend_from_slice(&h);
    message.extend_from_slice(b"; bh=");
    base64(&mut message, &condensat_du_corps);
    message.extend_from_slice(b"; b=");
    let mut condensat = HeaderHasher::new(Canon::Relaxed);
    hash_listed_headers(&h, &mut condensat, || fields.iter().copied());
    condensat.written_signature_field(b"ARC-Message-Signature", &message);
    signer(&mut message, request.key, condensat);

    // ── L'AS ────────────────────────────────────────────────────────────────
    let mut sceau = b" i=".to_vec();
    decimal(&mut sceau, u64::from(instance));
    for (etiquette, valeur) in [
        (&b"; a="[..], a),
        (b"; cv=", request.chain_value),
        (b"; d=", request.domain),
        (b"; s=", request.selector),
    ] {
        sceau.extend_from_slice(etiquette);
        sceau.extend_from_slice(valeur);
    }
    sceau.extend_from_slice(b"; t=");
    decimal(&mut sceau, request.timestamp);
    sceau.extend_from_slice(b"; b=");
    let mut condensat = HeaderHasher::new(Canon::Relaxed);
    // §5.1.2 : sur une chaîne cassée, le sceau ne couvre que son ensemble.
    if !request.chain_value.eq_ignore_ascii_case(b"fail") {
        for set in &precedents {
            for (nom, valeur) in [set.results, set.message, set.seal] {
                condensat.field(nom, valeur);
            }
        }
    }
    condensat.field(b"ARC-Authentication-Results", &results);
    condensat.field(b"ARC-Message-Signature", &message);
    condensat.written_signature_field(b"ARC-Seal", &sceau);
    signer(&mut sceau, request.key, condensat);

    Ok(ArcSet {
        instance,
        results,
        message,
        seal: sceau,
    })
}

#[cfg(test)]
mod tests;
