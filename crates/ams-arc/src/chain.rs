//! La chaîne : sa structure (RFC 8617 §5.2, étapes 1 à 3), puis sa
//! cryptographie (étapes 4 à 7).

use alloc::vec::Vec;

use ams_dkim::{
    Algorithm, BodyHasher, Canon, DIGEST_LEN, HeaderHasher, PublicKeyRecord, decoder_base64,
    hash_listed_headers, sans_blancs, verifier_la_signature,
};

use crate::Failure;
use crate::set::{
    ChainValue, INSTANCES_MAX, Kind, MessageSignature, Seal, instance_of, results_prefix,
};

/// Le nombre de clés DISTINCTES qu'une chaîne peut demander.
///
/// Chaque clé coûte une résolution DNS. Une chaîne réelle en demande une à
/// trois — un scelleur par saut, souvent le même sélecteur pour l'AMS et
/// l'AS —, et huit laissent de la marge. Au-delà, la chaîne n'est pas évaluée
/// et vaut `fail` : c'est une amplification, pas un message ordinaire.
pub const KEYS_MAX: usize = 8;

/// Le plus grand nombre de champs ARC qu'une chaîne admissible porte.
const CHAMPS_MAX: usize = (INSTANCES_MAX as usize).saturating_mul(3);

/// Le verdict d'une chaîne (RFC 8617 §4.4, et RFC 8601 pour `temperror`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validation {
    /// Aucun champ ARC.
    None,
    /// La chaîne est intacte.
    Pass,
    /// Elle ne l'est pas — ou ne se lit pas. **Se traite comme `None`.**
    Fail,
    /// Une clé n'a pas pu être résolue : on ne sait pas.
    TempError,
}

impl Validation {
    /// Le mot que l'en-tête `Authentication-Results` emploie.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
        }
    }
}

/// Ce qu'une chaîne a donné.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome<'a> {
    /// Le verdict.
    pub validation: Validation,
    /// Pourquoi `fail`, s'il l'est.
    pub failure: Option<Failure>,
    /// La plus haute instance lue ; zéro si aucune ne l'a été.
    pub instances: u8,
    /// Le `d=` de l'`ARC-Seal` de plus haute instance — **le dernier
    /// scelleur** — ou vide s'il n'a pas pu être lu.
    pub sealer: &'a [u8],
    /// La charge de son `ARC-Authentication-Results`, après `i=N;`, ou vide.
    pub results: &'a [u8],
}

impl<'a> Outcome<'a> {
    pub(crate) const NONE: Self = Self {
        validation: Validation::None,
        failure: None,
        instances: 0,
        sealer: &[],
        results: &[],
    };

    fn fail(failure: Failure) -> Self {
        Self {
            validation: Validation::Fail,
            failure: Some(failure),
            ..Self::NONE
        }
    }
}

/// Un champ : son nom et sa valeur brute, tels que le message les porte.
type Field<'a> = (&'a [u8], &'a [u8]);

/// Un ensemble complet, lu.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Set<'a> {
    pub(crate) results: Field<'a>,
    /// La charge de l'AAR, après `i=N;`.
    payload: &'a [u8],
    pub(crate) message: Field<'a>,
    signature: MessageSignature<'a>,
    pub(crate) seal: Field<'a>,
    sealed: Seal<'a>,
}

/// Une chaîne dont la STRUCTURE tient.
#[derive(Debug, Clone)]
pub struct Chain<'a> {
    /// Les ensembles, de l'instance 1 à N.
    pub(crate) sets: Vec<Set<'a>>,
}

/// Ce que [`read`] a trouvé.
#[derive(Debug, Clone)]
pub enum Reading<'a> {
    /// Aucun champ ARC : `cv=none`.
    Absent,
    /// La structure ne tient pas : le verdict est déjà rendu, et il n'a rien
    /// coûté.
    Failed(Outcome<'a>),
    /// La structure tient : reste la cryptographie.
    Chain(Chain<'a>),
}

/// Le nom d'une clé à résoudre : `<selector>._domainkey.<domain>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyName<'a> {
    /// `s=`.
    pub selector: &'a [u8],
    /// `d=`.
    pub domain: &'a [u8],
}

impl KeyName<'_> {
    fn same(&self, selector: &[u8], domain: &[u8]) -> bool {
        self.selector.eq_ignore_ascii_case(selector) && self.domain.eq_ignore_ascii_case(domain)
    }
}

/// Ce que le DNS a répondu pour une clé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer<'k> {
    /// Les `TXT` publiés sous ce nom.
    Records(&'k [Vec<u8>]),
    /// Rien sous ce nom : la clé n'existe pas.
    Absent,
    /// La résolution a échoué. **On ne conclut pas.**
    TempFail,
}

/// Une clé résolue par l'appelant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key<'k> {
    /// Le nom demandé.
    pub name: KeyName<'k>,
    /// Ce qu'on a trouvé.
    pub answer: Answer<'k>,
}

/// Lit les champs d'un message et tient les règles de structure.
///
/// `fields` porte TOUS les champs du bloc d'en-tête, du haut vers le bas, nom
/// et valeur brute. Rien ici ne coûte de résolution ni de cryptographie : un
/// message qui empile des champs ARC incohérents est écarté pour quelques
/// comparaisons d'octets.
#[must_use]
pub fn read<'a>(fields: &[Field<'a>]) -> Reading<'a> {
    let mut cases: [[Option<Field<'a>>; 3]; INSTANCES_MAX as usize] =
        [[None; 3]; INSTANCES_MAX as usize];
    let mut vus = 0_usize;
    let mut plus_haute = 0_u8;
    for &(nom, valeur) in fields {
        let Some(genre) = Kind::of(nom) else {
            continue;
        };
        vus = vus.saturating_add(1);
        if vus > CHAMPS_MAX {
            return Reading::Failed(Outcome::fail(Failure::TooManySets));
        }
        let rang = match instance_of(genre, valeur) {
            Ok(rang) => rang,
            Err(echec) => return Reading::Failed(Outcome::fail(echec)),
        };
        plus_haute = plus_haute.max(rang);
        // `rang` est entre 1 et 50 : `instance_of` le garantit.
        let case = &mut cases[usize::from(rang.saturating_sub(1))][genre.rank()];
        if case.replace((nom, valeur)).is_some() {
            return Reading::Failed(Outcome::fail(Failure::Duplicate));
        }
    }
    if vus == 0 {
        return Reading::Absent;
    }
    structure(&cases[..usize::from(plus_haute)], plus_haute)
}

/// Les étapes 2 et 3 de §5.2, sur des cases déjà triées par instance.
fn structure<'a>(cases: &[[Option<Field<'a>>; 3]], plus_haute: u8) -> Reading<'a> {
    let echec = |failure, sealer, results| {
        Reading::Failed(Outcome {
            failure: Some(failure),
            validation: Validation::Fail,
            instances: plus_haute,
            sealer,
            results,
        })
    };
    // ── ÉTAPE 2 : le dernier sceau dit-il déjà `fail` ? ─────────────────────
    //
    // Un scelleur qui a trouvé la chaîne cassée l'a dit, et §5.1.2 lui fait
    // sceller son seul ensemble : rien en dessous n'est plus vérifiable. On
    // s'arrête, en gardant le nom de qui l'a dit.
    let dernier = cases.last().copied().unwrap_or_default();
    if let Some((_, valeur)) = dernier[Kind::Seal.rank()]
        && let Ok(sceau) = Seal::parse(valeur)
        && sceau.chain == ChainValue::Fail
    {
        return echec(Failure::SealedFail, sceau.domain, &[]);
    }
    // ── ÉTAPE 3 : un ensemble complet par instance, de 1 à N ────────────────
    let mut sets = Vec::with_capacity(cases.len());
    for (rang, case) in cases.iter().enumerate() {
        let [Some(results), Some(message), Some(seal)] = *case else {
            return echec(Failure::Incomplete, &[], &[]);
        };
        let lu = (|| {
            // Le préfixe a déjà été lu par `instance_of` : il existe.
            let payload = results_prefix(results.1)
                .map(|(_, charge)| charge)
                .unwrap_or_default();
            let signature = MessageSignature::parse(message.1)?;
            let sealed = Seal::parse(seal.1)?;
            let attendu = if rang == 0 {
                ChainValue::None
            } else {
                ChainValue::Pass
            };
            if sealed.chain != attendu {
                return Err(Failure::BadChainValue);
            }
            Ok(Set {
                results,
                payload,
                message,
                signature,
                seal,
                sealed,
            })
        })();
        match lu {
            Ok(set) => sets.push(set),
            Err(failure) => return echec(failure, &[], &[]),
        }
    }
    Reading::Chain(Chain { sets })
}

impl<'a> Chain<'a> {
    /// Le nombre d'instances.
    #[must_use]
    pub fn instances(&self) -> u8 {
        // Au plus cinquante : `read` n'en construit pas davantage.
        u8::try_from(self.sets.len()).unwrap_or(INSTANCES_MAX)
    }

    /// Le dernier ensemble — il en existe toujours un.
    fn last(&self) -> &Set<'a> {
        &self.sets[self.sets.len().saturating_sub(1)]
    }

    /// Le `d=` de l'`ARC-Seal` de plus haute instance : le dernier scelleur.
    #[must_use]
    pub fn sealer(&self) -> &'a [u8] {
        self.last().sealed.domain
    }

    /// Comment condenser le corps pour l'AMS de plus haute instance : sa
    /// canonicalisation, et sa borne `l=`.
    ///
    /// **Seule celle-là se vérifie** (§5.2, étape 4) : les plus anciennes ont
    /// été écrites avant des intermédiaires qui ont pu changer le corps, et
    /// c'est précisément ce qu'ARC sait tolérer.
    #[must_use]
    pub fn body_canonicalization(&self) -> (Canon, Option<u64>) {
        let signature = &self.last().signature;
        (signature.canonicalization.body, signature.length)
    }

    /// Ouvre le condensat du corps qu'attend [`Chain::verify`].
    #[must_use]
    pub fn body_hasher(&self) -> BodyHasher {
        let (canon, limite) = self.body_canonicalization();
        BodyHasher::new(canon, limite)
    }

    /// Les clés à résoudre, sans doublon : celle de l'AMS de plus haute
    /// instance, puis celle de chaque `ARC-Seal`.
    ///
    /// # Errors
    ///
    /// Un [`Outcome`] en `fail` ([`Failure::TooManyKeys`]) au-delà de
    /// [`KEYS_MAX`] : la chaîne ne s'évalue pas, et rien n'a été demandé au
    /// DNS.
    pub fn keys(&self) -> Result<Vec<KeyName<'a>>, Outcome<'a>> {
        let signature = &self.last().signature;
        let demandees = core::iter::once((signature.selector, signature.domain)).chain(
            self.sets
                .iter()
                .rev()
                .map(|set| (set.sealed.selector, set.sealed.domain)),
        );
        let mut noms: Vec<KeyName<'a>> = Vec::new();
        for (selector, domain) in demandees {
            if noms.iter().any(|vu| vu.same(selector, domain)) {
                continue;
            }
            if noms.len() >= KEYS_MAX {
                return Err(self.outcome(Validation::Fail, Some(Failure::TooManyKeys)));
            }
            noms.push(KeyName { selector, domain });
        }
        Ok(noms)
    }

    fn outcome(&self, validation: Validation, failure: Option<Failure>) -> Outcome<'a> {
        let dernier = self.last();
        Outcome {
            validation,
            failure,
            instances: self.instances(),
            sealer: dernier.sealed.domain,
            results: dernier.payload,
        }
    }

    /// Vérifie la chaîne (§5.2, étapes 4 à 7).
    ///
    /// `fields` est la même liste que celle donnée à [`read`] ; `body` et
    /// `written` sont ce que rend le [`BodyHasher`] de [`Chain::body_hasher`] ;
    /// `keys` porte ce que le DNS a répondu pour chaque nom de
    /// [`Chain::keys`].
    ///
    /// # UN ÉCHEC L'EMPORTE SUR UNE PANNE
    ///
    /// Tout est vérifié, et un seul sceau faux suffit à `fail` — même si une
    /// autre clé n'a pas répondu : la panne ne rendrait pas la chaîne bonne.
    /// `temperror` ne sort que si rien n'a échoué et qu'une clé manque pour
    /// panne.
    #[must_use]
    pub fn verify(
        &self,
        fields: &[Field<'_>],
        body: &[u8; DIGEST_LEN],
        written: u64,
        keys: &[Key<'_>],
    ) -> Outcome<'a> {
        let mut panne = false;
        let mut cle = |selector: &[u8],
                       domain: &[u8],
                       algorithm: Algorithm|
         -> Result<Option<Vec<u8>>, Failure> {
            match lookup(keys, selector, domain) {
                Answer::Records(textes) => usable_key(textes, algorithm).map(Some),
                Answer::Absent => Err(Failure::KeyUnusable),
                Answer::TempFail => {
                    panne = true;
                    Ok(None)
                }
            }
        };

        // ── ÉTAPE 4 : l'AMS de plus haute instance ──────────────────────────
        let dernier = self.last();
        let signature = &dernier.signature;
        let resultat = cle(signature.selector, signature.domain, signature.algorithm)
            .and_then(|cle| check_message(dernier, fields, body, written, cle.as_deref()));
        if let Err(echec) = resultat {
            return self.outcome(Validation::Fail, Some(echec));
        }

        // ── ÉTAPE 6 : chaque sceau, de N jusqu'à 1 ──────────────────────────
        for rang in (0..self.sets.len()).rev() {
            let set = &self.sets[rang];
            let sceau = &set.sealed;
            let resultat = cle(sceau.selector, sceau.domain, sceau.algorithm)
                .and_then(|cle| check_seal(&self.sets[..rang], set, cle.as_deref()));
            if let Err(echec) = resultat {
                return self.outcome(Validation::Fail, Some(echec));
            }
        }

        // ── ÉTAPE 7 ─────────────────────────────────────────────────────────
        if panne {
            return self.outcome(Validation::TempError, None);
        }
        self.outcome(Validation::Pass, None)
    }
}

/// Ce que l'appelant a répondu pour ce nom. Un nom qu'il n'a pas résolu vaut
/// une panne : on ne conclut pas sur ce qu'on n'a pas demandé.
fn lookup<'k>(keys: &[Key<'k>], selector: &[u8], domain: &[u8]) -> Answer<'k> {
    keys.iter()
        .find(|cle| cle.name.same(selector, domain))
        .map_or(Answer::TempFail, |cle| cle.answer)
}

/// La première clé DKIM lisible parmi ces `TXT`, de l'algorithme demandé,
/// décodée.
///
/// Un nom peut porter d'autres `TXT` : ils parlent d'autre chose. Une clé
/// révoquée (`p=` vide) n'est pas lisible, et c'est voulu ; une clé dont le
/// `k=` ou le `h=` ne convient pas à l'algorithme non plus (RFC 6376 §3.6.1).
fn usable_key(textes: &[Vec<u8>], algorithm: Algorithm) -> Result<Vec<u8>, Failure> {
    textes
        .iter()
        .find_map(|texte| {
            let lue = PublicKeyRecord::parse(texte).ok()?;
            if !lue.matches(algorithm) || !lue.accepts(algorithm) {
                return None;
            }
            let mut place = alloc::vec![0_u8; lue.key.len()];
            base64(lue.key_base64(&mut place).unwrap_or_default())
        })
        .ok_or(Failure::KeyUnusable)
}

/// Décode un base64 déjà débarrassé de ses blancs.
fn base64(valeur: &[u8]) -> Option<Vec<u8>> {
    let mut octets = alloc::vec![0_u8; valeur.len()];
    let combien = decoder_base64(valeur, &mut octets).ok()?;
    octets.truncate(combien);
    Some(octets)
}

/// Un `b=` ou un `bh=`, blancs retirés puis décodé.
fn decode(valeur: &[u8]) -> Result<Vec<u8>, Failure> {
    // La place a la taille de la valeur : retirer des blancs ne peut pas la
    // dépasser.
    let mut place = alloc::vec![0_u8; valeur.len()];
    base64(sans_blancs(valeur, &mut place).unwrap_or_default()).ok_or(Failure::Malformed)
}

/// La clé et la signature, avec les bornes et l'algorithme d'`ams-dkim`.
///
/// `cle` vide (`None`) veut dire « en panne » : rien n'est vérifié, et
/// l'appelant a déjà noté la panne.
fn signature_ok(
    algorithm: Algorithm,
    record_key: Option<&[u8]>,
    digest: &[u8; DIGEST_LEN],
    b: &[u8],
    echec: Failure,
) -> Result<(), Failure> {
    let Some(cle) = record_key else {
        return Ok(());
    };
    let signature = decode(b)?;
    verifier_la_signature(algorithm, cle, digest, &signature).map_err(|erreur| match erreur {
        ams_dkim::Error::SignatureMismatch => echec,
        _ => Failure::KeyUnusable,
    })
}

/// L'étape 4 : le corps, puis la signature de l'AMS.
fn check_message(
    set: &Set<'_>,
    fields: &[Field<'_>],
    body: &[u8; DIGEST_LEN],
    written: u64,
    cle: Option<&[u8]>,
) -> Result<(), Failure> {
    let signature = &set.signature;
    // Le corps AVANT la signature : c'est le contrôle gratuit. Un corps plus
    // court que `l=` échoue (RFC 6376 §6.1.1).
    let attendu = decode(signature.body_hash)?;
    if attendu.as_slice() != body.as_slice() || signature.length.is_some_and(|l| written < l) {
        return Err(Failure::BodyHash);
    }
    let mut condensat = HeaderHasher::new(signature.canonicalization.header);
    hash_listed_headers(signature.headers, &mut condensat, || fields.iter().copied());
    let (nom, valeur) = set.message;
    retire_le_b(&mut condensat, nom, valeur);
    signature_ok(
        signature.algorithm,
        cle,
        &condensat.finish(),
        signature.signature,
        Failure::MessageSignature,
    )
}

/// L'étape 6, pour le dernier ensemble de `sets` : `relaxed`, les ensembles
/// de 1 à i dans l'ordre AAR, AMS, AS, et le `b=` du dernier retiré (§5.1.1).
fn check_seal(
    precedents: &[Set<'_>],
    dernier: &Set<'_>,
    cle: Option<&[u8]>,
) -> Result<(), Failure> {
    let mut condensat = HeaderHasher::new(Canon::Relaxed);
    for set in precedents {
        for (nom, valeur) in [set.results, set.message, set.seal] {
            condensat.field(nom, valeur);
        }
    }
    for (nom, valeur) in [dernier.results, dernier.message] {
        condensat.field(nom, valeur);
    }
    let (nom, valeur) = dernier.seal;
    retire_le_b(&mut condensat, nom, valeur);
    signature_ok(
        dernier.sealed.algorithm,
        cle,
        &condensat.finish(),
        dernier.sealed.signature,
        Failure::Seal,
    )
}

/// Condense le champ signé lui-même, son `b=` vidé et sans `CRLF` final.
///
/// # L'ERREUR NE PEUT PAS SURVENIR, ET ELLE NE SERAIT PAS UNE PORTE
///
/// `HeaderHasher::signature_field` n'échoue que faute de `b=`, et les deux
/// analyseurs de ce module l'ont exigé. Si elle survenait quand même, le
/// condensat serait incomplet : la signature ne vérifierait pas, et la
/// chaîne vaudrait `fail`. Rien ne passerait par là.
fn retire_le_b(condensat: &mut HeaderHasher, nom: &[u8], valeur: &[u8]) {
    let _ = condensat.signature_field(nom, valeur);
}

#[cfg(test)]
mod tests;
