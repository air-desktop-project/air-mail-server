//! L'en-tête `Authentication-Results` (RFC 8601), composé sans allouer.
//!
//! # POURQUOI CET EN-TÊTE, ALORS QUE `Received-SPF` EXISTE DÉJÀ
//!
//! `Received-SPF` ne dit qu'une chose sur trois. Un serveur qui vérifie SPF,
//! DKIM **et** DMARC n'a aucun moyen normalisé de dire ce qu'il a trouvé — et
//! c'est le seul moyen pour un utilisateur POP3, qui ne voit ni dossier ni
//! mot-clef, de savoir qu'un message a échoué et de le filtrer chez lui.
//!
//! # CE QUI EST ÉCRIT EST CE QU'ON A FAIT, JAMAIS CE QU'ON AURAIT VOULU
//!
//! Un `dkim=pass` écrit sans avoir vérifié serait pire qu'un en-tête absent :
//! c'est un en-tête que les filtres croient. Ce module n'écrit donc que ce que
//! l'appelant lui donne, et l'appelant ne lui donne que ce qu'il a mesuré. Quand
//! rien n'a été vérifié, §2.2 prévoit le mot `none`, et c'est celui-là qu'on
//! écrit.
//!
//! # UNE VALEUR QU'ON NE SAIT PAS ÉCRIRE SE LAISSE, ET LE RESTE S'ÉCRIT
//!
//! Les domaines et les sélecteurs viennent du MESSAGE, c'est-à-dire de
//! n'importe qui. Une valeur qui casserait la syntaxe ne s'échappe pas et ne
//! fait pas renoncer à l'en-tête : sa méthode se rapporte par son résultat seul,
//! ce que §2.2 permet. **Un `pass` fait exception** : sans ce qu'il désigne, il
//! ne dit pas QUI a passé, et la méthode s'omet.
//!
//! # LE NÔTRE EST TOUJOURS LE PREMIER
//!
//! §5 dit au lecteur de prendre l'en-tête du haut. Celui-ci s'écrit avant le
//! moindre octet du pair, et il y en a TOUJOURS un : un message sans lui
//! laisserait le premier rang à un en-tête venu d'ailleurs. Ceux qu'une
//! soumission portait sont retirés par la remise ; un message en transit, lui,
//! garde les siens, plus bas.

use crate::Error;

/// Combien de signatures DKIM un en-tête peut rapporter.
///
/// **C'EST UNE BORNE DE C3** : un message peut porter autant de signatures que
/// son auteur en a écrites, et un en-tête qui les rapporterait toutes croîtrait
/// avec ce qu'un tiers décide.
pub const DKIM_MAX: usize = 8;

/// Ce que SPF a rendu (§2.7.2 de RFC 8601).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfResult {
    /// Rien n'a été vérifié.
    None,
    /// Le domaine ne dit rien de cette adresse.
    Neutral,
    /// L'adresse est autorisée.
    Pass,
    /// Elle ne l'est pas.
    Fail,
    /// Elle ne l'est probablement pas.
    SoftFail,
    /// La résolution a échoué. **Temporaire.**
    TempError,
    /// La politique est illisible. **Définitif.**
    PermError,
}

impl SpfResult {
    /// Le mot exact que §2.7.2 emploie.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// Ce qu'une signature DKIM a rendu (§2.7.1 de RFC 8601).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimResult {
    /// Le message n'était pas signé.
    None,
    /// La signature est bonne.
    Pass,
    /// Elle ne l'est pas.
    Fail,
    /// Elle est syntaxiquement valable, mais rejetée par notre politique.
    Policy,
    /// On ne sait pas conclure — un algorithme qu'on ne connaît pas.
    Neutral,
    /// La clé n'a pas pu être récupérée. **Temporaire.**
    TempError,
    /// La signature est illisible. **Définitif.**
    PermError,
}

impl DkimResult {
    /// Le mot exact que §2.7.1 emploie.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Policy => "policy",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// Ce que DMARC a rendu (§2.7.5 de RFC 8601, et RFC 7489).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcResult {
    /// Le domaine ne publie pas de politique.
    None,
    /// Le message est aligné.
    Pass,
    /// Il ne l'est pas.
    Fail,
    /// La résolution a échoué. **Temporaire.**
    TempError,
    /// L'enregistrement est illisible. **Définitif.**
    PermError,
}

impl DmarcResult {
    /// Le mot exact que §2.7.5 emploie.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// Ce qu'une chaîne ARC a rendu (RFC 8617 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcResult {
    /// Aucune chaîne.
    None,
    /// La chaîne est intacte.
    Pass,
    /// Elle ne l'est pas, ou ne se lit pas.
    Fail,
    /// Une clé n'a pas pu être résolue. **Temporaire.**
    ///
    /// Le registre IANA d'ARC ne connaît que `none`, `pass` et `fail` ; RFC 8601
    /// définit ce mot pour les autres méthodes, et écrire `fail` mentirait sur
    /// une chaîne peut-être bonne.
    TempError,
}

impl ArcResult {
    /// Le mot écrit.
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

/// Ce qu'une chaîne ARC a donné, et ce qu'on en a fait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArcSeen<'a> {
    /// Le verdict de la chaîne.
    pub result: ArcResult,
    /// La plus haute instance, zéro si aucune n'a été lue.
    pub instance: u8,
    /// Le domaine du dernier scelleur, ou vide.
    pub sealer: &'a [u8],
    /// L'échec DMARC a-t-il été passé outre sur la foi de cette chaîne ?
    ///
    /// **LE VERDICT DMARC RESTE CELUI QUI A ÉTÉ MESURÉ** : `dmarc=fail`, suivi
    /// du commentaire `(arc override)`. Écrire `pass` mentirait à tout filtre
    /// en aval.
    pub dmarc_override: bool,
}

/// Sur quelle identité SPF a porté (§2.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfIdentity {
    /// `smtp.mailfrom` — le chemin de retour.
    MailFrom,
    /// `smtp.helo` — le nom annoncé, quand le chemin de retour est nul.
    Helo,
}

impl SpfIdentity {
    /// Le nom de propriété que §2.7.2 emploie.
    #[must_use]
    pub fn property(self) -> &'static str {
        match self {
            Self::MailFrom => "smtp.mailfrom",
            Self::Helo => "smtp.helo",
        }
    }
}

/// Ce qu'une signature DKIM a donné, et de qui elle vient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DkimSeen<'a> {
    /// Le verdict.
    pub result: DkimResult,
    /// `d=` — le domaine signataire.
    pub domain: &'a [u8],
    /// `s=` — le sélecteur.
    pub selector: &'a [u8],
}

/// Ce que ce serveur a vérifié, et ce qu'il a trouvé.
#[derive(Debug, Clone, Copy)]
pub struct Authentication<'a, 'd> {
    /// L'identifiant de CE serveur — celui qui authentifie l'en-tête lui-même.
    ///
    /// **Sans lui, l'en-tête ne veut rien dire** : un lecteur doit pouvoir
    /// distinguer ce que son propre serveur a écrit de ce qu'un pair prétend.
    pub serv_id: &'a [u8],
    /// Ce que SPF a rendu, sur quelle identité, et pour quel domaine.
    pub spf: Option<(SpfResult, SpfIdentity, &'a [u8])>,
    /// Ce que chaque signature a rendu.
    pub dkim: &'d [DkimSeen<'a>],
    /// Ce que la chaîne ARC a rendu, si elle a été vérifiée (RFC 8617).
    pub arc: Option<ArcSeen<'a>>,
    /// Ce que DMARC a rendu, et pour le domaine de quel `From:`.
    ///
    /// Un domaine VIDE écrit le résultat seul, sans `header.from` — en
    /// [`DmarcResult::PermError`] seulement : c'est le cas d'un `From:` dont on
    /// n'a pu tirer aucun domaine. Avec tout autre résultat, il est refusé.
    pub dmarc: Option<(DmarcResult, &'a [u8])>,
    /// L'adresse sous laquelle écrit le compte qui s'est authentifié en SMTP,
    /// s'il y en a un (§2.7.4).
    ///
    /// **VIDE, OU IMPOSSIBLE À ÉCRIRE, ELLE DONNE `auth=pass` SEUL** : le pair
    /// s'est bien authentifié, et l'on n'affirme pas d'adresse. Un nom de compte
    /// n'en est pas une, et ne s'écrit jamais ici.
    ///
    /// # CE N'EST PAS UNE MÉTHODE D'AUTHENTIFICATION DE PLUS, C'EST L'AUTRE SENS
    ///
    /// `spf`, `dkim` et `dmarc` jugent ce qu'un INCONNU prétend être. `auth`,
    /// lui, consigne que ce serveur a lui-même ouvert la porte à un compte
    /// qu'il connaît : la question n'est plus « ce message dit-il vrai ? » mais
    /// « au nom de qui l'avons-nous accepté ? ».
    ///
    /// **Les deux ne cohabitent pas.** Une soumission authentifiée n'est pas
    /// du courrier entrant, et lui appliquer les trois autres méthodes écrit
    /// `dmarc=fail` sur le courrier de son propre client — un verdict d'usurpation
    /// contre quelqu'un qui vient de prouver son identité.
    pub auth: Option<&'a [u8]>,
}

/// Ce qu'il faut au plus pour écrire cet en-tête.
#[must_use]
pub fn authres_max(authentication: &Authentication<'_, '_>) -> usize {
    // Le nom du champ, les mots des verdicts, les noms de propriété, les
    // séparateurs et les plis : deux cents octets suffisent, et l'on majore.
    const ENVELOPPE: usize = 256;
    // Ce qu'une signature occupe au plus, hors ses valeurs.
    const PAR_SIGNATURE: usize = 48;
    let signatures = authentication.dkim.iter().fold(0_usize, |total, vue| {
        total
            .saturating_add(PAR_SIGNATURE)
            .saturating_add(vue.domain.len())
            .saturating_add(vue.selector.len())
    });
    ENVELOPPE
        .saturating_add(authentication.serv_id.len())
        .saturating_add(
            authentication
                .spf
                .map_or(0, |(_, _, domaine)| domaine.len()),
        )
        .saturating_add(authentication.dmarc.map_or(0, |(_, domaine)| domaine.len()))
        .saturating_add(authentication.auth.map_or(0, <[u8]>::len))
        .saturating_add(
            authentication
                .arc
                .map_or(0, |arc| arc.sealer.len().saturating_add(PAR_SIGNATURE)),
        )
        .saturating_add(signatures)
}

/// Compose l'en-tête, terminé par `CRLF`.
///
/// # CE QUI NE TIENT PAS EST LAISSÉ
///
/// Les signatures sont la seule partie dont le nombre suit ce qu'un tiers a
/// écrit : au-delà de [`DKIM_MAX`], ou de la place offerte, les dernières ne sont
/// pas rapportées. Si cela ne suffit pas, le commentaire qui nomme le scelleur
/// ARC part à son tour — le résultat `arc=` reste. Le reste est borné, et tient
/// toujours dans [`AUTHRES_MAX`].
///
/// # Errors
///
/// [`Error::NotPrintable`] si `serv_id` ne peut pas s'écrire,
/// [`Error::BufferTooSmall`] si `sortie` ne suffit pas, même sans signature.
pub fn write_authres<'b>(
    sortie: &'b mut [u8],
    authentication: &Authentication<'_, '_>,
) -> Result<&'b [u8], Error> {
    if !jeton_recevable(authentication.serv_id, IDENTIFIANT_MAX) {
        return Err(Error::NotPrintable);
    }
    let mut gardees = authentication.dkim.len().min(DKIM_MAX);
    let mut scelleur = true;
    let ecrits = loop {
        let dkim = authentication.dkim.get(..gardees).unwrap_or_default();
        match composer(sortie, authentication, dkim, scelleur) {
            Ok(ecrits) => break ecrits,
            Err(faute) if gardees == 0 && !scelleur => return Err(faute),
            Err(_) if gardees == 0 => scelleur = false,
            Err(_) => gardees = gardees.saturating_sub(1),
        }
    };
    sortie.get(..ecrits).ok_or(Error::BufferTooSmall)
}

/// Écrit l'en-tête avec ces signatures-là, et rend ce qu'il occupe.
fn composer(
    sortie: &mut [u8],
    authentication: &Authentication<'_, '_>,
    signatures: &[DkimSeen<'_>],
    scelleur: bool,
) -> Result<usize, Error> {
    let mut ecrits = pousser(sortie, 0, b"Authentication-Results: ")?;
    ecrits = pousser(sortie, ecrits, authentication.serv_id)?;
    let sans_resultat = ecrits;

    // **CHAQUE RÉSULTAT SUR SA LIGNE**, repliée par un blanc de continuation.
    // §2.2 de RFC 5322 borne une ligne à 998 octets, et huit signatures avec
    // leurs domaines la dépasseraient.
    // **`auth` VIENT EN PREMIER**, parce qu'il dit sous quelle autorité tout le
    // reste a été accepté. §2.7.4 : `auth=pass` avec la propriété `smtp.auth`.
    if let Some(adresse) = authentication.auth {
        ecrits = pousser(sortie, ecrits, b";\r\n\tauth=pass")?;
        if adresse_recevable(adresse) {
            ecrits = pousser(sortie, ecrits, b" smtp.auth=")?;
            ecrits = pousser(sortie, ecrits, adresse)?;
        }
    }
    if let Some((resultat, identite, domaine)) = authentication.spf {
        ecrits = resultat_de(
            sortie,
            ecrits,
            (b"spf", resultat.name(), resultat == SpfResult::Pass),
            b"",
            &[(identite.property(), domaine)],
        )?;
    }
    for vue in signatures {
        // **`header.s` NE VAUT QU'AVEC `header.d`** : un sélecteur ne désigne une
        // clé que dans le DNS d'un domaine. Les deux s'écrivent, ou aucun — ce
        // dernier cas est celui d'une signature dont la SYNTAXE est invalide, que
        // §6.1.1 de RFC 6376 fait rapporter en `permerror`.
        ecrits = resultat_de(
            sortie,
            ecrits,
            (b"dkim", vue.result.name(), vue.result == DkimResult::Pass),
            b"",
            &[("header.d", vue.domain), ("header.s", vue.selector)],
        )?;
    }
    // **ARC ENTRE DKIM ET DMARC** : c'est sur sa foi que DMARC a pu être passé
    // outre, et le lecteur doit le lire avant. Le scelleur se dit dans un
    // COMMENTAIRE : RFC 8617 §10.2 n'enregistre que `smtp.remote-ip` et
    // `header.oldest-pass` comme propriétés, et aucune ne le nomme.
    if let Some(arc) = authentication.arc {
        ecrits = pousser(sortie, ecrits, b";\r\n\tarc=")?;
        ecrits = pousser(sortie, ecrits, arc.result.name().as_bytes())?;
        if scelleur && arc.instance > 0 && jeton_recevable(arc.sealer, VALEUR_MAX) {
            ecrits = pousser(sortie, ecrits, b" (i=")?;
            let mut chiffres = [0_u8; 3];
            ecrits = pousser(sortie, ecrits, decimal(arc.instance, &mut chiffres))?;
            ecrits = pousser(sortie, ecrits, b" d=")?;
            ecrits = pousser(sortie, ecrits, arc.sealer)?;
            ecrits = pousser(sortie, ecrits, b")")?;
        }
    }
    if let Some((resultat, domaine)) = authentication.dmarc {
        // `dmarc=permerror` seul dit qu'un `From:` n'a livré aucun domaine et que
        // le message n'a pas pu être jugé (0.2.78, M1).
        ecrits = resultat_de(
            sortie,
            ecrits,
            (b"dmarc", resultat.name(), resultat == DmarcResult::Pass),
            if authentication.arc.is_some_and(|arc| arc.dmarc_override) {
                b" (arc override)"
            } else {
                b""
            },
            &[("header.from", domaine)],
        )?;
    }
    // §2.2 : quand RIEN n'est rapporté, le mot est `none`. Écrire un identifiant
    // seul ne serait pas un en-tête valable.
    if ecrits == sans_resultat {
        ecrits = pousser(sortie, ecrits, b"; none")?;
    }
    pousser(sortie, ecrits, b"\r\n")
}

/// Écrit un résultat et ses propriétés, et rend le nouveau compte.
///
/// `resultat` porte la méthode, le mot, et si ce mot est un `pass`. Si l'une des
/// propriétés ne peut pas s'écrire, aucune ne l'est ; et un `pass` qui ne dirait
/// plus pour qui ne s'écrit pas du tout.
fn resultat_de(
    sortie: &mut [u8],
    ecrits: usize,
    resultat: (&[u8], &str, bool),
    commentaire: &[u8],
    proprietes: &[(&str, &[u8])],
) -> Result<usize, Error> {
    let (methode, mot, passe) = resultat;
    let entieres = proprietes
        .iter()
        // Un domaine ou un sélecteur : jamais une adresse.
        .all(|(_, valeur)| jeton_recevable(valeur, VALEUR_MAX) && !valeur.contains(&b'@'));
    if passe && !entieres {
        return Ok(ecrits);
    }
    let mut ecrits = pousser(sortie, ecrits, b";\r\n\t")?;
    ecrits = pousser(sortie, ecrits, methode)?;
    ecrits = pousser(sortie, ecrits, b"=")?;
    ecrits = pousser(sortie, ecrits, mot.as_bytes())?;
    ecrits = pousser(sortie, ecrits, commentaire)?;
    for (nom, valeur) in proprietes.iter().filter(|_| entieres) {
        ecrits = pousser(sortie, ecrits, b" ")?;
        ecrits = pousser(sortie, ecrits, nom.as_bytes())?;
        ecrits = pousser(sortie, ecrits, b"=")?;
        ecrits = pousser(sortie, ecrits, valeur)?;
    }
    Ok(ecrits)
}

/// La place qu'on RÉSERVE en tête d'un message pour cet en-tête.
///
/// # POURQUOI UNE PLACE RÉSERVÉE, ET NON UN MESSAGE RASSEMBLÉ
///
/// Un en-tête de trace doit précéder ce que le pair écrit. Or DKIM ne se juge
/// qu'une fois le CORPS entier lu — son condensat porte dessus — et DMARC en
/// dépend. Le verdict arrive donc APRÈS que le message a été diffusé.
///
/// Rassembler le message pour l'écrire ensuite dans le bon ordre coûterait sa
/// taille en mémoire, par connexion : mille connexions de dix mébioctets, c'est
/// exactement ce que C3 interdit. Le recopier après coup coûterait une seconde
/// écriture disque par message.
///
/// **On réserve donc mille vingt-quatre octets en tête**, et l'on y écrit
/// l'en-tête une fois le verdict connu. Le surcoût est constant, borné, et payé
/// une fois par message plutôt qu'à proportion de sa taille.
///
/// La valeur : un identifiant et deux domaines à leur borne, plus les mots des
/// verdicts et les noms de propriété, tiennent sous neuf cents. Le reste est
/// pour les signatures.
pub const AUTHRES_RESERVE: usize = 1024;

/// Ce que le plus petit remplissage ajoute à un champ : un pli, une tabulation
/// et un commentaire vide.
const REMPLISSAGE_MIN: usize = b"\r\n\t()".len();

/// Le plus long en-tête qui tienne dans [`AUTHRES_RESERVE`] une fois rempli.
pub const AUTHRES_MAX: usize = AUTHRES_RESERVE.saturating_sub(REMPLISSAGE_MIN);

/// Le pli qui termine une ligne du remplissage.
const PLI: [u8; 3] = *b"\r\n\t";

/// Ce qu'occupe une ligne du remplissage, son pli compris : 75 points.
///
/// Avec la tabulation et une parenthèse, elle reste sous les 78 colonnes que
/// §2.1.1 de RFC 5322 recommande.
const LIGNE: usize = 78;

/// Recopie `champ` et le complète pour qu'il occupe EXACTEMENT `sortie`.
///
/// # LE REMPLISSAGE EST UN COMMENTAIRE
///
/// §3.2.2 de RFC 5322 interdit qu'un pli laisse une ligne faite seulement de
/// blancs : des espaces n'auraient pas pu occuper une telle place. Un
/// commentaire, si, et §2.2 de RFC 8601 en admet un après le dernier résultat
/// comme après `none`. Il ne porte que des points — rien qu'une recherche de
/// texte prenne pour un résultat —, et commence sur sa propre ligne.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] si le champ et le plus petit commentaire ne tiennent
/// pas. `sortie` est alors à jeter.
pub fn pad_authres(sortie: &mut [u8], champ: &[u8]) -> Result<(), Error> {
    let nu = champ.strip_suffix(b"\r\n").unwrap_or(champ);
    let nu = pousser(sortie, 0, nu)?;
    let ouvert = pousser(sortie, nu, b"\r\n\t(")?;
    let ferme = sortie.len().saturating_sub(b")\r\n".len());
    let points = sortie.get_mut(ouvert..ferme).ok_or(Error::BufferTooSmall)?;
    points.fill(b'.');
    // Chaque ligne se replie, SAUF LA DERNIÈRE : un pli suivi de la seule
    // parenthèse fermante ne servirait à rien.
    for ligne in points.chunks_mut(LIGNE).rev().skip(1) {
        for (octet, pli) in ligne.iter_mut().rev().zip(PLI.iter().rev()) {
            *octet = *pli;
        }
    }
    pousser(sortie, ferme, b")\r\n").map(|_| ())
}

/// Le plus long identifiant de serveur : la borne de sa configuration.
const IDENTIFIANT_MAX: usize = 255;

/// La plus longue valeur de propriété : la borne d'un nom de domaine.
const VALEUR_MAX: usize = 253;

/// La plus longue adresse (§4.5.3.1 de RFC 5321) : 64, l'arobase, et 255.
const ADRESSE_MAX: usize = 320;

/// Cette valeur peut-elle s'écrire dans un en-tête ?
///
/// De l'ASCII imprimable **sans espace**, ni vide, et bornée. Un espace couperait
/// la propriété en deux, et un `CRLF` écrirait un en-tête à notre place.
fn jeton_recevable(valeur: &[u8], max: usize) -> bool {
    !valeur.is_empty()
        && valeur.len() <= max
        && valeur.iter().all(|octet| {
            octet.is_ascii_graphic()
                // **NI CE QUI STRUCTURE LE CHAMP** : le point-virgule sépare les
                // résultats, une parenthèse ouvre un commentaire, un guillemet
                // une chaîne, et la contre-oblique échappe ce qui la suit.
                && !matches!(octet, b';' | b'(' | b')' | b'"' | b'\\' | b',')
        })
}

/// Cette adresse s'écrit-elle sans guillemets (`dot-atom`, §3.4.1 de RFC 5322) ?
fn adresse_recevable(adresse: &[u8]) -> bool {
    let mut moities = adresse.rsplitn(2, |octet| *octet == b'@');
    let domaine = moities.next().unwrap_or_default();
    let locale = moities.next().unwrap_or_default();
    adresse.len() <= ADRESSE_MAX
        && points_bien_places(locale)
        && points_bien_places(domaine)
        && locale
            .iter()
            .all(|octet| octet.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(octet))
        && domaine
            .iter()
            .all(|octet| octet.is_ascii_alphanumeric() || b".-".contains(octet))
}

/// Aucune étiquette vide : ni au bord, ni entre deux points.
fn points_bien_places(valeur: &[u8]) -> bool {
    valeur
        .split(|octet| *octet == b'.')
        .all(|etiquette| !etiquette.is_empty())
}

/// Un octet en décimal, sans zéro de tête.
fn decimal(nombre: u8, chiffres: &mut [u8; 3]) -> &[u8] {
    *chiffres = [
        b'0'.wrapping_add(nombre / 100),
        b'0'.wrapping_add(nombre / 10 % 10),
        b'0'.wrapping_add(nombre % 10),
    ];
    let debut = match nombre {
        100.. => 0,
        10.. => 1,
        _ => 2,
    };
    chiffres.get(debut..).unwrap_or_default()
}

/// Recopie `morceau`, et rend le nouveau compte.
fn pousser(sortie: &mut [u8], ecrits: usize, morceau: &[u8]) -> Result<usize, Error> {
    let fin = ecrits.saturating_add(morceau.len());
    let place = sortie.get_mut(ecrits..fin).ok_or(Error::BufferTooSmall)?;
    place.copy_from_slice(morceau);
    Ok(fin)
}

#[cfg(test)]
mod tests;
