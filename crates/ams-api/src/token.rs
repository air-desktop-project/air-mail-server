// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Les jetons porteurs : ce qu'un client présente au lieu de son mot de passe.
//!
//! # POURQUOI PAS UN JWT
//!
//! Un JWT porte son algorithme DANS le jeton, dans un champ `alg` que le
//! vérificateur est censé lire pour savoir comment vérifier. C'est demander à un
//! message non authentifié comment l'authentifier, et deux familles d'attaques
//! entières vivent dans cette question : `alg: none`, qui supprime la
//! vérification, et la confusion `RS256` → `HS256`, qui fait vérifier une
//! signature avec la clé publique prise pour un secret partagé.
//!
//! **Ce jeton n'a pas de champ d'algorithme.** Sa version en fixe un seul — le
//! même pour les deux versions qui existent, HMAC-SHA-256. Il n'existe donc rien
//! à négocier, et par conséquent rien à confondre.
//!
//! # DEUX VERSIONS, LE TEMPS D'UNE BASCULE (ADR-282 S0, étape 25)
//!
//! La version 1 porte le compte, la portée sur huit bits, l'expiration et
//! l'identifiant. Les huit bits sont pris, et elle ne dit pas QUI tient le
//! jeton. La version 2 ajoute les deux, **en une seule bascule** :
//!
//! - **le porteur** ([`Holder`]) : aucun, un appareil du compte, ou une clef
//!   d'administrateur (son empreinte de 32 octets) ;
//! - **la portée sur trente-deux bits**, dont seuls les huit premiers ont un
//!   sens aujourd'hui. Les vingt-quatre autres sont RÉSERVÉS, et un jeton qui en
//!   pose un se refuse, même scellé : un domaine qui n'existe pas encore ne
//!   s'ouvre pas par avance. Leur donner un sens plus tard ne demandera pas de
//!   troisième version — c'est tout l'objet de les réserver ici.
//!
//! Les deux se vérifient pendant la transition ; la première sera retirée à une
//! date que rien ne fixe encore. **Au 2027-01-02, rien n'émet de version 2** :
//! ni le serveur, ni l'outil local. Elle existe pour que S1 et S2 aient un
//! format sur lequel s'appuyer.
//!
//! **Ce que le seuil de l'API en fait, exactement** (`ams-session`, `http.rs`,
//! `authentifier`) : un v2 TENU PAR UNE CLEF D'ADMINISTRATEUR y est refusé comme
//! un jeton faux, tant qu'aucune session d'administration ne le suit (S2). Un v2
//! sans porteur ou tenu par un appareil, lui, **se sert comme un v1** : sa portée
//! est jugée de même, et il passe par le registre des sessions comme un v1 — le
//! registre ne compare pas encore l'appareil du jeton à celui de la session
//! (à faire en S2).
//!
//! # ET IL SE VÉRIFIE AVANT DE SE LIRE
//!
//! L'ordre est la seule chose qui compte ici : on découpe la structure, on
//! vérifie le sceau, **et alors seulement** on interprète les champs. Lire une
//! expiration avant d'avoir authentifié le jeton qui la porte, c'est faire
//! confiance à ce qu'on n'a pas encore vérifié.
//!
//! # LE TEMPS VIENT DE L'APPELANT
//!
//! Cette crate ne lit pas d'horloge (C1). Les instants sont en microsecondes
//! depuis l'époque, comme partout ailleurs dans ce dépôt.

use crate::base64url;
use crate::error::{Error, Reason};
use crate::scope::{Area, Rights, Scope};
use ams_sasl::{egales, hmac_sha256};

/// La première version du jeton, celle que tout émetteur écrit aujourd'hui.
///
/// **ELLE FIXE L'ALGORITHME**, et c'est tout son objet : une version, un
/// algorithme, et rien à négocier.
pub const VERSION: u8 = 0x01;

/// La deuxième version : le porteur, et trente-deux bits de portée.
///
/// **`0x04`, ET NON `0x02`** : le jeton, l'invitation (`0x02`) et le défi
/// (`0x03`) sont scellés par la MÊME clé. Seul leur premier octet les sépare —
/// réutiliser un numéro ferait lire une invitation comme un jeton.
pub const VERSION_V2: u8 = 0x04;

/// La taille de l'empreinte d'une clef d'administrateur dans un jeton.
///
/// Trente-deux octets, la taille d'un SHA-256. **Ce module ne la calcule pas** :
/// il la porte. Ce qu'elle condense est fixé par l'incrément qui inscrit les
/// clefs (ADR-282 S1, S2).
pub const ADMIN_KEY_OCTETS: usize = 32;

/// Ce qu'un identifiant d'appareil peut faire de long dans un jeton.
///
/// La borne du défi et du magasin d'appareils : un identifiant qu'un défi porte
/// doit tenir dans le jeton qui le suit.
pub const DEVICE_OCTETS_MAX: usize = crate::challenge::ID_OCTETS_MAX;

pub use ams_sasl::MAC_OCTETS;

/// La plus petite clé qu'on accepte.
///
/// Trente-deux octets. Une clé plus courte que le sceau qu'elle produit
/// donnerait moins de sécurité que la taille du sceau ne le laisse croire — et
/// c'est la taille du sceau qu'on voit.
pub const KEY_OCTETS_MIN: usize = 32;

/// Ce qu'un nom de compte peut faire de long dans un jeton.
pub const LOGIN_OCTETS_MAX: usize = 64;

/// La plus longue vie qu'on accorde à un jeton, en microsecondes.
///
/// Douze heures. **UN JETON NE SE RÉVOQUE PAS TOUT SEUL** : sa seule fin
/// garantie est son expiration, puisqu'il se vérifie sans consulter quoi que ce
/// soit. Plus il vit, plus longtemps un vol reste utile.
pub const LIFETIME_MAX_US: u64 = 12 * 3_600 * 1_000_000;

/// Ce que la partie en clair occupe, sans le nom de compte.
///
/// Version, portées, expiration, identifiant, longueur du nom.
const ENTETE_OCTETS: usize = 1 + 1 + 8 + 8 + 1;

/// Ce que la partie en clair d'un jeton v2 occupe, sans les noms.
///
/// Version, portées (quatre octets), expiration, identifiant, sorte de
/// porteur, longueur du nom, longueur du porteur.
const ENTETE_V2_OCTETS: usize = 1 + 4 + 8 + 8 + 1 + 1 + 1;

/// Le plus long porteur : l'identifiant d'appareil le plus long, ou l'empreinte.
const HOLDER_OCTETS_MAX: usize = if DEVICE_OCTETS_MAX > ADMIN_KEY_OCTETS {
    DEVICE_OCTETS_MAX
} else {
    ADMIN_KEY_OCTETS
};

/// Le plus grand jeton v2 possible.
const TOKEN_V2_OCTETS_MAX: usize =
    ENTETE_V2_OCTETS + LOGIN_OCTETS_MAX + HOLDER_OCTETS_MAX + MAC_OCTETS;

/// Le plus grand jeton binaire possible, toutes versions confondues.
pub const TOKEN_OCTETS_MAX: usize = TOKEN_V2_OCTETS_MAX;

// La version 2 est la plus grande : sinon `TOKEN_OCTETS_MAX` mentirait.
const _: () = assert!(TOKEN_V2_OCTETS_MAX > ENTETE_OCTETS + LOGIN_OCTETS_MAX + MAC_OCTETS);

/// Les bits de portée qu'un jeton v2 peut poser : les huit que [`Scope`] connaît.
const PORTEES_CONNUES: u32 = 0xff;

/// Ce que le même jeton occupe une fois écrit.
pub const ENCODED_OCTETS_MAX: usize = base64url::encoded_len(TOKEN_OCTETS_MAX);

/// La clé qui scelle les jetons.
///
/// **ELLE NE SE COMPARE PAS, ET NE S'AFFICHE PAS** : pas de `PartialEq`, pas de
/// `Debug` qui la montre. Une clé qui apparaît dans un journal n'est plus une
/// clé.
#[derive(Clone)]
pub struct Key {
    /// Le secret.
    octets: [u8; KEY_OCTETS_MIN],
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // **ON N'ÉCRIT PAS LA CLÉ, MÊME EN DÉBOGAGE.** C'est la seule chose que
        // cette implémentation a à faire, et elle la fait toujours.
        f.write_str("Key(<secret>)")
    }
}

impl Key {
    /// La clé que portent ces octets.
    ///
    /// # Errors
    ///
    /// [`Reason::BadKey`] pour une clé plus courte que [`KEY_OCTETS_MIN`].
    /// **C'est notre faute** : c'est la configuration du serveur qui la fournit.
    pub fn new(octets: &[u8]) -> Result<Self, Error> {
        let lus = octets
            .get(..KEY_OCTETS_MIN)
            .ok_or(Error::new(Reason::BadKey))?;
        let mut clef = [0_u8; KEY_OCTETS_MIN];
        for (ou, lu) in clef.iter_mut().zip(lus) {
            *ou = *lu;
        }
        Ok(Self { octets: clef })
    }

    /// Le secret, pour qui scelle DANS CETTE CRATE.
    ///
    /// **`pub(crate)` ET NON `pub`** : l'invitation se scelle avec la même clé
    /// que le jeton, et les deux vivent ici. L'ouvrir au-dehors ferait de cette
    /// clé une valeur qu'on se passe, et le premier journal venu la montrerait.
    pub(crate) const fn octets(&self) -> &[u8; KEY_OCTETS_MIN] {
        &self.octets
    }
}

/// Qui tient un jeton — ce que la version 2 ajoute.
///
/// # UNE LISTE FERMÉE
///
/// Trois cas, et aucun « autre » : un porteur qu'on ne sait pas nommer ne se
/// scelle pas, et un octet de sorte inconnu se refuse à la lecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder<'o> {
    /// Personne de désigné : un jeton ouvert par mot de passe, ou un jeton v1.
    Absent,
    /// Un appareil du compte, par son identifiant (ADR-282 S0, étape 25).
    Device(&'o str),
    /// Une clef d'administrateur, par son empreinte (ADR-282 D1, D3).
    AdminKey(&'o [u8; ADMIN_KEY_OCTETS]),
}

impl Holder<'_> {
    /// L'octet qui dit la sorte de porteur dans un jeton v2.
    const fn sorte(&self) -> u8 {
        match self {
            Self::Absent => 0,
            Self::Device(_) => 1,
            Self::AdminKey(_) => 2,
        }
    }

    /// Les octets qui désignent ce porteur.
    fn octets(&self) -> &[u8] {
        match self {
            Self::Absent => &[],
            Self::Device(id) => id.as_bytes(),
            Self::AdminKey(empreinte) => &empreinte[..],
        }
    }
}

/// Cette portée convient-elle à ce porteur ?
///
/// # DEUX RÈGLES, TIRÉES DES DÉCISIONS ET NON INVENTÉES ICI
///
/// 1. **L'administration n'est ouverte qu'à une clef d'administrateur.** Étape
///    25 d'`analyse-a-la-reception.md` : « un v2 sans appareil pour une portée
///    admin → refusé » ; QAA-2 d'ADR-282 : l'administrateur est une identité à
///    part, tenue par une clef dédiée, et non un appareil de courrier.
/// 2. **Une clef d'administrateur administre, et n'ouvre ni le courrier ni la
///    soumission** (ADR-282 D3) : au moins un bit `admin`, aucun bit `mail` ni
///    `submit`. Une clef sans droit d'administrer n'a aucune raison d'être dans
///    un jeton ; `observe` lui reste permis en plus.
///
/// Le jeton de l'outil local (QAA-14) reste donc en version 1 : aucune sorte de
/// porteur ne le nomme encore (question QAD-8).
///
/// **LES DEUX BITS DE CHAQUE DOMAINE SONT REGARDÉS**, et non le seul bit de
/// lecture : une portée lue d'un jeton peut porter l'écriture sans la lecture.
fn coherent(scope: Scope, holder: &Holder<'_>) -> bool {
    let touche = |area| scope.allows(area, Rights::Read) || scope.allows(area, Rights::Write);
    let administre = touche(Area::Admin);
    match holder {
        Holder::AdminKey(_) => administre && !touche(Area::Mail) && !touche(Area::Submit),
        Holder::Absent | Holder::Device(_) => !administre,
    }
}

/// Ce qu'un jeton dit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'o> {
    /// Le compte pour qui il vaut.
    pub login: &'o str,
    /// Ce qu'il ouvre.
    pub scope: Scope,
    /// Quand il cesse de valoir, en microsecondes depuis l'époque.
    pub expiry: u64,
    /// Ce qui l'identifie, pour qu'on puisse le révoquer.
    ///
    /// **SANS LUI, RÉVOQUER UN JETON REVIENDRAIT À RÉVOQUER LE COMPTE** : deux
    /// jetons du même compte avec la même expiration seraient identiques, et
    /// l'on ne saurait pas lequel refuser.
    pub nonce: u64,
    /// Qui le tient. Toujours [`Holder::Absent`] pour un jeton v1.
    pub holder: Holder<'o>,
}

/// Écrit un jeton scellé, en base64url.
///
/// Ce qui cloche dans un secret de scellement écrit en hexadécimal.
///
/// # POURQUOI TROIS CAS, ET NON UNE SEULE FAUTE
///
/// Celui qui lit ce refus est l'EXPLOITANT, et non un pair : il a écrit la
/// configuration, et il a le droit de savoir ce qu'il doit corriger. « le secret
/// est refusé » l'enverrait relire quarante caractères à la loupe.
///
/// C'est l'exact contraire de ce qu'on dit à un client de l'API, et pour la même
/// raison : ce qui apprend à qui sonde ne doit pas se dire, ce qui aide qui
/// répare doit se dire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProblem {
    /// Un nombre impair de chiffres : un octet s'écrit avec deux.
    OddLength,
    /// Un caractère qui n'est pas un chiffre hexadécimal.
    NotHex,
    /// Moins de [`KEY_OCTETS_MIN`] octets.
    ///
    /// **UNE CLÉ PLUS COURTE QUE LE SCEAU QU'ELLE PRODUIT** donnerait moins de
    /// sécurité que la taille du sceau ne le laisse croire.
    TooShort,
}

/// Lit un secret de scellement écrit en hexadécimal.
///
/// # IL VIT ICI PARCE QUE DEUX BINAIRES LE LISENT
///
/// Le serveur le lit pour vérifier les jetons, l'outil d'administration pour en
/// frapper. **Deux lectures de la même chaîne finiraient par différer** — l'une
/// acceptant une longueur impaire, l'autre non — et un secret réputé bon d'un
/// côté ne serait plus la même clé de l'autre.
///
/// # Errors
///
/// [`KeyProblem`] dit lequel des trois cas.
pub fn key_from_hex(texte: &str) -> Result<Key, KeyProblem> {
    if !texte.len().is_multiple_of(2) {
        return Err(KeyProblem::OddLength);
    }
    let mut octets = [0_u8; KEY_OCTETS_MIN];
    let mut combien = 0_usize;
    for paire in texte.as_bytes().chunks(2) {
        let valeur = core::str::from_utf8(paire)
            .ok()
            .and_then(|deux| u8::from_str_radix(deux, 16).ok())
            .ok_or(KeyProblem::NotHex)?;
        // **ON NE RETIENT QUE CE QUE LA CLÉ PORTE**, et l'on continue de LIRE le
        // reste : un chiffre fautif au-delà du trente-deuxième octet est une
        // faute de configuration, et la taire ferait accepter une chaîne que
        // l'exploitant croit correcte.
        if let Some(place) = octets.get_mut(combien) {
            *place = valeur;
        }
        combien = combien.saturating_add(1);
    }
    if combien < KEY_OCTETS_MIN {
        return Err(KeyProblem::TooShort);
    }
    Key::new(&octets).map_err(|_| KeyProblem::TooShort)
}

/// Rend du texte : l'alphabet de §5 de RFC 4648 est de l'ASCII, et l'appelant
/// n'a donc rien à convertir.
///
/// # Errors
///
/// [`Reason::BadToken`] pour un nom de compte vide ou trop long, une
/// expiration qui dépasse [`LIFETIME_MAX_US`], ou un porteur désigné — **la
/// version 1 ne sait pas l'écrire**, et le taire rendrait un jeton qui ne dit
/// plus qui le tient ; [`Reason::BufferTooSmall`] si `sortie` ne suffit pas.
pub fn issue<'o>(
    key: &Key,
    token: &Token<'_>,
    maintenant: u64,
    sortie: &'o mut [u8],
) -> Result<&'o str, Error> {
    let login = token.login.as_bytes();
    if login.is_empty() || login.len() > LOGIN_OCTETS_MAX {
        return Err(Error::new(Reason::BadToken));
    }
    if token.holder != Holder::Absent {
        return Err(Error::new(Reason::BadToken));
    }
    // **UNE VIE PLUS LONGUE QUE LA BORNE SE REFUSE À L'ÉMISSION.** La vérifier
    // seulement à la lecture laisserait circuler des jetons qu'on refuserait
    // ensuite sans que personne ne comprenne pourquoi.
    if token.expiry > maintenant.saturating_add(LIFETIME_MAX_US) {
        return Err(Error::new(Reason::BadToken));
    }

    let mut brut = [0_u8; TOKEN_OCTETS_MAX];
    // Le nom tient sous sa borne, donc ce total tient sous celle du jeton : la
    // découpe est bornée par construction, et une garde ici serait une branche
    // qu'aucun jeton ne peut emprunter.
    let longueur = ENTETE_OCTETS
        .saturating_add(login.len())
        .saturating_add(MAC_OCTETS);
    let (place, _) = brut.split_at_mut(longueur);
    ecrire_le_clair(place, token, login);

    let (clair, sceau) = place.split_at_mut(longueur.saturating_sub(MAC_OCTETS));
    let calcule = hmac_sha256(&key.octets, clair);
    for (ou, lu) in sceau.iter_mut().zip(calcule.iter()) {
        *ou = *lu;
    }
    let ecrit = base64url::encode(place, sortie)?;
    // **C'EST DE L'ASCII PAR CONSTRUCTION** : chaque octet sort de l'alphabet de
    // §5 de RFC 4648, qui n'en contient pas d'autre. Une garde ici serait une
    // branche qu'aucun jeton ne peut emprunter — et la cible de fuzz vérifie
    // justement que rien d'autre ne s'écrit.
    Ok(core::str::from_utf8(ecrit).unwrap_or_default())
}

/// Écrit la partie en clair d'un jeton.
fn ecrire_le_clair(place: &mut [u8], token: &Token<'_>, login: &[u8]) {
    // Les tableaux sont NOMMÉS : les enchaîner sans les lier les ferait
    // détruire avant que la chaîne ne les lise.
    let expiration = token.expiry.to_be_bytes();
    let identifiant = token.nonce.to_be_bytes();
    let tete = [VERSION, token.scope.bits()];
    let queue = [u8::try_from(login.len()).unwrap_or(0)];
    let tout = tete
        .iter()
        .chain(&expiration)
        .chain(&identifiant)
        .chain(&queue)
        .chain(login);
    for (ou, lu) in place.iter_mut().zip(tout) {
        *ou = *lu;
    }
}

/// Écrit un jeton v2 scellé, en base64url.
///
/// # Errors
///
/// [`Reason::BadToken`] pour un nom de compte vide ou trop long, une expiration
/// qui dépasse [`LIFETIME_MAX_US`], un identifiant d'appareil vide ou plus long
/// que [`DEVICE_OCTETS_MAX`], ou une portée qui ne convient pas au porteur
/// (voir [`Holder`]) ; [`Reason::BufferTooSmall`] si `sortie` ne suffit pas.
pub fn issue_v2<'o>(
    key: &Key,
    token: &Token<'_>,
    maintenant: u64,
    sortie: &'o mut [u8],
) -> Result<&'o str, Error> {
    let mauvais = Error::new(Reason::BadToken);
    let login = token.login.as_bytes();
    if login.is_empty() || login.len() > LOGIN_OCTETS_MAX {
        return Err(mauvais);
    }
    if token.expiry > maintenant.saturating_add(LIFETIME_MAX_US) {
        return Err(mauvais);
    }
    let porteur = token.holder.octets();
    if let Holder::Device(_) = token.holder
        && (porteur.is_empty() || porteur.len() > DEVICE_OCTETS_MAX)
    {
        return Err(mauvais);
    }
    // **LA RÈGLE SE TIENT À L'ÉMISSION COMME À LA LECTURE** : un jeton qu'on
    // refuserait ensuite ne doit pas sortir d'ici.
    if !coherent(token.scope, &token.holder) {
        return Err(mauvais);
    }

    let mut brut = [0_u8; TOKEN_V2_OCTETS_MAX];
    // Le nom et le porteur tiennent sous leurs bornes : le total tient sous
    // celle du jeton, et la découpe est bornée par construction.
    let longueur = ENTETE_V2_OCTETS
        .saturating_add(login.len())
        .saturating_add(porteur.len())
        .saturating_add(MAC_OCTETS);
    let (place, _) = brut.split_at_mut(longueur);
    ecrire_le_clair_v2(place, token, login, porteur);

    let (clair, sceau) = place.split_at_mut(longueur.saturating_sub(MAC_OCTETS));
    let calcule = hmac_sha256(&key.octets, clair);
    for (ou, lu) in sceau.iter_mut().zip(calcule.iter()) {
        *ou = *lu;
    }
    let ecrit = base64url::encode(place, sortie)?;
    // De l'ASCII par construction, comme pour la version 1.
    Ok(core::str::from_utf8(ecrit).unwrap_or_default())
}

/// Écrit la partie en clair d'un jeton v2.
fn ecrire_le_clair_v2(place: &mut [u8], token: &Token<'_>, login: &[u8], porteur: &[u8]) {
    let portees = u32::from(token.scope.bits()).to_be_bytes();
    let expiration = token.expiry.to_be_bytes();
    let identifiant = token.nonce.to_be_bytes();
    let tete = [VERSION_V2];
    // Les deux longueurs sont bornées par l'appelant, sous 256.
    let queue = [
        token.holder.sorte(),
        u8::try_from(login.len()).unwrap_or(0),
        u8::try_from(porteur.len()).unwrap_or(0),
    ];
    let tout = tete
        .iter()
        .chain(&portees)
        .chain(&expiration)
        .chain(&identifiant)
        .chain(&queue)
        .chain(login)
        .chain(porteur);
    for (ou, lu) in place.iter_mut().zip(tout) {
        *ou = *lu;
    }
}

/// Vérifie un jeton, et rend ce qu'il dit.
///
/// `sortie` reçoit le jeton décodé, et le nom de compte rendu y pointe.
///
/// # L'ORDRE EST TOUT
///
/// 1. on décode le base64url — et l'on refuse ce qui a plusieurs écritures ;
/// 2. on découpe la structure, **sans rien en croire** ;
/// 3. on vérifie le sceau, à temps constant ;
/// 4. **et alors seulement** on interprète les champs.
///
/// Intervertir 3 et 4 ferait agir sur une expiration, une portée ou un nom de
/// compte que personne n'a authentifiés — c'est-à-dire sur ce que l'attaquant a
/// écrit.
///
/// # Errors
///
/// [`Reason::BadToken`] pour tout ce qui ne se vérifie pas ;
/// [`Reason::TokenExpired`] pour un jeton authentique dont l'heure est passée ;
/// [`Reason::BufferTooSmall`] si `sortie` ne suffit pas.
pub fn verify<'o>(
    key: &Key,
    presente: &[u8],
    maintenant: u64,
    sortie: &'o mut [u8],
) -> Result<Token<'o>, Error> {
    // 1. Le décodage refuse déjà les écritures multiples.
    if presente.len() > ENCODED_OCTETS_MAX {
        return Err(Error::new(Reason::BadToken));
    }
    let brut = base64url::decode(presente, sortie)?;

    // 2. On découpe, sans rien croire.
    let longueur = brut.len();
    let coupe = longueur
        .checked_sub(MAC_OCTETS)
        .filter(|clair| *clair > ENTETE_OCTETS)
        .ok_or(Error::new(Reason::BadToken))?;
    // `checked_sub` a borné la coupe : la découpe ne peut pas déborder.
    let (clair, sceau) = brut.split_at(coupe);

    // 3. Le sceau, à temps constant — et AVANT de croire quoi que ce soit.
    verifier_le_sceau(key, clair, sceau)?;

    // 4. Maintenant, et seulement maintenant, on lit — selon la version que
    // le sceau vient d'authentifier.
    match clair.first() {
        Some(&VERSION_V2) => lire_le_clair_v2(clair, maintenant),
        _ => lire_le_clair(clair, maintenant),
    }
}

/// Interprète la partie en clair d'un jeton dont le sceau est vérifié.
fn lire_le_clair(clair: &[u8], maintenant: u64) -> Result<Token<'_>, Error> {
    let mauvais = Error::new(Reason::BadToken);
    // L'appelant a vérifié que la partie en clair dépasse l'en-tête : le nom de
    // compte fait donc au moins un octet, et la découpe ne peut pas déborder.
    let (entete, login) = clair.split_at(ENTETE_OCTETS);
    if entete.first() != Some(&VERSION) {
        return Err(mauvais);
    }
    let scope = Scope::from_bits(entete.get(1).copied().unwrap_or(0));
    let expiry = lire_huit(entete.get(2..10).unwrap_or_default());
    let nonce = lire_huit(entete.get(10..18).unwrap_or_default());
    // **LA LONGUEUR ANNONCÉE DOIT ÊTRE CELLE QU'ON A** : le sceau la couvre, donc
    // elle est authentique — mais un émetteur qui se tromperait produirait deux
    // jetons scellés désignant le même compte de deux façons.
    let annoncee = usize::from(entete.get(18).copied().unwrap_or(0));
    if annoncee != login.len() {
        return Err(mauvais);
    }
    // **LA BORNE DE L'ÉMISSION VAUT À LA LECTURE.** Depuis la version 2, le
    // tampon commun admet un jeton plus long : sans cette garde, un v1 scellé
    // pourrait porter un nom que `issue` aurait refusé d'écrire.
    if login.len() > LOGIN_OCTETS_MAX {
        return Err(mauvais);
    }
    let login = core::str::from_utf8(login).map_err(|_| mauvais)?;

    // **L'EXPIRATION SE JUGE APRÈS LE SCEAU, ET LA DIRE NE COÛTE RIEN** : un
    // jeton qu'on déclare expiré a forcément un sceau valide, sinon on n'en
    // serait pas là. Distinguer les deux fautes n'apprend donc rien à qui forge,
    // et apprend au client honnête qu'il doit se réauthentifier.
    if maintenant >= expiry {
        return Err(Error::new(Reason::TokenExpired));
    }
    Ok(Token {
        login,
        scope,
        expiry,
        nonce,
        holder: Holder::Absent,
    })
}

/// Interprète la partie en clair d'un jeton v2 dont le sceau est vérifié.
///
/// **TOUT CE QUI EST SCELLÉ N'EST PAS ADMIS** : le sceau dit que nous l'avons
/// écrit, pas que nous aurions dû. Un bit de portée réservé, une sorte de
/// porteur inconnue, une longueur qui ment ou une portée qui ne convient pas au
/// porteur se refusent ici comme à l'émission.
fn lire_le_clair_v2(clair: &[u8], maintenant: u64) -> Result<Token<'_>, Error> {
    let mauvais = Error::new(Reason::BadToken);
    let (entete, noms) = clair.split_at_checked(ENTETE_V2_OCTETS).ok_or(mauvais)?;
    let portees = lire_huit(entete.get(1..5).unwrap_or_default());
    let expiry = lire_huit(entete.get(5..13).unwrap_or_default());
    let nonce = lire_huit(entete.get(13..21).unwrap_or_default());
    let sorte = entete.get(21).copied().unwrap_or(u8::MAX);
    let taille_du_login = usize::from(entete.get(22).copied().unwrap_or(0));
    let taille_du_porteur = usize::from(entete.get(23).copied().unwrap_or(0));

    if portees & !u64::from(PORTEES_CONNUES) != 0 {
        return Err(mauvais);
    }
    // Sous 0xff par la garde précédente : la conversion ne peut pas échouer.
    let scope = Scope::from_bits(u8::try_from(portees).unwrap_or(0));

    // **LES DEUX LONGUEURS ANNONCÉES DOIVENT ÊTRE CELLES QU'ON A** : un nom plus
    // long que ce qui reste, ou un porteur qui n'occupe pas exactement la suite,
    // se refuse — deux écritures scellées d'un même jeton seraient une de trop.
    let (login, porteur) = noms.split_at_checked(taille_du_login).ok_or(mauvais)?;
    if porteur.len() != taille_du_porteur {
        return Err(mauvais);
    }
    // La borne de l'émission vaut à la lecture, comme en version 1.
    if login.is_empty() || login.len() > LOGIN_OCTETS_MAX {
        return Err(mauvais);
    }
    let login = core::str::from_utf8(login).map_err(|_| mauvais)?;
    let holder = match sorte {
        0 if porteur.is_empty() => Holder::Absent,
        1 if !porteur.is_empty() && porteur.len() <= DEVICE_OCTETS_MAX => {
            Holder::Device(core::str::from_utf8(porteur).map_err(|_| mauvais)?)
        }
        2 => Holder::AdminKey(porteur.try_into().map_err(|_| mauvais)?),
        _ => return Err(mauvais),
    };
    if !coherent(scope, &holder) {
        return Err(mauvais);
    }

    if maintenant >= expiry {
        return Err(Error::new(Reason::TokenExpired));
    }
    Ok(Token {
        login,
        scope,
        expiry,
        nonce,
        holder,
    })
}

/// Le nombre gros-boutiste que portent ces huit octets.
fn lire_huit(octets: &[u8]) -> u64 {
    let mut valeur = 0_u64;
    for octet in octets {
        valeur = (valeur << 8) | u64::from(*octet);
    }
    valeur
}

/// Le sceau est-il celui de cette partie en clair ?
///
/// **LA COMPARAISON NE S'ARRÊTE JAMAIS PLUS TÔT** — voir [`egales`]. Un `==` sur
/// des tranches s'arrête au premier octet qui diffère, et le temps qu'il met dit
/// combien d'octets étaient bons.
fn verifier_le_sceau(key: &Key, clair: &[u8], sceau: &[u8]) -> Result<(), Error> {
    match egales(&hmac_sha256(&key.octets, clair), sceau) {
        true => Ok(()),
        false => Err(Error::new(Reason::BadToken)),
    }
}

/// Ce jeton ouvre-t-il ce que la route demande ?
///
/// `voulue` est ce que [`Resource::scope`] rend : `None` pour une ressource qui
/// n'exige rien.
///
/// [`Resource::scope`]: crate::Resource::scope
///
/// # Errors
///
/// [`Reason::Forbidden`] si la portée du jeton ne contient pas celle qu'on
/// demande. **Elle se répond en 404**, comme une ressource absente : la
/// distinguer dirait « cette ressource existe » à qui n'a pas le droit de le
/// savoir.
pub fn authorize(token: &Token<'_>, voulue: Option<Scope>) -> Result<(), Error> {
    let Some(voulue) = voulue else {
        return Ok(());
    };
    match token.scope.contains(voulue) {
        true => Ok(()),
        false => Err(Error::new(Reason::Forbidden)),
    }
}

/// Le jeton que porte un champ `Authorization`.
///
/// # LE NOM DU SCHÉMA EST INSENSIBLE À LA CASSE, ET LE JETON NE L'EST PAS
///
/// §11.1 de RFC 9110 : le schéma se compare sans égard à la casse. Le refuser
/// écarterait des clients conformes qui écrivent `bearer`. Le jeton qui suit,
/// lui, est un identifiant opaque : y toucher le changerait.
///
/// # Errors
///
/// [`Reason::BadToken`] pour un champ qui ne porte pas de jeton porteur.
pub fn bearer(valeur: &[u8]) -> Result<&[u8], Error> {
    const SCHEMA: &[u8] = b"bearer ";
    let mauvais = Error::new(Reason::BadToken);
    let (dit, reste) = valeur.split_at_checked(SCHEMA.len()).ok_or(mauvais)?;
    if !dit
        .iter()
        .zip(SCHEMA)
        .all(|(lu, attendu)| lu.eq_ignore_ascii_case(attendu))
    {
        return Err(mauvais);
    }
    // **UN SEUL ESPACE, ET RIEN D'AUTRE APRÈS** : §11.4 tolère des espaces
    // supplémentaires, mais les accepter donnerait deux écritures d'un même
    // en-tête — et c'est la valeur entière qu'un journal ou un cache retient. Un
    // jeton ne porte de toute façon aucune espace.
    match reste.is_empty() || reste.contains(&b' ') {
        true => Err(mauvais),
        false => Ok(reste),
    }
}

#[cfg(test)]
mod tests;
