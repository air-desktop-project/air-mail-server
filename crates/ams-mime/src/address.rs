//! Le domaine d'un champ d'adresse (RFC 5322 §3.4).
//!
//! # Ce que cette tranche couvre, et pourquoi elle s'arrête là
//!
//! **Le domaine, et rien d'autre.** DMARC (C9) a besoin d'une seule chose du
//! champ `From:` : le domaine de son adresse. La partie locale, le nom
//! d'affichage, les groupes, les mots encodés — rien de tout cela ne change le
//! verdict, et écrire une grammaire d'adresse entière pour en tirer un domaine
//! serait écrire, pour l'occasion, la moitié la plus délicate de la RFC 5322.
//!
//! # Un `From:` qui porte plusieurs adresses est REFUSÉ
//!
//! RFC 5322 en autorise plusieurs ; RFC 7489 §6.6.1 dit qu'un receveur peut
//! alors refuser le message. C'est ce qu'on fait, et c'est le seul choix sûr :
//! avec deux auteurs, il y a deux domaines, deux politiques, et rien pour dire
//! laquelle s'applique. Choisir la première reviendrait à laisser l'expéditeur
//! choisir laquelle on vérifie.
//!
//! # Les commentaires se traversent, ils ne se recopient pas
//!
//! `jean(le vrai)@example.com` est licite (RFC 5322 §3.2.2). Le commentaire se
//! saute — parenthèses imbriquées comprises — mais s'il COUPE le domaine, on
//! refuse : recoller les morceaux demanderait un tampon, et cette crate n'alloue
//! pas.
//!
//! # UNE SEULE FONCTION DÉLIMITE L'ADRESSE, POUR TOUS SES LECTEURS (0.2.78)
//!
//! [`author_domain`] (DMARC), [`named_addresses`] (le JSON des clients HTTP) et
//! l'`ENVELOPE` d'IMAP lisaient l'adresse d'un élément chacun à sa façon :
//! `sole_address` prenait le PREMIER `<` et le DERNIER `>`, les deux autres
//! s'arrêtaient au PREMIER `>`. Sur `From: <victime@banque.test>pirate@attaquant.test>`,
//! DMARC évaluait `attaquant.test` pendant que le client affichait
//! `victime@banque.test` — revue de sécurité du 2026-12-17, défaut M1.
//!
//! Les trois passent désormais par `delimiter_adresse`, qui REFUSE ce qu'il ne
//! sait pas délimiter sans ambiguïté : un chevron jamais fermé, un `<` dans
//! l'adresse, un `>` ou une `)` égarés, autre chose que du blanc ou un
//! commentaire après le `>`, deux arobases hors chaîne et hors commentaire, une
//! chaîne ou un commentaire jamais fermés. L'affichage, lui, rend alors
//! l'élément ENTIER comme adresse, sans nom.
//!
//! # CE QUE CETTE CRATE NE GARANTIT PAS, ET QUI LE GARANTIT
//!
//! Un refus d'[`author_domain`] ne dit PAS que rien d'utilisable ne s'affiche :
//! `amis: victime@banque.test;`, `victime@banque.test, x@y.test`,
//! `victime@banque.test (` ou `<victime@banque(x).test>` sont refusés ici, et un
//! client y montre pourtant `victime@banque.test`. Ne rien évaluer sur ces
//! formes ferait sortir de DMARC un `From:` que la 0.2.77 jugeait — revue du
//! 2026-12-17, défaut B1. C'est l'appelant qui ferme ce trou : le vérificateur
//! DMARC d'`ams-loop-tokio` juge le domaine qui suit chaque `@` (et `＠`) de
//! chaque champ `From:`, sous plusieurs formes de la valeur — noms de groupe,
//! noms d'affichage et commentaires compris, car [`named_addresses`] saute le
//! nom d'un groupe —, et retient le plus sévère ; un domaine lu hors de
//! l'adresse y voit sa politique plafonnée à `quarantine`. Le détail est dans
//! `lire_domaines` (`crates/ams-loop-tokio/src/dmarc.rs`).

use crate::Error;
use crate::decode::decode_encoded_words;

/// Le domaine de l'adresse d'un champ, `From:` en particulier.
///
/// `value` est la valeur brute du champ, **encore pliée** — c'est-à-dire ce que
/// rend [`crate::Field::raw_value`].
///
/// # Errors
///
/// [`Error::NoAddress`] s'il n'y a pas d'adresse lisible,
/// [`Error::MultipleAddresses`] s'il y en a plusieurs.
pub fn author_domain(value: &[u8]) -> Result<&[u8], Error> {
    let adresse = sole_address(value)?;
    let arobase = dernier_arobase(adresse).ok_or(Error::NoAddress)?;

    // UNE ADRESSE A UNE PARTIE LOCALE. `@example.com` n'en est pas une, et
    // rendre son domaine ferait vérifier la politique d'un domaine que personne
    // n'a écrit comme auteur.
    let locale = adresse.get(..arobase).unwrap_or_default();
    if sans_commentaires_est_vide(locale) {
        return Err(Error::NoAddress);
    }

    let apres = adresse.get(arobase.saturating_add(1)..).unwrap_or_default();
    let fin = apres
        .iter()
        .position(|octet| !est_octet_de_domaine(*octet))
        .unwrap_or(apres.len());
    let domaine = apres.get(..fin).unwrap_or_default();
    if domaine.is_empty() {
        return Err(Error::NoAddress);
    }
    // Ce qui suit le domaine ne peut être QUE du blanc et des commentaires. Un
    // commentaire au milieu d'un domaine le couperait en deux, et recoller les
    // morceaux demanderait un tampon que cette crate n'a pas.
    if !sans_commentaires_est_vide(apres.get(fin..).unwrap_or_default()) {
        return Err(Error::NoAddress);
    }
    Ok(domaine)
}

/// Un octet qu'un `dot-atom` ou un `domain-literal` peut porter.
///
/// **NI GUILLEMET NI CONTRE-OBLIQUE** (0.2.78, défaut M-a) : `ban"q"ue.test` se
/// jugeait tel quel — aucune politique à ce nom — pendant que l'`ENVELOPE`
/// défaisait les guillemets et montrait `banque.test`. Un domaine qui en porte
/// n'est pas un domaine ; le vérificateur DMARC juge alors ce qui s'affiche.
fn est_octet_de_domaine(octet: u8) -> bool {
    (0x21..=0x7E).contains(&octet)
        && !matches!(
            octet,
            b'(' | b')' | b'<' | b'>' | b',' | b'@' | b'"' | b'\\'
        )
}

/// Ce qui reste ne porte-t-il que du blanc et des commentaires ?
fn sans_commentaires_est_vide(morceau: &[u8]) -> bool {
    let mut profondeur = 0_u32;
    let mut echappe = false;
    for octet in morceau {
        if echappe {
            echappe = false;
            continue;
        }
        match octet {
            b'\\' if profondeur > 0 => echappe = true,
            b'(' => profondeur = profondeur.saturating_add(1),
            b')' => profondeur = profondeur.saturating_sub(1),
            _ if profondeur > 0 => {}
            b' ' | b'\t' | b'\r' | b'\n' => {}
            _ => return false,
        }
    }
    profondeur == 0
}

/// L'adresse d'un champ qui n'en porte qu'une.
///
/// Rend ce qui est entre chevrons s'il y en a, la valeur nettoyée sinon.
///
/// `value` est la valeur brute du champ, **encore pliée** — c'est-à-dire ce que
/// rend [`crate::Field::raw_value`].
///
/// # LE NOM D'AFFICHAGE NE FAIT PAS PARTIE DE L'ADRESSE
///
/// `"Votre banque" <pirate@example.test>` rend `pirate@example.test`. Le nom est
/// choisi par celui qui écrit et ne prouve rien ; l'adresse est la seule partie
/// qu'un lecteur peut recouper avec ce qu'il connaît.
///
/// # LA MÊME ADRESSE QUE CELLE QU'ON AFFICHE, OU RIEN
///
/// La délimitation est celle de [`named_addresses`] et de l'`ENVELOPE` : une
/// seule fonction pour les trois. Ce qu'elle ne sait pas délimiter sans
/// ambiguïté — `<victime@banque.test>pirate@attaquant.test>` en est le modèle —
/// est REFUSÉ ici, au lieu d'en tirer une adresse que l'affichage ne montrerait
/// pas.
///
/// # Errors
///
/// [`Error::NoAddress`] s'il n'y a pas d'adresse lisible — ou si elle est
/// ambiguë, ou si la valeur est un groupe (§3.6.2 : un `From:` est une liste de
/// boîtes, pas de groupes) ;
/// [`Error::MultipleAddresses`] s'il y en a plusieurs — §3.6.2 de RFC 5322
/// l'admet pour un `From:`, et en choisir une désignerait alors un auteur que le
/// message ne désigne pas.
pub fn sole_address(value: &[u8]) -> Result<&[u8], Error> {
    // LE MÊME DÉCOUPAGE QUE LES LISTES : une virgule, un `:` ou un `;` entre
    // guillemets, dans un commentaire ou entre chevrons n'en est pas un.
    let (element, separateur, _) = decouper(value);
    match separateur {
        // UNE VIRGULE HORS GUILLEMETS ET HORS COMMENTAIRE SÉPARE DEUX
        // ADRESSES. Avec deux auteurs, il y a deux domaines, deux politiques,
        // et rien pour dire laquelle s'applique.
        Some(b',') => Err(Error::MultipleAddresses),
        // UN GROUPE N'EST L'AUTEUR DE RIEN : son nom n'est pas une adresse, et
        // ses membres en seraient plusieurs — ou aucun.
        Some(_) => Err(Error::NoAddress),
        None => delimiter_adresse(element).map(|une| une.address),
    }
}

/// Le nom et l'adresse d'UN élément, ou le refus s'ils ne se délimitent pas
/// sans ambiguïté.
///
/// **C'EST LA SEULE FONCTION QUI DIT OÙ EST L'ADRESSE.** [`sole_address`] (donc
/// [`author_domain`] et [`bare_address`]), [`named_addresses`] et l'`ENVELOPE`
/// d'IMAP la consultent toutes ; deux règles finiraient par désigner deux
/// adresses, et c'est ce qui s'est produit (défaut M1, 2026-12-17).
///
/// Un élément sans chevron est son adresse tout entier. Avec un chevron, ce qui
/// le précède est le nom, ce qu'il enferme l'adresse, et ce qui suit le `>` ne
/// peut être que du blanc et des commentaires.
///
/// # Errors
///
/// [`Error::MultipleAddresses`] si un second `<` suit l'adresse fermée ;
/// [`Error::NoAddress`] pour tout le reste de ce qui est ambigu : chaîne ou
/// commentaire jamais fermés, `>` ou `)` égarés, chevron jamais fermé, `<` dans
/// l'adresse, texte après le `>`, plus d'une arobase hors chaîne et hors
/// commentaire.
pub(crate) fn delimiter_adresse(element: &[u8]) -> Result<NamedAddress<'_>, Error> {
    // ── AVANT LE CHEVRON : le nom, ou l'adresse entière s'il n'y en a pas ───
    let mut arobases = 0_usize;
    let mut i = 0_usize;
    let ouvrant = loop {
        match prochain_nu(element, i)? {
            None => {
                return une_arobase_au_plus(arobases).map(|()| NamedAddress {
                    name: &[],
                    address: element,
                });
            }
            Some((rang, b'<')) => break rang,
            Some((_, b'>' | b')')) => return Err(Error::NoAddress),
            Some((rang, octet)) => {
                arobases = arobases.saturating_add(usize::from(octet == b'@'));
                i = rang.saturating_add(1);
            }
        }
    };
    // ── ENTRE LES CHEVRONS : l'adresse, jusqu'au PREMIER `>` nu ─────────────
    //
    // Un `>` entre guillemets ou dans un commentaire n'en est pas un — c'est
    // aussi la règle de `fin_d_angle`, qui découpe les listes.
    let mut arobases = 0_usize;
    let mut i = ouvrant.saturating_add(1);
    let fermant = loop {
        match prochain_nu(element, i)? {
            Some((rang, b'>')) => break rang,
            // Un chevron jamais fermé, ou un chevron DANS l'adresse : il n'y a
            // plus une seule lecture possible.
            None | Some((_, b'<' | b')')) => return Err(Error::NoAddress),
            Some((rang, octet)) => {
                arobases = arobases.saturating_add(usize::from(octet == b'@'));
                i = rang.saturating_add(1);
            }
        }
    };
    une_arobase_au_plus(arobases)?;
    // ── APRÈS LE `>` : du blanc et des commentaires, RIEN D'AUTRE ───────────
    //
    // `<victime@banque.test>pirate@attaquant.test>` : un lecteur s'arrête au
    // premier `>`, un autre au dernier. Refuser est la seule lecture que
    // personne ne peut retourner.
    let mut i = fermant.saturating_add(1);
    while let Some((rang, octet)) = prochain_nu(element, i)? {
        match octet {
            b' ' | b'\t' | b'\r' | b'\n' => i = rang.saturating_add(1),
            b'<' => return Err(Error::MultipleAddresses),
            _ => return Err(Error::NoAddress),
        }
    }
    Ok(NamedAddress {
        name: element.get(..ouvrant).unwrap_or_default(),
        address: element
            .get(ouvrant.saturating_add(1)..fermant)
            .unwrap_or_default(),
    })
}

/// Une adresse porte une arobase hors chaîne et hors commentaire — au plus.
///
/// `pirate@attaquant.test victime@banque.test` en porte deux : le domaine
/// serait celui de la DERNIÈRE, et ce qu'un client affiche commencerait par la
/// première.
fn une_arobase_au_plus(arobases: usize) -> Result<(), Error> {
    if arobases > 1 {
        return Err(Error::NoAddress);
    }
    Ok(())
}

/// Le prochain octet NU — hors chaîne citée et hors commentaire — à partir de
/// `depuis`, avec son rang.
///
/// # Errors
///
/// [`Error::NoAddress`] si une chaîne ou un commentaire s'ouvre et ne se ferme
/// pas : ce qui suit n'a plus de sens, et mieux vaut le dire que deviner.
fn prochain_nu(texte: &[u8], depuis: usize) -> Result<Option<(usize, u8)>, Error> {
    let mut i = depuis;
    while let Some(octet) = texte.get(i).copied() {
        i = match octet {
            b'"' => chaine_fermee(texte, i).ok_or(Error::NoAddress)?,
            b'(' => commentaire_ferme(texte, i).ok_or(Error::NoAddress)?,
            _ => return Ok(Some((i, octet))),
        };
    }
    Ok(None)
}

/// Le rang du dernier `@` hors guillemets et hors commentaire.
///
/// **Le DERNIER** : une partie locale entre guillemets peut en porter un, et
/// `"a@b"@example.com` a pour domaine `example.com`.
fn dernier_arobase(adresse: &[u8]) -> Option<usize> {
    let mut profondeur = 0_u32;
    let mut entre_guillemets = false;
    let mut echappe = false;
    let mut trouve = None;

    for (rang, octet) in adresse.iter().enumerate() {
        if echappe {
            echappe = false;
            continue;
        }
        match octet {
            b'\\' if entre_guillemets || profondeur > 0 => echappe = true,
            b'"' if profondeur == 0 => entre_guillemets = !entre_guillemets,
            _ if entre_guillemets => {}
            b'(' => profondeur = profondeur.saturating_add(1),
            b')' => profondeur = profondeur.saturating_sub(1),
            _ if profondeur > 0 => {}
            b'@' => trouve = Some(rang),
            _ => {}
        }
    }
    trouve
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tests_usurpation;

/// L'adresse d'un champ, **nue** — sans le blanc, ni ce qui l'entoure.
///
/// # POURQUOI `sole_address` NE SUFFIT PAS À CE QU'ON AFFICHE OU À QUI L'ON REMET
///
/// `sole_address` sert d'abord à trouver un DOMAINE : sans chevrons, elle rend la
/// valeur entière — blanc de bordure, plis et commentaires compris —, parce que
/// le découpage du domaine écarte ensuite ce qui traîne. C'est juste pour ce
/// qu'elle sert, et faux dès que la valeur est rendue à un client ou employée
/// pour désigner une boîte.
///
/// `From: jean @ example.test` en sortirait tel quel, et il ne désigne personne.
///
/// **CE QU'ON REND ICI PORTE UNE AROBASE ET RIEN QUI NE FASSE QUE L'ENTOURER** :
/// pas de blanc, pas de commentaire, pas de chevron, pas de virgule.
#[must_use]
pub fn bare_address(value: &[u8]) -> Option<&[u8]> {
    let adresse = sole_address(value).ok()?;
    let blanc = |octet: &u8| matches!(*octet, b' ' | b'\t' | b'\r' | b'\n');
    let debut = adresse.iter().position(|octet| !blanc(octet))?;
    let fin = adresse
        .iter()
        .rposition(|octet| !blanc(octet))
        .map_or(debut, |rang| rang.saturating_add(1));
    let nu = adresse
        .get(debut..fin)
        .expect("deux rangs de cette tranche, dans l'ordre");
    let propre = !nu
        .iter()
        .any(|octet| blanc(octet) || matches!(*octet, b'(' | b')' | b'<' | b'>' | b','));
    (propre && nu.contains(&b'@')).then_some(nu)
}

/// Le nom d'affichage de cette valeur laisse-t-il voir une AUTRE adresse ?
///
/// Vrai s'il porte une arobase nue — hors guillemets et hors commentaire —, à
/// moins d'être l'adresse elle-même, à la casse près : bien des clients écrivent
/// `jean@d.test <jean@d.test>`. Vrai aussi pour ce qui ne se délimite pas.
pub(crate) fn nom_montre_une_autre_adresse(value: &[u8], adresse: &[u8]) -> bool {
    !delimiter_adresse(value).is_ok_and(|une| {
        dernier_arobase(une.name).is_none() || une.name.trim_ascii().eq_ignore_ascii_case(adresse)
    })
}

/// Les éléments d'un champ de LISTE d'adresses (`To:`, `Cc:`, `Bcc:`).
///
/// Rend chaque élément tel qu'il est écrit — nom d'affichage compris. C'est à
/// l'appelant d'en tirer une adresse, et de décider ce qu'il fait d'un élément
/// dont il n'y arrive pas.
///
/// # POURQUOI L'ITÉRATEUR NE JETTE PAS CE QU'IL NE SAIT PAS LIRE
///
/// Un destinataire qu'on écarterait en silence ferait remettre le message à moins
/// de monde que l'expéditeur ne l'a demandé, **sans que rien ne le dise**. Rendre
/// l'élément tel quel laisse l'appelant refuser tout le dépôt, ce qui est la seule
/// réponse honnête pour une soumission.
///
/// # LES GROUPES SE TRAVERSENT
///
/// §3.4 de RFC 5322 admet `amis: jean@example.test, marie@example.test;`. Le nom
/// du groupe n'est pas une adresse et ne se rend pas ; ses membres, oui.
#[must_use]
pub fn address_elements(value: &[u8]) -> AddressElements<'_> {
    AddressElements { reste: value }
}

/// Les éléments d'une liste d'adresses, un par un.
#[derive(Debug, Clone, Copy)]
pub struct AddressElements<'a> {
    /// Ce qu'il reste à parcourir.
    reste: &'a [u8],
}

impl<'a> Iterator for AddressElements<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            if self.reste.is_empty() {
                return None;
            }
            let (element, _, apres) = decouper(self.reste);
            self.reste = apres;
            let nu = element.trim_ascii();
            if !nu.is_empty() {
                return Some(nu);
            }
        }
    }
}

/// Coupe le premier élément d'une liste, et rend ce qui suit.
///
/// **ON PARCOURT UNE FOIS, ET L'ON DÉLIMITE EN CHEMIN.** Découper d'abord sur les
/// virgules couperait un groupe en deux, et une virgule entre guillemets, dans un
/// commentaire ou entre chevrons n'en est pas une.
///
/// Rend aussi le séparateur qui l'a coupé : un élément que `:` termine est le
/// NOM d'un groupe, et non une adresse.
fn decouper(valeur: &[u8]) -> (&[u8], Option<u8>, &[u8]) {
    let mut i = 0_usize;
    while i < valeur.len() {
        match valeur.get(i).copied().unwrap_or(0) {
            b'"' => i = fin_de_chaine(valeur, i),
            b'(' => i = fin_de_commentaire(valeur, i),
            b'<' => i = fin_d_angle(valeur, i),
            // §3.4 : `:` ouvre un groupe, `;` le ferme. Ni l'un ni l'autre ne
            // porte d'adresse, et ce qui les entoure en porte.
            separateur @ (b',' | b';' | b':') => {
                let element = valeur.get(..i).unwrap_or_default();
                let apres = valeur.get(i.saturating_add(1)..).unwrap_or_default();
                return (element, Some(separateur), apres);
            }
            _ => i = i.saturating_add(1),
        }
    }
    (valeur, None, &[])
}

/// Une adresse d'une liste, et le nom qui l'accompagne — tels qu'ils sont écrits.
///
/// Les deux sont BRUTS : guillemets, commentaires, plis et mots encodés
/// compris. [`write_display_name`] et [`write_addr_spec`] en tirent ce qu'ils
/// valent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedAddress<'a> {
    /// Ce qui précède le chevron ouvrant ; vide sans chevron, et vide quand
    /// l'élément ne se délimite pas sans ambiguïté.
    pub name: &'a [u8],
    /// Ce qui est entre les chevrons ; l'élément entier sans eux, ou quand il
    /// ne se délimite pas sans ambiguïté (voir [`sole_address`]).
    pub address: &'a [u8],
}

/// Les adresses d'un champ `From:`, `To:`, `Cc:`… avec leur nom d'affichage.
///
/// # LES GROUPES SE TRAVERSENT, ET LEUR NOM NE SE REND PAS
///
/// `amis: jean@example.test, marie@example.test;` rend deux adresses, et
/// `undisclosed-recipients:;` n'en rend aucune — ce qui est exactement ce que
/// le champ désigne. Le nom d'un groupe n'est l'adresse de personne : le rendre
/// comme tel ferait écrire un client à « amis ».
#[must_use]
pub fn named_addresses(value: &[u8]) -> NamedAddresses<'_> {
    NamedAddresses { reste: value }
}

/// Les adresses d'une liste, une par une, avec leur nom.
#[derive(Debug, Clone, Copy)]
pub struct NamedAddresses<'a> {
    /// Ce qu'il reste à parcourir.
    reste: &'a [u8],
}

impl<'a> Iterator for NamedAddresses<'a> {
    type Item = NamedAddress<'a>;

    fn next(&mut self) -> Option<NamedAddress<'a>> {
        loop {
            if self.reste.is_empty() {
                return None;
            }
            let (element, separateur, apres) = decouper(self.reste);
            self.reste = apres;
            let nu = element.trim_ascii();
            if separateur == Some(b':') || nu.is_empty() {
                continue;
            }
            return Some(lire_element(nu));
        }
    }
}

/// Sépare le nom de l'adresse, pour l'AFFICHER.
///
/// # CE QUI NE SE DÉLIMITE PAS SE REND ENTIER, SANS NOM
///
/// La délimitation est celle de [`sole_address`]. Quand elle refuse,
/// l'élément entier devient l'adresse : un client montre alors
/// `<victime@banque.test>pirate@attaquant.test>` tel quel, et non
/// `victime@banque.test` découpé à sa place. Le jeter serait taire un auteur
/// que le message nomme.
///
/// **Ce rendu ne suffit pas à protéger** : un client peut encore y lire
/// `banque.test`. C'est pourquoi le vérificateur DMARC ne se fie ni à ce rendu
/// ni au seul refus de [`author_domain`] : il lit chaque domaine de la valeur
/// entière.
pub(crate) fn lire_element(element: &[u8]) -> NamedAddress<'_> {
    delimiter_adresse(element).unwrap_or(NamedAddress {
        name: &[],
        address: element,
    })
}

/// Écrit ce qu'un nom d'affichage VAUT, et rend ce qu'il occupe.
///
/// Les guillemets et leurs échappements défaits, les commentaires sautés, les
/// plis effacés, chaque suite de blancs réduite à un seul — puis les mots
/// encodés de la RFC 2047 décodés. `work` reçoit l'étape intermédiaire ; il
/// doit être aussi grand que `name`, et `out` deux fois plus (voir
/// [`crate::decoded_max`]).
///
/// # UN MOT ENCODÉ ENTRE GUILLEMETS SE DÉCODE AUSSI
///
/// §5 de RFC 2047 l'interdit, et une bonne part des logiciels l'écrit quand
/// même : `"=?utf-8?Q?Jos=C3=A9?=" <jose@example.test>`. Ne pas le décoder
/// afficherait la soupe encodée à la place du nom, sans rien gagner — un nom
/// d'affichage n'engage à rien.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] si `work` ou `out` ne suffit pas.
pub fn write_display_name(name: &[u8], work: &mut [u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut ecrits = 0_usize;
    let mut blanc = false;
    let mut pousser = |octet: u8, blanc: &mut bool| -> Result<(), Error> {
        if *blanc && ecrits > 0 {
            *work.get_mut(ecrits).ok_or(Error::BufferTooSmall)? = b' ';
            ecrits = ecrits.saturating_add(1);
        }
        *blanc = false;
        *work.get_mut(ecrits).ok_or(Error::BufferTooSmall)? = octet;
        ecrits = ecrits.saturating_add(1);
        Ok(())
    };
    let mut i = 0_usize;
    while i < name.len() {
        let octet = name.get(i).copied().unwrap_or(0);
        match octet {
            b'(' => {
                i = fin_de_commentaire(name, i);
                blanc = true;
            }
            b' ' | b'\t' | b'\r' | b'\n' => {
                blanc = true;
                i = i.saturating_add(1);
            }
            b'"' => {
                let fin = fin_de_chaine(name, i);
                let mut j = i.saturating_add(1);
                // Le contenu s'arrête avant le guillemet fermant — ou au bout
                // d'une chaîne que rien ne ferme.
                let bout = match name.get(fin.saturating_sub(1)) {
                    Some(b'"') if fin > i.saturating_add(1) => fin.saturating_sub(1),
                    _ => fin,
                };
                while j < bout {
                    let dedans = name.get(j).copied().unwrap_or(0);
                    let (vaut, saut) = match dedans {
                        b'\\' => (name.get(j.saturating_add(1)).copied().unwrap_or(b'\\'), 2),
                        _ => (dedans, 1),
                    };
                    j = j.saturating_add(saut);
                    match vaut {
                        // LE PLI S'EFFACE : le blanc qui le suit est déjà là.
                        b'\r' | b'\n' => {}
                        b' ' | b'\t' => blanc = true,
                        _ => pousser(vaut, &mut blanc)?,
                    }
                }
                i = fin;
            }
            _ => {
                pousser(octet, &mut blanc)?;
                i = i.saturating_add(1);
            }
        }
    }
    decode_encoded_words(work.get(..ecrits).unwrap_or_default(), out)
}

/// Écrit une adresse sans ce qui ne fait que l'entourer, et rend ce qu'elle
/// occupe : commentaires, blancs et plis ôtés, chaînes citées gardées telles
/// quelles.
///
/// `jean (le vrai) @ example.test` vaut `jean@example.test` (§3.4.1 de RFC
/// 5322 admet le blanc et les commentaires autour de chaque morceau).
///
/// # Errors
///
/// [`Error::BufferTooSmall`] si `out` ne suffit pas — la longueur de `address`
/// suffit toujours.
pub fn write_addr_spec(address: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut ecrits = 0_usize;
    let mut i = 0_usize;
    while i < address.len() {
        let octet = address.get(i).copied().unwrap_or(0);
        let fin = match octet {
            b'(' => {
                i = fin_de_commentaire(address, i);
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => {
                i = i.saturating_add(1);
                continue;
            }
            b'"' => fin_de_chaine(address, i),
            _ => i.saturating_add(1),
        };
        let morceau = address.get(i..fin).unwrap_or_default();
        let place = out
            .get_mut(ecrits..ecrits.saturating_add(morceau.len()))
            .ok_or(Error::BufferTooSmall)?;
        place.copy_from_slice(morceau);
        ecrits = ecrits.saturating_add(morceau.len());
        i = fin;
    }
    Ok(ecrits)
}

/// Les trois lecteurs qui disent OÙ S'ARRÊTE ce qui n'est pas une adresse.
///
/// # ILS VIVENT ICI PARCE QUE DEUX DÉCOUPAGES EN DÉPENDENT
///
/// Une liste d'adresses se coupe sur les virgules — mais une virgule entre
/// guillemets, dans un commentaire ou entre chevrons n'en est pas une. C'est la
/// seule règle difficile du découpage, et elle tient dans ces trois lecteurs.
///
/// L'`ENVELOPE` d'IMAP et la liste des destinataires d'une soumission coupent la
/// même chose. **Deux copies de cette règle finiraient par différer**, et deux
/// vues d'un même message désigneraient alors des destinataires différents.
/// Le squelette de boucle, lui, se réécrit sans danger : c'est ce qu'il parcourt
/// qui est délicat, pas la façon de le parcourir.
/// Le rang qui suit la chaîne citée commençant en `debut`.
pub(crate) fn fin_de_chaine(texte: &[u8], debut: usize) -> usize {
    chaine_fermee(texte, debut).unwrap_or(texte.len())
}

/// Le rang qui suit la chaîne citée commençant en `debut`, si elle se ferme.
fn chaine_fermee(texte: &[u8], debut: usize) -> Option<usize> {
    let mut i = debut.saturating_add(1);
    while i < texte.len() {
        match texte.get(i).copied().unwrap_or(0) {
            b'\\' => i = i.saturating_add(2),
            b'"' => return Some(i.saturating_add(1)),
            _ => i = i.saturating_add(1),
        }
    }
    None
}

/// Le rang qui suit le commentaire commençant en `debut`, imbrications
/// comprises.
pub(crate) fn fin_de_commentaire(texte: &[u8], debut: usize) -> usize {
    commentaire_ferme(texte, debut).unwrap_or(texte.len())
}

/// Le rang qui suit le commentaire commençant en `debut`, s'il se ferme.
fn commentaire_ferme(texte: &[u8], debut: usize) -> Option<usize> {
    let mut profondeur = 0_usize;
    let mut i = debut;
    while i < texte.len() {
        match texte.get(i).copied().unwrap_or(0) {
            b'\\' => i = i.saturating_add(2),
            b'(' => {
                profondeur = profondeur.saturating_add(1);
                i = i.saturating_add(1);
            }
            b')' => {
                profondeur = profondeur.saturating_sub(1);
                i = i.saturating_add(1);
                if profondeur == 0 {
                    return Some(i);
                }
            }
            _ => i = i.saturating_add(1),
        }
    }
    None
}

/// Le rang qui suit l'adresse entre chevrons commençant en `debut`.
///
/// **Le PREMIER `>` hors chaîne ET HORS COMMENTAIRE** : c'est la règle de
/// `delimiter_adresse`, et deux règles feraient lire deux adresses. Jusqu'à
/// 0.2.77, un `>` dans un commentaire fermait ici l'adresse, et pas dans
/// `sole_address`.
pub(crate) fn fin_d_angle(texte: &[u8], debut: usize) -> usize {
    let mut i = debut.saturating_add(1);
    while i < texte.len() {
        match texte.get(i).copied().unwrap_or(0) {
            b'"' => i = fin_de_chaine(texte, i),
            b'(' => i = fin_de_commentaire(texte, i),
            b'>' => return i.saturating_add(1),
            _ => i = i.saturating_add(1),
        }
    }
    texte.len()
}
