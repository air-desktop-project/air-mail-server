// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce qu'une ligne du journal des exécutions écrit.

use core::num::{NonZeroU32, NonZeroU64};
use std::string::String;
use std::vec;
use std::vec::Vec;

use ams_api::{Event, Reader};

use super::{
    AGENT_OCTETS_MAX, Action, Auteur, Cible, IDENTIFIANT_OCTETS_MAX, Issue, Ligne,
    MESSAGE_ID_OCTETS_MAX, MessageId, Motif, Regle, ecrire, taille,
};

/// Toutes les issues : les deux sans motif, et les deux autres avec chaque
/// motif.
fn toutes_les_issues() -> Vec<Issue> {
    let mut issues = vec![Issue::Fait, Issue::Suspendu];
    for motif in Motif::TOUS {
        issues.push(Issue::Retenu(motif));
        issues.push(Issue::Echec(motif));
    }
    issues
}

fn un(valeur: u64) -> NonZeroU64 {
    NonZeroU64::new(valeur).expect("non nul")
}

fn un32(valeur: u32) -> NonZeroU32 {
    NonZeroU32::new(valeur).expect("non nul")
}

fn ecrite(ligne: &Ligne<'_>) -> String {
    let mut place = vec![0_u8; taille(ligne)];
    String::from_utf8(ecrire(ligne, &mut place).expect("assez de place").to_vec()).expect("utf-8")
}

fn ligne<'a>(cible: Cible<'a>, message_id: Option<&'a str>) -> Ligne<'a> {
    Ligne {
        quand: 1_798_675_200,
        regle: Regle::nouvelle("r-7", un(3)).expect("identifiant"),
        auteur: Auteur::utilisateur("d-1").expect("appareil"),
        cible,
        message_id: message_id.map(|id| MessageId::nouveau(id).expect("licite")),
        action: Action::Deplacer,
        issue: Issue::Fait,
    }
}

#[test]
fn un_rangement_au_depot() {
    let cible = Cible::par_nom_unique("Archives", "1798675200.M1P2.ici").expect("cible");
    assert_eq!(
        ecrite(&ligne(cible, Some("m1@example.net"))),
        r#"{"at":1798675200,"rule":"r-7","version":3,"origin":"user","agent":null,"device":"d-1","mailbox":"Archives","uidValidity":null,"uid":null,"unique":"1798675200.M1P2.ici","messageId":"m1@example.net","messageIdTruncated":false,"action":"move","outcome":"done","reason":null}"#
    );
}

#[test]
fn un_message_designe_par_son_uid() {
    let cible = Cible::par_uid("INBOX", un32(1_700_000_000), un32(42)).expect("cible");
    let mut une = ligne(cible, None);
    une.action = Action::Notifier;
    une.issue = Issue::Retenu(Motif::Quarantaine);
    une.auteur = Auteur::agent("assistant", "d-2").expect("agent");
    assert_eq!(
        ecrite(&une),
        r#"{"at":1798675200,"rule":"r-7","version":3,"origin":"agent","agent":"assistant","device":"d-2","mailbox":"INBOX","uidValidity":1700000000,"uid":42,"unique":null,"messageId":null,"messageIdTruncated":false,"action":"notify","outcome":"held","reason":"quarantine"}"#
    );
}

#[test]
fn chaque_action_et_chaque_issue_a_son_nom() {
    let noms: Vec<&str> = Action::TOUTES.iter().map(|action| action.nom()).collect();
    assert_eq!(noms, ["move", "mark", "label", "notify"]);
    let issues = [
        Issue::Fait,
        Issue::Retenu(Motif::Sensible),
        Issue::Suspendu,
        Issue::Echec(Motif::Stockage),
    ];
    let noms: Vec<&str> = issues.iter().map(|issue| issue.nom()).collect();
    assert_eq!(noms, ["done", "held", "suspended", "failed"]);
    let motifs: Vec<Option<Motif>> = issues.iter().map(|issue| issue.motif()).collect();
    assert_eq!(
        motifs,
        [None, Some(Motif::Sensible), None, Some(Motif::Stockage)]
    );
    let codes: Vec<&str> = Motif::TOUS.iter().map(|motif| motif.code()).collect();
    assert_eq!(
        codes,
        [
            "quarantine",
            "sensitive",
            "notify_rate",
            "target_missing",
            "storage"
        ]
    );
}

#[test]
fn chaque_combinaison_s_ecrit_et_se_relit() {
    let cible = Cible::par_nom_unique("Junk", "u").expect("cible");
    for action in Action::TOUTES {
        for issue in toutes_les_issues() {
            let mut une = ligne(cible, Some("m@x"));
            une.action = action;
            une.issue = issue;
            let texte = ecrite(&une);
            assert!(texte.contains(&std::format!(r#""action":"{}""#, action.nom())));
            assert!(texte.contains(&std::format!(r#""outcome":"{}""#, issue.nom())));
            let motif = issue.motif().map_or(String::from("null"), |motif| {
                std::format!(r#""{}""#, motif.code())
            });
            assert!(texte.ends_with(&std::format!(r#""reason":{motif}}}"#)));
            relire(texte.as_bytes());
        }
    }
}

#[test]
fn un_identifiant_vide_n_est_pas_une_regle() {
    assert_eq!(Regle::nouvelle("", un(1)), None);
    let regle = Regle::nouvelle("a", un(9)).expect("identifiant");
    assert_eq!(regle.id(), "a");
    assert_eq!(regle.version().get(), 9);
}

#[test]
fn une_boite_ou_un_nom_vides_ne_designent_rien() {
    assert_eq!(Cible::par_uid("", un32(1), un32(1)), None);
    assert_eq!(Cible::par_nom_unique("", "u"), None);
    assert_eq!(Cible::par_nom_unique("INBOX", ""), None);
    let cible = Cible::par_uid("INBOX", un32(1), un32(1)).expect("cible");
    assert_eq!(cible.boite(), "INBOX");
    let cible = Cible::par_nom_unique("Archives", "u").expect("cible");
    assert_eq!(cible.boite(), "Archives");
}

#[test]
fn un_tampon_trop_petit_se_refuse_a_chaque_etape() {
    let par_nom = Cible::par_nom_unique("Archives", "u.1").expect("cible");
    let par_uid = Cible::par_uid("INBOX", un32(7), un32(8)).expect("cible");
    let agent = Auteur::agent("a", "d").expect("agent");
    let titulaire = Auteur::utilisateur("d").expect("appareil");
    for (cible, message_id, issue, auteur) in [
        (par_nom, Some("m@example.net"), Issue::Fait, titulaire),
        (par_nom, None, Issue::Echec(Motif::CibleAbsente), agent),
        (
            par_uid,
            Some("m@example.net"),
            Issue::Retenu(Motif::Quarantaine),
            agent,
        ),
        (par_uid, None, Issue::Suspendu, titulaire),
    ] {
        let mut une = ligne(cible, message_id);
        une.issue = issue;
        une.auteur = auteur;
        let entier = ecrite(&une).len();
        for longueur in 0..entier {
            let mut place = vec![0_u8; longueur];
            assert!(ecrire(&une, &mut place).is_err(), "{longueur}");
        }
    }
}

/// Relit une ligne écrite avec le lecteur de l'API, et rend ses chaînes
/// désechappées dans l'ordre : c'est la preuve que la ligne est un document
/// JSON que l'API sait rendre tel quel.
fn relire(octets: &[u8]) -> Vec<String> {
    let mut lecteur = Reader::new(octets);
    let mut chaines = Vec::new();
    while let Some(evenement) = lecteur.read().expect("JSON valide") {
        if let Event::Text(texte) = evenement {
            let mut place = vec![0_u8; texte.raw().len()];
            chaines.push(String::from(texte.unescape(&mut place).expect("place")));
        }
    }
    chaines
}

/// Un générateur déterministe : les essais de propriété de ce dépôt n'ont pas
/// de dépendance, et leur graine est fixe pour qu'un échec se rejoue.
struct Alea(u64);

impl Alea {
    fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Un texte non vide, tiré d'un alphabet hostile : contrôles, guillemets,
    /// barre oblique inverse, renversement de sens, invisibles, nul.
    fn texte(&mut self) -> String {
        const ALPHABET: &[char] = &[
            'a', 'f', '0', '9', 'Z', '.', '@', '\n', '\r', '\u{1b}', '"', '\\', 'é', '\u{202e}',
            '\u{200b}', ' ', '%', '{', '}', '\u{0}', '\u{1f}', '\u{7f}', '\u{fffd}', '𝒜',
            '\u{2028}', '\u{2029}', '\u{85}', '\u{9b}', '\u{2066}', '\u{2069}', '\u{feff}',
        ];
        // Soixante caractères de quatre octets au plus : le nom unique tient
        // toujours sous la borne.
        let longueur = usize::try_from(self.suivant() % 60).unwrap_or(0).max(1);
        let taille_alphabet = u64::try_from(ALPHABET.len()).unwrap_or(1);
        (0..longueur)
            .map(|_| {
                let tire = self.suivant().checked_rem(taille_alphabet).unwrap_or(0);
                let rang = usize::try_from(tire).unwrap_or(0);
                ALPHABET[rang]
            })
            .collect()
    }

    /// Un texte comme [`Alea::texte`], coupé à 64 octets au plus : la borne du
    /// nom d'agent et de l'identifiant d'appareil. Jamais vide : le premier
    /// caractère tient toujours.
    fn texte_court(&mut self) -> String {
        let mut texte = self.texte();
        let mut fin = texte.len().min(64);
        while !texte.is_char_boundary(fin) {
            fin = fin.saturating_sub(1);
        }
        texte.truncate(fin);
        texte
    }

    /// Un `Message-ID` licite : de 1 à 64 octets de `!` à `~`.
    fn identifiant(&mut self) -> String {
        let longueur = usize::try_from(self.suivant() % 64).unwrap_or(0).max(1);
        (0..longueur)
            .map(|_| {
                let tire = u8::try_from(self.suivant() % 94).unwrap_or(0);
                char::from(b'!'.saturating_add(tire))
            })
            .collect()
    }
}

/// Ce qui ne doit jamais paraître brut dans une ligne : contrôles C0, DEL et
/// C1, invisibles, contrôles de sens, séparateurs de ligne Unicode.
fn trompe_l_oeil(caractere: char) -> bool {
    matches!(
        caractere,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// **QUOI QUE L'EXPÉDITEUR AIT MIS DANS SON `Message-ID`**, et quoi que
/// portent les noms, la ligne tient dans [`taille`], se relit, et rend
/// chaque chaîne telle qu'elle a été donnée : aucun texte ne s'échappe de son
/// champ pour en fabriquer un autre.
#[test]
fn aucun_texte_ne_sort_de_son_champ() {
    let mut alea = Alea(0x5eed_7a1b_2c3d_4e5f);
    for tour in 0..2_000_u64 {
        let id = alea.texte();
        let boite = alea.texte();
        let unique = alea.texte();
        let message_id = alea.identifiant();
        let agent = alea.texte_court();
        let appareil = alea.texte_court();
        let auteur = if tour % 5 == 0 {
            Auteur::utilisateur(&appareil).expect("appareil")
        } else {
            Auteur::agent(&agent, &appareil).expect("agent")
        };
        let issues = toutes_les_issues();
        let issue = issues[usize::try_from((tour / 4) % 12).unwrap_or(0)];
        let cible = if tour % 2 == 0 {
            Cible::par_nom_unique(&boite, &unique).expect("non vides")
        } else {
            Cible::par_uid(&boite, un32(1), un32(u32::MAX)).expect("non vide")
        };
        let une = Ligne {
            quand: alea.suivant(),
            regle: Regle::nouvelle(&id, un(alea.suivant().max(1))).expect("non vide"),
            auteur,
            cible,
            message_id: (tour % 3 != 0)
                .then(|| MessageId::nouveau(&message_id).expect("identifiant licite")),
            action: Action::TOUTES[usize::try_from(tour % 4).unwrap_or(0)],
            issue,
        };
        let mut place = vec![0_u8; taille(&une)];
        let octets = ecrire(&une, &mut place).expect("la taille suffit");
        assert!(octets.starts_with(br#"{"at":"#));
        assert!(
            !octets.contains(&b'\n') && !octets.contains(&b'\r'),
            "tour {tour}"
        );
        let texte = core::str::from_utf8(octets).expect("utf-8");
        assert!(
            texte.chars().all(|caractere| !trompe_l_oeil(caractere)),
            "tour {tour} : {texte}"
        );
        let chaines = relire(octets);
        let mut attendues: Vec<&str> = vec![&id, une.auteur.origine()];
        if tour % 5 != 0 {
            attendues.push(&agent);
        }
        attendues.push(&appareil);
        attendues.push(&boite);
        if tour % 2 == 0 {
            attendues.push(&unique);
        }
        if tour % 3 != 0 {
            attendues.push(&message_id);
        }
        attendues.push(une.action.nom());
        attendues.push(une.issue.nom());
        if let Some(motif) = une.issue.motif() {
            attendues.push(motif.code());
        }
        assert_eq!(chaines, attendues, "tour {tour}");
    }
}

/// Le pire cas de [`taille`] : chaque octet de chaque texte s'écrit en six.
#[test]
fn la_taille_couvre_le_pire_echappement() {
    let pire: String = std::iter::repeat_n('\u{1}', 300).collect();
    let pire_unique: String = std::iter::repeat_n('\u{1}', IDENTIFIANT_OCTETS_MAX).collect();
    let pire_id: String = std::iter::repeat_n('"', MESSAGE_ID_OCTETS_MAX + 7).collect();
    let pire_agent: String = std::iter::repeat_n('\u{1}', AGENT_OCTETS_MAX).collect();
    let pire_appareil: String =
        std::iter::repeat_n('\u{1}', ams_api::TOKEN_DEVICE_OCTETS_MAX).collect();
    let cible = Cible::par_nom_unique(&pire, &pire_unique).expect("non vides");
    let une = Ligne {
        quand: u64::MAX,
        regle: Regle::nouvelle(&pire, un(u64::MAX)).expect("non vide"),
        auteur: Auteur::agent(&pire_agent, &pire_appareil).expect("agent"),
        cible,
        message_id: Some(MessageId::nouveau(&pire_id).expect("licite")),
        action: Action::Etiqueter,
        issue: Issue::Retenu(Motif::DebitDeNotification),
    };
    let mut place = vec![0_u8; taille(&une)];
    let octets = ecrire(&une, &mut place).expect("la taille suffit");
    assert_eq!(relire(octets).len(), 10);
    let cible = Cible::par_uid(&pire, un32(u32::MAX), un32(u32::MAX)).expect("non vide");
    let une = Ligne { cible, ..une };
    let mut place = vec![0_u8; taille(&une)];
    assert!(ecrire(&une, &mut place).is_ok());
}

#[test]
fn un_message_id_illicite_est_refuse() {
    assert_eq!(MessageId::nouveau(""), None);
    // Un octet illicite au-delà de la borne refuse quand même le tout.
    let illicite_au_loin: String = std::iter::repeat_n('a', MESSAGE_ID_OCTETS_MAX + 3)
        .chain(std::iter::once(' '))
        .collect();
    assert_eq!(MessageId::nouveau(&illicite_au_loin), None);
    for illicite in [
        "a b@x",
        "a\nb@x",
        "a\rb@x",
        "a\u{0}b",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{202e}b",
        "é@x",
        "a\u{200b}b",
    ] {
        assert_eq!(MessageId::nouveau(illicite), None, "{illicite:?}");
    }
    assert_eq!(
        MessageId::nouveau("<m1@example.net>").map(|id| id.texte()),
        Some("<m1@example.net>")
    );
}

#[test]
fn un_nom_unique_trop_long_ne_designe_rien() {
    let trop_long: String = std::iter::repeat_n('u', IDENTIFIANT_OCTETS_MAX + 1).collect();
    let au_plus: String = std::iter::repeat_n('u', IDENTIFIANT_OCTETS_MAX).collect();
    assert_eq!(Cible::par_nom_unique("INBOX", &trop_long), None);
    assert!(Cible::par_nom_unique("INBOX", &au_plus).is_some());
}

/// Une boîte au nom trompeur s'écrit échappée, et se relit telle quelle.
#[test]
fn un_nom_de_boite_trompeur_est_echappe() {
    let boite = "Arch\u{202e}ives\u{85}\u{2028}\u{2066}\u{200b}\u{7f}";
    let cible = Cible::par_nom_unique(boite, "u").expect("cible");
    let texte = ecrite(&ligne(cible, None));
    assert!(
        texte.contains(r#""mailbox":"Arch\u202eives\u0085\u2028\u2066\u200b\u007f""#),
        "{texte}"
    );
    assert_eq!(
        relire(texte.as_bytes()).get(3).map(String::as_str),
        Some(boite)
    );
}

/// QRL1-11 (a) : un `Message-ID` de plus de 998 octets s'écrit tronqué, et la
/// ligne le dit ; à 998 exactement, il s'écrit entier.
#[test]
fn un_message_id_trop_long_est_tronque_et_le_dit() {
    let au_plus: String = std::iter::repeat_n('a', MESSAGE_ID_OCTETS_MAX).collect();
    let entier = MessageId::nouveau(&au_plus).expect("licite");
    assert_eq!(entier.texte().len(), MESSAGE_ID_OCTETS_MAX);
    assert!(!entier.tronque());

    let trop_long: String = std::iter::repeat_n('b', MESSAGE_ID_OCTETS_MAX + 1).collect();
    let tronque = MessageId::nouveau(&trop_long).expect("licite");
    assert_eq!(
        Some(tronque.texte()),
        trop_long.get(..MESSAGE_ID_OCTETS_MAX)
    );
    assert!(tronque.tronque());

    let cible = Cible::par_nom_unique("INBOX", "u").expect("cible");
    let mut une = ligne(cible, None);
    une.message_id = Some(tronque);
    let texte = ecrite(&une);
    assert!(texte.contains(r#""messageIdTruncated":true"#), "{texte}");
    assert_eq!(
        relire(texte.as_bytes()).get(5).map(String::len),
        Some(MESSAGE_ID_OCTETS_MAX)
    );
    une.message_id = Some(entier);
    assert!(ecrite(&une).contains(r#""messageIdTruncated":false"#));
}

/// L'auteur : un appareil toujours, sous la borne du jeton ; un agent nommé,
/// sous sa borne.
#[test]
fn un_auteur_sans_appareil_ou_trop_long_n_en_est_pas_un() {
    let appareil_max: String = std::iter::repeat_n('d', ams_api::TOKEN_DEVICE_OCTETS_MAX).collect();
    let appareil_trop: String =
        std::iter::repeat_n('d', ams_api::TOKEN_DEVICE_OCTETS_MAX + 1).collect();
    let agent_max: String = std::iter::repeat_n('a', AGENT_OCTETS_MAX).collect();
    let agent_trop: String = std::iter::repeat_n('a', AGENT_OCTETS_MAX + 1).collect();

    assert_eq!(Auteur::utilisateur(""), None);
    assert_eq!(Auteur::utilisateur(&appareil_trop), None);
    let titulaire = Auteur::utilisateur(&appareil_max).expect("appareil");
    assert_eq!(titulaire.origine(), "user");
    assert_eq!(titulaire.nom_de_l_agent(), None);
    assert_eq!(titulaire.appareil(), appareil_max);

    assert_eq!(Auteur::agent("", "d"), None);
    assert_eq!(Auteur::agent(&agent_trop, "d"), None);
    assert_eq!(Auteur::agent("a", ""), None);
    assert_eq!(Auteur::agent("a", &appareil_trop), None);
    let agent = Auteur::agent(&agent_max, "d").expect("agent");
    assert_eq!(agent.origine(), "agent");
    assert_eq!(agent.nom_de_l_agent(), Some(agent_max.as_str()));
    assert_eq!(agent.appareil(), "d");
}
