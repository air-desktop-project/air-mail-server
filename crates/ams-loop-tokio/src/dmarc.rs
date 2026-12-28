//! DMARC : l'alignement d'un message qui arrive, et ce qu'on en fait (C9).
//!
//! # C'est ici qu'un message peut être REFUSÉ pour ce qu'il prétend être
//!
//! SPF et DKIM ne refusent rien par eux-mêmes : le premier parle de
//! l'enveloppe, le second d'une signature, et aucun des deux ne dit quoi que ce
//! soit de l'auteur affiché. DMARC les rapproche du `From:` — et c'est le seul
//! endroit du serveur où un message est refusé **pour ce qu'il prétend être**.
//!
//! # Trois choses doivent être réunies, et l'absence d'une seule suffit
//!
//! Le domaine du `From:`, une liste de suffixes publics, et un résolveur. Si
//! l'une manque, DMARC n'évalue rien — et le serveur le dit au démarrage plutôt
//! que de laisser croire à une protection qui n'existe pas.
//!
//! # La quarantaine REMET, et c'est pourquoi elle n'attend pas `enforce`
//!
//! `p=quarantine` demande de traiter le message comme suspect : la remise le
//! met dans un dossier nommé, s'il en a un. Le refuser serait faire plus que ce
//! que le domaine a demandé.
//!
//! [`DmarcResult::designated`] dit ce que le DOMAINE demande ;
//! [`DmarcResult::applies`], ce que ce SERVEUR oppose. Les deux existent parce
//! que les deux décisions ne coûtent pas la même chose : refuser perd le message
//! si l'on se trompe — cela se découvre en observation — tandis que mettre de
//! côté ne perd rien.

use std::string::String;
use std::vec::Vec;

use ams_dmarc::{
    Assessment, Authentication, FailureOptions, POLICY_NAME_MAX, Policy, PublicSuffix, Record,
    Suffixes, Verdict, evaluate, policy_name,
};
use ams_mime::{Limits as MimeLimits, Message, author_domain};

use crate::reports::PolitiqueLue;
use crate::resolver::{Resolver, Txt};

/// Ce que DMARC a conclu d'un message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcVerdict {
    /// Un mécanisme a réussi **et** s'aligne.
    Pass,
    /// Aucun ne l'a fait.
    Fail,
    /// Le domaine ne publie pas de politique — la moitié d'internet.
    NoPolicy,
    /// La politique n'a pas pu être résolue. Le pair peut réessayer.
    TempError,
    /// Aucun domaine ne se lit : pas de `From:` (remis), un `From:` ou un
    /// en-tête illisibles (quarantaine désignée), ou trop de domaines pour les
    /// juger tous ([`DOMAINES_JUGES_MAX`], `reject` désigné).
    ///
    /// Un `From:` à plusieurs auteurs n'en relève plus (0.2.78) : chaque
    /// domaine est jugé, et le plus sévère l'emporte (RFC 7489 §6.6.1).
    Unusable,
}

/// Ce qu'on a conclu, et ce qu'on en fait.
#[derive(Debug, Clone)]
pub struct DmarcResult {
    /// Le domaine du `From:`, s'il a pu être lu.
    pub domain: String,
    /// Le verdict.
    pub verdict: DmarcVerdict,
    /// Ce que le domaine demande pour un message non aligné.
    pub policy: Policy,
    /// Le domaine DÉSIGNE-T-IL ce message ?
    ///
    /// Faux quand le verdict passe, quand le domaine ne demande rien, ou quand
    /// le tirage de `pct=` a désigné ce message pour être épargné.
    ///
    /// # CE N'EST PAS `applies`, ET LA DIFFÉRENCE EST TOUT LE SUJET
    ///
    /// Celui-ci dit ce que le DOMAINE demande ; `applies` dit ce que CE SERVEUR
    /// oppose, c'est-à-dire la même chose plus le réglage `enforce`.
    ///
    /// Les deux existent parce que les deux décisions ne se prennent pas au même
    /// prix. **Refuser perd le message** si l'on se trompe : cela se découvre en
    /// observation, et c'est `applies`. **Mettre de côté ne perd rien** : le
    /// message est remis, dans un dossier que son destinataire ouvre quand il
    /// veut, et cela n'a donc pas à attendre `enforce`.
    ///
    /// Le tirage de `pct=` est fait UNE fois, et les deux le lisent : deux
    /// tirages feraient mettre de côté un message qu'on n'aurait pas refusé.
    pub designated: bool,
    /// La politique doit-elle s'appliquer à CE message, ICI ?
    ///
    /// C'est [`DmarcResult::designated`] **et** `enforce`.
    pub applies: bool,
    /// De quoi rapporter ce message, quand il y avait une politique à lire.
    ///
    /// **`None` veut dire qu'il n'y a rien à rapporter** : un domaine qui ne
    /// publie pas de politique n'attend pas de rapport, et lui en envoyer un
    /// serait du courrier qu'il n'a pas demandé.
    pub report: Option<PourRapport>,
}

/// Ce qu'un rapport dira de la politique qu'on a lue, et à qui.
#[derive(Debug, Clone)]
pub struct PourRapport {
    /// La politique **telle qu'elle a été lue**.
    pub published: PolitiqueLue,
    /// La liste `rua=`, telle quelle. Vide s'il n'y en avait pas.
    pub destinations: String,
    /// La liste `ruf=`, telle quelle. Vide s'il n'y en avait pas.
    pub failure_destinations: String,
    /// `fo=` — quand ce domaine veut un rapport d'échec.
    pub failure_options: FailureOptions,
    /// DKIM s'alignait-il ?
    pub dkim: Verdict,
    /// SPF s'alignait-il ?
    pub spf: Verdict,
}

/// Ce qu'un message a obtenu de SPF et de DKIM.
#[derive(Debug, Clone, Default)]
pub struct Authenticated {
    /// Le domaine de l'enveloppe, si SPF a rendu `pass`.
    pub spf: Option<String>,
    /// Les domaines dont une signature a été vérifiée.
    pub dkim: Vec<String>,
}

/// De quoi évaluer DMARC.
#[derive(Debug, Clone)]
pub struct DmarcChecker {
    resolveur: Resolver,
    /// La liste des suffixes publics, telle qu'un fichier la porte.
    ///
    /// Partagée par toutes les connexions : elle ne change pas pendant qu'on
    /// sert, et la recopier par message coûterait quelques centaines de
    /// kibioctets à chaque fois.
    suffixes: std::sync::Arc<Vec<u8>>,
    /// Faut-il opposer la politique, ou seulement la consigner ?
    enforce: bool,
    /// Les scelleurs ARC crus, en minuscules. **Vide par défaut** : ARC se
    /// vérifie et se consigne sans rien changer.
    arc_trusted: std::sync::Arc<Vec<String>>,
}

impl DmarcChecker {
    /// Prépare un évaluateur.
    #[must_use]
    pub fn new(resolveur: Resolver, suffixes: std::sync::Arc<Vec<u8>>, enforce: bool) -> Self {
        Self {
            resolveur,
            suffixes,
            enforce,
            arc_trusted: std::sync::Arc::new(Vec::new()),
        }
    }

    /// Nomme les scelleurs ARC dont on croit la parole.
    ///
    /// **Sans eux, ARC ne change aucune décision** : une chaîne valide prouve
    /// que personne ne l'a altérée, pas que son scelleur dit vrai.
    #[must_use]
    pub fn with_arc_trusted_sealers(mut self, sealers: Vec<String>) -> Self {
        self.arc_trusted = std::sync::Arc::new(sealers);
        self
    }

    /// Ce scelleur est-il cru ?
    #[must_use]
    pub fn trusts_arc_sealer(&self, sealer: &str) -> bool {
        ams_arc::sealer_is_trusted(sealer.as_bytes(), &self.arc_trusted)
    }

    /// Faut-il passer outre CET échec DMARC sur la foi de CETTE chaîne ?
    ///
    /// Le `dkim=pass` qu'affirme le scelleur s'aligne selon le `adkim=` que
    /// le domaine publie, et la liste des suffixes du serveur — la même règle
    /// que pour une signature vérifiée ici.
    #[must_use]
    pub fn arc_override(
        &self,
        dmarc: &DmarcResult,
        arc: &crate::dkim::ArcResult,
    ) -> ams_arc::Override {
        let issue = ams_arc::Outcome {
            validation: arc.validation,
            failure: arc.failure,
            instances: arc.instances,
            sealer: arc.sealer.as_bytes(),
            results: &arc.results,
        };
        let mode = dmarc
            .report
            .as_ref()
            .map(|pour| pour.published.dkim_alignment)
            .unwrap_or_default();
        let liste = Suffixes::new(&self.suffixes);
        ams_arc::dmarc_override(
            &issue,
            &self.arc_trusted,
            dmarc.domain.as_bytes(),
            |d, from| ams_dmarc::aligned(mode, d, from, &liste),
        )
    }

    /// Évalue un message.
    ///
    /// `entetes` est le bloc d'en-tête retenu pendant que le corps s'écoulait.
    ///
    /// # UN `From:` AMBIGU EST JUGÉ SUR TOUT CE QU'IL LAISSE LIRE (0.2.78)
    ///
    /// Chaque domaine que `lire_domaines` lit dans les champs `From:` — ce
    /// qui suit chaque `@`, sous plusieurs formes de la valeur, dans les deux
    /// lectures de l'en-tête — est jugé ; s'il y en a plusieurs — adresse mal
    /// délimitée, plusieurs adresses, groupe, nom d'affichage qui porte une
    /// arobase, plusieurs champs `From:` —, le résultat retenu est le PLUS
    /// SÉVÈRE : un seul `p=reject` désigné suffit à refuser, s'il vient de
    /// l'adresse (hors de l'adresse, il est plafonné à `quarantine`). C'est ce
    /// que §6.6.1 de RFC 7489 prévoit pour un `From:` à plusieurs domaines.
    ///
    /// La première écriture de 0.2.78 tenait ces formes pour inutilisables et
    /// les remettait : un `From:` que la 0.2.77 jugeait sur `banque.test`, et
    /// refusait sous `p=reject`, passait alors (revue du 2026-12-17, B1).
    ///
    /// [`DmarcVerdict::Unusable`] ne reste que pour un message sans `From:`
    /// (remis), un `From:` ou un en-tête d'où AUCUN domaine ne se lit
    /// (quarantaine désignée, P1), ou plus de [`DOMAINES_JUGES_MAX`] domaines
    /// (`reject` désigné).
    pub async fn verdict(&self, entetes: &[u8], auth: &Authenticated) -> DmarcResult {
        let inutilisable = DmarcResult {
            domain: String::new(),
            verdict: DmarcVerdict::Unusable,
            policy: Policy::None,
            designated: false,
            applies: false,
            report: None,
        };
        match auteurs(entetes) {
            Auteurs::Aucun => inutilisable,
            Auteurs::Illisible => DmarcResult {
                // **FERMÉ PAR DÉFAUT** (revue de `751381d9`, P1) : un `From:`
                // dont aucun domaine ne se lit, ou un en-tête illisible, n'entre
                // pas dans la boîte de réception. La trace dit `permerror` ; la
                // disposition est une QUARANTAINE désignée — et, faute de
                // dossier de quarantaine, la boucle refuse si ce serveur oppose
                // (`connection.rs`).
                domain: String::new(),
                verdict: DmarcVerdict::Unusable,
                policy: Policy::Quarantine,
                designated: true,
                applies: self.enforce,
                report: None,
            },
            Auteurs::Un(lu) => self.evaluer(lu, auth).await,
            Auteurs::Plusieurs(premier, reste) => {
                let mut pire = self.evaluer(premier, auth).await;
                for domaine in reste {
                    let juge = self.evaluer(domaine, auth).await;
                    pire = plus_severe(pire, juge);
                }
                pire
            }
            Auteurs::Trop => DmarcResult {
                // **TROP DE DOMAINES POUR LES JUGER TOUS** : en juger une partie
                // laisserait l'expéditeur cacher la banque derrière dix leurres.
                // On rend la disposition la plus sévère sans l'attribuer à un
                // domaine : inutilisable (`permerror` dans la trace), mais
                // `reject` désigné, et opposé si ce serveur oppose. En
                // observation (`enforce` faux), rien n'est opposé : le message
                // est remis, marqué `permerror`, et aucun rapport ne part.
                domain: String::new(),
                verdict: DmarcVerdict::Unusable,
                policy: Policy::Reject,
                designated: true,
                applies: self.enforce,
                report: None,
            },
        }
    }

    /// Évalue DMARC pour UN domaine d'auteur.
    ///
    /// Un domaine lu HORS de l'adresse (nom d'affichage, commentaire, nom de
    /// groupe, mot encodé) voit sa politique plafonnée à `quarantine` : il se
    /// montre, il n'est pas l'auteur. Le mettre de côté protège le lecteur ;
    /// le refuser perdrait le courrier honnête d'une liste qui écrit
    /// `"'jean@yahoo.fr' via Liste" <liste@…>` (troisième revue).
    async fn evaluer(&self, lu: Lu, auth: &Authenticated) -> DmarcResult {
        let mut resultat = self.evaluer_domaine(lu.domaine, auth).await;
        if !lu.adresse && resultat.policy == Policy::Reject {
            resultat.policy = Policy::Quarantine;
        }
        resultat
    }

    /// Évalue DMARC pour un domaine, sous sa politique entière.
    async fn evaluer_domaine(&self, from: Vec<u8>, auth: &Authenticated) -> DmarcResult {
        let mut resultat = DmarcResult {
            domain: String::from_utf8_lossy(&from).into_owned(),
            verdict: DmarcVerdict::Unusable,
            policy: Policy::None,
            designated: false,
            applies: false,
            report: None,
        };

        // ── La politique se cherche en DEUX temps (§6.6.3) ──────────────────
        //
        // Sous le domaine du `From:` d'abord ; s'il n'y a rien, sous son
        // domaine organisationnel — et c'est alors `sp=` qui décide, puisque le
        // message vient d'un sous-domaine.
        let liste = Suffixes::new(&self.suffixes);
        let (texte, sous_domaine) = match self.politique(&from).await {
            Trouvee::Absente => {
                let organisationnel = liste.organizational_domain(&from);
                if organisationnel == from.as_slice() {
                    resultat.verdict = DmarcVerdict::NoPolicy;
                    return resultat;
                }
                match self.politique(organisationnel).await {
                    Trouvee::Absente => {
                        resultat.verdict = DmarcVerdict::NoPolicy;
                        return resultat;
                    }
                    Trouvee::Panne => {
                        resultat.verdict = DmarcVerdict::TempError;
                        return resultat;
                    }
                    Trouvee::Politique(texte) => (texte, true),
                }
            }
            Trouvee::Panne => {
                resultat.verdict = DmarcVerdict::TempError;
                return resultat;
            }
            Trouvee::Politique(texte) => (texte, false),
        };

        let Ok(enregistrement) = Record::parse(&texte) else {
            // Un enregistrement qu'on ne sait pas lire n'est pas une politique
            // (§6.6.3) : on fait comme s'il n'y en avait pas.
            resultat.verdict = DmarcVerdict::NoPolicy;
            return resultat;
        };

        let signataires: Vec<&[u8]> = auth.dkim.iter().map(|nom| nom.as_bytes()).collect();
        let authentification = Authentication {
            spf: auth.spf.as_ref().map(|nom| nom.as_bytes()),
            dkim: &signataires,
        };
        let juge: Assessment = evaluate(
            &enregistrement,
            &from,
            sous_domaine,
            &authentification,
            &liste,
        );

        resultat.report = Some(PourRapport {
            published: PolitiqueLue {
                dkim_alignment: enregistrement.dkim_alignment,
                spf_alignment: enregistrement.spf_alignment,
                policy: enregistrement.policy,
                subdomain_policy: enregistrement.subdomain_policy,
                percent: enregistrement.percent,
            },
            destinations: enregistrement
                .aggregate_reports
                .map(|brut| String::from_utf8_lossy(brut).into_owned())
                .unwrap_or_default(),
            failure_destinations: enregistrement
                .failure_reports
                .map(|brut| String::from_utf8_lossy(brut).into_owned())
                .unwrap_or_default(),
            failure_options: enregistrement.failure_options,
            dkim: juge.dkim,
            spf: juge.spf,
        });
        resultat.policy = juge.policy;
        resultat.verdict = match juge.verdict {
            Verdict::Pass => DmarcVerdict::Pass,
            Verdict::Fail => DmarcVerdict::Fail,
        };
        resultat.designated = juge.verdict == Verdict::Fail
            && juge.policy != Policy::None
            && self.tire_au_sort(juge.percent).await;
        resultat.applies = resultat.designated && self.enforce;
        resultat
    }

    /// Cherche la politique d'un domaine.
    async fn politique(&self, domaine: &[u8]) -> Trouvee {
        let mut nom = [0_u8; POLICY_NAME_MAX];
        let Ok(nom) = policy_name(domaine, &mut nom) else {
            return Trouvee::Absente;
        };
        match self.resolveur.txt(nom).await {
            // Un domaine publie des `TXT` pour bien des raisons : on prend le
            // premier qui commence par `v=DMARC1`, et l'on ignore les autres
            // (§6.6.3).
            Txt::Trouves(textes) => textes
                .into_iter()
                .find(|texte| texte.trim_ascii_start().starts_with(b"v=DMARC1"))
                .map_or(Trouvee::Absente, Trouvee::Politique),
            Txt::Absent => Trouvee::Absente,
            Txt::Panne => Trouvee::Panne,
        }
    }

    /// Ce message fait-il partie des `pct` % auxquels la politique s'applique ?
    ///
    /// # Le tirage est UNIFORME, et il le reste
    ///
    /// Prendre un octet modulo cent biaiserait le tirage : deux cent
    /// cinquante-six ne se divise pas par cent, et les vingt-huit premières
    /// valeurs sortiraient plus souvent. On rejette donc ce qui dépasse deux
    /// cents. Un domaine qui demande `pct=10` a le droit d'obtenir dix pour
    /// cent, pas onze.
    async fn tire_au_sort(&self, pourcent: u8) -> bool {
        if pourcent >= 100 {
            return true;
        }
        if pourcent == 0 {
            return false;
        }
        for _ in 0..8_u8 {
            let Ok(octet) = self.resolveur.octet().await else {
                // Sans aléa, on n'invente pas : la politique s'applique, ce qui
                // est ce que le domaine a demandé pour la part qu'il vise.
                return true;
            };
            if octet < 200 {
                return octet % 100 < pourcent;
            }
        }
        true
    }
}

/// Ce qu'une recherche de politique a rendu.
enum Trouvee {
    /// Un enregistrement qui se présente comme du DMARC.
    Politique(Vec<u8>),
    /// Le domaine n'en publie pas.
    Absente,
    /// On n'a pas su demander.
    Panne,
}

/// Un domaine à juger, et d'où il vient.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Lu {
    /// Le domaine, en minuscules.
    domaine: Vec<u8>,
    /// Lu dans l'ADRESSE — ce que [`ams_mime::named_addresses`] délimite, ou
    /// l'intérieur d'un `<…>` —, et non dans un nom d'affichage, un
    /// commentaire, un nom de groupe ou un mot encodé.
    adresse: bool,
}

/// Ce qu'on peut juger des auteurs d'un message.
#[derive(Debug, PartialEq, Eq)]
enum Auteurs {
    /// L'en-tête se lit, et ne porte aucun champ `From:`.
    Aucun,
    /// Un champ `From:` d'où AUCUN domaine ne se lit — ou un en-tête que
    /// [`Message::parse`] refuse et où aucun domaine d'auteur ne se lit.
    Illisible,
    /// Un seul domaine.
    Un(Lu),
    /// Plusieurs domaines, à juger tous : le premier, et les autres.
    Plusieurs(Lu, Vec<Lu>),
    /// Plus de [`DOMAINES_JUGES_MAX`] domaines distincts.
    Trop,
}

/// Combien de domaines distincts on accepte de juger pour un message.
///
/// Chacun coûte jusqu'à deux questions DNS, posées l'une après l'autre : au
/// plus seize `TXT` par message. Un `From:` honnête en porte un ou deux ; au-delà
/// de cette borne, le message reçoit la disposition la plus sévère plutôt qu'un
/// jugement partiel — et la collecte S'ARRÊTE dès que la borne est franchie, de
/// sorte qu'un `From:` de dizaines de milliers de domaines ne coûte rien de plus
/// qu'une lecture (revue de `751381d9`, D1).
pub const DOMAINES_JUGES_MAX: usize = 8;

/// Combien de fois on relit la suite d'un commentaire jamais fermé.
///
/// Un `(` qui ne se ferme pas n'ouvre pas de commentaire : on le garde comme
/// texte et l'on reprend la lecture juste après. Chaque reprise relit la suite ;
/// les borner garde la lecture linéaire (`((((…` ne coûte pas n²). Au-delà, la
/// suite est gardée telle quelle — la forme sans blancs la lit de toute façon.
const REPRISES_MAX: usize = 8;

/// Les domaines distincts déjà lus, et la borne.
#[derive(Default)]
struct Collecte {
    lus: Vec<Lu>,
    trop: bool,
}

impl Collecte {
    /// Retient un domaine s'il est nouveau ; lu dans l'adresse, il le reste
    /// même s'il a d'abord été lu ailleurs. Au-delà de la borne, ne retient
    /// plus rien et le dit.
    fn ajouter(&mut self, domaine: &[u8], adresse: bool, lus: &mut usize) {
        if self.trop || domaine.is_empty() {
            return;
        }
        // Au plus `DOMAINES_JUGES_MAX` comparaisons : la liste est bornée.
        for vu in &mut self.lus {
            *lus = lus.saturating_add(vu.domaine.len().min(domaine.len()).saturating_add(1));
            if vu.domaine.eq_ignore_ascii_case(domaine) {
                vu.adresse |= adresse;
                return;
            }
        }
        if self.lus.len() >= DOMAINES_JUGES_MAX {
            self.trop = true;
            return;
        }
        self.lus.push(Lu {
            domaine: domaine.to_ascii_lowercase(),
            adresse,
        });
    }
}

/// Les domaines d'auteur d'un message.
fn auteurs(entetes: &[u8]) -> Auteurs {
    let mut lus = 0_usize;
    auteurs_comptes(entetes, &mut lus)
}

/// [`auteurs`], en comptant les octets lus — c'est ce qui prouve la linéarité.
///
/// # DEUX LECTURES DE L'EN-TÊTE, ET L'ON GARDE TOUT CE QU'ELLES LISENT
///
/// [`Message::parse`] est strict : un LF nu ailleurs, une ligne de plus de 998
/// octets, un `From :` (la forme `obs-from` de §4.5.1 de RFC 5322) le font
/// refuser. Un client, lui, montre souvent ces messages. On lit donc AUSSI
/// l'en-tête avec tolérance ([`champs_from`]), et les domaines des deux lectures
/// s'ajoutent : une lecture de plus ne peut que rendre le jugement plus sévère.
fn auteurs_comptes(entetes: &[u8], lus: &mut usize) -> Auteurs {
    let analyse = Message::parse(entetes, &MimeLimits::DEFAULT).ok();
    let mut collecte = Collecte::default();
    let mut champs_stricts = 0_usize;
    if let Some(message) = &analyse {
        // LE CAS ORDINAIRE D'ABORD : un champ, une adresse, un domaine. C'est
        // lui qu'on écrit en `header.from` quand il est seul.
        let mut from = message.fields().filter(|champ| champ.name_is(b"From"));
        if let (Some(seul), None) = (from.next(), from.next())
            && let Ok(domaine) = author_domain(seul.raw_value())
        {
            collecte.ajouter(domaine, true, lus);
        }
        for champ in message.fields().filter(|champ| champ.name_is(b"From")) {
            champs_stricts = champs_stricts.saturating_add(1);
            lire_domaines(champ.raw_value(), &mut collecte, lus);
            if collecte.trop {
                return Auteurs::Trop;
            }
        }
    }
    let champs = champs_from(entetes, lus);
    for valeur in &champs {
        lire_domaines(valeur, &mut collecte, lus);
        if collecte.trop {
            return Auteurs::Trop;
        }
    }
    let mut domaines = collecte.lus.into_iter();
    let Some(premier) = domaines.next() else {
        // **FERMÉ PAR DÉFAUT** : un `From:` présent dont aucun domaine ne se
        // lit, ou un en-tête qu'on ne sait pas lire, n'est pas un message sans
        // auteur — c'est un message dont l'auteur échappe au jugement.
        return if analyse.is_some() && champs_stricts == 0 && champs.is_empty() {
            Auteurs::Aucun
        } else {
            Auteurs::Illisible
        };
    };
    let reste: Vec<Lu> = domaines.collect();
    if reste.is_empty() {
        Auteurs::Un(premier)
    } else {
        Auteurs::Plusieurs(premier, reste)
    }
}

/// Les valeurs des champs `From:`, lues avec TOLÉRANCE.
///
/// Une ligne physique finit à chaque LF, nu ou non ; une ligne qui commence
/// par un blanc continue la précédente. Les lignes LOGIQUES sont recomposées
/// AVANT de lire le nom, pour que `From\r\n : …` se lise comme `From : …`. Le
/// nom s'arrête au premier `:`, blancs de fin ôtés (`From :` est la forme
/// `obs-from`) ; la casse ne compte pas. On s'arrête à la première ligne vide.
/// Aucune borne de longueur ni de nombre : c'est ce qui fait de cette lecture
/// un filet sous [`Message::parse`].
fn champs_from(entetes: &[u8], lus: &mut usize) -> Vec<Vec<u8>> {
    let mut champs: Vec<Vec<u8>> = Vec::new();
    let mut logique: Option<Vec<u8>> = None;
    for ligne in entetes.split(|octet| *octet == b'\n') {
        *lus = lus.saturating_add(ligne.len().saturating_add(1));
        let ligne = ligne.strip_suffix(b"\r").unwrap_or(ligne);
        if ligne.is_empty() {
            break;
        }
        if matches!(ligne.first(), Some(b' ' | b'\t')) {
            if let Some(courante) = logique.as_mut() {
                courante.extend_from_slice(ligne);
            }
            continue;
        }
        champs.extend(
            logique
                .take()
                .and_then(|courante| valeur_de_from(&courante)),
        );
        logique = Some(ligne.to_vec());
    }
    champs.extend(logique.and_then(|courante| valeur_de_from(&courante)));
    champs
}

/// La valeur d'une ligne logique, si c'est un champ `From:`.
fn valeur_de_from(logique: &[u8]) -> Option<Vec<u8>> {
    let deux_points = logique.iter().position(|octet| *octet == b':')?;
    let nom = logique.get(..deux_points).unwrap_or_default();
    nom.trim_ascii_end().eq_ignore_ascii_case(b"From").then(|| {
        logique
            .get(deux_points.saturating_add(1)..)
            .unwrap_or_default()
            .to_vec()
    })
}

/// Les domaines qu'un lecteur peut voir dans la valeur d'un champ `From:`.
///
/// Une fonction publique, pour que les essais comparent ce qui est jugé à ce
/// qui s'affiche ; elle rend au plus [`DOMAINES_JUGES_MAX`] domaines.
#[must_use]
pub fn domaines_affiches(valeur: &[u8]) -> Vec<Vec<u8>> {
    let mut collecte = Collecte::default();
    let mut lus = 0_usize;
    lire_domaines(valeur, &mut collecte, &mut lus);
    collecte.lus.into_iter().map(|lu| lu.domaine).collect()
}

/// Lit les domaines d'une valeur de champ `From:`.
///
/// # CE QUI EST LU
///
/// Le domaine qui suit CHAQUE `@` (ou `＠`, U+FF20) — guillemets compris —
/// de trois formes de la valeur :
///
/// - **dépliée** : CR et LF ôtés, blancs gardés — un blanc termine le domaine,
///   et `"victime@banque.test Service client"` se lit `banque.test` ;
/// - **sans blancs** : blancs ôtés aussi, commentaires gardés — ce qu'un
///   commentaire porte se lit (`(<victime@banque.test>) x@y`), et un domaine
///   plié se recolle (`banque.\r\n test`) ;
/// - **sans commentaires** : `banque(x).test` se lit `banque.test`.
///
/// Chaque forme est lue telle quelle (le domaine s'arrête au premier octet non
/// ASCII), puis REPLIÉE ([`replier`]) : formes pleine chasse ramenées à
/// l'ASCII, points idéographiques à `.`, autres octets non ASCII et contrôles
/// ôtés — `victime@\u{200b}banque.test` et `victime@ｂａｎｑｕｅ.test` se lisent
/// `banque.test`.
///
/// Si la valeur porte un `=?`, sa forme DÉCODÉE (RFC 2047) se lit de même :
/// `=?utf-8?q?victime=40banque.test?=` s'affiche `victime@banque.test`.
///
/// # L'ADRESSE, ET LE RESTE
///
/// Un domaine lu dans l'ADRESSE — ce que [`ams_mime::named_addresses`]
/// délimite, et l'intérieur de chaque `<…>` hors chaîne et hors commentaire —
/// garde sa politique entière. Un domaine lu seulement ailleurs (nom
/// d'affichage, commentaire, nom de groupe, mot encodé) voit la sienne
/// PLAFONNÉE à `quarantine` : `"'jean@yahoo.fr' via Liste" <liste@…>` est
/// mis de côté, pas refusé (troisième revue).
fn lire_domaines(valeur: &[u8], collecte: &mut Collecte, lus: &mut usize) {
    for partie in parties_adresse(valeur, lus) {
        lire_forme(&partie, true, collecte, lus);
        if collecte.trop {
            return;
        }
    }
    lire_forme(valeur, false, collecte, lus);
    *lus = lus.saturating_add(valeur.len());
    if collecte.trop || !valeur.windows(2).any(|paire| paire == b"=?") {
        return;
    }
    let mut decodee = std::vec![0_u8; ams_mime::decoded_max(valeur.len())];
    // Dimensionnée par `decoded_max`, la place suffit toujours.
    if let Ok(ecrits) = ams_mime::decode_encoded_words(valeur, &mut decodee) {
        *lus = lus.saturating_add(valeur.len());
        lire_forme(
            decodee.get(..ecrits).unwrap_or_default(),
            false,
            collecte,
            lus,
        );
    }
}

/// Les parties d'une valeur qui sont des ADRESSES : celles que
/// [`ams_mime::named_addresses`] délimite, et l'intérieur de chaque `<…>`
/// ouvert hors chaîne citée et hors commentaire — jusqu'au `>`, ou jusqu'à la
/// fin s'il ne se ferme pas.
fn parties_adresse(valeur: &[u8], lus: &mut usize) -> Vec<Vec<u8>> {
    let mut parties: Vec<Vec<u8>> = ams_mime::named_addresses(valeur)
        .map(|une| une.address.to_vec())
        .collect();
    *lus = lus.saturating_add(valeur.len());
    let mut dans_chaine = false;
    let mut profondeur = 0_usize;
    let mut protege = false;
    let mut chevron: Option<Vec<u8>> = None;
    for octet in valeur {
        *lus = lus.saturating_add(1);
        if let Some(interieur) = chevron.as_mut() {
            if *octet == b'>' {
                parties.extend(chevron.take());
            } else {
                interieur.push(*octet);
            }
            continue;
        }
        if protege {
            protege = false;
            continue;
        }
        match (*octet, profondeur, dans_chaine) {
            (b'\\', _, _) => protege = true,
            (b'"', 0, _) => dans_chaine = !dans_chaine,
            (b'(', _, false) => profondeur = profondeur.saturating_add(1),
            (b')', 1.., false) => profondeur = profondeur.saturating_sub(1),
            (b'<', 0, false) => chevron = Some(Vec::new()),
            _ => {}
        }
    }
    parties.extend(chevron);
    parties
}

/// Une valeur sous ses formes, chacune lue telle quelle puis repliée.
fn lire_forme(valeur: &[u8], adresse: bool, collecte: &mut Collecte, lus: &mut usize) {
    *lus = lus.saturating_add(valeur.len().saturating_mul(2));
    let depliee: Vec<u8> = valeur
        .iter()
        .copied()
        .filter(|octet| !matches!(octet, b'\r' | b'\n'))
        .collect();
    let sans_blancs: Vec<u8> = depliee
        .iter()
        .copied()
        .filter(|octet| !matches!(octet, b' ' | b'\t'))
        .collect();
    let sans_comm = sans_commentaires(&sans_blancs, lus);
    // L'ADRESSE se lit sans ses commentaires : `named_addresses` rend parfois
    // l'élément entier, et ce qu'un commentaire y porte n'est pas l'adresse.
    // Le reste se lit sous les trois formes.
    let textes = if adresse {
        [sans_commentaires(&depliee, lus), sans_comm, Vec::new()]
    } else {
        [depliee, sans_blancs, sans_comm]
    };
    for texte in textes {
        lire_arobases(&texte, adresse, collecte, lus);
        let repliee = replier(&texte, lus);
        lire_arobases(&repliee, adresse, collecte, lus);
        if collecte.trop {
            return;
        }
    }
}

/// Le domaine derrière chaque `@` de `texte`.
fn lire_arobases(texte: &[u8], adresse: bool, collecte: &mut Collecte, lus: &mut usize) {
    *lus = lus.saturating_add(texte.len());
    for (rang, octet) in texte.iter().enumerate() {
        if *octet != b'@' {
            continue;
        }
        let suite = texte.get(rang.saturating_add(1)..).unwrap_or_default();
        let domaine = domaine_lisible(suite, lus);
        collecte.ajouter(&domaine, adresse, lus);
        if collecte.trop {
            return;
        }
    }
}

/// `texte` REPLIÉ : ce qu'un lecteur y voit une fois les formes de compatibilité
/// ramenées à l'ASCII.
///
/// U+FF01 à U+FF5E (pleine chasse) deviennent l'ASCII correspondant — `＠`
/// devient `@` —, U+3002, U+FF0E et U+FF61 deviennent `.` ; tout autre
/// caractère non ASCII, tout octet qui n'est pas de l'UTF-8 valide, et les
/// contrôles ASCII (hors blanc et tabulation) sont ÔTÉS. Linéaire : chaque
/// octet est lu une fois.
fn replier(texte: &[u8], lus: &mut usize) -> Vec<u8> {
    let mut sortie = Vec::with_capacity(texte.len());
    let mut rang = 0_usize;
    while let Some(&octet) = texte.get(rang) {
        *lus = lus.saturating_add(1);
        let longueur = match octet {
            0x00..=0x7f => 1,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 1,
        };
        if longueur == 1 {
            if octet == b'\t' || octet == b' ' || (0x21..=0x7e).contains(&octet) {
                sortie.push(octet);
            }
            rang = rang.saturating_add(1);
            continue;
        }
        let fin = rang.saturating_add(longueur);
        let caractere = texte
            .get(rang..fin)
            .and_then(|morceau| core::str::from_utf8(morceau).ok())
            .and_then(|lu| lu.chars().next());
        match caractere {
            Some(lu) => {
                let point = u32::from(lu);
                match point {
                    0xff01..=0xff5e => {
                        if let Ok(ascii) = u8::try_from(point.saturating_sub(0xfee0)) {
                            sortie.push(ascii);
                        }
                    }
                    // U+FF0E est déjà `.` par la règle de pleine chasse.
                    0x3002 | 0xff61 => sortie.push(b'.'),
                    _ => {}
                }
                rang = fin;
            }
            // Pas de l'UTF-8 valide : l'octet de tête est ôté, la lecture
            // reprend à l'octet suivant.
            None => rang = rang.saturating_add(1),
        }
    }
    sortie
}

/// `texte` sans ses commentaires (§3.2.2 de RFC 5322).
///
/// Un `(` hors chaîne citée ouvre un commentaire, qui peut s'imbriquer et dont
/// `\` protège l'octet suivant ; dans un commentaire, `"` n'est qu'un octet.
/// Dans une chaîne citée, `(` n'est qu'un octet. Un commentaire jamais fermé
/// n'en est pas un : son `(` est gardé, et la lecture reprend juste après
/// ([`REPRISES_MAX`] fois au plus).
fn sans_commentaires(texte: &[u8], lus: &mut usize) -> Vec<u8> {
    let mut sortie: Vec<u8> = Vec::with_capacity(texte.len());
    let mut depuis = 0_usize;
    let mut reprises = 0_usize;
    loop {
        let suite = texte.get(depuis..).unwrap_or_default();
        match retirer_commentaires(suite, &mut sortie, lus) {
            None => return sortie,
            Some(ouvrant) => {
                // `ouvrant` : la position, dans `suite`, du `(` jamais fermé ;
                // `sortie` a déjà reçu tout ce qui le précède.
                sortie.push(b'(');
                depuis = depuis.saturating_add(ouvrant).saturating_add(1);
                reprises = reprises.saturating_add(1);
                if reprises > REPRISES_MAX {
                    sortie.extend_from_slice(texte.get(depuis..).unwrap_or_default());
                    *lus = lus.saturating_add(texte.len().saturating_sub(depuis));
                    return sortie;
                }
            }
        }
    }
}

/// Une passe de [`sans_commentaires`] : écrit dans `sortie` ce qui n'est pas
/// commentaire, et rend la position du `(` le plus extérieur resté ouvert.
fn retirer_commentaires(texte: &[u8], sortie: &mut Vec<u8>, lus: &mut usize) -> Option<usize> {
    let longueur_avant = sortie.len();
    let mut dans_chaine = false;
    let mut profondeur = 0_usize;
    // Le `(` le plus extérieur encore ouvert : sa position, et la longueur de
    // `sortie` à ce moment-là.
    let mut ouvrant = (0_usize, longueur_avant);
    let mut protege = false;
    for (rang, octet) in texte.iter().enumerate() {
        *lus = lus.saturating_add(1);
        if protege {
            protege = false;
            if profondeur == 0 {
                sortie.push(*octet);
            }
            continue;
        }
        match (*octet, profondeur, dans_chaine) {
            (b'\\', _, _) => {
                protege = true;
                if profondeur == 0 {
                    sortie.push(*octet);
                }
            }
            (b'"', 0, _) => {
                dans_chaine = !dans_chaine;
                sortie.push(*octet);
            }
            (b'(', 0, false) => {
                profondeur = 1;
                ouvrant = (rang, sortie.len());
            }
            (b'(', 1.., _) => profondeur = profondeur.saturating_add(1),
            (b')', 1.., _) => profondeur = profondeur.saturating_sub(1),
            (_, 0, _) => sortie.push(*octet),
            _ => {}
        }
    }
    if profondeur == 0 {
        return None;
    }
    // Le commentaire ne se ferme pas : on rend ce qui précédait son `(`.
    let (rang, longueur) = ouvrant;
    sortie.truncate(longueur);
    Some(rang)
}

/// Le domaine qu'un lecteur lit au début de `texte`.
///
/// Lettres, chiffres, `-`, `_` et `.`, en minuscules ; guillemets et
/// contre-obliques traversés (un client qui les défait montre `banque.test`
/// pour `ban"q"ue.test`). Tout autre octet — blanc, chevron, octet non ASCII —
/// termine le domaine. Les points de tête et de fin sont ôtés.
fn domaine_lisible(texte: &[u8], lus: &mut usize) -> Vec<u8> {
    let mut domaine = Vec::new();
    for octet in texte {
        *lus = lus.saturating_add(1);
        match octet {
            b'"' | b'\\' => {}
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                domaine.push(octet.to_ascii_lowercase());
            }
            _ => break,
        }
    }
    let debut = domaine
        .iter()
        .position(|octet| *octet != b'.')
        .unwrap_or(domaine.len());
    let fin = domaine
        .iter()
        .rposition(|octet| *octet != b'.')
        .map_or(debut, |rang| rang.saturating_add(1));
    domaine.get(debut..fin).unwrap_or_default().to_vec()
}

/// Le rang de sévérité d'un résultat : le plus haut l'emporte.
///
/// Un refus désigné, puis une quarantaine désignée, puis un échec que rien ne
/// sanctionne, puis l'erreur temporaire, l'absence de politique, et le succès.
fn severite(resultat: &DmarcResult) -> u8 {
    match (resultat.verdict, resultat.designated, resultat.policy) {
        (DmarcVerdict::Fail, true, Policy::Reject) => 6,
        (DmarcVerdict::Fail, true, _) => 5,
        (DmarcVerdict::Fail, false, _) => 4,
        (DmarcVerdict::TempError, _, _) => 3,
        (DmarcVerdict::NoPolicy | DmarcVerdict::Unusable, _, _) => 2,
        (DmarcVerdict::Pass, _, _) => 1,
    }
}

/// Le plus sévère de deux résultats ; à égalité, le premier — c'est lui qui
/// porte le rapport, s'il y en a un.
fn plus_severe(retenu: DmarcResult, juge: DmarcResult) -> DmarcResult {
    if severite(&juge) > severite(&retenu) {
        juge
    } else {
        retenu
    }
}

#[cfg(test)]
#[path = "dmarc/tests.rs"]
mod tests;
