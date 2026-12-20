// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `access …` — d'où chaque compte peut s'authentifier.
//!
//! # UNE RÈGLE NAÎT TOUJOURS EN OBSERVATION
//!
//! Rien ici ne crée une règle qui refuse : `add` pose une règle qui regarde, et
//! c'est `enforce` — un geste à part — qui la fait refuser. Une règle posée de
//! travers se lit ainsi au journal avant de couper qui que ce soit. Changer les
//! réseaux d'une règle, en revanche, ne change pas son mode : une adresse
//! domestique qui bouge se suit sans rouvrir le compte.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::ExitCode;

use ams_config::{AccessMode, AccessRule, decode_access, encode_access};
use ams_guard::Network;

/// Combien de sources passées se montrent.
const SOURCES_MONTREES: usize = 10;

/// Une source vue il y a moins longtemps que cela est RÉCENTE : trente jours,
/// de quoi voir passer une tâche mensuelle.
const RECENTE_SECONDES: u64 = 30 * 24 * 3_600;

/// Ce que la ligne de commande a demandé.
#[derive(Default)]
struct Demande<'a> {
    comptes: Option<&'a Path>,
    delegations: Option<&'a Path>,
    audit: Option<&'a Path>,
    login: Option<&'a str>,
    reseaux: Vec<Network>,
    ancien: Option<Network>,
    nouveau: Option<Network>,
    couper: bool,
}

/// Conduit `access <quoi> <fichier> …`.
pub fn conduire(quoi: &str, fichier: &Path, reste: &[&str]) -> ExitCode {
    let demande = match lire(quoi, reste) {
        Ok(demande) => demande,
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            return ExitCode::from(2);
        }
    };
    let rendu = match (quoi, demande.login) {
        ("list", login) => lister(fichier, login, demande.delegations),
        ("init", _) => creer(fichier),
        (_, None) => Err(String::from("`--login` est exigé")),
        ("add", Some(login)) => ajouter(fichier, login, &demande),
        ("replace", Some(login)) => remplacer(fichier, login, &demande),
        ("remove", Some(login)) => retirer(fichier, login, &demande.reseaux),
        ("enforce", Some(login)) => refuser(fichier, login, &demande),
        // `lire` n'a laissé passer que les mots qu'elle connaît.
        (_, Some(login)) => observer(fichier, login, &demande),
    };
    match rendu {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Lit les options, et refuse celles que la commande n'emploie pas : une option
/// ignorée en silence ferait croire qu'elle a servi.
fn lire<'a>(quoi: &str, reste: &[&'a str]) -> Result<Demande<'a>, String> {
    let permises: &[&str] = match quoi {
        "add" => &["--accounts", "--login", "--network", "--audit"],
        "replace" => &["--accounts", "--login", "--old", "--new", "--audit"],
        "init" => &[],
        "remove" => &["--login", "--network"],
        "enforce" => &["--accounts", "--login", "--audit", "--cut-recent"],
        "observe" => &["--accounts", "--login", "--audit"],
        "list" => &["--login", "--delegations"],
        _ => {
            return Err(format!(
                "`access {quoi}` n'existe pas : init, add, replace, remove, list, enforce, observe"
            ));
        }
    };
    let mut demande = Demande::default();
    let mut reste = reste.iter().copied();
    while let Some(option) = reste.next() {
        if !permises.contains(&option) {
            return Err(format!("`{option}` n'a pas de sens pour `access {quoi}`"));
        }
        // La seule option sans valeur.
        if option == "--cut-recent" {
            demande.couper = true;
            continue;
        }
        let valeur = reste
            .next()
            .ok_or_else(|| format!("`{option}` attend une valeur"))?;
        let double = match option {
            "--network" => {
                demande.reseaux.push(reseau(valeur)?);
                false
            }
            "--old" => demande.ancien.replace(reseau(valeur)?).is_some(),
            "--new" => demande.nouveau.replace(reseau(valeur)?).is_some(),
            "--login" => demande.login.replace(valeur).is_some(),
            "--accounts" => demande.comptes.replace(Path::new(valeur)).is_some(),
            "--audit" => demande.audit.replace(Path::new(valeur)).is_some(),
            _ => demande.delegations.replace(Path::new(valeur)).is_some(),
        };
        if double {
            return Err(format!("`{option}` donné deux fois"));
        }
    }
    Ok(demande)
}

fn reseau(texte: &str) -> Result<Network, String> {
    Network::parse(texte).map_err(|faute| format!("`{texte}` : {faute}"))
}

/// Crée un fichier sans règle.
///
/// Ce fichier dit « aucune règle », ce que son absence ne dit pas : un fichier
/// absent a peut-être été perdu. La commande ne touche jamais à un fichier qui
/// existe, même illisible, même un lien brisé.
fn creer(fichier: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(fichier).is_ok() {
        return Err(format!(
            "`{}` existe déjà : rien n'est écrit",
            fichier.display()
        ));
    }
    modifier(fichier, |_| Ok(()))?;
    println!(
        "`{}` créé, sans règle : aucun compte n'est restreint",
        fichier.display()
    );
    Ok(())
}

/// Lit le fichier ; absent, il ne porte aucune règle.
fn regles(fichier: &Path) -> Result<Vec<AccessRule>, String> {
    match std::fs::read(fichier) {
        Ok(octets) => decode_access(&octets).map_err(|erreur| {
            format!(
                "`{0}` : {erreur}. Ce fichier ne se répare pas : refaites ses règles À CÔTÉ, \
                     dans un fichier neuf (`access init`, `add`, `enforce`), puis mettez-le à sa \
                     place d'un seul geste (`mv <neuf> {0}`). Il n'y a ainsi aucun moment sans \
                     règles",
                fichier.display()
            )
        }),
        // Un lien brisé n'est pas une absence : ses règles sont ailleurs.
        Err(erreur)
            if erreur.kind() == std::io::ErrorKind::NotFound
                && std::fs::symlink_metadata(fichier).is_err() =>
        {
            Ok(Vec::new())
        }
        Err(erreur) => Err(format!("`{}` : {erreur}", fichier.display())),
    }
}

/// Lit, modifie et réécrit, sous le verrou du fichier.
///
/// # LE FICHIER GARDE SON PROPRIÉTAIRE
///
/// Lancée en root, la pose laisserait un fichier que le serveur ne peut pas
/// lire — et un serveur qui redémarre sans pouvoir lire ses règles n'ouvre plus
/// aucun compte. Il appartient donc à qui possédait le précédent, ou, s'il n'y
/// en avait pas, à qui possède le répertoire. `lchown` : un lien posé là ne
/// doit pas donner à un autre ce qu'il désigne.
fn modifier<T>(
    fichier: &Path,
    quoi: impl FnOnce(&mut Vec<AccessRule>) -> Result<T, String>,
) -> Result<T, String> {
    let dire = |erreur: std::io::Error| format!("`{}` : {erreur}", fichier.display());
    let _verrou = ams_fichier::verrouiller(fichier).map_err(dire)?;
    let mut tenues = regles(fichier)?;
    let rendu = quoi(&mut tenues)?;
    let octets = encode_access(&tenues).map_err(|erreur| erreur.to_string())?;
    let avant = std::fs::symlink_metadata(fichier)
        .or_else(|_| std::fs::metadata(ams_fichier::repertoire_de(fichier)))
        .map_err(dire)?;
    ams_fichier::poser(fichier, &octets).map_err(dire)?;
    let pose = std::fs::symlink_metadata(fichier).map_err(dire)?;
    if (pose.uid(), pose.gid()) != (avant.uid(), avant.gid())
        && let Err(erreur) =
            std::os::unix::fs::lchown(fichier, Some(avant.uid()), Some(avant.gid()))
    {
        eprintln!(
            "air-mail-admin : `{}` est écrit, mais n'a pas pu être rendu à {}:{} ({erreur}). \
             VÉRIFIEZ QUE LE SERVEUR PEUT LE LIRE.",
            fichier.display(),
            avant.uid(),
            avant.gid()
        );
    }
    Ok(rendu)
}

/// La règle de ce compte, ou de quoi comprendre qu'il n'en a pas.
fn la_regle<'a>(regles: &'a mut [AccessRule], login: &str) -> Result<&'a mut AccessRule, String> {
    regles
        .iter_mut()
        .find(|regle| regle.login == login)
        .ok_or_else(|| format!("aucune règle pour le compte `{login}` — `access list` les donne"))
}

const fn mode(mode: AccessMode) -> &'static str {
    match mode {
        AccessMode::Observe => "observe",
        AccessMode::Enforce => "REFUSE",
    }
}

fn montrer(regle: &AccessRule) {
    let reseaux: Vec<String> = regle.networks.iter().map(ToString::to_string).collect();
    println!(
        "{}  {}  {}",
        regle.login,
        mode(regle.mode),
        reseaux.join(" ")
    );
}

/// Pose une règle en observation, ou ajoute des réseaux à celle qui existe.
///
/// **LE COMPTE DOIT EXISTER**, et la règle porte son NOM : donner une de ses
/// adresses est permis, et se traduit. Une règle posée sur un nom mal tapé ne
/// restreindrait personne, en laissant croire l'inverse.
fn ajouter(fichier: &Path, designe: &str, demande: &Demande<'_>) -> Result<(), String> {
    let comptes = demande.comptes.ok_or("`--accounts` est exigé")?;
    if demande.reseaux.is_empty() {
        return Err(String::from("`--network` est exigé, une fois au moins"));
    }
    let tous = crate::lire_magasin(comptes, false)?;
    let login = tous
        .iter()
        .find(|compte| compte.login == designe)
        .or_else(|| ams_auth::route(&tous, designe.as_bytes()))
        .map(|compte| compte.login.clone())
        .ok_or_else(|| {
            format!(
                "`{}` : aucun compte `{designe}` — `account list` dit lesquels existent",
                comptes.display()
            )
        })?;
    let (regle, neuve) = modifier(fichier, |regles| {
        let neuve = !regles.iter().any(|regle| regle.login == login);
        if neuve {
            regles.push(AccessRule {
                login: login.clone(),
                mode: AccessMode::Observe,
                networks: Vec::new(),
            });
        }
        let regle = la_regle(regles, &login)?;
        for reseau in &demande.reseaux {
            if !regle.networks.contains(reseau) {
                regle.networks.push(*reseau);
            }
        }
        Ok((regle.clone(), neuve))
    })?;
    montrer(&regle);
    if neuve {
        println!(
            "règle posée EN OBSERVATION : rien n'est refusé. Lisez le journal, puis \
             `access enforce {} --login {login}`.",
            fichier.display()
        );
    }
    if let Some(audit) = demande.audit {
        montrer_les_sources(&vues(audit, &regle.login, demande.comptes)?, &regle);
    }
    Ok(())
}

/// Remplace un réseau par un autre, sans toucher au mode.
fn remplacer(fichier: &Path, login: &str, demande: &Demande<'_>) -> Result<(), String> {
    let (Some(ancien), Some(nouveau)) = (demande.ancien, demande.nouveau) else {
        return Err(String::from("`--old` et `--new` sont exigés"));
    };
    let sources = match demande.audit {
        Some(audit) => Some(vues(audit, login, demande.comptes)?),
        None => None,
    };
    let (avant, regle) = modifier(fichier, |regles| {
        let regle = la_regle(regles, login)?;
        let avant = regle.clone();
        let place = regle
            .networks
            .iter_mut()
            .find(|reseau| **reseau == ancien)
            .ok_or_else(|| format!("`{ancien}` n'est pas un réseau de `{login}`"))?;
        *place = nouveau;
        Ok((avant, regle.clone()))
    })?;
    montrer(&regle);
    let Some(sources) = sources else {
        return Ok(());
    };
    montrer_les_sources(&sources, &regle);
    // Quelque chose entrait, et plus rien n'entre : la machine n'a sans doute
    // pas encore changé d'adresse.
    let entre = |regle: &AccessRule| {
        sources
            .siennes
            .iter()
            .any(|vue| vue.recente() && vue.permise(regle))
    };
    if entre(&avant) && !entre(&regle) {
        println!(
            "ATTENTION : `{ancien}` couvrait TOUTES les sources permises récentes de ce compte, \
             et aucune n'est plus permise. {}",
            match regle.mode {
                AccessMode::Enforce => "La règle REFUSE : il n'entrera que de la nouvelle adresse.",
                AccessMode::Observe => "La règle observe : rien n'est encore refusé.",
            }
        );
    }
    Ok(())
}

/// Retire des réseaux, ou la règle entière si l'on n'en nomme aucun.
fn retirer(fichier: &Path, login: &str, reseaux: &[Network]) -> Result<(), String> {
    modifier(fichier, |regles| {
        let regle = la_regle(regles, login)?;
        if reseaux.is_empty() {
            regles.retain(|regle| regle.login != login);
            println!("règle de `{login}` retirée : ce compte n'est PLUS RESTREINT");
            return Ok(());
        }
        for reseau in reseaux {
            let avant = regle.networks.len();
            regle.networks.retain(|tenu| tenu != reseau);
            if regle.networks.len() == avant {
                return Err(format!("`{reseau}` n'est pas un réseau de `{login}`"));
            }
        }
        // Vide, la règle serait refusée à l'écriture ; on dit plutôt quoi faire.
        if regle.networks.is_empty() {
            return Err(format!(
                "ce serait retirer le dernier réseau de `{login}` : `access remove` sans \
                 `--network` retire la règle entière, et rouvre le compte"
            ));
        }
        montrer(regle);
        Ok(())
    })
}

/// Fait refuser la règle — **après avoir regardé qui elle couperait**.
///
/// Les sources se lisent AVANT d'écrire : les montrer après coup ferait
/// découvrir la machine oubliée une fois qu'elle est dehors. Une source récente
/// que la règle ne permet pas arrête tout ; `--cut-recent` dit qu'on le sait.
fn refuser(fichier: &Path, login: &str, demande: &Demande<'_>) -> Result<(), String> {
    let sources = match demande.audit {
        Some(audit) => Some(vues(audit, login, demande.comptes)?),
        None => None,
    };
    let regle = modifier(fichier, |regles| {
        let regle = la_regle(regles, login)?;
        let coupees: Vec<&str> = sources
            .iter()
            .flat_map(|sources| &sources.siennes)
            .filter(|vue| vue.recente() && !vue.permise(regle))
            .map(|vue| vue.source.as_str())
            .collect();
        if !coupees.is_empty() && !demande.couper {
            return Err(format!(
                "RIEN N'EST CHANGÉ : cette règle couperait des sources vues depuis trente jours \
                 — {}{}. Ajoutez-les (`access add`), ou dites que c'est voulu : `--cut-recent`",
                coupees
                    .get(..SOURCES_MONTREES)
                    .unwrap_or(&coupees)
                    .join(", "),
                et_les_autres(coupees.len())
            ));
        }
        // Un fichier qu'on ne sait pas attribuer porte peut-être une machine de
        // ce compte.
        let douteux: Vec<&str> = sources
            .iter()
            .flat_map(|sources| &sources.autres)
            .filter(|(_, vues)| vues.iter().any(|vue| vue.recente() && !vue.permise(regle)))
            .map(|(fichier, _)| fichier.as_str())
            .collect();
        if !douteux.is_empty() && !demande.couper {
            return Err(format!(
                "RIEN N'EST CHANGÉ : ces journaux portent le nom d'une adresse, et des sources \
                 récentes que cette règle couperait — {}{}. {}, ou dites que c'est voulu : \
                 `--cut-recent`",
                douteux
                    .get(..SOURCES_MONTREES)
                    .unwrap_or(&douteux)
                    .join(", "),
                et_les_autres(douteux.len()),
                match demande.comptes {
                    None => "Donnez `--accounts`, qui dit à quel compte est chaque adresse",
                    Some(_) => "Aucun compte ne porte plus ces adresses : lisez-les",
                }
            ));
        }
        regle.mode = AccessMode::Enforce;
        Ok(regle.clone())
    })?;
    montrer(&regle);
    match sources {
        Some(sources) => montrer_les_sources(&sources, &regle),
        None => println!(
            "SANS `--audit`, RIEN N'A ÉTÉ VÉRIFIÉ : une machine oubliée est refusée dès \
             maintenant. `access observe` revient en arrière."
        ),
    }
    println!(
        "les sessions SMTP, IMAP et POP3 DÉJÀ OUVERTES continuent : `systemctl restart \
         air-mail-server` les ferme"
    );
    Ok(())
}

/// La règle ne fait plus que journaliser.
fn observer(fichier: &Path, login: &str, demande: &Demande<'_>) -> Result<(), String> {
    let regle = modifier(fichier, |regles| {
        let regle = la_regle(regles, login)?;
        regle.mode = AccessMode::Observe;
        Ok(regle.clone())
    })?;
    montrer(&regle);
    if let Some(audit) = demande.audit {
        montrer_les_sources(&vues(audit, login, demande.comptes)?, &regle);
    }
    Ok(())
}

/// Retire la règle d'un compte qu'on retire. Rend `true` s'il en avait une.
pub fn purger(fichier: &Path, nom: &str) -> Result<bool, String> {
    if !regles(fichier)?.iter().any(|regle| regle.login == nom) {
        return Ok(false);
    }
    modifier(fichier, |regles| {
        regles.retain(|regle| regle.login != nom);
        Ok(true)
    })
}

/// Liste les règles.
///
/// **UNE BOÎTE RESTREINTE RESTE ATTEIGNABLE PAR SES DÉLÉGUÉS** : la règle borne
/// qui s'authentifie, et un délégué s'authentifie sous son propre nom. Avec
/// `--delegations`, on les nomme.
fn lister(fichier: &Path, login: Option<&str>, delegations: Option<&Path>) -> Result<(), String> {
    let tenues = regles(fichier)?;
    let liens = match delegations {
        None => Vec::new(),
        Some(chemin) => std::fs::read(chemin)
            .map_err(|erreur| erreur.to_string())
            .and_then(|octets| {
                ams_config::decode_delegations(&octets).map_err(|erreur| erreur.to_string())
            })
            .map_err(|erreur| format!("`{}` : {erreur}", chemin.display()))?,
    };
    let mut rien = true;
    for regle in tenues
        .iter()
        .filter(|regle| login.is_none_or(|login| regle.login == login))
    {
        rien = false;
        montrer(regle);
        for lien in liens.iter().filter(|lien| lien.owner == regle.login) {
            let borne = match tenues.iter().find(|autre| autre.login == lien.delegate) {
                None => "SANS RESTRICTION",
                Some(autre) => mode(autre.mode),
            };
            println!(
                "    boîte atteinte aussi par son délégué `{}` ({borne})",
                lien.delegate
            );
        }
    }
    if rien {
        println!("{} : aucune règle", fichier.display());
    }
    Ok(())
}

fn maintenant() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |depuis| depuis.as_secs())
}

/// Une source d'où ce compte s'est authentifié, et quand pour la dernière fois.
struct Vue {
    source: String,
    quand: u64,
}

impl Vue {
    fn recente(&self) -> bool {
        self.quand.saturating_add(RECENTE_SECONDES) > maintenant()
    }

    fn permise(&self, regle: &AccessRule) -> bool {
        Network::parse(&self.source).is_ok_and(|reseau| regle.allows(reseau.base()))
    }
}

/// Ce que le journal d'audit sait des sources d'un compte.
struct Sources {
    /// D'où ce compte s'est authentifié, la plus récente d'abord.
    siennes: Vec<Vue>,
    /// Les fichiers au nom d'une adresse dont on ne sait pas de qui elle est.
    autres: Vec<(String, Vec<Vue>)>,
}

/// D'où ce compte s'est authentifié.
///
/// Le journal d'audit sait déjà d'où chaque session s'est ouverte, et d'où une
/// règle qui observe a laissé passer (`address.observed`). Un refus, lui, n'est
/// pas une machine qu'on aurait oubliée.
///
/// # UN FICHIER PEUT PORTER UNE ADRESSE DU COMPTE
///
/// Le journal porte le nom du compte ; un fichier plus ancien peut porter celui
/// d'une de ses adresses. `comptes` dit alors à qui il est. Sans lui, ou si
/// plus personne ne porte cette adresse, le fichier se rend à part : **il ne se
/// tait jamais**.
fn vues(racine: &Path, login: &str, comptes: Option<&Path>) -> Result<Sources, String> {
    let tous = match comptes {
        Some(comptes) => crate::lire_magasin(comptes, false)?,
        None => Vec::new(),
    };
    let dire = |erreur: std::io::Error| format!("`{}` : {erreur}", racine.display());
    let mut siennes = Vec::new();
    let mut autres = Vec::new();
    // Un répertoire mal tapé ressemblerait à un compte jamais connecté.
    for entree in std::fs::read_dir(racine).map_err(dire)? {
        let fichier = entree
            .map_err(dire)?
            .file_name()
            .to_string_lossy()
            .into_owned();
        let Some(entier) = fichier.strip_suffix(".jsonl") else {
            continue;
        };
        // `<nom>.1.jsonl` est l'ancien fichier de `<nom>`.
        let noms = [entier, entier.strip_suffix(".1").unwrap_or(entier)];
        let est_a = |compte: &ams_auth::Account| {
            noms.iter()
                .any(|nom| ams_auth::est_ce_compte(compte, nom.as_bytes()))
        };
        if noms.contains(&login)
            || tous
                .iter()
                .any(|compte| compte.login == login && est_a(compte))
        {
            siennes.extend(lire_les_vues(&racine.join(&fichier))?);
        } else if entier.contains('@') && !tous.iter().any(est_a) {
            let vues = lire_les_vues(&racine.join(&fichier))?;
            autres.push((fichier, vues));
        }
    }
    siennes.sort_by_key(|vue: &Vue| std::cmp::Reverse(vue.quand));
    let mut connues = std::collections::BTreeSet::new();
    siennes.retain(|vue| connues.insert(vue.source.clone()));
    autres.sort_by(|un: &(String, Vec<Vue>), autre| un.0.cmp(&autre.0));
    Ok(Sources { siennes, autres })
}

/// Les venues d'un fichier d'audit, la dernière écrite d'abord.
fn lire_les_vues(chemin: &Path) -> Result<Vec<Vue>, String> {
    let octets =
        std::fs::read(chemin).map_err(|erreur| format!("`{}` : {erreur}", chemin.display()))?;
    Ok(String::from_utf8_lossy(&octets)
        .lines()
        .rev()
        .filter_map(une_venue)
        .collect())
}

/// Montre ces sources, et ce que la règle en dit.
fn montrer_les_sources(sources: &Sources, regle: &AccessRule) {
    let vues = &sources.siennes;
    if !sources.autres.is_empty() {
        let noms: Vec<&str> = sources.autres.iter().map(|(nom, _)| nom.as_str()).collect();
        println!(
            "ATTENTION : journaux au nom d'une adresse, NON ATTRIBUÉS — {}{}. Ils sont peut-être \
             de ce compte ; `--accounts` dit à qui est chaque adresse.",
            noms.get(..SOURCES_MONTREES).unwrap_or(&noms).join(", "),
            et_les_autres(noms.len())
        );
    }
    if vues.is_empty() {
        println!("aucune connexion au journal d'audit pour ce compte");
        return;
    }
    println!("dernières sources connues, la plus récente d'abord :");
    for vue in vues.iter().take(SOURCES_MONTREES) {
        println!(
            "    {}  {}",
            vue.source,
            match vue.permise(regle) {
                true => "permise",
                false => "NON PERMISE",
            }
        );
    }
    if vues.len() > SOURCES_MONTREES {
        let tues = vues.iter().skip(SOURCES_MONTREES);
        println!(
            "   {}, dont {} NON PERMISE(S)",
            et_les_autres(vues.len()),
            tues.filter(|vue| !vue.permise(regle)).count()
        );
    }
}

/// « et N autres », au-delà de ce qui se montre.
fn et_les_autres(combien: usize) -> String {
    match combien.saturating_sub(SOURCES_MONTREES) {
        0 => String::new(),
        autres => format!(" et {autres} autre(s)"),
    }
}

/// La source et la date d'une ligne d'audit, si elle dit que le compte est
/// entré.
fn une_venue(ligne: &str) -> Option<Vue> {
    [
        r#""event":"session.opened""#,
        r#""event":"address.observed""#,
    ]
    .iter()
    .any(|evenement| ligne.contains(evenement))
    .then_some(())?;
    let (_, suite) = ligne.split_once(r#""source":""#)?;
    let (source, _) = suite.split_once('"')?;
    let (_, suite) = ligne.split_once(r#""at":"#)?;
    let (quand, _) = suite.split_once(',')?;
    Some(Vue {
        source: String::from(source),
        quand: quand.trim().parse().ok()?,
    })
}
