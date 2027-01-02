//! L'outil de contrôle et de configuration — binaire `air-mail-admin` (C12).
//!
//! # Il est le SEUL moyen de produire une configuration
//!
//! C11 veut un fichier **binaire** : la configuration n'est donc pas éditable à
//! la main, et cet outil n'est pas une commodité — c'est la conséquence directe
//! du format. `air-mail-server` ne lit qu'un fichier ; il ne se règle pas par sa
//! ligne de commande, parce que deux sources de configuration seraient une de
//! trop.
//!
//! # Et il sait regarder une boîte
//!
//! `summary` n'est pas un ornement : c'est la reconstruction de C13 exécutée à la
//! demande, celle qui prouve que les fichiers suffisent à retrouver ce que
//! l'index dirait.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ams_auth::Account;
use ams_config::{Configuration, Enforcement};

use ams_admin_options::{Demande, OPTIONS_AIDE};

mod access;
mod asl;
mod openapi;

/// Le texte de `--help`.
const AIDE: &str = "\
air-mail-admin — contrôle et configuration d'air-mail-server

USAGE
    air-mail-admin <COMMANDE> [ARGUMENTS]

LE CHEMIN DE LA CONFIGURATION SE DEVINE, LES AUTRES NON
    `config show`, `token`, `audit` et `registre` prennent
    /var/lib/air-mail/air-mail.conf quand on ne leur en nomme pas d'autre.
    Un chemin fourni reste prioritaire.

    `config write` NE LE DEVINE PAS : elle remplace le fichier ENTIER, et ce
    qu'elle ne nomme pas est effacé — sauf le secret de scellement et la
    signature DKIM, REPRIS du fichier existant. Elle exige donc sa cible.

    LES MAGASINS NE SE DEVINENT PAS NON PLUS — comptes, applicatifs,
    appareils, délégations, adresses permises, SCRAM. Ils sont nommés DANS la configuration, en
    absolu, et deux machines ne les rangent pas forcément au même endroit.

COMMANDES
    config write <fichier> [OPTIONS]
                        écrit une configuration BINAIRE. C'est le seul moyen
                        d'en produire une : le format n'est pas éditable à la
                        main, et c'est délibéré.
                        LES SEUILS DU GARDE S'Y RÈGLENT (C8) : `config write
                        --help` les liste, et dit où zéro veut dire « jamais »
                        et où il veut dire « tout de suite ».
    config show [<fichier>]
                        relit une configuration et l'affiche. SANS ARGUMENT,
                        /var/lib/air-mail/air-mail.conf.
    config set <fichier> --dmarc observe|enforce
                        change LE SEUL mode DMARC d'une configuration existante,
                        sans rien réécrire d'autre : les secrets (scellement,
                        relais, DKIM) restent ceux du fichier, et rien n'est lu
                        sur l'entrée standard. Le fichier est relu avant d'être
                        posé, et posé sans être tronqué. Le serveur ne le lit
                        qu'à son démarrage.
    config set <fichier> --arc-trusted-sealers <a,b,…>
                        remplace LA SEULE liste des scelleurs ARC crus, de la
                        même façon. Une liste vide (deux guillemets) n'en croit aucun —
                        c'est le défaut.
    openapi             écrit sur la sortie standard le document OpenAPI 3.1
                        de l'API REST de ce binaire.
                        IL NE PREND AUCUN FICHIER : il ne décrit pas CETTE
                        installation, mais l'API que cette version sert. Les
                        chemins, les méthodes et la portée exigée par opération
                        sont LUS sur la table de routage — ils ne peuvent donc
                        pas s'en écarter.
                        Il ne décrit PAS les schémas de corps ni les codes de
                        succès exacts, et il le dit de lui-même.
    account add <fichier> --login <nom> [--address <adresse>]...
                        ajoute ou remplace un compte. LE MOT DE PASSE SE LIT SUR
                        L'ENTRÉE STANDARD, jamais sur la ligne de commande : ce
                        que `ps` affiche, tout le monde le lit.
                        `--address` est répétable, et donne les adresses qui
                        arrivent dans la boîte de ce compte. SANS AUCUNE, le
                        compte se connecte mais ne reçoit rien.
                        Le nom du compte est aussi le nom de sa boîte : ni vide,
                        ni `.`, ni `..`, sans `/`, et sans point en tête.
    account passwd <fichier> --login <nom>
                        change LE SEUL MOT DE PASSE d'un compte existant. Le
                        secret se lit sur l'entrée standard, comme pour `add`.
                        À PRÉFÉRER À `account add` POUR CE SEUL USAGE : `add`
                        remplace le compte ENTIER, et sans ses `--address` il
                        les efface — le compte s'authentifie encore et ne reçoit
                        plus rien, sans que rien ne le dise.
                        Un compte inconnu est REFUSÉ, et le magasin n'est pas
                        touché : une faute de frappe ferait créer par `add` un
                        compte fantôme portant le secret qu'on croyait poser
                        ailleurs.
    account add|passwd … --scram-key <clé> --scram <fichier>
                        pose AUSSI un vérificateur SCRAM pour ce compte, dans un
                        magasin SÉPARÉ et SCELLÉ. Les deux options vont
                        ensemble, ou aucune : sans elles, SCRAM n'existe pas —
                        ni annoncé, ni stocké.
                        LE VÉRIFICATEUR NE SE DÉRIVE QUE DU MOT DE PASSE EN
                        CLAIR : un compte créé sans ces options n'en aura
                        jamais, tant que son mot de passe n'aura pas été reposé.
    scram init <clé>    tire la clé de scellement du magasin SCRAM — trente-deux
                        octets du noyau, en 0600. RANGEZ-LA AILLEURS QUE LE
                        MAGASIN : c'est toute la raison d'être des deux
                        fichiers. Refuse d'écraser une clé existante, parce
                        qu'une clé perdue rend tous les vérificateurs illisibles.
    scram bind <comptes> --scram-key <clé> --scram <fichier>
                        lie à l'empreinte ACTUELLE de leur compte les
                        vérificateurs écrits avant la 0.2.16 — qui, sans cela,
                        ne s'ouvrent plus. À lancer UNE FOIS après la mise à
                        jour. N'EMPLOYEZ-LA QUE SI AUCUN MOT DE PASSE N'A ÉTÉ
                        CHANGÉ PAR L'API depuis la dernière dérivation : lier
                        le vérificateur d'un ancien mot de passe le rouvrirait.
                        En cas de doute, `account passwd --scram` redérive.
    account list <fichier>
                        liste les noms de comptes. Jamais les empreintes.
    account remove <fichier> --login <nom> [--app-passwords <applicatifs>]
                   [--delegations <délégations>] [--access <accès>]
                        retire un compte — et, si l'on nomme leur magasin, ses
                        mots de passe applicatifs : sans cela, un compte recréé
                        sous le même nom en hériterait.
    access init <accès>
                        crée un fichier sans règle. À FAIRE AVANT de nommer ce
                        fichier par `config write … --access` : absent au
                        démarrage du serveur, il ferme tous les comptes.
    access add <accès> --accounts <comptes> --login <nom>
               --network <réseau>... [--audit <répertoire>]
                        borne les adresses d'où un compte peut s'authentifier,
                        ou ajoute des réseaux à sa règle. UNE RÈGLE NAÎT EN
                        OBSERVATION : elle journalise et ne refuse rien.
                        Un réseau s'écrit `192.0.2.0/24` ou `2001:db8::/48`.
                        SANS PRÉFIXE, UNE ADRESSE NE VAUT QUE POUR ELLE-MÊME
                        (/32, et /128 en IPv6) : un /64 se partage parfois
                        entre plusieurs clients d'un hébergeur.
                        `--audit` montre d'où le compte s'est déjà connecté.
    access replace <accès> --login <nom> --old <réseau> --new <réseau>
                   [--audit <répertoire>] [--accounts <comptes>]
                        remplace un réseau, sans changer le mode de la règle.
    access enforce <accès> --login <nom> [--audit <répertoire>]
                   [--accounts <comptes>] [--cut-recent]
                        la règle REFUSE désormais. Avec `--audit`, RIEN NE
                        CHANGE si une source vue depuis trente jours serait
                        coupée, à moins de `--cut-recent`.
    access observe <accès> --login <nom> [--audit <répertoire>]
                   [--accounts <comptes>]
                        la règle ne fait plus que journaliser. Un journal
                        d'audit peut porter le nom d'une adresse :
                        `--accounts` dit de quel compte elle est.
    access remove <accès> --login <nom> [--network <réseau>]...
                        retire ces réseaux — ou, sans `--network`, la règle.
    access list <accès> [--login <nom>] [--delegations <délégations>]
                        les règles, et les délégués qui atteignent la boîte d'un
                        compte restreint.
    app-password add <applicatifs> --accounts <comptes> --login <nom> --name <nom>
                        crée un mot de passe applicatif — un secret par client
                        de messagerie, révocable seul. Il ouvre IMAP, SMTP et
                        POP3 en `PLAIN`, JAMAIS l'API REST ni SCRAM. LE SECRET
                        EST ÉCRIT UNE FOIS sur la sortie standard, et n'est
                        rangé que sous forme de condensat : copiez-le.
    app-password list <applicatifs> [--login <nom>]
                        liste identifiants, noms et dates. Jamais un secret.
    app-password remove <applicatifs> --login <nom> --id <identifiant>
                        révoque un mot de passe applicatif, sur-le-champ.
    config write … --relay --queue-spool <chemin>
                        ouvre l'ÉMISSION pour les comptes authentifiés. Éteinte
                        par défaut : ce serveur reçoit, il n'émet pas.
    config write … --listen-http <adr> --tls-cert … --tls-key …
                        ouvre l'API REST d'administration. Éteinte par défaut.
                        LE SECRET DE SCELLEMENT EST TIRÉ DU NOYAU à la première
                        écriture qui l'ouvre, puis REPRIS à chaque écriture
                        suivante — les jetons en cours restent donc valables
                        quand on change autre chose. Personne n'a besoin de le
                        connaître, et personne n'a donc à le garder.
    token [<config>] --login <nom> [--minutes <n>]
                        frappe un jeton d'ADMINISTRATION, et l'écrit sur la
                        sortie standard. Il se scelle avec le secret que la
                        configuration porte, donc depuis la machine du serveur
                        et par qui peut lire ce fichier.
                        AUCUN MOT DE PASSE N'OUVRE L'ADMINISTRATION : c'est ce
                        qui fait qu'un compte compromis ne devient jamais le
                        serveur entier, et c'est pourquoi ce jeton se frappe ici.
                        `--minutes` vaut 15 par défaut, et douze heures au plus.
    vapid <chemin>      la clef VAPID de Web Push (RFC 8292) : CRÉÉE si le
                        fichier n'existe pas — trente-deux octets tirés du
                        noyau, en 0600 —, et jamais remplacée s'il existe.
                        Écrit sa moitié PUBLIQUE en base64url : c'est ce que
                        les applications donnent au navigateur pour s'abonner.
                        Remplacer la clef désabonnerait tous les navigateurs.
    device list <magasin> [--login <nom>]
                        les appareils enrôlés : identifiant, nom, enrôlement,
                        dernière session, attestation, abonnement.
    device revoke <magasin> --login <nom> (--id <id> | --all)
                        révoque un appareil, ou TOUS ceux d'un compte — la voie
                        de secours quand son titulaire les a perdus : une
                        invitation ne vaut que pour un compte sans appareil.
                        Ses sessions cessent de valoir à la requête suivante.
    audit [<config>] --login <nom> [--limit <n>]
                        le journal d'audit du compte : sessions, refus,
                        appareils, secrets, délégations, abonnements — une
                        ligne JSON par entrée, LA PLUS RÉCENTE D'ABORD, et 50
                        par défaut. EN LECTURE SEULE, depuis la machine du
                        serveur et par qui peut lire son répertoire.
    registre verifie [<config>]
                        vérifie le registre de réception : chaque fichier
                        entier, son sceau juste, et chacun chaîné au
                        précédent. Une faute rend un code 1.
    registre cherche [<config>] [--ip <adresse>] [--domaine <d>]
                     [--message-id <id>] [--session <hex>]
                     [--depuis AAAA-MM-JJ] [--jusqu-a AAAA-MM-JJ] [--limit <n>]
                        les enregistrements qui correspondent, une ligne JSON
                        chacun, dans l'ordre du temps — les <n> derniers, 100
                        par défaut. `--domaine` cherche dans le HELO, le PTR,
                        le MAIL FROM, le From et les domaines SPF, DKIM et
                        DMARC. EN LECTURE SEULE.
    asl enroll [<config>] <code>
                        LIE UNE CLÉ NEUVE À CETTE MACHINE, auprès d'un annuaire
                        `air-service-locator`. Le code est court, affiché par
                        l'application, À USAGE UNIQUE et valable quelques
                        minutes ; il n'ouvre qu'une opération.
                        LA CLÉ EST GÉNÉRÉE ICI et sa moitié privée ne sort
                        pas : l'annuaire n'en connaît que la moitié publique,
                        et il n'y a AUCUN SECRET PARTAGÉ à poser.
                        Elle s'écrit dans le répertoire que `--asl-state`
                        nomme, en 0600, ET ELLE APPARTIENT À QUI POSSÈDE CE
                        RÉPERTOIRE — sans quoi, lancée en root, le serveur ne
                        pourrait pas la lire et refuserait de s'annoncer sans
                        rien dire d'évident. Le répertoire doit donc exister :
                            install -d -m 0700 -o air-mail -g air-mail \
                                /var/lib/air-mail/asl
                        Refuse si une fiche est déjà là : réenrôler jetterait
                        la clé que l'annuaire connaît, et les services de cette
                        machine disparaîtraient de l'annuaire.
                        RIEN N'EST ANNONCÉ POUR AUTANT : `config write …
                        --asl-announce <nom>=<tcp|udp>:<port>` le dit.
    summary <maildir>   relit une boîte et rend ce que ses noms de fichiers
                        portent : messages numérotés, messages à adopter, noms
                        illisibles, et la réserve d'UID de l'index. EN LECTURE
                        SEULE : elle n'adopte rien et ne réécrit pas l'index —
                        sans danger sur une boîte que le serveur tient ouverte.
    --help              ce texte
    --version           la version
";

/// Rend à `SIGPIPE` son comportement par défaut.
///
/// # Pourquoi un outil en ligne de commande en a besoin
///
/// Rust ignore `SIGPIPE` au démarrage, ce qui convient à un serveur : une
/// écriture sur une connexion fermée doit rendre une erreur, pas tuer le
/// processus. Pour un outil dont on lit la sortie dans un tube, cela donne
/// l'inverse de ce qu'on veut : `… | head -3` fait PANIQUER le programme sur
/// « Broken pipe » au lieu de le faire finir en silence.
///
/// On rétablit donc le comportement d'Unix, celui que `head` et `grep`
/// attendent de tout ce qu'ils lisent.
fn rendre_sigpipe_au_systeme() {
    // SAFETY: `signal` avec `SIG_DFL` sur `SIGPIPE` est l'appel que fait tout
    // programme C au démarrage ; il ne touche à aucune mémoire de ce processus.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Restreint le masque de création : **rien pour le groupe, rien pour les
/// autres**.
///
/// # Pourquoi cet outil en a besoin autant que le serveur
///
/// Il écrit les deux fichiers les plus sensibles du service : la configuration,
/// qui porte le secret de scellement des jetons d'administration, et le magasin
/// des comptes, qui porte les empreintes des mots de passe. Le second posait
/// déjà `0600` à l'ouverture ; le premier passait par `std::fs::write`, donc
/// `0666` moins le masque hérité — `0644` avec celui que donne un shell
/// ordinaire.
///
/// Le modèle de sécurité du jeton repose pourtant, mot pour mot, sur « la
/// machine du serveur, PAR QUI PEUT LIRE CE FICHIER ». Écrit en `0644`, ce
/// fichier se lit par tout le monde, et cette phrase devient fausse.
///
/// C'est le même choix que dans le serveur : un masque de processus plutôt qu'un
/// mode à chaque appel, parce que le mode à chaque appel est ce qui a été oublié.
fn restreindre_le_masque() {
    // SAFETY : `umask` ne prend qu'un entier, ne touche à aucune mémoire de ce
    // processus et ne peut pas échouer. Cet outil est monofil, et l'appel a lieu
    // avant tout le reste.
    unsafe {
        libc::umask(0o077);
    }
}

/// Crée la clef VAPID si elle n'existe pas, et écrit sa moitié publique.
///
/// # ELLE NE SE REMPLACE JAMAIS ICI
///
/// Chaque navigateur abonné a reçu la moitié publique de CETTE clef ; une autre
/// clef, et aucun ne reconnaîtrait plus le serveur. Le fichier se crée en
/// `create_new` : s'il existe, on le lit, on ne l'écrase pas.
fn vapid(chemin: &Path) -> ExitCode {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    let lue = match std::fs::read(chemin) {
        Ok(octets) => octets,
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => {
            // UN SCALAIRE QUI N'EN EST PAS UN SE RETIRE : zéro, ou au-delà de
            // l'ordre de la courbe — une chance sur 2^32 par tirage.
            let mut cle = [0_u8; ams_push::PRIVATE_KEY_OCTETS];
            loop {
                let tire = std::fs::File::open("/dev/urandom")
                    .and_then(|mut source| source.read_exact(&mut cle));
                if let Err(erreur) = tire {
                    eprintln!("air-mail-admin : /dev/urandom : {erreur}");
                    return ExitCode::FAILURE;
                }
                if ams_push::vapid_public_key(&cle).is_ok() {
                    break;
                }
            }
            let cree = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(chemin)
                .and_then(|mut fichier| {
                    fichier.write_all(&cle)?;
                    fichier.sync_all()
                });
            if let Err(erreur) = cree {
                eprintln!("air-mail-admin : `{}` : {erreur}", chemin.display());
                return ExitCode::FAILURE;
            }
            eprintln!(
                "air-mail-admin : clef VAPID CRÉÉE dans `{}` (0600) — donnez-la au compte \
                 de service, et ne la remplacez jamais.",
                chemin.display()
            );
            cle.to_vec()
        }
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", chemin.display());
            return ExitCode::FAILURE;
        }
    };
    let publique = <[u8; ams_push::PRIVATE_KEY_OCTETS]>::try_from(lue.as_slice())
        .ok()
        .and_then(|cle| ams_push::vapid_public_key(&cle).ok());
    let Some(publique) = publique else {
        eprintln!(
            "air-mail-admin : `{}` n'est pas une clef VAPID — trente-deux octets bruts attendus",
            chemin.display()
        );
        return ExitCode::FAILURE;
    };
    let mut texte = [0_u8; 128];
    let n = ams_push::encode_base64url(&publique, &mut texte).unwrap_or_default();
    println!(
        "{}",
        String::from_utf8_lossy(texte.get(..n).unwrap_or_default())
    );
    ExitCode::SUCCESS
}

/// Écrit le journal d'audit d'un compte, le plus récent d'abord.
///
/// **LA MÊME LECTURE QUE CELLE DU SERVEUR** : le fichier ancien puis le
/// courant, et seulement les lignes entières — une écriture interrompue ne
/// s'affiche pas comme une entrée.
fn lire_l_audit(fichier: &Path, nom: &str, limite: usize) -> ExitCode {
    let config = match std::fs::read(fichier)
        .map_err(|erreur| erreur.to_string())
        .and_then(|octets| ams_config::decode(&octets).map_err(|erreur| erreur.to_string()))
    {
        Ok(config) => config,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            return ExitCode::FAILURE;
        }
    };
    if config.audit.is_empty() {
        eprintln!(
            "air-mail-admin : cette configuration ne tient pas de journal d'audit \
             (`config write … --audit <répertoire>`)"
        );
        return ExitCode::FAILURE;
    }
    // **UN NOM QUI N'EST PAS UN COMPTE NE DEVIENT PAS UN CHEMIN.**
    if ams_auth::check_login(nom).is_err() {
        eprintln!("air-mail-admin : ce nom n'est pas un nom de compte");
        return ExitCode::from(2);
    }
    let racine = Path::new(&config.audit);
    let mut lignes: Vec<String> = Vec::new();
    for chemin in [
        racine.join(format!("{nom}.1.jsonl")),
        racine.join(format!("{nom}.jsonl")),
    ] {
        match std::fs::read(&chemin) {
            Ok(octets) => lignes.extend(
                octets
                    .split_inclusive(|octet| *octet == b'\n')
                    .filter_map(|ligne| ligne.strip_suffix(b"\n"))
                    .filter(|ligne| ligne.starts_with(b"{\"at\":") && ligne.ends_with(b"}"))
                    .map(|ligne| String::from_utf8_lossy(ligne).into_owned()),
            ),
            Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => {}
            Err(erreur) => {
                eprintln!("air-mail-admin : `{}` : {erreur}", chemin.display());
                return ExitCode::FAILURE;
            }
        }
    }
    for ligne in lignes.iter().rev().take(limite) {
        println!("{ligne}");
    }
    ExitCode::SUCCESS
}

/// Le répertoire du registre que cette configuration nomme.
fn repertoire_du_registre(fichier: &Path) -> Result<std::path::PathBuf, ExitCode> {
    let config = std::fs::read(fichier)
        .map_err(|erreur| erreur.to_string())
        .and_then(|octets| ams_config::decode(&octets).map_err(|erreur| erreur.to_string()))
        .map_err(|erreur| {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            ExitCode::FAILURE
        })?;
    if config.registre.is_empty() {
        eprintln!(
            "air-mail-admin : cette configuration ne tient pas de registre de réception \
             (`config write … --registre <répertoire>`)"
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(std::path::PathBuf::from(config.registre))
}

/// Les fichiers du registre, par jour croissant.
fn fichiers_du_registre(repertoire: &Path) -> Result<Vec<std::path::PathBuf>, ExitCode> {
    let mut trouves: Vec<std::path::PathBuf> = std::fs::read_dir(repertoire)
        .map_err(|erreur| {
            eprintln!("air-mail-admin : `{}` : {erreur}", repertoire.display());
            ExitCode::FAILURE
        })?
        .filter_map(Result::ok)
        .map(|entree| entree.path())
        .filter(|chemin| chemin.extension().is_some_and(|ext| ext == "amsr"))
        .collect();
    trouves.sort();
    Ok(trouves)
}

/// `registre verifie` : chaque fichier entier et scellé, chacun chaîné au
/// précédent. Le dernier — celui du jour — peut être encore ouvert.
fn verifier_le_registre(fichier: &Path) -> ExitCode {
    use ams_config::registre::{en_hex, verifier};
    let repertoire = match repertoire_du_registre(fichier) {
        Ok(repertoire) => repertoire,
        Err(code) => return code,
    };
    let fichiers = match fichiers_du_registre(&repertoire) {
        Ok(fichiers) => fichiers,
        Err(code) => return code,
    };
    let mut fautes = 0_u32;
    let mut precedent: Option<[u8; 32]> = None;
    let dernier = fichiers.len().saturating_sub(1);
    for (rang, chemin) in fichiers.iter().enumerate() {
        let nom = chemin
            .file_name()
            .map(|nom| nom.to_string_lossy().into_owned())
            .unwrap_or_default();
        let octets = match std::fs::read(chemin) {
            Ok(octets) => octets,
            Err(erreur) => {
                println!("{nom} : ILLISIBLE — {erreur}");
                fautes = fautes.saturating_add(1);
                precedent = None;
                continue;
            }
        };
        let bilan = match verifier(&octets) {
            Ok(bilan) => bilan,
            Err(faute) => {
                println!("{nom} : FAUTE — {faute}");
                fautes = fautes.saturating_add(1);
                precedent = None;
                continue;
            }
        };
        let chaine = match (rang, bilan.entete.precedent, precedent) {
            (0, None, _) => String::from("premier de la chaîne"),
            (0, Some(cite), _) => format!(
                "cite {}… — un fichier qui n'est plus ici",
                &en_hex(&cite)[..12]
            ),
            (_, Some(cite), Some(attendu)) if cite == attendu => {
                String::from("chaîné au précédent")
            }
            _ => {
                fautes = fautes.saturating_add(1);
                String::from("CHAÎNE ROMPUE — il ne cite pas le fichier précédent")
            }
        };
        let etat = match bilan.sceau {
            Some(sceau) if sceau.tronques > 0 => {
                format!(
                    "scellé ({} octet(s) d'une trame coupée retirés)",
                    sceau.tronques
                )
            }
            Some(_) => String::from("scellé"),
            None if rang == dernier => String::from("ouvert (le jour en cours)"),
            None => {
                fautes = fautes.saturating_add(1);
                String::from("NON SCELLÉ, alors qu'un jour a suivi")
            }
        };
        println!(
            "{nom} : {} enregistrement(s), {etat}, {chaine} — {}",
            bilan.enregistrements,
            en_hex(&bilan.condensat)
        );
        precedent = Some(bilan.condensat);
    }
    if fichiers.is_empty() {
        println!("aucun fichier : le registre n'a encore rien reçu");
    }
    if fautes > 0 {
        eprintln!("air-mail-admin : {fautes} faute(s) dans le registre");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Ce que `registre cherche` filtre.
#[derive(Debug, Default)]
struct Recherche {
    ip: Option<std::net::IpAddr>,
    domaine: Option<String>,
    message_id: Option<String>,
    session: Option<String>,
    depuis: Option<String>,
    jusqu_a: Option<String>,
    limite: usize,
}

impl Recherche {
    fn lire(mots: &[&str]) -> Result<Self, String> {
        let mut recherche = Self {
            limite: 100,
            ..Self::default()
        };
        let mut reste = mots.iter();
        while let Some(option) = reste.next() {
            let valeur = reste
                .next()
                .ok_or_else(|| format!("`{option}` attend une valeur"))?;
            match *option {
                "--ip" => {
                    recherche.ip = Some(
                        valeur
                            .parse()
                            .map_err(|_| format!("`{valeur}` n'est pas une adresse IP"))?,
                    );
                }
                "--domaine" => recherche.domaine = Some(valeur.to_ascii_lowercase()),
                "--message-id" => recherche.message_id = Some((*valeur).to_owned()),
                "--session" => recherche.session = Some(valeur.to_ascii_lowercase()),
                "--depuis" | "--jusqu-a" => {
                    let jour = valeur.as_bytes();
                    let forme = jour.len() == 10
                        && jour.iter().enumerate().all(|(rang, octet)| {
                            if rang == 4 || rang == 7 {
                                *octet == b'-'
                            } else {
                                octet.is_ascii_digit()
                            }
                        });
                    if !forme {
                        return Err(format!("`{valeur}` n'est pas un jour AAAA-MM-JJ"));
                    }
                    if *option == "--depuis" {
                        recherche.depuis = Some((*valeur).to_owned());
                    } else {
                        recherche.jusqu_a = Some((*valeur).to_owned());
                    }
                }
                "--limit" => {
                    recherche.limite = valeur
                        .parse::<usize>()
                        .ok()
                        .filter(|limite| *limite > 0)
                        .ok_or_else(|| {
                            String::from("`--limit` attend un nombre d'entrées, au moins un")
                        })?;
                }
                autre => return Err(format!("`registre cherche` ne connaît pas `{autre}`")),
            }
        }
        Ok(recherche)
    }

    fn filtre(&self) -> bool {
        self.ip.is_some()
            || self.domaine.is_some()
            || self.message_id.is_some()
            || self.session.is_some()
    }

    fn garde(&self, quoi: &ams_config::registre::Enregistrement) -> bool {
        use ams_config::registre::{Enregistrement, en_hex};
        if !self.filtre() {
            return true;
        }
        let contient = |texte: &str| {
            self.domaine
                .as_ref()
                .is_some_and(|domaine| texte.to_ascii_lowercase().contains(domaine.as_str()))
        };
        let (session, pair) = match quoi {
            Enregistrement::Session(vue) => (vue.id, Some(vue.pair)),
            Enregistrement::Transaction(vue) => (vue.session, Some(vue.pair)),
            Enregistrement::Abandon(vue) => (vue.session, None),
            Enregistrement::Entete(_) | Enregistrement::Sceau(_) => return false,
        };
        if let Some(ip) = self.ip
            && pair != Some(ip)
        {
            return false;
        }
        if let Some(cherche) = &self.session
            && !en_hex(&session).starts_with(cherche.as_str())
        {
            return false;
        }
        if let Some(cherche) = &self.message_id {
            let Enregistrement::Transaction(vue) = quoi else {
                return false;
            };
            if !vue.entetes.message_id.contains(cherche.as_str()) {
                return false;
            }
        }
        if self.domaine.is_some() {
            let trouve = match quoi {
                Enregistrement::Session(vue) => {
                    contient(&vue.salut.nom) || vue.inverse.noms.iter().any(|nom| contient(nom))
                }
                Enregistrement::Transaction(vue) => {
                    contient(&vue.salut.nom)
                        || vue.inverse.noms.iter().any(|nom| contient(nom))
                        || contient(&vue.mail_from)
                        || contient(&vue.entetes.from)
                        || vue.spf.as_ref().is_some_and(|spf| contient(&spf.domaine))
                        || vue.dkim.iter().any(|dkim| contient(&dkim.domaine))
                        || vue
                            .dmarc
                            .as_ref()
                            .is_some_and(|dmarc| contient(&dmarc.domaine))
                }
                _ => false,
            };
            if !trouve {
                return false;
            }
        }
        true
    }
}

/// `registre cherche` : les enregistrements qui correspondent, dans l'ordre du
/// temps, les derniers d'abord retenus.
fn chercher_au_registre(fichier: &Path, recherche: &Recherche) -> ExitCode {
    use ams_config::registre::{en_json, lire_trame, trames_entieres};
    let repertoire = match repertoire_du_registre(fichier) {
        Ok(repertoire) => repertoire,
        Err(code) => return code,
    };
    let fichiers = match fichiers_du_registre(&repertoire) {
        Ok(fichiers) => fichiers,
        Err(code) => return code,
    };
    let mut lignes: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for chemin in fichiers {
        let jour = chemin
            .file_stem()
            .map(|nom| nom.to_string_lossy().into_owned())
            .unwrap_or_default();
        if recherche
            .depuis
            .as_ref()
            .is_some_and(|depuis| jour < *depuis)
            || recherche
                .jusqu_a
                .as_ref()
                .is_some_and(|jusqu_a| jour > *jusqu_a)
        {
            continue;
        }
        let octets = match std::fs::read(&chemin) {
            Ok(octets) => octets,
            Err(erreur) => {
                eprintln!("air-mail-admin : `{}` : {erreur}", chemin.display());
                return ExitCode::FAILURE;
            }
        };
        // Le fichier du jour peut finir sur une trame en cours d'écriture : on
        // lit ce qui est entier.
        let (entier, _) = trames_entieres(&octets);
        let mut debut = 0;
        while debut < entier {
            let Ok((quoi, apres)) = lire_trame(&octets, debut) else {
                break;
            };
            if recherche.garde(&quoi) {
                lignes.push_back(en_json(&quoi));
                if lignes.len() > recherche.limite {
                    lignes.pop_front();
                }
            }
            debut = apres;
        }
    }
    for ligne in lignes {
        println!("{ligne}");
    }
    ExitCode::SUCCESS
}

/// L'aide à écrire si l'un des arguments la demande, ou `None`.
///
/// # `--help` N'EST JAMAIS UN CHEMIN
///
/// Chaque commande prend un chemin en PREMIÈRE position, et le dispatch le
/// prenait tel quel. `config write --help` écrivait donc une configuration dans
/// un fichier NOMMÉ `--help` — en annonçant son succès —, et les six autres
/// commandes rendaient une erreur de lecture sur un fichier de ce nom, ou un
/// « commande inconnue ».
///
/// L'aide de cet outil promettait pourtant, mot pour mot : « `config write
/// --help` les liste ». Sept commandes, sept réponses fausses, dont une qui
/// crée un fichier difficile à effacer sans savoir que `rm -- ./--help` est
/// nécessaire.
///
/// # UNE SEULE RÈGLE, ET NON SEPT BRAS
///
/// Sept bras se maintiennent mal : la huitième commande oublierait le sien, et
/// c'est exactement la forme de défaut que ce dépôt a corrigée six fois. La
/// règle est donc unique et vient AVANT le dispatch — `--help` demande l'aide,
/// où qu'il se trouve, et ne peut plus être pris pour autre chose.
///
/// `config write` montre ses propres options : ce sont les seules qu'il y ait,
/// et c'est ce que l'aide générale renvoie chercher.
fn aide_demandee(mots: &[&str]) -> Option<&'static str> {
    if !mots.iter().any(|mot| matches!(*mot, "--help" | "-h")) {
        return None;
    }
    if matches!(mots.first(), Some(&"config")) && matches!(mots.get(1), Some(&"write")) {
        return Some(OPTIONS_AIDE);
    }
    Some(AIDE)
}

/// Vrai si ces mots ne commencent PAS par un chemin de configuration.
///
/// **UN CHEMIN NE COMMENCE JAMAIS PAR DEUX TIRETS**, et c'est ce qui permet
/// d'omettre le fichier sans ambiguïté. Sans cette règle,
/// `registre cherche --limit 20` prendrait `--limit` pour un nom de fichier, et
/// `token --login thierry` chercherait à sceller un jeton avec une
/// configuration nommée `--login` : deux échecs dont le message ne dirait pas
/// la cause.
///
/// Aucun argument du tout compte aussi : `config show` tout seul veut le
/// défaut.
fn sans_chemin(mots: &[&str]) -> bool {
    mots.first().is_none_or(|mot| mot.starts_with("--"))
}

/// Le chemin de la configuration quand la ligne de commande n'en nomme pas.
fn configuration_par_defaut() -> PathBuf {
    PathBuf::from(ams_config::CHEMIN_PAR_DEFAUT)
}

fn main() -> ExitCode {
    rendre_sigpipe_au_systeme();
    restreindre_le_masque();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mots: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if let Some(texte) = aide_demandee(&mots) {
        println!("{texte}");
        return ExitCode::SUCCESS;
    }
    match mots.as_slice() {
        [] => {
            println!("{AIDE}\n{OPTIONS_AIDE}");
            ExitCode::SUCCESS
        }
        ["--version" | "-V"] => {
            println!("air-mail-admin {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["summary", racine] => resumer(Path::new(racine)),
        ["vapid", chemin] => vapid(Path::new(chemin)),
        ["audit", fichier, "--login", nom] => lire_l_audit(Path::new(fichier), nom, 50),
        ["audit", "--login", nom] => lire_l_audit(&configuration_par_defaut(), nom, 50),
        ["audit", "--login", nom, "--limit", limite] => match limite.parse::<usize>() {
            Ok(limite) if limite > 0 => lire_l_audit(&configuration_par_defaut(), nom, limite),
            _ => {
                eprintln!("air-mail-admin : `--limit` attend un nombre d'entrées, au moins un");
                ExitCode::from(2)
            }
        },
        ["audit", fichier, "--login", nom, "--limit", limite] => match limite.parse::<usize>() {
            Ok(limite) if limite > 0 => lire_l_audit(Path::new(fichier), nom, limite),
            _ => {
                eprintln!("air-mail-admin : `--limit` attend un nombre d'entrées, au moins un");
                ExitCode::from(2)
            }
        },
        // **`asl enroll` LIE UNE CLÉ NEUVE À CETTE MACHINE.**
        //
        // L'ordre des deux bras compte, et le troisième aussi : `--help` doit
        // demander l'aide, et non être pris pour un code. C'est le défaut que
        // `tests/aide.rs` garde pour les sept autres commandes, et il
        // s'appliquerait mot pour mot ici.
        ["asl", "enroll", "--help" | "-h"] => {
            println!("{AIDE}");
            ExitCode::SUCCESS
        }
        ["asl", "enroll", fichier, code] => asl::enroler(Path::new(fichier), code),
        ["asl", "enroll", code] => asl::enroler(&configuration_par_defaut(), code),
        ["registre", "verifie", fichier] => verifier_le_registre(Path::new(fichier)),
        ["registre", "verifie"] => verifier_le_registre(&configuration_par_defaut()),
        ["registre", "cherche", reste @ ..] if sans_chemin(reste) => match Recherche::lire(reste) {
            Ok(recherche) => chercher_au_registre(&configuration_par_defaut(), &recherche),
            Err(message) => {
                eprintln!("air-mail-admin : {message}");
                ExitCode::from(2)
            }
        },
        ["registre", "cherche", fichier, reste @ ..] => match Recherche::lire(reste) {
            Ok(recherche) => chercher_au_registre(Path::new(fichier), &recherche),
            Err(message) => {
                eprintln!("air-mail-admin : {message}");
                ExitCode::from(2)
            }
        },
        // **`config write` N'A PAS DE DÉFAUT, ET DIT POURQUOI.** Cette commande
        // remplace le fichier ENTIER : sans chemin, une commande incomplète
        // tapée par habitude réécrirait la configuration vivante avec le seul
        // jeu d'options frappé, et effacerait tout le reste — dont le registre,
        // sans lequel la réception refuse par `451`. Le bras doit venir AVANT
        // celui qui suit, qui prendrait sinon `--domain` pour un nom de fichier.
        ["config", "write", reste @ ..] if sans_chemin(reste) => {
            eprintln!("air-mail-admin : `config write` exige le chemin du fichier à écrire.");
            eprintln!("  Cette commande REMPLACE le fichier entier : ce qu'elle ne nomme pas");
            eprintln!("  est effacé (sauf le secret de scellement et la signature DKIM, repris).");
            eprintln!("  Elle ne devine donc pas sa cible, à la différence de");
            eprintln!("  `config show`, `token`, `audit` et `registre`.");
            eprintln!("  Pour modifier la configuration en service, écrivez SUR UNE COPIE");
            eprintln!("  d'elle — le secret de scellement est alors REPRIS — et comparez les");
            eprintln!("  deux `config show` avant de basculer.");
            ExitCode::from(2)
        }
        ["config", "write", fichier, reste @ ..] => ecrire(Path::new(fichier), reste),
        ["config", "set", fichier, "--dmarc", mode] => regler_dmarc(Path::new(fichier), mode),
        ["config", "set", fichier, "--arc-trusted-sealers", liste] => {
            regler_arc(Path::new(fichier), liste)
        }
        ["config", "show", fichier] => montrer(Path::new(fichier)),
        ["config", "show"] => montrer(&configuration_par_defaut()),
        // **ELLE N'OUVRE AUCUN FICHIER ET NE LIT AUCUNE CONFIGURATION** : le
        // document ne décrit pas CETTE installation, il décrit l'API que ce
        // binaire sert. Lui demander un chemin laisserait croire le contraire.
        ["openapi"] => {
            print!("{}", openapi::document());
            ExitCode::SUCCESS
        }
        ["account", "add", fichier, "--login", nom, reste @ ..] => match demande_de_compte(reste) {
            Ok((adresses, scram)) => ajouter(Path::new(fichier), nom, &adresses, scram.as_ref()),
            Err(message) => {
                eprintln!("air-mail-admin : {message}");
                ExitCode::from(2)
            }
        },
        ["access", quoi, fichier, reste @ ..] => access::conduire(quoi, Path::new(fichier), reste),
        ["scram", "init", clef] => initialiser_la_clef(Path::new(clef)),
        [
            "scram",
            "bind",
            fichier,
            "--scram-key",
            clef,
            "--scram",
            magasin,
        ] => lier_les_verificateurs(Path::new(fichier), Path::new(clef), Path::new(magasin)),
        ["account", "list", fichier] => lister(Path::new(fichier)),
        ["account", "passwd", fichier, "--login", nom, reste @ ..] => {
            match demande_de_compte(reste) {
                Ok((adresses, scram)) if adresses.is_empty() => {
                    changer_le_secret(Path::new(fichier), nom, scram.as_ref())
                }
                // **`passwd` NE PREND PAS D'ADRESSE**, et le dire vaut mieux que
                // de l'ignorer : qui en passe une croit la poser.
                Ok(_) => {
                    eprintln!(
                        "air-mail-admin : `account passwd` ne change QUE le secret — \
                         `--address` n'a pas de sens ici, et `account add` les pose."
                    );
                    ExitCode::from(2)
                }
                Err(message) => {
                    eprintln!("air-mail-admin : {message}");
                    ExitCode::from(2)
                }
            }
        }
        ["token", reste @ ..] if sans_chemin(reste) => match jeton_demande(reste) {
            Ok((nom, minutes)) => frapper(&configuration_par_defaut(), &nom, minutes),
            Err(quoi) => {
                eprintln!("air-mail-admin : {quoi}");
                ExitCode::FAILURE
            }
        },
        ["token", fichier, reste @ ..] => match jeton_demande(reste) {
            Ok((nom, minutes)) => frapper(Path::new(fichier), &nom, minutes),
            Err(quoi) => {
                eprintln!("air-mail-admin : {quoi}");
                ExitCode::FAILURE
            }
        },
        ["account", "remove", fichier, "--login", nom, reste @ ..] => {
            match magasins_a_purger(reste) {
                Ok(magasins) => retirer(Path::new(fichier), nom, &magasins),
                Err(quoi) => {
                    eprintln!("air-mail-admin : {quoi}");
                    ExitCode::from(2)
                }
            }
        }
        [
            "app-password",
            "add",
            fichier,
            "--accounts",
            comptes,
            "--login",
            nom,
            "--name",
            libelle,
        ] => creer_un_applicatif(Path::new(fichier), Path::new(comptes), nom, libelle),
        ["device", "list", fichier] => lister_les_appareils(Path::new(fichier), None),
        ["device", "list", fichier, "--login", nom] => {
            lister_les_appareils(Path::new(fichier), Some(nom))
        }
        ["device", "revoke", fichier, "--login", nom, "--id", id] => {
            revoquer_des_appareils(Path::new(fichier), nom, Some(id))
        }
        ["device", "revoke", fichier, "--login", nom, "--all"] => {
            revoquer_des_appareils(Path::new(fichier), nom, None)
        }
        ["app-password", "list", fichier] => lister_les_applicatifs(Path::new(fichier), None),
        ["app-password", "list", fichier, "--login", nom] => {
            lister_les_applicatifs(Path::new(fichier), Some(nom))
        }
        [
            "app-password",
            "remove",
            fichier,
            "--login",
            nom,
            "--id",
            id,
        ] => revoquer_un_applicatif(Path::new(fichier), nom, id),
        autre => {
            eprintln!("air-mail-admin : commande inconnue : {autre:?}");
            eprintln!("Essayez `air-mail-admin --help`.");
            ExitCode::from(2)
        }
    }
}

/// Ce qu'on a décidé du secret de scellement, et ce qu'on en dit.
struct Scellement {
    /// La clé à écrire — hexadécimale, ou vide s'il n'y a pas d'API.
    clef: String,
    /// La ligne à afficher, ou `None` s'il n'y a rien à dire.
    ///
    /// **CE QUI NE CHANGE PAS NE SE DIT PAS** : une ligne « secret repris » à
    /// chaque écriture d'un serveur sans API est une ligne qu'on cesse de lire,
    /// et c'est alors la ligne qui compte qu'on manque.
    dire: Option<String>,
}

/// Décide du secret de scellement : le REPRENDRE, le TIRER, ou rien.
///
/// # Pourquoi cet outil lit le fichier qu'il va remplacer
///
/// C'est la seule valeur d'une configuration qui ne vienne pas des options, et
/// ce n'est pas une inconséquence. Un secret de scellement ne doit être connu de
/// personne : ni de celui qui tape la commande, ni de son historique de shell,
/// ni de `ps`. Le donner en argument serait le publier ; le lire sur l'entrée
/// standard obligerait à le CONSERVER quelque part pour le refournir à chaque
/// écriture, c'est-à-dire à en faire un secret de plus à garder.
///
/// Il est donc tiré du noyau la première fois que l'API est demandée, puis
/// repris tel quel — ce qui laisse valables les jetons en cours quand on change
/// autre chose dans la configuration. `--rotate-token-key` le renouvelle
/// explicitement, et dit alors ce que cela coûte.
///
/// # ON REFUSE D'ÉCRASER CE QU'ON NE RECONNAÎT PAS
///
/// Un fichier présent qui ne se décode pas n'est peut-être pas le nôtre : un
/// chemin tapé de travers désigne un fichier de quelqu'un d'autre, et
/// `config write` l'écraserait sans un mot. Le refus protège donc bien au-delà
/// du secret — et il se lève en effaçant le fichier soi-même, ce qui demande de
/// l'avoir regardé.
///
/// # Errors
///
/// Le message à afficher : fichier illisible, ou illisible EN TANT QUE
/// configuration.
fn sceller(fichier: &Path, config: &Configuration, renouveler: bool) -> Result<Scellement, String> {
    let ancienne = match std::fs::read(fichier) {
        Ok(octets) => match ams_config::decode(&octets) {
            Ok(ancienne) => Some(ancienne),
            Err(erreur) => {
                return Err(format!(
                    "`{}` existe mais n'est pas une configuration ({erreur}) — ce n'est \
                     peut-être pas le fichier que vous croyez. Effacez-le si c'en est bien un \
                     que vous voulez remplacer.",
                    fichier.display()
                ));
            }
        },
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => None,
        Err(erreur) => {
            return Err(format!("`{}` : {erreur}", fichier.display()));
        }
    };
    let ancien = ancienne.map(|config| config.token_key).unwrap_or_default();
    let sert_l_api = !config.listen_http.is_empty() || !config.listen_h3.is_empty();

    if renouveler {
        return Ok(Scellement {
            clef: secret_de_scellement()?,
            dire: Some(String::from(
                "secret RENOUVELÉ — les jetons frappés avant cet instant ne valent plus",
            )),
        });
    }
    if !ancien.is_empty() {
        return Ok(Scellement {
            clef: ancien,
            // On ne le dit que si quelqu'un s'en sert : sinon, c'est du bruit.
            dire: sert_l_api.then(|| {
                String::from(
                    "secret REPRIS du fichier existant — les jetons en cours valent \
                              toujours",
                )
            }),
        });
    }
    if sert_l_api {
        return Ok(Scellement {
            clef: secret_de_scellement()?,
            dire: Some(String::from(
                "secret TIRÉ (32 octets) — les jetons se frappent avec `air-mail-admin token`",
            )),
        });
    }
    // PAS D'API, PAS DE SECRET. L'absence de valeur EST l'absence de service :
    // en inventer un ici mettrait dans le fichier une clé que rien n'emploie.
    Ok(Scellement {
        clef: String::new(),
        dire: None,
    })
}

/// Décide de la signature DKIM à écrire, et rend le sélecteur REPRIS s'il y a lieu.
///
/// **REPRENDRE PLUTÔT QU'EFFACER**, comme le secret de scellement : la
/// signature d'un fichier existant se reporte telle quelle quand la commande
/// ne dit rien — un exploitant qui change autre chose ne perd pas sa
/// signature en silence. Les deux options la remplacent, et `--no-dkim` la
/// retire explicitement.
///
/// **ON NE RELIT QUE POUR REPRENDRE** : un fichier illisible ou qui ne se
/// décode pas n'est pas signalé ici, `sceller` le refuse déjà.
fn appliquer_dkim(
    fichier: &Path,
    options: &ams_admin_options::Options,
    config: &mut Configuration,
) -> Option<String> {
    if options.no_dkim || options.dkim_selector.is_some() {
        return None;
    }
    let ancienne = std::fs::read(fichier)
        .ok()
        .and_then(|octets| ams_config::decode(&octets).ok())?;
    if !ancienne.dkim.est_configure() {
        return None;
    }
    let selecteur = ancienne.dkim.selector.clone();
    config.dkim = ancienne.dkim;
    Some(selecteur)
}

/// Trente-deux octets du noyau, en hexadécimal.
///
/// **C'EST LA LONGUEUR QUE `key_from_hex` EXIGE**, et non un choix de confort :
/// en deçà, elle refuse la clé. La redire ici en chiffres la ferait diverger le
/// jour où l'autre changerait ; c'est pourquoi le tableau est dimensionné par la
/// constante de cette crate-là.
fn secret_de_scellement() -> Result<String, String> {
    use std::io::Read as _;
    let mut graine = [0_u8; ams_api::KEY_OCTETS_MIN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut graine))
        .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
    Ok(graine.iter().map(|octet| format!("{octet:02x}")).collect())
}

/// Écrit une configuration binaire.
fn ecrire(fichier: &Path, arguments: &[&str]) -> ExitCode {
    let options = match ams_admin_options::parse(arguments) {
        Ok(Demande::Ecrire(options)) => *options,
        Ok(Demande::Aide) => {
            println!("{OPTIONS_AIDE}");
            return ExitCode::SUCCESS;
        }
        Ok(Demande::Version) => {
            println!("air-mail-admin {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(erreur) => {
            eprintln!("air-mail-admin : {}", erreur.message);
            return ExitCode::from(2);
        }
    };

    let mut config = options.en_configuration();

    // **LE SECRET DU RELAIS SE LIT SUR L'ENTRÉE STANDARD**, comme celui d'un
    // compte, et pour la même raison : ce que `ps` affiche, tout le monde le
    // lit — y compris les autres comptes de la machine, et les journaux du
    // shell.
    //
    // On ne le demande QUE si un relais est nommé, et l'on RÉÉCRIT alors la
    // configuration : le mot de passe n'a jamais transité par `parse`.
    if !config.relay.relayhost.is_empty() {
        match lire_mot_de_passe() {
            Ok(secret) => match std::string::String::from_utf8(secret) {
                Ok(texte) => config.relay.relayhost_password = texte,
                Err(_) => {
                    eprintln!(
                        "air-mail-admin : le mot de passe du relais n'est pas de l'UTF-8 valide"
                    );
                    return ExitCode::from(2);
                }
            },
            Err(message) => {
                eprintln!("air-mail-admin : {message}");
                return ExitCode::from(2);
            }
        }
    }

    let scellement = match sceller(fichier, &config, options.rotate_token_key) {
        Ok(quoi) => quoi,
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            return ExitCode::FAILURE;
        }
    };
    config.token_key = scellement.clef;
    let dkim_reprise = appliquer_dkim(fichier, &options, &mut config);
    let octets = match ams_config::encode(&config) {
        Ok(octets) => octets,
        Err(erreur) => {
            eprintln!("air-mail-admin : {erreur}");
            return ExitCode::FAILURE;
        }
    };
    // On RELIT ce qu'on vient d'écrire, avant de le poser sur le disque. Un
    // fichier de configuration que le serveur refuserait de charger n'a aucune
    // raison d'exister, et le découvrir au démarrage coûte plus cher que de le
    // découvrir ici.
    if let Err(erreur) = ams_config::decode(&octets) {
        eprintln!("air-mail-admin : la configuration écrite ne se relit pas : {erreur}");
        return ExitCode::FAILURE;
    }
    // **ET ON LA POSE SANS LA TRONQUER D'ABORD.** `std::fs::write` vide le
    // fichier avant d'écrire : réécrire une configuration et être interrompu
    // laissait un serveur qui ne redémarre plus, alors que l'ancienne était
    // parfaitement valable et qu'on n'avait rien demandé de tel.
    if let Err(erreur) = ams_fichier::poser(fichier, &octets) {
        eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
        return ExitCode::FAILURE;
    }
    if !config.access.is_empty()
        && let Err(erreur) = std::fs::metadata(&config.access)
    {
        eprintln!(
            "air-mail-admin : ATTENTION, `{0}` : {erreur}. Le serveur qui démarre sans pouvoir \
             lire ce fichier N'OUVRE AUCUN COMPTE. S'il n'existe pas encore : \
             `air-mail-admin access init {0}`.",
            config.access
        );
    }
    println!(
        "écrit : {} ({} octets) — domaine `{}`, écoute `{}`",
        fichier.display(),
        octets.len(),
        config.domain,
        config.listen
    );
    if let Some(dit) = scellement.dire {
        println!("scellement : {dit}");
    }
    if let Some(selecteur) = dkim_reprise {
        println!("DKIM : sélecteur `{selecteur}` REPRIS du fichier existant");
    }
    println!(
        "garde : {} conn./min, {} cmd./min, {} trames invalides/min, ban {} s, \
         IPv4 /{}, IPv6 /{}, {} sources suivies",
        config.guard.connections_per_minute,
        config.guard.commands_per_minute,
        config.guard.invalid_frames_per_minute,
        config.guard.ban_duration.as_secs(),
        config.guard.ipv4_prefix_bits,
        config.guard.ipv6_prefix_bits,
        config.tracked_sources
    );
    for dit in avertissements(&config) {
        println!("{dit}");
    }
    ExitCode::SUCCESS
}

/// Ce qu'il y a à dire d'inquiétant dans cette configuration.
///
/// # ELLE REND LES LIGNES, ELLE NE LES ÉCRIT PAS
///
/// Ces cinq avertissements ont vécu jusqu'ici dans le corps de `config write`,
/// mêlés aux `println!` qui rendent compte de l'écriture. Aucun essai ne les
/// touchait — cette crate n'en avait AUCUN, et n'est pas dans le périmètre de
/// couverture. C'est ce qui a permis à l'un d'eux d'annoncer pendant longtemps
/// une absence de certificat à qui venait d'en fournir un.
///
/// Une fonction qui REND ce qu'elle a à dire se vérifie ; une fonction qui écrit
/// ne se vérifie qu'en lisant sa sortie, c'est-à-dire jamais. C'est le même choix
/// que pour `Incidents::survenu` du côté serveur.
///
/// # CHACUN NE PARLE QUE SI SA CONDITION TIENT
///
/// C'est la règle de ce bloc, et elle vaut jusqu'à l'intérieur d'une phrase : une
/// clause qui s'imprime quoi qu'il arrive s'adresse aussi à ceux qu'elle ne
/// concerne pas, et leur fait chercher un problème qu'ils n'ont pas.
fn avertissements(config: &Configuration) -> std::vec::Vec<String> {
    let mut dits = std::vec::Vec::new();
    if config.hosted.is_empty() {
        dits.push(String::from(
            "ATTENTION  aucun domaine hébergé : ce serveur n'acceptera de courrier \
             pour personne.",
        ));
    }
    // **UN COMPTEUR ÉTEINT SE DIT AU MOMENT OÙ ON L'ÉTEINT.** Ailleurs, zéro
    // veut dire « tout de suite » ; ici il veut dire « jamais », et c'est
    // exactement l'endroit où quelqu'un peut s'être trompé de sens.
    if config.guard.refused_recipients_per_minute == 0 {
        dits.push(String::from(
            "ATTENTION  récolte d'adresses NON COMPTÉE : `--refused-recipients-per-minute 0` \
             éteint ce compteur. Une rafale de destinataires refusés ne sera plus remarquée.",
        ));
    }
    if config.relay.enabled {
        dits.push(String::from(
            "ATTENTION  ÉMISSION OUVERTE : ce serveur relaiera vers l'extérieur pour tout \
             compte AUTHENTIFIÉ.",
        ));
        // **ET SANS CERTIFICAT, ELLE EST OUVERTE POUR PERSONNE.**
        //
        // L'authentification n'est annoncée que sous chiffrement : `--relay` sans
        // `--tls-cert` ouvre une émission dont aucun compte ne peut se servir.
        // C'est l'avertissement qui COMPTE — et il se disait jusqu'ici dans la
        // même phrase que le précédent, donc aussi à qui avait fourni un
        // certificat. Il s'y noyait, et faisait douter les autres du leur.
        if !config.tls.est_configure() {
            dits.push(String::from(
                "ATTENTION  … et INUTILISABLE : sans `--tls-cert`, l'authentification n'est \
                 pas annoncée, et aucun compte ne pourra donc émettre.",
            ));
        }
    } else if !config.queue.spool.is_empty() {
        dits.push(String::from(
            "ATTENTION  dossier de file nommé SANS `--relay` : rien ne sera émis, et rien \
             n'y sera écrit.",
        ));
    }
    if config.guard.ban_duration.as_secs() == 0 {
        dits.push(String::from(
            "ATTENTION  aucun bannissement : `--ban-seconds 0` fait AJOURNER au lieu de \
             bannir. Une source fautive reviendra à la connexion suivante.",
        ));
    }
    dits
}

/// Change le seul mode DMARC d'une configuration existante (0.2.86).
///
/// # POURQUOI PAS `config write`
///
/// `config write` remplace le fichier entier à partir de la ligne de
/// commande : basculer UN réglage sur une machine en service demandait de
/// retaper toutes les options, et de redonner le mot de passe du relais sur
/// l'entrée standard. C'est le genre d'opération qu'on fait mal, ou pas. Cette
/// commande-ci décode le fichier, change un champ, relit ce qu'elle va poser, et
/// le pose sans le tronquer — tout le reste, secrets compris, est recopié tel
/// que le fichier le portait.
fn regler_dmarc(fichier: &Path, mode: &str) -> ExitCode {
    let voulu = match mode {
        "observe" => Enforcement::Observe,
        "enforce" => Enforcement::Enforce,
        autre => {
            eprintln!("air-mail-admin : `{autre}` n'est ni `observe` ni `enforce`");
            return ExitCode::from(2);
        }
    };
    reecrire_un_champ(fichier, |config| {
        let avant = config.dmarc.enforcement;
        config.dmarc.enforcement = voulu;
        let dire = |mode: Enforcement| match mode {
            Enforcement::Observe => "observe",
            Enforcement::Enforce => "enforce",
        };
        format!("DMARC : {} -> {}", dire(avant), dire(voulu))
    })
}

/// `config set <fichier> --arc-trusted-sealers <a,b,…>` : la liste des
/// scelleurs ARC crus, et elle seule. Une liste VIDE (`""`) n'en croit aucun.
fn regler_arc(fichier: &Path, liste: &str) -> ExitCode {
    let mut voulus: Vec<String> = Vec::new();
    for brut in liste
        .split(',')
        .map(str::trim)
        .filter(|brut| !brut.is_empty())
    {
        match ams_admin_options::arc_sealer(brut) {
            Ok(domaine) if !voulus.contains(&domaine) => voulus.push(domaine),
            Ok(_) => {}
            Err(erreur) => {
                eprintln!("air-mail-admin : {}", erreur.message);
                return ExitCode::from(2);
            }
        }
    }
    reecrire_un_champ(fichier, |config| {
        let avant = core::mem::replace(&mut config.dmarc.arc_trusted_sealers, voulus);
        let dire = |liste: &[String]| {
            if liste.is_empty() {
                String::from("aucun")
            } else {
                liste.join(", ")
            }
        };
        format!(
            "scelleurs ARC crus : {} -> {}",
            dire(&avant),
            dire(&config.dmarc.arc_trusted_sealers)
        )
    })
}

/// Relit une configuration, n'en change qu'un champ, et la repose.
///
/// **RELUE AVANT D'ÊTRE POSÉE, et relue À L'IDENTIQUE hors du champ changé** :
/// un codec qui perdrait un champ en route effacerait un secret sans un mot.
fn reecrire_un_champ(
    fichier: &Path,
    changer: impl FnOnce(&mut Configuration) -> String,
) -> ExitCode {
    let octets = match std::fs::read(fichier) {
        Ok(octets) => octets,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            return ExitCode::FAILURE;
        }
    };
    let mut config = match ams_config::decode(&octets) {
        Ok(config) => config,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            return ExitCode::FAILURE;
        }
    };
    let dit = changer(&mut config);
    let nouveaux = match ams_config::encode(&config) {
        Ok(octets) => octets,
        Err(erreur) => {
            eprintln!("air-mail-admin : {erreur}");
            return ExitCode::FAILURE;
        }
    };
    match ams_config::decode(&nouveaux) {
        Ok(relu) if relu == config => {}
        Ok(_) => {
            eprintln!(
                "air-mail-admin : la configuration réécrite ne se relit pas à l'identique ;                  rien n'est posé"
            );
            return ExitCode::FAILURE;
        }
        Err(erreur) => {
            eprintln!("air-mail-admin : la configuration écrite ne se relit pas : {erreur}");
            return ExitCode::FAILURE;
        }
    }
    if let Err(erreur) = ams_fichier::poser(fichier, &nouveaux) {
        eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
        return ExitCode::FAILURE;
    }
    println!(
        "{dit} dans `{}`. Le serveur le lira à son prochain démarrage.",
        fichier.display()
    );
    if !config.dmarc.est_configure(&config.spf) {
        println!(
            "ATTENTION  DMARC n'est pas évalué par cette configuration (liste de suffixes \
             publics ou résolveur manquant) : ce mode ne s'appliquera à rien."
        );
    }
    ExitCode::SUCCESS
}

/// Relit une configuration et l'affiche.
fn montrer(fichier: &Path) -> ExitCode {
    let octets = match std::fs::read(fichier) {
        Ok(octets) => octets,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            return ExitCode::FAILURE;
        }
    };
    let config = match ams_config::decode(&octets) {
        Ok(config) => config,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", fichier.display());
            return ExitCode::FAILURE;
        }
    };
    afficher(&config);
    ExitCode::SUCCESS
}

/// Comment le TLS se pose sur une écoute, en toutes lettres.
///
/// **LES DEUX MODES OCCUPENT LA MÊME LIGNE**, et rien d'autre ne les distingue :
/// une écoute IMAP sur le 993 en `STARTTLS` et la même en TLS implicite ne
/// diffèrent que par ce mot. Sans lui, un exploitant ne peut pas relire ce qu'il
/// a écrit — et c'est précisément le port où se tromper ne se voit qu'au moment
/// où un client refuse de se connecter.
const fn mode_tls(implicite: bool) -> &'static str {
    match implicite {
        true => "TLS implicite (RFC 8314 §3)",
        false => "STARTTLS",
    }
}

/// Les écoutes d'un protocole, qui peuvent être PLUSIEURS et de modes différents.
///
/// L'adresse simple porte celle de la première ; la liste, quand elle n'est pas
/// vide, EST la liste. Ne montrer que la simple — ce que cette commande faisait
/// — cachait toutes les autres, et le 465 avec elles.
///
/// **UNE SEULE COPIE POUR LES TROIS PROTOCOLES.** Trois copies de cette
/// vingtaine de lignes se ressembleraient assez pour qu'on n'en relise aucune.
fn lignes_des_ecoutes(
    titre: &str,
    liste: &[ams_config::Listener],
    simple: &str,
    implicite: bool,
) -> Vec<String> {
    // Le titre occupe dix-huit colonnes, et les suivantes s'alignent dessous.
    let creux = " ".repeat(titre.chars().count());
    if liste.is_empty() {
        if simple.is_empty() {
            return Vec::new();
        }
        return std::vec![std::format!("{titre} {simple} — {}", mode_tls(implicite))];
    }
    liste
        .iter()
        .enumerate()
        .map(|(rang, ecoute)| {
            let etiquette = match rang {
                0 => titre,
                _ => &creux,
            };
            std::format!(
                "{etiquette} {} — {}",
                ecoute.address,
                mode_tls(ecoute.implicit_tls)
            )
        })
        .collect()
}

/// La ligne `DKIM` de `config show` : le sélecteur et le CHEMIN de la clé —
/// **JAMAIS le contenu de la clé**, qui ne se lit nulle part ici.
fn ligne_dkim(config: &Configuration) -> String {
    if config.dkim.est_configure() {
        format!(
            "DKIM               sélecteur `{}`, clé `{}`",
            config.dkim.selector, config.dkim.private_key_path
        )
    } else {
        String::from("DKIM               AUCUNE — le courrier émis n'est pas signé")
    }
}

/// Rend une configuration lisible par un humain.
fn afficher(config: &Configuration) {
    println!("domaine            {}", config.domain);
    for (titre, liste, simple, implicite, absente) in [
        (
            "écoute            ",
            &config.smtp_listeners,
            &config.listen,
            false,
            "(aucune — le serveur ne reçoit rien)",
        ),
        (
            "écoute POP3       ",
            &config.pop3_listeners,
            &config.listen_pop3,
            false,
            "(aucune — POP3 n'est pas servi)",
        ),
        (
            "écoute IMAP       ",
            &config.imap_listeners,
            &config.listen_imap,
            config.imap_implicit_tls,
            "(aucune — IMAP n'est pas servi)",
        ),
    ] {
        let lignes = lignes_des_ecoutes(titre, liste, simple, implicite);
        if lignes.is_empty() {
            println!("{titre} {absente}");
            continue;
        }
        for ligne in lignes {
            println!("{ligne}");
        }
    }
    println!("boîte              {}", config.maildir);
    println!(
        "domaines hébergés  {}",
        if config.hosted.is_empty() {
            String::from("(aucun)")
        } else {
            config.hosted.join(", ")
        }
    );
    println!("destinataires max  {}", config.max_recipients);
    println!("message max        {} octets", config.max_message_octets);
    println!("connexions max     {}", config.max_connections);
    println!("sources suivies    {}", config.tracked_sources);
    println!(
        "garde              {} conn./min, {} cmd./min, {} trames invalides/min, ban {} s",
        config.guard.connections_per_minute,
        config.guard.commands_per_minute,
        config.guard.invalid_frames_per_minute,
        config.guard.ban_duration.as_secs()
    );
    println!(
        "récolte d'adresses {}",
        match config.guard.refused_recipients_per_minute {
            // **UN COMPTEUR ÉTEINT SE DIT**, et ne se devine pas à un zéro.
            0 => String::from("compteur ÉTEINT — ce fichier est antérieur à ce seuil"),
            combien => format!("{combien} destinataires refusés/min avant bannissement"),
        }
    );
    println!(
        "débit par appareil {} requêtes d'un coup, puis {}/s (API REST, une fois authentifié)",
        config.api_rate.burst, config.api_rate.per_second
    );
    println!(
        "`HELO` qualifié    {}",
        match config.require_fqdn_helo {
            // **UN REFUS SE DIT.** Un exploitant qui pose ce drapeau refuse du
            // courrier ; ne pas le relire ici, c'est la même faute que le
            // compteur éteint ci-dessus.
            true => "EXIGÉ — un nom sans point est refusé (550) ; un littéral d'adresse passe",
            false => "non exigé — tout nom de la grammaire est accepté",
        }
    );
    println!(
        "enveloppe          {}",
        match (config.require_fqdn_sender, config.require_fqdn_recipient) {
            // **CHAQUE REFUS SE DIT**, et séparément : les deux exigences sont
            // indépendantes, et n'en montrer qu'une laisserait croire à l'autre.
            (false, false) => "aucune exigence — tout domaine de la grammaire est accepté",
            (true, false) => "EXPÉDITEUR pleinement qualifié exigé (550)",
            (false, true) => "DESTINATAIRE pleinement qualifié exigé (550)",
            (true, true) => "EXPÉDITEUR et DESTINATAIRE pleinement qualifiés exigés (550)",
        }
    );
    println!(
        "domaine expéditeur {}",
        match config.require_sender_domain {
            true => "doit EXISTER dans le DNS (550 s'il est absent, 451 sur panne)",
            false => "non vérifié",
        }
    );
    println!(
        "rapports TLS       {}",
        match (config.tlsrpt.compose(), config.tlsrpt.envoie()) {
            (false, _) => String::from("AUCUN — aucun dossier nommé"),
            (true, false) => format!(
                "déposés dans `{}` — DÉPOSÉS, PAS REMIS",
                config.tlsrpt.directory
            ),
            (true, true) => format!(
                "déposés dans `{}` PUIS REMIS aux destinations qui ont consenti (§3)",
                config.tlsrpt.directory
            ),
        }
    );
    // **CE QUE LE SERVEUR SERVIRA, LE MONTRER**, sans quoi `config show` dit
    // une partie de la vérité : un mécanisme d'authentification qu'un fichier
    // porte et qu'aucun affichage ne nomme ne se vérifie qu'en le servant.
    println!(
        "SCRAM              {}",
        if config.scram_key.is_empty() || config.scram_store.is_empty() {
            String::from("NON SERVI — `PLAIN` seul, et sous chiffrement seul")
        } else {
            format!(
                "magasin `{}`, scellé par `{}` (et `-PLUS` en TLS 1.3)",
                config.scram_store, config.scram_key
            )
        }
    );
    println!(
        "appareils          {}",
        if config.devices.is_empty() {
            String::from("AUCUN MAGASIN — pas de session par clef, le mot de passe seul")
        } else {
            format!(
                "magasin `{}` — clefs PUBLIQUES seules, aucun secret",
                config.devices
            )
        }
    );
    // **LE MAGASIN DES MOTS DE PASSE APPLICATIFS SE MONTRE AUSSI** : la 0.2.17
    // l'écrivait sans que cette commande le dise, et l'exploitant qui relisait
    // sa configuration avant de redémarrer ne pouvait pas vérifier qu'il y était.
    println!(
        "délégations        {}",
        if config.delegations.is_empty() {
            String::from("AUCUN MAGASIN — aucun compte n'atteint la boîte d'un autre")
        } else {
            format!("magasin `{}`", config.delegations)
        }
    );
    println!(
        "adresses permises  {}",
        if config.access.is_empty() {
            String::from("AUCUN FICHIER — aucun compte n'est restreint")
        } else {
            format!(
                "fichier `{}`{}",
                config.access,
                match std::fs::metadata(&config.access) {
                    Ok(_) => "",
                    Err(_) => " — INTROUVABLE D'ICI ; absent, il ferme tous les comptes",
                }
            )
        }
    );
    println!(
        "brouillons         {}",
        if config.drafts.is_empty() {
            String::from("AUCUN — un message avec pièces jointes ne se soumet pas par l'API")
        } else {
            format!("répertoire `{}`", config.drafts)
        }
    );
    println!(
        "Web Push           {}",
        if config.push_vapid_key.is_empty() {
            String::from("AUCUNE CLEF VAPID — les abonnés Web Push ne sont pas réveillés")
        } else {
            format!(
                "clef VAPID `{}`, contact `{}`",
                config.push_vapid_key, config.push_contact
            )
        }
    );
    println!(
        "APNs               {}",
        if config.apns_key.is_empty() {
            String::from("AUCUNE CLEF — les appareils Apple abonnés ne sont pas réveillés")
        } else {
            format!(
                "clef `{}` (Key ID {}, Team ID {}), application `{}`, {}",
                config.apns_key,
                config.apns_key_id,
                config.apns_team_id,
                config.apns_topic,
                if config.apns_sandbox {
                    "DÉVELOPPEMENT (api.sandbox.push.apple.com)"
                } else {
                    "production (api.push.apple.com)"
                }
            )
        }
    );
    println!(
        "FCM                {}",
        if config.fcm_service_account.is_empty() {
            String::from(
                "AUCUN COMPTE DE SERVICE — les appareils Android abonnés ne sont pas réveillés",
            )
        } else {
            format!("compte de service `{}`", config.fcm_service_account)
        }
    );
    println!(
        "attestation Android {}",
        match config.android_attestation {
            ams_config::AttestationMode::Off => {
                String::from("NON LUE — la clef d'un appareil n'a pas à prouver où elle vit")
            }
            mode => format!(
                "`{}` — application `{}`, {} empreinte(s) de signature{} ; révocation {}",
                mode.name(),
                config.android_package,
                config.android_signers.len(),
                if config.android_roots.is_empty() {
                    String::new()
                } else {
                    format!(", racines en plus `{}`", config.android_roots)
                },
                if config.android_revocation.is_empty() {
                    format!(
                        "lue chez Google chaque jour, crue {} jour(s) au plus",
                        config.android_revocation_max_days
                    )
                } else {
                    format!(
                        "lue dans `{}`, crue {} jour(s) au plus après sa modification",
                        config.android_revocation, config.android_revocation_max_days
                    )
                }
            ),
        }
    );
    println!(
        "App Attest         {}",
        match config.apple_attestation {
            ams_config::AttestationMode::Off => {
                String::from("NON LUE — la clef d'un appareil iOS n'a pas à prouver où elle vit")
            }
            mode => format!(
                "`{}` — application `{}`, environnement de {}{}",
                mode.name(),
                config.apple_app_id,
                if config.apple_development {
                    "DÉVELOPPEMENT"
                } else {
                    "production"
                },
                if config.android_roots.is_empty() {
                    String::new()
                } else {
                    format!(", racines en plus `{}`", config.android_roots)
                },
            ),
        }
    );
    println!(
        "XABOUT             {}",
        if config.about {
            "servi — le serveur dit « air-mail-server version x.y.z » et se présente, sous \
             TLS, aux serveurs qui l'annoncent"
        } else {
            "ÉTEINT — le serveur ne dit à personne quel logiciel il est"
        }
    );
    println!(
        "registre           {}",
        if config.registre.is_empty() {
            String::from(
                "AUCUN — ni la trace des sessions ni le constat des messages ne se conservent",
            )
        } else {
            format!(
                "sous `{}` (un fichier par jour UTC, scellé et chaîné ; sans lui, `451`)",
                config.registre
            )
        }
    );
    // ── S'ANNONCER (0.2.57) ─────────────────────────────────────────────────
    //
    // **TROIS LIGNES, ET NON UNE.** Un répertoire d'état sans service annoncé
    // est presque toujours un oubli, et le dire sur la même ligne que le
    // répertoire le ferait lire comme un détail. L'annuaire, lui, se dit à part
    // parce que « les racines embarquées » est un choix que personne n'a écrit.
    println!(
        "annonce ASL        {}",
        if config.asl.state.is_empty() {
            String::from("ÉTEINTE — ce serveur ne dit à aucun annuaire où le joindre")
        } else {
            format!(
                "identité sous `{}` (le fichier `identite`, en 0600)",
                config.asl.state
            )
        }
    );
    if !config.asl.state.is_empty() {
        println!(
            "  services         {}",
            if config.asl.services.is_empty() {
                String::from(
                    "AUCUN — la connexion s'ouvre, et rien n'est annoncé ;                      c'est presque toujours un oubli",
                )
            } else {
                config
                    .asl
                    .services
                    .iter()
                    .map(|service| {
                        format!(
                            "{} → {}:{}",
                            service.name,
                            service.protocol.name(),
                            service.port
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        println!(
            "  annuaires        {}",
            if config.asl.directories.is_empty() {
                String::from("les RACINES EMBARQUÉES — aucun nom n'est résolu, ASL ignore le DNS")
            } else {
                config.asl.directories.join(", ")
            }
        );
    }
    println!(
        "journal d'audit    {}",
        if config.audit.is_empty() {
            String::from("AUCUN — ce qui touche à la sécurité des comptes ne s'écrit pas")
        } else {
            format!("sous `{}` (un fichier par compte)", config.audit)
        }
    );
    println!(
        "mdp applicatifs    {}",
        if config.app_passwords.is_empty() {
            String::from("AUCUN MAGASIN — seul le mot de passe principal ouvre IMAP, SMTP, POP3")
        } else {
            format!(
                "magasin `{}` — condensats de secrets, IMAP/SMTP/POP3 en `PLAIN` seulement",
                config.app_passwords
            )
        }
    );
    println!(
        "MTA-STS            {}",
        if config.mtasts.est_configure() {
            format!(
                "autorités `{}`, cache `{}`",
                config.mtasts.anchors, config.mtasts.cache
            )
        } else {
            String::from("NON ÉVALUÉ — aucune autorité nommée")
        }
    );
    println!(
        "réémission         {}",
        if config.relay.enabled {
            let reprise = config.queue.backoff();
            format!(
                "vers `{}` — 1er essai à {} s, plafond {} s, retard dit à {} s, \
                 abandon à {} s{}",
                config.queue.spool,
                reprise.first.as_secs(),
                reprise.ceiling.as_secs(),
                reprise.warning.as_secs(),
                reprise.expiry.as_secs(),
                // **UN RELAIS DE SORTIE SE VOIT ICI, OU NULLE PART.** C'est le
                // même défaut que `--queue-warn-seconds`, corrigé le matin même :
                // une molette qu'on règle et qui ne laisse aucune trace ne
                // permet pas de savoir si elle a été prise. Celle-ci change TOUT
                // le chemin du courrier sortant.
                if config.relay.relayhost.is_empty() {
                    String::from(" — remise DIRECTE, sans relais")
                } else {
                    format!(
                        " — PAR LE RELAIS `{}:{}` ({}), compte `{}`. DANE et MTA-STS \
                         ne s'appliquent plus.",
                        config.relay.relayhost,
                        config.relay.relayhost_port,
                        if config.relay.relayhost_implicit_tls {
                            "TLS implicite"
                        } else {
                            "STARTTLS"
                        },
                        config.relay.relayhost_user
                    )
                }
            )
        } else {
            String::from("AUCUNE — ce serveur reçoit, il n'émet pas pour ses comptes")
        }
    );
    println!("{}", ligne_dkim(config));
    println!(
        "préfixes comptés   IPv4 /{}, IPv6 /{}",
        config.guard.ipv4_prefix_bits, config.guard.ipv6_prefix_bits
    );
    println!(
        "délais             commande {} s, données {} s",
        config.timeouts.command_seconds, config.timeouts.data_seconds
    );
    // ON DIT « EN CLAIR » PLUTÔT QUE DE SE TAIRE. Une ligne absente se lit comme
    // « rien à signaler » ; or servir en clair est précisément ce qu'il faut
    // signaler.
    if config.tls.est_configure() {
        println!("TLS                STARTTLS offert");
        println!("  certificat       {}", config.tls.certificate_chain_path);
        println!("  clé privée       {}", config.tls.private_key_path);
    } else {
        println!("TLS                AUCUN — le serveur sert EN CLAIR");
    }
    // ON DIT L'API MÊME ABSENTE, pour la raison qui vaut pour TLS : une ligne
    // manquante se lit « rien à signaler », or une API d'administration ouverte
    // est ce qu'il y a de plus sensible dans ce fichier.
    if config.listen_http.is_empty() {
        println!("API REST           AUCUNE — l'administration ne s'ouvre pas par le réseau");
    } else {
        println!("API REST           {}", config.listen_http);
        if config.listen_h3.is_empty() {
            println!("  HTTP/3           AUCUN — seul HTTP/2 la sert");
        } else {
            println!("  HTTP/3           {}", config.listen_h3);
        }
        // **JAMAIS LE SECRET, JAMAIS SA LONGUEUR UTILE** : on dit qu'il est là,
        // comme `account list` dit les noms sans jamais les empreintes.
        println!(
            "  scellement       {}",
            if config.token_key.is_empty() {
                "AUCUN — aucun jeton ne peut être scellé ni vérifié"
            } else {
                "présent — `air-mail-admin token` frappe les jetons"
            }
        );
    }
    // Et de même pour SPF : ne rien afficher se lirait « rien à signaler », or
    // un serveur qui ne vérifie pas l'expéditeur accepte du courrier au nom de
    // n'importe qui.
    if config.spf.est_configure() {
        println!(
            "SPF                {}",
            match config.spf.enforcement {
                Enforcement::Enforce =>
                    "APPLIQUÉ — un `fail` est refusé (550), une panne \
                                         ajournée (451)",
                Enforcement::Observe => "vérifié et RETENU, sans rien opposer",
            }
        );
        println!("  résolveurs       {}", config.spf.resolvers.join(", "));
        println!("  délai par requête {} ms", config.spf.timeout_millis);
        // **CE QUE LE BIT `AD` VAUT ICI, ET RIEN DE PLUS.** Cette ligne disait
        // « ces résolveurs sont crus sur parole », ce qui n'est plus vrai : ils
        // ne le sont que sur la boucle locale, ou sur déclaration.
        let distants: Vec<&String> = config
            .spf
            .resolvers
            .iter()
            .filter(|brute| {
                brute
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|adresse| !adresse.ip().is_loopback())
            })
            .collect();
        println!("  DNSSEC           NON VALIDÉ en propre (RFC 7672 §2.1)");
        println!(
            "  bit `AD`         {}",
            match (distants.is_empty(), config.spf.resolvers_trusted) {
                (true, _) => String::from("CRU — boucle locale ; DANE peut s'engager"),
                (false, true) => std::format!(
                    "CRU — lien DÉCLARÉ de confiance jusqu'à {} ; DANE peut s'engager",
                    distants
                        .iter()
                        .map(|nom| nom.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                (false, false) => std::format!(
                    "JETÉ — {} hors de la boucle locale, sans `--resolver-trusted` ; \
                     DANE ne s'engage pas, MTA-STS décide",
                    distants
                        .iter()
                        .map(|nom| nom.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }
        );
    } else {
        println!("SPF                AUCUN RÉSOLVEUR — l'expéditeur n'est pas vérifié");
    }
    if config.dmarc.est_configure(&config.spf) {
        println!(
            "DMARC              {}",
            match config.dmarc.enforcement {
                Enforcement::Enforce => "APPLIQUÉ — un `p=reject` est opposé (550)",
                Enforcement::Observe => "évalué et RETENU, sans rien opposer",
            }
        );
        println!("  suffixes publics {}", config.dmarc.public_suffix_list);
        if config.dmarc.met_en_quarantaine(&config.spf) {
            println!("  quarantaine      {}", config.dmarc.quarantine_folder);
        } else {
            println!("  quarantaine      AUCUN DOSSIER — un `p=quarantine` est remis quand même");
        }
        if config.dmarc.arc_trusted_sealers.is_empty() {
            println!(
                "  ARC              vérifié et consigné ; AUCUN scelleur cru, rien n'est rattrapé"
            );
        } else {
            println!(
                "  ARC              un échec DMARC se rattrape sur la foi de : {}",
                config.dmarc.arc_trusted_sealers.join(", ")
            );
        }
        if config.dmarc.rapporte(&config.spf) {
            println!("  rapports         {}", config.dmarc.report_directory);
            println!(
                "  vidange          toutes les {} s",
                if config.dmarc.report_interval_seconds == 0 {
                    86_400
                } else {
                    config.dmarc.report_interval_seconds
                }
            );
            if config.dmarc.rapporte_les_echecs(&config.spf) {
                println!("  rapports d'échec OUI — en-têtes filtrés, corps jamais recopié");
            } else {
                println!("  rapports d'échec NON — seuls les rapports agrégés sont composés");
            }
            if config.dmarc.envoie(&config.spf) {
                println!("  remise           OUI — vers les destinations qui ont consenti (§7.1)");
            } else {
                println!("  remise           NON — les rapports sont déposés, pas envoyés");
            }
        } else {
            println!("  rapports         AUCUN DOSSIER — rien n'est rapporté aux domaines");
        }
    } else if config.dmarc.public_suffix_list.is_empty() {
        println!("DMARC              AUCUNE LISTE DE SUFFIXES — l'alignement n'est pas évalué");
    } else {
        // **LES DEUX MOITIÉS MANQUANTES NE SE DISENT PAS PAREIL.** Sans liste,
        // il n'y a rien à corriger d'urgent : personne n'a rien demandé. Ici, au
        // contraire, une liste EST nommée — quelqu'un a cru configurer DMARC —
        // et il ne se passe rien. C'est le cas qui mérite des majuscules, et
        // c'est celui que cette sortie annonçait naguère « APPLIQUÉ ».
        println!(
            "DMARC              NON ÉVALUÉ — une liste de suffixes est nommée, mais AUCUN \
             RÉSOLVEUR ne l'est"
        );
        println!("  suffixes publics {}", config.dmarc.public_suffix_list);
        println!(
            "  ce qu'il manque  `--resolver <adresse:port>` : la politique du domaine se lit \
             dans le DNS"
        );
    }
    // Là encore, on DIT l'absence. Une ligne manquante se lit « rien à
    // signaler » ; or un serveur sans comptes n'authentifie personne, et c'est
    // précisément ce qu'il faut signaler.
    if config.accounts.is_empty() {
        println!("comptes            AUCUN — `AUTH` n'est pas annoncé");
    } else {
        println!("comptes            {}", config.accounts);
    }
}

/// Lit le magasin, ou rend un magasin vide si le fichier n'existe pas encore.
///
/// **Un fichier absent n'est pas une erreur** pour `account add` : c'est le
/// premier compte. Il en est une pour `list` et `remove`, qui n'ont rien à dire
/// d'un fichier qui n'existe pas.
fn lire_magasin(fichier: &Path, tolerer_absence: bool) -> Result<Vec<Account>, String> {
    match std::fs::read(fichier) {
        Ok(octets) => ams_config::decode_accounts(&octets)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display())),
        Err(erreur) if tolerer_absence && erreur.kind() == std::io::ErrorKind::NotFound => {
            Ok(Vec::new())
        }
        Err(erreur) => Err(format!("`{}` : {erreur}", fichier.display())),
    }
}

/// Écrit le magasin, sans laisser la place à une interruption.
///
/// # Ce que la version d'avant faisait, et ce qu'elle coûtait
///
/// Elle tronquait le fichier SUR PLACE avant d'écrire. Or `account add` est une
/// lecture-modification-écriture : il relit tous les comptes, en ajoute un, et
/// réécrit le tout. Une coupure, un disque plein ou un `SIGTERM` entre la
/// troncature et la fin de l'écriture laissait un magasin illisible — et au
/// démarrage suivant, ce n'était pas le compte qu'on ajoutait qui manquait,
/// c'étaient TOUS les autres.
///
/// Elle posait aussi `.mode(0o600)` à l'ouverture, ce qui ne fait rien sur un
/// fichier déjà là : un magasin restauré d'une sauvegarde en `0644` y restait,
/// pendant que la documentation de cette fonction affirmait `0600`.
fn ecrire_magasin(fichier: &Path, comptes: &[Account]) -> Result<(), String> {
    let octets =
        ams_config::encode_accounts(comptes).map_err(|erreur| format!("encodage : {erreur}"))?;
    ams_fichier::poser(fichier, &octets)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))
}

/// Lit un mot de passe sur l'entrée standard.
///
/// # Pourquoi pas une option de ligne de commande
///
/// Parce que `ps` l'afficherait à tous les comptes de la machine, et que
/// l'historique du shell le garderait. Un mot de passe passé en argument est un
/// mot de passe publié.
///
/// L'écho n'est pas coupé : cela demanderait `termios`, et cet outil n'a pas de
/// dépendance système. L'usage prévu est donc le tube —
/// `printf %s "$MDP" | air-mail-admin account add …` — et le texte d'aide le dit.
fn lire_mot_de_passe() -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut secret = Vec::new();
    std::io::stdin()
        .read_to_end(&mut secret)
        .map_err(|erreur| format!("lecture du mot de passe : {erreur}"))?;
    // Un tube ajoute presque toujours un saut de ligne final, et un mot de passe
    // qui finit par `\n` est un mot de passe que personne ne saura retaper.
    while secret
        .last()
        .is_some_and(|&octet| octet == b'\n' || octet == b'\r')
    {
        secret.pop();
    }
    if secret.is_empty() {
        return Err(String::from(
            "mot de passe vide : il se lit sur l'entrée standard, par exemple \
             `printf %s \"$MDP\" | air-mail-admin account add …`",
        ));
    }
    Ok(secret)
}

/// Tire la clé de scellement du magasin SCRAM.
///
/// # POURQUOI ELLE NE S'ÉCRASE PAS
///
/// Une clé perdue rend TOUS les vérificateurs illisibles d'un coup, et rien ne
/// les reconstitue : il faudrait reposer chaque mot de passe. Un `scram init`
/// lancé deux fois par distraction coûterait donc autant qu'une suppression du
/// magasin. On refuse, et on dit quoi faire.
fn initialiser_la_clef(chemin: &Path) -> ExitCode {
    match initialiser_la_clef_ou_dire(chemin) {
        Ok(()) => {
            println!(
                "{} : clé de scellement SCRAM écrite (32 octets, 0600)",
                chemin.display()
            );
            println!(
                "RANGEZ-LA AILLEURS QUE LE MAGASIN : les deux au même endroit ne valent \
                 pas mieux qu'un seul fichier en clair."
            );
            ExitCode::SUCCESS
        }
        Err(quoi) => {
            eprintln!("air-mail-admin : {quoi}");
            ExitCode::FAILURE
        }
    }
}

fn initialiser_la_clef_ou_dire(chemin: &Path) -> Result<(), String> {
    if chemin.exists() {
        return Err(format!(
            "`{}` existe déjà — une clé perdue rend tous les vérificateurs \
             illisibles, et ce refus est ce qui vous en protège. Écartez-la \
             vous-même si vous voulez vraiment en tirer une neuve.",
            chemin.display()
        ));
    }
    let mut clef = [0_u8; ams_auth::CLE_SCELLEMENT_OCTETS];
    {
        use std::io::Read as _;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut clef))
            .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
    }
    ams_fichier::poser(chemin, &clef).map_err(|erreur| format!("`{}` : {erreur}", chemin.display()))
}

/// Lit une clé de scellement, et refuse ce qui n'en est pas une.
fn lire_la_clef(chemin: &Path) -> Result<[u8; ams_auth::CLE_SCELLEMENT_OCTETS], String> {
    let lue = std::fs::read(chemin)
        .map_err(|erreur| format!("clé SCRAM `{}` : {erreur}", chemin.display()))?;
    // **LA TAILLE EXACTE, ET NON « AU MOINS »** : une clé plus courte complétée
    // de zéros serait une clé plus faible que ce que son nom promet, et rien ne
    // le dirait. `scram init` en écrit trente-deux.
    if lue.len() != ams_auth::CLE_SCELLEMENT_OCTETS {
        return Err(format!(
            "clé SCRAM `{}` : {} octet(s) au lieu de {} — `scram init` en tire une juste",
            chemin.display(),
            lue.len(),
            ams_auth::CLE_SCELLEMENT_OCTETS
        ));
    }
    let mut clef = [0_u8; ams_auth::CLE_SCELLEMENT_OCTETS];
    for (place, octet) in clef.iter_mut().zip(&lue) {
        *place = *octet;
    }
    Ok(clef)
}

/// Dérive et range le vérificateur SCRAM d'un compte, si l'appelant l'a demandé.
///
/// **UNE ENTRÉE PAR COMPTE, REMPLACÉE ET NON AJOUTÉE.** Le vérificateur est LIÉ
/// à `empreinte` — celle que le compte portera —, donc un ancien vérificateur
/// laissé en place ne s'ouvrirait de toute façon plus ; le remplacer garde
/// simplement le magasin sans débris.
fn poser_le_verificateur(
    scram: Option<&DemandeScram>,
    nom: &str,
    secret: &[u8],
    empreinte: &str,
) -> Result<(), String> {
    let Some(demande) = scram else {
        return Ok(());
    };
    let clef = lire_la_clef(&demande.clef)?;
    let sel_scram = sel()?;
    let nonce = nonce()?;
    let neuf = ams_auth::scram_deriver(
        secret,
        nom,
        empreinte,
        sel_scram,
        ams_auth::SCRAM_ITERATIONS,
        nonce,
        &clef,
    )
    .map_err(|erreur| format!("dérivation SCRAM : {erreur:?}"))?;

    // Le même verrou que pour les comptes, et pour la même raison : le serveur
    // écrit ce fichier depuis son API.
    let _verrou = ams_fichier::verrouiller(&demande.magasin)
        .map_err(|erreur| format!("`{}` : {erreur}", demande.magasin.display()))?;
    let mut magasin = match std::fs::read(&demande.magasin) {
        Ok(octets) => ams_config::decode_scram(&octets)
            .map_err(|erreur| format!("`{}` : {erreur}", demande.magasin.display()))?,
        // Un magasin absent n'est pas une erreur : c'est le premier
        // vérificateur, comme pour `comptes.bin`.
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(erreur) => {
            return Err(format!("`{}` : {erreur}", demande.magasin.display()));
        }
    };
    magasin.retain(|v| !v.login.eq_ignore_ascii_case(nom));
    magasin.push(neuf);

    // ON RELIT CE QU'ON VIENT D'ÉCRIRE, comme partout ailleurs dans cet outil.
    let octets = ams_config::encode_scram(&magasin)
        .map_err(|erreur| format!("encodage SCRAM : {erreur}"))?;
    ams_config::decode_scram(&octets)
        .map_err(|erreur| format!("le magasin SCRAM écrit ne se relit pas : {erreur}"))?;
    ams_fichier::poser(&demande.magasin, &octets)
        .map_err(|erreur| format!("`{}` : {erreur}", demande.magasin.display()))?;

    // **CE QUI EST FAIT SE DIT.** Sans cette ligne, la commande annonçait « le
    // compte est ajouté » et rien d'autre : l'exploitant qui a passé les deux
    // options de SCRAM n'avait aucun moyen de savoir si elles avaient servi, et
    // le seul indice était l'apparition d'un fichier.
    println!(
        "{} : vérificateur SCRAM posé pour `{nom}` ({} au total)",
        demande.magasin.display(),
        magasin.len()
    );
    Ok(())
}

/// Lie à l'empreinte ACTUELLE de leur compte les vérificateurs SCRAM écrits
/// avant la 0.2.16.
///
/// # CE QUE L'EXPLOITANT AFFIRME EN LA LANÇANT
///
/// **Que chaque vérificateur a été dérivé du mot de passe que le compte porte
/// aujourd'hui.** C'est vrai tant qu'aucun mot de passe n'a été changé par
/// l'API depuis la dernière dérivation — l'API ne touchait pas le magasin
/// SCRAM, et c'est précisément le défaut que la liaison ferme. Un vérificateur
/// dérivé d'un ANCIEN mot de passe, lié à l'empreinte du NOUVEAU, rouvrirait
/// la porte : en cas de doute sur un compte, `account passwd --scram` le
/// redérive plutôt.
///
/// Un vérificateur dont le compte n'existe plus est RETIRÉ : il n'a plus
/// d'empreinte à laquelle se lier, et le garder ne servirait à personne.
fn lier_les_verificateurs(fichier: &Path, clef: &Path, magasin: &Path) -> ExitCode {
    match lier_les_verificateurs_ou_dire(fichier, clef, magasin) {
        Ok((lies, deja, retires)) => {
            println!(
                "{} : {lies} vérificateur(s) lié(s), {deja} déjà lié(s), {retires} retiré(s) \
                 faute de compte",
                magasin.display()
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

fn lier_les_verificateurs_ou_dire(
    fichier: &Path,
    clef: &Path,
    magasin: &Path,
) -> Result<(usize, usize, usize), String> {
    let clef = lire_la_clef(clef)?;
    // Les comptes se LISENT seulement : on n'écrit que le magasin SCRAM, sous
    // son propre verrou.
    let comptes = lire_magasin(fichier, false)?;
    let _verrou = ams_fichier::verrouiller(magasin)
        .map_err(|erreur| format!("`{}` : {erreur}", magasin.display()))?;
    let octets =
        std::fs::read(magasin).map_err(|erreur| format!("`{}` : {erreur}", magasin.display()))?;
    let anciens = ams_config::decode_scram(&octets)
        .map_err(|erreur| format!("`{}` : {erreur}", magasin.display()))?;

    let (mut lies, mut deja, mut retires) = (0_usize, 0_usize, 0_usize);
    let mut neufs = Vec::with_capacity(anciens.len());
    for ancien in &anciens {
        let Some(compte) = comptes.iter().find(|compte| compte.login == ancien.login) else {
            retires = retires.saturating_add(1);
            continue;
        };
        if ancien.lie {
            deja = deja.saturating_add(1);
            neufs.push(ancien.clone());
            continue;
        }
        let lie =
            ams_auth::scram_lier(ancien, &compte.hash, nonce()?, &clef).map_err(|erreur| {
                format!(
                    "vérificateur de `{}` : {erreur:?} — ne s'ouvre pas sous cette clé",
                    ancien.login
                )
            })?;
        lies = lies.saturating_add(1);
        neufs.push(lie);
    }

    let octets =
        ams_config::encode_scram(&neufs).map_err(|erreur| format!("encodage SCRAM : {erreur}"))?;
    ams_config::decode_scram(&octets)
        .map_err(|erreur| format!("le magasin SCRAM écrit ne se relit pas : {erreur}"))?;
    ams_fichier::poser(magasin, &octets)
        .map_err(|erreur| format!("`{}` : {erreur}", magasin.display()))?;
    Ok((lies, deja, retires))
}

/// Un nonce de scellement, tiré du noyau.
fn nonce() -> Result<[u8; ams_auth::NONCE_OCTETS], String> {
    use std::io::Read as _;
    let mut nonce = [0_u8; ams_auth::NONCE_OCTETS];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut nonce))
        .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
    Ok(nonce)
}

/// Un sel de seize octets, tiré du noyau.
///
/// `/dev/urandom` plutôt qu'une crate : ce binaire est déjà Unix seulement
/// (C10), et une dépendance de plus pour seize octets serait une dépendance de
/// plus à surveiller.
fn sel() -> Result<[u8; 16], String> {
    use std::io::Read as _;
    let mut graine = [0_u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut graine))
        .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
    Ok(graine)
}

/// Où vivent les deux fichiers de SCRAM.
///
/// **LES DEUX VONT ENSEMBLE, OU AUCUN.** Une clé sans magasin n'a rien à
/// sceller ; un magasin sans clé ne s'ouvre pas. Les exiger ensemble refuse au
/// terminal ce qui, séparé, ne se découvrirait qu'à la première ouverture de
/// session.
pub struct DemandeScram {
    /// Le fichier qui porte la clé de scellement.
    pub clef: PathBuf,
    /// Le magasin des vérificateurs.
    pub magasin: PathBuf,
}

/// Lit les `--address` répétés et, s'il y en a, les deux options de SCRAM.
fn demande_de_compte(arguments: &[&str]) -> Result<(Vec<String>, Option<DemandeScram>), String> {
    let mut adresses = Vec::new();
    let mut clef: Option<PathBuf> = None;
    let mut magasin: Option<PathBuf> = None;
    let mut reste = arguments.iter();
    while let Some(argument) = reste.next() {
        match *argument {
            "--address" => {
                let valeur = reste
                    .next()
                    .ok_or_else(|| String::from("`--address` attend une valeur"))?;
                if valeur.is_empty() {
                    return Err(String::from("une adresse vide ne désigne personne"));
                }
                adresses.push((*valeur).to_string());
            }
            "--scram-key" => {
                let valeur = reste
                    .next()
                    .ok_or_else(|| String::from("`--scram-key` attend un chemin"))?;
                clef = Some(PathBuf::from(*valeur));
            }
            "--scram" => {
                let valeur = reste
                    .next()
                    .ok_or_else(|| String::from("`--scram` attend un chemin"))?;
                magasin = Some(PathBuf::from(*valeur));
            }
            autre => return Err(format!("option inconnue : `{autre}`")),
        }
    }
    let scram = match (clef, magasin) {
        (Some(clef), Some(magasin)) => Some(DemandeScram { clef, magasin }),
        (None, None) => None,
        // **L'UNE SANS L'AUTRE EST REFUSÉE AU TERMINAL**, et non ignorée : qui
        // passe `--scram` seul croit avoir posé un vérificateur.
        (Some(_), None) => {
            return Err(String::from(
                "`--scram-key` sans `--scram` : la clé n'aurait rien à sceller",
            ));
        }
        (None, Some(_)) => {
            return Err(String::from(
                "`--scram` sans `--scram-key` : le magasin ne s'ouvrirait pas",
            ));
        }
    };
    Ok((adresses, scram))
}

/// Ajoute ou remplace un compte.
fn ajouter(
    fichier: &Path,
    nom: &str,
    adresses: &[String],
    scram: Option<&DemandeScram>,
) -> ExitCode {
    match ajouter_ou_dire(fichier, nom, adresses, scram) {
        Ok(remplace) => {
            println!(
                "{} : compte `{nom}` {}",
                fichier.display(),
                if remplace { "remplacé" } else { "ajouté" }
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

fn ajouter_ou_dire(
    fichier: &Path,
    nom: &str,
    adresses: &[String],
    scram: Option<&DemandeScram>,
) -> Result<bool, String> {
    // LE MÊME CONTRÔLE QU'AU CHARGEMENT, et devant le terminal : le nom devient
    // un nom de répertoire, et le dire ici coûte une seconde plutôt qu'un
    // démarrage refusé.
    ams_auth::check_login(nom).map_err(|cause| format!("nom de compte : {cause}"))?;
    // Une première fois AVANT de poser le vérificateur, qui s'écrit à part ; la
    // seconde, sous le verrou, est celle qui compte.
    sans_homonyme(&lire_magasin(fichier, true)?, nom, adresses)?;
    let secret = lire_mot_de_passe()?;
    let empreinte = ams_auth::hash_password(&secret, &sel()?)
        .map_err(|erreur| format!("hachage : {erreur}"))?;
    // **LE VÉRIFICATEUR SE DÉRIVE ICI, OU JAMAIS.** C'est l'un des deux seuls
    // endroits de cet outil où le mot de passe est en clair ; ailleurs, il n'y
    // a qu'une empreinte, dont on ne remonte pas.
    poser_le_verificateur(scram, nom, &secret, &empreinte)?;

    // **LE VERROU AVANT LA LECTURE, ET TENU JUSQU'À L'ÉCRITURE.** Ce qui suit
    // est une lecture-modification-écriture, et le serveur écrit le MÊME
    // fichier depuis son API. Sans lui, deux ajouts qui se croisent produisent
    // un magasin parfaitement valable auquel il manque un compte — et les deux
    // programmes disent « ajouté ».
    //
    // Le hachage du mot de passe a lieu AVANT : il coûte quelques dizaines de
    // millisecondes, et les passer sous le verrou ferait attendre l'autre
    // écrivain pour un calcul qui ne regarde pas le fichier.
    let _verrou = ams_fichier::verrouiller(fichier)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    let mut comptes = lire_magasin(fichier, true)?;
    sans_homonyme(&comptes, nom, adresses)?;
    let remplace = comptes.iter().any(|compte| compte.login == nom);
    comptes.retain(|compte| compte.login != nom);
    comptes.push(Account {
        login: nom.to_string(),
        hash: empreinte,
        addresses: adresses.to_vec(),
    });
    // ON RELIT CE QU'ON VIENT D'ÉCRIRE avant de le poser sur le disque : c'est
    // la même discipline que `config write`. Un magasin illisible découvert au
    // démarrage du serveur coûte bien plus cher qu'ici.
    let octets =
        ams_config::encode_accounts(&comptes).map_err(|erreur| format!("encodage : {erreur}"))?;
    ams_config::decode_accounts(&octets)
        .map_err(|erreur| format!("le magasin écrit ne se relit pas : {erreur}"))?;
    ecrire_magasin(fichier, &comptes)?;
    Ok(remplace)
}

/// Refuse un nom de compte qui serait l'adresse d'un autre, dans les deux sens
/// — voir [`ams_auth::homonyme`].
fn sans_homonyme(comptes: &[Account], nom: &str, adresses: &[String]) -> Result<(), String> {
    match ams_auth::homonyme(comptes, nom, adresses) {
        None => Ok(()),
        Some(autre) => Err(format!(
            "entre `{nom}` et le compte `{}`, le nom de l'un serait une adresse de l'autre : ce \
             qu'on tape désignerait deux comptes. RIEN N'EST CHANGÉ",
            autre.login
        )),
    }
}

/// Change le secret d'un compte, ET RIEN D'AUTRE.
///
/// # POURQUOI CETTE COMMANDE EXISTE, ALORS QU'`add` REMPLACE DÉJÀ
///
/// `account add` remplace le compte ENTIER. Changer un mot de passe avec lui
/// oblige à réécrire toutes les `--address` du compte, et en oublier une les
/// efface : le compte s'authentifie encore, relève encore son courrier ancien,
/// et NE REÇOIT PLUS RIEN. L'utilisateur ne s'en aperçoit qu'après des heures
/// de silence, et rien dans la sortie ne l'avait annoncé.
///
/// Cette commande-ci ne touche que l'empreinte. Les adresses sont reprises
/// telles quelles, parce qu'on ne les a jamais lues.
///
/// # ET ELLE REFUSE UN COMPTE INCONNU
///
/// C'est ce qui la sépare d'`add`. Une faute de frappe sur `--login` ferait
/// créer par `add` un compte fantôme, sans adresse, avec le mot de passe qu'on
/// croyait poser ailleurs — et le vrai compte garderait l'ancien. Ici, un nom
/// inconnu est une erreur, et le magasin n'est pas touché.
fn changer_le_secret(fichier: &Path, nom: &str, scram: Option<&DemandeScram>) -> ExitCode {
    match changer_le_secret_ou_dire(fichier, nom, scram) {
        Ok(()) => {
            println!("{} : secret du compte `{nom}` changé", fichier.display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

fn changer_le_secret_ou_dire(
    fichier: &Path,
    nom: &str,
    scram: Option<&DemandeScram>,
) -> Result<(), String> {
    ams_auth::check_login(nom).map_err(|cause| format!("nom de compte : {cause}"))?;
    let secret = lire_mot_de_passe()?;
    let empreinte = ams_auth::hash_password(&secret, &sel()?)
        .map_err(|erreur| format!("hachage : {erreur}"))?;
    // Le second des deux endroits où le mot de passe est en clair. **ET IL EST
    // POSÉ AVANT LE VERROU DES COMPTES** : le magasin SCRAM est un autre
    // fichier, avec son propre verrou, et les tenir tous les deux en même temps
    // ouvrirait la porte à un interblocage avec l'API du serveur.
    poser_le_verificateur(scram, nom, &secret, &empreinte)?;

    // Le même verrou, tenu de la lecture à l'écriture, et pour la même raison
    // qu'en §`ajouter_ou_dire` : le serveur écrit ce fichier depuis son API.
    let _verrou = ams_fichier::verrouiller(fichier)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    let mut comptes = lire_magasin(fichier, false)?;
    let Some(compte) = comptes.iter_mut().find(|compte| compte.login == nom) else {
        return Err(format!(
            "`{}` : aucun compte `{nom}` — `account list` dit lesquels existent, et \
             `account add` en crée un",
            fichier.display()
        ));
    };
    // **SEULE L'EMPREINTE BOUGE.** `addresses` n'est pas relu, pas réécrit, pas
    // même nommé ici : ce qu'on ne touche pas ne peut pas se perdre.
    compte.hash = empreinte;

    let octets =
        ams_config::encode_accounts(&comptes).map_err(|erreur| format!("encodage : {erreur}"))?;
    ams_config::decode_accounts(&octets)
        .map_err(|erreur| format!("le magasin écrit ne se relit pas : {erreur}"))?;
    ecrire_magasin(fichier, &comptes)
}

/// Liste les noms de comptes — **jamais les empreintes**.
fn lister(fichier: &Path) -> ExitCode {
    match lire_magasin(fichier, false) {
        Ok(comptes) if comptes.is_empty() => {
            println!("{} : aucun compte", fichier.display());
            ExitCode::SUCCESS
        }
        Ok(comptes) => {
            for compte in &comptes {
                // LE NOM ET LES ADRESSES, JAMAIS L'EMPREINTE. Elle n'a rien à
                // faire dans un terminal, un journal ou une capture d'écran.
                if compte.addresses.is_empty() {
                    println!(
                        "{}  (aucune adresse — ce compte ne reçoit rien)",
                        compte.login
                    );
                } else {
                    println!("{}  {}", compte.login, compte.addresses.join(", "));
                }
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Combien de temps un jeton d'administration vit, par défaut.
///
/// Un quart d'heure. **C'EST COURT, ET C'EST LE POINT** : ce jeton ouvre le
/// serveur entier, et un jeton qui traîne dans un historique de terminal ou dans
/// un journal est un jeton volé. Le refrapper coûte une commande.
const MINUTES_PAR_DEFAUT: u64 = 15;

/// Le plus longtemps qu'un jeton puisse vivre, en minutes (§`LIFETIME_MAX_US`).
const MINUTES_MAX: u64 = 12 * 60;

/// Lit `--login` et `--minutes`.
fn jeton_demande(arguments: &[&str]) -> Result<(String, u64), String> {
    let mut nom: Option<String> = None;
    let mut minutes = MINUTES_PAR_DEFAUT;
    let mut reste = arguments.iter();
    while let Some(argument) = reste.next() {
        match *argument {
            "--login" => {
                let valeur = reste
                    .next()
                    .ok_or_else(|| String::from("`--login` attend un nom de compte"))?;
                nom = Some((*valeur).to_string());
            }
            "--minutes" => {
                let valeur = reste
                    .next()
                    .ok_or_else(|| String::from("`--minutes` attend un nombre"))?;
                minutes = valeur
                    .parse()
                    .map_err(|_| format!("`{valeur}` n'est pas un nombre de minutes"))?;
            }
            autre => return Err(format!("argument inattendu : `{autre}`")),
        }
    }
    let nom = nom.ok_or_else(|| String::from("`token` attend un `--login`"))?;
    if minutes == 0 || minutes > MINUTES_MAX {
        return Err(format!(
            "une durée de {minutes} minutes est hors des bornes : de 1 à {MINUTES_MAX}"
        ));
    }
    Ok((nom, minutes))
}

/// Frappe un jeton d'administration, et l'écrit sur la sortie standard.
///
/// # POURQUOI CE JETON SE FRAPPE ICI, ET NON PAR L'API
///
/// Un mot de passe ouvre le courrier, la soumission et la supervision de SON
/// compte. Il n'ouvre pas l'administration — et cette limite est dans le code du
/// serveur, non dans une configuration : un réglage finirait par être basculé, et
/// un compte compromis deviendrait alors le serveur entier.
///
/// Il reste donc à frapper le jeton depuis l'endroit qui tient déjà le secret de
/// scellement : **la machine du serveur, par qui peut lire sa configuration**.
/// C'est la même autorité que celle qui peut arrêter le service ou lire les
/// boîtes ; on n'en ajoute aucune.
///
/// # LE NOM DE COMPTE N'A PAS BESOIN D'EXISTER
///
/// Il ne désigne pas une boîte : il dit QUI AGIT, et se retrouve dans ce que le
/// serveur journalise. Exiger un compte existant ferait croire que le jeton en
/// ouvre la boîte — il n'ouvre que l'administration.
fn frapper(fichier: &Path, nom: &str, minutes: u64) -> ExitCode {
    match frapper_ou_dire(fichier, nom, minutes) {
        Ok(jeton) => {
            println!("{jeton}");
            ExitCode::SUCCESS
        }
        Err(quoi) => {
            eprintln!("air-mail-admin : {quoi}");
            ExitCode::FAILURE
        }
    }
}

/// Frappe le jeton, ou dit ce qui a manqué.
fn frapper_ou_dire(fichier: &Path, nom: &str, minutes: u64) -> Result<String, String> {
    let octets =
        std::fs::read(fichier).map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    let config = ams_config::decode(&octets)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    if config.token_key.is_empty() {
        return Err(String::from(
            "cette configuration ne porte aucun secret de scellement : sans clé, aucun jeton ne \
             peut être scellé ni vérifié",
        ));
    }
    let clef = ams_api::key_from_hex(&config.token_key).map_err(|quoi| {
        String::from(match quoi {
            ams_api::KeyProblem::OddLength => {
                "le secret de scellement n'a pas un nombre pair de chiffres"
            }
            ams_api::KeyProblem::NotHex => "le secret de scellement n'est pas de l'hexadécimal",
            ams_api::KeyProblem::TooShort => {
                "le secret de scellement fait moins de trente-deux octets"
            }
        })
    })?;

    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| String::from("l'horloge de cette machine est avant 1970"))?
        .as_micros();
    let maintenant = u64::try_from(maintenant)
        .map_err(|_| String::from("l'horloge de cette machine est hors de portée"))?;

    let jeton = ams_api::Token {
        login: nom,
        // **L'ADMINISTRATION, ET RIEN D'AUTRE.** Y ajouter le courrier ferait de
        // ce jeton un passe-partout, alors qu'il existe pour une tâche précise.
        scope: ams_api::Scope::one(ams_api::Area::Admin, ams_api::Rights::Write),
        expiry: maintenant.saturating_add(minutes.saturating_mul(60).saturating_mul(1_000_000)),
        nonce: aléa()?,
        holder: ams_api::Holder::Absent,
    };
    let mut place = [0_u8; ams_api::ENCODED_OCTETS_MAX];
    ams_api::issue(&clef, &jeton, maintenant, &mut place)
        .map(ToString::to_string)
        .map_err(|_| String::from("ce jeton ne se scelle pas : le nom de compte est-il licite ?"))
}

/// Un aléa de huit octets, tiré du noyau.
///
/// **IL DISTINGUE CE JETON DES AUTRES**, et c'est ce qui permettrait de le
/// révoquer seul. Sans lui, deux jetons frappés dans la même seconde pour le même
/// nom seraient le même jeton.
fn aléa() -> Result<u64, String> {
    use std::io::Read as _;
    let mut graine = [0_u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut graine))
        .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
    Ok(u64::from_ne_bytes(graine))
}

/// Les magasins qu'un `account remove` purge du compte retiré.
#[derive(Default)]
struct APurger<'a> {
    applicatifs: Option<&'a Path>,
    delegations: Option<&'a Path>,
    acces: Option<&'a Path>,
}

/// Lit `--app-passwords`, `--delegations` et `--access`, chacun au plus une fois, dans
/// l'ordre qu'on voudra.
fn magasins_a_purger<'a>(reste: &[&'a str]) -> Result<APurger<'a>, String> {
    let mut magasins = APurger::default();
    for paire in reste.chunks(2) {
        let (option, place, chemin) = match *paire {
            [option @ "--app-passwords", chemin] => (option, &mut magasins.applicatifs, chemin),
            [option @ "--delegations", chemin] => (option, &mut magasins.delegations, chemin),
            [option @ "--access", chemin] => (option, &mut magasins.acces, chemin),
            _ => return Err(format!("argument inattendu : {paire:?}")),
        };
        if place.replace(Path::new(chemin)).is_some() {
            return Err(format!("`{option}` donné deux fois"));
        }
    }
    Ok(magasins)
}

/// Retire un compte.
fn retirer(fichier: &Path, nom: &str, magasins: &APurger<'_>) -> ExitCode {
    // MÊME VERROU QUE POUR L'AJOUT, et pour la même raison : retirer un compte
    // réécrit tous les autres.
    //
    // **IL EST LIÉ À UNE VARIABLE, ET NON PASSÉ À UNE FERMETURE** : `and_then`
    // rendrait le verrou à la fin de SA fermeture, c'est-à-dire avant la
    // lecture-modification-écriture qu'il existe pour protéger. Un verrou qui ne
    // couvre pas ce qu'il protège ne protège rien.
    let resultat = (|| {
        let _verrou = ams_fichier::verrouiller(fichier)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
        let mut comptes = lire_magasin(fichier, false)?;
        let avant = comptes.len();
        comptes.retain(|compte| compte.login != nom);
        if comptes.len() == avant {
            return Err(format!("aucun compte `{nom}` dans ce magasin"));
        }
        ecrire_magasin(fichier, &comptes)
    })();
    match resultat {
        Ok(()) => {
            println!("{} : compte `{nom}` retiré", fichier.display());
            // **SES MOTS DE PASSE APPLICATIFS PARTENT AVEC LUI**, quand on nomme
            // leur magasin : un compte recréé sous le même nom en hériterait
            // sinon, et son nouveau titulaire aurait des secrets qu'il n'a
            // jamais vus.
            if let Some(applicatifs) = magasins.applicatifs {
                match modifier_les_applicatifs(applicatifs, |entrees| {
                    let avant = entrees.len();
                    entrees.retain(|entree| entree.login != nom);
                    Ok(avant.saturating_sub(entrees.len()))
                }) {
                    Ok(combien) => println!(
                        "{} : {combien} mot(s) de passe applicatif(s) de `{nom}` retiré(s)",
                        applicatifs.display()
                    ),
                    Err(message) => {
                        eprintln!("air-mail-admin : {message}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            // **SES DÉLÉGATIONS AUSSI, DANS LES DEUX SENS** — pour la même
            // raison : un compte recréé sous ce nom atteindrait sinon des boîtes
            // qu'on ne lui a jamais ouvertes, ou ouvrirait la sienne à d'autres.
            if let Some(delegations) = magasins.delegations {
                match purger_les_delegations(delegations, nom) {
                    Ok(combien) => println!(
                        "{} : {combien} délégation(s) de ou vers `{nom}` retirée(s)",
                        delegations.display()
                    ),
                    Err(message) => {
                        eprintln!("air-mail-admin : {message}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if let Some(acces) = magasins.acces {
                match access::purger(acces, nom) {
                    Ok(true) => println!("{} : règle de `{nom}` retirée", acces.display()),
                    Ok(false) => println!("{} : aucune règle pour `{nom}`", acces.display()),
                    Err(message) => {
                        eprintln!("air-mail-admin : {message}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Retire du magasin des délégations celles qui nomment `nom`, comme délégué
/// ou comme titulaire, sous son verrou — le serveur l'écrit aussi, depuis son
/// API. Un magasin absent n'a rien à perdre.
fn purger_les_delegations(fichier: &Path, nom: &str) -> Result<usize, String> {
    let _verrou = ams_fichier::verrouiller(fichier)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    let mut tenues = match std::fs::read(fichier) {
        Ok(octets) => ams_config::decode_delegations(&octets)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?,
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(erreur) => return Err(format!("`{}` : {erreur}", fichier.display())),
    };
    let avant = tenues.len();
    tenues.retain(|tenue| tenue.delegate != nom && tenue.owner != nom);
    let octets =
        ams_config::encode_delegations(&tenues).map_err(|erreur| format!("encodage : {erreur}"))?;
    ams_fichier::poser(fichier, &octets)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    Ok(avant.saturating_sub(tenues.len()))
}

/// Lit, modifie et réécrit le magasin des mots de passe applicatifs, sous son
/// verrou — le serveur l'écrit aussi, depuis son API et à chaque « dernière
/// utilisation ».
///
/// Un magasin absent est un magasin vide : il se crée au premier mot de passe.
fn modifier_les_applicatifs<T>(
    fichier: &Path,
    quoi: impl FnOnce(&mut Vec<ams_auth::AppPassword>) -> Result<T, String>,
) -> Result<T, String> {
    let _verrou = ams_fichier::verrouiller(fichier)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    let mut entrees = lire_les_applicatifs(fichier)?;
    let rendu = quoi(&mut entrees)?;
    let octets = ams_config::encode_app_passwords(&entrees)
        .map_err(|erreur| format!("encodage : {erreur}"))?;
    ams_config::decode_app_passwords(&octets)
        .map_err(|erreur| format!("le magasin écrit ne se relit pas : {erreur}"))?;
    ams_fichier::poser(fichier, &octets)
        .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
    Ok(rendu)
}

/// Lit le magasin des mots de passe applicatifs ; absent, il est vide.
fn lire_les_applicatifs(fichier: &Path) -> Result<Vec<ams_auth::AppPassword>, String> {
    match std::fs::read(fichier) {
        Ok(octets) => ams_config::decode_app_passwords(&octets)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display())),
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(erreur) => Err(format!("`{}` : {erreur}", fichier.display())),
    }
}

/// Crée un mot de passe applicatif, et l'écrit UNE FOIS sur la sortie standard.
///
/// # LE COMPTE DOIT EXISTER
///
/// C'est pourquoi le fichier de comptes est nommé : une faute de frappe sur
/// `--login` créerait sinon un secret pour un compte qui n'existe pas — et le
/// compte créé plus tard sous ce nom en hériterait.
///
/// # LE SECRET SORT SUR STDOUT, ET NULLE PART AILLEURS
///
/// Seul son condensat est rangé. Ce qui n'est pas copié maintenant est perdu,
/// et c'est voulu : il se révoque et se recrée, il ne se relit pas.
fn creer_un_applicatif(fichier: &Path, comptes: &Path, nom: &str, libelle: &str) -> ExitCode {
    let resultat = (|| {
        if libelle.is_empty() || libelle.len() > ams_config::APP_NOM_OCTETS_MAX {
            return Err(format!(
                "`--name` : de 1 à {} octets",
                ams_config::APP_NOM_OCTETS_MAX
            ));
        }
        if !lire_magasin(comptes, false)?
            .iter()
            .any(|compte| compte.login == nom)
        {
            return Err(format!(
                "`{}` : aucun compte `{nom}` — `account list` dit lesquels existent",
                comptes.display()
            ));
        }
        let mut alea = [0_u8; ams_auth::APP_ALEA_OCTETS];
        {
            use std::io::Read as _;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut source| source.read_exact(&mut alea))
                .map_err(|erreur| format!("/dev/urandom : {erreur}"))?;
        }
        let (id, mot_de_passe, condensat) = ams_auth::fabriquer_applicatif(&alea);
        let maintenant = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |depuis| depuis.as_secs());
        modifier_les_applicatifs(fichier, |entrees| {
            entrees.push(ams_auth::AppPassword {
                login: nom.to_string(),
                id: id.clone(),
                name: libelle.to_string(),
                created: maintenant,
                last_used: 0,
                digest: condensat,
            });
            Ok(())
        })?;
        Ok((id, mot_de_passe))
    })();
    match resultat {
        Ok((id, mot_de_passe)) => {
            eprintln!(
                "{} : mot de passe applicatif `{id}` créé pour `{nom}` — IL NE SERA PLUS \
                 JAMAIS AFFICHÉ, copiez-le maintenant :",
                fichier.display()
            );
            println!("{mot_de_passe}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Liste les mots de passe applicatifs — **jamais un secret**, que le magasin
/// n'a d'ailleurs pas.
fn lister_les_applicatifs(fichier: &Path, nom: Option<&str>) -> ExitCode {
    match lire_les_applicatifs(fichier) {
        Ok(entrees) => {
            let retenues: Vec<_> = entrees
                .iter()
                .filter(|entree| nom.is_none_or(|nom| entree.login == nom))
                .collect();
            if retenues.is_empty() {
                println!("{} : aucun mot de passe applicatif", fichier.display());
            }
            for entree in retenues {
                println!(
                    "{}  {}  « {} »  créé {}  {}",
                    entree.id,
                    entree.login,
                    entree.name,
                    entree.created,
                    match entree.last_used {
                        0 => String::from("jamais servi"),
                        quand => format!("dernier usage {quand}"),
                    }
                );
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Révoque un mot de passe applicatif. Le compte entre dans la recherche : un
/// identifiant tapé de travers ne retire pas celui d'un autre.
fn revoquer_un_applicatif(fichier: &Path, nom: &str, id: &str) -> ExitCode {
    match modifier_les_applicatifs(fichier, |entrees| {
        let place = entrees
            .iter()
            .position(|entree| entree.login == nom && entree.id == id)
            .ok_or_else(|| format!("aucun mot de passe applicatif `{id}` pour `{nom}`"))?;
        entrees.remove(place);
        Ok(())
    }) {
        Ok(()) => {
            println!(
                "{} : mot de passe applicatif `{id}` de `{nom}` révoqué",
                fichier.display()
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Lit le magasin des appareils ; absent, il est vide.
fn lire_les_appareils(fichier: &Path) -> Result<Vec<ams_config::Device>, String> {
    match std::fs::read(fichier) {
        Ok(octets) => ams_config::decode_devices(&octets)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display())),
        Err(erreur) if erreur.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(erreur) => Err(format!("`{}` : {erreur}", fichier.display())),
    }
}

/// Liste les appareils enrôlés, ceux d'un compte ou tous.
fn lister_les_appareils(fichier: &Path, nom: Option<&str>) -> ExitCode {
    match lire_les_appareils(fichier) {
        Ok(appareils) => {
            let retenus: Vec<_> = appareils
                .iter()
                .filter(|appareil| nom.is_none_or(|nom| appareil.login == nom))
                .collect();
            if retenus.is_empty() {
                println!("{} : aucun appareil", fichier.display());
            }
            for appareil in retenus {
                println!(
                    "{}\t{}\t{}\tenrôlé {}\tvu {}\tattestation {}\tréveil {}",
                    appareil.login,
                    appareil.id,
                    if appareil.name.is_empty() {
                        "(sans nom)"
                    } else {
                        &appareil.name
                    },
                    appareil.enrolled,
                    appareil.last_seen / 1_000,
                    appareil
                        .attestation
                        .map_or("aucune", ams_config::Attested::name),
                    appareil
                        .push
                        .as_ref()
                        .map_or("aucun", |push| push.channel().name()),
                );
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Révoque un appareil d'un compte, ou tous.
///
/// **SOUS LE VERROU DU MAGASIN**, comme le serveur l'écrit : les deux
/// programmes ne s'écrasent pas. Le serveur relit le fichier, et une session
/// dont l'appareil n'y est plus cesse de valoir à la requête suivante.
fn revoquer_des_appareils(fichier: &Path, nom: &str, id: Option<&str>) -> ExitCode {
    let resultat = (|| {
        let _verrou = ams_fichier::verrouiller(fichier)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
        let mut appareils = lire_les_appareils(fichier)?;
        let avant = appareils.len();
        appareils
            .retain(|appareil| appareil.login != nom || id.is_some_and(|id| appareil.id != id));
        let revoques = avant.saturating_sub(appareils.len());
        if revoques == 0 {
            return Err(match id {
                Some(id) => format!("aucun appareil `{id}` pour `{nom}`"),
                None => format!("`{nom}` n'a aucun appareil enrôlé"),
            });
        }
        let octets = ams_config::encode_devices(&appareils)
            .map_err(|erreur| format!("encodage : {erreur}"))?;
        ams_config::decode_devices(&octets)
            .map_err(|erreur| format!("le magasin écrit ne se relit pas : {erreur}"))?;
        ams_fichier::poser(fichier, &octets)
            .map_err(|erreur| format!("`{}` : {erreur}", fichier.display()))?;
        Ok(revoques)
    })();
    match resultat {
        Ok(revoques) => {
            println!(
                "{} : {revoques} appareil(s) de `{nom}` révoqué(s) — une nouvelle invitation \
                 l'enrôlera de nouveau s'il n'en reste aucun",
                fichier.display()
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("air-mail-admin : {message}");
            ExitCode::FAILURE
        }
    }
}

/// Relit une boîte et rend ce que ses noms portent.
fn resumer(racine: &Path) -> ExitCode {
    // **EN LECTURE SEULE**, et c'est tout l'enjeu : ouvrir la boîte adoptait
    // ses fichiers sans UID et réécrivait son index — sur une boîte que le
    // serveur tient ouverte, c'était donner des UID que le serveur donnerait à
    // son tour. `inspect` ne fait que lire.
    let vue = match ams_store::inspect(racine) {
        Ok(vue) => vue,
        Err(erreur) => {
            eprintln!("air-mail-admin : `{}` : {erreur}", racine.display());
            return ExitCode::FAILURE;
        }
    };
    let resume = vue.summary;
    println!("boîte             {}", racine.display());
    match vue.index {
        Some(index) => {
            println!("UIDVALIDITY       {}", index.uid_validity.value());
            println!("réserve de l'index {}", index.uid_next.value());
        }
        None => println!("UIDVALIDITY       aucun index lisible — le serveur en posera un"),
    }
    println!("messages          {}", resume.numbered);
    println!("sans UID          {}", resume.unnumbered);
    println!("noms illisibles   {}", resume.unreadable);
    println!("plus grand UID +1 {}", resume.next_uid.value());
    if resume.unnumbered > 0 {
        println!(
            "                  les messages sans UID en recevront un du serveur, à sa \
             prochaine relecture de la boîte"
        );
    }
    if resume.exhausted {
        println!("ATTENTION         la boîte a épuisé ses UID ; son `UIDVALIDITY` doit changer");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{appliquer_dkim, avertissements, ligne_dkim, lignes_des_ecoutes};

    /// Les options que cette ligne de commande produit.
    ///
    /// **ON PASSE PAR L'ANALYSEUR RÉEL**, et non par une structure montée à la
    /// main : ce qu'on éprouve est ce qu'un exploitant obtient en tapant ceci.
    fn options_de(arguments: &[&str]) -> ams_admin_options::Options {
        // `parse` ne reçoit QUE les options : le nom du fichier est traité à
        // part par `ecrire`.
        let mut ligne = std::vec![
            "--domain",
            "mail.example.com",
            "--listen",
            "127.0.0.1:2525",
            "--maildir",
            "/tmp/boites",
            "--accounts",
            "/tmp/comptes.bin",
            "--hosted",
            "example.com",
        ];
        ligne.extend_from_slice(arguments);
        match ams_admin_options::parse(ligne).expect("ligne recevable") {
            ams_admin_options::Demande::Ecrire(options) => *options,
            autre => std::panic!("attendu une écriture, obtenu {autre:?}"),
        }
    }

    /// La configuration que cette ligne de commande produit.
    fn config_de(arguments: &[&str]) -> ams_config::Configuration {
        options_de(arguments).en_configuration()
    }

    /// Un fichier temporaire qui porte la configuration donnée, et son chemin.
    fn fichier_avec(nom: &str, config: &ams_config::Configuration) -> std::path::PathBuf {
        let fichier = std::env::temp_dir().join(format!("ams-test-{nom}-{}", std::process::id()));
        let octets = ams_config::encode(config).expect("encodage");
        std::fs::write(&fichier, octets).expect("écriture du fichier temporaire");
        fichier
    }

    /// Y a-t-il un avertissement qui porte ce fragment ?
    fn dit(config: &ams_config::Configuration, fragment: &str) -> bool {
        avertissements(config)
            .iter()
            .any(|ligne| ligne.contains(fragment))
    }

    /// **LE DÉFAUT LUI-MÊME, DEUXIÈME ESPÈCE.**
    ///
    /// `--listen-imap` et `--listen-imaps` écrivaient DEUX fichiers différents et
    /// s'affichaient à l'identique. Un exploitant ne pouvait donc pas relire ce
    /// qu'il avait écrit — sur le port même où se tromper de mode ne se voit
    /// qu'au moment où un client refuse de se connecter.
    #[test]
    fn les_deux_modes_imap_ne_s_affichent_pas_pareil() {
        let explicite = config_de(&["--listen-imap", "0.0.0.0:9993"]);
        let implicite = config_de(&["--listen-imaps", "0.0.0.0:9993"]);

        // LA MÊME ADRESSE : c'est bien le mode, et lui seul, qui diffère.
        assert_eq!(explicite.listen_imap, implicite.listen_imap);
        let dire = |config: &ams_config::Configuration| {
            lignes_des_ecoutes(
                "écoute IMAP       ",
                &config.imap_listeners,
                &config.listen_imap,
                config.imap_implicit_tls,
            )
            .join("\n")
        };
        assert_ne!(
            dire(&explicite),
            dire(&implicite),
            "les deux modes s'affichaient à l'identique"
        );
    }

    /// Une écoute IMAP absente le dit, plutôt que de laisser une ligne vide.
    /// Une écoute absente rend une liste VIDE, et c'est l'appelant qui le dit —
    /// une seule fois, pour les trois protocoles.
    #[test]
    fn une_ecoute_imap_absente_rend_une_liste_vide() {
        let config = config_de(&[]);
        assert!(
            lignes_des_ecoutes(
                "écoute IMAP       ",
                &config.imap_listeners,
                &config.listen_imap,
                false
            )
            .is_empty()
        );
    }

    /// **LA SECONDE ÉCOUTE SMTP NE DOIT PAS DISPARAÎTRE.**
    ///
    /// L'affichage ne montrait que `listen`, et le 465 n'apparaissait nulle part.
    #[test]
    fn toutes_les_ecoutes_smtp_s_affichent_avec_leur_mode() {
        let config = config_de(&["--listen-smtps", "127.0.0.1:4465"]);
        let lignes = lignes_des_ecoutes(
            "écoute            ",
            &config.smtp_listeners,
            &config.listen,
            false,
        )
        .join("\n");

        assert!(
            lignes.contains("127.0.0.1:2525") && lignes.contains("STARTTLS"),
            "l'écoute `STARTTLS` manque : {lignes}"
        );
        assert!(
            lignes.contains("127.0.0.1:4465") && lignes.contains("implicite"),
            "l'écoute en TLS implicite manque : {lignes}"
        );
    }

    /// Une configuration écrite avant la liste n'a qu'une écoute, en `STARTTLS`.
    #[test]
    fn sans_liste_l_ecoute_unique_se_dit_en_starttls() {
        let mut config = config_de(&[]);
        config.smtp_listeners.clear();
        let lignes = lignes_des_ecoutes(
            "écoute            ",
            &config.smtp_listeners,
            &config.listen,
            false,
        )
        .join("\n");

        assert!(
            lignes.contains("127.0.0.1:2525") && lignes.contains("STARTTLS"),
            "{lignes}"
        );
    }

    /// **LE DÉFAUT LUI-MÊME.**
    ///
    /// « Sans certificat TLS, l'authentification n'est pas annoncée » s'imprimait
    /// dès que `--relay` était posé — donc AUSSI à qui venait de fournir un
    /// certificat, qui se demandait alors si le sien avait été pris.
    #[test]
    fn le_certificat_fourni_ne_se_fait_pas_reprocher() {
        let config = config_de(&[
            "--relay",
            "--queue-spool",
            "/tmp/file",
            "--tls-cert",
            "/tmp/cert.pem",
            "--tls-key",
            "/tmp/cle.pem",
        ]);

        assert!(
            dit(&config, "ÉMISSION OUVERTE"),
            "l'émission ouverte se dit toujours : c'est une décision lourde"
        );
        assert!(
            !dit(&config, "INUTILISABLE"),
            "mais on ne reproche pas une absence à qui a fourni ce qu'il fallait"
        );
    }

    /// **ET L'AVERTISSEMENT QUI COMPTE SE DIT QUAND IL COMPTE.**
    ///
    /// Sans certificat, l'authentification n'est pas annoncée : l'émission est
    /// ouverte pour personne. C'est ce que l'exploitant doit lire, et cela se
    /// noyait jusqu'ici dans une phrase adressée à tous.
    #[test]
    fn une_emission_sans_certificat_est_dite_inutilisable() {
        let config = config_de(&["--relay", "--queue-spool", "/tmp/file"]);

        assert!(dit(&config, "ÉMISSION OUVERTE"));
        assert!(
            dit(&config, "INUTILISABLE"),
            "sans certificat, aucun compte ne peut s'authentifier pour émettre"
        );
    }

    /// Une file nommée sans émission n'écrit rien, et le dit.
    #[test]
    fn une_file_sans_relais_se_dit() {
        let config = config_de(&["--queue-spool", "/tmp/file"]);

        assert!(dit(&config, "SANS `--relay`"));
        assert!(
            !dit(&config, "ÉMISSION OUVERTE"),
            "rien n'est ouvert : ce serait le contraire de la vérité"
        );
    }

    /// Un compteur éteint se dit au moment où on l'éteint.
    #[test]
    fn un_compteur_de_recolte_eteint_se_dit() {
        assert!(dit(
            &config_de(&["--refused-recipients-per-minute", "0"]),
            "récolte d'adresses NON COMPTÉE"
        ));
        assert!(!dit(
            &config_de(&["--refused-recipients-per-minute", "50"]),
            "récolte d'adresses NON COMPTÉE"
        ));
    }

    /// Un bannissement de zéro seconde AJOURNE au lieu de bannir.
    #[test]
    fn un_bannissement_nul_se_dit() {
        assert!(dit(
            &config_de(&["--ban-seconds", "0"]),
            "aucun bannissement"
        ));
        assert!(!dit(
            &config_de(&["--ban-seconds", "3600"]),
            "aucun bannissement"
        ));
    }

    /// **RÉÉCRIRE SANS LES OPTIONS DKIM GARDE LA SIGNATURE.**
    ///
    /// Un fichier existant qui signe, réécrit sans `--dkim-selector`/`--dkim-key`,
    /// doit GARDER sa signature — comme le secret de scellement. C'est ce test
    /// qui échoue sur le code qui écrivait la configuration des seules options.
    #[test]
    fn reecrire_sans_les_options_dkim_garde_la_signature() {
        let avec = config_de(&["--dkim-selector", "s1", "--dkim-key", "/etc/ams/dkim.pem"]);
        let fichier = fichier_avec("dkim-reprise", &avec);
        let options = options_de(&[]);
        let mut config = options.en_configuration();
        let repris = appliquer_dkim(&fichier, &options, &mut config);
        let _ = std::fs::remove_file(&fichier);
        assert_eq!(repris.as_deref(), Some("s1"), "la reprise se dit");
        assert!(config.dkim.est_configure());
        assert_eq!(config.dkim.selector, "s1");
        assert_eq!(config.dkim.private_key_path, "/etc/ams/dkim.pem");
    }

    /// **`--no-dkim` RETIRE CE QUE LE FICHIER EXISTANT PORTAIT.**
    #[test]
    fn no_dkim_retire_la_signature_du_fichier_existant() {
        let avec = config_de(&["--dkim-selector", "s1", "--dkim-key", "/etc/ams/dkim.pem"]);
        let fichier = fichier_avec("dkim-retrait", &avec);
        let options = options_de(&["--no-dkim"]);
        let mut config = options.en_configuration();
        let repris = appliquer_dkim(&fichier, &options, &mut config);
        let _ = std::fs::remove_file(&fichier);
        assert!(repris.is_none(), "rien n'est repris ni dit");
        assert!(!config.dkim.est_configure());
    }

    /// **`config show` DIT LE SÉLECTEUR ET LE CHEMIN, JAMAIS LE CONTENU DE LA CLÉ.**
    #[test]
    fn la_ligne_dkim_montre_le_selecteur_et_le_chemin_pas_la_cle() {
        let ligne = ligne_dkim(&config_de(&[
            "--dkim-selector",
            "s1",
            "--dkim-key",
            "/etc/ams/dkim.pem",
        ]));
        assert!(
            ligne.contains("s1") && ligne.contains("/etc/ams/dkim.pem"),
            "sélecteur et chemin doivent y être : {ligne}"
        );
        assert!(
            !ligne.contains("PRIVATE KEY"),
            "jamais le contenu de la clé : {ligne}"
        );
        let sans = ligne_dkim(&config_de(&[]));
        assert!(
            sans.contains("AUCUNE — le courrier émis n'est pas signé"),
            "l'absence se dit : {sans}"
        );
    }

    /// **UNE CONFIGURATION SAINE NE DIT RIEN**, et c'est ce qui rend les autres
    /// lisibles : un outil qui avertit toujours n'avertit jamais.
    #[test]
    fn une_configuration_saine_se_tait() {
        let config = config_de(&["--tls-cert", "/tmp/cert.pem", "--tls-key", "/tmp/cle.pem"]);

        assert_eq!(
            avertissements(&config),
            std::vec::Vec::<std::string::String>::new(),
            "rien d'inquiétant, donc rien à dire"
        );
    }
}
