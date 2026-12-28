//! Fuzz : la configuration binaire — **un serveur ne panique pas en se lisant**.
//!
//! # Pourquoi cette cible existe alors que le fichier n'est pas hostile
//!
//! Une configuration est écrite par l'administrateur, pas par un pair : ce n'est
//! pas une entrée hostile au sens de C3. Mais un disque vieillit, une copie
//! s'interrompt, un octet se retourne — et **un serveur qui panique en lisant sa
//! propre configuration ne démarre pas, et ne dit pas pourquoi**.
//!
//! La seconde propriété est celle qui compte pour C12 : ce qu'`air-mail-admin`
//! écrit, `air-mail-server` doit le lire à l'identique. Un écart y serait un
//! serveur réglé autrement que ce que l'administrateur croit avoir demandé.
//!
//! Harnais **pur** : aucune entrée-sortie (C1).

#![no_main]

use core::time::Duration;

use ams_auth::{Account, DUMMY_HASH};
use ams_config::{
    Configuration, Dkim, Dmarc, Enforcement, Spf, Timeouts, Tls, decode, decode_accounts,
    decode_index, encode, encode_accounts, encode_index,
};
use ams_guard::Thresholds;
use ams_index::{MailboxState, Uid, UidValidity};
use ams_proto_smtp::Limits;
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Entree {
    /// Des octets arbitraires, à faire lire au décodeur.
    octets: Vec<u8>,
    /// Une configuration à faire traverser l'aller-retour.
    domain: String,
    listen: String,
    maildir: String,
    hosted: Vec<String>,
    max_recipients: u32,
    max_message_octets: u64,
    max_connections: u32,
    tracked_sources: u32,
    /// Le débit d'un appareil (0.2.36) : la rafale, puis le débit soutenu.
    debit: [u32; 2],
    bornes: [u32; 7],
    garde: [u32; 5],
    prefixes: [u8; 2],
    /// Trois délais depuis que l'inactivité QUIC se règle : la fuzzer aussi,
    /// sans quoi le champ neuf traverserait le format sans jamais être éprouvé.
    delais: [u32; 3],
    /// LE GROUPE `asl` (0.2.57) : le répertoire d'état, des services, des
    /// annuaires.
    ///
    /// **LIBREMENT INCOHÉRENT**, comme les chemins TLS : des services sans
    /// répertoire d'état est un cas que la LIGNE DE COMMANDE refuse, et que le
    /// décodeur doit rendre tel quel. Les lier ici cacherait la différence au
    /// lieu de l'éprouver.
    asl_state: String,
    asl_services: Vec<(String, bool, u16)>,
    asl_directories: Vec<String>,
    /// Les deux écoutes de l'API — TCP et UDP — et le secret de scellement des
    /// jetons, eux aussi libres : l'un sans l'autre est un cas que le SERVEUR
    /// refuse, et le décodeur, lui, doit les rendre tels quels.
    http: [String; 3],
    /// Les deux chemins TLS, LIBREMENT INCOHÉRENTS : le fuzzer doit pouvoir
    /// composer « un seul des deux », qui est justement le cas que le décodeur
    /// refuse. Les lier ici cacherait ce refus au lieu de l'éprouver.
    tls: [String; 2],
    /// Le sélecteur DKIM et le chemin de sa clé.
    dkim: [String; 2],
    /// Le chemin du magasin de comptes.
    comptes: String,
    /// L'adresse d'écoute POP3 — libre, y compris absurde : cette crate ne
    /// l'interprète pas, et c'est l'appelant qui la lit.
    ecoute_pop3: String,
    /// L'adresse d'écoute IMAP — libre elle aussi, et pour la même raison.
    ecoute_imap: String,
    /// Des comptes — noms et adresses LIBRES : vides, en double, invalides comme
    /// noms de répertoire. Ce sont exactement les cas que le décodeur refuse, et
    /// les contraindre ici cacherait ces refus au lieu de les éprouver.
    logins: Vec<(String, Vec<String>)>,
    /// Les deux nombres de l'index, ZÉRO COMPRIS : c'est justement ce que le
    /// décodeur refuse, et le lui interdire ici cacherait ce refus.
    index: [u32; 2],
    /// Les résolveurs SPF — DES CHAÎNES LIBRES : cette crate ne les interprète
    /// pas, et lui donner des adresses bien formées cacherait qu'elle n'a pas à
    /// s'en soucier.
    resolveurs: Vec<String>,
    /// Refuse-t-on un `fail` ?
    applique: bool,
    /// Le dossier des rapports, le nom de l'organisation et l'adresse de
    /// contact — TROIS CHAÎNES LIBRES, y compris incohérentes entre elles.
    /// Cette crate les transporte ; c'est ailleurs qu'on refuse ce qui n'est pas
    /// un nom, et le lui faire faire ici cacherait ce partage.
    rapports: [String; 3],
    /// Les scelleurs ARC crus.
    scelleurs: Vec<String>,
    /// Le dossier de quarantaine DMARC, LIBRE lui aussi : c'est
    /// `air-mail-admin` qui exige un nom de boîte recevable, pas le format.
    quarantaine: String,
    /// L'intervalle entre deux vidanges, ZÉRO COMPRIS : c'est la valeur qui vaut
    /// « le défaut », et elle doit traverser le format comme les autres.
    intervalle: u32,
    /// Remet-on les rapports ? Un booléen traverse le format comme le reste.
    remet: bool,
    /// En compose-t-on d'échec ? Idem.
    echecs: bool,
    /// Le délai d'une question DNS.
    delai_dns: u32,
    /// Le chemin de la liste des suffixes publics — UNE CHAÎNE LIBRE : cette
    /// crate ne l'ouvre pas, et lui donner un chemin plausible cacherait
    /// qu'elle n'a pas à s'en soucier.
    suffixes: String,
    /// Oppose-t-on un `p=reject` ?
    aligne: bool,
    /// Émet-on pour ses comptes, et les trois durées de la FILE.
    ///
    /// **ZÉRO COMPRIS**, et c'est justement la valeur qui veut dire « le
    /// défaut » : elle doit traverser le format comme les autres.
    emet: bool,
    /// Le dossier de la file — UNE CHAÎNE LIBRE, y compris vide. Le SERVEUR
    /// refuse le cas « émettre sans dossier » ; cette crate le transporte.
    file: String,
    reprises: [u32; 4],
    /// Les deux chemins de MTA-STS — DEUX CHAÎNES LIBRES, y compris l'une sans
    /// l'autre. Le SERVEUR refuse ce cas ; cette crate les transporte.
    mtasts: [String; 2],
    /// Le relais de sortie : son hôte, son compte, son secret.
    ///
    /// **LES TROIS SONT DU TEXTE**, et le troisième est un SECRET : ce qu'on
    /// éprouve ici est qu'un aller-retour le rende intact, sans quoi une
    /// authentification échouerait sans que rien ne dise pourquoi.
    relais: [String; 3],
    /// La clé de scellement de SCRAM et son magasin — DEUX CHAÎNES LIBRES, y
    /// compris l'une sans l'autre.
    ///
    /// C'est `config write` qui refuse l'une sans l'autre, et le SERVEUR qui
    /// refuse de démarrer si le magasin ne s'ouvre pas ; ce format-ci ne fait
    /// que les transporter. Les lier ici cacherait ce partage au lieu de
    /// l'éprouver.
    scram: [String; 2],
    /// Le magasin des appareils enrôlés — UNE CHAÎNE LIBRE, y compris vide.
    ///
    /// Vide, le serveur ne sert pas les sessions par clef. Ce format-ci ne
    /// fait que transporter le chemin ; il ne le valide pas, et c'est
    /// délibéré — c'est au serveur de dire qu'un fichier ne s'ouvre pas.
    appareils: String,
    /// Le magasin des mots de passe applicatifs — une chaîne libre elle aussi.
    applicatifs: String,
    /// Le magasin des délégations — une chaîne libre elle aussi.
    delegations: String,
    access: String,
    drafts: String,
    push_vapid_key: String,
    push_contact: String,
    apns_key: String,
    apns_key_id: String,
    apns_team_id: String,
    apns_topic: String,
    apns_sandbox: bool,
    fcm_service_account: String,
    audit: String,
    /// L'attestation Android (0.2.39) : le mode, le paquet, les empreintes, les
    /// racines.
    android_mode: u8,
    android_package: String,
    android_signers: Vec<[u8; 32]>,
    android_roots: String,
    android_revocation: String,
    android_revocation_max_days: u16,
    /// App Attest (0.2.43) : le mode, l'identifiant, l'environnement.
    apple_mode: u8,
    apple_app_id: String,
    apple_development: bool,
    registre: String,
    about: bool,
    /// Le dossier des rapports TLS, et le drapeau de remise — LIBRES tous les
    /// deux, y compris incohérents entre eux.
    tlsrpt: String,
    remet_tls: bool,
    /// Les écoutes SMTP et leur mode TLS — DES CHAÎNES LIBRES, y compris vides.
    ///
    /// **Une adresse vide fait REFUSER le décodage**, et c'est une propriété
    /// qu'on éprouve plutôt qu'on suppose : une écoute sans adresse n'est pas
    /// une écoute, et laisser passer une chaîne vide ferait ouvrir on ne sait
    /// quoi — ou rien, sans le dire.
    ecoutes: Vec<(String, bool)>,
    /// Le lien jusqu'aux résolveurs est-il déclaré de confiance ? **Il décide
    /// si le bit `AD` est cru** : un aller-retour qui le perdrait ferait croire
    /// DANE actif là où il ne l'est pas, ou l'inverse.
    lien_declare: bool,
    /// Les écoutes IMAP, chacune avec son mode. **LES TROIS PROTOCOLES ONT
    /// DÉSORMAIS LEUR LISTE**, et l'aller-retour doit les rendre toutes les
    /// trois : une liste qu'on relirait vide serait un port qui ne s'ouvre pas.
    ecoutes_imap: Vec<(String, bool)>,
    /// Les écoutes POP3, idem.
    ecoutes_pop3: Vec<(String, bool)>,
    /// Le TLS est-il implicite sur l'écoute IMAP ?
    imap_implicite: bool,
    /// Exige-t-on un `HELO` pleinement qualifié ?
    helo_qualifie: bool,
    /// Exige-t-on un expéditeur pleinement qualifié ?
    expediteur_qualifie: bool,
    /// Exige-t-on un destinataire pleinement qualifié ?
    destinataire_qualifie: bool,
    /// Exige-t-on que le domaine de l'expéditeur existe ?
    domaine_expediteur: bool,
}

/// Traduit des écoutes tirées de l'entrée en ce que la configuration retient.
fn en_ecoutes(brutes: &[(String, bool)]) -> Vec<ams_config::Listener> {
    brutes
        .iter()
        .map(|(adresse, implicite)| ams_config::Listener {
            address: adresse.clone(),
            implicit_tls: *implicite,
        })
        .collect()
}

/// Traduit des services tirés de l'entrée en ce que la configuration retient.
fn en_services(brutes: &[(String, bool, u16)]) -> Vec<ams_config::AslService> {
    brutes
        .iter()
        .map(|(nom, udp, port)| ams_config::AslService {
            name: nom.clone(),
            // **LES DEUX PROTOCOLES, TIRÉS DE L'ENTRÉE** : un booléen suffit,
            // et l'énumération n'en a que deux. Une valeur hors de l'énumération
            // ne se compose pas depuis Rust — elle se fabrique en corrompant un
            // octet, et c'est un essai d'`ams-config`, non une cible de fuzz.
            protocol: if *udp {
                ams_config::AslProtocol::Udp
            } else {
                ams_config::AslProtocol::Tcp
            },
            port: *port,
        })
        .collect()
}

fuzz_target!(|entree: Entree| {
    // ── 1. Lire n'importe quoi ne panique jamais ────────────────────────────
    let _ = decode(&entree.octets);

    // ── 2. L'ALLER-RETOUR : ce que l'admin écrit, le serveur le relit ───────
    //
    // Le domaine doit franchir la grammaire pour que la relecture aboutisse ;
    // hors de là, `decode` refuse, et c'est ce qu'on veut.
    let original = Configuration {
        domain: entree.domain.clone(),
        listen: entree.listen.clone(),
        smtp_listeners: en_ecoutes(&entree.ecoutes),
        imap_listeners: en_ecoutes(&entree.ecoutes_imap),
        pop3_listeners: en_ecoutes(&entree.ecoutes_pop3),
        imap_implicit_tls: entree.imap_implicite,
        asl: ams_config::Asl {
            state: entree.asl_state.clone(),
            services: en_services(&entree.asl_services),
            directories: entree.asl_directories.clone(),
        },
        scram_key: entree.scram[0].clone(),
        scram_store: entree.scram[1].clone(),
        devices: entree.appareils.clone(),
        app_passwords: entree.applicatifs.clone(),
        delegations: entree.delegations.clone(),
        access: entree.access.clone(),
        drafts: entree.drafts.clone(),
        push_vapid_key: entree.push_vapid_key.clone(),
        push_contact: entree.push_contact.clone(),
        apns_key: entree.apns_key.clone(),
        apns_key_id: entree.apns_key_id.clone(),
        apns_team_id: entree.apns_team_id.clone(),
        apns_topic: entree.apns_topic.clone(),
        apns_sandbox: entree.apns_sandbox,
        fcm_service_account: entree.fcm_service_account.clone(),
        audit: entree.audit.clone(),
        android_attestation: match entree.android_mode % 3 {
            0 => ams_config::AttestationMode::Off,
            1 => ams_config::AttestationMode::Verify,
            _ => ams_config::AttestationMode::Require,
        },
        android_package: entree.android_package.clone(),
        android_signers: entree.android_signers.clone(),
        android_roots: entree.android_roots.clone(),
        android_revocation: entree.android_revocation.clone(),
        // Zéro se lit comme le défaut : l'aller-retour s'éprouve sur ce qui
        // se relit à l'identique.
        android_revocation_max_days: entree.android_revocation_max_days.max(1),
        apple_attestation: match entree.apple_mode % 3 {
            0 => ams_config::AttestationMode::Off,
            1 => ams_config::AttestationMode::Verify,
            _ => ams_config::AttestationMode::Require,
        },
        apple_app_id: entree.apple_app_id.clone(),
        apple_development: entree.apple_development,
        registre: entree.registre.clone(),
        about: entree.about,
        require_fqdn_helo: entree.helo_qualifie,
        require_fqdn_sender: entree.expediteur_qualifie,
        require_fqdn_recipient: entree.destinataire_qualifie,
        require_sender_domain: entree.domaine_expediteur,
        maildir: entree.maildir.clone(),
        hosted: entree.hosted.clone(),
        max_recipients: entree.max_recipients,
        max_message_octets: entree.max_message_octets,
        max_connections: entree.max_connections,
        listen_http: entree.http[0].clone(),
        listen_h3: entree.http[2].clone(),
        token_key: entree.http[1].clone(),
        limits: Limits {
            max_command_octets: entree.bornes[0] as usize,
            max_local_part_octets: entree.bornes[1] as usize,
            max_domain_octets: entree.bornes[2] as usize,
            max_path_octets: entree.bornes[3] as usize,
            max_reply_octets: entree.bornes[4] as usize,
            max_text_line_octets: entree.bornes[5] as usize,
            max_parameters: entree.bornes[6] as usize,
        },
        guard: Thresholds {
            connections_per_minute: entree.garde[0],
            commands_per_minute: entree.garde[1],
            invalid_frames_per_minute: entree.garde[2],
            refused_recipients_per_minute: entree.garde[4],
            ban_duration: Duration::from_secs(u64::from(entree.garde[3])),
            ipv4_prefix_bits: entree.prefixes[0],
            ipv6_prefix_bits: entree.prefixes[1],
        },
        tracked_sources: entree.tracked_sources,
        // **LE ZÉRO NE TRAVERSE PAS À L'IDENTIQUE, ET C'EST VOULU** : la lecture
        // lui substitue le défaut, pour qu'un fichier antérieur au réglage ne
        // fasse pas tout refuser. L'aller-retour s'éprouve donc sur un débit
        // déjà normalisé — et le zéro, par l'essai d'unité qui le lit.
        api_rate: ams_guard::Rate {
            burst: entree.debit[0],
            per_second: entree.debit[1],
        }
        .or_default(),
        timeouts: Timeouts {
            command_seconds: entree.delais[0],
            data_seconds: entree.delais[1],
            quic_idle_seconds: entree.delais[2],
        },
        tls: Tls {
            certificate_chain_path: entree.tls[0].clone(),
            private_key_path: entree.tls[1].clone(),
        },
        dkim: Dkim {
            selector: entree.dkim[0].clone(),
            private_key_path: entree.dkim[1].clone(),
        },
        spf: Spf {
            resolvers: entree.resolveurs.clone(),
            enforcement: if entree.applique {
                Enforcement::Enforce
            } else {
                Enforcement::Observe
            },
            timeout_millis: entree.delai_dns,
            resolvers_trusted: entree.lien_declare,
        },
        dmarc: Dmarc {
            public_suffix_list: entree.suffixes.clone(),
            enforcement: if entree.aligne {
                Enforcement::Enforce
            } else {
                Enforcement::Observe
            },
            report_directory: entree.rapports[0].clone(),
            report_org_name: entree.rapports[1].clone(),
            report_email: entree.rapports[2].clone(),
            report_interval_seconds: entree.intervalle,
            send_reports: entree.remet,
            failure_reports: entree.echecs,
            quarantine_folder: entree.quarantaine.clone(),
            arc_trusted_sealers: entree.scelleurs.clone(),
        },
        tlsrpt: ams_config::Tlsrpt {
            directory: entree.tlsrpt.clone(),
            send: entree.remet_tls,
        },
        mtasts: ams_config::Mtasts {
            anchors: entree.mtasts[0].clone(),
            cache: entree.mtasts[1].clone(),
        },
        relay: ams_config::Relay {
            enabled: entree.emet,
            // **LE RELAIS DE SORTIE PASSE PAR LE MÊME CODEC**, et ses trois
            // champs texte s'encodent comme les autres : ce que le fuzz doit
            // éprouver, c'est qu'un aller-retour les rende intacts, quel que
            // soit ce qu'ils portent.
            relayhost: entree.relais[0].clone(),
            relayhost_port: entree.reprises[0] as u16,
            relayhost_implicit_tls: entree.emet,
            relayhost_user: entree.relais[1].clone(),
            relayhost_password: entree.relais[2].clone(),
        },
        queue: ams_config::Queue {
            spool: entree.file.clone(),
            retry_seconds: entree.reprises[0],
            max_retry_seconds: entree.reprises[1],
            expire_seconds: entree.reprises[2],
            warn_seconds: entree.reprises[3],
        },
        accounts: entree.comptes.clone(),
        listen_pop3: entree.ecoute_pop3.clone(),
        listen_imap: entree.ecoute_imap.clone(),
    };

    let Ok(ecrit) = encode(&original) else {
        return;
    };
    let Ok(relue) = decode(&ecrit) else {
        // Refusée : domaine invalide, champ vide, texte non conforme, ou un
        // seul des deux chemins TLS. C'est le décodeur qui fait son travail,
        // pas un défaut.
        return;
    };
    assert_eq!(relue, original, "l'aller-retour a changé la configuration");

    // ── 3. Réécrire ce qui a été relu rend les mêmes octets ─────────────────
    let refait = encode(&relue).expect("une configuration relue se réécrit");
    assert_eq!(refait, ecrit, "l'écriture n'est pas stable");

    // ── 4. CORROMPRE UN OCTET NE FAIT JAMAIS PANIQUER ───────────────────────
    //
    // Un disque qui vieillit, une copie interrompue : le serveur doit rendre une
    // erreur, pas s'arrêter brutalement.
    if let Some(&position) = entree.octets.first() {
        let rang = usize::from(position) % ecrit.len().max(1);
        let mut corrompu = ecrit.clone();
        if let Some(octet) = corrompu.get_mut(rang) {
            *octet ^= 0xFF;
        }
        let _ = decode(&corrompu);
    }

    // ── 5. LE MAGASIN DE COMPTES ────────────────────────────────────────────
    //
    // Un fichier de comptes est écrit par l'administrateur, jamais par un pair.
    // Mais un serveur qui panique en lisant SON magasin ne démarre pas, et le
    // symptôme n'a rien à voir avec la cause.
    let _ = decode_accounts(&entree.octets);

    // L'aller-retour, avec l'empreinte de personne : elle a les vrais
    // paramètres du produit, donc elle franchit `check_stored`, et le hachage
    // réel coûterait des secondes par exécution.
    let magasin: Vec<Account> = entree
        .logins
        .iter()
        .map(|(login, adresses)| Account {
            login: login.clone(),
            hash: DUMMY_HASH.to_string(),
            addresses: adresses.clone(),
        })
        .collect();
    if let Ok(ecrit) = encode_accounts(&magasin) {
        match decode_accounts(&ecrit) {
            Ok(relu) => {
                assert_eq!(relu, magasin, "l'aller-retour a changé le magasin");
                // ET LES NOMS SONT UNIQUES : le décodeur refuse les doublons,
                // donc tout magasin qu'il accepte en est exempt.
                for (rang, compte) in relu.iter().enumerate() {
                    assert!(
                        !relu[..rang].iter().any(|autre| autre.login == compte.login),
                        "un doublon de NOM a traversé le décodeur"
                    );
                    // LES ADRESSES AUSSI, et à la casse près : deux boîtes pour
                    // une adresse enverraient la moitié du courrier au mauvais
                    // endroit.
                    for adresse in &compte.addresses {
                        let ailleurs = relu
                            .iter()
                            .enumerate()
                            .filter(|(autre, _)| *autre != rang)
                            .flat_map(|(_, autre)| autre.addresses.iter())
                            .chain(
                                compte
                                    .addresses
                                    .iter()
                                    .filter(|autre| !core::ptr::eq(*autre, adresse)),
                            );
                        assert!(
                            !ailleurs
                                .into_iter()
                                .any(|autre| autre.eq_ignore_ascii_case(adresse)),
                            "un doublon d'ADRESSE a traversé le décodeur"
                        );
                    }
                }
            }
            // Refusé : nom vide, ou nom en double. C'est le décodeur qui fait
            // son travail.
            Err(_) => {}
        }
    }

    // ── 6. L'INDEX DE LA BOÎTE ──────────────────────────────────────────────
    //
    // Deux nombres, et un serveur qui panique en les relisant n'ouvre pas sa
    // boîte. Le stockage traite une erreur comme une ABSENCE d'index — il
    // reconstruit — mais une panique, elle, ne se rattrape pas.
    let _ = decode_index(&entree.octets);

    if let (Some(validite), Some(filigrane)) =
        (UidValidity::new(entree.index[0]), Uid::new(entree.index[1]))
    {
        let original = MailboxState {
            uid_validity: validite,
            uid_next: filigrane,
        };
        let ecrit = encode_index(&original).expect("un état non nul s'encode toujours");
        assert_eq!(
            decode_index(&ecrit),
            Ok(original),
            "l'aller-retour a changé l'index"
        );
    }
});
