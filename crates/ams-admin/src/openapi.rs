// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le document OpenAPI 3.1, **engendré depuis la table de routage**.
//!
//! # POURQUOI ENGENDRÉ, ET NON ÉCRIT
//!
//! Un document d'API écrit à la main est faux le jour où une route bouge, et
//! personne ne s'en aperçoit : rien ne le relit. C'est la panne ordinaire de
//! toutes les API documentées, et elle est pire que l'absence de document — un
//! client code contre ce qui est écrit, pas contre ce qui est servi.
//!
//! Ici, chaque chemin, chaque méthode et chaque portée sont LUS sur les mêmes
//! fonctions que le serveur interroge pour router et pour autoriser :
//! `ams_api::CATALOGUE` pour les chemins, `Resource::allowed` pour les méthodes,
//! `Resource::scope` pour le droit. **Il n'y a rien à tenir à jour**, et
//! `scripts/check-openapi.sh` vérifie que le document commité est bien celui que
//! ce code engendre.
//!
//! # POURQUOI ICI, ET NON DANS `ams-api`
//!
//! C'est là qu'il a commencé, et l'écrivain `Json` de cette crate l'a refusé —
//! pour une bonne raison. Il porte `DEPTH_MAX = 8` et `FIELDS_MAX = 16`, et son
//! commentaire dit pourquoi : « c'est celle du lecteur, et ce n'est pas une
//! coïncidence ». Ces bornes protègent les réponses de l'API contre un document
//! qui l'épuiserait ; or `paths` compte quarante-cinq clés et ce document
//! descend à neuf niveaux.
//!
//! **LES RELEVER AURAIT ÉCHANGÉ UNE BORNE DE SÉCURITÉ CONTRE UNE COMMODITÉ DE
//! DOCUMENTATION.** Le document s'écrit donc ici, où allouer est permis, et la
//! table qu'il décrit reste là-bas, où elle sert à router.
//!
//! # CE QU'IL DIT, ET CE QU'IL NE DIT PAS
//!
//! Il dit, et il ne peut pas se tromper : les chemins, leurs paramètres, les
//! méthodes servies, le schéma d'authentification, la portée exigée par
//! opération, et le document d'erreur de RFC 9457 avec les motifs que `Reason`
//! énumère.
//!
//! **LES CORPS DES LECTURES D'UNE BOÎTE Y SONT** (0.2.88), lus sur
//! `ams_api::SCHEMAS` et `ams_api::succes` : la liste des boîtes, une boîte, une
//! page, un message, son contenu brut et le journal des changements, avec leurs
//! codes de succès exacts. Les essais d'`ams-server` confrontent chaque
//! document servi à ces schémas, fermés. **Les autres opérations gardent leur
//! succès par plage (`2XX`)** : leurs corps vivent dans les gestionnaires, et
//! les deviner ici produirait très exactement le mensonge que ce module existe
//! pour éviter. Le document le dit de lui-même.

use ams_api::{CATALOGUE, Entree, Query, Reason, Resource};
use ams_proto_http::Method;

/// La version d'OpenAPI que ce document suit.
const OPENAPI: &str = "3.1.0";

/// Les sept méthodes, pour les parcourir.
const VERBES: [Method; 7] = [
    Method::Get,
    Method::Head,
    Method::Post,
    Method::Put,
    Method::Delete,
    Method::Patch,
    Method::Options,
];

/// Les codes de refus que le document référence sur chaque opération.
///
/// `416` ne l'est que sur les ressources qui servent des octets par portées.
const REFUS: [&str; 11] = [
    "400", "401", "403", "404", "405", "409", "410", "413", "416", "429", "500",
];

/// Le document, en entier.
///
/// **IL EST INDENTÉ, ET C'EST POUR LE `diff`** : il est commité, et une barrière
/// le compare. Un document sur une seule ligne rendrait illisible le changement
/// qu'une route de plus y produit.
#[must_use]
pub fn document() -> String {
    let mut out = Objet::racine();
    out.texte("openapi", OPENAPI);
    out.brut("info", &info());
    out.brut("servers", &serveurs());
    out.brut("security", "[\n    {\n      \"bearerAuth\": []\n    }\n  ]");
    out.brut("paths", &chemins());
    out.brut("components", &composants());
    let mut document = out.fermer();
    document.push('\n');
    document
}

/// Le bloc `info`.
fn info() -> String {
    let mut out = Objet::new(2);
    out.texte("title", "air-mail-server — API REST");
    out.texte("version", env!("CARGO_PKG_VERSION"));
    out.texte(
        "summary",
        "Lire et envoyer du courrier, et administrer ce serveur.",
    );
    out.texte("description", DESCRIPTION);
    out.brut(
        "license",
        "{\n      \"name\": \"MPL-2.0\",\n      \"identifier\": \"MPL-2.0\"\n    }",
    );
    out.fermer()
}

/// Ce que ce document est, et ce qu'il n'est pas.
const DESCRIPTION: &str = concat!(
    "Ce document est ENGENDRÉ depuis la table de routage du serveur ",
    "(`ams-api::catalogue`) : les chemins, les méthodes servies et la portée exigée ",
    "par opération ne peuvent donc pas s'écarter de ce qui est servi, et une barrière ",
    "de CI le vérifie à chaque changement.\n\n",
    "LES CORPS DE RÉPONSE DES LECTURES D'UNE BOÎTE sont décrits, avec leurs codes de ",
    "succès exacts : la liste des boîtes, une boîte, une page de messages, un message, ",
    "son contenu brut et le journal des changements. Leurs schémas sont fermés ",
    "(`additionalProperties: false`), et les essais du serveur confrontent chaque ",
    "document servi à eux.\n\n",
    "LES CORPS DE REQUÊTE DES ACTIONS sont décrits (0.2.90) : le `PATCH` d'un message, ",
    "la copie, le déplacement et le dépôt, sous le type de média que le serveur exige. ",
    "Les paramètres de requête le sont par opération : `uidValidity` sur ce qui agit par ",
    "UID, `flags` et `received` sur le dépôt.\n\n",
    "CE QU'IL NE DÉCRIT PAS ENCORE : les corps de requête des autres opérations, et les ",
    "corps de réponse des opérations autres que les lectures. Ceux-là vivent dans les ",
    "gestionnaires ; les déclarer ici sans les y lire serait les inventer. Leurs succès ",
    "sont donc donnés par plage (2XX).\n\n",
    "Les refus, eux, sont exacts : `application/problem+json` (RFC 9457), et les types ",
    "énumérés sont ceux de l'énumération `Reason`.\n\n",
    "La version est dans le chemin, et elle est obligatoire : `/v1/…`.\n\n",
    "`OPTIONS` est servie sur toute ressource qui existe (§9.3.7) : elle rend un 204 ",
    "sans corps, portant l'en-tête `Allow`, dont ce document donne la valeur exacte ",
    "par chemin. Elle exige un jeton comme le reste — `Allow` dit quelles méthodes ",
    "existent, et le rendre à un inconnu ferait de ce routeur un annuaire public. ",
    "Un 405 porte le même en-tête, comme §15.5.6 de RFC 9110 l'exige."
);

/// Le bloc `servers`.
///
/// **UNE URL RELATIVE, ET C'EST VOULU** : ce serveur ne connaît pas le nom par
/// lequel on l'atteint. L'écrire en dur donnerait un document juste sur une
/// installation et faux sur toutes les autres.
fn serveurs() -> String {
    let mut out = Objet::new(3);
    out.texte("url", "/");
    out.texte(
        "description",
        "La racine de l'API, sur l'écoute que `--listen-http` déclare.",
    );
    format!("[\n    {}\n  ]", out.fermer())
}

/// Le bloc `paths` : une entrée par ressource du catalogue.
fn chemins() -> String {
    let mut out = Objet::new(2);
    for entree in CATALOGUE {
        out.brut(entree.gabarit, &chemin(entree));
    }
    out.fermer()
}

/// Ce qu'un chemin porte : son résumé, ses paramètres, ses opérations.
fn chemin(entree: &Entree) -> String {
    let mut out = Objet::new(3);
    out.texte("description", entree.resume);
    if let Some(parametres) = parametres_de_chemin(entree.gabarit) {
        out.brut("parameters", &parametres);
    }
    for method in VERBES {
        // **`OPTIONS` EST DÉCRITE, DEPUIS QU'ELLE EST SERVIE.** `allowed` ne la
        // liste pas — ce n'est pas un droit sur la ressource, c'est le moyen de
        // demander lesquels le sont (§9.3.7) —, et la session la répond
        // désormais par un 204 portant son `Allow`.
        //
        // Elle avait été décrite AVANT de l'être, sur la foi d'un commentaire,
        // puis retirée quand une requête a montré un 501. Elle ne revient ici
        // que parce qu'une requête montre maintenant un 204.
        if entree.exemplaire.allowed().contains(&method) || matches!(method, Method::Options) {
            out.brut(verbe(method), &operation(entree, method));
        }
    }
    out.fermer()
}

/// Les paramètres de chemin, LUS SUR LE GABARIT.
///
/// Rien n'est déclaré à côté : ce qui est entre accolades est un paramètre, et un
/// gabarit qui en gagnerait un le déclarerait du même coup.
fn parametres_de_chemin(gabarit: &str) -> Option<String> {
    let noms: Vec<&str> = gabarit
        .split('{')
        .skip(1)
        .filter_map(|apres| apres.split('}').next())
        .collect();
    if noms.is_empty() {
        return None;
    }
    let mut pieces = Vec::new();
    for nom in noms {
        let mut out = Objet::new(5);
        out.texte("name", nom);
        out.texte("in", "path");
        out.brut("required", "true");
        out.texte("description", decrire_le_parametre(nom));
        out.brut("schema", &schema_de_parametre(nom));
        pieces.push(format!("      {}", out.fermer()));
    }
    Some(format!("[\n{}\n    ]", pieces.join(",\n")))
}

/// Le schéma d'un paramètre de chemin.
///
/// **C'EST LE ROUTAGE QUI DÉCIDE DU TYPE, PAS CE MODULE** : `uid` et `n` sont les
/// deux segments que `resolve` passe par sa lecture d'entier, qui refuse un zéro
/// de tête et toute autre écriture.
fn schema_de_parametre(nom: &str) -> String {
    let mut out = Objet::new(6);
    match nom {
        "uid" | "n" => {
            out.texte("type", "integer");
            out.brut("minimum", "1");
        }
        _ => {
            out.texte("type", "string");
            out.brut("minLength", "1");
            out.brut("maxLength", &ams_api::SEGMENT_OCTETS_MAX.to_string());
        }
    }
    out.fermer()
}

/// Ce que ce paramètre désigne.
const fn decrire_le_parametre(nom: &str) -> &'static str {
    match nom.as_bytes() {
        b"boite" => "Le nom de la boîte, tel qu'IMAP le nomme.",
        b"uid" => {
            "L'identifiant unique du message dans cette boîte (§2.3.1.1 de RFC 9051) : au moins 1, sans zéro de tête."
        }
        b"partie" => "Le chemin de la partie MIME, numéroté comme §6.4.5 de RFC 9051.",
        b"id" => "L'identifiant de l'objet désigné.",
        b"n" => "Le rang de la pièce jointe dans le brouillon.",
        b"compte" => "L'identifiant du compte.",
        b"delegue" => "Le compte à qui l'accès est accordé.",
        b"source" => "La source bannie, telle que `/v1/bans` la rend.",
        _ => "",
    }
}

/// Les paramètres de requête que cette ressource accepte, **SONDÉS**.
///
/// # ON NE RECOPIE PAS LA RÈGLE, ON LA QUESTIONNE
///
/// `Resource::requete_permise` est la seule autorité sur ce qu'un chemin accepte
/// — c'est elle que le serveur interroge pour refuser un paramètre de trop. La
/// redire ici en ferait une seconde table, qui divergerait au premier
/// changement.
///
/// # ET ON LA QUESTIONNE EN DEUX TEMPS
///
/// Un paramètre essayé SEUL ne suffit pas : sur le journal des changements,
/// `since` est exigé, donc `limit` essayé seul est refusé — alors qu'il est bel
/// et bien accepté, à côté de `since`. Une sonde naïve l'aurait tu.
///
/// On cherche donc d'abord ce qui est EXIGÉ — ce sans quoi une requête vide est
/// refusée —, puis on essaie chaque autre paramètre EN PLUS de cette base.
fn parametres_acceptes(entree: &Entree, method: Method) -> Vec<(&'static str, bool)> {
    let ressource = entree.exemplaire;

    // Le premier temps : ce qui est exigé.
    let vide_passe = ressource.requete_permise(method, &Query::default());
    let mut base = Query::default();
    let mut exiges: Vec<&'static str> = Vec::new();
    if !vide_passe {
        for nom in NOMS_DE_REQUETE {
            let essai = poser(&Query::default(), nom);
            if ressource.requete_permise(method, &essai) {
                base = essai;
                exiges.push(nom);
            }
        }
    }

    // Le second temps : ce qui s'ajoute à cette base.
    let mut out: Vec<(&'static str, bool)> = exiges.iter().map(|nom| (*nom, true)).collect();
    for nom in NOMS_DE_REQUETE {
        if exiges.contains(&nom) {
            continue;
        }
        let essai = poser(&base, nom);
        if ressource.requete_permise(method, &essai) {
            out.push((nom, false));
        }
    }
    out
}

/// Les noms que `ams_api::parse_query` connaît, dans l'ordre où le document
/// les écrit.
///
/// `parse_query` refuse tout nom qu'elle ne connaît pas : cette liste est donc
/// exhaustive par construction, et un essai confronte chacun à la lecture.
const NOMS_DE_REQUETE: [&str; 6] = [
    "since",
    "before",
    "limit",
    "uidValidity",
    "flags",
    "received",
];

/// La même requête, ce paramètre en plus.
fn poser(requete: &Query, nom: &str) -> Query {
    let mut out = *requete;
    match nom {
        "since" => out.since = Some(1),
        "before" => out.before = Some(1),
        "limit" => out.limit = Some(1),
        "uidValidity" => out.uid_validity = Some(1),
        "flags" => out.flags = Some(ams_proto_imap::Flags::SEEN),
        "received" => out.received = Some(1),
        _ => {}
    }
    out
}

/// Les paramètres de requête d'une opération.
///
/// **PAR OPÉRATION, ET NON PAR CHEMIN** : `requete_permise` dépend du verbe —
/// la liste des messages prend `before` en `GET` et `flags` en `POST` —, et les
/// déclarer au niveau du chemin laisserait croire que chaque verbe les prend.
/// `OPTIONS` n'en prend aucun.
fn parametres_de_l_operation(entree: &Entree, method: Method) -> Option<String> {
    if matches!(method, Method::Options) {
        return None;
    }
    let acceptes = parametres_acceptes(entree, method);
    if acceptes.is_empty() {
        return None;
    }
    let pieces: Vec<String> = acceptes
        .iter()
        .map(|(nom, exige)| match exige {
            // **UN PARAMÈTRE EXIGÉ S'ÉCRIT EN ENTIER** : un `$ref` remplace tout
            // l'objet dans OpenAPI 3.1, et le composant partagé le déclare
            // facultatif. Le référencer ici tairait qu'il ne l'est pas.
            true => format!("        {}", parametre_exige(nom)),
            false => format!(
                "        {{\n          \"$ref\": \"#/components/parameters/{nom}\"\n        }}"
            ),
        })
        .collect();
    Some(format!("[\n{}\n      ]", pieces.join(",\n")))
}

/// Un paramètre de requête exigé, écrit en entier.
fn parametre_exige(nom: &str) -> String {
    let mut schema = Objet::new(6);
    schema.texte("type", "integer");
    schema.brut("minimum", minimum_de_la_requete(nom));
    let mut out = Objet::new(5);
    out.texte("name", nom);
    out.texte("in", "query");
    out.brut("required", "true");
    out.texte(
        "description",
        &format!("EXIGÉ ici. {}", decrire_la_requete(nom)),
    );
    out.brut("schema", &schema.fermer());
    out.fermer()
}

/// Une opération : une méthode sur une ressource.
fn operation(entree: &Entree, method: Method) -> String {
    let mut out = Objet::new(4);
    out.texte("summary", entree.resume);
    out.texte("operationId", &identifiant(entree.gabarit, method));
    out.brut(
        "tags",
        &format!("[\n        \"{}\"\n      ]", etiquette(entree)),
    );
    let mut description = exigence(entree, method);
    if let Some(regle) = regle_de_l_operation(entree.exemplaire, method) {
        description.push(' ');
        description.push_str(regle);
    }
    out.texte("description", &description);
    if let Some(parametres) = parametres_de_l_operation(entree, method) {
        out.brut("parameters", &parametres);
    }
    if let Some(corps) = corps_de_requete(entree.exemplaire, method) {
        out.brut("requestBody", &corps);
    }
    // Une liste vide remplace la `security` du document (§4.8.5 d'OpenAPI) :
    // sans elle, un explorateur exigerait un jeton pour aller en chercher un.
    if entree.exemplaire.scope(method).is_none() {
        out.brut("security", "[]");
    }
    out.brut("responses", &reponses(entree.exemplaire, method));
    out.fermer()
}

/// Ce qu'une opération exige de l'état de la ressource, quand ce n'est pas
/// le jeton qui le dit.
const fn regle_de_l_operation(resource: Resource<'_>, method: Method) -> Option<&'static str> {
    match (resource, method) {
        (Resource::Message { .. }, Method::Delete) => Some(
            "N'efface que ce qui porte déjà `\\Deleted`, comme `UID EXPUNGE` : le client pose la marque par un `PATCH`, puis efface. Sans la marque, l'effacement est refusé par 409 (`/problems/not-marked-deleted`) et RIEN n'est touché.",
        ),
        _ => None,
    }
}

/// Le corps de requête des actions sur les messages (0.2.90).
///
/// # LE TYPE SE LIT SUR LA RESSOURCE, LE SENS S'ÉCRIT ICI
///
/// Le type de média vient de `Resource::body_media`, celui-là même que la
/// session exige : le document ne peut pas annoncer un autre type que celui que
/// le serveur demande. Ce que le
/// corps veut dire, en revanche, vit dans le gestionnaire et non dans une
/// table : il est écrit ici, pour ces quatre opérations seulement, et un essai
/// du serveur confronte chacun à ce qu'il lit.
fn corps_de_requete(resource: Resource<'_>, method: Method) -> Option<String> {
    let (description, schema) = match (resource, method) {
        (Resource::Message { .. }, Method::Patch) => (
            "Les drapeaux à poser et à ôter, sous leurs noms d'IMAP. Au moins un des deux ; un même drapeau des deux côtés est refusé par 400, même s'il n'est qu'un parmi d'autres. Ni un JSON Patch (RFC 6902) ni un JSON Merge Patch (RFC 7396) : leurs types de média sont refusés.",
            SCHEMA_DES_DRAPEAUX,
        ),
        (Resource::Copy { .. } | Resource::Move { .. }, Method::Post) => (
            "La boîte de destination, du même compte, et jusqu'à 256 UID distincts de la boîte source. La réponse rend chaque nouvel UID, les absents dans `missing` et, pour un déplacement, les originaux copiés mais restés dans la source dans `notRemoved` (vide quand tout est parti).",
            SCHEMA_DU_TRANSFERT,
        ),
        (Resource::Messages { .. }, Method::Post) => (
            "Le message entier (RFC 5322), pièces jointes comprises, au plus 1 Mio. Ses drapeaux et sa date d'arrivée se donnent par `flags` et `received`.",
            "",
        ),
        _ => return None,
    };
    let mut forme = Objet::new(9);
    match schema.is_empty() {
        true => {
            forme.texte("type", "string");
            forme.texte("format", "binary");
        }
        false => forme.texte("$ref", &format!("#/components/schemas/{schema}")),
    }
    let mut media = Objet::new(8);
    media.brut("schema", &forme.fermer());
    let mut contenu = Objet::new(7);
    contenu.brut(resource.body_media(), &media.fermer());
    let mut out = Objet::new(6);
    out.texte("description", description);
    out.brut("required", "true");
    out.brut("content", &contenu.fermer());
    Some(out.fermer())
}

/// Le nom du schéma du corps d'un `PATCH` de message.
const SCHEMA_DES_DRAPEAUX: &str = "ModificationDeDrapeaux";

/// Le nom du schéma du corps d'une copie ou d'un déplacement.
const SCHEMA_DU_TRANSFERT: &str = "Transfert";

/// `operationId`, déduit du gabarit et du verbe.
///
/// **IL NE FIGURE DANS AUCUNE TABLE** : le déduire interdit qu'il diverge du
/// chemin qu'il nomme, et les générateurs de clients en ont besoin pour nommer
/// leurs fonctions.
fn identifiant(gabarit: &str, method: Method) -> String {
    let mut out = String::from(verbe(method));
    // **FAUX AU DÉPART, ET C'EST LE POINT** : le gabarit commence par `/`, et le
    // tenir pour « déjà séparé » collait le verbe à la version — `getv1_…` au
    // lieu de `get_v1_…`. Un essai l'a dit.
    let mut separe = false;
    for caractere in gabarit.chars() {
        match caractere {
            '/' | '{' | '}' | '-' | '.' => {
                if !separe {
                    out.push('_');
                    separe = true;
                }
            }
            autre => {
                out.push(autre);
                separe = false;
            }
        }
    }
    String::from(out.trim_end_matches('_'))
}

/// L'étiquette qui groupe cette ressource, tirée de son domaine de portée.
///
/// **ELLE SUIT LA PORTÉE, ET NON UNE CLASSIFICATION DE PLUS** : deux ressources
/// groupées ensemble sont deux ressources qu'un même jeton ouvre, et c'est le
/// groupement qu'un client cherche.
fn etiquette(entree: &Entree) -> &'static str {
    let Some(scope) = entree.exemplaire.scope(Method::Get) else {
        return "portes d'entrée";
    };
    for area in ams_api::Area::TOUS {
        if scope.allows(area, ams_api::Rights::Read) {
            return area.name();
        }
    }
    "soi-même"
}

/// Ce que cette opération exige, en une phrase.
fn exigence(entree: &Entree, method: Method) -> String {
    let Some(scope) = entree.exemplaire.scope(method) else {
        return String::from(
            "N'EXIGE AUCUN JETON : c'est une porte d'entrée. Ce qui autorise est dans le corps.",
        );
    };
    for area in ams_api::Area::TOUS {
        for (rights, suffixe) in [
            (ams_api::Rights::Write, ":write"),
            (ams_api::Rights::Read, ":read"),
        ] {
            if scope.allows(area, rights) {
                return format!(
                    "Exige un jeton dont la portée ouvre `{}{suffixe}`.",
                    area.name()
                );
            }
        }
    }
    String::from("Exige un jeton valide, sans portée particulière.")
}

/// Les réponses : le succès par plage, les refus par référence.
fn reponses(resource: Resource<'_>, method: Method) -> String {
    let mut out = Objet::new(5);
    match method {
        Method::Options => {
            let mut succes = Objet::new(6);
            succes.texte(
                "description",
                "Les méthodes servies, dans l'en-tête `Allow` (§9.3.7 de RFC 9110). Aucun corps.",
            );
            succes.brut("headers", &entete_allow(7, Some(resource)));
            out.brut("204", &succes.fermer());
        }
        _ => match ams_api::succes(resource, method) {
            Some(publie) => {
                for (code, sens) in publie.codes {
                    out.brut(&code.to_string(), &succes_publie(publie, *code, sens));
                }
            }
            None => {
                let mut succes = Objet::new(6);
                succes.texte(
                    "description",
                    "Succès. Le code exact et le schéma du corps ne sont pas encore décrits — voir la description du document.",
                );
                out.brut("2XX", &succes.fermer());
            }
        },
    }
    // `416` n'est répondu que par ce qui sert des octets par portées.
    let portees = matches!(
        resource,
        Resource::MessageRaw { .. } | Resource::MessagePart { .. }
    );
    for code in REFUS {
        if code == "416" && !portees {
            continue;
        }
        out.brut(
            code,
            "{\n          \"$ref\": \"#/components/responses/Probleme\"\n        }",
        );
    }
    out.brut(
        "default",
        "{\n          \"$ref\": \"#/components/responses/Probleme\"\n        }",
    );
    out.fermer()
}

/// Un succès que `ams_api::succes` publie : son sens, son média et son schéma.
fn succes_publie(publie: ams_api::Succes, code: u16, sens: &str) -> String {
    let mut schema = Objet::new(9);
    match publie.schema {
        Some(nom) => schema.texte("$ref", &format!("#/components/schemas/{nom}")),
        None => {
            schema.texte("type", "string");
            schema.texte("format", "binary");
        }
    }
    let mut media = Objet::new(8);
    media.brut("schema", &schema.fermer());
    let mut contenu = Objet::new(7);
    contenu.brut(publie.media, &media.fermer());
    let mut out = Objet::new(6);
    out.texte("description", sens);
    if code == 206 {
        let mut valeur = Objet::new(9);
        valeur.texte("type", "string");
        let mut entete = Objet::new(8);
        entete.texte(
            "description",
            "`bytes <premier>-<dernier>/<taille entière>` (§14.4 de RFC 9110).",
        );
        entete.brut("schema", &valeur.fermer());
        let mut entetes = Objet::new(7);
        entetes.brut("Content-Range", &entete.fermer());
        out.brut("headers", &entetes.fermer());
    }
    out.brut("content", &contenu.fermer());
    out.fermer()
}

/// L'en-tête `Allow`, que la réponse à `OPTIONS` et le `405` portent tous deux.
///
/// **AVEC SA VALEUR EXACTE QUAND ON LA CONNAÎT** : elle se lit sur
/// `Resource::allow`, celle-là même que la session écrit. Un client n'a donc pas
/// à essayer pour savoir.
fn entete_allow(niveau: usize, resource: Option<Resource<'_>>) -> String {
    let mut schema = Objet::new(niveau.saturating_add(2));
    schema.texte("type", "string");
    if let Some(resource) = resource {
        let mut place = [0_u8; ams_api::ALLOW_OCTETS_MAX];
        let valeur = resource.allow(&mut place);
        if let Ok(texte) = core::str::from_utf8(valeur) {
            schema.texte("const", texte);
        }
    }
    let mut allow = Objet::new(niveau.saturating_add(1));
    allow.texte("description", "Les méthodes que cette ressource sert.");
    allow.brut("schema", &schema.fermer());
    let mut out = Objet::new(niveau);
    out.brut("Allow", &allow.fermer());
    out.fermer()
}

/// Le verbe, tel qu'OpenAPI le nomme : en minuscules.
const fn verbe(method: Method) -> &'static str {
    match method {
        Method::Get => "get",
        Method::Head => "head",
        Method::Post => "post",
        Method::Put => "put",
        Method::Delete => "delete",
        Method::Patch => "patch",
        Method::Options => "options",
    }
}

/// Le bloc `components`.
fn composants() -> String {
    let mut out = Objet::new(2);
    out.brut("securitySchemes", &schemas_de_securite());
    out.brut("parameters", &parametres_de_requete());
    out.brut("schemas", &schemas());
    out.brut("responses", &reponses_communes());
    out.fermer()
}

/// Le schéma d'authentification : un jeton porteur, et rien d'autre.
fn schemas_de_securite() -> String {
    let mut bearer = Objet::new(4);
    bearer.texte("type", "http");
    bearer.texte("scheme", "bearer");
    bearer.texte(
        "description",
        concat!(
            "Le jeton que `POST /v1/tokens` ou `POST /v1/sessions` rend, dans ",
            "`Authorization: Bearer …`. Un refus porte `WWW-Authenticate: Bearer`. ",
            "Le jeton est scellé par le serveur et porte sa propre portée : ce que la ",
            "description d'une opération nomme est ce que le jeton doit ouvrir."
        ),
    );
    let mut out = Objet::new(3);
    out.brut("bearerAuth", &bearer.fermer());
    out.fermer()
}

/// Ce paramètre est-il référencé par au moins une opération ?
///
/// Déduit du catalogue, comme le reste : un paramètre accepté SANS être exigé est
/// référencé ; exigé, il est écrit en entier là où il l'est.
fn reference_quelque_part(nom: &str) -> bool {
    CATALOGUE.iter().any(|entree| {
        VERBES.iter().any(|method| {
            entree.exemplaire.allowed().contains(method)
                && parametres_acceptes(entree, *method)
                    .iter()
                    .any(|(candidat, exige)| *candidat == nom && !exige)
        })
    })
}

/// Ce que ce paramètre de requête demande.
///
/// **D'UN SEUL ENDROIT** : le composant partagé et le paramètre exigé écrit en
/// entier y puisent tous deux, et une phrase corrigée se corrige une fois.
const fn decrire_la_requete(nom: &str) -> &'static str {
    match nom.as_bytes() {
        b"since" => {
            "Les changements postérieurs à ce point du journal : le `highestModseq` d'une boîte, ou le `modseq` d'un delta. Un point que le journal ne sert pas — trop ancien, venu d'ailleurs, ou 0, puisqu'aucun journal ne part de zéro — rend 410 : le client relit la boîte, puis reprend depuis son nouveau `highestModseq`."
        }
        b"before" => {
            "Les messages d'UID strictement inférieur : le curseur pour remonter dans le temps."
        }
        b"limit" => "Combien au plus. Zéro est refusé : ne rien demander n'est pas une requête.",
        b"uidValidity" => {
            "L'`uidValidity` sous laquelle le client a lu les UID qu'il désigne. Si la boîte ne l'a plus — supprimée puis recréée sous le même nom —, l'action est refusée par 409 (`/problems/uid-validity-changed`) et RIEN n'est touché : le client relit la boîte. Absent, l'action se fait sans cette garde."
        }
        b"flags" => {
            "Les drapeaux du message déposé, sous leurs noms d'IMAP, séparés par des virgules. La barre oblique inverse s'écrit `%5C`, et seulement ainsi : `flags=%5CSeen,%5CDraft,$Junk`. Un nom inconnu, répété, ou une liste vide est refusé par 400. Absent, le message est déposé sans drapeau."
        }
        b"received" => {
            "La date d'arrivée du message déposé (l'`INTERNALDATE` d'IMAP), en secondes depuis l'époque, au plus 253402300799 (31.12.9999). Absente, c'est l'heure du dépôt."
        }
        _ => "",
    }
}

/// La plus petite valeur que `ams_api::parse_query` admet pour ce paramètre.
///
/// **`since` ADMET ZÉRO**, et le document disait « minimum 1 » : la lecture
/// l'accepte, et c'est le journal qui juge — aucun journal ne part de zéro (son
/// point de départ est une heure en millisecondes), donc `since=0` rend `410`
/// et le client relit la boîte. `limit=0` est refusé par la lecture ;
/// `before=0` ne désigne aucun UID.
const fn minimum_de_la_requete(nom: &str) -> &'static str {
    match nom.as_bytes() {
        b"since" | b"received" => "0",
        _ => "1",
    }
}

/// Les trois paramètres de requête, et il n'y en a pas d'autres.
///
/// `ams_api::parse_query` refuse tout nom qu'elle ne connaît pas : cette liste
/// est donc exhaustive par construction, et non par relecture.
fn parametres_de_requete() -> String {
    let mut out = Objet::new(3);
    for (nom, format_) in [
        ("since", "int64"),
        ("before", "int32"),
        ("limit", "int32"),
        ("uidValidity", "int32"),
        ("flags", ""),
        ("received", "int64"),
    ] {
        // **ON NE DÉCLARE QUE CE QUI EST RÉFÉRENCÉ** : un paramètre exigé
        // s'écrit en entier dans son opération, et son composant ne servirait
        // donc à personne. OpenAPI tolère un composant orphelin ; les valideurs
        // le signalent, et ils ont raison — c'est du document mort.
        if !reference_quelque_part(nom) {
            continue;
        }
        let description = decrire_la_requete(nom);
        let mut schema = Objet::new(6);
        // **`flags` EST LE SEUL TEXTE** : une liste de noms, que sa
        // description dit ; les autres sont des entiers écrits d'une seule
        // façon.
        match format_.is_empty() {
            true => schema.texte("type", "string"),
            false => {
                schema.texte("type", "integer");
                schema.texte("format", format_);
                schema.brut("minimum", minimum_de_la_requete(nom));
                if nom == "received" {
                    schema.brut("maximum", &ams_api::RECEIVED_MAX.to_string());
                }
            }
        }
        let mut parametre = Objet::new(5);
        parametre.texte("name", nom);
        parametre.texte("in", "query");
        parametre.brut("required", "false");
        parametre.texte("description", description);
        parametre.brut("schema", &schema.fermer());
        out.brut(nom, &parametre.fermer());
    }
    out.fermer()
}

/// Le schéma du document de refus, et l'énumération de ses types.
fn schemas() -> String {
    let mut types = Objet::new(6);
    types.texte("type", "string");
    types.texte("description", "L'identifiant stable du motif de refus.");
    types.brut("enum", &liste(&kinds()));

    let mut titre = Objet::new(6);
    titre.texte("type", "string");
    titre.texte("description", "Ce que le refus dit, en une phrase.");

    let mut statut = Objet::new(6);
    statut.texte("type", "integer");
    statut.texte("description", "Le code de statut, répété dans le corps.");
    statut.brut("enum", &nombres(&statuts()));

    let mut proprietes = Objet::new(5);
    proprietes.brut("type", &types.fermer());
    proprietes.brut("title", &titre.fermer());
    proprietes.brut("status", &statut.fermer());

    let mut probleme = Objet::new(4);
    probleme.texte("type", "object");
    probleme.texte("title", "Un refus, selon RFC 9457");
    probleme.texte(
        "description",
        "Servi en `application/problem+json`. `type` identifie le motif et ne change pas ; `title` est une phrase pour un humain et peut changer.",
    );
    probleme.brut("required", &liste(&["type", "title", "status"]));
    probleme.brut("properties", &proprietes.fermer());

    let mut out = Objet::new(3);
    out.brut("Probleme", &probleme.fermer());
    for publie in ams_api::SCHEMAS {
        out.brut(publie.nom, &schema_publie(&publie));
    }
    out.brut(SCHEMA_DES_DRAPEAUX, &schema_des_drapeaux());
    out.brut(SCHEMA_DU_TRANSFERT, &schema_du_transfert());
    out.fermer()
}

/// Les dix noms de drapeaux, LUS SUR `ams-proto-imap` : c'est le vocabulaire
/// que le `PATCH` et le dépôt acceptent, et il n'y en a pas d'autre.
fn noms_des_drapeaux() -> Vec<String> {
    use ams_proto_imap::Flags;
    let tous = [
        Flags::SEEN,
        Flags::ANSWERED,
        Flags::FLAGGED,
        Flags::DELETED,
        Flags::DRAFT,
        Flags::MDN_SENT,
        Flags::FORWARDED,
        Flags::JUNK,
        Flags::NON_JUNK,
        Flags::PHISHING,
    ]
    .into_iter()
    .fold(Flags::NONE, Flags::with);
    let mut place = [0_u8; 256];
    tous.write(&mut place)
        .ok()
        .and_then(|ecrit| core::str::from_utf8(ecrit).ok())
        .map(|texte| texte.split(' ').map(String::from).collect())
        .unwrap_or_default()
}

/// Une liste de drapeaux, en JSON Schema.
fn liste_de_drapeaux(description: &str) -> String {
    let noms = noms_des_drapeaux();
    let echappes: Vec<String> = noms.iter().map(|nom| echapper(nom)).collect();
    let references: Vec<&str> = echappes.iter().map(String::as_str).collect();
    let mut elements = Objet::new(7);
    elements.texte("type", "string");
    elements.brut("enum", &liste(&references));
    let mut out = Objet::new(6);
    out.texte("description", description);
    out.texte("type", "array");
    out.brut("uniqueItems", "true");
    out.brut("items", &elements.fermer());
    out.fermer()
}

/// Le corps d'un `PATCH` de message : `{"add": […], "remove": […]}`.
fn schema_des_drapeaux() -> String {
    let mut proprietes = Objet::new(5);
    proprietes.brut("add", &liste_de_drapeaux("Les drapeaux à poser."));
    proprietes.brut("remove", &liste_de_drapeaux("Les drapeaux à ôter."));
    let mut out = Objet::new(4);
    out.texte("type", "object");
    out.texte(
        "description",
        "Au moins un des deux champs. Un drapeau présent dans les deux est refusé par 400 : la demande serait contradictoire, et aucun ordre ne la tranche.",
    );
    out.brut("minProperties", "1");
    out.brut("additionalProperties", "false");
    out.brut("properties", &proprietes.fermer());
    out.fermer()
}

/// Le corps d'une copie ou d'un déplacement : `{"to": …, "uids": […]}`.
fn schema_du_transfert() -> String {
    let mut destination = Objet::new(6);
    destination.texte("type", "string");
    destination.texte(
        "description",
        "La boîte de destination, du même compte. Elle doit exister.",
    );
    let mut element = Objet::new(7);
    element.texte("type", "integer");
    element.brut("minimum", "1");
    let mut uids = Objet::new(6);
    uids.texte("type", "array");
    uids.texte(
        "description",
        "Les UID de la boîte source, sous l'`uidValidity` que la chaîne de requête peut donner.",
    );
    uids.brut("minItems", "1");
    uids.brut("maxItems", "256");
    uids.brut("uniqueItems", "true");
    uids.brut("items", &element.fermer());
    let mut proprietes = Objet::new(5);
    proprietes.brut("to", &destination.fermer());
    proprietes.brut("uids", &uids.fermer());
    let mut out = Objet::new(4);
    out.texte("type", "object");
    out.brut("required", &liste(&["to", "uids"]));
    out.brut("additionalProperties", "false");
    out.brut("properties", &proprietes.fermer());
    out.fermer()
}

/// Un schéma de `ams_api::SCHEMAS`, en JSON Schema : **fermé**.
fn schema_publie(publie: &ams_api::Schema) -> String {
    let mut proprietes = Objet::new(5);
    let mut requis = Vec::new();
    for champ in publie.champs {
        proprietes.brut(champ.nom, &propriete(champ));
        if champ.requis {
            requis.push(champ.nom);
        }
    }
    let mut out = Objet::new(4);
    out.texte("type", "object");
    out.texte("description", publie.description);
    out.brut("required", &liste(&requis));
    out.brut("additionalProperties", "false");
    out.brut("properties", &proprietes.fermer());
    out.fermer()
}

/// Un champ, en JSON Schema.
fn propriete(champ: &ams_api::Champ) -> String {
    use ams_api::Forme;
    let reference = |nom: &str| format!("#/components/schemas/{nom}");
    let mut out = Objet::new(6);
    out.texte("description", champ.description);
    let type_de = |nom: &str| match champ.nul {
        true => format!("[\n              \"{nom}\",\n              \"null\"\n            ]"),
        false => format!("\"{nom}\""),
    };
    let mut elements = Objet::new(7);
    match champ.forme {
        Forme::Entier => {
            out.brut("type", &type_de("integer"));
            out.brut("minimum", "0");
        }
        Forme::Texte => out.brut("type", &type_de("string")),
        Forme::Booleen => out.brut("type", &type_de("boolean")),
        Forme::Schema(nom) => {
            let mut cible = Objet::new(8);
            cible.texte("$ref", &reference(nom));
            let mut variantes = vec![format!("              {}", cible.fermer())];
            if champ.nul {
                variantes.push(String::from(
                    "              {\n                \"type\": \"null\"\n              }",
                ));
            }
            out.brut(
                "anyOf",
                &format!("[\n{}\n            ]", variantes.join(",\n")),
            );
        }
        Forme::Entiers | Forme::Textes | Forme::Liste(_) => {
            out.brut("type", &type_de("array"));
            match champ.forme {
                Forme::Entiers => {
                    elements.texte("type", "integer");
                    elements.brut("minimum", "0");
                }
                Forme::Textes => elements.texte("type", "string"),
                Forme::Liste(nom) => elements.texte("$ref", &reference(nom)),
                Forme::Entier | Forme::Texte | Forme::Booleen | Forme::Schema(_) => {}
            }
            out.brut("items", &elements.fermer());
        }
    }
    out.fermer()
}

/// La réponse de refus, référencée par toutes les opérations.
fn reponses_communes() -> String {
    let mut media = Objet::new(7);
    media.brut(
        "schema",
        "{\n              \"$ref\": \"#/components/schemas/Probleme\"\n            }",
    );
    let mut contenu = Objet::new(6);
    contenu.brut(ams_api::PROBLEM_MEDIA_TYPE, &media.fermer());
    let mut probleme = Objet::new(5);
    probleme.texte(
        "description",
        "Un refus, décrit comme RFC 9457 le demande. Le code exact dépend du motif.",
    );
    probleme.brut("content", &contenu.fermer());
    probleme.brut("headers", &entete_allow(6, None));
    let mut out = Objet::new(3);
    out.brut("Probleme", &probleme.fermer());
    out.fermer()
}

/// Les types de refus, chacun une fois.
///
/// **PLUSIEURS MOTIFS PARTAGENT UN TYPE** : `Reason::kind` se replie sur le code
/// d'état quand le motif n'a pas de type propre, et un `enum` qui répéterait une
/// valeur serait refusé par les valideurs de schéma (§6.1.2 de JSON Schema).
fn kinds() -> Vec<&'static str> {
    let mut vus: Vec<&'static str> = Vec::new();
    for reason in Reason::TOUS {
        let kind = reason.kind();
        if !vus.contains(&kind) {
            vus.push(kind);
        }
    }
    vus
}

/// Les codes de refus, chacun une fois, dans l'ordre croissant.
fn statuts() -> Vec<u16> {
    let mut vus: Vec<u16> = Vec::new();
    for reason in Reason::TOUS {
        let code = reason.status().value();
        if !vus.contains(&code) {
            vus.push(code);
        }
    }
    vus.sort_unstable();
    vus
}

/// Un tableau de chaînes, indenté.
fn liste(valeurs: &[&str]) -> String {
    let pieces: Vec<String> = valeurs
        .iter()
        .map(|valeur| format!("          \"{valeur}\""))
        .collect();
    format!("[\n{}\n        ]", pieces.join(",\n"))
}

/// Un tableau de nombres, indenté.
fn nombres(valeurs: &[u16]) -> String {
    let pieces: Vec<String> = valeurs
        .iter()
        .map(|valeur| format!("          {valeur}"))
        .collect();
    format!("[\n{}\n        ]", pieces.join(",\n"))
}

/// Un objet JSON qu'on remplit champ par champ, en tenant l'indentation.
///
/// **IL N'ÉCHAPPE QUE CE QUI DOIT L'ÊTRE, ET IL LE FAIT TOUJOURS** : tout ce qui
/// entre par [`Objet::texte`] passe par [`echapper`]. Rien de ce document ne vient
/// d'un client — ce sont des constantes de ce dépôt —, mais un document JSON
/// produit par concaténation est précisément ce qu'on ne sait pas relire plus
/// tard, et un guillemet oublié casserait la barrière de CI sans dire pourquoi.
struct Objet {
    /// Les champs, déjà rendus.
    champs: Vec<String>,
    /// La profondeur, en niveaux de deux espaces.
    niveau: usize,
}

impl Objet {
    /// Un objet à la racine du document.
    fn racine() -> Self {
        Self::new(1)
    }

    /// Un objet à ce niveau d'indentation.
    fn new(niveau: usize) -> Self {
        Self {
            champs: Vec::new(),
            niveau,
        }
    }

    /// Ajoute un champ dont la valeur est une chaîne.
    fn texte(&mut self, nom: &str, valeur: &str) {
        self.brut(nom, &format!("\"{}\"", echapper(valeur)));
    }

    /// Ajoute un champ dont la valeur est déjà rendue.
    fn brut(&mut self, nom: &str, valeur: &str) {
        let marge = "  ".repeat(self.niveau);
        self.champs
            .push(format!("{marge}\"{}\": {valeur}", echapper(nom)));
    }

    /// Rend l'objet. Vide, il rend `{}`.
    fn fermer(self) -> String {
        if self.champs.is_empty() {
            return String::from("{}");
        }
        let marge = "  ".repeat(self.niveau.saturating_sub(1));
        format!("{{\n{}\n{marge}}}", self.champs.join(",\n"))
    }
}

/// Échappe ce que §7 de RFC 8259 exige d'échapper.
///
/// Rien de ce document ne vient d'un client : ce sont des constantes de ce
/// dépôt. L'échappement n'en est pas moins systématique — un document JSON
/// produit par concaténation est précisément celui qu'on ne sait pas relire plus
/// tard, et un guillemet oublié casserait la barrière de CI sans dire pourquoi.
fn echapper(valeur: &str) -> String {
    let mut out = String::with_capacity(valeur.len());
    for caractere in valeur.chars() {
        match caractere {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            autre if (autre as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", autre as u32));
            }
            autre => out.push(autre),
        }
    }
    out
}

#[cfg(test)]
mod tests;
