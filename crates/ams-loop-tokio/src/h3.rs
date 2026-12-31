// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HTTP/3 sur l'écoute QUIC : les deux pièces qui assemblent.
//!
//! # C'EST ICI, ET NULLE PART AILLEURS, QUE LES ÉTAGES SE TOUCHENT
//!
//! `ams-h3` conduit HTTP/3 sans connaître QUIC autrement que par son interface
//! [`Transport`] ; `ams-quic-tls` conduit une connexion sans savoir ce qu'un
//! octet veut dire ; `ams-session::http` décide des requêtes sans rien émettre.
//! **Aucun des trois ne connaît les deux autres**, et c'est ce module qui les
//! relie — comme `serve_http_connection` le fait déjà pour HTTP/2.
//!
//! Deux pièces, et rien de plus : un pont vers le transport, et un service qui
//! enchaîne la session et l'API.

use std::collections::HashMap;

use ams_api::{Resource, Scope};
use ams_guard::{Event as GuardEvent, Source};
use ams_h3::{Http3, Reponse, Transport};
use ams_proto_http::{Method, RequestHead, StatusCode};
use ams_proto_quic::{Directional, StreamId};
use ams_quic::RecvState;
use ams_quic_tls::Connection;
use ams_session::http::{Http, Next};

use crate::guard::SharedGuard;
use crate::http::{Admission, Api};

/// Ce qu'un tampon de travail de la session doit faire.
///
/// La session écrit là ses refus et ses jetons ; §3 de RFC 9457 borne déjà ce
/// qu'un « problem detail » raconte, et huit kibioctets couvrent largement.
const TRAVAIL_OCTETS: usize = 8 * 1024;

/// Ce qu'une réponse servie par l'API peut faire.
///
/// **IL VALAIT 64 KIO, CONTRE 256 EN HTTP/2.** Une réponse de 100 Kio était donc
/// servie sur un transport et refusée sur l'autre — la même requête, le même
/// compte, et un résultat qui dépendait du protocole que le client avait choisi.
/// C'est la quatrième divergence trouvée entre ces deux composeurs, après les
/// champs de toute réponse, ceux d'une partie de message, et le type de contenu.
///
/// **CE TAMPON EST UNIQUE POUR TOUT LE PROCESSUS** : il vit dans
/// `Http3Application`, créée une fois, et non par connexion. Le porter à 256 Kio
/// coûte donc 192 Kio au total, une fois.
const RENDU_OCTETS: usize = crate::http::RENDU_OCTETS;

// **ET LA COMPILATION L'EXIGE**, comme pour les champs et la borne d'un message :
// deux bornes de réponse qui diffèrent sont deux API, et personne ne le voit en
// lisant l'une des deux.
const _: () = assert!(RENDU_OCTETS == crate::http::RENDU_OCTETS);

/// Le pont entre HTTP/3 et une connexion QUIC.
///
/// # POURQUOI UN TYPE À NOUS PLUTÔT QU'UNE IMPLÉMENTATION DIRECTE
///
/// [`ams_h3::Transport`] appartient à `ams-h3`, [`Connection`] à
/// `ams-quic-tls` : aucun des deux n'est à nous, et la règle de l'orphelin
/// interdit de les marier ailleurs que chez l'un d'eux. **Ce n'est pas une gêne,
/// c'est le bon endroit** : l'assemblage demande une vraie connexion pour être
/// éprouvé, et sa place est donc à l'étage qui en tient une.
struct Pont<'a>(&'a mut Connection);

impl Transport for Pont<'_> {
    fn open_uni(&mut self) -> Result<StreamId, ams_h3::Error> {
        self.0
            .open_stream(Directional::Unidirectional)
            .map_err(|_| ams_h3::Error::transport())
    }

    fn open_bi(&mut self) -> Result<StreamId, ams_h3::Error> {
        // **CE PONT SERT UN SERVEUR**, et §6.1 de RFC 9114 dit qu'un serveur
        // n'ouvre jamais de flux bidirectionnel : il répond sur celui qu'on lui
        // a ouvert. Le trait porte cette méthode pour le conducteur CLIENT, et
        // le transport la refuse ici plutôt que d'ouvrir un flux dont personne
        // ne saurait quoi faire.
        Err(ams_h3::Error::transport())
    }

    fn read(&mut self, flux: StreamId, vers: &mut [u8]) -> usize {
        self.0.read(flux, vers)
    }

    fn write(&mut self, flux: StreamId, octets: &[u8]) -> Result<usize, ams_h3::Error> {
        self.0
            .write(flux, octets)
            .map_err(|_| ams_h3::Error::transport())
    }

    fn reset(&mut self, flux: StreamId, code: u64) -> Result<(), ams_h3::Error> {
        self.0
            .reset(flux, code)
            .map_err(|_| ams_h3::Error::transport())
    }

    fn finish(&mut self, flux: StreamId) -> Result<(), ams_h3::Error> {
        self.0.finish(flux).map_err(|_| ams_h3::Error::transport())
    }

    fn recv_state(&self, flux: StreamId) -> Option<RecvState> {
        self.0.recv_state(flux)
    }
}

/// Ce qui sert les requêtes HTTP/3 : la session décide, l'API sert.
///
/// C'est le même enchaînement que pour HTTP/2, et il n'y en a qu'un — une
/// seconde façon de décider ferait diverger les deux versions du protocole sur
/// des règles qui n'ont rien à voir avec le transport.
pub struct ServiceH3<'a, A: Api> {
    /// La session qui décide.
    session: &'a Http,
    /// Ce qui sert les ressources.
    api: &'a A,
    /// Le videur (C8).
    guard: &'a SharedGuard,
    /// D'où le pair parle. **Posée à chaque requête** : un service sert
    /// plusieurs connexions, et la retenir à la construction ferait compter tous
    /// les refus contre la première adresse qui a parlé.
    source: Source,
    /// Le tampon de la session.
    travail: Vec<u8>,
    /// Celui de l'échange d'identifiants.
    ///
    /// **UN SECOND, ET C'EST NÉCESSAIRE** : le premier tour emprunte `travail`
    /// tant qu'on lit ce qu'il a décidé, et `on_credentials` écrit pendant ce
    /// temps-là.
    echange: Vec<u8>,
    /// Celui de l'API.
    rendu: Vec<u8>,
    /// Combien de requêtes ont été servies.
    servies: u64,
    /// Combien ont reçu un refus (§15.5 de RFC 9110 : les codes 4xx et 5xx).
    refusees: u64,
}

impl<'a, A: Api> ServiceH3<'a, A> {
    /// Un service qui enchaîne cette session et cette API.
    ///
    /// La source du pair se pose à chaque requête par [`ServiceH3::pour`].
    pub fn new(session: &'a Http, api: &'a A, guard: &'a SharedGuard) -> Self {
        Self {
            session,
            api,
            guard,
            source: Source::V4([0, 0, 0, 0]),
            travail: vec![0_u8; TRAVAIL_OCTETS],
            echange: vec![0_u8; TRAVAIL_OCTETS],
            rendu: vec![0_u8; RENDU_OCTETS],
            servies: 0,
            refusees: 0,
        }
    }
}

impl<A: Api> ServiceH3<'_, A> {
    /// Les requêtes qui suivent viennent de cette source.
    pub const fn pour(&mut self, source: Source) {
        self.source = source;
    }
}

impl<A: Api> ams_h3::Service for ServiceH3<'_, A> {
    fn serve<'o>(
        &mut self,
        tete: &RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> Reponse<'o> {
        self.guard.observe(self.source, GuardEvent::Command);
        let maintenant = crate::http::maintenant();

        // La session décide, et ne touche à rien.
        let tour = self.session.request_when(
            self.api.accounts_open(),
            tete,
            corps,
            maintenant,
            &mut self.travail,
        );
        // Ce que la ressource dit de sa divisibilité (§14 de RFC 9110).
        let mut portee: (bool, Option<crate::http::ContentRange>) = (false, None);
        // La disposition d'une partie servie : elle ne vient que d'un `Serve`.
        let mut piece: Option<&str> = None;
        // **UNE SEULE ADMISSION PAR REQUÊTE** : elle prend un jeton au seau de
        // l'appareil.
        let admission = crate::http::admettre(self.api, tour.next(), maintenant, self.source);
        // **CE QUE LA SESSION A DÉJÀ DÉCIDÉ NE SE DEVINE PAS ICI**, et ce
        // composeur-ci avait déjà payé une liste écrite à part : la sienne ne
        // portait ni `no-store`, ni `nosniff`, ni le `www-authenticate` d'un
        // refus.
        // **ET IL NE PART QUE SI LA SESSION EST ADMISE** : avec un refus, il
        // dirait de quelle ressource ce jeton, juste, approchait.
        let permises = match admission {
            Admission::Open => tour.allow(),
            _ => &[],
        };
        crate::http::noter_le_refus_du_tour(self.guard, self.source, tete, &tour, admission);
        let (status, media, a_ecrire) = match tour.next() {
            Next::Respond => (tour.status(), tour.media(), tour.body()),
            Next::CheckCredentials { login, password } => {
                let accorde = self.api.authenticate(login, password, self.source);
                if let Err(echec) = accorde {
                    crate::http::noter_l_echec(
                        self.guard,
                        self.source,
                        Resource::Tokens,
                        echec,
                        ams_api::Appareil::AUCUN,
                    );
                }
                let accorde = accorde.ok();
                // **LE JETON ET LA SESSION PORTENT LE COMPTE**, et non ce qui a
                // été tapé : une adresse peut changer de main, un compte non.
                let compte = accorde.as_ref().map_or(login, |ouvert| ouvert.0.as_str());
                // **L'IDENTIFIANT SE TIRE UNE FOIS**, et il sert deux fois : à sceller
                // le jeton, et à inscrire la session. En tirer deux donnerait une
                // session que le jeton ne désigne pas — donc un jeton refusé au
                // premier usage.
                let identifiant = self.api.nonce();
                let suite = self.session.on_credentials(
                    accorde.is_some(),
                    compte,
                    accorde.as_ref().map_or_else(Scope::none, |ouvert| ouvert.1),
                    identifiant,
                    maintenant,
                    &mut self.echange,
                );
                if accorde.is_none() {
                    // **UN REFUS D'IDENTIFIANTS EST UNE TRAME INVALIDE** pour le
                    // videur : c'est ce qui borne une attaque par essais.
                    self.guard.observe(self.source, GuardEvent::InvalidFrame);
                } else if suite.status().class() < 4 {
                    // La même règle qu'en HTTP/2, et pour la même raison.
                    self.api.open_session(
                        compte,
                        identifiant,
                        maintenant.saturating_add(self.session.duree()),
                        maintenant,
                        None,
                        self.source,
                    );
                }
                (suite.status(), suite.media(), suite.body())
            }
            // **LA MÊME RÈGLE QU'EN HTTP/2, ET POUR LA MÊME RAISON** : deux
            // conducteurs qui n'ouvriraient pas les sessions par clef de la
            // même façon offriraient une porte par la version du protocole.
            Next::CheckDevice {
                account,
                device,
                issued_at_ms,
                challenge,
                signature,
            } => {
                let accorde = self.api.verify_device(
                    account,
                    device,
                    issued_at_ms,
                    challenge,
                    signature,
                    self.source,
                );
                if let Err(echec) = accorde {
                    crate::http::noter_l_echec(
                        self.guard,
                        self.source,
                        Resource::Sessions,
                        echec,
                        ams_api::Appareil::lire(device),
                    );
                }
                let accorde = accorde.ok();
                let identifiant = self.api.nonce();
                let suite = self.session.on_credentials(
                    accorde.is_some(),
                    account,
                    accorde.unwrap_or_else(Scope::none),
                    identifiant,
                    maintenant,
                    &mut self.echange,
                );
                if accorde.is_none() {
                    self.guard.observe(self.source, GuardEvent::InvalidFrame);
                } else if suite.status().class() < 4 {
                    self.api.open_session(
                        account,
                        identifiant,
                        maintenant.saturating_add(self.session.duree()),
                        maintenant,
                        Some(device),
                        self.source,
                    );
                }
                (suite.status(), suite.media(), suite.body())
            }
            // **LA MÊME RÈGLE QU'EN HTTP/2, ET ELLE DOIT LE RESTER.** Deux
            // conducteurs qui n'appliqueraient pas la même révocation
            // offriraient une porte par la version du protocole.
            // ── UN JETON D'ADMINISTRATION N'EST PAS UNE SESSION ────────────
            //
            // Cette API n'émet JAMAIS la portée `admin` : `authenticate` accorde
            // le courrier, la soumission et la supervision, et rien d'autre. Un
            // jeton qui la porte vient donc de `air-mail-admin token`, frappé
            // par quelqu'un qui lit le secret de scellement — la même autorité
            // que celle qui peut arrêter le service.
            //
            // **IL N'Y A AUCUNE SESSION À CONSULTER**, puisque personne n'en a
            // ouvert. Exiger qu'il y en ait une retirerait à l'exploitant
            // l'outil qu'on lui a donné, et c'est exactement ce qu'un essai a
            // attrapé avant que cela ne parte.
            //
            // **CE QUE CELA COÛTE, ET IL FAUT LE DIRE** : un jeton
            // d'administration reste IRRÉVOCABLE jusqu'à son heure. C'est
            // l'état d'avant, que cette tranche n'aggrave pas — et la raison
            // pour laquelle l'outil le frappe court par défaut.
            Next::Serve { .. } | Next::RespondTo { .. }
                if matches!(admission, Admission::Closed | Admission::Elsewhere) =>
            {
                let corps =
                    ams_api::problem(crate::http::raison_du_refus(admission), &mut self.rendu)
                        .unwrap_or_default();
                (StatusCode::UNAUTHORIZED, ams_api::PROBLEM_MEDIA_TYPE, corps)
            }
            // **LE MÊME DÉBIT QU'EN HTTP/2** : un appareil qui changerait de
            // version du protocole ne doit pas y trouver un second seau.
            Next::Serve { .. } | Next::RespondTo { .. } if admission == Admission::Throttled => {
                let corps = ams_api::problem(ams_api::Reason::TooManyRequests, &mut self.rendu)
                    .unwrap_or_default();
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    ams_api::PROBLEM_MEDIA_TYPE,
                    corps,
                )
            }
            Next::RespondTo { .. } => (tour.status(), tour.media(), tour.body()),
            // **LA MÊME RÈGLE QUE DANS L'AUTRE CONDUCTEUR** : deux
            // conducteurs qui n'enrôleraient pas pareil offriraient une porte
            // par la version du protocole.
            Next::Enrol {
                account,
                public_key,
                name,
                invitation,
                attestation,
            } => {
                let servi = self.api.enrol(
                    account,
                    public_key,
                    name,
                    invitation,
                    attestation,
                    self.source,
                    &mut self.rendu,
                );
                (servi.status, servi.media, servi.body)
            }
            Next::Serve {
                resource,
                method,
                account,
                nonce,
                body,
                query,
                owner,
                ..
            } => {
                if matches!(resource, ams_api::Resource::CurrentToken) {
                    let status = if self.api.close_session(account, nonce) {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::NOT_FOUND
                    };
                    (status, ams_api::PROBLEM_MEDIA_TYPE, &[][..])
                } else {
                    let servi = self.api.serve(
                        resource,
                        method,
                        account,
                        crate::http::Appel {
                            body,
                            query,
                            owner,
                            range: tete.field(b"range"),
                            content_range: tete.field(b"content-range"),
                            idempotency_key: tete.field(b"idempotency-key"),
                            nonce,
                            source: self.source,
                        },
                        &mut self.rendu,
                    );
                    portee = (servi.ranges, servi.range);
                    piece = servi.disposition;
                    (servi.status, servi.media, servi.body)
                }
            }
        };

        self.servies = self.servies.saturating_add(1);
        if status.class() >= 4 {
            self.refusees = self.refusees.saturating_add(1);
        }

        // **`HEAD` REND LES MÊMES CHAMPS, ET PAS DE CORPS** (§9.3.2 de
        // RFC 9110). Le rendre plus court ferait deviner la taille de ce qu'on
        // refusait de rendre ; le rendre entier serait un envoi pour rien.
        let sans_corps = matches!(tete.method(), Method::Head);
        composer(
            status,
            (media, piece),
            permises,
            portee,
            a_ecrire,
            sans_corps,
            self.session.alt_svc(),
            sortie,
        )
    }
}

// **CE QU'ON ÉCRIT TIENT DANS CE QUI EST ANNONCÉ**, et c'est dit à la
// compilation plutôt que constaté en production : `avec_champ` perd en silence
// ce qui dépasse, si bien qu'un champ de trop ne se verrait que dans une réponse
// où il manque. Deux du composeur, cinq de la session (dont le `retry-after` d'un
// `429`), deux d'une partie, deux de la portée.
const _: () = assert!(
    ams_h3::CHAMPS_MAX >= 2 + ams_session::http::COMMUNS_MAX + ams_session::http::PIECE_MAX + 2
);

/// **HTTP/2 ET HTTP/3 REÇOIVENT LE MÊME MESSAGE** : la borne d'un corps que
/// `ams-h3` retient est celle qu'un message peut faire pour la session. Si
/// elles divergeaient, un message accepté par l'une serait une « charge
/// excessive » pour l'autre — et le client ne saurait pas lequel des deux il
/// parle. La compilation échoue plutôt.
const _: () = assert!(ams_h3::CORPS_OCTETS_MAX == ams_session::http::MESSAGE_OCTETS_MAX);

/// Recopie la réponse dans le tampon de sortie, et la décrit.
///
/// # POURQUOI RECOPIER
///
/// Ce qu'on vient de décider vit dans les tampons du service, que le conducteur
/// ne voit pas. `sortie` est le seul endroit dont la durée de vie convienne à la
/// réponse qu'on rend — et l'y écrire est ce qui permet de la référencer sans
/// la tenir deux fois.
#[expect(
    clippy::too_many_arguments,
    reason = "une réponse HTTP/3 demande le code, le type, la disposition d'une \
              partie, l'`Allow`, la portée, le corps, de savoir s'il faut \
              l'écrire, l'alternative de service et le tampon où tout recopier. \
              Les regrouper masquerait ce que chacun décide, et ce composeur a \
              déjà payé une liste écrite à part."
)]
fn composer<'o>(
    status: StatusCode,
    (media, piece): (&str, Option<&str>),
    permises: &[u8],
    portee: (bool, Option<crate::http::ContentRange>),
    corps: &[u8],
    sans_corps: bool,
    alt_svc: &[u8],
    sortie: &'o mut [u8],
) -> Reponse<'o> {
    // **LE TYPE SE DÉCIDE À UN SEUL ENDROIT**, le même qu'en HTTP/2 : sans corps
    // aucun, sinon le type déclaré, sinon celui d'un document de cette API.
    // Voir [`ams_session::http::type_annonce`].
    let media = ams_session::http::type_annonce(status, media, corps);
    // §8.6 de RFC 9110 : `content-length` décrit ce que le corps AURAIT, même
    // pour une réponse à `HEAD` qui n'en porte pas.
    let annonce = corps.len();
    let combien = match sans_corps {
        true => 0,
        false => corps.len().min(sortie.len()),
    };
    sortie
        .get_mut(..combien)
        .unwrap_or_default()
        .copy_from_slice(corps.get(..combien).unwrap_or_default());

    // Les chiffres de la longueur vont derrière le corps, dans le même tampon :
    // ils doivent vivre aussi longtemps que la réponse.
    let mut chiffres = [0_u8; 20];
    let ecrits = ecrire_un_nombre(annonce, &mut chiffres);
    let apres = combien.saturating_add(ecrits);
    if apres <= sortie.len() {
        sortie
            .get_mut(combien..apres)
            .unwrap_or_default()
            .copy_from_slice(chiffres.get(..ecrits).unwrap_or_default());
    }

    // **ET LA PORTÉE DERRIÈRE LA LONGUEUR**, dans le même tampon et pour la même
    // raison : ces chiffres doivent vivre aussi longtemps que la réponse.
    let (divisible, morceau) = portee;
    let mut dit = [0_u8; crate::http::CONTENT_RANGE_MAX];
    let dits = morceau.map_or(0, |quoi| quoi.write(&mut dit));
    let apres_portee = apres.saturating_add(dits);
    if apres_portee <= sortie.len() {
        sortie
            .get_mut(apres..apres_portee)
            .unwrap_or_default()
            .copy_from_slice(dit.get(..dits).unwrap_or_default());
    }

    // **ET L'ALTERNATIVE DERRIÈRE LA PORTÉE**, pour la même raison encore : elle
    // vit dans la session, dont la durée de vie ne se prouve pas plus longue que
    // la réponse. La recopier est ce qui permet de la référencer.
    let apres_alt = apres_portee.saturating_add(alt_svc.len());
    if apres_alt <= sortie.len() {
        sortie
            .get_mut(apres_portee..apres_alt)
            .unwrap_or_default()
            .copy_from_slice(alt_svc);
    }

    // **ET LE TYPE, PUIS LA DISPOSITION D'UNE PARTIE**, derrière l'alternative :
    // ils peuvent venir du message, donc du tampon du service. Un type qui ne
    // tiendrait plus devient `application/octet-stream` — jamais un type vide,
    // ni la moitié d'un autre.
    let disposition = piece.unwrap_or_default().as_bytes();
    let apres_type = apres_alt.saturating_add(media.len());
    let apres_piece = apres_type.saturating_add(disposition.len());
    // **ET L'`Allow` DERRIÈRE LA DISPOSITION**, pour la même raison que tout ce
    // qui précède : il vit dans le tampon de la session, dont la durée de vie ne
    // se prouve pas plus longue que la réponse.
    let apres_allow = apres_piece.saturating_add(permises.len());
    let tout_tient = apres_allow <= sortie.len();
    if tout_tient {
        sortie
            .get_mut(apres_alt..apres_type)
            .unwrap_or_default()
            .copy_from_slice(media.as_bytes());
        sortie
            .get_mut(apres_type..apres_piece)
            .unwrap_or_default()
            .copy_from_slice(disposition);
        sortie
            .get_mut(apres_piece..apres_allow)
            .unwrap_or_default()
            .copy_from_slice(permises);
    }

    let (corps_rendu, reste) = sortie.split_at_mut(combien);
    let (longueur, suite) = reste.split_at_mut(ecrits.min(reste.len()));
    let (portee_dite, apres) = suite.split_at(dits.min(suite.len()));
    let (alt_dite, apres) = apres.split_at(alt_svc.len().min(apres.len()));
    let (type_dit, apres) = apres.split_at(media.len().min(apres.len()));
    let (piece_dite, apres) = apres.split_at(disposition.len().min(apres.len()));
    let allow_dit = apres.get(..permises.len()).unwrap_or_default();
    let type_dit = match tout_tient {
        true => type_dit,
        false => b"application/octet-stream",
    };
    let mut reponse = Reponse::new(status, corps_rendu).avec_champ(b"content-length", longueur);
    // **UNE RÉPONSE SANS CORPS N'ANNONCE PAS DE TYPE** : `type_annonce` l'a
    // déjà vidé.
    if !media.is_empty() {
        reponse = reponse.avec_champ(b"content-type", type_dit);
    }
    // §15.5.6 de RFC 9110 sur un `405`, §9.3.7 sur la réponse à `OPTIONS`.
    if !allow_dit.is_empty() {
        reponse = reponse.avec_champ(b"allow", allow_dit);
    }
    // **CE QUE TOUTE RÉPONSE PORTE VIENT DE LA SESSION.** Ce composeur écrivait
    // sa propre liste, et elle avait divergé : ni `no-store` (§5.2.2.5 de
    // RFC 9111), ni `nosniff`, ni le `www-authenticate` d'un refus (§3 de
    // RFC 6750). La même API, les mêmes données par compte, et deux niveaux de
    // protection selon le transport que le client avait choisi.
    for (nom, valeur) in ams_session::http::champs_de_toute_reponse(status, alt_dite)
        .into_iter()
        .flatten()
    {
        reponse = reponse.avec_champ(nom, valeur);
    }
    // UNE PARTIE DE MESSAGE EST ÉCRITE PAR UN INCONNU : les mêmes champs
    // qu'en HTTP/2, venus du même endroit. Sans la place de les dire, le
    // corps ne part pas — l'écrire sans eux serait l'exécuter chez nous.
    if piece.is_some() {
        if !tout_tient {
            return Reponse::new(StatusCode::INTERNAL_SERVER_ERROR, &[]);
        }
        for (nom, valeur) in ams_session::http::champs_d_une_piece(piece_dite) {
            reponse = reponse.avec_champ(nom, valeur);
        }
    }
    // §14.3 : l'invitation d'abord — un client qui reçoit un refus doit savoir
    // qu'une porte existe, et c'est sur le refus qu'il en a le plus besoin.
    let reponse = match divisible {
        true => reponse.avec_champ(b"accept-ranges", b"bytes"),
        false => reponse,
    };
    match morceau.is_some() {
        true => reponse.avec_champ(b"content-range", portee_dite),
        false => reponse,
    }
}

/// Écrit ce nombre en chiffres décimaux, et rend combien.
fn ecrire_un_nombre(mut valeur: usize, out: &mut [u8; 20]) -> usize {
    if valeur == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut chiffres = [0_u8; 20];
    let mut combien = 0_usize;
    while valeur > 0 {
        chiffres[combien] = b'0'.saturating_add(u8::try_from(valeur % 10).unwrap_or(0));
        valeur /= 10;
        combien = combien.saturating_add(1);
    }
    for rang in 0..combien {
        out[rang] = chiffres[combien.saturating_sub(rang).saturating_sub(1)];
    }
    combien
}

/// HTTP/3 branché sur l'écoute QUIC.
///
/// # UN CONDUCTEUR PAR CONNEXION, ET UNE SEULE APPLICATION
///
/// L'écoute ne tient qu'une application pour toutes ses connexions : c'est donc
/// à celle-ci de savoir laquelle parle. Elle les range par l'identifiant que NOUS
/// avons distribué — le seul qui ne change pas tant que la connexion vit, et le
/// seul qu'un pair ne choisit pas.
pub struct Http3Application<'a, A: Api> {
    /// Ce qui sert les requêtes.
    service: ServiceH3<'a, A>,
    /// Un conducteur par connexion vivante.
    conducteurs: HashMap<Vec<u8>, Http3>,
    /// Combien de connexions ont parlé HTTP/3.
    pub connexions: u64,
}

impl<'a, A: Api> Http3Application<'a, A> {
    /// Une application qui sert HTTP/3 avec cette session et cette API.
    pub fn new(session: &'a Http, api: &'a A, guard: &'a SharedGuard) -> Self {
        Self {
            service: ServiceH3::new(session, api, guard),
            conducteurs: HashMap::new(),
            connexions: 0,
        }
    }

    /// Combien de requêtes ont été servies, et combien refusées.
    #[must_use]
    pub const fn comptes(&self) -> (u64, u64) {
        (self.service.servies, self.service.refusees)
    }

    /// Ferme cette connexion sur une faute d'HTTP/3.
    ///
    /// §8.1 : le code applicatif dit au pair ce qu'il a fait de travers. Sans
    /// lui, il attendrait son délai d'inactivité sans savoir pourquoi.
    fn condamner(connexion: &mut Connection, faute: &ams_h3::Error) {
        // L'horloge de la pile QUIC, et non celle d'HTTP : voir `quic::maintenant`.
        connexion.close_with(faute.close_code(), crate::quic::maintenant());
    }
}

impl<A: Api> crate::quic::Application for Http3Application<'_, A> {
    fn on_established(&mut self, connexion: &mut Connection, _pair: Source) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let conducteur = self.conducteurs.entry(clef).or_default();
        self.connexions = self.connexions.saturating_add(1);
        // §6.2.1 : notre flux de contrôle et nos réglages, tout de suite — puis
        // les deux flux QPACK de §4.2 de RFC 9204.
        if let Err(faute) = conducteur.on_established(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    fn on_readable(&mut self, connexion: &mut Connection, flux: StreamId, pair: Source) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(conducteur) = self.conducteurs.get_mut(&clef) else {
            return;
        };
        // **C'EST ICI QUE LA SOURCE ENTRE**, et à chaque requête : un service
        // sert plusieurs connexions, et la poser une fois pour toutes ferait
        // compter tous les refus contre la première adresse qui a parlé.
        self.service.pour(pair);
        if let Err(faute) = conducteur.on_readable(&mut Pont(connexion), &mut self.service, flux) {
            Self::condamner(connexion, &faute);
        }
    }

    fn on_shutdown(&mut self, connexion: &mut Connection, _pair: Source) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(conducteur) = self.conducteurs.get_mut(&clef) else {
            return;
        };
        // §5.2, premier temps : l'identifiant maximal. Il dit « n'ouvre plus
        // rien » sans condamner une seule requête déjà en vol.
        if let Err(faute) = conducteur.shutdown(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    fn on_drained(&mut self, connexion: &mut Connection, _pair: Source) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(conducteur) = self.conducteurs.get_mut(&clef) else {
            return;
        };
        // §5.2, second temps : le rang qui suit la dernière requête servie. Au-delà,
        // le client sait que rien n'a été fait, et peut rejouer ailleurs.
        if let Err(faute) = conducteur.drain(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    /// §5.2 : « H3_NO_ERROR » — on s'en va, et tout s'est bien passé. Fermer avec
    /// autre chose ferait chercher au client une faute qui n'existe pas.
    fn closing_code(&self) -> u64 {
        ams_h3::NO_ERROR
    }

    fn on_closed(&mut self, connexion: &Connection, _pair: Source) {
        // Ce qu'on tenait pour cette connexion ne sert plus : les tampons de ses
        // flux, et son état HTTP/3.
        self.conducteurs.remove(connexion.local_id().as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use ams_proto_http::StatusCode;

    /// Les noms de champ que le composeur attache, dans l'ordre.
    fn noms(status: StatusCode, alt_svc: &[u8]) -> std::vec::Vec<std::string::String> {
        let mut sortie = [0_u8; 512];
        let reponse = super::composer(
            status,
            ("application/json", None),
            &[],
            (false, None),
            b"{}",
            false,
            alt_svc,
            &mut sortie,
        );
        reponse
            .fields()
            .map(|(nom, _)| std::string::String::from_utf8_lossy(nom).into_owned())
            .collect()
    }

    /// Les champs d'une réponse composée, nom et valeur.
    fn champs(
        status: StatusCode,
        media: &str,
        permises: &[u8],
        corps: &[u8],
    ) -> std::vec::Vec<(std::string::String, std::string::String)> {
        let mut sortie = [0_u8; 512];
        let reponse = super::composer(
            status,
            (media, None),
            permises,
            (false, None),
            corps,
            false,
            b"",
            &mut sortie,
        );
        reponse
            .fields()
            .map(|(nom, valeur)| {
                (
                    std::string::String::from_utf8_lossy(nom).into_owned(),
                    std::string::String::from_utf8_lossy(valeur).into_owned(),
                )
            })
            .collect()
    }

    /// **`Allow` ARRIVE JUSQU'AU FIL EN HTTP/3 AUSSI**, et sans type sur un 204.
    ///
    /// # CE QUE CET ESSAI GARDE FERMÉ
    ///
    /// Les deux composeurs de cette API n'ont pas une ligne en commun, et celui
    /// d'HTTP/3 a déjà divergé une fois : sa liste de champs ne portait ni
    /// `no-store`, ni `nosniff`, ni le `www-authenticate` d'un refus. L'`Allow`
    /// d'un `405` et celui d'`OPTIONS` passent par ici ; un essai qui ne
    /// regarderait que la session ne verrait pas qu'ils s'y perdent.
    ///
    /// Et c'est arrivé : l'essai de session passait, pendant que le fil ne
    /// portait pas l'en-tête — les conducteurs ignoraient `Turn::fields`.
    #[test]
    fn l_allow_arrive_jusqu_au_fil() {
        // La réponse à `OPTIONS` : 204, aucun corps, aucun type, un `Allow`.
        let rendus = champs(StatusCode::NO_CONTENT, "", b"GET, HEAD, OPTIONS", b"");
        assert!(
            rendus
                .iter()
                .any(|(nom, valeur)| nom == "allow" && valeur == "GET, HEAD, OPTIONS"),
            "l'`Allow` manque : {rendus:?}"
        );
        assert!(
            !rendus.iter().any(|(nom, _)| nom == "content-type"),
            "un 204 sans corps n'annonce pas de type : {rendus:?}"
        );

        // Le refus d'une méthode : 405, un document, un type, et le même `Allow`.
        let rendus = champs(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/problem+json",
            b"GET, HEAD, OPTIONS",
            b"{}",
        );
        assert!(
            rendus
                .iter()
                .any(|(nom, valeur)| nom == "allow" && valeur == "GET, HEAD, OPTIONS"),
            "un 405 doit porter son `Allow` : {rendus:?}"
        );
        assert!(
            rendus
                .iter()
                .any(|(nom, valeur)| nom == "content-type" && valeur == "application/problem+json"),
            "un refus garde son type : {rendus:?}"
        );

        // Et sans `Allow`, aucun champ `allow` n'est écrit.
        let rendus = champs(StatusCode::OK, "application/json", b"", b"{}");
        assert!(
            !rendus.iter().any(|(nom, _)| nom == "allow"),
            "un `Allow` vide ne s'écrit pas : {rendus:?}"
        );
    }

    /// **UNE PARTIE DE MESSAGE PORTE SON TYPE, SA DISPOSITION ET SA POLITIQUE** :
    /// ce corps a été écrit par un inconnu, et c'est notre origine qui le sert.
    #[test]
    fn une_partie_servie_porte_ses_protections() {
        let mut sortie = [0_u8; 512];
        let reponse = super::composer(
            StatusCode::OK,
            (
                "text/html; charset=utf-8",
                Some("attachment; filename=\"x.html\""),
            ),
            &[],
            (true, None),
            b"<p>x</p>",
            false,
            b"",
            &mut sortie,
        );
        let champs: std::vec::Vec<(std::string::String, std::string::String)> = reponse
            .fields()
            .map(|(nom, valeur)| {
                (
                    std::string::String::from_utf8_lossy(nom).into_owned(),
                    std::string::String::from_utf8_lossy(valeur).into_owned(),
                )
            })
            .collect();
        let valeur = |nom: &str| {
            champs
                .iter()
                .find(|(vu, _)| vu == nom)
                .map(|(_, valeur)| valeur.as_str())
        };
        assert_eq!(valeur("content-type"), Some("text/html; charset=utf-8"));
        assert_eq!(
            valeur("content-disposition"),
            Some("attachment; filename=\"x.html\"")
        );
        assert_eq!(
            valeur("content-security-policy"),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(reponse.body(), b"<p>x</p>");
    }

    /// **LE TYPE SUIT LE CORPS EN HTTP/3 AUSSI** (décision du 2026-12-24).
    ///
    /// Ce composeur testait le type DÉCLARÉ : chaque `204` de l'application,
    /// déclaré `application/problem+json` faute de mieux, partait avec un type
    /// sur une réponse vide ; et un corps sans type déclaré — celui du défi —
    /// partait sans. La règle vit dans `ams_session::http::type_annonce`, la
    /// même pour les deux transports.
    #[test]
    fn le_type_suit_le_corps() {
        let type_de = |status, media, corps| {
            champs(status, media, b"", corps)
                .into_iter()
                .find(|(nom, _)| nom == "content-type")
                .map(|(_, valeur)| valeur)
        };
        assert_eq!(
            type_de(StatusCode::NO_CONTENT, "application/problem+json", b""),
            None,
            "un 204 n'annonce pas de type, quoi qu'on ait déclaré"
        );
        assert_eq!(
            type_de(StatusCode::CREATED, "", b"{}").as_deref(),
            Some("application/json"),
            "un document sans type déclaré est un JSON de cette API"
        );
        assert_eq!(
            type_de(StatusCode::BAD_REQUEST, "", b"{}").as_deref(),
            Some("application/problem+json"),
            "une faute sans type déclaré est un document de faute"
        );
    }

    /// **SANS LA PLACE DE DIRE SES PROTECTIONS, UNE PARTIE NE PART PAS** ; une
    /// réponse ordinaire garde son corps, sous un type qui ne ment pas.
    #[test]
    fn sans_place_une_partie_ne_part_pas() {
        let corps = [b'x'; 40];
        let mut sortie = [0_u8; 48];
        let reponse = super::composer(
            StatusCode::OK,
            ("text/html", Some("attachment")),
            &[],
            (false, None),
            &corps,
            false,
            b"",
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(reponse.body().is_empty());
        let mut sortie = [0_u8; 48];
        let reponse = super::composer(
            StatusCode::OK,
            ("application/un-type-bien-trop-long-pour-tenir", None),
            &[],
            (false, None),
            &corps,
            false,
            b"",
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert!(
            reponse.fields().any(
                |(nom, valeur)| nom == b"content-type" && valeur == b"application/octet-stream"
            )
        );
    }

    /// **HTTP/3 REND LES MÊMES PROTECTIONS QU'HTTP/2**, et c'est le défaut que
    /// cette tranche corrige.
    ///
    /// Ce composeur écrivait sa propre liste de champs, et elle avait divergé :
    /// ni `no-store` (§5.2.2.5 de RFC 9111), ni `nosniff`. La même API, les mêmes
    /// données par compte, et deux niveaux de protection selon le transport que
    /// le client avait choisi. Personne ne l'aurait vu en lisant l'un des deux
    /// composeurs : chacun paraissait complet.
    #[test]
    fn une_reponse_http3_porte_ce_que_toute_reponse_porte() {
        let vus = noms(StatusCode::OK, &[]);
        for exige in [
            "content-type",
            "content-length",
            "cache-control",
            "x-content-type-options",
        ] {
            assert!(
                vus.iter().any(|nom| nom == exige),
                "{exige} manque : {vus:?}"
            );
        }
    }

    /// **UN REFUS DIT COMMENT S'AUTHENTIFIER** (§3 de RFC 6750), en HTTP/3 aussi.
    ///
    /// Sans ce champ, un client honnête qui reçoit un 401 ne peut que deviner —
    /// et il le recevait sur ce transport-là seulement.
    #[test]
    fn un_refus_http3_dit_comment_s_authentifier() {
        let vus = noms(StatusCode::UNAUTHORIZED, &[]);
        assert!(vus.iter().any(|nom| nom == "www-authenticate"), "{vus:?}");
        // Et pas ailleurs : l'écrire sur un 200 inviterait à s'authentifier là
        // où ce n'est pas la question.
        let vus = noms(StatusCode::OK, &[]);
        assert!(!vus.iter().any(|nom| nom == "www-authenticate"), "{vus:?}");
    }

    /// **L'ALTERNATIVE NE S'ANNONCE QUE SI ELLE EXISTE.**
    ///
    /// Un client déjà en HTTP/3 la reçoit aussi, et c'est voulu : `ma` rafraîchit
    /// ce qu'il a retenu, sans quoi son entrée périmerait et il repasserait en
    /// TCP à la connexion suivante.
    #[test]
    fn l_alternative_ne_s_annonce_que_si_elle_existe() {
        let vus = noms(StatusCode::OK, &[]);
        assert!(!vus.iter().any(|nom| nom == "alt-svc"), "{vus:?}");
        let vus = noms(StatusCode::OK, b"h3=\":443\"; ma=86400");
        assert!(vus.iter().any(|nom| nom == "alt-svc"), "{vus:?}");
    }

    /// **AUCUN CHAMP N'EST PERDU EN SILENCE.**
    ///
    /// `Reponse::avec_champ` jette ce qui dépasse de `CHAMPS_MAX`, et un champ
    /// jeté ne se verrait que dans la réponse où il manque. La plus chargée est
    /// un refus sur une ressource divisible, alors qu'HTTP/3 est annoncé.
    #[test]
    fn la_reponse_la_plus_chargee_tient_entiere() {
        let mut sortie = [0_u8; 512];
        let portee = (
            true,
            Some(crate::http::ContentRange {
                part: Some((0, 1)),
                complete: 2,
            }),
        );
        let reponse = super::composer(
            StatusCode::UNAUTHORIZED,
            ("application/json", None),
            &[],
            portee,
            b"{}",
            false,
            b"h3=\":65535\"; ma=86400",
            &mut sortie,
        );
        assert_eq!(reponse.fields().count(), 8, "un champ a été perdu");
    }
}
