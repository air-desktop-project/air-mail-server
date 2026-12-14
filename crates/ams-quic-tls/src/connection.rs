// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Une connexion QUIC, **sans entrée-sortie** (C1).
//!
//! # CE MODULE EST L'ASSEMBLAGE, ET RIEN QUE L'ASSEMBLAGE
//!
//! Toutes les pièces existaient : `ams-proto-quic` lit et écrit les trames,
//! `ams-quic-crypto` protège les paquets, `ams-quic` en fait la disposition,
//! trie les datagrammes et détecte les pertes, [`crate::Server`] conduit la
//! poignée de main. **Aucune ne savait ce qu'il fallait faire ensuite.**
//!
//! Ce qui se décide ici, et nulle part ailleurs :
//!
//! 1. **quelles trames vont dans quel paquet**, et à quel niveau de chiffrement ;
//! 2. **combien on a le droit d'émettre** — §8.1 borne à trois fois ce qu'on a
//!    reçu tant que l'adresse n'est pas validée, et §7 de RFC 9002 à la fenêtre
//!    de congestion ;
//! 3. **quand se réveiller** : le plus proche de quatre délais — inactivité,
//!    acquittement dû, perte à constater, sondage.
//!
//! # LA PORTÉE EST LA POIGNÉE DE MAIN, ET C'EST ÉCRIT
//!
//! `CRYPTO`, `ACK`, `PADDING`, `PING`, `HANDSHAKE_DONE` et `CONNECTION_CLOSE`.
//! **Pas de flux** : une connexion établie ne sait pas encore porter de requête,
//! et HTTP/3 viendra ensuite. Une trame qu'on ne sait pas encore traiter est
//! ignorée plutôt que refusée — la refuser fermerait des connexions qu'on saura
//! servir demain, et §12.4 ne condamne que ce qu'on ne sait pas LIRE.
//!
//! # LES DATAGRAMMES SE DONNENT EN ÉCRITURE, ET C'EST VOULU
//!
//! Le déchiffrement se fait en place (§5.3 de RFC 9001). Recopier chaque
//! datagramme pour préserver l'original coûterait une allocation par paquet
//! reçu, sur un port ouvert au monde entier.

use core::cmp::min;
use std::sync::Arc;

use ams_proto_quic::{
    Congestion, ConnectionId, DEFAULT_ACK_DELAY_EXPONENT, Directional, Frame, Initiator, LongKind,
    MAX_DATAGRAM_SIZE, Received, Rtt, Sender, Space, StreamId, TransportError, TransportParameters,
    decode_ack_delay,
};
use ams_quic::State;
use ams_quic::{
    FLUX_MAX, FLUX_PAR_FAMILLE_MAX, INITIAL_DATAGRAM_OCTETS_MIN, Incoming, Level, PacketKind, Plan,
    Sent, Streams, open_packet, payload_capacity, seal_packet,
};
use ams_quic_crypto::{Keys, Role, Secret};
use rustls::ServerConfig;
use rustls::quic::KeyChange;

use crate::{Clefs, Error, Poignee, Reason};

/// Combien d'espaces de numérotation une connexion tient (§12.3).
const ESPACES: usize = 3;

/// La limite d'intégrité des clés `Initial` (§6.6 de RFC 9001).
///
/// §5.2 les fixe en AES-128-GCM, quelle que soit la suite que la poignée de main
/// négociera : tant qu'on n'a pas d'autres clés, c'est la limite qui vaut.
const LIMITE_D_INTEGRITE_INITIALE: u64 = ams_quic_crypto::Suite::Aes128Gcm.integrity_limit();

/// Ce qu'on annonce par flux, en octets (§18.2).
///
/// # POURQUOI SEIZE KIBIOCTETS, ET NON TRENTE-DEUX
///
/// C'est la fenêtre que l'appelant doit tenir POUR CHAQUE FLUX VIVANT, et elle
/// domine tout le reste du coût d'un flux — l'état, lui, tient en trois
/// kibioctets. Avec les trente-deux flux qu'une connexion tient, seize
/// kibioctets font un demi-mébioctet par connexion : c'est ce qu'un pair peut
/// nous faire retenir sans rien lire, et il faut pouvoir le multiplier par le
/// nombre de connexions qu'on accepte.
pub const FLUX_OCTETS: u64 = 16 * 1_024;

/// Le même nombre, dans le type que compte un tampon. L'assertion échoue à la
/// compilation s'ils divergent.
const FLUX_FENETRE: usize = 16 * 1_024;

const _: () = assert!(FLUX_OCTETS == FLUX_FENETRE as u64);

/// Et ce qu'on annonce pour toute la connexion.
///
/// Quatre fois la fenêtre d'un flux, et non leur somme : §4.1 est justement là
/// pour que le total ne soit pas le produit. Un pair qui ouvre trente-deux flux
/// n'obtient pas trente-deux fenêtres, mais quatre.
pub const CONNEXION_OCTETS: u64 = 4 * FLUX_OCTETS;

/// Ce qu'on garde en attente d'émission sur un flux.
///
/// **C'EST NOTRE PROPRE BORNE** (C3) : l'application écrit, et ces octets
/// attendent qu'un paquet les emporte. Sans borne, une application pressée
/// remplirait la mémoire du serveur plus vite que le réseau ne la vide.
pub const SORTIE_OCTETS_MAX: usize = 64 * 1_024;

/// L'en-tête d'une trame `STREAM` au pire (§19.8) : le type, puis trois entiers
/// de §16 à huit octets — numéro, décalage, longueur.
const ENTETE_STREAM_MAX: usize = 25;

/// Le délai d'inactivité par DÉFAUT, en microsecondes.
///
/// # C'EST UNE DÉFENSE, ET ELLE SE RÈGLE (C8)
///
/// Une connexion qu'on garde ouverte est de la mémoire qu'on prête, et elle
/// occupe une des places que `--max-connections` compte. §10.1 fait prendre le
/// plus petit des deux délais annoncés, donc un pair COOPÉRATIF ne peut que
/// raccourcir celui-ci ; un attaquant, lui, annonce ce qu'il veut, et c'est
/// alors notre valeur qui plafonne.
///
/// **ELLE ÉTAIT UNE CONSTANTE QUI SE DISAIT « UN RÉGLAGE ».** Une constante ne
/// se règle pas : l'appeler ainsi laissait croire qu'un exploitant pouvait
/// l'abaisser sous une attaque qui garde des places sans rien dire. Elle arrive
/// désormais par [`Connection::accept`], et celle-ci n'a qu'UNE porte — une
/// variante qui aurait gardé le défaut aurait laissé l'oubli se reproduire.
///
/// Trente secondes restent ce qu'on annonce quand la configuration ne dit rien.
pub const INACTIVITE_US: u64 = 30_000_000;

/// Le délai maximal qu'on s'accorde avant d'acquitter (§13.2.1), en
/// millisecondes.
pub const ACQUITTEMENT_MAX_MS: u64 = 25;

/// Le même, en microsecondes.
const ACQUITTEMENT_MAX_US: u64 = ACQUITTEMENT_MAX_MS.saturating_mul(1_000);

/// Les trois espaces de numérotation, dans l'ordre de leurs rangs.
const TOUS_LES_ESPACES: [Space; ESPACES] = [Space::Initial, Space::Handshake, Space::Application];

/// Le plus de doublements que le délai de sondage s'autorise.
///
/// # UN ÉCART ASSUMÉ À RFC 9002
///
/// §6.2.1 demande de DOUBLER le délai à chaque sondage sans réponse, sans
/// borne. **CE PLAFOND S'EN ÉCARTE** (contre-revue de sécurité du 2026-12-14,
/// M-A) : au-delà de dix doublements — mille vingt-quatre fois le délai de
/// base —, le délai ne croît plus. Ce qui le justifie : depuis M-A, c'est
/// l'inactivité (§10.1 de RFC 9000), et non le recul, qui borne la vie d'une
/// connexion dont le pair s'est tu. Le recul n'a plus à la borner, et un
/// compte sans plafond ne servait qu'à faire grandir des délais que
/// l'inactivité coupe de toute façon.
///
/// **IL N'EST PAS VRAI QUE LE PLAFOND NE SERVE JAMAIS** : en réseau local, le
/// délai de base de l'espace applicatif vaut environ 26 ms, et dix doublements
/// font environ 26,6 s — moins que les 30 s d'inactivité par défaut. Le
/// plafond est donc atteint, et c'est pourquoi l'échéance d'un sondage part du
/// dernier sondage échu (voir `echeance_du_sondage`) : sans cela, une échéance
/// passée ne bougeait plus au plafond, et `deadline()` rendait `maintenant`
/// sans fin (revue de la troisième passe, point 1).
const SONDAGES_MAX: u32 = 10;

/// Le délai d'acquittement que le sondage de cet espace attend en plus (annexe
/// A.8 de RFC 9002, `GetPtoTimeAndSpace`).
///
/// **ZÉRO EN `Initial` ET EN `Handshake`** (revue de sécurité du 2026-12-14,
/// m6) : §13.2.1 de RFC 9000 y fait acquitter sans délai, et l'annexe A.8
/// n'ajoute `max_ack_delay` qu'à l'espace `Application`. Le compter partout
/// retardait d'autant chaque sondage de la poignée de main.
const fn delai_d_acquittement_du_pto(espace: Space) -> u64 {
    match espace {
        Space::Initial | Space::Handshake => 0,
        Space::Application => ACQUITTEMENT_MAX_US,
    }
}

/// Ce qu'une trame `CRYPTO` occupe au pire avant ses octets (§19.6).
///
/// Un type sur un octet, puis un décalage et une longueur — deux entiers de §16,
/// huit octets chacun au pire.
const ENTETE_CRYPTO_MAX: usize = 17;

/// Ce qu'on retient d'un paquet émis, pour savoir quoi renvoyer s'il se perd.
///
/// # ON NE RETIENT QUE LE FLUX `CRYPTO`
///
/// C'est le seul contenu retransmissible de cette portée : un `ACK` perdu ne se
/// renvoie pas — il se refait, plus à jour (§13.2.1) —, et un `PADDING` n'a rien
/// à dire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Enveloppe {
    /// Le numéro du paquet.
    numero: u64,
    /// Ce qu'il portait du flux `CRYPTO` : décalage et longueur.
    crypto: Option<(u64, u64)>,
    /// Et ce qu'il emportait d'un flux : le numéro, le décalage, la longueur.
    ///
    /// **UN PAQUET N'EN PORTE QU'UN SEUL ICI.** En porter plusieurs demanderait
    /// une liste par paquet, pour économiser des en-têtes sur un échange que le
    /// contrôle de congestion borne déjà. Le jour où cela comptera, c'est ce
    /// champ qui deviendra une liste, et rien d'autre.
    flux: Option<(StreamId, u64, u64)>,
    /// Le flux dont il portait l'annulation (§19.4).
    ///
    /// **UN `RESET_STREAM` NE SE REFAIT PAS, IL SE REDIT.** Contrairement aux
    /// octets d'un flux, qu'on retransmet en reculant un curseur, celui-ci porte
    /// une taille finale qui ne changera plus : perdu, il repart identique
    /// (§13.3 de RFC 9000).
    annulation: Option<StreamId>,
}

/// Une annulation de flux qu'on doit dire au pair (§19.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Annulation {
    /// Ce que l'application en dit — un code de §8.1 de RFC 9114, chez nous.
    code: u64,
    /// Où le flux s'arrête, définitivement.
    taille_finale: u64,
    /// Est-elle partie, et attend-elle son acquittement ?
    ///
    /// **ELLE NE S'EFFACE QU'À L'ACQUITTEMENT**, et non à l'émission : un paquet
    /// perdu la remettrait sinon en silence, et le pair garderait un flux ouvert
    /// que nous croirions clos.
    emise: bool,
}

/// Ce qu'on a à émettre en `CRYPTO`, pour un niveau.
///
/// # LA RETRANSMISSION SE FAIT EN RECULANT, ET C'EST SUFFISANT
///
/// Quand un paquet se perd, on ramène le curseur d'émission au décalage qu'il
/// portait : tout ce qui suit repartira. **C'est parfois plus que nécessaire** —
/// des octets déjà reçus repartent —, et c'est sans conséquence : le pair les
/// reconnaît comme des doublons (§7.5 de RFC 9000), et une poignée de main tient
/// dans quelques kibioctets.
///
/// Tenir la liste exacte des trous demanderait un ensemble d'intervalles de
/// plus, pour économiser des octets sur un échange qui n'a lieu qu'une fois par
/// connexion.
#[derive(Debug, Default)]
struct Sortie {
    /// Tout ce que TLS a produit à ce niveau, dans l'ordre.
    octets: Vec<u8>,
    /// Jusqu'où l'on a émis.
    emis: u64,
    /// Jusqu'où le pair a acquitté, de façon contiguë.
    acquitte: u64,
}

impl Sortie {
    /// Ce qui reste à émettre, et à quel décalage il commence.
    fn en_attente(&self) -> (u64, &[u8]) {
        let depuis = usize::try_from(self.emis).unwrap_or(usize::MAX);
        (self.emis, self.octets.get(depuis..).unwrap_or_default())
    }

    /// Ces octets viennent de partir.
    fn on_sent(&mut self, longueur: u64) {
        self.emis = self.emis.saturating_add(longueur);
    }

    /// Le pair a acquitté ce morceau.
    ///
    /// **SEUL LE PRÉFIXE CONTIGU AVANCE.** Un acquittement qui arrive dans le
    /// désordre ne crédite rien : c'est plus prudent que juste, et la seule
    /// conséquence est de renvoyer un peu trop si une perte suit.
    fn on_acked(&mut self, decalage: u64, longueur: u64) {
        if decalage <= self.acquitte {
            self.acquitte = self.acquitte.max(decalage.saturating_add(longueur));
        }
    }

    /// Ce morceau s'est perdu : on repart de là.
    fn on_lost(&mut self, decalage: u64) {
        self.emis = self.emis.min(decalage);
    }
}

/// Cette trame a-t-elle le droit d'arriver à ce niveau (§12.4) ?
///
/// # LE TABLEAU DE §12.4, RÉDUIT À CE QU'ON ACCEPTE
///
/// Cinq trames vont partout : `PADDING`, `PING`, `ACK`, `CRYPTO` et
/// `CONNECTION_CLOSE`. **Tout le reste demande le niveau applicatif** — et
/// puisqu'on refuse le `0-RTT` (§8.3 de RFC 9001), « applicatif » veut dire
/// `1-RTT` et rien d'autre.
///
/// `HANDSHAKE_DONE` est à part : §19.20 en fait une faute pour un SERVEUR qui le
/// reçoit, quel que soit le niveau. C'est le client qui l'apprend, jamais lui.
const fn permise(trame: &Frame<'_>, niveau: Level) -> bool {
    match trame {
        Frame::Padding { .. }
        | Frame::Ping
        | Frame::Ack(_)
        | Frame::Crypto { .. }
        | Frame::ConnectionClose { .. } => true,
        // §19.20 : « A server MUST treat receipt of a HANDSHAKE_DONE frame as a
        // connection error of type PROTOCOL_VIOLATION. »
        //
        // **UN CLIENT, LUI, L'ATTEND** — c'est ce qui confirme sa poignée de
        // main (§4.1.2). Le refus par NIVEAU reste le même des deux côtés : elle
        // ne voyage qu'en `1-RTT`. C'est le rôle qui décide ensuite, et
        // `une_trame` s'en charge : mêler les deux ici ferait dépendre une règle
        // de cadrage d'une propriété de la connexion.
        Frame::HandshakeDone => matches!(niveau, Level::OneRtt),
        _ => matches!(niveau, Level::OneRtt),
    }
}

/// Une connexion QUIC, d'un côté ou de l'autre.
pub struct Connection {
    /// De quel côté on est.
    ///
    /// # CE QUE LE RÔLE CHANGE, ET CE QU'IL NE CHANGE PAS
    ///
    /// **Il ne change presque rien**, et c'est le constat de cette tranche : la
    /// protection des paquets, la détection de perte, le contrôle de congestion,
    /// les flux et le cadrage sont les mêmes des deux côtés. Cinq endroits en
    /// dépendent, et ils sont tous nommés :
    ///
    /// 1. les clés initiales, dérivées dans un sens ou dans l'autre (§5.2) ;
    /// 2. le `Sender` avec lequel on lit les paramètres du pair (§8.2) ;
    /// 3. l'`Initiator` avec lequel on numérote les flux (§2.1) ;
    /// 4. §4.1.2 : le serveur confirme en terminant, le client en recevant
    ///    `HANDSHAKE_DONE` — et c'est le serveur qui l'ÉMET ;
    /// 5. §7.2 : le client apprend l'identifiant du serveur dans son premier
    ///    paquet, alors que le serveur a lu celui du client d'emblée.
    role: Role,
    /// L'état de connexion : amplification, oisiveté, fermeture.
    etat: ams_quic::Connection,
    /// La poignée de main TLS, et ses trois flux `CRYPTO` en réception.
    poignee: Poignee,
    /// Ce qu'on a à émettre en `CRYPTO`, par espace.
    sortie: [Sortie; ESPACES],
    /// Ce qui est parti et attend un acquittement, par espace.
    emis: [Sent; ESPACES],
    /// Combien de paquets reçus ne se sont pas authentifiés, sur toute la vie
    /// de la connexion et sous toutes les clés (§6.6 de RFC 9001).
    echecs_d_authentification: u64,
    /// Ce qui est arrivé, par espace.
    recus: [Received; ESPACES],
    /// Ce qu'on a retenu de chaque paquet émis, par espace.
    enveloppes: [Vec<Enveloppe>; ESPACES],
    /// Les clés de la poignée de main, par espace et par sens.
    ///
    /// **CELLES DE L'ESPACE `Initial` SONT AILLEURS** : elles ne viennent pas de
    /// `rustls`, et leur donner la même place laisserait croire qu'elles ont la
    /// même origine.
    chiffrement: [Option<Clefs>; ESPACES],
    dechiffrement: [Option<Clefs>; ESPACES],
    /// Les clés `Initial`, dérivées de l'identifiant que le client a choisi.
    initiales_emission: Option<Keys>,
    initiales_reception: Option<Keys>,
    /// Le trajet et la congestion.
    rtt: Rtt,
    congestion: Congestion,
    /// L'identifiant qu'on a choisi, et celui du pair.
    local: ConnectionId,
    distant: ConnectionId,
    /// Le prochain numéro de paquet, par espace.
    prochain: [u64; ESPACES],
    /// Combien de sondages ont été tentés sans réponse (§6.2.1 de RFC 9002).
    sondages: u32,
    /// Faut-il sonder au prochain envoi ?
    sonder: bool,
    /// Le sondage dû est-il celui de l'espace `Initial` d'un serveur ?
    ///
    /// # IL NE SE SATISFAIT QUE D'UN `Initial`
    ///
    /// §6.2.4 de RFC 9002 : le sondage part dans l'espace dont le délai a
    /// échu. Un `PING` en `Handshake` n'acquitte rien de ce qu'attend l'espace
    /// `Initial` — le `ServerHello` que le client n'a peut-être jamais reçu.
    /// **LA VERSION PRÉCÉDENTE S'EN CONTENTAIT** (revue de sécurité du
    /// 2026-12-14, m5) : sous 1200 octets de budget, l'`Initial` ne pouvait pas
    /// solliciter, un `PING` partait en `Handshake` et le sondage se disait
    /// fait. Désormais rien ne part à sa place, et le sondage reste dû jusqu'à
    /// ce qu'un `Initial` qui sollicite le porte.
    ///
    /// Le client n'est pas concerné : il n'a pas de borne d'amplification, et
    /// son sondage part dans tous les espaces dont il tient les clés, accolés
    /// et bourrés (`sondage_anti_interblocage`).
    ///
    /// **INVARIANT : VRAI SEULEMENT SI `sonder` L'EST.** Il est posé avec lui
    /// (`on_timeout`) et retombe avec lui (`emettre`) ; jeter l'espace
    /// `Initial` ne fait que l'effacer.
    sondage_initial: bool,
    /// Le pair a-t-il validé NOTRE adresse (§8.1 de RFC 9000) ?
    ///
    /// # CE N'EST PAS `etat.address_validated()`, QUI DIT L'INVERSE
    ///
    /// Celui-là dit si NOUS avons validé l'adresse du pair — c'est ce qui borne
    /// un serveur à trois fois ce qu'il a reçu. Celui-ci dit si le PAIR a
    /// validé la nôtre (`PeerCompletedAddressValidation`, annexe A.6 de RFC
    /// 9002) : tant que ce n'est pas le cas, le serveur est peut-être muré à sa
    /// borne d'amplification, et c'est au client de rompre le silence (§6.2.2.1).
    ///
    /// Vrai d'emblée pour un serveur — un client n'a pas de borne. Pour un
    /// client, vrai au premier `ACK` reçu en `Handshake`, ou à la confirmation.
    adresse_validee_par_le_pair: bool,
    /// L'instant d'où part le sondage anti-interblocage du client (§6.2.2.1 de
    /// RFC 9002).
    ///
    /// # POURQUOI UN INSTANT RETENU, ET NON `maintenant`
    ///
    /// L'annexe A.8 arme ce sondage à « `now() + duration` », au moment où le
    /// délai est réarmé — à l'envoi d'un paquet qui sollicite, à l'arrivée d'un
    /// `ACK`, à l'échéance d'un sondage. `deadline` recalcule tout à chaque
    /// appel : y lire `maintenant` repousserait l'échéance à chaque réveil, et
    /// elle n'arriverait jamais.
    ancre_du_sondage: u64,
    /// L'instant du dernier sondage échu : l'échéance du suivant n'en part pas
    /// plus tôt (voir `echeance_du_sondage`).
    dernier_sondage_echu: u64,
    /// Faut-il MAINTENIR la connexion au prochain envoi ?
    ///
    /// # DEUX MOTIFS D'ÉMETTRE UN `PING`, ET ILS NE SE CONFONDENT PAS
    ///
    /// Le sondage de §6.2.4 de RFC 9002 dit « je n'ai rien entendu, je vérifie
    /// que tu es là » : il DÉPASSE la fenêtre de congestion, parce qu'il sert à
    /// la débloquer. Le maintien de §10.1.2 de RFC 9000 dit « il n'y a rien à se
    /// dire, mais je tiens le chemin ouvert » : il n'a aucune raison de dépasser
    /// quoi que ce soit, et une connexion inactive a de toute façon toute sa
    /// fenêtre.
    ///
    /// Les fondre aurait fait payer au maintien le prix du sondage — un délai de
    /// retransmission doublé à chaque tour (`sondages`), donc une cadence qui
    /// s'allonge alors qu'elle doit rester fixe. Ils partagent en revanche le
    /// droit de passer devant la fenêtre de congestion, pour la même raison :
    /// sans lui, un pair muet interdirait le paquet qui le réveillerait.
    maintenir: bool,
    /// Le dernier `poll_transmit` a-t-il dû taire un acquittement dû ?
    ///
    /// # SANS LUI, `deadline` RÉVEILLE SANS FIN POUR RIEN
    ///
    /// L'échéance d'un acquittement ne s'efface qu'en l'émettant. Quand on ne
    /// le peut pas — budget de §8.1 trop court pour un paquet, état `Draining`
    /// où l'on n'émet plus rien —, elle reste passée, `deadline` rend
    /// `maintenant` à chaque appel, et la boucle de l'appelant tourne à vide.
    /// La revue de sécurité du 2026-12-13 en a compté 200 000 réveils sans
    /// émission.
    ///
    /// **C'EST UN CONSTAT, ET NON UNE PRÉDICTION** : rien ne refait ici le
    /// calcul de ce que `poll_transmit` aurait pu poser. Il dit seulement que
    /// la dernière tentative a échoué. Seul un datagramme reçu change ce qui
    /// bornait — il rouvre le budget de §8.1, il acquitte ce qui était en vol —,
    /// et c'est donc lui qui l'efface (`on_datagram`).
    acquittement_tu: bool,
    /// Faut-il dire au client que la poignée de main est confirmée (§19.20) ?
    a_confirmer: bool,
    /// A-t-on déjà pris acte de la fin de la poignée de main ?
    ///
    /// # POURQUOI UN DRAPEAU À SOI, ET NON UN AUTRE DÉTOURNÉ
    ///
    /// La première version se servait de « l'adresse est-elle validée ? » comme
    /// verrou. Or §8.1 la valide **dès le premier paquet `Handshake` reçu** —
    /// c'est-à-dire AVANT que la poignée de main soit terminée. Le verrou était
    /// donc déjà fermé quand on en avait besoin, et rien de ce qu'il gardait ne
    /// se faisait : ni la vérification de l'ALPN, ni la lecture des paramètres
    /// du pair, ni le `HANDSHAKE_DONE`.
    ///
    /// **Un drapeau emprunté à une autre question finit toujours par répondre à
    /// celle-là.**
    confirmee: bool,
    /// Le code de fermeture à annoncer, s'il y en a un (§10.2).
    fermeture: Option<u64>,
    /// Faut-il le (re)dire maintenant ?
    ///
    /// # LE PREMIER PART TOUT DE SUITE, LES SUIVANTS SUR ARRIVÉE
    ///
    /// §10.2 : « An endpoint sends a CONNECTION_CLOSE frame […] to terminate the
    /// connection immediately. » §10.2.1 : et ensuite, « an endpoint SHOULD limit
    /// the rate at which it generates packets in the closing state ».
    ///
    /// Les deux règles ne se confondent pas : la première ne compte rien, la
    /// seconde compte les paquets REÇUS. Piloter la première avec le compteur de
    /// la seconde ferait qu'une fermeture ne partirait jamais si le pair se tait.
    a_dire: bool,
    /// L'identifiant de destination qu'un CLIENT a choisi pour son premier
    /// paquet — `None` côté serveur.
    ///
    /// **IL EXISTE POUR ÊTRE VÉRIFIÉ** (§7.3) : le serveur doit annoncer cette
    /// valeur exacte dans ses paramètres de transport, et c'est ce qui prouve
    /// qu'un intermédiaire n'a pas réécrit le premier paquet. La garder sans la
    /// vérifier serait pire que de ne pas la garder.
    origine_choisie: Option<ConnectionId>,
    /// A-t-on déjà appris l'identifiant que le pair a choisi pour lui ?
    ///
    /// §7.2 : le client remplace celui qu'il avait inventé par celui que le
    /// serveur annonce dans son premier paquet, **et une seule fois** — « a
    /// client MUST NOT change the value it sends […] in response to subsequent
    /// packets ». Sans ce drapeau, un tiers hors chemin détournerait la
    /// connexion en injectant un paquet à lui.
    distant_appris: bool,
    /// Les paramètres que le pair a annoncés (§8.2 de RFC 9001).
    siens: Option<TransportParameters>,
    /// Ce que nous avons annoncé — gardé pour bâtir les flux quand les siens
    /// arrivent (§4.1, §4.6).
    notres: TransportParameters,
    /// Les flux, une fois la poignée de main aboutie.
    ///
    /// **PAS AVANT** : §4.1 et §4.6 se règlent sur des paramètres qu'on n'a le
    /// droit de croire qu'une fois TLS les ayant authentifiés (§7.4). Les bâtir
    /// plus tôt les réglerait sur des limites inventées.
    flux: Option<Streams>,
    /// Les fenêtres de réassemblage, une par rang de table.
    ///
    /// Elles ne s'allouent qu'au premier octet reçu sur un flux : un pair qui
    /// ouvre trente-deux flux sans rien y écrire ne doit pas nous faire réserver
    /// un demi-mébioctet.
    fenetres: Vec<Vec<u8>>,
    /// Ce qui attend d'être émis sur chaque flux, une par rang de table.
    sorties: Vec<Sortie>,
    /// Le `FIN` que l'application a demandé et qu'on n'a pas encore émis.
    fins: Vec<bool>,
    /// L'annulation en attente de chaque flux, s'il y en a une (§19.4).
    annulations: Vec<Option<Annulation>>,
    /// Le prochain rang par lequel commencer le tour d'émission.
    ///
    /// **SANS LUI, LE PREMIER FLUX AFFAMERAIT TOUS LES AUTRES** : à chaque
    /// paquet on repartirait du rang zéro, et un flux qui a toujours de quoi
    /// dire ne laisserait jamais la place.
    tour: usize,
    /// L'exposant qui décode le délai d'un `ACK` (§18.2).
    ///
    /// # POURQUOI UNE VALEUR, ET NON UNE QUESTION POSÉE À CHAQUE FOIS
    ///
    /// Il vaut le défaut de §18.2 jusqu'à ce que les paramètres du pair soient
    /// AUTHENTIFIÉS, puis le sien. Le relire dans une option à chaque `ACK`
    /// ferait une branche de plus, et cette branche-là ne dit rien que ce champ
    /// ne dise déjà : **croire un exposant avant de l'avoir vérifié fausserait
    /// la mesure du trajet**, et c'est le moment du changement qui l'empêche.
    exposant: u32,
}

impl Connection {
    /// Accueille un client neuf.
    ///
    /// `incoming` est ce que [`Incoming::read`] a lu du premier datagramme,
    /// `local` l'identifiant qu'on veut que le pair emploie désormais, et
    /// `distant` celui qu'il a annoncé comme source.
    ///
    /// # LES CLÉS `Initial` VIENNENT DE L'IDENTIFIANT QUE LE CLIENT A CHOISI
    ///
    /// §5.2 de RFC 9001 : elles se dérivent de l'identifiant de destination du
    /// premier paquet, en clair. **Tout le monde peut les fabriquer** — c'est ce
    /// qui rend l'espace `Initial` non authentifié, et pourquoi §14.1 y impose un
    /// plancher de taille.
    ///
    /// # Errors
    ///
    /// [`Reason::NoQuicSuite`] si le fournisseur ne sait pas chiffrer un paquet
    /// QUIC ; [`Reason::TlsSansAlerte`] si les clés ou les paramètres ne se
    /// fabriquent pas.
    /// Monte une connexion CLIENTE vers ce serveur.
    ///
    /// `nom` est le nom exigé du certificat. `local` est l'identifiant que nous
    /// choisissons pour nous ; `origine` est celui que nous mettons en
    /// DESTINATION du premier paquet.
    ///
    /// # `origine` DOIT ÊTRE IMPRÉVISIBLE, ET CETTE CRATE N'EN SAIT RIEN
    ///
    /// §7.2 : le client choisit un identifiant de destination d'au moins huit
    /// octets, et §5.2 en dérive les clés `Initial`. **Un identifiant devinable
    /// rendrait ces clés-là devinables** — elles ne protègent rien d'autre que
    /// contre un tiers hors chemin, mais c'est exactement ce contre quoi elles
    /// existent.
    ///
    /// L'aléa vient donc de l'appelant, comme partout dans cette crate : elle ne
    /// fait aucune entrée-sortie, et le tirage en est une.
    ///
    /// # CE QU'ELLE NE SAIT PAS FAIRE, ET QU'IL FAUT SAVOIR
    ///
    /// **Ni `Retry`, ni négociation de version.** `ams_quic::routing` les jette
    /// (§17.2.5, §6), et un serveur qui en enverrait ferait échouer la connexion
    /// plutôt que de la faire reprendre. Notre serveur n'en émet aucun — il ne
    /// valide pas d'adresse par jeton et ne sert qu'une version. **Contre un
    /// autre serveur, c'est une limite**, et elle est nommée ici plutôt que
    /// découverte.
    ///
    /// # Errors
    ///
    /// [`Reason::NoQuicSuite`] si le fournisseur ne sait pas chiffrer QUIC,
    /// [`Reason::TlsSansAlerte`] pour tout autre refus de `rustls`.
    pub fn connect(
        config: Arc<rustls::ClientConfig>,
        nom: rustls::pki_types::ServerName<'static>,
        local: ConnectionId,
        origine: ConnectionId,
        inactivite_us: u64,
        maintenant: u64,
    ) -> Result<Self, Error> {
        let mut annonce = TransportParameters::DEFAULT;
        annonce.max_idle_timeout_ms = inactivite_us.saturating_div(1_000);
        annonce.max_ack_delay_ms = ACQUITTEMENT_MAX_MS;
        annonce.initial_source_connection_id = Some(local);
        annonce.initial_max_data = CONNEXION_OCTETS;
        annonce.initial_max_stream_data_bidi_local = FLUX_OCTETS;
        annonce.initial_max_stream_data_bidi_remote = FLUX_OCTETS;
        annonce.initial_max_stream_data_uni = FLUX_OCTETS;
        annonce.initial_max_streams_bidi = FLUX_PAR_FAMILLE_MAX;
        annonce.initial_max_streams_uni = FLUX_PAR_FAMILLE_MAX;
        // **PAS D'`original_destination_connection_id` ICI**, et c'est §7.3 :
        // ce champ est la preuve que le SERVEUR a vu le premier paquet. Un
        // client qui l'annoncerait affirmerait quelque chose dont il n'est pas
        // l'autorité — et le serveur le refuserait.

        let mut ecrits = vec![0_u8; 256];
        let taille = annonce
            .write(Sender::Client, &mut ecrits)
            .expect("nos propres paramètres tiennent dans ce tampon");
        ecrits.truncate(taille);

        let clefs = |role| {
            Secret::initial(origine.as_bytes(), role)
                .and_then(|secret| secret.keys())
                .expect("§17.2 borne l'identifiant, et §5.2 dérive de lui")
        };
        let mut connexion = Self {
            role: Role::Client,
            etat: ams_quic::Connection::new(Role::Client, inactivite_us, 0, maintenant),
            poignee: Poignee::client(config, ecrits, nom)?,
            sortie: Default::default(),
            emis: [Sent::new(); ESPACES],
            echecs_d_authentification: 0,
            recus: [Received::new(); ESPACES],
            enveloppes: Default::default(),
            chiffrement: [None, None, None],
            dechiffrement: [None, None, None],
            // **LES DEUX SENS SONT INVERSÉS**, et c'est tout ce que §5.2 demande
            // de plus : on chiffre en client, on déchiffre en serveur.
            initiales_emission: Some(clefs(Role::Client)),
            initiales_reception: Some(clefs(Role::Server)),
            rtt: Rtt::new(),
            congestion: Congestion::new(),
            local,
            // **CE N'EST PAS ENCORE L'IDENTIFIANT DU SERVEUR** : c'est celui
            // qu'on a inventé pour le joindre. Son premier paquet portera le
            // sien, et `sur_l_identifiant_du_serveur` prendra le relais (§7.2).
            distant: origine,
            // **CE QU'ON A ENVOYÉ, POUR POUVOIR LE VÉRIFIER** — voir §7.3 dans
            // `confirmer_si_complete`.
            origine_choisie: Some(origine),
            distant_appris: false,
            prochain: [0; ESPACES],
            sondages: 0,
            sonder: false,
            sondage_initial: false,
            adresse_validee_par_le_pair: false,
            ancre_du_sondage: maintenant,
            dernier_sondage_echu: 0,
            maintenir: false,
            acquittement_tu: false,
            a_confirmer: false,
            confirmee: false,
            fermeture: None,
            a_dire: false,
            siens: None,
            notres: annonce,
            flux: None,
            fenetres: Vec::new(),
            sorties: Vec::new(),
            fins: Vec::new(),
            annulations: Vec::new(),
            tour: 0,
            exposant: DEFAULT_ACK_DELAY_EXPONENT,
        };

        // ── LE CLIENT PARLE LE PREMIER, ET RIEN D'AUTRE NE LE FERAIT ────────
        //
        // `poll_transmit` dit en toutes lettres que la poignée n'avance plus à
        // l'émission : « l'état de TLS ne change qu'à l'arrivée de données ».
        // **C'est vrai d'un serveur, qui ne parle jamais le premier.** Un client
        // a son `ClientHello` avant tout datagramme, et personne ne viendrait le
        // lui demander.
        //
        // On le compose donc ICI, une fois : la connexion rendue a déjà son
        // premier vol en attente, et le premier `poll_transmit` l'émet.
        //
        // **`expect` ET NON `?`** : ce vol-là ne peut pas échouer. `next_flight`
        // ne rend une faute que sur ce qu'on lui a DONNÉ à lire, et rien n'a
        // encore été lu ; `confirmer_si_complete` ne fait rien tant que la
        // poignée n'est pas terminée. Un `?` ouvrirait une branche qu'aucun
        // essai ne pourrait atteindre — c'est l'idiome d'`accept`, deux lignes
        // plus haut, et pour la même raison.
        connexion
            .avancer_la_poignee()
            .expect("le premier vol d'un client ne lit rien, et ne peut pas échouer");
        Ok(connexion)
    }

    /// Accueille un client neuf.
    ///
    /// `incoming` est ce que [`Incoming::read`] a lu du premier datagramme,
    /// `local` l'identifiant qu'on veut que le pair emploie désormais, et
    /// `distant` celui qu'il a annoncé comme source.
    ///
    /// # LES CLÉS `Initial` VIENNENT DE L'IDENTIFIANT QUE LE CLIENT A CHOISI
    ///
    /// §5.2 de RFC 9001 : elles se dérivent de l'identifiant de destination du
    /// premier paquet, en clair. **Tout le monde peut les fabriquer** — c'est ce
    /// qui rend l'espace `Initial` non authentifié, et pourquoi §14.1 y impose un
    /// plancher de taille.
    ///
    /// # Errors
    ///
    /// [`Reason::NoQuicSuite`] si le fournisseur ne sait pas chiffrer un paquet
    /// QUIC ; [`Reason::TlsSansAlerte`] si les clés ou les paramètres ne se
    /// fabriquent pas.
    pub fn accept(
        config: Arc<ServerConfig>,
        incoming: &Incoming,
        local: ConnectionId,
        distant: ConnectionId,
        inactivite_us: u64,
        maintenant: u64,
    ) -> Result<Self, Error> {
        let origine = incoming.destination();

        let mut annonce = TransportParameters::DEFAULT;
        annonce.max_idle_timeout_ms = inactivite_us.saturating_div(1_000);
        annonce.max_ack_delay_ms = ACQUITTEMENT_MAX_MS;
        annonce.initial_source_connection_id = Some(local);
        // §4.1 et §4.6 : ce qu'on ouvre au pair. **CE QU'ON ANNONCE EST CE QU'ON
        // TIENT** — les plafonds de flux sont ceux de la table, et les fenêtres
        // celles qu'on saura vraiment réserver.
        annonce.initial_max_data = CONNEXION_OCTETS;
        annonce.initial_max_stream_data_bidi_local = FLUX_OCTETS;
        annonce.initial_max_stream_data_bidi_remote = FLUX_OCTETS;
        annonce.initial_max_stream_data_uni = FLUX_OCTETS;
        annonce.initial_max_streams_bidi = FLUX_PAR_FAMILLE_MAX;
        annonce.initial_max_streams_uni = FLUX_PAR_FAMILLE_MAX;
        // §7.3 : le serveur annonce l'identifiant que le client avait choisi.
        // **C'EST CE QUI PROUVE QUE LA POIGNÉE DE MAIN N'A PAS ÉTÉ DÉTOURNÉE** :
        // un intermédiaire qui aurait réécrit le premier paquet ne pourrait pas
        // le faire coïncider, puisque cette valeur-là est authentifiée par TLS.
        annonce.original_destination_connection_id = Some(origine);
        let mut ecrits = vec![0_u8; 256];
        // **DEUX CENT CINQUANTE-SIX OCTETS POUR UNE QUARANTAINE ÉCRITS**, et
        // aucune valeur hors de l'espace de §16 : l'écriture ne peut pas
        // échouer. Un `?` ouvrirait ici une branche qu'aucun essai ne pourrait
        // atteindre.
        let taille = annonce
            .write(Sender::Server, &mut ecrits)
            .expect("nos propres paramètres tiennent dans ce tampon");
        ecrits.truncate(taille);

        // **UN IDENTIFIANT DE CONNEXION FAIT AU PLUS VINGT OCTETS** (§17.2), et
        // `ConnectionId` l'a déjà refusé au-delà : la dérivation de §5.2 ne peut
        // pas échouer sur lui.
        let clefs = |role| {
            Secret::initial(origine.as_bytes(), role)
                .and_then(|secret| secret.keys())
                .expect("§17.2 borne l'identifiant, et §5.2 dérive de lui")
        };
        Ok(Self {
            role: Role::Server,
            etat: ams_quic::Connection::new(Role::Server, inactivite_us, 0, maintenant),
            poignee: Poignee::serveur(config, ecrits)?,
            // **UN SERVEUR N'A RIEN CHOISI** : il a LU l'identifiant du premier
            // paquet, et l'a déjà repris dans `distant`.
            origine_choisie: None,
            distant_appris: true,
            sortie: Default::default(),
            emis: [Sent::new(); ESPACES],
            echecs_d_authentification: 0,
            recus: [Received::new(); ESPACES],
            enveloppes: Default::default(),
            chiffrement: [None, None, None],
            dechiffrement: [None, None, None],
            initiales_emission: Some(clefs(Role::Server)),
            initiales_reception: Some(clefs(Role::Client)),
            rtt: Rtt::new(),
            congestion: Congestion::new(),
            local,
            distant,
            prochain: [0; ESPACES],
            sondages: 0,
            sonder: false,
            sondage_initial: false,
            // Un serveur n'a pas de borne d'amplification à se faire lever.
            adresse_validee_par_le_pair: true,
            ancre_du_sondage: maintenant,
            dernier_sondage_echu: 0,
            maintenir: false,
            acquittement_tu: false,
            a_confirmer: false,
            confirmee: false,
            fermeture: None,
            a_dire: false,
            siens: None,
            notres: annonce,
            flux: None,
            fenetres: Vec::new(),
            sorties: Vec::new(),
            fins: Vec::new(),
            annulations: Vec::new(),
            tour: 0,
            exposant: DEFAULT_ACK_DELAY_EXPONENT,
        })
    }

    /// L'identifiant qu'on adresse au pair.
    ///
    /// # POURQUOI IL EST PUBLIC
    ///
    /// **Pour qu'un essai puisse vérifier §7.2** : un client remplace
    /// l'identifiant qu'il a inventé par celui que le serveur annonce, et cette
    /// substitution ne se voit nulle part ailleurs — ni dans les octets émis,
    /// que le chiffrement couvre, ni dans l'état de la poignée de main.
    #[must_use]
    pub const fn peer_id(&self) -> ConnectionId {
        self.distant
    }

    /// L'identifiant qu'on a choisi — **c'est LUI que le démultiplexeur range**.
    #[must_use]
    pub const fn local_id(&self) -> ConnectionId {
        self.local
    }

    /// La poignée de main est-elle terminée (§4.1.1 de RFC 9001) ?
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.poignee.is_complete()
    }

    /// La connexion peut-elle être oubliée ?
    ///
    /// **`Closing` N'EN EST PAS**, et c'est la distinction qui compte : on y
    /// répond encore, de moins en moins souvent (§10.2.1). Confondre les deux
    /// ferait disparaître la connexion avant que le pair ait su qu'elle ferme.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.etat.state(), State::Closed)
    }

    /// Où la connexion en est, des cinq états de §10.
    ///
    /// # POURQUOI CET ACCÈS EXISTE, ALORS QU'`is_closed` EST LÀ
    ///
    /// Les deux ne répondent pas à la même question. `is_closed` répond « puis-je
    /// jeter cet état ? », qui est celle de l'écoute — elle tient une table de
    /// connexions et doit savoir quand en retirer une.
    ///
    /// **Un APPELANT, lui, demande « puis-je encore m'en servir ? », et
    /// `is_closed` lui répond faux.** Une connexion en `Closing` ou en
    /// `Draining` n'est pas oubliable et n'est plus utilisable : la première a
    /// dit sa fermeture, la seconde a reçu celle du pair. Un client qui se
    /// fierait à `is_closed` continuerait d'y poser des requêtes et
    /// n'apprendrait rien avant son propre délai.
    ///
    /// L'information existait et ne sortait pas ; c'est tout ce que cette
    /// fonction change.
    #[must_use]
    pub const fn etat(&self) -> State {
        self.etat.state()
    }

    /// N'a-t-on plus rien à émettre, jamais ?
    ///
    /// §10.2.2 : « An endpoint in the draining state MUST NOT send any
    /// packets. » En `Closing`, au contraire, il reste la fermeture à dire —
    /// c'est même la seule raison d'y être.
    const fn muet(&self) -> bool {
        matches!(self.etat.state(), State::Draining | State::Closed)
    }

    /// Le protocole applicatif négocié, une fois la poignée de main terminée.
    #[must_use]
    pub fn alpn(&self) -> Option<&[u8]> {
        self.poignee.alpn()
    }

    /// Les paramètres de transport du pair, une fois authentifiés (§8.2).
    #[must_use]
    pub const fn peer_parameters(&self) -> Option<&TransportParameters> {
        self.siens.as_ref()
    }

    /// Dérive une valeur propre à CETTE connexion — RFC 8446 §7.5.
    ///
    /// Voir [`Server::export`] : cette fonction-ci ne fait que la présenter à
    /// qui tient une connexion plutôt qu'une poignée de main.
    ///
    /// # Errors
    ///
    /// [`Reason::ExportImpossible`] si la poignée de main n'est pas terminée.
    pub fn export(
        &self,
        etiquette: &[u8],
        contexte: Option<&[u8]>,
    ) -> Result<[u8; crate::EXPORT_OCTETS], Error> {
        self.poignee.export(etiquette, contexte)
    }

    /// Ferme la connexion avec ce code de transport (§10.2).
    pub fn close(&mut self, code: TransportError, maintenant: u64) {
        self.close_with(code.value(), maintenant);
    }

    /// La même chose, avec un code déjà calculé.
    ///
    /// # POURQUOI DEUX PORTES POUR LA MÊME CHOSE
    ///
    /// [`Error::close_code`](crate::Error::close_code) rend un `u64` qui n'est
    /// pas toujours un code de transport : §4.8 de RFC 9001 loge les alertes TLS
    /// dans une plage à part. Les faire passer par [`TransportError`] demanderait
    /// de les y traduire, **et il n'y a pas de traduction** — c'est deux espaces
    /// de codes qui se recouvrent, et §20 les sépare exprès.
    pub fn close_with(&mut self, code: u64, maintenant: u64) {
        self.fermeture = Some(code);
        self.a_dire = true;
        // §10.2.1 de RFC 9000 : en fermeture, seul le `CONNECTION_CLOSE` part.
        // Un `HANDSHAKE_DONE` encore dû ne partira donc plus — et ne redeviendra
        // pas dû, puisque plus aucun paquet n'est traité. **IL PARTAIT JUSQU'ICI
        // À CÔTÉ DU `CONNECTION_CLOSE`** (revue de la troisième passe, point 4),
        // comme le `PING` que m-i a retiré.
        self.a_confirmer = false;
        self.etat.close(self.pto_de_l_etat(), maintenant);
    }

    /// Un datagramme est arrivé pour cette connexion.
    ///
    /// # CE QU'ON NE SAIT PAS OUVRIR SE JETTE, ET L'ON PASSE AU SUIVANT
    ///
    /// §12.2 : plusieurs paquets tiennent dans un datagramme, et chacun porte sa
    /// longueur — sauf le dernier, à en-tête court. « If decryption fails
    /// (because the keys are not available or for any other reason), the
    /// receiver MAY either discard or buffer the packet for later processing and
    /// MUST attempt to process the remaining packets. »
    ///
    /// **LA LONGUEUR D'UN EN-TÊTE LONG EST EN CLAIR** (§5.4 de RFC 9001 ne masque
    /// que le numéro de paquet) : un paquet qu'on ne sait pas ouvrir — pas de
    /// clés, `0-RTT`, échec du déchiffrement — laisse donc lire la frontière du
    /// suivant, et l'on y passe. On ne s'arrête que là où la frontière se perd :
    /// un en-tête illisible, un `Retry` ou une négociation de version, une
    /// longueur qui déborde du datagramme.
    ///
    /// **JUSQU'À 0.2.74, ON S'ARRÊTAIT AU PREMIER PAQUET SANS CLÉS** (revue de
    /// sécurité du 2026-12-13). Un client qui a jeté ses clés `Initial` perdait
    /// alors le `Handshake` que le serveur coalesce derrière un `Initial`
    /// retransmis — et, sous pertes, la poignée de main restait bloquée
    /// jusqu'au délai d'inactivité.
    ///
    /// **RIEN DE CELA NE CONDAMNE** : §5.2 le demande — « endpoints MUST discard
    /// packets that cannot be authenticated » —, et fermer offrirait la
    /// connexion à qui sait envoyer un datagramme.
    ///
    /// # Errors
    ///
    /// [`Reason::Quic`] pour ce que §4.1.3 de RFC 9001 refuse entre les niveaux,
    /// [`Reason::Tls`] si la poignée de main refuse ce qu'elle lit.
    pub fn on_datagram(&mut self, datagramme: &mut [u8], maintenant: u64) -> Result<(), Error> {
        // Ce qui taisait un acquittement a pu changer : voir `acquittement_tu`.
        self.acquittement_tu = false;
        // §8.1 : « servers MUST count all of the payload bytes received in
        // datagrams that are uniquely attributed to a single connection. This
        // includes […] datagrams that contain packets that are all discarded. »
        // **ON COMPTE AVANT DE LIRE** : sinon un datagramme illisible
        // n'élargirait pas le budget, et la connexion se figerait.
        self.etat
            .on_datagram_received(u64::try_from(datagramme.len()).unwrap_or(u64::MAX));

        // §10.2.1 : en fermeture, on redit notre `CONNECTION_CLOSE` de moins en
        // moins souvent — au premier paquet reçu, au deuxième, au quatrième. Le
        // faire à chaque paquet amplifierait au moment précis où l'on n'a plus
        // rien à dire.
        if self.fermeture.is_some() && self.etat.should_answer() {
            self.a_dire = true;
        }
        // §6.6 de RFC 9001 : au-delà de la limite d'intégrité, « immediately
        // close the connection […] and not process any more packets ». La
        // connexion a fermé avec `AEAD_LIMIT_REACHED` (`sur_un_echec_d_ouverture`)
        // ; plus rien ne se lit, et seule la fermeture se redit.
        if self.fermeture == Some(TransportError::AeadLimitReached.value()) {
            return Ok(());
        }

        // L'identifiant de destination du premier paquet : les suivants doivent
        // porter le même (§12.2, voir `un_paquet`).
        let mut premiere = None;
        let mut rang = 0_usize;
        while rang < datagramme.len() {
            let reste = datagramme.get_mut(rang..).unwrap_or_default();
            let Some(avance) = self.un_paquet(reste, &mut premiere, maintenant)? else {
                return Ok(());
            };
            // **PAS DE GARDE SUR UN ZÉRO** : la frontière rendue, qu'on ait ouvert
            // le paquet ou non, est au-delà de son en-tête (`Incoming`), et §17
            // n'en connaît pas de vide. Une garde ici rendrait une branche que
            // rien ne peut emprunter.
            rang = rang.saturating_add(avance);
            // **LA POIGNÉE AVANCE ENTRE DEUX PAQUETS DU MÊME DATAGRAMME.**
            //
            // Tout client réel COALESCE son `Finished` et sa première requête :
            // un paquet `Handshake` et un paquet `1-RTT` dans le même
            // datagramme. Attendre la prochaine émission pour bâtir les flux —
            // ce que faisait cette connexion, puisque `avancer_la_poignee` ne
            // vivait que dans `poll_transmit` — laissait le second paquet
            // arriver sur une collection de flux qui n'existait pas encore.
            //
            // C'est ici, et non à l'émission, que la poignée doit avancer : le
            // `Finished` vient d'être lu, les paramètres du pair sont
            // authentifiés, et le paquet suivant a le droit d'être servi.
            self.avancer_la_poignee()?;
        }
        // Ce qui s'est terminé pendant ce datagramme rend sa place tout de
        // suite : la garder jusqu'au prochain refuserait une ouverture que le
        // pair a le droit de faire.
        self.recolter_les_flux();
        Ok(())
    }

    /// Ce qu'il y a à émettre, s'il y a quelque chose.
    ///
    /// Rend le nombre d'octets écrits dans `out` — zéro quand il n'y a rien à
    /// dire. **L'APPELANT BOUCLE JUSQU'À ZÉRO** : un datagramme ne porte pas
    /// toujours tout ce qui attend.
    ///
    /// # Errors
    ///
    /// [`Reason::Tls`] si la poignée de main refuse d'avancer.
    pub fn poll_transmit(&mut self, out: &mut [u8], maintenant: u64) -> Result<usize, Error> {
        let ecrit = self.emettre(out, maintenant);
        // **UN ZÉRO QUI LAISSE UN ACQUITTEMENT DÛ EST UN ACQUITTEMENT TU** :
        // voir `acquittement_tu`, que `deadline` consulte. Constaté ici, à la
        // seule porte de sortie, plutôt qu'à chacun des `return` du corps :
        // un oubli parmi eux rouvrirait la boucle.
        self.acquittement_tu = ecrit == 0 && self.recus.iter().any(Received::owes_ack);
        Ok(ecrit)
    }

    /// Le corps de [`Self::poll_transmit`].
    fn emettre(&mut self, out: &mut [u8], maintenant: u64) -> usize {
        if self.muet() {
            return 0;
        }
        // Ce que l'application vient de finir de lire rend sa place avant qu'on
        // compose : c'est ce qui met le `MAX_STREAMS` dans CE paquet-ci plutôt
        // que dans le suivant.
        self.recolter_les_flux();
        // **LE MAINTIEN SE DÉCIDE AUSSI ICI, ET PAS SEULEMENT DANS
        // `on_timeout`.** Une boucle qui n'appellerait jamais le second — parce
        // qu'elle se réveille sur autre chose que nos échéances — ne
        // maintiendrait rien, et le défaut serait invisible : la connexion
        // marcherait, jusqu'au jour où elle reste inactive.
        self.maintenir |= self.etat.doit_maintenir(maintenant);
        // **LA POIGNÉE N'AVANCE PLUS ICI**, et c'est délibéré : l'état de TLS ne
        // change qu'à l'arrivée de données, donc dans `on_datagram`. L'avancer
        // aussi à l'émission ajoutait une branche d'erreur que RIEN ne pouvait
        // plus emprunter — une garde inatteignable n'est pas une garde.

        // §8.1 : trois fois ce qu'on a reçu, tant que l'adresse n'est pas
        // validée. §7 de RFC 9002 : et jamais plus que la fenêtre de congestion
        // — sauf pour un sondage, que §6.2.4 autorise à la dépasser.
        // **LE SONDAGE ET LE MAINTIEN PASSENT TOUS DEUX DEVANT LA FENÊTRE**, et
        // il le faut : un pair qui ne répond plus laisse les octets en vol
        // s'accumuler, la fenêtre se ferme, et l'on n'aurait plus le droit
        // d'émettre le paquet même qui servirait à la rouvrir. §7 de RFC 9002
        // l'autorise pour le sondage ; un maintien a exactement le même besoin,
        // et fait un octet.
        //
        // **CE N'EST PAS UNE RAISON DE LES CONFONDRE POUR AUTANT** : voir
        // `maintenir`, dont la cadence est fixe là où celle du sondage double.
        let fenetre = match self.sonder || self.maintenir {
            true => MAX_DATAGRAM_SIZE,
            false => self.congestion.available(),
        };
        let hors_fenetre = min(
            usize::try_from(self.etat.send_budget()).unwrap_or(usize::MAX),
            min(
                out.len(),
                usize::try_from(MAX_DATAGRAM_SIZE).unwrap_or(1_200),
            ),
        );
        let place = min(usize::try_from(fenetre).unwrap_or(usize::MAX), hors_fenetre);
        // **PAS DE GARDE SUR UN BUDGET NUL** : une tranche vide fait rendre
        // `None` à chaque espace, et l'on retombe sur le « rien à dire » plus
        // bas. Une garde ici serait une seconde façon de dire la même chose,
        // et l'une des deux ne serait jamais empruntée.
        // Pour savoir, après coup, si ce datagramme a porté un `Handshake` : seul
        // le scellement fait avancer ce numéro.
        let poignee_avant = self.prochain[rang_de(Space::Handshake)];
        // Ce que les espaces comptent en vol AVANT ce datagramme : la congestion
        // prendra l'écart, voir plus bas.
        let en_vol_avant = self.en_vol_des_espaces();
        let (mut ecrit, mut sollicite, mut sondage_fait) =
            self.composer(out, place, false, maintenant);
        // ── §7 DE RFC 9002 : CE QUI NE SOLLICITE PAS PASSE OUTRE LA FENÊTRE ──
        //
        // « Packets containing only ACK frames do not count toward bytes in
        // flight and are not congestion controlled » (§7), et §2 ne compte en
        // vol que ce qui sollicite. **LA FENÊTRE NE BORNE DONC PAS UN PAQUET QUI
        // NE SOLLICITE RIEN** — un acquittement, ou la fermeture qui part seule.
        //
        // **LA PREMIÈRE VERSION LES BORNAIT** (revue de sécurité du 2026-12-13) :
        // un client qui devait un `ACK` `Initial` sous une fenêtre de moins de
        // 1200 octets ne posait aucun `Initial` — §14.1 bourre même celui qui ne
        // fait qu'acquitter —, l'acquittement restait dû, son échéance restait
        // passée, et `deadline` rendait `maintenant` sans fin jusqu'au sondage.
        //
        // Quand la fenêtre a réduit la place et que rien n'a pu partir, on
        // recompose donc en ne posant QUE ce qui ne sollicite pas, à la place
        // hors fenêtre. **LE RESTE TIENT** : §8.1 borne toujours un serveur
        // (`hors_fenetre` en part), et un `Initial` du client part toujours
        // bourré à 1200 octets, ou ne part pas.
        //
        // **APRÈS, ET NON À LA PLACE** : sous la fenêtre, un acquittement part
        // déjà avec ce qui sollicite, et le détacher coûterait un paquet. Quand
        // la place n'a pas été réduite par la fenêtre (`place == hors_fenetre`),
        // recomposer ne poserait rien de plus : c'est la même place, et moins
        // de trames.
        if ecrit == 0 && place < hors_fenetre {
            (ecrit, sollicite, sondage_fait) = self.composer(out, hors_fenetre, true, maintenant);
        }
        if ecrit == 0 {
            return 0;
        }

        let octets = u64::try_from(ecrit).unwrap_or(0);
        // §8.1 compte TOUT ce qui part : la garde d'amplification borne les
        // octets, pas les paquets utiles.
        //
        // **L'ESPACE DIT SI UN `Handshake` EST PARTI** : c'est ainsi que
        // `State` apprend qu'un client a jeté ses clés `Initial` (§4.9.1, voir
        // plus bas). Jusqu'à 0.2.74, on passait toujours `Space::Initial`, et la
        // branche de `State` prévue pour le client ne s'exécutait jamais (revue
        // de sécurité du 2026-12-13). Le reste de `on_packet_sent` ne regarde
        // pas l'espace.
        let espace = match self.prochain[rang_de(Space::Handshake)] > poignee_avant {
            true => Space::Handshake,
            false => Space::Initial,
        };
        self.etat
            .on_packet_sent(espace, octets, sollicite, maintenant);
        // §2 de RFC 9002, en revanche : « Packets that contain only ACK frames
        // do not count toward congestion control limits. »
        //
        // **LA CONGESTION PREND CE QUE LES ESPACES ONT MIS EN VOL, ET RIEN
        // D'AUTRE** (seconde revue de sécurité du 2026-12-13, M1). Jusqu'à la
        // première version de 0.2.75, elle comptait le datagramme entier : le
        // bourrage, qu'aucun paquet ne portait, et les paquets d'acquittement,
        // que §2 ne met pas en vol. Or l'acquittement ne rend que ce qu'un
        // paquet a enregistré (`Sent`) : la différence restait en vol à jamais.
        // Le `[Initial ACK, Handshake Finished]` du client, bourré à 1200 octets
        // depuis §4.9.1, en laissait un millier, et sous `MINIMUM_WINDOW` le
        // débit s'effondrait. Le bourrage est désormais rattaché au dernier
        // paquet qui sollicite (`composer`), et l'écart des espaces est
        // exactement ce que les acquittements, les pertes et les rejets
        // d'espace rendront.
        //
        // **LA PREMIÈRE VERSION LES COMPTAIT**, et un essai l'a fait voir : un
        // serveur qui n'a plus que des acquittements à envoyer voyait sa fenêtre
        // se remplir d'octets que personne n'acquitterait jamais — puisqu'un
        // acquittement ne s'acquitte pas —, et finissait par se taire tout seul.
        if sollicite {
            self.congestion
                .on_sent(self.en_vol_des_espaces().saturating_sub(en_vol_avant));
        }
        // **LE SONDAGE N'EST FAIT QUE SI LE DATAGRAMME A SOLLICITÉ** — par
        // n'importe lequel de ses paquets : un `PING` en `Handshake` le fait
        // aussi bien qu'un `Initial`. Sous le plancher, l'`Initial` ne porte que
        // des acquittements (voir `un_envoi`) ; si rien d'autre ne sollicite
        // dans le datagramme, le sondage reste dû et attend que la place se
        // rouvre, plutôt que de se croire fait.
        //
        // **SAUF LE SONDAGE `Initial` D'UN SERVEUR**, qu'un `Handshake` ne
        // remplace pas (voir `sondage_initial` ; `composer` en décide).
        if sondage_fait {
            self.sonder = false;
        }
        self.sondage_initial &= self.sonder;
        // **LE MARQUEUR NE BOUGE QUE SI QUELQUE CHOSE A SOLLICITÉ.** Un
        // datagramme qui ne porterait que des acquittements ne maintient rien :
        // le pair ne répondra pas, et le chemin ne se rouvre pas.
        if sollicite {
            self.etat.on_keepalive_sent(maintenant);
            // Annexe A.5 de RFC 9002 : un paquet en vol réarme le délai.
            self.ancre_du_sondage = maintenant;
        }
        self.maintenir = false;
        // ── §4.9.1 DE RFC 9001 : LE CLIENT JETTE SES CLÉS `Initial` EN ÉMETTANT ──
        //
        // « a client MUST discard Initial keys when it first sends a Handshake
        // packet ». **`State` EN DÉCIDE, ET L'ON SUIT** : `on_packet_sent` vient
        // de lui dire qu'un `Handshake` est parti, et lui seul tient le rôle.
        // Côté serveur, les clés sont déjà parties à la réception (`un_paquet`),
        // et `initiales_emission` est vide quand `State` les dit jetées.
        //
        // **ICI, APRÈS LE COMPTE DES OCTETS, ET NON DANS `composer`** : ce
        // datagramme porte souvent un `Initial` devant son `Handshake` —
        // l'acquittement de celui du serveur. Jeter l'espace avant que
        // `congestion.on_sent` ait compté le datagramme rendrait des octets que
        // la fenêtre n'a pas encore vus partir.
        //
        // **C'EST CE QUI LAISSE PARTIR L'ACQUITTEMENT `Initial`** : jusqu'à
        // 0.2.74, les clés partaient à la RÉCEPTION du premier `Handshake` (revue
        // de sécurité du 2026-12-13). L'acquittement dû ne partait jamais, le
        // serveur retransmettait son `Initial`, et le client ne savait plus le
        // lire.
        if self.initiales_emission.is_some() && !self.etat.has_keys(Space::Initial) {
            self.jeter_les_initiales();
        }
        ecrit
    }

    /// Les octets en vol que comptent les trois espaces.
    ///
    /// C'est ce que les acquittements, les pertes et les rejets d'espace
    /// rendront à la congestion : `emettre` ne lui donne que l'écart de cette
    /// somme, et non la taille du datagramme (voir M1, dans `emettre`).
    fn en_vol_des_espaces(&self) -> u64 {
        self.emis.iter().fold(0_u64, |somme, espace| {
            somme.saturating_add(espace.in_flight())
        })
    }

    /// Jette les clés `Initial` et ce que l'espace tenait (§4.9.1 de RFC 9001).
    ///
    /// Ce qui restait en vol ne sera jamais acquitté : le garder figerait le
    /// sondage de cet espace, et le compter en vol rétrécirait la fenêtre pour
    /// toujours.
    ///
    /// **RETIRÉ DU VOL, ET NON ACQUITTÉ** (§6.4 et §A.11 de RFC 9002) : la
    /// version précédente appelait `on_acked`, ce qui faisait croître la fenêtre
    /// en démarrage lent d'octets que personne n'a reçus — un millier de plus
    /// par `Initial` jeté depuis que le bourrage est rattaché à son paquet
    /// (contre-revue de sécurité du 2026-12-13, m-a).
    ///
    /// **`recus[0]` N'EST PAS VIDÉ** : c'est un défaut connu, hors de cette
    /// correction (m2 de la revue).
    fn jeter_les_initiales(&mut self) {
        self.initiales_emission = None;
        self.initiales_reception = None;
        let rendus = self.emis[rang_de(Space::Initial)].discard();
        self.congestion.on_discarded(rendus);
        // Un espace jeté n'a plus rien à sonder : un sondage `Initial` encore dû
        // n'aurait plus d'espace où partir, et resterait dû pour toujours.
        self.sondage_initial = false;
        self.sortie[rang_de(Space::Initial)] = Sortie::default();
        self.enveloppes[rang_de(Space::Initial)].clear();
    }

    /// Compose un datagramme dans `out`, sur `place` octets au plus.
    ///
    /// Rend ce qu'il occupe, s'il sollicite un acquittement, et si le sondage
    /// dû — s'il y en a un — est fait.
    ///
    /// `restreint` ne laisse poser que ce qui ne sollicite pas — l'`ACK` et la
    /// fermeture — dans tous les espaces : c'est le datagramme qui passe outre
    /// la fenêtre de congestion (voir `emettre`).
    fn composer(
        &mut self,
        out: &mut [u8],
        place: usize,
        restreint: bool,
        maintenant: u64,
    ) -> (usize, bool, bool) {
        let mut ecrit = 0_usize;
        let mut porte_un_initial = false;
        let mut sollicite = false;
        let mut initial_sollicite = false;
        // Ce qu'était `sonder` en entrant : on le suspend peut-être plus bas.
        let sonder = self.sonder;
        let mut a_bourrer = false;
        // Le rang du dernier paquet qui sollicite : c'est lui qui portera le
        // bourrage (voir plus bas). Le `1-RTT` n'en est jamais, puisqu'il ne
        // part pas dans un datagramme à bourrer.
        let mut dernier = None;
        // §12.2 : « Coalescing packets in order of increasing encryption levels
        // […] makes it more likely that the receiver will be able to process all
        // the packets in a single pass. »
        for espace in [Space::Initial, Space::Handshake, Space::Application] {
            // §14.1 : « a client MUST expand the payload of all UDP datagrams
            // carrying Initial packets to at least […] 1200 bytes », et un
            // serveur, ceux qui portent un `Initial` sollicitant. **ON LE DÉCIDE
            // AVANT LE `1-RTT`, ET UN DATAGRAMME À BOURRER N'EN PORTE PAS** : un
            // paquet à en-tête court n'a pas de champ de longueur (§17.3), sa
            // charge va jusqu'au bout du datagramme, et un bourrage posé
            // derrière entrerait dans son chiffré — le pair ne pourrait plus
            // l'authentifier. Le `1-RTT` attend le datagramme suivant.
            //
            // Côté serveur, on bourre dès qu'un `Initial` voyage avec quelque
            // chose qui sollicite, même si c'est le `Handshake` : c'est plus que
            // §14.1 ne demande, jamais moins, et toujours borné par `place`.
            if espace == Space::Application {
                a_bourrer = porte_un_initial && (matches!(self.role, Role::Client) || sollicite);
                if a_bourrer {
                    break;
                }
            }
            // ── §6.2.4 DE RFC 9002 : LE SONDAGE `Initial` D'UN SERVEUR NE PART
            // QU'EN `Initial` ── (revue de sécurité du 2026-12-14, m5)
            //
            // S'il n'a pas pu partir en `Initial` — sous le plancher, l'`Initial`
            // ne porte que l'acquittement —, aucun `PING` ne part à sa place
            // dans les autres espaces : on suspend `sonder` le temps de les
            // composer. Ce qu'ils ont de dû (acquittements, retransmissions)
            // part quand même.
            if espace == Space::Handshake {
                self.sonder &= !(self.sondage_initial && !initial_sollicite);
            }
            let reste = out.get_mut(ecrit..place).unwrap_or_default();
            let Some((avance, elicite)) = self.un_envoi(espace, reste, restreint, maintenant)
            else {
                continue;
            };
            initial_sollicite |= espace == Space::Initial && elicite;
            porte_un_initial |= espace == Space::Initial;
            sollicite |= elicite;
            ecrit = ecrit.saturating_add(avance);
            dernier = elicite.then_some(rang_de(espace)).or(dernier);
        }
        // §14.1, décidé plus haut (`a_bourrer`), avant le `1-RTT`.
        //
        // **LE BOURRAGE SE MET DERRIÈRE, EN OCTETS NULS.** §19.1 : le type zéro
        // est `PADDING`, et un paquet à en-tête long dit sa propre longueur —
        // ces octets-là sont donc hors de tout paquet, et le pair les ignore
        // comme il ignore la fin d'un datagramme.
        //
        // **JAMAIS AU-DELÀ DE `place`.** La première version bourrait jusqu'à
        // 1200 octets **du tampon de l'appelant**, et non de la place que le
        // budget autorisait : quand la garde de §8.1 ne laissait plus 1200
        // octets, un sondage `Initial` la franchissait — 4800 octets émis pour
        // 1469 reçus, sur une adresse jamais validée. C'est ce qui fait d'un
        // serveur un amplificateur. `un_envoi` garantit désormais qu'un
        // `Initial` ne sollicite — et qu'un client n'en émet — que si `place`
        // atteint 1200 : le bourrage borné à `place` atteint donc le plancher
        // quand §14.1 l'exige. Quand seul le `Handshake` sollicite à côté d'un
        // `Initial` qui acquitte, sous le plancher, c'est `place` qui borne.
        //
        // **LE BOURRAGE APPARTIENT AU DERNIER PAQUET QUI SOLLICITE** (seconde
        // revue de sécurité du 2026-12-13, M1) : il part avec lui — acquitté,
        // perdu ou jeté —, et la congestion qui l'a compté le voit revenir. Sans
        // paquet qui sollicite, rien n'est en vol, et le bourrage pas davantage.
        if a_bourrer && ecrit < INITIAL_DATAGRAM_OCTETS_MIN {
            let cible = min(INITIAL_DATAGRAM_OCTETS_MIN, place);
            out.get_mut(ecrit.min(cible)..cible)
                .unwrap_or_default()
                .fill(0);
            let bourrage = cible.saturating_sub(ecrit);
            if let Some(rang) = dernier {
                let numero = self.prochain[rang].saturating_sub(1);
                self.emis[rang].on_padded(numero, u64::try_from(bourrage).unwrap_or(0));
            }
            ecrit = ecrit.max(cible);
        }
        self.sonder = sonder;
        // Le sondage est fait quand quelque chose a sollicité — en `Initial`
        // pour le sondage `Initial` d'un serveur.
        //
        // **EN FERMETURE, IL EST TENU POUR FAIT** (contre-revue de sécurité du
        // 2026-12-14, m-i) : seul le `CONNECTION_CLOSE` part (§10.2.1) — à
        // l'exception d'un `ACK` encore dû, qui ne sollicite pas (Air le retire
        // aussi ; pas encore ici) —, aucun `PING` ne le portera jamais, et le
        // garder dû ne servirait qu'à l'entretenir jusqu'à l'extinction.
        let sondage_fait = self.fermeture.is_some()
            || match self.sondage_initial {
                true => initial_sollicite,
                false => sollicite,
            };
        (ecrit, sollicite, sondage_fait)
    }

    /// Quand se réveiller — le plus proche des délais qui comptent.
    ///
    /// # À LA BORNE D'AMPLIFICATION, PAS DE SONDAGE DU SERVEUR
    ///
    /// §6.2.2.1 de RFC 9002 : « If no additional data can be sent, the server's
    /// PTO timer MUST NOT be armed until datagrams have been received from the
    /// client. » **LA VERSION PRÉCÉDENTE L'ARMAIT TOUJOURS** (revue de sécurité
    /// du 2026-12-14) : il échéait, doublait son délai, et n'émettait rien. Le
    /// prochain datagramme du client rouvre le budget, et le sondage se réarme.
    /// Voir `un_sondage_peut_partir`.
    ///
    /// # ET LE CLIENT, LUI, SONDE MÊME SANS RIEN EN VOL
    ///
    /// Voir `sondage_anti_interblocage` (§6.2.2.1 de RFC 9002).
    #[must_use]
    pub fn deadline(&self, maintenant: u64) -> Option<u64> {
        let mut quand = plus_tot(
            self.etat.deadline(self.pto_de_l_etat()),
            self.sondage_anti_interblocage(),
        );
        // **UN ACQUITTEMENT QU'ON N'A PAS PU ÉMETTRE NE RÉVEILLE PAS** : son
        // échéance ne s'efface qu'en l'émettant, et la rendre ferait répondre
        // `maintenant` sans fin (voir `acquittement_tu`). Le prochain datagramme
        // reçu la fait revenir.
        let acquittement_permis = !self.acquittement_tu;
        for espace in TOUS_LES_ESPACES {
            let rang = rang_de(espace);
            for candidat in [
                self.emis[rang].loss_time(),
                self.echeance_du_sondage(espace),
                self.recus[rang]
                    .ack_deadline(ACQUITTEMENT_MAX_US)
                    .filter(|_| acquittement_permis),
            ] {
                quand = plus_tot(quand, candidat);
            }
        }
        quand.map(|quand| quand.max(maintenant))
    }

    /// Demande — ou cesse de demander — que cette connexion soit maintenue.
    ///
    /// `us` à zéro l'arrête. §10.1.2 de RFC 9000 : c'est une décision
    /// UNILATÉRALE, prise par celui qui a une raison de tenir le chemin ouvert —
    /// typiquement celui qui est derrière un NAT ou un pare-feu à état. Rien ne
    /// circule sur le fil pour l'annoncer.
    ///
    /// **LA CADENCE DOIT ÊTRE PLUS COURTE QUE LE DÉLAI D'INACTIVITÉ**, faute de
    /// quoi la connexion meurt avant d'être maintenue.
    pub const fn set_keepalive(&mut self, us: u64, maintenant: u64) {
        self.etat.set_keepalive(us, maintenant);
    }

    /// La cadence de maintien, en microsecondes ; zéro si aucune.
    #[must_use]
    pub const fn keepalive(&self) -> u64 {
        self.etat.keepalive()
    }

    /// Le délai d'inactivité EFFECTIF, en microsecondes ; zéro si aucun.
    ///
    /// **C'est le minimum des deux annoncés** (§10.1), et il ne vaut donc le
    /// nôtre que tant que la poignée de main n'a pas rendu celui du pair.
    #[must_use]
    pub const fn idle_timeout(&self) -> u64 {
        self.etat.idle_timeout()
    }

    /// Le délai est échu. Rend `true` quand la connexion vient de s'éteindre.
    pub fn on_timeout(&mut self, maintenant: u64) -> bool {
        if self.etat.on_timeout(self.pto_de_l_etat(), maintenant) {
            return true;
        }
        for rang in 0..ESPACES {
            let perdus = self.emis[rang].detect_lost(&self.rtt, maintenant);
            self.sur_les_pertes(rang, &perdus, maintenant);
        }
        // §6.2 : quand le sondage échoit, on réémet plutôt que d'attendre. Le
        // compte DOUBLE le délai suivant, et c'est le seul frein d'un émetteur
        // qui n'entend plus rien.
        //
        // §6.2.2.1 de RFC 9002 : quand rien ne peut partir, le délai n'est pas
        // armé (voir `deadline`) — il ne peut donc pas échoir.
        //
        // **CHAQUE ESPACE SONDE CHEZ LUI** (§6.2.4) : l'échéance d'un espace dont
        // le sondage ne pourrait pas partir n'est pas armée, et celle de
        // l'`Initial` d'un serveur oblige à sonder en `Initial` (voir
        // `sondage_initial`).
        let mut echu = false;
        let mut initial = false;
        for espace in TOUS_LES_ESPACES {
            let ici = self
                .echeance_du_sondage(espace)
                .is_some_and(|quand| quand <= maintenant);
            echu |= ici;
            initial |= ici && espace == Space::Initial && matches!(self.role, Role::Server);
        }
        // §6.2.2.1 : le sondage anti-interblocage du client échoit comme les
        // autres, et double comme eux.
        let interblocage = self
            .sondage_anti_interblocage()
            .is_some_and(|quand| quand <= maintenant);
        if echu || interblocage {
            // Plafonné : voir `SONDAGES_MAX`.
            self.sondages = self.sondages.saturating_add(1).min(SONDAGES_MAX);
            self.sonder = true;
            self.sondage_initial |= initial;
            self.ancre_du_sondage = maintenant;
            self.dernier_sondage_echu = maintenant;
        }
        // **LE MAINTIEN N'INCRÉMENTE RIEN.** Sa cadence est fixe, et c'est ce
        // qui le distingue du sondage : celui-ci double son délai à chaque essai
        // sans réponse, celui-là doit revenir toutes les N secondes quoi qu'il
        // arrive, parce que c'est N qui tient le mappage ouvert.
        if self.etat.doit_maintenir(maintenant) {
            self.maintenir = true;
        }
        false
    }

    /// Le délai de retransmission qui borne l'inactivité et la fermeture (§10.1
    /// et §10.2 de RFC 9000) : SANS le recul des sondages.
    ///
    /// # L'INACTIVITÉ NE SUIT PAS LE RECUL
    ///
    /// §10.1 porte le délai d'inactivité à « at least three times the current
    /// PTO ». **LA VERSION PRÉCÉDENTE Y METTAIT LE PTO DOUBLÉ À CHAQUE SONDAGE**
    /// (contre-revue de sécurité du 2026-12-14, M-A). Or un pair qui se tait ne
    /// fait plus bouger le dernier signe de vie, mais il fait échoir nos
    /// sondages : l'échéance d'inactivité reculait d'autant à chaque sondage, et
    /// une connexion dont le pair avait disparu, des données encore en vol, ne
    /// s'éteignait jamais. Un pair qui ouvre des connexions puis disparaît
    /// épuisait ainsi celles d'un serveur. Le délai de base, lui, ne bouge que
    /// sur une mesure du trajet ; la période de fermeture (§10.2) en prend la
    /// même valeur.
    fn pto_de_l_etat(&self) -> u64 {
        self.rtt.pto(ACQUITTEMENT_MAX_US, 0)
    }

    /// L'échéance du sondage ANTI-INTERBLOCAGE du client (§6.2.2.1 de RFC
    /// 9002), s'il en faut un.
    ///
    /// # LE SCÉNARIO QU'IL ROMPT
    ///
    /// Un serveur à grosse chaîne de certificats épuise sa borne
    /// d'amplification (§8.1 de RFC 9000) ; le datagramme `[Initial ACK,
    /// Handshake ACK]` du client se perd, puis la queue du vol du serveur. Le
    /// serveur a du sollicitant en vol, mais §6.2.2.1 lui interdit de sonder
    /// sans rien pouvoir émettre. Le client, lui, n'a plus rien qui sollicite :
    /// son `ClientHello` est acquitté, et un acquittement ne s'acquitte pas.
    /// **PERSONNE NE PARLE, ET LA CONNEXION MEURT AU DÉLAI D'INACTIVITÉ** (revue
    /// de sécurité du 2026-12-14).
    ///
    /// §6.2.2.1 : « the client MUST set the PTO timer if the client has not
    /// received an acknowledgment for any of its Handshake packets and the
    /// handshake is not confirmed […], even if there are no packets in
    /// flight. » §6.2.4 demande un `Handshake` qui sollicite si l'on en a les
    /// clés, un `Initial` bourré sinon. **CE QUI PART, EXACTEMENT** : `un_envoi`
    /// pose un `PING` dans CHAQUE espace dont on tient les clés d'émission.
    /// Sans clés `Handshake`, c'est un `Initial` bourré à 1200 octets. Avec les
    /// deux jeux de clés — le client garde ses clés `Initial` jusqu'à son
    /// premier `Handshake` émis (§4.9.1 de RFC 9001) —, c'est un `Initial` ET un
    /// `Handshake` qui sollicitent tous deux, accolés dans un même datagramme
    /// bourré à 1200 octets (§14.1). Ce datagramme-là émis, les clés `Initial`
    /// sont jetées, et les sondages suivants ne partent plus qu'en `Handshake`.
    /// Dans tous les cas, il donne au serveur de quoi émettre de nouveau.
    ///
    /// **SANS `max_ack_delay`** (annexe A.8 de RFC 9002, revue de sécurité du
    /// 2026-12-14, m6) : ce sondage vit dans les espaces `Initial` et
    /// `Handshake`, que le pair acquitte sans délai.
    ///
    /// **SEULEMENT PENDANT LA POIGNÉE DE MAIN** : en fermeture, rien d'autre que
    /// le `CONNECTION_CLOSE` ne part, et sonder ne ferait que doubler un délai.
    /// Et seulement quand rien ne sollicite en vol : sinon, le sondage ordinaire
    /// est armé, et il en fait autant.
    fn sondage_anti_interblocage(&self) -> Option<u64> {
        let attendu = !self.adresse_validee_par_le_pair
            && matches!(self.etat.state(), State::Handshaking)
            && !self.emis.iter().any(Sent::has_eliciting);
        attendu.then(|| {
            self.ancre_du_sondage
                .saturating_add(self.rtt.pto(0, self.sondages))
        })
    }

    /// L'échéance du sondage de cet espace (§6.2.1 de RFC 9002), s'il en faut
    /// un.
    ///
    /// # PAS DE SONDAGE EN FERMETURE
    ///
    /// En `Closing`, seul le `CONNECTION_CLOSE` part (§10.2.1 de RFC 9000) ; en
    /// `Draining`, rien du tout (§10.2.2). Un sondage n'y émettrait rien.
    /// **LA VERSION PRÉCÉDENTE L'ARMAIT ENCORE** (revue de la troisième passe,
    /// point 1). L'état suffit à le dire : `close_with` pose `fermeture` et fait
    /// entrer l'état en `Closing` dans le même geste (ou le trouve déjà en
    /// `Draining`) — un second test sur `fermeture` ne garderait rien de plus.
    ///
    /// # L'ÉCHÉANCE AVANCE À CHAQUE EXPIRATION
    ///
    /// Elle part du plus tard de deux instants : l'envoi du dernier paquet qui
    /// sollicite dans l'espace (§6.2.1), et le dernier sondage échu. Le second
    /// n'est plus tard que lorsque le sondage n'a rien émis DANS CET ESPACE — en
    /// fermeture, ou quand il est parti en `Initial` (`sondage_initial`) pendant
    /// que du `1-RTT` attendait. Sans lui, au plafond (`SONDAGES_MAX`), le délai
    /// ne doublait plus, l'échéance restait dans le passé, et `deadline()`
    /// rendait `maintenant` sans fin. **APRÈS `on_timeout(t)`, AUCUNE ÉCHÉANCE
    /// DE SONDAGE NE TOMBE PLUS À `t` OU AVANT** : un sondage échu pose
    /// `dernier_sondage_echu` à `t`, et le délai est non nul.
    ///
    /// Le prix : quand le sondage n'a rien pu émettre dans un espace, le
    /// suivant y part du dernier échu, et non du dernier envoi — un peu plus
    /// tard que la RFC. On n'utilise pas `ancre_du_sondage`, qui bouge aussi sur
    /// chaque `ACK` qui acquitte du neuf : elle retarderait le sondage au-delà
    /// de la RFC dans le cas ordinaire d'un vol acquitté en partie.
    fn echeance_du_sondage(&self, espace: Space) -> Option<u64> {
        let en_service = matches!(self.etat.state(), State::Handshaking | State::Confirmed);
        if !en_service || !self.un_sondage_peut_partir(espace) {
            return None;
        }
        let delai = delai_d_acquittement_du_pto(espace);
        self.emis[rang_de(espace)]
            .pto_deadline(&self.rtt, delai, self.sondages)
            .map(|quand| {
                quand.max(
                    self.dernier_sondage_echu
                        .saturating_add(self.rtt.pto(delai, self.sondages)),
                )
            })
    }

    /// Un sondage aurait-il la place de partir (§6.2.2.1 de RFC 9002) ?
    ///
    /// # « RIEN NE PEUT PARTIR » N'EST PAS « BUDGET NUL »
    ///
    /// « If no additional data can be sent, the server's PTO timer MUST NOT be
    /// armed until datagrams have been received from the client. » Le budget
    /// ne tombe presque jamais à zéro : le dernier paquet d'un vol en laisse
    /// quelques octets. **UN RELIQUAT TROP COURT NE PORTE AUCUN PAQUET**, et un
    /// sondage armé dessus échoirait, doublerait son délai, et n'émettrait rien
    /// — si bien que, le budget revenu, le serveur attendrait encore un délai
    /// doublé pour rien.
    ///
    /// # CE QU'ON MESURE, EXACTEMENT
    ///
    /// Au plancher de §14.1 ou au-delà — ce qui comprend l'adresse validée, où
    /// le budget est illimité —, un `Initial` bourré tient. En deçà, seul un
    /// `Handshake` peut solliciter (`un_envoi` bride l'`Initial`), et l'on
    /// demande à `payload_capacity` — la question même que pose `un_envoi` —
    /// s'il en tient un. **LE `1-RTT` N'EST PAS CONSIDÉRÉ** : un serveur à la
    /// borne tient toujours ses clés `Handshake`, et ne pas armer quand seul un
    /// `1-RTT` tiendrait est l'erreur prudente — le sondage du client y pourvoit.
    ///
    /// # L'ESPACE `Initial` NE SONDE QU'AU PLANCHER
    ///
    /// Sous 1200 octets, rien qui sollicite ne part en `Initial` (`un_envoi`),
    /// et un `PING` en `Handshake` ne remplace pas son sondage (voir
    /// `sondage_initial`, revue de sécurité du 2026-12-14, m5). Son échéance
    /// n'est donc pas armée : le prochain datagramme du client la rouvre.
    fn un_sondage_peut_partir(&self, espace: Space) -> bool {
        let budget = self.etat.send_budget();
        if budget >= u64::try_from(INITIAL_DATAGRAM_OCTETS_MIN).unwrap_or(u64::MAX) {
            return true;
        }
        if espace == Space::Initial {
            return false;
        }
        let place = usize::try_from(budget).unwrap_or(0);
        let rang = rang_de(Space::Handshake);
        self.chiffrement[rang].is_some()
            && payload_capacity(
                &self.plan_de(Space::Handshake),
                self.prochain[rang],
                self.emis[rang].largest_acked(),
                place,
            ) >= 4
    }

    /// Ouvre un paquet et traite ses trames. Rend ce qu'il occupait.
    ///
    /// `None` veut dire « on ne sait pas où commence la suite » — et non « c'est
    /// une faute ». Un paquet qu'on ne sait pas ouvrir mais dont la frontière se
    /// lit rend cette frontière, et le parcours continue (§12.2, voir
    /// `on_datagram`).
    fn un_paquet(
        &mut self,
        reste: &mut [u8],
        premiere: &mut Option<ConnectionId>,
        maintenant: u64,
    ) -> Result<Option<usize>, Error> {
        let Ok(arrivee) = Incoming::read(reste, self.local.len()) else {
            return Ok(None);
        };
        // §12.2 : « Senders MUST NOT coalesce QUIC packets with different
        // connection IDs into a single UDP datagram. Receivers SHOULD ignore any
        // subsequent packets with a different Destination Connection ID than the
        // first packet in the datagram. »
        //
        // **LE PARCOURS S'ARRÊTE LÀ** (seconde revue de sécurité du 2026-12-13,
        // m1) : un pair honnête n'écrit jamais cela, et ce qui suit n'est donc
        // pas à nous. Le premier paquet fixe l'identifiant ; il se compare ainsi
        // à lui-même, sans branche à part.
        let destination = arrivee.destination();
        if *premiere.get_or_insert(destination) != destination {
            return Ok(None);
        }
        // §12.2 : où commence le paquet suivant, lu AVANT toute tentative
        // d'ouverture — c'est ce qui permet de passer outre celui-ci.
        let suivant = arrivee.packet_len();
        let Some(niveau) = arrivee.kind().and_then(Level::of) else {
            return Ok(None);
        };
        // §8.3 de RFC 9001 : le `0-RTT` ne se sert pas, et nous ne l'offrons
        // pas (C6). Il se jette, et le suivant se lit (§12.2).
        if niveau == Level::ZeroRtt {
            return Ok(suivant);
        }
        // ── §7.2 : LE CLIENT APPREND L'IDENTIFIANT DU SERVEUR ───────────────
        //
        // « Upon first receiving an Initial or Retry packet from the server, the
        // client uses the Source Connection ID supplied by the server as the
        // Destination Connection ID for subsequent packets. »
        //
        // **ET UNE SEULE FOIS** : la même section poursuit — « a client MUST NOT
        // change the value it sends […] in response to subsequent packets ».
        // Sans ce verrou, un tiers hors chemin qui injecterait un paquet à lui
        // détournerait la connexion vers son propre identifiant.
        //
        // On l'apprend AVANT de déchiffrer, et cela ne coûte rien : les clés
        // `Initial` sont dérivées de l'identifiant qu'on a CHOISI (§5.2), et non
        // de celui qu'on apprend. Un paquet forgé qui passerait ici échouerait
        // donc au déchiffrement — mais il aurait déjà changé notre destination.
        // C'est pourquoi le verrou est le premier paquet, et non le premier
        // paquet DÉCHIFFRÉ : §7.2 dit « first receiving », et attendre le
        // déchiffrement d'un paquet qu'on ne sait pas encore adresser
        // n'aboutirait pas.
        if matches!(self.role, Role::Client) && !self.distant_appris {
            self.distant = arrivee.source();
            self.distant_appris = true;
        }

        let espace = niveau.space();
        let rang = rang_de(espace);
        let plus_grand = self.recus[rang].largest();

        // **LES CLÉS D'ABORD, LE DÉCHIFFREMENT ENSUITE.** Un paquet d'un espace
        // dont on n'a pas — ou plus — les clés se jette : §5.7 de RFC 9001
        // permet de retenir ces paquets, mais retenir est de la mémoire offerte
        // à qui en demande, et le pair réémettra. **LE SUIVANT SE LIT** (§12.2) :
        // c'est typiquement le `Handshake` qu'un serveur coalesce derrière un
        // `Initial` retransmis, quand le client a déjà jeté ses clés `Initial`.
        // Un paquet qui ne se déchiffre pas se jette de même.
        let ouvert = match (rang, self.initiales_reception.as_ref()) {
            (0, Some(clefs)) => open_packet(reste, clefs, plus_grand, self.local.len()),
            (0, None) => return Ok(suivant),
            _ => match self.dechiffrement[rang].as_ref() {
                Some(clefs) => open_packet(reste, clefs, plus_grand, self.local.len()),
                None => return Ok(suivant),
            },
        };
        let ouvert = match ouvert {
            Ok(ouvert) => ouvert,
            Err(faute) => return self.sur_un_echec_d_ouverture(faute, suivant, maintenant),
        };

        // §12.4 : un paquet doit porter au moins une trame. Un paquet vide n'est
        // pas une amabilité, c'est un moyen de faire travailler sans rien dire.
        let charge = reste
            .get(ouvert.payload_at..ouvert.payload_at.saturating_add(ouvert.payload_len))
            .unwrap_or_default()
            .to_vec();

        // **UN PAQUET `1-RTT` QUI DEVANCE LA POIGNÉE DE MAIN SE JETTE, ET NE
        // S'ACQUITTE PAS.**
        //
        // §5.7 de RFC 9001 : un serveur installe ses clés de lecture `1-RTT`
        // avant que la poignée ne soit terminée, si bien qu'il PEUT déchiffrer
        // un tel paquet — et ne doit pas le traiter pour autant, puisque les
        // paramètres de transport du pair ne sont pas encore authentifiés. Il
        // n'y a alors rien à quoi appliquer une trame de flux.
        //
        // On ne l'acquitte pas non plus, et c'est le point : le pair le
        // réémettra, et il sera servi quand il y aura de quoi le servir.
        // L'acquitter reviendrait à dire « reçu » d'une requête qu'on a jetée.
        //
        // **C'EST LA GARDE QUI REND LES `expect` DE `une_trame` VRAIS** : toute
        // trame que §12.4 réserve au niveau applicatif passe forcément par ici.
        if matches!(niveau, Level::OneRtt) && self.flux.is_none() {
            return Ok(Some(ouvert.total));
        }

        let sollicite = self.les_trames(&charge, niveau, maintenant)?;

        // **CE REFUS EST LE NÔTRE, PAS CELUI DU PAIR.** `Received` refuse quand
        // il tient déjà plus d'intervalles qu'il n'en écrit (§19.3) — c'est-à-
        // dire quand le réseau est plus troué que ce qu'un `ACK` sait dire. On
        // en prend acte sans fermer : le pair réémettra, et les trous se
        // combleront.
        let _ = self.recus[rang].on_received(ouvert.number, sollicite, maintenant);
        // §4.9.1 de RFC 9001 : « a server MUST discard Initial keys when it
        // first successfully processes a Handshake packet ». Les garder
        // laisserait ouverte une porte que personne n'a plus de raison
        // d'emprunter.
        //
        // **LE SERVEUR SEULEMENT** — corrigé en 0.2.75 après la revue de
        // sécurité du 2026-12-13. Le client, lui, les jette quand il ÉMET son
        // premier `Handshake` (« a client MUST discard Initial keys when it first
        // sends a Handshake packet », voir `emettre`). Les jeter ici, à la
        // réception, lui faisait perdre l'acquittement `Initial` qu'il devait
        // encore au serveur : celui-ci gardait son `Initial` en vol, le
        // retransmettait, et le client ne pouvait plus le lire.
        if matches!(self.role, Role::Server) && ouvert.kind == PacketKind::Long(LongKind::Handshake)
        {
            self.jeter_les_initiales();
        }
        self.etat.on_packet_processed(espace, maintenant);
        Ok(Some(ouvert.total))
    }

    /// Un paquet ne s'est pas ouvert : on le jette, et l'on compte (§6.6 de
    /// RFC 9001).
    ///
    /// « If the total number of received packets that fail authentication
    /// within the connection, across all keys, exceeds the integrity limit for
    /// the selected AEAD, the endpoint MUST immediately close the connection
    /// with a connection error of type AEAD_LIMIT_REACHED and not process any
    /// more packets. »
    ///
    /// **AJOUTÉ PAR LA SECONDE REVUE DE SÉCURITÉ DU 2026-12-13 (M2).** Jusque-là,
    /// un échec de déchiffrement se jetait sans être compté. Depuis §12.2, le
    /// parcours continue après un tel paquet : un tiers pouvait donc soumettre
    /// une falsification par paquet coalescé, et non plus une par datagramme,
    /// sans que rien ne borne leur nombre.
    ///
    /// **SEUL UN ÉCHEC D'AUTHENTIFICATION COMPTE** : un paquet trop court pour
    /// être échantillonné, ou au numéro illisible, n'a soumis aucune
    /// falsification à l'AEAD. Au-delà de la limite, la connexion ferme
    /// elle-même et rend l'erreur ; `on_datagram` ne traite plus rien ensuite.
    ///
    /// **EN DEÇÀ DE LA LIMITE, ON PASSE AU SUIVANT** (§12.2) : `suivant` est la
    /// frontière que l'en-tête laisse lire en clair.
    fn sur_un_echec_d_ouverture(
        &mut self,
        faute: ams_quic::Error,
        suivant: Option<usize>,
        maintenant: u64,
    ) -> Result<Option<usize>, Error> {
        if faute.reason() == ams_quic::Reason::NotAuthentic {
            self.echecs_d_authentification = self.echecs_d_authentification.saturating_add(1);
        }
        if self.echecs_d_authentification > self.limite_d_integrite() {
            // **LA CONNEXION FERME ELLE-MÊME**, sans attendre l'appelant : §6.6
            // dit « immediately », et un appelant qui ignorerait l'erreur ne
            // doit pas pouvoir faire traiter un paquet de plus.
            self.close(TransportError::AeadLimitReached, maintenant);
            return Err(Error::new(Reason::LimiteAeadAtteinte));
        }
        Ok(suivant)
    }

    /// La limite d'intégrité de l'AEAD en vigueur (§6.6 de RFC 9001).
    ///
    /// Celle de la suite négociée dès qu'on a des clés de réception venues de
    /// la poignée de main ; avant, celle des clés `Initial`.
    fn limite_d_integrite(&self) -> u64 {
        self.dechiffrement[rang_de(Space::Application)]
            .as_ref()
            .or(self.dechiffrement[rang_de(Space::Handshake)].as_ref())
            .map_or(LIMITE_D_INTEGRITE_INITIALE, Clefs::limite_d_integrite)
    }

    /// Traite les trames d'un paquet. Rend `true` si l'une sollicite un
    /// acquittement (§2 de RFC 9002).
    fn les_trames(&mut self, charge: &[u8], niveau: Level, maintenant: u64) -> Result<bool, Error> {
        let mut reste = charge;
        let mut sollicite = false;
        while !reste.is_empty() {
            let Ok((trame, lus)) = Frame::parse(reste) else {
                // §12.4 condamnerait ; on se contente de jeter le reste du
                // paquet, qui n'a plus de frontière connue. Le pair réémettra.
                return Ok(sollicite);
            };
            reste = reste.get(lus..).unwrap_or_default();
            // §2 : tout sauf `ACK`, `PADDING` et `CONNECTION_CLOSE` sollicite.
            sollicite |= !matches!(
                trame,
                Frame::Ack(_) | Frame::Padding { .. } | Frame::ConnectionClose { .. }
            );
            self.une_trame(&trame, niveau, maintenant)?;
        }
        Ok(sollicite)
    }

    /// Traite une trame.
    fn une_trame(
        &mut self,
        trame: &Frame<'_>,
        niveau: Level,
        maintenant: u64,
    ) -> Result<(), Error> {
        // §12.4 : chaque trame a ses niveaux. « An endpoint MUST treat receipt of
        // a frame in a packet type that is not permitted as a connection error
        // of type PROTOCOL_VIOLATION. »
        //
        // **CE N'EST PAS UNE FORMALITÉ** : sans ce contrôle, une trame de flux
        // dans un paquet de poignée de main atteindrait une collection qui
        // n'existe pas encore. Et l'ignorer en silence ne vaut pas mieux — le
        // pair croirait avoir dit quelque chose.
        if !permise(trame, niveau) {
            return Err(Error::new(Reason::Quic(ams_quic::Reason::FrameNotAllowed)));
        }
        match *trame {
            Frame::Crypto { offset, data } => {
                self.poignee.on_crypto(niveau, offset, data)?;
            }
            // §19.20 : « A server MUST treat receipt of a HANDSHAKE_DONE frame
            // as a connection error of type PROTOCOL_VIOLATION. »
            //
            // **ET POUR UN CLIENT, C'EST LA CONFIRMATION** (§4.1.2).
            //
            // **LES CLÉS `Handshake` NE SONT PAS JETÉES ICI, ET C'EST UN ÉCART
            // CONNU** (contre-revue de sécurité du 2026-12-13, m-c). §4.9.2 de
            // RFC 9001 demande de les jeter à la confirmation : « An endpoint
            // MUST discard its Handshake keys when the TLS handshake is
            // confirmed ». Ce commentaire affirmait qu'elles partaient ; le code
            // ne les remet jamais à `None` — ni ici, ni côté serveur —, et
            // l'espace `Handshake` garde ce qu'il avait en vol. Non corrigé.
            Frame::HandshakeDone => match self.role {
                Role::Server => {
                    return Err(Error::new(Reason::Quic(ams_quic::Reason::FrameNotAllowed)));
                }
                Role::Client => {
                    self.poignee.confirmee_par_le_pair();
                    self.etat.on_handshake_confirmed();
                    // Annexe A.6 de RFC 9002 : la confirmation vaut validation.
                    self.adresse_validee_par_le_pair = true;
                }
            },
            Frame::Ack(ref ack) => self.sur_un_acquittement(ack, niveau.space(), maintenant)?,
            Frame::ConnectionClose { .. } => {
                self.etat
                    .on_connection_close(self.pto_de_l_etat(), maintenant);
            }
            Frame::Stream {
                stream,
                offset,
                data,
                fin,
            } => self.sur_un_flux(stream, offset, data, fin)?,
            Frame::ResetStream {
                stream, final_size, ..
            } => {
                self.sur_une_trame_de_flux(stream, |flux, id| flux.on_reset_stream(id, final_size))?
            }
            Frame::StopSending { stream, code } => {
                self.sur_une_trame_de_flux(stream, |flux, id| flux.on_stop_sending(id, code))?
            }
            Frame::MaxStreamData { stream, maximum } => {
                self.sur_une_trame_de_flux(stream, |flux, id| flux.on_max_stream_data(id, maximum))?
            }
            Frame::MaxData { maximum } => self
                .flux
                .as_mut()
                .expect("`un_paquet` jette un paquet `1-RTT` tant que les flux manquent")
                .on_max_data(maximum),
            Frame::MaxStreams {
                directional,
                maximum,
            } => self
                .flux
                .as_mut()
                .expect("`un_paquet` jette un paquet `1-RTT` tant que les flux manquent")
                .on_max_streams(directional, maximum),
            // Le reste ne concerne pas encore cette portée. **ON L'IGNORE
            // PLUTÔT QUE DE FERMER** : ce sont des trames que §19 définit, et
            // qu'on saura servir quand le chemin et les identifiants viendront.
            _ => {}
        }
        Ok(())
    }

    /// Les flux, une fois la poignée de main aboutie.
    ///
    /// `None` avant : §7.4 ne laisse croire les limites du pair qu'authentifiées.
    #[must_use]
    pub const fn streams(&self) -> Option<&Streams> {
        self.flux.as_ref()
    }

    /// On ouvre un flux (§2.1).
    ///
    /// # Errors
    ///
    /// [`Reason::PasEncoreDeFlux`] avant la fin de la poignée de main, et la
    /// faute de §4.6 au-delà du plafond que le pair a annoncé.
    pub fn open_stream(&mut self, sens: Directional) -> Result<StreamId, Error> {
        let flux = self
            .flux
            .as_mut()
            .ok_or_else(|| Error::new(Reason::PasEncoreDeFlux))?;
        flux.open(sens).map_err(Error::depuis_quic)
    }

    /// L'application écrit sur ce flux.
    ///
    /// Rend combien d'octets ont été pris. **CE N'EST PAS FORCÉMENT TOUT** : ce
    /// qui attend d'être émis est borné (C3), et une application pressée
    /// remplirait autrement la mémoire du serveur plus vite que le réseau ne la
    /// vide. Le reste se réécrit quand la place se libère.
    ///
    /// # Errors
    ///
    /// [`Reason::PasEncoreDeFlux`] avant la fin de la poignée de main, et la
    /// faute de §3.1 sur un flux qui n'émet pas.
    pub fn write(&mut self, flux: StreamId, octets: &[u8]) -> Result<usize, Error> {
        let rang = self.rang_ouvert(flux)?;
        let sortie = &mut self.sorties[rang];
        let place = SORTIE_OCTETS_MAX.saturating_sub(sortie.octets.len());
        let combien = place.min(octets.len());
        sortie
            .octets
            .extend_from_slice(octets.get(..combien).unwrap_or_default());
        Ok(combien)
    }

    /// L'application a fini d'écrire : le prochain paquet portera le `FIN`
    /// (§19.8).
    ///
    /// # Errors
    ///
    /// [`Reason::PasEncoreDeFlux`], et la faute de §3.1 sur un flux qui n'émet
    /// pas.
    pub fn finish(&mut self, flux: StreamId) -> Result<(), Error> {
        let rang = self.rang_ouvert(flux)?;
        self.fins[rang] = true;
        Ok(())
    }

    /// L'application annule ce flux : le pair recevra un `RESET_STREAM` (§19.4).
    ///
    /// # CE N'EST PAS UNE FERMETURE, C'EST UN RENONCEMENT
    ///
    /// `finish` dit « j'ai tout dit » ; celui-ci dit « ce que j'ai commencé à
    /// dire ne vaut rien, ne l'attends pas ». §3.3 les rend exclusifs : après une
    /// annulation, plus un octet ne part sur ce flux — ce qui restait à émettre
    /// est donc jeté ici, et non gardé pour un paquet qui ne viendra pas.
    ///
    /// Le `code` appartient à l'application : HTTP/3 y met un code de §8.1 de
    /// RFC 9114, et QUIC n'en connaît pas le sens (§20.2 de RFC 9000).
    ///
    /// # Errors
    ///
    /// [`Reason::PasEncoreDeFlux`] avant la fin de la poignée de main, et la
    /// faute de §3.1 sur un flux qui n'émet plus — **un flux dont tout est
    /// acquitté n'a plus rien à annuler**, et le dire au pair le ferait douter de
    /// ce qu'il a déjà livré à son application.
    pub fn reset(&mut self, flux: StreamId, code: u64) -> Result<(), Error> {
        let collection = self
            .flux
            .as_mut()
            .ok_or_else(|| Error::new(Reason::PasEncoreDeFlux))?;
        let taille_finale = collection.reset(flux).map_err(Error::depuis_quic)?;
        let rang = collection
            .slot(flux)
            .expect("`reset` vient de trouver ce flux");
        // §3.3 : ce qui n'est pas parti ne partira plus, et le `FIN` qu'on avait
        // promis n'a plus de sens — `RESET_STREAM` et `FIN` s'excluent.
        self.sorties[rang] = Sortie::default();
        self.fins[rang] = false;
        // **LA PREMIÈRE ANNULATION EST CELLE QUI COMPTE.** La redire remettrait
        // la trame en attente d'émission alors qu'elle est peut-être déjà partie,
        // et le pair recevrait deux fois la même chose sans rien apprendre.
        if self.annulations[rang].is_none() {
            self.annulations[rang] = Some(Annulation {
                code,
                taille_finale,
                emise: false,
            });
        }
        Ok(())
    }

    /// L'application lit ce qui est prêt sur ce flux, dans l'ordre.
    ///
    /// Rend combien d'octets ont été pris ; zéro si rien n'est prêt.
    pub fn read(&mut self, flux: StreamId, vers: &mut [u8]) -> usize {
        let Some(collection) = self.flux.as_mut() else {
            return 0;
        };
        let Some(rang) = collection.slot(flux) else {
            return 0;
        };
        collection.read(flux, &mut self.fenetres[rang], vers)
    }

    /// Combien d'octets sont prêts à être lus sur ce flux, dans l'ordre.
    #[must_use]
    pub fn readable(&self, flux: StreamId) -> u64 {
        self.flux
            .as_ref()
            .map_or(0, |collection| collection.readable(flux))
    }

    /// L'état de réception de ce flux, s'il en reçoit (§3.2).
    #[must_use]
    pub fn recv_state(&self, flux: StreamId) -> Option<ams_quic::RecvState> {
        self.flux
            .as_ref()
            .and_then(|collection| collection.recv_state(flux))
    }

    /// Les flux vivants, dans l'ordre de la table.
    ///
    /// **C'EST PAR LÀ QU'UNE APPLICATION LES PARCOURT** sans tenir elle-même la
    /// liste de ce qui vit — et sans que la table lui soit ouverte.
    pub fn streams_alive(&self) -> impl Iterator<Item = StreamId> + '_ {
        let collection = self.flux.as_ref();
        (0..FLUX_MAX).filter_map(move |rang| collection.and_then(|flux| flux.occupant(rang)))
    }

    /// L'application prend acte de l'annulation d'un flux (§3.2).
    ///
    /// **SANS CET APPEL, LA PLACE NE SE REND JAMAIS** : §3.2 sépare `Reset
    /// Recvd` de `Reset Read` justement pour que ce soit l'application qui
    /// décide quand elle a fini avec ce flux.
    pub fn read_reset(&mut self, flux: StreamId) {
        if let Some(collection) = self.flux.as_mut() {
            collection.read_reset(flux);
        }
    }

    /// Rend à la table les places des flux finis, et libère ce qui allait avec.
    ///
    /// # SANS CELA, UNE CONNEXION S'ÉPUISE SANS FAUTE
    ///
    /// Trente-deux flux, et plus jamais un de plus : la table se remplirait de
    /// flux morts, et le pair verrait ses ouvertures refusées sans avoir rien
    /// fait de mal. C'est aussi ce qui libère les fenêtres — un demi-mébioctet
    /// par connexion resterait autrement réservé pour rien.
    fn recolter_les_flux(&mut self) {
        let Some(collection) = self.flux.as_mut() else {
            return;
        };
        for rang in 0..FLUX_MAX {
            if collection.oublier(rang).is_some() {
                self.fenetres[rang] = Vec::new();
                self.sorties[rang] = Sortie::default();
                self.fins[rang] = false;
                self.annulations[rang] = None;
            }
        }
    }

    /// Le rang de ce flux, s'il est ouvert et que nous pouvons y écrire.
    fn rang_ouvert(&mut self, flux: StreamId) -> Result<usize, Error> {
        let collection = self
            .flux
            .as_ref()
            .ok_or_else(|| Error::new(Reason::PasEncoreDeFlux))?;
        // §3.1 : écrire sur un flux qui n'émet pas — parce qu'il n'existe pas,
        // parce qu'il ne va pas dans ce sens, ou parce qu'il est déjà terminé —
        // est NOTRE faute. La taire laisserait l'application croire que ses
        // octets partiront.
        match collection.can_send(flux) {
            true => Ok(collection
                .slot(flux)
                .expect("`can_send` ne dit vrai que d'un flux vivant")),
            false => Err(Error::new(Reason::PasEncoreDeFlux)),
        }
    }

    /// Range une trame `STREAM` (§19.8).
    ///
    /// # LA FENÊTRE NE S'ALLOUE QU'AU PREMIER OCTET
    ///
    /// Un pair qui ouvre trente-deux flux sans rien y écrire ne doit pas nous
    /// faire réserver un demi-mébioctet. C'est la même prudence que §5.2.2 pour
    /// les datagrammes : on ne dépense qu'après avoir vu quelque chose.
    fn sur_un_flux(
        &mut self,
        stream: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        // **LA COLLECTION EXISTE FORCÉMENT ICI** : §12.4 vient de refuser cette
        // trame hors du niveau applicatif, et les clés de lecture `1-RTT`
        // s'installent dans le même appel que la construction des flux. Un
        // `else` ouvrirait une branche que rien ne peut emprunter.
        let flux = self
            .flux
            .as_mut()
            .expect("`un_paquet` jette un paquet `1-RTT` tant que les flux manquent");
        // Le numéro vient d'un entier de §16, et `StreamId` a le même espace.
        let id = StreamId::new(stream).expect("un numéro de flux tient dans l'espace de §16");
        // **UNE TRAME RETARDATAIRE NE FERME PAS LA CONNEXION** (§3.3).
        //
        // Un flux fini puis récolté n'a plus de place dans la table, et son rang
        // reste sous le plafond : le pair peut donc parler d'un flux que nous
        // avons oublié, sans faute de sa part. `accueillir` le dit par
        // `SendClosed`, et la seule conduite juste est de JETER la trame — la
        // compter pour une faute condamnerait un pair irréprochable.
        let rang = match flux.accueillir(id) {
            Ok(rang) => rang,
            Err(faute) if faute.reason() == ams_quic::Reason::SendClosed => return Ok(()),
            Err(faute) => return Err(Error::depuis_quic(faute)),
        };
        let fenetre = &mut self.fenetres[rang];
        if fenetre.is_empty() {
            fenetre.resize(FLUX_FENETRE, 0);
        }
        flux.on_stream(id, offset, data, fin, fenetre)
            .map_err(Error::depuis_quic)?;
        Ok(())
    }

    /// Range une trame qui parle d'un flux sans en porter les octets.
    ///
    /// **AVANT LA POIGNÉE DE MAIN, ON N'A PAS DE FLUX ET L'ON N'EN INVENTE PAS**
    /// : ces trames ne peuvent arriver qu'en `1-RTT`, et si les paramètres du
    /// pair ne sont pas encore lus, il n'y a rien à quoi les appliquer.
    ///
    /// **ET CE N'EST PAS ICI QUE CELA SE DÉCIDE**, mais dans [`Connection::un_paquet`],
    /// qui jette un paquet `1-RTT` tant que les flux manquent. Cette prose-là
    /// disait déjà le bon traitement, et le code au-dessous PANIQUAIT : un pair
    /// qui coalesce son `Finished` et sa première requête — c'est-à-dire tout
    /// client réel — faisait tomber le fil de travail.
    fn sur_une_trame_de_flux(
        &mut self,
        stream: u64,
        quoi_faire: impl FnOnce(&mut Streams, StreamId) -> Result<(), ams_quic::Error>,
    ) -> Result<(), Error> {
        let flux = self
            .flux
            .as_mut()
            .expect("`un_paquet` jette un paquet `1-RTT` tant que les flux manquent");
        let id = StreamId::new(stream).expect("un numéro de flux tient dans l'espace de §16");
        // La même règle que pour `STREAM` : un flux oublié se tait, il ne
        // condamne pas.
        match quoi_faire(flux, id) {
            Ok(()) => Ok(()),
            Err(faute) if faute.reason() == ams_quic::Reason::SendClosed => Ok(()),
            Err(faute) => Err(Error::depuis_quic(faute)),
        }
    }

    /// Un `ACK` est arrivé : on en tire le trajet, la congestion et les pertes.
    fn sur_un_acquittement(
        &mut self,
        ack: &ams_proto_quic::Ack<'_>,
        espace: Space,
        maintenant: u64,
    ) -> Result<(), Error> {
        let rang = rang_de(espace);
        // §13.1 de RFC 9000 : « An endpoint SHOULD treat receipt of an
        // acknowledgment for a packet it did not send as a connection error of
        // type PROTOCOL_VIOLATION ». **ON LE DÉTECTE AVANT TOUT** (revue de
        // sécurité du 2026-12-14, m3) : `on_ack_each` retiendrait ce numéro
        // comme plus grand acquitté, et la détection de perte, au seuil de
        // paquets, déclarerait perdu tout ce qui est en vol — un pair diviserait
        // ainsi notre fenêtre à volonté. Les numéros d'un espace partent de zéro
        // et croissent un à un : tout ce qui est parti est sous `prochain`.
        if ack.largest >= self.prochain[rang] {
            return Err(Error::new(Reason::Quic(
                ams_quic::Reason::AckOfUnsentPacket,
            )));
        }
        // **`false` : ON NE PRÉTEND PAS SAVOIR D'AVANCE** si cet `ACK` a déjà
        // été vu. §13.2.3 de RFC 9000 fait réacquitter ce qui l'a déjà été, et
        // c'est `Sent::on_ack` qui tranche — il ne rend un plus grand
        // nouvellement acquitté que s'il en a réellement retiré un.
        //
        // **LA CONGESTION APPREND CHAQUE PAQUET AVEC SON INSTANT D'ENVOI**
        // (annexe B.5 de RFC 9002) : c'est lui, et non l'instant de cet `ACK`,
        // qui dit si le paquet était parti pendant la récupération (§7.3.2). La
        // version précédente passait le total et `maintenant` (revue de
        // sécurité du 2026-12-14).
        let congestion = &mut self.congestion;
        let acquis = self.emis[rang]
            .on_ack_each(ack, false, |octets, parti_a| {
                congestion.on_acked(octets, parti_a);
            })
            .map_err(|_| Error::new(Reason::Quic(ams_quic::Reason::TooManyHoles)))?;

        // §5.1 de RFC 9002 : l'échantillon de trajet ne se prend que sur le plus
        // grand nouvellement acquitté, ET s'il y avait un sollicitant.
        if let Some((_, parti_a)) = acquis.largest
            && acquis.eliciting
        {
            let aller_retour = maintenant.saturating_sub(parti_a);
            let annonce = decode_ack_delay(ack.delay, self.exposant).unwrap_or(0);
            self.rtt.sample(aller_retour, annonce, ACQUITTEMENT_MAX_US);
        }
        // §6.2.2.1 de RFC 9002, et l'annexe A.7 qui réarme le délai à chaque
        // `ACK` : le sondage anti-interblocage repart d'ici — **SI L'`ACK` A
        // ACQUITTÉ QUELQUE CHOSE DE NEUF** (A.7 rend la main avant le réarmement
        // quand rien ne l'est ; contre-revue de sécurité du 2026-12-14, m-ii).
        // Un pair qui répéterait un `ACK` déjà vu repousserait sinon le sondage
        // à volonté.
        if acquis.count > 0 {
            self.ancre_du_sondage = maintenant;
        }
        // **UN `ACK` EN `Handshake` PROUVE QUE LE SERVEUR A VALIDÉ NOTRE
        // ADRESSE** (§8.1 de RFC 9000, `PeerCompletedAddressValidation` de
        // l'annexe A.6 de RFC 9002) : il a lu un paquet `Handshake`, ce que seul
        // le détenteur de l'adresse pouvait lui envoyer. Côté serveur, le
        // drapeau est déjà vrai.
        if espace == Space::Handshake {
            self.adresse_validee_par_le_pair = true;
        }
        // **UN ACQUITTEMENT REMET LE COMPTE DE SONDAGES À ZÉRO** : le pair
        // parle, donc le doublement n'a plus de raison d'être — **SAUF CHEZ UN
        // CLIENT DONT L'ADRESSE N'EST PAS ENCORE VALIDÉE** (annexe A.7 de RFC
        // 9002, revue de sécurité du 2026-12-14, m6) : un `ACK` `Initial` ne dit
        // pas que le serveur peut de nouveau émettre, et repartir d'un délai
        // court ferait sonder un serveur muré à sa borne au rythme de la
        // première tentative.
        if acquis.count > 0 && self.adresse_validee_par_le_pair {
            self.sondages = 0;
        }
        self.sur_les_acquittements(rang, ack);

        let perdus = self.emis[rang].detect_lost(&self.rtt, maintenant);
        self.sur_les_pertes(rang, &perdus, maintenant);
        Ok(())
    }

    /// Fait avancer le préfixe confirmé du flux `CRYPTO`.
    fn sur_les_acquittements(&mut self, rang: usize, ack: &ams_proto_quic::Ack<'_>) {
        // **`Sent::on_ack` A DÉJÀ REFUSÉ** un intervalle qui descend sous zéro
        // (§19.3.1) : on n'arrive ici qu'avec un `ACK` sain. Le repli sur le
        // plus grand ne crédite alors qu'un seul paquet — prudent, et sans
        // branche que rien n'emprunte.
        let plus_petit = ack.smallest().unwrap_or(ack.largest);
        let mut restantes = Vec::with_capacity(self.enveloppes[rang].len());
        for enveloppe in &self.enveloppes[rang] {
            // On ne déplie pas les intervalles : le premier suffit à faire
            // avancer un préfixe, et ce qui reste sera crédité par l'`ACK`
            // suivant — qui réacquitte (§13.2.3 de RFC 9000).
            let acquitte = enveloppe.numero >= plus_petit && enveloppe.numero <= ack.largest;
            if !acquitte {
                restantes.push(*enveloppe);
                continue;
            }
            if let Some((decalage, longueur)) = enveloppe.crypto {
                self.sortie[rang].on_acked(decalage, longueur);
            }
            if let Some((id, decalage, longueur)) = enveloppe.flux
                && let Some(place) = self.flux.as_ref().and_then(|flux| flux.slot(id))
            {
                // §3.1 : c'est ce qui fait passer un flux à `Data Recvd`, donc
                // ce qui rend sa place à la table.
                //
                // La collection existe : `slot` vient d'en rendre un rang.
                let _ = self
                    .flux
                    .as_mut()
                    .expect("`slot` vient d'en rendre un rang")
                    .on_acked(id, decalage, longueur);
                self.sorties[place].on_acked(decalage, longueur);
            }
            // §3.1 : c'est l'acquittement du `RESET_STREAM` qui fait passer le
            // flux à `Reset Recvd`, donc ce qui rend sa place à la table.
            if let Some(id) = enveloppe.annulation
                && let Some(place) = self.flux.as_ref().and_then(|flux| flux.slot(id))
            {
                self.flux
                    .as_mut()
                    .expect("`slot` vient d'en rendre un rang")
                    .on_reset_acked(id);
                self.annulations[place] = None;
            }
        }
        self.enveloppes[rang] = restantes;
    }

    /// Ce qui est perdu repart, et la congestion en tient compte.
    fn sur_les_pertes(&mut self, rang: usize, perdus: &ams_quic::Lost, maintenant: u64) {
        if perdus.is_empty() {
            return;
        }
        let mut restantes = Vec::with_capacity(self.enveloppes[rang].len());
        for enveloppe in &self.enveloppes[rang] {
            match perdus.numbers().contains(&enveloppe.numero) {
                true => {
                    if let Some((decalage, _)) = enveloppe.crypto {
                        self.sortie[rang].on_lost(decalage);
                    }
                    // §13.3 : ce qui s'est perdu repart, en reculant le curseur.
                    if let Some((id, decalage, _)) = enveloppe.flux
                        && let Some(place) = self.flux.as_ref().and_then(|flux| flux.slot(id))
                    {
                        self.sorties[place].on_lost(decalage);
                    }
                    // §13.3 : une annulation perdue se REDIT, à l'identique — sa
                    // taille finale ne changera plus.
                    if let Some(id) = enveloppe.annulation
                        && let Some(place) = self.flux.as_ref().and_then(|flux| flux.slot(id))
                        && let Some(annulation) = self.annulations[place]
                    {
                        self.annulations[place] = Some(Annulation {
                            emise: false,
                            ..annulation
                        });
                    }
                }
                false => restantes.push(*enveloppe),
            }
        }
        self.enveloppes[rang] = restantes;
        // ── ANNEXE B.8 DE RFC 9002 : LES DEUX INSTANTS, OU RIEN ──────────────
        //
        // **LA VERSION PRÉCÉDENTE PASSAIT `0, 0`** (revue de sécurité du
        // 2026-12-14) : la première perte ouvrait une période de récupération
        // commencée à l'instant zéro, et toute perte suivante, partie après
        // zéro, s'y voyait couverte. La fenêtre ne baissait plus qu'une fois par
        // connexion, pendant que les acquittements la faisaient croître.
        //
        // **ET SANS PERDU EN VOL, PAS D'ÉVÉNEMENT DE CONGESTION** : un paquet
        // qui ne portait que des `ACK` n'était pas compté en vol (§2), et sa
        // perte ne dit rien du chemin. La version précédente divisait la
        // fenêtre quand même.
        if let Some(envoye_a) = perdus.last_sent() {
            self.congestion
                .on_lost(perdus.bytes(), envoye_a, maintenant);
        }
    }

    /// Tire de TLS ce qu'il a à dire, et installe les clés qu'il donne.
    fn avancer_la_poignee(&mut self) -> Result<(), Error> {
        while let Some(mut vol) = self.poignee.next_flight()? {
            let rang = rang_de(vol.level().space());
            self.sortie[rang].octets.extend_from_slice(vol.bytes());
            if let Some(change) = vol.take_change() {
                self.installer(change);
            }
        }
        self.confirmer_si_complete()?;
        Ok(())
    }

    /// Bâtit les flux dès que la poignée de main est terminée.
    ///
    /// # ELLE EST APPELÉE DEPUIS LES DEUX CÔTÉS, ET C'EST LE CORRECTIF
    ///
    /// Elle vivait dans [`Connection::avancer_la_poignee`], que seule
    /// `poll_transmit` appelait : les flux ne naissaient donc qu'à l'ÉMISSION
    /// suivante. Un pair qui coalesce son `Finished` et sa première requête —
    /// c'est-à-dire tout client réel — voyait son second paquet arriver sur une
    /// collection absente, et faisait paniquer le fil de travail.
    ///
    /// [`Connection::on_datagram`] l'appelle maintenant après chaque paquet :
    /// quand le `Finished` vient d'être lu, le paquet suivant du MÊME datagramme
    /// trouve de quoi être servi.
    ///
    /// # Errors
    ///
    /// [`Reason::Tls`] si l'ALPN n'a rien retenu ; [`Reason::BadParameters`] si
    /// les paramètres du pair ne se lisent pas.
    fn confirmer_si_complete(&mut self) -> Result<(), Error> {
        // §4.1.2 de RFC 9001 : côté serveur, terminer c'est confirmer — et §19.20
        // demande de le DIRE au client, qui ne peut pas le deviner.
        if self.poignee.is_complete() && !self.confirmee {
            self.poignee.check_alpn()?;
            // **SEUL LE SERVEUR ÉMET `HANDSHAKE_DONE`** (§19.20), et c'est lui
            // qui confirme en terminant (§4.1.2). Le client, lui, attend cette
            // trame — voir `une_trame`.
            self.a_confirmer = matches!(self.role, Role::Server);
            // §7.4 : « An endpoint MUST treat receipt of transport parameters
            // that it cannot process as a connection error of type
            // TRANSPORT_PARAMETER_ERROR. » Les ignorer laisserait la connexion
            // tourner sur des limites qu'on aurait inventées.
            //
            // **LE `Sender` EST CELUI DU PAIR**, et non le nôtre : §18.2 réserve
            // certains paramètres au serveur, et les lire avec le mauvais sens
            // ferait accepter d'un client ce que lui seul n'a pas le droit de
            // dire.
            let sens = match self.role {
                Role::Server => Sender::Client,
                Role::Client => Sender::Server,
            };
            let siens = self
                .poignee
                .peer_parameters()
                .and_then(|octets| TransportParameters::read(octets, sens).ok())
                .ok_or_else(|| Error::new(Reason::BadParameters))?;

            // ── §7.3 : LA PREUVE QUE LE PREMIER PAQUET N'A PAS ÉTÉ RÉÉCRIT ──
            //
            // « The client MUST […] verify that the value of the
            // original_destination_connection_id transport parameter matches
            // the Destination Connection ID field of the first Initial packet
            // it sent. »
            //
            // **C'EST LE SEUL CONTRÔLE QUI DISTINGUE UNE POIGNÉE DE MAIN D'UNE
            // POIGNÉE DE MAIN DÉTOURNÉE** au niveau du transport : un
            // intermédiaire qui aurait réécrit l'identifiant de destination du
            // premier paquet ne peut pas faire coïncider cette valeur, qui est
            // authentifiée par TLS.
            if let Some(choisie) = self.origine_choisie
                && siens.original_destination_connection_id != Some(choisie)
            {
                return Err(Error::new(Reason::BadParameters));
            }
            // **ET C'EST MAINTENANT SEULEMENT** qu'on croit son exposant : avant,
            // rien ne l'authentifiait.
            self.exposant = siens.ack_delay_exponent;
            // ── §10.1 : LE DÉLAI D'INACTIVITÉ EST LE MINIMUM DES DEUX ───────
            //
            // « the idle timeout is the minimum of the two advertised values ».
            // Il ne l'était pas : chaque bout appliquait le sien, faute que
            // celui du pair remonte jusqu'à la machine à états. Un serveur qui
            // ferme à trente secondes face à un client qui en tient soixante,
            // ce sont trente secondes pendant lesquelles le client croit tenir
            // une connexion que l'autre a déjà oubliée — et §10.1 fait taire
            // l'extinction, donc il ne l'apprend pas.
            //
            // **ICI, ET PAS PLUS TÔT** : §7.4 veut des paramètres authentifiés.
            // Avant la fin de la poignée de main, un tiers pourrait proposer une
            // microseconde et faire tomber la connexion.
            self.etat
                .set_peer_idle_timeout(siens.max_idle_timeout_ms.saturating_mul(1_000));
            // **C'EST LE PREMIER INSTANT OÙ L'ON A LE DROIT DE BÂTIR LES FLUX** :
            // avant, ses limites n'étaient pas authentifiées.
            // §2.1 : la numérotation des flux dépend de qui les ouvre. Passer
            // `Initiator::Server` côté client ferait ouvrir des flux que le pair
            // lirait comme les siens.
            let nous = match self.role {
                Role::Server => Initiator::Server,
                Role::Client => Initiator::Client,
            };
            self.flux = Some(Streams::new(nous, &self.notres, &siens));
            self.fenetres = (0..FLUX_MAX).map(|_| Vec::new()).collect();
            self.sorties = (0..FLUX_MAX).map(|_| Sortie::default()).collect();
            self.fins = vec![false; FLUX_MAX];
            self.annulations = vec![None; FLUX_MAX];
            self.siens = Some(siens);
            // **CÔTÉ CLIENT, ON N'A PAS ENCORE CONFIRMÉ** : §4.1.2 attend un
            // `HANDSHAKE_DONE`. Ce qui vient d'être fait est de TERMINER, ce qui
            // suffit à bâtir les flux — leurs limites sont authentifiées — mais
            // pas à jeter les clés `Handshake` (§4.9.2).
            if matches!(self.role, Role::Server) {
                self.etat.on_handshake_confirmed();
            }
            self.confirmee = true;
        }
        Ok(())
    }

    /// Range les clés qu'un changement apporte.
    fn installer(&mut self, change: KeyChange) {
        let (espace, clefs) = match change {
            KeyChange::Handshake { keys } => (Space::Handshake, keys),
            KeyChange::OneRtt { keys, .. } => (Space::Application, keys),
        };
        let rang = rang_de(espace);
        self.chiffrement[rang] = Some(Clefs::new(clefs.local.packet, clefs.local.header));
        self.dechiffrement[rang] = Some(Clefs::new(clefs.remote.packet, clefs.remote.header));
    }

    /// Compose et scelle un paquet pour cet espace, s'il y a de quoi.
    ///
    /// Rend ce qu'il occupe et s'il sollicite un acquittement.
    ///
    /// # RIEN N'ÉCHOUE ICI, ET C'EST POURQUOI IL N'Y A PAS DE `Result`
    ///
    /// Tout ce qui pouvait refuser a été vérifié avant d'écrire : la place de
    /// chaque trame, la borne de §5.4.2, la présence des clés. **Un `Result`
    /// dont la variante d'erreur est inatteignable n'est pas une prudence** :
    /// c'est une branche que chaque appelant doit propager sans jamais
    /// l'emprunter.
    fn un_envoi(
        &mut self,
        espace: Space,
        out: &mut [u8],
        restreint: bool,
        maintenant: u64,
    ) -> Option<(usize, bool)> {
        let rang = rang_de(espace);
        // **PAS DE GARDE SUR UN TAMPON VIDE** : `payload_capacity` rend zéro
        // pour lui, et le refus de §5.4.2 juste en dessous s'en charge. Deux
        // façons de dire la même chose laisseraient l'une des deux sans emploi.
        let numero = self.prochain[rang];
        let plus_grand = self.emis[rang].largest_acked();
        let plan = self.plan_de(espace);
        let capacite = payload_capacity(&plan, numero, plus_grand, out.len());
        if capacite < 4 {
            return None;
        }

        let mut trames = [0_u8; 1_500];
        // **LA BORNE SE CALCULE UNE FOIS**, avant tout emprunt : ce que le
        // paquet peut porter, et jamais plus que le tampon de composition.
        let borne = min(capacite, trames.len());
        let mut pose = 0_usize;
        let mut sollicite = false;
        // §14.1 : un datagramme qui porte un `Initial` sollicitant fait au moins
        // 1200 octets. **QUAND LA PLACE NE LES LAISSE PAS, L'`INITIAL` NE
        // SOLLICITE PAS** : il ne porte que ce qui ne demande pas de réponse —
        // l'`ACK`, et la fermeture (§13.2.1). Ni `CRYPTO` ni `PING` : leur
        // envoi attend que le budget de §8.1 rouvre 1200 octets. L'autre voie —
        // bourrer jusqu'au plancher malgré le budget — est celle qui faisait du
        // serveur un amplificateur ; partir sous le plancher violerait §14.1.
        // `Initial` est le premier espace du datagramme : `out` est donc toute
        // la place.
        //
        // **`restreint` RETIENT DE MÊME TOUT CE QUI SOLLICITE**, dans tous les
        // espaces : c'est le datagramme qui passe outre la fenêtre de
        // congestion (voir `emettre`), et §7 de RFC 9002 ne le permet qu'à ce
        // qui ne sollicite pas — l'`ACK` et la fermeture.
        let bride = espace == Space::Initial && out.len() < INITIAL_DATAGRAM_OCTETS_MIN;
        let retenu = bride || restreint;
        // **CÔTÉ CLIENT, PAS D'`INITIAL` DU TOUT SOUS LE PLANCHER** : §14.1 lui
        // fait bourrer même celui qui ne fait qu'acquitter, et la place ne le
        // permet pas. L'acquittement attend le datagramme suivant.
        if bride && matches!(self.role, Role::Client) {
            return None;
        }

        // §13.2 : l'`ACK` d'abord. Il ne sollicite rien, et le placer devant
        // garantit qu'il part même si la charge est pleine.
        if self.recus[rang].owes_ack() {
            let place = trames.get_mut(..borne).unwrap_or_default();
            if let Ok(Some(ecrits)) =
                self.recus[rang].write_ack(maintenant, DEFAULT_ACK_DELAY_EXPONENT, place)
            {
                pose = ecrits;
                self.recus[rang].on_ack_sent();
            }
        }

        // §10.2 : une fermeture se dit, et à UN SEUL niveau — le plus haut dont
        // on ait les clés. La répéter dans chaque paquet du datagramme
        // n'apprendrait rien de plus au pair, et §10.2.3 demande seulement
        // qu'elle soit lisible par lui.
        if let Some(code) = self.fermeture
            && self.a_dire
            && espace == self.espace_de_fermeture()
        {
            let close = Frame::ConnectionClose {
                code,
                frame_type: Some(0),
                reason: &[],
            };
            // **C'EST L'ÉCRITURE QUI DIT S'IL Y A LA PLACE.** La première
            // version réservait quatre octets — « un octet chacun quand ils
            // sont petits » —, puis écrivait sous un `expect`. Mais le code
            // d'une alerte TLS (`0x0100` + alerte, §4.8 de RFC 9001) prend deux
            // octets en entier de §16 : la trame en fait alors cinq, et
            // l'`expect` paniquait quand il en restait exactement quatre. Pas de
            // place : rien n'est écrit, et la fermeture attend le paquet
            // suivant.
            let place = trames.get_mut(pose..borne).unwrap_or_default();
            if let Ok(ecrits) = close.write(place) {
                pose = pose.saturating_add(ecrits);
                self.a_dire = false;
            }
        }

        // Le flux `CRYPTO`, à la place qui reste.
        let mut porte = None;
        if self.fermeture.is_none() && !retenu {
            let (decalage, attente) = self.sortie[rang].en_attente();
            if !attente.is_empty() {
                // La trame porte un type et deux entiers de §16, qui font huit
                // octets chacun au pire. **DIX-SEPT, ET NON SEIZE** : la
                // première version comptait trop court d'un octet, ce qui aurait
                // fait échouer l'écriture pour un décalage assez grand — donc
                // jamais pendant une poignée de main, et un jour en production.
                let entete = ENTETE_CRYPTO_MAX;
                let libre = borne.saturating_sub(pose).saturating_sub(entete);
                let combien = min(libre, attente.len());
                if combien > 0 {
                    let morceau = attente.get(..combien).unwrap_or_default();
                    let trame = Frame::Crypto {
                        offset: decalage,
                        data: morceau,
                    };
                    let place = trames.get_mut(pose..).unwrap_or_default();
                    // **LA PLACE A ÉTÉ RÉSERVÉE JUSTE AU-DESSUS**, en-tête
                    // compris : un `if let Ok` ouvrirait ici une branche que
                    // rien ne peut emprunter.
                    let ecrits = trame
                        .write(place)
                        .expect("`libre` a réservé l'en-tête de la trame");
                    pose = pose.saturating_add(ecrits);
                    sollicite = true;
                    porte = Some((decalage, u64::try_from(combien).unwrap_or(0)));
                }
            }
        }

        // Les flux, à la place qui reste, et seulement en `1-RTT`.
        let mut emporte = None;
        let mut annule = None;
        if self.fermeture.is_none() && !restreint && espace == Space::Application {
            pose = self.annoncer_les_credits(&mut trames, pose, borne, &mut sollicite);
            // **L'ANNULATION AVANT LES OCTETS**, et l'ordre a une raison : un
            // flux annulé n'a plus d'octets à poser (§3.3), et le pair a tout
            // intérêt à l'apprendre au plus tôt — c'est ce qui lui rend la
            // mémoire qu'il gardait pour une requête qu'on ne servira pas.
            if let Some((id, ecrits)) = self.poser_une_annulation(&mut trames, pose, borne) {
                pose = pose.saturating_add(ecrits);
                sollicite = true;
                annule = Some(id);
            }
            if let Some((porte_flux, ecrits)) = self.poser_un_flux(&mut trames, pose, borne) {
                pose = pose.saturating_add(ecrits);
                sollicite = true;
                emporte = Some(porte_flux);
            }
        }

        // §19.20 : le serveur, et lui seul, dit que la poignée est confirmée.
        if self.a_confirmer && !restreint && espace == Space::Application && pose < borne {
            let place = trames.get_mut(pose..borne).unwrap_or_default();
            pose = pose.saturating_add(
                Frame::HandshakeDone
                    .write(place)
                    .expect("un octet, et la place vient d'être vérifiée"),
            );
            sollicite = true;
            self.a_confirmer = false;
        }

        // §6.2.4 de RFC 9002 pour le sondage, §10.1.2 de RFC 9000 pour le
        // maintien : l'un et l'autre doivent SOLLICITER, sans quoi ils ne
        // provoquent pas l'acquittement qui les rend utiles.
        //
        // **UNE SEULE TRAME POUR LES DEUX MOTIFS** : si quelque chose sollicite
        // déjà, le maintien est fait — il n'y a pas de `PING` à ajouter pour
        // tenir un chemin que le trafic tient déjà.
        //
        // **NI EN FERMETURE** (§10.2.1 de RFC 9000 ; contre-revue de sécurité du
        // 2026-12-14, m-i) : seul le `CONNECTION_CLOSE` part. Un `PING` à côté le
        // faisait solliciter, et un sondage dû se croyait fait par lui.
        if (self.sonder || self.maintenir)
            && !sollicite
            && !retenu
            && self.fermeture.is_none()
            && pose < borne
        {
            let place = trames.get_mut(pose..borne).unwrap_or_default();
            pose = pose.saturating_add(
                Frame::Ping
                    .write(place)
                    .expect("un octet, et la place vient d'être vérifiée"),
            );
            sollicite = true;
        }

        if pose == 0 {
            return None;
        }
        // §5.4.2 de RFC 9001 : de quoi échantillonner. Un `PADDING` complète.
        while pose < 4 && pose < trames.len() {
            trames[pose] = 0;
            pose = pose.saturating_add(1);
        }

        let corps = trames.get(..pose).unwrap_or_default();
        let ecrit = match rang {
            0 => self
                .initiales_emission
                .as_ref()
                .map(|clefs| seal_packet(out, clefs, &plan, numero, plus_grand, corps)),
            _ => self.chiffrement[rang]
                .as_ref()
                .map(|clefs| seal_packet(out, clefs, &plan, numero, plus_grand, corps)),
        };
        let Some(Ok(ecrit)) = ecrit else {
            return None;
        };

        self.prochain[rang] = numero.saturating_add(1);
        let octets = u64::try_from(ecrit).unwrap_or(0);
        // §2 de RFC 9002 : un paquet qui ne porte que des `ACK` ne compte pas en
        // vol. Le compter ferait rétrécir la fenêtre à chaque acquittement.
        let _ = self.emis[rang].on_sent(numero, maintenant, octets, sollicite, sollicite);
        self.enveloppes[rang].push(Enveloppe {
            numero,
            crypto: porte,
            flux: emporte,
            annulation: annule,
        });
        if let Some((_, longueur)) = porte {
            self.sortie[rang].on_sent(longueur);
        }
        Some((ecrit, sollicite))
    }

    /// Annonce les crédits qu'on peut annoncer (§19.9, §19.11).
    ///
    /// # ON N'ANNONCE QUE CE QUI DIT QUELQUE CHOSE DE NEUF
    ///
    /// `grant_data` et `grant_streams` rendent `None` quand la limite en vigueur
    /// suffit déjà. Écrire quand même coûterait un paquet au pair sans rien lui
    /// apprendre — et §4.1 ne demande d'annoncer que ce qui change.
    fn annoncer_les_credits(
        &mut self,
        trames: &mut [u8],
        depart: usize,
        borne: usize,
        sollicite: &mut bool,
    ) -> usize {
        let mut pose = depart;
        let Some(flux) = self.flux.as_mut() else {
            return pose;
        };
        // §4.1 : on rouvre ce que l'application a lu. Une fenêtre qu'on ne
        // rouvrirait jamais figerait le flux dès qu'elle serait pleine.
        if let Some(limite) = flux.grant_data(CONNEXION_OCTETS)
            && let Some(place) = trames.get_mut(pose..borne)
            && let Ok(ecrits) = (Frame::MaxData { maximum: limite }).write(place)
        {
            pose = pose.saturating_add(ecrits);
            *sollicite = true;
            flux.set_max_data(limite);
        }
        // §4.1 : ET CHAQUE FLUX, À MESURE QUE L'APPLICATION LE LIT. Sans ces
        // trames, un flux restait figé à sa première fenêtre de seize
        // kibioctets, et une requête plus longue ne finissait jamais d'arriver.
        for rang in 0..FLUX_MAX {
            if let Some((id, limite)) = flux.grant_stream_data(rang, FLUX_OCTETS)
                && let Some(place) = trames.get_mut(pose..borne)
                && let Ok(ecrits) = (Frame::MaxStreamData {
                    stream: id.value(),
                    maximum: limite,
                })
                .write(place)
            {
                pose = pose.saturating_add(ecrits);
                *sollicite = true;
                flux.set_max_stream_data(rang, limite);
            }
        }
        for sens in [Directional::Bidirectional, Directional::Unidirectional] {
            if let Some(plafond) = flux.grant_streams(sens)
                && let Some(place) = trames.get_mut(pose..borne)
                && let Ok(ecrits) = (Frame::MaxStreams {
                    directional: sens,
                    maximum: plafond,
                })
                .write(place)
            {
                pose = pose.saturating_add(ecrits);
                *sollicite = true;
                // **APRÈS L'ÉCRITURE, ET PAS AVANT** : le plafond ne vaut que
                // lorsque la trame est réellement dans le paquet.
                flux.set_max_streams(sens, plafond);
            }
        }
        pose
    }

    /// Pose une annulation en attente, s'il y en a une (§19.4).
    ///
    /// Rend le flux annulé et ce que la trame a pris.
    ///
    /// **UNE PAR PAQUET, COMME POUR LES OCTETS D'UN FLUX** : l'enveloppe n'en
    /// retient qu'une, et en poser deux en ferait oublier une au premier
    /// acquittement.
    fn poser_une_annulation(
        &mut self,
        trames: &mut [u8],
        depart: usize,
        borne: usize,
    ) -> Option<(StreamId, usize)> {
        for rang in 0..FLUX_MAX {
            let Some(annulation) = self.annulations.get(rang).copied().flatten() else {
                continue;
            };
            if annulation.emise {
                continue;
            }
            // **UNE ANNULATION NE SURVIT PAS AU FLUX QU'ELLE ANNULE** :
            // `recolter_les_flux` les efface ensemble, donc un rang qui en porte
            // une porte encore son flux. Un `?` ici serait une garde qu'aucun
            // essai ne pourrait atteindre.
            let id = self
                .flux
                .as_ref()
                .and_then(|flux| flux.occupant(rang))
                .expect("une annulation vit avec le flux qu'elle annule");
            let trame = Frame::ResetStream {
                stream: id.value(),
                code: annulation.code,
                final_size: annulation.taille_finale,
            };
            let place = trames.get_mut(depart..borne).unwrap_or_default();
            // **PAS DE PLACE, PAS DE TRAME** : elle repartira au paquet suivant,
            // puisqu'elle reste marquée comme non émise.
            let ecrits = trame.write(place).ok()?;
            self.annulations[rang] = Some(Annulation {
                emise: true,
                ..annulation
            });
            return Some((id, ecrits));
        }
        None
    }

    /// Pose les octets d'un flux, à tour de rôle.
    ///
    /// Rend ce que le paquet emporte et combien d'octets la trame a pris.
    ///
    /// # UN SEUL FLUX PAR PAQUET, ET LE TOUR REPART D'OÙ IL S'ÉTAIT ARRÊTÉ
    ///
    /// Repartir du rang zéro à chaque paquet laisserait un flux qui a toujours
    /// de quoi dire affamer tous les autres. Le tour est ce qui rend
    /// l'entrelacement possible, et il ne coûte qu'un entier.
    fn poser_un_flux(
        &mut self,
        trames: &mut [u8],
        depart: usize,
        borne: usize,
    ) -> Option<((StreamId, u64, u64), usize)> {
        let libre = borne
            .saturating_sub(depart)
            .saturating_sub(ENTETE_STREAM_MAX);
        if libre == 0 {
            return None;
        }
        for tour in 0..FLUX_MAX {
            let rang = self.tour.saturating_add(tour) % FLUX_MAX;
            let Some(id) = self.flux.as_ref().and_then(|flux| flux.occupant(rang)) else {
                continue;
            };
            // §3.3 : après un `RESET_STREAM`, plus un octet ne part sur ce flux.
            // **SANS CETTE GARDE, `on_sent` PANIQUERAIT** : il refuse un envoi sur
            // un flux annulé, et l'assemblage tient son refus pour impossible.
            if self.annulations.get(rang).copied().flatten().is_some() {
                continue;
            }
            let (decalage, attente) = self.sorties[rang].en_attente();
            // §4.1 : ni au-delà du crédit du flux, ni au-delà de celui de la
            // connexion — et `credit` rend déjà le plus bas des deux.
            let credit = self.flux.as_ref().map_or(0, |flux| flux.credit(id));
            let combien = usize::try_from(credit)
                .unwrap_or(usize::MAX)
                .min(libre)
                .min(attente.len());
            // **LE `FIN` CHEVAUCHE LES DERNIERS OCTETS** (§19.8), et ne part pas
            // dans une trame à lui : l'attendre coûterait un paquet de plus par
            // flux, et un aller-retour de plus pour l'acquitter.
            let fin = self.fins[rang] && combien == attente.len();
            if combien == 0 && !fin {
                continue;
            }
            let longueur = u64::try_from(combien).unwrap_or(0);
            // **LES DEUX CONTRÔLES DE FLUX SE CONSOMMENT AVANT L'ÉCRITURE**, et
            // c'est l'ordre qui compte : un `FIN` redemandé sur un flux déjà
            // terminé est refusé ici (§3.1), et rien ne doit avoir été écrit.
            let flux = self.flux.as_mut().expect("`occupant` vient d'en rendre un");
            // **CE NE PEUT PAS ÉCHOUER, ET LA RAISON TIENT EN DEUX POINTS** :
            // `write` et `finish` refusent déjà un flux qui n'émet plus (§3.1),
            // et `combien` est tiré de `credit`, qui est le plus bas des deux
            // contrôles de flux (§4.1). Un `if` ici serait une garde qu'aucun
            // essai ne pourrait atteindre.
            flux.on_sent(id, longueur, fin)
                .expect("`can_send` et `credit` ont déjà tout vérifié");
            let morceau = attente.get(..combien).unwrap_or_default();
            let trame = Frame::Stream {
                stream: id.value(),
                offset: decalage,
                data: morceau,
                fin,
            };
            let place = trames.get_mut(depart..).unwrap_or_default();
            // **LA PLACE A ÉTÉ RÉSERVÉE**, en-tête compris.
            let ecrits = trame
                .write(place)
                .expect("`libre` a réservé l'en-tête de la trame");
            self.sorties[rang].on_sent(longueur);
            if fin {
                self.fins[rang] = false;
            }
            self.tour = rang.saturating_add(1) % FLUX_MAX;
            return Some(((id, decalage, longueur), ecrits));
        }
        None
    }

    /// À quel espace dire la fermeture (§10.2.3).
    ///
    /// **LE PLUS HAUT DONT LE PAIR AIT LES CLÉS.** §10.2.3 : « endpoints MUST
    /// send a CONNECTION_CLOSE frame in an Initial or Handshake packet if the
    /// handshake has not completed » — sans quoi le pair ne pourrait pas la lire,
    /// et attendrait son délai d'inactivité sans savoir pourquoi.
    fn espace_de_fermeture(&self) -> Space {
        match self.chiffrement[rang_de(Space::Application)].is_some() {
            true => Space::Application,
            // **PAS DE CAS `Handshake`, ET C'EST DÉLIBÉRÉ.** `rustls` rend les
            // clés de `Handshake` et celles de `1-RTT` au cours d'un même
            // vidage : l'état « les unes sans les autres » n'existe pas de ce
            // côté-ci. Un troisième bras serait une branche que rien ne peut
            // emprunter — et si l'amont changeait, la fermeture partirait en
            // `Initial`, que le pair sait toujours lire.
            false => Space::Initial,
        }
    }

    /// Le plan d'un paquet de cet espace.
    fn plan_de(&self, espace: Space) -> Plan<'static> {
        match espace {
            Space::Initial => Plan::Initial {
                destination: self.distant,
                source: self.local,
                token: &[],
            },
            Space::Handshake => Plan::Handshake {
                destination: self.distant,
                source: self.local,
            },
            Space::Application => Plan::OneRtt {
                destination: self.distant,
                key_phase: false,
            },
        }
    }
}

impl core::fmt::Debug for Connection {
    /// **RIEN DE CE QUI EST SECRET NE S'IMPRIME.**
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection")
            .field("established", &self.is_established())
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

/// Le rang d'un espace dans les tableaux de cette connexion.
const fn rang_de(espace: Space) -> usize {
    match espace {
        Space::Initial => 0,
        Space::Handshake => 1,
        Space::Application => 2,
    }
}

/// Le plus proche de deux instants, quand ils existent.
fn plus_tot(un: Option<u64>, deux: Option<u64>) -> Option<u64> {
    match (un, deux) {
        (Some(un), Some(deux)) => Some(un.min(deux)),
        (Some(seul), None) => Some(seul),
        (None, autre) => autre,
    }
}

#[cfg(test)]
mod tests;
