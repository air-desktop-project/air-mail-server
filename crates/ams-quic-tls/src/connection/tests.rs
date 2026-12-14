// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Une poignée de main QUIC complète, en vrais paquets.
//!
//! # LE CLIENT EST FAIT DE NOS PIÈCES, ET C'EST ASSUMÉ
//!
//! Sa moitié TLS est un vrai `rustls::quic::ClientConnection` — celle-là ne
//! partage rien avec nous, et c'est elle qui refuse un `ServerHello` mal placé,
//! une transcription incomplète ou un ALPN qui ne recouvre pas le sien.
//!
//! Sa moitié QUIC, en revanche, emploie `seal_packet` et `open_packet`, c'est-à-
//! dire notre code. **Cet essai ne prouve donc pas l'interopérabilité** : il
//! prouve que le conducteur assemble correctement des pièces déjà éprouvées
//! séparément — l'ordre des niveaux, le budget d'amplification, les
//! acquittements, le bourrage de §14.1. L'interopérabilité demandera un client
//! tiers, et c'est écrit dans le registre des contraintes.

use std::sync::Arc;

use ams_proto_quic::{
    ConnectionId, Directional, Frame, LongKind, Sender, Space, StreamId, TransportError,
    TransportParameters, varints,
};
use ams_quic::{Incoming, Level, PacketKind, Plan, open_packet, seal_packet};
use ams_quic_crypto::{Keys, Role, Secret};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::quic::{ClientConnection, KeyChange, Version};
use rustls::{ClientConfig, RootCertStore};

use super::{ACQUITTEMENT_MAX_MS, Connection, INACTIVITE_US};
use crate::{Clefs, Reason};

const SANS_OPENSSL: &str = "ce test EXIGE `openssl` : sans lui, la poignée de main réelle n'est \
                            pas couverte, et le gate des 100 % (C2) échouerait quelques secondes \
                            plus tard sans en dire la raison";

/// L'identifiant que le client choisit pour son premier paquet.
const ORIGINE: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// Celui que le serveur veut qu'on emploie ensuite.
const LOCAL: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

/// Et celui du client.
const CLIENT: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

/// Les paramètres de transport que le client annonce : `initial_max_data` à
/// 786 432 (§18.2), et rien d'autre.
const SES_PARAMETRES: &[u8] = b"\x04\x04\x80\x0c\x00\x00";

/// Les paramètres d'un client qui ouvre vraiment des flux (§18.2).
///
/// **`SES_PARAMETRES` N'EN OUVRE AUCUN** : il ne porte qu'un `initial_max_data`,
/// ce qui suffisait tant que la poignée de main était toute la portée. Un flux
/// demande les six limites, et sans elles le crédit vaudrait zéro partout —
/// l'essai passerait en ne prouvant rien.
fn ses_parametres_avec_flux() -> Vec<u8> {
    let mut siens = TransportParameters::DEFAULT;
    siens.initial_max_data = 100_000;
    siens.initial_max_stream_data_bidi_local = 50_000;
    siens.initial_max_stream_data_bidi_remote = 50_000;
    siens.initial_max_stream_data_uni = 50_000;
    siens.initial_max_streams_bidi = 8;
    siens.initial_max_streams_uni = 8;
    let mut octets = std::vec![0_u8; 256];
    let ecrits = siens
        .write(Sender::Client, &mut octets)
        .expect("nos propres paramètres tiennent");
    octets.truncate(ecrits);
    octets
}

/// Un identifiant de connexion à partir de ces octets.
fn identifiant(octets: &[u8]) -> ConnectionId {
    ConnectionId::new(octets).expect("vingt octets au plus")
}

/// Un répertoire par test — `cargo test` les lance en parallèle.
struct Atelier(std::path::PathBuf);

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn atelier(nom: &str) -> Atelier {
    let chemin =
        std::env::temp_dir().join(std::format!("ams-quic-conn-{nom}-{}", std::process::id()));
    std::fs::create_dir_all(&chemin).expect("répertoire temporaire");
    Atelier(chemin)
}

/// Fabrique une autorité, puis une paire serveur qu'elle signe.
fn materiel(repertoire: &std::path::Path) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    crate::tests::materiel(repertoire)
}

/// La configuration serveur, capable de QUIC et n'annonçant que `h3`.
fn config_serveur(cert: &[u8], cle: &[u8]) -> Arc<rustls::ServerConfig> {
    let mut config = air_tls::quic_server_config(
        &ams_tls_systeme::CRYPTOGRAPHIE,
        ams_tls_systeme::horloge(),
        cert,
        cle,
    )
    .expect("la paire est bonne");
    config.alpn_protocols = air_tls::alpn_h3();
    Arc::new(config)
}

/// La configuration client, qui fait confiance à cette autorité.
fn config_client(autorite: &[u8], alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let mut racines = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(autorite) {
        racines
            .add(der.expect("certificat lisible"))
            .expect("racine ajoutable");
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(air_tls::provider_quic(
        &ams_tls_systeme::CRYPTOGRAPHIE,
    )))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(racines)
    .with_no_client_auth();
    config.alpn_protocols = alpn;
    Arc::new(config)
}

/// Un client d'essai : la moitié TLS vient de `rustls`, la moitié QUIC de nous.
struct Client {
    tls: rustls::quic::Connection,
    /// Les clés, par espace et par sens.
    chiffrement: [Option<Clefs>; 3],
    dechiffrement: [Option<Clefs>; 3],
    initiales_emission: Keys,
    initiales_reception: Keys,
    /// Le niveau où TLS écrit — **il PERSISTE**, et c'est ce qui fait partir le
    /// `Finished` au bon niveau.
    niveau: Level,
    /// Le prochain numéro de paquet, et le décalage `CRYPTO`, par espace.
    prochain: [u64; 3],
    decalage: [u64; 3],
    /// Le plus grand numéro reçu, par espace.
    plus_grand: [Option<u64>; 3],
    /// Ce qu'il faut acquitter, par espace.
    a_acquitter: [Vec<u64>; 3],
    /// Le réassemblage du flux `CRYPTO`, et ses trois fenêtres.
    ///
    /// **SANS LUI, UN VOL COUPÉ EN DEUX SERAIT PERDU** : les octets d'un
    /// `CRYPTO` portent un décalage, et les remettre à TLS dans l'ordre où ils
    /// arrivent ferait échouer la vérification du `Finished` — très loin de la
    /// cause.
    reassemblage: ams_quic::Handshake,
    fenetres: [Vec<u8>; 3],
    /// Ce que TLS veut dire et qui n'est pas encore parti.
    en_attente: Vec<(Level, Vec<u8>)>,
    /// Les octets qu'un flux nous a apportés.
    recu: Vec<u8>,
    /// Les annulations qu'on a reçues : le flux, le code, la taille finale.
    ///
    /// **ON LES EMPILE, ON NE LES DÉDUPLIQUE PAS** : une annulation retransmise
    /// doit se voir, sans quoi l'essai de perte ne prouverait rien.
    annulations_recues: Vec<(u64, u64, u64)>,
    /// Sur quel flux, et avec un `FIN` ou non.
    flux_recu: Option<u64>,
    fin_recue: bool,
    /// Ce datagramme-ci porte-t-il un `Initial` ?
    a_pose_un_initial: bool,
    /// Les crédits que le serveur a annoncés.
    plafond_recu: Option<u64>,
    credit_recu: Option<u64>,
    /// Le dernier crédit de flux annoncé : le flux, et sa limite.
    credit_de_flux: Option<(u64, u64)>,
}

impl Client {
    fn new(config: Arc<ClientConfig>, params: &[u8]) -> Self {
        let clefs = |role| {
            Secret::initial(&ORIGINE, role)
                .expect("dérivable")
                .keys()
                .expect("dérivables")
        };
        Self {
            tls: rustls::quic::Connection::from(
                ClientConnection::new(
                    config,
                    Version::V1,
                    ServerName::try_from("localhost").expect("un nom"),
                    params.to_vec(),
                )
                .expect("le client se construit"),
            ),
            chiffrement: [None, None, None],
            dechiffrement: [None, None, None],
            initiales_emission: clefs(Role::Client),
            initiales_reception: clefs(Role::Server),
            niveau: Level::Initial,
            prochain: [0; 3],
            decalage: [0; 3],
            plus_grand: [None; 3],
            a_acquitter: Default::default(),
            reassemblage: ams_quic::Handshake::new(),
            fenetres: [
                std::vec![0_u8; ams_quic::CRYPTO_OCTETS_MAX],
                std::vec![0_u8; ams_quic::CRYPTO_OCTETS_MAX],
                std::vec![0_u8; ams_quic::CRYPTO_OCTETS_MAX],
            ],
            en_attente: Vec::new(),
            a_pose_un_initial: false,
            recu: Vec::new(),
            annulations_recues: Vec::new(),
            flux_recu: None,
            fin_recue: false,
            plafond_recu: None,
            credit_recu: None,
            credit_de_flux: None,
        }
    }

    /// Redemande à TLS ce qu'il a à dire, et installe les clés qu'il donne.
    ///
    /// §4.1.3 : « Each time that TLS is provided with new data, new handshake
    /// bytes are requested from TLS. » **C'est cet appel-là qui installe les
    /// clés**, et c'est pourquoi il doit suivre CHAQUE paquet remis — sans quoi
    /// le paquet suivant du même datagramme serait indéchiffrable.
    fn avancer(&mut self) {
        loop {
            let mut octets = Vec::new();
            let change = self.tls.write_hs(&mut octets);
            if octets.is_empty() && change.is_none() {
                return;
            }
            if !octets.is_empty() {
                self.en_attente.push((self.niveau, octets));
            }
            if let Some(change) = change {
                self.niveau = self.installer(change);
            }
        }
    }

    /// Le rang d'un espace.
    const fn rang(espace: Space) -> usize {
        match espace {
            Space::Initial => 0,
            Space::Handshake => 1,
            Space::Application => 2,
        }
    }

    /// Compose un datagramme : ce que TLS veut dire, et ce qu'il doit acquitter.
    fn parler(&mut self) -> Vec<u8> {
        self.a_pose_un_initial = false;
        let mut datagramme = Vec::new();
        // D'abord les acquittements que l'on doit, espace par espace.
        for espace in [Space::Initial, Space::Handshake, Space::Application] {
            let rang = Self::rang(espace);
            if self.a_acquitter[rang].is_empty() {
                continue;
            }
            let plus_grand = self.a_acquitter[rang].iter().copied().max().unwrap_or(0);
            let plus_petit = self.a_acquitter[rang].iter().copied().min().unwrap_or(0);
            let mut trames = [0_u8; 64];
            let ack = Frame::Ack(ams_proto_quic::Ack {
                largest: plus_grand,
                delay: 0,
                first_range: plus_grand.saturating_sub(plus_petit),
                range_count: 0,
                encoded_ranges: &[],
                ecn: None,
            });
            let ecrits = ack.write(&mut trames).expect("écrivable");
            self.a_acquitter[rang].clear();
            self.poser(
                &mut datagramme,
                espace,
                trames.get(..ecrits).expect("écrits"),
            );
        }

        // Puis ce que TLS a à dire, et qui attend depuis la dernière écoute.
        //
        // **ON NE TIRE PAS SUR `write_hs` ICI** : c'est `avancer` qui le fait,
        // après chaque paquet remis (§4.1.3), parce que c'est lui qui installe
        // les clés du niveau suivant. Tirer une seconde fois ne rendrait rien —
        // et la première version le faisait, ce qui perdait le `Finished`.
        self.avancer();
        for (niveau, octets) in core::mem::take(&mut self.en_attente) {
            let espace = niveau.space();
            let rang = Self::rang(espace);
            let mut trames = std::vec![0_u8; octets.len().saturating_add(32)];
            let trame = Frame::Crypto {
                offset: self.decalage[rang],
                data: &octets,
            };
            let ecrits = trame.write(&mut trames).expect("écrivable");
            self.decalage[rang] = self.decalage[rang]
                .checked_add(u64::try_from(octets.len()).expect("tient"))
                .expect("pas de débordement");
            self.poser(
                &mut datagramme,
                espace,
                trames.get(..ecrits).expect("écrits"),
            );
        }
        // §14.1 : un datagramme portant un `Initial` fait 1200 octets au moins.
        //
        // # ET SEULEMENT CELUI-LÀ
        //
        // **UN EN-TÊTE COURT N'A PAS DE CHAMP DE LONGUEUR** (§17.3) : sa charge
        // va jusqu'au bout du datagramme. Bourrer derrière lui ferait entrer les
        // zéros dans le chiffré, et le paquet ne s'authentifierait plus — il
        // serait jeté sans un mot, ce qui est exactement ce qu'un essai ne doit
        // pas confondre avec un serveur muet.
        if self.a_pose_un_initial && !datagramme.is_empty() && datagramme.len() < 1_200 {
            datagramme.resize(1_200, 0);
        }
        datagramme
    }

    /// Scelle un paquet de cet espace et l'ajoute au datagramme.
    fn poser(&mut self, datagramme: &mut Vec<u8>, espace: Space, trames: &[u8]) {
        self.a_pose_un_initial |= matches!(espace, Space::Initial);
        let rang = Self::rang(espace);
        let plan = match espace {
            // §7.2 : le client adopte l'identifiant du serveur dès son premier
            // `Initial` reçu. **C'EST CE QUI REND LA COALESCENCE HONNÊTE** :
            // §12.2 veut une même destination pour tous les paquets d'un
            // datagramme, et le serveur ignore ce qui suit un changement.
            Space::Initial => Plan::Initial {
                destination: match self.plus_grand[0] {
                    Some(_) => identifiant(&LOCAL),
                    None => identifiant(&ORIGINE),
                },
                source: identifiant(&CLIENT),
                token: &[],
            },
            Space::Handshake => Plan::Handshake {
                destination: identifiant(&LOCAL),
                source: identifiant(&CLIENT),
            },
            Space::Application => Plan::OneRtt {
                destination: identifiant(&LOCAL),
                key_phase: false,
            },
        };
        let clefs: &dyn ams_quic::Protection = match rang {
            0 => &self.initiales_emission,
            _ => match self.chiffrement[rang].as_ref() {
                Some(clefs) => clefs,
                None => return,
            },
        };
        // §5.4.2 de RFC 9001 : de quoi échantillonner. Une trame seule — un
        // `PING`, par exemple — n'y suffit pas, et un `PADDING` complète.
        let mut charge = trames.to_vec();
        while charge.len() < 3 {
            charge.push(0);
        }
        let mut place = std::vec![0_u8; 1_600];
        let ecrit = seal_packet(&mut place, clefs, &plan, self.prochain[rang], None, &charge)
            .expect("le client scelle ce qu'il compose");
        self.prochain[rang] = self.prochain[rang].saturating_add(1);
        datagramme.extend_from_slice(place.get(..ecrit).expect("écrit"));
    }

    /// Lit un datagramme venu du serveur.
    fn ecouter(&mut self, datagramme: &[u8]) {
        let mut octets = datagramme.to_vec();
        let mut rang = 0_usize;
        while rang < octets.len() {
            let reste = octets.get_mut(rang..).expect("dans le datagramme");
            let Ok(arrivee) = Incoming::read(reste, CLIENT.len()) else {
                return;
            };
            let Some(niveau) = arrivee.kind().and_then(Level::of) else {
                return;
            };
            let espace = niveau.space();
            let quel = Self::rang(espace);
            let clefs: &dyn ams_quic::Protection = match quel {
                0 => &self.initiales_reception,
                _ => match self.dechiffrement[quel].as_ref() {
                    Some(clefs) => clefs,
                    None => return,
                },
            };
            let Ok(ouvert) = open_packet(reste, clefs, self.plus_grand[quel], CLIENT.len()) else {
                return;
            };
            let total = ouvert.total;
            self.plus_grand[quel] =
                Some(self.plus_grand[quel].map_or(ouvert.number, |vu| vu.max(ouvert.number)));
            let charge = reste
                .get(ouvert.payload_at..ouvert.payload_at.saturating_add(ouvert.payload_len))
                .unwrap_or_default()
                .to_vec();
            let mut suite = charge.as_slice();
            let mut sollicite = false;
            while !suite.is_empty() {
                let Ok((trame, lus)) = Frame::parse(suite) else {
                    break;
                };
                suite = suite.get(lus..).unwrap_or_default();
                sollicite |= !matches!(trame, Frame::Ack(_) | Frame::Padding { .. });
                match trame {
                    Frame::ResetStream {
                        stream,
                        code,
                        final_size,
                    } => self.annulations_recues.push((stream, code, final_size)),
                    Frame::Stream {
                        stream,
                        offset,
                        data,
                        fin,
                    } => {
                        // **LES OCTETS SE REPLACENT À LEUR DÉCALAGE**, et ne
                        // s'empilent pas : une retransmission redit ce qui est
                        // déjà là, et les empiler ferait passer un essai de
                        // perte qui ne prouverait rien.
                        let debut = usize::try_from(offset).unwrap_or(usize::MAX);
                        let fin_de = debut.saturating_add(data.len());
                        if self.recu.len() < fin_de {
                            self.recu.resize(fin_de, 0);
                        }
                        self.recu
                            .get_mut(debut..fin_de)
                            .expect("la place vient d'être faite")
                            .copy_from_slice(data);
                        self.flux_recu = Some(stream);
                        self.fin_recue |= fin;
                    }
                    Frame::MaxStreams { maximum, .. } => self.plafond_recu = Some(maximum),
                    Frame::MaxData { maximum } => self.credit_recu = Some(maximum),
                    Frame::MaxStreamData { stream, maximum } => {
                        self.credit_de_flux = Some((stream, maximum));
                    }
                    _ => {}
                }
                if let Frame::Crypto { offset, data } = trame {
                    // **LE DÉCALAGE COMPTE** : un vol coupé en deux arrive en
                    // deux morceaux, et les remettre à TLS dans l'ordre
                    // d'arrivée ferait échouer la vérification du `Finished`.
                    self.reassemblage
                        .on_crypto(niveau, offset, data, &mut self.fenetres[quel])
                        .expect("le client range ce que le serveur dit");
                }
            }
            // Ce qui est devenu contigu part chez TLS, et l'on redemande —
            // §4.1.3, et c'est ce qui installe les clés du niveau suivant.
            let mut vers = std::vec![0_u8; ams_quic::CRYPTO_OCTETS_MAX];
            loop {
                let pris = self
                    .reassemblage
                    .take(niveau, &mut self.fenetres[quel], &mut vers);
                if pris == 0 {
                    break;
                }
                #[expect(
                    deprecated,
                    reason = "client d'essai : la production (`ams-quic-tls`) passe par `read_hs_in_space`"
                )]
                self.tls
                    .read_hs(vers.get(..pris).expect("pris"))
                    .expect("le client accepte ce que le serveur dit");
            }
            self.avancer();
            if sollicite {
                self.a_acquitter[quel].push(ouvert.number);
            }
            rang = rang.saturating_add(total);
        }
    }

    /// Range les clés qu'un changement apporte, et rend le niveau d'émission.
    fn installer(&mut self, change: KeyChange) -> Level {
        let (niveau, clefs) = match change {
            KeyChange::Handshake { keys } => (Level::Handshake, keys),
            KeyChange::OneRtt { keys, .. } => (Level::OneRtt, keys),
        };
        let rang = Self::rang(niveau.space());
        self.chiffrement[rang] = Some(Clefs::new(clefs.local.packet, clefs.local.header));
        self.dechiffrement[rang] = Some(Clefs::new(clefs.remote.packet, clefs.remote.header));
        niveau
    }
}

/// Ce que le client envoie en premier, lu comme le démultiplexeur le lirait.
fn premier(datagramme: &[u8]) -> Incoming {
    Incoming::read(datagramme, ORIGINE.len()).expect("lisible")
}

/// Mène la poignée de main jusqu'au bout, et rend le nombre de tours.
///
/// # ON REDEMANDE À TLS APRÈS CHAQUE LIVRAISON, ET C'EST §4.1.3
///
/// « Each time that TLS is provided with new data, new handshake bytes are
/// requested from TLS. » Ce n'est pas une politesse : **c'est cet appel-là qui
/// installe les clés du niveau suivant**. Sans lui, le client reçoit le vol
/// `Handshake` du serveur alors qu'il n'a pas encore les clés pour l'ouvrir, et
/// la poignée de main tourne en rond.
///
/// La première version de cet essai l'omettait. Le symptôme — « le serveur ne
/// répond plus » — désignait le serveur, et la faute était dans le client.
fn conduire(serveur: &mut Connection, client: &mut Client, horloge: &mut u64) -> usize {
    for tour in 1..=12 {
        let mut du_client = client.parler();
        if !du_client.is_empty() {
            serveur
                .on_datagram(&mut du_client, *horloge)
                .expect("le serveur accepte");
        }
        *horloge = horloge.saturating_add(1_000);

        let mut a_dit = false;
        loop {
            let mut place = std::vec![0_u8; 1_500];
            let ecrit = serveur
                .poll_transmit(&mut place, *horloge)
                .expect("le serveur avance");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            client.ecouter(place.get(..ecrit).expect("écrit"));
            // §4.1.3 : après chaque donnée remise, on redemande.
            let mut suite = client.parler();
            if !suite.is_empty() {
                serveur
                    .on_datagram(&mut suite, *horloge)
                    .expect("le serveur accepte");
            }
        }
        *horloge = horloge.saturating_add(1_000);
        if serveur.is_established() && !client.tls.is_handshaking() && !a_dit {
            return tour;
        }
    }
    panic!("la poignée de main tourne en rond");
}

/// **UNE POIGNÉE DE MAIN QUIC COMPLÈTE, EN VRAIS PAQUETS.**
///
/// C'est le premier essai où tout est assemblé : le tri, la protection de
/// paquet, les trames, la poignée de main TLS, les acquittements et la garde
/// d'amplification. Si l'un des six se trompait, le client `rustls` refuserait.
#[test]
fn une_poignee_de_main_va_jusqu_au_bout() {
    let atelier = atelier("poignee");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    assert_eq!(arrivee.kind(), Some(PacketKind::Long(LongKind::Initial)));
    assert!(
        arrivee.big_enough_for_initial(),
        "§14.1 : le client bourre son premier datagramme"
    );

    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("le fournisseur sait chiffrer QUIC");
    assert!(!serveur.is_established());
    assert!(!serveur.is_closed());
    assert_eq!(serveur.local_id(), identifiant(&LOCAL));

    // Le premier datagramme est déjà composé : on le donne tel quel, puis la
    // conduite prend le relais.
    serveur
        .on_datagram(&mut premier_datagramme.clone(), horloge)
        .expect("le serveur accepte le ClientHello");
    conduire(&mut serveur, &mut client, &mut horloge);

    assert!(serveur.is_established(), "la poignée de main doit aboutir");
    assert!(!client.tls.is_handshaking(), "le client aussi doit finir");
    assert_eq!(serveur.alpn(), Some(&b"h3"[..]));
    assert_eq!(client.tls.alpn_protocol(), Some(&b"h3"[..]));

    // RFC 8446 §7.5 : une valeur propre à CETTE connexion, que les deux camps
    // dérivent identiquement. Une empreinte de certificat, elle, serait la même
    // pour toutes les connexions à ce serveur.
    let du_serveur = serveur.export(b"liaison", None).expect("exportable");
    let du_client = client
        .tls
        .export_keying_material([0_u8; crate::EXPORT_OCTETS], b"liaison", None)
        .expect("le client aussi");
    assert_eq!(du_serveur, du_client, "les deux camps doivent s'accorder");

    // §8.2 : les paramètres du pair sont authentifiés par la poignée de main.
    let siens = serveur.peer_parameters().expect("le client en a annoncé");
    assert_eq!(siens.initial_max_data, 786_432);

    // Et les nôtres portent ce que §7.3 impose.
    let nos_octets = client
        .tls
        .quic_transport_parameters()
        .expect("le serveur en a annoncé");
    let notres = TransportParameters::read(nos_octets, Sender::Server).expect("relisibles");
    assert_eq!(
        notres.original_destination_connection_id,
        Some(identifiant(&ORIGINE)),
        "§7.3 : le serveur prouve qu'il a vu le premier paquet"
    );
    assert_eq!(
        notres.initial_source_connection_id,
        Some(identifiant(&LOCAL))
    );
    assert_eq!(notres.max_idle_timeout_ms, INACTIVITE_US / 1_000);
    assert_eq!(notres.max_ack_delay_ms, ACQUITTEMENT_MAX_MS);

    // Rien de secret ne s'imprime.
    let dit = std::format!("{serveur:?}");
    assert!(dit.contains("established: true"), "{dit}");
}

/// **LA GARDE D'AMPLIFICATION TIENT** (§8.1).
///
/// Tant que l'adresse du client n'est pas validée, le serveur n'émet jamais plus
/// de trois fois ce qu'il a reçu. **C'est ce qui empêche ce port de servir
/// d'arme** : un attaquant qui usurpe une adresse obtiendrait sinon un
/// amplificateur.
#[test]
fn la_garde_d_amplification_tient() {
    let atelier = atelier("amplification");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let recu = premier_datagramme.len();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // On tire tout ce que le serveur veut dire, sans jamais lui répondre.
    let mut emis = 0_usize;
    for _ in 0..64 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
        if ecrit == 0 {
            break;
        }
        emis = emis.saturating_add(ecrit);
    }
    assert!(emis > 0, "le serveur doit répondre au moins une fois");
    assert!(
        emis <= recu.saturating_mul(3),
        "§8.1 : {emis} octets émis pour {recu} reçus — plus de trois fois"
    );
}

/// **DU BRUIT NE CONDAMNE PAS, ET IL COMPTE QUAND MÊME** (§8.1, §5.2).
///
/// Deux règles se rencontrent ici.
///
/// §5.2 : « Endpoints MUST discard packets that cannot be authenticated. » Un
/// datagramme qu'on n'ouvre pas se jette — **fermer sur lui offrirait la
/// connexion à qui sait envoyer un datagramme**, puisque n'importe qui peut en
/// forger un.
///
/// §8.1 : « servers MUST count all of the payload bytes received in datagrams
/// that are uniquely attributed to a single connection. This includes […]
/// datagrams that contain packets that are all discarded. » Ne pas les compter
/// figerait une connexion dont quelques paquets se perdent en chemin.
///
/// # CE QUE CET ESSAI PEUT MONTRER, ET CE QU'IL NE PEUT PAS
///
/// Le comptage lui-même n'est pas observable ici : avec un certificat sur
/// courbe elliptique, les vols du serveur tiennent largement dans trois fois ce
/// qu'il a reçu, et le budget ne le contraint jamais. Ce qui EST observable,
/// c'est que le bruit ne condamne pas et que la connexion aboutit quand même —
/// ce qu'un `on_datagram` qui refuserait, ou qui perdrait son état, empêcherait.
/// La borne elle-même est éprouvée par `la_garde_d_amplification_tient`.
#[test]
fn du_bruit_ne_condamne_pas() {
    let atelier = atelier("bruit");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // Trois sortes de bruit, chacune sur un chemin de refus différent.
    for (quoi, mut bruit) in [
        (
            "des octets qui ne sont pas du QUIC",
            std::vec![0x5a_u8; 1_200],
        ),
        ("un en-tête long tronqué", std::vec![0xc3_u8, 0x00, 0x00]),
        ("des zéros", std::vec![0_u8; 1_200]),
    ] {
        serveur
            .on_datagram(&mut bruit, horloge)
            .expect("du bruit ne condamne pas");
        assert!(!serveur.is_closed(), "{quoi} ne doit pas condamner");
    }

    // Et la poignée de main aboutit malgré tout.
    conduire(&mut serveur, &mut client, &mut horloge);
    assert!(serveur.is_established());
    assert_eq!(serveur.alpn(), Some(&b"h3"[..]));
}

/// **UNE FERMETURE SE DIT** (§10.2), et la connexion s'éteint.
#[test]
fn une_fermeture_se_dit() {
    let atelier = atelier("fermeture");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    serveur.close(TransportError::NoError, horloge);
    let mut place = std::vec![0_u8; 1_500];
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
    assert!(ecrit > 0, "une fermeture doit partir");

    // **`Closing` N'EST PAS `Closed`, ET CE N'EST PAS LA MÊME QUESTION.**
    // L'état n'est pas oubliable — on répond encore (§10.2.1) — mais il n'est
    // plus utilisable : c'est ce que `etat` dit et qu'`is_closed` taisait.
    assert!(!serveur.is_closed(), "on répond encore : rien à jeter");
    assert_eq!(serveur.etat(), ams_quic::State::Closing);

    // Et le délai finit par l'éteindre.
    horloge = horloge.saturating_add(60_000_000);
    assert!(serveur.on_timeout(horloge), "elle doit s'éteindre");
    assert!(serveur.is_closed());
    assert_eq!(serveur.etat(), ams_quic::State::Closed);
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "une connexion éteinte ne dit plus rien"
    );
}

/// **UN CLIENT QUI NE PARLE PAS `h3` N'EST PAS SERVI** (§3.1 de RFC 9114).
#[test]
fn un_client_sans_h3_n_est_pas_servi() {
    let atelier = atelier("alpn");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;

    let mut client = Client::new(
        config_client(&autorite, std::vec![b"h2".to_vec()]),
        SES_PARAMETRES,
    );
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    // **LE REFUS A LIEU DÈS LE DATAGRAMME**, et non à l'émission qui suit :
    // `on_datagram` fait avancer la poignée de main depuis qu'un `Finished`
    // coalescé avec la première requête doit pouvoir bâtir les flux avant le
    // paquet suivant. La boucle traite les deux fautes de la même façon —
    // `close_with(issue.close_code())` —, si bien que le pair reçoit le même
    // `CONNECTION_CLOSE`, un aller-retour plus tôt.
    let issue = serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect_err("un client qui ne parle pas h3 n'est pas servi");
    // §6.2 de RFC 8446 : `no_application_protocol` vaut 120 ; §4.8 de RFC 9001
    // en fait 0x0178.
    assert_eq!(issue.reason(), Reason::Tls(120));
    assert_eq!(issue.close_code(), 0x0178);
}

/// **LE DÉLAI D'INACTIVITÉ FINIT PAR ÉTEINDRE** (§10.1), et l'on sait quand.
#[test]
fn le_delai_d_inactivite_eteint() {
    let atelier = atelier("inactivite");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    let quand = serveur.deadline(horloge).expect("il y a un délai");
    assert!(quand > horloge, "un délai est dans l'avenir");
    assert!(
        quand <= horloge.saturating_add(INACTIVITE_US),
        "et pas au-delà de l'inactivité annoncée"
    );

    // Bien après, elle s'éteint.
    let tard = horloge.saturating_add(INACTIVITE_US).saturating_add(1);
    assert!(serveur.on_timeout(tard));
    assert!(serveur.is_closed());
}

/// **UN `0-RTT` NE SE SERT PAS** (§8.3 de RFC 9001, et C6).
///
/// Le conducteur s'arrête devant lui plutôt que de l'ouvrir : nous n'offrons pas
/// les données précoces, et un paquet qu'on ne peut pas déchiffrer ne doit pas
/// faire condamner la connexion.
#[test]
fn un_zero_rtt_ne_se_sert_pas() {
    let atelier = atelier("zero-rtt");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;

    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");

    // Un paquet `0-RTT` fabriqué à la main, avec les clés `Initial` — il ne
    // s'ouvrira pas, et c'est bien le but.
    let mut octets = std::vec::Vec::new();
    octets.push(0xd3_u8); // forme longue, bit fixe, type 0x10, deux octets de numéro
    octets.extend_from_slice(&1_u32.to_be_bytes());
    octets.push(u8::try_from(LOCAL.len()).expect("huit"));
    octets.extend_from_slice(&LOCAL);
    octets.push(0);
    let mut longueur = [0_u8; 8];
    let ecrits = varints::encode(64, &mut longueur).expect("écrivable");
    octets.extend_from_slice(longueur.get(..ecrits).expect("écrits"));
    octets.resize(1_200, 0);

    serveur
        .on_datagram(&mut octets, horloge)
        .expect("un 0-RTT se jette, il ne condamne pas");
    assert!(!serveur.is_closed());
}

/// Monte un serveur et un client, et leur fait faire la poignée de main.
fn etabli(nom: &str) -> (Atelier, Connection, Client, u64) {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");
    conduire(&mut serveur, &mut client, &mut horloge);
    assert!(serveur.is_established());
    (atelier, serveur, client, horloge)
}

/// Fabrique un paquet `1-RTT` portant ces trames, tel que le client l'enverrait.
fn un_paquet_du_client(client: &mut Client, trames: &[u8]) -> Vec<u8> {
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Application, trames);
    datagramme
}

/// **UN `Retry` N'A PAS DE NIVEAU, ET S'ARRÊTE LÀ** (§17.2.5).
///
/// C'est un serveur qui l'émet ; en recevoir un ne veut rien dire, et
/// prétendre l'ouvrir demanderait des clés qu'aucun niveau ne porte.
#[test]
fn un_retry_recu_s_arrete_la() {
    let (_atelier, mut serveur, _client, horloge) = etabli("retry");
    let mut octets = std::vec::Vec::new();
    // §17.2.5 : forme longue, bit fixe, type 0x30, puis les identifiants et
    // seize octets de tag.
    octets.push(0xf0_u8);
    octets.extend_from_slice(&1_u32.to_be_bytes());
    octets.push(u8::try_from(LOCAL.len()).expect("huit"));
    octets.extend_from_slice(&LOCAL);
    octets.push(0);
    octets.extend_from_slice(&[0xaa; 16]);
    serveur
        .on_datagram(&mut octets, horloge)
        .expect("un Retry se jette, il ne condamne pas");
    assert!(!serveur.is_closed());
}

/// **UNE TRAME ILLISIBLE ARRÊTE LE PAQUET, ET NE CONDAMNE PAS.**
///
/// §12.4 condamnerait. On se contente de jeter le reste du paquet, qui n'a plus
/// de frontière connue : **le pair réémettra**, et fermer sur une trame qu'on a
/// mal lue coûterait une connexion pour un octet.
#[test]
fn une_trame_illisible_arrete_le_paquet() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("trame-illisible");
    // §19 ne définit pas le type 0x3f, et `Frame::parse` le refuse.
    let mut datagramme = un_paquet_du_client(&mut client, &[0x01, 0x3f, 0x01, 0x02]);
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("une trame illisible ne condamne pas");
    assert!(!serveur.is_closed());
}

/// **LES TRAMES QU'ON NE SERT PAS ENCORE SONT IGNORÉES**, et non refusées.
///
/// Ce sont des trames que §19 définit et que §12.4 admet à ce niveau ; on les
/// servira quand le chemin et les jetons viendront. Les refuser fermerait des
/// connexions qu'on servira demain.
#[test]
fn les_trames_qu_on_ne_sert_pas_encore_sont_ignorees() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("trames-ignorees");
    let mut trames = [0_u8; 64];
    let mut pose = 0_usize;
    for trame in [
        Frame::Ping,
        Frame::MaxData { maximum: 1_000_000 },
        // Celles-ci, §12.4 les admet en `1-RTT` et nous ne les servons pas
        // encore : le chemin et les jetons viendront plus tard.
        Frame::NewToken { token: b"jeton" },
        Frame::DataBlocked { limit: 10 },
        Frame::PathChallenge { data: [0; 8] },
    ] {
        let place = trames.get_mut(pose..).expect("de la place");
        pose = pose.saturating_add(trame.write(place).expect("écrivable"));
    }
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..pose).expect("posées"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("elles s'ignorent");
    assert!(!serveur.is_closed());
    // Et le `PING` a bien sollicité : le serveur doit un acquittement.
    let mut place = std::vec![0_u8; 1_500];
    assert!(
        serveur.poll_transmit(&mut place, horloge).expect("avance") > 0,
        "un PING sollicite un acquittement (§19.2)"
    );
}

/// **LE PAIR PEUT FERMER** (§10.2.2), et l'on entre alors en `Draining`.
///
/// « An endpoint in the draining state MUST NOT send any packets. » Sans cette
/// règle, deux pairs qui se répondent échangeraient des `CONNECTION_CLOSE`
/// jusqu'à ce que l'un des deux abandonne.
#[test]
fn le_pair_peut_fermer() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("pair-ferme");
    let mut trames = [0_u8; 32];
    let close = Frame::ConnectionClose {
        code: 0,
        frame_type: Some(0),
        reason: &[],
    };
    let ecrits = close.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrites"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("une fermeture se lit");

    let mut place = std::vec![0_u8; 1_500];
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "§10.2.2 : en Draining, on n'émet plus rien"
    );

    // **ET `is_closed` DIT ENCORE FAUX** : l'état n'est pas oubliable, et la
    // connexion n'est pourtant plus utilisable. Un client qui s'y fierait
    // continuerait d'y poser des requêtes.
    assert!(!serveur.is_closed());
    assert_eq!(serveur.etat(), ams_quic::State::Draining);
}

/// **UNE FERMETURE SE REDIT SUR ARRIVÉE, DE MOINS EN MOINS SOUVENT** (§10.2.1).
///
/// Un pair qui continue d'émettre — parce qu'il n'a pas reçu notre fermeture, ou
/// parce qu'il le fait exprès — obtiendrait sinon une réponse par paquet, et
/// l'on amplifierait au moment précis où l'on n'a plus rien à dire.
#[test]
fn une_fermeture_se_redit_de_moins_en_moins() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("redite");
    serveur.close(TransportError::NoError, horloge);
    let mut place = std::vec![0_u8; 1_500];
    assert!(
        serveur.poll_transmit(&mut place, horloge).expect("avance") > 0,
        "la première part tout de suite"
    );
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "et pas deux fois de suite"
    );

    // Un paquet arrive : on la redit.
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    serveur
        .on_datagram(&mut datagramme.clone(), horloge)
        .expect("accepté");
    assert!(
        serveur.poll_transmit(&mut place, horloge).expect("avance") > 0,
        "§10.2.1 : on répond au premier paquet reçu"
    );
    // **AU PREMIER, AU DEUXIÈME, AU QUATRIÈME** : l'écart double, et le coût
    // total reste logarithmique. Le troisième est donc sauté.
    serveur
        .on_datagram(&mut datagramme.clone(), horloge)
        .expect("accepté");
    assert!(
        serveur.poll_transmit(&mut place, horloge).expect("avance") > 0,
        "on répond encore au deuxième"
    );
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("accepté");
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "et l'on saute le troisième : l'écart a doublé"
    );
}

/// **UN PAQUET PERDU REPART, ET LE SONDAGE LE PROVOQUE** (§6.2 de RFC 9002).
///
/// On établit la connexion, puis on laisse le temps passer sans rien acquitter :
/// le sondage échoit, le serveur réémet, et ce qu'il réémet SOLLICITE — sans
/// quoi il ne provoquerait pas l'acquittement qui le rendrait utile (§6.2.4).
#[test]
fn un_sondage_finit_par_partir() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("sondage");
    // **IL FAUT UN PAQUET SOLLICITANT EN VOL, ET NON UN SIMPLE ACQUITTEMENT.**
    //
    // Cet essai posait un `PING` du CLIENT et laissait le serveur y répondre :
    // sa réponse ne portait qu'un `ACK`, qui ne sollicite rien. Il ne restait
    // donc rien à sonder — et l'essai passait quand même, parce que la minuterie
    // de §6.2.1 restait armée à tort (voir `Sent::pto_deadline`). Il éprouvait
    // le défaut, pas le sondage.
    //
    // Le serveur écrit maintenant sur un flux, et le client ne l'acquitte
    // jamais : voilà de quoi sonder.
    let flux = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("un flux sortant");
    serveur.write(flux, b"de quoi solliciter").expect("écrit");
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("accepté");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("avance") > 0 {}

    // Le délai dit quand se réveiller, et il est dans l'avenir.
    let quand = serveur.deadline(horloge).expect("il y a un délai");
    assert!(quand > horloge);

    // Bien après, le sondage échoit — et il fait repartir quelque chose.
    horloge = quand.saturating_add(1);
    assert!(!serveur.on_timeout(horloge), "elle ne s'éteint pas encore");
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
    assert!(ecrit > 0, "un sondage doit partir");
    // Et il est lisible par le client.
    client.ecouter(place.get(..ecrit).expect("écrit"));
}

/// **LE BUDGET D'AMPLIFICATION FINIT PAR TOUT TAIRE** (§8.1).
///
/// Quand il est épuisé, `poll_transmit` ne rend plus rien — et c'est ce silence
/// qui empêche ce port de servir d'arme. §8.1 décrit l'interblocage qui en
/// découle, et le remet au client : c'est à lui de parler pour rouvrir le
/// budget.
#[test]
fn le_budget_epuise_fait_taire() {
    let atelier = atelier("budget-epuise");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // On tire tout, sans jamais répondre. Le budget vaut trois fois ce qui est
    // arrivé, et il finit donc par se fermer.
    let mut place = std::vec![0_u8; 1_500];
    let mut tours = 0_usize;
    while serveur.poll_transmit(&mut place, horloge).expect("avance") > 0 {
        tours = tours.saturating_add(1);
        assert!(tours < 64, "le budget devrait avoir fermé la bouche");
    }
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0
    );
}

/// **UN `Initial` QUI ARRIVE APRÈS QUE SES CLÉS SONT JETÉES S'ARRÊTE LÀ**
/// (§4.9.1 de RFC 9001).
///
/// « a server MUST discard Initial keys when it first successfully processes a
/// Handshake packet. » Les garder laisserait ouverte une porte que personne n'a
/// plus de raison d'emprunter — et cette porte-là n'est authentifiée par
/// personne.
#[test]
fn un_initial_tardif_s_arrete_la() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("initial-tardif");
    // Un paquet `Initial`, fabriqué avec les clés que tout le monde connaît.
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut datagramme = Vec::new();
    client.poser(
        &mut datagramme,
        Space::Initial,
        trames.get(..ecrits).expect("écrite"),
    );
    datagramme.resize(1_200, 0);
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("il se jette, il ne condamne pas");
    assert!(!serveur.is_closed());
}

/// **UNE FERMETURE AVANT TOUTE CLÉ PART EN `Initial`** (§10.2.3).
///
/// « endpoints MUST send a CONNECTION_CLOSE frame in an Initial or Handshake
/// packet if the handshake has not completed. » Sans cela, le pair ne pourrait
/// pas la lire, et attendrait son délai d'inactivité sans savoir pourquoi.
#[test]
fn une_fermeture_sans_clefs_part_en_initial() {
    let atelier = atelier("fermeture-initial");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");

    // **UN DATAGRAMME SANS `CRYPTO`** : il ouvre le budget d'amplification
    // (§8.1) sans faire avancer la poignée de main, donc aucune clé n'existe
    // encore. C'est le seul état où la fermeture doit partir en `Initial`.
    //
    // Sans lui, rien ne partirait — et ce serait juste : §8.1 interdit à un
    // serveur d'émettre avant d'avoir reçu.
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut sans_crypto = Vec::new();
    client.poser(
        &mut sans_crypto,
        Space::Initial,
        trames.get(..ecrits).expect("écrite"),
    );
    sans_crypto.resize(1_200, 0);
    serveur
        .on_datagram(&mut sans_crypto, horloge)
        .expect("accepté");

    serveur.close(TransportError::ConnectionRefused, horloge);
    let mut place = std::vec![0_u8; 1_500];
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
    assert!(ecrit > 0, "elle doit partir quand même");

    let arrivee =
        Incoming::read(place.get(..ecrit).expect("écrit"), CLIENT.len()).expect("lisible");
    assert_eq!(
        arrivee.kind(),
        Some(PacketKind::Long(LongKind::Initial)),
        "§10.2.3 : le pair doit pouvoir la lire"
    );
}

/// **UN TAMPON TROP PETIT NE FAIT RIEN ÉMETTRE**, plutôt qu'un paquet tronqué.
///
/// §5.4.2 impose un plancher de charge ; en deçà, il n'y a pas de paquet
/// possible, et en fabriquer un que le pair **MUST** jeter serait pire que de se
/// taire.
#[test]
fn un_tampon_trop_petit_ne_fait_rien_emettre() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("tampon-petit");
    // On lui donne de quoi vouloir parler.
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("accepté");

    for taille in [1_usize, 8, 24] {
        let mut minuscule = std::vec![0_u8; taille];
        assert_eq!(
            serveur
                .poll_transmit(&mut minuscule, horloge)
                .expect("avance"),
            0,
            "{taille} octets ne portent pas un paquet"
        );
    }
    // Et avec de la place, il parle.
    let mut place = std::vec![0_u8; 1_500];
    assert!(serveur.poll_transmit(&mut place, horloge).expect("avance") > 0);
}

/// **LA POIGNÉE DE MAIN SURVIT À UN DATAGRAMME PERDU** (§6 de RFC 9002).
///
/// # LA PERTE SE FABRIQUE EN JETANT UN DATAGRAMME EN CHEMIN
///
/// §A.10 ne condamne que ce qui est parti AVANT un paquet acquitté : « if
/// unacked.packet_number > largest_acked_packet, continue ». Cesser
/// d'acquitter ne suffit donc pas — il faut un TROU, c'est-à-dire un paquet
/// perdu suivi d'un paquet reçu. C'est exactement ce qu'un réseau fait.
///
/// **C'est l'essai qui compte le plus de cette tranche** : sans détection de
/// perte ni retransmission, une poignée de main ne survivrait pas au premier
/// datagramme égaré, et QUIC n'a pas de retransmission automatique.
#[test]
fn la_poignee_de_main_survit_a_un_datagramme_perdu() {
    let atelier = atelier("perte");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    let mut place = std::vec![0_u8; 1_500];
    let mut vus = 0_usize;
    let mut perdu = false;
    for _ in 0..16 {
        let mut du_client = client.parler();
        if !du_client.is_empty() {
            serveur
                .on_datagram(&mut du_client, horloge)
                .expect("accepté");
        }
        loop {
            let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
            if ecrit == 0 {
                break;
            }
            vus = vus.saturating_add(1);
            // **LE DEUXIÈME DATAGRAMME DU SERVEUR N'ARRIVE JAMAIS.** Le premier
            // porte le `ServerHello`, sans lequel rien ne peut avancer ; le
            // second porte une partie du certificat, et c'est celui-là qu'on
            // égare.
            if vus == 2 {
                perdu = true;
                continue;
            }
            client.ecouter(place.get(..ecrit).expect("écrit"));
            let mut suite = client.parler();
            if !suite.is_empty() {
                serveur.on_datagram(&mut suite, horloge).expect("accepté");
            }
        }
        // Le temps passe : c'est lui qui fait constater la perte (§6.1.2), et
        // qui fait échoir le sondage (§6.2).
        horloge = horloge.saturating_add(200_000);
        serveur.on_timeout(horloge);
        if serveur.is_established() && !client.tls.is_handshaking() {
            break;
        }
    }

    assert!(perdu, "un datagramme devait se perdre");
    assert!(
        serveur.is_established(),
        "la poignée de main doit aboutir malgré la perte"
    );
    assert!(!client.tls.is_handshaking());
    assert_eq!(serveur.alpn(), Some(&b"h3"[..]));
}

/// **UN `ACK` MAL FORMÉ CONDAMNE** (§19.3.1).
///
/// Un intervalle qui descend sous zéro n'est pas un acquittement : le lire à
/// moitié ferait déclarer perdus des paquets qui ne le sont pas, et une
/// retransmission inutile coûte à la fois de la bande passante et une fenêtre de
/// congestion. **Celui-là vient d'un pair AUTHENTIFIÉ**, donc on ferme.
#[test]
fn un_acquittement_mal_forme_condamne() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("ack-mal-forme");
    let mut trames = [0_u8; 32];
    // §19.3.1 : le premier intervalle descend de `first_range` sous `largest`.
    // `largest` est un numéro réellement émis : sinon, §13.1 condamnerait
    // avant (`AckOfUnsentPacket`, m3).
    let largest = serveur.prochain[2]
        .checked_sub(1)
        .expect("le serveur a émis en 1-RTT");
    let ack = Frame::Ack(ams_proto_quic::Ack {
        largest,
        delay: 0,
        first_range: 1_000,
        range_count: 0,
        encoded_ranges: &[],
        ecn: None,
    });
    let ecrits = ack.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    let issue = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§19.3.1 le condamne");
    assert_eq!(issue.reason(), Reason::Quic(ams_quic::Reason::TooManyHoles));
}

/// **UN `ACK` DÉJÀ VU N'ACQUITTE RIEN DE NEUF, ET NE MESURE RIEN** (§5.1 de
/// RFC 9002).
///
/// §13.2.3 de RFC 9000 fait réacquitter ce qui l'a déjà été, au cas où le
/// précédent se serait perdu. Prendre un échantillon de trajet sur celui-là
/// mesurerait le temps écoulé depuis un envoi bien plus ancien, et **gonflerait
/// le trajet estimé** — donc tous les délais qui en dépendent.
#[test]
fn un_acquittement_deja_vu_ne_mesure_rien() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("ack-deja-vu");
    let mut trames = [0_u8; 32];
    let ack = Frame::Ack(ams_proto_quic::Ack {
        largest: 0,
        delay: 0,
        first_range: 0,
        range_count: 0,
        encoded_ranges: &[],
        ecn: None,
    });
    let ecrits = ack.write(&mut trames).expect("écrivable");
    let datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));

    // Deux fois le même : la seconde n'acquitte plus rien de neuf.
    for _ in 0..2 {
        serveur
            .on_datagram(&mut datagramme.clone(), horloge)
            .expect("un ACK réémis se lit comme un autre");
    }
    assert!(!serveur.is_closed());
}

/// **CE QUI N'EST PAS PERDU RESTE EN ATTENTE** (§A.10 de RFC 9002).
///
/// « if unacked.packet_number > largest_acked_packet: continue » — un paquet
/// parti APRÈS celui qu'on acquitte n'est pas en retard, il est en route.
/// Et sous le seuil de trois rangs, un paquet plus ancien attend encore son
/// délai. **Les jeter tous parce que l'un manque ferait retransmettre ce qui
/// arrive** : de la bande passante gaspillée, et une fenêtre de congestion qui
/// se referme pour rien.
#[test]
fn ce_qui_n_est_pas_perdu_reste_en_attente() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("attente");
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    let mut place = std::vec![0_u8; 1_500];

    // Six échanges : le serveur émet six paquets d'acquittement, qu'on ne lui
    // acquitte pas.
    for _ in 0..6 {
        let mut datagramme =
            un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
        serveur
            .on_datagram(&mut datagramme, horloge)
            .expect("accepté");
        while serveur.poll_transmit(&mut place, horloge).expect("avance") > 0 {}
    }

    // Puis un acquittement qui ne désigne que le quatrième : le premier est
    // trois rangs derrière — perdu —, les deuxième et troisième ne le sont pas
    // encore, et les deux derniers ne sont même pas jugeables.
    let mut trames = [0_u8; 32];
    let ack = Frame::Ack(ams_proto_quic::Ack {
        largest: 3,
        delay: 0,
        first_range: 0,
        range_count: 0,
        encoded_ranges: &[],
        ecn: None,
    });
    let ecrits = ack.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("un acquittement partiel se lit");
    assert!(!serveur.is_closed());
}

/// **`Sortie` EST UNE PETITE MACHINE, ET ELLE S'ÉPROUVE SEULE.**
///
/// Elle décide ce qui repart après une perte. Ses trois règles ne se voient pas
/// dans une poignée de main qui réussit — il faut les regarder de près.
#[test]
fn le_flux_crypto_a_emettre_suit_ses_trois_regles() {
    let mut sortie = super::Sortie::default();
    sortie.octets.extend_from_slice(b"abcdefghij");
    assert_eq!(sortie.en_attente(), (0, &b"abcdefghij"[..]));

    // Ce qui part avance le curseur, et n'attend plus.
    sortie.on_sent(4);
    assert_eq!(sortie.en_attente(), (4, &b"efghij"[..]));

    // **SEUL LE PRÉFIXE CONTIGU AVANCE.** Un acquittement qui arrive dans le
    // désordre ne crédite rien : sauter le trou ferait croire confirmé ce qui
    // ne l'est pas, et une perte ultérieure ne serait jamais rattrapée.
    sortie.on_acked(6, 2);
    assert_eq!(sortie.acquitte, 0, "le trou de 0 à 6 n'est pas comblé");
    sortie.on_acked(0, 4);
    assert_eq!(sortie.acquitte, 4, "et là, le préfixe avance");

    // Ce qui se perd fait reculer le curseur : tout ce qui suit repartira.
    sortie.on_sent(6);
    assert_eq!(sortie.en_attente(), (10, &b""[..]));
    sortie.on_lost(4);
    assert_eq!(sortie.en_attente(), (4, &b"efghij"[..]));
    // **ET L'ON NE RECULE JAMAIS AU-DELÀ** : une perte plus récente que le
    // curseur ne le fait pas avancer.
    sortie.on_lost(8);
    assert_eq!(sortie.en_attente(), (4, &b"efghij"[..]));
}

/// **UN FOURNISSEUR SANS QUIC SE REFUSE DÈS L'ACCUEIL.**
///
/// C'est la faute qu'un développeur rencontrera en premier, et elle doit se dire
/// au montage — pas à la première connexion.
#[test]
fn un_fournisseur_sans_quic_ne_donne_pas_de_connexion() {
    let atelier = atelier("accueil-sans-quic");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);

    let mut config = air_tls::server_config(
        &ams_tls_systeme::CRYPTOGRAPHIE,
        ams_tls_systeme::horloge(),
        &cert,
        &cle,
    )
    .expect("la paire est bonne");
    config.alpn_protocols = air_tls::alpn_h3();
    let issue = Connection::accept(
        Arc::new(config),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect_err("le fournisseur ordinaire ne sait pas chiffrer QUIC");
    assert_eq!(issue.reason(), Reason::NoQuicSuite);
}

/// **UN RÉVEIL QUI N'EST PAS UN SONDAGE NE COMPTE PAS** (§6.2.1 de RFC 9002).
///
/// Le compte de sondages DOUBLE le délai suivant. L'incrémenter à chaque réveil
/// — y compris ceux qui ne viennent que d'un acquittement dû — ferait grandir ce
/// délai sans raison, et une connexion qui perd un paquet mettrait des secondes
/// à s'en apercevoir.
#[test]
fn un_reveil_qui_n_est_pas_un_sondage_ne_compte_pas() {
    let (_atelier, mut serveur, _client, horloge) = etabli("reveil");
    // Juste après l'établissement, rien n'a échu.
    assert!(!serveur.on_timeout(horloge));
    assert!(!serveur.is_closed());
    let mut place = std::vec![0_u8; 1_500];
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "un réveil sans échéance ne fait rien partir"
    );
}

/// **DES PARAMÈTRES DE TRANSPORT ILLISIBLES CONDAMNENT** (§7.4 de RFC 9000).
///
/// « An endpoint MUST treat receipt of transport parameters that it cannot
/// process as a connection error of type TRANSPORT_PARAMETER_ERROR. » Les
/// ignorer laisserait la connexion tourner sur des limites qu'on aurait
/// inventées — et le pair, lui, tiendrait les siennes.
#[test]
fn des_parametres_illisibles_condamnent() {
    let atelier = atelier("parametres");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    // §18 veut des triplets ; ces octets-là n'en font pas un.
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        b"\xff\xff\xff",
    );
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // La faute peut venir de l'une ou de l'autre : voir
    // `une_poignee_sans_alpn_n_est_pas_servie`. Ce qui compte est la RAISON.
    let mut place = std::vec![0_u8; 1_500];
    let issue = loop {
        let donner = |serveur: &mut Connection, client: &mut Client| {
            let mut suite = client.parler();
            match suite.is_empty() {
                true => Ok(false),
                false => serveur.on_datagram(&mut suite, horloge).map(|()| true),
            }
        };
        match serveur.poll_transmit(&mut place, horloge) {
            Ok(0) => {
                match donner(&mut serveur, &mut client) {
                    Ok(true) => {}
                    Ok(false) => panic!("le serveur aurait dû refuser"),
                    Err(issue) => break issue,
                }
                horloge = horloge.saturating_add(1_000);
            }
            Ok(ecrit) => {
                client.ecouter(place.get(..ecrit).expect("écrit"));
                if let Err(issue) = donner(&mut serveur, &mut client) {
                    break issue;
                }
            }
            Err(issue) => break issue,
        }
    };
    assert_eq!(issue.reason(), Reason::BadParameters);
    // §20.1 : `TRANSPORT_PARAMETER_ERROR` vaut 0x08.
    assert_eq!(issue.close_code(), 0x08);
}

/// **CE QUI NE TIENT PAS NE PART PAS**, et le paquet part quand même.
///
/// La place d'un paquet est bornée par le budget d'amplification (§8.1), par la
/// fenêtre de congestion (§7 de RFC 9002) et par le datagramme lui-même. Quand
/// elle devient étroite, chaque trame qu'on voudrait poser peut ne plus entrer —
/// et **la sauter vaut mieux que d'écrire un paquet tronqué**, que le pair
/// jetterait sans rien en tirer.
///
/// On éprouve les quatre états où quelque chose attend d'être dit : un
/// acquittement dû, une fermeture, la confirmation de §19.20, et un sondage.
#[test]
fn ce_qui_ne_tient_pas_ne_part_pas() {
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");

    for (quoi, fermer) in [("en cours", false), ("en fermeture", true)] {
        let (_atelier, mut serveur, mut client, mut horloge) =
            etabli(&std::format!("etroit-{}", fermer));
        // De quoi devoir un acquittement, et de quoi sonder.
        let mut datagramme =
            un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
        serveur
            .on_datagram(&mut datagramme, horloge)
            .expect("accepté");
        if fermer {
            serveur.close(TransportError::NoError, horloge);
        }
        horloge = horloge.saturating_add(10_000_000);
        serveur.on_timeout(horloge);

        // Des tampons de plus en plus larges : certains ne portent rien, et
        // aucun ne doit paniquer ni écrire de travers.
        for taille in [20_usize, 26, 28, 30, 32, 36, 44, 60] {
            let mut place = std::vec![0_u8; taille];
            let ecrit = serveur
                .poll_transmit(&mut place, horloge)
                .unwrap_or_else(|_| panic!("{quoi}, {taille} octets"));
            assert!(ecrit <= taille, "{quoi}, {taille} octets : {ecrit} écrits");
        }
        assert!(!serveur.is_closed() || fermer);
    }
}

/// **UN `CRYPTO` À UN NIVEAU DÉJÀ DÉPASSÉ CONDAMNE** (§4.1.3 de RFC 9001).
///
/// « If the packet is from a previously installed encryption level, it MUST NOT
/// contain data that extends past the end of previously received data in that
/// flow. » Ces octets-là entreraient dans une transcription que le pair croit
/// close : **ce que les deux côtés ont haché différerait**, et c'est ce que la
/// poignée de main est censée rendre impossible.
#[test]
fn un_crypto_a_un_niveau_depasse_condamne() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("crypto-tardif");
    let mut trames = [0_u8; 64];
    let trame = Frame::Crypto {
        offset: 4_000,
        data: b"du neuf, bien apres",
    };
    let ecrits = trame.write(&mut trames).expect("écrivable");
    let mut datagramme = Vec::new();
    client.poser(
        &mut datagramme,
        Space::Handshake,
        trames.get(..ecrits).expect("écrite"),
    );
    let issue = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§4.1.3 le condamne");
    assert_eq!(
        issue.reason(),
        Reason::Quic(ams_quic::Reason::CryptoAfterLevel)
    );
    // §20.1 : `PROTOCOL_VIOLATION`.
    assert_eq!(issue.close_code(), 0x0a);
}

/// **UNE POIGNÉE DE MAIN SANS ALPN N'EST PAS SERVIE** (§3.1 de RFC 9114).
///
/// `rustls` ne fait respecter l'ALPN que si la configuration en annonce un. Une
/// configuration qui n'en annonce aucun laisse donc passer une poignée de main
/// où rien n'a été négocié — et **on servirait alors un protocole qu'on n'a pas
/// annoncé**. C'est la ceinture de `check_alpn`, et voici ce qu'elle retient.
#[test]
fn une_poignee_sans_alpn_n_est_pas_servie() {
    let atelier = atelier("sans-alpn");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    // **NI L'UN NI L'AUTRE N'ANNONCE D'ALPN** : `rustls` n'a alors rien à faire
    // respecter, et la poignée de main aboutit sans que rien soit négocié.
    //
    // Un client qui, lui, en annonce un se fait refuser par `rustls` avec
    // `no_application_protocol` — c'est ce qu'éprouve
    // `un_client_sans_h3_n_est_pas_servi`. La ceinture de `check_alpn` ne sert
    // que dans ce cas-ci, où l'amont n'a plus rien à dire.
    let config = Arc::new(
        air_tls::quic_server_config(
            &ams_tls_systeme::CRYPTOGRAPHIE,
            ams_tls_systeme::horloge(),
            &cert,
            &cle,
        )
        .expect("la paire est bonne"),
    );
    let mut client = Client::new(config_client(&autorite, Vec::new()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config,
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // **LA FAUTE PEUT VENIR DE L'UNE OU DE L'AUTRE** : depuis que `on_datagram`
    // fait avancer la poignée de main — pour qu'un `Finished` coalescé bâtisse
    // les flux avant le paquet qui suit —, c'est lui qui la voit le premier.
    // La boucle de service les traite de la même façon, et cet essai aussi : ce
    // qui compte est la RAISON, non l'appel qui la rend.
    let mut place = std::vec![0_u8; 1_500];
    let issue = loop {
        let donner = |serveur: &mut Connection, client: &mut Client| {
            let mut suite = client.parler();
            match suite.is_empty() {
                true => Ok(false),
                false => serveur.on_datagram(&mut suite, horloge).map(|()| true),
            }
        };
        match serveur.poll_transmit(&mut place, horloge) {
            Ok(0) => {
                match donner(&mut serveur, &mut client) {
                    Ok(true) => {}
                    Ok(false) => panic!("le serveur aurait dû refuser"),
                    Err(issue) => break issue,
                }
                horloge = horloge.saturating_add(1_000);
            }
            Ok(ecrit) => {
                client.ecouter(place.get(..ecrit).expect("écrit"));
                if let Err(issue) = donner(&mut serveur, &mut client) {
                    break issue;
                }
            }
            Err(issue) => break issue,
        }
    };
    assert_eq!(issue.reason(), Reason::WrongAlpn);
    // §4.8 : 0x0100 + `no_application_protocol` (120).
    assert_eq!(issue.close_code(), 0x0178);
}

/// **UNE FERMETURE QUI NE TIENT PAS ATTEND LE PROCHAIN PAQUET** (§10.2).
///
/// Quand la place manque après l'acquittement, la fermeture ne part pas — et
/// **elle reste due** : `a_dire` n'est levé que si elle est réellement écrite.
/// L'oublier ferait disparaître la fermeture, et le pair attendrait son délai
/// d'inactivité sans savoir pourquoi.
///
/// # L'ARITHMÉTIQUE DE CET ESSAI
///
/// L'en-tête court fait cinq octets ici — un de forme, quatre d'identifiant —,
/// le numéro un, le tag seize : la charge disponible vaut la taille moins
/// vingt-deux. Un acquittement en occupe cinq ou six, une fermeture quatre.
/// **Entre les deux, il y a un intervalle où l'un passe et l'autre pas**, et
/// c'est celui-là qu'on vise.
#[test]
fn une_fermeture_qui_ne_tient_pas_attend() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("fermeture-etroite");
    let mut trames = [0_u8; 8];
    let ecrits = Frame::Ping.write(&mut trames).expect("écrivable");
    serveur.close(TransportError::NoError, horloge);

    let mut parti = false;
    for taille in [28_usize, 29, 30, 31, 32] {
        // **ON RÉARME AVANT CHAQUE ESSAI, AVEC DES PAQUETS NEUFS.** Réémettre le
        // même numéro ne réarmerait rien : un doublon n'est pas une arrivée, et
        // n'appelle donc pas d'acquittement. §10.2.1 fait par ailleurs répondre
        // au premier paquet reçu, au deuxième, au quatrième — huit arrivées
        // garantissent qu'au moins l'une redit la fermeture.
        for _ in 0..8 {
            let mut neuf = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
            serveur.on_datagram(&mut neuf, horloge).expect("accepté");
        }
        let mut etroit = std::vec![0_u8; taille];
        let ecrit = serveur.poll_transmit(&mut etroit, horloge).expect("avance");
        parti |= ecrit > 0;
        assert!(ecrit <= taille, "{taille} octets : {ecrit} écrits");
    }
    assert!(parti, "l'acquittement, lui, part");

    // Et avec de la place, la fermeture part enfin.
    let mut large = std::vec![0_u8; 1_500];
    for _ in 0..16 {
        let mut neuf = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
        serveur.on_datagram(&mut neuf, horloge).expect("accepté");
    }
    assert!(
        serveur.poll_transmit(&mut large, horloge).expect("avance") > 0,
        "la fermeture est toujours due"
    );
}

/// **UN `CRYPTO` QUI NE TIENT PAS ATTEND SON TOUR** (§12.2).
///
/// La trame porte un type, un décalage et une longueur avant ses octets. Quand
/// il ne reste pas de quoi les écrire, on n'écrit rien plutôt qu'une trame vide :
/// **une trame `CRYPTO` sans octets ne dit rien et coûte un paquet.**
#[test]
fn un_crypto_qui_ne_tient_pas_attend_son_tour() {
    let atelier = atelier("crypto-etroit");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    let mut client = Client::new(config_client(&autorite, air_tls::alpn_h3()), SES_PARAMETRES);
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");

    // Des tampons juste trop courts pour porter un morceau de `ServerHello`
    // après l'acquittement.
    for taille in [50_usize, 56, 62, 68, 74] {
        let mut etroit = std::vec![0_u8; taille];
        let ecrit = serveur
            .poll_transmit(&mut etroit, horloge)
            .expect("le serveur avance");
        assert!(ecrit <= taille, "{taille} octets : {ecrit} écrits");
        horloge = horloge.saturating_add(100);
    }

    // Et avec un datagramme entier, la poignée de main repart.
    conduire(&mut serveur, &mut client, &mut horloge);
    assert!(serveur.is_established());
}

/// **LE PLUS PROCHE DE DEUX INSTANTS**, quand l'un des deux manque.
///
/// `deadline` combine quatre délais par espace, et la plupart sont absents la
/// plupart du temps. **Un `None` ne doit pas effacer un `Some`** : ce serait un
/// réveil qu'on n'aurait jamais, et une connexion qui ne se rendrait jamais
/// compte d'une perte.
#[test]
fn le_plus_proche_de_deux_instants() {
    assert_eq!(super::plus_tot(None, None), None);
    assert_eq!(super::plus_tot(Some(7), None), Some(7));
    assert_eq!(super::plus_tot(None, Some(9)), Some(9));
    assert_eq!(super::plus_tot(Some(7), Some(9)), Some(7));
    assert_eq!(super::plus_tot(Some(9), Some(7)), Some(7));
}

/// **DES OCTETS D'APPLICATION TRAVERSENT UN FLUX, DANS LES DEUX SENS.**
///
/// C'est ce que tout le reste sert à rendre possible. Le client ouvre un flux
/// bidirectionnel, y écrit ; le serveur lit, répond et termine ; le client
/// reçoit la réponse et le `FIN`.
#[test]
fn des_octets_d_application_traversent_un_flux() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("flux");
    let flux = ams_proto_quic::StreamId::new(0).expect("le premier bidirectionnel du client");

    // Le client écrit sur le flux zéro.
    let mut trames = [0_u8; 64];
    let ecrits = (Frame::Stream {
        stream: 0,
        offset: 0,
        data: b"bonjour",
        fin: false,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("le serveur accepte un flux");

    // **UN SECOND MORCEAU, SUR LE MÊME FLUX** : la fenêtre est déjà réservée, et
    // ne doit pas l'être une seconde fois — sans quoi ce qui est arrivé
    // disparaîtrait.
    let ecrits = (Frame::Stream {
        stream: 0,
        offset: 7,
        data: b" toi",
        fin: false,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut suite = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    serveur
        .on_datagram(&mut suite, horloge)
        .expect("le serveur accepte la suite");

    // Le serveur lit ce qui est arrivé.
    let mut vers = [0_u8; 32];
    let lus = serveur.read(flux, &mut vers);
    assert_eq!(vers.get(..lus), Some(&b"bonjour toi"[..]));

    // Il répond, et termine.
    assert_eq!(serveur.write(flux, b"salut").expect("il peut écrire"), 5);
    serveur.finish(flux).expect("et terminer");

    // Le paquet part, et le client le reçoit.
    for _ in 0..4 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
        horloge = horloge.saturating_add(1_000);
    }

    assert_eq!(client.recu, b"salut", "LA RÉPONSE EST ARRIVÉE");
    assert_eq!(client.flux_recu, Some(0), "sur le flux qu'il avait ouvert");
    assert!(client.fin_recue, "§19.8 : et le flux est terminé");
}

/// **AVANT LA POIGNÉE DE MAIN, IL N'Y A PAS DE FLUX** (§7.4).
///
/// §4.1 et §4.6 se règlent sur des paramètres qu'on n'a le droit de croire
/// qu'authentifiés. Les inventer plus tôt réglerait la connexion sur des limites
/// que le pair n'a jamais annoncées.
#[test]
fn avant_la_poignee_de_main_il_n_y_a_pas_de_flux() {
    let atelier = atelier("sans-flux");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        1_000_000,
    )
    .expect("constructible");

    assert!(serveur.streams().is_none());
    let flux = ams_proto_quic::StreamId::new(0).expect("un numéro");
    assert!(
        serveur
            .open_stream(ams_proto_quic::Directional::Unidirectional)
            .is_err()
    );
    assert!(serveur.write(flux, b"x").is_err());
    assert!(serveur.finish(flux).is_err());
    assert_eq!(serveur.read(flux, &mut [0_u8; 4]), 0);
    // §3.2 : et il n'y a aucune annulation dont prendre acte.
    serveur.read_reset(flux);
}

/// **LE SERVEUR ANNONCE CE QU'IL TIENT** (§19.9, §19.11).
///
/// Le client de cet essai n'ouvre que huit flux par famille et cent mille
/// octets ; le serveur en tient davantage, et le dire est ce qui permet au
/// client de s'en servir.
#[test]
fn le_serveur_annonce_ce_qu_il_tient() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("credits");
    // Le client écrit, et le serveur lit : **c'est la lecture qui rouvre la
    // fenêtre** (§4.1), et non l'arrivée des octets.
    //
    // Un unidirectionnel, terminé d'un coup : il n'a qu'une moitié, et une fois
    // lu il est fini — donc sa place se rend, et c'est cela qui donne au serveur
    // un plafond neuf à annoncer.
    let mut trames = [0_u8; 64];
    let ecrits = (Frame::Stream {
        stream: 2,
        offset: 0,
        data: b"bonjour",
        fin: true,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("le serveur accepte un flux");
    let flux = ams_proto_quic::StreamId::new(2).expect("un numéro");
    assert_eq!(serveur.read(flux, &mut [0_u8; 32]), 7);
    for _ in 0..4 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
        horloge = horloge.saturating_add(1_000);
    }
    assert_eq!(
        client.credit_recu,
        Some(crate::connection::CONNEXION_OCTETS.saturating_add(7)),
        "§19.9 : sept octets lus, sept octets rouverts"
    );
    assert_eq!(
        client.plafond_recu,
        Some(ams_quic::FLUX_PAR_FAMILLE_MAX.saturating_add(1)),
        "§19.11 : une place rendue, un flux de plus annoncé"
    );
}

/// **LE SERVEUR SERT TOUTES LES TRAMES QUI PARLENT D'UN FLUX** (§19.4, §19.5,
/// §19.9 à §19.11).
///
/// Elles n'arrivent qu'en `1-RTT`, et les ignorer laisserait la connexion
/// tourner sur des crédits périmés — le pair croirait avoir ouvert ce qu'on
/// n'aurait pas entendu.
#[test]
fn le_serveur_sert_toutes_les_trames_de_flux() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("trames-de-flux");

    // Le pair nous ouvre en grand, puis annule et arrête un flux.
    let mut trames = std::vec![0_u8; 256];
    let mut pose = 0_usize;
    for trame in [
        Frame::MaxData { maximum: 500_000 },
        Frame::MaxStreams {
            directional: ams_proto_quic::Directional::Unidirectional,
            maximum: 6,
        },
        Frame::Stream {
            stream: 0,
            offset: 0,
            data: b"salut",
            fin: false,
        },
        Frame::MaxStreamData {
            stream: 0,
            maximum: 400_000,
        },
        Frame::StopSending {
            stream: 0,
            code: 0x10,
        },
        // **UN UNIDIRECTIONNEL DU CLIENT** : un `RESET_STREAM` en termine la
        // seule moitié, là où un bidirectionnel garderait la nôtre ouverte.
        Frame::ResetStream {
            stream: 6,
            code: 0x10,
            final_size: 3,
        },
    ] {
        let place = trames.get_mut(pose..).expect("de la place");
        pose = pose.saturating_add(trame.write(place).expect("écrivable"));
    }
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..pose).expect("posées"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("le serveur sert tout cela");

    let flux = serveur.streams().expect("établie");
    let zero = ams_proto_quic::StreamId::new(0).expect("un numéro");
    assert_eq!(
        flux.credit(zero),
        400_000,
        "§19.10 : le crédit du flux a monté"
    );
    assert_eq!(
        flux.outgoing().limit(),
        500_000,
        "§19.9 : et celui de la connexion"
    );

    // §19.4 : le flux annulé a pris son crédit de connexion, sans un octet reçu.
    assert_eq!(flux.incoming().used(), 8, "cinq octets, plus trois annulés");

    // §3.2 : on prend acte de l'annulation, et la place se rend.
    let annule = ams_proto_quic::StreamId::new(6).expect("un numéro");
    serveur.read_reset(annule);
    let mut place = std::vec![0_u8; 1_500];
    let _ = serveur.poll_transmit(&mut place, horloge);
    assert!(
        serveur.streams().expect("établie").slot(annule).is_none(),
        "la place du flux annulé est rendue"
    );
}

/// **LE SERVEUR OUVRE SES PROPRES FLUX** (§2.1).
///
/// C'est ce dont HTTP/3 a besoin pour son flux de contrôle et ceux de QPACK :
/// trois unidirectionnels que le serveur ouvre de lui-même, sans que le client
/// ait rien demandé.
#[test]
fn le_serveur_ouvre_ses_propres_flux() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("ouvrir");
    let sien = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("le client lui en a ouvert huit");
    assert_eq!(
        sien.value(),
        3,
        "§2.1 : le premier unidirectionnel du serveur"
    );

    assert_eq!(serveur.write(sien, b"controle").expect("il écrit"), 8);
    serveur.finish(sien).expect("et termine");
    for _ in 0..4 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
        horloge = horloge.saturating_add(1_000);
    }
    assert_eq!(client.recu, b"controle");
    assert_eq!(client.flux_recu, Some(3));
    assert!(client.fin_recue);
}

/// **CE QU'ON N'A PAS OUVERT NE S'ÉCRIT PAS, ET NE SE LIT PAS.**
#[test]
fn ce_qu_on_n_a_pas_ouvert_ne_s_ecrit_pas() {
    let (_atelier, mut serveur, _client, _horloge) = etabli("inconnu");
    let inconnu = ams_proto_quic::StreamId::new(400).expect("un numéro");
    assert_eq!(serveur.read(inconnu, &mut [0_u8; 8]), 0);
    assert!(serveur.write(inconnu, b"x").is_err());
    assert!(serveur.finish(inconnu).is_err());
    // Et le dire à un flux qui n'existe pas ne fait rien.
    serveur.read_reset(inconnu);
}

/// **L'ATTENTE D'ÉMISSION EST BORNÉE** (C3).
///
/// L'application écrit, et ces octets attendent qu'un paquet les emporte. Sans
/// borne, une application pressée remplirait la mémoire du serveur plus vite que
/// le réseau ne la vide — et ce serait notre faute, non celle du pair.
#[test]
fn l_attente_d_emission_est_bornee() {
    let (_atelier, mut serveur, _client, _horloge) = etabli("borne");
    let sien = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("de la place");
    let beaucoup = std::vec![0x61_u8; crate::connection::SORTIE_OCTETS_MAX];
    assert_eq!(
        serveur.write(sien, &beaucoup).expect("il prend tout"),
        crate::connection::SORTIE_OCTETS_MAX
    );
    assert_eq!(
        serveur
            .write(sien, b"un octet de trop")
            .expect("il en prend zéro"),
        0,
        "ET IL LE DIT, plutôt que de faire croire que c'est parti"
    );
}

/// **UNE TRAME HORS DE SON NIVEAU FERME LA CONNEXION** (§12.4).
///
/// « An endpoint MUST treat receipt of a frame in a packet type that is not
/// permitted as a connection error of type PROTOCOL_VIOLATION. »
///
/// # CE N'EST PAS UNE FORMALITÉ
///
/// Sans ce contrôle, une trame de flux dans un paquet de poignée de main
/// atteindrait une collection qui n'existe pas encore. Et l'ignorer en silence
/// ne vaudrait pas mieux : le pair croirait avoir dit quelque chose.
#[test]
fn une_trame_hors_de_son_niveau_ferme_la_connexion() {
    let atelier = atelier("hors-niveau");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");

    // Une trame `STREAM` dans un paquet `Initial` : §12.4 ne l'admet pas.
    let mut trames = [0_u8; 64];
    let ecrits = (Frame::Stream {
        stream: 0,
        offset: 0,
        data: b"trop tot",
        fin: false,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut datagramme = Vec::new();
    client.poser(
        &mut datagramme,
        Space::Initial,
        trames.get(..ecrits).expect("écrits"),
    );
    datagramme.resize(1_200.max(datagramme.len()), 0);

    let faute = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§12.4 la refuse");
    assert_eq!(
        faute.close_code(),
        TransportError::ProtocolViolation.value()
    );
}

/// **UN SERVEUR NE REÇOIT PAS DE `HANDSHAKE_DONE`** (§19.20).
///
/// « A server MUST treat receipt of a HANDSHAKE_DONE frame as a connection error
/// of type PROTOCOL_VIOLATION. » C'est lui qui l'émet : en recevoir un veut dire
/// que le pair se croit serveur, et rien de ce qui suivrait n'aurait le sens
/// qu'on lui prêterait.
#[test]
fn un_serveur_ne_recoit_pas_de_handshake_done() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("handshake-done");
    let mut trames = [0_u8; 8];
    let ecrits = Frame::HandshakeDone.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    let faute = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§19.20 la refuse");
    assert_eq!(
        faute.close_code(),
        TransportError::ProtocolViolation.value()
    );
}

/// **UN FLUX ACQUITTÉ SE TERMINE, ET REND SA PLACE** (§3.1).
///
/// C'est l'acquittement du `FIN` qui fait passer le côté émission à
/// `Data Recvd`. Sans lui, un flux resterait vivant pour toujours et sa place ne
/// reviendrait jamais à la table.
#[test]
fn un_flux_acquitte_se_termine_et_rend_sa_place() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("acquitte");
    let sien = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("de la place");
    serveur.write(sien, b"bonjour").expect("il écrit");
    serveur.finish(sien).expect("et termine");

    // Le paquet part, le client l'entend, puis l'acquitte.
    for _ in 0..6 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
        horloge = horloge.saturating_add(1_000);
        let mut du_client = client.parler();
        if !du_client.is_empty() {
            serveur
                .on_datagram(&mut du_client, horloge)
                .expect("son acquittement");
        }
    }
    assert_eq!(client.recu, b"bonjour");
    assert!(
        client.fin_recue,
        "§19.8 : le `FIN` chevauchait les derniers octets"
    );
    assert!(
        serveur.streams().expect("établie").slot(sien).is_none(),
        "TOUT EST ACQUITTÉ : la place est revenue à la table"
    );
}

/// **CE QUI S'EST PERDU REPART** (§13.3).
///
/// Le premier paquet n'arrive jamais. C'est la détection de perte de §6.1.1 qui
/// recule le curseur d'émission, et les paquets suivants redisent ce qui
/// manquait. Sans cela, le flux se figerait sur un trou que personne ne
/// comblerait — et rien ne le dirait.
///
/// # IL FAUT PLUSIEURS PAQUETS, ET C'EST TOUT LE MONTAGE
///
/// §6.1.1 déclare perdu ce qu'un acquittement distance de trois paquets. Avec un
/// seul paquet en vol, rien ne le distance jamais : l'essai passerait sans avoir
/// rien éprouvé. On écrit donc de quoi en remplir plusieurs.
#[test]
fn ce_qui_s_est_perdu_repart() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("perte-de-flux");
    let sien = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("de la place");
    let dire = std::vec![0x7a_u8; 5_000];
    let mut ecrits = 0_usize;
    while ecrits < dire.len() {
        let pris = serveur
            .write(sien, dire.get(ecrits..).expect("le reste"))
            .expect("il écrit");
        if pris == 0 {
            break;
        }
        ecrits = ecrits.saturating_add(pris);
    }
    assert_eq!(ecrits, dire.len());
    serveur.finish(sien).expect("et termine");

    let mut jete = false;
    for _ in 0..40 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit > 0 {
            // **LE PREMIER SE PERD, ET LUI SEUL.**
            match jete {
                false => jete = true,
                true => client.ecouter(place.get(..ecrit).expect("écrit")),
            }
        }
        horloge = horloge.saturating_add(20_000);
        let mut du_client = client.parler();
        if !du_client.is_empty() {
            serveur
                .on_datagram(&mut du_client, horloge)
                .expect("ses acquittements");
        }
    }
    assert!(jete, "un paquet a bien été perdu");
    assert_eq!(
        client.recu, dire,
        "LES OCTETS PERDUS SONT REPARTIS, et le flux ne s'est pas figé"
    );
    assert!(client.fin_recue, "§19.8 : le `FIN` aussi");
}

/// **ON NE TERMINE UN FLUX QU'UNE FOIS** (§3.1).
///
/// Un second `FIN` sur un flux déjà terminé n'a rien à dire, et l'écrire ferait
/// se contredire la taille finale (§4.5).
#[test]
fn on_ne_termine_un_flux_qu_une_fois() {
    let (_atelier, mut serveur, _client, horloge) = etabli("deux-fins");
    let sien = serveur
        .open_stream(ams_proto_quic::Directional::Unidirectional)
        .expect("de la place");
    // **DES OCTETS, ET NON UN `FIN` SEUL** : un flux qui ne dit rien passe
    // aussitôt à `Data Recvd` — il n'y a rien à acquitter —, et sa place
    // reviendrait à la table avant qu'on ait pu redire quoi que ce soit.
    serveur.write(sien, b"quelque chose").expect("il écrit");
    serveur.finish(sien).expect("une fois");
    let mut place = std::vec![0_u8; 1_500];
    let _ = serveur.poll_transmit(&mut place, horloge);

    // **LE FLUX EST EN `Data Sent`, ET IL LE DIT.** Se taire laisserait
    // l'application croire qu'un second `FIN` partira — et §4.5 ferait alors se
    // contredire la taille finale.
    assert!(
        serveur.finish(sien).is_err(),
        "§3.1 : on ne termine un flux qu'une fois"
    );
    assert!(
        serveur.write(sien, b"encore").is_err(),
        "et l'on n'y écrit plus rien"
    );
    let mut encore = std::vec![0_u8; 1_500];
    let _ = serveur.poll_transmit(&mut encore, horloge);
    assert!(!serveur.is_closed(), "et cela ne condamne pas la connexion");
    assert!(
        serveur.streams().expect("établie").slot(sien).is_some(),
        "le flux attend toujours son acquittement"
    );
}

/// **UNE TRAME DE FLUX FAUTIVE FERME LA CONNEXION**, chacune avec son code.
///
/// §12.4 fait des fautes de flux des erreurs de connexion, et non des paquets à
/// jeter : le pair a déjà agi sur ce qu'il croyait vrai, et continuer le
/// laisserait s'enfoncer.
#[test]
fn une_trame_de_flux_fautive_ferme_la_connexion() {
    // §4.1 : au-delà de ce qu'on a annoncé pour ce flux.
    let cas: [(Frame<'_>, TransportError); 4] = [
        (
            Frame::Stream {
                stream: 0,
                offset: crate::connection::FLUX_OCTETS,
                data: b"x",
                fin: false,
            },
            TransportError::FlowControlError,
        ),
        // §4.6 : au-delà du plafond de flux qu'on a annoncé.
        (
            Frame::Stream {
                stream: 400,
                offset: 0,
                data: b"x",
                fin: false,
            },
            TransportError::StreamLimitError,
        ),
        // §19.5 : arrêter ce que nous n'écrivons pas.
        (
            Frame::StopSending {
                stream: 2,
                code: 0x10,
            },
            TransportError::StreamStateError,
        ),
        // §19.10 : ouvrir du crédit là où nous n'écrivons pas.
        (
            Frame::MaxStreamData {
                stream: 2,
                maximum: 10,
            },
            TransportError::StreamStateError,
        ),
    ];

    for (numero, (trame, attendu)) in cas.into_iter().enumerate() {
        let (_atelier, mut serveur, mut client, horloge) =
            etabli(&std::format!("fautive-{numero}"));
        let mut trames = std::vec![0_u8; 64];
        let ecrits = trame.write(&mut trames).expect("écrivable");
        let mut datagramme =
            un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
        let faute = serveur
            .on_datagram(&mut datagramme, horloge)
            .expect_err("cette trame est une faute");
        assert_eq!(faute.close_code(), attendu.value(), "cas {numero}");
    }
}

/// **UN `RESET_STREAM` QUI SE CONTREDIT FERME LA CONNEXION** (§4.5).
///
/// « Once a final size for a stream is known, it cannot change. » Une taille
/// finale qui change veut dire que l'un des deux messages mentait — et
/// l'application a peut-être déjà livré ce qu'elle a lu.
#[test]
fn un_reset_stream_qui_se_contredit_ferme_la_connexion() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("finale-contredite");
    let mut trames = std::vec![0_u8; 64];
    let mut pose = 0_usize;
    for trame in [
        Frame::Stream {
            stream: 2,
            offset: 0,
            data: b"abcde",
            fin: true,
        },
        Frame::ResetStream {
            stream: 2,
            code: 0x10,
            final_size: 9,
        },
    ] {
        let place = trames.get_mut(pose..).expect("de la place");
        pose = pose.saturating_add(trame.write(place).expect("écrivable"));
    }
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..pose).expect("posées"));
    let faute = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§4.5 la refuse");
    assert_eq!(faute.close_code(), TransportError::FinalSizeError.value());
}

/// **UN PAQUET QUI NE S'AUTHENTIFIE PAS SE JETTE** (§5.3 de RFC 9001).
///
/// « An endpoint MUST discard packets that cannot be authenticated. » Ce n'est
/// pas une indulgence : c'est ce qui empêche un tiers de fermer une connexion
/// qui ne lui appartient pas — il lui suffirait sinon d'envoyer n'importe quoi à
/// la bonne adresse.
#[test]
fn un_paquet_qui_ne_s_authentifie_pas_se_jette() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("faux-paquet");
    let mut datagramme = un_paquet_du_client(&mut client, &[0x01]);
    // Le dernier octet est dans l'étiquette d'authentification.
    let dernier = datagramme.len().saturating_sub(1);
    datagramme[dernier] ^= 0xff;
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("il se jette, il ne condamne pas");
    assert!(!serveur.is_closed(), "et surtout, il ne ferme rien");
}

/// **L'APPLICATION VOIT CE QUI EST PRÊT, ET CE QUE LE PAIR A CONCLU.**
///
/// Ce sont les trois choses dont une couture applicative a besoin : quels flux
/// vivent, combien d'octets sont prêts sur chacun, et si le pair a terminé ou
/// annulé. Sans la troisième, une application servirait une requête tronquée dès
/// qu'un datagramme arriverait en deux morceaux.
#[test]
fn l_application_voit_ce_qui_est_pret() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("visible");
    let zero = ams_proto_quic::StreamId::new(0).expect("un numéro");

    // Avant toute trame, rien ne vit et rien n'est prêt.
    assert_eq!(serveur.streams_alive().count(), 0);
    assert_eq!(serveur.readable(zero), 0);
    assert_eq!(serveur.recv_state(zero), None);

    // Un morceau en avance : il est arrivé, il n'est pas prêt (§2.2).
    let mut trames = std::vec![0_u8; 64];
    let ecrits = (Frame::Stream {
        stream: 0,
        offset: 3,
        data: b"def",
        fin: true,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("le désordre s'accepte");
    assert_eq!(serveur.streams_alive().collect::<Vec<_>>(), std::vec![zero]);
    assert_eq!(serveur.readable(zero), 0, "le trou n'est pas comblé");
    assert_eq!(
        serveur.recv_state(zero),
        Some(ams_quic::RecvState::SizeKnown),
        "§3.2 : le `FIN` est là, les octets non"
    );

    // Le début arrive : tout devient prêt d'un coup.
    let ecrits = (Frame::Stream {
        stream: 0,
        offset: 0,
        data: b"abc",
        fin: false,
    })
    .write(&mut trames)
    .expect("écrivable");
    let mut suite = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
    serveur
        .on_datagram(&mut suite, horloge)
        .expect("le début s'accepte");
    assert_eq!(serveur.readable(zero), 6);
    assert_eq!(
        serveur.recv_state(zero),
        Some(ams_quic::RecvState::DataRecvd),
        "**C'EST LÀ QU'UNE REQUÊTE EST COMPLÈTE**, et pas avant"
    );

    let mut vers = [0_u8; 16];
    assert_eq!(serveur.read(zero, &mut vers), 6);
    assert_eq!(vers.get(..6), Some(&b"abcdef"[..]));
    assert_eq!(serveur.readable(zero), 0);
    assert_eq!(
        serveur.recv_state(zero),
        Some(ams_quic::RecvState::DataRead)
    );
}

/// Un serveur qui a accepté, mais dont la poignée de main n'a pas abouti.
fn accepte(nom: &str) -> (Atelier, Connection, u64) {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    (atelier, serveur, horloge)
}

/// **AVANT LA POIGNÉE DE MAIN, IL N'Y A PAS DE FLUX À ANNULER** (§7.4).
///
/// Les limites du pair ne sont pas authentifiées tant qu'elle n'a pas abouti :
/// il n'y a donc aucune table de flux, et rien à annuler dedans.
#[test]
fn une_annulation_avant_la_poignee_de_main_se_refuse() {
    let (_atelier, mut serveur, _horloge) = accepte("annulation-trop-tot");
    let issue = serveur
        .reset(StreamId::new(3).expect("un numéro qui tient"), 0x0100)
        .expect_err("il n'y a pas encore de flux");
    assert_eq!(issue.reason(), Reason::PasEncoreDeFlux);
}

/// **UN FLUX QU'ON N'A PAS N'A RIEN À ANNULER** (§3.1).
#[test]
fn une_annulation_d_un_flux_inconnu_se_refuse() {
    let (_atelier, mut serveur, _client, _horloge) = etabli("annulation-inconnue");
    serveur
        .reset(StreamId::new(3).expect("un numéro qui tient"), 0x0100)
        .expect_err("ce flux n'existe pas");
}

/// **UNE ANNULATION PART AU PAIR, ET CE QUI RESTAIT À DIRE NE PART PAS** (§3.3).
///
/// `RESET_STREAM` et `FIN` s'excluent : après l'annulation, plus un octet ne
/// quitte ce flux. Les garder pour un paquet qui ne viendra jamais retiendrait de
/// la mémoire pour rien — et le pair, lui, attendrait des octets qu'on ne lui
/// doit plus.
#[test]
fn une_annulation_part_et_ce_qui_restait_a_dire_ne_part_pas() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("annulation-part");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("le crédit du client le permet");
    serveur.write(flux, b"ce qu'on ne dira pas").expect("écrit");
    serveur.reset(flux, 0x010b).expect("on l'annule");

    conduire(&mut serveur, &mut client, &mut horloge);
    assert_eq!(
        client.annulations_recues,
        std::vec![(flux.value(), 0x010b, 0)],
        "§19.4 : le flux, le code, et une taille finale de zéro — rien n'était parti"
    );
    assert!(
        client.recu.is_empty(),
        "§3.3 : et pas un octet du flux annulé"
    );
}

/// **UNE ANNULATION ACQUITTÉE REND SA PLACE** (§3.1).
///
/// C'est l'acquittement, et lui seul, qui fait passer le flux à `Reset Recvd`.
/// Sans cela il resterait à retransmettre pour toujours, et sa place — une sur
/// trente-deux — ne reviendrait jamais à la table.
#[test]
fn une_annulation_acquittee_rend_sa_place() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("annulation-acquittee");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("le crédit du client le permet");
    serveur.reset(flux, 0x010b).expect("on l'annule");
    conduire(&mut serveur, &mut client, &mut horloge);

    assert!(
        serveur.annulations.iter().all(Option::is_none),
        "acquittée, elle n'est plus en attente"
    );
    assert!(
        !serveur.streams_alive().any(|vivant| vivant == flux),
        "et le flux a rendu sa place"
    );
}

/// **UNE ANNULATION PERDUE SE REDIT, À L'IDENTIQUE** (§13.3 de RFC 9000).
///
/// Contrairement aux octets d'un flux, qu'on retransmet en reculant un curseur,
/// celle-ci porte une taille finale qui ne changera plus. **Ne pas la redire
/// laisserait le pair tenir pour ouvert un flux que nous croirions clos**, et il
/// attendrait des octets jusqu'à son délai d'inactivité.
///
/// # POURQUOI L'ESSAI DOIT FAIRE ACQUITTER UN PAQUET PLUS RÉCENT
///
/// §6.1 de RFC 9002 ne déclare rien perdu dans l'absolu : un paquet est perdu
/// *par rapport au plus grand acquitté*. Sans acquittement plus récent, il n'y a
/// pas de perte à détecter — seulement un sondage qui finira par en provoquer un.
#[test]
fn une_annulation_perdue_se_redit() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("annulation-perdue");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("le crédit du client le permet");
    serveur.reset(flux, 0x010b).expect("on l'annule");

    let mut place = std::vec![0_u8; 1_500];
    let mut vider = |serveur: &mut Connection, paquets: &mut Vec<Vec<u8>>| {
        while let Ok(ecrit) = serveur.poll_transmit(&mut place, horloge) {
            if ecrit == 0 {
                break;
            }
            paquets.push(
                place
                    .get(..ecrit)
                    .expect("ce qui vient d'être écrit")
                    .to_vec(),
            );
        }
    };

    // Le paquet qui porte l'annulation part, et n'arrive jamais.
    let mut paquets = Vec::new();
    vider(&mut serveur, &mut paquets);
    assert!(!paquets.is_empty(), "l'annulation est partie");
    assert!(
        client.annulations_recues.is_empty(),
        "et le client ne l'a pas eue"
    );

    // Trois paquets plus loin, le pair n'acquitte que le dernier : §6.1.1 déclare
    // alors perdu tout ce qui le précède de trois rangs.
    let autre = serveur
        .open_stream(Directional::Unidirectional)
        .expect("il reste du crédit");
    for _ in 0..3 {
        serveur.write(autre, b"x").expect("écrit");
        vider(&mut serveur, &mut paquets);
    }
    let dernier = paquets.last().expect("il y en a").clone();
    client.ecouter(&dernier);
    let mut acquittement = client.parler();
    serveur
        .on_datagram(&mut acquittement, horloge)
        .expect("un ACK sain");

    // Et l'annulation repart, identique à elle-même.
    let mut apres = Vec::new();
    vider(&mut serveur, &mut apres);
    for paquet in &apres {
        client.ecouter(paquet);
    }
    assert_eq!(
        client.annulations_recues,
        std::vec![(flux.value(), 0x010b, 0)],
        "§13.3 : la même, à l'identique"
    );
}

/// **UNE ANNULATION QUI NE TIENT PAS DANS LE PAQUET ATTEND LE SUIVANT.**
///
/// Elle reste marquée comme non émise, donc rien n'est perdu — c'est le seul
/// comportement qui ne demande ni de tronquer une trame, ni de la jeter.
#[test]
fn une_annulation_sans_place_attend_le_paquet_suivant() {
    let (_atelier, mut serveur, _client, _horloge) = etabli("annulation-sans-place");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("le crédit du client le permet");
    serveur.reset(flux, 0x010b).expect("on l'annule");

    let mut trames = [0_u8; 64];
    // Deux octets ne suffisent pas à un numéro de flux, un code et une taille.
    assert!(
        serveur.poser_une_annulation(&mut trames, 0, 2).is_none(),
        "pas de place, pas de trame"
    );
    assert!(
        serveur.poser_une_annulation(&mut trames, 0, 64).is_some(),
        "et elle repart dès qu'il y a la place"
    );
    // **UNE FOIS ÉMISE, ELLE NE SE REDIT PAS** tant qu'elle n'est ni acquittée
    // ni perdue : la redire à chaque paquet coûterait sans rien apprendre.
    assert!(
        serveur.poser_une_annulation(&mut trames, 0, 64).is_none(),
        "elle attend son sort"
    );
}

/// **LA PREMIÈRE ANNULATION EST CELLE QUI COMPTE.**
///
/// La redire remettrait la trame en attente d'émission alors qu'elle est
/// peut-être déjà partie, et le pair recevrait deux fois la même chose sans rien
/// apprendre.
#[test]
fn une_annulation_redite_ne_repart_pas() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("annulation-redite");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("le crédit du client le permet");
    serveur.reset(flux, 0x010b).expect("on l'annule");
    serveur
        .reset(flux, 0x0102)
        .expect("§3.1 : redire une annulation n'est pas une faute");

    conduire(&mut serveur, &mut client, &mut horloge);
    assert_eq!(
        client.annulations_recues,
        std::vec![(flux.value(), 0x010b, 0)],
        "une seule, et c'est le code du premier refus"
    );
}

/// Le serveur a dit tout son vol, le client en a tiré ses clés `1-RTT` — et son
/// `Finished` n'est PAS encore arrivé.
///
/// C'est la fenêtre exacte du défaut : les clés de lecture `1-RTT` sont
/// installées, donc un paquet applicatif se déchiffre, mais les paramètres du
/// pair ne sont pas authentifiés et la collection de flux n'existe pas.
fn avant_le_finished(nom: &str) -> (Atelier, Connection, Client, u64) {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let mut bonjour = client.parler();
    let arrivee = premier(&bonjour);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur.on_datagram(&mut bonjour, horloge).expect("accepté");
    // Le vol du serveur part au client, qui en tire ses clés `1-RTT`. **On ne
    // lui redonne pas son `Finished`** : c'est ce silence qui fait la fenêtre.
    loop {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur.poll_transmit(&mut place, horloge).expect("avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
    }
    (atelier, serveur, client, horloge)
}

/// Une trame `STREAM` de cinq octets sur le flux zéro, et un `PING`.
fn une_requete(trames: &mut [u8]) -> usize {
    let mut pose = 0_usize;
    for trame in [
        Frame::Stream {
            stream: 0,
            offset: 0,
            data: b"salut",
            fin: false,
        },
        // **LE `PING` EST LE TÉMOIN** : §19.2 en fait une trame qui SOLLICITE un
        // acquittement. Si le paquet est traité, le serveur en doit un ; s'il est
        // jeté, il ne doit rien. C'est ce qui rend le silence observable.
        Frame::Ping,
    ] {
        let place = trames.get_mut(pose..).expect("de la place");
        pose = pose.saturating_add(trame.write(place).expect("écrivable"));
    }
    pose
}

/// **LE DÉFAUT LUI-MÊME** : une requête qui suit le `Finished` sans que le
/// serveur ait émis entre les deux.
///
/// Les flux ne se bâtissaient que dans `poll_transmit`. Un pair qui coalesce son
/// `Finished` et sa première requête — c'est-à-dire TOUT client réel, `curl`
/// compris — atteignait donc `sur_un_flux` avec une collection absente, et
/// faisait PANIQUER le fil de travail. Un pair non authentifié éteignait ainsi
/// l'écoute HTTP/3 au premier échange.
#[test]
fn une_requete_qui_suit_le_finished_est_servie() {
    let (_atelier, mut serveur, mut client, horloge) = avant_le_finished("apres-finished");
    let mut trames = [0_u8; 64];
    let ecrits = une_requete(&mut trames);

    // Le `Finished`, puis la requête — et RIEN entre les deux.
    let mut fini = client.parler();
    assert!(!fini.is_empty(), "le client doit son `Finished`");
    serveur
        .on_datagram(&mut fini, horloge)
        .expect("le `Finished` se lit");
    let mut requete = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrites"));
    serveur.on_datagram(&mut requete, horloge).expect("servie");

    assert!(!serveur.is_closed(), "rien n'a fermé la connexion");
    let flux = StreamId::new(0).expect("un numéro de flux");
    assert_eq!(
        serveur.readable(flux),
        5,
        "la requête est lisible : les flux existaient quand elle est arrivée"
    );
}

/// **ET CELUI QUI DEVANCE VRAIMENT LA POIGNÉE SE JETTE, SANS S'ACQUITTER.**
///
/// Le réseau réordonne : un paquet `1-RTT` peut précéder le `Finished`. §5.7 de
/// RFC 9001 interdit alors de le TRAITER — les paramètres du pair ne sont pas
/// authentifiés —, et l'acquitter reviendrait à dire « reçu » de ce qu'on jette.
/// Le pair le réémettra.
#[test]
fn un_paquet_1_rtt_qui_devance_le_finished_se_jette() {
    let (_atelier, mut serveur, mut client, horloge) = avant_le_finished("avant-finished");
    let mut trames = [0_u8; 64];
    let ecrits = une_requete(&mut trames);

    let mut requete = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrites"));
    serveur
        .on_datagram(&mut requete, horloge)
        .expect("jeté, et non fatal");

    assert!(!serveur.is_closed(), "le jeter ne condamne pas le pair");
    let mut place = std::vec![0_u8; 1_500];
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "le `PING` n'a pas été acquitté : le paquet n'a pas été traité"
    );
}

/// **UN PAQUET D'UN ESPACE DONT ON N'A PAS LES CLÉS SE JETTE, SANS UN MOT.**
///
/// §5.7 de RFC 9001 permet de RETENIR de tels paquets. Retenir est de la mémoire
/// offerte à qui en demande, et le pair réémettra : on s'arrête là.
///
/// Le paquet est ici de forme courte — donc de l'espace applicatif —, présenté à
/// une connexion qui vient d'accepter le premier datagramme et n'a que ses clés
/// `Initial`. Rien ne se déchiffre, rien ne se ferme, rien ne s'acquitte.
#[test]
fn un_paquet_sans_clefs_pour_son_espace_se_jette() {
    let atelier = atelier("sans-clefs");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let bonjour = client.parler();
    let arrivee = premier(&bonjour);
    // **ON N'AVANCE PAS LA POIGNÉE** : le serveur n'a que ses clés `Initial`.
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");

    // §17.3 : forme courte, bit fixe posé, puis l'identifiant qu'on s'est donné.
    let mut court = std::vec::Vec::new();
    court.push(0x40_u8);
    court.extend_from_slice(&LOCAL);
    court.extend_from_slice(&[0_u8; 32]);
    serveur
        .on_datagram(&mut court, horloge)
        .expect("jeté, et non fatal");

    assert!(!serveur.is_closed(), "le jeter ne condamne pas le pair");
    let mut place = std::vec![0_u8; 1_500];
    assert_eq!(
        serveur.poll_transmit(&mut place, horloge).expect("avance"),
        0,
        "rien à dire : le paquet n'a même pas été ouvert"
    );
}

/// **UNE TRAME POUR UN FLUX OUBLIÉ NE FERME PAS LA CONNEXION** (§3.3).
///
/// Un flux fini puis récolté n'a plus de place dans la table, et son rang reste
/// sous le plafond — que la récolte a justement relevé. Le pair peut donc parler
/// d'un flux que nous avons oublié, sans faute de sa part : la seule conduite
/// juste est de JETER la trame.
///
/// Le code faisait pire que la condamner : il PANIQUAIT, faute de place libre.
#[test]
fn une_trame_pour_un_flux_oublie_ne_condamne_pas() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("flux-oublie");

    /// Le `k`-ième flux unidirectionnel d'un client : §2.1 les numérote `4k + 2`.
    fn uni(k: u64) -> u64 {
        k.saturating_mul(4).saturating_add(2)
    }

    let donner = |serveur: &mut Connection, client: &mut Client, numero: u64, horloge: u64| {
        let mut trames = [0_u8; 64];
        let ecrits = Frame::Stream {
            stream: numero,
            offset: 0,
            data: b"bonjour",
            fin: true,
        }
        .write(&mut trames)
        .expect("écrivable");
        let mut datagramme = un_paquet_du_client(client, trames.get(..ecrits).expect("écrites"));
        serveur.on_datagram(&mut datagramme, horloge)
    };

    // ── Huit flux, lus jusqu'au bout, puis récoltés ─────────────────────────
    for k in 0..8_u64 {
        donner(&mut serveur, &mut client, uni(k), horloge).expect("accueilli");
        let id = StreamId::new(uni(k)).expect("un numéro");
        let mut lu = [0_u8; 32];
        while serveur.read(id, &mut lu) > 0 {}
    }
    // La récolte a lieu à l'émission, et c'est elle qui relève le plafond.
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("avance") > 0 {
        horloge = horloge.saturating_add(1_000);
    }

    // ── Huit de plus, qui reprennent toutes les places ──────────────────────
    let mut remplies = 0_usize;
    for k in 8..16_u64 {
        if donner(&mut serveur, &mut client, uni(k), horloge).is_ok() {
            remplies = remplies.saturating_add(1);
        }
    }
    assert!(
        remplies > 0,
        "le plafond relevé a laissé passer des flux neufs"
    );

    // ── Et une trame pour le tout premier, oublié depuis longtemps ──────────
    donner(&mut serveur, &mut client, uni(0), horloge).expect("jetée, et non fatale");

    assert!(
        !serveur.is_closed(),
        "une trame retardataire ne ferme pas la connexion"
    );

    // ── Et la même règle pour une trame qui n'en porte pas les octets ───────
    //
    // `MAX_STREAM_DATA` parle d'un flux sans rien y écrire : elle passe par un
    // autre chemin, et un flux oublié doit s'y taire de la même façon.
    let mut trames = [0_u8; 32];
    let ecrits = Frame::MaxStreamData {
        stream: uni(1),
        maximum: 100_000,
    }
    .write(&mut trames)
    .expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrites"));
    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("jetée, et non fatale");

    assert!(
        !serveur.is_closed(),
        "un flux oublié se tait, quelle que soit la trame"
    );
}

// ── LES DEUX MOITIÉS, FACE À FACE ───────────────────────────────────────────

/// Passe les datagrammes d'un côté à l'autre jusqu'à ce que plus rien n'avance.
///
/// # CE QU'IL N'Y A PAS ICI, ET C'EST TOUT L'INTÉRÊT
///
/// **Aucun harnais.** Les essais précédents montaient un client à la main —
/// `rustls` pour la moitié TLS, des datagrammes composés octet par octet pour la
/// moitié QUIC. Il disait donc ce que NOUS croyons qu'un client dit.
///
/// Ici, les deux bouts sont des [`Connection`] de cette crate. Ce qui est éprouvé
/// est que la moitié cliente et la moitié serveur s'accordent — et une faute de
/// l'une ne peut plus être masquée par une complaisance de l'autre.
fn conduire_les_deux(client: &mut Connection, serveur: &mut Connection, horloge: &mut u64) {
    let mut place = vec![0_u8; 1500];
    for _ in 0..32_u32 {
        let mut a_dit = false;

        loop {
            let ecrit = client
                .poll_transmit(&mut place, *horloge)
                .expect("le client émet");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            let mut datagramme = place[..ecrit].to_vec();
            serveur
                .on_datagram(&mut datagramme, *horloge)
                .expect("le serveur accepte ce que le client dit");
        }

        loop {
            let ecrit = serveur
                .poll_transmit(&mut place, *horloge)
                .expect("le serveur émet");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            let mut datagramme = place[..ecrit].to_vec();
            client
                .on_datagram(&mut datagramme, *horloge)
                .expect("le client accepte ce que le serveur dit");
        }

        *horloge = horloge.saturating_add(1_000);
        if !a_dit {
            return;
        }
    }
    panic!("la poignée de main tourne en rond");
}

/// Monte les deux bouts, et mène la poignée de main jusqu'au bout.
fn face_a_face(atelier: &std::path::Path) -> (Connection, Connection, u64) {
    let (autorite, cert, cle) = materiel(atelier).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        horloge,
    )
    .expect("le client se monte");

    // **LE PREMIER DATAGRAMME DU CLIENT PORTE LE `ClientHello`**, et c'est lui
    // qui donne au serveur de quoi s'accepter.
    let mut place = vec![0_u8; 1500];
    let ecrit = client
        .poll_transmit(&mut place, horloge)
        .expect("le client parle le premier");
    assert!(
        ecrit >= 1200,
        "§14.1 : un `Initial` fait 1200 octets au moins"
    );
    let premier = place[..ecrit].to_vec();

    let arrivee = ams_quic::Incoming::read(&premier, 0).expect("un premier paquet lisible");
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        arrivee.source(),
        INACTIVITE_US,
        horloge,
    )
    .expect("le serveur accepte");
    serveur
        .on_datagram(&mut premier.clone(), horloge)
        .expect("le serveur lit le ClientHello");

    conduire_les_deux(&mut client, &mut serveur, &mut horloge);
    (client, serveur, horloge)
}

#[test]
fn une_poignee_de_main_va_jusqu_au_bout_entre_nos_deux_moities() {
    let atelier = atelier("face-a-face");
    let (client, serveur, _) = face_a_face(&atelier.0);

    assert!(serveur.is_established(), "le serveur doit avoir fini");
    assert!(client.is_established(), "et le client aussi");

    // §3.1 de RFC 9114 : le protocole applicatif se choisit par ALPN.
    assert_eq!(client.alpn(), Some(&b"h3"[..]));
    assert_eq!(serveur.alpn(), Some(&b"h3"[..]));

    // §8.2 : chacun a lu les paramètres de l'autre, et ils sont authentifiés.
    assert!(
        client.peer_parameters().is_some(),
        "le client a lu les siens"
    );
    assert!(serveur.peer_parameters().is_some(), "et le serveur aussi");
}

#[test]
fn les_deux_moities_exportent_la_meme_liaison_de_canal() {
    // **C'EST CE QUI FERME LE RELAIS**, et cela ne se vérifie qu'ici : deux
    // camps qui ont mené LA MÊME poignée de main dérivent la même valeur.
    let atelier = atelier("face-a-face-export");
    let (client, serveur, _) = face_a_face(&atelier.0);

    let du_client = client.export(b"liaison", None).expect("exportable");
    let du_serveur = serveur.export(b"liaison", None).expect("exportable");
    assert_eq!(du_client, du_serveur, "les deux camps doivent s'accorder");
}

#[test]
fn le_client_adopte_l_identifiant_que_le_serveur_a_choisi() {
    // §7.2 : le client remplace l'identifiant qu'il avait inventé par celui que
    // le serveur annonce dans son premier paquet. Sans cela, ses paquets
    // suivants seraient adressés à une destination que le serveur ne route pas.
    let atelier = atelier("face-a-face-cid");
    let (client, _serveur, _) = face_a_face(&atelier.0);

    assert_eq!(
        client.peer_id(),
        identifiant(&LOCAL),
        "le client doit s'adresser à l'identifiant du serveur, et non au sien"
    );
    assert_ne!(client.peer_id(), identifiant(&ORIGINE));
}

#[test]
fn un_flux_du_client_arrive_au_serveur() {
    // **LA POIGNÉE DE MAIN NE PROUVE PAS QUE LES FLUX MARCHENT.** §2.1 numérote
    // les flux selon qui les ouvre ; un `Initiator` inversé donnerait un flux
    // que le pair lirait comme le sien.
    let atelier = atelier("face-a-face-flux");
    let (mut client, mut serveur, mut horloge) = face_a_face(&atelier.0);

    let flux = client
        .open_stream(ams_proto_quic::Directional::Bidirectional)
        .expect("le client ouvre un flux bidirectionnel");
    client.write(flux, b"bonjour").expect("il écrit");
    client.finish(flux).expect("et il termine");

    conduire_les_deux(&mut client, &mut serveur, &mut horloge);

    let mut recu = [0_u8; 32];
    let lus = serveur.read(flux, &mut recu);
    assert_eq!(
        &recu[..lus],
        b"bonjour",
        "le serveur doit lire ce qu'on a écrit"
    );
}

#[test]
fn un_handshake_done_hors_du_un_rtt_n_est_pas_permis() {
    // §12.4 : chaque trame a ses niveaux, et `HANDSHAKE_DONE` n'en a qu'un.
    // **LE REFUS PAR NIVEAU EST LE MÊME DES DEUX CÔTÉS** — c'est le RÔLE qui
    // décide ensuite ce qu'on en fait, et `une_trame` s'en charge.
    for niveau in [Level::Initial, Level::Handshake] {
        assert!(
            !super::permise(&Frame::HandshakeDone, niveau),
            "{niveau:?} ne porte pas de HANDSHAKE_DONE"
        );
    }
    assert!(super::permise(&Frame::HandshakeDone, Level::OneRtt));
}

#[test]
fn un_client_sur_un_fournisseur_ordinaire_se_refuse_a_la_connexion() {
    // La faute remonte de `Poignee::client` jusqu'ici : une connexion qu'on ne
    // saurait pas chiffrer ne doit pas exister à moitié.
    let config = ClientConfig::builder_with_provider(Arc::new(air_tls::provider(
        &ams_tls_systeme::CRYPTOGRAPHIE,
    )))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();

    let issue = Connection::connect(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        1_000_000,
    )
    .expect_err("le fournisseur ordinaire ne sait pas chiffrer QUIC");
    assert_eq!(issue.reason(), crate::Reason::NoQuicSuite);
}

#[test]
fn un_original_destination_connection_id_qui_ne_correspond_pas_ferme_la_connexion() {
    // ── §7.3, ET C'EST LE CONTRÔLE QUI COMPTE ───────────────────────────────
    //
    // « The client MUST […] verify that the value of the
    // original_destination_connection_id transport parameter matches the
    // Destination Connection ID field of the first Initial packet it sent. »
    //
    // On fait croire au client qu'il avait choisi un AUTRE identifiant : c'est
    // exactement ce qu'un intermédiaire qui aurait réécrit le premier paquet
    // produirait, et le serveur ne peut pas le savoir.
    let atelier = atelier("face-a-face-odcid");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        horloge,
    )
    .expect("le client se monte");
    // **LE MENSONGE**, posé après la construction : les clés `Initial` restent
    // celles de l'identifiant réellement envoyé, donc la poignée de main se
    // déroule — et c'est bien §7.3 qui doit l'arrêter, et rien d'autre.
    client.origine_choisie = Some(identifiant(&LOCAL));

    let mut place = vec![0_u8; 1500];
    let ecrit = client
        .poll_transmit(&mut place, horloge)
        .expect("le client parle le premier");
    let premier = place[..ecrit].to_vec();
    let arrivee = ams_quic::Incoming::read(&premier, 0).expect("un premier paquet lisible");
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        arrivee.source(),
        INACTIVITE_US,
        horloge,
    )
    .expect("le serveur accepte");
    serveur
        .on_datagram(&mut premier.clone(), horloge)
        .expect("le serveur lit le ClientHello");

    // On mène la conversation jusqu'à ce que le client refuse.
    let mut refus = None;
    for _ in 0..32_u32 {
        let mut a_dit = false;
        loop {
            let ecrit = serveur
                .poll_transmit(&mut place, horloge)
                .expect("le serveur émet");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            let mut datagramme = place[..ecrit].to_vec();
            if let Err(faute) = client.on_datagram(&mut datagramme, horloge) {
                refus = Some(faute);
            }
        }
        if refus.is_some() {
            break;
        }
        loop {
            let ecrit = client
                .poll_transmit(&mut place, horloge)
                .expect("le client émet");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            let mut datagramme = place[..ecrit].to_vec();
            serveur
                .on_datagram(&mut datagramme, horloge)
                .expect("le serveur accepte");
        }
        horloge = horloge.saturating_add(1_000);
        if !a_dit {
            break;
        }
    }

    assert_eq!(
        refus.expect("le client doit refuser").reason(),
        crate::Reason::BadParameters,
        "§7.3 : l'identifiant annoncé ne correspond pas à celui qu'on a envoyé"
    );
}

// ── LE MAINTIEN, §10.1.2 DE RFC 9000 ───────────────────────────────────────

/// Quand une connexion parle, en `duree`, sans rien recevoir.
///
/// **RIEN N'EST DONNÉ AU PAIR**, et c'est le point : on veut savoir ce qu'une
/// connexion dit toute seule quand personne ne lui répond.
///
/// Rend les instants d'émission, parce que **c'est l'ÉCART qui compte** et non
/// le compte. Un mappage NAT ne se soucie pas du nombre de paquets : il meurt
/// quand un silence dépasse sa durée de vie, et un seul trou suffit.
fn quand_elle_parle_seule(
    connexion: &mut Connection,
    depart: u64,
    duree: u64,
    pas: u64,
) -> Vec<u64> {
    let mut place = vec![0_u8; 1_500];
    let mut instants = Vec::new();
    let mut horloge = depart;
    while horloge < depart.saturating_add(duree) {
        connexion.on_timeout(horloge);
        while let Ok(ecrit) = connexion.poll_transmit(&mut place, horloge) {
            if ecrit == 0 {
                break;
            }
            instants.push(horloge);
        }
        horloge = horloge.saturating_add(pas);
    }
    instants
}

/// Le plus long silence dans cette suite d'instants, bornes comprises.
fn plus_long_silence(instants: &[u64], depart: u64, fin: u64) -> u64 {
    let mut pire = 0_u64;
    let mut precedent = depart;
    for instant in instants {
        pire = pire.max(instant.saturating_sub(precedent));
        precedent = *instant;
    }
    pire.max(fin.saturating_sub(precedent))
}

#[test]
fn sans_maintien_une_connexion_inactive_ne_dit_plus_rien() {
    // **C'EST LA PRÉMISSE DE TOUT LE RESTE.** Si une connexion parlait d'elle-même
    // sans qu'on le lui demande, l'essai suivant ne prouverait rien.
    //
    // Ce que cette connexion émet encore, ce sont les SONDAGES de §6.2 — elle
    // n'a rien entendu, elle vérifie que le pair est là — et leur délai double à
    // chaque essai. En trente secondes, cela fait une poignée de datagrammes, et
    // surtout : **ils s'espacent**, alors qu'un mappage veut une cadence fixe.
    let atelier = atelier("sans-maintien");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    assert_eq!(client.keepalive(), 0, "aucun maintien par défaut");

    let fin = horloge.saturating_add(30_000_000);
    let instants = quand_elle_parle_seule(&mut client, horloge, 30_000_000, 100_000);
    let silence = plus_long_silence(&instants, horloge, fin);
    // **LE SILENCE FINIT PAR DÉPASSER DIX SECONDES**, et c'est exactement ce qui
    // tue un mappage : ce qui part encore sont des sondages de §6.2, dont le
    // délai DOUBLE à chaque essai sans réponse.
    assert!(
        silence > 10_000_000,
        "sans maintien, le silence doit finir par s'allonger : {silence} µs au pire"
    );
}

#[test]
fn avec_un_maintien_elle_parle_a_cadence_fixe() {
    // §10.1.2 : « An endpoint MAY send a PING frame to keep a connection
    // alive ». C'est ce qui tient un mappage NAT ouvert, et c'est une décision
    // UNILATÉRALE — rien ne circule sur le fil pour l'annoncer.
    let atelier = atelier("maintien");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);

    // Une seconde de cadence, dix secondes d'observation : on en attend dix.
    client.set_keepalive(1_000_000, horloge);
    assert_eq!(client.keepalive(), 1_000_000);

    let fin = horloge.saturating_add(10_000_000);
    let instants = quand_elle_parle_seule(&mut client, horloge, 10_000_000, 100_000);
    let silence = plus_long_silence(&instants, horloge, fin);
    // **AUCUN SILENCE PLUS LONG QUE LA CADENCE**, à un pas d'échantillonnage
    // près. C'est la promesse du maintien, et la seule qui serve : compter les
    // datagrammes ne dirait rien, puisqu'un sondage qui vient de partir dispense
    // du maintien suivant — le chemin est déjà rouvert.
    assert!(
        silence <= 1_100_000,
        "à une seconde de cadence, aucun silence ne doit dépasser une seconde : \
         {silence} µs au pire"
    );
    assert!(!instants.is_empty(), "et il doit bien parler");
}

#[test]
fn le_maintien_repousse_l_echeance_et_l_arret_la_ramene() {
    // **C'EST CE QUI REND LE MAINTIEN VISIBLE À LA BOUCLE APPELANTE.** Une
    // échéance qui ne tiendrait pas compte du maintien ferait dormir l'appelant
    // par-dessus l'heure de celui-ci : le `PING` ne partirait qu'au réveil
    // suivant, c'est-à-dire trop tard pour un mappage.
    let atelier = atelier("echeance");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);

    // **CE QU'ON ÉPROUVE EST UN PLAFOND, ET NON UNE ÉGALITÉ.** L'échéance d'une
    // connexion est le plus PROCHE de plusieurs délais — perte, sondage,
    // acquittement, inactivité — et le maintien n'est que l'un d'eux. Comparer
    // deux échéances avant et après ne prouverait rien : une autre peut être
    // plus proche, et l'était.
    //
    // Ce dont l'appelant a besoin est ceci : **il ne dormira jamais au-delà de
    // la cadence**. Sans quoi le `PING` partirait au réveil suivant, c'est-à-dire
    // trop tard.
    let cadence = 1_000_000_u64;
    client.set_keepalive(cadence, horloge);
    let tard = horloge.saturating_add(10_000_000);
    let avec = client.deadline(tard).expect("une échéance de maintien");
    assert!(
        avec <= tard.saturating_add(cadence),
        "l'appelant dormirait au-delà de la cadence : {avec} contre {}",
        tard.saturating_add(cadence)
    );

    // **ET L'ÉCHÉANCE NE FERME PAS.** C'est la distinction que la première
    // version de ce mécanisme avait ratée : `deadline` sert à deux choses — dire
    // à l'appelant quand le réveiller, et dire à la machine quand renoncer. Y
    // avoir plié le maintien fermait la connexion à chaque cadence.
    assert!(
        !client.on_timeout(tard),
        "une échéance de maintien ne doit pas éteindre la connexion"
    );
    assert!(!client.is_closed(), "et elle doit être encore là après");
}

#[test]
fn un_maintien_qui_arrive_au_pair_fait_repartir_son_inactivite() {
    // **C'EST TOUT L'OBJET, ET C'EST CE QUE LES AUTRES ESSAIS NE MONTRENT PAS** :
    // les précédents comptent des datagrammes, celui-ci vérifie qu'ils SERVENT à
    // quelque chose — que la connexion d'en face, qui serait morte, vit encore.
    let atelier = atelier("maintien-utile");
    let (mut client, mut serveur, horloge) = face_a_face(&atelier.0);

    let inactivite = serveur.deadline(horloge).expect("une échéance");
    // Bien au-delà de ce que le serveur tolère sans rien entendre.
    let tard = inactivite.saturating_add(5_000_000);

    client.set_keepalive(1_000_000, horloge);
    let mut place = vec![0_u8; 1_500];
    let mut instant = horloge;
    while instant < tard {
        client.on_timeout(instant);
        while let Ok(ecrit) = client.poll_transmit(&mut place, instant) {
            if ecrit == 0 {
                break;
            }
            let mut datagramme = place[..ecrit].to_vec();
            let _ = serveur.on_datagram(&mut datagramme, instant);
        }
        // Le serveur répond ce qu'il a à répondre — des acquittements.
        while let Ok(ecrit) = serveur.poll_transmit(&mut place, instant) {
            if ecrit == 0 {
                break;
            }
            let mut datagramme = place[..ecrit].to_vec();
            let _ = client.on_datagram(&mut datagramme, instant);
        }
        assert!(
            !serveur.on_timeout(instant),
            "le serveur ne doit pas s'éteindre : il reçoit un maintien"
        );
        instant = instant.saturating_add(200_000);
    }

    assert!(
        !serveur.is_closed(),
        "après {} s de maintien, la connexion d'en face doit vivre",
        tard.saturating_sub(horloge) / 1_000_000
    );
    assert!(!client.is_closed(), "et celle d'ici aussi");
}

/// **UNE CONNEXION INACTIVE S'ÉTEINT À L'HEURE DITE** (§10.1 de RFC 9000).
///
/// # CE QUE CET ESSAI A ÉTABLI, ET QUI NE SE VOYAIT NULLE PART
///
/// Elle ne s'éteignait pas. À trente secondes annoncées, elle vivait encore
/// après deux cents — et son échéance s'ÉLOIGNAIT chaque fois qu'elle
/// l'atteignait : 23 s, puis 47, puis 103.
///
/// La cause est dans `Sent::pto_deadline` : la minuterie de sondage restait
/// armée après le premier paquet sollicitant, même une fois tout acquitté. À
/// chaque expiration, `sondages` montait d'un et le délai doublait — et comme
/// §10.1 borne l'échéance d'inactivité par `3 × PTO`, elle doublait avec lui.
///
/// **AUCUN ESSAI NE POUVAIT LE VOIR** : ils durent tous moins d'un délai
/// d'inactivité, et c'est précisément au-delà que la connexion devient un
/// fantôme — vivante en mémoire, morte sur le fil.
///
/// Ce que cela coûtait : pour un serveur, des connexions mortes qui occupent
/// leur place jusqu'à saturer sa borne ; pour un client, une connexion qu'il
/// croit bonne alors que son chemin est mort, et sur laquelle il n'ira donc
/// jamais chercher un autre pair.
#[test]
fn une_connexion_inactive_s_eteint_a_l_heure_dite() {
    let atelier = atelier("inactive");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let inactivite = INACTIVITE_US;

    // **BIEN AVANT L'HEURE, ELLE VIT.** Sans cette moitié, un `on_timeout` qui
    // fermerait tout de suite passerait l'essai.
    let mut place = vec![0_u8; 1_500];
    let avant = horloge.saturating_add(inactivite / 2);
    assert!(!client.on_timeout(avant), "à la moitié, elle doit vivre");
    assert!(!client.is_closed());

    // Et l'on avance par pas, comme une vraie boucle : c'est ce qui a fait
    // apparaître le doublement, qu'un unique saut aurait masqué.
    let mut instant = horloge;
    let limite = horloge.saturating_add(inactivite.saturating_mul(3));
    while instant < limite && !client.is_closed() {
        instant = instant.saturating_add(100_000);
        client.on_timeout(instant);
        while let Ok(ecrit) = client.poll_transmit(&mut place, instant) {
            if ecrit == 0 {
                break;
            }
        }
    }

    assert!(
        client.is_closed(),
        "après trois délais d'inactivité, elle devait être éteinte"
    );
    let ecoule = instant.saturating_sub(horloge);
    assert!(
        ecoule <= inactivite.saturating_add(1_000_000),
        "elle s'éteint à {} s pour {} s annoncées",
        ecoule / 1_000_000,
        inactivite / 1_000_000
    );
}

/// **APRÈS LA POIGNÉE DE MAIN, LES DEUX BOUTS COMPTENT LE MÊME DÉLAI** (§10.1).
///
/// # CE QUE CET ESSAI A ÉTABLI
///
/// Ils ne le comptaient pas. `max_idle_timeout` était ANNONCÉ et jamais LU chez
/// le pair : chaque bout appliquait le sien. Un serveur qui ferme à trente
/// secondes face à un client qui en tient soixante, ce sont trente secondes
/// pendant lesquelles le client croit tenir une connexion que l'autre a déjà
/// oubliée — et §10.1 fait taire l'extinction, donc il ne l'apprend pas.
#[test]
fn les_deux_bouts_s_accordent_sur_le_plus_court_des_delais() {
    let atelier = atelier("minimum");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;

    // **DEUX VALEURS DIFFÉRENTES, ET C'EST LA PRÉMISSE** : si les deux bouts
    // annonçaient la même, l'essai passerait sans rien éprouver.
    let long = 60_000_000_u64;
    let court = 30_000_000_u64;

    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        long,
        horloge,
    )
    .expect("le client se monte");

    let mut place = vec![0_u8; 1_500];
    let ecrit = client
        .poll_transmit(&mut place, horloge)
        .expect("le client parle le premier");
    let premier = place[..ecrit].to_vec();
    let arrivee = ams_quic::Incoming::read(&premier, 0).expect("un premier paquet lisible");
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        arrivee.source(),
        court,
        horloge,
    )
    .expect("le serveur accepte");
    serveur
        .on_datagram(&mut premier.clone(), horloge)
        .expect("le serveur lit le ClientHello");

    assert_eq!(client.idle_timeout(), long, "avant, chacun le sien");
    conduire_les_deux(&mut client, &mut serveur, &mut horloge);

    assert_eq!(
        client.idle_timeout(),
        court,
        "le client doit adopter le délai du serveur, plus court que le sien"
    );
    assert_eq!(
        serveur.idle_timeout(),
        court,
        "et le serveur garde le sien, plus court que celui du client"
    );
}

/// **LE CRÉDIT D'UN FLUX SE ROUVRE À MESURE QU'ON LE LIT** (§4.1, §19.10).
///
/// Seul `MAX_DATA` se rouvrait : chaque flux restait figé à sa première
/// fenêtre, et une requête HTTP/3 de plus de seize kibioctets attendait un
/// crédit qui ne venait jamais. Le client remplit ici la fenêtre d'un flux, le
/// serveur en lit les trois quarts, et doit alors la rouvrir.
#[test]
fn le_credit_d_un_flux_se_rouvre_a_mesure_qu_on_le_lit() {
    let (_atelier, mut serveur, mut client, mut horloge) = etabli("credit-de-flux");
    let fenetre = usize::try_from(crate::connection::FLUX_OCTETS).expect("tient");
    let morceau = 1_000_usize;
    let mut decalage = 0_usize;
    while decalage < fenetre {
        let taille = morceau.min(fenetre - decalage);
        let donnees = std::vec![0x61_u8; taille];
        let mut trames = [0_u8; 1_100];
        let ecrits = (Frame::Stream {
            stream: 0,
            offset: u64::try_from(decalage).expect("tient"),
            data: &donnees,
            fin: false,
        })
        .write(&mut trames)
        .expect("écrivable");
        let mut datagramme =
            un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrits"));
        serveur
            .on_datagram(&mut datagramme, horloge)
            .expect("dans la fenêtre annoncée");
        decalage += taille;
    }
    let flux = ams_proto_quic::StreamId::new(0).expect("un numéro");
    let trois_quarts = fenetre / 4 * 3;
    let mut vers = std::vec![0_u8; trois_quarts];
    assert_eq!(serveur.read(flux, &mut vers), trois_quarts);
    for _ in 0..4 {
        let mut place = std::vec![0_u8; 1_500];
        let ecrit = serveur
            .poll_transmit(&mut place, horloge)
            .expect("le serveur avance");
        if ecrit == 0 {
            break;
        }
        client.ecouter(place.get(..ecrit).expect("écrit"));
        horloge = horloge.saturating_add(1_000);
    }
    assert_eq!(
        client.credit_de_flux,
        Some((
            0,
            crate::connection::FLUX_OCTETS
                .saturating_add(u64::try_from(trois_quarts).expect("tient"))
        )),
        "§19.10 : le flux lu doit être rouvert d'une fenêtre devant la lecture"
    );
}

/// Le serveur tout juste né d'un premier datagramme client, sans réponse encore.
fn juste_accepte(nom: &str) -> (Atelier, Connection, u64, u64) {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let mut premier_datagramme = client.parler();
    let recus = u64::try_from(premier_datagramme.len()).expect("tient");
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");
    (atelier, serveur, horloge, recus)
}

/// **UNE FERMETURE À CODE D'ALERTE TLS NE PANIQUE PAS FAUTE DE PLACE** (§10.2).
///
/// Le code d'une alerte (`0x0100` + alerte, §4.8 de RFC 9001) prend deux octets
/// en entier de §16 : la trame `CONNECTION_CLOSE` en fait alors cinq au moins.
/// La première version réservait quatre octets, puis écrivait sous un `expect`
/// — qui paniquait quand il en restait exactement quatre. On essaie ici toutes
/// les tailles de tampon, jusqu'à ce que la fermeture parte.
#[test]
fn une_fermeture_a_code_d_alerte_ne_panique_pas_faute_de_place() {
    let (_atelier, mut serveur, _client, horloge) = etabli("fermeture-quatre");
    let code = crate::Error::new(Reason::Tls(40)).close_code();
    assert_eq!(code, 0x0128);
    let mut cinq = [0_u8; 5];
    assert!(
        Frame::ConnectionClose {
            code,
            frame_type: Some(0),
            reason: &[],
        }
        .write(cinq.get_mut(..4).expect("quatre"))
        .is_err(),
        "quatre octets ne suffisent pas"
    );
    serveur.close_with(code, horloge);

    let mut tampon = std::vec![0_u8; 1_500];
    let mut partie = false;
    for taille in 1..=80_usize {
        let ecrit = serveur
            .poll_transmit(tampon.get_mut(..taille).expect("dans le tampon"), horloge)
            .expect("une fermeture ne fait pas échouer l'émission");
        if ecrit > 0 {
            partie = true;
            break;
        }
    }
    assert!(partie, "la fermeture finit par partir");
}

/// **LE BOURRAGE NE FRANCHIT PAS LA BORNE D'AMPLIFICATION** (§8.1, §14.1).
///
/// Trouvé par le fuzz de l'import dans Air. Un client envoie son premier
/// datagramme, puis se tait ; le serveur répond, puis sonde à chaque délai. La
/// première version bourrait tout datagramme portant un `Initial` sollicitant
/// jusqu'à 1200 octets **du tampon de l'appelant**, et non de la place que le
/// budget autorisait : au deuxième sondage, le serveur avait émis plus de trois
/// fois ce qu'il avait reçu, sur une adresse jamais validée.
#[test]
fn le_bourrage_ne_franchit_pas_la_borne_d_amplification() {
    let (_atelier, mut serveur, mut horloge, recus) = juste_accepte("bourrage-borne");
    let mut emis = 0_u64;
    for _ in 0..8 {
        let mut place = std::vec![0_u8; 1_500];
        for _ in 0..8 {
            let ecrit = serveur
                .poll_transmit(&mut place, horloge)
                .expect("le serveur avance");
            if ecrit == 0 {
                break;
            }
            emis = emis.saturating_add(u64::try_from(ecrit).expect("tient"));
            assert!(
                emis <= recus.saturating_mul(3),
                "§8.1 : {emis} octets émis pour {recus} reçus"
            );
        }
        let Some(quand) = serveur.deadline(horloge) else {
            break;
        };
        horloge = quand.saturating_add(1);
        let _ = serveur.on_timeout(horloge);
    }
    assert!(emis > 0, "le serveur a répondu");
}

/// **SOUS 1200 OCTETS DE PLACE, L'`INITIAL` NE SOLLICITE PAS** (§14.1).
///
/// Un tampon de 1199 octets : le `CRYPTO` de l'`Initial` — le `ServerHello` —
/// ne part pas, puisqu'un datagramme qui le porterait devrait faire 1200
/// octets. Il attend, intact, et part avec la place suivante, dans un
/// datagramme qui atteint le plancher.
#[test]
fn sous_le_plancher_l_initial_ne_porte_que_des_acquittements() {
    let (_atelier, mut serveur, horloge, _recus) = juste_accepte("plancher");
    let initial = super::rang_de(Space::Initial);
    let avant = serveur.sortie[initial].en_attente().1.len();
    assert!(avant > 0, "le ServerHello attend");

    let mut etroit = std::vec![0_u8; 1_199];
    let _ = serveur
        .poll_transmit(&mut etroit, horloge)
        .expect("le serveur avance");
    let (decalage, attente) = serveur.sortie[initial].en_attente();
    assert_eq!(
        (decalage, attente.len()),
        (0, avant),
        "§14.1 : le CRYPTO de l'Initial n'est pas parti sous 1200 octets"
    );

    let mut large = std::vec![0_u8; 1_500];
    let ecrit = serveur
        .poll_transmit(&mut large, horloge)
        .expect("le serveur avance");
    assert!(
        ecrit >= 1_200,
        "§14.1 : le datagramme qui porte l'Initial sollicitant fait {ecrit} octets"
    );
    assert!(
        serveur.sortie[initial].en_attente().1.len() < avant,
        "le ServerHello est parti"
    );
}

/// **SOUS LE PLANCHER, LE BOURRAGE RESTE BORNÉ PAR `place`** (§8.1), même
/// quand l'`Initial` n'y sollicite pas.
///
/// Le budget d'amplification ne laisse que 1000 octets ; l'`Initial` doit un
/// acquittement (bridé, il ne porte que lui), et le `Handshake` porte un `PING`
/// de sondage — son `CRYPTO` est tenu pour parti. Le datagramme est à bourrer
/// (un `Initial` voyage avec quelque chose qui sollicite), et ce bourrage ne
/// doit pas dépasser la place : c'est la borne seule qui l'empêche, la bride
/// n'y peut rien.
#[test]
fn sous_le_plancher_le_bourrage_reste_borne_par_la_place() {
    let (_atelier, mut serveur, horloge, recus) = juste_accepte("bourrage-place");
    let budget = serveur.etat.send_budget();
    serveur
        .etat
        .on_packet_sent(Space::Initial, budget - 1_000, true, horloge);
    assert_eq!(serveur.etat.send_budget(), 1_000);
    let poignee = super::rang_de(Space::Handshake);
    serveur.sortie[poignee].emis =
        u64::try_from(serveur.sortie[poignee].octets.len()).expect("tient");
    serveur.sonder = true;

    let mut tampon = std::vec![0_u8; 1_500];
    let ecrit = serveur
        .poll_transmit(&mut tampon, horloge)
        .expect("le serveur avance");
    assert!(ecrit > 0, "l'acquittement et le PING partent");
    assert!(!serveur.sonder, "le PING du Handshake a fait le sondage");
    let emis = budget - 1_000 + u64::try_from(ecrit).expect("tient");
    assert!(
        emis <= recus.saturating_mul(3),
        "§8.1 : {emis} octets émis pour {recus} reçus (datagramme de {ecrit})"
    );
}

/// **SOUS LA BRIDE, LE SONDAGE RESTE DÛ TANT QUE RIEN N'A SOLLICITÉ.**
///
/// Ni clés `Handshake` ni clés `1-RTT` ici — un `PING` à l'un de ces niveaux
/// ferait le sondage, à bon droit : seul l'`Initial` peut parler, et sous 1200
/// octets il ne porte que l'acquittement. Le datagramme part, mais il ne
/// sollicite rien — le sondage n'est donc pas fait, et il le reste jusqu'à ce
/// que la place permette un `Initial` sollicitant.
#[test]
fn sous_la_bride_le_sondage_reste_du() {
    let (_atelier, mut serveur, horloge, _recus) = juste_accepte("sondage-du");
    serveur.chiffrement[super::rang_de(Space::Handshake)] = None;
    serveur.chiffrement[super::rang_de(Space::Application)] = None;
    serveur.sonder = true;

    let mut etroit = std::vec![0_u8; 1_100];
    let ecrit = serveur
        .poll_transmit(&mut etroit, horloge)
        .expect("le serveur avance");
    assert!(ecrit > 0, "l'acquittement part");
    assert!(serveur.sonder, "rien n'a sollicité : le sondage reste dû");

    let mut large = std::vec![0_u8; 1_500];
    let ecrit = serveur
        .poll_transmit(&mut large, horloge)
        .expect("le serveur avance");
    assert!(ecrit >= 1_200, "§14.1 : {ecrit} octets");
    assert!(!serveur.sonder, "l'Initial sollicitant a fait le sondage");
}

/// Ce que le client a émis pendant la poignée de main : avec un tampon
/// étroit (1199 octets), puis — quand l'étroit ne lui a rien fait dire — avec
/// un tampon ordinaire.
struct Emissions {
    /// Ce qui est parti d'un tampon de 1199 octets.
    etroites: std::vec::Vec<std::vec::Vec<u8>>,
    /// Ce qui est parti d'un tampon de 1500 octets.
    larges: std::vec::Vec<std::vec::Vec<u8>>,
}

/// Fait parler le client : d'abord dans 1199 octets si `etroit`, puis dans 1500.
fn faire_parler(
    client: &mut Connection,
    serveur: &mut Connection,
    horloge: u64,
    etroit: bool,
    emissions: &mut Emissions,
) -> bool {
    let mut a_dit = false;
    for _ in 0..8 {
        let mut datagramme = std::vec::Vec::new();
        if etroit {
            let mut sien = std::vec![0_u8; 1_199];
            let ecrit = client
                .poll_transmit(&mut sien, horloge)
                .expect("le client émet");
            if ecrit > 0 {
                datagramme = sien[..ecrit].to_vec();
                emissions.etroites.push(datagramme.clone());
            }
        }
        if datagramme.is_empty() {
            let mut sien = std::vec![0_u8; 1_500];
            let ecrit = client
                .poll_transmit(&mut sien, horloge)
                .expect("le client émet");
            if ecrit == 0 {
                break;
            }
            datagramme = sien[..ecrit].to_vec();
            emissions.larges.push(datagramme.clone());
        }
        a_dit = true;
        let _ = serveur.on_datagram(&mut datagramme, horloge);
    }
    a_dit
}

/// Mène la poignée de main entre nos deux moitiés, **un datagramme du serveur
/// à la fois**, le client répondant après chacun. Répondre datagramme par
/// datagramme, c'est ce qui fait apparaître l'acquittement `Initial` isolé :
/// le second datagramme du serveur porte un `Initial` que le client doit
/// acquitter, sans rien d'autre à dire.
fn ce_que_le_client_emet(nom: &str, etroit: bool) -> Emissions {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let mut horloge = 1_000_000_u64;
    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        horloge,
    )
    .expect("le client se monte");
    let mut tampon = vec![0_u8; 1_500];
    let ecrit = client
        .poll_transmit(&mut tampon, horloge)
        .expect("le client parle le premier");
    let premier = tampon[..ecrit].to_vec();
    let arrivee = ams_quic::Incoming::read(&premier, 0).expect("un premier paquet lisible");
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        arrivee.source(),
        INACTIVITE_US,
        horloge,
    )
    .expect("le serveur accepte");
    serveur
        .on_datagram(&mut premier.clone(), horloge)
        .expect("le serveur lit le ClientHello");
    let mut emissions = Emissions {
        etroites: std::vec::Vec::new(),
        larges: std::vec::Vec::new(),
    };
    for _ in 0..16 {
        let mut a_dit = faire_parler(&mut client, &mut serveur, horloge, etroit, &mut emissions);
        loop {
            let ecrit = serveur
                .poll_transmit(&mut tampon, horloge)
                .expect("le serveur émet");
            if ecrit == 0 {
                break;
            }
            a_dit = true;
            let mut datagramme = tampon[..ecrit].to_vec();
            client
                .on_datagram(&mut datagramme, horloge)
                .expect("le client lit");
            faire_parler(&mut client, &mut serveur, horloge, etroit, &mut emissions);
        }
        if !a_dit {
            // Personne n'a rien à dire tout de suite : on va à la prochaine
            // échéance de l'un ou de l'autre — un acquittement retardé
            // (§13.2.1) part à la sienne.
            let Some(quand) = [client.deadline(horloge), serveur.deadline(horloge)]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            horloge = quand.saturating_add(1);
            let _ = client.on_timeout(horloge);
            let _ = serveur.on_timeout(horloge);
        }
    }
    emissions
}

/// Le premier paquet de ce datagramme est-il un `Initial` (§17.2) ?
fn commence_par_un_initial(datagramme: &[u8]) -> bool {
    datagramme
        .first()
        .is_some_and(|octet| octet & 0x80 != 0 && octet & 0x30 == 0)
}

/// **UN CLIENT N'ÉMET AUCUN `Initial` SOUS LE PLANCHER** (§14.1).
///
/// Le client essaie chaque fois d'abord dans 1199 octets : un `Initial`
/// devrait être bourré à 1200, même pour acquitter, il n'en émet donc aucun
/// là — et ses `Initial` partent du tampon ordinaire. Sans cette règle, il
/// acquittait l'`Initial` du serveur dans un datagramme de 1199 octets.
#[test]
fn un_client_n_emet_aucun_initial_sous_le_plancher() {
    let emissions = ce_que_le_client_emet("client-plancher", true);
    for datagramme in &emissions.etroites {
        assert!(
            !commence_par_un_initial(datagramme),
            "§14.1 : un Initial client de {} octets",
            datagramme.len()
        );
    }
    assert!(
        emissions
            .larges
            .iter()
            .any(|datagramme| commence_par_un_initial(datagramme)),
        "le client a dû acquitter en Initial, depuis le tampon ordinaire"
    );
}

/// **TOUT DATAGRAMME CLIENT QUI PORTE UN `Initial` FAIT 1200 OCTETS** (§14.1),
/// y compris celui qui ne fait qu'acquitter — la première version en émettait
/// un de 43 octets.
#[test]
fn un_client_bourre_meme_l_initial_qui_acquitte() {
    let emissions = ce_que_le_client_emet("client-bourre", false);
    let initiaux: std::vec::Vec<usize> = emissions
        .larges
        .iter()
        .filter(|datagramme| commence_par_un_initial(datagramme))
        .map(std::vec::Vec::len)
        .collect();
    assert!(
        initiaux.len() >= 2,
        "le client a acquitté deux fois en Initial : {initiaux:?}"
    );
    for longueur in initiaux {
        assert!(
            longueur >= 1_200,
            "§14.1 : un Initial client de {longueur} octets"
        );
    }
}

// ── REVUE DE SÉCURITÉ DU 2026-12-13 : L'ATTENTE ACTIVE ──────────────────────
//
// Un acquittement dû qu'on ne peut pas émettre gardait une échéance passée :
// `deadline` rendait `maintenant` à chaque appel, `poll_transmit` rendait zéro,
// et l'appelant tournait à vide — 200 000 réveils comptés par le relecteur.

/// La boucle d'un appelant : se réveiller à l'échéance, émettre jusqu'à zéro.
///
/// Rend combien de réveils IMMÉDIATS n'ont rien émis, sur `tours` au plus, et
/// les datagrammes émis. L'horloge ne bouge pas : c'est précisément le cas où
/// la boucle ne devrait plus se réveiller.
fn reveils_a_vide(bout: &mut Connection, maintenant: u64, tours: u32) -> (u32, Vec<Vec<u8>>) {
    let mut vides = 0_u32;
    let mut emis = Vec::new();
    let mut place = std::vec![0_u8; 1_500];
    for _ in 0..tours {
        match bout.deadline(maintenant) {
            Some(quand) if quand <= maintenant => {}
            _ => break,
        }
        let mut a_emis = false;
        loop {
            let ecrit = bout.poll_transmit(&mut place, maintenant).expect("émet");
            if ecrit == 0 {
                break;
            }
            a_emis = true;
            emis.push(place.get(..ecrit).expect("écrit").to_vec());
        }
        if !a_emis {
            vides = vides.saturating_add(1);
        }
    }
    (vides, emis)
}

/// Livre au second tout ce que le premier a à dire, jusqu'à zéro.
fn livrer(de: &mut Connection, vers: &mut Connection, maintenant: u64) {
    let mut place = std::vec![0_u8; 1_500];
    loop {
        let ecrit = de.poll_transmit(&mut place, maintenant).expect("émet");
        if ecrit == 0 {
            return;
        }
        let mut datagramme = place.get(..ecrit).expect("écrit").to_vec();
        vers.on_datagram(&mut datagramme, maintenant).expect("lu");
    }
}

/// Le premier paquet d'un datagramme du serveur, seul, bourré à 1200 octets.
fn seul_l_initial(datagramme: &[u8]) -> Vec<u8> {
    let mut copie = datagramme.to_vec();
    let clefs = Secret::initial(&ORIGINE, Role::Server)
        .expect("dérivable")
        .keys()
        .expect("dérivables");
    let total = open_packet(&mut copie, &clefs, None, CLIENT.len())
        .expect("un Initial du serveur")
        .total;
    let mut seul = datagramme
        .get(..total)
        .expect("dans le datagramme")
        .to_vec();
    seul.resize(1_200, 0);
    seul
}

/// Ferme la fenêtre de congestion : tout ce qu'elle permet est en vol.
fn fenetre_pleine(bout: &mut Connection) {
    let reste = bout.congestion.available();
    bout.congestion.on_sent(reste);
    assert_eq!(bout.congestion.available(), 0);
}

/// Un serveur qui a lu le `ClientHello`, et le client d'essai qui l'a envoyé.
fn apres_le_client_hello(nom: &str) -> (Atelier, Connection, Client, u64) {
    let atelier = atelier(nom);
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Client::new(
        config_client(&autorite, air_tls::alpn_h3()),
        &ses_parametres_avec_flux(),
    );
    let mut premier_datagramme = client.parler();
    let arrivee = premier(&premier_datagramme);
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        identifiant(&CLIENT),
        INACTIVITE_US,
        horloge,
    )
    .expect("constructible");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("accepté");
    (atelier, serveur, client, horloge)
}

/// **LE CLIENT ACQUITTE UN `Initial` SOUS UNE FENÊTRE FERMÉE** (§7 de RFC 9002).
///
/// Le client doit un `ACK` `Initial` — le `ServerHello` sollicite —, et la
/// fenêtre ne laisse plus rien. Avant la correction, aucun `Initial` ne partait
/// (§14.1 bourre même celui qui ne fait qu'acquitter, et la place manquait), et
/// la boucle tournait à vide jusqu'au sondage. L'acquittement part maintenant,
/// bourré à 1200 octets, sans rien compter en vol ; le serveur le lit.
#[test]
fn sous_une_fenetre_fermee_le_client_acquitte_son_initial() {
    let atelier = atelier("fenetre-client");
    let (autorite, cert, cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        horloge,
    )
    .expect("le client se monte");
    let mut place = std::vec![0_u8; 1_500];
    let ecrit = client.poll_transmit(&mut place, horloge).expect("il parle");
    let mut premier_datagramme = place.get(..ecrit).expect("écrit").to_vec();
    let arrivee = ams_quic::Incoming::read(&premier_datagramme, 0).expect("lisible");
    let mut serveur = Connection::accept(
        config_serveur(&cert, &cle),
        &arrivee,
        identifiant(&LOCAL),
        arrivee.source(),
        INACTIVITE_US,
        horloge,
    )
    .expect("le serveur accepte");
    serveur
        .on_datagram(&mut premier_datagramme, horloge)
        .expect("lu");
    // Le `ClientHello` ne tient pas toujours dans un datagramme : la suite
    // arrive avant que le serveur ait de quoi répondre.
    livrer(&mut client, &mut serveur, horloge);
    // Le `ServerHello`, seul. Ce serveur-ci coalesce son `Initial` et son
    // `Handshake`, et le client jette ses clés `Initial` au premier `Handshake`
    // lu : il ne devrait alors rien. Un serveur qui ne coalesce pas — c'est son
    // droit (§12.2) — laisse au contraire le client devoir un `ACK` `Initial`.
    let mut seul = loop {
        let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
        assert!(ecrit > 0, "le serveur finit par dire son ServerHello");
        if ecrit >= 1_200 {
            break seul_l_initial(place.get(..ecrit).expect("écrit"));
        }
    };
    client.on_datagram(&mut seul, horloge).expect("lu");
    assert!(client.recus[0].owes_ack());

    fenetre_pleine(&mut client);
    // **UN TRAJET DE DEUX CENTS MILLISECONDES** : l'essai mesure le réveil de
    // l'acquittement dû, et lui seul. Avec l'échantillon quasi nul de ce
    // face-à-face, le sondage anti-interblocage du client — sans
    // `max_ack_delay` depuis m6 — échoirait une milliseconde après l'ancre,
    // avant l'acquittement ; et `reveils_a_vide` n'appelle pas `on_timeout`.
    client.rtt = ams_proto_quic::Rtt::new();
    client.rtt.sample(200_000, 0, super::ACQUITTEMENT_MAX_US);
    let tard = horloge + super::ACQUITTEMENT_MAX_US + 1;
    assert!(
        client
            .sondage_anti_interblocage()
            .expect("le client attend")
            > tard,
        "le sondage n'échoit pas encore"
    );
    let (vides, emis) = reveils_a_vide(&mut client, tard, 1_000);
    assert_eq!(vides, 0, "aucun réveil à vide");
    assert!(
        !client.recus[0].owes_ack(),
        "l'acquittement Initial est parti"
    );
    assert_eq!(client.congestion.available(), 0, "rien n'est compté en vol");
    let premier = emis.first().expect("un datagramme");
    assert!(
        premier.len() >= 1_200,
        "§14.1 : un Initial du client est bourré"
    );
    assert!(commence_par_un_initial(premier));
    let initial_acquitte = serveur.emis[0].largest_acked();
    for datagramme in &emis {
        serveur
            .on_datagram(&mut datagramme.clone(), tard)
            .expect("le serveur lit l'acquittement");
    }
    assert_ne!(
        serveur.emis[0].largest_acked(),
        initial_acquitte,
        "le serveur a lu l'acquittement"
    );
}

/// **SOUS UNE FENÊTRE FERMÉE, LE SERVEUR N'ÉMET QUE L'ACQUITTEMENT.**
///
/// Ce qui passe outre la fenêtre ne doit rien porter qu'elle borne : ni les
/// octets d'un flux, ni le `HANDSHAKE_DONE`. Tout cela attend qu'elle se
/// rouvre.
#[test]
fn sous_une_fenetre_fermee_le_serveur_n_emet_que_l_acquittement() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("fenetre-serveur");
    let flux = serveur
        .open_stream(Directional::Unidirectional)
        .expect("un flux sortant");
    serveur
        .write(flux, b"ce que la fenetre borne")
        .expect("écrit");
    serveur.a_confirmer = true;
    fenetre_pleine(&mut serveur);
    let mut ping = un_paquet_du_client(&mut client, &[0x01]);
    serveur.on_datagram(&mut ping, horloge).expect("lu");
    assert!(serveur.recus[2].owes_ack());
    let en_vol = serveur.emis[2].in_flight();

    let tard = horloge + super::ACQUITTEMENT_MAX_US + 1;
    let (vides, emis) = reveils_a_vide(&mut serveur, tard, 1_000);
    assert_eq!(vides, 0, "aucun réveil à vide");
    assert_eq!(emis.len(), 1, "un seul datagramme : l'acquittement");
    assert!(!serveur.recus[2].owes_ack());
    assert_eq!(
        serveur.emis[2].in_flight(),
        en_vol,
        "rien qui sollicite n'est parti"
    );
    assert_eq!(serveur.congestion.available(), 0);
    assert!(serveur.a_confirmer, "le HANDSHAKE_DONE attend");
    client.ecouter(emis.first().expect("un datagramme"));
    assert!(client.recu.is_empty(), "aucun octet du flux n'est parti");
}

/// **UNE FERMETURE PART SOUS UNE FENÊTRE FERMÉE** — elle ne sollicite pas, et
/// §7 de RFC 9002 ne borne que ce qui compte en vol.
#[test]
fn sous_une_fenetre_fermee_la_fermeture_part() {
    let (_atelier, mut serveur, _client, horloge) = etabli("fenetre-fermeture");
    fenetre_pleine(&mut serveur);
    serveur.close(TransportError::NoError, horloge);
    let mut place = std::vec![0_u8; 1_500];
    assert!(serveur.poll_transmit(&mut place, horloge).expect("émet") > 0);
    assert!(!serveur.a_dire, "la fermeture est dite");
}

/// **SOUS LA BORNE D'AMPLIFICATION, UN ACQUITTEMENT QUI NE TIENT PAS NE
/// RÉVEILLE PAS SANS FIN** (§8.1).
///
/// Le budget n'est pas nul — `amplification_limited` dit donc faux —, mais dix
/// octets ne portent aucun paquet. §8.1 n'est pas franchie pour autant : on
/// se tait, et c'est l'échéance qui doit le savoir. Le prochain datagramme du
/// client rouvre le budget, et l'échéance revient.
#[test]
fn sous_la_borne_d_amplification_un_acquittement_tu_ne_reveille_pas() {
    let (_atelier, mut serveur, mut client, horloge) = apres_le_client_hello("amplification-tu");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    datagramme.resize(1_200, 0);
    serveur.on_datagram(&mut datagramme, horloge).expect("lu");
    assert!(serveur.recus[0].owes_ack());
    let reste = serveur.etat.send_budget();
    serveur
        .etat
        .on_packet_sent(Space::Initial, reste - 10, false, horloge);
    assert!(!serveur.etat.amplification_limited());

    let tard = horloge + super::ACQUITTEMENT_MAX_US + 1;
    let (vides, emis) = reveils_a_vide(&mut serveur, tard, 1_000);
    assert!(emis.is_empty(), "§8.1 : rien ne part");
    assert_eq!(vides, 1, "un seul réveil à vide, celui qui le constate");
    assert!(serveur.recus[0].owes_ack(), "toujours dû");

    // Le client parle : le budget se rouvre, l'échéance revient, et
    // l'acquittement part.
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    datagramme.resize(1_200, 0);
    serveur.on_datagram(&mut datagramme, tard).expect("lu");
    let echeance = tard + super::ACQUITTEMENT_MAX_US;
    assert_eq!(serveur.deadline(tard), Some(echeance), "l'échéance revient");
    let (vides, emis) = reveils_a_vide(&mut serveur, echeance, 1_000);
    assert_eq!(vides, 0);
    assert!(!emis.is_empty());
    assert!(!serveur.recus[0].owes_ack());
}

/// **EN `Draining`, L'ACQUITTEMENT DÛ NE RÉVEILLE PAS SANS FIN** (§10.2.2).
///
/// Le pair sollicite et ferme dans le même paquet : on lui doit un `ACK`, et
/// l'on n'a plus le droit de rien émettre.
#[test]
fn en_draining_l_acquittement_du_ne_reveille_pas() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("draining-tu");
    let mut trames = [0_u8; 32];
    trames[0] = 0x01;
    let close = Frame::ConnectionClose {
        code: 0,
        frame_type: Some(0),
        reason: &[],
    };
    let ecrits = close
        .write(trames.get_mut(1..).expect("place"))
        .expect("écrivable");
    let mut datagramme =
        un_paquet_du_client(&mut client, trames.get(..ecrits + 1).expect("écrites"));
    serveur.on_datagram(&mut datagramme, horloge).expect("lu");
    assert_eq!(serveur.etat(), ams_quic::State::Draining);
    assert!(serveur.recus[2].owes_ack());

    let tard = horloge + super::ACQUITTEMENT_MAX_US + 1;
    let (vides, emis) = reveils_a_vide(&mut serveur, tard, 1_000);
    assert!(emis.is_empty(), "§10.2.2 : rien ne part");
    assert!(vides <= 1, "{vides} réveils à vide");
}

/// **UN DATAGRAMME BOURRÉ S'OUVRE EN ENTIER CHEZ LE PAIR, ET NE PORTE PAS DE
/// `1-RTT`** (§17.3).
///
/// L'état est forcé depuis le module : le serveur a ses clés `1-RTT`, il sonde,
/// et son `Initial` sollicite — le datagramme est donc à bourrer. Chaque paquet
/// s'ouvre avec les clés du pair, et ce qui suit le dernier n'est que du
/// bourrage. Un `1-RTT` n'a pas de champ de longueur : posé avant le bourrage,
/// il l'absorberait dans son chiffré, et le pair ne pourrait plus l'ouvrir.
///
/// C'est l'essai qui manquait à la garde reprise d'Air (`docs/contraintes.md`) :
/// sans elle, il échoue.
#[test]
fn un_datagramme_bourre_s_ouvre_en_entier_chez_le_pair() {
    let (_atelier, mut serveur, _client, horloge) = apres_le_client_hello("bourre-pair");
    assert!(
        serveur.chiffrement[2].is_some(),
        "le serveur a ses clés 1-RTT"
    );
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    // §8.1 compte même un datagramme illisible : le budget se rouvre.
    let mut bruit = std::vec![0_u8; 1_200];
    serveur.on_datagram(&mut bruit, horloge).expect("jeté");
    serveur.sonder = true;
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
    assert!(ecrit >= 1_200, "bourré");
    let mut datagramme = place.get(..ecrit).expect("écrit").to_vec();
    assert!(commence_par_un_initial(&datagramme));

    let initiales = Secret::initial(&ORIGINE, Role::Server)
        .expect("dérivable")
        .keys()
        .expect("dérivables");
    let poignee = serveur.chiffrement[1]
        .as_ref()
        .expect("le serveur a ses clés Handshake");
    let premier = open_packet(&mut datagramme, &initiales, None, CLIENT.len())
        .expect("l'Initial s'ouvre")
        .total;
    let reste = datagramme.get_mut(premier..).expect("dans le datagramme");
    let second = open_packet(reste, poignee, None, CLIENT.len())
        .expect("le Handshake s'ouvre")
        .total;
    let bourrage = datagramme
        .get(premier + second..)
        .expect("dans le datagramme");
    assert!(!bourrage.is_empty(), "il y a du bourrage");
    assert!(
        bourrage.iter().all(|octet| *octet == 0),
        "derrière le Handshake, rien que du bourrage : aucun paquet 1-RTT"
    );
}

/// **SOUS UNE FENÊTRE FERMÉE, LE `CRYPTO` ATTEND, DANS CHAQUE ESPACE.**
///
/// Le serveur vient de lire le `ClientHello` : il doit un `ACK` `Initial`, et
/// son `ServerHello` comme son vol `Handshake` attendent. La fenêtre est
/// fermée : l'acquittement passe outre, et rien d'autre — le `CRYPTO`
/// sollicite, et la fenêtre le borne. Sans la retenue du `CRYPTO` en mode
/// restreint (`retenu`), le `ServerHello` et le vol `Handshake` partaient avec
/// l'acquittement, hors fenêtre.
#[test]
fn sous_une_fenetre_fermee_le_crypto_attend() {
    let (_atelier, mut serveur, _client, horloge) = apres_le_client_hello("fenetre-crypto");
    assert!(serveur.recus[0].owes_ack());
    let (initial_avant, initial_attente) = serveur.sortie[0].en_attente();
    let (poignee_avant, poignee_attente) = serveur.sortie[1].en_attente();
    assert!(!initial_attente.is_empty(), "le ServerHello attend");
    assert!(!poignee_attente.is_empty(), "le vol Handshake attend");
    fenetre_pleine(&mut serveur);

    let tard = horloge + super::ACQUITTEMENT_MAX_US + 1;
    let (vides, emis) = reveils_a_vide(&mut serveur, tard, 1_000);
    assert_eq!(vides, 0, "aucun réveil à vide");
    assert_eq!(emis.len(), 1, "un seul datagramme : l'acquittement");
    assert!(!serveur.recus[0].owes_ack(), "l'ACK est parti");
    let datagramme = emis.first().expect("un datagramme");
    assert!(commence_par_un_initial(datagramme));
    assert!(
        datagramme.len() < 1_200,
        "un Initial qui ne sollicite pas n'est pas bourré"
    );
    assert_eq!(
        serveur.sortie[0].en_attente().0,
        initial_avant,
        "le ServerHello attend toujours"
    );
    assert_eq!(
        serveur.sortie[1].en_attente().0,
        poignee_avant,
        "le vol Handshake attend toujours"
    );
    assert_eq!(serveur.emis[0].in_flight(), 0);
    assert_eq!(serveur.emis[1].in_flight(), 0);
    assert_eq!(serveur.congestion.available(), 0);
}

// ── §12.2 ET §4.9.1 : COALESCENCE ET CLÉS `Initial` (0.2.75) ────────────────
//
// Revue de sécurité du 2026-12-13. Deux écarts qui, ensemble, bloquaient une
// poignée de main sous pertes jusqu'au délai d'inactivité :
//
// - §12.2 de RFC 9000 : un paquet qu'on ne savait pas ouvrir arrêtait le
//   parcours du datagramme, et les paquets suivants étaient perdus, même
//   déchiffrables ;
// - §4.9.1 de RFC 9001 : le client jetait ses clés `Initial` au premier
//   `Handshake` REÇU, au lieu du premier ÉMIS — il n'acquittait donc jamais
//   l'`Initial` du serveur, qui le retransmettait en tête de ses sondages.

/// Le sens d'un datagramme, pour choisir ceux qu'on perd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sens {
    /// Du client vers le serveur.
    VersLeServeur,
    /// Du serveur vers le client.
    VersLeClient,
}

/// Ce que porte un datagramme : le type de chacun de ses paquets, lu en clair.
fn composition(datagramme: &[u8]) -> Vec<PacketKind> {
    let mut types = Vec::new();
    let mut rang = 0_usize;
    while let Some(reste) = datagramme.get(rang..) {
        let Ok(arrivee) = Incoming::read(reste, CLIENT.len()) else {
            break;
        };
        let (Some(kind), Some(avance)) = (arrivee.kind(), arrivee.packet_len()) else {
            break;
        };
        types.push(kind);
        rang = rang.saturating_add(avance);
    }
    types
}

/// Un datagramme vu passer : son sens, son rang dans ce sens, s'il s'est perdu,
/// et ce qu'il portait.
type Vu = (Sens, u32, bool, Vec<PacketKind>);

/// Mène les deux bouts sous pertes choisies, d'échéance en échéance.
///
/// `perdus` liste les datagrammes qui se perdent, par sens et par rang dans ce
/// sens — le `ClientHello`, déjà livré, est le premier du client. Rend `true`
/// quand les deux bouts sont établis, `false` quand l'un s'est éteint ; ce qui
/// est passé s'ajoute à `vus`.
fn sous_pertes(
    client: &mut Connection,
    serveur: &mut Connection,
    horloge: &mut u64,
    perdus: &[(Sens, u32)],
    vus: &mut Vec<Vu>,
) -> bool {
    let mut place = vec![0_u8; 1500];
    let mut rangs = [1_u32, 0_u32];
    for _ in 0..512_u32 {
        for sens in [Sens::VersLeServeur, Sens::VersLeClient] {
            let (de, vers, rang) = match sens {
                Sens::VersLeServeur => (&mut *client, &mut *serveur, &mut rangs[0]),
                Sens::VersLeClient => (&mut *serveur, &mut *client, &mut rangs[1]),
            };
            loop {
                let ecrit = de.poll_transmit(&mut place, *horloge).expect("émet");
                if ecrit == 0 {
                    break;
                }
                *rang = rang.saturating_add(1);
                let mut datagramme = place[..ecrit].to_vec();
                let perdu = perdus.contains(&(sens, *rang));
                vus.push((sens, *rang, perdu, composition(&datagramme)));
                if !perdu {
                    vers.on_datagram(&mut datagramme, *horloge).expect("lu");
                }
            }
        }
        if client.is_established() && serveur.is_established() {
            return true;
        }
        let prochain = client
            .deadline(*horloge)
            .into_iter()
            .chain(serveur.deadline(*horloge))
            .min()
            .expect("une échéance au moins : le délai d'inactivité");
        *horloge = prochain.max(horloge.saturating_add(1));
        if client.on_timeout(*horloge) || serveur.on_timeout(*horloge) {
            return false;
        }
    }
    panic!("la poignée de main tourne en rond");
}

/// Monte un client et un serveur au délai d'inactivité donné ; le
/// `ClientHello` est livré.
///
/// **LE SERVEUR SERT SA CHAÎNE ENTIÈRE** — feuille et autorité — pour que son
/// vol `Handshake` déborde sur un troisième datagramme : c'est ce qui permet au
/// client de n'en recevoir qu'une partie.
///
/// **EN BOÎTE** : deux connexions sur la pile d'un essai en mode debug la font
/// déborder.
fn premier_vol(
    atelier: &std::path::Path,
    inactivite: u64,
) -> (
    std::boxed::Box<Connection>,
    std::boxed::Box<Connection>,
    u64,
) {
    premier_vol_a_chaine(atelier, inactivite, 1, &CLIENT, &LOCAL)
}

/// Comme [`premier_vol`], l'autorité répétée `copies` fois derrière la feuille —
/// c'est ce qui fait déborder le vol du serveur au-delà de sa borne
/// d'amplification (§8.1 de RFC 9000) —, et les identifiants que chacun choisit
/// pour lui-même.
fn premier_vol_a_chaine(
    atelier: &std::path::Path,
    inactivite: u64,
    copies: usize,
    du_client: &[u8],
    du_serveur: &[u8],
) -> (
    std::boxed::Box<Connection>,
    std::boxed::Box<Connection>,
    u64,
) {
    let (autorite, mut cert, cle) = materiel(atelier).expect(SANS_OPENSSL);
    for _ in 0..copies {
        cert.extend_from_slice(&autorite);
    }
    let horloge = 1_000_000_u64;
    let mut client = std::boxed::Box::new(
        Connection::connect(
            config_client(&autorite, air_tls::alpn_h3()),
            rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
            identifiant(du_client),
            identifiant(&ORIGINE),
            inactivite,
            horloge,
        )
        .expect("le client se monte"),
    );
    let mut place = vec![0_u8; 1500];
    let ecrit = client
        .poll_transmit(&mut place, horloge)
        .expect("le client parle le premier");
    let mut premier = place[..ecrit].to_vec();
    let arrivee = Incoming::read(&premier, 0).expect("un premier paquet lisible");
    let mut serveur = std::boxed::Box::new(
        Connection::accept(
            config_serveur(&cert, &cle),
            &arrivee,
            identifiant(du_serveur),
            arrivee.source(),
            inactivite,
            horloge,
        )
        .expect("le serveur accepte"),
    );
    serveur
        .on_datagram(&mut premier, horloge)
        .expect("le serveur lit le ClientHello");
    (client, serveur, horloge)
}

/// **LE SCÉNARIO DE BLOCAGE, DE BOUT EN BOUT : LA POIGNÉE DE MAIN ABOUTIT.**
///
/// Pertes choisies : le troisième datagramme du serveur — la queue de son vol
/// `Handshake` — et le troisième du client — son acquittement `Initial` et
/// `Handshake`. Le client n'a alors rien qui sollicite en vol, et attend le
/// sondage du serveur, qui part en `[Initial, Handshake]` : l'`Initial` n'est
/// toujours pas acquitté.
///
/// **JUSQU'À 0.2.74**, le client avait jeté ses clés `Initial` à la réception,
/// ne savait plus ouvrir l'`Initial` de tête, et abandonnait tout le
/// datagramme — `Handshake` compris. Chaque sondage subissait le même sort, et
/// la connexion s'éteignait au délai d'inactivité. **DEPUIS 0.2.75**, il saute
/// l'`Initial`, lit le `Handshake`, et l'acquitte : la poignée aboutit au
/// premier sondage.
#[test]
fn sous_pertes_la_poignee_de_main_aboutit_au_premier_sondage() {
    const DIX_SECONDES: u64 = 10_000_000;
    let atelier = atelier("sous-pertes");
    let (mut client, mut serveur, mut horloge) = premier_vol(&atelier.0, DIX_SECONDES);
    let debut = horloge;
    let mut vus = Vec::new();
    // Le client perd ses datagrammes 3 à 11 : le 3, son `[Initial ACK,
    // Handshake ACK]`, est la perte du scénario ; les 4 à 11 sont les huit
    // sondages anti-interblocage (§6.2.2.1 de RFC 9002, revue de sécurité du
    // 2026-12-14) qu'il émet avant le premier sondage du serveur. Sans rien en
    // vol, le client sonde désormais lui-même, et bien plus tôt que le serveur
    // : son échantillon de trajet est quasi nul, et ses sondages partent à 1, 3,
    // 7, … millisecondes, en doublant. Le serveur, sans échantillon, ne sonde
    // qu'à 999 ms. Sans ces pertes, le `PING` `Handshake` du client
    // débloquerait tout avant que le sondage du serveur — ce que cet essai
    // surveille — ne parte.
    let mut perdus = std::vec![(Sens::VersLeClient, 3)];
    perdus.extend((3..=11).map(|rang| (Sens::VersLeServeur, rang)));

    let abouti = sous_pertes(&mut client, &mut serveur, &mut horloge, &perdus, &mut vus);

    // Le scénario est bien celui qu'on croit : le vol du serveur tient sur trois
    // datagrammes, le troisième est perdu, et son premier sondage — le
    // quatrième — coalesce un `Initial` devant un `Handshake`.
    let initial = PacketKind::Long(LongKind::Initial);
    let poignee = PacketKind::Long(LongKind::Handshake);
    assert!(
        vus.contains(&(Sens::VersLeClient, 3, true, std::vec![poignee])),
        "{vus:?}"
    );
    assert!(
        vus.contains(&(Sens::VersLeClient, 4, false, std::vec![initial, poignee])),
        "{vus:?}"
    );
    assert!(abouti, "la poignée de main doit aboutir : {vus:?}");
    assert!(
        horloge.saturating_sub(debut) < 2 * 1_000_000 + 100_000,
        "au premier sondage, bien avant le délai d'inactivité : {} µs",
        horloge.saturating_sub(debut)
    );
}

/// **§4.9.1 : LE CLIENT JETTE SES CLÉS `Initial` EN ÉMETTANT, PAS EN RECEVANT.**
///
/// « a client MUST discard Initial keys when it first sends a Handshake
/// packet ». Entre les deux, il doit encore acquitter l'`Initial` du serveur —
/// et c'est ce que l'ancien comportement l'empêchait de faire. `State` en est
/// informé par `on_packet_sent`, dont la branche client ne s'exécutait jamais.
#[test]
fn le_client_garde_ses_clefs_initiales_jusqu_a_son_premier_handshake() {
    let atelier = atelier("clefs-initiales");
    let (mut client, mut serveur, horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    // Le `ClientHello` peut tenir sur deux datagrammes : le reste part d'abord.
    livrer(&mut client, &mut serveur, horloge);
    livrer(&mut serveur, &mut client, horloge);

    // Le vol du serveur est lu, `Handshake` compris : les clés restent.
    assert!(client.recus[1].largest().is_some());
    assert!(client.initiales_emission.is_some(), "§4.9.1 : pas encore");
    assert!(client.initiales_reception.is_some(), "§4.9.1 : pas encore");
    assert!(client.etat.has_keys(Space::Initial), "`State` est d'accord");
    assert!(client.recus[0].owes_ack(), "l'`Initial` est dû");

    // Le premier `Handshake` part, l'acquittement `Initial` devant lui.
    let mut place = vec![0_u8; 1500];
    let ecrit = client.poll_transmit(&mut place, horloge).expect("émet");
    let mut datagramme = place[..ecrit].to_vec();
    assert_eq!(
        composition(&datagramme),
        std::vec![
            PacketKind::Long(LongKind::Initial),
            PacketKind::Long(LongKind::Handshake)
        ]
    );
    assert!(client.initiales_emission.is_none(), "§4.9.1 : jetées");
    assert!(client.initiales_reception.is_none(), "§4.9.1 : jetées");
    assert!(
        !client.etat.has_keys(Space::Initial),
        "`State` l'a appris de `on_packet_sent` (`Space::Handshake`)"
    );

    // Le serveur, lui, jette les siennes au premier `Handshake` traité.
    assert!(serveur.initiales_reception.is_some());
    serveur.on_datagram(&mut datagramme, horloge).expect("lu");
    assert!(serveur.initiales_emission.is_none());
    assert!(serveur.initiales_reception.is_none());
}

/// Un paquet `0-RTT` à l'en-tête lisible et à la charge quelconque.
fn un_zero_rtt() -> Vec<u8> {
    let mut paquet = std::vec![0xd1_u8, 0, 0, 0, 1];
    paquet.push(u8::try_from(LOCAL.len()).expect("huit"));
    paquet.extend_from_slice(&LOCAL);
    paquet.push(u8::try_from(CLIENT.len()).expect("quatre"));
    paquet.extend_from_slice(&CLIENT);
    // La longueur, en varint d'un octet : vingt octets de numéro et de charge.
    paquet.push(20);
    paquet.extend_from_slice(&[0x5a_u8; 20]);
    paquet
}

/// Fabrique le paquet qui précède, dans le datagramme, le `1-RTT` à lire.
type Devant = fn(&mut Client) -> Vec<u8>;

/// **§12.2 : UN PAQUET QU'ON NE SAIT PAS OUVRIR N'ARRÊTE PAS LE PARCOURS.**
///
/// « If decryption fails (because the keys are not available or for any other
/// reason), the receiver MAY either discard or buffer the packet for later
/// processing and MUST attempt to process the remaining packets. »
///
/// Deux raisons de ne pas ouvrir le premier paquet d'un serveur établi — clés
/// `Initial` jetées, `0-RTT` qu'on ne sert pas —, et chaque fois un `1-RTT`
/// derrière, qui doit être lu. La troisième, l'échec du déchiffrement, a son
/// essai : voir plus bas.
#[test]
fn un_paquet_qu_on_ne_sait_pas_ouvrir_n_arrete_pas_le_parcours() {
    // Un `PING`, bourré de `PADDING` pour que le datagramme dépasse 1200 octets.
    let mut ping = std::vec![0_u8; 1_200];
    Frame::Ping.write(&mut ping).expect("écrivable");

    let devant: [(&str, &str, Devant); 2] = [
        ("clés `Initial` jetées", "coalescence-initial", |client| {
            let mut paquet = Vec::new();
            client.poser(&mut paquet, Space::Initial, &[0x01]);
            paquet
        }),
        ("`0-RTT`", "coalescence-zero-rtt", |_| un_zero_rtt()),
    ];
    for (raison, nom, premier_paquet) in devant {
        let (_atelier, mut serveur, mut client, horloge) = etabli(nom);
        let avant = serveur.recus[2].largest();
        let mut datagramme = premier_paquet(&mut client);
        client.poser(&mut datagramme, Space::Application, &ping);

        serveur
            .on_datagram(&mut datagramme, horloge)
            .expect("jeté, et non fatal");

        assert!(!serveur.is_closed(), "{raison}");
        assert_ne!(
            serveur.recus[2].largest(),
            avant,
            "{raison} : le `1-RTT` qui suit doit être lu (§12.2)"
        );
    }
}

/// **§12.2 : UN PAQUET QUI NE SE DÉCHIFFRE PAS N'ARRÊTE PAS LE PARCOURS.**
///
/// Juste après le `ClientHello`, le serveur a ses clés `Initial` : un `Initial`
/// corrompu échoue au déchiffrement, et l'`Initial` intact qui le suit doit
/// être lu.
#[test]
fn un_paquet_qui_ne_se_dechiffre_pas_n_arrete_pas_le_parcours() {
    let (_atelier, mut serveur, mut client, horloge) = apres_le_client_hello("corrompu");
    let avant = serveur.recus[0].largest();
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    let dernier = datagramme.last_mut().expect("non vide");
    *dernier ^= 0xff;
    let corrompu = datagramme.len();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    assert!(datagramme.len() > corrompu, "un second paquet suit");
    datagramme.resize(1_200, 0);

    serveur
        .on_datagram(&mut datagramme, horloge)
        .expect("jeté, et non fatal");

    assert!(!serveur.is_closed());
    assert_eq!(serveur.echecs_d_authentification, 1, "§6.6 : compté");
    assert_ne!(
        serveur.recus[0].largest(),
        avant,
        "l'`Initial` intact qui suit doit être lu (§12.2)"
    );
}

/// Les octets en vol que comptent les trois espaces de ce bout.
fn en_vol_des_espaces(bout: &Connection) -> u64 {
    bout.emis
        .iter()
        .map(ams_quic::Sent::in_flight)
        .fold(0_u64, u64::saturating_add)
}

/// **LA CONGESTION NE COMPTE QUE CE QUE L'ACQUITTEMENT RENDRA** (§2 et §A.5 de
/// RFC 9002).
///
/// Après chaque datagramme émis, les octets en vol de la congestion égalent la
/// somme de ceux des trois espaces ; une fois tout acquitté, ils tombent à zéro.
///
/// **AVANT LA CORRECTION** (seconde revue de sécurité du 2026-12-13, M1), la
/// congestion comptait le datagramme entier, bourrage et paquets
/// d'acquittement compris, alors que chaque paquet n'enregistrait que sa
/// taille et que l'acquittement ne rendait que celle-là. Le `[Initial ACK,
/// Handshake Finished]` du client, bourré à 1200 octets par §4.9.1, laissait
/// ainsi un millier d'octets fantômes en vol — de même que le `ClientHello` et
/// ses retransmissions —, et une fenêtre réduite à `MINIMUM_WINDOW` ne se
/// rouvrait plus.
#[test]
fn la_congestion_ne_compte_que_ce_que_l_acquittement_rendra() {
    let atelier = atelier("congestion-en-vol");
    let (mut client, mut serveur, mut horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    // Le premier datagramme du `ClientHello` : 1200 octets, dont quelques-uns
    // de bourrage. **LE BOURRAGE COMPTE EN VOL** — c'est de la place prise sur
    // le chemin —, rattaché au paquet qui le précède.
    assert_eq!(en_vol_des_espaces(&client), 1_200, "bourrage compris");
    assert_eq!(client.congestion.in_flight(), en_vol_des_espaces(&client));
    let mut place = vec![0_u8; 1500];
    for _ in 0..40_u32 {
        for vers_le_serveur in [true, false] {
            let (de, vers) = match vers_le_serveur {
                true => (&mut *client, &mut *serveur),
                false => (&mut *serveur, &mut *client),
            };
            loop {
                let ecrit = de.poll_transmit(&mut place, horloge).expect("émet");
                if ecrit == 0 {
                    break;
                }
                assert_eq!(
                    de.congestion.in_flight(),
                    en_vol_des_espaces(de),
                    "après {ecrit} octets émis (client : {vers_le_serveur})"
                );
                let mut datagramme = place[..ecrit].to_vec();
                vers.on_datagram(&mut datagramme, horloge).expect("lu");
            }
        }
        horloge = horloge.saturating_add(30_000);
        assert!(!client.on_timeout(horloge));
        assert!(!serveur.on_timeout(horloge));
    }
    assert!(client.is_established() && serveur.is_established());
    for bout in [&*client, &*serveur] {
        assert_eq!(en_vol_des_espaces(bout), 0, "tout est acquitté");
        assert_eq!(bout.congestion.in_flight(), 0, "rien de fantôme");
    }
}

/// **M2 — §6.6 DE RFC 9001 : TROP DE PAQUETS QUI NE S'AUTHENTIFIENT PAS FONT
/// FERMER.**
///
/// Seconde revue de sécurité du 2026-12-13 : depuis §12.2, le parcours continue
/// après un paquet qui ne s'authentifie pas, et un tiers pouvait soumettre une
/// falsification par paquet coalescé sans que rien n'en borne le nombre. Seuls
/// les échecs d'authentification comptent : un paquet trop court pour être
/// échantillonné n'a rien soumis à l'AEAD.
#[test]
fn la_limite_d_integrite_fait_fermer() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("limite-integrite");
    let limite = serveur.limite_d_integrite();
    assert_eq!(limite, 1 << 52, "AES-128-GCM négocié par défaut");

    let mut abime = un_paquet_du_client(&mut client, &[0x01]);
    let dernier = abime.len() - 1;
    abime[dernier] ^= 0x01;
    serveur.on_datagram(&mut abime, horloge).expect("jeté");
    assert_eq!(serveur.echecs_d_authentification, 1);

    // Trop court pour un échantillon : jeté, mais pas compté.
    let mut court = std::vec![0x40_u8];
    court.extend_from_slice(&LOCAL);
    court.extend_from_slice(&[0, 0, 0]);
    serveur.on_datagram(&mut court, horloge).expect("jeté");
    assert_eq!(serveur.echecs_d_authentification, 1);

    serveur.echecs_d_authentification = limite;
    let mut abime = un_paquet_du_client(&mut client, &[0x01]);
    let dernier = abime.len() - 1;
    abime[dernier] ^= 0x01;
    let faute = serveur
        .on_datagram(&mut abime, horloge)
        .expect_err("§6.6 : la limite d'intégrité est franchie");
    assert_eq!(faute.reason(), Reason::LimiteAeadAtteinte);
    assert_eq!(faute.close_code(), 0x0f, "AEAD_LIMIT_REACHED");

    // §6.6 : « immediately close the connection […] and not process any more
    // packets ». La connexion a fermé d'elle-même, et un paquet valide n'est
    // plus lu.
    assert_eq!(serveur.etat(), ams_quic::State::Closing);
    assert_eq!(serveur.fermeture, Some(0x0f));
    let avant = serveur.recus[2].largest();
    let mut valide = un_paquet_du_client(&mut client, &[0x01]);
    serveur
        .on_datagram(&mut valide, horloge)
        .expect("en fermeture, rien ne se lit");
    assert_eq!(serveur.recus[2].largest(), avant, "non lu");
}

/// **§12.2 : UN AUTRE IDENTIFIANT DE DESTINATION ARRÊTE LE PARCOURS** (seconde
/// revue de sécurité du 2026-12-13, m1).
///
/// « Receivers SHOULD ignore any subsequent packets with a different
/// Destination Connection ID than the first packet in the datagram. » Un
/// `0-RTT` adressé ailleurs ouvre le datagramme ; le `1-RTT` authentique qui le
/// suit est ignoré. Le même `1-RTT` derrière un `0-RTT` qui nous est adressé
/// est lu : c'est bien l'identifiant qui arrête, et non le `0-RTT`.
#[test]
fn un_autre_identifiant_de_destination_arrete_le_parcours() {
    for (destination, lu) in [(&ORIGINE, false), (&LOCAL, true)] {
        let (_atelier, mut serveur, mut client, horloge) = etabli("autre-identifiant");
        let avant = serveur.recus[2].largest();
        let mut datagramme = std::vec![0xd1_u8, 0, 0, 0, 1];
        datagramme.push(u8::try_from(destination.len()).expect("huit"));
        datagramme.extend_from_slice(destination);
        datagramme.push(u8::try_from(CLIENT.len()).expect("quatre"));
        datagramme.extend_from_slice(&CLIENT);
        datagramme.push(20);
        datagramme.extend_from_slice(&[0x5a_u8; 20]);
        client.poser(&mut datagramme, Space::Application, &[0x01]);

        serveur
            .on_datagram(&mut datagramme, horloge)
            .expect("ignoré, et non fatal");

        assert!(!serveur.is_closed());
        assert_eq!(serveur.echecs_d_authentification, 0);
        assert_eq!(
            serveur.recus[2].largest() != avant,
            lu,
            "derrière un `0-RTT` vers {destination:02x?}"
        );
    }
}

/// **m-a — JETER UN ESPACE NE TOUCHE PAS À LA FENÊTRE** (§6.4 et §A.11 de
/// RFC 9002 ; contre-revue de sécurité du 2026-12-13).
///
/// Le client a son `ClientHello` en vol dans l'espace `Initial`. Jeter l'espace
/// retire ces octets du vol, et la fenêtre reste ce qu'elle était. La version
/// précédente les « acquittait » : en démarrage lent, la fenêtre grandissait
/// d'autant, pour des octets que personne n'a reçus.
#[test]
fn jeter_un_espace_vide_son_vol_sans_toucher_a_la_fenetre() {
    let atelier = atelier("jeter-un-espace");
    let (mut client, _serveur, _horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    let fenetre = client.congestion.window();
    let en_vol = client.emis[0].in_flight();
    assert!(en_vol >= 1_200, "le `ClientHello` est en vol : {en_vol}");
    assert_eq!(client.congestion.in_flight(), en_vol);

    client.jeter_les_initiales();

    assert_eq!(client.emis[0].in_flight(), 0, "l'espace est vide");
    assert_eq!(client.congestion.in_flight(), 0, "sorti du vol");
    assert_eq!(
        client.congestion.window(),
        fenetre,
        "la fenêtre n'a pas bougé"
    );
}

/// Vérifie qu'un bout compte en vol exactement ce que ses espaces retiennent.
fn vol_exact(bout: &Connection, quand: &str) {
    assert_eq!(
        bout.congestion.in_flight(),
        en_vol_des_espaces(bout),
        "{quand}"
    );
}

/// **m-e — UN PAQUET BOURRÉ DÉCLARÉ PERDU REND SES OCTETS, ET RIEN DE PLUS**
/// (contre-revue de sécurité du 2026-12-13).
///
/// Le troisième datagramme du client — `[Initial ACK, Handshake Finished]`,
/// bourré à 1200 octets, le bourrage rattaché au `Handshake` — se perd. Le
/// client le sonde, le serveur acquitte la sonde, et le `Handshake` d'origine
/// est déclaré perdu. À chaque étape — émission, réception, échéance —, les
/// octets en vol de la congestion égalent la somme exacte de ce que retiennent
/// les espaces ; à la fin, zéro.
#[test]
fn un_paquet_bourre_perdu_rend_ses_octets_et_rien_de_plus() {
    let atelier = atelier("bourre-perdu");
    let (mut client, mut serveur, mut horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    let mut place = vec![0_u8; 1500];
    // Le `ClientHello` est le premier datagramme du client.
    let mut rangs = [1_u32, 0_u32];
    let mut perte_constatee = false;
    let mut fini = false;
    for _ in 0..200_u32 {
        for vers_le_serveur in [true, false] {
            let (de, vers, rang) = match vers_le_serveur {
                true => (&mut *client, &mut *serveur, &mut rangs[0]),
                false => (&mut *serveur, &mut *client, &mut rangs[1]),
            };
            loop {
                let ecrit = de.poll_transmit(&mut place, horloge).expect("émet");
                if ecrit == 0 {
                    break;
                }
                vol_exact(de, "après émission");
                *rang = rang.saturating_add(1);
                if vers_le_serveur && *rang == 3 {
                    assert_eq!(ecrit, 1_200, "le datagramme perdu est bourré");
                    continue;
                }
                let mut datagramme = place[..ecrit].to_vec();
                vers.on_datagram(&mut datagramme, horloge).expect("lu");
                vol_exact(vers, "après réception");
            }
        }
        perte_constatee |= !client.congestion.in_slow_start();
        fini = client.is_established()
            && serveur.is_established()
            && en_vol_des_espaces(&client) == 0
            && en_vol_des_espaces(&serveur) == 0;
        if fini {
            break;
        }
        let prochain = client
            .deadline(horloge)
            .into_iter()
            .chain(serveur.deadline(horloge))
            .min()
            .expect("une échéance");
        horloge = prochain.max(horloge.saturating_add(1));
        assert!(!client.on_timeout(horloge));
        assert!(!serveur.on_timeout(horloge));
        vol_exact(&client, "après échéance");
        vol_exact(&serveur, "après échéance");
    }
    assert!(perte_constatee, "le client a déclaré une perte (§7.3.2)");
    assert!(fini, "tout est acquitté");
    assert_eq!(client.congestion.in_flight(), 0);
    assert_eq!(serveur.congestion.in_flight(), 0);
}

/// **m-e — UN `Initial` QUI NE FAIT QU'ACQUITTER, BOURRÉ, NE MET RIEN EN VOL**
/// (contre-revue de sécurité du 2026-12-13).
///
/// §14.1 bourre tout datagramme du client portant un `Initial`, même celui qui
/// ne fait qu'acquitter. Aucun paquet n'y sollicite : le bourrage n'a pas de
/// paquet où se rattacher (`composer`, `dernier` vide), et rien n'entre en vol.
#[test]
fn un_initial_qui_ne_fait_qu_acquitter_ne_met_rien_en_vol() {
    let atelier = atelier("initial-acquitte");
    let (mut client, mut serveur, horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    livrer(&mut client, &mut serveur, horloge);
    let mut place = vec![0_u8; 1500];
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
    let mut seul = seul_l_initial(&place[..ecrit]);
    client.on_datagram(&mut seul, horloge).expect("lu");
    assert!(client.recus[0].owes_ack());
    let avant = client.congestion.in_flight();

    let ecrit = client.poll_transmit(&mut place, horloge).expect("émet");

    assert_eq!(ecrit, 1_200, "bourré (§14.1)");
    assert_eq!(
        composition(&place[..ecrit]),
        std::vec![PacketKind::Long(LongKind::Initial)]
    );
    assert_eq!(client.congestion.in_flight(), avant, "rien de neuf en vol");
    vol_exact(&client, "après l'acquittement seul");
}

// ── CORRIGÉ APRÈS LA REVUE DE SÉCURITÉ (2026-12-14) ─────────────────────────

/// Inscrit `combien` paquets `1-RTT` sollicitants de 1200 octets, partis à
/// `quand`, numérotés à partir de `depuis` — et les compte en vol, comme
/// `emettre` l'aurait fait.
fn en_vol_applicatif(bout: &mut Connection, depuis: u64, combien: u64, quand: u64) {
    for decalage in 0..combien {
        bout.emis[2]
            .on_sent(depuis.saturating_add(decalage), quand, 1_200, true, true)
            .expect("de la place");
        bout.congestion.on_sent(1_200);
    }
    // Comme `emettre` : ce qui est parti est sous `prochain` (§13.1, m3).
    bout.prochain[2] = bout.prochain[2].max(depuis.saturating_add(combien));
}

/// Un `ACK` d'un seul intervalle : de `largest - first_range` à `largest`.
fn acquitte(largest: u64, first_range: u64) -> ams_proto_quic::Ack<'static> {
    ams_proto_quic::Ack {
        largest,
        delay: 0,
        first_range,
        range_count: 0,
        encoded_ranges: &[],
        ecn: None,
    }
}

/// **DEUX PERTES DANS DEUX PÉRIODES SUCCESSIVES : LA FENÊTRE BAISSE DEUX FOIS**
/// (§7.3.2 et annexe B.8 de RFC 9002).
///
/// Dix paquets partent ; un `ACK` en déclare quatre perdus — première période.
/// Dix autres partent APRÈS ; un `ACK` en déclare encore quatre perdus. Ceux-là
/// sont partis après le début de la première période : c'est une nouvelle
/// congestion, et la fenêtre doit de nouveau être divisée.
///
/// **AVANT LA CORRECTION**, la connexion passait `on_lost(octets, 0, 0)` : la
/// première période commençait à l'instant zéro, et la seconde perte — un
/// paquet « parti à zéro » — s'y voyait couverte. La fenêtre, au lieu de
/// baisser, CROISSAIT des six paquets acquittés.
#[test]
fn deux_pertes_dans_deux_periodes_font_baisser_la_fenetre_deux_fois() {
    let atelier = atelier("pto-deux-periodes");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let base = client.prochain[2].saturating_add(1_000);
    let debut = horloge;
    en_vol_applicatif(&mut client, base, 10, debut);
    let avant = client.congestion.window();
    assert!(client.congestion.in_slow_start(), "aucune perte encore");

    // Six acquittés, les quatre premiers perdus au seuil de paquets (§6.1.1).
    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(9), 5),
            Space::Application,
            debut.saturating_add(100),
        )
        .expect("lisible");
    let premiere = client.congestion.window();
    assert_eq!(
        premiere,
        avant.saturating_add(6 * 1_200) / 2,
        "les six acquittés font croître (démarrage lent), puis la perte divise"
    );

    // Dix autres partent APRÈS le début de la première période.
    let ensuite = debut.saturating_add(200);
    en_vol_applicatif(&mut client, base.saturating_add(10), 10, ensuite);
    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(19), 5),
            Space::Application,
            ensuite.saturating_add(100),
        )
        .expect("lisible");
    let deuxieme = client.congestion.window();
    assert!(
        deuxieme < premiere,
        "la seconde perte ouvre une seconde période et divise encore : {premiere} puis {deuxieme}"
    );
    assert!(deuxieme <= premiere.saturating_add(6 * 1_200) / 2);
    assert_eq!(client.congestion.in_flight(), 0, "tout est sorti du vol");
}

/// **UN PAQUET PARTI AVANT LA RÉCUPÉRATION, ACQUITTÉ APRÈS, NE FAIT PAS
/// CROÎTRE LA FENÊTRE** (§7.3.2 et annexe B.5 de RFC 9002).
///
/// Ce qui décide, c'est l'instant d'ENVOI. **AVANT LA CORRECTION**, la connexion
/// passait l'instant de l'acquittement : postérieur au début de la période, il
/// faisait croître la fenêtre pour des paquets qui étaient déjà en vol quand la
/// congestion s'est produite.
#[test]
fn un_paquet_parti_avant_la_recuperation_ne_fait_pas_croitre_la_fenetre() {
    let atelier = atelier("pto-avant-recuperation");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let base = client.prochain[2].saturating_add(1_000);
    let debut = horloge;
    en_vol_applicatif(&mut client, base, 10, debut);

    // Seul le dernier est acquitté : les sept premiers sont perdus, les deux
    // qui le précèdent ne le sont pas encore (moins de trois d'écart).
    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(9), 0),
            Space::Application,
            debut.saturating_add(100),
        )
        .expect("lisible");
    let apres_la_perte = client.congestion.window();
    let en_vol = client.congestion.in_flight();
    assert_eq!(en_vol, 2 * 1_200, "les deux en suspens");

    // Les deux en suspens sont acquittés APRÈS le début de la récupération —
    // mais ils étaient partis AVANT.
    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(9), 2),
            Space::Application,
            debut.saturating_add(200),
        )
        .expect("lisible");
    assert_eq!(
        client.congestion.window(),
        apres_la_perte,
        "partis avant la récupération : aucune croissance"
    );
    assert_eq!(client.congestion.in_flight(), 0);

    // Des paquets partis APRÈS le début de la récupération, eux, la font
    // croître — d'un datagramme quand une fenêtre entière est acquittée
    // (§7.3.3, m1) : autant de paquets de 1200 octets qu'il en faut pour la
    // couvrir.
    //
    // **UN DE MOINS NE SUFFIT PAS, ET C'EST CE QUI PROUVE LE TRI** : les deux
    // paquets partis AVANT n'entrent pas dans le cumul. S'ils y étaient entrés
    // (2400 octets), un de moins aurait déjà franchi la fenêtre.
    let combien = apres_la_perte.div_ceil(1_200);
    let un_de_moins = combien.saturating_sub(1).saturating_mul(1_200);
    assert!(un_de_moins < apres_la_perte);
    assert!(un_de_moins.saturating_add(2 * 1_200) >= apres_la_perte);
    en_vol_applicatif(
        &mut client,
        base.saturating_add(10),
        combien,
        debut.saturating_add(300),
    );
    client
        .sur_un_acquittement(
            &acquitte(
                base.saturating_add(8).saturating_add(combien),
                combien.saturating_sub(2),
            ),
            Space::Application,
            debut.saturating_add(400),
        )
        .expect("lisible");
    assert_eq!(
        client.congestion.window(),
        apres_la_perte,
        "un paquet de moins qu'une fenêtre : rien encore"
    );
    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(9).saturating_add(combien), 0),
            Space::Application,
            debut.saturating_add(400),
        )
        .expect("lisible");
    assert!(client.congestion.window() > apres_la_perte);
}

/// **LA PERTE D'UN PAQUET QUI N'ÉTAIT PAS EN VOL NE DIVISE RIEN** (§2 et §7 de
/// RFC 9002, annexe B.8).
///
/// Un paquet qui ne porte que des `ACK` n'est pas compté en vol : sa perte ne
/// dit rien du chemin. **AVANT LA CORRECTION**, la connexion appelait la
/// congestion pour toute perte, même sans octet en vol, et divisait la fenêtre.
#[test]
fn la_perte_d_un_acquittement_ne_divise_pas_la_fenetre() {
    let atelier = atelier("pto-perte-acquittement");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let base = client.prochain[2].saturating_add(1_000);
    for numero in [base, base.saturating_add(3)] {
        client.emis[2]
            .on_sent(numero, horloge, 50, false, false)
            .expect("de la place");
    }
    client.prochain[2] = base.saturating_add(4);
    let avant = client.congestion;

    client
        .sur_un_acquittement(
            &acquitte(base.saturating_add(3), 0),
            Space::Application,
            horloge.saturating_add(100),
        )
        .expect("lisible");

    assert_eq!(client.congestion, avant, "ni division, ni croissance");
    assert!(client.congestion.in_slow_start());
}

/// Le client a reçu le début du vol du serveur, la queue s'est perdue, et son
/// propre `[Initial ACK, Handshake ACK]` aussi : il n'a plus rien qui
/// sollicite en vol, et l'adresse n'est pas validée côté serveur.
///
/// Rend les deux bouts, l'horloge, et le nombre de datagrammes que le serveur
/// a émis.
fn client_sans_rien_en_vol(
    nom: &str,
    copies: usize,
    identifiants: (&[u8], &[u8]),
    inactivite: u64,
) -> (
    std::boxed::Box<Connection>,
    std::boxed::Box<Connection>,
    u64,
    usize,
) {
    let (mut client, mut serveur, horloge) = premier_vol_a_chaine(
        &atelier(nom).0,
        inactivite,
        copies,
        identifiants.0,
        identifiants.1,
    );
    // **LE `ClientHello` TIENT SUR DEUX DATAGRAMMES** (le partage de clé
    // hybride en fait plus de 1200 octets) : la suite part d'abord.
    livrer(&mut client, &mut serveur, horloge);
    let mut place = vec![0_u8; 1500];
    let mut vol = Vec::new();
    loop {
        let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
        if ecrit == 0 {
            break;
        }
        vol.push(place[..ecrit].to_vec());
    }
    let emis = vol.len();
    // **LA QUEUE DU VOL SE PERD.**
    vol.pop();
    for mut datagramme in vol {
        client.on_datagram(&mut datagramme, horloge).expect("lu");
    }
    // **L'ACQUITTEMENT DU CLIENT SE PERD AUSSI.**
    let ecrit = client.poll_transmit(&mut place, horloge).expect("émet");
    assert_eq!(
        composition(&place[..ecrit]),
        std::vec![
            PacketKind::Long(LongKind::Initial),
            PacketKind::Long(LongKind::Handshake)
        ],
        "le client acquitte dans les deux espaces"
    );
    assert_eq!(
        client.poll_transmit(&mut place, horloge).expect("émet"),
        0,
        "et n'a rien d'autre à dire"
    );
    assert!(
        client.emis.iter().all(|espace| !espace.has_eliciting()),
        "rien qui sollicite en vol"
    );
    (client, serveur, horloge, emis)
}

/// **§6.2.2.1 DE RFC 9002 : LE CLIENT SONDE MÊME SANS RIEN EN VOL, TANT QUE LE
/// SERVEUR N'A PAS VALIDÉ SON ADRESSE.**
///
/// Le sondage part en `Handshake` — le client a ses clés, et a jeté celles
/// d'`Initial` en envoyant son acquittement —, et il sollicite.
///
/// **AVANT LA CORRECTION**, la seule échéance du client était son délai
/// d'inactivité : rien ne partait jusqu'à ce qu'il s'éteigne.
#[test]
fn sans_rien_en_vol_le_client_sonde_tant_que_le_serveur_n_a_pas_valide() {
    let (mut client, mut serveur, horloge, _) =
        client_sans_rien_en_vol("pto-sonde", 1, (&CLIENT, &LOCAL), INACTIVITE_US);
    let echeance = client.deadline(horloge).expect("une échéance");
    assert!(
        echeance < horloge.saturating_add(INACTIVITE_US / 2),
        "un sondage, et non le délai d'inactivité : {} µs",
        echeance.saturating_sub(horloge)
    );
    assert!(!client.on_timeout(echeance), "la connexion vit");
    let mut place = vec![0_u8; 1500];
    let ecrit = client.poll_transmit(&mut place, echeance).expect("émet");
    assert_eq!(
        composition(&place[..ecrit]),
        std::vec![PacketKind::Long(LongKind::Handshake)],
        "§6.2.4 : en `Handshake`, puisqu'il en a les clés"
    );
    assert!(client.emis[1].has_eliciting(), "il sollicite");
    assert!(!client.adresse_validee_par_le_pair);

    // Le serveur l'acquitte en `Handshake` : l'adresse est validée, et le
    // sondage anti-interblocage n'a plus lieu d'être.
    let mut datagramme = place[..ecrit].to_vec();
    serveur.on_datagram(&mut datagramme, echeance).expect("lu");
    livrer(&mut serveur, &mut client, echeance);
    assert!(
        client.adresse_validee_par_le_pair,
        "§8.1 : un `ACK` en `Handshake`"
    );
    assert_eq!(client.sondage_anti_interblocage(), None);
}

/// **LE SONDAGE ANTI-INTERBLOCAGE NE VIT QUE PENDANT LA POIGNÉE DE MAIN, ET
/// CHEZ LE CLIENT.**
///
/// En fermeture, seul le `CONNECTION_CLOSE` part : sonder ne ferait que doubler
/// un délai. Un serveur, lui, n'a pas de borne à se faire lever. Et la
/// confirmation (`HANDSHAKE_DONE`) vaut validation (annexe A.6 de RFC 9002).
#[test]
fn le_sondage_anti_interblocage_a_ses_bornes() {
    let (mut client, serveur, horloge, _) =
        client_sans_rien_en_vol("pto-bornes", 1, (&CLIENT, &LOCAL), INACTIVITE_US);
    assert!(client.sondage_anti_interblocage().is_some());
    assert!(
        serveur.adresse_validee_par_le_pair,
        "un serveur n'attend rien"
    );
    assert_eq!(serveur.sondage_anti_interblocage(), None);
    client.close(TransportError::NoError, horloge);
    assert_eq!(client.sondage_anti_interblocage(), None, "en fermeture");

    let confirme = atelier("pto-confirme");
    let (client, serveur, _) = face_a_face(&confirme.0);
    assert!(client.adresse_validee_par_le_pair, "la confirmation valide");
    assert_eq!(client.sondage_anti_interblocage(), None);
    assert_eq!(serveur.sondage_anti_interblocage(), None);
}

/// Un identifiant de vingt octets, le plus long que §17.2 permette, pour le
/// client.
const LONG_CLIENT: [u8; 20] = [0xc1; 20];

/// Et pour le serveur.
const LONG_SERVEUR: [u8; 20] = [0x5e; 20];

/// **LE SCÉNARIO D'INTERBLOCAGE, DE BOUT EN BOUT** (§6.2.2.1 de RFC 9002, revue
/// de sécurité du 2026-12-14).
///
/// Une grosse chaîne — l'autorité seize fois derrière la feuille — fait
/// déborder le vol du serveur au-delà de trois fois ce que le client a envoyé :
/// il s'arrête à sa borne d'amplification, du `CRYPTO` encore à dire. La queue
/// de ce qu'il a pu émettre se perd, puis le `[Initial ACK, Handshake ACK]` du
/// client. Personne n'a plus rien à dire qui sollicite, et le serveur n'a plus
/// la place d'émettre un paquet.
///
/// # POURQUOI DES IDENTIFIANTS DE VINGT OCTETS
///
/// **AVEC CEUX DES AUTRES ESSAIS (quatre et huit octets), IL N'Y A PAS
/// D'INTERBLOCAGE.** Chaque datagramme du serveur laisse une dizaine d'octets
/// de marge (l'en-tête `CRYPTO` réservé au pire), si bien que son vol s'arrête
/// toujours sur un reliquat de 56 octets — assez pour un `PING` `Handshake`
/// d'une quarantaine d'octets. Le sondage du serveur part, la réponse
/// `Handshake` du client valide son adresse, et tout repart : mesuré dès que
/// la chaîne déborde la borne, de treize à trente-neuf copies. Avec des
/// identifiants de vingt octets, l'en-tête `Handshake` en prend près de
/// soixante-dix, le reliquat ne porte plus rien, et l'interblocage est réel —
/// comme face à un serveur tiers qui remplit sa borne exactement.
///
/// **AVANT LA CORRECTION**, la connexion s'éteignait au délai d'inactivité, à
/// dix secondes. **APRÈS**, le client sonde en `Handshake`, ce qui valide son
/// adresse chez le serveur ; le serveur reprend aussitôt, et la poignée de main
/// aboutit en une fraction de seconde.
#[test]
fn a_la_borne_d_amplification_la_poignee_de_main_aboutit_avant_l_inactivite() {
    const DIX_SECONDES: u64 = 10_000_000;
    let (mut client, mut serveur, mut horloge, emis) = client_sans_rien_en_vol(
        "bout-en-bout",
        16,
        (&LONG_CLIENT, &LONG_SERVEUR),
        DIX_SECONDES,
    );
    let debut = horloge;

    // Le scénario est bien celui qu'on croit : le serveur est à sa borne,
    // du `CRYPTO` encore à émettre, et rien ne peut partir.
    assert!(emis >= 3, "le vol tient sur plusieurs datagrammes : {emis}");
    assert!(!serveur.etat.address_validated());
    assert!(
        !serveur.sortie[1].en_attente().1.is_empty(),
        "la chaîne déborde la borne d'amplification"
    );
    assert!(
        !serveur.un_sondage_peut_partir(Space::Handshake),
        "la borne est atteinte"
    );
    assert!(!serveur.un_sondage_peut_partir(Space::Initial));

    let mut vus = Vec::new();
    let abouti = sous_pertes(&mut client, &mut serveur, &mut horloge, &[], &mut vus);

    assert!(abouti, "la poignée de main doit aboutir : {vus:?}");
    let duree = horloge.saturating_sub(debut);
    assert!(
        duree < DIX_SECONDES / 10,
        "bien avant le délai d'inactivité : {duree} µs ({vus:?})"
    );
}

/// **À LA BORNE, UN RELIQUAT TROP COURT POUR UN PAQUET N'ARME PAS LE SONDAGE**
/// (§6.2.2.1 de RFC 9002 : « If no additional data can be sent »).
///
/// Dix octets de budget ne portent aucun paquet. **AVANT LA CORRECTION**, seul
/// un budget NUL désarmait le sondage : celui-ci échéait, doublait son délai, et
/// n'émettait rien. Le budget revenu, il se réarme et échoit aussitôt.
#[test]
fn un_reliquat_de_budget_trop_court_n_arme_pas_le_sondage() {
    let (_atelier, mut serveur, mut client, horloge) = apres_le_client_hello("pto-reliquat");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    let sondage = serveur.deadline(horloge).expect("un sondage est armé");

    let reste = serveur.etat.send_budget().saturating_sub(10);
    serveur
        .etat
        .on_packet_sent(Space::Initial, reste, false, horloge);
    assert_eq!(serveur.etat.send_budget(), 10);
    assert!(
        serveur.deadline(horloge).expect("le délai d'inactivité") > sondage,
        "le sondage n'est pas armé"
    );
    let sondages = serveur.sondages;
    assert!(!serveur.on_timeout(sondage.saturating_add(1)));
    assert_eq!(serveur.sondages, sondages, "rien n'a doublé");
    assert!(!serveur.sonder);

    // Le client parle : le budget se rouvre, le sondage se réarme et échoit
    // tout de suite — son délai n'a pas doublé pour rien.
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    datagramme.resize(1_200, 0);
    serveur.on_datagram(&mut datagramme, horloge).expect("lu");
    assert!(serveur.deadline(horloge).expect("armé") <= sondage);
}

/// **SOUS LE PLANCHER, C'EST UN `Handshake` QUI DOIT TENIR** : deux cents
/// octets en portent un, et le sondage est armé ; sans clés `Handshake`, rien
/// ne tient.
#[test]
fn sous_le_plancher_le_sondage_tient_s_il_tient_en_handshake() {
    let (_atelier, mut serveur, _client, horloge) = apres_le_client_hello("pto-plancher");
    let reste = serveur.etat.send_budget().saturating_sub(200);
    serveur
        .etat
        .on_packet_sent(Space::Initial, reste, false, horloge);
    assert!(
        serveur.un_sondage_peut_partir(Space::Handshake),
        "un `PING` `Handshake` tient"
    );
    assert!(
        !serveur.un_sondage_peut_partir(Space::Initial),
        "sous le plancher, l'`Initial` ne sonde pas (m5)"
    );
    serveur.chiffrement[1] = None;
    assert!(
        !serveur.un_sondage_peut_partir(Space::Handshake),
        "sans clés, rien ne part"
    );
}

// ── CORRIGÉ APRÈS LA REVUE DE SÉCURITÉ DU 2026-12-14 (m3, m5, m6) ───────────

/// **UN `ACK` D'UN NUMÉRO JAMAIS ÉMIS CONDAMNE** (§13.1 de RFC 9000 ; revue de
/// sécurité du 2026-12-14, m3).
///
/// Le serveur n'a émis en `1-RTT` que jusqu'à `prochain - 1`. Un `ACK` de
/// `prochain` désigne un paquet qui n'existe pas : retenu comme plus grand
/// acquitté, il ferait déclarer perdu, au seuil de paquets, tout ce qui est en
/// vol. **CONTRE-ÉPREUVE** : sans la garde de `sur_un_acquittement`, l'`ACK` est
/// lu sans faute, et cet essai échoue.
#[test]
fn un_acquittement_d_un_paquet_jamais_emis_condamne() {
    let (_atelier, mut serveur, mut client, horloge) = etabli("pto-ack-inemis");
    let jamais = serveur.prochain[2];
    let avant = serveur.emis[2].largest_acked();
    let mut trames = [0_u8; 32];
    let ack = Frame::Ack(acquitte(jamais, 0));
    let ecrits = ack.write(&mut trames).expect("écrivable");
    let mut datagramme = un_paquet_du_client(&mut client, trames.get(..ecrits).expect("écrite"));
    let issue = serveur
        .on_datagram(&mut datagramme, horloge)
        .expect_err("§13.1 le condamne");
    assert_eq!(
        issue.reason(),
        Reason::Quic(ams_quic::Reason::AckOfUnsentPacket)
    );
    assert_eq!(issue.close_code(), 0x0a, "PROTOCOL_VIOLATION");
    assert_eq!(
        serveur.emis[2].largest_acked(),
        avant,
        "rien n'a été retenu"
    );
}

/// **LE PTO DE LA POIGNÉE DE MAIN NE COMPTE PAS `max_ack_delay`** (annexe A.8
/// de RFC 9002 ; revue de sécurité du 2026-12-14, m6).
///
/// Le client vient d'émettre son `ClientHello` : son sondage `Initial` échoit
/// un PTO plus tard, sans délai d'acquittement — le pair acquitte la poignée de
/// main sans attendre (§13.2.1 de RFC 9000). Seul l'espace `Application`
/// l'ajoute. **CONTRE-ÉPREUVE** : avec `ACQUITTEMENT_MAX_US` partout, l'échéance
/// recule de vingt-cinq millisecondes, et cet essai échoue.
#[test]
fn le_pto_de_la_poignee_de_main_ne_compte_pas_le_delai_d_acquittement() {
    let atelier = atelier("pto-sans-delai");
    let (autorite, _cert, _cle) = materiel(&atelier.0).expect(SANS_OPENSSL);
    let horloge = 1_000_000_u64;
    let mut client = Connection::connect(
        config_client(&autorite, air_tls::alpn_h3()),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        identifiant(&CLIENT),
        identifiant(&ORIGINE),
        INACTIVITE_US,
        horloge,
    )
    .expect("le client se monte");
    let mut place = std::vec![0_u8; 1_500];
    while client.poll_transmit(&mut place, horloge).expect("il parle") > 0 {}
    let attendu = horloge.saturating_add(ams_proto_quic::Rtt::new().pto(0, 0));
    assert_eq!(client.deadline(horloge), Some(attendu));

    assert_eq!(super::delai_d_acquittement_du_pto(Space::Initial), 0);
    assert_eq!(super::delai_d_acquittement_du_pto(Space::Handshake), 0);
    assert_eq!(
        super::delai_d_acquittement_du_pto(Space::Application),
        super::ACQUITTEMENT_MAX_US
    );
}

/// **UN `ACK` `Initial` NE REMET PAS À ZÉRO LES SONDAGES D'UN CLIENT DONT
/// L'ADRESSE N'EST PAS VALIDÉE** (annexe A.7 de RFC 9002 ; revue de sécurité du
/// 2026-12-14, m6).
///
/// Le `ServerHello` acquitte le `ClientHello`, mais ne dit pas que le serveur
/// pourra émettre de nouveau : il peut être muré à sa borne. Repartir d'un délai
/// court ferait sonder le client au rythme de sa première tentative. Le compte
/// ne retombe à zéro qu'une fois l'adresse validée. **CONTRE-ÉPREUVE** : sans
/// la condition `adresse_validee_par_le_pair`, le compte retombe à zéro dès
/// l'`ACK` `Initial`, et cet essai échoue.
#[test]
fn un_acquittement_initial_ne_remet_pas_les_sondages_a_zero() {
    let atelier = atelier("pto-sondages-gardes");
    let (mut client, mut serveur, horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    livrer(&mut client, &mut serveur, horloge);
    client.sondages = 3;
    let mut place = std::vec![0_u8; 1_500];
    let mut seul = loop {
        let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
        assert!(ecrit > 0, "le serveur finit par dire son ServerHello");
        if ecrit >= 1_200 {
            break seul_l_initial(place.get(..ecrit).expect("écrit"));
        }
    };
    client.on_datagram(&mut seul, horloge).expect("lu");

    assert!(
        client.emis[0].largest_acked().is_some(),
        "le `ClientHello` est acquitté"
    );
    assert!(!client.adresse_validee_par_le_pair);
    assert_eq!(client.sondages, 3, "le doublement tient");

    // La poignée de main aboutit : l'adresse est validée. Le compte retombe au
    // premier acquittement qui suit.
    livrer(&mut serveur, &mut client, horloge);
    livrer(&mut client, &mut serveur, horloge);
    livrer(&mut serveur, &mut client, horloge);
    assert!(client.adresse_validee_par_le_pair);
    let numero = client.prochain[2];
    en_vol_applicatif(&mut client, numero, 1, horloge);
    client
        .sur_un_acquittement(&acquitte(numero, 0), Space::Application, horloge)
        .expect("lisible");
    assert_eq!(client.sondages, 0);
}

/// **LE SONDAGE `Initial` D'UN SERVEUR PART EN `Initial`, OU NE PART PAS**
/// (§6.2.4 de RFC 9002 ; revue de sécurité du 2026-12-14, m5).
///
/// Le `ServerHello` n'est pas acquitté, et son délai échoit : le sondage est
/// celui de l'espace `Initial`. Sous 1200 octets de budget, rien ne part à sa
/// place — pas de `PING` `Handshake` — et il reste dû ; le budget revenu, il
/// part en `Initial`.
///
/// **CONTRE-ÉPREUVES** : sans le report dans `composer`, un `PING` `Handshake`
/// part sous le plancher et le sondage se dit fait ; sans la détection de
/// l'espace dans `on_timeout`, `sondage_initial` n'est jamais posé. Dans les
/// deux cas, cet essai échoue.
#[test]
fn le_sondage_initial_du_serveur_part_en_initial_ou_ne_part_pas() {
    let (_atelier, mut serveur, mut client, horloge) = apres_le_client_hello("pto-sondage-initial");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    let echeance = serveur.emis[0]
        .pto_deadline(&serveur.rtt, 0, serveur.sondages)
        .expect("le `ServerHello` est en vol");

    // L'échéance `Initial` passe : le sondage est le sien.
    assert!(!serveur.on_timeout(echeance));
    assert!(serveur.sonder);
    assert!(serveur.sondage_initial, "le délai `Initial` a échu");

    // Sous le plancher : rien qui sollicite ne part, et le sondage reste dû.
    let reste = serveur.etat.send_budget().saturating_sub(200);
    serveur
        .etat
        .on_packet_sent(Space::Initial, reste, false, echeance);
    let en_vol = serveur.en_vol_des_espaces();
    while serveur.poll_transmit(&mut place, echeance).expect("émet") > 0 {}
    assert_eq!(
        serveur.en_vol_des_espaces(),
        en_vol,
        "aucun `PING` `Handshake` à la place"
    );
    assert!(serveur.sonder, "le sondage reste dû");
    assert!(serveur.sondage_initial);

    // Le client parle : le budget se rouvre, et le sondage part en `Initial`.
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    datagramme.resize(1_200, 0);
    serveur.on_datagram(&mut datagramme, echeance).expect("lu");
    let initiaux = serveur.prochain[0];
    let ecrit = serveur.poll_transmit(&mut place, echeance).expect("émet");
    assert!(ecrit >= 1_200, "§14.1 : bourré");
    assert!(serveur.prochain[0] > initiaux, "un `Initial` est parti");
    assert!(
        !serveur.sonder,
        "le sondage est fait — donc l'`Initial` a sollicité"
    );
    assert!(!serveur.sondage_initial);
}

/// **JETER LES CLÉS `Initial` EMPORTE LEUR SONDAGE** : sinon il resterait dû
/// pour toujours, sans espace où partir.
#[test]
fn jeter_les_initiales_efface_leur_sondage() {
    let (_atelier, mut serveur, _client, _horloge) = apres_le_client_hello("pto-jeter-sondage");
    serveur.sonder = true;
    serveur.sondage_initial = true;
    serveur.jeter_les_initiales();
    assert!(!serveur.sondage_initial);
}

// ── CORRIGÉ APRÈS LA CONTRE-REVUE DU 2026-12-14 (M-A, m-i, m-ii) ────────────

/// Laisse `bout` seul face à un pair muet, de `horloge` jusqu'à son extinction :
/// chaque échéance est servie, et tout ce qui part se perd. Rend l'instant de
/// l'extinction, le premier envoi, et le plus haut compte de sondages atteint.
fn face_a_un_muet(bout: &mut Connection, horloge: u64) -> (Option<u64>, Option<u64>, u32) {
    let mut place = std::vec![0_u8; 1_500];
    let mut maintenant = horloge;
    let mut sondages = 0_u32;
    let mut premier_envoi = None;
    for _ in 0..1_000_u32 {
        let Some(quand) = bout.deadline(maintenant) else {
            return (None, premier_envoi, sondages);
        };
        maintenant = quand.max(maintenant.saturating_add(1));
        if bout.on_timeout(maintenant) {
            return (Some(maintenant), premier_envoi, sondages);
        }
        sondages = sondages.max(bout.sondages);
        while bout.poll_transmit(&mut place, maintenant).expect("émet") > 0 {
            premier_envoi.get_or_insert(maintenant);
        }
    }
    (None, premier_envoi, sondages)
}

/// La borne de §10.1 de RFC 9000 : l'inactivité, ou trois PTO SANS recul.
fn borne_d_inactivite(bout: &Connection) -> u64 {
    bout.idle_timeout().max(
        bout.rtt
            .pto(super::ACQUITTEMENT_MAX_US, 0)
            .saturating_mul(3),
    )
}

/// **UN PAIR MUET, DES DONNÉES EN VOL : LA CONNEXION S'ÉTEINT AU DÉLAI
/// D'INACTIVITÉ** (§10.1 de RFC 9000 ; contre-revue de sécurité du 2026-12-14,
/// M-A).
///
/// Le client a des paquets `1-RTT` en vol, et le serveur ne répond plus rien.
/// Chaque sondage échoit, double le suivant — et ne doit pas repousser
/// l'inactivité. **CONTRE-ÉPREUVE** : avec le PTO doublé dans le délai
/// d'inactivité, l'échéance recule à chaque sondage, et la connexion s'éteint
/// bien après la borne — ou jamais.
#[test]
fn un_pair_muet_avec_des_donnees_en_vol_s_eteint_a_l_inactivite() {
    let atelier = atelier("pto-muet-en-vol");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let numero = client.prochain[2];
    en_vol_applicatif(&mut client, numero, 4, horloge);
    let borne = borne_d_inactivite(&client);
    // §10.1 : le délai repart aussi au premier envoi qui sollicite après la
    // dernière réception — ici le premier sondage, puisque les paquets en vol
    // sont inscrits sans être émis.
    let (eteinte, premier_envoi, sondages) = face_a_un_muet(&mut client, horloge);
    let eteinte = eteinte.expect("la connexion s'éteint");
    assert!(sondages >= 3, "plusieurs sondages ont échu : {sondages}");
    let depart = premier_envoi.expect("un sondage est parti");
    assert!(
        eteinte <= depart.saturating_add(borne),
        "au délai d'inactivité, et non après : {} µs pour une borne de {borne}",
        eteinte.saturating_sub(depart)
    );
}

/// **LE MÊME, CÔTÉ SERVEUR** (contre-revue de la troisième passe, point 3) : un
/// serveur dont le client se tait, des données en vol, s'éteint lui aussi au
/// délai d'inactivité. C'est le cas qu'un client malveillant exploiterait pour
/// épuiser les connexions d'un serveur. **CONTRE-ÉPREUVE** : la même que
/// l'essai du client.
#[test]
fn un_serveur_face_a_un_client_muet_s_eteint_a_l_inactivite() {
    let atelier = atelier("pto-serveur-muet");
    let (_client, mut serveur, horloge) = face_a_face(&atelier.0);
    let numero = serveur.prochain[2];
    en_vol_applicatif(&mut serveur, numero, 4, horloge);
    let borne = borne_d_inactivite(&serveur);
    let (eteinte, premier_envoi, sondages) = face_a_un_muet(&mut serveur, horloge);
    let eteinte = eteinte.expect("la connexion s'éteint");
    assert!(sondages >= 3, "plusieurs sondages ont échu : {sondages}");
    let depart = premier_envoi.expect("un sondage est parti");
    assert!(
        eteinte <= depart.saturating_add(borne),
        "au délai d'inactivité, et non après : {} µs pour une borne de {borne}",
        eteinte.saturating_sub(depart)
    );
}

/// **UN PAIR MUET, RIEN EN VOL : LA CONNEXION S'ÉTEINT AU DÉLAI
/// D'INACTIVITÉ**, sans un sondage (contre-revue de la troisième passe, point
/// 3). Rien ne sollicite en vol : aucun délai de sondage n'est armé (§6.2.1 de
/// RFC 9002), et seule l'inactivité échoit. **SANS CONTRE-ÉPREUVE PROPRE** :
/// aucun correctif de cette passe ne change ce chemin ; l'essai le garde.
#[test]
fn un_pair_muet_sans_rien_en_vol_s_eteint_a_l_inactivite() {
    let atelier = atelier("pto-muet-sans-vol");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let borne = borne_d_inactivite(&client);
    let (eteinte, premier_envoi, sondages) = face_a_un_muet(&mut client, horloge);
    let eteinte = eteinte.expect("la connexion s'éteint");
    assert_eq!(sondages, 0, "rien en vol, rien à sonder");
    assert_eq!(premier_envoi, None, "rien ne part");
    assert!(
        eteinte <= horloge.saturating_add(borne),
        "au délai d'inactivité : {} µs pour une borne de {borne}",
        eteinte.saturating_sub(horloge)
    );
}

/// Sert les échéances de `bout` EXACTEMENT à l'instant que rend `deadline()` —
/// sans pousser l'horloge d'une microseconde —, en émettant à chaque réveil.
/// Rend le nombre de réveils où `deadline()` a rendu l'instant même qu'on
/// venait de servir (une attente active), et si la connexion s'est éteinte.
fn attentes_actives(bout: &mut Connection, depuis: u64) -> (u32, bool) {
    let mut place = std::vec![0_u8; 1_500];
    let mut maintenant = depuis;
    let mut servi = None;
    let mut a_vide = 0_u32;
    for _ in 0..1_000_u32 {
        let Some(quand) = bout.deadline(maintenant) else {
            return (a_vide, false);
        };
        if servi == Some(quand) {
            a_vide = a_vide.saturating_add(1);
        }
        maintenant = quand;
        servi = Some(quand);
        if bout.on_timeout(maintenant) {
            return (a_vide, true);
        }
        while bout.poll_transmit(&mut place, maintenant).expect("émet") > 0 {}
    }
    (a_vide, false)
}

/// **AU PLAFOND, UNE FERMETURE NE RÉVEILLE PAS À VIDE** (revue de la troisième
/// passe, point 1).
///
/// Des données en vol, le compte des sondages au plafond (`SONDAGES_MAX`, posé
/// directement : y monter en servant les échéances demanderait un pair qui
/// parle sans acquitter, pour tenir l'inactivité), puis la fermeture au moment
/// même où le sondage échoit. En fermeture, aucun `PING` ne part : le sondage
/// n'émet rien. **LA VERSION PRÉCÉDENTE ARMAIT ENCORE LE SONDAGE**, à `parti_a
/// + 1024 × PTO` — un instant passé que plus rien ne faisait avancer, puisque
/// le compte ne doublait plus. `deadline()` rendait `maintenant` sans fin.
///
/// **CONTRE-ÉPREUVES** : sans la garde d'état, `deadline()` rend l'échéance
/// du sondage au lieu de la fin de la fermeture ; sans elle ET sans le départ
/// de l'échéance au dernier sondage échu — l'état d'avant cette passe —, cet
/// essai compte des réveils à vide.
#[test]
fn au_plafond_une_fermeture_ne_reveille_pas_a_vide() {
    let atelier = atelier("pto-plafond-fermeture");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let numero = client.prochain[2];
    en_vol_applicatif(&mut client, numero, 4, horloge);
    client.sondages = super::SONDAGES_MAX;
    let echeance = client.emis[2]
        .pto_deadline(&client.rtt, super::ACQUITTEMENT_MAX_US, client.sondages)
        .expect("un sondage est armé");
    assert_eq!(
        client.deadline(horloge),
        Some(echeance),
        "le sondage d'abord"
    );
    client.close(TransportError::NoError, echeance);
    // En fermeture, aucun sondage n'est armé : la seule échéance est la fin
    // de la fermeture, trois délais de base plus loin (§10.2 de RFC 9000).
    assert_eq!(
        client.deadline(echeance),
        Some(
            echeance.saturating_add(
                client
                    .rtt
                    .pto(super::ACQUITTEMENT_MAX_US, 0)
                    .saturating_mul(3)
            )
        ),
        "pas de sondage en fermeture"
    );
    let (a_vide, eteinte) = attentes_actives(&mut client, echeance);
    assert_eq!(a_vide, 0, "aucun réveil à vide");
    assert!(eteinte, "la fermeture s'achève");
}

/// **AU PLAFOND, UN SONDAGE QUI PART AILLEURS NE RÉVEILLE PAS À VIDE** (revue
/// de la troisième passe, point 1, variante du serveur).
///
/// Pendant la poignée de main, le serveur a du `1-RTT` en vol. Ses échéances
/// `Initial`, `Handshake` et applicative échoient au même réveil : le sondage
/// est alors celui de l'`Initial` (`sondage_initial`), et l'espace applicatif
/// n'émet rien. Son échéance, au plafond, ne bougeait plus : `deadline()`
/// rendait l'instant même qu'on venait de servir. **CONTRE-ÉPREUVE** : sans
/// le départ de l'échéance au dernier sondage échu, cet essai compte des
/// réveils à vide.
#[test]
fn au_plafond_un_sondage_parti_ailleurs_ne_reveille_pas_a_vide() {
    let (_atelier, mut serveur, mut client, horloge) =
        apres_le_client_hello("pto-plafond-ailleurs");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    // Un trajet court : le délai `Initial` au plafond tombe bien avant
    // l'inactivité.
    serveur.rtt = ams_proto_quic::Rtt::new();
    serveur.rtt.sample(1_000, 0, super::ACQUITTEMENT_MAX_US);
    let numero = serveur.prochain[2];
    en_vol_applicatif(&mut serveur, numero, 1, horloge);
    serveur.sondages = super::SONDAGES_MAX;
    // Le client parle quand TOUTES les échéances sont passées — l'applicative
    // comprise — et rouvre le budget : le sondage `Initial` peut partir.
    let reveil = horloge
        .saturating_add(
            serveur
                .rtt
                .pto(super::ACQUITTEMENT_MAX_US, super::SONDAGES_MAX),
        )
        .saturating_add(1);
    assert!(
        reveil < horloge.saturating_add(serveur.idle_timeout()),
        "avant l'inactivité"
    );
    let mut datagramme = Vec::new();
    client.poser(&mut datagramme, Space::Initial, &[0x01]);
    datagramme.resize(1_200, 0);
    serveur.on_datagram(&mut datagramme, reveil).expect("lu");
    let (a_vide, _eteinte) = attentes_actives(&mut serveur, reveil);
    assert_eq!(a_vide, 0, "aucun réveil à vide");
}

/// **LE RECUL DES SONDAGES EST PLAFONNÉ** (contre-revue de sécurité du
/// 2026-12-14, M-A) : au plafond, un sondage de plus ne double plus rien.
/// **CONTRE-ÉPREUVE** : sans le `min(SONDAGES_MAX)`, le compte dépasse le
/// plafond.
#[test]
fn le_recul_des_sondages_est_plafonne() {
    let atelier = atelier("pto-plafond");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    let numero = client.prochain[2];
    en_vol_applicatif(&mut client, numero, 1, horloge);
    client.sondages = super::SONDAGES_MAX;
    let echeance = client.emis[2]
        .pto_deadline(&client.rtt, super::ACQUITTEMENT_MAX_US, client.sondages)
        .expect("un sondage est armé");
    assert!(!client.on_timeout(echeance));
    assert!(client.sonder, "le sondage a échu");
    assert_eq!(client.sondages, super::SONDAGES_MAX);
}

/// **EN FERMETURE, LE SONDAGE `Initial` EST TENU POUR FAIT** (contre-revue de
/// sécurité du 2026-12-14, m-i) : seul le `CONNECTION_CLOSE` part, aucun `PING`
/// ne le portera. **CONTRE-ÉPREUVES** : sans la clause de fermeture, il reste dû
/// jusqu'à l'extinction ; sans la garde du `PING` en fermeture, un `PING` part à
/// côté du `CONNECTION_CLOSE`.
#[test]
fn en_fermeture_le_sondage_initial_est_tenu_pour_fait() {
    let (_atelier, mut serveur, _client, horloge) = apres_le_client_hello("pto-fermeture");
    let mut place = std::vec![0_u8; 1_500];
    while serveur.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    serveur.sonder = true;
    serveur.sondage_initial = true;
    serveur.close(TransportError::ProtocolViolation, horloge);
    let en_vol = serveur.en_vol_des_espaces();
    assert!(serveur.poll_transmit(&mut place, horloge).expect("émet") > 0);
    // §10.2.1 de RFC 9000 : seul le `CONNECTION_CLOSE` part, qui ne sollicite
    // pas et n'entre donc pas en vol. Un `PING` à côté y entrerait.
    assert_eq!(
        serveur.en_vol_des_espaces(),
        en_vol,
        "aucun `PING` en fermeture"
    );
    assert!(!serveur.sonder, "tenu pour fait");
    assert!(!serveur.sondage_initial);
}

/// **UN `ACK` QUI N'ACQUITTE RIEN DE NEUF NE REPOUSSE PAS LE SONDAGE** (annexe
/// A.7 de RFC 9002 ; contre-revue de sécurité du 2026-12-14, m-ii).
///
/// Le client a son `ClientHello` acquitté et attend, sans rien en vol : son
/// sondage anti-interblocage est armé. Le même `ACK`, répété plus tard, ne doit
/// pas le repousser — sinon un pair le tiendrait à distance à volonté.
/// **CONTRE-ÉPREUVE** : avec l'ancre réarmée sur tout `ACK`, l'échéance recule,
/// et cet essai échoue.
#[test]
fn un_acquittement_sans_rien_de_neuf_ne_repousse_pas_le_sondage() {
    let atelier = atelier("pto-ack-repete");
    let (mut client, mut serveur, horloge) = premier_vol(&atelier.0, INACTIVITE_US);
    livrer(&mut client, &mut serveur, horloge);
    let mut place = std::vec![0_u8; 1_500];
    let ecrit = serveur.poll_transmit(&mut place, horloge).expect("émet");
    let mut seul = seul_l_initial(place.get(..ecrit).expect("écrit"));
    client.on_datagram(&mut seul, horloge).expect("lu");
    let avant = client
        .sondage_anti_interblocage()
        .expect("le client attend, sans rien en vol");
    let deja = client.emis[0]
        .largest_acked()
        .expect("le `ClientHello` est acquitté");

    client
        .sur_un_acquittement(
            &acquitte(deja, 0),
            Space::Initial,
            horloge.saturating_add(500_000),
        )
        .expect("un `ACK` répété se lit");
    assert_eq!(client.sondage_anti_interblocage(), Some(avant));
}

/// **LA PÉRIODE DE FERMETURE NE SUIT PAS LE RECUL** (§10.2 de RFC 9000 ;
/// contre-revue de sécurité du 2026-12-14, M-A) : trois fois le délai de base,
/// même après dix sondages sans réponse. **CONTRE-ÉPREUVE** : avec le PTO doublé,
/// la fin de la fermeture recule de mille vingt-quatre fois, et cet essai
/// échoue.
#[test]
fn la_fermeture_ne_suit_pas_le_recul() {
    let atelier = atelier("pto-fermeture-recul");
    let (mut client, _serveur, horloge) = face_a_face(&atelier.0);
    client.sondages = super::SONDAGES_MAX;
    client.close(TransportError::NoError, horloge);
    let mut place = std::vec![0_u8; 1_500];
    while client.poll_transmit(&mut place, horloge).expect("émet") > 0 {}
    let borne = horloge.saturating_add(
        client
            .rtt
            .pto(super::ACQUITTEMENT_MAX_US, 0)
            .saturating_mul(3),
    );
    let mut maintenant = horloge;
    let mut eteinte = false;
    while let Some(quand) = client.deadline(maintenant) {
        assert!(quand <= borne, "la fermeture dure trois délais de base");
        maintenant = quand.max(maintenant.saturating_add(1));
        if client.on_timeout(maintenant) {
            eteinte = true;
            break;
        }
    }
    assert!(eteinte, "la connexion s'éteint à la fin de sa fermeture");
}

/// **EN FERMETURE, UN `HANDSHAKE_DONE` DÛ NE PART PLUS** (§10.2.1 de RFC 9000 ;
/// revue de la troisième passe, point 4) : seul le `CONNECTION_CLOSE` part. Il
/// partait à côté, et sollicitait. **CONTRE-ÉPREUVE** : sans la remise à faux
/// de `a_confirmer` dans `close_with`, le `HANDSHAKE_DONE` entre en vol, et cet
/// essai échoue.
#[test]
fn en_fermeture_le_handshake_done_ne_part_plus() {
    let atelier = atelier("pto-fermeture-confirmation");
    let (_client, mut serveur, horloge) = face_a_face(&atelier.0);
    serveur.a_confirmer = true;
    serveur.close(TransportError::NoError, horloge);
    let en_vol = serveur.en_vol_des_espaces();
    let mut place = std::vec![0_u8; 1_500];
    assert!(serveur.poll_transmit(&mut place, horloge).expect("émet") > 0);
    assert_eq!(
        serveur.en_vol_des_espaces(),
        en_vol,
        "seul le `CONNECTION_CLOSE` part, qui ne sollicite pas"
    );
    assert!(!serveur.a_confirmer);
}
