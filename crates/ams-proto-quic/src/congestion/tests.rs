// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ce que le contrôle de congestion a le droit de faire.

use super::{
    Congestion, INITIAL_WINDOW, MAX_DATAGRAM_SIZE, MINIMUM_WINDOW, PACKET_THRESHOLD,
    PERSISTENT_CONGESTION_THRESHOLD, is_lost, time_threshold,
};
use crate::rtt::{GRANULARITY_US, Rtt};

/// Une estimation avec un aller-retour connu de cent millisecondes.
fn rtt_de(microsecondes: u64) -> Rtt {
    let mut rtt = Rtt::new();
    rtt.sample(microsecondes, 0, 0);
    rtt
}

/// **LA FENÊTRE DE DÉPART EST CELLE DE §7.2** : dix datagrammes, bornés à
/// quatorze kibioctets et demi.
#[test]
fn la_fenetre_de_depart_est_celle_de_la_rfc() {
    assert_eq!(INITIAL_WINDOW, 12_000, "dix fois mille deux cents");
    assert_eq!(MINIMUM_WINDOW, 2_400);
    let controle = Congestion::new();
    assert_eq!(controle.window(), INITIAL_WINDOW);
    assert_eq!(controle.in_flight(), 0);
    assert_eq!(controle.available(), INITIAL_WINDOW);
    assert!(controle.in_slow_start(), "rien n'est encore arrivé");
    assert_eq!(Congestion::default(), controle);
}

/// **ZÉRO N'EST PAS UNE FAUTE** : c'est une fenêtre pleine, et l'émetteur attend
/// un acquittement.
#[test]
fn une_fenetre_pleine_ne_laisse_rien_passer() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    assert_eq!(controle.available(), 0);
    assert_eq!(controle.in_flight(), INITIAL_WINDOW);
    // Un envoi de plus ne rend pas la fenêtre négative.
    controle.on_sent(10_000);
    assert_eq!(controle.available(), 0);
}

/// **EN DÉMARRAGE LENT, LA FENÊTRE DOUBLE À CHAQUE ALLER-RETOUR** : on trouve la
/// capacité du chemin en quelques allers-retours plutôt qu'en quelques minutes.
#[test]
fn le_demarrage_lent_double_la_fenetre() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_acked(INITIAL_WINDOW, 1_000);
    assert_eq!(controle.window(), INITIAL_WINDOW.saturating_mul(2));
    assert_eq!(controle.in_flight(), 0);
    assert!(controle.in_slow_start());
}

/// **APRÈS UNE PERTE, ON CROÎT D'UN DATAGRAMME PAR ALLER-RETOUR.** C'est lent
/// exprès : l'augmentation additive contre la diminution multiplicative est ce
/// qui fait converger plusieurs émetteurs vers une part équitable.
#[test]
fn apres_une_perte_la_croissance_devient_additive() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_lost(1_200, 500, 1_000);
    let apres = controle.window();
    assert_eq!(apres, INITIAL_WINDOW / 2, "la moitié");
    assert!(!controle.in_slow_start(), "le seuil est posé");

    // Un aller-retour complet acquitté fait gagner un datagramme, pas plus.
    let mut acquitte = 0_u64;
    while acquitte < apres {
        controle.on_acked(1_200, 10_000);
        acquitte = acquitte.saturating_add(1_200);
    }
    let gagne = controle.window().saturating_sub(apres);
    assert!(
        gagne >= MAX_DATAGRAM_SIZE / 2 && gagne <= MAX_DATAGRAM_SIZE.saturating_mul(2),
        "un aller-retour a fait gagner {gagne} octets"
    );
}

/// **UNE RAFALE PERDUE EST UN ÉVÉNEMENT DE CONGESTION, PAS DIX** (§7.3.2).
/// Diviser une fois par paquet ramènerait la fenêtre au minimum sur la première
/// rafale venue.
#[test]
fn une_rafale_perdue_ne_divise_qu_une_fois() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    // Dix paquets envoyés avant l'instant 1 000, tous perdus.
    for _ in 0..10_u8 {
        controle.on_lost(1_200, 500, 1_000);
    }
    assert_eq!(
        controle.window(),
        INITIAL_WINDOW / 2,
        "une seule division pour toute la rafale"
    );

    // Une perte d'un paquet envoyé APRÈS la période, en revanche, en est une
    // autre.
    controle.on_sent(1_200);
    controle.on_lost(1_200, 2_000, 3_000);
    assert_eq!(controle.window(), INITIAL_WINDOW / 4);
}

/// **LA FENÊTRE NE DESCEND PAS SOUS DEUX DATAGRAMMES** : en deçà, on ne pourrait
/// plus envoyer un paquet plein, et le contrôle deviendrait un arrêt de service.
#[test]
fn la_fenetre_ne_descend_pas_sous_le_minimum() {
    let mut controle = Congestion::new();
    let mut instant = 1_000_u64;
    for _ in 0..20_u8 {
        controle.on_sent(1_200);
        controle.on_lost(1_200, instant, instant.saturating_add(1));
        instant = instant.saturating_add(10_000);
    }
    assert_eq!(controle.window(), MINIMUM_WINDOW);
}

/// **UN PAQUET ACQUITTÉ ENVOYÉ AVANT LA FIN DE LA RÉCUPÉRATION NE FAIT PAS
/// CROÎTRE LA FENÊTRE** (§7.3.2) : il était déjà en vol quand la congestion
/// s'est produite, et ne prouve rien du nouveau régime.
#[test]
fn un_acquittement_pendant_la_recuperation_ne_fait_pas_croitre() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_lost(1_200, 500, 1_000);
    let apres = controle.window();

    // Acquittement daté DANS la période de récupération.
    controle.on_acked(1_200, 1_000);
    assert_eq!(controle.window(), apres, "rien n'a bougé");
    assert!(controle.in_flight() < INITIAL_WINDOW, "le vol a diminué");

    // Et un acquittement d'après la période, lui, compte — une fenêtre entière
    // fait gagner un datagramme.
    controle.on_acked(apres, 1_001);
    assert!(controle.window() > apres);
}

/// **UNE CONGESTION PERSISTANTE N'EST PAS UNE PERTE DE PLUS** (§7.6) : rien
/// n'est passé pendant plusieurs allers-retours, le chemin a changé ou il est
/// coupé.
#[test]
fn une_congestion_persistante_repart_de_zero() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_acked(INITIAL_WINDOW, 1_000);
    controle.on_lost(1_200, 2_000, 3_000);
    assert!(!controle.in_slow_start());

    controle.on_persistent_congestion();
    assert_eq!(controle.window(), MINIMUM_WINDOW);
    assert!(
        controle.in_slow_start(),
        "on ne sait plus rien du chemin : on recommence à chercher"
    );

    // Et la durée est trois délais de retransmission.
    let rtt = rtt_de(100_000);
    assert_eq!(
        Congestion::persistent_congestion_duration(&rtt, 25_000),
        rtt.pto(25_000, 0)
            .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD)
    );
}

/// **NEUF HUITIÈMES, ET NON UN** (§6.1.2) : le huitième de marge paie le
/// réordonnancement ordinaire.
#[test]
fn le_seuil_de_temps_laisse_un_huitieme_de_marge() {
    let rtt = rtt_de(80_000);
    assert_eq!(time_threshold(&rtt), 90_000, "neuf huitièmes de 80 ms");

    // Le plancher de granularité empêche un seuil plus court que l'horloge.
    let court = rtt_de(1);
    assert_eq!(time_threshold(&court), GRANULARITY_US);

    // Et c'est le PLUS GRAND des deux aller-retours qui compte : un pic récent
    // ne doit pas faire déclarer perdu ce qui vient de traverser.
    let mut pic = Rtt::new();
    pic.sample(10_000, 0, 0);
    pic.sample(400_000, 0, 0);
    assert!(
        time_threshold(&pic) >= 400_000_u64.saturating_mul(9).saturating_div(8),
        "le dernier échantillon compte s'il est le plus grand"
    );
}

/// **TROIS PAQUETS D'ÉCART** (§6.1.1) : en deçà, le réordonnancement ordinaire
/// passerait pour une perte.
#[test]
fn le_seuil_de_paquets_tolere_le_reordonnancement() {
    let rtt = rtt_de(100_000);
    // Deux d'écart : c'est du désordre, pas une perte.
    assert!(!is_lost(8, 1_000, 10, 1_001, &rtt));
    // Trois d'écart : c'en est une.
    assert!(is_lost(7, 1_000, 10, 1_001, &rtt));
    assert_eq!(PACKET_THRESHOLD, 3);

    // Un paquet PLUS RÉCENT que le plus grand acquitté n'est pas en cause.
    assert!(!is_lost(11, 1_000, 10, 1_001, &rtt));
}

/// **LE SEUIL DE TEMPS VOIT CE QUE LE SEUIL DE PAQUETS NE VOIT PAS** : le
/// dernier paquet d'un échange n'a aucun successeur pour le déclarer perdu.
#[test]
fn le_seuil_de_temps_voit_le_dernier_paquet() {
    let rtt = rtt_de(80_000);
    let seuil = time_threshold(&rtt);
    // Un seul paquet d'écart : le seuil de paquets ne dit rien.
    assert!(!is_lost(
        9,
        1_000,
        10,
        1_000_u64.saturating_add(seuil / 2),
        &rtt
    ));
    // Mais passé le seuil de temps, il est perdu.
    assert!(is_lost(9, 1_000, 10, 1_000_u64.saturating_add(seuil), &rtt));
}

/// **UN ESPACE JETÉ SORT DU VOL SANS TOUCHER À LA FENÊTRE** (§6.4 et §A.11 de
/// RFC 9002 ; revue de sécurité du 2026-12-13, m-a).
///
/// Acquitter les mêmes octets ferait croître la fenêtre en démarrage lent ; les
/// jeter ne la change pas, et ne divise rien non plus.
#[test]
fn un_espace_jete_sort_du_vol_sans_toucher_a_la_fenetre() {
    let mut controle = Congestion::new();
    controle.on_sent(3_600);
    let avant = controle;
    controle.on_discarded(2_400);
    assert_eq!(controle.in_flight(), 1_200);
    assert_eq!(
        controle.window(),
        avant.window(),
        "ni croissance, ni division"
    );
    assert!(controle.in_slow_start());
    // Au-delà du vol : rien de négatif.
    controle.on_discarded(5_000);
    assert_eq!(controle.in_flight(), 0);
    assert_eq!(controle.window(), INITIAL_WINDOW);
}

/// **DEUX PERTES DANS DEUX PÉRIODES SUCCESSIVES : DEUX DIVISIONS** (§7.3.2 et
/// annexe B.8 de RFC 9002) — à condition de recevoir les VRAIS instants.
///
/// L'appelant passait `0, 0` (revue de sécurité du 2026-12-14) : la période
/// commençait à zéro, et toute perte suivante s'y voyait couverte. Ce module-ci
/// faisait déjà ce qu'il fallait des instants qu'on lui donnait ; l'essai qui
/// échoue sans la correction vit chez l'appelant (`ams-quic-tls`).
#[test]
fn deux_periodes_successives_divisent_deux_fois() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_lost(1_200, 1_000, 2_000);
    assert_eq!(controle.window(), INITIAL_WINDOW / 2);
    // Parti à 2 500, après le début de la première période (2 000).
    controle.on_lost(1_200, 2_500, 3_000);
    assert_eq!(controle.window(), INITIAL_WINDOW / 4);

    // L'appel fautif d'autrefois : la seconde perte n'aurait rien divisé.
    let mut fautif = Congestion::new();
    fautif.on_sent(INITIAL_WINDOW);
    fautif.on_lost(1_200, 0, 0);
    fautif.on_lost(1_200, 0, 0);
    assert_eq!(fautif.window(), INITIAL_WINDOW / 2, "une seule division");
}

/// **UN ACQUITTEMENT SE JUGE SUR L'INSTANT D'ENVOI DU PAQUET** (§7.3.2, annexe
/// B.5) : parti avant le début de la récupération, il ne fait rien croître, même
/// acquitté longtemps après.
#[test]
fn un_acquittement_se_juge_sur_l_instant_d_envoi() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_lost(1_200, 500, 1_000);
    let apres = controle.window();
    controle.on_acked(1_200, 999);
    assert_eq!(controle.window(), apres, "parti avant le début");
    controle.on_acked(1_200, 1_000);
    assert_eq!(controle.window(), apres, "parti à l'instant même du début");
    // Parti après : il compte. Une fenêtre entière acquittée fait gagner un
    // datagramme (voir `l_evitement_croit_d_un_datagramme_par_fenetre`).
    controle.on_acked(apres, 1_001);
    assert!(controle.window() > apres, "parti après");
}

/// **EN ÉVITEMENT, UNE FENÊTRE DE PLUSIEURS MÉGAOCTETS CROÎT ENCORE** — d'un
/// datagramme par fenêtre acquittée, paquet par paquet (§7.3.3 ; revue de
/// sécurité du 2026-12-14, m1).
///
/// `on_acked` est appelé pour chaque paquet. La formule de §7.3.3 calculée
/// paquet par paquet, `1200 × 1200 / fenêtre`, vaut zéro dès que la fenêtre
/// dépasse 1 440 000 octets : la fenêtre restait figée, quel que soit le débit
/// acquitté. **CONTRE-ÉPREUVE** : sans le cumul `acquittes_en_evitement`, cet
/// essai échoue (gain nul).
#[test]
fn l_evitement_croit_d_un_datagramme_par_fenetre() {
    let mut controle = Congestion::new();
    // Démarrage lent jusqu'à une dizaine de mégaoctets.
    while controle.window() < 10_000_000 {
        let fenetre = controle.window();
        controle.on_sent(fenetre);
        controle.on_acked(fenetre, 1_000);
    }
    // Une perte : la fenêtre se divise, et l'on passe en évitement.
    controle.on_sent(1_200);
    controle.on_lost(1_200, 1_000, 2_000);
    assert!(!controle.in_slow_start());
    let depart = controle.window();
    assert!(depart > 4_000_000, "une fenêtre de plusieurs mégaoctets");

    // Une fenêtre entière, acquittée paquet par paquet, tous partis après le
    // début de la récupération.
    let mut acquitte = 0_u64;
    while acquitte < depart {
        controle.on_sent(1_200);
        controle.on_acked(1_200, 3_000);
        acquitte = acquitte.saturating_add(1_200);
    }
    assert_eq!(
        controle.window(),
        depart.saturating_add(MAX_DATAGRAM_SIZE),
        "un datagramme gagné par fenêtre acquittée"
    );
    // Et la suivante en fait gagner un autre : le reliquat est gardé.
    let suivante = controle.window();
    let mut acquitte = 0_u64;
    while acquitte < suivante {
        controle.on_sent(1_200);
        controle.on_acked(1_200, 3_000);
        acquitte = acquitte.saturating_add(1_200);
    }
    assert_eq!(
        controle.window(),
        suivante.saturating_add(MAX_DATAGRAM_SIZE)
    );
}

/// **UNE HORLOGE QUI RECULE N'OUVRE PAS DEUX PÉRIODES POUR UNE RAFALE** (revue
/// de sécurité du 2026-12-14, m2).
///
/// La perte est constatée à 50, mais le paquet perdu était parti à 100 : une
/// horloge non monotone. Le début de la période est borné par l'envoi, et un
/// autre paquet de la même rafale, parti à 80, reste couvert. **CONTRE-ÉPREUVE**
/// : avec `Some(instant)` au lieu de `Some(instant.max(envoye_a))`, la période
/// commence à 50, et la seconde perte divise une seconde fois.
#[test]
fn une_horloge_qui_recule_ne_divise_pas_deux_fois() {
    let mut controle = Congestion::new();
    controle.on_sent(INITIAL_WINDOW);
    controle.on_lost(1_200, 100, 50);
    assert_eq!(controle.window(), INITIAL_WINDOW / 2);
    controle.on_lost(1_200, 80, 120);
    assert_eq!(
        controle.window(),
        INITIAL_WINDOW / 2,
        "parti avant le paquet qui a ouvert la période : même rafale"
    );
}
