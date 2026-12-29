#!/usr/bin/env bash
#
# check-fuzz — toutes les cibles de fuzz existent-elles, se formatent-elles, et
# compilent-elles ?
#
# # Pourquoi ce script existe
#
# La crate de fuzz vit HORS DU WORKSPACE (voir `fuzz/README.md` : deux
# toolchains, deux LLVM, et un gate de couverture qui ne pourrait plus conclure).
# La conséquence tient en une phrase : `cargo build --workspace` ne la touche
# pas. Une cible qui cesse de compiler ne se voit donc ni au build, ni aux tests,
# ni au clippy — seulement en intégration continue, après un `push`.
#
# **C'est arrivé deux fois**, les deux fois en changeant un trait que les cibles
# implémentent. La première, la cible était en plus absente de la liste du
# smoke-test, et ne compilait plus depuis deux commits sans que rien ne le dise.
#
# # Ce que ce script vérifie
#
#   1. La LISTE des cibles coïncide avec les `[[bin]]` de `fuzz/Cargo.toml`.
#      Une cible ajoutée sans être inscrite ici ne serait jamais lancée, et le
#      gate resterait vert en ne l'ayant pas examinée.
#   2. Le TABLEAU de `fuzz/README.md` décrit exactement ces cibles-là. Une
#      cible qu'aucune ligne ne décrit est une cible que personne ne sait lire.
#   3. Les GRAINES sont écrites à la main. Une trouvaille de libFuzzer qui s'y
#      serait glissée — son nom est le SHA-1 de son contenu — fait échouer :
#      sa place est `corpus/`, qui est VERSIONNÉ à part.
#   4. Elles sont FORMATÉES — `cargo fmt --all` à la racine ne les touche pas.
#   5. TOUTES les cibles compilent.
#   6. Avec `--smoke`, chacune tourne vingt secondes sur ses graines —
#      `AMS_FUZZ_SECONDES` en décide autrement, pour une campagne plus longue.
#
# # ET `--minimiser`, QUI EST CE QUI REND LE CORPUS VERSIONNABLE
#
# libFuzzer garde TOUTE entrée qui apporte un chemin, y compris des milliers de
# variantes qui couvrent le même : treize campagnes de vingt secondes avaient
# laissé 135 000 fichiers. `cargo fuzz cmin` ne garde qu'un représentant par
# ensemble de chemins, et ramène cela à moins d'un sixième.
#
# **À PASSER AVANT DE COMMITTER**, jamais après : un corpus qui enfle sans être
# réduit finit par coûter plus de temps qu'il n'en fait gagner, et l'historique
# garde ce qu'on y met.
#
# La mesure est en OCTETS et non en blocs. Un fichier de corpus fait quelques
# dizaines d'octets ; avec des blocs de 4 Kio, `du -sh` annonçait 536 Mo pour
# 45 Mo de contenu. Git stocke le contenu.
#
# La liste vit ICI et non dans le workflow : la CI appelle ce script, et l'on
# peut donc lancer en local exactement ce qu'elle lancera. Un contrôle qu'on ne
# peut pas rejouer chez soi est un contrôle qu'on découvre en CI.
#
# # ET LES MÊMES DRAPEAUX QU'EN INTÉGRATION CONTINUE
#
# Le workflow pose `RUSTFLAGS: -D warnings` pour tout le travail. Ce script ne le
# posait pas : un `unused import` dans une cible passait donc en local et
# échouait après le `push`. « On peut lancer en local ce que la CI lancera »
# n'est vrai que si les drapeaux suivent — sans quoi c'est le même script, et
# pas la même épreuve.
#
# Chaque cible a ses graines, qu'aucune convention de nommage ne devine :
# `fuzz_ams_mime_parse` se sème avec `seeds/mime`. D'où la table.

set -euo pipefail

# Les mêmes que le workflow, pour que l'épreuve locale soit celle de la CI.
export RUSTFLAGS="${RUSTFLAGS:--D warnings}"

smoke=0
minimiser=0
case "${1-}" in
    --smoke) smoke=1 ;;
    --minimiser) minimiser=1 ;;
    "") ;;
    *)
        echo "usage : $(basename "$0") [--smoke | --minimiser]" >&2
        exit 2
        ;;
esac
secondes="${AMS_FUZZ_SECONDES-20}"

racine=$(cd "$(dirname "$0")/.." && pwd)
cd "$racine/fuzz"

# <cible> <répertoire de graines>
CIBLES=$(cat <<'TABLE'
fuzz_ams_mime_parse mime
fuzz_ams_mime_limits mime
fuzz_ams_mime_compose mime-compose
fuzz_ams_mime_digest mime-digest
fuzz_ams_mime_addresses mime-addresses
fuzz_ams_mime_bounce mime-bounce
fuzz_ams_authres authres
fuzz_ams_mime_received mime-received
fuzz_ams_queue queue
fuzz_ams_mtasts mtasts
fuzz_ams_tlsrpt tlsrpt
fuzz_ams_http_response http-response
fuzz_ams_mime_envelope mime-envelope
fuzz_ams_mime_structure mime-structure
fuzz_ams_mime_decode mime-decode
fuzz_ams_smtp_command smtp
fuzz_ams_smtp_limits smtp
fuzz_ams_smtp_reply smtp-reply
fuzz_ams_smtp_data smtp-data
fuzz_ams_smtp_chunk smtp-chunk
fuzz_ams_smtp_literal smtp-literal
fuzz_ams_smtp_dsn smtp-dsn
fuzz_ams_smtp_client smtp-client
fuzz_ams_session_smtp session
fuzz_ams_pop3 pop3
fuzz_ams_session_pop3 pop3-session
fuzz_ams_imap imap
fuzz_ams_imap_utf7 imap-utf7
fuzz_ams_imap_fetch imap-fetch
fuzz_ams_session_imap imap-session
fuzz_ams_http_head http-head
fuzz_ams_h2_frame h2-frame
fuzz_ams_h2_hpack h2-hpack
fuzz_ams_h2_connection h2-connection
fuzz_ams_h2_client h2-client
fuzz_ams_push push
fuzz_ams_attest attest
fuzz_ams_registre registre
fuzz_ams_quic_varint quic-varint
fuzz_ams_quic_packet quic-packet
fuzz_ams_h3_frame h3-frame
fuzz_ams_h3_connection h3-connection
fuzz_ams_h3_driver h3-driver
fuzz_ams_api_route api-route
fuzz_ams_api_token api-token
fuzz_ams_api_json api-json
fuzz_ams_session_http session-http
fuzz_ams_session_render session-render
fuzz_ams_quic_crypto quic-crypto
fuzz_ams_quic_receive quic-receive
fuzz_ams_quic_stream quic-stream
fuzz_ams_quic_streams quic-streams
fuzz_ams_quic_connection quic-connection
fuzz_ams_quic_handshake quic-handshake
fuzz_ams_quic_routing quic-routing
fuzz_ams_quic_emit quic-emit
fuzz_ams_quic_sent quic-sent
fuzz_ams_guard guard
fuzz_ams_index_name index
fuzz_ams_config config
fuzz_ams_access access
fuzz_ams_sasl sasl
fuzz_ams_submission submission
fuzz_ams_spf spf
fuzz_ams_asl_fiche asl-fiche
fuzz_ams_spf_eval spf-eval
fuzz_ams_spf_header spf-header
fuzz_ams_dns dns
fuzz_ams_dkim dkim
fuzz_ams_arc arc
fuzz_ams_dmarc dmarc
fuzz_ams_dmarc_report dmarc-report
fuzz_ams_suites suites
TABLE
)

listees=$(mktemp)
declarees=$(mktemp)

awk '{print $1}' <<< "$CIBLES" | sort > "$listees"
grep -A1 '^\[\[bin\]\]' Cargo.toml | sed -n 's/^name = "\(.*\)"/\1/p' | sort > "$declarees"

if ! diff -u "$declarees" "$listees"; then
    echo >&2
    echo "ÉCHEC : ce script et \`fuzz/Cargo.toml\` ne nomment pas les mêmes cibles." >&2
    echo "Celles qui manquent ici ne seraient jamais lancées, et le gate resterait" >&2
    echo "vert en ne les ayant pas examinées." >&2
    exit 1
fi

# ── ET LE TABLEAU DU README LES DÉCRIT TOUTES ───────────────────────────────
#
# Une cible qu'aucune ligne ne décrit est une cible que personne ne sait lire :
# ni ce qu'elle éprouve, ni pourquoi elle existe. Et un tableau qui n'en décrit
# qu'une partie est pire qu'un tableau absent — il laisse croire qu'il n'y a que
# ce qu'il montre. C'est arrivé : il en nommait vingt-neuf sur soixante et une,
# et rien ne le disait.
decrites=$(mktemp)
trap 'rm -f "$listees" "$declarees" "$decrites"' EXIT
grep -oE '^\| `fuzz_ams_[a-z0-9_]+`' README.md | tr -d '|` ' | sort > "$decrites"

if ! diff -u "$decrites" "$listees"; then
    echo >&2
    echo "ÉCHEC : le tableau de \`fuzz/README.md\` et la liste des cibles diffèrent." >&2
    echo "Une cible qu'aucune ligne ne décrit est une cible que personne ne sait" >&2
    echo "lire ; une ligne sans cible décrit ce qui n'existe plus." >&2
    exit 1
fi

echo "$(wc -l < "$listees") cible(s) : la liste coïncide avec \`Cargo.toml\`, et le"
echo "tableau de \`README.md\` les décrit toutes."

# ── LES GRAINES SONT ÉCRITES À LA MAIN, ET LEUR NOM DIT CE QU'ELLES VISENT ───
#
# libFuzzer écrit ses trouvailles dans le PREMIER répertoire de corpus qu'on lui
# donne, sous un nom qui est le SHA-1 de leur contenu. Ce script lui donne
# `corpus/<cible>` en premier — VERSIONNÉ, et c'est sa place : voir le commit
# « Le corpus de fuzz était jeté à chaque campagne ». Mais lancé à la main en
# l'oubliant :
#
#     cargo fuzz run <cible> seeds/<graines>     # ← le piège
#     cargo fuzz run <cible> corpus/<cible> seeds/<graines>   # ← ainsi
#
# il en déverse des centaines DANS les graines, et un `git add -A` les emporte.
# C'est arrivé : 656 fichiers dans un commit, retirés juste avant la poussée, et
# six autres, plus anciens, qui y dormaient depuis longtemps.
#
# Un répertoire de graines devient alors un dépotoir que personne ne relit,
# alors que sa raison d'être est l'inverse : quelques entrées NOMMÉES, dont le
# nom dit ce qu'elles visent, qu'un lecteur peut ouvrir et comprendre.
# `-regextype` EST UNE EXTENSION GNU, et `find` de BSD ne la connaît pas : sur
# macOS, cette ligne échouait par « unknown primary or operator », et le gate
# s'arrêtait là — après avoir annoncé que les soixante-six cibles étaient en
# ordre, ce qui lui donnait l'air d'avoir travaillé. C'est la même famille de
# pièges que `find -printf` et `head -n -1`, déjà payée deux fois dans ce dépôt :
# **le script qui garde la CI doit tourner là où on l'écrit**.
#
# `grep -E` sur les NOMS fait le même tri, et les deux `find` le connaissent.
egares=$(find seeds -type f | grep -E '/[0-9a-f]{40}$' | sort || true)
if [ -n "$egares" ]; then
    echo >&2
    echo "ÉCHEC : des trouvailles de libFuzzer se sont glissées dans \`seeds/\`." >&2
    echo >&2
    echo "$egares" >&2
    echo >&2
    echo "Un nom de quarante chiffres hexadécimaux est celui que libFuzzer donne" >&2
    echo "à ce qu'il trouve. Sa place est \`corpus/\`, qui est versionné à part —" >&2
    echo "et minimisé avant de l'être (\`check-fuzz.sh --minimiser\`)." >&2
    echo "Effacez-les, ou renommez celles qui méritent d'être des graines — une" >&2
    echo "graine porte un nom qui dit ce qu'elle vise." >&2
    exit 1
fi

# LE FORMATAGE AUSSI VIT HORS DU WORKSPACE. `cargo fmt --all` à la racine ne
# touche pas cette crate : un `cargo fmt` lancé là-haut laisse celle-ci non
# formatée, et la CI est alors la première à le voir — après un `push`. C'est
# exactement le genre d'aller-retour que ce script existe pour éviter.
echo "── formatage ────────────────────────────────────────────────────────────"
cargo fmt -- --check

# ── LA TOOLCHAIN, ET LA SEULE PERMISSION QU'ELLE REÇOIT ─────────────────────
#
# PLUS DE `+nightly` DEPUIS LE 2026-12-04 (ADR-207 du projet Air, D6). Le
# nightly employé ici était ROULANT : une troisième version de Rust, différente
# chaque jour, à côté du pin exact du workspace. `cargo fuzz` tourne désormais
# sur la toolchain épinglée — rustup la lit dans `../rust-toolchain.toml` en
# remontant depuis `fuzz/` —, et les options instables qu'il passe (les
# sanitizers, `-Zsanitizer=…`) sont permises par `RUSTC_BOOTSTRAP=1`.
#
# **POSÉ ICI, SUR LES SEULS APPELS À `cargo fuzz`, ET NULLE PART AILLEURS** :
# exporté pour tout le script, il couvrirait aussi le `cargo fmt` ci-dessus, et
# une option instable glissée ailleurs passerait sans qu'on l'ait nommée.
cargo_fuzz() {
    RUSTC_BOOTSTRAP=1 cargo fuzz "$@"
}

# ── CE QUI SUIT DEMANDE `cargo-fuzz`, ET LE DIT QUAND IL MANQUE ─────────────
#
# Même situation que `check-paquet` avec `dpkg-deb` : l'intégration continue l'a,
# une machine de développement ne l'a pas forcément, et les cibles se bâtissent
# pour `x86_64-unknown-linux-gnu` — ce qui suppose de surcroît un éditeur de
# liens pour cette cible.
#
# **UN GATE QUI ÉCHOUE FAUTE D'OUTIL APPREND À SON LECTEUR QUE SES ÉCHECS SONT
# NORMAUX**, et c'est la seule façon sûre de rendre un gate illisible. Il le dit
# donc, et ne prétend pas avoir éprouvé quoi que ce soit.
#
# Ce qui précède — la liste des cibles, le tableau du README, les graines
# égarées, le formatage — a bien tourné, lui. Et la COMPILATION des cibles n'est
# pas perdue pour autant : `check-compile` la fait dans le même passage de
# `check-tout`, et c'est elle qui attrape une cible qui ne suit plus un trait.
if ! cargo fuzz --version >/dev/null 2>&1; then
    echo
    echo "IGNORÉ : \`cargo-fuzz\` est absent de cette machine."
    echo
    echo "La compilation des cibles et la campagne n'ont donc RIEN éprouvé ici."
    echo "Elles tournent en intégration continue, où \`cargo-fuzz\` est posé —"
    echo "c'est là que leur verdict compte. En local :"
    echo
    echo "    cargo install cargo-fuzz"
    exit 0
fi

# ── POUR QUELLE CIBLE ON BÂTIT, ET POURQUOI CE N'EST PAS TOUJOURS CELLE DE LA CI
#
# L'intégration continue tourne sur `x86_64-unknown-linux-gnu`, et c'est là que
# le verdict compte. Une machine de développement, elle, n'a pas forcément la
# bibliothèque standard de cette cible — et ne l'aurait-elle que l'édition de
# liens d'un binaire Linux depuis macOS ne se fait pas.
#
# **ON BASCULE ALORS SUR L'HÔTE, ET CE N'EST PAS UN PIS-ALLER.** Les cibles de
# fuzz ne pilotent que des machines à états SANS ENTRÉE-SORTIE (C1) : elles ne
# touchent ni socket, ni fichier, ni horloge, et ne dépendent donc d'aucun
# service du système. Une entrée qui les fait paniquer ici les fait paniquer
# là-bas, et réciproquement. Ce qui change d'une cible à l'autre, c'est la
# VITESSE de la campagne, pas ce qu'elle peut trouver.
#
# Ce qu'on refuse, en revanche, c'est de faire échouer la barrière parce que la
# cible de la CI manque : ce serait apprendre au lecteur que ses échecs sont
# normaux — exactement ce que la garde sur `cargo-fuzz` ci-dessus évite.
CIBLE_FUZZ=x86_64-unknown-linux-gnu
# Sans `--toolchain` : depuis `fuzz/`, rustup résout la toolchain épinglée du
# dépôt, celle-là même que `cargo fuzz` emploiera.
if ! rustup target list --installed 2>/dev/null \
    | grep -qx "$CIBLE_FUZZ"; then
    hote=$(rustc -vV 2>/dev/null | awk '/^host: /{print $2}')
    if [ -z "$hote" ]; then
        echo
        echo "IGNORÉ : ni la cible \`$CIBLE_FUZZ\`, ni un hôte identifiable."
        exit 0
    fi
    echo
    echo "La cible \`$CIBLE_FUZZ\` — celle de la CI — n'est pas posée ici."
    echo "On bâtit pour l'hôte, \`$hote\` : les cibles de fuzz ne pilotent que"
    echo "des machines à états sans entrée-sortie, et une entrée qui les fait"
    echo "paniquer le fait sur l'une comme sur l'autre."
    CIBLE_FUZZ=$hote
fi

# ── LA MINIMISATION, QUI NE COMPILE ET NE LANCE RIEN D'AUTRE ────────────────
if [ "$minimiser" -eq 1 ]; then
    avant_o=$(du -sb corpus 2>/dev/null | cut -f1 || echo 0)
    avant_f=$(find corpus -type f 2>/dev/null | wc -l)
    while read -r cible _; do
        echo "── $cible ───────────────────────────────────────────────────────"
        mkdir -p "corpus/$cible"
        cargo_fuzz cmin --target "$CIBLE_FUZZ" \
            "$cible" "corpus/$cible"
    done <<< "$CIBLES"
    apres_o=$(du -sb corpus | cut -f1)
    apres_f=$(find corpus -type f | wc -l)
    echo
    echo "corpus : $avant_f fichiers ($avant_o octets) → $apres_f ($apres_o octets)"
    exit 0
fi

# UN SEUL `cargo fuzz build` LES BÂTIT TOUTES, et c'est le contrôle qui manquait.
echo "── compilation ──────────────────────────────────────────────────────────"
cargo_fuzz build --target "$CIBLE_FUZZ"

if [ "$smoke" -eq 0 ]; then
    echo
    echo "OK : toutes les cibles compilent. (\`--smoke\` pour les faire tourner.)"
    exit 0
fi

# ── UN PLANTAGE TROUVÉ UNE FOIS NE S'OUBLIE PAS ─────────────────────────────
#
# libFuzzer écrit l'entrée fautive dans `artifacts/<cible>/` puis S'ARRÊTE. Il ne
# l'ajoute PAS au corpus : la campagne suivante ne la rejoue donc jamais, et ce
# script ne regardait pas ce répertoire. Un plantage y restait sans que rien ne le
# redise, pendant que le gate repassait au vert.
#
# Ce n'est pas une hypothèse : deux fichiers y dormaient depuis la veille,
# découverts par hasard en regardant l'avancement d'une campagne. Ils ne se
# reproduisaient plus — mais le mécanisme qui les a tus fonctionne aussi bien
# pour un plantage qui, lui, tiendrait.
#
# ON LES REJOUE DONC, ET AVANT LA CAMPAGNE : une campagne verte par-dessus un
# plantage tu est exactement ce qu'on veut rendre impossible.
#
# CE QUI NE PLANTE PLUS PART AU CORPUS, ET N'EST PAS EFFACÉ. Une entrée qui a
# fait tomber ce code un jour est la meilleure graine de non-régression qui
# soit : sa place est `corpus/`, qui est versionné. La jeter perdrait ce qu'elle
# a coûté à trouver ; la laisser dans `artifacts/` la ferait rejouer à chaque
# passage, pour une réponse qu'on a déjà.
if [ -d artifacts ]; then
    reproduits=""
    adoptes=0
    for artefact in $(find artifacts -type f | sort); do
        cible=$(basename "$(dirname "$artefact")")
        # `|| vrai` : un plantage doit se DIRE, pas faire sortir le script au
        # milieu de la boucle sous `set -e` — le message vaut mieux que le code.
        if cargo_fuzz run --target "$CIBLE_FUZZ" \
            "$cible" "$artefact" >/dev/null 2>&1; then
            mkdir -p "corpus/$cible"
            mv "$artefact" "corpus/$cible/"
            adoptes=$((adoptes + 1))
        else
            reproduits="$reproduits$cible $artefact"$'\n'
        fi
    done
    if [ -n "$reproduits" ]; then
        echo >&2
        echo "ÉCHEC : un plantage déjà trouvé se reproduit encore." >&2
        echo >&2
        printf '%s' "$reproduits" >&2
        echo >&2
        echo "Rejouez-le à la main pour le voir :" >&2
        echo "    cd fuzz && RUSTC_BOOTSTRAP=1 cargo fuzz run <cible> <artefact>" >&2
        echo >&2
        echo "Tant qu'il tient, aucune campagne ne doit passer au vert par-dessus." >&2
        exit 1
    fi
    if [ "$adoptes" -gt 0 ]; then
        echo "$adoptes plantage(s) d'avant ne se reproduisent plus : versés au corpus,"
        echo "où ils deviennent des graines de non-régression."
    fi
fi

while read -r cible graines; do
    echo "::group::$cible"
    # libFuzzer EXIGE que le premier répertoire de corpus existe : il n'y écrit
    # que s'il peut l'ouvrir, et refuse de démarrer sinon.
    mkdir -p "corpus/$cible"
    cargo_fuzz run --target "$CIBLE_FUZZ" "$cible" \
        "corpus/$cible" "seeds/$graines" -- "-max_total_time=$secondes"
    echo "::endgroup::"
done <<< "$CIBLES"

echo
echo "OK : les $(wc -l < "$listees") cibles compilent et tournent."
