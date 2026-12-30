#!/bin/sh
# DaemoxCP Mail: the panel's own update, its first installation and its way back.
# Created by Pietro Giuseppe D'Amico.
#
# The panel installs this script as /usr/local/sbin/daemoxcp-mail-update at every start (PanelUpdate), and the
# "Install" button of the Updates page runs it in the background, detached from the panel, which it stops and
# starts again. From the server's terminal it does the same. Every release carries it too, for a new server and for
# a panel older than 1.0.3, which does not have it yet.
#
# Usage, as root:
#   daemoxcp-mail-update check [--version V]
#       the running panel, and the release that "upgrade" would install (the newest, or V)
#   daemoxcp-mail-update upgrade [--version V] [-m MAILBOX -p PASSWORD_FILE]
#       the newest release (or V): downloaded from GitHub, its signature checked, then installed with the round below
#   daemoxcp-mail-update upgrade --jar FILE --sha256 HEX [-m MAILBOX -p PASSWORD_FILE]
#       a jar of your own (built with tools/build-jar.sh), with the fingerprint taken where it was built
#   daemoxcp-mail-update install [--version V]
#       a new server: the signed jar into /home/panel, and this script into /usr/local/sbin
#   daemoxcp-mail-update rollback [FOLDER]
#       the panel from before the last upgrade (FOLDER: an older one), started again; the mail stays up
#   daemoxcp-mail-update rollback --full [FOLDER]
#       everything from before, MySQL included, with the boot environment: it needs a restart, which you choose
#   daemoxcp-mail-update status
#       the last upgrade: where it is, or how it ended
#
#   -m MAILBOX        a mailbox on which IMAP login, delivery and the webmail are tested before and after
#   -p PASSWORD_FILE  its password, one line, in a file of root's (0600 or 0400)
#
# The release: four files of the release page, never anything else. daemoxcp-mail-release.txt says product, version,
# build, commit and the jar's SHA-256; daemoxcp-mail-release.txt.sig is its Ed25519 signature, made with the
# project's key, whose public half is written below. The jar is installed only if the signature is valid, the
# product is this one, the version is newer than the running one and the jar's fingerprint is the one written there.
# Nothing else from the network is trusted: not the page, not a redirect, not the jar's name.
#
# The round, the one of tools/upgrade/upgrade-panel.sh, tested on the server since October 2026:
#   1. checks: root, the release, the panel running as a service, boot environment, space, no pkg running;
#   2. the snapshot of the state (services, ports, configurations, MTA-STS, webmail, locked packages, the mailbox);
#   3. the panel stopped (the mail stays up), a boot environment, a copy of the panel's folder with the jar;
#   4. the new jar, its first start: the migrations must say DONE, and no warning;
#   5. the state, which must be the same as the snapshot;
#   6. a second start, which must find nothing left to do;
#   7. the state again.
# Until the jar is swapped, a wrong sign stops everything and the panel starts again as it was. After the swap, a
# wrong sign brings back by itself the panel from before (its folder and its jar) and starts it; the boot
# environment stays for the full way back. The page and "status" say which.
#
# What it sees goes into a folder next to the panel's (panel-upgrade-STAMP), and the last state into
# /var/log/daemoxcp-mail/panel-update.status: both outside the boot environment, so they are still there after the
# full way back. The three newest of these folders and of the boot environments it made are kept, older ones are
# removed after a successful upgrade.
#
# --source DIR takes the release's files from a folder, for who has downloaded and checked them already: they are checked
# here all the same. For the tests only: --trust-key FILE trusts another public key. The panel never passes them.

set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
LC_ALL=C
export PATH LC_ALL
umask 077

PRODUCT=daemoxcp-mail
REPOSITORY=DaemoxCP/DaemoxCP-mail
RELEASES=https://github.com/$REPOSITORY/releases
MANIFEST=daemoxcp-mail-release.txt
JAR_NAME=daemoxcp-mail.jar
INSTALLED=/usr/local/sbin/daemoxcp-mail-update
# The tests give their own folder and lock (DAEMOXCP_MAIL_UPDATE_STATE, DAEMOXCP_MAIL_UPDATE_LOCK): the real ones are
# the panel's.
STATE_DIR=${DAEMOXCP_MAIL_UPDATE_STATE:-/var/log/daemoxcp-mail}
STATUS_FILE=$STATE_DIR/panel-update.status
LOCK=${DAEMOXCP_MAIL_UPDATE_LOCK:-/var/run/daemoxcp-mail-update.lock}
OPENSSL=/usr/bin/openssl
KEEP=3
RC_DIR=/usr/local/etc/rc.d

# The project's release signing key, public half (Ed25519). The private half never leaves its owner's computer.
PUBLIC_KEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAqyVRBNQWvAPJCBsgKh47187HhHlOu/x0nLzqeFv0WDA=
-----END PUBLIC KEY-----'

BOOT_TIMEOUT=900      # seconds: AcmeUser can install acme.sh from the network
STOP_TIMEOUT=60
MIN_FREE_KB=1048576   # 1 GiB free in the boot environment's pool

usage() {
    sed -n '/^# Usage, as root:/,/^#   -p PASSWORD_FILE/p' "$0" >&2 2>/dev/null \
        || echo "usage: $0 check|upgrade|install|rollback|status [options]" >&2
    exit 64
}

say() { printf '%s\n' "$*"; }

# One writer at a time: upgrade, rollback and install hold the lock for their whole run (lockf(1) of the base system).
case ${1:-} in
    upgrade|rollback|install)
        if [ "${DAEMOXCP_MAIL_UPDATE_LOCKED:-}" != 1 ]; then
            DAEMOXCP_MAIL_UPDATE_LOCKED=1 exec lockf -k -t 0 "$LOCK" /bin/sh "$0" "$@"
        fi ;;
esac

# ------------------------------------------------------------------------------------------------
# The rules that read a start (shared with tools/upgrade/upgrade-panel.sh)
# ------------------------------------------------------------------------------------------------

# The announcement of LocalMtaRepair, written as a warning but expected on the servers installed before Postfix was
# the local MTA: it says what is about to change, and "Postfix is now the local MTA" right after says it is done.
LOCAL_MTA_NOTICE='^WARNING: \[LocalMta\] (myorigin .* is not in mydestination: it becomes localhost first|sendmail\(8\) hands over to dma: )'

# The lines that stop: every warning or error, the exceptions, and the names found twice.
bad_lines() {
    grep -nE '^(WARNING|SEVERE):|Exception|Both .* exist|Could not rename|FAILED|failed:' "$1" \
        | grep -vE "^[0-9]+:${LOCAL_MTA_NOTICE#^}"
}

# What the migrations did: at the first start they are read, at the second there must be none. The lines of the
# checks that pass ("Alias map OK", "already hands over") do not count.
migration_lines() {
    grep -nE "^(INFO|WARNING|SEVERE): (\[[A-Za-z0-9]+\] [A-Z_]+: |Renamed |\[CommentRepair\] comments repaired|\[LocalMta\] Postfix is now|\[PostfixAliases\] Auto-fix|Mail stack packages locked at startup)|${LOCAL_MTA_NOTICE}" "$1"
}

# What the running panel wrote at its last start in the same words is a state of this server: the update did not make it,
# and going back would not take it away. Its last start begins at the first line below, without which nothing counts as said, and
# ends when both the web part answers and the thread of the certificates has got to them (boot() reads up to there too).
said_before() {
    awk '/^Starting in web-only mode/ { split("", said); on = 1; web = 0; acme = 0; next }
         /started: the web part answers on port/ { web = 1 }
         /\[ACME\] Checking certificate status at startup/ { acme = 1 }
         web && acme { on = 0 }
         on && /^(WARNING|SEVERE): \[[A-Za-z0-9]+\] / { said[$0] = 1 }
         END { for (l in said) print l }' "$1"
}

# The lines of a start (each after its number, and its log's name if there is one) that the file $1 of said_before lacks.
not_said() {
    awk -v f="$1" 'BEGIN { while ((getline l < f) > 0) said[l] = 1 }
                   { t = $0; sub(/^([a-z.-]+:)?[0-9]+:/, "", t) } !(t in said)'
}

# "--check-log LOG first|second [LOG OF BEFORE]": only the reading, for the tests and to read a start again by hand.
if [ "${1:-}" = "--check-log" ]; then
    { [ $# -eq 3 ] || { [ $# -eq 4 ] && [ -f "$4" ]; }; } && [ -f "$2" ] || usage
    case $3 in first|second) ;; *) usage ;; esac
    m=$(migration_lines "$2"); b=$(bad_lines "$2")
    if [ $# -eq 4 ]; then
        known=$(mktemp /var/tmp/daemoxcp-mail-check.XXXXXXXX) || exit 1
        said_before "$4" > "$known"
        m=$(migration_lines "$2" | not_said "$known"); b=$(bad_lines "$2" | not_said "$known")
        rm -f "$known"
    fi
    [ -n "$m" ] && printf 'migrations:\n%s\n' "$m"
    [ -n "$b" ] && printf 'lines that stop:\n%s\n' "$b"
    [ -z "$b" ] && { [ "$3" = first ] || [ -z "$m" ]; } && { echo "outcome: go"; exit 0; }
    echo "outcome: STOPPED"; exit 1
fi

# ------------------------------------------------------------------------------------------------
# The command line
# ------------------------------------------------------------------------------------------------

[ $# -ge 1 ] || usage
COMMAND=$1
shift
case $COMMAND in check|upgrade|install|rollback|status) ;; *) usage ;; esac

WANTED=; OWN_JAR=; OWN_SHA=; MAILBOX=; PASSFILE=; SOURCE=; TRUST_KEY=; FULL=no; FOLDER=
while [ $# -gt 0 ]; do
    case $1 in
        --version) [ $# -ge 2 ] || usage; WANTED=$2; shift 2 ;;
        --jar) [ $# -ge 2 ] || usage; OWN_JAR=$2; shift 2 ;;
        --sha256) [ $# -ge 2 ] || usage; OWN_SHA=$(printf '%s' "$2" | tr 'A-F' 'a-f'); shift 2 ;;
        -m) [ $# -ge 2 ] || usage; MAILBOX=$2; shift 2 ;;
        -p) [ $# -ge 2 ] || usage; PASSFILE=$2; shift 2 ;;
        --source) [ $# -ge 2 ] || usage; SOURCE=$2; shift 2 ;;
        --trust-key) [ $# -ge 2 ] || usage; TRUST_KEY=$2; shift 2 ;;
        --full) FULL=yes; shift ;;
        -*) usage ;;
        *) [ -z "$FOLDER" ] || usage; FOLDER=$1; shift ;;
    esac
done
[ "$COMMAND" = rollback ] || [ -z "$FOLDER" ] || usage
[ "$COMMAND" = rollback ] || [ "$FULL" = no ] || usage
[ "$COMMAND" = upgrade ] || [ -z "$OWN_JAR$OWN_SHA$MAILBOX$PASSFILE" ] || usage
if [ -n "$OWN_JAR$OWN_SHA" ]; then
    [ -n "$OWN_JAR" ] && [ -n "$OWN_SHA" ] || usage
    [ -z "$WANTED$SOURCE$TRUST_KEY" ] || usage
fi

STAMP=$(date -u +%Y-%m-%d-%H%M%S)
BE=before-panel-upgrade-$STAMP
STEP=checks
SWAPPED=no
STOPPED=no
WORK=
BE_MADE=
TARGET=
FROM=
DL=

# ------------------------------------------------------------------------------------------------
# The state for the panel's page
# ------------------------------------------------------------------------------------------------

# A value for the status file: printable characters only, no line breaks, not too long.
clean() { printf '%s' "$1" | tr -cd '[:print:]' | cut -c1-"${2:-300}"; }

# The last state, written whole and renamed into place: the panel never reads half of it.
status() {
    [ "$COMMAND" = upgrade ] || [ "$COMMAND" = rollback ] || return 0
    mkdir -p "$STATE_DIR" 2>/dev/null && chmod 700 "$STATE_DIR" 2>/dev/null
    t=$(mktemp "$STATE_DIR/.panel-update.XXXXXX" 2>/dev/null) || return 0
    # A subshell, not a group: the redirection is the child's, so a signal that arrives meanwhile is never handled
    # with this file as the output ($$ is still the script's pid).
    (
        printf 'state=%s\n' "$1"
        printf 'step=%s\n' "$2"
        printf 'command=%s\n' "$COMMAND"
        printf 'version=%s\n' "$(clean "$TARGET" 60)"
        printf 'from=%s\n' "$(clean "$FROM" 60)"
        printf 'work=%s\n' "$(clean "$WORK")"
        printf 'boot_environment=%s\n' "$(clean "$BE_MADE" 80)"
        printf 'pid=%s\n' "$$"
        printf 'updated=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'message=%s\n' "$(clean "$3" 600)"
    ) > "$t" && mv -f "$t" "$STATUS_FILE"
}

# ------------------------------------------------------------------------------------------------
# The service, its settings and its starts
# ------------------------------------------------------------------------------------------------

# The panel's service: daemoxcp_mail since DaemoxCP Mail (2026-11-17), mailpanel before. The first start of a new jar
# can rename it (PanelServiceRename), so the name is read again every time.
service_name() {
    if [ -f /usr/local/etc/rc.d/daemoxcp_mail ]; then echo daemoxcp_mail; else echo mailpanel; fi
}

# A value the start script uses (jar, dir, log): rc.conf if it is there, otherwise its default.
rc_setting() {
    s=$(service_name)
    v=$(sysrc -n "${s}_$1" 2>/dev/null)
    [ -n "$v" ] || v=$(sed -n 's/^: \${'"${s}_$1"':="\(.*\)"}$/\1/p' "/usr/local/etc/rc.d/$s" 2>/dev/null | head -1)
    printf '%s\n' "$v"
}

# The version written in a jar (build-info.properties, from the pom), and its build number.
jar_value() { unzip -p "$1" build-info.properties 2>/dev/null | tr -d '\r' | sed -n "s/^$2=//p" | head -1; }

# Where the output of service(8) goes: the upgrade's folder once it is there. (A redirection that cannot be opened
# skips its command: never "/dev/null/service.txt".)
svc_log() { if [ -n "$WORK" ] && [ -d "$WORK" ]; then echo "$WORK/service.txt"; else echo /dev/null; fi; }

# A program of the panel's at work with the jar $1: root's or its web part's user's, on the server itself. Whoever has a user here, or a
# jail, can start a program with these same words: it is not the panel's, and no update waits for it.
panel_runs() {
    for p in $(pgrep -j none -f -- "-jar $1" 2>/dev/null); do
        case $(ps -o user= -p "$p" 2>/dev/null | tr -d ' ') in root|daemoxcp_mail|mailpanel) return 0 ;; esac
    done
    return 1
}

# A pkg that only reads (the panel's pages and periodic(8) ask it) is over in moments: it is waited for, two minutes at
# most. One that goes on is somebody's work, and no update starts beside it. Root's only: a user's can have any name.
PKG_WAIT=120
pkg_over() {
    waited=0
    while pgrep -qU 0 -x 'pkg|pkg-static' 2>/dev/null; do
        [ $waited -lt $PKG_WAIT ] || return 1
        [ $waited -gt 0 ] || say "A pkg is running: I wait for it to finish, two minutes at most."
        sleep 1; waited=$((waited + 1))
    done
}

# Stops the panel, with either name, and waits for its java to end.
stop_panel() {
    for s in daemoxcp_mail mailpanel; do
        [ -f "/usr/local/etc/rc.d/$s" ] || continue
        service "$s" status >/dev/null 2>&1 && service "$s" stop >> "$(svc_log)" 2>&1
    done
    i=0
    while [ $i -lt $STOP_TIMEOUT ] && panel_runs "$JAR"; do
        # A panel stopped during its start could leave its web part running alone (before 1.0.3 the root part
        # stopped it only once it answered), restarted by its daemon(8): after a few seconds its supervisor is
        # stopped too, recognised as the panel does, by its pidfile, its owner and its title.
        [ $i -eq 10 ] && stop_web_leftover
        sleep 1; i=$((i + 1))
    done
    ! panel_runs "$JAR"
}

stop_web_leftover() {
    for f in /var/run/daemoxcp-mail/web/web-supervisor.pid /var/run/daemoxcp-mail/web-supervisor.pid \
             /var/run/mailpanel/web/web-supervisor.pid /var/run/mailpanel/web-supervisor.pid; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        p=$(head -c 12 "$f" | tr -d '\n')
        case $p in ''|*[!0-9]*) continue ;; esac
        [ "$p" -gt 1 ] || continue
        set -- $(ps -o user= -o command= -p "$p" 2>/dev/null)
        [ $# -ge 3 ] || continue
        case "$1 $2 $3" in
            "daemoxcp_mail daemon: daemoxcp-mail-web["*|"mailpanel daemon: mailpanel-web["*|"root daemon: daemoxcp-mail-web["*|"root daemon: mailpanel-web["*)
                kill -TERM "$p" 2>/dev/null && say "The web part of the stopped panel was still running alone: its supervisor (pid $p) stopped." ;;
        esac
    done
}

# The log from the mark onwards. The file is looked up by inode first: daemon(8) keeps writing the same file even if
# the new panel renames it (PathMigration). If the start script set it aside (.1, over 10 MB), the rest is in the new
# file.
segment() {
    for f in $(find "$LOG_DIR" /var/db/daemoxcp-mail /var/db/mailpanel -maxdepth 1 -type f -inum "$LOG_INODE" 2>/dev/null) \
             "$(rc_setting log)" "$LOG_BEFORE"; do
        [ -f "$f" ] && grep -qF "$1" "$f" || continue
        awk -v m="$1" 'found {print} index($0, m) {found = 1}' "$f"
        case $f in *.1) [ -f "${f%.1}" ] && cat "${f%.1}" ;; esac
        return
    done
}

# Starts (or restarts) the panel and waits for the end of its start: the line of the started server comes after the
# migrations of the main thread, the ACME one after AcmeUser and ServiceUsers. With the separated panel the line is
# the root part's. Returns 0 when it has started, 1 if the panel stopped, 2 if it did not finish in time.
boot() {
    mark="=== daemoxcp-mail-update $STAMP: $1 ==="
    f=$(rc_setting log)
    printf '%s\n' "$mark" >> "$f"
    LOG_DIR=${f%/*}
    LOG_INODE=$(stat -f %i "$f")
    service "$(service_name)" "$2" >> "$(svc_log)" 2>&1
    i=0
    while [ $i -lt $BOOT_TIMEOUT ]; do
        ( segment "$mark" ) > "$WORK/$1.log"
        grep -qE "(DaemoxCP Mail|Mail Panel) (server started on port|root part ready)" "$WORK/$1.log" \
            && grep -q "\[ACME\] Checking certificate status at startup" "$WORK/$1.log" && return 0
        if [ $i -ge 20 ] && ! service "$(service_name)" status >/dev/null 2>&1; then
            return 1
        fi
        sleep 5; i=$((i + 5))
    done
    return 2
}

# ------------------------------------------------------------------------------------------------
# Stopping, and the way back by itself
# ------------------------------------------------------------------------------------------------

# How to go back by hand, with the real names of this upgrade.
rollback_help() {
    [ "$SWAPPED" = no ] && return 0
    say ""
    say "Everything from before, MySQL included (the boot environment $BE, then a restart):"
    say "  daemoxcp-mail-update rollback --full $WORK"
}

# The panel from before, by itself, after the jar was swapped: its folder and its jar put back, and started.
# The boot environment stays for the full way back. Exits.
light_back() {
    why=$1
    # The way back must finish: a second signal does not start it again halfway.
    trap '' HUP INT TERM
    SWAPPED=back
    STEP=rollback
    status running rollback "$why"
    say ""
    say "Going back by myself to the panel from before ($FROM): its folder and its jar, then its start."
    if ! stop_panel; then
        status rollback_failed rollback "$why; then the new panel did not stop within $STOP_TIMEOUT s"
        say "The new panel does not stop: put the panel from before back by hand."; rollback_help; exit 1
    fi
    back_folder failed-upgrade || { status rollback_failed rollback "$why; then: $BACK_ERROR"; say "$BACK_ERROR"; rollback_help; exit 1; }
    boot back start; r=$?
    if [ $r -ne 0 ]; then
        status rollback_failed rollback "$why; then the panel from before did not start: $WORK/back.log"
        say "The panel from before did not start (its log: $WORK/back.log)."; rollback_help; exit 1
    fi
    status rolled_back "$STEP_FAILED" "$why"
    say "BACK: the panel from before ($FROM) runs again. What stopped the upgrade: $why"
    say "${STEP_FAILED}: STOPPED: $why" >> "$WORK/summary.txt"
    rollback_help
    exit 1
}

# The panel's folder and the jar from the copy of this upgrade. The newer folder stays beside it, named $1-STAMP.
back_folder() {
    BACK_ERROR=
    # The addresses the webmail and the panel refuse, and the program fail2ban keeps them with: a version before 1.0.9 does
    # not know them, and an address banned now would stay out of the webmail after its ban. One that does goes on with them:
    # a file it finds missing would be, for it, one the administrator took away.
    if ! unzip -l "$WORK/previous.jar" 2>/dev/null | grep -q '/security/BannedVisitors\.class$'; then
        rm -f /usr/local/libexec/daemoxcp-mail/banned-visitors
        rm -rf /var/db/daemoxcp-mail/banned
    fi
    if [ -d "$PANEL_DIR" ]; then
        mv "$PANEL_DIR" "$PANEL_DIR.$1-$STAMP" \
            || { BACK_ERROR="cannot set aside $PANEL_DIR"; return 1; }
    fi
    tar -xpf "$WORK/panel-dir.tar" -C "${PANEL_DIR%/*}" \
        || { BACK_ERROR="the copy of $PANEL_DIR does not extract ($WORK/panel-dir.tar)"; return 1; }
    case $JAR in
        "$PANEL_DIR"/*) ;;
        *) cp -p "$WORK/previous.jar" "$JAR.back" && mv -f "$JAR.back" "$JAR" \
               || { BACK_ERROR="cannot put back $JAR"; return 1; } ;;
    esac
    [ "$(sha256 -q "$JAR")" = "$OLD_SHA" ] || { BACK_ERROR="$JAR is not the jar from before"; return 1; }
    return 0
}

fail() {
    say ""
    say "STOPPED ($STEP): $*"
    [ -n "$WORK" ] && [ -d "$WORK" ] && { say "STOPPED ($STEP): $*" >> "$WORK/summary.txt"; say "What I saw: $WORK"; }
    if [ "$SWAPPED" = yes ]; then
        STEP_FAILED=$STEP
        light_back "$*"
    fi
    if [ "$STOPPED" = yes ]; then
        service "$(service_name)" start >> "$(svc_log)" 2>&1 \
            && say "The panel started again, as it was." || say "The panel does not start again: service $(service_name) start"
    fi
    status failed "$STEP" "$*"
    exit 1
}

# Ctrl-C or kill is a wrong sign like the others: the same way out. A terminal that closes (ssh dropped) is not: the
# upgrade goes on by itself, and "daemoxcp-mail-update status" follows it.
trap 'fail "interrupted by a signal"' INT TERM
trap '' HUP
cleanup() { [ -n "$DL" ] && rm -rf "$DL"; }
trap cleanup EXIT

# ------------------------------------------------------------------------------------------------
# The release: download and checks
# ------------------------------------------------------------------------------------------------

valid_version() { printf '%s' "$1" | grep -Eqx '[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-[0-9A-Za-z]{1,18}(\.[0-9A-Za-z]{1,18}){0,4})?'; }

# 0 if version $1 is newer than $2: the order of semver.org (rule 11), the same as the panel's ReleaseCheck. A
# pre-release comes before the same stable version; its parts are compared one by one, numbers as numbers (beta.11
# after beta.2, of any length), numbers before words, words in ASCII order, and more parts after fewer.
newer() {
    awk -v a="$1" -v b="$2" '
    function digits(x) { sub(/^0+/, "", x); return x }
    function cmp(x, y,   n, m, i, xn, yn, p, q, xa, ya) {
        n = split(x, xa, "."); m = split(y, ya, ".")
        for (i = 1; i <= n && i <= m; i++) {
            xn = (xa[i] ~ /^[0-9]+$/); yn = (ya[i] ~ /^[0-9]+$/)
            if (xn && yn) {
                p = digits(xa[i]); q = digits(ya[i])
                if (length(p) != length(q)) return length(p) > length(q) ? 1 : -1
                if (p != q) return p > q ? 1 : -1
            } else if (xn != yn) return xn ? -1 : 1
            else if (xa[i] != ya[i]) return xa[i] > ya[i] ? 1 : -1
        }
        return n > m ? 1 : (n < m ? -1 : 0)
    }
    BEGIN {
        split(a, x, "-"); split(b, y, "-"); split(x[1], p, "."); split(y[1], q, ".")
        for (i = 1; i <= 3; i++) { if (p[i] + 0 > q[i] + 0) exit 0; if (p[i] + 0 < q[i] + 0) exit 1 }
        pa = index(a, "-") ? substr(a, index(a, "-") + 1) : ""; pb = index(b, "-") ? substr(b, index(b, "-") + 1) : ""
        if (pa == pb) exit 1
        if (pa == "") exit 0
        if (pb == "") exit 1
        exit !(cmp(pa, pb) > 0)
    }'
}

# One file of the release, into $DL: from GitHub (the newest release, or V), or from --source in the tests.
fetch_file() {
    if [ -n "$SOURCE" ]; then
        cp "$SOURCE/$1" "$DL/$1" 2>/dev/null || return 1
    elif [ -n "$WANTED" ]; then
        fetch -q -T 60 -o "$DL/$1" "$RELEASES/download/v$WANTED/$1" 2>/dev/null || return 1
    else
        fetch -q -T 60 -o "$DL/$1" "$RELEASES/latest/download/$1" 2>/dev/null || return 1
    fi
}

# The value of a key of the manifest, already checked by read_manifest.
manifest() { sed -n "s/^$1=//p" "$DL/$MANIFEST" | head -1; }

# The manifest, its signature and its values: everything checked before anything is used.
read_manifest() {
    DL=$(mktemp -d /var/tmp/daemoxcp-mail-update.XXXXXX) || fail "cannot create a folder for the download in /var/tmp"
    STEP=download
    status running download "the release's description"
    fetch_file "$MANIFEST" || fail "cannot download $MANIFEST from ${SOURCE:-$RELEASES}"
    fetch_file "$MANIFEST.sig" || fail "cannot download $MANIFEST.sig from ${SOURCE:-$RELEASES}"
    STEP=signature
    [ "$(stat -f %z "$DL/$MANIFEST")" -le 4096 ] || fail "$MANIFEST is larger than 4 KB: it is not a release description"
    [ "$(stat -f %z "$DL/$MANIFEST.sig")" -eq 64 ] || fail "$MANIFEST.sig is not an Ed25519 signature (64 bytes)"
    key=$DL/release-signing-public.pem
    if [ -n "$TRUST_KEY" ]; then cp "$TRUST_KEY" "$key" || fail "cannot read $TRUST_KEY"; else say "$PUBLIC_KEY" > "$key"; fi
    [ -x "$OPENSSL" ] || fail "$OPENSSL is missing: the signature cannot be checked"
    "$OPENSSL" pkeyutl -verify -pubin -inkey "$key" -rawin -in "$DL/$MANIFEST" -sigfile "$DL/$MANIFEST.sig" >/dev/null 2>&1 \
        || fail "the signature of $MANIFEST is not the project's: nothing was installed"
    # Signed, and still read strictly: every line a key and a plain value, the values with their exact shape.
    grep -vqE '^([a-z0-9_]{1,32}=[!-~]{0,200})?$' "$DL/$MANIFEST" && fail "$MANIFEST has a line that is not key=value"
    [ "$(manifest product)" = "$PRODUCT" ] || fail "the release is not $PRODUCT's but $(clean "$(manifest product)" 40)'s"
    TARGET=$(manifest version)
    valid_version "$TARGET" || fail "the release's version is not a version: $(clean "$TARGET" 40)"
    [ -z "$WANTED" ] || [ "$TARGET" = "$WANTED" ] || fail "asked for $WANTED, the release says $TARGET"
    [ "$(manifest jar)" = "$JAR_NAME" ] || fail "the release's jar is not $JAR_NAME"
    manifest sha256 | grep -Eqx '[0-9a-f]{64}' || fail "the release's fingerprint is not a SHA-256"
    manifest build | grep -Eqx '[0-9]{1,9}' || fail "the release's build is not a number"
    manifest commit | grep -Eqx '[0-9a-f]{40}' || fail "the release's commit is not a commit"
}

# The jar of the release, into $DL, with the fingerprint of the signed manifest.
fetch_jar() {
    STEP=download
    status running download "the jar of $TARGET"
    fetch_file "$JAR_NAME" || fail "cannot download $JAR_NAME of $TARGET"
    STEP=signature
    [ "$(sha256 -q "$DL/$JAR_NAME")" = "$(manifest sha256)" ] \
        || fail "the downloaded jar's fingerprint is not the one the release signed: nothing was installed"
    unzip -tq "$DL/$JAR_NAME" >/dev/null 2>&1 || fail "the downloaded jar is not an intact archive"
    [ "$(jar_value "$DL/$JAR_NAME" version)" = "$TARGET" ] || fail "the jar inside the release is not version $TARGET"
    NEW_JAR=$DL/$JAR_NAME
    EXPECTED=$(manifest sha256)
}

# ------------------------------------------------------------------------------------------------
# status, check, install
# ------------------------------------------------------------------------------------------------

if [ "$COMMAND" = status ]; then
    [ -f "$STATUS_FILE" ] || { say "No upgrade from this script yet."; exit 0; }
    state=$(sed -n 's/^state=//p' "$STATUS_FILE")
    pid=$(sed -n 's/^pid=//p' "$STATUS_FILE")
    if [ "$state" = running ] && ! { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; }; then
        say "state=interrupted (it said running, and its process $pid is gone)"
    fi
    cat "$STATUS_FILE"
    exit 0
fi

[ "$(id -u)" = 0 ] || { say "STOPPED: it must be run as root"; exit 1; }
[ "$(uname -s)" = FreeBSD ] || { say "STOPPED: this is not FreeBSD"; exit 1; }

if [ "$COMMAND" = check ]; then
    JAR=$(rc_setting jar)
    if [ -f "$JAR" ]; then
        FROM=$(jar_value "$JAR" version)
        say "running: $FROM (build $(jar_value "$JAR" build), $JAR)"
    else
        say "no panel installed as a service here"
    fi
    read_manifest
    say "release: $TARGET (build $(manifest build), commit $(manifest commit)), signature valid"
    if [ -n "$FROM" ] && valid_version "$FROM" && ! newer "$TARGET" "$FROM"; then
        say "nothing newer to install"; exit 3
    fi
    say "to install it: daemoxcp-mail-update upgrade${WANTED:+ --version $WANTED}"
    exit 0
fi

# This script, where the panel and the terminal find it (the panel rewrites it at every start, with its own).
install_self() {
    [ -f "$0" ] || return 0
    [ "$(realpath "$0" 2>/dev/null)" = "$INSTALLED" ] && return 0
    t=$(mktemp "$INSTALLED.XXXXXX") && cp "$0" "$t" && chown root:wheel "$t" && chmod 755 "$t" && mv -f "$t" "$INSTALLED" \
        && say "This script: $INSTALLED"
}

if [ "$COMMAND" = install ]; then
    DEST=/home/panel
    [ -e "$DEST/$JAR_NAME" ] && fail "a panel is already in $DEST: to update it, daemoxcp-mail-update upgrade"
    [ -f /usr/local/etc/rc.d/daemoxcp_mail ] && fail "the panel is already installed as a service: daemoxcp-mail-update upgrade"
    read_manifest
    fetch_jar
    install -d -o root -g wheel -m 755 "$DEST" || fail "cannot create $DEST"
    install -o root -g wheel -m 644 "$NEW_JAR" "$DEST/$JAR_NAME" || fail "cannot write $DEST/$JAR_NAME"
    [ "$(sha256 -q "$DEST/$JAR_NAME")" = "$EXPECTED" ] || fail "the jar written in $DEST is not the one downloaded"
    install_self
    say "DONE: DaemoxCP Mail $TARGET (build $(manifest build)) in $DEST/$JAR_NAME, signature valid."
    say "Next, the terminal menu (README, step 6): cd $DEST && java -jar $JAR_NAME"
    exit 0
fi

# ------------------------------------------------------------------------------------------------
# The full way back (until 1.0.3 tools/upgrade/rollback-panel.sh)
# ------------------------------------------------------------------------------------------------

# The boot environment from before, the panel's folder as it was and the few things the migrations change OUTSIDE the
# boot environment. It does not restart: it says to, so whoever runs it chooses the moment.
#   - the boot environment created before the upgrade (bectl activate): system, packages, configurations, /var/db
#     (MySQL included) go back to that moment;
#   - the panel's folder, which is outside the boot environments, from its copy; the one from after stays beside it;
#   - the nginx logs of the public surface with the name from before, if the first start renamed them: /var/log is
#     outside the boot environments, and two names together would stop the next upgrade (BOTH_NAMES);
#   - the owner of /var/log/php_errors.log, which RoundcubeUser gives to the webmail user;
#   - the owner of the panel's access log, which with the separated panel belongs to the web part's user
#     (PanelSeparation): in the boot environment from before that user may not exist;
#   - the names from before in /var/log, if the first start changed them with the product name (2026-11-17).
# The mail does NOT go back: /var/vmail is INSIDE the boot environment, so before activating it the current mail is
# copied into it, and the mail from before stays there beside it (/var/vmail.before-rollback-...). MySQL instead goes
# back to the moment of the upgrade: mailboxes, domains and aliases created afterwards must be made again.
full_back() {
    upgraded=${WORK##*/panel-upgrade-}
    [ -n "$BE" ] || fail "$WORK/summary.txt does not give the boot environment"
    bectl list -H | awk '{print $1}' | grep -qxF "$BE" || fail "the boot environment $BE is no longer there"
    say "Going back to before the upgrade $upgraded"
    for svc in daemoxcp_mail mailpanel; do
        [ -f "/usr/local/etc/rc.d/$svc" ] || continue
        if service "$svc" status >/dev/null 2>&1; then
            service "$svc" stop >/dev/null 2>&1 || fail "the panel does not stop"
        fi
    done
    vmail=/var/vmail
    queued=$(postqueue -j 2>/dev/null | wc -l | tr -d ' ')
    [ "$queued" = 0 ] || say "WARNING: $queued messages in Postfix's queue: the queue is inside the boot environment and goes back to the previous one"
    mnt=$(mktemp -d /var/tmp/panel-rollback.XXXXXX) || fail "cannot create a folder in /var/tmp"
    bectl mount "$BE" "$mnt" >/dev/null || fail "bectl mount $BE failed: nothing was changed"
    service postfix stop >/dev/null 2>&1
    service dovecot stop >/dev/null 2>&1
    restart_mail() { service dovecot start >/dev/null 2>&1; service postfix start >/dev/null 2>&1; }
    if [ -d "$vmail" ]; then
        if [ -e "$mnt$vmail" ]; then
            mv "$mnt$vmail" "$mnt$vmail.before-rollback-$upgraded" \
                || { bectl umount "$BE"; restart_mail; fail "cannot set aside the previous mail in the boot environment"; }
        fi
        tar -cpf - -C "${vmail%/*}" "${vmail##*/}" | tar -xpf - -C "$mnt${vmail%/*}" \
            || { bectl umount "$BE"; restart_mail; fail "copying the mail into the boot environment failed: nothing was activated"; }
        say "Current mail copied into the previous boot environment (the previous mail: $vmail.before-rollback-$upgraded)"
    fi
    # The system mailbox of the web part: PanelUserRename moved it to the new name, and in the boot environment from
    # before the user still has the old one. Same uid: it goes back to its name from before.
    if [ -f /var/mail/daemoxcp_mail ] && [ ! -e /var/mail/mailpanel ] && grep -q "^mailpanel:" "$mnt/etc/passwd" \
            && ! grep -q "^daemoxcp_mail:" "$mnt/etc/passwd"; then
        mv /var/mail/daemoxcp_mail /var/mail/mailpanel && say "the system mailbox of the web part has its previous name again: /var/mail/mailpanel"
    fi
    # The empty system mailboxes that pw useradd creates in /var/mail (outside the boot environments) for the users
    # born with the upgrade (roundcube, acme): in the boot environment from before those users do not exist.
    for f in /var/mail/*; do
        u=${f##*/}
        [ -f "$f" ] && [ ! -s "$f" ] && ! grep -q "^$u:" "$mnt/etc/passwd" && rm -f "$f" \
            && say "removed the empty mailbox $f (the user $u does not exist before the upgrade)"
    done
    bectl umount "$BE" || { restart_mail; fail "bectl umount $BE failed"; }
    rmdir "$mnt" 2>/dev/null
    bectl activate "$BE" || { restart_mail; fail "bectl activate $BE failed: nothing was activated"; }
    say "Boot environment at the next start: $BE (mail stopped until the restart)"
    if [ -d "$PANEL_DIR" ]; then
        mv "$PANEL_DIR" "$PANEL_DIR.after-upgrade-$upgraded" \
            || fail "cannot set aside $PANEL_DIR (the boot environment is already activated: put it back by hand)"
    fi
    tar -xpf "$WORK/panel-dir.tar" -C "${PANEL_DIR%/*}" \
        || fail "the copy of $PANEL_DIR does not extract (the one from after is in $PANEL_DIR.after-upgrade-$upgraded)"
    say "Panel folder as it was: $PANEL_DIR (the one from after: $PANEL_DIR.after-upgrade-$upgraded)"
    if [ -f "$WORK/nginx-logs-before.txt" ]; then
        while read -r old; do
            [ -e "/var/log/nginx/$old" ] && continue
            # From Italian to English (2026-10-30), then to the product name (2026-11-17).
            for new in $(printf '%s' "$old" | sed 's/mailpanel-pubblico/mailpanel-public/') \
                       $(printf '%s' "$old" | sed 's/mailpanel-pubblico/daemoxcp-mail-public/; s/mailpanel-public/daemoxcp-mail-public/'); do
                [ "$new" != "$old" ] && [ -e "/var/log/nginx/$new" ] || continue
                mv "/var/log/nginx/$new" "/var/log/nginx/$old" && say "nginx log: $new -> $old"
                break
            done
        done < "$WORK/nginx-logs-before.txt"
    fi
    if [ -s "$WORK/php-errors-owner-before.txt" ] && [ -f /var/log/php_errors.log ]; then
        owner=$(awk '{print $1}' "$WORK/php-errors-owner-before.txt")
        chown "$owner" /var/log/php_errors.log && say "owner of /var/log/php_errors.log: $owner"
    fi
    if [ -f "$WORK/var-log-before.txt" ]; then
        while read -r old; do
            [ -e "/var/log/$old" ] && continue
            new=$(printf '%s' "$old" | sed 's/^mail-panel-auth/daemoxcp-mail-auth/; s/^mailpanel$/daemoxcp-mail/')
            [ "$new" != "$old" ] && [ -e "/var/log/$new" ] || continue
            mv "/var/log/$new" "/var/log/$old" && say "/var/log: $new -> $old"
        done < "$WORK/var-log-before.txt"
    fi
    if [ -s "$WORK/auth-log-owner-before.txt" ]; then
        owner=$(awk '{print $1}' "$WORK/auth-log-owner-before.txt")
        file=$(awk '{print $2}' "$WORK/auth-log-owner-before.txt")
        [ -f "$file" ] && chown "$owner" "$file" && say "owner of $file: $owner"
    fi
    say ""
    say "Ready. At the restart $BE starts with the previous panel: shutdown -r now"
}

# ------------------------------------------------------------------------------------------------
# rollback
# ------------------------------------------------------------------------------------------------

# Does that folder hold everything an upgrade is gone back from with? The jar is copied last, before anything changes.
whole_folder() {
    [ -d "$1" ] && [ -f "$1/summary.txt" ] && [ -f "$1/panel-dir.tar" ] && [ -f "$1/previous.jar" ]
}

# The newest folder beside that one, older than it, to go back with; nothing if there is none.
whole_before() {
    ls -1d "${1%/*}/panel-upgrade-"* 2>/dev/null | grep -E "/panel-upgrade-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}\$" | sort -r \
        | while read -r f; do
            [ "$(printf '%s\n%s\n' "$f" "$1" | sort | head -1)" = "$f" ] && [ "$f" != "$1" ] && [ ! -L "$f" ] && whole_folder "$f" \
                && { printf '%s' "$f"; break; }
        done
}

if [ "$COMMAND" = rollback ]; then
    STEP=rollback
    NAMED=yes
    if [ -z "$FOLDER" ]; then
        NAMED=no
        FOLDER=$(sed -n 's/^work=//p' "$STATUS_FILE" 2>/dev/null)
        [ -n "$FOLDER" ] || fail "no upgrade to go back from: name its folder (panel-upgrade-...)"
    fi
    # Named by whoever runs it: nothing is written into it (not even the STOPPED line) until it is an upgrade's.
    folder=${FOLDER%/}
    if [ "$NAMED" = no ] && [ -d "$folder" ] && ! whole_folder "$folder"; then
        # An upgrade cut in the middle, the power for example (23/12/2026): the one before it still has its way back.
        earlier=$(whole_before "$folder")
        # Nothing is done, and the state stays the upgrade's: asked again, it says the same.
        say "STOPPED (rollback): the last upgrade stopped before it changed the panel, or its copies are gone: there is nothing to go back from"\
" ($folder)${earlier:+. To go back from the upgrade before it: daemoxcp-mail-update rollback $earlier}"
        exit 1
    fi
    whole_folder "$folder" \
        || fail "$folder is not the folder of an upgrade (summary.txt, panel-dir.tar or previous.jar is missing)"
    WORK=$folder
    value() { sed -n "s/^$1: //p" "$WORK/summary.txt" | head -1; }
    PANEL_DIR=$(value "panel folder"); JAR=$(value jar); BE=$(value "boot environment")
    OLD_SHA=$(sed -n 's/^before: *//p' "$WORK/summary.txt" | head -1)
    FROM=$(jar_value "$WORK/previous.jar" version)
    TARGET=$FROM
    [ -n "$PANEL_DIR" ] && [ -n "$JAR" ] && [ -n "$OLD_SHA" ] || fail "$WORK/summary.txt does not give the panel folder and the jar"
    STAMP=$(date -u +%Y-%m-%d-%H%M%S)
    if [ "$FULL" = yes ]; then
        status running rollback "the full way back to $FROM, with the boot environment $BE"
        full_back
        status rolled_back rollback "the boot environment $BE is the next start: restart the server (shutdown -r now)"
        exit 0
    fi
    status running rollback "back to $FROM, its folder and its jar"
    stop_panel || fail "the panel does not stop within $STOP_TIMEOUT s"
    STOPPED=yes
    back_folder after-upgrade || fail "$BACK_ERROR"
    LOG_BEFORE=$(rc_setting log)
    boot back start; r=$?
    [ $r -eq 0 ] || fail "the panel from before did not start: $WORK/back.log"
    status rolled_back rollback "back to $FROM by hand"
    say "DONE: the panel from before ($FROM) runs again; the folder of the newer one is beside it ($PANEL_DIR.after-upgrade-$STAMP)."
    exit 0
fi

# ------------------------------------------------------------------------------------------------
# upgrade: 1. the checks
# ------------------------------------------------------------------------------------------------

RC=/usr/local/etc/rc.d/$(service_name)
[ -f "$RC" ] || fail "the start script $RC is missing: the panel is not installed as a service (a new server: install)"
SVC=$(service_name)
[ "$(sysrc -n "${SVC}_enable" 2>/dev/null)" = YES ] || fail "${SVC}_enable is not YES in rc.conf"
service "$SVC" status >/dev/null 2>&1 || fail "the panel is not running: this script starts from a running panel"
JAR=$(rc_setting jar)
PANEL_DIR=$(rc_setting dir)
LOG_BEFORE=$(rc_setting log)
[ -f "$JAR" ] || fail "the running jar ($JAR, from $RC) is not there"
[ -d "$PANEL_DIR" ] || fail "the panel folder ($PANEL_DIR) is not there"
OLD_SHA=$(sha256 -q "$JAR")
FROM=$(jar_value "$JAR" version)

if [ -n "$OWN_JAR" ]; then
    [ -f "$OWN_JAR" ] || fail "the new jar is not there: $OWN_JAR"
    printf '%s' "$OWN_SHA" | grep -Eqx '[0-9a-f]{64}' || fail "the expected fingerprint is not a SHA-256: $OWN_SHA"
    [ "$(sha256 -q "$OWN_JAR")" = "$OWN_SHA" ] || fail "the new jar's fingerprint is $(sha256 -q "$OWN_JAR"), not $OWN_SHA"
    unzip -tq "$OWN_JAR" >/dev/null 2>&1 || fail "the new jar is not an intact archive"
    NEW_JAR=$OWN_JAR
    EXPECTED=$OWN_SHA
    TARGET=$(jar_value "$OWN_JAR" version)
else
    read_manifest
    valid_version "$FROM" || fail "the running jar does not say its version: upgrade it with --jar and --sha256"
    newer "$TARGET" "$FROM" || fail "the release ($TARGET) is not newer than the running panel ($FROM): nothing to do"
    fetch_jar
fi
NEW_SHA=$EXPECTED
STEP=checks
status running checks "from $FROM to $TARGET"
[ "$OLD_SHA" = "$NEW_SHA" ] && fail "this jar is already running ($NEW_SHA)"

if [ -n "$MAILBOX$PASSFILE" ]; then
    [ -n "$MAILBOX" ] && [ -n "$PASSFILE" ] || fail "-m and -p go together"
    [ -f "$PASSFILE" ] || fail "the password file is not there: $PASSFILE"
    case $(stat -f %Lp "$PASSFILE") in 600|400) ;; *) fail "the password file must be 0600 or 0400" ;; esac
    [ "$(stat -f %Su "$PASSFILE")" = root ] || fail "the password file must belong to root"
fi

command -v curl >/dev/null 2>&1 \
    || fail "curl is missing (pkg install curl): without it nothing can say whether the panel and the webmail still answer"
command -v bectl >/dev/null 2>&1 || fail "bectl is missing: without a boot environment there is no complete way back"
bectl check >/dev/null 2>&1 || fail "bectl check: the system is not on a ZFS boot environment"
bectl list -H | awk '{print $1}' | grep -qxF "$BE" && fail "the boot environment $BE already exists"
ROOT_DS=$(mount -p | awk '$2 == "/" {print $1}')
POOL=${ROOT_DS%%/*}
FREE_KB=$(( $(zfs get -Hp -o value available "$POOL") / 1024 ))
[ "$FREE_KB" -ge "$MIN_FREE_KB" ] || fail "the pool $POOL has $FREE_KB KiB left, at least $MIN_FREE_KB are needed"
# Root's only, the jails' too: a user's program can have any name.
pkg_over || fail "a pkg is still running: wait for it to finish"
# Not its "updatesready", which only reads: a page of the panel left on the updates asks it.
pgrep -U 0 -lf -- '/usr/sbin/freebsd-update( |$)' 2>/dev/null | grep -qv ' updatesready' && fail "freebsd-update is running: wait for it to finish"
# A version jump at work, or waiting for its restart: a boot environment made now would hold a system half way between
# two versions.
JUMP_STATE=/var/db/daemoxcp-mail/system/version-jump.json
HALF_WAY='"phase"[[:space:]]*:[[:space:]]*"(installing|awaiting-restart|too-many-rounds|error)"'
if [ -f "$JUMP_STATE" ] && [ ! -L "$JUMP_STATE" ] && grep -Eq "$HALF_WAY" "$JUMP_STATE"; then
    fail "a FreeBSD version jump is half done ($JUMP_STATE): finish it from the Updates page first"
fi

# The folder of the job next to the panel's: on the same dataset, outside the boot environment if the panel is in
# /home as on the server.
WORK=${PANEL_DIR%/*}/panel-upgrade-$STAMP
mkdir -m 700 "$WORK" || fail "cannot create $WORK"
(
    say "panel upgrade $STAMP (UTC)"
    say "jar: $JAR"
    say "before: $OLD_SHA"
    say "new:    $NEW_SHA"
    say "version before: $FROM"
    say "version new: $TARGET"
    say "boot environment: $BE"
    say "panel folder: $PANEL_DIR"
    say "panel log before: $LOG_BEFORE"
) > "$WORK/summary.txt"
: > "$WORK/said-before.txt"
[ -f "$LOG_BEFORE" ] && ( said_before "$LOG_BEFORE" ) > "$WORK/said-before.txt"
say "Panel upgrade from $FROM to $TARGET: everything I see goes into $WORK"

# ------------------------------------------------------------------------------------------------
# 2. the snapshot
# ------------------------------------------------------------------------------------------------

# The services of the packages enabled in rc.conf: those of "service -e", with the same computation, but without
# checkyesno, which writes "WARNING: $..._enable is not set properly" in the system log for the scripts that give
# their default only inside themselves (measured on 2026-11-20). The scripts are the ones rc runs, chosen by rc.subr
# as service -e chooses them (find_local_scripts_new: a "# PROVIDE:" line, executable, not *.sample or *.pkgsave;
# rcorder -s nostart), less the backup and scratch names run_rc_script ignores. Every file of rc.d was read before:
# an old script a package upgrade leaves as NAME.pkgsave (same name= and rcvar, never run) was said DOWN and stopped
# the update of a real server of DaemoxCP Web where nothing was wrong (20/12/2026).
enabled_local() (
    # rc.subr reads variables that are not set: with set -u the subshell could stop there and list no service at all.
    set +u
    . /etc/rc.subr
    local_startup=$RC_DIR
    local_rc=
    find_local_scripts_new
    [ -n "$local_rc" ] || return 0
    for file in $(rcorder -s nostart $local_rc 2>/dev/null); do
        case ${file##*/} in *[~#]|*.OLD|*.bak|*.orig|*,v) continue ;; esac
        [ -f "$file" ] && grep -q '^rcvar' "$file" || continue
        name=; rcvar=
        eval "$(grep '^name=' "$file")"
        eval "$(grep '^rcvar' "$file")"
        [ -n "$rcvar" ] || continue
        load_rc_config_var "$name" "$rcvar"
        eval "v=\${$rcvar:-}"
        case "$v" in [Yy][Ee][Ss]|[Tt][Rr][Uu][Ee]|[Oo][Nn]|1) echo "${file##*/}" ;; esac
    done
)

# The state that must stay the same after the upgrade, one line per thing; no passwords and no contents. Why each
# port is or is not here: tools/upgrade/upgrade-panel.sh says it line by line.
state() {
    for s in $(enabled_local | grep -vxE 'mailpanel|daemoxcp_mail' | sort); do
        printf 'service %s: %s\n' "$s" "$(service "$s" status >/dev/null 2>&1 && echo up || echo DOWN)"
    done
    printf 'mysqld: %s\n' "$(pgrep -qj none -x mysqld && echo up || echo DOWN)"
    sockstat -46l -P tcp 2>/dev/null | awk 'NR > 1 {a = $6; if (a ~ /:(33060|110|995)$/) next; if (a ~ /^(127\.0\.0\.1|\[::1\]):(24|6379)$/) next; if (a ~ /:3306$/) a = "MySQL 3306"; if (a ~ /:4190$/) a = "ManageSieve 4190"; print "listening port: " a}' | sort -u
    printf 'nginx -t: %s\n' "$(nginx -t >/dev/null 2>&1 && echo ok || echo ERROR)"
    printf 'postfix check: %s\n' "$(postfix check >/dev/null 2>&1 && echo ok || echo ERROR)"
    printf 'doveconf: %s\n' "$(doveconf -n >/dev/null 2>&1 && echo ok || echo ERROR)"
    printf 'fail2ban: %s\n' "$(timeout -f 20 fail2ban-client ping >/dev/null 2>&1 && echo answers || echo NOT ANSWERING)"
    printf 'panel on 2096: %s\n' "$(curl -sk -m 15 -o /dev/null -w '%{http_code}' https://127.0.0.1:2096/)"
    confs=$(grep -l 'mta-sts\.txt' /usr/local/etc/nginx/conf.d/*.conf 2>/dev/null)
    [ -n "$confs" ] || say "MTA-STS on 443: no nginx file serves it"
    for c in $confs; do
        for h in $(awk '/^[[:space:]]*server_name/ {for (i = 2; i <= NF; i++) {gsub(";", "", $i); print $i}}' "$c" | sort -u); do
            [ "$h" = "_" ] && h=127.0.0.1
            t=$(mktemp /var/tmp/panel-upgrade-mta-sts.XXXXXX)
            code=$(curl -sk -m 15 --resolve "$h:443:127.0.0.1" -o "$t" -w '%{http_code}' "https://$h/.well-known/mta-sts.txt")
            printf 'MTA-STS on 443 (%s): %s %s\n' "$h" "$code" "$(head -1 "$t" | tr -cd '[:print:]')"
            rm -f "$t"
        done
    done
    wn=$(awk '/server_name/ && !/_;/ {gsub(";", "", $2); print $2; exit}' /usr/local/etc/nginx/nginx.conf 2>/dev/null)
    wp=$(awk '/listen/ && !/default_server/ {gsub(";", "", $2); print $2; exit}' /usr/local/etc/nginx/nginx.conf 2>/dev/null)
    if [ -n "$wn" ] && [ -n "$wp" ]; then
        printf 'webmail login page (%s:%s): %s\n' "$wn" "$wp" \
            "$(curl -sk -m 15 --resolve "$wn:$wp:127.0.0.1" "https://$wn:$wp/" | grep -c rcmloginuser)"
    fi
    [ -n "$MAILBOX" ] && mailbox_state "$wn" "$wp"
    return 0
}

# The locked packages: the new panel can lock more of the stack (UpdateManager.applyLockPolicy), never fewer.
locked() {
    pkg query -e '%k = 1' '%n' 2>/dev/null | sort
}

compare() {
    ( state ) > "$WORK/state-after-$1.txt" 2>&1
    ( locked ) > "$WORK/locked-after-$1.txt"
    if ! diff -u "$WORK/state-before.txt" "$WORK/state-after-$1.txt" > "$WORK/state-diff-$1.txt"; then
        cat "$WORK/state-diff-$1.txt"
        fail "the state changed from the snapshot: $(grep -E '^[-+][^-+]' "$WORK/state-diff-$1.txt" | head -3 | tr '\n' ' ')"
    fi
    comm -23 "$WORK/locked-before.txt" "$WORK/locked-after-$1.txt" > "$WORK/locked-lost-$1.txt"
    if [ -s "$WORK/locked-lost-$1.txt" ]; then
        cat "$WORK/locked-lost-$1.txt"
        fail "these packages were locked and are not any more: $(tr '\n' ' ' < "$WORK/locked-lost-$1.txt")"
    fi
    comm -13 "$WORK/locked-before.txt" "$WORK/locked-after-$1.txt" > "$WORK/locked-new-$1.txt"
    [ -s "$WORK/locked-new-$1.txt" ] && say "Newly locked: $(tr '\n' ' ' < "$WORK/locked-new-$1.txt")"
    return 0
}

# IMAP login, delivery and webmail with the given mailbox: the password never leaves its file.
mailbox_state() {
    printf 'mailbox login: %s\n' "$(timeout -f 20 doveadm auth test "$MAILBOX" < "$PASSFILE" >/dev/null 2>&1 && echo ok || echo REFUSED)"
    token="panel-upgrade-$STAMP-$(date +%s)"
    printf 'Subject: %s\n\npanel upgrade test\n' "$token" | timeout -f 20 "$(postconf -h sendmail_path)" "$MAILBOX"
    i=0
    while [ $i -lt 60 ] && ! timeout -f 5 doveadm search -u "$MAILBOX" mailbox INBOX subject "$token" 2>/dev/null | grep -q .; do
        sleep 1; i=$((i + 1))
    done
    if timeout -f 5 doveadm search -u "$MAILBOX" mailbox INBOX subject "$token" 2>/dev/null | grep -q .; then
        say "delivery to the mailbox: ok"
        timeout -f 10 doveadm expunge -u "$MAILBOX" mailbox INBOX subject "$token" >/dev/null 2>&1
    else
        say "delivery to the mailbox: NOT ARRIVED within 60 s"
    fi
    [ -n "$1" ] || return 0
    t=$(mktemp -d /var/tmp/panel-upgrade.XXXXXX)
    curl -sk -m 15 --resolve "$1:$2:127.0.0.1" -c "$t/jar" -b "$t/jar" -o "$t/login.html" "https://$1:$2/"
    tok=$(grep -o 'name="_token" value="[^"]*"' "$t/login.html" | head -1 | sed 's/.*value="//; s/"$//')
    head -1 "$PASSFILE" | tr -d '\n' > "$t/pass"
    curl -sk -m 20 --resolve "$1:$2:127.0.0.1" -c "$t/jar" -b "$t/jar" -L -o "$t/after.html" \
        --data-urlencode "_task=login" --data-urlencode "_action=login" --data-urlencode "_timezone=UTC" \
        --data-urlencode "_token=$tok" --data-urlencode "_user=$MAILBOX" --data-urlencode "_pass@$t/pass" \
        "https://$1:$2/?_task=login"
    printf 'webmail login with address and password: %s\n' "$(grep -q '_task=logout' "$t/after.html" && echo ok || echo REFUSED)"
    rm -rf "$t"
}

# A server just switched on: rc starts the services one after the other (clamd alone takes over a minute), and one not
# running yet is not down. rc is the /etc/rc that init started, the leader of its session (an "s" in the state): what a
# script of its leaves in the background keeps the same command and leads nothing. ps's lines on the standard input.
rc_at_work() {
    grep -Eq '^ *0 +root +1 +[A-Za-z][^ ]*s[^ ]* .* /etc/rc autoboot$'
}

wait_for_services() {
    ps -axww -o jid= -o user= -o ppid= -o stat= -o command= | rc_at_work || return 0
    say "The server is still starting its services: I wait for them, fifteen minutes at most"
    status running snapshot "the server is still starting its services"
    i=0
    while [ $i -lt 450 ] && ps -axww -o jid= -o user= -o ppid= -o stat= -o command= | rc_at_work; do sleep 2; i=$((i + 1)); done
}

STEP=snapshot
wait_for_services
status running snapshot "the state before"
# In subshells, like every function whose output goes to a file: the shell handles a signal (Ctrl-C, kill) once
# the command it waits for ends, and inside a function called with "> file" its own output would still be the
# file, so the way out ("STOPPED ...") would be written into the snapshot instead of where it is read.
( state ) > "$WORK/state-before.txt" 2>&1
( locked ) > "$WORK/locked-before.txt"
grep -E ': (DOWN|ERROR|NOT ANSWERING|REFUSED)$|: NOT ARRIVED within' "$WORK/state-before.txt" > "$WORK/already-wrong.txt"
if [ -s "$WORK/already-wrong.txt" ]; then
    cat "$WORK/already-wrong.txt"
    fail "something is already wrong before the upgrade: $(head -3 "$WORK/already-wrong.txt" | tr '\n' ' ')"
fi
say "Snapshot: $(wc -l < "$WORK/state-before.txt" | tr -d ' ') lines, all fine; $(wc -l < "$WORK/locked-before.txt" | tr -d ' ') locked packages"

# ------------------------------------------------------------------------------------------------
# 3. panel stopped, boot environment, copies
# ------------------------------------------------------------------------------------------------

STEP=stop
status running stop "the panel stops; the mail stays up"
STOPPED=yes
stop_panel || fail "the panel did not stop within $STOP_TIMEOUT s"

STEP=boot_environment
status running boot_environment "$BE"
bectl create "$BE" >> "$WORK/service.txt" 2>&1 || fail "bectl create $BE failed"
BE_MADE=$BE
say "Boot environment: $BE"

STEP=copy
status running copy "the panel's folder"
tar -cpf "$WORK/panel-dir.tar" -C "${PANEL_DIR%/*}" "${PANEL_DIR##*/}" 2>> "$WORK/service.txt" \
    || fail "the copy of $PANEL_DIR failed"
# On the disk before the new one takes its place: a copy just made is empty after a power cut.
cp -p "$JAR" "$WORK/previous.jar" && fsync "$WORK/previous.jar" || fail "the copy of $JAR failed"
ls -1 /var/log/nginx > "$WORK/nginx-logs-before.txt" 2>/dev/null
stat -f '%Su:%Sg %N' /var/log/php_errors.log > "$WORK/php-errors-owner-before.txt" 2>/dev/null
for f in /var/log/daemoxcp-mail-auth.log /var/log/mail-panel-auth.log; do
    [ -f "$f" ] && stat -f '%u:%g %N' "$f" > "$WORK/auth-log-owner-before.txt" && break
done
ls -1 /var/log > "$WORK/var-log-before.txt" 2>/dev/null
say "Copy of the panel folder: $WORK/panel-dir.tar"

# ------------------------------------------------------------------------------------------------
# 4. the new jar and the first start
# ------------------------------------------------------------------------------------------------

STEP=swap
status running swap "$TARGET in place of $FROM"
cp "$NEW_JAR" "$JAR.new" && [ "$(sha256 -q "$JAR.new")" = "$NEW_SHA" ] \
    || { rm -f "$JAR.new"; fail "the copy of the new jar does not match"; }
chown "$(stat -f %Su:%Sg "$JAR")" "$JAR.new"
chmod "$(stat -f %Lp "$JAR")" "$JAR.new"
mv -f "$JAR.new" "$JAR" || { rm -f "$JAR.new"; fail "cannot put the new jar in place"; }
SWAPPED=yes
say "New jar in place: $NEW_SHA"

STEP=first_start
status running first_start "the new panel's first start, with its migrations"
boot first-start start; r=$?
[ $r -eq 1 ] && fail "the new panel stopped during its start: $WORK/first-start.log"
[ $r -eq 2 ] && fail "the new panel's start did not finish within $BOOT_TIMEOUT s: $WORK/first-start.log"
( migration_lines "$WORK/first-start.log" ) > "$WORK/first-start-migrations.txt"
say "First start finished. The migrations:"
sed 's/^/  /' "$WORK/first-start-migrations.txt"
( bad_lines "$WORK/first-start.log" | not_said "$WORK/said-before.txt" ) > "$WORK/first-start-bad.txt"
if [ -s "$WORK/first-start-bad.txt" ]; then
    cat "$WORK/first-start-bad.txt"
    fail "the first start wrote warnings: $(head -2 "$WORK/first-start-bad.txt" | cut -c1-200 | tr '\n' ' ')"
fi

# ------------------------------------------------------------------------------------------------
# 5. the state after the first start
# ------------------------------------------------------------------------------------------------

STEP=compare_first
status running compare_first "the state after the first start"
compare first-start
say "State after the first start: same as the snapshot"

# ------------------------------------------------------------------------------------------------
# 6. the second start
# ------------------------------------------------------------------------------------------------

STEP=second_start
status running second_start "a second start, which must find nothing to do"
boot second-start restart; r=$?
[ $r -eq 1 ] && fail "the new panel stopped during its second start: $WORK/second-start.log"
[ $r -eq 2 ] && fail "the new panel's second start did not finish within $BOOT_TIMEOUT s: $WORK/second-start.log"
( migration_lines "$WORK/second-start.log" | not_said "$WORK/said-before.txt" ) > "$WORK/second-start-migrations.txt"
( bad_lines "$WORK/second-start.log" | not_said "$WORK/said-before.txt" ) > "$WORK/second-start-bad.txt"
if [ -s "$WORK/second-start-migrations.txt" ] || [ -s "$WORK/second-start-bad.txt" ]; then
    cat "$WORK/second-start-migrations.txt" "$WORK/second-start-bad.txt"
    fail "the second start had to be silent: $(cat "$WORK/second-start-migrations.txt" "$WORK/second-start-bad.txt" | head -2 | cut -c1-200 | tr '\n' ' ')"
fi

# ------------------------------------------------------------------------------------------------
# 7. the state again
# ------------------------------------------------------------------------------------------------

STEP=compare_second
status running compare_second "the state after the second start"
compare second-start

# The three newest upgrade folders and boot environments made by these upgrades stay, the older ones go: they keep
# old copies of the whole system on the disk. Only names this script and upgrade-panel.sh give, never the active one.
pruned=
for old in $(ls -1d "${PANEL_DIR%/*}"/panel-upgrade-* 2>/dev/null | sort | sed -e :a -e '$d;N;2,'"$KEEP"'ba' -e 'P;D'); do
    [ "$old" = "$WORK" ] && continue
    rm -rf "$old" && pruned="$pruned ${old##*/}"
done
for old in $(bectl list -H | awk '$1 ~ /^before-panel-upgrade-/ && $2 !~ /[NR]/ {print $1}' | sort \
        | sed -e :a -e '$d;N;2,'"$KEEP"'ba' -e 'P;D'); do
    bectl destroy -o "$old" >> "$WORK/service.txt" 2>&1 && pruned="$pruned $old"
done
[ -n "$pruned" ] && say "Older copies removed (the newest $KEEP kept):$pruned"

(
    say "DONE: first start with the migrations below, silent second start, state same as the snapshot."
    cat "$WORK/first-start-migrations.txt"
) >> "$WORK/summary.txt"
STEP=done
status done done "$TARGET runs; the boot environment $BE and $WORK stay for the way back"
say ""
say "DONE: $TARGET runs. Second start with nothing to do, state same as the snapshot."
say "Left, to go back while they are needed:"
say "  the boot environment $BE"
say "  $WORK (the panel folder from before, and what I saw)"
say "Back to $FROM: daemoxcp-mail-update rollback (the panel only) or rollback --full (everything, with a restart)"
exit 0
