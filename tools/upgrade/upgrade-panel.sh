#!/bin/sh
# The panel's upgrade with a jar of your own. Since 1.0.3 the round is daemoxcp-mail-update's: the same program the
# panel installs in /usr/local/sbin and the Updates page runs, which every release carries too. This file stays for
# whoever calls it by its old name, and does exactly that:
#
# Usage, as root:
#   upgrade-panel.sh [-m MAILBOX -p PASSWORD_FILE] NEW_JAR JAR_SHA256
#       = daemoxcp-mail-update upgrade --jar NEW_JAR --sha256 JAR_SHA256 [-m MAILBOX -p PASSWORD_FILE]
#   upgrade-panel.sh --check-log FILE first|second
#       = daemoxcp-mail-update --check-log FILE first|second
#
# daemoxcp-mail-update is looked for next to this file, in the repository (src/main/resources/upgrade), then in
# /usr/local/sbin.
set -u
here=$(dirname "$0")
update=
for s in "$here/daemoxcp-mail-update.sh" "$here/../../src/main/resources/upgrade/daemoxcp-mail-update.sh" \
         /usr/local/sbin/daemoxcp-mail-update; do
    [ -f "$s" ] && { update=$s; break; }
done
[ -n "$update" ] || { echo "daemoxcp-mail-update is missing: it is on the release page, next to the jar" >&2; exit 1; }
[ "${1:-}" = --check-log ] && exec sh "$update" "$@"
usage() { echo "usage: $0 [-m MAILBOX -p PASSWORD_FILE] NEW_JAR JAR_SHA256" >&2; exit 64; }
mailbox=; passfile=
while getopts m:p: o; do
    case $o in
        m) mailbox=$OPTARG ;;
        p) passfile=$OPTARG ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -eq 2 ] || usage
jar=$1; sha=$2
set -- upgrade --jar "$jar" --sha256 "$sha"
[ -n "$mailbox" ] && set -- "$@" -m "$mailbox"
[ -n "$passfile" ] && set -- "$@" -p "$passfile"
exec sh "$update" "$@"
