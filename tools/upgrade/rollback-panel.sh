#!/bin/sh
# The complete way back after an upgrade. Since 1.0.3 it is daemoxcp-mail-update's: this file stays for whoever calls
# it by its old name, and does exactly that:
#
# Usage, as root:
#   rollback-panel.sh UPGRADE_FOLDER
#       = daemoxcp-mail-update rollback --full UPGRADE_FOLDER
# UPGRADE_FOLDER is the one the upgrade printed at the start (for example /home/panel-upgrade-2026-11-05-180000). It
# puts back the boot environment from before (MySQL included), the panel's folder and the few things outside the boot
# environment, without losing the mail; it does not restart: it says to (shutdown -r now).
set -u
here=$(dirname "$0")
update=
for s in "$here/daemoxcp-mail-update.sh" "$here/../../src/main/resources/upgrade/daemoxcp-mail-update.sh" \
         /usr/local/sbin/daemoxcp-mail-update; do
    [ -f "$s" ] && { update=$s; break; }
done
[ -n "$update" ] || { echo "daemoxcp-mail-update is missing: it is on the release page, next to the jar" >&2; exit 1; }
[ $# -eq 1 ] || { echo "usage: $0 UPGRADE_FOLDER" >&2; exit 64; }
exec sh "$update" rollback --full "$1"
