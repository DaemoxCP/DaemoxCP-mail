#!/bin/zsh
# The terminal menu's Maintenance page in a real terminal (tmux, 80 x 24), on a test server that has the mail server and the
# copy its last installation made: what installing again deletes is said, No is the answer already chosen and nothing starts;
# then the way back to the copy, asked first too, and "Later" instead of restarting. With "restart" at the end the server
# restarts and must come up from the copy.
#
# On a test server only, as root: afterwards the copy is the system of the next start and the mail is stopped. The menu's words
# are read from en.json.
# Usage: zsh tests/menu-maintenance.zsh <ssh key> <host> <panel folder> <jar's name> [restart]
set -u
KEY=${1:?key}; HOST=${2:?host}; DIR=${3:?folder}; JAR=${4:?jar}; RESTART=${5:-}
S=maintenance
# In the C locale sed takes a set of box characters for single bytes
export LC_ALL=en_US.UTF-8
TEXTS=${0:a:h}/../src/main/resources/lang/en.json
say() { python3 -c '
import json, sys
print(" ".join(json.load(open(sys.argv[1]))[sys.argv[2]].split()))' ${TEXTS} "$1"; }
v() { ssh -n -i ${KEY} -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 root@${HOST} "$1"; }
bad=0
ok() { echo "  OK     $1"; }
no() { echo "  FAILED $1"; bad=$((bad + 1)); }
screen() { v "tmux capture-pane -p -t ${S}"; }
# The screen's words on one line: a sentence is split where the window ends
flat() { screen | sed -E 's/[│║╔╗╚╝┌┐└┘─═]/ /g' | tr '\n' ' ' | tr -s ' '; }
keys() { local c=""; for k in "$@"; do c+="tmux send-keys -t ${S} '${k}'; sleep 0.2; "; done; v "${c}"; }
finish() { v "tmux kill-session -t ${S}" 2>/dev/null; }
sees() { # $1 the words (fixed text), $2 what it means, $3 seconds
  local i; for i in {1..${3:-20}}; do flat | grep -qF -- "$1" && { ok "$2"; return 0; }; sleep 1; done
  no "$2 (not on the screen: $1)"; screen; finish; exit 1
}
home() { flat | grep -qF -- "$(say console.menu.steps)" || keys Escape; sees "$(say console.menu.steps)" "back in the menu"; }
installations() { v 'ls /var/log/daemoxcp-mail | grep -c "^reinstall-.*\.log$"'; }
next_start() { v "bectl list -H | awk '\$2 ~ /R/ {print \$1}'"; }

COPY=$(v 'bectl list -H -c creation | cut -f1 | grep "^reinstall-before-" | tail -1')
[[ -n "${COPY}" ]] || { echo "no copy of a server before an installation on ${HOST}: install the mail server first"; exit 2; }
v "! tmux has-session -t ${S} 2>/dev/null" || { echo "a session ${S} is there already"; exit 2; }
N=$(installations); NOW=$(next_start)

echo "== The mail server again, from zero"
v "tmux new-session -d -s ${S} -x 80 -y 24 'cd ${DIR} && LANG=en_US.UTF-8 java -jar ${JAR} --lang en; sleep 100000'"
sees "$(say console.menu.steps)" "the first page" 60
keys 7; sees "$(say console.care.mail)" "maintenance"
flat | grep -qF "$(say console.care.copy)" && ok "  it says that there is a copy" || no "  the copy is not said"
keys 1; sees "$(say console.guide.mail.name.title)" "the mail server's name, the one of now" 60
keys Enter Enter
for i in {1..60}; do F=$(flat); print -r -- "${F}" | grep -qF -- "$(say console.guide.goOn)" && keys Down Down Enter
  print -r -- "${F}" | grep -qF -- "$(say console.reinstall)" && break; sleep 1; done
sees "DELETED" "what is deleted is said first"
sees "$(say console.reinstall)" "  with the button that starts it"
keys Enter; sleep 2; home
[[ "$(installations)" == "${N}" ]] && ok "Enter alone does not start it" || no "an installation started"

echo "== The way back"
keys 7 2; sees "$(say console.menu.backAsk | cut -c1-50)" "asked first"
sees "$(say console.menu.backAsk | sed 's/.*The MySQL/The MySQL/' | cut -c1-40)" "  with what goes back too"
keys Enter; sleep 2; home
[[ "$(next_start)" == "${NOW}" ]] && ok "Enter alone does not go back" || no "it went back"
keys 7 2; sees "$(say console.menu.backAsk | cut -c1-50)" "asked again"
keys Right Enter; sees "$(say console.care.restart)" "done: it asks when to restart" 180; screen
[[ "$(next_start)" == "${COPY}" ]] && ok "the copy is the system of the next start (${COPY})" || no "the next start is $(next_start), not ${COPY}"
keys Right Enter; sees "$(say server.wayBack.rebootLater | cut -c1-40)" "Later: how to do it by hand"
keys Enter; sleep 1; home; finish

if [[ "${RESTART}" == restart ]]; then
  echo "== The restart"
  B=$(v 'sysctl -n kern.boottime | cut -d, -f1'); v 'shutdown -r now' > /dev/null
  for i in {1..60}; do sleep 5; [[ "$(v 'sysctl -n kern.boottime | cut -d, -f1' 2>/dev/null)" != (|${B}) ]] && break; done
  [[ "$(v "bectl list -H | awk '\$2 ~ /N/ {print \$1}'")" == "${COPY}" ]] && ok "it came up from the copy" || no "it did not come up from the copy"
fi
echo; (( bad == 0 )) && echo "ALL OK" || echo "${bad} FAILED"
exit $(( bad > 0 ))
