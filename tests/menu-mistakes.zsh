#!/bin/zsh
# The terminal menu's steps driven by keys in a real terminal (tmux, 80 x 24, the smallest promised), making on
# purpose the mistakes a person makes: an address with https://, a name not in the DNS, a name without Cloudflare's
# proxy that is then put right while the window waits, the key pasted where the certificate goes, a file that is not
# there, a certificate for another name, one that has ended, another certificate's key, the certificate in the key's
# place; for the mail also the panel's name given to the webmail and to the mail. Every one must be refused with its
# own words before anything is saved, and what is right must go on. Then "Check the installation", which only reads.
#
# On a test server only, as root, with the panel's folder and its jar already there and nothing installed yet: it writes
# the panel's configuration, and /etc/hosts for the names (put back at the end). The menu's words are read from en.json.
# Usage: zsh tests/menu-mistakes.zsh web|mail <ssh key> <host> <panel folder> <jar's name> <server's address>
set -u
WHAT=${1:?web or mail}; KEY=${2:?key}; HOST=${3:?host}; DIR=${4:?folder}; JAR=${5:?jar}; OWN=${6:?address}
S=guided
PANEL=panel.rehearsal.test; WEBMAIL=webmail.rehearsal.test; MAIL=mail.rehearsal.test
# One of Cloudflare's published addresses: only looked at, never asked for anything here
CF=104.16.0.1
[[ ${WHAT} == web ]] && CHECK=7 || CHECK=6
# In the C locale sed takes a set of box characters for single bytes
export LC_ALL=en_US.UTF-8
TEXTS=${0:a:h}/../src/main/resources/lang/en.json
say() { python3 -c '
import json, sys
t = json.load(open(sys.argv[1]))[sys.argv[2]]
for a in sys.argv[3:]:
    k, v = a.split("=", 1)
    t = t.replace("{" + k + "}", v)
print(" ".join(t.split()))' ${TEXTS} "$@"; }
v() { ssh -n -i ${KEY} -o IdentitiesOnly=yes -o BatchMode=yes root@${HOST} "$1"; }
bad=0
ok() { echo "  OK     $1"; }
no() { echo "  FAILED $1"; bad=$((bad + 1)); }
screen() { v "tmux capture-pane -p -t ${S}"; }
# The screen's words on one line: a sentence is split where the window ends
flat() { screen | sed -E 's/[│║╔╗╚╝┌┐└┘─═]/ /g' | tr '\n' ' ' | tr -s ' '; }
keys() { local c=""; for k in "$@"; do c+="tmux send-keys -t ${S} '${k}'; sleep 0.15; "; done; v "${c}"; }
typed() { v "tmux send-keys -t ${S} -l '$1'"; }
# As a terminal pastes: the lines with carriage returns, one after the other
pasted() { v "tmux load-buffer -b p $1; tmux paste-buffer -b p -t ${S}; sleep 1"; }
stop() { echo "  the screen:"; screen | sed -E 's/ +$//' | grep -v '^$' | sed 's/^/    /'; finish; exit 1; }
sees() { # $1 the words (fixed text), $2 what it means, $3 seconds
  local i; for i in {1..$(( ${3:-20} ))}; do flat | grep -qF -- "$1" && { ok "$2"; return 0; }; sleep 0.7; done
  no "$2 (not on the screen: $1)"; stop
}
finish() { v "tmux kill-session -t ${S} 2>/dev/null; test ! -f ${T}/hosts || { cat ${T}/hosts > /etc/hosts; }; rm -rf ${T:?}"; }
wipe() { v "tmux send-keys -t ${S} End; for i in \$(jot 40); do tmux send-keys -t ${S} BSpace; done"; }
# The field emptied with its button (a PEM of many lines): Tab past Next and Back to Clear
clear_pem() { keys Tab Tab Tab Enter; }
next() { keys Tab Enter; }
nothing_saved() { [[ "$(v "cd ${DIR} && find database -type f -exec sha256 -q {} + | sha256 -q")" == "${BEFORE}" ]] && ok "nothing saved so far" || no "something was saved before the last answer"; }

T=$(v 'd=$(mktemp -d /var/tmp/menu-mistakes.XXXXXX); echo $d')
[[ "${T}" == /var/tmp/menu-mistakes.* ]] || { echo "no folder on ${HOST}"; exit 2; }
v "set -e; cd ${T}; cp -p /etc/hosts hosts; grep -v 'rehearsal.test' hosts > /etc/hosts
make() { openssl req -x509 -newkey rsa:2048 -nodes -keyout \$1.key -out \$1.pem -subj /CN=\$2 -addext subjectAltName=DNS:\$2 \$3 \$4 \$5 \$6 2>/dev/null; }
make panel ${PANEL} -days 30; make webmail ${WEBMAIL} -days 30; make other other.example.net -days 30
make ended ${PANEL} -not_before 20200101000000Z -not_after 20200201000000Z
test -s ended.pem && test -s webmail.pem && ! tmux has-session -t ${S} 2>/dev/null" || { echo "the test's files could not be made"; exit 2; }

echo "== The menu in a terminal of 80 x 24"
v "tmux new-session -d -s ${S} -x 80 -y 24 'cd ${DIR} && LANG=en_US.UTF-8 java -jar ${JAR} --lang en; sleep 100000'"
for i in {1..90}; do flat | grep -qF "$(say console.language.choose)" && { ok "the first time it asks for the language"; keys Enter; }
  flat | grep -qF "$(say console.menu.steps)" && break; sleep 0.7; done
sees "$(say console.menu.steps)" "the first page"
flat | grep -qF "${CHECK}) $(say console.menu.check)" && flat | grep -qF "$(say console.exit)" && ok "every entry fits, to the last" || no "an entry does not fit"
BEFORE=$(v "cd ${DIR} && find database -type f -exec sha256 -q {} + | sha256 -q")

# $1 the name, $2 its certificate's files, $3 the number of questions, $4 how the DNS must be
name_certificate_key() {
  local name=$1 files=$2 n=$3
  sees "1 of ${n}" "the first question"
  echo "-- the name"
  wipe; typed "https://${name}"; keys Enter Enter; sees "without https://" "an address is not a name"; keys Enter
  wipe; typed "nowhere.rehearsal.test"; keys Enter Enter; sees "nowhere.rehearsal.test is not in the DNS" "a name not in the DNS: said" 60
  flat | grep -qF "add a record for nowhere.rehearsal.test" && ok "  with the record to add" || no "  without the record to add"
  flat | grep -qF "${OWN}" && ok "  and this server's address" || no "  without this server's address"
  keys Tab Enter; sees "it needs a record that leads" "  Back: the question again"
  v "echo '${OWN} ${name}' >> /etc/hosts"
  if [[ "${files}" == webmail ]]; then
    # The webmail straight to the server is as good: the mail's name shows its address to everyone anyway
    wipe; typed "${name}"; keys Enter Enter; sees "2 of ${n}" "a name straight to the server: as good as through Cloudflare" 60
    flat | grep -qF "Without the proxy: one for ${name} from an authority the browsers know" && ok "  and the certificate that goes with it" || no "  without the certificate that goes with it"
    v "sed -i '' '/ ${name}\$/d' /etc/hosts; echo '${CF} ${name}' >> /etc/hosts"
  else
    wipe; typed "${name}"; keys Enter Enter; sees "It works, and it may stay so" "a name straight to the server: said, with what to click" 60
    v "sed -i '' '/ ${name}\$/d' /etc/hosts; echo '${CF} ${name}' >> /etc/hosts"
    # Java keeps an address for 30 seconds; a real zone is asked directly (ZoneDns)
    sleep 31
    keys Enter; sees "2 of ${n}" "put right at Cloudflare while the window waits: \"Try again\" goes on" 60
  fi
  nothing_saved
  echo "-- the certificate"
  pasted ${T}/${files}.key; next; sees "This is the private key" "the key pasted in the certificate's place"; keys Enter
  clear_pem; typed "/root/not-there.pem"; next; sees "/root/not-there.pem" "a file that is not there: named"; keys Enter
  clear_pem; pasted ${T}/other.pem; next; sees "does not cover" "a certificate for another name"; keys Enter
  if [[ "${files}" == panel ]]; then clear_pem; pasted ${T}/ended.pem; next; sees "has expired" "a certificate that has ended"; keys Enter; fi
  clear_pem; pasted ${T}/${files}.pem; next; sees "3 of ${n}" "the right one, pasted: on to the key"
  echo "-- the key"
  next; sees "The key is needed" "no key"; keys Enter
  pasted ${T}/other.key; next; sees "not the certificate's key" "another certificate's key"; keys Enter
  clear_pem; pasted ${T}/${files}.pem; next; sees "This is a certificate" "the certificate in the key's place"; keys Enter
  clear_pem; pasted ${T}/${files}.key
  nothing_saved
  next
}
# The guided way, whose windows open now
guided() {
  sees "$(say console.guide.choose)" "how"
  sees "$(say console.guide.stepByStep)" "  one question at a time, the first choice"; keys Enter
}

echo "== Option 2: the panel"
keys 2
[[ ${WHAT} == mail ]] && { sees "$(say console.names.webmail)" "the three things to give"; keys 1; }
guided
if [[ ${WHAT} == web ]]; then
  name_certificate_key ${PANEL} panel 4
  sees "4 of 4" "the right key: the last question"
  echo "-- you"
  keys Tab; wipe; typed "admin@"; keys Tab Enter; sleep 1
  flat | grep -qiE "email" && ! flat | grep -qF "Save these changes" && ok "an email that is not one is refused" || no "an email that is not one"
  keys Enter; keys Tab; wipe; typed "admin@rehearsal.test"; keys Tab Enter
else
  name_certificate_key ${PANEL} panel 3
fi
sees "Certificate for: ${PANEL}" "the summary, before saving"
sees "The private key belongs to the certificate." "  with the key checked"
keys Enter; sleep 1; nothing_saved
flat | grep -qF "$(say console.menu.steps)" && no "\"Cancel\" at the summary left the guide" || ok "Cancel is the one selected: the answers are still there"
[[ ${WHAT} == web ]] && keys Tab
next; sees "Certificate for: ${PANEL}" "the summary again"
keys Tab Enter; sees "Saved" "saved"; keys Enter

if [[ ${WHAT} == mail ]]; then
  sees "$(say console.names.webmail)" "the three things again"
  echo "== The webmail"
  BEFORE=$(v "cd ${DIR} && find database -type f -exec sha256 -q {} + | sha256 -q")
  keys 2; guided
  sees "1 of 3" "the first question"
  wipe; typed "${PANEL}"; keys Enter Enter; sees "is the panel's name" "the panel's name given to the webmail"; keys Enter
  name_certificate_key ${WEBMAIL} webmail 3
  sees "Certificate for: ${WEBMAIL}" "the summary, before saving"
  keys Tab Enter; sees "Saved" "saved, with the webmail's address"
  flat | grep -qF "https://${WEBMAIL}:8443" && ok "  ${WEBMAIL}, port 8443" || no "  the webmail's address"
  keys Enter; sees "$(say console.names.webmail)" "the three things again"
  echo "== The administrator"
  keys 3; sees "$(say console.guide.who.title)" "the question"
  wipe; typed "two words"; keys Enter; wipe; typed "admin@rehearsal.test"; keys Enter Enter; sleep 1
  sees "$(say console.admin.badName)" "a name that is not one: refused"; keys Enter
  wipe; typed "owner"; keys Enter; wipe; typed "admin@"; keys Enter Enter; sleep 1
  sees "$(say console.admin.badEmail)" "an email that is not one: refused"; keys Enter
  keys Escape; sees "$(say console.names.webmail)" "given up: the three things, no administrator kept"
  keys Escape
  sees "$(say console.menu.steps)" "the first page"
  echo "== Option 3: the mail server's name, without installing"
  keys 3; sees "$(say console.setup.needs | cut -c1-50)" "what is still missing: said first" 60
  keys Right Enter; sees "$(say console.guide.mail.name.title)" "on without: the mail server's name" 60
  wipe; typed "${PANEL}"; keys Enter Enter; sees "is the panel's name" "the panel's name given to the mail"; keys Enter
  v "echo '${CF} ${MAIL}' >> /etc/hosts"
  wipe; typed "${MAIL}"; keys Enter Enter; sees "DNS only" "the mail's name behind Cloudflare's proxy: said, with what to click" 60
  keys Tab Enter; sees "$(say console.guide.mail.name.title)" "  Back: the question again"
  keys Escape
fi
sees "$(say console.menu.steps)" "the first page"
[[ -z "$(v 'pkg info -q | grep -E "^(nginx|postfix|mysql)"; ls -d /usr/local/etc/nginx /usr/jails 2>/dev/null')" ]] && ok "nothing was installed" || no "something was installed"

echo "== Check the installation"
v "touch ${T}/mark; sleep 1"; P1=$(v "pfctl -sr 2>/dev/null | sha256 -q")
keys ${CHECK}
sees "$(say console.check.hint | cut -c1-30)" "it reads everything, on a page of its own" 180
keys End; sleep 0.5
flat | grep -qF -- "Terminal menu, option 4." && ok "what is not finished is there, with what to do" || no "nothing to finish on a panel not installed yet"
screen | sed 's/^/    /'; keys Escape; sees "$(say console.menu.steps)" "back to the menu"
R=$(v "cd ${DIR} && java -jar ${JAR} --check --lang en > ${T}/check.txt 2>${T}/check.err; echo \$?; awk '{ if (length(\$0) > 80) n++ } END { print n + 0 }' ${T}/check.txt; grep -c . ${T}/check.txt")
WANT=$(v "grep -q '^ *\\[FIX ' ${T}/check.txt && echo 1 || echo 0")
[[ "$(print -r -- "${R}" | head -1)" == "${WANT}" ]] && ok "the same from the command: exit ${WANT}, $([[ ${WANT} == 1 ]] && echo something is to fix || echo nothing to fix)" || no "the command's exit: ${R}, not ${WANT}"
[[ "$(print -r -- "${R}" | sed -n 2p)" == 0 ]] && ok "  every line within 80 columns" || no "  lines wider than 80 columns"
C=$(v "find /etc /usr/local/etc /boot/loader.conf -type f -newer ${T}/mark 2>/dev/null | head -5"); P2=$(v "pfctl -sr 2>/dev/null | sha256 -q")
[[ -z "${C}" && "${P1}" == "${P2}" ]] && ok "it changed nothing: no file of the system, no rule of pf" || no "it changed something: ${C} ${P1} ${P2}"

finish
echo; (( bad == 0 )) && echo "ALL OK" || echo "${bad} FAILED"
exit $(( bad > 0 ))
