#!/bin/zsh
# The terminal menu's guided steps driven by keys in a real terminal (tmux, 80 x 24, the smallest promised), making on
# purpose the mistakes a person makes: an address with https://, a name not in the DNS, a name without Cloudflare's
# proxy that is then put right while the window waits, the key pasted where the certificate goes, a file that is not
# there, a certificate for another name, one that has ended, another certificate's key, the certificate in the key's
# place; for the mail also the panel's name given to the webmail and to the mail. Every one must be refused with its
# own words before anything is saved, and what is right must go on. Then "Check the installation", which only reads.
#
# On a test server only, as root, with the panel's folder and its jar already there and the panel not running: it
# writes the panel's configuration, and /etc/hosts for the names (put back at the end).
# Usage: zsh tests/menu-mistakes.zsh web|mail <ssh key> <host> <panel folder> <jar's name> <server's address>
set -u
WHAT=${1:?web or mail}; KEY=${2:?key}; HOST=${3:?host}; DIR=${4:?folder}; JAR=${5:?jar}; OWN=${6:?address}
S=guided
PANEL=panel.rehearsal.test; WEBMAIL=webmail.rehearsal.test; MAIL=mail.rehearsal.test
# One of Cloudflare's published addresses: only looked at, never asked for anything here
CF=104.16.0.1
[[ ${WHAT} == web ]] && { CHECK="9) Check the installation"; CHECK_AT=8; } || { CHECK="7) Check the installation"; CHECK_AT=7; }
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
sees "Welcome to DaemoxCP" "the welcome" 90
keys Enter; sleep 1
flat | grep -qiE "database is ready|Database initialized" && keys Enter
sees "Next step: option 2" "the line at the top says where to begin"
flat | grep -qF "${CHECK}" && flat | grep -qF "Exit" && ok "every entry fits, to the last" || no "an entry does not fit"
BEFORE=$(v "cd ${DIR} && find database -type f -exec sha256 -q {} + | sha256 -q")

# $1 the name, $2 its certificate's files, $3 the number of questions, $4 how the DNS must be
name_certificate_key() {
  local name=$1 files=$2 n=$3
  sees "1 of ${n}" "the first question"
  echo "-- the name"
  wipe; typed "https://${name}"; keys Enter Enter; sees "without https://" "an address is not a name"; keys Enter
  wipe; typed "nowhere.rehearsal.test"; keys Enter Enter; sees "nowhere.rehearsal.test is not in the DNS" "a name not in the DNS: said" 60
  flat | grep -qF "add a record for nowhere.rehearsal.test" && ok "  with the record to add" || no "  without the record to add"
  flat | grep -qF "${OWN}" && ok "  and this server's address" || no "  without this server's address (${OWN})"
  keys Tab Enter; sees "1 of ${n}" "  Back: the question again"
  v "echo '${OWN} ${name}' >> /etc/hosts"
  if [[ "${files}" == webmail ]]; then
    # The webmail straight to the server is as good: the mail's name shows its address to everyone anyway
    wipe; typed "${name}"; keys Enter Enter; sees "2 of ${n}" "a name straight to the server: as good as through Cloudflare" 60
    flat | grep -qF "Without the proxy: one for ${name} from an authority the browsers know" && ok "  and the certificate that goes with it" || no "  without the certificate that goes with it"
    v "sed -i '' '/ ${name}\$/d' /etc/hosts; echo '${CF} ${name}' >> /etc/hosts"
  else
    wipe; typed "${name}"; keys Enter Enter; sees "Proxied" "a name straight to the server: said, with what to click" 60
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
# The guided way of an option: $1 how many Down from the first entry
guided() {
  keys Home; v "for i in \$(jot $1); do tmux send-keys -t ${S} Down; sleep 0.1; done"; keys Enter
  sees "How do you want to do it?" "option $(( $1 + 1 )): how"
  sees "One question at a time (recommended)" "  one question at a time, the first choice"; keys Enter
}

echo "== Option 2: the panel"
guided 1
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
flat | grep -qF "Next step: option 2" && no "\"Cancel\" at the summary left the guide" || ok "Cancel is the one selected: the answers are still there"
[[ ${WHAT} == web ]] && keys Tab
next; sees "Certificate for: ${PANEL}" "the summary again"
keys Tab Enter; sees "Saved" "saved"; keys Enter

if [[ ${WHAT} == web ]]; then
  sees "Next step: option 3, nginx and PHP" "the line at the top goes on to the next step"
else
  sees "Next step: option 3, the webmail's name" "the line at the top goes on to the next step"
  echo "== Option 3: the webmail"
  BEFORE=$(v "cd ${DIR} && find database -type f -exec sha256 -q {} + | sha256 -q")
  guided 2
  sees "1 of 3" "the first question"
  wipe; typed "${PANEL}"; keys Enter Enter; sees "is the panel's name" "the panel's name given to the webmail"; keys Enter
  name_certificate_key ${WEBMAIL} webmail 3
  sees "Certificate for: ${WEBMAIL}" "the summary, before saving"
  keys Tab Enter; sees "Saved" "saved, with the webmail's address"
  flat | grep -qF "https://${WEBMAIL}:8443" && ok "  ${WEBMAIL}, port 8443" || no "  the webmail's address"
  keys Enter; sees "Next step: option 4" "the line at the top goes on to the installation"
  echo "== Option 4: the mail server's name, without installing"
  keys Home Down Down Down Enter; sees "No mail is on this server yet" "what it installs, first, and that there is no mail to lose" 60
  keys Tab Enter; sees "The mail server's name" "the question"
  wipe; typed "${PANEL}"; keys Enter Enter; sees "is the panel's name" "the panel's name given to the mail"; keys Enter
  v "echo '${CF} ${MAIL}' >> /etc/hosts"
  wipe; typed "${MAIL}"; keys Enter Enter; sees "DNS only" "the mail's name behind Cloudflare's proxy: said, with what to click" 60
  keys Tab Enter; sees "The mail server's name" "  Back: the question again"
  keys Escape; sees "Nothing was installed and nothing changed" "given up: said"
  keys Enter; sees "Next step: option 4" "  and the menu again"
fi

echo "== Check the installation"
v "touch ${T}/mark; sleep 1"; P1=$(v "pfctl -sr 2>/dev/null | sha256 -q")
v "tmux clear-history -t ${S}"; keys Home; v "for i in \$(jot ${CHECK_AT}); do tmux send-keys -t ${S} Down; sleep 0.1; done"; keys Enter
sees "Press ENTER" "it reads everything and waits" 180
v "tmux capture-pane -p -S - -t ${S}" > ${TMPDIR:-/tmp}/menu-mistakes-check.txt
sed 's/^/    /' ${TMPDIR:-/tmp}/menu-mistakes-check.txt | grep -v '^ *$' | sed "s/${OWN}/<this server>/g"
grep -qE '^ \[(LOOK|FIX ) *\]' ${TMPDIR:-/tmp}/menu-mistakes-check.txt && grep -q -- '-> ' ${TMPDIR:-/tmp}/menu-mistakes-check.txt && ok "what is not finished is there, with what to do" || no "nothing to finish on a panel not installed yet"
keys Enter; sees "Next step" "back to the menu"
R=$(v "cd ${DIR} && java -jar ${JAR} --check --lang en > ${T}/check.txt 2>${T}/check.err; echo \$?; awk '{ if (length(\$0) > 80) n++ } END { print n + 0 }' ${T}/check.txt; grep -c . ${T}/check.txt")
WANT=$(v "grep -q '^ *\\[FIX ' ${T}/check.txt && echo 1 || echo 0")
[[ "$(print -r -- "${R}" | head -1)" == "${WANT}" ]] && ok "the same from the command: exit ${WANT}, $([[ ${WANT} == 1 ]] && echo something is to fix || echo nothing to fix)" || no "the command's exit: ${R}, not ${WANT}"
[[ "$(print -r -- "${R}" | sed -n 2p)" == 0 ]] && ok "  every line within 80 columns" || no "  lines wider than 80 columns"
C=$(v "find /etc /usr/local/etc /boot/loader.conf -type f -newer ${T}/mark 2>/dev/null | head -5"); P2=$(v "pfctl -sr 2>/dev/null | sha256 -q")
[[ -z "${C}" && "${P1}" == "${P2}" ]] && ok "it changed nothing: no file of the system, no rule of pf" || no "it changed something: ${C} ${P1} ${P2}"

finish
echo; (( bad == 0 )) && echo "ALL OK" || echo "${bad} FAILED"
exit $(( bad > 0 ))
