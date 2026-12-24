#!/bin/sh
#
# The update of the Java DaemoxCP Mail runs on. Written by the panel for one update (JavaUpdate.javaUpdateScript, which
# puts the values and the texts in the reader's language in its place) and started outside the panel, with daemon(8): the
# files of a Java cannot be replaced under a panel that runs on it.
#
# In order: a copy of the Java of now, the download with the panel still answering, the panel stopped, the new Java, its
# test, the panel started again and asked for an answer. If the new Java is not installed, does not run, or the panel does
# not answer on it, the one from before comes back by itself and the panel starts again on that. From the moment the
# panel is stopped until it has answered on the new Java, WAY_BACK_FILE names the copy: if the power goes away meanwhile,
# the panel's own start script puts it back at the server's next start (PanelRcScript.JAVA_BACK).
#
# Without arguments it does its steps in a process of its own and, if that one is killed, puts everything in order.
# The panel reads three kinds of lines again (JavaUpdate.last), always in this form whatever the language: "package=",
# "result=" and "=== OUTCOME: ... ===".

{{values}}

UNPROTECTED=
UNLOCKED=0

exec >> "$LOG" 2>&1

now() { date -u '+%Y-%m-%d %H:%M:%S UTC'; }
version_now() { pkg query %v "$PKG" 2>/dev/null; }

# ------------------------------------------------------------------------------------------------------------------
# The protections the plan removes
# ------------------------------------------------------------------------------------------------------------------

unlock() {
    UNLOCKED=1
    for NAME in $UNLOCK; do pkg unlock -y "$NAME"; done
}

# Put back on what is still installed; those that could not be stay in UNPROTECTED, and the panel does it from its list.
relock() {
    [ $UNLOCKED -eq 1 ] || return 0
    UNLOCKED=0
    UNPROTECTED=
    for NAME in $UNLOCK; do
        pkg info -e "$NAME" || continue
        if pkg lock -y "$NAME" > /dev/null 2>&1; then {{say:server.um.jvs.relocked}}
        else {{say:server.um.jvs.relockFailed}}; UNPROTECTED="$UNPROTECTED $NAME"; fi
    done
}

# ------------------------------------------------------------------------------------------------------------------
# The panel
# ------------------------------------------------------------------------------------------------------------------

# The pids of the panel's java processes of the user $1 whose last word is $2, on the panel's jar. By name, never by a
# pattern on the whole line: what else runs on Java on this server is not the panel's to stop.
parts() {
    ps -axww -o user= -o pid= -o comm= -o command= 2>/dev/null | awk -v u="$1" -v word="$2" -v jar="/$JAR_NAME" '
        $1 == u && $3 == "java" && $NF == word {
            f = $(NF - 1)
            if (length(f) >= length(jar) && substr(f, length(f) - length(jar) + 1) == jar) print $2
        }'
}
root_part() { parts root --web; }

# The panel now: the one that asked for this update (from its on-screen menu it has no --web), while its pid is still a
# java, and any root part started since.
panel_now() {
    [ "$(ps -o comm= -p "$PANEL_PID" 2>/dev/null)" = java ] && echo "$PANEL_PID"
    root_part
}

# Its start is complete: the page answers seconds before the part that does the work is there (StartedMark).
started() {
    [ -n "$STARTED_FILE" ] || return 0
    pid=$(cat "$STARTED_FILE" 2>/dev/null)
    [ -n "$pid" ] && panel_now | grep -qx "$pid"
}

alive() { for P in $1; do kill -0 "$P" 2>/dev/null && return 0; done; return 1; }

# $1 the pids: asked to end, and closed by force if they do not.
end_all() {
    [ -n "$1" ] || return 0
    for P in $1; do kill "$P" 2>/dev/null; done
    i=0
    while alive "$1" && [ $i -lt "$STOP_WAIT" ]; do i=$((i + 1)); sleep 1; done
    alive "$1" || return 0
    {{say:server.um.jvs.forceKill}}
    for P in $1; do kill -9 "$P" 2>/dev/null; done
    sleep 2
}

# The root part, then what it leaves of the web part.
stop_panel() {
    end_all "$(panel_now | sort -u)"
    {{say:server.um.jvs.stopped}}
    # The root part stops the web part on its way out; killed by force it cannot, and a web part left running would keep
    # the port and the old Java. Its supervisor is recognised by its title, and by its owner too: the pidfile is in
    # the web part's own folder, so a pid in it is believed only if the process is one of that user's.
    [ -n "$WEB_SUPERVISOR_PIDFILE" ] || return 0
    WEB_SUPERVISOR=$(cat "$WEB_SUPERVISOR_PIDFILE" 2>/dev/null)
    if [ -n "$WEB_SUPERVISOR" ] && ps -o user= -o command= -p "$WEB_SUPERVISOR" 2>/dev/null | grep -qE "$WEB_SUPERVISOR_IS"; then
        end_all "$WEB_SUPERVISOR"
        {{say:server.um.jvs.webStopped}}
    fi
    end_all "$(parts "$LISTENER_USER" --web-part)"
}

start_panel() {
    mkdir -p "$(dirname "$PANEL_LOG")"
    # The log is appended forever: above 10 MB it is set aside, and a copy of what was there before still remains.
    if [ -f "$PANEL_LOG" ] && [ "$(stat -f %z "$PANEL_LOG")" -gt 10485760 ]; then mv "$PANEL_LOG" "$PANEL_LOG.1"; fi
    cd "$PANEL_DIR" || {{say:server.um.jvs.noCd}}
    {{start}}
}

# Does the panel answer as before? Who holds the port, and whether an HTTPS server answers there (any status: the panel
# answers only to its name). -46l and not -4l: Java can open the socket in IPv6. The sixth column is the local address,
# and its end is the port.
answers() {
    j=0
    USER_NOW=
    while :; do
        PAGE=0
        USER_NOW=$(sockstat -46l -p "$PORT" 2>/dev/null | awk -v p="$PORT" 'NR > 1 && $6 ~ ("[:.]" p "$") { print $1; exit }')
        if [ -n "$USER_NOW" ] && curl -sk -m 5 -o /dev/null "https://127.0.0.1:$PORT/index"; then PAGE=1; started && break; fi
        if [ $j -ge "$START_WAIT" ]; then
            if [ $PAGE -eq 1 ]; then {{say:server.um.jvs.notReady}}; else {{say:server.um.jvs.notListening}}; fi
            return 1
        fi
        j=$((j + 1)); sleep 1
    done
    # Separated, the port must be held by the web part's user again: held by root, the panel came back without the
    # separation, and that is not the state it was in.
    if [ -n "$LISTENER_USER" ] && [ "$USER_NOW" != "$LISTENER_USER" ]; then {{say:server.um.jvs.wrongUser}}; return 1; fi
    # Started by the service, the service must see it again (its pidfile): otherwise a stop would not stop it and a
    # start would start a second one.
    if [ $SERVICE -eq 1 ] && ! /usr/sbin/service daemoxcp_mail status > /dev/null 2>&1; then
        {{say:server.um.jvs.serviceBlind}}
        return 1
    fi
    {{say:server.um.jvs.listening}}
}

# ------------------------------------------------------------------------------------------------------------------
# How it ends
# ------------------------------------------------------------------------------------------------------------------

# $1 SUCCEEDED, CANCELLED (Java was not touched), BACK (the one from before is in its place) or TO CHECK; $2 why, one of a
# closed list the page has the words for.
finished() {
    trap : INT TERM HUP
    relock
    if [ "$1" = SUCCEEDED ]; then
        {{say:server.um.jvs.keepBack}}
        {{say:server.um.jvs.panelLog}}
    fi
    echo "result=$2"
    echo "=== OUTCOME: $1 ($(now)) ==="
    # Everything protected again: the list that stopped every other job on the packages has served its purpose.
    # Otherwise it stays, and the panel protects them from it.
    [ -n "$UNPROTECTED" ] || rm -f "$LIST_RECORD" "$LIST"
    [ "$1" = SUCCEEDED ]
    exit
}

works() { "$JAVA" -version 2>&1; }

# The Java from before in its place, from the copy. What a pkg that was killed had unpacked beside the real files, and
# not yet put in their place, goes first.
put_back() {
    find "$JAVA_HOME_DIR" ! -type d -name '.pkgtemp.*' -delete 2>/dev/null
    [ -f "$WAY_BACK" ] || return 1
    timeout -f -k 60 1800 pkg add -f "$WAY_BACK"
    [ "$(version_now)" = "$FROM" ] && works
}

# With the panel stopped: the Java from before, and the panel on it. $1 why.
go_back() {
    if put_back; then
        relock
        # Nothing to put back any more at the server's next start.
        rm -f "$WAY_BACK_FILE"
        {{say:server.um.jvs.prevBack}}
        start_panel
        answers && finished BACK "$1"
        finished "TO CHECK" not_started
    fi
    {{say:server.um.jvs.restoreFailed}}
    relock
    # What starts all the same is better than nothing. WAY_BACK_FILE stays: the server's next start tries again.
    start_panel
    answers
    finished "TO CHECK" no_java
}

# ------------------------------------------------------------------------------------------------------------------
# The update
# ------------------------------------------------------------------------------------------------------------------

steps() {
    echo "=== $(now) ==="
    {{say:server.um.jvs.title}}
    echo "package=$PKG from=$FROM to=$TO"

    {{say:server.um.jvs.s1}}
    # The fast compression: the usual one took over nine minutes for this package on a slow machine, instead of seven
    # seconds, with the update standing halfway all that time.
    pkg create -l fast -o "$BACKUP_DIR" "$PKG" || pkg create -o "$BACKUP_DIR" "$PKG" \
        || { {{say:server.um.jvs.createFailed}}; finished CANCELLED copy; }
    # pkg create makes .pkg on recent versions and .txz on older ones: the way back is not tied to an extension.
    WAY_BACK=$(ls -1 "$BACKUP_DIR"/"$PKG"-* 2>/dev/null | head -1)
    [ -n "$WAY_BACK" ] || { {{say:server.um.jvs.noFile}}; finished CANCELLED copy; }
    {{say:server.um.jvs.wayBack}}

    {{say:server.um.jvs.s2}}
    unlock
    # Only the download (-F), and from the catalogue the plan was made with (-U): the panel still answers, and the
    # packages stay as they are.
    pkg upgrade -F -y -U "$PKG" || { {{say:server.um.jvs.fetchFailed}}; finished CANCELLED download; }

    {{say:server.um.jvs.s3}}
    # On the disk before anything stops: it is read after a power cut.
    echo "$WAY_BACK" > "$WAY_BACK_FILE.new" && mv -f "$WAY_BACK_FILE.new" "$WAY_BACK_FILE" \
        || { {{say:server.um.jvs.noFile}}; finished CANCELLED copy; }
    sync
    stop_panel

    {{say:server.um.jvs.s4}}
    timeout -f -k 60 1800 pkg upgrade -y -U "$PKG"
    CODE=$?
    if [ $CODE -ne 0 ] || [ "$(version_now)" != "$TO" ]; then
        {{say:server.um.jvs.upgradeFailed}}
        go_back install
    fi

    {{say:server.um.jvs.s5}}
    works || { {{say:server.um.jvs.javaKo}}; go_back broken; }
    {{say:server.um.jvs.javaOk}}

    {{say:server.um.jvs.s6}}
    relock
    start_panel

    {{say:server.um.jvs.s7}}
    if answers; then
        rm -f "$WAY_BACK_FILE"
        [ "$(version_now)" = "$TO" ] && finished SUCCEEDED ""
        # It answers, but on another Java: whatever put it there, this update is not done.
        finished BACK install
    fi
    {{say:server.um.jvs.panelKo}}
    stop_panel
    unlock
    go_back panel
}

# The steps were killed. While the copy is still named, the new Java has not been answered on: the one from before.
repair() {
    {{say:server.um.jvs.cut}}
    # A pkg that lost whoever started it still works: it ends by itself.
    i=0
    while pgrep -qU 0 -x 'pkg|pkg-static' && [ $i -lt 900 ]; do i=$((i + 1)); sleep 1; done
    if [ -f "$WAY_BACK_FILE" ]; then
        WAY_BACK=$(head -1 "$WAY_BACK_FILE")
        stop_panel
        unlock
        go_back interrupted
    fi
    # Nothing of Java's in the middle: the protections, and the panel if it was not there yet.
    UNLOCKED=1
    relock
    [ -n "$(panel_now)" ] || start_panel
    answers || finished "TO CHECK" not_started
    if [ "$(version_now)" = "$TO" ]; then finished SUCCEEDED interrupted; fi
    finished CANCELLED interrupted
}

if [ "${1:-}" = steps ]; then steps; fi
# Never "trap ''": the panel started from here would ignore for good the signals that stop it. And the steps are not in
# the background, where sh makes what it starts ignore two of them.
trap : INT TERM HUP
/bin/sh "$0" steps
CODE=$?
grep -q '^=== OUTCOME: ' "$LOG" || repair
exit $CODE
