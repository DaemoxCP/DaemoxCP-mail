package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.logging.Logger;

/**
 * A banned address's open connections closed, to its jail's ports: pf's ban stops only the new ones.
 *
 * <p>fail2ban's pf action puts the address in the jail's table, and the jail's rule blocks it: in pf a rule is read
 * when a connection starts, so a connection the address already has goes on through its state. An IMAP or SMTP
 * session where it keeps trying passwords, a page it keeps asking for over the same connection: the ban did not reach
 * them (measured on the VM, 16/12/2026). The panel writes two files:
 *
 * <ul>
 * <li>{@code close-connections}, beside the panel's other programs: given the address, the jail's ports and protocol,
 *     it reads pf's states and closes, one by one by its key, those from the address to those ports. Never one to port
 *     22, to a port sshd's configuration names or to one sshd listens on: SSH is left exactly as it is;</li>
 * <li>{@code action.d/pf.local}: every jail with the pf action, the panel's and any other, runs it right after the
 *     address is in its table ({@code %(known/actionban)s}: fail2ban's own command, as its pf.conf has it, then this
 *     one, only if that one worked).</li>
 * </ul>
 *
 * <p>Each one is rewritten while it carries the panel's line ({@link #marker}); one of someone else's is left, and for
 * pf.local the panel says so in its log. Without fail2ban the panel's are removed.
 */
public final class Fail2banOpenConnections {

    private static final Logger LOGGER = Logger.getLogger(Fail2banOpenConnections.class.getName());

    /** The program and the action's file; tests point them at a folder of their own. */
    static Path script = Path.of("/usr/local/libexec/daemoxcp-mail/close-connections");
    static Path actionLocal = Path.of("/usr/local/etc/fail2ban/action.d/pf.local");
    private static final int MAX = 64 << 10;

    private Fail2banOpenConnections() { }

    /** The first line of both files, up to the colon: while it is there the file is the panel's. */
    static String marker() {
        return "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": a banned address's open connections closed";
    }

    /**
     * action.d/pf.local: fail2ban's ban, then the program with the address and the jail's ports. And the address kept
     * for the panel and the webmail, which refuse it themselves where pf sees Cloudflare's (BannedVisitors): before pf's
     * own command, so that a pf that is off does not keep it from them.
     */
    static String actionText() {
        return marker() + ", to its jail's ports.\n"
            + "# Rewritten at every start while this line is the first: to keep a pf.local of your own, remove it.\n"
            + "#\n"
            + "# pf blocks a banned address's new connections; the ones it has open would go on. The program\n"
            + "# closes them, never one to SSH. It runs only when the address went in the table, and always ends\n"
            + "# well: a ban is not undone by it. The values in quotes: one fail2ban could not fill stays a word.\n"
            + "# The other program keeps the address for the panel and the webmail, which refuse it themselves:\n"
            + "# behind Cloudflare's proxy pf sees only Cloudflare's addresses.\n"
            + "[Definition]\n"
            + "actionstart = " + BannedVisitors.script + " flush '<name>'\n"
            + "              %(known/actionstart)s\n"
            + "actionban = " + BannedVisitors.script + " ban '<name>' '<ip>'\n"
            + "            %(known/actionban)s && { " + script + " '<ip>' '<closeports>' '<protocol>' || true; }\n"
            + "actionunban = " + BannedVisitors.script + " unban '<name>' '<ip>'\n"
            + "              %(known/actionunban)s\n"
            + "actionflush = " + BannedVisitors.script + " flush '<name>'\n"
            + "              %(known/actionflush)s\n"
            + "\n"
            + "[Init]\n"
            + "# The jail's ports and protocol, as its pf action has them (pf[port=..., protocol=...])\n"
            + "closeports = <port>\n";
    }

    /** The program, a shell script run by fail2ban as root. */
    static String scriptText() {
        return "#!/bin/sh\n"
            + marker() + ".\n"
            + "# Rewritten at every start while the line above is there: to keep a program of your own, remove it.\n"
            + """
            #
            # Usage: close-connections <address> <ports> [<protocol>]
            #   <ports>: the jail's, as its pf action has them: names and numbers apart by commas, ranges as 0:65535.
            #   <protocol>: the one its pf rule blocks, tcp when not given.
            # Run by fail2ban (action.d/pf.local) right after the address went in the jail's table. Each state of
            # pf from the address to one of the ports, with the protocol the ban blocks, is closed by its key
            # (pfctl -k key). Never one to port 22, to a port of sshd's configuration or to one sshd listens on: SSH
            # is left exactly as it is. Only the states pf made for connections that came in ("<-"): not the ones
            # the server opened. Always exits with 0: the address is already in the table.
            PATH=/sbin:/bin:/usr/sbin:/usr/bin
            pfctl=${DAEMOXCP_PFCTL:-/sbin/pfctl}
            sshd_config=${DAEMOXCP_SSHD_CONFIG:-/etc/ssh/sshd_config}
            sockstat=${DAEMOXCP_SOCKSTAT:-/usr/bin/sockstat}
            address=$1
            ports=$2
            protocols=
            for p in $(printf '%s' "${3:-tcp}" | tr -d '{}' | tr ',' ' '); do
                case $p in tcp|udp) protocols="$protocols $p" ;; esac
            done
            [ -n "$protocols" ] || protocols=tcp
            case $address in
                ''|*[!0-9A-Fa-f:.]*) exit 0 ;;
            esac
            [ ${#address} -le 45 ] || exit 0
            # The ports as numbers and ranges: "993 25 0:65535"; a name through the system's services
            wanted=
            for p in $(printf '%s' "$ports" | tr -d '{} ' | tr ',' ' '); do
                case $p in
                    *[!0-9:]*)
                        case $p in *[!A-Za-z0-9-]*) continue ;; esac
                        n=$(getent services "$p/tcp" | awk '{ split($2, a, "/"); print a[1]; exit }')
                        [ -n "$n" ] && wanted="$wanted $n" ;;
                    *) wanted="$wanted $p" ;;
                esac
            done
            [ -n "$wanted" ] || exit 0
            # SSH's ports: 22, the ones of sshd's configuration (Port, ListenAddress with a port) and the ones sshd
            # listens on now. One port too many only leaves a connection open.
            configured=$(awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }
                tolower($1) == "listenaddress" && match($2, /:[0-9]+$/) { print substr($2, RSTART + 1) }' \\
                "$sshd_config" 2>/dev/null)
            listening=$("$sockstat" -46 -l -P tcp 2>/dev/null |
                awk '$2 == "sshd" { n = split($6, a, ":"); print a[n] }')
            kept="22 $(printf '%s\\n%s' "$configured" "$listening" | tr '\\n' ' ')"
            "$pfctl" -s state 2>/dev/null | awk -v address="$address" -v wanted="$wanted" -v kept="$kept" \\
                -v protocols="$protocols" '
                # 192.0.2.1:993, or 2001:db8::1[993]
                function port(endpoint) {
                    if (match(endpoint, /\\[[0-9]+\\]$/)) return substr(endpoint, RSTART + 1, RLENGTH - 2) + 0
                    if (match(endpoint, /:[0-9]+$/)) return substr(endpoint, RSTART + 1) + 0
                    return -1
                }
                function host(endpoint) {
                    if (match(endpoint, /\\[[0-9]+\\]$/) || match(endpoint, /:[0-9]+$/))
                        return substr(endpoint, 1, RSTART - 1)
                    return endpoint
                }
                BEGIN {
                    n = split(wanted, w, " ")
                    for (i = 1; i <= n; i++) {
                        if (split(w[i], r, ":") == 2) { lo[i] = r[1] + 0; hi[i] = r[2] + 0 }
                        else { lo[i] = w[i] + 0; hi[i] = w[i] + 0 }
                    }
                    k = split(kept, s, " ")
                    for (i = 1; i <= k; i++) ssh[s[i] + 0] = 1
                    m = split(protocols, q, " ")
                    for (i = 1; i <= m; i++) blocked[q[i]] = 1
                    address = tolower(address)
                }
                !($2 in blocked) { next }
                {
                    arrow = 0
                    for (i = 3; i <= NF; i++) if ($i == "<-") { arrow = i; break }
                    if (arrow == 0) next
                    ours = $3; theirs = $(arrow + 1)
                    if (tolower(host(theirs)) != address) next
                    p = port(ours)
                    if (p < 0 || (p in ssh)) next
                    for (i = 1; i <= n; i++) if (p >= lo[i] && p <= hi[i]) { print $2 " " ours " <- " theirs; break }
                }' | while read -r key; do
                "$pfctl" -k key -k "$key" >/dev/null 2>&1
            done
            exit 0
            """;
    }

    /**
     * Both files as they should be now: true when pf.local was written or removed (fail2ban must reload to read it),
     * false when it already was, or is someone else's.
     */
    public static synchronized boolean ensure() throws IOException {
        Path actionDir = actionLocal.getParent();
        boolean installed = Files.isDirectory(actionDir, LinkOption.NOFOLLOW_LINKS);
        String oldAction = AcmeKeys.read(actionLocal, MAX);
        boolean foreign = Files.exists(actionLocal, LinkOption.NOFOLLOW_LINKS)
                && (oldAction == null || !oldAction.startsWith(marker()));
        if (!installed) {
            removeOwn(script, 2);
            return removeOwn(actionLocal, 1);
        }
        Path dir = script.getParent();
        if (Files.isSymbolicLink(dir)) throw new IOException(dir + " is a link");
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir);
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        String oldScript = AcmeKeys.read(script, MAX);
        boolean scriptOwn = !Files.exists(script, LinkOption.NOFOLLOW_LINKS)
                || oldScript != null && oldScript.lines().skip(1).findFirst().orElse("").startsWith(marker());
        if (scriptOwn && !scriptText().equals(oldScript)) {
            MailCertificate.atomic(script, scriptText(), "rwxr-xr-x");
            LOGGER.info("[Fail2banOpenConnections] DONE: " + script + " written");
        }
        if (foreign) {
            LOGGER.warning("[Fail2banOpenConnections] " + actionLocal + " is not the panel's: left as it is, and a"
                    + " banned address's open connections are not closed");
            return false;
        }
        if (actionText().equals(oldAction)) return false;
        MailCertificate.atomic(actionLocal, actionText(), "rw-r--r--");
        LOGGER.info("[Fail2banOpenConnections] DONE: " + actionLocal + " written");
        return true;
    }

    /** One of the two files removed while it is the panel's: its marker on that line (1 or 2). */
    private static boolean removeOwn(Path f, int line) throws IOException {
        String text = AcmeKeys.read(f, MAX);
        if (text == null || !text.lines().skip(line - 1).findFirst().orElse("").startsWith(marker())) return false;
        return Files.deleteIfExists(f);
    }

    /** {@link #ensure}, its failure only in the log: true when fail2ban must reload. */
    public static boolean ensureQuietly() {
        try {
            return ensure();
        } catch (Exception e) {
            LOGGER.warning("[Fail2banOpenConnections] Not set up: " + e.getMessage());
            return false;
        }
    }
}
