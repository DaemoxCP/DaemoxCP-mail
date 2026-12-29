package org.daemoxcp.mail.security;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;

import org.daemoxcp.mail.system.Product;
import org.daemoxcp.mail.util.Shell;

/**
 * A banned address refused by the panel and by the webmail themselves, beside pf (27/12/2026).
 *
 * <p>fail2ban blocks in pf, and so does a ban by hand. When the panel's or the webmail's name goes through
 * Cloudflare's proxy the connection reaches pf from one of Cloudflare's addresses: the visitor's own, the one that is
 * banned, is never the one pf sees, and the visitor still got the pages. The web panel refuses them itself since
 * 26/11/2026; here the same, for the panel and for the webmail.
 *
 * <p>A small program ({@link #script}), run by fail2ban's pf action at each ban, unban and flush (action.d/pf.local,
 * {@link Fail2banOpenConnections}) and by the panel for its bans by hand, keeps one file for each address, in
 * {@code banned/panel} and {@code banned/webmail}. Who refuses only asks whether the file is there: the panel at every
 * request ({@link #refused}), nginx with {@code if (-f ...)} in the webmail's block (NginxMain), so a ban holds at once,
 * without a reload. An IPv6 address counts for its whole /64, whoever has one having them all: beside the address's
 * file there is one with the /64's name.
 *
 * <p>Which ban counts where: the panel's sign-in, the repeated bans and the ones by hand close every port, so both;
 * the webmail's own closes the webmail only, as in pf.
 *
 * <p>A network banned by hand (28/12/2026) has no name a file could have, but for an IPv6 /64: the others are lines of
 * {@link #NETWORKS}, which nginx reads as it starts or reloads (NginxMain) and the panel when it changes.
 */
public final class BannedVisitors {

    private static final Logger LOGGER = Logger.getLogger(BannedVisitors.class.getName());

    /** The folder of the addresses and the program; tests point them at a folder of their own. */
    static Path folder = Path.of("/var/db/" + Product.SLUG, "banned");
    static Path script = Path.of("/usr/local/libexec/daemoxcp-mail/banned-visitors");
    private static final int MAX = 64 << 10;

    /** The networks banned by hand, as nginx reads them: {@code $banned_network} is 1 for who comes from one. */
    static final String NETWORKS = "networks.conf";
    /**
     * There while nginx has not read the networks of now: a reload that failed is tried again, after a restart of the panel
     * too. Until 29/12/2026 the file was already right at the next look, so nothing was done.
     */
    static final String OWED = "networks-owed";
    /** The bans by hand, as the program calls them since they were all for ever: no jail has this name. */
    static final String PERMANENT = "permanent";

    /** The jails whose bans count here, and the name each one's pf action has (the one the program gets). */
    static final Map<String, String> JAILS = new LinkedHashMap<>();
    static {
        JAILS.put(Product.SLUG + "-auth", Product.SLUG + "-auth");
        JAILS.put("roundcube-auth", "roundcube");
        JAILS.put("recidive", "recidive");
    }

    private BannedVisitors() { }

    /** The program's second line, up to the colon: while it is there the file is the panel's. */
    static String marker() {
        return "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": a banned address refused by the panel and the webmail";
    }

    /** The program, a shell script run by fail2ban and by the panel, both as root. */
    static String scriptText() {
        return "#!/bin/sh\n"
            + marker() + " too.\n"
            + "# Rewritten at every start while the line above is there: to keep a program of your own, remove it.\n"
            + """
            #
            # Usage: banned-visitors ban|unban <ban> <address>
            #        banned-visitors flush <ban>
            #        banned-visitors set <ban>          (its addresses on standard input, one per line)
            #   <ban>: the name of the jail's pf action (pf[name=...]), or "permanent" for the panel's bans by hand.
            # Behind Cloudflare's proxy pf sees Cloudflare's addresses, never the visitor's: the panel and nginx, for the
            # webmail, refuse an address that has a file here. In the file, the bans that keep it out. For IPv6 a second
            # file has the name of the address's /64: whoever has one address of it has them all.
            PATH=/sbin:/bin:/usr/sbin:/usr/bin
            LC_ALL=C
            export PATH LC_ALL
            umask 077
            base=${DAEMOXCP_BANNED:-/var/db/daemoxcp-mail/banned}
            action=$1
            ban=$2
            address=$(printf '%s' "$3" | tr 'A-F' 'a-f')
            case $ban in
                daemoxcp-mail-auth|recidive|permanent) places="panel webmail" ;;
                roundcube) places=webmail ;;
                *) exit 0 ;;
            esac
            if [ -z "$DAEMOXCP_BANNED_LOCKED" ]; then
                mkdir -p "$base/panel" "$base/webmail" && chmod 711 "$base" "$base/panel" "$base/webmail" || exit 1
                DAEMOXCP_BANNED_LOCKED=1 exec lockf -k -t 30 "$base/.lock" /bin/sh "$0" "$@"
            fi
            # The names of an address's files: the address, and for IPv6 its /64. Nothing for a text that is not an address.
            names() {
                printf '%s\\n' "$1" | awk '
                    { a = tolower($0) }
                    length(a) > 45 || a !~ /^([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+|[0-9a-f:]*:[0-9a-f:]*)$/ { next }
                    { print a }
                    a ~ /:/ {
                        two = split(a, half, "::")
                        n = half[1] == "" ? 0 : split(half[1], first, ":")
                        m = two > 1 && half[2] != "" ? split(half[2], last, ":") : 0
                        for (i = 1; i <= 4; i++) {
                            g = i <= n ? first[i] : (i > 8 - m ? last[i - 8 + m] : "0")
                            sub(/^0+/, "", g)
                            line = line (i > 1 ? ":" : "") (g == "" ? "0" : g)
                        }
                        print line
                    }'
            }
            add() {
                for name in $(names "$1"); do
                    for place in $places; do
                        file=$base/$place/$name
                        grep -qxF "$ban $1" "$file" 2>/dev/null || printf '%s\\n' "$ban $1" >> "$file"
                    done
                done
            }
            remove() {
                for name in $(names "$1"); do
                    for place in $places; do
                        file=$base/$place/$name
                        [ -f "$file" ] || continue
                        grep -vxF "$ban $1" "$file" > "$base/.left"
                        if [ -s "$base/.left" ]; then mv "$base/.left" "$file"; else rm -f "$file" "$base/.left"; fi
                    done
                done
            }
            # The addresses this ban keeps out now, in one of the places
            held() {
                find "$base/$1" -type f -exec cat {} + | awk -v ban="$ban" '$1 == ban { print $2 }' | sort -u
            }
            case $action in
                ban) add "$address" ;;
                unban) remove "$address" ;;
                flush) for place in $places; do held "$place"; done | sort -u | while read -r one; do remove "$one"; done ;;
                set)
                    tr 'A-F' 'a-f' | sort -u > "$base/.wanted"
                    all=$places
                    for places in $all; do
                        held "$places" > "$base/.held"
                        comm -13 "$base/.wanted" "$base/.held" | while read -r one; do remove "$one"; done
                        comm -23 "$base/.wanted" "$base/.held" | while read -r one; do add "$one"; done
                    done
                    rm -f "$base/.wanted" "$base/.held" ;;
                *) echo "usage: banned-visitors ban|unban|flush|set <ban> [<address>]" >&2; exit 2 ;;
            esac
            exit 0
            """;
    }

    /** The program as it should be now, its folder with it. True when it was written. */
    static synchronized boolean ensure() throws IOException {
        Path dir = script.getParent();
        if (Files.isSymbolicLink(dir)) throw new IOException(dir + " is a link");
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir);
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        String old = AcmeKeys.read(script, MAX);
        if (Files.exists(script, LinkOption.NOFOLLOW_LINKS)
                && (old == null || !old.lines().skip(1).findFirst().orElse("").startsWith(marker()))) {
            LOGGER.warning("[BannedVisitors] " + script + " is not the panel's: left as it is");
            return false;
        }
        if (scriptText().equals(old)) return false;
        MailCertificate.atomic(script, scriptText(), "rwxr-xr-x");
        LOGGER.info("[BannedVisitors] DONE: " + script + " written");
        return true;
    }

    /** {@link #ensure}, its failure only in the log. */
    public static void ensureQuietly() {
        try {
            ensure();
        } catch (Exception e) {
            LOGGER.warning("[BannedVisitors] Not set up: " + e.getMessage());
        }
    }

    /**
     * The files brought to what fail2ban bans now, at every start of the panel: it hands an action only the addresses
     * it bans from then on, so those banned before this version, or while the folder was missing, are written here. A
     * jail that does not answer keeps its files as they were: an empty list would let in every address it bans. With
     * fail2ban off, or without the jail, nobody is banned, as in pf: files a machine that lost its power left go away.
     */
    public static void sync() {
        try {
            boolean answers = Files.isExecutable(Path.of(Fail2banClient.PATH))
                    && Fail2banClient.run(Duration.ofSeconds(30), "ping").success();
            if (answers) for (Map.Entry<String, String> jail : JAILS.entrySet()) {
                List<String> written = null;
                // Asked again after each writing: right after a start fail2ban is still putting its bans back, and one put
                // back between the answer and the writing would be lost. The same twice: none was.
                for (int i = 0; i < 10; i++) {
                    Shell.Result r = Fail2banClient.run(Duration.ofSeconds(30), "get", jail.getKey(), "banip");
                    if (!r.success() && !r.output().contains("does not exist")) break;
                    List<String> now = r.success() ? addresses(r.output()) : List.of();
                    if (written != null && java.util.Set.copyOf(now).equals(java.util.Set.copyOf(written))) break;
                    set(jail.getValue(), now);
                    written = now;
                }
            } else if (!Shell.run(Duration.ofSeconds(30), "service", "fail2ban", "status").success())
                for (String ban : JAILS.values()) set(ban, List.of());
        } catch (Exception e) {
            LOGGER.warning("[BannedVisitors] The banned addresses were not brought up to date: " + e.getMessage());
        }
    }

    /** The bans by hand ({@link AddressBans}), after each change of the list and at the start; null, or what went wrong. */
    static String byHand(List<String> addresses) {
        String not = null;
        try {
            networks(addresses.stream().filter(a -> single(a) == null).toList());
        } catch (IOException e) {
            not = e.getMessage();
        }
        // The addresses in every case: nginx not taking the networks is no reason to let these in.
        try {
            return !Files.isRegularFile(script, LinkOption.NOFOLLOW_LINKS) ? "no " + script
                    : set(PERMANENT, singles(addresses)) ? not : script + " set " + PERMANENT + " did not work";
        } catch (IOException e) {
            return e.getMessage();
        }
    }

    /** An address with a file of its own; an IPv6 /64 is the one it begins with. Null for any other network. Pure. */
    private static String single(String address) {
        int slash = address.indexOf('/');
        return slash < 0 ? address : address.endsWith("/64") ? address.substring(0, slash) : null;
    }

    static List<String> singles(List<String> addresses) {
        return addresses.stream().map(BannedVisitors::single).filter(java.util.Objects::nonNull).toList();
    }

    /** The file of the networks, as nginx reads it. Pure. */
    static String networksText(List<String> networks) {
        StringBuilder s = new StringBuilder("# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": the networks banned by hand from the Fail2ban"
                + " page, refused by the panel and by nginx,\n# for the webmail. Rewritten at every change: the list is " + AddressBans.FILE + ".\n"
                + "geo $banned_network {\n    default 0;\n");
        for (String n : networks) s.append("    ").append(n).append(" 1;\n");
        return s.append("}\n").toString();
    }

    /** nginx takes a new file; a variable only for the tests. */
    static java.util.function.Supplier<Shell.Result> reload =
            () -> org.daemoxcp.mail.system.NginxMain.refusesNetworks() && org.daemoxcp.mail.system.ServiceState.running("nginx") ? org.daemoxcp.mail.system.NginxReload.run(Duration.ofSeconds(30), "reload") : null;

    private static final int MAX_NETWORKS = 4 << 20;

    private static void networks(List<String> networks) throws IOException {
        Path file = folder.resolve(NETWORKS), owed = folder.resolve(OWED);
        String now = AcmeKeys.read(file, MAX_NETWORKS), next = networksText(networks);
        boolean same = networks.isEmpty() ? !Files.exists(file, LinkOption.NOFOLLOW_LINKS) : next.equals(now);
        if (same && !Files.exists(owed, LinkOption.NOFOLLOW_LINKS)) return;
        if (!same) {
            Files.createDirectories(folder);
            MailCertificate.atomic(owed, "", "rw-------");
            if (networks.isEmpty()) Files.delete(file);
            else MailCertificate.atomic(file, next, "rw-r--r--");
        }
        Shell.Result r = reload.get();
        if (r != null && !r.success()) throw new IOException("nginx did not take " + file + ": " + r.outputTrim());
        Files.deleteIfExists(owed);
    }

    /** The networks of the file, and when it was written: read again only when that changes. */
    private record Networks(Object written, List<BanList.Network> list) {}
    private static volatile Networks networks = new Networks(null, List.of());

    /** True when a network banned by hand has this address: asked at every request, one look at the file. */
    private static boolean inNetwork(String address) {
        Path file = folder.resolve(NETWORKS);
        Networks known = networks;
        try {
            var is = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            Object written = List.of(is.lastModifiedTime(), is.size(), String.valueOf(is.fileKey()));
            if (!written.equals(known.written())) {
                String text = AcmeKeys.read(file, MAX_NETWORKS);
                if (text != null) networks = known = new Networks(written, text.lines().map(String::strip).filter(l -> l.endsWith(" 1;"))
                        .map(l -> BanList.covered(l.substring(0, l.length() - 3))).filter(java.util.Objects::nonNull).toList());
            }
        } catch (java.nio.file.NoSuchFileException e) {
            return false;
        } catch (IOException e) {
            // Not read: the networks known before go on.
        }
        if (known.list().isEmpty()) return false;
        InetAddress a = CloudflareRanges.address(address.trim());
        return known.list().stream().anyMatch(n -> n.covers(a));
    }

    /** The literal addresses of fail2ban-client's answer, apart by spaces or lines. Pure. */
    static List<String> addresses(String answer) {
        return java.util.Arrays.stream(answer.split("\\s+")).filter(InputValidator::isValidIp).distinct().toList();
    }

    private static boolean set(String ban, List<String> addresses) throws IOException {
        Shell.Result r = Shell.runWithInput(Duration.ofSeconds(120), String.join("\n", addresses) + "\n", script.toString(), "set", ban);
        if (!r.success()) LOGGER.warning("[BannedVisitors] " + script + " set " + ban + " did not work: " + r.outputTrim());
        return r.success();
    }

    /**
     * True when a ban keeps this address out of the panel: the request's real address (TrustedProxy.clientAddress), as
     * a literal; a name is never looked up.
     */
    public static boolean refused(String address) {
        String name = name(address);
        return name != null && (Files.exists(folder.resolve("panel").resolve(name), LinkOption.NOFOLLOW_LINKS) || inNetwork(address));
    }

    /** The name of the file of an address: IPv4 itself, IPv6 its /64. Null when it is not a literal address. Pure. */
    static String name(String address) {
        if (address == null || !InputValidator.isValidIp(address.trim())) return null;
        InetAddress a = CloudflareRanges.address(address.trim());
        if (a == null) return null;
        if (!(a instanceof Inet6Address)) return a.getHostAddress();
        byte[] b = a.getAddress();
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < 8; i += 2) s.append(i > 0 ? ":" : "").append(Integer.toHexString((b[i] & 0xff) << 8 | b[i + 1] & 0xff));
        return s.toString();
    }
}
