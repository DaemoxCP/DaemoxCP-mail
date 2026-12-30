package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What of somebody else's stands in the way of an installation, known before anything is touched: programs that already
 * listen on the ports it needs, packages that FreeBSD would remove, without a word, to install the panel's (MariaDB
 * for MySQL, another version of PHP for its own), and programs that pf, once on, keeps out of the network's reach.
 */
public final class InTheWay {

    /** Ports, and the programs that may be there already: the installation configures them, or turns them off, by itself. */
    public record Need(Set<Integer> ports, Set<String> own) {}

    /** sockstat's columns: USER COMMAND PID FD PROTO LOCAL-ADDRESS FOREIGN-ADDRESS. */
    private static final Pattern SOCKET = Pattern.compile("^\\S+\\s+(\\S.*?)\\s+\\d+\\s+\\S+\\s+tcp\\S*\\s+\\S*:(\\d+)\\s.*");
    static final String REMOVED = "Installed packages to be REMOVED:";

    private InTheWay() {}

    /** The ports another program holds, each with its name: "443 (httpd)"; empty when all of them are free. Not a jail's. */
    public static List<String> ports(List<Need> needs) {
        return ports(Shell.run(Duration.ofSeconds(15), "/usr/bin/sockstat", "-46l", "-j", "0").output(), needs);
    }

    static List<String> ports(String sockstat, List<Need> needs) {
        Map<Integer, Set<String>> holders = new TreeMap<>();
        for (String l : sockstat.split("\n")) {
            Matcher m = SOCKET.matcher(l + " ");
            if (m.matches()) holders.computeIfAbsent(Integer.parseInt(m.group(2)), p -> new TreeSet<>()).add(m.group(1));
        }
        Map<Integer, String> out = new TreeMap<>();
        for (Need n : needs) for (int port : n.ports()) {
            Set<String> who = holders.getOrDefault(port, Set.of());
            if (!who.isEmpty() && who.stream().noneMatch(n.own()::contains)) out.put(port, port + " (" + String.join(", ", who) + ")");
        }
        return List.copyOf(out.values());
    }

    /** ipfw, FreeBSD's other firewall, is at work or starts with the server: pf is not put beside it. */
    public static boolean ipfw() {
        return Shell.run(Duration.ofSeconds(15), "/usr/sbin/sysrc", "-n", "firewall_enable").outputTrim().equalsIgnoreCase("YES")
                || Shell.run(Duration.ofSeconds(10), "/sbin/sysctl", "-n", "net.inet.ip.fw.enable").outputTrim().equals("1");
    }

    /** The file pf reads, by rc.conf (pf_rules): /etc/pf.conf, unless somebody keeps their rules elsewhere. */
    public static String rulesFile() {
        String other = otherRules();
        return other == null ? PF_CONF : other;
    }

    /**
     * The file pf reads, when rc.conf names another one than /etc/pf.conf: a firewall somebody keeps where they want, which the panel,
     * whose rules go in /etc/pf.conf, leaves alone as it leaves ipfw. Null when it is /etc/pf.conf.
     */
    public static String otherRules() {
        Shell.Result r = Shell.run(Duration.ofSeconds(15), "/usr/sbin/sysrc", "-n", "pf_rules");
        return r.success() ? otherRules(r.output()) : null;
    }

    static String otherRules(String value) {
        String file = value.strip();
        return file.startsWith("/") && !file.contains("\n") && !Path.of(file).normalize().equals(Path.of(PF_CONF)) ? file : null;
    }

    private static final String PF_CONF = "/etc/pf.conf";

    /** The same columns, tcp and udp, the kernel's own sockets too (WireGuard's, with "?" for the program): its name, tcp or udp, the address, the port. */
    private static final Pattern LISTENER = Pattern.compile("^\\S+\\s+(\\S.*?)\\s+(?:\\d+|\\?)\\s+\\S+\\s+(tcp|udp)\\S*\\s+(\\S*):(\\d+)\\s.*");
    /** They open a udp port to ask, not to answer: pf lets the answers in. */
    private static final Set<String> ASK_ONLY = Set.of("ntpd", "syslogd", "dhclient", "rtsold");

    /** What can be reached from outside this server now, and no longer once pf lets in only these ports: "3000 (node)". */
    public static List<String> closed(Set<Integer> letIn) {
        return closed(Shell.run(Duration.ofSeconds(15), "/usr/bin/sockstat", "-46lw").output(), letIn);
    }

    static List<String> closed(String sockstat, Set<Integer> letIn) {
        Map<Integer, Set<String>> out = new TreeMap<>();
        for (String l : sockstat.split("\n")) {
            Matcher m = LISTENER.matcher(l + " ");
            if (!m.matches() || m.group(3).matches("127\\..*|\\[?(::1|fe80::1%lo0)]?")) continue;
            boolean udp = m.group(2).equals("udp");
            int port = Integer.parseInt(m.group(4));
            if (udp ? ASK_ONLY.contains(m.group(1)) : letIn.contains(port)) continue;
            out.computeIfAbsent(port, p -> new TreeSet<>()).add((m.group(1).equals("?") ? "kernel" : m.group(1)) + (udp ? ", udp" : ""));
        }
        return out.entrySet().stream().map(e -> e.getKey() + " (" + String.join(", ", e.getValue()) + ")").toList();
    }

    /**
     * The installed packages that {@code pkg install} of these would remove; {@code expected}: those that is right for.
     * Nothing is installed or removed, but the packages are downloaded: that two of them hold the same file (MySQL and
     * MariaDB) pkg finds out only once it has them, and then it removes the one that is here. "pkg install -n" does not
     * say it, not even with the packages downloaded (measured on 28/12/2026: MariaDB was removed): their files are
     * compared here.
     */
    public static List<String> removed(List<String> names, Predicate<String> expected) {
        // Without pkg nothing is installed yet, and there is nothing to remove.
        if (names.isEmpty() || !Files.isExecutable(PKG)) return List.of();
        String plan = pkg(Duration.ofMinutes(5), List.of("install", "-n", "-y"), names);
        Set<String> gone = new TreeSet<>(removed(plan));
        Map<String, String> coming = coming(plan);
        if (!coming.isEmpty()) {
            pkg(Duration.ofMinutes(40), List.of("install", "-F", "-y"), names);
            Map<String, String> owners = owners(pkg(Duration.ofMinutes(2), List.of("query", "%n %Fp"), List.of()));
            Path cache = Path.of(pkg(Duration.ofSeconds(30), List.of("config", "PKG_CACHEDIR"), List.of()).strip());
            coming.forEach((name, version) -> {
                Path file = cache.resolve(name + "-" + version + ".pkg");
                if (Files.isReadable(file)) gone.addAll(sameFiles(pkg(Duration.ofMinutes(1), List.of("query", "-F", file.toString(), "%Fp"), List.of()), owners, coming.keySet()));
            });
        }
        gone.removeIf(expected);
        return List.copyOf(gone);
    }

    private static final Path PKG = Path.of("/usr/local/sbin/pkg");

    private static String pkg(Duration limit, List<String> what, List<String> names) {
        List<String> line = new ArrayList<>(List.of(PKG.toString()));
        line.addAll(what);
        line.addAll(names);
        return Shell.run(limit, line.toArray(new String[0])).output();
    }

    /** The packages pkg's plan says it removes. */
    static List<String> removed(String plan) {
        return List.copyOf(section(plan, REMOVED).keySet());
    }

    /** The packages pkg's plan puts in, new or in place of their older version, each with its version. */
    static Map<String, String> coming(String plan) {
        Map<String, String> out = new TreeMap<>(section(plan, "New packages to be INSTALLED:"));
        for (String what : List.of("UPGRADED", "DOWNGRADED", "REINSTALLED")) out.putAll(section(plan, "Installed packages to be " + what + ":"));
        return out;
    }

    /** "name: 1.2 [repository]", "name: 1.1 -> 1.2 [repository]", and for the ones put in again "name-1.2 [repository]". */
    private static final Pattern PACKAGE = Pattern.compile("^\\s+(?:(\\S+): (?:\\S+ -> )?(\\S+)|(\\S+)-([^-\\s]+))(?:\\s.*)?$");

    private static Map<String, String> section(String plan, String title) {
        Map<String, String> out = new TreeMap<>();
        boolean in = false;
        for (String l : plan.split("\n")) {
            if (l.strip().equals(title)) in = true;
            else if (in && l.isBlank()) break;
            else if (in) {
                Matcher m = PACKAGE.matcher(l);
                if (m.matches()) out.put(m.group(1) != null ? m.group(1) : m.group(3), m.group(2) != null ? m.group(2) : m.group(4));
            }
        }
        return out;
    }

    /** Each file with the package it is of, from "name path" lines. */
    static Map<String, String> owners(String listed) {
        Map<String, String> out = new HashMap<>();
        for (String l : listed.split("\n")) {
            int at = l.indexOf(' ');
            if (at > 0) out.put(l.substring(at + 1), l.substring(0, at));
        }
        return out;
    }

    /** The packages that hold one of these files already, and are not being replaced themselves. */
    static Set<String> sameFiles(String files, Map<String, String> owners, Set<String> coming) {
        Set<String> out = new TreeSet<>();
        for (String f : files.split("\n")) {
            String owner = owners.get(f);
            if (owner != null && !coming.contains(owner)) out.add(owner);
        }
        return out;
    }
}
