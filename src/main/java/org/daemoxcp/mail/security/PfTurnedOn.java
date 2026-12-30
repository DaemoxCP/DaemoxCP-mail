package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The connections that were open when pf is turned on. pf knows a connection only if it saw it begin: of the others it drops what comes
 * in, without a word, and the program at the other end waits for minutes. Seen on 29/12/2026: the page that had just turned the firewall
 * on stayed silent. So they are closed, as tcpdrop(8) does: the other end is told at once, and opens a new one.
 *
 * <p>The SSH sessions opened towards this server are left alone: their rule takes a connection it did not see begin (flags any), and they
 * go on. One this server opened towards another (a backup, zfs send) is closed as the rest: the answers to it come in on a port of its own,
 * where no rule lets in what pf did not see begin. DaemoxCP Web and DaemoxCP Mail have this same class.
 */
public final class PfTurnedOn {

    private static final Logger LOGGER = Logger.getLogger(PfTurnedOn.class.getName());
    static final String TCPDROP = "/usr/sbin/tcpdrop";
    /** As {@code tcpdrop -l -a} writes them: the address and port here, the address and port of the other end. */
    private static final Pattern LINE = Pattern.compile("tcpdrop ([0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.]+)?) ([0-9]{1,5}) ([0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.]+)?) ([0-9]{1,5})");

    /** As {@code pfctl -ss} writes a connection pf knows: the address and port here, then the other end's, in IPv6 with the port in brackets. */
    private static final Pattern KNOWN = Pattern.compile("\\S+ tcp (\\S+?)(?::([0-9]{1,5})|\\[([0-9]{1,5})]) (?:\\(\\S+\\) )?(?:<-|->) (?:\\(\\S+\\) )?(\\S+?)(?::([0-9]{1,5})|\\[([0-9]{1,5})])\\s.*");

    private PfTurnedOn() {}

    /**
     * Closes them in a moment, when the answer to who asked for the firewall has left. With {@code only} above 0 those of that port alone:
     * with rules of somebody else's nobody knows what they let in. When the system does not say where sshd listens nothing is closed: a
     * session of SSH's might be among them.
     */
    public static void closeWhatWasOpen(int only) {
        Shell.Result listening = Shell.run(Duration.ofSeconds(15), "sockstat", "-46l", "-P", "tcp");
        if (!listening.success() || listening.output().isBlank()) {
            LOGGER.info("[PfTurnedOn] sockstat did not say where sshd listens: the connections open before pf are left as they are");
            return;
        }
        Collection<Integer> ssh = PfPolicy.sshPorts(listening.output());
        Thread t = new Thread(() -> {
            try {
                Thread.sleep(2000);
                // First who is there, then whom pf knows: one that begins in between is known, or not in the list
                String listed = Shell.run(Duration.ofSeconds(30), TCPDROP, "-l", "-a").output();
                Set<List<String>> known = known(Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-ss").output());
                List<List<String>> open = toClose(listed, known, ssh, only, ownAddresses());
                // All together: a browser told on one of them asks again on the next, and gives up at the third
                long closed = open.parallelStream()
                        .filter(c -> Shell.run(Duration.ofSeconds(10), TCPDROP, c.get(0), c.get(1), c.get(2), c.get(3)).success()).count();
                LOGGER.info("[PfTurnedOn] pf was turned on: " + closed + " connections open before it closed, SSH's left alone");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Throwable e) {
                LOGGER.info("[PfTurnedOn] the connections open before pf were not closed: " + e.getMessage());
            }
        }, "pf-turned-on");
        t.setDaemon(true);
        t.start();
    }

    /**
     * The connections to close, each with its two addresses and ports: not those that began after pf, which it knows, nor the SSH sessions
     * opened towards this server (22 too, where one may be open since before sshd was moved), nor the server's with itself, which pf does
     * not look at.
     */
    static List<List<String>> toClose(String listed, Set<List<String>> known, Collection<Integer> ssh, int only, Set<String> own) {
        List<List<String>> out = new ArrayList<>();
        Set<String> mine = new HashSet<>();
        for (String a : own) mine.add(oneWay(a));
        for (String line : listed.split("\n")) {
            Matcher m = LINE.matcher(line.strip());
            if (!m.matches()) continue;
            int here = Integer.parseInt(m.group(2));
            if (here == 22 || ssh.contains(here) || only > 0 && here != only) continue;
            String other = m.group(3);
            if (other.startsWith("127.") || other.equals("::1") || mine.contains(oneWay(other))) continue;
            if (known.contains(List.of(plain(m.group(1)), m.group(2), plain(other), m.group(4)))) continue;
            out.add(List.of(m.group(1), m.group(2), other, m.group(4)));
        }
        return out;
    }

    /** The connections pf knows, from what {@code pfctl -ss} says. */
    static Set<List<String>> known(String states) {
        Set<List<String>> out = new HashSet<>();
        for (String line : states.split("\n")) {
            Matcher m = KNOWN.matcher(line + " ");
            if (m.matches()) out.add(List.of(plain(m.group(1)), m.group(2) != null ? m.group(2) : m.group(3),
                    plain(m.group(4)), m.group(5) != null ? m.group(5) : m.group(6)));
        }
        return out;
    }

    /** An address without the name of its network card. */
    private static String plain(String address) { return address.replaceFirst("%.*", ""); }

    /** An address always written the same way: Java writes 2001:db8:0:0:0:0:0:10, the system's commands 2001:db8::10. */
    private static String oneWay(String address) {
        try {
            return InetAddress.ofLiteral(plain(address)).getHostAddress();
        } catch (IllegalArgumentException e) {
            return address;
        }
    }

    private static Set<String> ownAddresses() throws SocketException {
        Set<String> out = new HashSet<>();
        for (NetworkInterface i : NetworkInterface.networkInterfaces().toList())
            for (InetAddress a : i.inetAddresses().toList()) out.add(a.getHostAddress());
        return out;
    }
}
