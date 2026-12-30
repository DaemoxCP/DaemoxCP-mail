package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.AtStop;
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
import java.util.function.IntConsumer;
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

    /** Pages at work (hold), since when none is, the closings that wait for them, and whether the program is ending. */
    private static final Object TURN = new Object();
    private static int pages, waiting;
    private static long free;
    static boolean ending;
    private static boolean told;

    // A variable only so that the tests see when it is done, and nothing is closed there.
    static IntConsumer closing = PfTurnedOn::close;

    /** A page at work: what was open before pf, its own connection too, is closed after it has answered. */
    public interface Hold extends AutoCloseable {
        @Override void close();
    }

    /** For a page whose work may turn pf on, from its beginning until it has answered. */
    public static Hold hold() {
        synchronized (TURN) { pages++; }
        return () -> {
            synchronized (TURN) {
                pages--;
                free = System.nanoTime();
                TURN.notifyAll();
            }
        };
    }

    /**
     * Closes them two seconds from now, or after the page that is at work has answered; at once when the program ends before (an
     * installation, --panel-port). With {@code only} above 0 those of that port alone: with rules of somebody else's nobody knows what they
     * let in.
     */
    public static void closeWhatWasOpen(int only) {
        Thread t = new Thread(() -> {
            try {
                synchronized (TURN) {
                    long latest = System.nanoTime() + Duration.ofMinutes(2).toNanos();
                    while (!ending && System.nanoTime() - latest < 0 && (pages > 0 || System.nanoTime() - free < Duration.ofSeconds(2).toNanos())) TURN.wait(100);
                }
                closing.accept(only);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Throwable e) {
                LOGGER.info("[PfTurnedOn] the connections open before pf were not closed: " + e.getMessage());
            } finally {
                synchronized (TURN) {
                    waiting--;
                    TURN.notifyAll();
                }
            }
        }, "pf-turned-on");
        t.setDaemon(true);
        boolean first;
        synchronized (TURN) {
            waiting++;
            free = System.nanoTime();
            first = !told;
            told = true;
        }
        t.start();
        if (first) AtStop.run(PfTurnedOn::atStop);
    }

    /** The program ends: nobody waits for an answer any more, and what was to be closed is closed before it is gone. */
    static void atStop() {
        synchronized (TURN) {
            ending = true;
            TURN.notifyAll();
            long latest = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            try {
                while (waiting > 0 && System.nanoTime() - latest < 0) TURN.wait(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void close(int only) {
        try {
            Shell.Result sockets = Shell.run(Duration.ofSeconds(15), "sockstat", "-46", "-P", "tcp");
            Set<Integer> ssh = sockets.success() ? sshHere(sockets.output()) : null;
            if (ssh == null) {
                LOGGER.info("[PfTurnedOn] sockstat did not say which connections are SSH's: those open before pf are left as they are");
                return;
            }
            // First who is there, then whom pf knows: one that begins in between is known, or not in the list
            String listed = Shell.run(Duration.ofSeconds(30), TCPDROP, "-l", "-a").output();
            Set<List<String>> known = known(Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-ss").output());
            List<List<String>> open = toClose(listed, known, ssh, only, ownAddresses());
            // All together: a browser told on one of them asks again on the next, and gives up at the third
            long closed = open.parallelStream()
                    .filter(c -> Shell.run(Duration.ofSeconds(10), TCPDROP, c.get(0), c.get(1), c.get(2), c.get(3)).success()).count();
            LOGGER.info("[PfTurnedOn] pf was turned on: " + closed + " connections open before it closed, SSH's left alone");
        } catch (SocketException e) {
            LOGGER.info("[PfTurnedOn] the connections open before pf were not closed: " + e.getMessage());
        }
    }

    /**
     * The ports of this server that are SSH's, from {@code sockstat -46 -P tcp}: sshd's, and those of its sessions, which go on with sshd
     * stopped or moved to another port. Null when that is not an answer of sockstat's. Pure.
     */
    static Set<Integer> sshHere(String sockstat) {
        if (!sockstat.contains("LOCAL ADDRESS")) return null;
        Set<Integer> out = new HashSet<>();
        for (String line : sockstat.split("\n")) {
            String[] f = line.strip().split("\\s+");
            if (f.length < 6 || !f[1].startsWith("sshd")) continue;
            String port = f[5].substring(f[5].lastIndexOf(':') + 1);
            if (port.matches("[0-9]{1,5}")) out.add(Integer.parseInt(port));
        }
        return out;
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
