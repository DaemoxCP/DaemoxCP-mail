package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Logger;

import org.daemoxcp.mail.system.JailSection;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.ShownException;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Whether a ban closes SSH too (29/12/2026). Three kinds of ban close every port: the one of the panel's sign-in, the one
 * for repeated bans, and the ones by hand. Until then SSH was always among them; now it is a choice of the Fail2ban page,
 * and a new installation leaves SSH out: getting a password wrong does not lock anyone out of the server.
 *
 * <p>The choice is kept where fail2ban reads it, in the action of the panel's jail (jail.local), as in DaemoxCP Web; the
 * jail of the repeated bans and pf.conf's rule for the bans by hand follow it. A server set up before keeps what it had:
 * its jail says every port. A line somebody wrote for something else is never changed.
 */
public final class SshAndBans {

    private static final Logger LOGGER = Logger.getLogger(SshAndBans.class.getName());

    private SshAndBans() {}

    static final String AUTH = Fail2banAutoSetup.AUTH_JAIL, REPEATED = "recidive";

    // Variables only so that the tests have files, a fail2ban and an sshd of their own.
    static Path jailLocal = Path.of(Fail2banManager.JAIL_LOCAL), mailJails = Path.of(Fail2banAutoSetup.MAIL_JAILS);
    static Supplier<SortedSet<Integer>> sshPorts = () -> PfPolicy.currentPorts().ssh();
    static Function<List<String>, Shell.Result> client = a -> Fail2banClient.run(Duration.ofSeconds(60), a.toArray(String[]::new));
    static Supplier<Boolean> pfOn = PfConfFile::enabled;
    /** The panel's own pf.conf written again by the choice of now. */
    static Runnable pfConf = PfPolicy::ensureAtBoot;

    private static String read(Path f) {
        try {
            return Files.isRegularFile(f) ? Files.readString(f, StandardCharsets.UTF_8) : null;
        } catch (IOException e) {
            return null;
        }
    }

    /** The ports the panel's bans leave open: none when SSH is closed too, or when there is no jail to say it. */
    static SortedSet<Integer> leftOpen() {
        String line = BanPorts.pfLine(read(jailLocal), AUTH);
        return line == null ? new TreeSet<>() : BanPorts.leftOpen(line, sshPorts.get());
    }

    /** pf's line for a jail that closes every port, but SSH's when it is left out. */
    static String action(String jail, SortedSet<Integer> open) { return BanPorts.written(jail, BanPorts.EVERY_BY_NUMBER, open); }

    // ---------- pf.conf ----------

    /** pf.conf's rules for the bans by hand. */
    static List<String> rules(SortedSet<Integer> open) { return BanPorts.rules("block in quick", AddressBans.TABLE, open); }

    private static final String EVERYTHING = rules(new TreeSet<>()).getFirst(), BUT_SSH = EVERYTHING.replace("quick", "quick proto tcp") + " to any port {",
            NOT_TCP = rules(new TreeSet<>(List.of(22))).getLast();

    private static String words(String line) { return line.strip().replaceAll("\\s+", " "); }

    /** Is this line of pf.conf one of the panel's rules for the bans by hand, in either form? */
    static boolean rule(String line) {
        String l = words(line);
        return l.equals(EVERYTHING) || l.startsWith(BUT_SSH) || l.equals(NOT_TCP);
    }

    /** A pf.conf with the rules of the bans by hand as the choice wants them; null when it has none of the panel's. Pure. */
    static String withRules(String pfConf, SortedSet<Integer> open) {
        List<String> out = new ArrayList<>();
        boolean there = false;
        for (String line : pfConf.split("\n", -1)) {
            if (!rule(line)) out.add(line);
            else if (!there) {
                out.addAll(rules(open));
                there = true;
            }
        }
        return there ? String.join("\n", out) : null;
    }

    // ---------- the page ----------

    /** What the page shows; it changes nothing. */
    static JSONObject status() {
        String line = BanPorts.pfLine(read(jailLocal), AUTH);
        SortedSet<Integer> ssh = sshPorts.get();
        return new JSONObject().put("file", jailLocal.toString()).put("jail", JailSection.has(String.valueOf(read(jailLocal)), AUTH))
                .put("action", line == null ? "" : line).put("ssh", BanPorts.choice(AUTH, line, ssh)).put("sshPorts", new JSONArray(ssh))
                .put("leftOpen", new JSONArray(BanPorts.leftOpen(line, ssh)));
    }

    /** The choice: SSH closed by the bans too, or left out. The bans of now follow. Everything as it was when something refuses it. */
    public static synchronized void set(boolean closed) throws IOException {
        SortedSet<Integer> ssh = sshPorts.get(), open = closed ? new TreeSet<>() : ssh;
        if (open.isEmpty() && !closed) throw refused("noSshd", Map.of());
        String own = read(jailLocal), others = read(mailJails), pf = read(PfConfFile.path());
        if (own == null || !JailSection.has(own, AUTH)) throw refused("noJail", Map.of("file", jailLocal.toString()));
        if (BanPorts.choice(AUTH, BanPorts.pfLine(own, AUTH), ssh).equals("other")) throw refused("ownAction", Map.of("file", jailLocal.toString()));

        Map<Path, String> before = new LinkedHashMap<>();
        List<String> jails = new ArrayList<>(List.of(AUTH));
        try {
            before.put(jailLocal, own);
            WholeFile.write(jailLocal, trueComment(with(own, AUTH, open)));
            // Somebody's own rule for the repeated bans stays; the page's sentence speaks of the panel's sign-in and the bans by hand.
            if (others != null && !BanPorts.choice(REPEATED, BanPorts.pfLine(others, REPEATED), ssh).equals("other")) {
                before.put(mailJails, others);
                WholeFile.write(mailJails, with(others, REPEATED, open));
                jails.add(REPEATED);
            }
            Shell.Result dump = client.apply(List.of("-d"));
            if (!dump.success()) throw refused("fileRefused", Map.of("said", last(dump)));
            // Another file of fail2ban's may give the jail another action, and win.
            if (dump.output().lines().noneMatch(l -> l.startsWith("['multi-set', '" + AUTH + "', 'action', 'pf', ") && l.contains("port=\"" + portOf(open) + "\"")))
                throw refused("elsewhere", Map.of("jail", AUTH));
            followInPfConf(open);
            if (client.apply(List.of("ping")).success()) for (String jail : jails) {
                Shell.Result r = client.apply(List.of("reload", "--restart", jail));
                if (!r.success()) throw refused("notTaken", Map.of("said", last(r)));
            }
        } catch (IOException | RuntimeException e) {
            for (Map.Entry<Path, String> f : before.entrySet()) WholeFile.write(f.getKey(), f.getValue());
            if (pf != null && !pf.equals(read(PfConfFile.path()))) {
                PfConfFile.putBack(pf);
                PfConfFile.loadOrPutBack(pf);
            }
            if (client.apply(List.of("ping")).success()) for (String jail : jails) client.apply(List.of("reload", "--restart", jail));
            throw e;
        }
        LOGGER.info("[SshAndBans] DONE: a ban " + (closed ? "closes SSH too" : "leaves SSH out " + ssh) + " (" + jailLocal + ")");
    }

    private static String portOf(SortedSet<Integer> open) { return open.isEmpty() ? "0:65535" : BanPorts.allBut(open); }

    private static String with(String file, String jail, SortedSet<Integer> open) {
        List<String> now = new ArrayList<>();
        for (String l : JailSection.value(file, jail, "action")) now.add(l.startsWith("pf[") ? action(jail, open) : l);
        return JailSection.with(file, jail, "action", now);
    }

    /** The comment of the jail until 1.0.9 said that the panel never changes it: the page now does, when it is asked to. */
    static String trueComment(String jailFile) {
        return jailFile.replace("the values can be changed freely, the panel does not\n# rewrite this section once it is there.\n",
                "the values can be changed freely. The panel\n# changes only what is chosen on its Fail2ban page.\n");
    }

    /**
     * pf.conf's rule for the bans by hand by the choice of now: the panel's own file written again as at a start; in somebody
     * else's only that rule, if it is the panel's. pf off, or no pf.conf: it is written when there is one.
     */
    private static void followInPfConf(SortedSet<Integer> open) throws IOException {
        String now = read(PfConfFile.path());
        if (now == null) return;
        if (PfPolicy.panels(now)) {
            pfConf.run();
            String after = read(PfConfFile.path());
            if (pfOn.get() && after != null && after.lines().filter(SshAndBans::rule).map(SshAndBans::words).toList().equals(rules(open))) return;
            if (!pfOn.get()) return;
            throw refused("pfRefused", Map.of("said", ""));
        }
        String next = withRules(now, open);
        if (next == null || next.equals(now)) return;
        PfConfFile.Replaced r = PfConfFile.replace(next);
        String said = r.done() ? PfConfFile.loadOrPutBack(now) : r.refused();
        if (said != null) throw refused("pfRefused", Map.of("said", said));
    }

    private static String last(Shell.Result r) {
        String said = r.outputTrim();
        return said.length() <= 300 ? said : said.substring(said.length() - 300);
    }

    private static ShownException.Argument refused(String key, Map<String, ?> values) {
        return ShownException.Argument.of("server.guard." + key, values);
    }
}
