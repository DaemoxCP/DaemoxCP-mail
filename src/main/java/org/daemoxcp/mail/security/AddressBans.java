package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.daemoxcp.mail.system.InTheWay;
import org.daemoxcp.mail.system.Product;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The bans by hand of the Fail2ban page, each for as long as it was asked (28/12/2026): {@link BanList}'s file, pf's
 * table and what the panel and the webmail refuse themselves ({@link BannedVisitors}).
 *
 * <p>The file and the table are the ones of the permanent bans of before, with their names, and those bans go on: a line
 * with the address alone is a ban for ever. pf.conf loads the file into its table by itself, when the machine starts and
 * at every load of the rules, and its rule stands before every other one: a banned address reaches nothing, SSH in or out
 * as chosen on the page ({@link SshAndBans}). They work with fail2ban off, and without it.
 *
 * <p>A line that is no ban would make pf refuse the whole pf.conf, and a word it would look up in DNS (measured on
 * 16/12/2026): it becomes a comment before anything loads the file ({@link BanList#tidy}).
 *
 * <p>Every {@link #EVERY} the panel looks at the file and at the clock: a ban that ended goes away, a line added or taken
 * away by hand counts. With the panel stopped, a ban waits for its start to end: it never ends too soon.
 */
public final class AddressBans {

    private static final Logger LOGGER = Logger.getLogger(AddressBans.class.getName());

    private AddressBans() {}

    /** The file and pf's table: their names are in pf.conf, and stay. */
    public static final String FILE = "/var/db/" + Product.SLUG + "/permaban.list", TABLE = "permaban";
    static final Duration EVERY = Duration.ofSeconds(20);

    // Variables only so that the tests have a file, a pf table and a clock of their own.
    static Path file = Path.of(FILE);
    static String table = TABLE;
    static Supplier<Instant> clock = Instant::now;
    /** Who refuses them besides pf, the panel and the webmail: null when done, else what went wrong. */
    static java.util.function.Function<List<String>, String> visitors = BannedVisitors::byHand;
    /** pf's table filled with these addresses, one on each line; null when done, else what pfctl said. */
    static UnaryOperator<String> pf = AddressBans::load;

    /** The addresses pf holds in the table and a rule of its blocks; null when no rule names the table: then nobody is blocked. */
    static Supplier<List<String>> held = () -> !Shell.run(Duration.ofSeconds(15), "/sbin/pfctl", "-sr").output().contains("<" + table + ">") ? null
            : Shell.run(Duration.ofSeconds(15), "/sbin/pfctl", "-t", table, "-T", "show").output().lines()
                    .map(l -> BanList.read(l.strip())).filter(BanList.Read::ok).map(BanList.Read::address).toList();

    /** The addresses pf has, the ones the panel and the webmail refuse, and the last ones either did not take. */
    private static List<String> loaded = null, refused = null, notTaken = null, notRefused = null;
    private static volatile List<BanList.Ban> on = List.of();
    private static volatile List<String> strange = List.of();

    /** The first words of the file's comment until 28/12/2026: it said not to change the file by hand. */
    private static final String OLD_HEAD = "# Permaban list ";

    /** The comment the file starts with, when the panel makes it. */
    public static final String HEAD = "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN
            + ": the addresses banned by hand from the Fail2ban page, one on each line.\n"
            + "# After the address: until when (UTC) or \"for ever\", since when, and the note.\n"
            + "# To change it by hand: add a line, or take one away, and within half a minute it counts.\n"
            + "# pf.conf loads this file into its table <" + TABLE + ">, which its rules block.\n";

    // Byte for byte, whatever a hand wrote in it: ISO 8859-1 has a character for each, and gives the same bytes back.
    // A link is followed, as pf does.
    private static String raw() throws IOException {
        return Files.isRegularFile(file) ? Files.readString(file, StandardCharsets.ISO_8859_1) : "";
    }

    /** The file's text, with today's head in place of the one of before. */
    private static String text() throws IOException {
        String text = raw();
        return text.startsWith(OLD_HEAD) ? HEAD + text.lines().dropWhile(l -> l.startsWith("#")).dropWhile(String::isEmpty)
                .map(l -> l + "\n").collect(java.util.stream.Collectors.joining()) : text;
    }

    private static void write(String text) throws IOException {
        make();
        WholeFile.write(file, text.getBytes(StandardCharsets.ISO_8859_1));
    }

    /**
     * The file, when it is missing: pf.conf names it, and pf refuses a pf.conf whose file is not there. The installation
     * makes it empty: whoever opens it finds what it is for.
     */
    private static void make() throws IOException {
        if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && Files.size(file) == 0) {
            Files.writeString(file, HEAD, StandardCharsets.ISO_8859_1);
            return;
        }
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) return;
        Files.createDirectories(file.getParent());
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r-----")));
        Files.writeString(file, HEAD, StandardCharsets.ISO_8859_1);
    }

    /** The bans on now. */
    public static List<BanList.Ban> list() {
        return BanList.on(on, clock.get());
    }

    /** The file's lines that are no ban, made comments: the page shows them. */
    static List<String> strange() {
        return strange;
    }

    /** An address banned for so many seconds (0: for ever), in place of the ban by hand it had. Null, or what went wrong. */
    static synchronized String add(String address, long seconds, String note) throws IOException {
        String before = BanList.tidy(text(), clock.get());
        List<BanList.Ban> bans = BanList.parse(before);
        if (bans.size() >= BanList.MAX && bans.stream().noneMatch(b -> b.address().equals(address))) return "full";
        write(BanList.with(before, HEAD, BanList.ban(address, seconds, note, clock.get())));
        refresh(true);
        // The connections it had open, which pf would let go on: ended.
        if (held.get() != null) closeConnections(address, PfPolicy.bansLeaveOpen.get());
        return null;
    }

    /** With SSH left out, sshd's stay: pfctl ends a state by its number, and only the others' are given to it. */
    private static void closeConnections(String address, java.util.SortedSet<Integer> open) {
        if (open.isEmpty()) pfctl.apply(new String[]{"-k", address});
        else for (String id : BanPorts.states(pfctl.apply(new String[]{"-ss", "-vv"}), BanList.covered(address), open))
            pfctl.apply(new String[]{"-k", "id", "-k", id});
    }

    /** The ban by hand of this address, or of this network, taken away. False when it had none. */
    static synchronized boolean remove(String address) throws IOException {
        String before = text(), after = BanList.without(before, address);
        if (after.equals(before)) return false;
        write(after);
        refresh(true);
        return true;
    }

    /**
     * The file put in order, before pf.conf is loaded: made when it is missing, the bans that ended taken away, a line
     * that is no ban a comment, the head of before replaced by today's.
     */
    static synchronized void prepare() throws IOException {
        make();
        String before = raw(), text = BanList.tidy(text(), clock.get());
        List<BanList.Ban> still = BanList.parse(text);
        if (!text.equals(before)) {
            write(text);
            LOGGER.info("[AddressBans] " + file + " put in order: " + (BanList.parse(before).size() - still.size())
                    + " ban(s) ended, " + still.size() + " still on, " + BanList.strange(text).size() + " line(s) not a ban");
        }
        on = still;
        strange = BanList.strange(text);
    }

    /**
     * The file, the clock, pf, the panel and the webmail brought together. {@code now}: a change was just made; otherwise
     * the look of every {@link #EVERY}, which also fills pf's table again when pf lost it.
     */
    static synchronized void refresh(boolean now) throws IOException {
        prepare();
        List<String> addresses = on.stream().map(BanList.Ban::address).toList();
        if (!addresses.equals(refused)) {
            String wrong = visitors.apply(addresses);
            // Tried again at the next look; said once for each list.
            if (wrong != null && !addresses.equals(notRefused))
                LOGGER.info("[AddressBans] the panel and the webmail did not get the bans by hand, pf has them: " + wrong);
            refused = wrong == null ? addresses : null;
            notRefused = wrong == null ? null : addresses;
        }
        if (addresses.equals(loaded) && (addresses.isEmpty() || !now && holds(addresses))) return;
        String said = pf.apply(String.join("\n", addresses) + "\n");
        if (said == null) {
            loaded = addresses;
            notTaken = null;
            return;
        }
        // INFO, not WARNING: pf off is a state of the machine, said by the page; an update of the panel goes back at
        // every warning of a start. Once for each list.
        if (!addresses.equals(notTaken))
            LOGGER.info("[AddressBans] pf did not take the bans by hand, the panel and the webmail refuse them all the same: " + said);
        loaded = null;
        notTaken = addresses;
    }

    /** Whether pf blocks exactly these; with no rule for the table there is nothing to put back, and the page says it. */
    private static boolean holds(List<String> addresses) {
        List<String> there = held.get();
        return there == null || Set.copyOf(there).equals(Set.copyOf(addresses));
    }

    private static String load(String addresses) {
        if (!Files.isExecutable(Path.of("/sbin/pfctl"))) return "no pfctl";
        Shell.Result r = Shell.runWithInput(Duration.ofSeconds(20), addresses, "/sbin/pfctl", "-t", table, "-T", "replace", "-f", "-");
        return r.success() ? null : r.outputTrim();
    }

    /** pfctl with these arguments; a variable only for the tests. */
    static java.util.function.Function<String[], String> pfctl = arguments -> {
        String[] command = new String[arguments.length + 1];
        command[0] = "/sbin/pfctl";
        System.arraycopy(arguments, 0, command, 1, arguments.length);
        return Shell.run(Duration.ofSeconds(20), command).output();
    };

    // ---------- the page ----------

    /** pf's rule for the table is loaded: without it nobody is blocked. */
    private static boolean ruleLoaded() {
        return held.get() != null;
    }

    /** Everything the page's card shows; it changes nothing. */
    public static JSONObject page(Fail2banManager manager) {
        Fail2banBans.All all = manager.bans.banned();
        JSONArray bans = new JSONArray();
        for (Fail2banBans.Banned b : all.bans())
            bans.put(new JSONObject().put("address", b.address()).put("jail", b.jail()).put("note", b.note())
                    .put("since", b.since() == null ? JSONObject.NULL : b.since().toString())
                    .put("until", b.until() == null ? JSONObject.NULL : b.until().toString()));
        String theirs = PfPolicy.theirFile();
        boolean pfOn = PfConfFile.enabled(), installed = manager.isInstalled(), running = installed && manager.isRunning();
        return new JSONObject().put("success", true).put("bans", bans).put("notRead", new JSONArray(all.notRead()))
                .put("now", Instant.now().toString()).put("installed", installed).put("running", running)
                .put("refused", installed && !running ? Fail2banRefusal.now() : "")
                .put("strange", new JSONArray(strange())).put("file", file.toString()).put("table", table)
                .put("pf", pfOn).put("ipfw", !pfOn && InTheWay.ipfw()).put("rule", pfOn && ruleLoaded()).put("theirFile", theirs == null ? "" : theirs)
                .put("guard", SshAndBans.status());
    }

    private static ScheduledExecutorService scheduler;

    /** At the panel's start: the bans of the file in pf, the panel and the webmail, then a look every {@link #EVERY}. */
    public static synchronized void start() {
        look();
        if (scheduler != null) return;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "bans-by-hand");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleWithFixedDelay(AddressBans::look, EVERY.toSeconds(), EVERY.toSeconds(), TimeUnit.SECONDS);
    }

    private static void look() {
        try {
            refresh(false);
        } catch (Throwable e) {
            // Throwable: what leaves a periodic task stops all its later runs (PeriodicTasksTest). The bans of before stay.
            LOGGER.log(Level.WARNING, "[AddressBans] the bans by hand were not looked at: " + e.getClass().getSimpleName(), e);
        }
    }
}
