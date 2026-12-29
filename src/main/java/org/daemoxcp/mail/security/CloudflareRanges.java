package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.Product;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.regex.Pattern;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * Cloudflare's addresses, kept up to date by the panel (26/11/2026, the owner's decision).
 *
 * <p>The panel uses them twice: to believe {@code CF-Connecting-IP} only from Cloudflare ({@link TrustedProxy}), and
 * for pf, which lets the panel's port in only from Cloudflare when the panel's name goes through Cloudflare's proxy
 * ({@code PfPolicy}). Ported from DaemoxCP Web on 26/11/2026. Here the panel is two processes: the root part checks,
 * keeps the list and writes pf's table; it also publishes a copy, {@link #PUBLISHED}, that the web part (the user
 * daemoxcp_mail, which answers the requests) reads and cannot change. Both read their file again when it changes.
 *
 * <p>Until today the ranges were written in the code by hand and only compared with the official lists on request. Now, once a day (and on "Check now"), the panel downloads https://www.cloudflare.com/ips-v4 and ips-v6,
 * compares them with the ones it uses, adds the new ranges and removes the ones that are gone; it writes the outcome
 * in the log and in the Settings page, and puts the new list in pf's table at once.
 *
 * <p>A list of whom to trust does not change on any answer: what it would let in is a decision about security. So an
 * answer changes the list only if everything checks:
 * <ul>
 *   <li>both downloads answered 200 over HTTPS, with no redirect, and every line is a CIDR of the right family
 *       (the checks of {@link #download});</li>
 *   <li>each family has at least {@link #MIN_CREDIBLE} ranges, none wider than /{@value #WIDEST_V4} for
 *       IPv4 or /{@value #WIDEST_V6} for IPv6 (Cloudflare's widest are a /13 and a /29: a /0 would trust everyone);</li>
 *   <li>no family loses more than half of its ranges at once.</li>
 * </ul>
 * Otherwise the list stays as it is, and the refusal is in the log, in the page and in the periodic report: a person
 * decides. When the only reason is that more than half of a family would go (Cloudflare may really do it one day), the
 * lists are kept aside ("pending") and a person who has looked at them can take them from the page
 * ({@link #acceptPending}); a broken answer (too few ranges, a line that is not a range, a range far too wide) never can. The list in use is kept in {@link #STATE}; without it (a new server) the panel starts from the ranges it has
 * in the code, {@link TrustedProxy#cloudflareV4()} and {@link TrustedProxy#cloudflareV6()}. Instants are UTC (r13).
 */
public final class CloudflareRanges {

    private static final Logger LOGGER = Logger.getLogger(CloudflareRanges.class.getName());

    /** The list in use, with when and from where it came, and the last check. Written by root only. */
    static Path STATE = Path.of("/var/db/" + Product.SLUG, "cloudflare-ranges.json");
    /** The same list as pf reads it: one range per line (table &lt;cloudflare&gt; persist file). */
    public static Path TABLE_FILE = Path.of("/var/db/" + Product.SLUG, "cloudflare.list");
    /**
     * The copy the web part reads: in the folder of the socket (PanelSeparation), root:daemoxcp_mail 0750, the file
     * 0640 root:daemoxcp_mail. The web part reads it and cannot change it.
     */
    static Path PUBLISHED = Path.of(System.getProperty("daemoxcp.mail.run.dir", "/var/run/" + Product.SLUG), "cloudflare-ranges.list");
    /** The official lists, and when the ranges written in the code were aligned with them by hand. */
    public static final String URL_V4 = "https://www.cloudflare.com/ips-v4";
    public static final String URL_V6 = "https://www.cloudflare.com/ips-v6";
    /** Below this a list is a broken answer, not a change: Cloudflare has published 15 IPv4 and 7 IPv6 ranges for years. */
    public static final int MIN_CREDIBLE = 5;
    /** The name of pf's table. */
    public static final String PF_TABLE = "cloudflare";

    /** The widest prefix accepted: Cloudflare's widest IPv4 range is a /13, the widest IPv6 one a /29. */
    static final int WIDEST_V4 = 10, WIDEST_V6 = 16;

    static final Duration EVERY = Duration.ofHours(24);
    /** Between two "Check now". */
    static final Duration MANUAL_GAP = Duration.ofSeconds(60);

    private static final Object LOCK = new Object();
    private static volatile ScheduledExecutorService scheduler;

    /** The two families of the list in use. */
    record Ranges(List<String> v4, List<String> v6) {
        Ranges {
            v4 = List.copyOf(v4);
            v6 = List.copyOf(v6);
        }
    }

    private static volatile Ranges current;

    private CloudflareRanges() {}

    /** The IPv4 ranges in use. */
    public static List<String> v4() {
        return ranges().v4();
    }

    /** The IPv6 ranges in use. */
    public static List<String> v6() {
        return ranges().v6();
    }

    /** The file the list was last read from, its time, and when it was last looked at. */
    private static volatile FileTime readTime;
    private static volatile long lookedAt;
    /** How often the file is looked at again; the tests shorten it. */
    static long recheckMillis = 10_000;

    /**
     * The list in use: read from the state (root part) or from the published copy (web part), and read again when the
     * file changes, at most once every ten seconds.
     */
    private static Ranges ranges() {
        Ranges r = current;
        long now = System.currentTimeMillis();
        if (r != null && now - lookedAt < recheckMillis) return r;
        synchronized (LOCK) {
            lookedAt = now;
            FileTime t = sourceTime();
            if (current == null || (t != null && !t.equals(readTime))) {
                current = load(readSource());
                readTime = t;
            }
            return current;
        }
    }

    private static FileTime sourceTime() {
        for (Path p : new Path[] { STATE, PUBLISHED }) {
            try {
                if (Files.isReadable(p)) return Files.getLastModifiedTime(p);
            } catch (Exception ignored) {
                // the next one
            }
        }
        return null;
    }

    /** The state if this process can read it (root), otherwise the published copy (the web part). */
    private static JSONObject readSource() {
        JSONObject s = readState();
        if (s != null) return s;
        try {
            if (!Files.isReadable(PUBLISHED)) return null;
            List<String> v4 = new ArrayList<>(), v6 = new ArrayList<>();
            for (String line : Files.readAllLines(PUBLISHED, StandardCharsets.UTF_8)) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                (t.contains(":") ? v6 : v4).add(t);
            }
            return new JSONObject().put("v4", new JSONArray(v4)).put("v6", new JSONArray(v6));
        } catch (Exception e) {
            return null;
        }
    }

    /** True if the address is one of Cloudflare's, by the list in use. */
    public static boolean covers(InetAddress a) {
        if (a == null) return false;
        byte[] b = a.getAddress();
        List<String> list = b.length == 4 ? v4() : b.length == 16 ? v6() : List.of();
        for (String cidr : list) if (inCidr(b, cidr)) return true;
        return false;
    }

    /*
     * ===================================================================
     * The decision: pure, tested without the network
     * ===================================================================
     */

    /** The list a saved state gives, or the one in the code if the state is missing or not a valid list. Pure. */
    static Ranges load(JSONObject state) {
        Ranges builtIn = new Ranges(TrustedProxy.cloudflareV4(), TrustedProxy.cloudflareV6());
        if (state == null) return builtIn;
        List<String> v4 = strings(state.optJSONArray("v4")), v6 = strings(state.optJSONArray("v6"));
        if (refusal(v4, v6, null) != null) return builtIn;
        return new Ranges(v4, v6);
    }

    private static List<String> strings(JSONArray a) {
        List<String> out = new ArrayList<>();
        if (a == null) return out;
        for (int i = 0; i < a.length(); i++) out.add(a.optString(i, ""));
        return out;
    }

    /**
     * Why a new list is not taken, or null if it can be. {@code now} is the list in use (null: only the shape is
     * checked, as for a saved state). Pure.
     */
    static String refusal(List<String> v4, List<String> v6, Ranges now) {
        for (String[] fam : new String[][] { { "v4" }, { "v6" } }) {
            boolean six = fam[0].equals("v6");
            List<String> list = six ? v6 : v4;
            if (list.size() < MIN_CREDIBLE) return "too_few_" + fam[0];
            for (String cidr : list) {
                if (!validCidr(cidr, six)) return "invalid_" + fam[0];
                int prefix = Integer.parseInt(cidr.substring(cidr.indexOf('/') + 1));
                if (prefix < (six ? WIDEST_V6 : WIDEST_V4)) return "too_wide_" + fam[0];
            }
            if (now != null) {
                List<String> before = six ? now.v6() : now.v4();
                long gone = before.stream().filter(c -> !list.contains(c)).count();
                if (gone * 2 > before.size()) return "half_gone_" + fam[0];
            }
        }
        return null;
    }

    /**
     * What a check does with the official lists: the ranges added and removed per family, and whether the list
     * changes. Pure.
     *
     * @return changed, refused (a code, or absent), v4/v6 {added, removed, official}
     */
    static JSONObject decide(Ranges now, List<String> officialV4, List<String> officialV6) {
        JSONObject r = new JSONObject()
                .put("v4", diff(now.v4(), officialV4))
                .put("v6", diff(now.v6(), officialV6));
        boolean differs = r.getJSONObject("v4").getJSONArray("added").length() + r.getJSONObject("v4").getJSONArray("removed").length()
                + r.getJSONObject("v6").getJSONArray("added").length() + r.getJSONObject("v6").getJSONArray("removed").length() > 0;
        String no = differs ? refusal(officialV4, officialV6, now) : null;
        if (no != null) r.put("refused", no);
        return r.put("changed", differs && no == null);
    }

    private static JSONObject diff(List<String> before, List<String> after) {
        Set<String> b = new LinkedHashSet<>(before), a = new LinkedHashSet<>(after);
        JSONArray added = new JSONArray(), removed = new JSONArray();
        for (String c : a) if (!b.contains(c)) added.put(c);
        for (String c : b) if (!a.contains(c)) removed.put(c);
        return new JSONObject().put("added", added).put("removed", removed).put("official", new JSONArray(a));
    }

    /** Whether a check is due. A date in the future (a clock that went back) counts as no check. Pure. */
    static boolean due(JSONObject state, Instant now, Duration gap) {
        JSONObject last = state == null ? null : state.optJSONObject("lastCheck");
        Instant at = last == null ? null : instant(last.optString("checkedAt", ""));
        return at == null || at.isAfter(now) || Duration.between(at, now).compareTo(gap) >= 0;
    }

    private static Instant instant(String v) {
        try {
            return v.isEmpty() ? null : Instant.parse(v);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /*
     * ===================================================================
     * The check, its state, pf's table
     * ===================================================================
     */

    /**
     * One check against the two addresses: download, decision, and the new list in use, in its file and in pf if it
     * changes. Returns what the page shows.
     */
    static JSONObject check(String urlV4, String urlV6, Instant now) {
        synchronized (LOCK) {
            Ranges before = ranges();
            JSONObject state = readState();
            if (state == null) state = new JSONObject();
            JSONObject compared = download(urlV4, urlV6);
            JSONObject last = new JSONObject().put("checkedAt", now.toString());
            if (!compared.optBoolean("checked")) {
                last.put("ok", false);
                for (String k : List.of("error", "url", "status", "valid", "discarded", "detail"))
                    if (compared.has(k)) last.put(k, compared.get(k));
                // Since when the lists cannot be read: the first failure after a good check, kept until the next good one.
                if (!state.has("failingSince")) state.put("failingSince", now.toString());
                state.put("lastCheck", last);
                writeState(before, state);
                LOGGER.warning("[CloudflareRanges] the official lists could not be read, the list stays as it is: " + errorText(last));
                return result(state, last, null);
            }
            state.remove("failingSince");
            List<String> v4 = strings(compared.getJSONArray("v4")), v6 = strings(compared.getJSONArray("v6"));
            JSONObject d = decide(before, v4, v6);
            last.put("ok", true).put("v4", d.getJSONObject("v4")).put("v6", d.getJSONObject("v6"))
                    .put("discardedV4", compared.optInt("discardedV4")).put("discardedV6", compared.optInt("discardedV6"));
            if (d.has("refused")) {
                last.put("refused", d.getString("refused"));
                state.put("lastCheck", last);
                // Only "half gone" can be a real change of Cloudflare's: those lists wait for a person.
                if (d.getString("refused").startsWith("half_gone"))
                    state.put("pending", new JSONObject().put("v4", new JSONArray(v4)).put("v6", new JSONArray(v6)).put("checkedAt", now.toString()));
                else state.remove("pending");
                writeState(before, state);
                LOGGER.warning("[CloudflareRanges] the official lists were NOT taken (" + d.getString("refused") + "): the list stays as it is,"
                        + " a person decides; added " + d.getJSONObject("v4").getJSONArray("added") + d.getJSONObject("v6").getJSONArray("added")
                        + ", removed " + d.getJSONObject("v4").getJSONArray("removed") + d.getJSONObject("v6").getJSONArray("removed"));
                return result(state, last, d);
            }
            state.remove("pending");
            if (d.getBoolean("changed")) {
                Ranges after = new Ranges(v4, v6);
                state.put("updatedAt", now.toString()).put("source", "cloudflare.com");
                state.put("lastCheck", last);
                writeState(after, state);
                current = after;
                String pf = handOver(after, state);
                LOGGER.info("[CloudflareRanges] DONE: Cloudflare's list updated from cloudflare.com: added "
                        + d.getJSONObject("v4").getJSONArray("added") + d.getJSONObject("v6").getJSONArray("added") + ", removed "
                        + d.getJSONObject("v4").getJSONArray("removed") + d.getJSONObject("v6").getJSONArray("removed") + pf);
            } else {
                // Cloudflare's lists confirm the list in use: from now on it is Cloudflare's, as of this check.
                if (!"cloudflare.com".equals(state.optString("source"))) state.put("updatedAt", now.toString()).put("source", "cloudflare.com");
                state.put("lastCheck", last);
                if (state.has("behind")) LOGGER.info("[CloudflareRanges] the list given again to what had not taken it" + handOver(before, state));
                writeState(before, state);
            }
            return result(state, last, d);
        }
    }

    /** Who goes by the list, pf's table and nginx, and what they answered, for the log. The tests put their own. */
    static java.util.function.Supplier<String> followers = () -> CloudflareRanges.touchPf ? reloadPfTable() + org.daemoxcp.mail.system.NginxRealIp.afterRangesChanged() : "";

    /**
     * The list in use given to pf and to nginx. When one of them does not take it, the state says so ("behind") and the page
     * with it, and every check tries again. Until 27/12/2026 only the log knew, and the page said the new list was in force.
     */
    private static String handOver(Ranges r, JSONObject state) {
        String said;
        try {
            writeTable(r);
            said = followers.get();
        } catch (java.io.IOException e) {
            said = "; pf's table file NOT written (" + e.getMessage() + ")";
        }
        boolean refused = said.contains(" NOT ") || said.contains("LEFT: nginx -t"), before = state.has("behind");
        if (refused) state.put("behind", said.substring(2));
        else state.remove("behind");
        if (refused || before) writeState(r, state);
        return said;
    }

    /** Of what pf and nginx answered, who has not taken the list, for the page: "pf", "nginx" or both; the rest is the log's. */
    static String behind(String said) {
        java.util.Set<String> who = new java.util.LinkedHashSet<>();
        for (String part : said.split("; (?=pf's |nginx)"))
            if (part.contains(" NOT ") || part.contains("LEFT: nginx -t")) who.add(part.startsWith("nginx") ? "nginx" : "pf");
        return String.join(", ", who);
    }

    private static JSONObject result(JSONObject state, JSONObject last, JSONObject d) {
        JSONObject r = status(state).put("last", last);
        if (d != null) r.put("changed", d.optBoolean("changed"));
        return r;
    }

    /**
     * The lists a check kept aside because more than half of a family would go, taken by a person who has looked at
     * them (the page, with a recent confirmation and in the audit log). Only lists with the right shape.
     */
    public static JSONObject acceptPending() {
        synchronized (LOCK) {
            JSONObject state = readState();
            JSONObject p = state == null ? null : state.optJSONObject("pending");
            if (p == null) return status(state).put("success", false).put("error", org.daemoxcp.mail.i18n.I18n.tr("cfi.take.nothing"));
            List<String> v4 = strings(p.optJSONArray("v4")), v6 = strings(p.optJSONArray("v6"));
            if (refusal(v4, v6, null) != null) {
                state.remove("pending");
                writeState(ranges(), state);
                return status(state).put("success", false).put("error", org.daemoxcp.mail.i18n.I18n.tr("cfi.take.invalid"));
            }
            Ranges before = ranges(), after = new Ranges(v4, v6);
            Instant now = Instant.now();
            state.remove("pending");
            state.put("updatedAt", now.toString()).put("source", "cloudflare.com");
            JSONObject last = state.optJSONObject("lastCheck");
            if (last == null) last = new JSONObject().put("checkedAt", p.optString("checkedAt"));
            last.remove("refused");
            last.put("ok", true).put("takenAt", now.toString())
                    .put("v4", diff(before.v4(), v4)).put("v6", diff(before.v6(), v6));
            state.put("lastCheck", last);
            writeState(after, state);
            current = after;
            String pf = handOver(after, state);
            LOGGER.info("[CloudflareRanges] DONE: the lists kept aside taken by a person: removed "
                    + last.getJSONObject("v4").getJSONArray("removed") + last.getJSONObject("v6").getJSONArray("removed") + ", added "
                    + last.getJSONObject("v4").getJSONArray("added") + last.getJSONObject("v6").getJSONArray("added") + pf);
            return result(state, last, null).put("changed", true).put("taken", true);
        }
    }

    /** "Check now", at most once a minute. */
    public static JSONObject checkNow() {
        JSONObject state = readState();
        if (!due(state, Instant.now(), MANUAL_GAP)) return status().put("justChecked", true);
        return check(URL_V4, URL_V6, Instant.now());
    }

    /** What the page shows, without the network. */
    public static JSONObject status() {
        return status(readState());
    }

    static JSONObject status(JSONObject state) {
        Ranges r = ranges();
        JSONObject s = new JSONObject().put("success", true)
                .put("v4", new JSONArray(r.v4())).put("v6", new JSONArray(r.v6()))
                .put("urlV4", URL_V4).put("urlV6", URL_V6)
                .put("builtInOn", TrustedProxy.UPDATED_ON)
                .put("source", state == null ? "built-in" : state.optString("source", "built-in"))
                .put("updatedAt", state == null ? "" : state.optString("updatedAt", ""));
        JSONObject last = state == null ? null : state.optJSONObject("lastCheck");
        if (last != null) s.put("last", last);
        if (state != null && state.has("pending")) s.put("pending", true);
        if (state != null && state.has("behind")) s.put("behind", behind(state.getString("behind")));
        return s;
    }

    /** The last check went wrong (unreadable or refused): for the periodic report. Null if all is well. */
    public static JSONObject problem() {
        JSONObject state = readState();
        JSONObject last = state == null ? null : state.optJSONObject("lastCheck");
        if (last == null) return null;
        if (last.has("refused")) return new JSONObject().put("refused", last.getString("refused")).put("checkedAt", last.optString("checkedAt"));
        if (!last.optBoolean("ok", true)) {
            // A day without an answer is normal (the network); three days of them are worth a line, which says since when.
            // Measured from the first failure, not from the last good check: a new server whose first check failed
            // has no good check at all, and its report said "for three days" on the first day.
            Instant since = instant(state.optString("failingSince", last.optString("checkedAt", "")));
            if (since != null && Duration.between(since, Instant.now()).toDays() >= 3)
                return new JSONObject(last.toString()).put("failingSince", since.toString());
        }
        return null;
    }

    /** The daily check: every hour it looks whether a day has passed. Ten minutes after startup. */
    public static void start() {
        synchronized (LOCK) {
            if (scheduler != null) return;
            scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "cloudflare-ranges");
                t.setDaemon(true);
                return t;
            });
            scheduler.scheduleWithFixedDelay(() -> {
                try {
                    if (due(readState(), Instant.now(), EVERY)) check(URL_V4, URL_V6, Instant.now());
                    // The panel's name may have started or stopped going through Cloudflare's proxy.
                    PfPolicy.follow();
                } catch (Throwable e) {
                    // What leaves a periodic task stops all its later runs, without a word (ScheduledExecutorService): an Error too
                    LOGGER.warning("[CloudflareRanges] check failed: " + e.getClass().getSimpleName());
                }
            }, 600, 3600, TimeUnit.SECONDS);
        }
    }

    /**
     * Before pf is written: pf's table file with the list in use, so that pf.conf can load it. True if the file
     * changed: then the table pf already holds is an old one.
     */
    public static boolean writeTableAtBoot() {
        try {
            Ranges r = ranges();
            String want = tableText(r);
            if (Files.isRegularFile(TABLE_FILE) && want.equals(Files.readString(TABLE_FILE, StandardCharsets.UTF_8))) {
                // The run folder is emptied at every boot: the web part's copy is written again anyway.
                if (!Files.isRegularFile(PUBLISHED) || !want.equals(Files.readString(PUBLISHED, StandardCharsets.UTF_8))) publish(r);
                return false;
            }
            writeTable(r);
            return true;
        } catch (Exception e) {
            LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(e), "[CloudflareRanges] pf's table file not written: " + e.getMessage());
            return false;
        }
    }

    /** The table file's text: a comment, then one range per line. Pure. */
    static String tableText(Ranges r) {
        StringBuilder b = new StringBuilder("# Cloudflare's addresses, written by " + Product.NAME + " from " + URL_V4
                + " and " + URL_V6 + ".\n");
        for (String c : r.v4()) b.append(c).append('\n');
        for (String c : r.v6()) b.append(c).append('\n');
        return b.toString();
    }

    static void writeTable(Ranges r) throws java.io.IOException {
        writeAtomically(TABLE_FILE, tableText(r), "rw-r--r--");
        publish(r);
    }

    /** The copy for the web part, when its folder is there: 0640 root:daemoxcp_mail, or 0600 without that group. */
    static void publish(Ranges r) {
        try {
            if (!Files.isDirectory(PUBLISHED.getParent())) return;
            writeAtomically(PUBLISHED, tableText(r), "rw-------");
            try {
                GroupPrincipal g = PUBLISHED.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByGroupName(Product.ID);
                Files.getFileAttributeView(PUBLISHED, PosixFileAttributeView.class).setGroup(g);
                Files.setPosixFilePermissions(PUBLISHED, PosixFilePermissions.fromString("rw-r-----"));
            } catch (Exception noGroup) {
                // no daemoxcp_mail group: the panel runs as root, which reads the state itself
            }
        } catch (Exception e) {
            LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(e), "[CloudflareRanges] the copy for the web part not written: " + e.getMessage());
        }
    }

    /** False only in the tests: they never touch the kernel's table, nor nginx. */
    static boolean touchPf = true;

    /** The new list into pf's table, if pf has it loaded; the rest of pf is not touched. */
    public static String reloadPfTable() {
        if (!touchPf || !Files.isExecutable(Path.of("/sbin/pfctl"))) return "";
        if (!Shell.run(Duration.ofSeconds(15), "/sbin/pfctl", "-t", PF_TABLE, "-T", "show").success()) return "";
        Shell.Result r = Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", PF_TABLE, "-T", "replace", "-f", TABLE_FILE.toString());
        return r.success() ? "; pf's table replaced" : "; pf's table NOT replaced (" + r.outputTrim() + ")";
    }

    private static JSONObject readState() {
        try {
            if (!Files.isRegularFile(STATE)) return null;
            return new JSONObject(Files.readString(STATE, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    private static void writeState(Ranges r, JSONObject state) {
        try {
            state.put("v4", new JSONArray(r.v4())).put("v6", new JSONArray(r.v6()));
            JSONObject last = state.optJSONObject("lastCheck");
            if (last != null && last.optBoolean("ok")) state.put("lastOkAt", last.optString("checkedAt"));
            writeAtomically(STATE, state.toString(2) + "\n", "rw-r--r--");
        } catch (Exception e) {
            LOGGER.warning("[CloudflareRanges] state not saved: " + e.getMessage());
        }
    }

    private static void writeAtomically(Path file, String text, String rights) throws java.io.IOException {
        if (file.getParent() != null) Files.createDirectories(file.getParent());
        Path tmp = file.resolveSibling("." + file.getFileName() + ".tmp");
        Files.writeString(tmp, text, StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString(rights));
        } catch (UnsupportedOperationException ignored) {
            // not a POSIX file system (a test on another system)
        }
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    /** For the tests: the list in use read again from the state file. */
    static void reload() {
        synchronized (LOCK) {
            current = load(readSource());
            readTime = sourceTime();
            lookedAt = System.currentTimeMillis();
        }
    }

    /** For pf: true if every address the name resolves to is one of Cloudflare's (and there is at least one). */
    public static boolean nameGoesThroughCloudflare(String name) {
        return Boolean.TRUE.equals(throughCloudflare(name));
    }

    /**
     * The same, saying when it is not known: null if the name could not be resolved now (no answer from the DNS, or no
     * such name: Java does not tell them apart). An address or an empty name: false.
     */
    public static Boolean throughCloudflare(String name) {
        if (name == null || name.isBlank() || address(name) != null) return false;
        try {
            InetAddress[] all = InetAddress.getAllByName(name.trim());
            if (all.length == 0) return null;
            return allCloudflare(List.of(all));
        } catch (Exception e) {
            return null;
        }
    }

    /** For the tests: the same decision on given addresses. Pure. */
    static boolean allCloudflare(List<InetAddress> addresses) {
        if (addresses == null || addresses.isEmpty()) return false;
        for (InetAddress a : addresses) if (!covers(a)) return false;
        return true;
    }

    /*
     * ===================================================================
     * Download and ranges: the same checks as DaemoxCP Web's TrustedProxy
     * ===================================================================
     */

    /** A line enters the list only if it has the shape of a CIDR. Nothing from an error page gets through. */
    private static final Pattern SHAPE_V4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}/\\d{1,2}$");
    private static final Pattern SHAPE_V6 = Pattern.compile("^[0-9A-Fa-f:]{2,45}/\\d{1,3}$");

    /**
     * The two official lists: {@code checked=false} with the reason if either could not be read (a code, as
     * ReleaseCheck: "status", "few" or "network", with the address and the details; the page and the report put it in
     * words, the log in English, {@link #errorText}), otherwise both lists and how many lines were thrown away. No redirect is followed: a trust list is taken from the address chosen.
     */
    static JSONObject download(String urlV4, String urlV6) {
        JSONObject r = new JSONObject();
        HttpClient cl = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build();
        List<String> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        int[] discarded = new int[2];
        for (int f = 0; f < 2; f++) {
            String url = f == 0 ? urlV4 : urlV6;
            try {
                HttpResponse<String> res = cl.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15))
                        .header("User-Agent", Product.SLUG + " (Cloudflare ranges)").GET().build(), HttpResponse.BodyHandlers.ofString());
                if (res.statusCode() != 200) return r.put("checked", false).put("error", "status").put("url", url).put("status", res.statusCode());
                List<String> good = f == 0 ? v4 : v6;
                for (String line : res.body().split("\\R")) {
                    String t = line.trim();
                    if (t.isEmpty()) continue;
                    boolean shape = f == 1 ? SHAPE_V6.matcher(t).matches() : SHAPE_V4.matcher(t).matches();
                    if (!shape || !validCidr(t, f == 1)) { discarded[f]++; continue; }
                    good.add(t);
                }
                if (good.size() < MIN_CREDIBLE)
                    return r.put("checked", false).put("error", "few").put("url", url).put("valid", good.size()).put("discarded", discarded[f]);
            } catch (Exception e) {
                return r.put("checked", false).put("error", "network").put("url", url)
                        .put("detail", e.getClass().getSimpleName());
            }
        }
        return r.put("checked", true).put("v4", new JSONArray(v4)).put("v6", new JSONArray(v6))
                .put("discardedV4", discarded[0]).put("discardedV6", discarded[1]);
    }

    /** Why the lists could not be read, in English, for the log. */
    static String errorText(JSONObject last) {
        return switch (last.optString("error")) {
            case "status" -> last.optString("url") + " answered " + last.optInt("status") + " instead of 200";
            case "few" -> last.optString("url") + " answered 200 but holds only " + last.optInt("valid") + " valid ranges ("
                    + last.optInt("discarded") + " lines discarded): not a credible answer";
            case "network" -> "could not download " + last.optString("url") + ": " + last.optString("detail");
            default -> last.optString("error");
        };
    }

    /** A literal IP address, never a name resolved by DNS, or null. */
    static InetAddress address(String text) {
        if (text == null) return null;
        String t = text.trim();
        if (t.isEmpty() || t.length() > 45) return null;
        try {
            return InetAddress.ofLiteral(t);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** A CIDR is valid if the network is a literal address of the expected family and the prefix fits. */
    public static boolean validCidr(String cidr, boolean v6) {
        int slash = cidr.indexOf('/');
        if (slash < 0) return false;
        InetAddress network = address(cidr.substring(0, slash));
        if (network == null) return false;
        int length = network.getAddress().length;
        if (v6 ? length != 16 : length != 4) return false;
        try {
            int p = Integer.parseInt(cidr.substring(slash + 1));
            return p >= 0 && p <= length * 8;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** The bits of an address against a CIDR. */
    static boolean inCidr(byte[] address, String cidr) {
        try {
            int slash = cidr.indexOf('/');
            if (slash < 0) return false;
            InetAddress network = address(cidr.substring(0, slash));
            if (network == null) return false;
            byte[] r = network.getAddress();
            if (r.length != address.length) return false;
            int prefix = Integer.parseInt(cidr.substring(slash + 1).trim());
            if (prefix < 0 || prefix > address.length * 8) return false;
            int whole = prefix / 8, left = prefix % 8;
            for (int i = 0; i < whole; i++) if (address[i] != r[i]) return false;
            if (left > 0) {
                int mask = 0xFF << (8 - left);
                if ((address[whole] & mask) != (r[whole] & mask)) return false;
            }
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }
}
