package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The FreeBSD releases and until when each is supported, read from FreeBSD's own page ({@link #SOURCE}).
 *
 * <p>Until 23/12/2026 this was a table copied by hand into the source: FreeBSD 15.2, out on 15/12/2026, was offered by
 * no panel, and every later release would have waited for a new version of the panel. Now the page is read with "Check
 * for updates" and once a day ({@link ReleaseCheck}'s hourly look), and the table in the source ({@link #BUILT_IN}) is
 * only what there is until the first reading, or when the page cannot be read.
 *
 * <p>Of the page only the rows "releng/N.N, N.N-RELEASE, date, date" are used: a row with anything else in it is left
 * out, and a page without a single good row is "invalid" and changes nothing. A release that leaves the page stays known,
 * with its last date, and is no longer offered. Nothing here installs: the checks before the move still ask whether the
 * release is published, and a person confirms it.
 *
 * <p>What leaves the server: one HTTPS request to www.freebsd.org, with User-Agent {@link Product#SLUG}.
 */
public final class FreebsdSupport {

    private static final Logger LOGGER = Logger.getLogger(FreebsdSupport.class.getName());

    private FreebsdSupport() {}

    static final URI PAGE = URI.create("https://www.freebsd.org/security/");
    /** As the pages show it. */
    public static final String SOURCE = "https://www.FreeBSD.org/security/";
    static final String STATE = "freebsd_support_state";
    static final Duration EVERY = Duration.ofHours(24);
    static final int MAX_BODY = 1024 * 1024;
    static final int MAX_ROWS = 40;

    private static final DateTimeFormatter ON_THE_PAGE = DateTimeFormatter.ofPattern("MMMM d, uuuu", Locale.ENGLISH);
    private static final Pattern SERIES = Pattern.compile("[1-9][0-9]\\.[0-9]{1,2}");

    /**
     * One release: its series (15.2), when it came out, until when it is supported, and whether FreeBSD's page still
     * lists it.
     */
    public record Release(String series, LocalDate released, LocalDate end, boolean listed) {
        public String releasedShown() { return I18n.date(released); }

        int major() { return Integer.parseInt(series.substring(0, series.indexOf('.'))); }
        int minor() { return Integer.parseInt(series.substring(series.indexOf('.') + 1)); }

        JSONObject json() {
            return new JSONObject().put("series", series).put("released", released.toString()).put("end", end.toString())
                    .put("listed", listed);
        }

        /** Null if a field is missing or cannot be true. */
        static Release of(JSONObject o) {
            return o == null ? null : of(o.optString("series", ""), day(o.optString("released", "")), day(o.optString("end", "")),
                    o.optBoolean("listed", false));
        }

        static Release of(String series, LocalDate released, LocalDate end, boolean listed) {
            if (!SERIES.matcher(series).matches() || released == null || end == null) return null;
            // A release is supported after it came out, and for months, not for tens of years: anything else was misread
            if (released.getYear() < 2020 || !end.isAfter(released) || end.isAfter(released.plusYears(6))) return null;
            return new Release(series, released, end, listed);
        }
    }

    /** When {@link #BUILT_IN} was copied from the page. */
    static final LocalDate BUILT_IN_ON = LocalDate.of(2026, 12, 23);

    static final List<Release> BUILT_IN = List.of(
            new Release("15.2", LocalDate.of(2026, 12, 15), LocalDate.of(2027, 9, 30), true),
            new Release("15.1", LocalDate.of(2026, 6, 16), LocalDate.of(2027, 3, 31), true),
            new Release("15.0", LocalDate.of(2025, 12, 2), LocalDate.of(2026, 9, 30), false),
            new Release("14.5", LocalDate.of(2026, 9, 8), LocalDate.of(2027, 6, 30), true),
            new Release("14.4", LocalDate.of(2026, 3, 10), LocalDate.of(2026, 12, 31), true));

    // ---------- what is known ----------

    /** What the panel knows: the releases by series, and the day they were read. */
    record Known(Map<String, Release> releases, LocalDate readOn) {}

    /** The table in the source with what was read over it; read before the table was copied, it only adds. Pure. */
    static Known known(JSONObject state) {
        Map<String, Release> all = new TreeMap<>();
        Instant at = state == null ? null : instant(state.optString("readAt", ""));
        LocalDate day = at == null ? null : LocalDate.ofInstant(at, ZoneOffset.UTC);
        JSONArray rows = state == null ? null : state.optJSONArray("releases");
        boolean newer = day != null && rows != null && !day.isBefore(BUILT_IN_ON);
        for (Release r : BUILT_IN) all.put(r.series(), newer ? new Release(r.series(), r.released(), r.end(), false) : r);
        for (int i = 0; rows != null && i < Math.min(rows.length(), 4 * MAX_ROWS); i++) {
            Release r = Release.of(rows.optJSONObject(i));
            if (r == null) continue;
            if (newer) all.put(r.series(), r);
            else all.putIfAbsent(r.series(), r);
        }
        return new Known(all, newer ? day : BUILT_IN_ON);
    }

    private static Known known() {
        return known(savedState());
    }

    /** The release of a series ("15.1"), or null when the panel does not know it. */
    public static Release of(String series) {
        return series == null ? null : known().releases().get(series);
    }

    /** The day the list was read, as the pages show it. */
    public static String readOn() {
        return I18n.date(known().readOn());
    }

    /** A day kept as "2027-09-30", as it is read in the current language; what is not a day comes back as it is. */
    static String shown(String day) {
        try {
            return I18n.date(LocalDate.parse(day));
        } catch (RuntimeException e) {
            return String.valueOf(day);
        }
    }

    /** The source with the day it was read, for the pages. */
    public static String sourceShown() {
        return I18n.tr("server.freebsdSupport.source", Map.of("source", SOURCE, "date", readOn()));
    }

    /**
     * The releases it makes sense to move to from {@code series}, the newest first: the same major series, later, still on
     * FreeBSD's page and still supported.
     */
    public static List<Release> targets(String series) {
        return targets(known(), series, LocalDate.now(ZoneOffset.UTC));
    }

    static List<Release> targets(Known known, String series, LocalDate today) {
        List<Release> out = new ArrayList<>();
        if (series == null || !SERIES.matcher(series).matches()) return out;
        int major = Integer.parseInt(series.substring(0, series.indexOf('.')));
        int minor = Integer.parseInt(series.substring(series.indexOf('.') + 1));
        for (Release r : known.releases().values())
            if (r.major() == major && r.minor() > minor && r.listed() && !r.end().isBefore(today)) out.add(r);
        out.sort((a, b) -> Integer.compare(b.minor(), a.minor()));
        return out;
    }

    // ---------- reading the page ----------

    private static final Pattern ROW = Pattern.compile("<tr\\b[^>]*>(.*?)</tr>", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);
    private static final Pattern CELL = Pattern.compile("<td\\b[^>]*>(.*?)</td>", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);

    /** The releases in the page: only whole rows whose four cells say the same release and two dates. Pure. */
    static List<Release> parse(String page) {
        Map<String, Release> out = new TreeMap<>();
        Matcher row = ROW.matcher(page == null ? "" : page);
        while (row.find() && out.size() < MAX_ROWS) {
            List<String> cells = new ArrayList<>();
            Matcher c = CELL.matcher(row.group(1));
            while (c.find() && cells.size() < 5) cells.add(c.group(1).replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").trim());
            if (cells.size() != 4 || !cells.get(0).startsWith("releng/")) continue;
            String series = cells.get(0).substring("releng/".length());
            if (!cells.get(1).equals(series + "-RELEASE")) continue;
            Release r = Release.of(series, pageDay(cells.get(2)), pageDay(cells.get(3)), true);
            if (r != null) out.putIfAbsent(series, r);
        }
        return new ArrayList<>(out.values());
    }

    private static LocalDate pageDay(String s) {
        try {
            return LocalDate.parse(s, ON_THE_PAGE);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static LocalDate day(String s) {
        try {
            return s.isEmpty() ? null : LocalDate.parse(s);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Instant instant(String s) {
        try {
            return s.isEmpty() ? null : Instant.parse(s);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static final Pattern ERROR = Pattern.compile("network|invalid|too_large|http_\\d{3}");

    /** One reading: {@code releases}, or {@code error} (network, invalid, too_large, http_NNN). It saves nothing. */
    static JSONObject read(URI page) {
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
                    .followRedirects(HttpClient.Redirect.NORMAL).build();
            HttpRequest req = HttpRequest.newBuilder(page).header("Accept", "text/html").header("User-Agent", Product.SLUG)
                    .timeout(Duration.ofSeconds(20)).GET().build();
            HttpResponse<InputStream> res = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = res.body()) {
                if (res.statusCode() != 200) return new JSONObject().put("error", "http_" + res.statusCode());
                byte[] body = in.readNBytes(MAX_BODY + 1);
                if (body.length > MAX_BODY) return new JSONObject().put("error", "too_large");
                List<Release> found = parse(new String(body, StandardCharsets.UTF_8));
                if (found.isEmpty()) return new JSONObject().put("error", "invalid");
                JSONArray rows = new JSONArray();
                for (Release r : found) rows.put(r.json());
                return new JSONObject().put("releases", rows);
            }
        } catch (IOException e) {
            return new JSONObject().put("error", "network");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new JSONObject().put("error", "network");
        }
    }

    /** What to keep after a reading: a failed one keeps the releases and the day of the last good one. Pure. */
    static JSONObject merged(JSONObject before, JSONObject answer, Instant now) {
        JSONObject r = new JSONObject().put("checkedAt", now.toString());
        JSONArray rows = answer == null ? null : answer.optJSONArray("releases");
        Map<String, Release> page = new TreeMap<>();
        for (int i = 0; rows != null && i < Math.min(rows.length(), MAX_ROWS); i++) {
            Release x = Release.of(rows.optJSONObject(i));
            if (x != null) page.put(x.series(), new Release(x.series(), x.released(), x.end(), true));
        }
        JSONArray old = before == null ? null : before.optJSONArray("releases");
        if (page.isEmpty()) {
            String why = answer == null ? "network" : answer.optString("error", "invalid");
            r.put("ok", false).put("error", ERROR.matcher(why).matches() ? why : "invalid");
            if (old != null && instant(before.optString("readAt", "")) != null)
                r.put("readAt", before.optString("readAt")).put("releases", old);
            return r;
        }
        for (int i = 0; old != null && i < Math.min(old.length(), 4 * MAX_ROWS); i++) {
            Release x = Release.of(old.optJSONObject(i));
            if (x != null) page.putIfAbsent(x.series(), new Release(x.series(), x.released(), x.end(), false));
        }
        JSONArray kept = new JSONArray();
        for (Release x : page.values()) kept.put(x.json());
        return r.put("ok", true).put("readAt", now.toString()).put("releases", kept);
    }

    /** Reads the page now and keeps what it says; the state kept (ok, error). */
    public static JSONObject refresh() {
        JSONObject answer = read(PAGE);
        synchronized (FreebsdSupport.class) {
            JSONObject state = merged(savedState(), answer, Instant.now());
            save(state);
            return state;
        }
    }

    /** {@link #refresh()} for the log of "Check for updates": what the list says now, or that the one of before stays. */
    public static String refreshSaid() {
        JSONObject r = refresh();
        if (!r.optBoolean("ok"))
            return I18n.tr("server.freebsdSupport.notRead", Map.of("source", SOURCE, "why", r.optString("error"), "date", readOn()));
        List<String> names = new ArrayList<>();
        for (Release x : known(r).releases().values()) if (x.listed()) names.add(0, x.series());
        return I18n.tr("server.freebsdSupport.read", Map.of("list", String.join(", ", names)));
    }

    /** Once a day, from {@link ReleaseCheck}'s hourly look. */
    static void daily() {
        if (!ReleaseCheck.due(savedState(), Instant.now(), EVERY)) return;
        JSONObject r = refresh();
        if (!r.optBoolean("ok")) LOGGER.warning("[FreebsdSupport] FreeBSD's list of releases could not be read: " + r.optString("error"));
    }

    // ---------- where it is kept ----------

    private static JSONObject savedState() {
        try {
            String s = Main.mailDatabase == null ? null : Main.mailDatabase.getSetting(STATE, "");
            return s == null || s.isEmpty() ? null : new JSONObject(s);
        } catch (JSONException e) {
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private static void save(JSONObject state) {
        try {
            if (Main.mailDatabase != null) Main.mailDatabase.setSetting(STATE, state.toString());
        } catch (Exception ignored) {
            // the next reading tries again
        }
    }
}
