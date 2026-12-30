package org.daemoxcp.mail.i18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.json.JSONObject;

/**
 * Every date a page shows is written in the reader's language and by the same few functions: "Dec 29, 2026, 8:12 PM",
 * "29 dic 2026, 20:12". Until 21/12/2026 in DaemoxCP Web, and until 29/12/2026 in DaemoxCP Mail, some were "29/12/2026" for
 * everybody, which an English reader takes for the 12th of a 29th month at best, and some had a shape of their own.
 * The server's side writes them with I18n.date and I18n.dateTime; the scripts with panelDate, panelDateTime and panelTime.
 *
 * <pre>  DatesTest [folder of the repository]</pre>
 */
public class DatesTest {
    private static int failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<Path> files(Path under, String... endings) throws Exception {
        try (Stream<Path> all = Files.walk(under)) {
            return all.filter(p -> Files.isRegularFile(p) && Stream.of(endings).anyMatch(e -> p.toString().endsWith(e))).sorted().toList();
        }
    }

    /** A date's shape that is one country's, whatever the reader's language. */
    static final Pattern ONE_COUNTRYS = Pattern.compile("\"[^\"]*(?:dd?/MM?/yy|MM?/dd?/yy)[^\"]*\"");
    /** A script's own way of writing a date: numbers written with toLocaleString say so in their options. */
    static final Pattern OWN_WAY = Pattern.compile("\\.toLocale(?:Date|Time)?String\\(([^;\\n]*)");
    /** A moment kept in UTC given to a text as it is kept, "2026-12-30T00:13:47Z": I18n.utc writes it. A record's own field keeps its name. */
    static final Pattern AS_KEPT = Pattern.compile("\"(\\w+)\", \\w+\\.optString\\(\"(?!\\1\")\\w+Utc\"");
    static final Pattern NUMBER = Pattern.compile("FractionDigits|style: ?'(?:percent|currency)'|notation:|Number\\(n\\)");

    static List<String> found(Path root, Path file, Pattern what, java.util.function.Predicate<Matcher> refused) throws Exception {
        List<String> out = new ArrayList<>();
        String[] lines = Files.readString(file).split("\n", -1);
        boolean functions = false;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].strip();
            // The functions themselves, in the script every page has.
            if (line.startsWith("function ")) functions = line.matches("function panel(?:Date|DateTime|Time|Number)\\(.*");
            if (functions || line.startsWith("//") || line.startsWith("*") || line.startsWith("/*")) continue;
            Matcher m = what.matcher(line);
            while (m.find()) if (refused.test(m)) out.add(root.relativize(file) + ":" + (i + 1) + "  " + (line.length() > 140 ? line.substring(0, 140) : line));
        }
        return out;
    }

    public static void main(String[] a) throws Exception {
        Path root = Path.of(a.length > 0 ? a[0] : ".").toRealPath(), sources = root.resolve("src/main/java"), resources = root.resolve("src/main/resources");

        List<String> shapes = new ArrayList<>(), scripts = new ArrayList<>();
        for (Path p : files(sources, ".java")) {
            shapes.addAll(found(root, p, ONE_COUNTRYS, m -> true));
            scripts.addAll(found(root, p, OWN_WAY, m -> !NUMBER.matcher(m.group(1)).find()));
        }
        for (Path p : files(resources, ".js", ".html"))
            if (!p.getFileName().toString().matches(".*(?:\\.min\\.js|bootstrap.*|chart.*)")) scripts.addAll(found(root, p, OWN_WAY, m -> !NUMBER.matcher(m.group(1)).find()));
        check("no date of the server's has one country's shape: " + shapes, shapes.isEmpty());
        // A long date (weekday, month in full) is written with Intl.DateTimeFormat in the page's language; its fallback is panelDateTime.
        check("no script writes a date in a way of its own: " + scripts, scripts.isEmpty());

        List<String> asKept = new ArrayList<>();
        for (Path p : files(sources, ".java")) asKept.addAll(found(root, p, AS_KEPT, m -> true));
        check("no text is given a moment as it is kept: " + asKept, asKept.isEmpty());

        List<String> kept = new ArrayList<>();
        for (Path p : files(resources.resolve("lang"), ".json")) {
            JSONObject texts = new JSONObject(Files.readString(p));
            for (String k : texts.keySet()) if (texts.optString(k).contains("yyyy") && !k.startsWith("mail.common.")) kept.add(p.getFileName() + ": " + k);
        }
        check("no shape of a date is kept among the texts, but the emails' long one: " + kept, kept.isEmpty());

        java.time.ZonedDateTime when = java.time.ZonedDateTime.of(2026, 12, 9, 20, 12, 5, 0, java.time.ZoneId.of("Europe/Rome"));
        String before = I18n.current();
        I18n.setCurrent("en");
        check("in English: " + I18n.date(when.toLocalDate()) + ", " + I18n.dateTime(when, false), I18n.date(when.toLocalDate()).equals("Dec 9, 2026")
                && I18n.dateTime(when, false).matches("Dec 9, 2026, 8:12\\h*PM") && I18n.dateTime(when, true).matches("Dec 9, 2026, 8:12:05\\h*PM"));
        I18n.setCurrent("it");
        check("in Italian: " + I18n.date(when.toLocalDate()) + ", " + I18n.dateTime(when, false), I18n.date(when.toLocalDate()).matches("9 \\p{L}+ 2026")
                && I18n.dateTime(when, false).matches("9 \\p{L}+ 2026, 20:12"));
        check("  a moment kept in UTC: " + I18n.utc("2026-12-30T00:13:47Z"), I18n.utc("2026-12-30T00:13:47Z").matches("30 \\p{L}+ 2026, 00:13") && I18n.utc("?").equals("?"));
        check("  the server's own clock: " + I18n.local("2026-12-30 00:02"), I18n.local("2026-12-30 00:02").matches("30 \\p{L}+ 2026, 00:02") && I18n.local("-").equals("-"));
        I18n.setCurrent(before);

        check("  the test knows them: a shape, a way of its own, a number", ONE_COUNTRYS.matcher("ofPattern(\"dd/MM/yyyy HH:mm\")").find()
                && OWN_WAY.matcher("d.toLocaleString(window.I18N_LANG)").find() && AS_KEPT.matcher("Map.of(\"when\", n.optString(\"relockedUtc\"))").find() && !AS_KEPT.matcher(".put(\"startedUtc\", job.optString(\"startedUtc\", \"\"))").find() && NUMBER.matcher("{ maximumFractionDigits: 1 }").find());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
