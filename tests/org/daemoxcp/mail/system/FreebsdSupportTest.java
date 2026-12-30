package org.daemoxcp.mail.system;

import com.sun.net.httpserver.HttpServer;
import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

/**
 * FreeBSD's list of releases (FreebsdSupport): what is read of the page and what is not, what is kept after a good and a
 * failed reading, and which releases are offered. The page here is served by this test on 127.0.0.1; with the argument
 * "real" the last checks read FreeBSD's own.
 *
 * <p>java -cp classes:tests:jar org.daemoxcp.mail.system.FreebsdSupportTest [real]
 */
public final class FreebsdSupportTest {

    private static int ok, failed;

    private static void check(String what, boolean good) {
        if (good) ok++;
        else failed++;
        System.out.println((good ? "  ok      " : "  FAILED  ") + what);
    }

    private static String row(String a, String b, String c, String d) {
        String o = "<td class=\"tableblock halign-left\"><p class=\"tableblock\">", e = "</p></td>\n";
        return "<tr>\n" + o + a + e + o + b + e + o + c + e + o + d + e + "</tr>\n";
    }

    private static final String HEAD = "<html><body><p>The Security Branch tags have names like releng/14.4 .</p><table><thead><tr><th>Branch</th>"
            + "<th>Release</th><th>Release Date</th><th>Expected EoL</th></tr></thead><tbody>\n";
    private static final String TAIL = "</tbody></table></body></html>";

    private static String series(List<FreebsdSupport.Release> l) {
        List<String> s = new ArrayList<>();
        for (FreebsdSupport.Release r : l) s.add(r.series());
        return String.join(" ", s);
    }

    private static JSONObject answer(FreebsdSupport.Release... l) {
        JSONArray a = new JSONArray();
        for (FreebsdSupport.Release r : l) a.put(r.json());
        return new JSONObject().put("releases", a);
    }

    private static FreebsdSupport.Release rel(String s, String from, String to) {
        return new FreebsdSupport.Release(s, LocalDate.parse(from), LocalDate.parse(to), true);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== What is read of the page");
        String page = HEAD + row("stable/15", "n/a", "n/a", "December 31, 2029")
                + row("releng/15.3", "15.3-RELEASE", "June 15, 2027", "March 31, 2028")
                + row("releng/15.2", "15.2-RELEASE", "December 15, 2026", "September 30, 2027") + TAIL;
        List<FreebsdSupport.Release> got = FreebsdSupport.parse(page);
        check("the releases, and not the stable branches: " + series(got), series(got).equals("15.2 15.3"));
        check("the two dates of a release", !got.isEmpty() && got.get(0).released().equals(LocalDate.of(2026, 12, 15))
                && got.get(0).end().equals(LocalDate.of(2027, 9, 30)));
        String of = org.daemoxcp.mail.i18n.I18n.current();
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        check("as the pages show them, never 15/12/2026 to an English reader", !got.isEmpty() && got.get(0).end().toString().equals("2027-09-30") && got.get(0).releasedShown().equals("Dec 15, 2026"));
        org.daemoxcp.mail.i18n.I18n.setCurrent(of);
        String[][] bad = {
            {"releng/15.2", "15.3-RELEASE", "December 15, 2026", "September 30, 2027", "two different releases in one row"},
            {"releng/15.2", "15.2-RELEASE", "n/a", "September 30, 2027", "no release date"},
            {"releng/15.2", "15.2-RELEASE", "December 15, 2026", "soon", "no end of support"},
            {"releng/15.2", "15.2-RELEASE", "September 30, 2027", "December 15, 2026", "an end before the release"},
            {"releng/15.2", "15.2-RELEASE", "December 15, 2026", "September 30, 2099", "an end tens of years away"},
            {"releng/15.2;reboot", "15.2;reboot-RELEASE", "December 15, 2026", "September 30, 2027", "something that is not a version"},
            {"releng/15.2-BETA1", "15.2-BETA1-RELEASE", "December 15, 2026", "September 30, 2027", "a beta"},
        };
        for (String[] b : bad) check("left out: " + b[4], FreebsdSupport.parse(HEAD + row(b[0], b[1], b[2], b[3]) + TAIL).isEmpty());
        check("left out: a row with one more cell", FreebsdSupport.parse(HEAD
                + row("releng/15.2", "15.2-RELEASE", "December 15, 2026", "September 30, 2027</p></td><td><p>x") + TAIL).isEmpty());
        check("nothing in an empty or a missing page", FreebsdSupport.parse("").isEmpty() && FreebsdSupport.parse(null).isEmpty());
        StringBuilder many = new StringBuilder(HEAD);
        for (int i = 10; i < 100; i++) many.append(row("releng/" + i + ".1", i + ".1-RELEASE", "June 15, 2027", "March 31, 2028"));
        check("never more than " + FreebsdSupport.MAX_ROWS + " rows", FreebsdSupport.parse(many + TAIL).size() == FreebsdSupport.MAX_ROWS);

        System.out.println("== What is known, and what is offered");
        LocalDate day = LocalDate.of(2026, 12, 24);
        FreebsdSupport.Known first = FreebsdSupport.known(null);
        check("before the first reading: the table in the source, with its day", first.readOn().equals(FreebsdSupport.BUILT_IN_ON));
        check("from 15.1: 15.2 and nothing else", series(FreebsdSupport.targets(first, "15.1", day)).equals("15.2"));
        check("from 15.0: the newest first, never 15.0", series(FreebsdSupport.targets(first, "15.0", day)).equals("15.2 15.1"));
        check("from 15.2: nothing", FreebsdSupport.targets(first, "15.2", day).isEmpty());
        check("from 14.4: only its own series", series(FreebsdSupport.targets(first, "14.4", day)).equals("14.5"));
        check("one no longer supported on the day is not offered", FreebsdSupport.targets(first, "15.1", LocalDate.of(2027, 10, 1)).isEmpty());
        check("nothing for a version that is none", FreebsdSupport.targets(first, "", day).isEmpty() && FreebsdSupport.targets(first, null, day).isEmpty());

        Instant now = Instant.parse("2027-07-01T10:00:00Z");
        JSONObject state = FreebsdSupport.merged(null, answer(rel("15.2", "2026-12-15", "2027-10-31"), rel("15.3", "2027-06-15", "2028-03-31")), now);
        FreebsdSupport.Known later = FreebsdSupport.known(state);
        LocalDate then = LocalDate.of(2027, 7, 1);
        check("after a reading: its day", state.optBoolean("ok") && later.readOn().equals(then));
        check("a release that came out after the panel is offered", series(FreebsdSupport.targets(later, "15.1", then)).equals("15.3 15.2"));
        check("the page's date wins over the source's", later.releases().get("15.2").end().equals(LocalDate.of(2027, 10, 31)));
        check("one that left the page is still known, with its date, and not offered", later.releases().get("14.5") != null
                && !later.releases().get("14.5").listed() && FreebsdSupport.targets(later, "14.4", LocalDate.of(2027, 6, 1)).isEmpty());

        JSONObject next = FreebsdSupport.merged(state, answer(rel("15.4", "2027-12-01", "2028-09-30")), Instant.parse("2028-04-02T10:00:00Z"));
        FreebsdSupport.Known last = FreebsdSupport.known(next);
        check("a release read once and gone from the page stays known", last.releases().get("15.3") != null && !last.releases().get("15.3").listed());
        check("and is not offered", series(FreebsdSupport.targets(last, "15.2", LocalDate.of(2028, 3, 1))).equals("15.4"));

        System.out.println("== A reading that fails");
        for (JSONObject a : new JSONObject[] {null, new JSONObject().put("error", "http_503"), new JSONObject().put("releases", new JSONArray()),
                new JSONObject().put("error", "<b>x</b>")}) {
            JSONObject f = FreebsdSupport.merged(state, a, Instant.parse("2027-07-02T10:00:00Z"));
            check("keeps the releases and the day of the last good one (" + f.optString("error") + ")", !f.optBoolean("ok")
                    && f.optString("error").matches("network|http_503|invalid") && FreebsdSupport.known(f).readOn().equals(then)
                    && series(FreebsdSupport.targets(FreebsdSupport.known(f), "15.1", then)).equals("15.3 15.2"));
        }
        JSONObject none = FreebsdSupport.merged(null, null, now);
        check("with nothing read before, the table in the source stays", series(FreebsdSupport.targets(FreebsdSupport.known(none), "15.1", day)).equals("15.2")
                && FreebsdSupport.known(none).readOn().equals(FreebsdSupport.BUILT_IN_ON));
        JSONObject old = FreebsdSupport.merged(null, answer(rel("15.1", "2026-06-16", "2027-03-31")), Instant.parse("2026-10-01T10:00:00Z"));
        check("a reading older than the table in the source does not hide a release of the table",
                series(FreebsdSupport.targets(FreebsdSupport.known(old), "15.1", day)).equals("15.2"));
        JSONObject forged = FreebsdSupport.merged(null, new JSONObject().put("releases", new JSONArray()
                .put(new JSONObject().put("series", "15.9;x").put("released", "2027-01-01").put("end", "2027-12-31"))
                .put(new JSONObject().put("series", "15.8").put("released", "2027-01-01").put("end", "2077-12-31"))
                .put("15.7")), now);
        check("an answer with false rows is checked again before it is kept", !forged.optBoolean("ok") && "invalid".equals(forged.optString("error")));

        System.out.println("== The request");
        String[] body = {page};
        int[] status = {200};
        String[] agent = {""};
        HttpServer web = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        web.createContext("/", x -> {
            agent[0] = x.getRequestHeaders().getFirst("User-Agent");
            byte[] b = body[0].getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(status[0], b.length);
            try (var out = x.getResponseBody()) { out.write(b); } catch (java.io.IOException cut) { /* the reader stops at its limit */ }
        });
        web.start();
        URI here = URI.create("http://127.0.0.1:" + web.getAddress().getPort() + "/security/");
        try {
            JSONObject r = FreebsdSupport.read(here);
            check("the page read: two releases", r.optJSONArray("releases") != null && r.optJSONArray("releases").length() == 2);
            check("it says only the product's name", Product.SLUG.equals(agent[0]));
            status[0] = 503;
            check("a page that is not there: http_503", "http_503".equals(FreebsdSupport.read(here).optString("error")));
            status[0] = 200;
            body[0] = "<html>maintenance</html>";
            check("a page without the list: invalid", "invalid".equals(FreebsdSupport.read(here).optString("error")));
            body[0] = "x".repeat(FreebsdSupport.MAX_BODY + 10);
            check("a page too large: too_large", "too_large".equals(FreebsdSupport.read(here).optString("error")));
        } finally {
            web.stop(0);
        }
        check("nobody answers: network", "network".equals(FreebsdSupport.read(here).optString("error")));

        if (args.length > 0 && "real".equals(args[0])) {
            System.out.println("== FreeBSD's own page");
            JSONObject r = FreebsdSupport.read(FreebsdSupport.PAGE);
            check("read: " + r.optString("error", ""), r.optJSONArray("releases") != null);
            FreebsdSupport.Known k = FreebsdSupport.known(FreebsdSupport.merged(null, r, Instant.now()));
            for (FreebsdSupport.Release x : FreebsdSupport.BUILT_IN)
                if (x.listed()) {
                    FreebsdSupport.Release y = k.releases().get(x.series());
                    System.out.println("          " + y);
                    check(x.series() + ": the table in the source says the same as the page", !y.listed() || (y.end().equals(x.end()) && y.released().equals(x.released())));
                }
        }
        System.out.println("\n" + ok + " ok, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
