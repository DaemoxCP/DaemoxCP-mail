package org.daemoxcp.mail.system;

import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/**
 * "pkg update" for the pages and the report (CatalogRefresh): one at a time, with the package turn, and a wait that
 * ends without ending the update.
 *
 * <p>On 17/12/2026 the 1.0.3 suite on the VM found it: with pkg 2.9 an update also loads the list of every package's
 * files, and it took minutes on the VM; on the real server the 120 seconds the panel gave it had run out at every try
 * since 9/12 ("Shell timeout after 120,000ms: [sh, -c, pkg update -q]"), with pkg going on by itself after the shell
 * was stopped. Here, with an update the test controls in place of pkg:
 * <ul>
 *   <li>a quick one: refreshed, run once, with the half-hour limit; one that fails: failed;</li>
 *   <li>a slow one: the wait ends ("still running"), the update goes on holding the package turn, a second request
 *       waits for the same update instead of starting another, a package job asked meanwhile is refused, and a wait
 *       long enough sees it refreshed; then the turn is free again;</li>
 *   <li>another job holding the turn: no update ("busy"); an update that throws: failed, and the turn is freed;</li>
 *   <li>in the sources: every "pkg update" of the panel goes through here or uses its limit, and none through a
 *       shell with its own short limit; the pages wait at most PAGE_WAIT_SECONDS, the automatic report the whole
 *       limit; no "pkg upgrade -n" starts a catalog update of its own (-U);</li>
 *   <li>with -De2e.vm=yes (the VM, where the report's real reads work): the report's data for each outcome, with
 *       the line that says why the catalog was not refreshed (texts read by key, in English).</li>
 * </ul>
 */
public class CatalogRefreshTest {

    private static int failed = 0;

    private static void check(String name, boolean ok) {
        System.out.println("  " + (ok ? "OK    " : "FAILED") + " " + name);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        // The turn's lock and the list in a test folder: the real ones belong to a panel that may be running.
        Path d = Files.createTempDirectory("catalog-refresh-test");
        PackageQueue.list = d.resolve("daemoxcp-mail-maintenance-locks");
        PackageQueue.turnLock = d.resolve("package-turn.lock");
        PackageQueue.snapshot = JSONObject::new;
        Thread.setDefaultUncaughtExceptionHandler((t, x) -> { });   // the wanted exception does not dirty the output

        System.out.println("== 1. A quick update, a failed one");
        AtomicInteger runs = new AtomicInteger();
        List<Integer> limits = new ArrayList<>();
        CatalogRefresh.update = limit -> { runs.incrementAndGet(); limits.add(limit); return true; };
        CatalogRefresh.Outcome o = CatalogRefresh.refresh(10);
        check("refreshed (" + o + ")", o == CatalogRefresh.Outcome.REFRESHED);
        check("pkg update ran once, with the half-hour limit (" + limits + ")",
                runs.get() == 1 && limits.equals(List.of(1800)) && CatalogRefresh.LIMIT_SECONDS == 1800);
        check("the turn is free again", waitUntilFree());
        CatalogRefresh.update = limit -> false;
        o = CatalogRefresh.refresh(10);
        check("an update that fails: failed (" + o + ")", o == CatalogRefresh.Outcome.FAILED);
        check("  and the turn is free again", waitUntilFree());

        System.out.println("== 2. A slow update");
        CountDownLatch inside = new CountDownLatch(1), leave = new CountDownLatch(1);
        AtomicInteger slowRuns = new AtomicInteger();
        CatalogRefresh.update = limit -> {
            slowRuns.incrementAndGet();
            inside.countDown();
            try { return leave.await(60, TimeUnit.SECONDS); } catch (InterruptedException e) { return false; }
        };
        long t0 = System.nanoTime();
        o = CatalogRefresh.refresh(1);
        long waited = (System.nanoTime() - t0) / 1_000_000;
        check("the wait ends after its second, the update does not (" + o + ", " + waited + " ms)",
                o == CatalogRefresh.Outcome.STILL_RUNNING && waited < 5000 && inside.await(5, TimeUnit.SECONDS));
        String holder = PackageQueue.holder();
        check("the update holds the package turn, named (" + holder + ")",
                holder != null && holder.startsWith("download of the package catalog"));
        String refused = PackageQueue.take("job", "maintenance");
        check("a package job asked meanwhile is refused, saying why (" + refused + ")",
                refused != null && refused.contains("download of the package catalog"));
        o = CatalogRefresh.refresh(1);
        check("a second request waits for the same update (" + o + ", " + slowRuns.get() + " started)",
                o == CatalogRefresh.Outcome.STILL_RUNNING && slowRuns.get() == 1);
        Thread.ofVirtual().start(() -> {
            try { Thread.sleep(500); } catch (InterruptedException ignored) { }
            leave.countDown();
        });
        o = CatalogRefresh.refresh(20);
        check("a wait long enough sees it refreshed (" + o + "), still one update (" + slowRuns.get() + ")",
                o == CatalogRefresh.Outcome.REFRESHED && slowRuns.get() == 1);
        check("then the turn is free again", waitUntilFree());

        System.out.println("== 3. Another job holds the turn; an update that throws");
        AtomicInteger busyRuns = new AtomicInteger();
        CatalogRefresh.update = limit -> { busyRuns.incrementAndGet(); return true; };
        check("another job takes the turn", PackageQueue.take("other", "maintenance") == null);
        o = CatalogRefresh.refresh(5);
        check("busy, and no update started (" + o + ", " + busyRuns.get() + ")",
                o == CatalogRefresh.Outcome.BUSY && busyRuns.get() == 0);
        PackageQueue.release("other");
        CatalogRefresh.update = limit -> { throw new IllegalStateException("planted"); };
        o = CatalogRefresh.refresh(10);
        check("an update that throws: failed (" + o + ")", o == CatalogRefresh.Outcome.FAILED);
        check("  and the turn is freed", waitUntilFree());

        System.out.println("== 4. Every pkg update of the panel");
        String self = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/CatalogRefresh.java"));
        check("the update is pkg itself, no shell between (the limit stops pkg)",
                self.contains("Shell.run(Duration.ofSeconds(limit), \"pkg\", \"update\", \"-q\")"));
        List<String> wrong = new ArrayList<>(), used = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                if (p.getFileName().toString().equals("CatalogRefresh.java")) continue;
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String l = lines[i].replaceAll("//.*", "");
                    if (l.trim().startsWith("*") || l.trim().startsWith("/**")) continue;      // documentation
                    if (!l.contains("\"pkg update") && !l.contains("\"update\", \"-f\"")) continue;
                    String at = p.getFileName() + ":" + (i + 1);
                    if (l.contains("CatalogRefresh.LIMIT_SECONDS")) used.add(at);
                    else wrong.add(at + " " + l.trim());
                }
            }
        }
        check("every other pkg update uses CatalogRefresh's limit (" + used + ")", used.size() == 2);
        check("none with a limit of its own " + wrong, wrong.isEmpty());

        // Who waits how long: the pages at most PAGE_WAIT_SECONDS (a request through Cloudflare ends after 100 s),
        // the report as its sender says, the automatic one the whole limit.
        List<String> pageWaits = new ArrayList<>(), otherWaits = new ArrayList<>(), simulations = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String l = lines[i].replaceAll("//.*", "");
                    String at = p.getFileName() + ":" + (i + 1);
                    if (l.contains("CatalogRefresh.refresh(CatalogRefresh.PAGE_WAIT_SECONDS)")) pageWaits.add(at);
                    else if (l.contains("CatalogRefresh.refresh(")) otherWaits.add(at + " " + l.trim());
                    // A simulation that would start a catalog update of its own, under its own short limit
                    if (l.contains("pkg upgrade -n") && !l.trim().startsWith("*") && !l.trim().startsWith("/**")
                            && !l.contains("-U")) simulations.add(at);
                }
            }
        }
        check("the four page actions wait at most PAGE_WAIT_SECONDS (" + pageWaits + ")", pageWaits.size() == 4
                && CatalogRefresh.PAGE_WAIT_SECONDS > 0 && CatalogRefresh.PAGE_WAIT_SECONDS <= 60);
        check("the only other wait is the report's, as its sender says " + otherWaits, otherWaits.size() == 1
                && otherWaits.get(0).startsWith("UpdatesReport.java:") && otherWaits.get(0).contains("refresh(waitSeconds)"));
        check("the automatic report waits the whole limit, a test from the page as a page",
                Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/PeriodicReport.java")).contains(
                        "reportData(automatic ? CatalogRefresh.LIMIT_SECONDS : CatalogRefresh.PAGE_WAIT_SECONDS)"));
        check("no pkg upgrade -n without -U " + simulations, simulations.isEmpty());

        if ("yes".equals(System.getProperty("e2e.vm"))) reportLines();
        else System.out.println("== 5. The report's line for each outcome: NOT TRIED (needs -De2e.vm=yes)");

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** The report's real data (UpdatesReport.reportData) with each outcome of the refresh. */
    private static void reportLines() throws Exception {
        System.out.println("== 5. The report's line for each outcome");
        String notYet = org.daemoxcp.mail.i18n.I18n.tr("mail.report.title.catalogNotYet");
        String notRefreshed = org.daemoxcp.mail.i18n.I18n.tr("mail.report.title.catalogNotRefreshed");

        CountDownLatch leave = new CountDownLatch(1);
        CatalogRefresh.update = limit -> {
            try { return leave.await(120, TimeUnit.SECONDS); } catch (InterruptedException e) { return false; }
        };
        JSONObject item = catalogLine(UpdatesReport.reportData(1));
        check("still downloading: urgency 3, its own title (" + item + ")",
                item.optInt("urgency") == 3 && notYet.equals(item.optString("title")));
        check("  and it says the download goes on", item.optString("what").startsWith(start("server.um.x.pkgUpdateRunning")));
        leave.countDown();
        check("  (the update ends, the turn is free)", waitUntilFree());

        CatalogRefresh.update = limit -> false;
        item = catalogLine(UpdatesReport.reportData(10));
        check("failed: urgency 2, the title that asks to find out why (" + item.optString("title") + ")",
                item.optInt("urgency") == 2 && notRefreshed.equals(item.optString("title")));
        check("  and it says pkg update did not succeed", item.optString("what").startsWith(start("server.um.x.pkgUpdateFailed")));
        check("  (the turn is free)", waitUntilFree());

        check("another job takes the turn", PackageQueue.take("other", "maintenance") == null);
        item = catalogLine(UpdatesReport.reportData(10));
        check("busy: urgency 3, its own title (" + item.optString("title") + ")",
                item.optInt("urgency") == 3 && notYet.equals(item.optString("title")));
        check("  and it says another package job was running", item.optString("what").startsWith(start("server.um.x.pkgUpdateBusy")));
        PackageQueue.release("other");

        CatalogRefresh.update = limit -> true;
        JSONObject data = UpdatesReport.reportData(10);
        check("refreshed: said so, and no line about the catalog not refreshed",
                data.optBoolean("refreshedCatalog") && catalogLine(data).isEmpty());
        check("  (the turn is free)", waitUntilFree());
    }

    /** The report's line about the catalog not refreshed, or an empty object. */
    private static JSONObject catalogLine(JSONObject data) {
        String notYet = org.daemoxcp.mail.i18n.I18n.tr("mail.report.title.catalogNotYet");
        String notRefreshed = org.daemoxcp.mail.i18n.I18n.tr("mail.report.title.catalogNotRefreshed");
        org.json.JSONArray toDo = data.optJSONArray("toDo");
        for (int i = 0; toDo != null && i < toDo.length(); i++) {
            String title = toDo.getJSONObject(i).optString("title");
            if (title.equals(notYet) || title.equals(notRefreshed)) return toDo.getJSONObject(i);
        }
        return new JSONObject();
    }

    /** The beginning a message has with or without the catalog's date: the text before "previous catalog". */
    private static String start(String key) {
        String t = org.daemoxcp.mail.i18n.I18n.tr(key);
        return t.substring(0, t.indexOf("previous catalog"));
    }

    private static boolean waitUntilFree() throws InterruptedException {
        for (int i = 0; i < 100 && PackageQueue.holder() != null; i++) Thread.sleep(50);
        return PackageQueue.holder() == null;
    }
}
