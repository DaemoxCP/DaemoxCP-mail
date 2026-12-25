package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * A blacklist that does not answer is asked a second time, whatever language the panel speaks. The second try used to
 * be decided by the word "timeout" in the result's message, a translated text: a language that says it otherwise would
 * have lost it without a sign (14/12/2026). It is decided by the result's own field now, and this test makes the
 * resolver drop the questions to one blacklist for real: the machine's own unbound gets a "deny" zone for it (queries
 * dropped, no answer: dig times out as against a blacklist that does not answer), the check runs in Italian, and the
 * blacklist's result must be the one written after the second try. The zone is taken away at the end.
 *
 * <p>Since 25/12/2026 also: a list that does not come in time is in the report as an error (it was left out without a
 * word); with many domains its wait is made once; a list that does not answer for its own test entry, or that answers
 * 127.0.0.1, is never "clean" nor "listed".
 *
 * <p>As root on the FreeBSD VM, with local_unbound as the resolver and its control enabled:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.BlacklistRetryTest
 */
public class BlacklistRetryTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;
    static final String CONTROL = "/usr/sbin/local-unbound-control";
    static final String ZONE = "zen.spamhaus.org", DOMAIN_ZONE = "dbl.spamhaus.org";

    /** The first zone again, of another kind (what unbound answers for it by itself). */
    static void zones(String kind) throws Exception {
        run(10, CONTROL, "local_zone_remove", ZONE);
        check("the zone " + kind, "0".equals(run(10, CONTROL, "local_zone", ZONE, kind)[1]));
    }

    static BlacklistChecker.CheckResult result(BlacklistChecker.BlacklistReport report, String zone) {
        return report.results.stream().filter(r -> zone.equals(r.blacklistZone)).findFirst().orElse(null);
    }

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A command's output and exit code, within the seconds given. */
    static String[] run(int seconds, String... command) throws Exception {
        Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
        if (!p.waitFor(seconds, TimeUnit.SECONDS)) { p.destroyForcibly(); return new String[] { "", "timeout" }; }
        return new String[] { new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim(), String.valueOf(p.exitValue()) };
    }

    public static void main(String[] args) throws Exception {
        boolean unbound = "root".equals(System.getProperty("user.name")) && new java.io.File(CONTROL).canExecute()
                && "0".equals(run(10, CONTROL, "status")[1])
                && java.nio.file.Files.readString(java.nio.file.Path.of("/etc/resolv.conf")).lines()
                        .anyMatch(l -> l.trim().equals("nameserver 127.0.0.1"));
        if (!unbound) {
            OUT.println("This test needs root and local_unbound as the resolver, with its control, on the FreeBSD VM.");
            System.exit(2);
        }
        try {
            OUT.println("== The resolver drops the questions to " + ZONE);
            check("deny zone added", "0".equals(run(10, CONTROL, "local_zone", ZONE, "deny")[1]));
            String dig = run(20, "/usr/local/bin/dig", "+short", "+time=2", "+tries=1", "A", "2.0.0.127." + ZONE)[0];
            check("dig times out (" + dig.lines().findFirst().orElse("") + ")", dig.contains("timed out"));

            OUT.println("\n== The check, in Italian");
            I18n.setCurrent("it");
            long start = System.currentTimeMillis();
            BlacklistChecker.BlacklistReport report = new BlacklistChecker().checkIp("127.0.0.2");
            long seconds = (System.currentTimeMillis() - start) / 1000;
            BlacklistChecker.CheckResult zen = result(report, ZONE);
            int lists = report.results.size();
            check("every other list says that 127.0.0.2, its test address, is listed (" + report.listedCount + " of " + lists + ")", report.listedCount >= lists - 3);
            check("the blacklist has its result", zen != null);
            if (zen != null) {
                check("an error, and no answer", zen.error && zen.timedOut && !zen.listed);
                check("its message is the one written after the second try, in Italian (" + zen.message + ")",
                        I18n.tr("server.bl.timeout2").equals(zen.message));
                check("the second try waited too: " + seconds + " s (the first try alone ends within about 10)", seconds >= 15);
            }
            check("the Italian texts used here are not the English ones", !I18n.tr("server.bl.timeout2").equals(withEnglish("server.bl.timeout2")));

            OUT.println("\n== What does not come in time is in the report, with its name");
            start = System.currentTimeMillis();
            report = new BlacklistChecker(Duration.ofSeconds(4)).checkIp("127.0.0.2");
            seconds = (System.currentTimeMillis() - start) / 1000;
            zen = result(report, ZONE);
            check("within the limit (" + seconds + " s), and every list is there (" + report.results.size() + ")",
                    seconds < 10 && report.results.size() == lists && report.listedCount + report.cleanCount + report.errorCount == lists);
            check("the one that did not answer too, as an error with its name (" + (zen == null ? null : zen.message) + ")",
                    zen != null && zen.error && !zen.listed && "Spamhaus ZEN".equals(zen.blacklistName)
                            && I18n.tr("server.bl.noAnswer", java.util.Map.of("s", "4")).equals(zen.message));

            OUT.println("\n== Three domains, one list that does not answer: its wait is made once");
            check("deny zone added", "0".equals(run(10, CONTROL, "local_zone", DOMAIN_ZONE, "deny")[1]));
            start = System.currentTimeMillis();
            List<BlacklistChecker.BlacklistReport> three = new BlacklistChecker().check(null, List.of("example.com", "example.net", "example.org"));
            seconds = (System.currentTimeMillis() - start) / 1000;
            check("three reports in the order asked, in " + seconds + " s", three.size() == 3 && "example.net".equals(three.get(1).target) && seconds < 50);
            check("each with that list as an error, and the others asked", three.stream().allMatch(r -> r.results.size() == 3
                    && result(r, DOMAIN_ZONE).error && result(r, DOMAIN_ZONE).timedOut && r.cleanCount == 2));

            OUT.println("\n== A list that is closed: no answer for its own test entry");
            zones("static");
            report = new BlacklistChecker().checkIp("198.51.100.7");
            zen = result(report, ZONE);
            check("never clean: " + (zen == null ? null : zen.message), zen != null && zen.error && !zen.timedOut && I18n.tr("server.bl.untested").equals(zen.message));
            check("the others answer for theirs: " + report.cleanCount + " clean, " + report.errorCount + " not answered", report.cleanCount >= lists - 3);

            OUT.println("\n== A list that does not let this server ask: 127.0.0.1");
            zones("redirect");
            check("its answer added", "0".equals(run(10, CONTROL, "local_data", ZONE + ". 60 IN A 127.0.0.1")[1]));
            zen = result(new BlacklistChecker().checkIp("198.51.100.7"), ZONE);
            check("never listed: " + (zen == null ? null : zen.message), zen != null && zen.error && !zen.listed
                    && I18n.tr("server.bl.blocked", java.util.Map.of("c", "127.0.0.1")).equals(zen.message));
        } finally {
            I18n.clearCurrent();
            OUT.println("\n== The resolver as before");
            check("deny zone taken away", "0".equals(run(10, CONTROL, "local_zone_remove", ZONE)[1]));
            run(10, CONTROL, "local_zone_remove", DOMAIN_ZONE);
            run(10, CONTROL, "flush_zone", DOMAIN_ZONE);
            run(10, CONTROL, "flush_zone", ZONE);
            check("no local zone left for " + ZONE, !run(10, CONTROL, "list_local_zones")[0].contains(ZONE + "."));
            String dig = run(20, "/usr/local/bin/dig", "+short", "+time=3", "+tries=2", "A", "2.0.0.127." + ZONE)[0];
            check("dig no longer times out (" + dig.lines().findFirst().orElse("") + ")", !dig.contains("timed out"));
        }
        OUT.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static String withEnglish(String key) {
        I18n.setCurrent("en");
        try { return I18n.tr(key); } finally { I18n.setCurrent("it"); }
    }
}
