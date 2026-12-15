package org.daemoxcp.mail.util;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.DnsRecordsGenerator;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * The commands the panel runs for a page have a time limit, and a DNS that does not answer is not read as an answer.
 *
 * Until 15/12/2026 a score of places built their own ProcessBuilder and waited for it with waitFor(), without a limit:
 * a dig, an openssl, a fail2ban-client that never ended held the page's request for good. And they read dig +short's
 * output as the answer: when no server answered, dig printed ";; communications error to ...: timed out" and
 * ";; no servers could be reached" (exit 9, measured on the VM), so the DNS page read "Record found" and then "the MX
 * points to communications", and MTA-STS and autoconfig read "the name resolves".
 *
 * It runs on the VM (dig is needed for part 3; without it that part says so), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.CommandTimeLimitTest
 */
public class CommandTimeLimitTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Shell.Result result(int exit, String output, boolean timedOut) {
        return new Shell.Result(exit, output, timedOut, List.of("dig"));
    }

    // dig's own lines when no server answered, as measured on the VM (exit 9)
    static final String NO_SERVER = ";; communications error to 192.0.2.1#53: timed out\n"
            + ";; no servers could be reached\n";

    /**
     * The waits without a limit that stay, each with its reason: file, a piece of its line, why. A new one fails the
     * test until it gets a limit or a line here.
     */
    static final String[][] ALLOWED = {
        {"ServerInstallation.java", "\"chmod\", \"600\"", "chmod of the panel's key at installation"},
        {"Main.java", "int exitCode = process.waitFor()", "an installation script: pkg can take long, a limit would cut it"},
        {"UpdateManager.java", "int code = p.waitFor()", "a guard thread stops the process at its limit"},
        {"PkgBranch.java", "int code = p.waitFor()", "a guard thread stops the process at its limit"},
        {"SSLMailServer.java", "p.waitFor();", "keytool, at the first start, before the panel serves"},
        {"SSLMailServer.java", "int exitCode = process.waitFor()", "the mail configuration script: a limit would leave"
                + " the files half written"},
        {"ReinstallJob.java", "pb.start().waitFor()", "daemon(8), which ends as soon as the child is detached"},
        {"SystemHandlers.java", "p.waitFor();", "date"},
    };

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. dig's answer, read ==");
        check("an answer: its lines", List.of("192.0.2.10", "192.0.2.11")
                .equals(Shell.digAnswers(result(0, "192.0.2.10\n192.0.2.11\n", false))));
        check("a name without records: an empty list, not null",
                List.of().equals(Shell.digAnswers(result(0, "", false))));
        check("no server answered (exit 9, dig's own lines): null, not two values",
                Shell.digAnswers(result(9, NO_SERVER, false)) == null);
        check("out of time: null", Shell.digAnswers(result(-1, "", true)) == null);
        check("a first try out of time and a second that answered: the answer only, not dig's line",
                List.of("192.0.2.10").equals(Shell.digAnswers(result(0,
                        ";; communications error to 192.0.2.1#53: timed out\n192.0.2.10\n", false))));
        check("dig missing (exit -2): null", Shell.digAnswers(result(-2, "IOException: Cannot run program", false)) == null);

        System.out.println("\n== 2. What the DNS page says when it could not ask ==");
        String s = String.valueOf(Shell.DIG_LIMIT.toSeconds());
        check("out of time: the DNS did not answer within " + s + " seconds",
                I18n.tr("server.dnsg.dnsTimedOut", Map.of("s", s)).equals(trouble(result(-1, "", true))));
        check("no server answered: dig's last line, in the 'could not be asked' text",
                I18n.tr("server.dnsg.dnsNotAsked", Map.of("m", "no servers could be reached"))
                        .equals(trouble(result(9, NO_SERVER, false))));
        check("dig missing: the text that points at bind-tools and the PATH",
                I18n.tr("server.dnsg.noDig").equals(trouble(result(-2,
                        "IOException: Cannot run program \"dig\": error=2, No such file or directory", false))));
        check("another error: what dig printed",
                I18n.tr("server.dnsg.dnsNotAsked", Map.of("m", "dig: couldn't get address for 'x.invalid': not found"))
                        .equals(trouble(result(1, "dig: couldn't get address for 'x.invalid': not found\n", false))));
        check("the two new texts are in both languages",
                !I18n.t("en", "server.dnsg.dnsNotAsked").equals("server.dnsg.dnsNotAsked")
                        && !I18n.t("it", "server.dnsg.dnsNotAsked").equals(I18n.t("en", "server.dnsg.dnsNotAsked"))
                        && !I18n.t("it", "server.dnsg.dnsTimedOut").equals(I18n.t("en", "server.dnsg.dnsTimedOut")));

        Class<?> sts = Class.forName("org.daemoxcp.mail.system.MtaStsSetup");
        Method fromDig = sts.getDeclaredMethod("fromDig", Shell.Result.class);
        fromDig.setAccessible(true);
        Object late = fromDig.invoke(null, result(-1, "", true));
        Object missing = fromDig.invoke(null, result(-2, "IOException: Cannot run program", false));
        check("MTA-STS, out of time: not asked, 'no DNS answers' (as dig's own exit 9)",
                "NOT_ASKED".equals(field(late, "outcome").toString())
                        && I18n.tr("server.sts.noDnsAnswers").equals(field(late, "reason")));
        check("MTA-STS, dig missing: not asked, 'dig does not start'",
                "NOT_ASKED".equals(field(missing, "outcome").toString())
                        && I18n.tr("server.sts.digNoStart").equals(field(missing, "reason")));

        System.out.println("\n== 3. A DNS that does not answer, asked for real ==");
        Shell.Result probe = Shell.run(Duration.ofSeconds(5), "dig", "-v");
        if (probe.exitCode() == -2) {
            System.out.println("  not run here: dig is missing");
        } else {
            long t0 = System.nanoTime();
            Shell.Result r = Shell.run(Shell.DIG_LIMIT, "dig", "+short", "+time=1", "+tries=1", "@192.0.2.1", "example.com");
            long ms = (System.nanoTime() - t0) / 1_000_000;
            System.out.println("    dig exit " + r.exitCode() + " in " + ms + " ms: "
                    + r.output().trim().replace("\n", " | "));
            check("dig to an address where nobody answers prints its own lines and exits 9",
                    r.exitCode() == 9 && r.output().contains("no servers could be reached"));
            check("read as 'not asked', not as an answer", Shell.digAnswers(r) == null);

            // The DNS page's own dig, with the same server: +time=5 +tries=2, about ten seconds
            DnsRecordsGenerator.DnsCheck c = new DnsRecordsGenerator.DnsCheck();
            c.passed = true;
            c.currentValue = "left from before";
            Method dig = DnsRecordsGenerator.class.getDeclaredMethod("dig", DnsRecordsGenerator.DnsCheck.class, String[].class);
            dig.setAccessible(true);
            t0 = System.nanoTime();
            Object answers = dig.invoke(null, c, new String[] {"@192.0.2.1", "A", "example.com"});
            ms = (System.nanoTime() - t0) / 1_000_000;
            System.out.println("    the page's dig: " + ms + " ms, message: " + c.message);
            check("the DNS page's dig: no answers, the row failed, no value, the 'could not be asked' text",
                    answers == null && !c.passed && c.currentValue == null
                            && I18n.tr("server.dnsg.dnsNotAsked", Map.of("m", "no servers could be reached")).equals(c.message));
            check("within its limit (" + Shell.DIG_LIMIT.toSeconds() + " s)", ms < Shell.DIG_LIMIT.toMillis());
        }

        System.out.println("\n== 4. fail2ban's commands have a limit ==");
        Class<?> f2b = Class.forName("org.daemoxcp.mail.security.Fail2banManager");
        Object manager = f2b.getDeclaredConstructor().newInstance();
        Method execute = f2b.getDeclaredMethod("executeCommand", String.class);
        execute.setAccessible(true);
        check("the output, standard error too, trimmed",
                "one\ntwo".equals(execute.invoke(manager, "echo one; echo two >&2")));
        Field limit = f2b.getDeclaredField("commandLimit");
        limit.setAccessible(true);
        check("the limit is the one of a service's reload", Shell.SERVICE_LIMIT.equals(limit.get(manager)));
        limit.set(manager, Duration.ofSeconds(1));
        long t0 = System.nanoTime();
        String error = null;
        try {
            Object out = execute.invoke(manager, "echo started; sleep 20");
            error = "no error, it returned: " + out;
        } catch (java.lang.reflect.InvocationTargetException e) {
            error = String.valueOf(e.getCause());
        }
        long ms = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("    " + ms + " ms: " + error);
        check("out of time: an error, not the half answer", error.startsWith("java.io.IOException: no answer within 1 s"));
        check("and it did not wait for the command (" + ms + " ms)", ms < 6000);

        System.out.println("\n== 5. The waits without a limit in the sources ==");
        List<String> found = new ArrayList<>();
        List<String> unknown = new ArrayList<>();
        Map<String, Integer> used = new LinkedHashMap<>();
        for (String[] a : ALLOWED) used.put(a[0] + " " + a[1], 0);
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                if (p.getFileName().toString().equals("Shell.java")) continue;
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String code = lines[i].replaceAll("//.*", "");
                    if (!code.contains(".waitFor()")) continue;
                    String at = p.getFileName() + ":" + (i + 1);
                    String why = null;
                    for (String[] a : ALLOWED)
                        if (a[0].equals(p.getFileName().toString()) && code.contains(a[1])) {
                            why = a[2];
                            used.merge(a[0] + " " + a[1], 1, Integer::sum);
                        }
                    System.out.println("    " + (why == null ? "NO LIMIT, NO REASON  " : "allowed  ") + at
                            + (why == null ? "  " + code.trim() : "  (" + why + ")"));
                    found.add(at);
                    if (why == null) unknown.add(at + " " + code.trim());
                }
            }
        }
        check("every wait without a limit has its reason here " + unknown, unknown.isEmpty());
        List<String> stale = new ArrayList<>();
        for (Map.Entry<String, Integer> e : used.entrySet()) if (e.getValue() == 0) stale.add(e.getKey());
        check("every reason here still has its wait (the list does not outlive the code) " + stale, stale.isEmpty());
        check("the fixed classes build no process of their own", noProcessBuilder(
                "system/OpensslExpiry", "system/WebProtection", "system/MessageSizeLimit", "system/WebDiagnostics",
                "system/SubmissionPort", "system/Autoconfig", "system/MtaStsSetup", "security/DnsRecordsGenerator"));
        String autoconfig = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/Autoconfig.java"));
        check("autoconfig reads the name and the certificate as MTA-STS does, not with two readings of its own",
                !autoconfig.contains("boolean resolves(") && !autoconfig.contains("boolean certificateCovers(")
                        && autoconfig.contains("MtaStsSetup.resolves(") && autoconfig.contains("MtaStsSetup.certificateCovers("));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static String trouble(Shell.Result r) throws Exception {
        Method m = DnsRecordsGenerator.class.getDeclaredMethod("digTrouble", Shell.Result.class);
        m.setAccessible(true);
        return (String) m.invoke(null, r);
    }

    static Object field(Object o, String name) throws Exception {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    static boolean noProcessBuilder(String... classes) throws Exception {
        List<String> with = new ArrayList<>();
        for (String c : classes)
            if (Files.readString(Path.of("src/main/java/org/daemoxcp/mail/" + c + ".java")).contains("new ProcessBuilder("))
                with.add(c);
        if (!with.isEmpty()) System.out.println("    still building their own: " + with);
        return with.isEmpty();
    }
}
