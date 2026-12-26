package org.daemoxcp.mail.util;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.DnsRecordsCheck;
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
        {"Main.java", "int exitCode = process.waitFor()", "an installation script: pkg can take long, a limit would cut it"},
        {"UpdateManager.java", "int code = p.waitFor()", "a guard thread stops the process at its limit"},
        {"PkgBranch.java", "int code = p.waitFor()", "a guard thread stops the process at its limit"},
        {"PanelTls.java", "p.waitFor();", "keytool, at the first start, before the panel serves"},
        {"ServiceControl.java", "int exitCode = process.waitFor()", "the mail configuration script: a limit would leave"
                + " the files half written"},
        {"ReinstallJob.java", "pb.start().waitFor()", "daemon(8), which ends as soon as the child is detached"},
    };

    /** Output read inline before a timed wait, each with its reason: file, a piece of the process's line, why. */
    static final String[][] READ_ALLOWED = {
        {"MailLogStats.java", "\"/usr/bin/bzcat\"", "bzcat of a local file, read up to a size: closing the stream stops it"},
    };

    /**
     * Every process still built by hand, outside Shell, each with its reason: file, a piece of its first two lines,
     * why. A new one fails the test until it goes through Shell or gets a line here.
     */
    static final String[][] HAND_BUILT = {
        {"Main.java", "new ProcessBuilder(command)", "an installation script: minutes of output shown as it comes, no limit"
                + " on purpose, secrets in its environment"},
        {"MysqlRoot.java", "new ProcessBuilder(cmd)", "mysql reads the SQL from a private file and the password from a"
                + " defaults file"},
        {"ProcessStop.java", "new ProcessBuilder(\"/bin/kill\"", "kill(1), which ends by itself: Shell stops its own commands through here"},
        {"AcmeSh.java", "new ProcessBuilder(new ArrayList<>(cmd))", "acme.sh with RunAs's environment only, its output"
                + " capped, its whole process tree stopped"},
        {"UpdateManager.java", "new ProcessBuilder(new ArrayList<>(words))", "a package job, a script with its values"
                + " as \"$1\", \"$2\": its lines logged as they come, a guard thread stops it"},
        {"PkgBranch.java", "new ProcessBuilder(argv)", "a pkg job: its lines logged as they come, a guard thread stops it"},
        {"MailLogStats.java", "\"/usr/bin/bzcat\"", "bzcat of a rotated log, skipping the bytes already read"},
        {"DovecotPrivilegedGroup.java", "DOVEADM, \"exec\", \"imap\"", "a real imap session, looked at while it runs"},
        {"ReportDelivery.java", "sendmail, \"-t\"", "the message goes to sendmail's standard input"},
        {"RoundcubeUpdate.java", "new ProcessBuilder(cmd)", "mysqldump with the password in its environment, not on the"
                + " command line, and its files, options and connection as arguments of their own"},
        {"ReinstallJob.java", "new ProcessBuilder(cmd).directory(", "daemon(8) detaches the reinstallation, which"
                + " outlives the panel"},
        {"PanelUpdate.java", "new ProcessBuilder(cmd);", "daemon(8) detaches the update program, which stops this"
                + " panel and starts the new one, with the state and the lock in its environment"},
        {"AppleProfile.java", "new ProcessBuilder(cmd).redirectError(", "openssl cms, bytes in and out: a signed profile"
                + " is binary"},
        {"PanelTls.java", "\"keytool\", \"-genkeypair\"", "keytool at the first start, with the terminal's input"
                + " and output"},
        {"ServiceControl.java", "\"/bin/sh\", scriptPath", "the mail configuration script: no limit on purpose, cut in"
                + " the middle it would leave the files half written"},
        {"PostfixMaps.java", "tool, \"-s\", table", "postmap -s of a whole map, read as a stream and hashed"},
        {"PostfixMaps.java", "tool, \"-i\", table", "postmap -i with the map's content on standard input"},
        {"SieveCompiler.java", "new ProcessBuilder(cmd)", "sievec with an emptied environment and its output capped"},
        {"LogManager.java", "\"tail\", \"-f\"", "tail -f: a stream that runs until stopLogStream"},
    };

    /**
     * Is the output of the process started at line i read inline (not by a thread or a future) before a timed wait
     * made outside a thread? A block opened on a line with "->", a Thread or a future runs in another thread.
     */
    static boolean readsBeforeWait(String[] lines, int i) {
        java.util.ArrayDeque<Boolean> blocks = new java.util.ArrayDeque<>(); // true: the block runs in another thread
        boolean read = false;
        for (int j = i; j < Math.min(lines.length, i + 40); j++) {
            String l = lines[j].replaceAll("\"(\\\\.|[^\"\\\\])*\"", "\"\"").replaceAll("'(\\\\.|[^'\\\\])'", "' '")
                    .replaceAll("//.*", "");
            boolean async = l.contains("->") || l.contains("new Thread(") || l.contains("Thread.ofVirtual")
                    || l.contains("supplyAsync") || l.contains("FutureTask");
            boolean inThread = async || blocks.contains(Boolean.TRUE);
            if (!inThread && (l.contains("readAllBytes()") || l.contains("readLine()") || l.contains("readNBytes(")
                    || l.contains("transferTo(") || l.contains(".lines()"))) read = true;
            if (!inThread && l.matches(".*\\.waitFor\\(\\s*[^)\\s].*")) return read;
            for (char c : l.toCharArray()) {
                if (c == '{') blocks.push(async);
                else if (c == '}' && !blocks.isEmpty()) blocks.pop();
            }
        }
        return false;
    }

    /** What installs, updates or removes is waited for past its limit; what only looks or downloads is stopped (23/12/2026). */
    static void slowInstallations() throws Exception {
        System.out.println("\n== 9. A pkg or a freebsd-update that installs is never stopped for being slow ==");
        for (String c : List.of("pkg upgrade -y -U", "/usr/local/sbin/pkg upgrade -y -U nginx", "sh -c pkg upgrade -y -U 2>&1",
                "pkg-static install -f -y dovecot", "pkg -o PKG_DBDIR=/x delete -y a", "/bin/sh /usr/sbin/freebsd-update -f /var/db/x.conf install",
                "freebsd-update fetch && freebsd-update install", "pkg update && pkg autoremove -y", "pkg add -f /var/db/x.pkg"))
            check("waited for: " + c, Shell.changesTheSystem(c));
        for (String c : List.of("pkg upgrade -F -y -U 2>&1", "pkg upgrade -n -U", "pkg install --dry-run nginx", "pkg update", "pkg query %n",
                "/bin/sh /usr/sbin/freebsd-update --not-running-from-cron fetch", "sleep 30", "grep upgrade /var/log/pkg.log", "pkg info install"))
            check("stopped at its limit: " + c, !Shell.changesTheSystem(c));
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "ctl-pkg");
        long saved = Shell.pastLimitMs;
        Shell.pastLimitMs = 300;
        try {
            // A pkg of the test's own, slow: three seconds, then its last line.
            Path pkg = dir.resolve("pkg");
            String slow = "#!/bin/sh\necho begins\nsleep 3\necho installed\nexit 0\n";
            Files.writeString(pkg, slow);
            Files.setPosixFilePermissions(pkg, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
            long t0 = System.currentTimeMillis();
            Shell.Result r = Shell.runShellWith(Duration.ofSeconds(1), "\"$1\" install -y x", pkg.toString());
            long ms = System.currentTimeMillis() - t0;
            check("a slow installation: waited for to its end (" + ms + " ms), its own code, not out of time",
                    ms >= 2500 && r.exitCode() == 0 && !r.timedOut() && r.output().contains("installed"));
            // Not the milliseconds: after the stop, the last lines are waited for up to two seconds, and its sleep keeps
            // them open. Two seconds of it, not three: those ended together with the wait, and the lines were lost at times.
            Files.writeString(pkg, slow.replace("sleep 3", "sleep 2"));
            t0 = System.currentTimeMillis();
            r = Shell.runShellWith(Duration.ofSeconds(1), "\"$1\" upgrade -F -y -U", pkg.toString());
            ms = System.currentTimeMillis() - t0;
            Files.writeString(pkg, slow);
            check("a slow download: stopped at its limit (" + ms + " ms), before its last line", r.timedOut() && r.exitCode() == -1
                    && r.output().contains("begins") && !r.output().contains("installed"));
            t0 = System.currentTimeMillis();
            r = Shell.runShellWith(Duration.ofSeconds(1), "\"$1\" install -y x; sleep 30", pkg.toString());
            ms = System.currentTimeMillis() - t0;
            check("a script that hangs after its pkg has ended: stopped then (" + ms + " ms)", ms >= 2500 && ms < 12000 && r.timedOut());
            Shell.Result[] got = new Shell.Result[1];
            boolean[] flagged = new boolean[1];
            Thread waits = new Thread(() -> {
                got[0] = Shell.runShellWith(Duration.ofSeconds(60), "\"$1\" upgrade -y", pkg.toString());
                flagged[0] = Thread.currentThread().isInterrupted();
            });
            waits.start();
            Thread.sleep(1000);
            waits.interrupt();
            waits.join(20_000);
            check("its thread told to stop: the pkg ends first, its code given, and the thread knows it was told",
                    got[0] != null && got[0].exitCode() == 0 && flagged[0]);
        } finally {
            Shell.pastLimitMs = saved;
            try (Stream<Path> f = Files.walk(dir)) { for (Path x : f.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(x); }
        }
    }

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

        Class<?> sts = Class.forName("org.daemoxcp.mail.system.MtaStsDns");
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
            Method dig = DnsRecordsCheck.class.getDeclaredMethod("dig", DnsRecordsGenerator.DnsCheck.class, String[].class);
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

        System.out.println("\n== 4. fail2ban's commands have a limit, and no shell ==");
        Class<?> f2b = Class.forName("org.daemoxcp.mail.security.Fail2banManager");
        Object manager = f2b.getDeclaredConstructor().newInstance();
        Method execute = f2b.getDeclaredMethod("command", String[].class);
        execute.setAccessible(true);
        Method client = f2b.getDeclaredMethod("client", String[].class);
        client.setAccessible(true);
        check("the output, standard error too, trimmed", "one\ntwo".equals(execute.invoke(manager,
                (Object) new String[] {"/bin/sh", "-c", "echo one; echo two >&2"})));
        // Until 16/12/2026 one line of text given to sh -c: a ";" in a value ran what follows it, as root
        Path touched = Path.of("/var/tmp", "f2b-no-shell-" + ProcessHandle.current().pid());
        Object echoed = execute.invoke(manager, (Object) new String[] {"/bin/echo", "a; touch " + touched});
        check("a value is one word, never shell: \"a; touch ...\" echoed, nothing touched",
                ("a; touch " + touched).equals(echoed) && !Files.exists(touched));
        try {
            client.invoke(manager, (Object) new String[] {"status", "x; touch " + touched});
        } catch (java.lang.reflect.InvocationTargetException ignored) { }
        check("  fail2ban-client too: a jail named \"x; touch ...\" touches nothing", !Files.exists(touched));
        Files.deleteIfExists(touched);
        List<String> shells = new ArrayList<>();
        try (Stream<Path> files = Files.list(Path.of("src/main/java/org/daemoxcp/mail/security"))) {
            for (Path f : files.filter(x -> x.getFileName().toString().startsWith("Fail2ban")).sorted().toList())
                if (java.util.regex.Pattern.compile("executeCommand\\s*\\(|runShell\\s*\\(|\"sh\",\\s*\"-c\"").matcher(Files.readString(f)).find())
                    shells.add(f.getFileName().toString());
        }
        check("no command through a shell in the Fail2ban classes " + shells, shells.isEmpty());
        Field limit = f2b.getDeclaredField("commandLimit");
        limit.setAccessible(true);
        check("the limit is the one of a service's reload", Shell.SERVICE_LIMIT.equals(limit.get(manager)));
        limit.set(manager, Duration.ofSeconds(1));
        long t0 = System.nanoTime();
        String error = null;
        try {
            Object out = execute.invoke(manager, (Object) new String[] {"/bin/sh", "-c", "echo started; sleep 20"});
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
                "system/SubmissionPort", "system/Autoconfig", "system/MtaStsSetup", "system/MtaStsDns", "system/MtaStsPlan",
                "security/DnsRecordsGenerator", "security/DnsRecordsCheck"));
        String autoconfig = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/Autoconfig.java"));
        check("autoconfig reads the name and the certificate as MTA-STS does, not with two readings of its own",
                !autoconfig.contains("boolean resolves(") && !autoconfig.contains("boolean certificateCovers(")
                        && autoconfig.contains("MtaStsDns.resolves(") && autoconfig.contains("MtaStsSetup.certificateCovers("));

        System.out.println("\n== 6. The other pages' readings of dig ==");
        check("one dig command: dig +short +time=5 +tries=2, then the query",
                List.of("dig", "+short", "+time=5", "+tries=2", "-v").equals(Shell.digShort("-v").command()));
        Class<?> answers = Class.forName("org.daemoxcp.mail.webserver.DnsAnswers");
        Method shown = answers.getDeclaredMethod("shown", List.class);
        shown.setAccessible(true);
        Method answersName = answers.getDeclaredMethod("answersName", List.class, String.class);
        answersName.setAccessible(true);
        check("shown: the values, 'not found', or that the DNS did not answer",
                "192.0.2.10 192.0.2.11".equals(shown.invoke(null, List.of("192.0.2.10", "192.0.2.11")))
                        && I18n.tr("server.dns.notFound").equals(shown.invoke(null, List.of()))
                        && I18n.tr("server.dns.notAsked").equals(shown.invoke(null, (Object) null)));
        check("the MX's target is the name: '10 mail.example.test.' yes, case and final dot aside",
                (Boolean) answersName.invoke(null, List.of("20 other.example.net.", "10 MAIL.example.test."), "mail.example.test"));
        check("'10 xmail.example.test.' is not mail.example.test (the old check took the piece of text)",
                !(Boolean) answersName.invoke(null, List.of("10 xmail.example.test."), "mail.example.test")
                        && "10 xmail.example.test.".contains("mail.example.test"));
        check("a PTR: the name alone", (Boolean) answersName.invoke(null, List.of("mail.example.test."), "mail.example.test"));
        check("no answer, or the DNS not asked: not the name",
                !(Boolean) answersName.invoke(null, List.of(), "mail.example.test")
                        && !(Boolean) answersName.invoke(null, null, "mail.example.test"));

        Class<?> unbound = Class.forName("org.daemoxcp.mail.webserver.UnboundHandlers");
        Method ipv4 = unbound.getDeclaredMethod("answersIpv4", List.class);
        ipv4.setAccessible(true);
        String refused = ";; communications error to 127.0.0.1#5399: connection refused\n"
                + ";; communications error to 127.0.0.1#5399: connection refused\n;; no servers could be reached\n";
        check("after the switch to unbound: dig's error line was an address for the old check",
                refused.trim().matches("(?s).*\\b\\d+\\.\\d+\\.\\d+\\.\\d+\\b.*"));
        check("and is no answer now", !(Boolean) ipv4.invoke(null, Shell.digAnswers(result(9, refused, false))));
        check("an address is an answer; a name alone (a CNAME without its address) is not",
                (Boolean) ipv4.invoke(null, List.of("www.freebsd.org.", "96.47.72.84"))
                        && !(Boolean) ipv4.invoke(null, List.of("www.freebsd.org.")));
        if (probe.exitCode() != -2) {
            Shell.Result r = Shell.digShort("@127.0.0.1", "-p", "5399", "A", "freebsd.org");
            System.out.println("    dig to a closed port: exit " + r.exitCode() + ": " + r.output().trim().replace("\n", " | "));
            check("for real, a resolver that refuses: exit 9, not asked, no address",
                    r.exitCode() == 9 && Shell.digAnswers(r) == null && !(Boolean) ipv4.invoke(null, Shell.digAnswers(r)));
            Method pageDig = answers.getDeclaredMethod("dig", String[].class);
            pageDig.setAccessible(true);
            check("the pages' dig, to the same resolver: not asked (null), not dig's lines",
                    pageDig.invoke(null, (Object) new String[] {"@127.0.0.1", "-p", "5399", "A", "freebsd.org"}) == null);
        }
        String unboundSrc = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/UnboundHandlers.java"));
        int from = unboundSrc.indexOf("4. Post-flight test"), to = unboundSrc.indexOf("Rollback", from);
        String postFlight = from < 0 || to < 0 ? "" : unboundSrc.substring(from, to);
        check("the check after the switch to unbound reads dig through the shared reading",
                postFlight.contains("answersIpv4(") && postFlight.contains("Shell.digAnswers(")
                        && !postFlight.contains("ProcessBuilder"));
        List<String> own = new ArrayList<>();
        for (String c : new String[] {"webserver/SSLMailServer", "webserver/DnsAnswers", "webserver/SettingsHandlers",
                "webserver/WebmailHandlers"}) {
            String src = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/" + c + ".java"));
            if (src.contains("new ProcessBuilder(\"dig\"") || src.contains("digRecord(") || src.contains("digPtrRecord("))
                own.add(c);
        }
        check("the hostname and webmail pages read dig through the shared reading " + own, own.isEmpty());
        String settings = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/SettingsHandlers.java"));
        String webmail = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/WebmailHandlers.java"));
        check("the hostname check compares the MX and the PTR as names, the webmail one the address as an address",
                settings.contains("answersName(mxResult, hostname)") && settings.contains("answersName(ptrResult, hostname)")
                        && !settings.contains(".contains(hostname.toLowerCase())")
                        && webmail.contains("containsAddress(String.join(\" \", dnsResult), serverIp)")
                        && webmail.contains("containsAddress(String.join(\" \", aResult), serverIp)"));

        System.out.println("\n== 7. No output read to its end before a timed wait ==");
        // Read first, then waitFor(N): a command that hangs keeps its output open, the read never ends, and the
        // limit never fires. Until 15/12/2026 about thirty places did it: the fail2ban, ClamAV and unbound pages,
        // the services page's start and stop, the blacklists, the Postfix aliases, the permanent bans.
        List<String> readFirst = new ArrayList<>();
        Map<String, Integer> readUsed = new LinkedHashMap<>();
        for (String[] a : READ_ALLOWED) readUsed.put(a[0] + " " + a[1], 0);
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                if (p.getFileName().toString().equals("Shell.java")) continue;
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String start = lines[i].replaceAll("//.*", "");
                    if (!start.contains("new ProcessBuilder(") && !start.contains("getRuntime().exec(")) continue;
                    if (!readsBeforeWait(lines, i)) continue;
                    String at = p.getFileName() + ":" + (i + 1);
                    String why = null;
                    for (String[] a : READ_ALLOWED)
                        if (a[0].equals(p.getFileName().toString()) && start.contains(a[1])) {
                            why = a[2];
                            readUsed.merge(a[0] + " " + a[1], 1, Integer::sum);
                        }
                    System.out.println("    " + (why == null ? "READS FIRST  " : "allowed  ") + at + "  "
                            + (why == null ? start.trim() : "(" + why + ")"));
                    if (why == null) readFirst.add(at);
                }
            }
        }
        check("no command's output is read to its end before its timed wait " + readFirst, readFirst.isEmpty());
        List<String> readStale = new ArrayList<>();
        for (Map.Entry<String, Integer> e : readUsed.entrySet()) if (e.getValue() == 0) readStale.add(e.getKey());
        check("every reason here still has its read " + readStale, readStale.isEmpty());

        for (String c : new String[] {"Fail2banHealthHandlers", "ClamavHandlers", "UnboundHandlers"}) {
            Method run = Class.forName("org.daemoxcp.mail.webserver." + c).getDeclaredMethod("run", int.class, String[].class);
            run.setAccessible(true);
            long t1 = System.nanoTime();
            Shell.Result r = (Shell.Result) run.invoke(null, 1, new String[] {"sh", "-c", "echo started; sleep 20"});
            long took = (System.nanoTime() - t1) / 1_000_000;
            check(c + ": a command that hangs is stopped at its limit (" + took + " ms), its output kept",
                    r.timedOut() && took < 6000 && r.output().contains("started"));
        }
        // The repairs' exit text, in Fail2banRepairs since Fail2banHealthHandlers' split (CLASS-SPLIT.md stage 4j)
        Method exitText = Class.forName("org.daemoxcp.mail.webserver.Fail2banRepairs")
                .getDeclaredMethod("exitText", String.class, Shell.Result.class, int.class);
        exitText.setAccessible(true);
        check("out of time, the page says so, not 'exit=-1'",
                I18n.tr("server.cmd.timedOut", Map.of("what", "sysrc", "s", "10"))
                        .equals(exitText.invoke(null, "sysrc", new Shell.Result(-1, "", true, List.of("sysrc")), 10))
                        && "sysrc exit=3".equals(exitText.invoke(null, "sysrc", new Shell.Result(3, "", false, List.of("sysrc")), 10)));
        Method refusedConf = unbound.getDeclaredMethod("checkconfRefused", Shell.Result.class);
        refusedConf.setAccessible(true);
        check("unbound-checkconf: a failure or no answer refuses the file; a checkconf that is not there does not",
                (Boolean) refusedConf.invoke(null, new Shell.Result(1, "syntax error", false, List.of("x")))
                        && (Boolean) refusedConf.invoke(null, new Shell.Result(-1, "", true, List.of("x")))
                        && !(Boolean) refusedConf.invoke(null, new Shell.Result(-2, "IOException: Cannot run program", false, List.of("x")))
                        && !(Boolean) refusedConf.invoke(null, new Shell.Result(0, "no errors", false, List.of("x"))));
        String clamav = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/ClamavHandlers.java"));
        check("the antivirus page says when rspamd did not reload, not 'reloaded'",
                clamav.contains("reload.success() ? I18n.tr(\"server.clamav.confWritten\")")
                        && clamav.contains("\"server.clamav.confWrittenNoReload\""));

        System.out.println("\n== 8. Every process built by hand has its reason ==");
        String[][] samples = {
            // AppleProfile until 15/12/2026: a writer thread, then the output read here, then the wait
            {"yes", """
                    p = new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.DISCARD).start();
                    Thread writer = new Thread(() -> {
                        try (java.io.OutputStream os = proc.getOutputStream()) { os.write(in); }
                        catch (java.io.IOException ignored) { }
                    });
                    writer.start();
                    try (java.io.InputStream is = p.getInputStream()) { out = is.readNBytes(1 << 20); }
                    if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS) || p.exitValue() != 0) return null;"""},
            // the permanent bans until 15/12/2026
            {"yes", """
                    ProcessBuilder pb = new ProcessBuilder("/sbin/pfctl", "-t", PERMABAN_TABLE, "-T", "show");
                    Process p = pb.start();
                    String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                    p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);"""},
            // MysqlRoot: the output read by a future
            {"no", """
                    ProcessBuilder pb = new ProcessBuilder(cmd);
                    Process p = pb.start();
                    CompletableFuture<String> out = CompletableFuture.supplyAsync(() -> {
                        try { return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8); }
                        catch (IOException e) { return ""; }
                    });
                    if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {"""},
            // PkgBranch: the timed wait is in a guard thread, the read here ends when the guard stops the process
            {"no", """
                    ProcessBuilder pb = new ProcessBuilder(argv);
                    Process p = pb.start();
                    Thread guard = Thread.ofVirtual().start(() -> {
                        try {
                            if (!p.waitFor(seconds, TimeUnit.SECONDS)) p.destroyForcibly();
                        } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                    });
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                        while ((l = br.readLine()) != null) out.append(l);
                    }
                    int code = p.waitFor();"""},
            // PostfixMaps: a future on one line, the input written here
            {"no", """
                    ProcessBuilder pb = new ProcessBuilder(tool, "-i", table);
                    java.util.concurrent.FutureTask<String> out = new java.util.concurrent.FutureTask<>(
                            () -> new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
                    Thread.ofVirtual().start(out);
                    try (java.io.OutputStream in = p.getOutputStream()) { in.write(content); }
                    if (!p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS)) {"""},
        };
        boolean scanRight = true;
        for (String[] sample : samples) scanRight &= readsBeforeWait(sample[1].split("\n"), 0) == sample[0].equals("yes");
        check("the scan of part 7 tells a read made here from one made by a thread or a future", scanRight);

        List<String> noReason = new ArrayList<>(), todo = new ArrayList<>();
        Map<String, Integer> handUsed = new LinkedHashMap<>();
        for (String[] a : HAND_BUILT) handUsed.put(a[0] + " " + a[1], 0);
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String name = p.getFileName().toString();
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    if (lines[i].contains("TODO: migrate to Shell.run")) todo.add(name + ":" + (i + 1));
                    if (name.equals("Shell.java")) continue;
                    String start = lines[i].replaceAll("//.*", "");
                    if (start.trim().startsWith("*") || !start.contains("new ProcessBuilder(") && !start.contains("getRuntime().exec(")) continue;
                    String two = start + (i + 1 < lines.length ? lines[i + 1] : "");
                    String why = null;
                    for (String[] a : HAND_BUILT)
                        if (a[0].equals(name) && two.contains(a[1])) {
                            why = a[2];
                            handUsed.merge(a[0] + " " + a[1], 1, Integer::sum);
                        }
                    System.out.println("    " + (why == null ? "NO REASON  " : "") + name + ":" + (i + 1) + "  "
                            + (why == null ? start.trim() : why));
                    if (why == null) noReason.add(name + ":" + (i + 1));
                }
            }
        }
        check("no \"TODO: migrate to Shell.run\" is left " + todo, todo.isEmpty());
        check("every process built by hand has its reason " + noReason, noReason.isEmpty());
        List<String> handStale = new ArrayList<>();
        for (Map.Entry<String, Integer> e : handUsed.entrySet()) if (e.getValue() != 1) handStale.add(e.getKey() + " x" + e.getValue());
        check("every reason here matches exactly one process " + handStale, handStale.isEmpty());

        Method withPrefix = Class.forName("org.daemoxcp.mail.webserver.SystemHandlers")
                .getDeclaredMethod("packageWithPrefix", String.class, String.class);
        withPrefix.setAccessible(true);
        String pkgInfo = "py311-roundcube-tools-1.0       Not the webmail\nroundcube-php84-1.6.9,1          Webmail\n";
        check("roundcube is found by the prefix of its name, as text, in pkg info's first column",
                (Boolean) withPrefix.invoke(null, pkgInfo, "roundcube-php")
                        && !(Boolean) withPrefix.invoke(null, "py311-roundcube-php-1.0  x\n", "roundcube-php")
                        && !(Boolean) withPrefix.invoke(null, "roundcube.php84-1.0  x\n", "roundcube-php")
                        && !(Boolean) withPrefix.invoke(null, "", "roundcube-php"));
        String install = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/ServerInstallation.java"));
        check("the installation writes the panel's key 600 from the start, not in place and then chmod",
                !install.contains("writeString(java.nio.file.Paths.get(panelKeyPath)") && !install.contains("\"chmod\", \"600\"")
                        && install.contains("TemporaryFiles.file(keyFile.getParent()"));

        slowInstallations();

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static String trouble(Shell.Result r) throws Exception {
        Method m = DnsRecordsCheck.class.getDeclaredMethod("digTrouble", Shell.Result.class);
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
