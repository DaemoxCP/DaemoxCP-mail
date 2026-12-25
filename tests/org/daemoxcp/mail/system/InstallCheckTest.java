package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The installation check (InstallCheck): a good installation says "everything is in order"; each mistake that can be
 * made is found by itself, with what to do about it, in both languages; what stops an installation before it starts; the
 * next step of the menu, in the README's order; the terminal's text within its width. The facts are made here, so every
 * mistake is tried without making it; the real reading is tried at the end, where there is a FreeBSD to read.
 *
 * Runs anywhere (as root on FreeBSD the real reading too):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallCheckTest
 */
public class InstallCheckTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String[][] SERVICES = {{"mysql-server", "MySQL"}, {"postfix", "Postfix"}, {"dovecot", "Dovecot"}, {"nginx", "nginx"}};

    /** The services, all running but this one. */
    static List<InstallCheck.Service> without(String rc) {
        List<InstallCheck.Service> all = new ArrayList<>();
        for (String[] s : SERVICES) all.add(new InstallCheck.Service(s[0], s[1], !s[0].equals(rc), null));
        return all;
    }

    /** A server where everything has been done as the README says. */
    static InstallCheck.Facts good() {
        InstallCheck.Facts f = new InstallCheck.Facts();
        f.release = "15.1-RELEASE-p2";
        f.machine = "aarch64";
        f.freeMb = 40_000;
        f.memoryMb = 8_000;
        f.host = "mail1.example.net";
        f.certificate = true;
        f.throughCloudflare = true;
        f.listener = "daemoxcp_mail";
        f.panelListens = true;
        f.outside = new OutsideCheck.Result(OutsideCheck.Answer.CLOSED, f.host, 2096, 403, "");
        f.pf = f.onlyFromCloudflare = true;
        f.provider = "current";
        f.mail = "mail.example.com";
        f.mailThroughCloudflare = false;
        f.addresses = List.of("198.51.100.7", "2001:db8::7");
        f.mailLeadsTo = List.of("198.51.100.7");
        f.port25 = "open";
        f.webmail = "webmail.example.org";
        f.webmailThroughCloudflare = true;
        f.webmailCertificate = true;
        f.installed = true;
        f.services = without("");
        f.guarded = true;
        f.accounts = f.passkey = f.administrator = true;
        f.serviceWritten = f.serviceOn = true;
        return f;
    }

    static List<InstallCheck.Item> with(Consumer<InstallCheck.Facts> change) {
        InstallCheck.Facts f = good();
        change.accept(f);
        return InstallCheck.judge(f);
    }

    /** The items that are not in order, "id STATE". */
    static List<String> notGood(List<InstallCheck.Item> items) {
        List<String> out = new ArrayList<>();
        for (InstallCheck.Item i : items) if (i.state() != OutsideCheck.State.OK) out.add(i.id() + " " + i.state());
        return out;
    }

    static final Map<String, Consumer<InstallCheck.Facts>> MISTAKES = new LinkedHashMap<>();

    static void mistake(String expected, Consumer<InstallCheck.Facts> change) { MISTAKES.put(expected, change); }

    static OutsideCheck.Result outside(OutsideCheck.Answer a) {
        return new OutsideCheck.Result(a, "mail1.example.net", 2096, 522, "198.51.100.7");
    }

    static {
        mistake("root WRONG", f -> f.root = false);
        mistake("system WRONG", f -> f.release = "14.3-RELEASE");
        mistake("system UNKNOWN", f -> f.release = "");
        mistake("packagedBase LOOK", f -> f.packagedBase = true);
        mistake("zfs LOOK", f -> f.zfs = false);
        mistake("folder WRONG", f -> f.folder = "/root/panel");
        mistake("proc WRONG", f -> { f.proc = false; f.procAtBoot = false; });
        mistake("procAtBoot LOOK", f -> f.procAtBoot = false);
        mistake("clock LOOK", f -> f.clock = false);
        mistake("dns WRONG", f -> f.dns = false);
        mistake("space WRONG", f -> f.freeMb = 900);
        mistake("space LOOK", f -> f.freeMb = 5_000);
        mistake("memory LOOK", f -> f.memoryMb = 1_990);
        mistake("nameOfMail WRONG", f -> f.host = f.mail);
        mistake("nameOfWebmail LOOK", f -> f.host = f.webmail);
        mistake("certificateNone LOOK", f -> f.certificate = false);
        mistake("certificateOwn LOOK", f -> f.selfSigned = true);
        mistake("certificateProxy LOOK", f -> { f.onlyForTheProxy = true; f.throughCloudflare = false; });
        mistake("certificate WRONG", f -> f.certificateErrors = List.of("The certificate has expired."));
        // Off, and its port not closed yet: one thing to say, not two (its start closes the port).
        mistake("portOff LOOK", f -> { f.listener = ""; f.panelListens = false; f.onlyFromCloudflare = false; f.outside = null; });
        mistake("portTaken WRONG", f -> { f.listener = "www"; f.panelListens = false; f.outside = null; });
        for (OutsideCheck.Answer a : OutsideCheck.Answer.values())
            if (a.state != OutsideCheck.State.OK) mistake("outside " + a.state + "|" + a, f -> f.outside = outside(a));
        mistake("pfOff LOOK", f -> f.pf = f.onlyFromCloudflare = false);
        mistake("pfEveryone LOOK", f -> { f.onlyFromCloudflare = false; f.everyoneByChoice = true; });
        mistake("pfNotYet LOOK", f -> f.onlyFromCloudflare = false);
        mistake("providerNever LOOK", f -> f.provider = "never");
        mistake("providerChanged LOOK", f -> f.provider = "changed");
        mistake("mailNone LOOK", f -> f.mail = "");
        mistake("mailNotFound WRONG", f -> { f.mailThroughCloudflare = null; f.mailLeadsTo = List.of(); });
        mistake("mailProxied WRONG", f -> f.mailThroughCloudflare = true);
        mistake("mailElsewhere WRONG", f -> f.mailLeadsTo = List.of("203.0.113.9"));
        mistake("mailNotCompared LOOK", f -> f.addresses = List.of());
        mistake("reverse WRONG", f -> f.reverseWrong = Map.of("198.51.100.7", "server.rdns.none"));
        mistake("port25 WRONG", f -> f.port25 = "blocked");
        mistake("port25Unknown UNKNOWN", f -> f.port25 = "unknown");
        mistake("mailCertificate WRONG", f -> f.mailCertificateErrors = List.of("The certificate has expired."));
        mistake("mailCertificateOwn LOOK", f -> f.mailSelfSigned = true);
        mistake("webmailNone LOOK|empty", f -> f.webmail = "");
        mistake("webmailNone LOOK|the example", f -> f.webmail = "webmail.example.com");
        mistake("webmailOfMail WRONG", f -> f.webmail = f.mail);
        mistake("webmailNotFound WRONG", f -> f.webmailThroughCloudflare = null);
        mistake("webmailElsewhere WRONG", f -> { f.webmailThroughCloudflare = false; f.webmailLeadsTo = List.of("203.0.113.9"); });
        mistake("webmailPort WRONG", f -> f.webmailPort = 9443);
        mistake("webmailCertificate WRONG|its own", f -> f.webmailCertificateErrors = List.of("The key is not the certificate's."));
        mistake("webmailCertificateOwn LOOK", f -> f.webmailSelfSigned = true);
        mistake("webmailCertificateProxy LOOK", f -> { f.webmailOnlyForTheProxy = true; f.webmailThroughCloudflare = false; });
        for (String[] s : SERVICES) mistake("service-" + s[0] + " WRONG", f -> f.services = without(s[0]));
        mistake("fail2ban LOOK", f -> f.guarded = false);
        mistake("signInUnknown UNKNOWN", f -> f.accounts = f.passkey = f.administrator = false);
        mistake("signInEmail LOOK", f -> f.passkey = false);
        mistake("signInNone LOOK", f -> f.passkey = f.administrator = false);
        mistake("bootNone LOOK", f -> f.serviceWritten = f.serviceOn = false);
        mistake("bootOff LOOK", f -> f.serviceOn = false);
        mistake("bootOthers LOOK", f -> { f.notAtBoot.put("MySQL", "mysql_enable=YES"); f.notAtBoot.put("nginx", "nginx_enable=YES"); });
        mistake("separation LOOK", f -> f.listener = "root");
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== A service that starts with the server, from what rc says of its variable ==");
        check("enabled", AtBoot.missingIn("# nginx\n#\nnginx_enable=\"YES\"\n#   (default: \"\")\n\n") == null
                && AtBoot.missingIn("nginx_enable=\"yes\"\n") == null && AtBoot.missingIn("nginx_enable=\"1\"\n") == null);
        check("not enabled: what to write", "mysql_enable=YES".equals(AtBoot.missingIn("# mysql\n#\nmysql_enable=\"NO\"\n#   (default: \"\")\n"))
                && "jail_enable=YES".equals(AtBoot.missingIn("# jail : Manage system jails\n#\njail_enable=\"NO\"\n")) && "nginx_enable=YES".equals(AtBoot.missingIn("nginx_enable=\"\"\n")));
        check("off and not enabled: enabled first, or rc starts nothing", AtBoot.first("nginx_enable=YES").equals("sysrc nginx_enable=YES && ") && AtBoot.first(null).isEmpty());
        InstallCheck.Item off = with(f -> f.services = List.of(new InstallCheck.Service("dovecot", "Dovecot", false, "dovecot_enable=YES"))).stream()
                .filter(i -> i.id().equals("service-dovecot")).findFirst().orElseThrow();
        check("  so in the line to write (" + off.fix() + ")", off.fix().contains("sysrc dovecot_enable=YES && service dovecot start"));
        check("nothing known: nothing said", AtBoot.missingIn("nginx does not exist in /etc/rc.d\n") == null && AtBoot.missingIn(null) == null);
        for (String lang : new String[]{"en", "it"}) {
            I18n.setCurrent(lang);
            System.out.println("== " + lang + ": everything done as it should be ==");
            List<InstallCheck.Item> all = InstallCheck.judge(good());
            check("nothing to fix, nothing to look at " + notGood(all), notGood(all).isEmpty());
            check("  said so (" + InstallCheck.summary(all) + ")", InstallCheck.summary(all).equals(I18n.tr("server.installCheck.allGood")));
            check("  what is in order asks for nothing" , all.stream().allMatch(i -> i.id().equals("outside") || i.fix().isEmpty()));
            check("  in the README's order (" + all.stream().map(InstallCheck.Item::id).toList() + ")", all.stream().map(InstallCheck.Item::id).toList()
                    .equals(List.of("system", "space", "name", "certificate", "port", "outside", "pf", "mail", "reverse", "port25", "mailCertificate",
                            "webmail", "webmailCertificate", "services", "fail2ban", "signIn", "boot")));

            System.out.println("\n== " + lang + ": one mistake at a time ==");
            for (Map.Entry<String, Consumer<InstallCheck.Facts>> e : MISTAKES.entrySet()) {
                List<InstallCheck.Item> items = with(e.getValue());
                String expected = e.getKey().split("\\|")[0];
                List<String> found = notGood(items);
                check(e.getKey() + ": found, alone" + (found.equals(List.of(expected)) ? "" : ", but " + found), found.equals(List.of(expected)));
                for (InstallCheck.Item i : items) {
                    String s = i.title() + "|" + i.text() + "|" + i.fix();
                    if (i.title().isBlank() || i.text().isBlank() || s.contains("server.outside") || s.contains("server.installCheck") || s.contains("{") || s.contains("}"))
                        check("  a text missing or not filled in: " + s, false);
                    if (i.state() != OutsideCheck.State.OK && i.fix().isBlank())
                        check("  " + i.id() + ": what to do is missing", false);
                }
                int wrong = expected.endsWith("WRONG") ? 1 : 0;
                check("  the summary counts it (" + InstallCheck.summary(items) + ")", expected.endsWith("UNKNOWN")
                        || InstallCheck.summary(items).equals(I18n.tr(wrong == 1 ? "server.installCheck.toFix.one" : "server.installCheck.toLook.one")));
            }
            List<InstallCheck.Item> noName = with(f -> { f.host = "127.0.0.1"; f.throughCloudflare = null; f.outside = null; f.onlyFromCloudflare = false; });
            check("no name yet: said once, and nothing about Cloudflare or pf " + notGood(noName), notGood(noName).equals(List.of("name WRONG")));
            List<InstallCheck.Item> neither = with(f -> { f.host = "127.0.0.1"; f.throughCloudflare = null; f.outside = null; f.onlyFromCloudflare = false; f.certificate = false; });
            String certificateFix = neither.stream().filter(i -> i.id().equals("certificateNone")).map(InstallCheck.Item::fix).findFirst().orElse("missing");
            check("neither a name nor a certificate: the name first, never a certificate for 127.0.0.1 (" + certificateFix + ")",
                    certificateFix.equals(I18n.tr("server.installCheck.certificate.nameFirst")) && !certificateFix.contains("127.0.0.1"));

            List<InstallCheck.Item> before = with(f -> { f.host = "0.0.0.0"; f.certificate = false; f.throughCloudflare = null; f.outside = null; f.listener = ""; f.panelListens = false;
                f.pf = f.onlyFromCloudflare = false; f.mail = f.webmail = ""; f.webmailThroughCloudflare = null; f.webmailCertificate = false; f.installed = false;
                f.services = List.of(); f.guarded = null; f.provider = ""; f.accounts = f.passkey = f.administrator = f.serviceWritten = f.serviceOn = false; });
            check("a server just started: each step still to do, once, and nothing about what comes later " + notGood(before), notGood(before).equals(
                    List.of("name WRONG", "certificateNone LOOK", "portOff LOOK", "mailNone LOOK", "webmailNone LOOK", "servicesNone LOOK", "bootNone LOOK")));
            InstallCheck.Item installed = with(f -> f.webmailCertificateErrors = List.of("Expired.")).stream().filter(i -> i.id().equals("webmailCertificate")).findFirst().orElseThrow();
            InstallCheck.Item notYet = with(f -> { f.webmailCertificateErrors = List.of("Expired."); f.installed = false; }).stream()
                    .filter(i -> i.id().equals("webmailCertificate")).findFirst().orElseThrow();
            check("the webmail's certificate: in the panel once installed, in the menu before", !installed.fix().equals(notYet.fix()) && notYet.fix().contains(lang.equals("en") ? "option 3" : "opzione 3"));

            System.out.println("\n== " + lang + ": the terminal's text ==");
            String text = InstallCheck.print(with(f -> { f.host = f.mail; f.services = without("mysql-server"); f.freeMb = 900;
                f.outside = outside(OutsideCheck.Answer.NOT_REACHED); f.release = ""; }), 78);
            int longest = text.lines().mapToInt(String::length).max().orElse(0);
            check("no line longer than the width (" + longest + ")", longest <= 78);
            check("each thing with its mark, what to do under it", text.contains("[" + I18n.tr("server.installCheck.state.wrong")) && text.contains("\n" + " ".repeat(
                    I18n.tr("server.installCheck.state.wrong").length() + (lang.equals("it") ? 5 : 6)).substring(0, 5)) && text.contains("-> "));
            check("the last line sums it up", text.stripTrailing().endsWith(I18n.trn("server.installCheck.toFix", 4, Map.of("n", "4"))));
        }

        I18n.setCurrent("en");
        System.out.println("\n== What stops an installation before it starts ==");
        check("a good server: nothing", InstallCheck.stops(good()).isEmpty());
        InstallCheck.Facts f = good();
        f.dns = false;
        f.freeMb = 100;
        List<String> stops = InstallCheck.stops(f);
        check("no network and no space: both said, each with what to do " + stops, stops.size() == 2);
        f = good();
        f.packagedBase = true;
        check("a base system made of packages stops nothing: the menu asks", InstallCheck.stops(f).isEmpty());
        f.zfs = false;
        check("no ZFS stops nothing: only the way back is missing", InstallCheck.stops(f).isEmpty());
        f = good();
        f.memoryMb = 900;
        f.freeMb = 5_000;
        f.clock = false;
        check("little memory, not much space, the clock: said by the check, they stop nothing", InstallCheck.stops(f).isEmpty());
        f = good();
        f.folder = "/root/panel";
        check("a folder that only root opens: the panel could not start apart from root, so it stops " + InstallCheck.stops(f), InstallCheck.stops(f).size() == 1);
        f = new InstallCheck.Facts();
        f.release = "15.1-RELEASE";
        check("what could not be read stops nothing " + InstallCheck.stops(f), InstallCheck.stops(f).isEmpty());

        System.out.println("\n== The releases ==");
        for (String s : new String[]{"15.1-RELEASE", "15.1-RELEASE-p12", "15.2-RELEASE", "16.0-CURRENT", "15.10-RELEASE"})
            check(s + ": supported", Boolean.TRUE.equals(InstallCheck.supported(s)));
        for (String s : new String[]{"15.0-RELEASE-p3", "14.3-RELEASE", "13.5-STABLE"})
            check(s + ": not", Boolean.FALSE.equals(InstallCheck.supported(s)));
        for (String s : new String[]{"", null, "Darwin", "15"}) check("\"" + s + "\": not known", InstallCheck.supported(s) == null);

        System.out.println("\n== The next step, in the README's order ==");
        String[] steps = {"name", "webmail", "install", "start", "boot"};
        for (int done = 0; done <= steps.length; done++) {
            String next = InstallCheck.next(done > 0, done > 1, done > 2, done > 3, done > 4);
            String expected = done == steps.length ? "" : I18n.tr("console.next." + steps[done]);
            check(done + " done: " + (expected.isEmpty() ? "nothing more to say" : expected), next.equals(expected) && (done == steps.length || next.startsWith("Next step")));
        }
        check("a service already written: nothing more, whether MySQL answered the menu or not", InstallCheck.next(true, true, true, false, true).isEmpty());
        String menu = java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/org/daemoxcp/mail/gui/Chooser.java"));
        boolean named = true;
        for (String o : List.of("1) :time", "2) :panel", "3) :roundcube", "4) :install", "5) :code", "6) :back", "7) :check"))
            named &= menu.contains("addItem(\"" + o.split(":")[0] + "\" + I18n.tr(\"console.menu." + o.split(":")[1] + "\")");
        check("the menu's options are the ones the texts name", named);

        System.out.println("\n== The mail's name before the installation ==");
        check("a name that is not in the DNS: said, with what to do", String.valueOf(InstallCheck.mailNameProblem("mail.not-there.invalid")).contains("mail.not-there.invalid"));

        check("sizes: one decimal below ten (" + InstallCheck.gigabytes(900) + ", " + InstallCheck.gigabytes(40_960) + ")",
                InstallCheck.gigabytes(900).equals("0.9 GB") && InstallCheck.gigabytes(40_960).equals("40 GB"));

        if (System.getProperty("os.name").equals("FreeBSD") && "root".equals(System.getProperty("user.name"))) {
            System.out.println("\n== The real reading, on this server ==");
            InstallCheck.Facts real = new InstallCheck.Facts();
            List<String> now = InstallCheck.beforeInstalling();
            // The suite runs in root's own folder: that is said, and is the only thing in the way.
            boolean inRoot = java.nio.file.Path.of(System.getProperty("java.class.path").split(":")[0]).toAbsolutePath().startsWith("/root");
            check("a server that runs the tests may install: nothing stops it" + (inRoot ? ", but the folder the jar is in " : " ") + now,
                    inRoot ? now.size() == 1 && now.get(0).contains("/root") : now.isEmpty());
            check("the facts start as not known (" + real.freeMb + ")", real.freeMb == -1);
        } else System.out.println("\n  (the real reading: only on FreeBSD, as root)");

        System.out.println(failed == 0 ? "\n  ALL OK" : "\n  " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
