package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.DefaultWindowManager;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;
import com.googlecode.lanterna.screen.TerminalScreen;
import com.googlecode.lanterna.terminal.virtual.DefaultVirtualTerminal;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.system.OutsideCheck;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The menu's names one question at a time, and the mail's name before the installation (GuidedSetup), driven key by key on a terminal that is not there, of 80 x 24: the
 * smallest a person can have. Every window is read as it is drawn: its text, its field and its buttons all inside the
 * screen, in both languages. The mistakes of a first installation, one after the other: an address for the name, a name
 * that is not in the DNS, the key pasted for the certificate, a certificate for another name, a key of another
 * certificate. Then what is saved, read back from the panel's database.
 *
 * From a folder that links src/, with a database/ folder of its own, where openssl is:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.GuidedSetupTest
 */
public class GuidedSetupTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;
    static int COLUMNS = 80, ROWS = 24;
    static final String NAME = "mail1.example.net", WEBMAIL = "webmail.example.org", MAIL = "mail.example.org";
    static dataBaseManager db;

    /** A certificate made here for a name, and its key. */
    record Pair(String certificate, String key) {}

    static Pair generate(String name) throws Exception {
        Path d = Files.createTempDirectory(Path.of("").toAbsolutePath(), "pair");
        Process p = new ProcessBuilder("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
                "-subj", "/CN=" + name, "-addext", "subjectAltName=DNS:" + name, "-keyout", "k.pem", "-out", "c.pem").directory(d.toFile()).redirectErrorStream(true).start();
        String said = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException(said);
        return new Pair(Files.readString(d.resolve("c.pem")), Files.readString(d.resolve("k.pem")));
    }

    /** One signed by an authority, as Cloudflare's and Let's Encrypt's are. */
    static Pair signed(String name) throws Exception {
        Path d = Files.createTempDirectory(Path.of("").toAbsolutePath(), "signed");
        Process p = new ProcessBuilder("/bin/sh", "-ec", "openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj '/CN=Test CA' -keyout ca.key -out ca.crt\n"
                + "openssl req -newkey rsa:2048 -nodes -subj /CN=site -keyout k.pem -out site.csr\nprintf 'subjectAltName=DNS:%s\\n' \"$1\" > san\n"
                + "openssl x509 -req -in site.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile san -out c.pem", "sh", name)
                .directory(d.toFile()).redirectErrorStream(true).start();
        String said = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException(said);
        return new Pair(Files.readString(d.resolve("c.pem")), Files.readString(d.resolve("k.pem")));
    }

    /** What a window does, opened in the menu's thread. */
    interface Opened { void on(MultiWindowTextGUI gui) throws Exception; }

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static DefaultVirtualTerminal terminal;
    static Thread menu;
    static volatile Throwable broken;

    /** The screen as it is drawn now. */
    static String screen() {
        StringBuilder b = new StringBuilder();
        for (int r = 0; r < ROWS; r++) {
            for (int c = 0; c < COLUMNS; c++) b.append(terminal.getCharacter(c, r).getCharacterString());
            b.append('\n');
        }
        return b.toString();
    }

    /** The words of the screen in one line, without the frames: a text can be looked for however it is wrapped. */
    static String words(String s) {
        return s.replaceAll("[\\u2500-\\u257F]", " ").replaceAll("\\s+", " ");
    }

    /** Waits until the screen has the text (however wrapped), at most ten seconds; the screen. */
    static String until(String text) throws InterruptedException {
        String wanted = words(text).trim(), s = "";
        for (int i = 0; i < 200 && broken == null; i++) {
            s = screen();
            if (words(s).contains(wanted)) {
                // Drawn whole, and still there: the window of an instant is not the one waited for.
                Thread.sleep(60);
                s = screen();
                if (words(s).contains(wanted)) return s;
            }
            Thread.sleep(50);
        }
        return s;
    }

    static boolean shows(String text) throws InterruptedException {
        boolean yes = words(until(text)).contains(words(text).trim());
        if (!yes) OUT.println(screen());
        return yes;
    }

    static void key(KeyType... keys) {
        for (KeyType k : keys) terminal.addInput(new KeyStroke(k));
    }

    static void type(String text) {
        for (char c : text.toCharArray()) terminal.addInput(c == '\n' ? new KeyStroke(KeyType.Enter) : new KeyStroke(c, false, false));
    }

    /** The first line of a text of the language: enough to know which window is open. */
    static String t(String key, String... v) {
        java.util.Map<String, String> m = new java.util.HashMap<>();
        for (int i = 0; i < v.length; i += 2) m.put(v[i], v[i + 1]);
        return I18n.t(lang, key, m);
    }

    static String lang = "en";

    static void open() throws Exception { open(gui -> new ModifyData(db).open(gui)); }

    static void open(Opened what) throws Exception {
        terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        TerminalScreen screen = new TerminalScreen(terminal);
        screen.startScreen();
        String l = lang;
        menu = new Thread(() -> {
            try {
                I18n.setCurrent(l);
                what.on(new MultiWindowTextGUI(screen, new DefaultWindowManager(), new EmptySpace()));
            } catch (Throwable e) {
                broken = e;
            }
        }, "menu");
        menu.setDaemon(true);
        menu.start();
    }

    /** A step's window: its title, its whole text and its buttons, all on the screen. */
    static void step(String title, String text, String... buttons) throws InterruptedException {
        String s = until(buttons[buttons.length - 1]);
        boolean whole;
        StringBuilder missing;
        // The window before may have had the same button, and a window is drawn a piece at a time: looked at again for 5 s.
        long end = System.nanoTime() + 5_000_000_000L;
        while (true) {
            whole = shows(title) && shows(text);
            missing = new StringBuilder();
            for (String b : buttons) if (!words(screen()).contains(b)) missing.append(" [").append(b).append(']');
            if (whole && missing.isEmpty() || System.nanoTime() > end) break;
            Thread.sleep(50);
        }
        check(lang + ": \"" + title + "\" fits in " + COLUMNS + " x " + ROWS + ", text and buttons" + missing, whole && missing.isEmpty());
        if (!whole || !missing.isEmpty()) OUT.println(s);
    }

    static String saved(String column) throws Exception {
        try (var r = db.get_data_config()) { r.next(); return String.valueOf(r.getString(column)); }
    }

    static void clear() {
        for (int i = 0; i < 40; i++) key(KeyType.Backspace);
    }

    /** Option 3: the webmail's name and certificate, with the panel's names already given. */
    static void webmail() throws Exception {
        // A folder of the test's, where no mail server is: on a server that has one the form is not there.
        org.daemoxcp.mail.system.MenuFiles.in(Files.createTempDirectory("menu-files"));
        Pair own = generate(WEBMAIL), mine = generate(NAME), signed = signed(NAME);
        for (String l : new String[]{"en", "it"}) {
            db.update_panel_config(NAME, "2096", mine.certificate(), mine.key(), "", "p-");
            lang = l;
            I18n.setCurrent(l);
            OUT.println("\n== " + l + ": the webmail ==");
            db.updateRoundcubeConfig("webmail.example.com", "8443", "", "", "");
            db.setServiceInstalled("postfix", true);
            open(gui -> new RoundcubeConfig(db).open(gui));
            check("  with the mail server there: said where it is changed, nothing asked", shows(t("console.rc.alreadyInstalled")) && !words(screen()).contains(words(t("console.guide.stepByStep")).trim()));
            key(KeyType.Enter);
            menu.join(10_000);
            check("    and nothing changed", !menu.isAlive() && saved("roundcube_domain").equals("webmail.example.com"));
            db.setServiceInstalled("postfix", false);
            List<OutsideCheck.Answer> dns = new java.util.concurrent.CopyOnWriteArrayList<>(List.of(OutsideCheck.Answer.NOT_FOUND, OutsideCheck.Answer.DNS_ONLY));
            GuidedSetup.lookUp = (n, p) -> dns.isEmpty() ? null : new OutsideCheck.Result(dns.remove(0), n, p, 0, "198.51.100.7, 2001:db8:1:2::7");
            open(gui -> new RoundcubeConfig(db).open(gui));
            step(t("console.rc.title"), t("console.guide.choose"), t("console.guide.stepByStep"), t("console.guide.allTogether"), t("console.cancel"));
            key(KeyType.Enter);
            step(t("console.guide.webmail.name.title"), t("console.guide.webmail.name.text"), t("console.guide.next"), t("console.cancel"));
            type(NAME);
            key(KeyType.Enter, KeyType.Enter);
            check("  the panel's name: refused, saying why", shows(t("console.guide.name.taken.panel", "name", NAME)));
            key(KeyType.Enter);
            until(t("console.guide.webmail.name.text"));
            key(KeyType.End);
            clear();
            type(WEBMAIL);
            key(KeyType.Enter, KeyType.Enter);
            step(t("console.guide.webmail.name.title"), t("server.outside.notFound.fix", "name", WEBMAIL, "addresses", "198.51.100.7, 2001:db8:1:2::7"),
                    t("console.guide.again"), t("console.guide.back"), t("console.guide.goOn"));
            key(KeyType.Enter);
            // Then straight to the server, without Cloudflare: as good, nothing to say.
            step(t("console.guide.webmail.cert.title"), t("console.guide.webmail.cert.text", "name", WEBMAIL),
                    t("console.guide.next"), t("console.guide.back"), t("console.clear"), t("console.cancel"));
            // The panel has made its own: the webmail can go without too, and it is said what it will have.
            key(KeyType.Tab, KeyType.Enter);
            check("  left empty with a panel that has none either: the installation makes one", shows(t("console.rc.sslMade", "name", WEBMAIL)));
            key(KeyType.Enter);
            until(t("console.guide.webmail.cert.title"));
            // With a real one on the panel, which does not cover the webmail's name.
            db.update_panel_config(NAME, "2096", signed.certificate(), signed.key(), "", "p-");
            key(KeyType.Tab, KeyType.Enter);
            check("  left empty while the panel's does not cover it: said", shows(t("console.guide.webmail.cert.panels")) && words(screen()).contains(NAME));
            key(KeyType.Enter);
            until(t("console.clear"));
            type(own.certificate());
            key(KeyType.Tab, KeyType.Enter);
            step(t("console.guide.webmail.key.title"), t("console.guide.key.text"), t("console.guide.next"), t("console.guide.back"), t("console.clear"), t("console.cancel"));
            type(own.key());
            key(KeyType.Tab, KeyType.Enter);
            step(t("console.confirmTitle"), t("console.rc.confirmSave"), WEBMAIL);
            key(KeyType.Tab, KeyType.Enter);
            if ("root".equals(System.getProperty("user.name"))) {
                check("  saved, with the address it will open at", shows(t("console.guide.webmail.saved", "url", "https://" + WEBMAIL + ":8443")));
                key(KeyType.Enter);
                menu.join(10_000);
                check("  the name and the panel's own copies", saved("roundcube_domain").equals(WEBMAIL) && saved("roundcube_ssl_cert").equals(folder + "/fullchain.pem")
                        && saved("roundcube_ssl_key").equals(folder + "/privkey.pem"));
                check("  the certificate and its key written there", Files.readString(folder.resolve("fullchain.pem")).strip().equals(own.certificate().strip())
                        && Files.readString(folder.resolve("privkey.pem")).strip().equals(own.key().strip()));
                check("  the key readable by root only", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(folder.resolve("privkey.pem"))).equals("rw-------"));
            } else {
                check("  not root: the certificate cannot be written, and it is said", shows(t("console.errorTitle")) && words(screen()).contains(folder.getFileName().toString()));
                check("  nothing saved", saved("roundcube_domain").equals("webmail.example.com"));
                key(KeyType.Enter);
                until(t("console.guide.webmail.key.title"));
                key(KeyType.Escape);
                menu.join(10_000);
            }
            check("  the menu again", !menu.isAlive() && broken == null);
        }
    }

    /** What the installation asks before it starts: the mail server's name. */
    static void mail() throws Exception {
        for (String l : new String[]{"en", "it"}) {
            lang = l;
            I18n.setCurrent(l);
            OUT.println("\n== " + l + ": the mail server's name ==");
            List<String> dns = new java.util.concurrent.CopyOnWriteArrayList<>();
            Map<String, String> v = Map.of("name", MAIL, "addresses", "198.51.100.7, 2001:db8:1:2::7");
            dns.add(I18n.tr("server.installCheck.mailProxied.text", v) + "\n\n" + I18n.tr("server.installCheck.mailProxied.fix", v));
            MailName.lookUp = n -> dns.isEmpty() ? null : dns.remove(0);
            String[] given = {"nothing yet"};
            open(gui -> given[0] = MailName.ask(gui, "mail.example.com", NAME, WEBMAIL));
            step(t("console.guide.mail.name.title"), t("console.guide.mail.name.text"), t("console.guide.next"), t("console.cancel"));
            type("mail");
            key(KeyType.Enter, KeyType.Enter);
            check("  a word that is not a name: refused", shows(t("console.guide.mail.name.notName", "name", "mail")));
            key(KeyType.Enter);
            until(t("console.guide.mail.name.text"));
            key(KeyType.End);
            clear();
            type(WEBMAIL);
            key(KeyType.Enter, KeyType.Enter);
            check("  the webmail's name: refused, saying why", shows(t("console.guide.name.taken.webmail", "name", WEBMAIL)));
            key(KeyType.Enter);
            until(t("console.guide.mail.name.text"));
            key(KeyType.End);
            clear();
            type(MAIL);
            key(KeyType.Enter, KeyType.Enter);
            step(t("console.guide.mail.name.title"), t("server.installCheck.mailProxied.fix", "name", MAIL), t("console.guide.again"), t("console.guide.back"), t("console.guide.goOn"));
            key(KeyType.Enter);
            menu.join(10_000);
            check("  right at the second look: given (" + given[0] + ")", MAIL.equals(given[0]));
            open(gui -> given[0] = MailName.ask(gui, MAIL, NAME, WEBMAIL));
            until(t("console.guide.mail.name.title"));
            check("  a reinstallation proposes the name of before", until(MAIL).contains(MAIL));
            key(KeyType.Escape);
            menu.join(10_000);
            check("  Esc: no name, no installation", given[0] == null);
        }
    }

    /** Where the webmail's certificate is written in this test. */
    static Path folder;

    /**
     * The whole form on this terminal: every name whole, the buttons, and what each field wants once one is in it, down to
     * the last. Until 26/12/2026 it wanted a larger one, and here it lost names and explanations, more in Italian.
     */
    static void form(String form, Opened show, String wants, List<String> names, List<String> hints) throws Exception {
        open(show);
        until(t("console.guide.allTogether"));
        key(KeyType.ArrowDown, KeyType.Enter);
        until(t(wants));
        String what = lang + ", " + form + ", the whole form in " + COLUMNS + " x " + ROWS + ": ";
        String s = screen();
        List<String> cut = new java.util.ArrayList<>();
        for (String n : names) if (!s.contains(t(n))) cut.add(t(n));
        check(what + "every name whole" + (cut.isEmpty() ? "" : ", but " + cut), cut.isEmpty());
        check(what + "its frame whole, and both buttons", s.lines().filter(r -> r.contains("\u2514")).count() >= 3 && shows(t("console.save").strip()));
        if (!cut.isEmpty()) OUT.println(s);
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i < names.size() * 2; i++) {
            Thread.sleep(120);
            for (String h : hints) if (words(screen()).contains(words(h).trim())) seen.add(h);
            key(KeyType.Tab);
        }
        check(what + "what each field wants, whole when one is in it (" + seen.size() + " of " + hints.size() + ")", seen.containsAll(hints));
        key(KeyType.Escape);
        menu.interrupt();
    }

    public static void main(String[] args) throws Exception {
        // Its own folder for the secrets, before anything reads where they are.
        System.setProperty("daemoxcp.mail.secrets.dir", Path.of("secrets").toAbsolutePath().toString());
        db = new dataBaseManager();
        db.prepareAtStartup();
        folder = org.daemoxcp.mail.security.TestHooks.webmailCertificateIn(Path.of("roundcube-ssl").toAbsolutePath());
        Pair right = generate(NAME), other = generate("mail2.example.net");

        OUT.println("== The checks by themselves ==");
        I18n.setCurrent("en");
        for (String bad : new String[]{"127.0.0.1", "2001:db8::1", "localhost", "https://mail1.example.net", "mail1.example.net:2096", "", "*.example.net"})
            check("\"" + bad + "\" is not a panel's name", GuidedSetup.nameProblem("panel", bad, Map.of()) != null);
        check("a good name", GuidedSetup.nameProblem("panel", NAME, Map.of("mail", MAIL, "webmail", WEBMAIL)) == null);
        check("  the other names not given yet: no reason to stop", GuidedSetup.nameProblem("panel", NAME, Map.of("mail", "", "webmail", "")) == null);
        for (String o : new String[]{"mail", "webmail"})
            check("the " + o + "'s name for the panel: refused, saying whose it is", I18n.tr("console.guide.name.taken." + o, Map.of("name", MAIL))
                    .equals(GuidedSetup.nameProblem("panel", MAIL.toUpperCase(), Map.of(o, MAIL)).replace(MAIL.toUpperCase(), MAIL)));
        check("the panel's name for the webmail or the mail: refused", GuidedSetup.nameProblem("webmail", NAME, Map.of("panel", NAME)) != null
                && GuidedSetup.nameProblem("mail", NAME, Map.of("panel", NAME)) != null);
        check("the webmail's example is not a name", I18n.tr("console.rc.domainExample").equals(GuidedSetup.nameProblem("webmail", "webmail.example.com", Map.of())));
        check("an example, or an address, is not proposed", GuidedSetup.proposed("mail.example.com").isEmpty() && GuidedSetup.proposed("0.0.0.0").isEmpty()
                && GuidedSetup.proposed(null).isEmpty() && GuidedSetup.proposed(NAME).equals(NAME));
        Instant now = Instant.now();
        check("the right certificate", GuidedSetup.certificateProblem("panel", NAME, right.certificate(), now) == null);
        check("the key in the certificate's place: said", I18n.tr("console.guide.cert.isKey").equals(GuidedSetup.certificateProblem("panel", NAME, right.key(), now)));
        check("a certificate for another name: said, with both", String.valueOf(GuidedSetup.certificateProblem("panel", NAME, other.certificate(), now)).contains("mail2.example.net"));
        check("  for the webmail in the webmail's words", String.valueOf(GuidedSetup.certificateProblem("webmail", WEBMAIL, other.certificate(), now)).contains("the webmail name " + WEBMAIL));
        check("an expired one: said", String.valueOf(GuidedSetup.certificateProblem("panel", NAME, right.certificate(), now.plusSeconds(40L * 86400))).contains("expired"));
        check("a file that is not there: said, with its path", String.valueOf(GuidedSetup.certificateProblem("panel", NAME, "/root/not-here.pem", now)).contains("/root/not-here.pem"));
        check("the right key", GuidedSetup.keyProblem("panel", NAME, right.certificate(), right.key(), now) == null);
        check("the certificate in the key's place: said", I18n.tr("console.guide.key.isCert").equals(GuidedSetup.keyProblem("panel", NAME, right.certificate(), right.certificate(), now)));
        check("another certificate's key: said", String.valueOf(GuidedSetup.keyProblem("panel", NAME, right.certificate(), other.key(), now)).contains("not the certificate's"));
        check("no key: said", I18n.tr("console.guide.key.empty").equals(GuidedSetup.keyProblem("panel", NAME, right.certificate(), "", now)));

        // The DNS of the test: first not there, then without the proxy, then right.
        List<OutsideCheck.Answer> dns = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<String> looked = new java.util.concurrent.CopyOnWriteArrayList<>();
        GuidedSetup.lookUp = (n, p) -> {
            looked.add(n + ":" + p);
            return dns.isEmpty() ? null : new OutsideCheck.Result(dns.remove(0), n, p, 0, "198.51.100.7, 2001:db8:1:2::7");
        };

        for (String l : new String[]{"en", "it"}) {
            lang = l;
            I18n.setCurrent(l);
            looked.clear();
            OUT.println("\n== " + l + ": from the first question to the last, with every mistake ==");
            db.update_panel_config("0.0.0.0", "2096", "", "", "", "dxcp-");
            open();
            String[] nameButtons = {t("console.guide.next"), t("console.cancel")};
            String[] pemButtons = {t("console.guide.next"), t("console.guide.back"), t("console.clear"), t("console.cancel")};
            step(t("console.cfg.title"), t("console.guide.choose"), t("console.guide.stepByStep"), t("console.guide.allTogether"), t("console.cancel"));
            key(KeyType.Enter);
            step(t("console.guide.name.title"), t("console.guide.name.text"), nameButtons);
            check("  the field is empty: 0.0.0.0 is not proposed as a name", !screen().contains("0.0.0.0"));
            type("127.0.0.1");
            key(KeyType.Enter, KeyType.Enter);
            check("  an address: refused, saying how a name is made", shows(t("console.guide.name.notName", "name", "127.0.0.1")));
            key(KeyType.Enter);
            until(t("console.guide.name.text"));
            for (int i = 0; i < 9; i++) key(KeyType.Backspace);
            key(KeyType.End);
            for (int i = 0; i < 9; i++) key(KeyType.Backspace);
            type("Mail1.example.net");
            dns.add(OutsideCheck.Answer.NOT_FOUND);
            dns.add(OutsideCheck.Answer.DNS_ONLY);
            key(KeyType.Enter, KeyType.Enter);
            step(t("console.guide.name.title"), t("server.outside.notFound.fix", "name", NAME, "addresses", "198.51.100.7, 2001:db8:1:2::7"),
                    t("console.guide.again"), t("console.guide.back"), t("console.guide.goOn"));
            key(KeyType.Enter);
            step(t("console.guide.name.title"), t("server.outside.dnsOnly.fix", "name", NAME, "port", "2096"),
                    t("console.guide.again"), t("console.guide.back"), t("console.guide.goOn"));
            key(KeyType.Enter);
            step(t("console.guide.cert.title"), t("console.guide.cert.text", "name", NAME), pemButtons);
            check("  the DNS asked again each time, with the name in small letters and the panel's port " + looked,
                    looked.equals(List.of(NAME + ":2096", NAME + ":2096", NAME + ":2096")));
            type(right.key());
            key(KeyType.Tab, KeyType.Enter);
            check("  the key pasted for the certificate: said", shows(t("console.guide.cert.isKey")));
            key(KeyType.Enter);
            until(t("console.clear"));
            // Tab to Next, Back, Clear: the box is emptied and has the focus again.
            key(KeyType.Tab, KeyType.Tab, KeyType.Tab, KeyType.Enter);
            Thread.sleep(200);
            type(other.certificate());
            key(KeyType.Tab, KeyType.Enter);
            check("  a certificate for another name: said, with both names",
                    until("mail2.example.net").contains("mail2.example.net") && words(screen()).contains(NAME));
            key(KeyType.Enter);
            until(t("console.clear"));
            key(KeyType.Tab, KeyType.Tab, KeyType.Tab, KeyType.Enter);
            Thread.sleep(200);
            type(right.certificate());
            key(KeyType.Tab, KeyType.Enter);
            step(t("console.guide.key.title"), t("console.guide.key.text"), pemButtons);
            type(other.key());
            key(KeyType.Tab, KeyType.Enter);
            check("  another certificate's key: said", shows(t("console.tls.keyOther")));
            key(KeyType.Enter);
            until(t("console.guide.key.given"));
            check("  a key already given is not written on the screen", !screen().contains("PRIVATE KEY-----\n") && !screen().contains(other.key().split("\n")[1].substring(0, 20)));
            // In one language the box is emptied first; in the other the right key goes beside the sentence and takes its place.
            if (l.equals("it")) key(KeyType.Tab, KeyType.Tab, KeyType.Tab, KeyType.Enter);
            Thread.sleep(200);
            type(right.key());
            key(KeyType.Tab, KeyType.Enter);
            check("  nothing saved before the last yes", saved("panel_host").equals("0.0.0.0"));
            step(t("console.confirmTitle"), t("console.confirmSave"), NAME);
            // Cancel has the focus: Tab to OK.
            key(KeyType.Tab, KeyType.Enter);
            check("  saved, and when the panel uses it", shows(org.daemoxcp.mail.system.ServiceStart.on()
                    ? t("console.guide.saved", "service", "daemoxcp_mail") : t("console.guide.savedOff")));
            key(KeyType.Enter);
            menu.join(10_000);
            check("  the menu again", !menu.isAlive() && broken == null);
            check("  the name saved in small letters (" + saved("panel_host") + ")", saved("panel_host").equals(NAME));
            check("  the certificate and its key", saved("panel_ssl_cert").strip().equals(right.certificate().strip())
                    && db.panelTlsKey().strip().equals(right.key().strip()));
            check("  the port and the prefix as they were", saved("panel_port").equals("2096") && saved("panel_sessions_prefix").equals("dxcp-"));

            OUT.println("\n== " + l + ": leaving halfway, and going back ==");
            open();
            until(t("console.guide.stepByStep"));
            key(KeyType.Enter);
            check("the name of before proposed", shows(t("console.guide.name.title")) && until(NAME).contains(NAME));
            key(KeyType.Enter, KeyType.Enter);
            until(t("console.guide.cert.title"));
            key(KeyType.Tab, KeyType.Tab, KeyType.Enter);
            check("Back: the name's question again", shows(t("console.guide.name.title")));
            key(KeyType.Enter, KeyType.Enter);
            until(t("console.guide.cert.title"));
            key(KeyType.Tab, KeyType.Enter);
            check("the key saved is said to be there, and is not on the screen", until(t("console.guide.key.given")).contains(t("console.guide.key.given"))
                    && !screen().contains(right.key().split("\n")[1].substring(0, 20)));
            key(KeyType.Tab, KeyType.Enter);
            check("  left as it is, it is the key's: on to the next",
                    until(t("console.confirmTitle")).contains(t("console.confirmTitle")));
            key(KeyType.Escape);
            until(t("console.guide.key.given"));
            key(KeyType.Escape);
            menu.join(10_000);
            check("Esc: out, nothing changed", !menu.isAlive() && saved("panel_host").equals(NAME));
        }

        webmail();
        mail();

        OUT.println("\n== The whole form: the chain alone changed ==");
        lang = "en";
        I18n.setCurrent("en");
        open();
        until(t("console.guide.allTogether"));
        key(KeyType.ArrowDown, KeyType.Enter);
        until(t("console.allowedChars"));
        // Each field has its Clear button beside it; the chain is the fifth
        for (int i = 0; i < 8; i++) key(KeyType.Tab);
        type(right.certificate());
        key(KeyType.Tab, KeyType.Tab, KeyType.Enter);
        until(t("console.confirmSave"));
        key(KeyType.Tab, KeyType.Enter);
        until(t("console.savedText"));
        check("saved", saved("panel_ssl_chain").strip().equals(right.certificate().strip()));
        // The activity log is in the mail server's database, which is not here: what its line is made from
        String before = ModifyData.tls(right.certificate(), right.key(), "");
        check("the key alone or the chain alone: the certificate's line is written", org.daemoxcp.mail.security.ServerActions.changes("certificate!", before,
                ModifyData.tls(right.certificate(), right.key(), right.certificate())).equals("certificate changed")
                && org.daemoxcp.mail.security.ServerActions.changes("certificate!", before, ModifyData.tls(right.certificate(), other.key(), "")).equals("certificate changed"));
        check("  the same three with other line ends: no line", org.daemoxcp.mail.security.ServerActions.changes("certificate!", before,
                ModifyData.tls(right.certificate() + "\n", right.key().strip(), null)).isEmpty());
        check("  what is saved is compared, all three of it", Files.readString(Path.of("src/main/java/org/daemoxcp/mail/gui/ModifyData.java"))
                .contains("\"certificate!\", oldTls, tls(resolvedCert, resolvedKey, resolvedChain)"));
        key(KeyType.Enter);
        menu.join(3000);
        menu.interrupt();

        OUT.println("\n== The whole form, in the same terminal ==");
        for (String readme : new String[]{"README.md", "README.it.md"}) {
            String s = Files.readString(Path.of("src").toRealPath().getParent().resolve(readme));
            check(readme + " asks for that terminal and no larger one", s.contains(COLUMNS + " × " + ROWS) && !s.contains("110 ×"));
        }
        for (String l : new String[]{"en", "it"}) {
            lang = l;
            I18n.setCurrent(l);
            form("panel", gui -> new ModifyData(db).open(gui), "console.allowedChars", List.of("console.cfg.port", "console.cfg.host",
                    "console.cfg.cert", "console.cfg.key", "console.cfg.chain"), List.of(t("console.cfg.portHint"), t("console.cfg.hostHint"),
                    t("console.cfg.pemHint")));
            form("webmail", gui -> new RoundcubeConfig(db).open(gui), "console.examples", List.of("console.rc.domain", "console.hint.port",
                    "console.rc.certPath", "console.rc.keyPath", "console.rc.chainPath"), List.of(t("console.rc.portExamples"),
                    t("console.rc.sslPathsHint"), t("console.rc.sslEmptyHint")));
        }

        if (broken != null) broken.printStackTrace(OUT);
        OUT.println(failed == 0 && broken == null ? "\n  ALL OK" : "\n  " + failed + " FAILED");
        System.exit(failed == 0 && broken == null ? 0 : 1);
    }
}
