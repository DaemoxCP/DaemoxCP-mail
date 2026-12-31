package org.daemoxcp.mail;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.DefaultWindowManager;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;
import com.googlecode.lanterna.screen.TerminalScreen;
import com.googlecode.lanterna.terminal.virtual.DefaultVirtualTerminal;
import org.daemoxcp.mail.gui.MenuAnswers;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.security.EmergencyCode;
import org.daemoxcp.mail.security.LoginCodes;
import org.daemoxcp.mail.security.PfPolicy;
import org.daemoxcp.mail.security.TestHooks;
import org.daemoxcp.mail.system.MenuChoices;
import org.daemoxcp.mail.system.MenuFiles;
import org.daemoxcp.mail.system.ReinstallReturn;
import org.daemoxcp.mail.system.SetupState;
import org.daemoxcp.mail.system.SetupState.State;
import org.daemoxcp.mail.sqli.dataBaseManager;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The terminal menu in the smallest terminal the README asks for, 80 columns by 24 rows, key by key, in both languages: the
 * language asked the first time and changed with L; the first page whole, its steps in order with their states, the next
 * one already selected; every page that opens from it with its texts whole and its button on the screen; an installation at
 * work, one that failed; the maintenance, where Enter alone is a no. With the test MySQL also the administrators: the first
 * one given before there is a MySQL, made at the end of the installation, and the emergency code, with its line in the
 * activity log and its email. The panel's data, the installation's and the menu's files are the test's own.
 *
 * Run it from a folder with an empty "database/" in it; the second part with the test MySQL of README.md, whose panel
 * tables it empties:
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.TerminalMenuTest [show]     (show: every page printed)
 */
public class TerminalMenuTest {

    static final int COLUMNS = 80, ROWS = 24;
    static int failed = 0;
    static boolean show;
    static DefaultVirtualTerminal terminal;
    static volatile Throwable broken;
    static Thread menu;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) { failed++; if (terminal != null) System.out.println(screen()); }
    }

    static String screen() {
        StringBuilder b = new StringBuilder();
        for (int r = 0; r < ROWS; r++) {
            for (int c = 0; c < COLUMNS; c++) b.append(terminal.getCharacter(c, r).getCharacterString());
            b.append('\n');
        }
        return b.toString();
    }

    /** The words in one line, without the frames: a text is found however it is wrapped. */
    static String words(String s) { return s.replaceAll("[\\u2500-\\u257F]", " ").replaceAll("\\s+", " ").trim(); }

    static String t(String lang, String key) { return words(I18n.t(lang, key)); }
    static String t(String lang, String key, Map<String, ?> values) { return words(I18n.t(lang, key, values)); }

    /** Waits until the page has all of these; false after ten seconds. */
    static boolean page(String... texts) throws Exception {
        String missing = "";
        for (int i = 0; i < 200 && broken == null; i++) {
            String w = words(screen());
            missing = "";
            for (String x : texts) if (!w.contains(x)) { missing = x; break; }
            if (missing.isEmpty()) {
                // The whole of it drawn before the next key.
                Thread.sleep(60);
                if (show) System.out.println(screen());
                return true;
            }
            Thread.sleep(50);
        }
        System.out.println("         not on the page: " + missing);
        return false;
    }

    static void key(KeyType... keys) { for (KeyType k : keys) terminal.addInput(new KeyStroke(k)); }
    static void key(char c) { terminal.addInput(new KeyStroke(c, false, false)); }

    static void open(String lang, boolean firstTime) throws Exception {
        terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        TerminalScreen screen = new TerminalScreen(terminal);
        screen.startScreen();
        // As at the server's terminal: the language is the program's, no thread has its own.
        I18n.clearCurrent();
        Main.useConsoleLanguage(lang);
        menu = new Thread(() -> {
            try {
                new TerminalMenu(new MultiWindowTextGUI(screen, new DefaultWindowManager(), new EmptySpace())).run(firstTime);
            } catch (Throwable e) {
                broken = e;
            }
        }, "menu");
        menu.setDaemon(true);
        menu.start();
    }

    /** The way out: its button, one Tab after the list. */
    static void close(String what) throws Exception {
        key(KeyType.Tab, KeyType.Enter);
        menu.join(10_000);
        check(what + ": the button closes the menu", !menu.isAlive() && broken == null);
    }

    /** The panel's configuration: its name, the webmail's, whether a mail server is installed. */
    static void configured(String panel, String webmail, boolean mail) throws Exception {
        try (var c = TestSql.sqlite(); PreparedStatement p = c.prepareStatement("UPDATE config SET panel_host = ?, roundcube_domain = ?, postfix_installed = ?")) {
            p.setString(1, panel);
            p.setString(2, webmail);
            p.setInt(3, mail ? 1 : 0);
            p.executeUpdate();
        }
    }

    /** The field emptied, wherever the cursor is in it. */
    static void clear() {
        key(KeyType.End);
        for (int i = 0; i < 40; i++) key(KeyType.Backspace);
    }

    static void type(String text) { for (char c : text.toCharArray()) key(c); }

    static final List<String> ENTRIES = List.of("time", "names", "install", "start", "code", "check", "care", "language");
    static final String PANEL = "panel.example.net", WEBMAIL = "webmail.example.net", MAIL = "mail.example.net";

    /** The first page of now: whole, in order, and what is selected. */
    static void first(String lang, String what, TerminalMenu.Now now, String line, int selected, String... states) throws Exception {
        terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        TerminalScreen s = new TerminalScreen(terminal);
        s.startScreen();
        int[] chosen = {-9};
        Thread t = new Thread(() -> {
            I18n.setCurrent(lang);
            chosen[0] = TerminalMenu.page(new MultiWindowTextGUI(s, new DefaultWindowManager(), new EmptySpace()), now, 0).show(new MultiWindowTextGUI(s, new DefaultWindowManager(), new EmptySpace()));
        }, "page");
        t.setDaemon(true);
        t.start();
        boolean there = page(t(lang, "console.exit"), t(lang, "console.menu.language"));
        String w = words(screen());
        int at = 0;
        List<String> lost = new ArrayList<>();
        for (int i = 0; i < ENTRIES.size(); i++) {
            String e = (i == 7 ? "L" : String.valueOf(i + 1)) + ") " + t(lang, "console.menu." + ENTRIES.get(i));
            int f = w.indexOf(e, at);
            if (f < 0) lost.add(e); else at = f;
        }
        check(lang + ", " + what + ": the eight entries, whole and in order " + (lost.isEmpty() ? "" : lost), there && lost.isEmpty());
        check(lang + ", " + what + ": \"" + line + "\"", w.contains(line));
        List<String> no = new ArrayList<>();
        for (int i = 0; i < states.length; i++) {
            String e = (i + 1) + ") " + t(lang, "console.menu." + ENTRIES.get(i)) + " " + states[i];
            if (!w.contains(e)) no.add(e);
        }
        check(lang + ", " + what + ": the states " + String.join(", ", states) + (no.isEmpty() ? "" : " NOT " + no), no.isEmpty());
        key(KeyType.Enter);
        t.join(10_000);
        check(lang + ", " + what + ": Enter alone opens number " + selected, chosen[0] == selected);
    }

    static void firstPages(String lang) throws Exception {
        System.out.println("\n== " + lang + ": the first page ==");
        String done = "\u2713 " + t(lang, "console.state.done"), todo = t(lang, "console.state.todo"), on = "\u2713 " + t(lang, "console.state.on"),
                address = "https://" + PANEL + ":2096";
        first(lang, "a new server", new TerminalMenu.Now(false, "", "", "", false, false, false, false, address), t(lang, "console.menu.next", Map.of("n", 1)), 1, todo, todo, todo, todo);
        first(lang, "the administrator missing", new TerminalMenu.Now(true, PANEL, WEBMAIL, "", false, false, false, false, address),
                t(lang, "console.menu.next", Map.of("n", 2)), 2, done, todo, todo, todo);
        first(lang, "two steps done", new TerminalMenu.Now(true, PANEL, WEBMAIL, "owner", false, false, false, false, address),
                t(lang, "console.menu.next", Map.of("n", 3)), 3, done, done, todo, todo);
        first(lang, "to be turned on", new TerminalMenu.Now(true, PANEL, WEBMAIL, "owner", true, false, false, false, address),
                t(lang, "console.menu.next", Map.of("n", 4)), 4, done, done, done, todo);
        first(lang, "everything done", new TerminalMenu.Now(true, PANEL, WEBMAIL, "owner", true, true, false, false, address),
                t(lang, "console.menu.allDone", Map.of("address", address)), 6, done, done, done, on);
        first(lang, "everything done, MySQL down: no administrator is asked for", new TerminalMenu.Now(true, PANEL, WEBMAIL, TerminalMenu.UNKNOWN, true, true, false, false, address),
                t(lang, "console.menu.allDone", Map.of("address", address)), 6, done, done, done, on);
        first(lang, "an installation at work", new TerminalMenu.Now(true, PANEL, WEBMAIL, "owner", false, false, true, false, address),
                t(lang, "console.menu.working", Map.of("n", 3)), 3, done, done, t(lang, "console.state.working"), todo);
        first(lang, "an installation that stopped halfway", new TerminalMenu.Now(true, PANEL, WEBMAIL, "owner", false, false, false, true, address),
                t(lang, "console.menu.next", Map.of("n", 3)), 3, done, done, t(lang, "console.state.halfway"), todo);
    }

    /**
     * The texts, of the terminal and of the pages, that send to a number of this menu: the same number in both languages,
     * and one the menu has. Which number does what is in ENTRIES, and first() reads it on the page.
     */
    static void numbers() throws Exception {
        System.out.println("\n== The menu's numbers in the texts ==");
        java.util.regex.Pattern named = java.util.regex.Pattern.compile("(?i)(?:option|opzione)(?:s|i)? ([0-9]+)(?:(?:,| and| e| or| o) ([0-9]+))*");
        Map<String, org.json.JSONObject> all = new java.util.TreeMap<>();
        for (String l : List.of("en", "it")) all.put(l, new org.json.JSONObject(Files.readString(Path.of("src/main/resources/lang/" + l + ".json"))));
        List<String> wrong = new ArrayList<>();
        int found = 0;
        for (String k : new java.util.TreeSet<>(all.get("en").keySet())) {
            Map<String, List<String>> n = new java.util.TreeMap<>();
            for (var e : all.entrySet()) n.put(e.getKey(), named.matcher(e.getValue().optString(k)).results().flatMap(m -> java.util.regex.Pattern.compile("[0-9]+").matcher(m.group()).results())
                    .map(java.util.regex.MatchResult::group).sorted().toList());
            if (n.get("en").isEmpty() && n.get("it").isEmpty()) continue;
            found++;
            if (!n.get("en").equals(n.get("it")) || n.get("en").stream().anyMatch(x -> Integer.parseInt(x) < 1 || Integer.parseInt(x) >= ENTRIES.size())) wrong.add(k + " " + n);
        }
        check(found + " texts name an entry: the same in both languages, and one there is " + (wrong.isEmpty() ? "" : wrong), found > 10 && wrong.isEmpty());
    }

    /** The guides' table: a row for each number of this menu, named as the menu names it. */
    static void guides() throws Exception {
        System.out.println("\n== The guides' table ==");
        for (String lang : List.of("en", "it")) {
            String guide = Files.readString(Path.of(lang.equals("en") ? "README.md" : "README.it.md"));
            List<String> wrong = new ArrayList<>();
            for (int i = 0; i < ENTRIES.size() - 1; i++) {
                java.util.regex.Matcher row = java.util.regex.Pattern.compile("(?m)^\\| \\*\\*" + (i + 1) + "\\*\\* ([^|]+) \\|").matcher(guide);
                String entry = t(lang, "console.menu." + ENTRIES.get(i));
                if (!row.find() || !entry.startsWith(row.group(1))) wrong.add((i + 1) + ") " + entry);
            }
            check(lang + ": every number, with its name " + (wrong.isEmpty() ? "" : wrong), wrong.isEmpty());
        }
    }

    static void language() throws Exception {
        System.out.println("\n== The language ==");
        open("en", true);
        check("asked first, in both languages", page(t("en", "console.language.choose"), t("it", "console.language.choose"), t("en", "console.language.anytime"),
                t("it", "console.language.anytime"), "English", "Italiano"));
        // The languages in the panel's order, the one of now selected: Italian is the first.
        key(KeyType.ArrowUp, KeyType.Enter);
        check("the menu in the one chosen", page(t("it", "console.menu.steps"), t("it", "console.menu.language") + " Italiano"));
        check("  and kept", MenuChoices.get(MenuChoices.LANGUAGE).equals("it"));
        key('l');
        check("L asks again, with the one of now selected and first", page(t("it", "console.language.keys") + " / " + t("en", "console.language.keys")));
        key(KeyType.Escape);
        check("Esc: as it was", page(t("it", "console.menu.steps")));
        key('L');
        page(t("it", "console.language.choose"));
        key(KeyType.ArrowDown, KeyType.Enter);
        check("back to English", page(t("en", "console.menu.steps")) && MenuChoices.get(MenuChoices.LANGUAGE).equals("en"));
        close("then");
    }

    /** The questions: every page with its text and its buttons, and Enter alone where it must be a no. */
    static void pages(String lang) throws Exception {
        System.out.println("\n== " + lang + ": the pages ==");
        TerminalMenu.closes = () -> "";
        TerminalMenu.ipfw = () -> false;
        TerminalMenu.rules = () -> "/usr/local/etc/pf.conf";
        TerminalMenu.firewall = () -> PfPolicy.Whose.NOBODYS;
        MenuAnswers.mailName(name -> null);
        MenuChoices.set(MenuChoices.ADMIN, "");
        MenuChoices.set(MenuChoices.ADMIN_EMAIL, "");
        configured("127.0.0.1", "webmail.example.com", false);
        open(lang, false);
        String menu1 = t(lang, "console.menu.steps"), todo = t(lang, "console.state.todo");
        page(menu1);
        key('3');
        check("the installation without what it needs: that first", page(t(lang, "console.setup.needs"), t(lang, "console.start.nameFirst"), t(lang, "console.back")));
        key(KeyType.Escape);
        page(menu1);
        key('4');
        check("the panel before the mail server: that first, and why", page(t(lang, "console.start.noMail"), t(lang, "console.start.installFirst"), t(lang, "console.back")));
        key(KeyType.Escape);
        page(menu1);
        key('5');
        check("no administrator, no code: who has to be given first", page(t(lang, "console.access.noAdmin")));
        key(KeyType.Enter);
        page(menu1);

        key('2');
        check("the names: the three things, each to do", page(t(lang, "console.names.text"), "1) " + t(lang, "console.names.panel") + " " + todo, "2) " + t(lang, "console.names.webmail") + " " + todo,
                "3) " + t(lang, "console.names.administrator") + " " + todo, t(lang, "console.names.mail"), t(lang, "console.toMenu")));
        key('3');
        check("the administrator: name and email, what the email is for", page(t(lang, "console.guide.who.title"), t(lang, "console.guide.who.text"), t(lang, "console.guide.who.name"),
                t(lang, "console.guide.who.email"), t(lang, "console.guide.next"), t(lang, "console.cancel")));
        type("bad name");
        // Enter goes from a field to the next one, from the last to the button.
        key(KeyType.Enter, KeyType.Enter, KeyType.Enter);
        check("  a name that is not one: which ones are", page(t(lang, "console.admin.badName")));
        key(KeyType.Enter);
        page(t(lang, "console.guide.who.text"));
        clear();
        type("owner");
        key(KeyType.Tab);
        type("not an address");
        key(KeyType.Enter, KeyType.Enter);
        check("  an email that is not one: said", page(t(lang, "console.admin.badEmail")));
        key(KeyType.Enter);
        page(t(lang, "console.guide.who.text"));
        key(KeyType.Tab);
        clear();
        type("owner@example.net");
        key(KeyType.Enter, KeyType.Enter);
        check("  given: kept until there is a MySQL", page("3) " + t(lang, "console.names.administrator") + " \u2713 owner")
                && MenuChoices.get(MenuChoices.ADMIN).equals("owner") && MenuChoices.get(MenuChoices.ADMIN_EMAIL).equals("owner@example.net"));
        configured(PANEL, WEBMAIL, false);
        key(KeyType.Escape);
        check("the second step is done", page("2) " + t(lang, "console.menu.names") + " \u2713 " + t(lang, "console.state.done")));

        for (boolean others : new boolean[]{true, false}) {
            TerminalMenu.here = () -> "what is here";
            TerminalMenu.others = () -> others;
            key('3');
            page(t(lang, "console.guide.mail.name.title"));
            clear();
            type(MAIL);
            key(KeyType.Enter, KeyType.Enter);
            check("a mail server here already (" + (others ? "somebody else's" : "the panel's") + "): asked, with its button", page("what is here", t(lang, others ? "console.guide.goOn" : "console.reinstall")));
            if (others) {
                key(KeyType.ArrowRight, KeyType.Enter);
                check("  then what is about to be installed, as on a new server", page(t(lang, "console.setup.intro", Map.of("name", MAIL)), "[x] " + t(lang, "console.setup.what.mail"), t(lang, "console.install")));
            }
            key(KeyType.Escape);
            check("  Esc: nothing began", page(menu1) && org.daemoxcp.mail.system.SetupState.read() == null);
        }
        TerminalMenu.here = () -> "";
        for (PfPolicy.Whose whose : PfPolicy.Whose.values()) {
            TerminalMenu.firewall = () -> whose;
            key('3');
            page(t(lang, "console.guide.mail.name.title"), t(lang, "console.guide.mail.name.text"));
            clear();
            type(MAIL);
            key(KeyType.Enter, KeyType.Enter);
            check("the installation: its name, all it puts, how long it takes, the buttons", page(t(lang, "console.setup.intro", Map.of("name", MAIL)), "[x] " + t(lang, "console.setup.what.mail"),
                    "[x] " + t(lang, "console.setup.what.filters"), "[x] " + t(lang, "console.setup.what.webmail"), "[x] " + t(lang, "console.setup.what.mysql"), "[x] " + t(lang, "console.setup.what.guard"),
                    t(lang, "console.setup.time"), t(lang, "console.install"), t(lang, "console.back")));
            check("  and what it does to the firewall (" + whose + ")", page(t(lang, whose != PfPolicy.Whose.OTHERS ? "console.setup.pf" : "console.setup.pfYours", Map.of("ports", PfPolicy.portsLetIn(), "file", "/usr/local/etc/pf.conf"))));
            key(KeyType.Escape);
            check("  Esc: nothing began", page(menu1) && org.daemoxcp.mail.system.SetupState.read() == null);
        }
        for (boolean ipfw : new boolean[] { false, true }) {
            TerminalMenu.firewall = () -> ipfw ? PfPolicy.Whose.OTHERS : PfPolicy.Whose.NOBODYS;
            TerminalMenu.ipfw = () -> ipfw;
            TerminalMenu.closes = () -> "3000 (node), 51820 (kernel, udp)";
            key('3');
            page(t(lang, "console.guide.mail.name.title"), t(lang, "console.guide.mail.name.text"));
            clear();
            type(MAIL);
            key(KeyType.Enter, KeyType.Enter);
            check(ipfw ? "  with ipfw: that it stays, and what it must let in" : "  with programs of the administrator's that pf will close: which ones, and how to let one in",
                    ipfw ? page(t(lang, "console.setup.ipfw", Map.of("ports", PfPolicy.portsLetIn()))) && !screen().contains("node")
                            : page("! " + t(lang, "console.setup.closes", Map.of("list", "3000 (node), 51820 (kernel, udp)"))));
            key(KeyType.Escape);
            page(menu1);
        }
        TerminalMenu.ipfw = () -> false;
        TerminalMenu.closes = () -> "";
        TerminalMenu.here = org.daemoxcp.mail.system.InstallQuestion::text;
        TerminalMenu.others = org.daemoxcp.mail.system.InstallQuestion::othersHere;

        configured(PANEL, WEBMAIL, true);
        key('3');
        check("installed: said, with where to install again", page(t(lang, "console.setup.allHere")));
        key(KeyType.Enter);
        page(menu1);
        Map<String, Object> on = Map.of("service", "daemoxcp_mail", "ports", PfPolicy.portsLetIn(), "file", "/usr/local/etc/pf.conf");
        for (PfPolicy.Whose whose : List.of(PfPolicy.Whose.NOBODYS, PfPolicy.Whose.OTHERS)) {
            TerminalMenu.firewall = () -> whose;
            key('4');
            check("the panel is not turned on before it is said what its start changes, and why (" + whose + ")", page(t(lang, "console.start.service", on), t(lang, "console.start.keeps"),
                    t(lang, whose == PfPolicy.Whose.NOBODYS ? "console.start.keeps.pf" : "console.start.keeps.pfYours", on), t(lang, "console.start.keeps.users"), t(lang, "console.start.keeps.network"),
                    t(lang, "console.start.keeps.mail"), t(lang, "console.start.why"), t(lang, "console.start.never"), t(lang, "console.start.do"), t(lang, "console.back")));
            key(KeyType.Escape);
            page(menu1);
        }

        boolean copy = !ReinstallReturn.latest().isEmpty();
        key('7');
        check("the maintenance: its two things", page(t(lang, "console.care.text"), "1) " + t(lang, "console.care.mail"), "2) " + t(lang, "console.menu.back") + " " + t(lang, copy ? "console.care.copy" : "console.care.noCopy")));
        key('2');
        check("  the way back: " + (copy ? "what it does, asked" : "there is none, and when there is one"), copy ? page(t(lang, "console.menu.backAsk"), t(lang, "console.no"), t(lang, "console.menu.backTitle"))
                : page(t(lang, "console.care.noCopy.text")));
        key(KeyType.Enter);
        page(menu1);
        Files.createDirectories(Path.of("menu-files/vmail/example.net/anna"));
        Files.writeString(Path.of("menu-files/mysql-virtual-domains.cf"), "");
        key('7');
        page(t(lang, "console.care.text"));
        key('1');
        page(t(lang, "console.guide.mail.name.title"));
        type(MAIL);
        key(KeyType.Enter, KeyType.Enter);
        check("  installing again: what is deleted by name, the way back, the answer already chosen is no", page(t(lang, "console.menu.installAgain.one", Map.of("names", "example.net",
                "way", I18n.t(lang, "console.menu.installAgain.way"))), t(lang, "console.no"), t(lang, "console.reinstall")));
        key(KeyType.Enter);
        check("  Enter alone is a no", page(menu1) && org.daemoxcp.mail.system.SetupState.read() == null);
        Files.delete(Path.of("menu-files/vmail/example.net/anna"));
        Files.delete(Path.of("menu-files/mysql-virtual-domains.cf"));
        close(lang);
    }

    /** Why the script stopped before it touched anything, read from the lines it really writes. */
    static void stops() {
        System.out.println("\n== why the installation stopped ==");
        String script = new org.daemoxcp.mail.scripts.FullMailServerScript().getScriptContent();
        java.util.function.Function<String, String> said = words -> script.lines().filter(l -> l.contains(words) && l.strip().startsWith("echo ")).findFirst().orElse("")
                .strip().replaceAll("^echo \"|\"$|\\$\\{[A-Z]+}", "").replace("$MYSQL_DATA", "/var/db/mysql");
        java.util.function.Function<List<String>, ServerInstallation.Stop> read = lines -> {
            ServerInstallation.Stop s = new ServerInstallation.Stop();
            lines.forEach(s::read);
            return s;
        };
        String begins = said.apply(org.daemoxcp.mail.scripts.PackageInstall.DOWNLOAD), over = said.apply(org.daemoxcp.mail.scripts.PackageInstall.DOWNLOADED);
        ServerInstallation.Stop s = read.apply(List.of(begins, "pkg: https://pkg.example.net/meta.txz: Connection refused", "  Nothing was stopped"));
        check("the download: pkg's last words", !begins.isEmpty() && s.why.equals("console.setup.download") && s.last.contains("Connection refused"));
        s = read.apply(List.of(begins, "pkg: a warning", over));
        check("  once it is over, what stops is something else", !over.isEmpty() && s.why.isEmpty());
        List<String> aside = script.lines().map(String::strip).filter(l -> l.startsWith("echo ") && l.contains(org.daemoxcp.mail.scripts.MailInstallDatabase.ASIDE))
                .map(l -> l.replaceAll("^echo \"|\"$", "").replace("$MYSQL_DATA", "/var/db/mysql")).toList();
        s = read.apply(List.of(begins, over, said.apply(org.daemoxcp.mail.scripts.MailInstallDatabase.OTHERS), "  Nothing was stopped", aside.get(1)));
        check("a MySQL of somebody else's: said as that, with the command: " + s.aside,
                s.why.equals("console.setup.mysqlOthers") && s.aside.equals("service mysql-server onestop && mv /var/db/mysql /var/db/mysql.old"));
        s = read.apply(List.of(begins, over, said.apply(org.daemoxcp.mail.scripts.MailInstallDatabase.BROKEN), "[InnoDB] The data files are of a newer version", "[Server] Aborting", aside.get(0)));
        check("a MySQL that does not start: its first words, and the command: " + s.aside,
                s.why.equals("console.setup.mysqlBroken") && s.last.contains("newer version") && s.aside.equals("service mysql-server onestop; mv /var/db/mysql /var/db/mysql.old"));
        for (String lang : List.of("en", "it")) for (String k : List.of("download", "mysqlOthers", "mysqlBroken"))
            check(lang + ": " + k + " has its words and its remedy", !t(lang, "console.setup." + k).startsWith("console.") && !t(lang, "console.setup." + k + ".fix").startsWith("console."));
    }

    static void installation(String lang) throws Exception {
        System.out.println("\n== " + lang + ": an installation ==");
        org.daemoxcp.mail.system.MenuChoices.set(org.daemoxcp.mail.system.MenuChoices.ADMIN, "owner");
        configured(PANEL, WEBMAIL, false);
        SetupState.Run r = SetupState.begin(ServerInstallation.PARTS);
        AutoCloseable work = MenuFiles.atWork();
        r = MenuFiles.now(r, "base", State.DONE, "", "");
        r = MenuFiles.now(r, "packages", State.RUNNING, "", "");
        open(lang, false);
        check("the menu opens on it: what is done, what is at work since when, what is left, that it goes on by itself, its log",
                page("\u2713 " + t(lang, "console.part.base"), "\u25b8 " + t(lang, "console.part.packages"),
                        t(lang, "console.part.database"), t(lang, "console.part.postfix"), t(lang, "console.part.dovecot"), t(lang, "console.part.filters"), t(lang, "console.part.webmail"),
                        t(lang, "console.part.services"), t(lang, "console.part.panel"), t(lang, "console.part.check"), t(lang, "console.setup.goesOn"),
                        t(lang, "console.setup.log", Map.of("log", org.daemoxcp.mail.system.ReinstallJob.log()))));
        r = MenuFiles.now(r, "packages", State.DONE, "", "");
        r = MenuFiles.now(r, "database", State.RUNNING, "", "");
        check("the page follows it by itself", page("\u2713 " + t(lang, "console.part.packages"), "\u25b8 " + t(lang, "console.part.database")));
        key(KeyType.Escape);
        check("Esc: back to the menu, which says that it is at work", page(t(lang, "console.menu.working", Map.of("n", 3))));
        key('3');
        page("\u25b8 " + t(lang, "console.part.database"));
        String why = "pkg.FreeBSD.org does not answer.";
        r = MenuFiles.now(r, "database", State.FAILED, why, "Look at the network.");
        work.close();
        check("it fails: which part, what happened, what to do, that the rest stays", page("\u2717 " + t(lang, "console.part.database"), t(lang, "console.setup.what"), why,
                t(lang, "console.setup.todo"), "Look at the network.", t(lang, "console.setup.stays", Map.of("part", t(lang, "console.part.database"))),
                t(lang, "console.retry"), t(lang, "console.toMenu"), t(lang, "console.setup.choices")));
        key(KeyType.ArrowRight, KeyType.ArrowRight, KeyType.Enter);
        check("back to the choices: the mail server's name first", page(t(lang, "console.guide.mail.name.title")));
        key(KeyType.Escape);
        check("the menu: to finish", page("3) " + t(lang, "console.menu.install") + " " + t(lang, "console.state.halfway")));
        close(lang);

        // More words than the screen has lines: they scroll, and the buttons are always there.
        MenuFiles.now(r, "database", State.FAILED, why, "One.\n".repeat(20) + "The last thing to do.");
        open(lang, false);
        page(t(lang, "console.menu.steps"));
        key('3');
        check("a page longer than the screen: its first lines, and the buttons", page(t(lang, "console.setup.what"), why, t(lang, "console.retry")) && !words(screen()).contains("The last thing to do."));
        key(KeyType.End);
        check("  End: its last ones", page("The last thing to do.", t(lang, "console.retry")));
        key(KeyType.Home, KeyType.ArrowRight, KeyType.Enter);
        check("  and the buttons work from there: to the menu", page(t(lang, "console.menu.steps")));
        close(lang);

        // A word longer than a line: an address in what pkg said.
        String address = "https://pkg.example.net/FreeBSD:15:aarch64/quarterly/" + "a".repeat(100) + "z:";
        MenuFiles.now(r, "database", State.FAILED, "pkg: " + address + " Connection refused", "Then.");
        open(lang, false);
        page(t(lang, "console.menu.steps"));
        key('3');
        page(t(lang, "console.setup.what"));
        check("an address longer than a line is all there", screen().replaceAll("[^A-Za-z0-9:/.-]", "").contains(address + "Connectionrefused"));
        key(KeyType.Escape);
        page(t(lang, "console.menu.steps"));
        close(lang);

        // Cut: neither over nor at work.
        r = SetupState.begin(ServerInstallation.PARTS);
        r = MenuFiles.now(r, "base", State.RUNNING, "", "");
        open(lang, false);
        page(t(lang, "console.menu.steps"));
        key('3');
        check("one that was cut is said so", page("\u2717 " + t(lang, "console.part.base"), t(lang, "console.setup.cut"), t(lang, "console.setup.cut.fix")));
        key(KeyType.Escape);
        page(t(lang, "console.menu.steps"));
        close(lang);
        MenuFiles.in(Path.of("menu-files-" + lang));
    }

    static void emergency(String lang) throws Exception {
        System.out.println("\n== " + lang + ": the emergency code ==");
        List<String> mails = new ArrayList<>();
        LoginCodes.mailer = (to, subject, text) -> mails.add(to + "\n" + subject + "\n" + text);
        open(lang, false);
        page(t(lang, "console.menu.steps"));
        key('5');
        check("which administrator", page(t(lang, "console.access.which"), "owner", "second"));
        key(KeyType.ArrowDown, KeyType.Enter);
        check("what it is, before it is made", page(t(lang, "console.access.ask", Map.of("name", "second")), t(lang, "console.access.make")));
        int before = codes();
        key(KeyType.Enter);
        check("the code, how it is used, that it is written, that nobody could be told", page(t(lang, "console.access.for", Map.of("name", "second")), t(lang, "console.access.how"),
                t(lang, "console.access.logged"), t(lang, "console.access.noEmail", Map.of("name", "second"))));
        check("one line in the activity log", codes() == before + 1);
        key(KeyType.Enter);
        page(t(lang, "console.menu.steps"));
        key('5');
        page(t(lang, "console.access.which"));
        key(KeyType.Enter);
        page(t(lang, "console.access.make"));
        key(KeyType.Enter);
        check("the first one has an email and the panel a mail server: told", page(t(lang, "console.access.told", Map.of("name", "owner"))));
        String s = words(screen());
        java.util.regex.Matcher code = java.util.regex.Pattern.compile("\\b\\d{4} \\d{4} \\d{4}\\b").matcher(s);
        boolean found = code.find();
        check("one email, to them, without the code in it", mails.size() == 1 && mails.get(0).startsWith("owner@example.net\n") && mails.get(0).contains("owner") && found
                && !mails.get(0).replace(" ", "").contains(code.group().replace(" ", "")));
        if (show && !mails.isEmpty()) System.out.println(mails.get(0));
        key(KeyType.Enter);
        page(t(lang, "console.menu.steps"));
        close(lang);
    }

    /** How many codes the panel's activity log knows of. */
    static int codes() throws Exception {
        try (PreparedStatement p = TestSql.mysql().prepareStatement("SELECT count(*) FROM audit_log WHERE action = ?")) {
            p.setString(1, EmergencyCode.ACTION);
            try (ResultSet r = p.executeQuery()) { return r.next() ? r.getInt(1) : -1; }
        }
    }

    static void mysql(String... statements) throws Exception {
        try (Statement st = TestSql.mysql().createStatement()) { for (String s : statements) st.executeUpdate(s); }
    }

    /** The test MySQL as the panel's: its tables made, no administrator. */
    static void withMysql() throws Exception {
        Main.dbManager.update_mysql_config("127.0.0.1", System.getProperty("mysql.port"), System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""),
                System.getProperty("mysql.database", "daemoxcp_mail_test"));
        configured(PANEL, WEBMAIL, true);
        check("the test MySQL answers as the panel's", ConsoleCommands.database() == null);
        Path authLog = Files.writeString(Path.of("auth.log").toAbsolutePath(), "");
        Main.mailDatabase.setSetting("audit_log_file_path", authLog.toString());
        // As in a menu just opened, where nothing has reached MySQL yet.
        Main.mailDatabase = null;
        Main.mysqlAvailable = false;
        org.daemoxcp.mail.security.ServerActions.wrote("PANEL_SETTINGS", "port 2096 -> 2087");
        try (Statement st = TestSql.mysql().createStatement();
             ResultSet r = st.executeQuery("SELECT CONCAT_WS(' ', username, action, ip_address, details) FROM audit_log ORDER BY id DESC LIMIT 1")) {
            String line = r.next() ? r.getString(1) : "none";
            check("what the menu changes is in the activity log (" + line + ")", line.equals("root@server PANEL_SETTINGS 127.0.0.1 port 2096 -> 2087"));
        }
        String inFile = Files.readString(authLog);
        check("  and in its file, as what is done from the browser (" + inFile.trim() + ")", inFile.endsWith("[PANEL_SETTINGS] ip=127.0.0.1 user=root@server details=\"port 2096 -> 2087\"\n"));
        Main.mailDatabase.dropAllTables();
        ConsoleCommands.database();
    }

    /** The first administrator: the one given before the installation, made at its end; then given with the panel already there. */
    static void firstAdministrator() throws Exception {
        System.out.println("\n== The first administrator ==");
        MenuChoices.set(MenuChoices.ADMIN, "owner");
        MenuChoices.set(MenuChoices.ADMIN_EMAIL, "owner@example.net");
        String said = ConsoleCommands.makeChosenAdministrator();
        AuthStore.Admin a = AuthStore.adminByUsername("owner").orElse(null);
        check("the one given in step 2 is made: " + said, a != null && a.role().equals("superadmin") && "owner@example.net".equals(a.email()) && a.active());
        check("  still written: the installation is not over yet", MenuChoices.get(MenuChoices.ADMIN).equals("owner"));
        Main.mailDatabase.dropAllTables();
        ConsoleCommands.database();
        check("  cut off there and tried again from empty tables: made again", ConsoleCommands.makeChosenAdministrator().equals(said) && AuthStore.adminByUsername("owner").isPresent());
        a = AuthStore.adminByUsername("owner").orElse(null);
        ConsoleCommands.forgetChosenAdministrator();
        check("  over: not kept beside the panel any more", MenuChoices.get(MenuChoices.ADMIN).isEmpty() && MenuChoices.get(MenuChoices.ADMIN_EMAIL).isEmpty());
        check("  again: nothing to make, nothing said", ConsoleCommands.makeChosenAdministrator().isEmpty());
        MenuChoices.set(MenuChoices.ADMIN, "another");
        MenuChoices.set(MenuChoices.ADMIN_EMAIL, "another@example.net");
        check("  one more than the first: refused, and why", ConsoleCommands.makeChosenAdministrator().equals(I18n.tr("console.admin.exists")) && AuthStore.admins().size() == 1);
        MenuChoices.set(MenuChoices.ADMIN, "");
        MenuChoices.set(MenuChoices.ADMIN_EMAIL, "");
        open("en", false);
        page(t("en", "console.menu.steps"));
        key('2');
        check("the names' page knows them", page("3) " + t("en", "console.names.administrator") + " \u2713 owner", t("en", "console.finished")));
        key('3');
        check("  the others are added in the panel", page(t("en", "console.names.administratorThere", Map.of("name", "owner"))));
        key(KeyType.Enter);
        page(t("en", "console.names.text"));
        mysql("DELETE FROM panel_admin");
        key('3');
        page(t("en", "console.guide.who.text"));
        type("second");
        key(KeyType.Tab);
        type("second@example.net");
        key(KeyType.Enter, KeyType.Enter);
        check("  with a panel that has none: made at once", page(t("en", "console.admin.created", Map.of("name", "second", "email", "second@example.net")))
                && AuthStore.adminByUsername("second").isPresent());
        key(KeyType.Enter);
        page(t("en", "console.names.text"));
        key(KeyType.Escape);
        page(t("en", "console.menu.steps"));
        close("then");
    }

    /** Two administrators, one with an email; the panel has already been used, or not yet. */
    static void people(boolean used) throws Exception {
        mysql("DELETE FROM panel_admin");
        AuthStore.createAdmin("owner", "owner@example.net", "superadmin");
        AuthStore.createAdmin("second", "second@example.net", "admin");
        mysql("UPDATE panel_admin SET email_enc = NULL, email_index = NULL WHERE username = 'second'");
        if (used) mysql("UPDATE panel_admin SET last_login = '2026-01-01 10:00:00' WHERE username = 'second'");
    }

    /** On a panel where nobody has ever signed in there is nobody to warn. */
    static void neverUsed() throws Exception {
        System.out.println("\n== The code of a panel just installed ==");
        people(false);
        List<String> mails = new ArrayList<>();
        LoginCodes.mailer = (to, subject, text) -> mails.add(to);
        EmergencyCode.Given g = EmergencyCode.make(AuthStore.adminByUsername("owner").orElseThrow());
        check("no email, and said so", g.notice() == EmergencyCode.Notice.FIRST && mails.isEmpty() && ConsoleCommands.noticeText(g).contains(I18n.tr("console.access.first")));
    }

    public static void main(String[] args) throws Exception {
        show = args.length > 0;
        TestHooks.secretsIn(Path.of("config"));
        MenuFiles.in(Path.of("menu-files"));
        Main.dbManager = new dataBaseManager();
        Main.dbManager.prepareAtStartup();

        numbers();
        guides();
        language();
        for (String lang : new String[]{"en", "it"}) {
            firstPages(lang);
            MenuFiles.in(Path.of("menu-files"));
            pages(lang);
            MenuFiles.in(Path.of("menu-files-work-" + lang));
            installation(lang);
        }
        stops();
        if (System.getProperty("mysql.port") == null) System.out.println("\nNo MySQL given (-Dmysql.port=...): the administrators and the emergency code are not tried.");
        else {
            MenuFiles.in(Path.of("menu-files-people"));
            I18n.clearCurrent();
            Main.useConsoleLanguage("en");
            withMysql();
            firstAdministrator();
            neverUsed();
            people(true);
            for (String lang : new String[]{"en", "it"}) emergency(lang);
            Main.mailDatabase.dropAllTables();
        }
        if (broken != null) { broken.printStackTrace(System.out); failed++; }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
