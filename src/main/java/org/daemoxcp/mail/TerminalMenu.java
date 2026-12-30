package org.daemoxcp.mail;

import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import org.daemoxcp.mail.gui.GuidedSetup;
import org.daemoxcp.mail.gui.MailName;
import org.daemoxcp.mail.gui.MenuPages;
import org.daemoxcp.mail.gui.ModifyData;
import org.daemoxcp.mail.gui.Page;
import org.daemoxcp.mail.gui.Page.Look;
import org.daemoxcp.mail.gui.RoundcubeConfig;
import org.daemoxcp.mail.gui.TimePages;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.security.EmergencyCode;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.security.PfPolicy;
import org.daemoxcp.mail.system.InstallCheck;
import org.daemoxcp.mail.system.InstallNames;
import org.daemoxcp.mail.system.InstallQuestion;
import org.daemoxcp.mail.system.MenuChoices;
import org.daemoxcp.mail.system.OutsideCheck;
import org.daemoxcp.mail.system.PanelInfo;
import org.daemoxcp.mail.system.PanelRcScript;
import org.daemoxcp.mail.system.Product;
import org.daemoxcp.mail.system.ReinstallJob;
import org.daemoxcp.mail.system.ReinstallReturn;
import org.daemoxcp.mail.system.ServiceStart;
import org.daemoxcp.mail.system.SetupState;
import org.daemoxcp.mail.system.TimeSetup;
import org.daemoxcp.mail.util.LastLine;
import org.json.JSONObject;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The menu of the server's terminal (the owner's draft of 27/12/2026): the installation in four steps, each with its
 * state, the next one already selected; below, what is needed once in a while; the language always at hand. The
 * installation runs beside the menu (ServerInstallation), which can be closed and opened again. DaemoxCP Web has the same.
 */
final class TerminalMenu {

    private static final Logger LOGGER = Logger.getLogger(TerminalMenu.class.getName());

    static final int TIME = 1, NAMES = 2, INSTALL = 3, START = 4, CODE = 5, CHECK = 6, CARE = 7, LANGUAGE = 8;

    /** The administrator of a panel whose MySQL does not answer: whether there is one is not known. */
    static final String UNKNOWN = "?";

    /** What the menu's first page says of the server; {@code admin}: the panel's administrator, "" when there is none. */
    record Now(boolean time, String panelName, String webmailName, String admin, boolean mail, boolean on, boolean working, boolean halfway, String address) {
        boolean names() { return !panelName.isEmpty() && !webmailName.isEmpty() && !admin.isEmpty(); }
        boolean installed() { return mail && !halfway; }
        /** The first step still to do, or 0. */
        int next() { return !time ? TIME : !names() ? NAMES : !installed() ? INSTALL : !on ? START : 0; }
    }

    private final MultiWindowTextGUI gui;

    TerminalMenu(MultiWindowTextGUI gui) { this.gui = gui; }

    private static String tr(String key) { return I18n.tr(key); }
    private static String tr(String key, Map<String, ?> values) { return I18n.tr(key, values); }

    /** Until the way out is chosen. An installation that is at work is shown at once. */
    void run(boolean askLanguage) {
        if (askLanguage) language();
        TimePages.afterCut(gui);
        // An installation at work is what one came back for; one that stopped halfway is said first of all.
        Now first = look();
        if (first.working()) open(INSTALL, first);
        else if (!InstallQuestion.attention().isEmpty()) new Page(tr("console.attention")).on(gui).gap().text(InstallQuestion.attention()).gap()
                .buttons(tr("console.toMenu")).show(gui);
        int last = 0;
        while (true) {
            Now now = look();
            int chosen = page(gui, now, last).show(gui);
            if (chosen == Page.BUTTON) return;
            if (chosen == Page.NOTHING) continue;
            // Back on the entry just left when there is no step to go on with.
            last = chosen;
            try {
                // As it is now: an installation may have ended while the menu was on the screen.
                open(chosen, look());
            } catch (RuntimeException e) {
                LOGGER.log(Level.WARNING, "The menu's entry " + chosen + " stopped", e);
                MenuPages.say(gui, tr("console.errorTitle"), tr("console.genericError", Map.of("error", String.valueOf(e.getMessage()))));
            }
        }
    }

    private void open(int entry, Now now) {
        switch (entry) {
            case TIME -> time();
            case NAMES -> names(now);
            case INSTALL -> install(now);
            case START -> start(now);
            case CODE -> code();
            case CHECK -> check();
            case CARE -> care();
            default -> language();
        }
    }

    // ===================== The first page =====================

    /** From the panel's configuration, a few files and MySQL's administrators: the page is drawn often. */
    static Now look() {
        String panel = "", webmail = "", address = "";
        boolean mail = false;
        try (ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) {
                String host = text(r.getString("panel_host")), w = text(r.getString("roundcube_domain"));
                if (PemTls.dnsName(host)) panel = host;
                if (PemTls.dnsName(w) && !w.equalsIgnoreCase(InstallNames.DEFAULT_WEBMAIL)) webmail = w;
                mail = ReinstallJob.mailServerHere(r.getInt("postfix_installed") == 1);
                address = "https://" + host + ":" + r.getString("panel_port");
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "What is installed is not known", e);
        }
        boolean working = SetupState.running();
        SetupState.Run last = SetupState.read();
        SetupState.Part bad = working || last == null ? null : last.failed();
        // One that stopped before touching anything leaves the mail server that was here as it was.
        boolean halfway = !working && (bad != null && !(mail && bad.id().equals(ServerInstallation.BASE)) || ReinstallJob.serverHalfway());
        return new Now(TimeSetup.done(), panel, webmail, administrator(mail && !working), mail, ServiceStart.on(), working, halfway, address);
    }

    private static String text(String s) { return s == null ? "" : s.strip(); }

    /** The panel's first administrator: from MySQL when it is there, before that the one given in step 2. */
    private static String administrator(boolean mysql) {
        if (mysql) {
            Main.connectIfInstalled();
            return Main.mysqlAvailable ? superadmin().map(AuthStore.Admin::username).orElse("") : UNKNOWN;
        }
        return MenuChoices.get(MenuChoices.ADMIN);
    }

    private static java.util.Optional<AuthStore.Admin> superadmin() {
        return AuthStore.admins().stream().filter(a -> a.active() && a.role().equals("superadmin")).findFirst();
    }

    static Page page(MultiWindowTextGUI gui, Now now, int last) {
        Page p = new Page(tr("console.menu.title", Map.of("product", Product.NAME, "version", PanelInfo.build().label()))).on(gui);
        int next = now.next();
        if (now.working()) p.text(tr("console.menu.working", Map.of("n", INSTALL)));
        else p.text(next == 0 ? tr("console.menu.allDone", Map.of("address", now.address())) : tr("console.menu.next", Map.of("n", next)));
        p.gap().text(tr("console.menu.steps"), Look.STRONG);
        step(p, TIME, "console.menu.time", now.time(), next);
        step(p, NAMES, "console.menu.names", now.names(), next);
        if (now.working()) p.entry(INSTALL, '3', tr("console.menu.install"), tr("console.state.working"), Look.NEXT);
        else if (now.halfway()) p.entry(INSTALL, '3', tr("console.menu.install"), tr("console.state.halfway"), Look.BAD);
        else step(p, INSTALL, "console.menu.install", now.installed(), next);
        p.entry(START, '4', tr("console.menu.start"), now.on() ? Page.done(tr("console.state.on")) : tr("console.state.todo"), now.on() ? Look.DONE : next == START ? Look.NEXT : Look.PLAIN);
        p.gap().text(tr("console.menu.needed"), Look.STRONG);
        p.entry(CODE, '5', tr("console.menu.code"), "", Look.PLAIN);
        p.entry(CHECK, '6', tr("console.menu.check"), "", Look.PLAIN);
        p.entry(CARE, '7', tr("console.menu.care"), "", Look.PLAIN);
        p.entry(LANGUAGE, 'L', tr("console.menu.language"), I18n.nativeName(I18n.current()), Look.STRONG);
        p.open(now.working() ? INSTALL : next != 0 ? next : last != 0 ? last : CHECK);
        return p.buttons(tr("console.exit")).hint(tr("console.menu.hint"));
    }

    private static void step(Page p, int n, String key, boolean done, int next) {
        p.entry(n, (char) ('0' + n), tr(key), done ? Page.done(tr("console.state.done")) : tr("console.state.todo"), done ? Look.DONE : n == next ? Look.NEXT : Look.PLAIN);
    }

    private void language() {
        String chosen = MenuPages.language(gui, Product.NAME, I18n.current());
        Main.useConsoleLanguage(chosen);
        MenuChoices.set(MenuChoices.LANGUAGE, chosen);
    }

    // ===================== 1. Time zone, clock and DNS =====================

    private void time() {
        if (TimePages.open(gui, tr("console.menu.time"), !MenuChoices.get(MenuChoices.TIME).equals("done"))) MenuChoices.set(MenuChoices.TIME, "done");
    }

    // ===================== 2. The names, their certificates, the administrator =====================

    private static final int PANEL = 1, WEBMAIL = 2, ADMINISTRATOR = 3;

    /** The three things the installation needs to know, each with what it is now. */
    static Page namesPage(MultiWindowTextGUI gui, Now now, int last) {
        Page p = new Page(tr("console.menu.names")).on(gui).text(tr("console.names.text")).gap();
        named(p, PANEL, "console.names.panel", now.panelName());
        named(p, WEBMAIL, "console.names.webmail", now.webmailName());
        named(p, ADMINISTRATOR, "console.names.administrator", now.admin());
        p.open(now.panelName().isEmpty() ? PANEL : now.webmailName().isEmpty() ? WEBMAIL : now.admin().isEmpty() ? ADMINISTRATOR : last);
        return p.gap().text(tr("console.names.mail")).gap().buttons(tr(now.names() ? "console.finished" : "console.toMenu"));
    }

    private static void named(Page p, int id, String key, String now) {
        if (now.equals(UNKNOWN)) { p.entry(id, (char) ('0' + id), tr(key), tr("console.names.unknown"), Look.BAD); return; }
        // A long name does not push its entry off the line.
        String shown = now.length() > 30 ? now.substring(0, 27) + "..." : now;
        p.entry(id, (char) ('0' + id), tr(key), now.isEmpty() ? tr("console.state.todo") : Page.done(shown), now.isEmpty() ? Look.PLAIN : Look.DONE);
    }

    private void names(Now now) {
        String before = ModifyData.fingerprint();
        int last = PANEL;
        while (true) {
            Now is = look();
            int c = namesPage(gui, is, last).show(gui);
            if (c != PANEL && c != WEBMAIL && c != ADMINISTRATOR) break;
            last = c;
            if (c == PANEL) new ModifyData(Main.dbManager).open(gui);
            else if (c == WEBMAIL) new RoundcubeConfig(Main.dbManager).open(gui);
            else administrator(is);
        }
        // The running panel reads its name and its certificate at its start only.
        if (!now.on() || before.equals(ModifyData.fingerprint())) return;
        if (new Page(tr("console.menu.names")).on(gui).gap().text(tr("console.name.restart")).gap().buttons(tr("console.start.restart"), tr("console.later")).show(gui) == Page.BUTTON)
            turnedOn(true);
    }

    /** The first administrator: in MySQL when the mail server is there, otherwise kept until its installation makes them. */
    private void administrator(Now now) {
        String title = tr("console.names.administrator");
        // Also when only the last look found something wrong: the installation is done, and makes nobody any more.
        if (now.mail()) {
            String why = ConsoleCommands.database();
            if (why != null) { MenuPages.say(gui, title, why); return; }
            if (!AuthStore.admins().isEmpty()) { MenuPages.say(gui, title, tr("console.names.administratorThere", Map.of("name", now.admin()))); return; }
        }
        GuidedSetup.Who who = GuidedSetup.administrator(gui, new GuidedSetup.Who(MenuChoices.get(MenuChoices.ADMIN), MenuChoices.get(MenuChoices.ADMIN_EMAIL)));
        if (who == null) return;
        if (now.mail()) {
            String why = ConsoleCommands.makeFirstAdmin(who.username(), who.email());
            MenuPages.say(gui, title, why != null ? why : tr("console.admin.created", Map.of("name", who.username(), "email", who.email())));
            return;
        }
        MenuChoices.set(MenuChoices.ADMIN, who.username());
        MenuChoices.set(MenuChoices.ADMIN_EMAIL, who.email());
    }

    // ===================== 3. The mail server =====================

    /** What a page of the installation shows. */
    private static final MenuPages.Setup SETUP = new MenuPages.Setup() {
        @Override public String name(String part) { return tr("console.part." + part); }
        /** No part has a usual time to say: the packages depend on the connection, the rest takes seconds. */
        @Override public int minutes(String part) { return 0; }
        @Override public String lastLine(int width) { return LastLine.of(ReinstallJob.log(), width); }
        @Override public String log() { return ReinstallJob.log().toString(); }
        /** It starts again from the beginning, unless only the last look is left. */
        @Override public String stays(String part) {
            return tr(part.equals(ServerInstallation.BASE) ? "console.setup.stays.base" : part.equals(ServerInstallation.CHECK) ? "console.setup.stays.check" : "console.setup.stays",
                    Map.of("part", name(part)));
        }
        @Override public String again(List<String> left) {
            return left.equals(List.of(ServerInstallation.CHECK)) ? ServerInstallation.checkAgain() : ServerInstallation.start(MenuChoices.get(MenuChoices.MAIL_NAME));
        }
    };

    private void install(Now now) {
        String title = tr("console.setup.title");
        SetupState.Run r = SetupState.read();
        boolean stopped = now.halfway() && r != null && r.failed() != null;
        if (now.working() || stopped) {
            if (MenuPages.follow(gui, title, SETUP, true) != MenuPages.Left.CHOICES) return;
        } else if (now.installed()) {
            MenuPages.say(gui, title, tr("console.setup.allHere"));
            return;
        }
        while (choices(title) == MenuPages.Left.CHOICES) { }
    }

    /** From the names to the installation at work: what it needs, the mail server's name, what it does and what it deletes. */
    private MenuPages.Left choices(String title) {
        Now now = look();
        if (!now.names()) {
            boolean can = !now.webmailName().isEmpty();
            int c = new Page(title).on(gui).gap().text(tr("console.setup.needs")).gap().buttons(tr("console.start.nameFirst"), tr(can ? "console.setup.anyway" : "console.back")).show(gui);
            if (c == Page.BUTTON) { names(now); now = look(); }
            else if (c != Page.BUTTON + 1) return MenuPages.Left.MENU;
            if (now.webmailName().isEmpty()) return MenuPages.Left.MENU;
        }
        // The mail server's name, asked and looked up in the DNS like the panel's and the webmail's.
        String given = MenuChoices.get(MenuChoices.MAIL_NAME);
        String host = MailName.ask(gui, given.isEmpty() ? Main.dbManager.getMailHostname() : given, now.panelName(), now.webmailName());
        if (host == null) return MenuPages.Left.MENU;
        InstallNames.Result names = InstallNames.check(host, now.webmailName(), now.panelName());
        if (!names.problems().isEmpty()) {
            MenuPages.say(gui, title, String.join("\n\n", names.problems()));
            return MenuPages.Left.MENU;
        }
        if (!accepted(title, now, host, names.warnings())) return MenuPages.Left.MENU;
        String warning = MenuPages.wait(gui, title, tr("console.stop.looking"), say -> InstallCheck.packagedBaseWarning());
        if (warning != null && !MenuPages.ask(gui, title, warning, tr("console.guide.goOn"))) return MenuPages.Left.MENU;
        MenuChoices.set(MenuChoices.MAIL_NAME, host);
        // The installation makes the panel's tables again, empty: its administrator is made again at the end of it.
        if (now.mail() && Main.mysqlAvailable) superadmin().ifPresent(a -> {
            MenuChoices.set(MenuChoices.ADMIN, a.username());
            MenuChoices.set(MenuChoices.ADMIN_EMAIL, a.email());
        });
        String why = MenuPages.wait(gui, title, tr("console.setup.starting"), say -> ServerInstallation.start(host));
        if (why == null) return MenuPages.follow(gui, title, SETUP, true);
        MenuPages.say(gui, title, why);
        return MenuPages.Left.MENU;
    }

    /** What is asked where there is a mail server already, and whether somebody else made it; the tests have their own. */
    static java.util.function.Supplier<String> here = InstallQuestion::text;
    static java.util.function.BooleanSupplier others = InstallQuestion::othersHere;

    /**
     * What is about to be installed. Before it, on a server with somebody else's configuration, what of theirs is replaced or deleted;
     * instead of it, over a mail server of the panel's, what is deleted. Enter alone does not go on.
     */
    private boolean accepted(String title, Now now, String host, List<String> warnings) {
        String question = here.get();
        if (!question.isEmpty() && others.getAsBoolean()) {
            if (!MenuPages.ask(gui, title, question, tr("console.guide.goOn"))) return false;
        } else if (!question.isEmpty()) {
            // Without a firewall yet: what it would close out, here too (29/12/2026).
            String out = firewall.get() != PfPolicy.Whose.NOBODYS ? "" : closes.get();
            if (!out.isEmpty()) question += "\n\n! " + tr("console.setup.closes", Map.of("list", out));
            for (String w : warnings) question += "\n\n! " + w;
            if (!now.admin().isEmpty() && !now.admin().equals(UNKNOWN)) question += "\n\n" + tr("console.setup.adminAgain", Map.of("name", now.admin()));
            return MenuPages.ask(gui, title, question, tr("console.reinstall"));
        }
        Page p = new Page(title).on(gui).text(tr("console.setup.intro", Map.of("name", host))).gap();
        for (String part : List.of("mail", "filters", "webmail", "mysql", "guard")) p.line("  [x] " + tr("console.setup.what." + part), Look.PLAIN, "", Look.PLAIN);
        PfPolicy.Whose whose = firewall.get();
        boolean panels = whose != PfPolicy.Whose.OTHERS;
        String closed = panels ? closes.get() : "";
        p.gap().text(tr("console.setup.time")).gap().text(tr(panels ? "console.setup.pf" : ipfw.getAsBoolean() ? "console.setup.ipfw" : "console.setup.pfYours",
                Map.of("ports", PfPolicy.portsLetIn(), "file", rules.get())));
        if (!closed.isEmpty()) p.gap().text("! " + tr("console.setup.closes", Map.of("list", closed)));
        for (String w : warnings) p.gap().text("! " + w);
        return p.gap().buttons(tr("console.install"), tr("console.back")).show(gui) == Page.BUTTON;
    }

    // ===================== 4. The panel on =====================

    /** Whose the server's firewall rules are; the tests have their own answer. */
    static java.util.function.Supplier<PfPolicy.Whose> firewall = PfPolicy::whose;
    /** What pf, turned on, keeps the network from reaching; whether the server's firewall is ipfw. The tests have their own. */
    static java.util.function.Supplier<String> closes = PfPolicy::closes;
    static java.util.function.BooleanSupplier ipfw = org.daemoxcp.mail.system.InTheWay::ipfw;
    /** The file pf reads its rules from; the tests have their own. */
    static java.util.function.Supplier<String> rules = org.daemoxcp.mail.system.InTheWay::rulesFile;

    /** Before the panel is turned on: what its start changes on the server, and why. */
    private boolean goesOn(String title) {
        Map<String, Object> v = Map.of("service", PanelRcScript.NAME, "ports", PfPolicy.portsLetIn(), "file", rules.get());
        return new Page(title).on(gui).text(tr("console.start.service", v)).gap().text(tr("console.start.keeps"))
                .text("  - " + tr(firewall.get() != PfPolicy.Whose.OTHERS ? "console.start.keeps.pf" : ipfw.getAsBoolean() ? "console.start.keeps.ipfw" : "console.start.keeps.pfYours", v))
                .text("  - " + tr("console.start.keeps.users")).text("  - " + tr("console.start.keeps.network")).text("  - " + tr("console.start.keeps.mail"))
                .gap().text(tr("console.start.why")).gap().text(tr("console.start.never")).gap()
                .buttons(tr("console.start.do"), tr("console.back")).show(gui) == Page.BUTTON;
    }

    private void start(Now now) {
        String title = tr("console.start.title");
        if (!now.on()) {
            // Without its MySQL the panel has no administrators: nobody could sign in.
            if (!now.mail()) {
                if (new Page(title).on(gui).gap().text(tr("console.start.noMail")).gap().buttons(tr("console.start.installFirst"), tr("console.back")).show(gui) == Page.BUTTON) install(now);
                return;
            }
            if (!now.names() && new Page(title).on(gui).gap().text(tr("console.start.noName")).gap().buttons(tr("console.start.nameFirst"), tr("console.start.anyway")).show(gui) != Page.BUTTON + 1) {
                names(now);
                return;
            }
            if (goesOn(title)) turnedOn(false);
            return;
        }
        int c = new Page(title).on(gui).gap().line("  \u2713 " + tr("console.start.isOn"), Look.DONE, "", Look.PLAIN).gap().text(tr("console.start.address", Map.of("address", now.address())))
                .text(tr("console.start.command", Map.of("service", PanelRcScript.NAME))).gap().buttons(tr("console.back"), tr("console.start.restart"), tr("console.start.off")).show(gui);
        if (c == Page.BUTTON + 1) turnedOn(true);
        else if (c == Page.BUTTON + 2 && MenuPages.ask(gui, title, tr("console.start.offAsk"), tr("console.start.off"))) {
            String why = MenuPages.wait(gui, title, tr("console.start.stopping"), say -> ServiceStart.off());
            MenuPages.say(gui, title, why == null ? tr("console.start.isOff") : why);
        }
    }

    /** The panel started as FreeBSD's service, looked at from outside, and the code for the first sign-in. */
    private void turnedOn(boolean again) {
        String title = tr("console.start.title");
        OutsideCheck.Result[] outside = {null};
        String[] noMysql = {null};
        String why = MenuPages.wait(gui, title, tr("console.start.starting"), say -> {
            String not = ServiceStart.on(again);
            if (not != null) return not;
            say.accept(tr("console.start.outside"));
            outside[0] = ServiceStart.outside();
            noMysql[0] = ConsoleCommands.database();
            return null;
        });
        if (why != null) {
            new Page(title).on(gui).gap().line("  \u2717 " + tr("console.start.notOn"), Look.BAD, "", Look.PLAIN).gap().text(why).gap().buttons(tr("console.toMenu")).show(gui);
            return;
        }
        // The panel is on without its MySQL too, and waits for it: only the code for the first sign-in cannot be made.
        if (noMysql[0] != null) {
            new Page(title).on(gui).gap().line("  \u2713 " + tr("console.start.isOn"), Look.DONE, "", Look.PLAIN).text("  ! " + tr("console.start.noMysql"), Look.BAD).gap().text(noMysql[0]).gap()
                    .buttons(tr("console.toMenu")).show(gui);
            return;
        }
        Now now = look();
        Page p = new Page(title).on(gui).gap().line("  \u2713 " + tr("console.start.isOn"), Look.DONE, "", Look.PLAIN);
        if (ServiceStart.atBoot()) p.line("  \u2713 " + tr("console.start.atBoot"), Look.DONE, "", Look.PLAIN);
        OutsideCheck.Result r = outside[0];
        if (r != null && r.state() == OutsideCheck.State.OK) p.text("  \u2713 " + r.text(), Look.DONE);
        else if (r != null) p.text("  ! " + r.text(), Look.BAD).text("    " + r.fix());
        List<AuthStore.Admin> noPasskey = admins().stream().filter(a -> AuthStore.passkeysOf(a.id()).isEmpty()).toList();
        p.gap().text(tr("console.start.browser"), Look.STRONG).text(tr("console.start.open", Map.of("address", now.address())));
        if (noPasskey.isEmpty()) p.text(tr(now.admin().isEmpty() ? "console.start.noAdmin" : "console.start.passkey"));
        else {
            EmergencyCode.Given g = EmergencyCode.make(noPasskey.get(0));
            p.text(tr("console.start.code")).text("     " + g.code(), Look.STRONG).text(tr("console.start.register")).gap().text(tr("console.start.codeOnce"));
        }
        p.gap().buttons(tr("console.finished")).show(gui);
    }

    // ===================== When it is needed =====================

    /** Who can sign in now. */
    private static List<AuthStore.Admin> admins() { return AuthStore.admins().stream().filter(AuthStore.Admin::active).toList(); }

    private void code() {
        String title = tr("console.menu.code");
        String why = look().mail() ? ConsoleCommands.database() : tr("console.access.noAdmin");
        if (why != null) { MenuPages.say(gui, title, why); return; }
        List<AuthStore.Admin> admins = admins();
        if (admins.isEmpty()) {
            MenuPages.say(gui, title, tr("console.access.noAdmin"));
            return;
        }
        String chosen = MenuPages.choose(gui, title, tr("console.access.which"), admins.stream().map(AuthStore.Admin::username).toList());
        if (chosen == null) return;
        AuthStore.Admin a = admins.stream().filter(x -> x.username().equals(chosen)).findFirst().orElseThrow();
        if (new Page(title).on(gui).gap().text(tr("console.access.ask", Map.of("name", chosen))).gap().buttons(tr("console.access.make"), tr("console.back")).show(gui) != Page.BUTTON) return;
        EmergencyCode.Given g = MenuPages.wait(gui, title, tr("console.access.making"), say -> EmergencyCode.make(a));
        new Page(title).on(gui).gap().text(tr("console.access.for", Map.of("name", g.username()))).gap().text("  " + g.code(), Look.STRONG).gap()
                .text(tr("console.access.how")).gap().text(ConsoleCommands.noticeText(g)).gap().buttons(tr("console.finished")).show(gui);
    }

    /** The installation looked at from beginning to end: what is wrong first in the eye, each with what to do. */
    private void check() {
        String title = tr("console.menu.check");
        List<InstallCheck.Item> items = MenuPages.wait(gui, title, tr("console.check.reading"), say -> {
            Main.connectIfInstalled();
            return InstallCheck.all();
        });
        Page p = new Page(title).on(gui).text(InstallCheck.summary(items), Look.STRONG).gap();
        for (InstallCheck.Item i : items) {
            boolean ok = i.state() == OutsideCheck.State.OK, wrong = i.state() == OutsideCheck.State.WRONG;
            p.text((ok ? "\u2713 " : wrong ? "\u2717 " : "! ") + i.title() + (ok ? "" : " - " + tr(wrong ? "console.check.wrong" : "console.check.look")), ok ? Look.DONE : wrong ? Look.BAD : Look.STRONG);
            p.text("  " + i.text());
            if (!i.fix().isEmpty()) p.text("  " + i.fix());
        }
        p.buttons(tr("console.back")).hint(tr("console.check.hint")).show(gui);
    }

    private void care() {
        String title = tr("console.care.title");
        String copy = ReinstallReturn.latest();
        int c = new Page(title).on(gui).text(tr("console.care.text")).gap().entry(1, '1', tr("console.care.mail"), "", Look.PLAIN)
                .entry(2, '2', tr("console.menu.back"), tr(copy.isEmpty() ? "console.care.noCopy" : "console.care.copy"), Look.PLAIN).gap()
                .buttons(tr("console.back")).show(gui);
        if (c == 1) {
            if (look().working()) install(look());
            else while (choices(tr("console.care.mail")) == MenuPages.Left.CHOICES) { }
        }
        if (c == 2) goBack(copy);
    }

    /** To the server of before the last installation, with the mail that arrived after it (ReinstallReturn). */
    private void goBack(String copy) {
        String title = tr("console.menu.backTitle");
        if (copy.isEmpty()) { MenuPages.say(gui, title, tr("console.care.noCopy.text")); return; }
        if (!MenuPages.ask(gui, title, tr("console.menu.backAsk"), tr("console.menu.backTitle"))) return;
        StringBuilder said = new StringBuilder();
        JSONObject r = MenuPages.wait(gui, title, tr("console.care.goingBack"), say -> ReinstallReturn.goBack(copy, line -> {
            LOGGER.info("[WAY BACK] " + line);
            said.append(line).append("\n\n");
            say.accept(line);
        }));
        if (!r.optBoolean("success")) { MenuPages.say(gui, title, r.optString("error")); return; }
        if (new Page(title).on(gui).gap().text(said + r.optString("note")).gap().buttons(tr("console.care.restart"), tr("console.later")).show(gui) != Page.BUTTON) {
            MenuPages.say(gui, title, tr("server.wayBack.rebootLater"));
            return;
        }
        MenuPages.wait(gui, title, tr("server.wayBack.rebooting"), say -> org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "/sbin/shutdown", "-r", "now"));
    }
}
