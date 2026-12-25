package org.daemoxcp.mail;

import com.googlecode.lanterna.gui2.*;

/**
 * What the server's terminal does without the web: the first administrator, the one-time access code (from the
 * command line and from the menu), the folders emptied in an emergency, the address family, the panel's port, the
 * server's addresses.
 *
 * <p>Split out of {@link Main} (CLASS-SPLIT.md, stage 4a).
 */
public final class ConsoleCommands {

    private ConsoleCommands() {}

    public static String showTextInputDialog(MultiWindowTextGUI gui, String title, String description) {
        return Main.showTextInputDialogWithDefault(gui, title, description, "");
    }

    /**
     * java -jar daemoxcp-mail.jar --create-admin <name> <email>: the first administrator,
     * superadmin, without a password. Only if there is no active one: the others are added
     * from the Administrators page, and whoever lost access uses --access-code. Prints a one-time
     * access code, because the server's email might not go out yet (DNS still to do).
     * Expects mailDatabase already connected; returns the process exit code.
     */
    public static int createFirstAdmin(String username, String email, java.io.PrintStream out, java.io.PrintStream err) {
        if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidUsername(username)) {
            err.println(org.daemoxcp.mail.i18n.I18n.tr("console.admin.badName"));
            return 2;
        }
        if (!org.daemoxcp.mail.security.LoginCodes.validEmail(email)) {
            err.println(org.daemoxcp.mail.i18n.I18n.tr("console.admin.badEmail"));
            return 2;
        }
        try {
            Main.mailDatabase.schema.createSchema();
            org.daemoxcp.mail.security.AuthStore.migrate();
        } catch (Exception e) {
            err.println(org.daemoxcp.mail.i18n.I18n.tr("console.admin.tablesFailed", java.util.Map.of("e", String.valueOf(e.getMessage()))));
            return 2;
        }
        if (Main.mailDatabase.hasAdminUser()) {
            err.println(org.daemoxcp.mail.i18n.I18n.tr("console.admin.exists"));
            return 2;
        }
        org.daemoxcp.mail.security.AuthStore.Created created =
                org.daemoxcp.mail.security.AuthStore.createAdmin(username, email, "superadmin");
        if (created.result() != org.daemoxcp.mail.security.AuthStore.CreateResult.CREATED) {
            err.println(switch (created.result()) {
                case NAME_TAKEN -> org.daemoxcp.mail.i18n.I18n.tr("console.admin.nameTaken");
                case EMAIL_TAKEN -> org.daemoxcp.mail.i18n.I18n.tr("console.admin.emailTaken");
                default -> org.daemoxcp.mail.i18n.I18n.tr("console.admin.notCreated");
            });
            return 2;
        }
        // The mail server name, written by the installation from the menu, in the settings too.
        String hostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : null;
        if (hostname != null && hostname.trim().contains(".") && Main.mailDatabase.getSetting("mail_hostname", "").isEmpty())
            Main.mailDatabase.setSetting("mail_hostname", hostname.trim().toLowerCase(java.util.Locale.ROOT));
        org.daemoxcp.mail.security.AuthStore.Admin admin =
                org.daemoxcp.mail.security.AuthStore.adminById(created.id()).orElseThrow();
        String code = org.daemoxcp.mail.security.LoginCodes.issueConsoleCode(admin);
        out.println(org.daemoxcp.mail.i18n.I18n.tr("console.admin.created", java.util.Map.of("name", username, "email", email)));
        out.println(org.daemoxcp.mail.i18n.I18n.tr("console.code.line", java.util.Map.of("name", username, "code", org.daemoxcp.mail.security.LoginCodes.grouped(code))));
        out.println(org.daemoxcp.mail.i18n.I18n.tr("console.code.useFirst", java.util.Map.of("link", org.daemoxcp.mail.i18n.I18n.tr("login.consoleLink"))));
        return 0;
    }

    /**
     * A command for an administrator (--access-code name) speaks the language they chose in the panel, if there is one
     * and if --lang or the terminal have not already given one: the code is for them.
     */
    static void useAdminLanguage(String username) {
        if (Main.consoleLanguageAsked || username == null || Main.mailDatabase == null) return;
        String own = Main.mailDatabase.getAdminLanguage(username);
        if (own != null) Main.useConsoleLanguage(org.daemoxcp.mail.i18n.ConsoleLanguage.choose(null, null, own, Main.consoleLanguage));
    }

    /** The outcome of a console command: the text to show and whether it succeeded. */
    record ConsoleResult(boolean ok, String text) {}

    /**
     * A one-time access code for an active administrator (the one with the given name, or the only one).
     * Expects mailDatabase already connected.
     */
    static ConsoleResult accessCode(String username) {
        try {
            // The schema first, like --create-admin (finding 248): on a freshly installed server the access
            // tables are not there yet.
            Main.mailDatabase.schema.createSchema();
            org.daemoxcp.mail.security.AuthStore.migrate();
        } catch (Exception e) {
            return new ConsoleResult(false, org.daemoxcp.mail.i18n.I18n.tr("console.code.tablesFailed", java.util.Map.of("e", String.valueOf(e.getMessage()))));
        }
        java.util.List<org.daemoxcp.mail.security.AuthStore.Admin> admins = org.daemoxcp.mail.security.AuthStore.admins().stream()
                .filter(org.daemoxcp.mail.security.AuthStore.Admin::active).toList();
        java.util.Optional<org.daemoxcp.mail.security.AuthStore.Admin> admin = username != null
                ? org.daemoxcp.mail.security.AuthStore.adminByUsername(username)
                : admins.size() == 1 ? java.util.Optional.of(admins.get(0)) : java.util.Optional.empty();
        if (admin.isEmpty()) {
            return new ConsoleResult(false, username != null ? org.daemoxcp.mail.i18n.I18n.tr("console.code.noSuchAdmin", java.util.Map.of("name", username))
                    : admins.isEmpty() ? org.daemoxcp.mail.i18n.I18n.tr("console.code.noAdmin", java.util.Map.of("cmd", "--create-admin <name> <email>"))
                    : org.daemoxcp.mail.i18n.I18n.tr("console.code.whichAdmin", java.util.Map.of("cmd", "--access-code <name>", "names", String.join(", ", admins.stream().map(org.daemoxcp.mail.security.AuthStore.Admin::username).toList()))));
        }
        String code = org.daemoxcp.mail.security.LoginCodes.issueConsoleCode(admin.get());
        return new ConsoleResult(true, org.daemoxcp.mail.i18n.I18n.tr("console.code.line", java.util.Map.of("name", admin.get().username(), "code", org.daemoxcp.mail.security.LoginCodes.grouped(code))) + "\n"
                + org.daemoxcp.mail.i18n.I18n.tr("console.code.use", java.util.Map.of("link", org.daemoxcp.mail.i18n.I18n.tr("login.consoleLink"))));
    }

    /**
     * From the terminal menu: the emergency access code, for when passkeys and email are not
     * enough. If there is no administrator yet, the first one is created here.
     */
    static void emergencyAccess(MultiWindowTextGUI gui) {
        String title = org.daemoxcp.mail.i18n.I18n.tr("console.menu.code");
        String notConnected = Main.connectFromConfig();
        if (notConnected != null) {
            message(gui, title, notConnected);
            return;
        }
        try {
            Main.mailDatabase.schema.createSchema();   // finding 248, like --create-admin
            org.daemoxcp.mail.security.AuthStore.migrate();
        } catch (Exception e) {
            message(gui, title, org.daemoxcp.mail.i18n.I18n.tr("console.code.tablesFailed", java.util.Map.of("e", String.valueOf(e.getMessage()))));
            return;
        }
        java.util.List<String> names = org.daemoxcp.mail.security.AuthStore.admins().stream()
                .filter(org.daemoxcp.mail.security.AuthStore.Admin::active)
                .map(org.daemoxcp.mail.security.AuthStore.Admin::username).toList();
        if (names.isEmpty()) {
            String name = showTextInputDialog(gui, org.daemoxcp.mail.i18n.I18n.tr("console.admin.firstTitle"),
                    org.daemoxcp.mail.i18n.I18n.tr("console.admin.askName"));
            if (name == null || name.isBlank()) return;
            String email = showTextInputDialog(gui, org.daemoxcp.mail.i18n.I18n.tr("console.admin.firstTitle"), org.daemoxcp.mail.i18n.I18n.tr("console.admin.askEmail"));
            if (email == null || email.isBlank()) return;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            java.io.ByteArrayOutputStream err = new java.io.ByteArrayOutputStream();
            int rc = createFirstAdmin(name.trim(), email.trim(), new java.io.PrintStream(out, true, java.nio.charset.StandardCharsets.UTF_8),
                    new java.io.PrintStream(err, true, java.nio.charset.StandardCharsets.UTF_8));
            message(gui, org.daemoxcp.mail.i18n.I18n.tr("console.admin.firstTitle"), (rc == 0 ? out : err).toString(java.nio.charset.StandardCharsets.UTF_8).trim());
            return;
        }
        String chosen = names.size() == 1 ? names.get(0)
                : new com.googlecode.lanterna.gui2.dialogs.ListSelectDialogBuilder<String>()
                        .setTitle(title).setDescription(org.daemoxcp.mail.i18n.I18n.tr("console.code.whichTitle"))
                        .addListItems(names.toArray(new String[0])).build().showDialog(gui);
        if (chosen == null) return;
        message(gui, title, accessCode(chosen).text());
    }

    private static void message(MultiWindowTextGUI gui, String title, String text) {
        new org.daemoxcp.mail.gui.Welcome(title, text).show(gui);
    }

    /** The check's lines fit in any terminal. */
    static final int CHECK_WIDTH = 78;

    /**
     * The program opened from the wrong folder, or the menu by a user who is not root: said, with what to write. 0 when it
     * may start, otherwise the exit. Before anything is written, so the language is the terminal's or --lang's.
     */
    static int openedWrong(String[] args) {
        org.daemoxcp.mail.system.PanelFolder.Refusal r = org.daemoxcp.mail.system.PanelFolder.refusal(
                java.util.List.of(org.daemoxcp.mail.i18n.ConsoleLanguage.withoutFlag(args)));
        if (r == null) return 0;
        java.util.List<String> languages = org.daemoxcp.mail.i18n.I18n.LANGUAGES;
        org.daemoxcp.mail.i18n.I18n.setCurrent(org.daemoxcp.mail.i18n.ConsoleLanguage.choose(
                org.daemoxcp.mail.i18n.ConsoleLanguage.fromFlag(args, languages, v -> { }),
                org.daemoxcp.mail.i18n.ConsoleLanguage.fromTerminal(System.getenv(), languages), null, null));
        System.err.println(org.daemoxcp.mail.i18n.I18n.tr(r.key(), r.values()));
        return r.exit();
    }

    /**
     * java -jar daemoxcp-mail.jar --check: the installation looked at from beginning to end, from the server's terminal,
     * where it is needed when the panel does not open (InstallCheck). As root, from the panel's folder, with the service
     * running or not; it changes nothing. 0 when nothing is wrong, 1 when something is.
     */
    static int check() {
        if (!"root".equals(System.getProperty("user.name"))) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.check.asRoot"));
            return 77;
        }
        Main.connectIfInstalled();
        return org.daemoxcp.mail.system.InstallCheck.console(System.out, CHECK_WIDTH);
    }

    /** Whoever installs has read that the panel does not update a base system made of packages, and goes on. */
    private static boolean packagedBaseAccepted;

    /** Cancel is the button already selected: Enter does not go on. */
    private static boolean goOnAllTheSame(MultiWindowTextGUI gui, String text) {
        return new org.daemoxcp.mail.gui.Welcome(org.daemoxcp.mail.i18n.I18n.tr("console.install.beforeTitle"), text, com.googlecode.lanterna.gui2.dialogs.MessageDialogButton.Cancel,
                com.googlecode.lanterna.gui2.dialogs.MessageDialogButton.OK).show(gui) == com.googlecode.lanterna.gui2.dialogs.MessageDialogButton.OK;
    }

    /**
     * Before an installation from the menu touches anything: what would stop it halfway (no network, no space), said with
     * what to do. False when it must not start.
     */
    static boolean mayInstall(MultiWindowTextGUI gui) {
        com.googlecode.lanterna.gui2.BasicWindow w = new com.googlecode.lanterna.gui2.BasicWindow(org.daemoxcp.mail.i18n.I18n.tr("console.menu.installTitle"));
        w.setComponent(new com.googlecode.lanterna.gui2.Label(org.daemoxcp.mail.i18n.I18n.tr("console.stop.looking")));
        w.setHints(java.util.List.of(com.googlecode.lanterna.gui2.Window.Hint.CENTERED));
        gui.addWindow(w);
        java.util.List<String> stops;
        String packagedBase;
        try {
            gui.updateScreen();
            stops = org.daemoxcp.mail.system.InstallCheck.beforeInstalling();
            packagedBase = stops.isEmpty() && !packagedBaseAccepted ? org.daemoxcp.mail.system.InstallCheck.packagedBaseWarning() : null;
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        } finally {
            w.close();
        }
        if (stops.isEmpty()) {
            if (packagedBase == null) return true;
            // It works, but not FreeBSD's updates: now, with nothing on the server, it is easy to change. Asked once.
            packagedBaseAccepted = goOnAllTheSame(gui, packagedBase + org.daemoxcp.mail.i18n.I18n.tr("console.stop.packagedBase"));
            return packagedBaseAccepted;
        }
        message(gui, org.daemoxcp.mail.i18n.I18n.tr("console.stop.title"),
                org.daemoxcp.mail.i18n.I18n.tr("console.stop.text") + "\n\n- " + String.join("\n\n- ", stops));
        return false;
    }

    /**
     * java -jar daemoxcp-mail.jar --access-code [name]: a one-time eight-digit code
     * to get in without email or passkey (first access, lost email). Only whoever has a
     * shell on the server can generate it; it is valid for 15 minutes, once. Returns the process exit code.
     */
    static int printAccessCode(String username) {
        String notConnected = Main.connectFromConfig();
        if (notConnected != null) {
            System.err.println(notConnected);
            return 2;
        }
        useAdminLanguage(username);
        ConsoleResult r = accessCode(username);
        (r.ok() ? System.out : System.err).println(r.text());
        return r.ok() ? 0 : 2;
    }

    /**
     * --empty-folders: the emergency emptying of Junk and/or Trash, of all mailboxes (all) or of the given
     * ones, right now (EmergencyEmpty). Only as root and from a terminal: shows how many messages it removes and
     * asks to type that number. The everyday emptying is automatic, mailbox by mailbox, from the panel or from
     * the webmail.
     */
    static int emptyFolders(String[] rest) {
        String usage = org.daemoxcp.mail.i18n.I18n.tr("console.usage", java.util.Map.of("cmd",
                "java -jar daemoxcp-mail.jar --empty-folders junk|trash|both all|<mailbox>..."));
        java.util.List<String> folders = rest.length < 2 ? null : org.daemoxcp.mail.system.EmergencyEmpty.folders(rest[0]);
        if (folders == null) {
            System.err.println(usage);
            return 2;
        }
        if (!"root".equals(System.getProperty("user.name"))) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.asRoot"));
            return 2;
        }
        // Since Java 22 System.console() exists even without a terminal: isTerminal() says whether someone is on
        // the other side.
        java.io.Console terminal = System.console();
        if (terminal == null || !terminal.isTerminal()) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.terminal"));
            return 2;
        }
        java.util.logging.Logger rootLogger = java.util.logging.Logger.getLogger("");
        rootLogger.setLevel(java.util.logging.Level.WARNING);
        for (java.util.logging.Handler h : rootLogger.getHandlers()) h.setLevel(java.util.logging.Level.WARNING);
        String notConnected = Main.connectFromConfig();
        if (notConnected != null) {
            System.err.println(notConnected);
            return 2;
        }
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            java.util.List<String> mailboxes = new java.util.ArrayList<>();
            java.util.List<org.daemoxcp.mail.database.MailDatabase.Mailbox> all = Main.mailDatabase.mailboxStore.getAllMailboxes();
            java.util.Set<String> known = new java.util.HashSet<>();
            for (org.daemoxcp.mail.database.MailDatabase.Mailbox m : all) if (m.active) known.add(m.email.toLowerCase(java.util.Locale.ROOT));
            if (rest.length == 2 && rest[1].equals("all")) {
                for (org.daemoxcp.mail.database.MailDatabase.Mailbox m : all) if (m.active) mailboxes.add(m.email.toLowerCase(java.util.Locale.ROOT));
            } else {
                for (int k = 1; k < rest.length; k++) {
                    String mb = rest[k].trim().toLowerCase(java.util.Locale.ROOT);
                    if (!known.contains(mb)) {
                        System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.unknown", java.util.Map.of("mailbox", mb)));
                        return 2;
                    }
                    if (!mailboxes.contains(mb)) mailboxes.add(mb);
                }
            }
            java.util.Map<String, java.util.Map<String, Integer>> plan = org.daemoxcp.mail.system.EmergencyEmpty.plan(mailboxes, folders,
                    org.daemoxcp.mail.system.EmergencyEmpty::countWithDovecot);
            int total = org.daemoxcp.mail.system.EmergencyEmpty.total(plan);
            if (total == 0) {
                System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.nothing"));
                return 0;
            }
            for (java.util.Map.Entry<String, java.util.Map<String, Integer>> e : plan.entrySet())
                for (java.util.Map.Entry<String, Integer> f : e.getValue().entrySet())
                    System.out.println("  " + e.getKey() + "  " + f.getKey() + ": " + f.getValue());
            String answer = terminal.readLine("%s", org.daemoxcp.mail.i18n.I18n.tr("console.empty.confirm",
                    java.util.Map.of("n", String.valueOf(total), "mailboxes", String.valueOf(plan.size()))) + " ");
            if (answer == null || !answer.trim().equals(String.valueOf(total))) {
                System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.cancelled"));
                return 1;
            }
            org.daemoxcp.mail.system.EmergencyEmpty.Result r = org.daemoxcp.mail.system.EmergencyEmpty.run(plan,
                    org.daemoxcp.mail.system.EmergencyEmpty::expungeWithDovecot);
            Main.mailDatabase.logAuditEvent("EMERGENCY_EMPTY", "127.0.0.1", String.join("+", folders) + " of " + plan.size()
                    + " mailbox(es), " + total + " message(s), " + r.emptied() + " folder(s) emptied"
                    + (r.failed().isEmpty() ? "" : ", failed: " + String.join(", ", r.failed())) + " (console)", "console");
            System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.done", java.util.Map.of("folders", String.valueOf(r.emptied()))));
            for (String f : r.failed()) System.out.println("  " + org.daemoxcp.mail.i18n.I18n.tr("console.empty.failed", java.util.Map.of("what", f)));
            return r.failed().isEmpty() ? 0 : 1;
        } catch (java.sql.SQLException e) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.empty.noMailboxes"));
            return 1;
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }

    /**
     * --ip-family: IPv4, IPv6, both, or mail over IPv6 outbound only (ipv6out), from the console, like the Settings
     * tab but without warnings to confirm: it is the road for whoever chose a single family and from there can no
     * longer reach the panel. The same checks (address and route in the family that remains) and the same return
     * to how it was if a service does not hold.
     * As root: writes pf for the new choice, brings Postfix, Dovecot and nginx to their universal form if they
     * are not there yet (IpFamily.align), then reloads the panel's firewall. Unlike the page, the IPv6 reverse
     * DNS is not required: it is the way out, and it must always work.
     */
    static int setIpFamily(String value) {
        org.daemoxcp.mail.system.IpFamily.Family f = org.daemoxcp.mail.system.IpFamily.Family.of(value);
        if (f == null) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.usage", java.util.Map.of("cmd", "java -jar daemoxcp-mail.jar --ip-family both|ipv4|ipv6|ipv6out")));
            return 2;
        }
        if (!"root".equals(System.getProperty("user.name"))) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.ipf.asRoot"));
            return 2;
        }
        // In the console the INFO lines of the services touched are noise: warnings and errors remain, and the
        // outcome below.
        java.util.logging.Logger rootLogger = java.util.logging.Logger.getLogger("");
        rootLogger.setLevel(java.util.logging.Level.WARNING);
        for (java.util.logging.Handler h : rootLogger.getHandlers()) h.setLevel(java.util.logging.Level.WARNING);
        String notConnected = Main.connectFromConfig();
        if (notConnected != null) {
            System.err.println(notConnected);
            return 2;
        }
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            org.daemoxcp.mail.system.IpFamily.Outcome o = org.daemoxcp.mail.system.IpFamily.choose(f, true, null);
            if (!o.done()) {
                System.err.println(o.error());
                return 1;
            }
            Main.mailDatabase.logAuditEvent("IP_FAMILY_CHANGED", "127.0.0.1", f.key + " (console)", "console");
            // The panel's firewall (lists, countries) follows the choice: its first rule refuses the closed family.
            org.daemoxcp.mail.security.PfFirewallManager.ApplyResult fw = org.daemoxcp.mail.security.PfFirewallManager.reapplySaved();
            if (fw != null && !fw.success) System.out.println("  " + org.daemoxcp.mail.i18n.I18n.tr("console.ipf.fwNotReloaded", java.util.Map.of("e", String.valueOf(fw.message))));
            System.out.println(switch (f) {
                case BOTH -> org.daemoxcp.mail.i18n.I18n.tr("console.ipf.doneBoth");
                case IPV4 -> org.daemoxcp.mail.i18n.I18n.tr("console.ipf.doneV4");
                case IPV6 -> org.daemoxcp.mail.i18n.I18n.tr("console.ipf.doneV6");
                case IPV6_OUT -> org.daemoxcp.mail.i18n.I18n.tr("console.ipf.doneOut6");
            });
            for (String w : o.warnings()) System.out.println("  " + w);
            return 0;
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }

    /**
     * The panel's port only from Cloudflare, off or on again from the server's terminal (26/11/2026, as in DaemoxCP
     * Web): to get into the panel when Cloudflare is in the way (a name that changed, a proxy that is down), set things
     * right from the panel, then turn it on again. As root, from the panel's folder, with the service running or not:
     * pf is written again at once. With MySQL down only the choice is saved, and the panel writes pf when it starts.
     *   java -jar daemoxcp-mail.jar --panel-port everyone|cloudflare
     * Exit: 0 done, 64 usage, 77 not root, 2 not saved, 3 saved but pf does not have it.
     */
    static int setPanelPort(String value) {
        boolean everyone = org.daemoxcp.mail.security.PfPolicy.EVERYONE.equals(value);
        if (!everyone && !org.daemoxcp.mail.security.PfPolicy.CLOUDFLARE.equals(value)) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.panelPort.usage"));
            return 64;
        }
        if (!"root".equals(System.getProperty("user.name"))) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.panelPort.root"));
            return 77;
        }
        java.util.logging.Logger rootLogger = java.util.logging.Logger.getLogger("");
        rootLogger.setLevel(java.util.logging.Level.WARNING);
        for (java.util.logging.Handler h : rootLogger.getHandlers()) h.setLevel(java.util.logging.Level.WARNING);
        String notConnected = Main.connectFromConfig();
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            if (notConnected != null) {
                String error = org.daemoxcp.mail.security.PfPolicy.saveFrom(value);
                if (error != null) {
                    System.err.println(error);
                    return 2;
                }
                System.err.println(notConnected);
                System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.panelPort.savedOnly"));
                return 3;
            }
            org.json.JSONObject r = org.daemoxcp.mail.security.PfPolicy.setPanelFrom(value);
            if (!r.optBoolean("success")) {
                System.err.println(r.optString("error"));
                return 2;
            }
            Main.mailDatabase.logAuditEvent("PANEL_PORT_FROM", "127.0.0.1", value + " (console)", "console");
            java.util.Map<String, String> v = java.util.Map.of("port", String.valueOf(r.optInt("port")), "name", r.optString("name"));
            String key = everyone ? (r.optBoolean("cloudflareOnly") ? "console.panelPort.notWritten" : "console.panelPort.everyone")
                    : r.optBoolean("cloudflareOnly") ? "console.panelPort.cloudflare"
                    : !r.optBoolean("resolved", true) ? "console.panelPort.unresolved"
                : !r.optBoolean("viaCloudflare") ? "console.panelPort.notViaCloudflare" : "console.panelPort.notWritten";
            System.out.println(org.daemoxcp.mail.i18n.I18n.tr(key, v));
            return key.endsWith("notWritten") ? 3 : 0;
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }

    /**
     * --addresses: the server's addresses from the console, the way out for whoever can no longer reach the
     * panel after a step of the guide (ServerAddresses). show displays them; ipv6-off removes the IPv6 added by
     * the panel and puts back the previous rc.conf lines; ipv4-dhcp takes IPv4 back with DHCP. The same checks
     * and the same return to how it was as the page. As root: ifconfig, route and rc.conf. SSH is not touched.
     */
    static int addresses(String value) {
        if (value == null || !java.util.List.of("show", "ipv6-off", "ipv4-dhcp").contains(value)) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.usage", java.util.Map.of("cmd", "java -jar daemoxcp-mail.jar --addresses show|ipv6-off|ipv4-dhcp")));
            return 2;
        }
        if (!"root".equals(System.getProperty("user.name"))) {
            System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.addr.asRoot"));
            return 2;
        }
        java.util.logging.Logger rootLogger = java.util.logging.Logger.getLogger("");
        rootLogger.setLevel(java.util.logging.Level.WARNING);
        for (java.util.logging.Handler h : rootLogger.getHandlers()) h.setLevel(java.util.logging.Level.WARNING);
        String notConnected = Main.connectFromConfig();
        if (notConnected != null) {
            System.err.println(notConnected);
            return 2;
        }
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            if ("show".equals(value)) {
                org.daemoxcp.mail.system.ServerAddresses.State s = org.daemoxcp.mail.system.ServerAddresses.read();
                System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.addr.iface", java.util.Map.of("name", s.iface() == null ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.noIface") : s.iface())));
                System.out.println("IPv4: " + (s.v4().addresses().isEmpty() ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.noV4") : String.join(", ", s.v4().addresses()))
                        + (s.v4().route() ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.route", java.util.Map.of("gw", String.valueOf(s.v4().gateway()))) : org.daemoxcp.mail.i18n.I18n.tr("console.addr.noRoute"))
                        + (s.v4().present() ? (org.daemoxcp.mail.system.ServerAddresses.goesOut("ipv4") ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.out") : org.daemoxcp.mail.i18n.I18n.tr("console.addr.noOut")) : ""));
                System.out.println("IPv6: " + (s.v6().addresses().isEmpty() ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.noV6") : String.join(", ", s.v6().addresses()))
                        + (s.v6().route() ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.route", java.util.Map.of("gw", String.valueOf(s.v6().gateway()))) : org.daemoxcp.mail.i18n.I18n.tr("console.addr.noRoute"))
                        + (!s.v6().addresses().isEmpty() && s.v6().route() ? (org.daemoxcp.mail.system.ServerAddresses.goesOut("ipv6") ? org.daemoxcp.mail.i18n.I18n.tr("console.addr.out") : org.daemoxcp.mail.i18n.I18n.tr("console.addr.noOut")) : ""));
                System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.addr.mail", java.util.Map.of("family", org.daemoxcp.mail.system.IpFamily.effective().key)));
                return 0;
            }
            org.daemoxcp.mail.system.ServerAddresses.Result r = "ipv6-off".equals(value)
                    ? org.daemoxcp.mail.system.ServerAddresses.removeIpv6()
                    : org.daemoxcp.mail.system.ServerAddresses.addIpv4();
            String event = "ipv6-off".equals(value) ? "SERVER_ADDRESSES_REMOVE_IPV6" : "SERVER_ADDRESSES_ADD_IPV4";
            Main.mailDatabase.logAuditEvent(r.ok() ? event : event + "_FAILED", "127.0.0.1", r.journal() + " (console)", "console");
            (r.ok() ? System.out : System.err).println(org.daemoxcp.mail.i18n.I18n.tr(r.message()));
            if (!r.journal().isEmpty()) System.out.println(org.daemoxcp.mail.i18n.I18n.tr("console.addr.log", java.util.Map.of("path", "/var/db/daemoxcp-mail/jobs/" + r.journal())));
            return r.ok() ? 0 : 1;
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }
}
