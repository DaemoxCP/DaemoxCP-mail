package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.HandEdits;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.WholeFile;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashSet;
import java.util.Set;
import java.util.logging.Logger;

/**
 * Automatic Fail2ban setup for the mail panel at boot.
 *
 * Operations (ALL idempotent, fail-safe):
 *   1. Creates /var/log/daemoxcp-mail-auth.log with perms 640 root:wheel
 *   2. Writes the Fail2ban filter in /usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf
 *   3. Adds the jail [daemoxcp-mail-auth] to /usr/local/etc/fail2ban/jail.local
 *      (only if it does not exist already -- it does not overwrite customizations)
 *   4. Adds log rotation in /usr/local/etc/newsyslog.conf.d/
 *   4b. Brings the panel's Postfix filter of an older set-up up to date (port 465, every mechanism)
 *   5. Puts every jail on the polling backend (BACKEND_FILE; the jail above loses the "auto" the panel gave it
 *      until 16/12/2026, and takes polling from there)
 *   6. Reload Fail2ban
 *
 * All steps are best-effort: if one fails (permissions, fail2ban not
 * installed, etc.) a warning is logged but the panel keeps going.
 *
 * To be called ONCE at boot after the Fail2banManager has been initialized.
 */
public final class Fail2banAutoSetup {
    private static final Logger LOGGER = Logger.getLogger(Fail2banAutoSetup.class.getName());

    /** The jail for logins to the panel, with the product name (formerly mail-panel-auth: AuthJailRename). */
    public static final String AUTH_JAIL         = org.daemoxcp.mail.system.Product.SLUG + "-auth";
    public static final String LOG_FILE          = "/var/log/" + AUTH_JAIL + ".log";
    static final String FILTER_DIR        = "/usr/local/etc/fail2ban/filter.d";
    private static final String JAIL_D            = "/usr/local/etc/fail2ban/jail.d";
    public static final String FILTER_FILE       = FILTER_DIR + "/" + AUTH_JAIL + ".conf";
    static final String JAIL_LOCAL        = "/usr/local/etc/fail2ban/jail.local";
    private static final String NEWSYSLOG_DIR     = "/usr/local/etc/newsyslog.conf.d";
    public static final String NEWSYSLOG_CONF    = NEWSYSLOG_DIR + "/" + AUTH_JAIL + ".conf";
    /** fail2ban's backend for every jail, in a file of the panel's own: {@link #backendText()}. */
    public static final String BACKEND_FILE      = JAIL_D + "/" + org.daemoxcp.mail.system.Product.SLUG + "-backend.local";
    /** The first line of that file: while it is the first the panel rewrites the file, without it the file is left. */
    public static final String BACKEND_MARKER    = "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN
            + ": fail2ban's backend for every jail.";

    static final String JAIL_MARKER = "[" + AUTH_JAIL + "]";

    /** For a test that goes through a whole installation: the server's own fail2ban is left alone. */
    static boolean notHere = false;

    /** fail2ban itself, not its folder: a package taken away leaves the folder, with the files of others in it. */
    static boolean installed() { return Files.isDirectory(Paths.get(FILTER_DIR)) && Files.exists(Paths.get(Fail2banClient.PATH)); }

    /** Starts the setup. Idempotent: can be called several times without harm. */
    public static void run() {
        if (notHere) return;
        try {
            // 1. Log file
            ensureLogFile();
            // 2. Filter
            boolean filterChanged = HandEdits.tend(BanPlaces.loginFilter());
            // 3. Jail
            boolean jailChanged = HandEdits.tend(BanPlaces.loginJail());
            // 4. Log rotation: the panel's sign-in log, and fail2ban's own (nothing else rotates it on FreeBSD)
            HandEdits.tend(BanPlaces.loginLog());
            HandEdits.tend(BanPlaces.banLog());
            // 4b. Every jail on polling, the panel's own too (backendText says why)
            boolean installed = installed(); // without fail2ban nothing to set
            boolean backendChanged = installed && HandEdits.tend(BanPlaces.backend());
            boolean authJailChanged = installed && HandEdits.tend(BanPlaces.loginBackend());
            // 4b'. The Postfix filter of an older set-up: port 465 and every mechanism counted (Fail2banJailSetup)
            boolean postfixChanged = installed && Fail2banJailSetup.refreshPostfixFilter(
                    Paths.get(FILTER_DIR, Fail2banJailSetup.POSTFIX_FILTER_NAME));
            // 4b''. The webmail's jail closes the webmail's port (Fail2banJailSetup)
            boolean webmailChanged = installed && HandEdits.tend(BanPlaces.webmailPorts());
            // 4b'''. The webmail's and Rspamd's filters read the lines those programs write, and a Postfix filter that did
            //        not count the passwords is the one that does (Fail2banWebFilters, Fail2banJailSetup)
            boolean filtersChanged = installed && HandEdits.tend(BanPlaces.webmailFilter());
            boolean levelChanged = false;
            if (installed) for (HandEdits.Place p : BanPlaces.postfixLevels()) levelChanged |= HandEdits.tend(p);
            // 4c. A banned address refused by the panel and the webmail too (BannedVisitors), and its open connections
            //     closed, to its jail's ports (Fail2banOpenConnections, whose action runs both programs)
            HandEdits.tend(BanPlaces.visitors());
            HandEdits.tend(BanPlaces.connections());
            boolean banChanged = HandEdits.tend(BanPlaces.action());
            // 5. The bans by hand: their file, their table and rule in pf.conf
            ensurePermanentBanSetup();
            // 6. Reload Fail2ban if we changed something. A reload is enough for a new backend: fail2ban stops
            //    each jail whose backend changed and starts it again with the new one (measured on 16/12/2026).
            if (filterChanged || jailChanged || backendChanged || authJailChanged || postfixChanged || webmailChanged || filtersChanged
                    || levelChanged || banChanged) {
                reloadFail2ban();
            }
            // A reload reads the new ports but leaves pf's rule as it was: only a restart of the jail writes it again,
            // and its bans stay (measured on 25/12/2026).
            if (webmailChanged) restartJail("roundcube-auth");
            // 7. The jails of the mail services, if missing
            HandEdits.tend(BanPlaces.mailJails());
            // 7b. The addresses banned before now, for the panel and the webmail
            BannedVisitors.sync();
            // 7c. The bans by hand, in pf too, and from now on each one ends at its time
            AddressBans.start();
            // 8. If a block would stop nothing, say so: an unprotected panel must not
            //    look fine.
            warnIfBansWouldNotBite();
        } catch (Throwable t) {
            // Never propagate -- the setup must not crash the panel
            LOGGER.warning("[Fail2banAutoSetup] Setup failed: " + t.getMessage());
        }
    }

    /**
     * What of the panel's own jail is not there: its log, its filter, its section, its log rotation. Every step of run()
     * keeps its errors for itself, so whoever asked for the setup is told from here, and not from having asked.
     */
    public static java.util.List<String> missing() {
        java.util.List<String> out = new java.util.ArrayList<>();
        for (String f : new String[]{LOG_FILE, FILTER_FILE, NEWSYSLOG_CONF})
            if (!Files.isRegularFile(Paths.get(f))) out.add(f);
        try {
            if (!FileText.read(Paths.get(JAIL_LOCAL)).contains(JAIL_MARKER)) out.add(JAIL_LOCAL + " " + JAIL_MARKER);
        } catch (IOException e) {
            out.add(JAIL_LOCAL);
        }
        return out;
    }

    /**
     * What the bans by hand ({@link AddressBans}) need:
     *  1. their file, made if missing and put in order
     *  2. in the panel's own /etc/pf.conf their table and rule, and fail2ban's anchor
     */
    private static void ensurePermanentBanSetup() {
        try {
            // 1. The file: pf.conf loads it, and with one line pf cannot read it refuses all of pf.conf. Put in order
            // before anything below loads the rules.
            AddressBans.prepare();

            // 2. The anchor and the table in pf.conf
            banLinesInPfConf();
        } catch (Exception e) {
            LOGGER.warning("[Fail2banAutoSetup] The bans by hand could not be prepared: " + e.getMessage());
        }
    }

    /** The lines of the bans in the panel's own pf.conf; in somebody else's they are only said. */
    static void banLinesInPfConf() throws IOException {
        Path pfConf = PfConfFile.path();
        if (Files.exists(pfConf) && PfPolicy.theirFile() == null) {
            String content = FileText.read(pfConf);
            java.util.List<String> missing = missingBanLines(content);
            if (!missing.isEmpty() && !PfPolicy.panels(content)) {
                // Somebody's own rules, which the panel promises to leave as they are: only the Fail2ban page adds
                // the lines, when it is asked to. Until 28/12/2026 every start added them by itself.
                LOGGER.info("[Fail2banAutoSetup] /etc/pf.conf has rules of its own: left as it is. For pf to apply the bans, it needs: "
                        + String.join("  |  ", missing) + "  (the Fail2ban page adds them)");
            } else if (!missing.isEmpty()) {
                String newContent = withBanLines(content, missing);

                // Only a text pfctl accepts replaces pf.conf, in one step, and the copy of the one before is made
                // only then: made before, a refused text left one copy too many at every boot (PfConfFile).
                PfConfFile.Replaced replaced = PfConfFile.replace(newContent);
                if (!replaced.done()) {
                    LOGGER.warning("[Fail2banAutoSetup] pfctl refuses pf.conf with the lines of the bans, left as it is: " + replaced.refused());
                } else {
                    String refused = PfConfFile.loadOrPutBack(content);
                    if (refused == null) LOGGER.info("[Fail2banAutoSetup] The lines of the bans added to /etc/pf.conf");
                    else LOGGER.warning("[Fail2banAutoSetup] pf refused pf.conf with the lines of the bans, the previous one is back: " + refused);
                }
            }
        }
    }

    // ================== the jails of the mail services ==================

    static final String MAIL_JAILS = JAIL_D + "/mail.local";

    /**
     * Is there really a mail server on this machine?
     *
     * <p>The configuration files are checked, not the record the panel keeps in SQLite:
     * those rows say what the panel <em>believes</em> it has installed, and fail2ban does not
     * load a jail for a service that is not there -- it only makes noise in the log and a
     * red mark on the Firewall page.
     */
    static boolean mailStackPresent() {
        return Files.exists(Paths.get("/usr/local/etc/postfix/main.cf"))
                && Files.isDirectory(Paths.get("/usr/local/etc/dovecot"));
    }

    /**
     * The jails of Postfix, Dovecot, Rspamd and Roundcube: they are written if missing.
     *
     * <p>Before, they existed only <strong>with a button pressed</strong>, from the Firewall page: on
     * a freshly installed machine the mail services sat on public ports with
     * nothing stopping whoever tried credentials in bursts, and nothing said that something
     * was missing. The panel's jail, instead, was already written at boot: there was no reason
     * why the mail ones should be different.
     *
     * <p>Only if missing. The real work is done by {@code Fail2banManager.installMailJails()} --
     * which writes the file, creates its own filters, turns on Roundcube's login log
     * (otherwise fail2ban rejects the roundcube-auth jail) and reloads -- but that method
     * overwrites {@code mail.local}, and at boot that would mean erasing at every restart the
     * parameters an administrator has changed. {@link HandEdits} asks for it only when they are missing
     * and nobody took them away by hand.
     */
    static void writeMailJails() {
        try {
            if (!installed()) return;
            if (!mailStackPresent()) {
                LOGGER.info("[Fail2banAutoSetup] no mail server here yet: mail jails skipped");
                return;
            }
            // All there: the file is not written again, and fail2ban not reloaded, at every start.
            if (BanPlaces.allJails().equals(BanPlaces.jails(HandEdits.text(Path.of(MAIL_JAILS))))) return;
            Fail2banManager.InstallResult r = new Fail2banManager().setup.installMailJails();
            if (r != null && r.success) LOGGER.info("[Fail2banAutoSetup] mail jails written to " + MAIL_JAILS);
            else LOGGER.warning("[Fail2banAutoSetup] mail jails not written: "
                    + (r == null ? "no result" : String.valueOf(r.error)));
        } catch (Throwable t) {
            LOGGER.warning("[Fail2banAutoSetup] mail jails failed: " + t.getMessage());
        }
    }

    // ================== pf: do the blocks really stop a packet? ==================

    /**
     * Why a fail2ban block would stop nothing, or an empty string if it does stop it.
     *
     * <p>Four pieces must be there <strong>together</strong>, and the order matters because the
     * first one missing makes it pointless to look at the following ones: the pf module in the
     * kernel (without it, {@code pfctl} cannot even talk to the kernel and answers
     * {@code /dev/pf: No such file or directory}), the file pf reads ({@code /etc/pf.conf}, or somebody's own), the line
     * {@code anchor "f2b/*"} inside that file, and pf turned on.
     *
     * <p>Measured on a freshly installed FreeBSD 15.1, with the mail panel installed and
     * running: {@code fail2ban-client} declares the address blocked, and in pf there is nothing
     * because pf.conf does not exist and the module is not loaded. "Blocks and says it has
     * blocked" is the worst case: it leaves no trace from which to notice.
     *
     * <p>Pure function, because this is the thing to test: the four readings from the system
     * are in the methods below.
     */
    public static String whyBansWouldNotBite(boolean moduleLoaded, String file, boolean confExists,
                                             boolean anchorPresent, boolean pfEnabled) {
        if (!moduleLoaded)
            return "the pf kernel module is not loaded, so pfctl cannot talk to the kernel at all";
        if (!confExists)
            return file + " does not exist, so pf has no ruleset to put the bans in";
        if (!anchorPresent)
            return file + " does not name anchor \"f2b/*\", and an anchor pf never looks at"
                    + " is where fail2ban writes its block rules";
        if (!pfEnabled)
            return "pf is not running (pfctl says Status: Disabled)";
        return "";
    }

    /** The pf module in the kernel. */
    public static boolean pfModuleLoaded() {
        return runSaying("/sbin/kldstat").contains("pf.ko");
    }

    /**
     * pf turned on.
     *
     * <p>"Status: Enabled" is read, not the exit code: {@code pfctl -s info} exits
     * <strong>0 even with pf off</strong>, printing "Status: Disabled". Asking only whether the
     * command succeeds means writing "pf on" next to a firewall that is off.
     */
    public static boolean pfEnabled() {
        return runSaying("/sbin/pfctl", "-s", "info").contains("Status: Enabled");
    }

    /** Inside a FreeBSD jail modules cannot be loaded: it is not a fault, it is an environment. */
    public static boolean insideFreebsdJail() {
        return runSaying("/sbin/sysctl", "-n", "security.jail.jailed").trim().equals("1");
    }

    /** What a command says, stderr included; empty string if it could not be launched. */
    private static String runSaying(String... command) {
        // Shell.run: the output was read to its end before the wait of 5 seconds, so the limit never fired
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), command);
        return r.exitCode() == -2 ? "" : r.output();
    }

    /**
     * At boot: if a block would stop nothing, it says so.
     *
     * <p>It does not turn pf on and does not write {@code /etc/pf.conf}: the boot recurs at every
     * restart, on a machine whose configuration may meanwhile have been changed by someone
     * else, and turning on a firewall there would mean changing a live machine behind the back
     * of whoever administers it. The <em>installation</em> does it, which is an explicit action,
     * and so does the Firewall page, which is a button pressed by a person.
     *
     * <p>What the boot must do is not make a panel that is not protected look fine:
     * before, it said nothing, and the login page sat on a public port
     * with fail2ban recording blocks that had no effect.
     */
    private static void warnIfBansWouldNotBite() {
        try {
            if (!installed()) {
                LOGGER.info("[Fail2banAutoSetup] nothing guards the sign-in: fail2ban is not installed (the Fail2ban page installs it)");
                return;
            }
            if (insideFreebsdJail()) return;          // in a jail pf is not a choice made here
            boolean anchor = false;
            Path inUse = Paths.get(org.daemoxcp.mail.system.InTheWay.rulesFile());
            boolean conf = Files.exists(inUse);
            if (conf) {
                try {
                    anchor = hasF2bAnchor(FileText.read(inUse));
                } catch (IOException ignored) { }
            }
            String why = whyBansWouldNotBite(pfModuleLoaded(), inUse.toString(), conf, anchor, pfEnabled());
            if (why.isEmpty()) return;
            // What does not work and how to fix it, in one warning: the log of the service and, at a start from the
            // menu, the terminal (until 16/12/2026 also two yellow lines on standard output, with escape codes in the log)
            // A state of the server, also when somebody took pf away by hand: INFO, or no update of the panel would pass.
            LOGGER.info("[Fail2banAutoSetup] Fail2ban can record bans but NOTHING WILL BE BLOCKED: " + why
                    + (PfPolicy.theirFile() == null ? ". The Fail2ban page says what is missing and puts it in place."
                    : ". That file is not the panel's, and stays as it is: the Fail2ban page says which lines the bans need in it."));
        } catch (Throwable t) {
            LOGGER.warning("[Fail2banAutoSetup] pf check failed: " + t.getMessage());
        }
    }

    /** The filter was written by the panel: it starts with its signature, the current or a previous one. */
    public static boolean ownFilter(String existing) {
        if (existing == null) return false;
        for (String f : org.daemoxcp.mail.system.PanelMarker.forms(MARKER_SECTION, MARKER))
            if (existing.startsWith(f)) return true;
        return false;
    }

    /**
     * A filter already on disk: do we rewrite it?
     *
     * <p>Yes, only if it is still the panel's one and differs from what the panel
     * would write today. A file modified by hand is not touched, and it is recognized by the
     * fact that it no longer starts with the signature. The previous signature also counts
     * (legacy-names.json): on a server installed earlier the filter is rewritten once, and
     * takes the current one.
     */
    static boolean shouldRewriteFilter(String existing) {
        if (existing == null) return true;
        if (existing.equals(filterContent())) return false;
        for (String f : org.daemoxcp.mail.system.PanelMarker.forms(MARKER_SECTION, MARKER))
            if (existing.startsWith(f)) return true;
        return false;
    }

    /**
     * Does this pf.conf already have the line that makes pf look at fail2ban's rules?
     *
     * <p>The forms pf accepts are accepted: with the name in quotes or without. Comments are
     * not looked into, because a commented-out line is not a rule -- and that file really does
     * contain comments, written by the panel itself.
     */
    public static boolean hasF2bAnchor(String pfConf) {
        for (String line : pfConf.split("\n")) {
            String t = line.trim();
            if (t.startsWith("#")) continue;
            if (t.startsWith("anchor \"f2b/*\"") || t.startsWith("anchor f2b/*")) return true;
        }
        return false;
    }

    /**
     * The lines that make pf apply the bans and that this pf.conf does not have: the table of the bans by hand, the rule that
     * refuses what is in it, and fail2ban's anchor. An anchor pf.conf does not name is never looked at: fail2ban records the
     * ban, says it has done it, and the packet gets through.
     */
    public static java.util.List<String> missingBanLines(String pfConf) {
        java.util.List<String> rules = pfConf.lines().map(l -> l.strip().replaceAll("\\s+", " ")).filter(l -> !l.startsWith("#")).toList();
        java.util.List<String> out = new java.util.ArrayList<>();
        if (rules.stream().noneMatch(l -> l.startsWith("table <permaban>"))) out.add("table <permaban> persist file \"" + AddressBans.FILE + "\"");
        if (rules.stream().noneMatch(l -> l.startsWith("block in quick from <permaban>") || SshAndBans.rule(l))) out.addAll(SshAndBans.rules(PfPolicy.bansLeaveOpen.get()));
        if (!hasF2bAnchor(pfConf)) out.add("anchor \"f2b/*\"");
        return out;
    }

    /** Those of the pf.conf that is there now; all of them when there is none, or it cannot be read. */
    public static java.util.List<String> missingBanLines() {
        try {
            String theirs = PfPolicy.theirFile();
            return missingBanLines(FileText.read(theirs == null ? PfConfFile.path() : Path.of(theirs)));
        } catch (IOException e) {
            return missingBanLines("");
        }
    }

    /**
     * The pf.conf with those lines before its first rule. Until 29/12/2026 they went at its end: a "pass in quick" of
     * somebody's own above them let a banned address in.
     */
    public static String withBanLines(String pfConf, java.util.List<String> lines) {
        return PfOrder.beforeRules(pfConf, "# The bans, by hand and of fail2ban (" + org.daemoxcp.mail.system.Product.NAME + ")\n" + String.join("\n", lines));
    }

    /** Creates the log file with perms 640 root:wheel if it does not exist. */
    private static void ensureLogFile() {
        try {
            Path logPath = Paths.get(LOG_FILE);
            if (!Files.exists(logPath)) {
                Path parent = logPath.getParent();
                if (parent != null && !Files.exists(parent)) {
                    Files.createDirectories(parent);
                }
                Files.createFile(logPath);
                LOGGER.info("[Fail2banAutoSetup] Created " + LOG_FILE);
            }
            // Always set the perms (640 = rw-r-----)
            try {
                Set<PosixFilePermission> perms = new HashSet<>();
                perms.add(PosixFilePermission.OWNER_READ);
                perms.add(PosixFilePermission.OWNER_WRITE);
                perms.add(PosixFilePermission.GROUP_READ);
                Files.setPosixFilePermissions(logPath, perms);
            } catch (UnsupportedOperationException ignored) {
                // Non-POSIX FS -- ignore
            }
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot create " + LOG_FILE + ": " + e.getMessage());
        }
    }

    /**
     * Writes the filter if missing, and rewrites it if it is still the panel's one and is
     * old. Returns true if it wrote.
     *
     * <p>"Write only if missing" left the broken filter forever for whoever had already started
     * the panel once: the file was there, so the fix would never have arrived.
     * A filter modified by whoever administers the machine, instead, is not touched, and is
     * recognized by the fact that its first line is no longer the panel's signature.
     */
    static boolean writeFilterIfMissing() {
        try {
            Path filterDir = Paths.get(FILTER_DIR);
            if (!Files.isDirectory(filterDir)) {
                LOGGER.info("[Fail2banAutoSetup] " + FILTER_DIR + " does not exist — Fail2ban not installed? Skipping.");
                return false;
            }
            Path filterPath = Paths.get(FILTER_FILE);
            String wanted = filterContent();
            if (Files.exists(filterPath)) {
                String existing = FileText.read(filterPath);
                if (!shouldRewriteFilter(existing)) {
                    if (!existing.equals(wanted))
                        LOGGER.info("[Fail2banAutoSetup] " + FILTER_FILE + " was edited by hand — left alone");
                    return false;
                }
                LOGGER.info("[Fail2banAutoSetup] Rewriting our own older " + FILTER_FILE);
            }
            WholeFile.write(filterPath, wanted);
            try { Files.setPosixFilePermissions(filterPath, PosixFilePermissions.fromString("rw-r--r--")); } catch (Exception ignored) {}
            LOGGER.info("[Fail2banAutoSetup] Wrote " + FILTER_FILE);
            return true;
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot write filter: " + e.getMessage());
            return false;
        }
    }

    /** Adds the [daemoxcp-mail-auth] section to jail.local only if missing. */
    static boolean appendJailIfMissing() {
        try {
            Path jailPath = Paths.get(JAIL_LOCAL);
            String existing = Files.exists(jailPath)
                ? FileText.read(jailPath)
                : "";

            if (existing.contains(JAIL_MARKER)) {
                return false; // jail already present, respect customizations
            }

            // The panel's jail taken away by hand leaves its comment behind: not written twice
            existing = existing.replace("\n" + JAIL_SAYS, "");
            // Ensure a trailing newline before appending
            String prefix = existing.isEmpty() ? "" : (existing.endsWith("\n") ? "" : "\n");
            String toAppend = prefix + "\n" + jailBlock();

            // Create jail.local if it does not exist
            if (!Files.exists(jailPath)) {
                Path parent = jailPath.getParent();
                if (parent != null && !Files.exists(parent)) {
                    LOGGER.info("[Fail2banAutoSetup] " + parent + " does not exist — Fail2ban not installed? Skipping jail.");
                    return false;
                }
                WholeFile.write(jailPath, jailBlock());
                try { Files.setPosixFilePermissions(jailPath, PosixFilePermissions.fromString("rw-r--r--")); } catch (Exception ignored) {}
            } else {
                WholeFile.write(jailPath, existing + toAppend);
            }
            LOGGER.info("[Fail2banAutoSetup] Added jail [daemoxcp-mail-auth] to " + JAIL_LOCAL);
            return true;
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot modify jail.local: " + e.getMessage());
            return false;
        }
    }

    /**
     * The panel's backend file ({@link #backendText()}): written if missing, rewritten if it is an older one of the
     * panel's, left alone when its first line is not the panel's (someone keeps a backend of their own). Says
     * whether it changed. The file is a parameter for the tests: the panel passes {@link #BACKEND_FILE}.
     */
    static boolean writeBackendFile(Path file) {
        try {
            String wanted = backendText();
            if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                String existing = FileText.read(file);
                if (existing.equals(wanted)) return false;
                if (!existing.startsWith(BACKEND_MARKER)) {
                    LOGGER.info("[Fail2banAutoSetup] " + file + " is not the panel's any more — left alone");
                    return false;
                }
                org.daemoxcp.mail.system.PanelMarker.replaceKeeping(file, wanted);
            } else {
                Files.createDirectories(file.getParent());
                // Written alongside and renamed: the name of the temporary file starts with a dot and does not end in
                // .local or .conf, so fail2ban would not read it if it stayed.
                Path tmp = file.resolveSibling("." + file.getFileName() + ".tmp");
                Files.deleteIfExists(tmp);
                Files.write(tmp, FileText.bytes(wanted), StandardOpenOption.CREATE_NEW);
                try { Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-r--r--")); } catch (Exception ignored) {}
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE);
            }
            LOGGER.info("[Fail2banAutoSetup] Wrote " + file + ": every jail on polling");
            return true;
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot write " + file + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * fail2ban's backend for every jail: polling, not "auto".
     *
     * <p>On FreeBSD 15, which has inotify, "auto" means pyinotify, and pyinotify stops reading a log after a large
     * write. Measured on 16/12/2026 on the test machine: a burst of 3,000 lines was read up to line 251, and nothing
     * written after it was read again; fail2ban kept answering, counted nothing more and banned no one. On the
     * production server the public jail went blind that way on 18/11, after a burst, and missed some 115,000 failed
     * requests in four weeks. polling (what "auto" chose on FreeBSD before 15) read all 3,000 lines and every line
     * after, and follows newsyslog's rotation. paths-common.conf gives every {@code <service>_backend} the value
     * of {@code [DEFAULT] backend}, so one line covers the jails of jail.conf, the panel's and any other that does
     * not set its own. The panel's jail in jail.local set "auto" itself: {@link #dropOldAutoBackend} takes that line
     * away, and the jail takes this value too.
     */
    static String backendText() {
        return BACKEND_MARKER + " What you change here stays, and\n"
            + "# the panel's page shows it.\n"
            + "#\n"
            + "# polling, not \"auto\": on FreeBSD 15, which has inotify, \"auto\" means pyinotify, and pyinotify stops\n"
            + "# reading a log after a large write (measured: a burst of 3,000 lines read up to line 251, and nothing\n"
            + "# after it read again; no more bans). polling reads every line and follows newsyslog's rotation.\n"
            + "# paths-common.conf gives every <service>_backend this value.\n"
            + "[DEFAULT]\n"
            + "backend = polling\n";
    }

    /**
     * The panel's jail in jail.local on polling: the "backend = auto" the panel wrote there until 16/12/2026 goes, and
     * the jail takes polling from {@link #BACKEND_FILE} like the others ({@link #backendText()} says why). Any other
     * value is someone's choice and stays. Says whether it changed. The file is a parameter for the tests: the panel
     * passes jail.local.
     */
    static boolean dropOldAutoBackend(Path jailPath) {
        try {
            if (!Files.exists(jailPath, LinkOption.NOFOLLOW_LINKS)) return false;
            String before = FileText.read(jailPath);
            String after = withoutOldAutoBackend(before);
            if (after.equals(before)) return false;
            org.daemoxcp.mail.system.PanelMarker.replaceKeeping(jailPath, after);
            LOGGER.info("[Fail2banAutoSetup] " + JAIL_MARKER + " in " + jailPath + ": the panel's old \"backend = auto\""
                    + " removed, the jail takes polling from " + BACKEND_FILE);
            return true;
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot change the backend in " + jailPath + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * The text of jail.local without the line "backend = auto" in the panel's section, and only there; the same text
     * when there is nothing to change.
     */
    static String withoutOldAutoBackend(String jailLocal) {
        StringBuilder out = new StringBuilder(jailLocal.length());
        boolean inside = false;
        boolean changed = false;
        for (String line : jailLocal.split("(?<=\n)")) {
            String t = line.trim();
            if (t.startsWith("[")) {
                inside = t.equals(JAIL_MARKER);
            } else if (inside && t.matches("backend\\s*=\\s*auto")) {
                changed = true;
                continue;
            }
            out.append(line);
        }
        return changed ? out.toString() : jailLocal;
    }

    /**
     * Writes the log rotation conf if missing.
     *
     * <p>The folder is <strong>created</strong>, not skipped: on a freshly installed FreeBSD
     * {@code /usr/local/etc/newsyslog.conf.d} does not exist yet, but {@code /etc/newsyslog.conf}
     * already includes it (line {@code <include> /usr/local/etc/newsyslog.conf.d/[!.]*.conf}).
     * Skipping meant precisely the normal case: no rotation, and an authentication
     * log that grows without end.
     */
    static void writeNewsyslogIfMissing() {
        try {
            Path dir = Paths.get(NEWSYSLOG_DIR);
            if (!Files.isDirectory(dir)) Files.createDirectories(dir);
            Path conf = Paths.get(NEWSYSLOG_CONF);
            String content = newsyslogText(logOwner());
            if (Files.exists(conf)) {
                // Already present. Only the file written by the panel is rewritten, and only if the owner
                // of the log has changed: with the panel separated the web part writes it (daemoxcp_mail),
                // and the file that newsyslog recreates at every rotation must stay its own, otherwise the
                // web part can no longer write and fail2ban no longer sees the attempts.
                String now = FileText.read(conf);
                if (now.equals(content) || !ownNewsyslog(now)) return;
                WholeFile.write(conf, content);
                LOGGER.info("[Fail2banAutoSetup] DONE: " + NEWSYSLOG_CONF + " recreates the log as " + logOwner());
                return;
            }
            WholeFile.write(conf, content);
            LOGGER.info("[Fail2banAutoSetup] Wrote " + NEWSYSLOG_CONF);
        } catch (IOException e) {
            LOGGER.warning("[Fail2banAutoSetup] Cannot write newsyslog conf: " + e.getMessage());
        }
    }

    static final String NEWSYSLOG_HEADER = "# Rotation of the " + org.daemoxcp.mail.system.Product.NAME + " sign-in log ("
            + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ")\n";

    /** The newsyslog file was written by the panel: the current header line or a previous one ("newsyslogHeaders"). */
    public static boolean ownNewsyslog(String text) {
        for (String h : org.daemoxcp.mail.system.PanelMarker.forms("newsyslogHeaders", NEWSYSLOG_HEADER.strip()))
            if (text.startsWith(h + "\n")) return true;
        return false;
    }

    /**
     * The newsyslog.conf(5) line: file, owner:group, mode, copies, size in KB, when, flags. Flags: B, no line of
     * newsyslog's own written in the log (fail2ban reads it, and it is not syslog's format); C, made when missing; J,
     * the old copies compressed; N, no process to signal: the panel opens the log for each line (AuditFile). Until
     * 16/12/2026 only JC: newsyslog sent SIGHUP to syslogd at every rotation, and wrote its own line in the log.
     */
    static String newsyslogText(String owner) {
        return NEWSYSLOG_HEADER + LOG_FILE + "    " + owner + "    640    7    1024    *    BCJN\n";
    }

    /** The owner of the log: daemoxcp_mail:wheel with the panel separated (PanelSeparation), otherwise root:wheel. */
    static String logOwner() {
        try {
            String owner = Files.getOwner(Paths.get(LOG_FILE), java.nio.file.LinkOption.NOFOLLOW_LINKS).getName();
            return (org.daemoxcp.mail.system.PanelSeparation.USER.equals(owner) ? owner : "root") + ":wheel";
        } catch (IOException | UnsupportedOperationException e) {
            return "root:wheel";
        }
    }

    /** Reloads Fail2ban with fail2ban-client if available and running. */
    private static void reloadFail2ban() {
        try {
            if (!Files.isExecutable(Paths.get(Fail2banClient.PATH))) {
                LOGGER.info("[Fail2banAutoSetup] " + Fail2banClient.PATH + " not executable — skipping reload");
                return;
            }
            org.daemoxcp.mail.util.Shell.Result r = Fail2banClient.run(java.time.Duration.ofSeconds(15), "reload");
            if (r.timedOut()) {
                LOGGER.warning("[Fail2banAutoSetup] Reload Fail2ban timeout");
                return;
            }
            int exit = r.exitCode();
            if (exit == 0) {
                LOGGER.info("[Fail2banAutoSetup] Fail2ban reloaded");
            } else {
                LOGGER.warning("[Fail2banAutoSetup] Reload Fail2ban exit=" + exit);
            }
        } catch (Exception e) {
            LOGGER.warning("[Fail2banAutoSetup] Fail2ban reload failed: " + e.getMessage());
        }
    }

    private static void restartJail(String jail) {
        if (!Files.isExecutable(Paths.get(Fail2banClient.PATH))) return;
        org.daemoxcp.mail.util.Shell.Result r = Fail2banClient.run(java.time.Duration.ofSeconds(60), "reload", "--restart", jail);
        if (r.success()) LOGGER.info("[Fail2banAutoSetup] jail " + jail + " restarted: its new ports are in pf, its bans stay");
        else LOGGER.warning("[Fail2banAutoSetup] jail " + jail + " not restarted (exit " + r.exitCode() + "): its bans close the ports of before");
    }

    // ================== EMBEDDED CONFIG CONTENT ==================

    /** The line with which the panel signs the files it writes itself: only those does it rewrite. */
    public static final String MARKER = "# Fail2ban filter for " + org.daemoxcp.mail.system.Product.NAME + " sign-ins ("
            + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ")";
    public static final String MARKER_SECTION = "fail2banFilterSignature";

    private static final String FAILURES = "LOGIN_FAILURE|LOGIN_2FA_FAILURE|LOGIN_INVALID_INPUT"
        + "|LOGIN_BLOCKED|CSRF_FAILURE|SSL_CERT_[A-Z_]+_FAILED|FAIL2BAN_[A-Z_]+_FAILED"
        + "|PASSKEY_REGISTER_FAILED|2FA_[A-Z_]+_FAILED|ADMIN_PASSWORD_CHANGE_FAILED";

    private static final String SUCCESSES = "LOGIN_SUCCESS|PASSKEY_LOGIN_SUCCESS|DOMAIN_CREATED"
        + "|DOMAIN_UPDATED|DOMAIN_DELETED|ALIAS_CREATED|ALIAS_DELETED|SSL_CERT_RENEWED"
        + "|SSL_CERT_ISSUED_HTTP01|SSL_CERT_ISSUED_DNS01|SSL_CERT_DEPLOYED"
        + "|SSL_CERT_INSTALLED_MANUAL|SSL_AUTO_RENEWAL_SETTINGS_CHANGED|SSL_MANUAL_CHECK_TRIGGERED"
        + "|FAIL2BAN_IP_BANNED|FAIL2BAN_IP_UNBANNED|2FA_ENABLED|2FA_DISABLED"
        + "|2FA_BACKUP_CODES_REGENERATED|PASSKEY_REGISTERED|PASSKEY_DELETED|ADMIN_PASSWORD_CHANGED"
        + "|HOSTNAME_CHANGED|ROUNDCUBE_DOMAIN_CHANGED|ROUNDCUBE_SSL_UPDATED";

    /**
     * The filter.
     *
     * <p>The {@code failregex} must handle <strong>two</strong> forms of the same line, because
     * fail2ban, when the {@code datepattern} matches, removes the date from the line before
     * searching in it, and when it does not match it leaves it. Before it was {@code ^\S+ \[},
     * i.e. written for the form with the date only: with the date removed a space remains in
     * front of the bracket, and {@code \S+} cannot consume it. Measured with
     * {@code fail2ban-regex}: it worked by chance, because the time had decimals and those
     * decimals acted as {@code \S+}; of the 42 test lines the two with a whole second were the
     * only ones fail2ban missed. A filter that finds nothing looks the same as a system without
     * attacks, so nobody would have noticed.
     *
     * <p>The {@code %%z} at the end of the {@code datepattern} takes the Z of the UTC time. The
     * two pieces go together with the line format ({@code SSLMailServer.auditLine}): changing
     * only one of them breaks nothing visibly, it simply stops blocking anyone.
     */
    public static String filterContent() {
        return MARKER + "\n"
        + "#\n"
        + "# The panel writes lines like these to " + LOG_FILE + ":\n"
        + "#   2026-10-17T21:20:28Z [LOGIN_FAILURE] ip=1.2.3.4 user=admin details=\"...\"\n"
        + "#\n"
        + "# Test:  fail2ban-regex " + LOG_FILE + " " + FILTER_FILE + "\n"
        + "\n"
        + "[Definition]\n"
        + "\n"
        + "failregex = ^\\s*(?:\\S+\\s+)?\\[(?:" + FAILURES + ")\\] ip=<HOST>\n"
        + "\n"
        + "ignoreregex = ^\\s*(?:\\S+\\s+)?\\[(?:" + SUCCESSES + ")\\]\n"
        + "\n"
        + "datepattern = ^%%Y-%%m-%%dT%%H:%%M:%%S%%z\n";
    }

    /** The comment above the panel's jail. */
    static final String JAIL_SAYS = "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": the values can be changed freely. The panel\n"
            + "# changes only what is chosen on its Fail2ban page.\n";

    /** The panel's jail, as it is born: every TCP port but SSH's closed to a banned address (SshAndBans). */
    static String jailBlock() {
        return JAIL_SAYS
        + "[" + AUTH_JAIL + "]\n"
        + "enabled  = true\n"
        + "filter   = " + AUTH_JAIL + "\n"
        + "logpath  = " + LOG_FILE + "\n"
        + "maxretry = 5\n"
        + "findtime = 600\n"
        + "bantime  = 3600\n"
        + "action   = " + SshAndBans.action(AUTH_JAIL, BanPorts.leftOpenAtFirst(SshAndBans.sshPorts.get())) + "\n";
    }
}
