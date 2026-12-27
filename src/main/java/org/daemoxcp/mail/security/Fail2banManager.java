package org.daemoxcp.mail.security;

import java.io.*;
import org.daemoxcp.mail.i18n.I18n;
import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.regex.*;

/**
 * Fail2ban Manager for DaemoxCP Mail
 *
 * Manages Fail2ban for mail server security:
 * - View banned IPs
 * - Manual ban/unban
 * - Jail status and statistics
 * - Configuration management
 *
 * Default jails for mail:
 * - dovecot: Failed IMAP/POP3 logins
 * - postfix-auth: Failed SMTP auth (Postfix/Dovecot SASL)
 * - roundcube-auth: Failed webmail logins
 *
 * FreeBSD paths:
 * - /usr/local/etc/fail2ban/
 * - /var/log/fail2ban.log
 *
 * <p>It keeps the status, start and stop, the commands, the checks of a value and what more than one part uses. The
 * rest is in its parts (CLASS-SPLIT.md, stages 4b and 4m), each made with it and reached through its field:
 * {@link Fail2banBans} (the bans of the jails, the latest ones, a ban or unban by hand), {@link Fail2banPermanentBans}
 * (the permanent ban's list, which pf.conf loads), {@link Fail2banJailSetup} (the mail jails written on the server),
 * {@link Fail2banJailSettings} (a jail's settings and the addresses never banned), {@link Fail2banIpLookup} (what the
 * panel knows about one address), {@link Fail2banLogChecks} (the filters and the watched logs), {@link Fail2banPfCheck}
 * (the bans compared with pf) and {@link Fail2banLiveState} (a jail's state as fail2ban reports it).
 */
public class Fail2banManager {

    // Paths
    static final String FAIL2BAN_DIR = "/usr/local/etc/fail2ban";
    static final String JAIL_LOCAL = FAIL2BAN_DIR + "/jail.local";
    static final String JAIL_D = FAIL2BAN_DIR + "/jail.d";
    private static final String ACTION_D = FAIL2BAN_DIR + "/action.d";

    // Commands
    private static final String SERVICE_CMD = "/usr/sbin/service";

    // Mail-related jails
    private static final String[] MAIL_JAILS = {
        "dovecot",
        "postfix-auth",
        "roundcube-auth",
        "rspamd"
    };

    // The groups split out of this class (CLASS-SPLIT.md, stage 4m), each made with it
    public final Fail2banBans bans = new Fail2banBans(this);
    public final Fail2banPermanentBans permanent = new Fail2banPermanentBans(this);

    // The groups split out of this class (CLASS-SPLIT.md, stage 4b), each made with it
    public final Fail2banJailSetup setup = new Fail2banJailSetup(this);
    public final Fail2banJailSettings settings = new Fail2banJailSettings(this);
    public final Fail2banIpLookup ipLookup = new Fail2banIpLookup(this);
    public final Fail2banLogChecks logChecks = new Fail2banLogChecks(this);
    public final Fail2banPfCheck pfCheck = new Fail2banPfCheck(this);
    public final Fail2banLiveState liveState = new Fail2banLiveState(this);

    /**
     * Check if Fail2ban is installed
     */
    public boolean isInstalled() {
        return Files.exists(Paths.get(Fail2banClient.PATH));
    }

    /**
     * Is fail2ban running (ServiceState: its status exits with 0 within 5 seconds)? Until 14/12/2026 any output with
     * the word "running": "fail2ban is not running." too.
     */
    public boolean isRunning() {
        return org.daemoxcp.mail.system.ServiceState.running("fail2ban");
    }

    /**
     * Installed, running and the active jails, from one fail2ban-client: what the live state of every jail and the
     * list of banned addresses need, without the four questions per jail and the log of {@link #getStatus}.
     * Without an answer the list stays empty: the error is set when fail2ban is running, and the exception goes to
     * {@link #getStatus}, which reads the latest bans from the log either way.
     */
    public Fail2banStatus getJailList() {
        Fail2banStatus status = new Fail2banStatus();
        try {
            readJailList(status);
        } catch (Fail2banClient.NoAnswer e) {
            if (status.running) status.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
        } catch (Exception e) {
            status.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
        }
        return status;
    }

    /** Fills installed, running and the active jails; false when fail2ban is not installed. */
    private boolean readJailList(Fail2banStatus status) throws Exception {
        status.installed = isInstalled();
        if (!status.installed) {
            status.error = I18n.tr("server.f2bm.notInstalled");
            return false;
        }
        status.running = isRunning();
        String output = client("status");
        java.util.regex.Matcher matcher = Pattern.compile("Jail list:\\s*(.+)").matcher(output);
        if (matcher.find()) {
            String jailList = matcher.group(1).trim();
            if (!jailList.isEmpty()) status.activeJails = Arrays.asList(jailList.split(",\\s*"));
        }
        return true;
    }

    /** The port a jail declares and the command its actions ban with: for the status card. */
    private void readBanCommand(JailStatus jail, String jailName) {
        // Which port it protects.
        //
        // It is not a property of the jail but of the ACTION: fail2ban-client(1) exposes
        // "get <JAIL> actions" and then "get <JAIL> action <ACT> <property>". A jail can
        // have several actions, each with its own port.
        //
        // When none declares it, the field does NOT stay empty: empty reads as
        // "protects nothing", while with the default action the ban applies to
        // the address and not to a single port. It says that it is not declared.
        try {
            String actions = client("get", jailName, "actions");
            String queue = actions.contains(":") ? actions.substring(actions.lastIndexOf(':') + 1) : actions;

            // The port is read from the configuration, it is not asked of fail2ban.
            //
            // The command "get <jail> action <a> port" is NOT harmless: the pf action does not
            // define a "port" option (its [Init] has tablename, block, protocol,
            // actiontype, allports, multiport and nothing else), so fail2ban raises
            // AttributeError and WRITES AN ERROR in its own log. Every opening of the page
            // produced several, and they ended up in /var/log/fail2ban.log -- which is the file
            // watched by the recidive jail. A panel that, to show a piece of data, dirties
            // the log that another part of it must read is creating the problem it would then
            // have to diagnose.
            String port = portFromConfiguration(jailName);
            jail.ports = port;
            jail.declaredPort = !port.isEmpty();

            // Does the ban command name the port? It is the only thing that tells whether that list
            // counts for anything. The real command is looked at, not the name of the action.
            for (String az : queue.split(",")) {
                String a = az.trim();
                if (a.isEmpty() || !isValidJailName(a)) continue;
                String cmd = client("get", jailName, "action", a, "actionban").trim();
                if (cmd.isEmpty() || cmd.toLowerCase().contains("error")) continue;
                if (jail.banCommand.isEmpty()) jail.banCommand = cmd;
                if (cmd.contains("<port>") || cmd.contains("$port") || cmd.contains("port=")) {
                    jail.banUsesPort = true;
                    jail.banCommand = cmd;
                }
            }
        } catch (Exception ignore) {
            jail.declaredPort = false;
        }
    }

    /**
     * The same read of every jail, all the jails together, the answers in the jails' order. One after the other, the
     * status of six jails took 9 seconds on the VM (17/12/2026: four fail2ban-client per jail, 0.25 s each); each
     * fail2ban-client waits for its place anyway (Fail2banClient.PARALLEL). Each read keeps the request's language.
     */
    static <T> List<T> perJail(List<String> jails, java.util.function.Function<String, T> read) {
        List<java.util.concurrent.CompletableFuture<T>> reads = new ArrayList<>();
        for (String jail : jails) {
            String name = jail.trim();
            reads.add(java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> read.apply(name)),
                    job -> Thread.ofVirtual().name("fail2ban-jail").start(job)));
        }
        List<T> answers = new ArrayList<>();
        for (java.util.concurrent.CompletableFuture<T> r : reads) {
            try {
                answers.add(r.join());
            } catch (java.util.concurrent.CompletionException e) {
                if (e.getCause() instanceof RuntimeException re) throw re;
                if (e.getCause() instanceof Error er) throw er;
                throw e;
            }
        }
        return answers;
    }

    /**
     * Get Fail2ban status overview
     */
    public Fail2banStatus getStatus() {
        Fail2banStatus status = new Fail2banStatus();

        try {
            if (!readJailList(status)) return status;

            // Get status for each jail, all the jails together (perJail)
            status.jails = new ArrayList<>();
            for (JailStatus jail : perJail(status.activeJails, name -> getJailStatus(name, true))) {
                if (jail != null) {
                    status.jails.add(jail);
                    status.totalBanned += jail.currentlyBanned;
                    status.totalBannedTotal += jail.totalBanned;
                }
            }

            // Get recent bans from log
            status.recentBans = bans.getRecentBans(20);

        } catch (Fail2banClient.NoAnswer e) {
            // Stopped, fail2ban has no socket to answer from, and the page already says it is not running; running, a
            // fail2ban that does not answer is the fault to show. The latest bans come from its log either way.
            if (status.running) status.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
            status.recentBans = bans.getRecentBans(20);
        } catch (Exception e) {
            status.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
        }

        return status;
    }

    /**
     * Get status of a specific jail
     */
    public JailStatus getJailStatus(String jailName) {
        return getJailStatus(jailName, true);
    }

    /**
     * The status of a jail; full, also its actions, the command each one bans with and its log (three more
     * fail2ban-client or more), which only the status card shows. Without, one fail2ban-client: the banned list.
     */
    public JailStatus getJailStatus(String jailName, boolean full) {
        JailStatus jail = new JailStatus();
        jail.name = jailName;

        try {
            // SECURITY: validate before shell concatenation
            if (!isValidJailName(jailName)) {
                jail.exists = false;
                return jail;
            }
            String output = client("status", jailName);

            if (output.contains("does not exist") || output.contains("not found")) {
                jail.exists = false;
                return jail;
            }

            jail.exists = true;
            jail.enabled = true;

            if (full) readBanCommand(jail, jailName);

            // Parse currently banned
            Pattern currentPattern = Pattern.compile("Currently banned:\\s*(\\d+)");
            java.util.regex.Matcher currentMatcher = currentPattern.matcher(output);
            if (currentMatcher.find()) {
                jail.currentlyBanned = Integer.parseInt(currentMatcher.group(1));
            }

            // Parse total banned
            Pattern totalPattern = Pattern.compile("Total banned:\\s*(\\d+)");
            java.util.regex.Matcher totalMatcher = totalPattern.matcher(output);
            if (totalMatcher.find()) {
                jail.totalBanned = Integer.parseInt(totalMatcher.group(1));
            }

            // Parse currently failed
            Pattern failedPattern = Pattern.compile("Currently failed:\\s*(\\d+)");
            java.util.regex.Matcher failedMatcher = failedPattern.matcher(output);
            if (failedMatcher.find()) {
                jail.currentlyFailed = Integer.parseInt(failedMatcher.group(1));
            }

            // Parse total failed
            Pattern totalFailedPattern = Pattern.compile("Total failed:\\s*(\\d+)");
            java.util.regex.Matcher totalFailedMatcher = totalFailedPattern.matcher(output);
            if (totalFailedMatcher.find()) {
                jail.totalFailed = Integer.parseInt(totalFailedMatcher.group(1));
            }

            // Parse banned IP list
            Pattern bannedListPattern = Pattern.compile("Banned IP list:\\s*(.*)");
            java.util.regex.Matcher bannedMatcher = bannedListPattern.matcher(output);
            if (bannedMatcher.find()) {
                String ips = bannedMatcher.group(1).trim();
                if (!ips.isEmpty()) {
                    jail.bannedIps = Arrays.asList(ips.split("\\s+"));
                }
            }

            // The watched log: the same function the filter check uses, so the
            // two cannot contradict each other as happened with roundcube-auth.
            java.util.List<String> lp = full ? logPathOf(jailName) : java.util.List.of();
            if (!lp.isEmpty()) jail.logFile = String.join(", ", lp);

        } catch (Exception e) {
            jail.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
        }

        return jail;
    }

    /**
     * Reload Fail2ban configuration
     */
    public BanAction reload() {
        BanAction action = new BanAction();
        action.action = "reload";

        try {
            String output = client("reload");

            action.success = output.toLowerCase().contains("ok") ||
                            !output.toLowerCase().contains("error");
            action.output = output;
            action.message = action.success ? I18n.tr("server.f2bm.reloaded")
                    : I18n.tr("server.f2bm.reloadFailed", java.util.Map.of("o", String.valueOf(output)));

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }

        return action;
    }

    /**
     * Start Fail2ban service
     */
    public BanAction start() {
        BanAction action = new BanAction();
        action.action = "start";

        try {
            String output = command(SERVICE_CMD, "fail2ban", "start");
            action.success = isRunning();
            action.output = output;
            action.message = action.success ? I18n.tr("server.f2bm.started") : I18n.tr("server.f2bm.notStarted", java.util.Map.of("o", output));
        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }

        return action;
    }

    /**
     * Stop Fail2ban service
     */
    public BanAction stop() {
        BanAction action = new BanAction();
        action.action = "stop";

        try {
            String output = command(SERVICE_CMD, "fail2ban", "stop");
            action.success = !isRunning();
            action.output = output;
            action.message = action.success ? I18n.tr("server.f2bm.stopped") : I18n.tr("server.f2bm.notStopped", java.util.Map.of("o", output));
        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }

        return action;
    }

    public static class BulkJailConfigResult {
        public boolean success;
        public String error;
        public int successCount;
        public int failCount;
        public List<JailConfigOutcome> results = new ArrayList<>();
    }
    /**
     * Outcome of changing a single jail in the updateAllJailsConfig loop.
     * Immutable record (Java 14+).
     */
    public record JailConfigOutcome(String jail, boolean success, String message) {}

    // Utility methods

    /**
     * An address for fail2ban and pf: the panel's one check (InputValidator.isValidIp). Until 16/12/2026 a check of
     * its own, looser still: 999.999.999.999 and ":::::" passed, and reached the permanent ban's file.
     */
    boolean isValidIp(String ip) {
        return InputValidator.isValidIp(ip);
    }

    // Defensive validation of the jail name to prevent command injection.
    // The jail name is concatenated into a shell, so it MUST follow
    // a very restrictive pattern.
    boolean isValidJailName(String jail) {
        return jail != null && jail.matches("^[a-zA-Z0-9_-]{1,64}$");
    }

    /**
     * Where to put the backup copy of a configuration file: NEVER next to the original.
     *
     * Fail2ban reads /usr/local/etc/fail2ban/jail.d, and until now the copies ended up right
     * in there: on the server there are six of mail.local, each with its own [recidive] and
     * [dovecot] section. They do not end in .conf, so today they are not loaded -- but they are
     * six files that define the same jails inside the folder fail2ban scans, and the diagnosis
     * showed them next to the real one. In a file that decides who gets in, "today it is not
     * read" is not a sufficient guarantee.
     */
    Path backupCopy(Path original) throws Exception {
        Path dir = org.daemoxcp.mail.system.ConfigBackups.FAIL2BAN_FOLDER;
        Files.createDirectories(dir);
        // The older copies beyond the latest KEEP - 1: with the one the caller makes now, there are
        // KEEP again (ConfigBackups).
        org.daemoxcp.mail.system.ConfigBackups.prune(dir, original.getFileName().toString(), org.daemoxcp.mail.system.ConfigBackups.KEEP - 1);
        return dir.resolve(original.getFileName().toString() + ".bak."
            + java.time.LocalDateTime.now().format(
                java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")));
    }

    /**
     * The port a jail declares, read from the configuration files.
     *
     * The action's parameter is looked at first -- "pf[name=x, port=\"http,https\"]" -- because it
     * is what ends up in the pf rule; if missing we fall back on the "port =" line of the section,
     * which is what the action would use. Empty string when neither is there: it is the case
     * of recidive, and that empty value is not a cosmetic detail but the reason why its pf rule
     * does not load.
     */
    private String portFromConfiguration(String jailName) {
        try {
            java.util.List<Path> file = new ArrayList<>();
            file.add(Paths.get("/usr/local/etc/fail2ban/jail.local"));
            Path d = Paths.get(JAIL_D);
            if (Files.isDirectory(d))
                try (var el = Files.list(d)) {
                    el.filter(f -> f.getFileName().toString().endsWith(".conf")
                                || f.getFileName().toString().endsWith(".local"))
                      .sorted().forEach(file::add);
                }
            String fromAction = "", fromSection = "";
            for (Path f : file) {
                if (!Files.isRegularFile(f)) continue;
                boolean inside = false;
                for (String line : Files.readAllLines(f, java.nio.charset.StandardCharsets.UTF_8)) {
                    String t = line.trim();
                    if (t.startsWith("[") && t.endsWith("]")) { inside = t.equals("[" + jailName + "]"); continue; }
                    if (!inside || t.startsWith("#") || !t.contains("=")) continue;
                    String key = t.substring(0, t.indexOf('=')).trim().toLowerCase();
                    String value = t.substring(t.indexOf('=') + 1).trim();
                    if (key.equals("action") || key.equals("banaction")) {
                        java.util.regex.Matcher m =
                            Pattern.compile("port\\s*=\\s*\"?([^\",\\]]+)").matcher(value);
                        if (m.find()) fromAction = m.group(1).trim();
                    } else if (key.equals("port")) {
                        fromSection = value;
                    }
                }
            }
            return !fromAction.isEmpty() ? fromAction : fromSection;
        } catch (Exception ignore) {
            return "";
        }
    }

    /**
     * The log files a jail watches. A single function, used both by what shows and by what
     * checks.
     *
     * There were two that read the same thing in different ways: the card took the
     * "File list:" line from the output of "status", the filter check asked for "get <jail>
     * logpath" and required a line that STARTED with "/". That output lists the paths
     * preceded by a tree character, so no line starts with "/": the check
     * announced "this jail does not watch a log file" while two lines below, the
     * same card showed the log. Two readings of the same thing always diverge.
     *
     * Here an absolute path is searched for anywhere in the line, and the second source is
     * tried if the first gives nothing.
     */
    java.util.List<String> logPathOf(String jailName) {
        java.util.List<String> out = new ArrayList<>();
        for (String[] args : new String[][] {{"get", jailName, "logpath"}, {"status", jailName}}) {
            try {
                for (String v : pathsIn(client(args)))
                    if (!out.contains(v)) out.add(v);
                if (!out.isEmpty()) return out;
            } catch (Exception ignore) { }
        }
        return out;
    }

    /**
     * The absolute paths contained in a fail2ban-client output.
     *
     * It lives in its own method so that it can be tested: the two outputs it must be extracted
     * from have different forms -- "get <jail> logpath" lists the files preceded by tree
     * characters ("`-", "|-"), "status <jail>" puts them after "File list:" -- and a reading that
     * works on only one of the two is exactly the defect being fixed.
     */
    static java.util.List<String> pathsIn(String output) {
        java.util.List<String> out = new ArrayList<>();
        if (output == null) return out;
        java.util.regex.Matcher m = Pattern.compile("(/[^\\s,]+)").matcher(output);
        while (m.find()) {
            String v = m.group(1).trim();
            // The output also names the command invoked: it is not a watched log.
            if (v.length() <= 1 || v.contains("fail2ban-client") || v.contains("fail2ban-regex")) continue;
            if (!out.contains(v)) out.add(v);
        }
        return out;
    }

    /**
     * The outcome of the examination, with how many jails were really looked at.
     *
     * The count is not a detail: without it, "no problem found" and "I looked at
     * nothing" produce the same empty list and therefore the same green. A check that
     * turns green when it fails is worse than a check that does not exist, because it invites
     * people to stop looking. Whoever reads this outcome must be able to tell the two cases
     * apart, and to do so must be able to count.
     */
    public static class LogReview {
        /** Jails for which we obtained at least one path and looked at it. */
        public final java.util.List<String> reviewed = new ArrayList<>();
        /** Jails that have no log file to watch, or that did not tell us. */
        public final java.util.List<String> withoutLog = new ArrayList<>();
        /** Names that do not pass validation: no command is built on top of them. */
        public final java.util.List<String> skipped = new ArrayList<>();
        public final java.util.List<WrongLog> issues = new ArrayList<>();
    }

    /** A jail and the log that cannot tell it anything. */
    public static class WrongLog {
        public final String jail, log, near, reason;
        WrongLog(String jail, String log, String near, String reason) {
            this.jail = jail; this.log = log; this.near = near; this.reason = reason;
        }
    }

    /**
     * Same form for the two sets before comparing them.
     *
     * pfctl prints the addresses with the mask ("213.209.159.175/32"), Fail2ban lists them
     * bare. Compared as they were, every banned address would have appeared in
     * only one of the two: the check would have flagged a fault everywhere, and a check that
     * always shouts is no longer read.
     */
    static String normalizeAddress(String v) {
        String s = v.trim();
        int sp = s.indexOf(' ');
        if (sp > 0) s = s.substring(0, sp);
        if (s.endsWith("/32")) s = s.substring(0, s.length() - 3);
        if (s.endsWith("/128")) s = s.substring(0, s.length() - 4);
        return s;
    }

    /**
     * Anchor and table read from a ban command. Separated from execution so that it can be
     * tested: it is the only point of the comparison where a wrong expression would not show --
     * it would give "this jail does not use pf" and the comparison would vanish silently instead
     * of failing.
     */
    static PfTarget targetFromCommand(String cmd) {
        if (cmd == null || !cmd.contains("pfctl")) return null;
        java.util.regex.Matcher mt = Pattern.compile("-t\\s+(\\S+)").matcher(cmd);
        if (!mt.find()) return null;
        PfTarget b = new PfTarget();
        b.table = mt.group(1);

        java.util.regex.Matcher ma = Pattern.compile("-a\\s+(\\S+)").matcher(cmd);
        if (ma.find()) { b.anchor = ma.group(1); return b; }

        // No "-a" in the text does not mean no anchor. The action file defines
        //     pfctl = pfctl -a f2b/<name>
        // and fail2ban returns the commands with the placeholders NOT expanded -- it is easy to see in
        // "<iptables> -I ..." -- so the anchor is hidden inside <pfctl> and searching for it in the
        // text never finds it. Looking for the table without an anchor means looking in the main
        // ruleset, where it is not: one would conclude "table does not exist" for every healthy jail.
        //
        // The anchor is derived from the same definitions: the table is "<tablename>-<name>" and
        // the anchor "f2b/<name>", so they share <name>. It is not a guessed convention,
        // it is the reading of the two lines that compose it. It is still a candidate to
        // try, though, not a certainty: whoever reads tries it and sees whether the table answers.
        int dash = b.table.indexOf('-');
        if (dash > 0 && dash < b.table.length() - 1)
            b.stillLikely = "f2b/" + b.table.substring(dash + 1);
        return b;
    }

    static class PfTarget {
        String anchor;          // written in the command: certain
        String stillLikely; // derived from the action's definitions: to be tried
        String table;
    }

    /** The comparison, jail by jail. */
    public static class PfComparison {
        public final java.util.List<JailPf> jails = new ArrayList<>();
        final java.util.Map<String, String> rules = new java.util.HashMap<>();
        /**
         * Addresses Fail2ban believes are banned and pf does not block: they get through.
         *
         * Those present in the table when no rule reads it end up here too:
         * being in the table is a necessary condition, not a sufficient one, and counting them as
         * blocked would be the same mistake as reading "Currently banned" as proof.
         */
        public int totalNotApplied() {
            int n = 0;
            for (JailPf j : jails) {
                if (!j.read) continue;
                n += (!j.ruleVerified || j.rulePresent)
                        ? j.onlyInFail2ban.size() : j.believedBanned.size();
            }
            return n;
        }

        /** Jails whose table is read by no pf rule: they ban into the void. */
        public int totalWithoutRule() {
            int n = 0;
            for (JailPf j : jails) if (j.read && j.ruleVerified && !j.rulePresent) n++;
            return n;
        }
        /**
         * Jails for which nothing could be measured: their silence is not a go-ahead.
         *
         * ALL the ones not read end up here, whatever the reason. The first version
         * counted only read errors and left out the jails for which no pf table
         * was found: the jail of port 443 had a banned address, no check, and
         * the summary said "Consistent". A green that comes from what was not looked at is
         * the defect this card exists to uncover, and it had it inside.
         */
        public int totalUnmeasured() {
            int n = 0;
            for (JailPf j : jails) if (!j.read) n++;
            return n;
        }

        /** Bans declared by Fail2ban for jails we could not verify. */
        public int unverifiedBans() {
            int n = 0;
            for (JailPf j : jails) if (!j.read) n += j.believedBanned.size();
            return n;
        }
    }

    public static class JailPf {
        public String jail = "", anchor = "", table = "", note = "";
        public boolean read, missingTable;
        /** Is there a pf rule that reads this table? Without one, the table blocks nothing. */
        public boolean rulePresent;
        /** The ruleset was really read. Without this, rulePresent means nothing. */
        public boolean ruleVerified;
        public final java.util.List<String> believedBanned = new ArrayList<>();
        public final java.util.List<String> inFirewall = new ArrayList<>();
        public final java.util.List<String> onlyInFail2ban = new ArrayList<>();
        public final java.util.List<String> onlyInPf = new ArrayList<>();
        /** What it really runs to ban. Shown when it could not be verified. */
        public final java.util.List<String> banCommands = new ArrayList<>();
        /** The raw output of "get <jail> actions": the clue when nothing can be derived from it. */
        public String actionsOutput = "";
        public final java.util.List<String> seenActions = new ArrayList<>();
        public final java.util.List<String> discardedActions = new ArrayList<>();
        /** The lines of fail2ban.log and the sections that define the jail: the evidence to read. */
        public String logFail2ban = "", sections = "", dump = "";
        /** Fail2ban did not answer: it is restarting. It is not a fault of this jail. */
        public boolean unreachable;
    }

    public static class FilterCheck {
        public String jail = "", log = "", message = "", output = "";
        public boolean verified;
        public int hooks;
        public long logLines2;
    }

    /** The time limit of a fail2ban command; tests make it shorter. */
    java.time.Duration commandLimit = org.daemoxcp.mail.util.Shell.SERVICE_LIMIT;

    /**
     * A command of fail2ban's, run directly with its arguments apart (no shell) and a time limit; its output, standard
     * error too, trimmed. Until 16/12/2026 it was one line of text given to sh -c, with the jail's name and the address
     * written into it: the checks before kept them to letters, digits and a few signs, but one check missed, or one
     * caller that skipped it, and a name became a command run as root. Until 15/12/2026 the panel also waited for it
     * without a limit: a fail2ban-client that never got an answer from its server held the page's request for good. Out
     * of time it is an error, not an empty answer: "no jail" read from nothing would be a wrong answer.
     */
    String command(String... argv) throws Exception {
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(commandLimit, argv);
        if (r.timedOut())
            throw new java.io.IOException("no answer within " + commandLimit.toSeconds() + " s: " + String.join(" ", argv));
        if (r.exitCode() == -2) throw new java.io.IOException(r.output());
        return r.output().trim();
    }

    /**
     * The answer of fail2ban-client with these arguments, each one a word of its own, within {@link #commandLimit}: a
     * refused connection tried again, and no answer at all an exception, never a value ({@link Fail2banClient}).
     */
    String client(String... args) throws Exception {
        return Fail2banClient.answer(commandLimit, args);
    }

    // Data classes

    public static class JailLiveState {
        public String name;
        public boolean success;
        public String error;
        // Output of the "get" commands
        public String maxretry;
        public String findtime;
        public String bantime;
        public String logpath;
        public String ignoreip;
        public String filter;
        // Full output of "status"
        public String statusRaw;
        // Fields parsed from status (with default 0/null if not available)
        public int currentlyFailed;
        public int totalFailed;
        public int currentlyBanned;
        public int totalBanned;
        public String bannedIpsRaw;
        public String fileListRaw;
    }

    public static class Fail2banStatus {
        public boolean installed;
        public boolean running;
        public List<String> activeJails = new ArrayList<>();
        public List<JailStatus> jails = new ArrayList<>();
        public int totalBanned;
        public int totalBannedTotal;
        public List<BanEvent> recentBans = new ArrayList<>();
        public String error;
    }

    public static class JailStatus {
        public String name;
        public boolean exists;
        public boolean enabled;
        public int currentlyBanned;
        public int totalBanned;
        public int currentlyFailed;
        public int totalFailed;
        public List<String> bannedIps = new ArrayList<>();
        public String logFile;
        /** The ports the jail protects, as fail2ban declares them. Empty = not declared. */
        public String ports = "";
        /** false when fail2ban could not tell them: "not declared" is not "none". */
        public boolean declaredPort;
        /**
         * Does the ban command really use the port, or does it just block the address?
         *
         * Without this distinction it is not known how to read the list of ports. If the command
         * does NOT name them -- the typical case of a pf table -- then the ban applies to
         * the address on all ports, and a list that does not match the real services
         * does no harm: it is decorative. If instead it names them, a wrong list is a hole,
         * because the attacker gets blocked on ports they are not using.
         */
        public boolean banUsesPort;
        public String banCommand = "";
        public String error;
    }

    /**
     * IP currently banned in a specific jail.
     * Immutable record. bannedAt/expiresAt are optional (they can be null
     * if fail2ban does not expose them -- the current 'status' does not include them).
     */
    public record BannedIp(String ip, String jail, boolean active,
                           LocalDateTime bannedAt, LocalDateTime expiresAt) {}

    /**
     * Historical ban/unban event extracted from the fail2ban log.
     */
    public record BanEvent(LocalDateTime timestamp, String action, String jail, String ip) {}

    public static class BanAction {
        public String action;
        public String ip;
        public String jail;
        public boolean success;
        public String message;
        public String output;
    }

    public static class JailConfig {
        public String name;
        public boolean found;
        public boolean enabled;
        public String port;
        public String filter;
        public String logpath;
        public int maxRetry;
        public int findTime;
        public int banTime;
        public String error;
    }

    public static class InstallResult {
        public boolean success;
        public String message;
        public String configPath;
        public String error;
    }

    // ============== PERMABAN (permanent ban via pf, independent from Fail2ban) ==============
    //
    // Architecture:
    //   - File: /var/db/daemoxcp-mail/permaban.list (IP list, one per line)
    //   - pf table: <permaban> persist file ".../permaban.list"
    //   - pf rule:  block in quick from <permaban>
    //
    // Advantages over fail2ban bantime=-1:
    //   - Survives restarts of the panel, fail2ban, server
    //   - Works even if fail2ban is down
    //   - Granular per single IP
    public static final String PERMABAN_DIR  = "/var/db/daemoxcp-mail";
    public static final String PERMABAN_FILE = PERMABAN_DIR + "/permaban.list";
    public static final String PERMABAN_TABLE = "permaban";
    /** The comment lines at the top of the list, and the blank line that separates them from the IPs. */
    public static final String PERMABAN_HEADER = "# Permaban list — managed by DaemoxCP Mail\n"
            + "# The IPs in here are loaded into the pf table <permaban>\n"
            + "# and blocked with the rule: block in quick from <permaban>\n\n";

    public static class IpInfo {
        public String ip;
        public boolean found;
        public String country;         // code (e.g. "RO") -- from geoIP if available, otherwise whois
        public String countryName;     // full name (e.g. "Romania")
        public String region;          // regione/stato (es. "Bucharest")
        public String city;            // city
        public String organization;    // registration org (from whois)
        public String isp;             // ISP (da geoIP)
        public String asn;             // ASN (es. "AS12345")
        public String netRange;        // IP range (from whois)
        public Double latitude;
        public Double longitude;
        public String geoSource;       // "ip-api.com" or "whois" or "both"
        public String rawWhois;
        public String error;
    }
}
