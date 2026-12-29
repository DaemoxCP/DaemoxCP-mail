package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.WholeFile;

/**
 * The mail jails written on the server: jail.local and the panel's filters, and Roundcube's login log they read.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in setup.
 */
public final class Fail2banJailSetup {
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(Fail2banJailSetup.class.getName());


    private final Fail2banManager manager;

    Fail2banJailSetup(Fail2banManager manager) {
        this.manager = manager;
    }

    private static final String FILTER_D = Fail2banManager.FAIL2BAN_DIR + "/filter.d";

    /**
     * The webmail's login log, made if missing and given mode 640 BY the webmail user. The logs folder is that user's
     * (RoundcubeUser): root, which made the file and then ran chown and chmod on its name, followed a link put there in
     * its place and gave the webmail user the file it pointed to (measured on the VM on 2026-12-14 with a test file:
     * /etc/master.passwd would have gone the same way). As that user a link leads only where the user could go anyway.
     * False, said in the log, if it fails.
     */
    static boolean makeLoginLog(Path file, String user, String group) {
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(20),
                RunAs.line(user, group, "/bin/sh", "-c", "umask 027; [ -e \"$1\" ] || : > \"$1\"; chmod 640 \"$1\"",
                        "sh", file.toString()));
        if (r.success()) {
            LOGGER.info("[Fail2banManager] " + file + " is ready for Fail2ban, made by " + user);
            return true;
        }
        LOGGER.warning("[Fail2banManager] " + file + " not made by " + user + ": " + r.outputTrim());
        return false;
    }

    /**
     * Common Roundcube paths on FreeBSD. The first one found wins.
     */
    private static final String[] ROUNDCUBE_CANDIDATE_PATHS = {
        "/usr/local/www/roundcube",
        "/usr/local/www/roundcubemail",
        "/usr/local/share/roundcube",
        "/usr/local/share/roundcubemail",
        "/usr/local/www/apache24/data/roundcube",
        "/usr/local/www/apache24/data/roundcubemail"
    };

    /**
     * Install mail server jails configuration
     */
    public Fail2banManager.InstallResult installMailJails() {
        Fail2banManager.InstallResult result = new Fail2banManager.InstallResult();

        try {
            if (!manager.isInstalled()) {
                result.success = false;
                result.error = I18n.tr("server.f2bm.notInstalled");
                return result;
            }

            // Create jail.d directory if not exists
            Files.createDirectories(Paths.get(Fail2banManager.JAIL_D));

            // Prereq: enable logging in Roundcube and create the userlogins file if missing,
            // otherwise Fail2ban refuses to load the roundcube-auth jail.
            ensureRoundcubeLoggingEnabled();

            // Create mail jails configuration
            String mailJailsConfig = generateMailJailsConfig();
            Path mailJailsPath = Paths.get(Fail2banManager.JAIL_D, "mail.local");
            if (Files.exists(mailJailsPath)) {   // what an administrator set on the jails stays
                String before = Files.readString(mailJailsPath, StandardCharsets.UTF_8);
                mailJailsConfig = keepChosen(before, mailJailsConfig, Fail2banJailSetup::filterThere);
                if (!mailJailsConfig.equals(before)) Files.copy(mailJailsPath, manager.backupCopy(mailJailsPath));
            }
            WholeFile.write(mailJailsPath, mailJailsConfig);

            // Create custom filters if needed
            createCustomFilters();

            // Reload fail2ban
            manager.reload();

            // Writing the configuration and reloading is not finishing the job: the outcome is checked.
            //
            // The reload rereads the files but does NOT restart the jails -- fail2ban-client(1): "reloads the
            // configuration without restarting of the server, the option '--restart' activates
            // completely restarting of affected jails". A jail whose action had FAILED
            // at startup, like recidive with the pf rule rejected by pfctl, does not retry it: it stays
            // with its table and without a rule, and the report would say "installed correctly"
            // while nothing has changed. That is exactly what happened.
            //
            // So the thing that matters is measured -- does each jail have a rule in pf that reads its
            // table? -- and only if it is missing do we go up one step. Without "--unban", which the
            // manual indicates as the option that would instead remove the active bans.
            String restartOutcome = "";
            try {
                int withoutRule = manager.pfCheck.compareBansWithPf().totalWithoutRule();
                if (withoutRule > 0) {
                    org.daemoxcp.mail.util.Shell.Result rs = Fail2banClient.run(
                        java.time.Duration.ofSeconds(60), "reload", "--restart");
                    int after = manager.pfCheck.compareBansWithPf().totalWithoutRule();
                    restartOutcome = " " + I18n.tr("server.f2bm.reloadRecreated", java.util.Map.of("n", String.valueOf(withoutRule))) + " "
                        + (after == 0 ? I18n.tr("server.f2bm.eachHasRule")
                                     : I18n.tr("server.f2bm.someWithout", java.util.Map.of("n", String.valueOf(after))))
                        + (rs.success() ? "" : " " + I18n.tr("server.f2bm.cmdReported", java.util.Map.of("o", String.valueOf(rs.output().trim()))));
                }
            } catch (Exception e) {
                restartOutcome = " " + I18n.tr("server.f2bm.cannotVerifyPf", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSetup", e)));
            }

            result.success = true;
            result.message = I18n.tr("server.f2bm.jailsInstalled") + restartOutcome;
            result.configPath = mailJailsPath.toString();

        } catch (Exception e) {
            result.success = false;
            result.error = I18n.tr("server.f2bm.installFailed", java.util.Map.of("e", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSetup", e)));
        }

        return result;
    }

    /**
     * Auto-detect of the Roundcube installation path.
     * Returns null if no plausible installation is found.
     */
    public String detectRoundcubeInstallPath() {
        for (String p : ROUNDCUBE_CANDIDATE_PATHS) {
            Path candidate = Paths.get(p);
            // Plausible install: has a config/ directory + an index.php (or similar)
            if (Files.isDirectory(candidate)
                && Files.exists(candidate.resolve("config"))
                && (Files.exists(candidate.resolve("index.php"))
                    || Files.exists(candidate.resolve("public_html/index.php")))) {
                return p;
            }
        }
        return null;
    }

    /**
     * The file Roundcube REALLY writes logins to. null if Roundcube is not there.
     *
     * Here it said "userlogins", without an extension, and the roundcube-auth jail watched
     * that. But rcube::write_log() builds the name like this:
     *
     *     $name .= $config->get('log_file_ext', '.log');
     *
     * i.e. it ALWAYS adds an extension, ".log" when not configured otherwise. The
     * panel created and watched a file Roundcube never writes: the jail loaded
     * without errors, stayed at zero attempts forever, and every screen showed it as active.
     * An attack on the webmail would never have been detected.
     *
     * Now: the extension is read from the configuration, and if one of the two files exists and
     * is already written, that one wins -- evidence beats deduction.
     */
    public String getRoundcubeUserloginsPath() {
        String base = detectRoundcubeInstallPath();
        if (base == null) return null;
        String dir = base + "/logs";
        Path withExtension = Paths.get(dir, "userlogins" + roundcubeLogExtension(base));
        Path withoutExtension = Paths.get(dir, "userlogins");
        try {
            if (Files.exists(withExtension) && Files.size(withExtension) > 0) return withExtension.toString();
            if (Files.exists(withoutExtension) && Files.size(withoutExtension) > 0) return withoutExtension.toString();
        } catch (Exception ignore) { }
        // Neither of the two is written: use the name Roundcube would use.
        return withExtension.toString();
    }

    /** The extension of Roundcube's logs: "log_file_ext" if set, otherwise ".log". */
    public String roundcubeLogExtension(String installPath) {
        try {
            Path cfg = Paths.get(installPath + "/config/config.inc.php");
            if (Files.exists(cfg)) {
                String t = Files.readString(cfg, java.nio.charset.StandardCharsets.UTF_8);
                java.util.regex.Matcher m = Pattern.compile(
                        "\\$config\\[['\"]log_file_ext['\"]\\]\\s*=\\s*['\"]([^'\"]*)['\"]").matcher(t);
                if (m.find()) return m.group(1);
            }
        } catch (Exception ignore) { }
        return ".log";
    }

    /**
     * Roundcube has 'log_logins = false' by default -- no login is logged,
     * so its userlogins log (getRoundcubeUserloginsPath) does not exist and Fail2ban
     * refuses to load the "roundcube-auth" jail.
     *
     * This method:
     *  1. Adds the missing logging directives to config.inc.php (idempotent)
     *  2. Creates the empty userlogins file if it does not exist, owned by the webmail user, 640 (makeLoginLog)
     *
     * Best-effort: if Roundcube is not installed or the config file is not writable,
     * the method does not block the install of the jail (fail2ban will report the error anyway).
     */
    public void ensureRoundcubeLoggingEnabled() {
        try {
            String installPath = detectRoundcubeInstallPath();
            if (installPath == null) {
                LOGGER.info("[Fail2banManager] Roundcube not found in any of the standard paths");
                return;
            }
            Path configPath = Paths.get(installPath + "/config/config.inc.php");
            if (!Files.exists(configPath)) {
                LOGGER.warning("[Fail2banManager] Roundcube config not found in " + configPath);
                return;
            }
            String config = Files.readString(configPath, java.nio.charset.StandardCharsets.UTF_8);
            StringBuilder additions = new StringBuilder();

            // log_logins = true (required to log the attempts)
            if (!config.matches("(?s).*\\$config\\[['\"]log_logins['\"]\\]\\s*=.*")) {
                additions.append("\n$config['log_logins'] = true;\n");
            }
            // log_driver = file (make sure it writes to a file, not to syslog)
            if (!config.matches("(?s).*\\$config\\[['\"]log_driver['\"]\\]\\s*=.*")) {
                additions.append("$config['log_driver'] = 'file';\n");
            }
            // explicit log_dir based on the detected install
            if (!config.matches("(?s).*\\$config\\[['\"]log_dir['\"]\\]\\s*=.*")) {
                additions.append("$config['log_dir'] = '" + installPath + "/logs/';\n");
            }

            if (additions.length() > 0) {
                // Backup
                Path bak = manager.backupCopy(configPath);
                Files.copy(configPath, bak);
                WholeFile.write(configPath,
                    config + (config.endsWith("\n") ? "" : "\n")
                        + "\n// === Login logging enabled by DaemoxCP Mail for Fail2ban ===\n"
                        + additions.toString());
                LOGGER.info("[Fail2banManager] Roundcube config updated (log_logins/log_driver/log_dir)");
            }

            // Roundcube's PHP writes it: roundcube after the migration (RoundcubeUser), www before.
            String rcUser = org.daemoxcp.mail.system.RoundcubeUser.runtimeUser();
            String rcGroup = org.daemoxcp.mail.system.RoundcubeUser.runtimeGroup();
            Path logsDir = Paths.get(installPath + "/logs");
            if (!Files.isDirectory(logsDir, LinkOption.NOFOLLOW_LINKS)) {
                // Made here, in the webmail's folder (root's): given to the webmail user at once, like RoundcubeUser does.
                Files.createDirectories(logsDir);
                java.nio.file.attribute.PosixFileAttributeView v = Files.getFileAttributeView(logsDir,
                        java.nio.file.attribute.PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
                java.nio.file.attribute.UserPrincipalLookupService names = logsDir.getFileSystem().getUserPrincipalLookupService();
                v.setOwner(names.lookupPrincipalByName(rcUser));
                v.setGroup(names.lookupPrincipalByGroupName(rcGroup));
                v.setPermissions(java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-x---"));
            }
            // The same name the jail uses and Roundcube will write: a single function.
            Path userlogins = Paths.get(getRoundcubeUserloginsPath());
            makeLoginLog(userlogins, rcUser, rcGroup);

            if (!Files.exists(userlogins)) {
                LOGGER.warning("[Fail2banManager] " + userlogins + " still missing after the setup!");
            }
        } catch (Exception e) {
            LOGGER.log(java.util.logging.Level.WARNING, "[Fail2banManager] ensureRoundcubeLoggingEnabled failed: " + e.getMessage(), e);
        }
    }

    /**
     * Generate mail jails configuration.
     * The Roundcube logpath is determined from the actual install path
     * (auto-detect). If Roundcube is not found, the roundcube-auth section
     * is written anyway with an explanatory comment.
     */
    private String generateMailJailsConfig() {
        String roundcubeLogpath = getRoundcubeUserloginsPath();
        if (roundcubeLogpath == null) {
            roundcubeLogpath = "/usr/local/www/roundcube/logs/userlogins.log";
        }
        return withWebmailPorts(generateMailJailsConfigImpl(roundcubeLogpath), webmailPort());
    }

    /** What the page of a jail changes in its section, and the shape a value must have to be kept. */
    private static final java.util.Map<String, java.util.regex.Pattern> CHOSEN = java.util.Map.of(
            "maxretry", java.util.regex.Pattern.compile("[1-9][0-9]{0,5}"),
            "findtime", java.util.regex.Pattern.compile("[1-9][0-9]{0,9}[smhdw]?"),
            "bantime", java.util.regex.Pattern.compile("-1|[1-9][0-9]{0,9}[smhdw]?"),
            "ignoreip", java.util.regex.Pattern.compile("[0-9A-Za-z:./,_ -]{1,4000}"),
            "filter", java.util.regex.Pattern.compile("[A-Za-z0-9_-]+(?:\\[[A-Za-z0-9_=,\\s-]*\\])?"));

    /**
     * The mail jails written again keep what an administrator set on them: attempts, times, addresses always allowed and
     * filter of each jail, where the file of before holds a value that fail2ban would take. Until 27/12/2026 installing
     * them again, or one of the page's repairs, put the defaults back without a word: an address of the owner's own on
     * the allowed list could be banned from then on. Paths, ports and actions, which the repairs are for, are the new
     * ones. filterThere: whether a filter of that name exists, or the jail would not start. Pure, apart from it.
     */
    static String keepChosen(String before, String fresh, java.util.function.Predicate<String> filterThere) {
        String out = fresh;
        for (String jail : List.of("dovecot", "postfix-auth", "roundcube-auth", "rspamd", "recidive")) {
            String old = section(before, jail);
            if (old == null) continue;
            for (String key : List.of("maxretry", "findtime", "bantime", "filter", "ignoreip")) {
                String value = value(old, key);
                if (value == null || !CHOSEN.get(key).matcher(value).matches()) continue;
                if (key.equals("filter")) value = countingPasswords(value);
                if (key.equals("filter") && !filterThere.test(value.replaceFirst("\\[.*", ""))) continue;
                String now = section(out, jail);
                if (now == null) break;
                String line = key + " = " + value + "\n";
                String changed = value(now, key) != null
                        ? java.util.regex.Pattern.compile("(?m)^" + key + "[ \\t]*=.*\\n").matcher(now)
                                .replaceFirst(java.util.regex.Matcher.quoteReplacement(line))
                        : now.replaceFirst("(?m)^(enabled[ \\t]*=.*\\n)", "$1" + java.util.regex.Matcher.quoteReplacement(line));
                int at = out.indexOf(now);
                out = out.substring(0, at) + changed + out.substring(at + now.length());
            }
        }
        return withTheirs(before, out);
    }

    /** What the panel itself has ever written in a jail of its own: anything else there is somebody's. */
    private static final java.util.Set<String> PANELS_KEYS = java.util.Set.of("enabled", "port", "filter", "logpath", "maxretry", "findtime", "bantime", "action", "ignoreip");
    private static final java.util.regex.Pattern SECTION = java.util.regex.Pattern.compile("(?m)^\\[([^\\]\\n]+)\\][ \\t]*$");
    private static final java.util.regex.Pattern SETTING = java.util.regex.Pattern.compile("(?m)^([A-Za-z_][A-Za-z0-9_.-]*)[ \\t]*=.*(?:\\n[ \\t]+\\S.*)*\\n?");

    /** The jails of somebody's in the panel's file, and the settings of theirs in the panel's jails: they go on as they are. Pure. */
    static String withTheirs(String before, String fresh) {
        String out = fresh;
        java.util.regex.Matcher s = SECTION.matcher(before);
        while (s.find()) {
            String jail = s.group(1), old = section(before, jail), now = section(out, jail);
            if (now == null) {
                out += (out.endsWith("\n") ? "" : "\n") + (out.endsWith("\n\n") ? "" : "\n") + old.stripTrailing() + "\n";
                continue;
            }
            StringBuilder more = new StringBuilder();
            java.util.regex.Matcher k = SETTING.matcher(old);
            while (k.find()) if (!PANELS_KEYS.contains(k.group(1)) && value(now, k.group(1)) == null) more.append(k.group().stripTrailing()).append('\n');
            if (more.isEmpty()) continue;
            int at = out.indexOf(now);
            String body = now.stripTrailing();
            out = out.substring(0, at) + body + "\n" + more + now.substring(Math.min(now.length(), body.length() + 1)) + out.substring(at + now.length());
        }
        return out;
    }

    /** fail2ban's postfix filter in the mode the page called "Medium" until 27/12/2026. */
    private static final java.util.regex.Pattern POSTFIX_MORE =
            java.util.regex.Pattern.compile("postfix\\[\\s*mode\\s*=\\s*more\\s*\\]");

    /**
     * The page's "Medium" level for Postfix was {@code postfix[mode=more]}, said to count the failed sign-ins: that mode
     * counts the refused mail and leaves the passwords out ({@code extra} is the two together), so whoever chose it no
     * longer banned anyone for guessing one. The mode that does what the page said, in its place; any other filter as it
     * is. Measured with fail2ban-regex on the VM. Pure.
     */
    static String countingPasswords(String filter) {
        return filter != null && POSTFIX_MORE.matcher(filter.trim()).matches() ? "postfix[mode=extra]" : filter;
    }

    /** {@link #countingPasswords} in the postfix-auth section of a jail file; the same text when it is not there. Pure. */
    static String withPostfixLevel(String jailFile) {
        StringBuilder out = new StringBuilder(jailFile.length() + 8);
        boolean inside = false;
        for (String line : jailFile.split("(?<=\n)")) {
            if (line.startsWith("[")) inside = line.strip().equals("[postfix-auth]");
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("^(filter[ \\t]*=[ \\t]*)(\\S.*?)([ \\t]*\\n?)$").matcher(line);
            if (inside && m.matches()) line = m.group(1) + countingPasswords(m.group(2)) + m.group(3);
            out.append(line);
        }
        return out.toString();
    }

    /** At startup, on a server where that level had been chosen. Returns whether a file changed: fail2ban must reload. */
    static boolean refreshPostfixLevel() {
        List<Path> files = new java.util.ArrayList<>(List.of(Paths.get(Fail2banManager.FAIL2BAN_DIR, "jail.local")));
        try (java.util.stream.Stream<Path> s = Files.list(Paths.get(Fail2banManager.JAIL_D))) {
            s.filter(p -> p.toString().endsWith(".local") || p.toString().endsWith(".conf")).sorted().forEach(files::add);
        } catch (java.io.IOException e) {
            // no jail.d: jail.local alone
        }
        return refreshPostfixLevel(files, new Fail2banManager());
    }

    static boolean refreshPostfixLevel(List<Path> files, Fail2banManager manager) {
        boolean changed = false;
        for (Path file : files) try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) continue;
            String now = Files.readString(file, StandardCharsets.UTF_8), wanted = withPostfixLevel(now);
            if (wanted.equals(now)) continue;
            Files.copy(file, manager.backupCopy(file));
            org.daemoxcp.mail.system.PanelMarker.replaceKeeping(file, wanted);
            LOGGER.info("[Fail2banJailSetup] DONE: " + file + ": the jail postfix-auth had postfix[mode=more], which does not"
                    + " count the wrong passwords: postfix[mode=extra], which counts them too");
            changed = true;
        } catch (Exception e) {
            LOGGER.warning("[Fail2banJailSetup] Cannot bring " + file + " up to date: " + e.getMessage());
        }
        return changed;
    }

    /** The text of [jail] in a jail file, up to the next section; null if there is none. */
    private static String section(String file, String jail) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?ms)^\\[" + java.util.regex.Pattern.quote(jail)
                + "\\][ \\t]*\\n.*?(?=^\\[|\\z)").matcher(file);
        return m.find() ? m.group() : null;
    }

    /** The value of a key in a section, its continuation lines with it; null if it is not there or is empty. */
    private static String value(String section, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^" + key + "[ \\t]*=[ \\t]*(.*(?:\\n[ \\t]+[^\\s#;=\\[][^=\\n]*)*)")
                .matcher(section);
        if (!m.find()) return null;
        String v = m.group(1).replaceAll("\\s*\\n\\s*", " ").trim();
        return v.isEmpty() ? null : v;
    }

    /** The filter a jail of the mail jails' file has now, without its options; the panel's own when the file does not say. */
    public static String filterOf(String jail) {
        String of = null;
        try {
            String s = section(Files.readString(Paths.get(Fail2banAutoSetup.MAIL_JAILS)), jail);
            of = s == null ? null : value(s, "filter");
        } catch (java.io.IOException e) {
            LOGGER.fine("[Fail2banManager] " + Fail2banAutoSetup.MAIL_JAILS + " not read: " + e.getMessage());
        }
        return of == null ? jail.equals("postfix-auth") ? "postfix-sasl" : jail : of.replaceFirst("\\[.*", "").trim();
    }

    public static boolean filterThere(String name) {
        return Files.exists(Paths.get(FILTER_D, name + ".conf")) || Files.exists(Paths.get(FILTER_D, name + ".local"));
    }

    /** The port the webmail listens on, as the panel's configuration says; empty when it is not known. */
    static String webmailPort() {
        try {
            String port = org.daemoxcp.mail.Main.dbManager == null ? null : org.daemoxcp.mail.Main.dbManager.getRoundcubePort();
            return port == null || port.isBlank() ? "8443" : port.trim();
        } catch (RuntimeException e) {
            return "";
        }
    }

    /**
     * The webmail's jail closes the port the webmail listens on. Until 25/12/2026 it closed 80 and 443 only, and the
     * webmail is on 8443: whoever was banned went on trying passwords there, on a webmail reached straight, without
     * Cloudflare in between. Only the lines as the panel writes them, in that jail's section: ports chosen by an
     * administrator stay.
     */
    static String withWebmailPorts(String mailLocal, String port) {
        if (!port.matches("[0-9]{1,5}")) return mailLocal;
        String ports = port.equals("80") || port.equals("443") ? "http,https" : "http,https," + port;
        StringBuilder out = new StringBuilder(mailLocal.length() + 16);
        boolean inside = false;
        for (String line : mailLocal.split("(?<=\n)")) {
            if (line.startsWith("[")) inside = line.strip().equals("[roundcube-auth]");
            if (inside) line = line.replaceFirst("^(port *= *)http,https(,[0-9]+)?(?=\\s*$)", "$1" + ports)
                    .replaceFirst("^(action *= *pf\\[name=roundcube, port=\")http,https(,[0-9]+)?(?=\"\\]\\s*$)", "$1" + ports);
            out.append(line);
        }
        return out.toString();
    }

    /** At startup, on a server set up before, or whose webmail has changed port. Returns whether the file changed. */
    static boolean refreshWebmailPorts(Path mailLocal, String port) {
        try {
            if (!Files.isRegularFile(mailLocal, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return false;
            String now = Files.readString(mailLocal, java.nio.charset.StandardCharsets.UTF_8);
            String wanted = withWebmailPorts(now, port);
            if (wanted.equals(now)) return false;
            org.daemoxcp.mail.system.PanelMarker.replaceKeeping(mailLocal, wanted);
            LOGGER.info("[Fail2banJailSetup] DONE: " + mailLocal + ": a ban of the webmail's jail closes port " + port + " too");
            return true;
        } catch (java.io.IOException e) {
            LOGGER.warning("[Fail2banJailSetup] Cannot bring " + mailLocal + " up to date: " + e.getMessage());
            return false;
        }
    }

    private String generateMailJailsConfigImpl(String roundcubeLogpath) {
        return ("" + """
            # DaemoxCP Mail - Fail2ban mail jails
            # Written by the panel. What you add here stays, and so do the numbers you change, also when the panel's page
            # installs the jails again: that button writes port, logpath, action and enabled, after a copy of this file.

            # Dovecot (IMAP/POP3 authentication failures)
            [dovecot]
            enabled = true
            port = pop3,pop3s,imap,imaps,submission,465,sieve
            filter = dovecot
            logpath = /var/log/maillog
            maxretry = 5
            findtime = 600
            bantime = 3600
            action = pf[name=dovecot, port="pop3,pop3s,imap,imaps,submission,465,sieve"]

            # Postfix SASL authentication failures
            [postfix-auth]
            enabled = true
            port = smtp,465,submission
            filter = postfix-sasl
            logpath = /var/log/maillog
            maxretry = 5
            findtime = 600
            bantime = 3600
            action = pf[name=postfix, port="smtp,465,submission"]

            # Roundcube webmail authentication failures
            # The file name is NOT assumed: rcube::write_log() always adds
            # the extension ('.log' if log_file_ext is not set), so the path
            # comes from getRoundcubeUserloginsPath(), which reads it from the configuration and
            # prefers the file already written anyway, if there is one.
            [roundcube-auth]
            enabled = true
            port = http,https
            filter = roundcube-auth
            logpath = """ + roundcubeLogpath + """

            maxretry = 5
            findtime = 600
            bantime = 3600
            action = pf[name=roundcube, port="http,https"]

            # Rspamd web UI authentication failures
            [rspamd]
            enabled = true
            port = 11334
            filter = rspamd
            logpath = /var/log/rspamd/rspamd.log
            maxretry = 5
            findtime = 600
            bantime = 3600
            action = pf[name=rspamd, port="11334"]

            # Aggressive repeat offenders
            [recidive]
            enabled = true
            filter = recidive
            logpath = /var/log/fail2ban.log
            maxretry = 3
            findtime = 86400
            bantime = 604800
            # actiontype declared, not inherited. The other jails above pass an explicit
            # port, so the rule pf builds is complete. This one does not: without a port
            # and without actiontype it would take the default "any port $port", with the
            # port inherited from jail.conf's [DEFAULT] — a file the panel neither writes nor
            # checks. If the port is empty there, pf refuses the rule: the table is
            # created anyway and the bans end up in it with nothing reading them. For the jail
            # that bans repeat offenders for seven days it is the worst place for a doubt.
            # Every TCP port, with SSH's in or out as chosen on the panel's Fail2ban page.
            action = """ + " " + SshAndBans.action("recidive", SshAndBans.leftOpen()) + "\n");
    }

    /** The Postfix filter's file name, in fail2ban's filter.d. */
    static final String POSTFIX_FILTER_NAME = "postfix-sasl.conf";

    /**
     * The Postfix filter: one line for every smtpd of Postfix, whatever its syslog name, and every mechanism.
     *
     * <p>Until 16/12/2026 it named postfix/smtpd and postfix/submission/smtpd only, so a password guessed again and
     * again on port 465 (postfix/smtps/smtpd, master.cf's syslog_name) was never counted; and it took the mechanism
     * as {@code \w+}, so CRAM-MD5 and DIGEST-MD5, with their hyphen, were never counted either. Worse, its {@code .*}
     * before the address took the LAST address in brackets on the line, and Postfix logs the user name as it was
     * typed: a name like "x [198.51.100.7]: SASL LOGIN authentication failed" had the failure counted against
     * 198.51.100.7, so anyone could get any address banned. Now the address is the first one in brackets after
     * "warning:", Postfix's client (a host name cannot hold a bracket). All measured on the VM with fail2ban-regex. A
     * mechanism the server does not offer (NTLM, "Invalid authentication mechanism") counts as the others: a client
     * asking for it cannot sign in anyway.
     */
    static final String POSTFIX_FILTER = """
            # DaemoxCP Mail - Postfix SASL filter
            # Every smtpd of Postfix (postfix/smtpd on 25, postfix/submission on 587, postfix/smtps on 465), and every
            # mechanism, with a hyphen too (CRAM-MD5) or one the server does not offer (NTLM). The address is the first
            # one in brackets: the user name comes later on the line, as it was typed, and may hold one too.
            [Definition]
            failregex = ^.*postfix(?:/[\\w.-]+)?/smtpd\\[\\d+\\]: warning: [^\\[\\]]*\\[<HOST>\\]: SASL \\S+ authentication failed.*$

            ignoreregex =
            """;

    /** What every earlier version of the filter held after its first line: the header changed with the name, not this. */
    static final String POSTFIX_FILTER_BEFORE = """
            [Definition]
            failregex = ^.*postfix/smtpd\\[\\d+\\]: warning: .*\\[<HOST>\\]: SASL \\w+ authentication failed.*$
                        ^.*postfix/smtpd\\[\\d+\\]: warning: unknown\\[<HOST>\\]: SASL \\w+ authentication failed.*$
                        ^.*postfix/submission/smtpd\\[\\d+\\]: warning: .*\\[<HOST>\\]: SASL \\w+ authentication failed.*$

            ignoreregex =
            """;

    /**
     * At startup: the Postfix filter of a server set up before 16/12/2026 rewritten as {@link #POSTFIX_FILTER}, with
     * its rights. Only a filter that is still the panel's (its first line aside, what every earlier version wrote): one
     * an administrator changed is left as it is. Returns whether the file changed (fail2ban must reload it).
     */
    static boolean refreshPostfixFilter(Path file) {
        try {
            if (!Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return false;
            String now = Files.readString(file, java.nio.charset.StandardCharsets.UTF_8);
            if (now.equals(POSTFIX_FILTER)) return false;
            int end = now.indexOf('\n');
            String body = now.startsWith("#") && end >= 0 ? now.substring(end + 1) : now;
            if (!body.equals(POSTFIX_FILTER_BEFORE)) {
                LOGGER.info("[Fail2banJailSetup] " + file + " is not the panel's filter as it wrote it: left as it is");
                return false;
            }
            org.daemoxcp.mail.system.PanelMarker.replaceKeeping(file, POSTFIX_FILTER);
            LOGGER.info("[Fail2banJailSetup] DONE: " + file + " counts every smtpd of Postfix now, port 465 too, and"
                    + " every mechanism (CRAM-MD5 too)");
            return true;
        } catch (java.io.IOException e) {
            LOGGER.warning("[Fail2banJailSetup] Cannot bring " + file + " up to date: " + e.getMessage());
            return false;
        }
    }

    /**
     * Create custom filter files for mail services
     */
    private void createCustomFilters() throws Exception {
        Files.createDirectories(Paths.get(FILTER_D));

        // Postfix SASL filter (postfix-sasl.conf)
        Path postfix = Paths.get(FILTER_D, POSTFIX_FILTER_NAME);
        if (Files.exists(postfix)) refreshPostfixFilter(postfix);   // changed by hand, it stays
        else WholeFile.write(postfix, POSTFIX_FILTER);

        // The webmail's and Rspamd's (Fail2banWebFilters): the webmail's beside the package's own file, never over it
        Fail2banWebFilters.rspamdIfMissing(Paths.get(FILTER_D));
        Fail2banWebFilters.refresh(Paths.get(FILTER_D));

        // Readable by all, as the package's filters (until 16/12/2026 "chmod 644 *.conf" through a shell, every filter of
        // the folder)
        Files.setPosixFilePermissions(Paths.get(FILTER_D, POSTFIX_FILTER_NAME),
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
    }
}
