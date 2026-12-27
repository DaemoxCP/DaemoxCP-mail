package org.daemoxcp.mail.security;

import java.nio.file.*;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.WholeFile;

/**
 * A jail's settings from the panel (ban time, find time, retries, filter) and the addresses never banned, written
 * in the jail's own file and reloaded.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in settings.
 */
public final class Fail2banJailSettings {
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(Fail2banJailSettings.class.getName());


    private final Fail2banManager manager;

    Fail2banJailSettings(Fail2banManager manager) {
        this.manager = manager;
    }


    // Default ban settings
    private static final int DEFAULT_BAN_TIME = 3600;      // 1 hour
    private static final int DEFAULT_FIND_TIME = 600;      // 10 minutes
    private static final int DEFAULT_MAX_RETRY = 5;

    /** Standard path of jail.local on a FreeBSD pkg installation. */
    private static final String JAIL_LOCAL_PATH = "/usr/local/etc/fail2ban/jail.local";

    /**
     * Get jail configuration
     */
    public Fail2banManager.JailConfig getJailConfig(String jailName) {
        Fail2banManager.JailConfig config = new Fail2banManager.JailConfig();
        config.name = jailName;

        try {
            // Look for the [jailName] section in ALL the possible files:
            //   1. /usr/local/etc/fail2ban/jail.local                     (main jail file)
            //   2. /usr/local/etc/fail2ban/jail.d/*.local                 (additional jails in jail.d)
            //   3. /usr/local/etc/fail2ban/jail.d/*.conf                  (same, but .conf)
            // Stop at the first file where [jailName] is found.
            java.util.List<Path> candidates = new java.util.ArrayList<>();
            candidates.add(Paths.get(Fail2banManager.JAIL_LOCAL));
            try {
                Path jailDir = Paths.get(Fail2banManager.JAIL_D);
                if (Files.isDirectory(jailDir)) {
                    try (java.util.stream.Stream<Path> stream = Files.list(jailDir)) {
                        stream.filter(p -> {
                                String n = p.getFileName().toString();
                                return n.endsWith(".local") || n.endsWith(".conf");
                            })
                            .forEach(candidates::add);
                    }
                }
            } catch (Exception ignored) {}

            Pattern sectionPattern = Pattern.compile(
                "\\[" + Pattern.quote(jailName) + "\\]([^\\[]+)",
                Pattern.CASE_INSENSITIVE
            );

            for (Path candidate : candidates) {
                if (!Files.exists(candidate)) continue;
                String jailContent = Files.readString(candidate);
                java.util.regex.Matcher matcher = sectionPattern.matcher(jailContent);
                if (matcher.find()) {
                    String section = matcher.group(1);
                    config.found = true;

                    // Parse values
                    config.enabled = parseConfigBool(section, "enabled");
                    config.port = parseConfigValue(section, "port");
                    config.filter = parseConfigValue(section, "filter");
                    config.logpath = parseConfigValue(section, "logpath");
                    config.maxRetry = parseConfigInt(section, "maxretry", DEFAULT_MAX_RETRY);
                    config.findTime = parseConfigInt(section, "findtime", DEFAULT_FIND_TIME);
                    config.banTime = parseConfigInt(section, "bantime", DEFAULT_BAN_TIME);
                    break;
                }
            }

        } catch (Exception e) {
            config.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSettings", e);
        }

        return config;
    }

    /**
     * Update jail configuration
     */
    public Fail2banManager.BanAction updateJailConfig(String jailName, int maxRetry, int findTime, int banTime) {
        Fail2banManager.BanAction action = new Fail2banManager.BanAction();
        action.action = "update_config";
        action.jail = jailName;

        try {
            // SECURITY: validate jail name before shell concatenation
            if (!manager.isValidJailName(jailName)) {
                action.success = false;
                action.message = I18n.tr("server.f2bm.badJail");
                return action;
            }
            // 1. Runtime: apply right away via fail2ban-client
            manager.client("set", jailName, "maxretry", String.valueOf(maxRetry));
            manager.client("set", jailName, "findtime", String.valueOf(findTime));
            manager.client("set", jailName, "bantime", String.valueOf(banTime));

            // 2. Persistence: also update jail.local so the values survive
            //    a restart of fail2ban
            boolean persisted = persistJailConfig(jailName, maxRetry, findTime, banTime);

            action.success = true;
            action.message = persisted
                ? I18n.tr("server.f2bm.configSaved", java.util.Map.of("j", jailName))
                : I18n.tr("server.f2bm.configRuntimeOnly");

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSettings", e)));
        }

        return action;
    }

    /**
     * Applies the same maxRetry/findTime/banTime to the currently active jails (so the user does not
     * have to set them one by one), except recidive: it counts the bans of the others over a day and bans for a
     * week, and with their values it would stop doing it. Returns a per-jail report.
     */
    public Fail2banManager.BulkJailConfigResult updateAllJailsConfig(int maxRetry, int findTime, int banTime) {
        Fail2banManager.BulkJailConfigResult res = new Fail2banManager.BulkJailConfigResult();
        Fail2banManager.Fail2banStatus st = manager.getStatus();
        if (!st.installed) { res.error = I18n.tr("server.f2bm.notInstalled"); return res; }
        if (!st.running)   { res.error = I18n.tr("server.f2bm.notRunning"); return res; }
        for (String jail : st.activeJails) {
            if (jail.equals("recidive")) continue;
            Fail2banManager.BanAction a = updateJailConfig(jail, maxRetry, findTime, banTime);
            res.results.add(new Fail2banManager.JailConfigOutcome(jail, a.success, a.message));
            if (a.success) res.successCount++; else res.failCount++;
        }
        res.success = res.failCount == 0;
        return res;
    }

    /**
     * Updates the maxretry/findtime/bantime values in jail.local for the
     * [jailName] section. Creates the lines if missing. Leaves all the rest of the file
     * intact (including comments and other sections).
     *
     * Returns true if the file was written successfully.
     */
    private boolean persistJailConfig(String jailName, int maxRetry, int findTime, int banTime) {
        try {
            // Look for the [jailName] section in all possible config files and modify
            // the one where it is found. If not found, return false (the caller will decide).
            java.util.List<java.nio.file.Path> candidates = new java.util.ArrayList<>();
            candidates.add(java.nio.file.Paths.get(JAIL_LOCAL_PATH));
            try {
                java.nio.file.Path jailDir = java.nio.file.Paths.get(Fail2banManager.JAIL_D);
                if (java.nio.file.Files.isDirectory(jailDir)) {
                    try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.list(jailDir)) {
                        s.filter(p -> {
                            String n = p.getFileName().toString();
                            return n.endsWith(".local") || n.endsWith(".conf");
                        }).forEach(candidates::add);
                    }
                }
            } catch (Exception ignored) {}

            String marker = "[" + jailName + "]";
            for (java.nio.file.Path path : candidates) {
                if (!java.nio.file.Files.exists(path)) continue;
                String content = java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8);
                int sectionStart = content.indexOf(marker);
                if (sectionStart < 0) continue;

                int next = content.indexOf("\n[", sectionStart + marker.length());
                int sectionEnd = (next < 0) ? content.length() : next + 1;

                String section = content.substring(sectionStart, sectionEnd);
                String updated = section;
                updated = setOrAddKey(updated, "maxretry", String.valueOf(maxRetry));
                updated = setOrAddKey(updated, "findtime", String.valueOf(findTime));
                updated = setOrAddKey(updated, "bantime",  String.valueOf(banTime));

                String newContent = content.substring(0, sectionStart) + updated + content.substring(sectionEnd);
                WholeFile.write(path, newContent);

                reloadFail2banQuiet();
                return true;
            }

            // Fallback: the [jailName] section does not exist in ANY editable file
            // (this happens for jails like dovecot/postfix-auth defined only in /usr/local/etc/fail2ban/jail.conf,
            // the package's file, which should not be touched).
            // -> We create/append the section in jail.local: it is the pattern fail2ban recommends to
            //   override the jail.conf defaults without modifying it.
            java.nio.file.Path jailLocal = java.nio.file.Paths.get(JAIL_LOCAL_PATH);
            StringBuilder appended = new StringBuilder();
            if (java.nio.file.Files.exists(jailLocal)) {
                String existing = java.nio.file.Files.readString(jailLocal, java.nio.charset.StandardCharsets.UTF_8);
                appended.append(existing);
                if (!existing.endsWith("\n")) appended.append("\n");
                appended.append("\n");
            } else {
                // Also create the parent directories if necessary
                try { java.nio.file.Files.createDirectories(jailLocal.getParent()); } catch (Exception ignored) {}
                appended.append("# Generated by the panel\n\n");
            }
            appended.append("[").append(jailName).append("]\n");
            appended.append("enabled  = true\n");
            appended.append("maxretry = ").append(maxRetry).append("\n");
            appended.append("findtime = ").append(findTime).append("\n");
            appended.append("bantime  = ").append(banTime).append("\n");
            WholeFile.write(jailLocal, appended.toString());
            reloadFail2banQuiet();
            return true;
        } catch (Exception e) {
            LOGGER.warning("[Fail2banManager] persistJailConfig failed: " + e.getMessage());
            return false;
        }
    }

    /** Reload fail2ban ignoring errors (best-effort after a file change). */
    private void reloadFail2banQuiet() {
        Fail2banClient.run(java.time.Duration.ofSeconds(15), "reload");
    }

    /**
     * Changes the value of "filter = ..." in a jail (with automatic backup).
     * Example: setJailFilter("postfix-auth", "postfix[mode=aggressive]").
     *
     * Looks for the [jailName] section in jail.local and jail.d/*.local|conf, backs up
     * the modified file, writes the new value, reloads fail2ban.
     */
    public Fail2banManager.BanAction setJailFilter(String jailName, String newFilter) {
        Fail2banManager.BanAction r = new Fail2banManager.BanAction();
        r.action = "set_filter";
        r.jail = jailName;
        if (!manager.isValidJailName(jailName)) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badJail");
            return r;
        }
        // Validation: the filter name must be alphanumeric, with dash/underscore,
        // and optionally "[mode=xxx]" as an option. NO shell metachars.
        if (newFilter == null || newFilter.isBlank()
                || !newFilter.matches("^[a-zA-Z0-9_\\-]+(?:\\[[a-zA-Z0-9_=,\\-\\s]*\\])?$")) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badFilter");
            return r;
        }
        try {
            // Search all the possible files
            java.util.List<java.nio.file.Path> candidates = new java.util.ArrayList<>();
            candidates.add(java.nio.file.Paths.get(JAIL_LOCAL_PATH));
            try {
                java.nio.file.Path jd = java.nio.file.Paths.get(Fail2banManager.JAIL_D);
                if (java.nio.file.Files.isDirectory(jd)) {
                    try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.list(jd)) {
                        s.filter(p -> {
                            String n = p.getFileName().toString();
                            return n.endsWith(".local") || n.endsWith(".conf");
                        }).forEach(candidates::add);
                    }
                }
            } catch (Exception ignored) {}

            String marker = "[" + jailName + "]";
            for (java.nio.file.Path path : candidates) {
                if (!java.nio.file.Files.exists(path)) continue;
                String content = java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8);
                int sectionStart = content.indexOf(marker);
                if (sectionStart < 0) continue;
                int next = content.indexOf("\n[", sectionStart + marker.length());
                int sectionEnd = (next < 0) ? content.length() : next + 1;

                String section = content.substring(sectionStart, sectionEnd);
                String updated = setOrAddKey(section, "filter", newFilter);
                boolean active = answers(jailName);

                // Backup before writing
                java.nio.file.Files.copy(path,
                    manager.backupCopy(path));

                String newContent = content.substring(0, sectionStart) + updated + content.substring(sectionEnd);
                WholeFile.write(path, newContent);

                // A filter that is not there, or that fail2ban cannot read: the reload skips the jail, and may still say it
                // went well. A jail that answered and does not any more has refused it: the file goes back.
                org.daemoxcp.mail.util.Shell.Result reload = Fail2banClient.run(java.time.Duration.ofSeconds(15), "reload");
                if (!reload.success() || (active && !answers(jailName))) {
                    WholeFile.write(path, content);
                    reloadFail2banQuiet();
                    r.success = false;
                    r.message = I18n.tr("server.f2bm.filterRefused", java.util.Map.of("f", newFilter, "o", reload.outputTrim()));
                    return r;
                }
                r.success = true;
                r.message = I18n.tr("server.f2bm.filterUpdated", java.util.Map.of("f", String.valueOf(newFilter), "file", String.valueOf(path.getFileName())));
                return r;
            }
            r.success = false;
            r.message = I18n.tr("server.f2bm.sectionNotFound", java.util.Map.of("j", String.valueOf(jailName)));
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSettings", e)));
        }
        return r;
    }

    private static boolean answers(String jail) {
        return Fail2banClient.run(java.time.Duration.ofSeconds(15), "status", jail).success();
    }

    /**
     * List of the IPs currently in the whitelist (ignoreip) for a specific jail,
     * at runtime (via fail2ban-client get).
     */
    public java.util.List<String> getIgnoreIps(String jailName) {
        java.util.List<String> ips = new java.util.ArrayList<>();
        if (!manager.isValidJailName(jailName)) return ips;
        try {
            String out = manager.client("get", jailName, "ignoreip");
            if (out == null) return ips;
            // The output typically has one line per IP, possibly prefixed with "|-" or "`-"
            for (String line : out.split("\\r?\\n")) {
                String t = line.trim().replaceAll("^[`|]-\\s*", "").replaceAll("^[|]\\s*", "");
                if (t.isEmpty() || t.startsWith("|") || t.startsWith("`")) continue;
                // Skip header lines like "No IP address/network is ignored"
                if (t.toLowerCase().contains("no ip") || t.toLowerCase().contains("ignored:")) continue;
                // Keep only things that look like IP/CIDR
                if (t.matches("^[0-9a-fA-F:.]+(/[0-9]+)?$")) ips.add(t);
            }
        } catch (Exception ignored) {}
        return ips;
    }

    /**
     * Adds an IP/CIDR to a jail's whitelist.
     * Applied at runtime (fail2ban-client) AND persistently (the jail's own section).
     */
    public Fail2banManager.BanAction addIgnoreIp(String jailName, String ip) {
        Fail2banManager.BanAction r = new Fail2banManager.BanAction();
        r.action = "add_ignoreip";
        r.jail = jailName;
        r.ip = ip;
        if (!manager.isValidJailName(jailName)) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badJail");
            return r;
        }
        if (!isValidIpOrCidr(ip)) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badIp");
            return r;
        }
        try {
            // 1. Runtime
            manager.client("set", jailName, "addignoreip", ip);
            // 2. Persistence: in the jail's own section
            r.success = persistIgnored(jailName, ip, true);
            var names = java.util.Map.of("ip", String.valueOf(ip), "j", String.valueOf(jailName));
            r.message = r.success ? I18n.tr("server.f2bm.ignoreAdded", names) : I18n.tr("server.f2bm.ignoreAddedNotSaved", names);
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSettings", e)));
        }
        return r;
    }

    /**
     * Removes an IP/CIDR from a jail's whitelist.
     */
    public Fail2banManager.BanAction removeIgnoreIp(String jailName, String ip) {
        Fail2banManager.BanAction r = new Fail2banManager.BanAction();
        r.action = "remove_ignoreip";
        r.jail = jailName;
        r.ip = ip;
        if (!manager.isValidJailName(jailName)) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badJail");
            return r;
        }
        if (!isValidIpOrCidr(ip)) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.badIp");
            return r;
        }
        try {
            manager.client("set", jailName, "delignoreip", ip);
            r.success = persistIgnored(jailName, ip, false);
            var names = java.util.Map.of("ip", String.valueOf(ip), "j", String.valueOf(jailName));
            r.message = r.success ? I18n.tr("server.f2bm.ignoreRemoved", names) : I18n.tr("server.f2bm.ignoreRemovedNotSaved", names);
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banJailSettings", e)));
        }
        return r;
    }

    /** IP/CIDR validation (basic v4 and v6, no shell metachars). */
    private boolean isValidIpOrCidr(String s) {
        if (s == null || s.isBlank()) return false;
        // Only characters allowed for IPv4/IPv6/CIDR
        return s.matches("^[0-9a-fA-F:.]+(/[0-9]{1,3})?$");
    }

    /**
     * The always allowed addresses of a jail written in its section, so that they are still there after a reload; false
     * when they could not be. Until 1.0.9 an address was looked for as a piece of text, so 10.0.0.1 was not saved when
     * 10.0.0.10 was there; a jail without a section of its own was skipped in silence; and a section that got its first
     * ignoreip line lost the addresses of [DEFAULT], this server's own among them. The message said "persistent" all the
     * same, and the address came back to be banned at the next reload (found on 27/12/2026).
     */
    private boolean persistIgnored(String jailName, String ip, boolean add) {
        try {
            java.util.List<String> inForce = getIgnoreIps(jailName);
            java.nio.file.Path path = findJailConfigFile(jailName);
            if (path == null) path = java.nio.file.Paths.get(JAIL_LOCAL_PATH);
            boolean there = java.nio.file.Files.exists(path);
            String content = there ? java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8) : "";
            String next = withIgnored(content, jailName, ip, add, inForce);
            if (next.equals(content)) return true;
            if (there) java.nio.file.Files.copy(path, manager.backupCopy(path));
            WholeFile.write(path, next);
            return true;
        } catch (Exception e) {
            LOGGER.warning("[Fail2banManager] ignoreip of " + jailName + " not saved: " + e.getMessage());
            return false;
        }
    }

    /**
     * The same file with ip among the always allowed addresses of the jail, or no more among them. The list starts from the
     * section's own line; without one, from what fail2ban has in force, which is what [DEFAULT] gives it. Pure.
     */
    static String withIgnored(String content, String jailName, String ip, boolean add, java.util.List<String> inForce) {
        String marker = "[" + jailName + "]";
        int start = content.indexOf(marker);
        String before = start < 0 ? content + (content.isEmpty() || content.endsWith("\n") ? "" : "\n") + (content.isEmpty() ? "" : "\n") : content.substring(0, start);
        int next = start < 0 ? -1 : content.indexOf("\n[", start + marker.length());
        String section = start < 0 ? marker + "\n" : content.substring(start, next < 0 ? content.length() : next + 1);
        String after = next < 0 ? "" : content.substring(next + 1);

        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^([ \\t]*)ignoreip[ \\t]*=[ \\t]*(.*)$").matcher(section);
        boolean line = m.find();
        java.util.LinkedHashSet<String> list = new java.util.LinkedHashSet<>(line
                ? java.util.Arrays.asList(m.group(2).trim().split("[\\s,]+")) : inForce);
        list.remove("");
        boolean had = list.stream().anyMatch(a -> sameAddress(a, ip));
        if (!add) list.removeIf(a -> sameAddress(a, ip));
        else if (!had) list.add(ip);
        if (line && had == add) return content;
        String value = "ignoreip = " + String.join(" ", list);
        int head = section.indexOf('\n') + 1;
        if (line) section = section.substring(0, m.start()) + m.group(1) + value + section.substring(m.end());
        else section = head == 0 ? section + "\n" + value + "\n" : section.substring(0, head) + value + "\n" + section.substring(head);
        return before + section + after;
    }

    /** The same address or network, however it is written: fail2ban answers 127.0.0.0/8 for a file's 127.0.0.1/8. */
    static boolean sameAddress(String a, String b) {
        if (a.equalsIgnoreCase(b)) return true;
        String x = Fail2banManager.normalizeAddress(a), y = Fail2banManager.normalizeAddress(b);
        int i = x.indexOf('/'), j = y.indexOf('/');
        if ((i < 0) != (j < 0) || (i >= 0 && !x.substring(i).equals(y.substring(j)))) return false;
        java.net.InetAddress network = CloudflareRanges.address(i < 0 ? x : x.substring(0, i));
        return network != null && CloudflareRanges.inCidr(network.getAddress(), i >= 0 ? y : y + "/" + network.getAddress().length * 8);
    }

    /** Finds the config file that contains the [jailName] section. */
    private java.nio.file.Path findJailConfigFile(String jailName) {
        java.util.List<java.nio.file.Path> candidates = new java.util.ArrayList<>();
        candidates.add(java.nio.file.Paths.get(JAIL_LOCAL_PATH));
        try {
            java.nio.file.Path jd = java.nio.file.Paths.get(Fail2banManager.JAIL_D);
            if (java.nio.file.Files.isDirectory(jd)) {
                try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.list(jd)) {
                    s.filter(p -> {
                        String n = p.getFileName().toString();
                        return n.endsWith(".local") || n.endsWith(".conf");
                    }).forEach(candidates::add);
                }
            }
        } catch (Exception ignored) {}
        String marker = "[" + jailName + "]";
        for (java.nio.file.Path path : candidates) {
            try {
                if (java.nio.file.Files.exists(path)
                        && java.nio.file.Files.readString(path).contains(marker)) {
                    return path;
                }
            } catch (Exception ignored) {}
        }
        return null;
    }

    /**
     * Replaces a "key = ..." line in the section (regex-based, preserves
     * indentation). If the key does not exist it adds it at the end, before the
     * next section.
     */
    private String setOrAddKey(String section, String key, String value) {
        java.util.regex.Pattern p = java.util.regex.Pattern.compile(
            "(?m)^(\\s*)" + java.util.regex.Pattern.quote(key) + "\\s*=.*$"
        );
        java.util.regex.Matcher m = p.matcher(section);
        if (m.find()) {
            String indent = m.group(1) == null ? "" : m.group(1);
            return m.replaceFirst(java.util.regex.Matcher.quoteReplacement(indent + key + " = " + value));
        } else {
            // Append before trailing newline (if the section ends with \n) or append directly
            if (section.endsWith("\n")) {
                return section + key + " = " + value + "\n";
            } else {
                return section + "\n" + key + " = " + value + "\n";
            }
        }
    }

    private String parseConfigValue(String section, String key) {
        Pattern pattern = Pattern.compile("^\\s*" + key + "\\s*=\\s*(.+)$", Pattern.MULTILINE | Pattern.CASE_INSENSITIVE);
        java.util.regex.Matcher matcher = pattern.matcher(section);
        return matcher.find() ? matcher.group(1).trim() : null;
    }

    private boolean parseConfigBool(String section, String key) {
        String value = parseConfigValue(section, key);
        return value != null && (value.equalsIgnoreCase("true") || value.equalsIgnoreCase("yes") || value.equals("1"));
    }

    private int parseConfigInt(String section, String key, int defaultValue) {
        String value = parseConfigValue(section, key);
        if (value != null) {
            try {
                return Integer.parseInt(value.replaceAll("[^0-9]", ""));
            } catch (NumberFormatException e) {
                // Handle time formats like "1h", "30m"
                if (value.endsWith("h")) {
                    return Integer.parseInt(value.replace("h", "")) * 3600;
                } else if (value.endsWith("m")) {
                    return Integer.parseInt(value.replace("m", "")) * 60;
                } else if (value.endsWith("d")) {
                    return Integer.parseInt(value.replace("d", "")) * 86400;
                }
            }
        }
        return defaultValue;
    }
}
