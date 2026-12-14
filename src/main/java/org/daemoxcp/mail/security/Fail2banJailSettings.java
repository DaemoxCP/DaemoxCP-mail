package org.daemoxcp.mail.security;

import java.nio.file.*;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;

/**
 * A jail's settings from the panel (ban time, find time, retries, filter) and the addresses never banned, written
 * in the jail's own file and reloaded.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in settings.
 */
public final class Fail2banJailSettings {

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
            config.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e);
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
                action.message = "Invalid jail name";
                return action;
            }
            // 1. Runtime: apply right away via fail2ban-client (ints are safe)
            manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " set " + jailName + " maxretry " + maxRetry);
            manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " set " + jailName + " findtime " + findTime);
            manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " set " + jailName + " bantime " + banTime);

            // 2. Persistence: also update jail.local so the values survive
            //    a restart of fail2ban
            boolean persisted = persistJailConfig(jailName, maxRetry, findTime, banTime);

            action.success = true;
            action.message = persisted
                ? "Configuration updated and persisted for jail " + jailName
                : "Configuration applied at runtime (could not persist to jail.local)";

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }

        return action;
    }

    /**
     * Applies the same maxRetry/findTime/banTime to ALL currently
     * active jails (so the user does not have to set them one by one).
     * Returns a per-jail report.
     */
    public Fail2banManager.BulkJailConfigResult updateAllJailsConfig(int maxRetry, int findTime, int banTime) {
        Fail2banManager.BulkJailConfigResult res = new Fail2banManager.BulkJailConfigResult();
        Fail2banManager.Fail2banStatus st = manager.getStatus();
        if (!st.installed) { res.error = I18n.tr("server.f2bm.notInstalled"); return res; }
        if (!st.running)   { res.error = I18n.tr("server.f2bm.notRunning"); return res; }
        for (String jail : st.activeJails) {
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
                java.nio.file.Files.writeString(path, newContent, java.nio.charset.StandardCharsets.UTF_8);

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
            java.nio.file.Files.writeString(jailLocal, appended.toString(), java.nio.charset.StandardCharsets.UTF_8);
            reloadFail2banQuiet();
            return true;
        } catch (Exception e) {
            System.err.println("[Fail2banManager] persistJailConfig failed: " + e.getMessage());
            return false;
        }
    }

    /** Reload fail2ban ignoring errors (best-effort after a file change). */
    private void reloadFail2banQuiet() {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder(Fail2banManager.FAIL2BAN_CLIENT, "reload");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            p.waitFor(15, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {}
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

                // Backup before writing
                java.nio.file.Files.copy(path,
                    manager.backupCopy(path));

                String newContent = content.substring(0, sectionStart) + updated + content.substring(sectionEnd);
                java.nio.file.Files.writeString(path, newContent, java.nio.charset.StandardCharsets.UTF_8);

                reloadFail2banQuiet();
                r.success = true;
                r.message = I18n.tr("server.f2bm.filterUpdated", java.util.Map.of("f", String.valueOf(newFilter), "file", String.valueOf(path.getFileName())));
                return r;
            }
            r.success = false;
            r.message = I18n.tr("server.f2bm.sectionNotFound", java.util.Map.of("j", String.valueOf(jailName)));
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }
        return r;
    }

    /**
     * List of the IPs currently in the whitelist (ignoreip) for a specific jail,
     * at runtime (via fail2ban-client get).
     */
    public java.util.List<String> getIgnoreIps(String jailName) {
        java.util.List<String> ips = new java.util.ArrayList<>();
        if (!manager.isValidJailName(jailName)) return ips;
        try {
            String out = manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " get " + jailName + " ignoreip");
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
     * Applied at runtime (fail2ban-client) AND persistently (jail.local DEFAULT
     * section, so it applies to all jails at the next restart).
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
            manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " set " + jailName + " addignoreip " + ip);
            // 2. Persistence: append to ignoreip in the [jailName] section of jail.local
            persistIgnoreIpAdd(jailName, ip);
            r.success = true;
            r.message = I18n.tr("server.f2bm.ignoreAdded", java.util.Map.of("ip", String.valueOf(ip), "j", String.valueOf(jailName)));
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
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
            manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " set " + jailName + " delignoreip " + ip);
            persistIgnoreIpRemove(jailName, ip);
            r.success = true;
            r.message = I18n.tr("server.f2bm.ignoreRemoved", java.util.Map.of("ip", String.valueOf(ip), "j", String.valueOf(jailName)));
        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.f2bm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
        }
        return r;
    }

    /** IP/CIDR validation (basic v4 and v6, no shell metachars). */
    private boolean isValidIpOrCidr(String s) {
        if (s == null || s.isBlank()) return false;
        // Only characters allowed for IPv4/IPv6/CIDR
        return s.matches("^[0-9a-fA-F:.]+(/[0-9]{1,3})?$");
    }

    /** Adds ip to ignoreip of the [jailName] section in jail.local (idempotent). */
    private void persistIgnoreIpAdd(String jailName, String ip) {
        try {
            java.nio.file.Path path = findJailConfigFile(jailName);
            if (path == null) return;
            String content = java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8);
            String marker = "[" + jailName + "]";
            int sectionStart = content.indexOf(marker);
            if (sectionStart < 0) return;
            int next = content.indexOf("\n[", sectionStart + marker.length());
            int sectionEnd = (next < 0) ? content.length() : next + 1;
            String section = content.substring(sectionStart, sectionEnd);

            // Find the existing ignoreip line
            java.util.regex.Pattern p = java.util.regex.Pattern.compile(
                "(?m)^(\\s*)ignoreip\\s*=\\s*(.*)$");
            java.util.regex.Matcher m = p.matcher(section);
            String updated;
            if (m.find()) {
                String existing = m.group(2).trim();
                if (existing.contains(ip)) return; // already present
                String indent = m.group(1);
                String newVal = existing.isEmpty() ? ip : existing + " " + ip;
                updated = m.replaceFirst(java.util.regex.Matcher.quoteReplacement(
                    indent + "ignoreip = " + newVal));
            } else {
                // Add the key
                updated = setOrAddKey(section, "ignoreip", ip);
            }
            // Backup
            java.nio.file.Files.copy(path,
                manager.backupCopy(path));
            String newContent = content.substring(0, sectionStart) + updated + content.substring(sectionEnd);
            java.nio.file.Files.writeString(path, newContent, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ignored) {}
    }

    /** Removes ip from ignoreip of the [jailName] section in jail.local. */
    private void persistIgnoreIpRemove(String jailName, String ip) {
        try {
            java.nio.file.Path path = findJailConfigFile(jailName);
            if (path == null) return;
            String content = java.nio.file.Files.readString(path, java.nio.charset.StandardCharsets.UTF_8);
            String marker = "[" + jailName + "]";
            int sectionStart = content.indexOf(marker);
            if (sectionStart < 0) return;
            int next = content.indexOf("\n[", sectionStart + marker.length());
            int sectionEnd = (next < 0) ? content.length() : next + 1;
            String section = content.substring(sectionStart, sectionEnd);

            java.util.regex.Pattern p = java.util.regex.Pattern.compile(
                "(?m)^(\\s*)ignoreip\\s*=\\s*(.*)$");
            java.util.regex.Matcher m = p.matcher(section);
            if (!m.find()) return;
            String existing = m.group(2).trim();
            String newVal = java.util.Arrays.stream(existing.split("\\s+"))
                .filter(s -> !s.equals(ip))
                .collect(java.util.stream.Collectors.joining(" "));
            String indent = m.group(1);
            String updated = m.replaceFirst(java.util.regex.Matcher.quoteReplacement(
                newVal.isEmpty()
                    ? "# ignoreip removed by the panel (was: " + existing + ")"
                    : indent + "ignoreip = " + newVal));
            // Backup
            java.nio.file.Files.copy(path,
                manager.backupCopy(path));
            String newContent = content.substring(0, sectionStart) + updated + content.substring(sectionEnd);
            java.nio.file.Files.writeString(path, newContent, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ignored) {}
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
