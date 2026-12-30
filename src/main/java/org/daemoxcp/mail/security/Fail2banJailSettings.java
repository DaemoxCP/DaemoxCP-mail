package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.JailDump;
import org.daemoxcp.mail.system.JailSection;
import org.daemoxcp.mail.util.DiskCopy;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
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

    /** The administrator's files, and fail2ban-client; variables only for the tests. */
    static Path jailLocal = Path.of(Fail2banManager.JAIL_LOCAL), jailFolder = Path.of(Fail2banManager.JAIL_D);
    static java.util.function.Function<List<String>, Shell.Result> client =
            arguments -> Fail2banClient.run(java.time.Duration.ofSeconds(30), arguments.toArray(new String[0]));

    /**
     * The files that may have a jail's section, the one that wins first: fail2ban reads jail.d's .conf, then jail.local, then
     * jail.d's .local, and the last one it reads counts. Until 29/12/2026 jail.local came first: with the section in a file
     * of jail.d too, what the page saved changed nothing.
     */
    private static List<Path> files() throws IOException {
        List<Path> local = new ArrayList<>(), conf = new ArrayList<>();
        if (Files.isDirectory(jailFolder)) try (java.util.stream.Stream<Path> s = Files.list(jailFolder)) {
            s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                if (p.toString().endsWith(".local")) local.add(p);
                else if (p.toString().endsWith(".conf")) conf.add(p);
            });
        }
        local.add(jailLocal);
        local.addAll(conf);
        return local;
    }

    /** The file whose section of this jail counts; null when none has one. */
    private static Path file(String jail) throws IOException {
        for (Path p : files()) if (Files.isRegularFile(p) && JailSection.has(FileText.read(p), jail)) return p;
        return null;
    }

    /** What the section says of a key, without a comment after it; null when it says nothing. */
    private static String own(String text, String jail, String key) {
        List<String> value = JailSection.value(text, jail, key);
        return value == null ? null : String.join(" ", value).replaceFirst("\\s;.*", "").strip();
    }

    /**
     * A number of the jail: what fail2ban reads in all of its files, or the section alone when it does not start this jail.
     * A time may be written 10m, 1h or 1d 12h, and fail2ban itself says how many seconds that is; -1 is for ever. Until
     * 29/12/2026 the page showed 1 for 1h, and saving the form made it one second.
     */
    private static int number(java.util.Map<String, List<String>> read, String own, String key, int otherwise) {
        List<String> all = read == null ? null : read.get(key);
        String value = all == null || all.isEmpty() ? own : all.getLast();
        if (value == null || value.isEmpty()) return otherwise;
        if (!value.matches("-?[0-9]{1,18}")) {
            Shell.Result r = client.apply(List.of("--str2sec", value));
            value = r.success() ? r.outputTrim() : "";
        }
        return value.matches("-?[0-9]{1,18}") ? (int) Math.max(-1, Math.min(Integer.MAX_VALUE, Long.parseLong(value))) : otherwise;
    }

    /**
     * Get jail configuration
     */
    public Fail2banManager.JailConfig getJailConfig(String jailName) {
        Fail2banManager.JailConfig config = new Fail2banManager.JailConfig();
        config.name = jailName;

        try {
            Path file = file(jailName);
            String text = file == null ? "" : FileText.read(file);
            Shell.Result dump = client.apply(List.of("-d"));
            java.util.Map<String, List<String>> read = dump.success() ? JailDump.of(dump.output(), jailName) : null;
            config.found = file != null || read != null;
            String enabled = own(text, jailName, "enabled");
            config.enabled = read != null || enabled != null && enabled.toLowerCase(java.util.Locale.ROOT).matches("true|yes|on|1");
            config.port = own(text, jailName, "port");
            config.filter = own(text, jailName, "filter");
            config.logpath = own(text, jailName, "logpath");
            config.maxRetry = number(read, own(text, jailName, "maxretry"), "maxretry", DEFAULT_MAX_RETRY);
            config.findTime = number(read, own(text, jailName, "findtime"), "findtime", DEFAULT_FIND_TIME);
            config.banTime = number(read, own(text, jailName, "bantime"), "bantime", DEFAULT_BAN_TIME);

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
    boolean persistJailConfig(String jailName, int maxRetry, int findTime, int banTime) {
        try {
            Path path = file(jailName);
            // A jail that is only in the package's jail.conf, which is not to be touched: its section goes in jail.local, as
            // fail2ban recommends.
            if (path == null) path = jailLocal;
            if (!Files.exists(path)) Files.createDirectories(path.getParent());
            String text = Files.exists(path) ? FileText.read(path) : "# Generated by the panel\n";
            if (!JailSection.has(text, jailName))
                text += (text.isEmpty() || text.endsWith("\n") ? "" : "\n") + "\n[" + jailName + "]\nenabled = true\n";
            text = JailSection.with(text, jailName, "bantime", List.of("" + banTime));
            text = JailSection.with(text, jailName, "findtime", List.of("" + findTime));
            text = JailSection.with(text, jailName, "maxretry", List.of("" + maxRetry));
            WholeFile.write(path, text);
            reloadFail2banQuiet();
            return true;
        } catch (Exception e) {
            LOGGER.warning("[Fail2banManager] persistJailConfig failed: " + e.getMessage());
            return false;
        }
    }

    /** Reload fail2ban ignoring errors (best-effort after a file change). */
    private void reloadFail2banQuiet() {
        client.apply(List.of("reload"));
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
            Path path = file(jailName);
            if (path != null) {
                String content = FileText.read(path), newContent = JailSection.with(content, jailName, "filter", List.of(newFilter));
                boolean active = answers(jailName);

                // Backup before writing
                DiskCopy.copy(path, manager.backupCopy(path));
                WholeFile.write(path, newContent);

                // A filter that is not there, or that fail2ban cannot read: the reload skips the jail, and may still say it
                // went well. A jail that answered and does not any more has refused it: the file goes back.
                Shell.Result reload = client.apply(List.of("reload"));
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
        return client.apply(List.of("status", jail)).success();
    }

    /**
     * What a jail never bans (ignoreip), at runtime (fail2ban-client get): addresses, networks and, when its file says them,
     * names. Until 29/12/2026 the names were left out, and with them went at the first change made here.
     */
    public java.util.List<String> getIgnoreIps(String jailName) {
        if (!manager.isValidJailName(jailName)) return new java.util.ArrayList<>();
        try {
            return ignoredIn(manager.client("get", jailName, "ignoreip"));
        } catch (Exception ignored) {
            return new java.util.ArrayList<>();
        }
    }

    /** The addresses, networks and names in the answer to "get <jail> ignoreip": one a line, after "|-" or "`-". */
    static java.util.List<String> ignoredIn(String out) {
        java.util.List<String> ips = new java.util.ArrayList<>();
        if (out == null) return ips;
        for (String line : out.split("\\r?\\n")) {
            String t = line.trim().replaceAll("^[`|]-\\s*", "").replaceAll("^[|]\\s*", "");
            if (t.isEmpty() || t.startsWith("|") || t.startsWith("`")) continue;
            // Skip header lines like "No IP address/network is ignored"
            if (t.toLowerCase().contains("no ip") || t.toLowerCase().contains("ignored:")) continue;
            if (isValidIpOrCidr(t) || t.matches(NAME)) ips.add(t);
        }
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
        // As the bans by hand read it: an IPv6 address alone is its /64, whoever has one having them all, and a network has
        // no bits after its prefix. Until 29/12/2026 it was kept as it was typed: an IPv6 connection that changed its address
        // the next day was banned all the same.
        BanList.Read read = BanList.read(ip);
        if (!read.ok()) {
            r.success = false;
            r.message = I18n.tr("server.guard.address." + read.refused(), java.util.Map.of("hint", read.hint()));
            return r;
        }
        ip = r.ip = read.address();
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
        // A name, only one that is there: its file says it, this page adds addresses.
        if (!isValidIpOrCidr(ip) && !(ip != null && ip.matches(NAME) && getIgnoreIps(jailName).contains(ip))) {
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

    private static final String NAME = "[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?";

    /** IP/CIDR validation (basic v4 and v6, no shell metachars). */
    private static boolean isValidIpOrCidr(String s) {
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
            Path path = file(jailName);
            if (path == null) path = jailLocal;
            boolean there = java.nio.file.Files.exists(path);
            String content = there ? FileText.read(path) : "";
            String next = withIgnored(content, jailName, ip, add, inForce);
            if (next.equals(content)) return true;
            if (there) DiskCopy.copy(path, manager.backupCopy(path));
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
        List<String> line = JailSection.value(content, jailName, "ignoreip");
        java.util.LinkedHashSet<String> list = new java.util.LinkedHashSet<>(line != null
                ? java.util.Arrays.asList(String.join(" ", line).trim().split("[\\s,]+")) : inForce);
        list.remove("");
        boolean had = list.stream().anyMatch(a -> sameAddress(a, ip));
        if (line != null && had == add) return content;
        if (!add) list.removeIf(a -> sameAddress(a, ip));
        else if (!had) list.add(ip);
        String text = JailSection.has(content, jailName) ? content
                : content + (content.isEmpty() || content.endsWith("\n") ? "" : "\n") + (content.isEmpty() ? "" : "\n") + "[" + jailName + "]\n";
        return JailSection.with(text, jailName, "ignoreip", List.of(String.join(" ", list)));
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
}
