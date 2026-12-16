package org.daemoxcp.mail.security;

import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The bans of the jails: the addresses each jail holds now, the latest bans and unbans read from fail2ban's log,
 * and an address banned or unbanned by hand, in one jail or in all of them.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4m). Made with it, which it holds in manager; it
 * holds this in bans.
 */
public final class Fail2banBans {

    private static final java.util.logging.Logger LOGGER =
            java.util.logging.Logger.getLogger(Fail2banBans.class.getName());

    private final Fail2banManager manager;

    Fail2banBans(Fail2banManager manager) {
        this.manager = manager;
    }

    private static final String FAIL2BAN_LOG = "/var/log/fail2ban.log";

    /**
     * Get all banned IPs across all jails
     */
    public List<Fail2banManager.BannedIp> getAllBannedIps() {
        List<Fail2banManager.BannedIp> banned = new ArrayList<>();

        try {
            Fail2banManager.Fail2banStatus status = manager.getStatus();

            for (Fail2banManager.JailStatus jail : status.jails) {
                if (jail.bannedIps != null) {
                    for (String ip : jail.bannedIps) {
                        banned.add(new Fail2banManager.BannedIp(ip, jail.name, true, null, null));
                    }
                }
            }

        } catch (Exception e) {
            LOGGER.warning("The banned addresses could not be read: " + e.getMessage());
        }

        return banned;
    }

    /**
     * The latest bans and unbans of fail2ban's log, newest first: {@link #recentBans}.
     */
    public List<Fail2banManager.BanEvent> getRecentBans(int limit) {
        return recentBans(Paths.get(FAIL2BAN_LOG), limit);
    }

    /**
     * The latest {@code limit} bans and unbans of a log and, when it holds fewer, of its newest copy ({@code .0}): right
     * after newsyslog rotates the log ({@link Fail2banLog}, which leaves that copy as it is) the log holds next to
     * nothing, and the page would show no ban at all. The older copies are compressed and not read.
     */
    List<Fail2banManager.BanEvent> recentBans(Path log, int limit) {
        List<Fail2banManager.BanEvent> events = recentBansIn(log, limit);
        if (events.size() < limit)
            events.addAll(recentBansIn(log.resolveSibling(log.getFileName() + ".0"), limit - events.size()));
        return events;
    }

    /**
     * The latest {@code limit} bans and unbans of a fail2ban log, newest first, every jail of them.
     *
     * <p>Until 16/12/2026 the jail's name was read with {@code \[(\w+)\]}, which has no hyphen: postfix-auth,
     * roundcube-auth, daemoxcp-mail-auth and the public jail never appeared, and on the production server nearly
     * every ban is theirs. And only the last 500 lines of the log were looked at: there, with a line for each
     * failure fail2ban finds, they held 6 of the 1,161 bans and unbans of the current log. The whole current log is
     * read now, by grep (its lines of bans only), without a shell. "Restore Ban", a ban put back when fail2ban
     * starts, is not a new event and is left out.
     */
    List<Fail2banManager.BanEvent> recentBansIn(Path log, int limit) {
        List<Fail2banManager.BanEvent> events = new ArrayList<>();
        if (limit <= 0 || !Files.isRegularFile(log)) return events;
        // 2026-11-18 22:38:11,320 fail2ban.actions        [2823]: NOTICE  [postfix-auth] Ban 203.0.113.5
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(manager.commandLimit,
                "grep", "-E", "NOTICE +\\[[A-Za-z0-9_-]+\\] +(Ban|Unban) ", log.toString());
        if (r.timedOut() || r.exitCode() > 1) {
            LOGGER.warning("The ban events of " + log + " could not be read: exit " + r.exitCode()
                    + (r.timedOut() ? ", timed out" : ""));
            return events;
        }
        Pattern pattern = Pattern.compile(
                "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\S*\\s.*?NOTICE +\\[([A-Za-z0-9_-]{1,64})\\] +(Ban|Unban) +([0-9.]+|[0-9A-Fa-f:]+)\\s*$");
        String[] lines = r.output().split("\n");
        for (int i = lines.length - 1; i >= 0 && events.size() < limit; i--) {
            Matcher matcher = pattern.matcher(lines[i]);
            if (matcher.find()) {
                events.add(new Fail2banManager.BanEvent(parseDateTime(matcher.group(1)), matcher.group(3).toLowerCase(),
                        matcher.group(2), matcher.group(4).toLowerCase()));
            }
        }
        return events;
    }

    /**
     * Manually ban an IP
     */
    public Fail2banManager.BanAction banIp(String ip, String jail) {
        Fail2banManager.BanAction action = new Fail2banManager.BanAction();
        action.action = "ban";
        action.ip = ip;
        action.jail = jail;

        try {
            // Validate IP format
            if (!manager.isValidIp(ip)) {
                action.success = false;
                action.message = I18n.tr("server.badIp");
                return action;
            }

            // SECURITY: validate jail name (concatenated into a shell command)
            if (!manager.isValidJailName(jail)) {
                action.success = false;
                action.message = I18n.tr("server.f2bm.badJail");
                return action;
            }

            // Check jail exists
            Fail2banManager.JailStatus jailStatus = manager.getJailStatus(jail);
            if (!jailStatus.exists) {
                action.success = false;
                action.message = I18n.tr("server.f2bm.jailMissing", java.util.Map.of("j", jail));
                return action;
            }

            // Execute ban
            String output = manager.client("set", jail, "banip", ip);

            action.success = !output.toLowerCase().contains("error") &&
                            !output.toLowerCase().contains("already");
            action.output = output;

            if (action.success) {
                action.message = I18n.tr("server.f2bm.banned", java.util.Map.of("ip", ip, "j", jail));
            } else if (output.toLowerCase().contains("already")) {
                action.success = true;
                action.message = I18n.tr("server.f2bm.alreadyBanned", java.util.Map.of("ip", ip, "j", jail));
            } else {
                action.message = I18n.tr("server.f2bm.banFailed", java.util.Map.of("o", String.valueOf(output)));
            }

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banBans", e)));
        }

        return action;
    }

    /**
     * Unban an IP from a specific jail
     */
    public Fail2banManager.BanAction unbanIp(String ip, String jail) {
        Fail2banManager.BanAction action = new Fail2banManager.BanAction();
        action.action = "unban";
        action.ip = ip;
        action.jail = jail;

        try {
            // SECURITY: validate before shell concatenation
            if (!manager.isValidIp(ip)) {
                action.success = false;
                action.message = I18n.tr("server.badIp");
                return action;
            }
            if (!manager.isValidJailName(jail)) {
                action.success = false;
                action.message = I18n.tr("server.f2bm.badJail");
                return action;
            }
            String output = manager.client("set", jail, "unbanip", ip);

            action.success = !output.toLowerCase().contains("error") &&
                            !output.toLowerCase().contains("not banned");
            action.output = output;

            if (action.success) {
                action.message = I18n.tr("server.f2bm.unbanned", java.util.Map.of("ip", ip, "j", jail));
            } else {
                action.message = I18n.tr("server.f2bm.unbanFailed", java.util.Map.of("o", String.valueOf(output)));
            }

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banBans", e)));
        }

        return action;
    }

    /**
     * Unban an IP from all jails
     */
    public Fail2banManager.BanAction unbanIpFromAll(String ip) {
        Fail2banManager.BanAction action = new Fail2banManager.BanAction();
        action.action = "unban_all";
        action.ip = ip;

        try {
            // SECURITY: validate before shell concatenation
            if (!manager.isValidIp(ip)) {
                action.success = false;
                action.message = I18n.tr("server.badIp");
                return action;
            }
            String output = manager.client("unban", ip);

            action.success = !output.toLowerCase().contains("error");
            action.output = output;
            action.message = I18n.tr("server.f2bm.unbannedAll", java.util.Map.of("ip", ip));

        } catch (Exception e) {
            action.success = false;
            action.message = I18n.tr("server.errorWith", java.util.Map.of("error", org.daemoxcp.mail.util.ErrorText.detail("Fail2banBans", e)));
        }

        return action;
    }

    private LocalDateTime parseDateTime(String dateStr) {
        try {
            DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
            return LocalDateTime.parse(dateStr, formatter);
        } catch (Exception e) {
            return null;
        }
    }
}
