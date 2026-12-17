package org.daemoxcp.mail.security;

import java.util.*;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The bans compared with pf's tables: what fail2ban says it banned against what pf really blocks.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in pfCheck.
 */
public final class Fail2banPfCheck {

    private final Fail2banManager manager;

    Fail2banPfCheck(Fail2banManager manager) {
        this.manager = manager;
    }

    /**
     * The addresses Fail2ban believes are banned, and those pf really blocks.
     *
     * Why it is needed. "Currently banned: 1" is the bookkeeping Fail2ban keeps about itself:
     * it says it ran the ban command, not that the address is blocked. If the anchor were not
     * loaded, or the table had another name, or pfctl failed silently, that
     * line would be identical to what it is now. It is the same gap between "I did it" and "it
     * happened" that made roundcube-auth blind while the page showed it as active.
     *
     * How it is measured. The pf target is not guessed from the jail name: it is read from the
     * real ban command, asked of Fail2ban, because anchor and table are configurable and a
     * convention taken for granted is already a hypothesis. From there the table is read with
     * pfctl and the two sets are compared.
     *
     * The differences have opposite readings and must be kept separate:
     *   - only in Fail2ban -> the ban is NOT applied: that address gets through
     *   - only in pf       -> someone Fail2ban has already unbanned stays blocked
     * A table that does not exist is not a read error but the defect itself, and it is
     * reported as such.
     *
     * It only reads: no pfctl that changes anything.
     */
    public Fail2banManager.PfComparison compareBansWithPf() {
        Fail2banManager.PfComparison c = new Fail2banManager.PfComparison();
        // What fail2ban says of every jail, all the jails together (three fail2ban-client or more each, nineteen one
        // after the other on the VM); then pf's side, one jail after the other, which is quick.
        java.util.List<String> jails = new ArrayList<>();
        for (String jail : manager.logChecks.activeJailNames()) if (manager.isValidJailName(jail)) jails.add(jail);
        java.util.List<Fail2banManager.JailPf> asked = Fail2banManager.perJail(jails, jail -> {
            Fail2banManager.JailPf one = new Fail2banManager.JailPf();
            one.jail = jail;
            one.believedBanned.addAll(ipsBannedByFail2ban(jail));
            banCommandsOf(jail, one);
            return one;
        });
        for (Fail2banManager.JailPf j : asked) {
            String jail = j.jail;
            Fail2banManager.PfTarget b = null;
            for (String cmd : j.banCommands) {
                b = Fail2banManager.targetFromCommand(cmd);
                if (b != null) break;
            }
            if (b == null) {
                // When it was not understood, everything needed to understand is made
                // available: what fail2ban answers, what it wrote in the log after the last
                // reload, and which files define this jail. The three things together answer
                // "what does fail2ban see", which is not the same question as "what did I write".
                j.logFail2ban = BanActionRepair.logErrorsFor(jail);
                j.sections = BanActionRepair.sectionsDefining(jail);
                j.dump = BanActionRepair.readConfiguration(jail);
                // We do not conclude "does not ban via pf": it has not been measured. We say
                // what it really runs, because it is the only way for someone to notice if
                // that command does nothing on this system.
                j.note = j.unreachable
                    ? I18n.tr("server.f2bm.restarting")
                    : j.banCommands.isEmpty()
                    ? I18n.tr("server.f2bm.noBanCmd")
                      + (j.seenActions.isEmpty() ? "" : " " + I18n.tr("server.f2bm.actionsRead", java.util.Map.of("list", String.valueOf(String.join(", ", j.seenActions)))))
                      + (j.discardedActions.isEmpty() ? "" : " " + I18n.tr("server.f2bm.actionsDropped", java.util.Map.of("list", String.valueOf(String.join(", ", j.discardedActions)))))
                      + " " + I18n.tr("server.f2bm.actionsAnswer", java.util.Map.of("o", String.valueOf(j.actionsOutput)))
                    : I18n.tr("server.f2bm.noPfTable", java.util.Map.of("cmd", String.valueOf(String.join(" ; ", j.banCommands))));
                c.jails.add(j);
                continue;
            }
            j.table = b.table;

            // We try where the table can be, and keep the place where it answered. That way
            // "does not exist" is said only after looking in all the sensible places.
            java.util.List<String> candidates = new ArrayList<>();
            if (b.anchor != null) candidates.add(b.anchor);
            if (b.stillLikely != null && !b.stillLikely.equals(b.anchor)) candidates.add(b.stillLikely);
            candidates.add(null);

            TableReading t = null;
            String stillUsed = null;
            for (String cand : candidates) {
                TableReading test = addressesInPfTable(cand, b.table);
                if (test.read && !test.missing) { t = test; stillUsed = cand; break; }
                if (t == null) { t = test; stillUsed = cand; }   // the first outcome, if none finds it
            }
            j.anchor = stillUsed == null ? I18n.tr("server.f2bm.mainRuleset") : stillUsed;
            if (!t.read) {
                j.note = I18n.tr("server.f2bm.tableUnreadable", java.util.Map.of("t", String.valueOf(b.table))) + (t.error.isEmpty() ? "" : " (" + t.error + ")");
                c.jails.add(j);
                continue;
            }
            j.read = true;
            j.missingTable = t.missing;
            // A full table blocks nothing on its own: the rule that reads it is needed. It is the
            // check fail2ban itself does ("pfctl -sr | grep -q <table>"), and it is the only
            // way to notice that actionstart created the table and then failed on the
            // rule -- which is exactly what happens when the port is empty.
            String rules = rulesOf(stillUsed, c);
            if (rules == null) {
                // pfctl did not answer. Saying "no rule" would be a conclusion drawn
                // from not having read, and would accuse five healthy jails of being broken.
                j.ruleVerified = false;
            } else {
                j.ruleVerified = true;
                j.rulePresent = rules.contains(b.table);
            }
            j.inFirewall.addAll(t.addresses);
            for (String ip : j.believedBanned) if (!j.inFirewall.contains(ip)) j.onlyInFail2ban.add(ip);
            for (String ip : j.inFirewall) if (!j.believedBanned.contains(ip)) j.onlyInPf.add(ip);
            c.jails.add(j);
        }
        return c;
    }

    /**
     * The loaded pf rules, per anchor. Read only once and kept for the duration of the
     * comparison: they are identical for all the jails sharing the anchor, and rereading them for
     * every jail would mean running pfctl seven times to get the same text seven times.
     */
    private String rulesOf(String anchor, Fail2banManager.PfComparison inMemory) {
        String key = anchor == null ? "" : anchor;
        String already = inMemory.rules.get(key);
        if (already != null) return already;
        String text = null;   // null = not read. Different from "read and contains nothing".
        try {
            java.util.List<String> argv = new ArrayList<>();
            argv.add("/sbin/pfctl");
            if (anchor != null) { argv.add("-a"); argv.add(anchor); }
            argv.add("-sr");
            org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(
                java.time.Duration.ofSeconds(20), argv.toArray(new String[0]));
            if (r.success() && r.output() != null) text = r.output();
        } catch (Exception ignore) { }
        if (text != null) inMemory.rules.put(key, text);
        return text;
    }

    /** The addresses Fail2ban lists as banned right now for that jail. */
    private java.util.List<String> ipsBannedByFail2ban(String jail) {
        java.util.List<String> out = new ArrayList<>();
        try {
            java.util.regex.Matcher m = Pattern.compile("Banned IP list:\\s*(.*)")
                .matcher(manager.client("status", jail));
            if (m.find())
                for (String ip : m.group(1).trim().split("\\s+"))
                    if (!ip.trim().isEmpty()) out.add(Fail2banManager.normalizeAddress(ip));
        } catch (Exception ignore) { }
        return out;
    }

    /**
     * The commands a jail really runs to ban, one per action.
     *
     * All of them are taken, not only the one that seems to talk about pf: when none names a
     * table, the right answer is not "this jail does not use pf" -- which would be a conclusion
     * drawn from not having found anything -- but to show what it runs, and let it be seen.
     */
    void banCommandsOf(String jail, Fail2banManager.JailPf j) {
        try {
            String actions = manager.client("get", jail, "actions");
            // The raw output is kept. When nothing can be derived from it, "I could not" is
            // a dead end: whoever reads the card cannot take a step forward, and whoever
            // writes it ends up guessing. Showing what fail2ban answered turns a
            // silent failure into a clue, and costs nothing because we already have the output.
            j.actionsOutput = actions == null ? "" : actions.trim();
            if (actions == null) return;
            String queue = actions.contains(":") ? actions.substring(actions.lastIndexOf(':') + 1) : actions;
            for (String az : queue.split("[,\\n]")) {
                String a = az.trim().replaceAll("^[`|'-]+", "").trim();
                if (a.isEmpty()) continue;
                if (!manager.isValidJailName(a)) { j.discardedActions.add(a); continue; }
                j.seenActions.add(a);
                String cmd = manager.client("get", jail, "action", a, "actionban");
                if (cmd == null) continue;
                cmd = cmd.trim();
                if (cmd.isEmpty()) continue;
                if (cmd.toLowerCase().contains("error")) { j.discardedActions.add(a + " (" + cmd + ")"); continue; }
                j.banCommands.add(cmd.replace("\n", " "));
            }
        } catch (Fail2banClient.NoAnswer e) {
            // During a "reload --restart" the server does not answer for a few moments. It is a
            // condition of the panel, not a defect of the jail: attributing it to the jail would make
            // an invented fault appear right while something else is being repaired.
            j.unreachable = true;
        } catch (Exception e) {
            j.actionsOutput = I18n.tr("server.f2bm.actionsError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banPfCheck", e)));
        }
    }

    /** The contents of a pf table. A missing table is not an error: it is an answer. */
    private TableReading addressesInPfTable(String anchor, String table) {
        TableReading t = new TableReading();
        try {
            java.util.List<String> argv = new ArrayList<>();
            argv.add("/sbin/pfctl");
            if (anchor != null) { argv.add("-a"); argv.add(anchor); }
            argv.add("-t"); argv.add(table);
            argv.add("-T"); argv.add("show");
            org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(
                java.time.Duration.ofSeconds(20), argv.toArray(new String[0]));
            String out = r.output() == null ? "" : r.output();
            if (!r.success()) {
                // Non-existent table: it is precisely the fault this check looks for,
                // not a failure of the measurement. We go on with the empty set.
                if (out.toLowerCase().contains("does not exist") || out.toLowerCase().contains("no such")) {
                    t.read = true;
                    t.missing = true;
                    return t;
                }
                t.error = out.trim();
                return t;
            }
            for (String line : out.split("\n")) {
                String v = line.trim();
                if (v.isEmpty() || !v.matches("^[0-9a-fA-F:].*")) continue;
                t.addresses.add(Fail2banManager.normalizeAddress(v));
            }
            t.read = true;
        } catch (Exception e) {
            t.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banPfCheck", e);
        }
        return t;
    }

    private static class TableReading {
        boolean read, missing;
        String error = "";
        final java.util.List<String> addresses = new ArrayList<>();
    }
}
