package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The two addresses every mail domain must answer at: postmaster@ (RFC 5321, section 4.5.1) and abuse@ (RFC 2142). Whoever
 * runs another server writes there before blocking one. Nothing told that they were missing until 29/12/2026.
 */
public final class DutyAddresses {

    static final List<String> NAMES = List.of("postmaster", "abuse");

    private DutyAddresses() {}

    /** Those of the active domains where nobody would read: no mailbox that receives, no alias, no catch-all. Pure. */
    static List<String> missing(List<MailDatabase.Domain> domains, List<MailDatabase.Mailbox> mailboxes, List<MailDatabase.Alias> aliases) {
        Set<String> answered = new HashSet<>(receiving(mailboxes));
        for (MailDatabase.Alias a : aliases) if (a.active && a.source != null) answered.add(lower(a.source));
        List<String> out = new ArrayList<>();
        for (MailDatabase.Domain d : domains) {
            if (!d.active || answered.contains("@" + lower(d.domain))) continue;
            for (String n : NAMES) if (!answered.contains(n + "@" + lower(d.domain))) out.add(n + "@" + lower(d.domain));
        }
        return out;
    }

    /**
     * Where they would go without asking: where these names already go for another domain, in this order; else the only mailbox
     * there is. Null when only a person can say. Pure.
     */
    static String proposed(List<MailDatabase.Mailbox> mailboxes, List<MailDatabase.Alias> aliases, String... names) {
        for (String n : names)
            for (MailDatabase.Alias a : aliases)
                if (a.active && a.source != null && lower(a.source).startsWith(n + "@") && a.destination != null && !a.destination.isBlank())
                    return lower(a.destination.trim());
        List<String> all = receiving(mailboxes);
        return all.size() == 1 ? all.get(0) : null;
    }

    static List<String> receiving(List<MailDatabase.Mailbox> mailboxes) {
        List<String> out = new ArrayList<>();
        for (MailDatabase.Mailbox m : mailboxes) if (m.active && m.receiveEnabled && m.email != null) out.add(lower(m.email));
        return out;
    }

    private static String lower(String s) { return s.toLowerCase(Locale.ROOT); }

    /** Where a domain's DMARC reports go when nobody has said: where another domain's do, else as above. */
    public static String proposedForReports() throws Exception {
        return proposed(Main.mailDatabase.mailboxStore.getAllMailboxes(), Main.mailDatabase.aliasStore.getAllAliases(), "dmarc", "postmaster", "abuse");
    }

    private static String proposedNow() throws Exception {
        return proposed(Main.mailDatabase.mailboxStore.getAllMailboxes(), Main.mailDatabase.aliasStore.getAllAliases(), "postmaster", "abuse", "dmarc");
    }

    /** For the Domains page: what is missing, the mailboxes to choose from, the one it would choose. */
    public static JSONObject state() throws Exception {
        List<MailDatabase.Mailbox> boxes = Main.mailDatabase.mailboxStore.getAllMailboxes();
        List<MailDatabase.Alias> aliases = Main.mailDatabase.aliasStore.getAllAliases();
        List<String> missing = missing(Main.mailDatabase.domainStore.getDomains(), boxes, aliases);
        JSONObject o = new JSONObject().put("missing", new JSONArray(missing));
        if (missing.isEmpty()) return o;
        String p = proposed(boxes, aliases, "postmaster", "abuse", "dmarc");
        return o.put("mailboxes", new JSONArray(receiving(boxes))).put("proposed", p == null ? "" : p);
    }

    /** The button of the Domains page: the missing ones of every domain, towards a mailbox of this panel chosen from the list. */
    public static JSONObject create(String destination) throws Exception {
        String to = lower(String.valueOf(destination).trim());
        if (!receiving(Main.mailDatabase.mailboxStore.getAllMailboxes()).contains(to))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.duty.notMailbox", Map.of("d", to)));
        return make(Main.mailDatabase.domainStore.getDomains(), to);
    }

    /** The step of "Set up everything": done, or what it needs. The destination is one a person chose already, or the only one. */
    static JSONObject step(MailDatabase.Domain d) {
        try {
            List<String> missing = missing(List.of(d), Main.mailDatabase.mailboxStore.getAllMailboxes(), Main.mailDatabase.aliasStore.getAllAliases());
            String to = missing.isEmpty() ? null : proposedNow();
            if (!missing.isEmpty() && to == null)
                return new JSONObject().put("success", false).put("error", I18n.tr("server.duty.noSource", Map.of("list", String.join(", ", missing))));
            return make(List.of(d), to);
        } catch (Exception e) {
            // One step that fails: the ones after it are made all the same.
            return new JSONObject().put("success", false).put("error", ErrorText.detail("DutyAddresses", e));
        }
    }

    private static JSONObject make(List<MailDatabase.Domain> domains, String to) throws Exception {
        List<String> made = new ArrayList<>(), not = new ArrayList<>();
        String why = "MySQL";
        for (String address : missing(domains, Main.mailDatabase.mailboxStore.getAllMailboxes(), Main.mailDatabase.aliasStore.getAllAliases()))
            for (MailDatabase.Domain d : domains) {
                if (!address.endsWith("@" + lower(d.domain))) continue;
                try {
                    if (answer(d.id, address, to)) made.add(address);
                    else not.add(address);
                } catch (SQLException e) {
                    not.add(address);
                    why = ErrorText.detail("DutyAddresses", e);
                }
            }
        JSONObject r = new JSONObject().put("success", not.isEmpty()).put("created", new JSONArray(made));
        if (!not.isEmpty()) return r.put("error", I18n.tr("server.duty.notAll", Map.of("list", String.join(", ", not), "why", why)));
        return r.put("note", made.isEmpty() ? I18n.tr("server.duty.none") : I18n.tr("server.duty.done", Map.of("list", String.join(", ", made), "to", to)));
    }

    /** Its alias towards that mailbox: made, or turned on again when it is there and off (the table takes each pair once). */
    private static boolean answer(int domainId, String address, String to) throws SQLException {
        for (MailDatabase.Alias a : Main.mailDatabase.aliasStore.getAliasesBySource(address))
            if (a.destination != null && lower(a.destination.trim()).equals(to)) return Main.mailDatabase.aliasStore.updateAliasStatus(a.id, true);
        return Main.mailDatabase.aliasStore.addAlias(domainId, address, to) > 0;
    }
}
