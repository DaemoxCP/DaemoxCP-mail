package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Who the report comes from: its sender address and the mailbox behind it, created from the panel, and what the
 * page warns about it (no DKIM, a sender the server does not own).
 *
 * <p>Split out of {@link PeriodicReport} (CLASS-SPLIT.md, stage 4c).
 */
public final class ReportSender {

    private ReportSender() {}


    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(PeriodicReport.class.getName());

    /**
     * What already occupies an address: a mailbox, an alias, or nothing.
     *
     * The first version looked ONLY at the mailboxes. On domain-a.test the no-reply address
     * existed as an ALIAS of the site: the panel said "it does not exist", offered to create it,
     * and by creating it put a mailbox in front of a working alias - changing where the mail
     * for that address ends up. A check that looks at half of the things does not say
     * "I don't know": it says "free", and that is much worse.
     */
    private static JSONObject busy(org.daemoxcp.mail.database.MailDatabase.Domain dom, String address)
            throws Exception {
        for (var m : Main.mailDatabase.mailboxStore.getMailboxes(dom.id))
            if (m.email != null && m.email.equalsIgnoreCase(address))
                return new JSONObject().put("type", "mailbox").put("name", m.name == null ? "" : m.name)
                        .put("created", PeriodicReport.createdText(m.createdAt));
        for (var a : Main.mailDatabase.aliasStore.getAliases(dom.id))
            if (a.source != null && a.source.equalsIgnoreCase(address))
                return new JSONObject().put("type", "alias").put("destination", a.destination == null ? "" : a.destination)
                        .put("created", PeriodicReport.createdText(a.createdAt));
        return null;
    }

    /**
     * The address the report goes out from: the saved sender, or, for a report that is on without one, the address
     * earlier versions used without saving it (legacySender). Only a server upgraded with the report on is in that
     * case: a report cannot be turned on without a sender any more. "" when there is none.
     */
    static String reportSender() {
        String saved = PeriodicReport.setting("report_from", "");
        if (!saved.isEmpty()) return saved;
        return "1".equals(PeriodicReport.setting("report_enabled", "0")) ? legacySender() : "";
    }

    /** no-reply@ of the panel's domain, the sender of earlier versions; "" when the domain is not known. */
    static String legacySender() {
        String domain = PeriodicReport.panelDomain();
        String address = "no-reply@" + domain;
        return domain.isEmpty() || !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(address) ? "" : address;
    }

    /**
     * The report's line when its sender's domain is managed here but has no DKIM key: rspamd signs only the domains
     * with a key, so the report leaves unsigned. Null otherwise (signed, or a domain of elsewhere, which the line of
     * senderWarning or the page already explains).
     */
    static JSONObject dkimWarning(String sender) {
        try {
            String domain = sender.substring(sender.indexOf('@') + 1);
            for (var d : Main.mailDatabase.domainStore.getDomains())
                if (d.domain.equalsIgnoreCase(domain))
                    return d.hasDkim ? null : new JSONObject().put("urgency", 2)
                            .put("title", I18n.tr("mail.report.title.noDkim", java.util.Map.of("domain", d.domain)))
                            .put("what", I18n.tr("server.rp.c.noDkim", java.util.Map.of("sender", sender, "domain", d.domain)))
                            .put("where", I18n.tr("mail.report.where.dkim"));
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    /** The report's line asking for a real sender while it goes out from the address of earlier versions. */
    static JSONObject senderWarning(String legacy) {
        return new JSONObject().put("urgency", 2)
                .put("title", I18n.tr("mail.report.title.legacySender"))
                .put("what", I18n.tr("server.rp.c.legacySender", java.util.Map.of("sender", legacy, "domain", PeriodicReport.panelDomain())))
                .put("where", I18n.tr("mail.report.where.reportSettings"));
    }

    /**
     * At start: earlier versions sent the report from no-reply@ of the panel's domain without saving it. If that
     * address is a mailbox of the panel's domain, it becomes the saved sender and nothing changes for the reader.
     * Otherwise nothing is saved: a report that is on keeps going out from it, with senderWarning at the top.
     */
    public static void ensureSenderAtBoot() {
        try {
            if (!PeriodicReport.setting("report_from", "").isEmpty()) return;
            String legacy = legacySender();
            if (legacy.isEmpty()) return;
            JSONArray choices = identityState().optJSONArray("availableMailboxes");
            if (choices == null) return;
            for (int i = 0; i < choices.length(); i++)
                if (choices.getString(i).equalsIgnoreCase(legacy)) {
                    PeriodicReport.storeSetting("report_from", choices.getString(i));
                    LOGGER.info("[PeriodicReport] DONE: the report's sender saved: no-reply@ of the panel's domain,"
                            + " which earlier versions used without saving it, is a mailbox of the panel");
                    return;
                }
        } catch (Throwable t) {
            LOGGER.warning("[PeriodicReport] ensureSenderAtBoot exception: " + t.getClass().getSimpleName());
        }
    }

    public static JSONObject identityState() {
        JSONObject r = new JSONObject().put("success", true);
        String sender = PeriodicReport.setting("report_from", "").trim();
        try {
            java.util.List<org.daemoxcp.mail.database.MailDatabase.Domain> domains = Main.mailDatabase.domainStore.getDomains();
            JSONArray names = new JSONArray();
            for (var d : domains) names.put(d.domain);
            r.put("managedDomains", names).put("sender", sender);

            // An address is NO LONGER proposed on our own. Before, "no-reply@" was chosen on the
            // FIRST domain in the list: an address the panel had never seen, on a domain
            // chosen by the order of a list. Now the address is written by whoever knows what
            // it is for, and the panel only says what is already there.
            String mine = PeriodicReport.panelDomain();
            org.daemoxcp.mail.database.MailDatabase.Domain myDomain = null;
            for (var d : domains) if (d.domain.equalsIgnoreCase(mine)) myDomain = d;
            r.put("panelDomain", mine).put("panelDomainManaged", myDomain != null);
            boolean myManaged = myDomain != null;

            // The mailboxes that exist on the panel's domain: they are the ONLY valid choices
            // for the sender. A free text field would let anyone write anything in it -
            // including the domain of a site, which is exactly the mistake already made
            // with domain-a.test.
            JSONArray choices = new JSONArray();
            if (myDomain != null)
                for (var m : Main.mailDatabase.mailboxStore.getMailboxes(myDomain.id))
                    if (m.email != null) choices.put(m.email);
            r.put("availableMailboxes", choices);
            if (myManaged) {
                String proposed = "no-reply@" + mine;
                boolean proposedExists = false;
                for (int q = 0; q < choices.length(); q++)
                    if (choices.getString(q).equalsIgnoreCase(proposed)) proposedExists = true;
                r.put("suggested", proposed).put("suggestedExists", proposedExists);
            }
            if (sender.isEmpty())
                return r.put("exists", false).put("managedDomain", false).put("toChoose", true)
                        .put("note", I18n.tr("server.rp.pickSender")
                                + (myManaged ? " " + I18n.tr("server.rp.suggestSender", java.util.Map.of("mine", String.valueOf(mine))) : ""));

            String domain = sender.substring(sender.indexOf('@') + 1);
            org.daemoxcp.mail.database.MailDatabase.Domain its = null;
            for (var d : domains) if (d.domain.equalsIgnoreCase(domain)) its = d;
            r.put("domain", domain).put("managedDomain", its != null);
            if (its == null)
                return r.put("exists", false)
                        .put("note", I18n.tr("server.rp.domainNotManaged", java.util.Map.of("domain", String.valueOf(domain))));

            JSONObject already = busy(its, sender);
            r.put("busy", already == null ? JSONObject.NULL : already);
            // A real sender is DKIM-signed only when its domain has a key: said, not promised.
            r.put("dkim", its.hasDkim);
            String unsigned = its.hasDkim ? "" : " " + I18n.tr("server.rp.noDkimYet", java.util.Map.of("domain", String.valueOf(domain)));
            boolean itsDomain = !mine.isEmpty() && domain.equalsIgnoreCase(mine);
            r.put("onOwnDomain", itsDomain);
            if (already == null)
                return r.put("exists", false).put("creatable", itsDomain)
                        .put("note", itsDomain
                                ? I18n.tr("server.rp.addressFree", java.util.Map.of("sender", String.valueOf(sender)))
                                : I18n.tr("server.rp.addressFreeOther", java.util.Map.of("sender", String.valueOf(sender), "domain", String.valueOf(domain), "mine", String.valueOf(mine))));
            if ("alias".equals(already.optString("type")))
                return r.put("exists", true).put("eAlias", true)
                        .put("note", I18n.tr("server.rp.isAlias", java.util.Map.of("sender", String.valueOf(sender), "destination", String.valueOf(already.optString("destination")))) + unsigned);
            return r.put("exists", true).put("eAlias", false)
                    .put("note", I18n.tr("server.rp.mailboxExists", java.util.Map.of("sender", String.valueOf(sender)))
                            + (already.optString("name").isEmpty() ? "" : " (\"" + already.optString("name") + "\")")
                            + (already.optString("created").isEmpty() ? "" : ", " + I18n.tr("server.rp.createdOn", java.util.Map.of("d", String.valueOf(already.optString("created")))))
                            + ": " + (its.hasDkim ? I18n.tr("server.rp.realSender") : I18n.tr("server.rp.realSenderUnsigned") + unsigned));
        } catch (Exception e) {
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.rp.readFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("ReportSender", e))));
        }
    }

    /**
     * Creates the panel's mailbox. Touches nothing if it already exists.
     *
     * A report could also go out with a sender that is not a mailbox (sendmail accepts it), but whoever replies gets
     * a rejection, the recipients' anti-spam checks look at whether the sender exists, and a non-delivery notice would
     * go back nowhere. The password is random and of no use to anyone: the report does not log in, it goes out through
     * the local sendmail. It stays in the panel's vault like every other mailbox, so it can be recovered if those
     * replies ever need to be read.
     */
    public static JSONObject createIdentity(String address) {
        JSONObject r = new JSONObject().put("address", address);
        if (address == null || !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(address))
            return r.put("success", false).put("error", I18n.tr("server.rp.badAddressLower"));
        String domain = address.substring(address.indexOf('@') + 1);
        try {
            org.daemoxcp.mail.database.MailDatabase.Domain its = null;
            for (var d : Main.mailDatabase.domainStore.getDomains()) if (d.domain.equalsIgnoreCase(domain)) its = d;
            if (its == null)
                return r.put("success", false)
                        .put("error", I18n.tr("server.rp.domainNotManaged2", java.util.Map.of("domain", String.valueOf(domain))));
            String mine = PeriodicReport.panelDomain();
            if (mine.isEmpty())
                return r.put("success", false)
                        .put("error", I18n.tr("server.rp.noPanelDomain"));
            if (!domain.equalsIgnoreCase(mine))
                return r.put("success", false).put("panelDomain", mine)
                        .put("error", I18n.tr("server.rp.onlyOwnDomain", java.util.Map.of("domain", String.valueOf(domain), "mine", String.valueOf(mine))));

            JSONObject already = busy(its, address);
            if (already != null) {
                boolean alias = "alias".equals(already.optString("type"));
                return r.put("success", !alias).put("alreadyExisted", true).put("busy", already)
                        .put(alias ? "error" : "note", alias
                                ? I18n.tr("server.rp.aliasNoCreate", java.util.Map.of("address", String.valueOf(address), "destination", String.valueOf(already.optString("destination"))))
                                : I18n.tr("server.rp.existedAlready"));
            }

            // Strong random password: nobody has to type it, the report does not log in.
            java.security.SecureRandom random = new java.security.SecureRandom();
            String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
            StringBuilder pw = new StringBuilder();
            for (int i = 0; i < 32; i++) pw.append(alphabet.charAt(random.nextInt(alphabet.length())));

            int id = Main.mailDatabase.mailboxStore.addMailbox(its.id, address, pw.toString(),
                    I18n.tr("server.rp.mailboxName"), 128, true);
            if (id <= 0) return r.put("success", false).put("error", I18n.tr("server.rp.createFailed"));
            PeriodicReport.storeSetting("report_from", address);
            return r.put("success", true).put("alreadyExisted", false).put("id", id)
                    .put("note", I18n.tr(org.daemoxcp.mail.security.PasswordCopies.kept() ? "server.rp.created" : "server.rp.createdNoCopy"));
        } catch (Exception e) {
            return r.put("success", false).put("error", I18n.tr("server.rp.createError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("ReportSender", e))));
        }
    }
}
