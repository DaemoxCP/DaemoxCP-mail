package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * DNS Records Generator for DaemoxCP Mail
 *
 * Generates all DNS records needed for a properly configured mail server:
 * - MX Record: Mail exchange record
 * - SPF Record: Sender Policy Framework
 * - DKIM Record: DomainKeys Identified Mail
 * - DMARC Record: Domain-based Message Authentication
 * - PTR Record: Reverse DNS (info only, requires ISP)
 * - Autoconfig and SRV: how clients find servers and ports on their own
 *
 * What the public DNS answers for them is checked by {@link DnsRecordsCheck}, made with this and held in verification.
 */
public class DnsRecordsGenerator {
    // The groups split out of this class (CLASS-SPLIT.md, stage 4f), each made with it
    public final DnsRecordsCheck verification = new DnsRecordsCheck(this);


    final MailDatabase database;

    // Default values
    private static final int DEFAULT_MX_PRIORITY = 10;
    private static final int DEFAULT_TTL = 3600; // 1 hour

    public DnsRecordsGenerator(MailDatabase database) {
        this.database = database;
    }

    /**
     * Generate all DNS records for a domain
     */
    public DnsRecordSet generateAllRecords(String domain, String mailServerHostname, String serverIp) throws Exception {
        DnsRecordSet records = new DnsRecordSet();
        records.domain = domain;
        records.mailServerHostname = mailServerHostname;
        records.serverIp = serverIp;
        records.records = new ArrayList<>();

        // 1. MX Record
        records.records.add(generateMxRecord(domain, mailServerHostname));

        // NOTE: The A record for the mail server hostname (e.g. mail.example.com)
        // is shown on the HOME page with an essential-configuration warning,
        // NOT here in the DNS list, to avoid duplication.

        // 2. SPF Record
        org.daemoxcp.mail.system.IpFamily.Family family = org.daemoxcp.mail.system.IpFamily.effective();
        // The ip6 in the SPF when mail goes out over IPv6, even outbound only: "mx" already covers it with the AAAA
        // of the mail name, the ip6 states it explicitly.
        records.records.add(generateSpfRecord(domain, family.v4() ? serverIp : "", family.sends6() ? detectServerIpv6() : "", family));

        // 4. DKIM Record (if configured)
        MailDatabase.Domain dbDomain = database.domainStore.getDomainByName(domain);
        if (dbDomain != null && dbDomain.hasDkim) {
            records.records.add(generateDkimRecord(domain, dbDomain.dkimSelector, dbDomain.dkimPublicKey));
        } else {
            // Add placeholder DKIM record with instructions
            DnsRecord dkimPlaceholder = new DnsRecord();
            dkimPlaceholder.type = "TXT";
            dkimPlaceholder.name = "mail._domainkey";
            dkimPlaceholder.value = I18n.tr("server.dnsg.toGenerate");
            dkimPlaceholder.ttl = DEFAULT_TTL;
            dkimPlaceholder.dnsZone = domain;
            dkimPlaceholder.description = I18n.tr("server.dnsg.descDkimTodo");
            // The placeholder also declares its check: without it, it would be the only record to
            // fall back on matching by name, i.e. on exactly the defect just fixed.
            dkimPlaceholder.checkType = "DKIM";
            dkimPlaceholder.required = true;
            dkimPlaceholder.configured = false;
            dkimPlaceholder.explanation = dkimPlaceholderExplanation(domain);
            records.records.add(dkimPlaceholder);
        }

        // 5. DMARC Record
        records.records.add(generateDmarcRecord(domain));

        // 6. The records with which clients find the settings on their own
        records.records.addAll(generateClientDiscoveryRecord(domain, mailServerHostname));

        // 7. PTR Record (informational)
        records.records.add(generatePtrRecord(serverIp, mailServerHostname));

        // 8. MTA-STS (optional, for enhanced security)
        records.records.add(generateMtaStsRecord(domain));

        return records;
    }

    /**
     * Generate MX Record
     */
    private DnsRecord generateMxRecord(String domain, String mailServer) {
        DnsRecord record = new DnsRecord();
        record.type = "MX";
        record.name = "@";
        record.value = mailServer;
        record.ttl = DEFAULT_TTL;
        record.priority = DEFAULT_MX_PRIORITY;
        record.dnsZone = domain;
        record.description = I18n.tr("server.dnsg.descMx", java.util.Map.of("d", String.valueOf(domain)));
        record.checkType = "MX";
        record.fullValue = DEFAULT_MX_PRIORITY + " " + mailServer;
        record.required = true;
        record.copyValue = mailServer;
        record.explanation = zone(domain)
            + table(row("Type:", "MX"), row("Name:", "<code>@</code> " + tx("mx.orEmpty")), row("Mail server:", code(mailServer)),
                    row("Priority:", "<code>10</code>"), row("TTL:", "Auto"))
            + "<small class=\"text-muted\">\n" + tx("mx.meaning", "domain", domain, "server", mailServer) + "\n</small>\n";
        return record;
    }

    /**
     * Generate A Record for mail subdomain
     */
    private DnsRecord generateARecord(String hostname, String ip) {
        DnsRecord record = new DnsRecord();
        record.type = "A";
        // Extract subdomain part (mail.example.com -> mail)
        String[] parts = hostname.split("\\.");
        String subdomain = parts[0];
        // Extract parent domain (mail.example.com -> example.com)
        String parentDomain = hostname.substring(hostname.indexOf('.') + 1);
        record.name = subdomain;
        record.value = ip;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = parentDomain;
        record.description = I18n.tr("server.dnsg.descA", java.util.Map.of("h", String.valueOf(hostname)));
        record.checkType = "A";
        record.required = true;
        record.explanation = zone(parentDomain)
            + table(row("Type:", "A"), row("Name:", code(subdomain)), row("IPv4 address:", code(ip)),
                    row("Proxy status:", "<span class=\"text-danger\"><i class=\"fas fa-triangle-exclamation me-1\" aria-hidden=\"true\"></i>" + tx("a.proxy") + "</span>"), row("TTL:", "Auto"))
            + "<div class=\"alert alert-warning mt-2 mb-0\">\n<i class=\"fas fa-triangle-exclamation me-1\" aria-hidden=\"true\"></i>" + th("a.warn") + "\n</div>\n";
        return record;
    }

    /**
     * Generate SPF Record
     * SPF specifies which servers are allowed to send email for the domain
     */
    private DnsRecord generateSpfRecord(String domain, String serverIp, String serverIp6,
                                        org.daemoxcp.mail.system.IpFamily.Family family) {
        DnsRecord record = new DnsRecord();
        record.type = "TXT";
        record.name = "@";
        // To show: with IPv4 the placeholder is shown even if the address is not known; IPv6 only if it is known.
        String spfValue = "v=spf1" + (family.v4() ? " ip4:" + serverIp : "")
                + (serverIp6 != null && !serverIp6.isEmpty() ? " ip6:" + serverIp6 : "") + " mx -all";
        record.value = spfValue;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = domain;
        record.description = I18n.tr("server.dnsg.descSpf", java.util.Map.of("d", String.valueOf(domain)));
        record.checkType = "SPF";
        record.required = true;
        record.explanation = zone(domain)
            + table(row("Type:", "TXT"), row("Name:", "<code>@</code>"), row("Content:", code(spfValue)), row("TTL:", "Auto"))
            + "<hr>\n<strong>" + tx("meaning") + "</strong>\n<ul class=\"mb-0 small\">\n"
            + li("<code>v=spf1</code> = " + tx("spf.v"))
            + (family.v4() ? li(code("ip4:" + serverIp) + " = " + tx("spf.ip")) : "")
            + (serverIp6 != null && !serverIp6.isEmpty() ? li(code("ip6:" + serverIp6) + " = " + tx("spf.ip")) : "")
            + li("<code>mx</code> = " + tx("spf.mx"))
            + li("<code>-all</code> = " + tx("spf.all"))
            + "</ul>\n";
        return record;
    }

    /**
     * Generate DKIM Record
     */
    private DnsRecord generateDkimRecord(String domain, String selector, String publicKey) {
        DnsRecord record = new DnsRecord();
        record.type = "TXT";
        String dkimName = selector + "._domainkey";
        record.name = dkimName;
        String dkimValue = "v=DKIM1; k=rsa; p=" + publicKey;
        record.value = dkimValue;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = domain;
        record.description = I18n.tr("server.dnsg.descDkim");
        record.checkType = "DKIM";
        record.required = true;
        record.configured = true;
        record.explanation = zone(domain)
            + table(row("Type:", "TXT"), row("Name:", code(dkimName)), wideRow("Content:", code(dkimValue)), row("TTL:", "Auto"));
        return record;
    }

    /**
     * Generate DMARC Record
     * DMARC ties SPF and DKIM together with reporting
     */
    private DnsRecord generateDmarcRecord(String domain) {
        DnsRecord record = new DnsRecord();
        record.type = "TXT";
        record.name = "_dmarc";
        // RFC 9989 Section 5.1.5: start from "none". Proposing "quarantine" as the first record
        // means quarantining your own legitimate mail before having read a
        // single report -- and that is exactly what the reports are there to prevent.
        String dmarcValue = "v=DMARC1; p=none; rua=mailto:dmarc@" + domain;
        record.value = dmarcValue;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = domain;
        record.description = I18n.tr("server.dnsg.descDmarc");
        record.checkType = "DMARC";
        record.required = true;
        record.explanation = zone(domain)
            + table(row("Type:", "TXT"), row("Name:", "<code>_dmarc</code>"), row("Content:", code(dmarcValue)), row("TTL:", "Auto"))
            + "<hr>\n<strong>" + tx("meaning") + "</strong>\n<ul class=\"mb-0 small\">\n"
            + li(th("dmarc.none")) + li(th("dmarc.rua"))
            + "</ul>\n";
        return record;
    }

    /**
     * The records that help clients configure themselves: the autoconfig CNAME (Thunderbird) and the
     * two SRV records of RFC 6186. The "autodiscover" CNAME is gone: it only served Outlook, and
     * a method still named after what it no longer does is a trap for whoever reads it.
     */
    private List<DnsRecord> generateClientDiscoveryRecord(String domain, String mailServer) {
        List<DnsRecord> records = new ArrayList<>();

        // Thunderbird autoconfig
        DnsRecord autoconfig = new DnsRecord();
        autoconfig.type = "CNAME";
        autoconfig.name = "autoconfig";
        autoconfig.value = mailServer;
        autoconfig.ttl = DEFAULT_TTL;
        autoconfig.dnsZone = domain;
        autoconfig.description = I18n.tr("server.dnsg.descAutoconfig", java.util.Map.of("d", String.valueOf(domain)));
        autoconfig.checkType = "Autoconfig";
        autoconfig.required = false;
        autoconfig.explanation = zone(domain)
            + table(row("Type:", "CNAME"), row("Name:", "<code>autoconfig</code>"), row("Target:", code(mailServer)),
                    row("Proxy status:", tx("dnsOnly")), row("TTL:", "Auto"))
            + "<small class=\"text-muted\">" + tx("autoconfig.note") + "</small>\n";
        records.add(autoconfig);

        // The two SRV records of RFC 6186: these work on their own, without any file to serve.
        DnsRecord srvImap = new DnsRecord();
        srvImap.type = "SRV";
        srvImap.name = "_imaps._tcp";
        srvImap.value = mailServer;
        srvImap.priority = 0;
        srvImap.ttl = DEFAULT_TTL;
        srvImap.dnsZone = domain;
        srvImap.description = I18n.tr("server.dnsg.descSrvImap", java.util.Map.of("d", String.valueOf(domain)));
        srvImap.checkType = "SRV (_imaps)";
        // An SRV cannot be written without priority, weight and port: here is the whole record.
        srvImap.fullValue = "0 1 993 " + mailServer;
        srvImap.required = false;
        srvImap.explanation = zone(domain)
            + table(row("Type:", "SRV"), row("Name:", "<code>_imaps._tcp</code>"), row("Priority:", "<code>0</code>"),
                    row("Weight:", "<code>1</code>"), row("Port:", "<code>993</code>"), row("Target:", code(mailServer)), row("TTL:", "Auto"));
        records.add(srvImap);

        DnsRecord srvSmtp = new DnsRecord();
        srvSmtp.type = "SRV";
        srvSmtp.name = "_submission._tcp";
        srvSmtp.value = mailServer;
        srvSmtp.priority = 0;
        srvSmtp.ttl = DEFAULT_TTL;
        srvSmtp.dnsZone = domain;
        srvSmtp.description = I18n.tr("server.dnsg.descSrvSmtp", java.util.Map.of("d", String.valueOf(domain)));
        srvSmtp.checkType = "SRV (_submission)";
        srvSmtp.fullValue = "0 1 587 " + mailServer;
        srvSmtp.required = false;
        srvSmtp.explanation = zone(domain)
            + table(row("Type:", "SRV"), row("Name:", "<code>_submission._tcp</code>"), row("Priority:", "<code>0</code>"),
                    row("Weight:", "<code>1</code>"), row("Port:", "<code>587</code>"), row("Target:", code(mailServer)), row("TTL:", "Auto"));
        records.add(srvSmtp);

        return records;
    }

    /**
     * Generate PTR Record info (reverse DNS)
     */
    private DnsRecord generatePtrRecord(String ip, String hostname) {
        DnsRecord record = new DnsRecord();
        record.type = "PTR";
        record.name = ip;
        record.value = hostname;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = "(Provider Hosting)";
        record.description = I18n.tr("server.dnsg.descPtr");
        record.checkType = "PTR";
        record.required = true;
        record.explanation = ptrExplanation(ip, hostname);
        return record;
    }

    /**
     * Generate MTA-STS Record (optional enhanced security)
     */
    private DnsRecord generateMtaStsRecord(String domain) {
        DnsRecord record = new DnsRecord();
        record.type = "TXT";
        record.name = "_mta-sts";
        // The value is the REAL one, the same one the panel publishes: we ask whoever
        // knows it, we do not invent another one here.
        //
        // Before, it was "v=STSv1; id=" + System.currentTimeMillis(): an id taken from the clock,
        // recomputed at every page load. Two defects in one line. The first: whoever
        // followed these instructions published an id that does not match the policy served
        // and never changes again, so senders do not notice the changes --
        // exactly the defect the old panel's records carried along. The
        // second: the value shown changed at every glance, while the line next to it said
        // "configured correctly". Two ways of computing the same record are two records
        // that one day diverge; here they diverged right away.
        String mtaStsValue = org.daemoxcp.mail.system.MtaSts.currentTxtRecord();
        // currentTxtRecord() returns empty when it cannot compute it: better nothing than an
        // invented value. But an empty "Content" box in the instructions helps nobody,
        // so it says in words what will go there, without suggesting to paste nonsense.
        if (mtaStsValue == null || mtaStsValue.isBlank())
            mtaStsValue = "v=STSv1; id=<" + I18n.tr("server.dnsg.idByPanel") + ">";
        record.value = mtaStsValue;
        record.ttl = DEFAULT_TTL;
        record.dnsZone = domain;
        record.description = I18n.tr("server.dnsg.descSts");
        record.checkType = "MTA-STS";
        record.required = false;
        record.explanation = "<div class=\"alert alert-secondary mb-2\">\n<strong><i class=\"fas fa-circle-info me-1\" aria-hidden=\"true\"></i>" + tx("sts.optional") + "</strong>\n</div>\n"
            + "<div class=\"alert alert-primary mb-2\">\n<strong><i class=\"fas fa-location-dot me-1\" aria-hidden=\"true\"></i>" + tx("sts.zone", "zone", domain) + "</strong>\n</div>\n"
            + table(row("Type:", "TXT"), row("Name:", "<code>_mta-sts</code>"), row("Content:", code(mtaStsValue)), row("TTL:", "Auto"))
            + "<small class=\"text-muted\">\n" + th("sts.note", "domain", domain) + "\n</small>\n";
        return record;
    }

    // ============== The explanations: the structure here, the sentences in the language files ==============
    //
    // The sentences live in server.dnsx.*. The field labels (Type, Name, Content, TTL, Proxy
    // status) stay in English: they are the ones you read in the Cloudflare dashboard. The values
    // (domain, IP, hostname) always go in escaped; in the .html keys the text has only
    // strong, code and br, and I18nTest checks it.

    /** A sentence without HTML, ready for the page. The arguments come in pairs: name, value. */
    private static String tx(String key, String... kv) {
        return I18n.escapeHtml(I18n.tr("server.dnsx." + key, pairs(kv, true)));
    }

    /** A sentence with strong, code or br inside (.html key): the escape touches the values, not the text. */
    private static String th(String key, String... kv) {
        return I18n.tr("server.dnsx." + key + ".html", pairs(kv, true));
    }

    /** Like th, with a single value that is already HTML written here (a link). */
    private static String thLink(String key, String linkHtml) {
        return I18n.tr("server.dnsx." + key + ".html", java.util.Map.of("link", linkHtml));
    }

    private static java.util.Map<String, String> pairs(String[] kv, boolean escape) {
        java.util.Map<String, String> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put(kv[i], escape ? I18n.escapeHtml(kv[i + 1]) : kv[i + 1]);
        return m;
    }

    private static String code(String value) { return "<code>" + I18n.escapeHtml(value) + "</code>"; }

    private static String li(String html) { return "<li>" + html + "</li>\n"; }

    private static String[] row(String label, String valueHtml) { return new String[] {label, valueHtml}; }

    /** A row whose long value wraps wherever it happens to (the DKIM key). */
    private static String[] wideRow(String label, String valueHtml) { return new String[] {label, valueHtml, "wide"}; }

    /**
     * The record to create, one row per field. The first row is always the type (MX, A, TXT...): it names the table for
     * a screen reader in the caption. Each label is the row's header (th scope="row").
     */
    private static String table(String[]... rows) {
        StringBuilder sb = new StringBuilder("<table class=\"table table-sm\">\n<caption class=\"visually-hidden\">")
            .append(tx("recordTable", "type", rows[0][1])).append("</caption>\n");
        for (int i = 0; i < rows.length; i++) {
            sb.append("<tr><th scope=\"row\"").append(i == 0 ? " width=\"120\"" : "").append("><strong>").append(rows[i][0])
              .append("</strong></th><td").append(rows[i].length > 2 ? " data-style=\"word-break:break-all\"" : "")
              .append(">").append(rows[i][1]).append("</td></tr>\n");
        }
        return sb.append("</table>\n").toString();
    }

    private static String zone(String domain) {
        return "<div class=\"alert alert-primary mb-2\">\n<strong><i class=\"fas fa-location-dot me-1\" aria-hidden=\"true\"></i>" + tx("zone", "zone", domain) + "</strong>\n</div>\n";
    }

    private static String link(String url, String label) {
        return "<a href=\"" + url + "\" target=\"_blank\" rel=\"noopener\"><strong>" + label + "</strong></a>";
    }

    private static String guide(String id, String title, String body) {
        return "<div class=\"accordion-item\">\n<h2 class=\"accordion-header\">\n"
            + "<button class=\"accordion-button collapsed\" type=\"button\" data-bs-toggle=\"collapse\" data-bs-target=\"#" + id + "\">\n"
            + "<strong>" + title + "</strong>\n</button>\n</h2>\n"
            + "<div id=\"" + id + "\" class=\"accordion-collapse collapse\" data-bs-parent=\"#ptrAccordion\">\n"
            + "<div class=\"accordion-body\">\n" + body + "</div>\n</div>\n</div>\n";
    }

    /** DKIM not generated yet: what to do, with the page and button names that are really shown. */
    private static String dkimPlaceholderExplanation(String domain) {
        return "<div class=\"alert alert-warning mb-2\">\n<strong><i class=\"fas fa-triangle-exclamation me-1\" aria-hidden=\"true\"></i>" + tx("dkimTodo.title") + "</strong>\n</div>\n"
            + "<div class=\"alert alert-primary mb-2\">\n<strong><i class=\"fas fa-location-dot me-1\" aria-hidden=\"true\"></i>" + tx("dkimTodo.zone", "zone", domain) + "</strong>\n</div>\n"
            + "<strong>" + tx("dkimTodo.how") + "</strong>\n<ol>\n"
            + li(th("dkimTodo.1", "page", I18n.tr("nav.dns")))
            + li(th("dkimTodo.2", "domain", domain))
            + li(th("dkimTodo.3", "button", I18n.tr("dns.generateDkim")))
            + li(tx("dkimTodo.4"))
            + "</ol>\n";
    }

    /** PTR is not configured on Cloudflare: the guide for the most common providers. */
    private static String ptrExplanation(String ip, String hostname) {
        return "<div class=\"alert alert-danger mb-3\">\n<i class=\"fas fa-triangle-exclamation me-1\" aria-hidden=\"true\"></i>" + th("ptr.notCf") + "<br>\n<small>" + tx("ptr.onlyHost") + "</small>\n</div>\n\n"
            + "<div class=\"alert alert-dark mb-3\">\n<strong><i class=\"fas fa-bullseye me-1\" aria-hidden=\"true\"></i>" + tx("ptr.what") + "</strong>\n"
            + "<table class=\"table table-sm table-bordered mt-2 mb-0 bg-white\">\n"
            + "<caption class=\"visually-hidden\">" + tx("ptrTable") + "</caption>\n"
            + "<tr><th scope=\"row\" width=\"120\"><strong>IP Address:</strong></th><td>" + code(ip) + "</td></tr>\n"
            + "<tr><th scope=\"row\"><strong>Hostname:</strong></th><td>" + code(hostname) + "</td></tr>\n"
            + "</table>\n</div>\n\n<hr>\n\n"
            + "<div class=\"accordion\" id=\"ptrAccordion\">\n"
            + guide("hetznerGuide", "<i class=\"fas fa-book me-1\" aria-hidden=\"true\"></i>" + tx("ptr.hetzner.title"), "<ol>\n"
                + li(thLink("ptr.goTo", link("https://console.hetzner.cloud", "console.hetzner.cloud")))
                + li(th("ptr.hetzner.2")) + li(th("ptr.hetzner.3")) + li(tx("ptr.hetzner.4")) + li(th("ptr.hetzner.5"))
                + "<li>" + th("ptr.hetzner.6") + "\n<ul>\n"
                + li("<strong>Primary IP</strong> - <strong>Protocol</strong> - <strong>Reverse DNS</strong>")
                + li(th("ptr.hetzner.6b", "ip", ip))
                + "</ul>\n</li>\n"
                + li(th("ptr.hetzner.7")) + li(th("ptr.hetzner.8")) + li(th("ptr.hetzner.9", "host", hostname)) + li(th("ptr.hetzner.10"))
                + "</ol>\n"
                + "<div class=\"alert alert-info mb-2\">\n<small>" + th("ptr.hetzner.note") + "</small>\n</div>\n"
                + "<div class=\"alert alert-success mb-0\">\n<small><i class=\"fas fa-circle-check me-1\" aria-hidden=\"true\"></i>" + tx("ptr.hetzner.prop") + "</small>\n</div>\n")
            + guide("ovhGuide", "<i class=\"fas fa-book me-1\" aria-hidden=\"true\"></i>" + tx("ptr.ovh.title"), "<ol>\n"
                + li(thLink("ptr.goTo", link("https://www.ovh.com/manager/", "www.ovh.com/manager")))
                + li(tx("ptr.ovh.2")) + li(th("ptr.ovh.3"))
                + "<li>" + th("ptr.ovh.vps") + "\n<ul>\n"
                + li(th("ptr.clickOn", "label", "VPS")) + li(tx("ptr.ovh.vps.2")) + li(th("ptr.ovh.vps.3"))
                + "</ul>\n</li>\n"
                + "<li>" + th("ptr.ovh.ded") + "\n<ul>\n"
                + li(th("ptr.clickOn", "label", I18n.tr("server.dnsx.ptr.ovh.dedLabel"))) + li(tx("ptr.ovh.ded.2")) + li(th("ptr.ovh.ded.3"))
                + "</ul>\n</li>\n"
                + li(th("ptr.ovh.4", "ip", ip)) + li(th("ptr.threeDots"))
                + li(th("ptr.ovh.select", "label", I18n.tr("server.dnsx.ptr.ovh.reverseLabel")))
                + li(th("ptr.ovh.7", "host", hostname))
                + li(th("ptr.ovh.click", "label", I18n.tr("server.dnsx.ptr.ovh.confirmLabel")))
                + "</ol>\n"
                + "<div class=\"alert alert-warning mb-0\">\n<small><i class=\"fas fa-stopwatch me-1\" aria-hidden=\"true\"></i>" + tx("ptr.ovh.prop") + "</small>\n</div>\n")
            + guide("doGuide", "<i class=\"fas fa-book me-1\" aria-hidden=\"true\"></i>" + tx("ptr.do.title"),
                "<div class=\"alert alert-info mb-2\">\n" + th("ptr.do.note") + "\n</div>\n<ol>\n"
                + li(thLink("ptr.goTo", link("https://cloud.digitalocean.com", "cloud.digitalocean.com")))
                + li(th("ptr.do.2")) + li(th("ptr.do.3")) + li(th("ptr.do.4", "host", hostname)) + li(th("ptr.do.5"))
                + "</ol>\n"
                + "<div class=\"alert alert-success mb-0\">\n<small><i class=\"fas fa-circle-check me-1\" aria-hidden=\"true\"></i>" + tx("ptr.do.prop") + "</small>\n</div>\n")
            + guide("otherGuide", "<i class=\"fas fa-book me-1\" aria-hidden=\"true\"></i>" + tx("ptr.other.title"),
                "<strong>" + tx("ptr.other.generic") + "</strong>\n<ol>\n"
                + li(tx("ptr.other.1"))
                + "<li>" + tx("ptr.other.2") + "\n<ul>\n"
                + li("<strong>\"Reverse DNS\"</strong>") + li("<strong>\"rDNS\"</strong>") + li("<strong>\"PTR Record\"</strong>")
                + li("<strong>\"" + tx("ptr.other.inverse") + "\"</strong>")
                + "</ul>\n</li>\n"
                + li(th("ptr.other.3", "ip", ip, "host", hostname)) + li(tx("ptr.other.4"))
                + "</ol>\n"
                + "<div class=\"alert alert-secondary mb-0\">\n<small><i class=\"fas fa-lightbulb me-1\" aria-hidden=\"true\"></i>" + tx("ptr.other.help") + "</small>\n</div>\n")
            + "</div>\n\n<hr>\n\n"
            + "<div class=\"alert alert-warning mb-2\">\n<strong><i class=\"fas fa-magnifying-glass me-1\" aria-hidden=\"true\"></i>" + tx("ptr.verify.title") + "</strong><br>\n"
            + tx("ptr.verify.run") + "\n<pre class=\"bg-dark text-light p-2 rounded mt-2 mb-0\">dig -x " + I18n.escapeHtml(ip) + " +short</pre>\n"
            + "<small>" + th("ptr.verify.expect", "host", hostname) + "</small>\n</div>\n\n"
            + "<div class=\"alert alert-danger mb-0\">\n<strong><i class=\"fas fa-triangle-exclamation me-1\" aria-hidden=\"true\"></i>" + tx("ptr.why.title") + "</strong>\n<ul class=\"mb-0 mt-2\">\n"
            + li(th("ptr.why.1")) + li(tx("ptr.why.2")) + li(th("ptr.why.3", "host", hostname)) + li(tx("ptr.why.4"))
            + "</ul>\n</div>\n";
    }

    /**
     * The server's public IPv4, or "" if it is not known.
     *
     * Before, when it did not find it, it returned the text "YOUR_SERVER_IP": whoever checks "empty = I don't know"
     * took it for an address, and "Configure everything" could publish "v=spf1 ip4:YOUR_SERVER_IP mx -all". And
     * from the network interfaces it also accepted a 100.64.x.x (provider NAT), or discarded a 172.32.x.x by
     * mistake. Now: an address that is not public does not count, from either path.
     *
     * The server's own address first, the one it goes out with: until 28/12/2026 three services on the Internet were asked
     * each time, on servers that had it on their network card too. They are asked only when it is not there (a provider
     * that translates the addresses).
     */
    public String detectServerIp() {
        String own = goesOutWith("1.1.1.1");
        if (isPublicIpv4(own)) return own;
        // Try multiple services for reliability
        String[] services = {
            "https://api.ipify.org",
            "https://icanhazip.com",
            "https://ifconfig.me/ip"
        };

        for (String service : services) {
            try {
                URL url = new URL(service);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);

                try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    String line = reader.readLine();
                    String ip = line == null ? "" : line.trim();
                    if (isPublicIpv4(ip)) {
                        return ip;
                    }
                }
            } catch (Exception e) {
                // Try next service
            }
        }

        // Fallback: try to get from network interface
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                NetworkInterface iface = interfaces.nextElement();
                if (iface.isLoopback() || !iface.isUp()) continue;

                Enumeration<InetAddress> addresses = iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress addr = addresses.nextElement();
                    if (addr instanceof Inet4Address && isPublicIpv4(addr.getHostAddress())) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception e) {
            // ignore
        }

        return "";
    }

    /** The address this server would use to reach that one, as the kernel's routes say: nothing is sent. "" without a route. */
    static String goesOutWith(String there) {
        try (java.net.DatagramSocket s = new java.net.DatagramSocket()) {
            s.connect(new java.net.InetSocketAddress(InetAddress.ofLiteral(there), 53));
            return s.getLocalAddress().getHostAddress().replaceAll("%.*$", "");
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * True only for a public IPv4, written in decimal form with four parts. Excluded: 0/8, 10/8, 100.64/10 (provider
     * NAT), 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24,
     * 203.0.113/24 (documentation) and from 224 up (multicast and reserved). Pure.
     */
    public static boolean isPublicIpv4(String ip) {
        if (ip == null || !ip.matches("(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}"))
            return false;
        String[] p = ip.split("\\.");
        int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]), c = Integer.parseInt(p[2]);
        if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
        if (a == 100 && b >= 64 && b <= 127) return false;
        if (a == 169 && b == 254) return false;
        if (a == 172 && b >= 16 && b <= 31) return false;
        if (a == 192 && b == 0 && (c == 0 || c == 2)) return false;
        if (a == 192 && b == 168) return false;
        if (a == 198 && (b == 18 || b == 19)) return false;
        if (a == 198 && b == 51 && c == 100) return false;
        if (a == 203 && b == 0 && c == 113) return false;
        return true;
    }

    /**
     * The server's public IPv6, or "" if it is not known: the one it goes out with, otherwise what a service reachable
     * only over IPv6 says, otherwise the network interfaces. Only global addresses (2000::/3), never documentation, local
     * or link-local ones.
     */
    public String detectServerIpv6() {
        String own = goesOutWith("2606:4700:4700::1111");
        if (isPublicIpv6(own)) return own;
        try {
            HttpURLConnection conn = (HttpURLConnection) new URL("https://api6.ipify.org").openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                String line = reader.readLine();
                String ip = line == null ? "" : line.trim();
                if (isPublicIpv6(ip)) return ip;
            }
        } catch (Exception e) {
            // the network interfaces
        }
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                NetworkInterface iface = interfaces.nextElement();
                if (iface.isLoopback() || !iface.isUp()) continue;
                Enumeration<InetAddress> addresses = iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress addr = addresses.nextElement();
                    if (addr instanceof java.net.Inet6Address) {
                        String ip = addr.getHostAddress().replaceAll("%.*$", "");
                        if (isPublicIpv6(ip)) return ip;
                    }
                }
            }
        } catch (Exception e) {
            // ignore
        }
        return "";
    }

    /** True only for a global IPv6: 2000::/3, except documentation (2001:db8::/32). Pure. */
    public static boolean isPublicIpv6(String ip) {
        if (!InputValidator.isIpv6(ip) || ip.indexOf('.') >= 0) return false;
        try {
            byte[] b = InetAddress.ofLiteral(ip).getAddress();
            if (b.length != 16) return false;
            if ((b[0] & 0xE0) != 0x20) return false;
            // The documentation prefixes: 2001:db8::/32 and, since 2024, 3fff::/20 (RFC 9637), left out until 15/12/2026.
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && (b[3] & 0xff) == 0xb8) return false;
            return !((b[0] & 0xff) == 0x3f && (b[1] & 0xff) == 0xff && (b[2] & 0xf0) == 0);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * True if that address is among the addresses in a dig output (compared as an address, not as text). Pure: no
     * name is looked up. Until 15/12/2026 every word made of hex digits, dots and colons went to InetAddress.getByName,
     * which asks the DNS for a name such as "cafe.face." and reads "3600" or "127.1" as addresses.
     */
    public static boolean containsAddress(String digOutput, String ip) {
        InetAddress want = literalAddress(ip);
        if (digOutput == null || want == null) return false;
        for (String tok : digOutput.trim().split("\\s+"))
            if (want.equals(literalAddress(tok))) return true;
        return false;
    }

    /** The words of a dig output that are addresses, as written there (the names of a CNAME chain left out). Pure. */
    public static List<String> addressesIn(String digOutput) {
        List<String> out = new ArrayList<>();
        if (digOutput == null) return out;
        for (String tok : digOutput.trim().split("\\s+"))
            if (literalAddress(tok) != null) out.add(tok);
        return out;
    }

    /**
     * The address a word writes as dig writes one, or null: four decimal parts for IPv4, or an IPv6 with its colons.
     * Never a name, and never a short form such as "127.1". Pure.
     */
    static InetAddress literalAddress(String word) {
        if (word == null) return null;
        String w = word.trim();
        boolean v4 = w.matches("(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");
        boolean v6 = w.contains(":") && w.matches("[0-9a-fA-F:.]{2,45}");
        if (!v4 && !v6) return null;
        try {
            return InetAddress.ofLiteral(w);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The server's SPF value for that family: ip4 and/or ip6 with the addresses that are known, then mx and -all.
     * Null if none of that family is known: better no record than a wrong one. Pure.
     */
    public static String spfValue(String ip4, String ip6, org.daemoxcp.mail.system.IpFamily.Family family) {
        StringBuilder b = new StringBuilder("v=spf1");
        boolean any = false;
        if (family.v4() && isPublicIpv4(ip4)) { b.append(" ip4:").append(ip4); any = true; }
        // ip6 when mail goes out over IPv6, even outbound only (explicit: "mx" already covers it with the AAAA).
        if (family.sends6() && isPublicIpv6(ip6)) { b.append(" ip6:").append(ip6); any = true; }
        return any ? b.append(" mx -all").toString() : null;
    }

    /**
     * The addresses mail leaves from, the ones known: the IPv4 when the family uses IPv4, the IPv6 when mail leaves
     * over IPv6 (even outbound only), as spfValue puts them in the record. Pure.
     */
    public static List<String> sendingAddresses(String ip4, String ip6, org.daemoxcp.mail.system.IpFamily.Family family) {
        List<String> out = new ArrayList<>();
        if (family.v4() && isPublicIpv4(ip4)) out.add(ip4);
        if (family.sends6() && isPublicIpv6(ip6)) out.add(ip6);
        return out;
    }

    // ============== Model Classes ==============

    public static class DnsRecordSet {
        public String domain;
        public String mailServerHostname;
        public String serverIp;
        public List<DnsRecord> records;
    }

    public static class DnsRecord {
        public String type;          // MX, A, TXT, CNAME, SRV, PTR
        public String name;          // Record name (e.g., example.com, mail._domainkey.example.com)
        public String value;         // Record value
        public int ttl;              // Time to live
        public int priority;         // For MX records
        public String description;   // Human-readable description
        public String explanation;   // Detailed explanation
        public boolean required;     // Is this record required?
        public boolean configured;   // Is this record already configured?
        public String copyValue;     // Value to copy (simpler version)
        public String dnsZone;       // Which DNS zone to configure this in (e.g., "domain-d.test" or "example.com")
        /**
         * Which check this card belongs to: the same value as DnsCheck.recordType.
         *
         * Before, the page paired cards and checks by NAME. At the domain apex, however, there
         * are two different records with the same name -- MX and SPF -- and the second overwrote
         * the first in the map: the MX card ended up showing the verdict and the value
         * of the SPF ("OK: explicitly authorizes 203.0.113.77" under "Mail Exchange").
         * A pairing guessed from the name is a pairing that sooner or later goes wrong:
         * here it travels explicitly.
         */
        public String checkType;
        /**
         * The full value, when "value" alone is not enough to write the record.
         *
         * For an MX the priority is needed too, for an SRV also priority, weight and port: in
         * "value" there is only the target, because the other fields live elsewhere. The
         * page, however, showed it under the label "Value recommended by the panel", i.e. it
         * promised something to copy into your own DNS provider -- and whoever copied it
         * would have written an MX without priority and an SRV without port. An incomplete
         * value presented as complete is worse than no value.
         */
        public String fullValue;
    }

    public static class DnsVerificationResult {
        public String domain;
        public List<DnsCheck> checks;
        public boolean allPassed;
        public int score; // 0-100
    }

    public static class DnsCheck {
        public String recordType;
        public String recordName;
        public boolean passed;
        public String message;
        public String currentValue;
        public String expectedValue;
        /** Counts in the score. The optional ones do not: mail works without them too. */
        public boolean indispensable;
        /**
         * Informational: it is not an outcome, it is an observation. It is drawn in grey, not in
         * red. A red cross on something one decided not to do is noise, and the
         * noise teaches people to ignore all the other lines.
         */
        public boolean informational;
    }
}
