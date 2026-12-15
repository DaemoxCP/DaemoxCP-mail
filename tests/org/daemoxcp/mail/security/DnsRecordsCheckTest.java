package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.IpFamily;
import org.daemoxcp.mail.system.MtaStsSetup;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The DNS page's verification (DnsRecordsCheck.verifyAllRecords), with a stand-in dig that answers from a table, the
 * server's addresses and the address family chosen by the test, and the MTA-STS reading and the IPv6 reverse DNS
 * answered here: nothing is asked of the network. The test MySQL gives the mail server's name.
 *
 * Until 15/12/2026 nothing in the suite ran verifyAllRecords, and:
 *  - the A row took dig's first line and compared it as text: a mail name that is a CNAME read "Wrong IP: <the
 *    CNAME's target>" with the right address on the next line, and so did a second address of the server;
 *  - a null MX ("0 .", RFC 7505: the domain receives no mail) read as an MX pointing elsewhere, "they point to .";
 *  - the SPF row looked at the IPv4 only, while the panel sends over IPv6 too (BOTH, IPV6_OUT): an "ip4:" SPF read
 *    "OK"; on IPv6 only it failed every SPF that authorized the IPv6, naming the IPv4;
 *  - any SPF term counted wherever it stood: "-ip4:<the server>" (refused) read as an authorization, and so did an
 *    "mx" written after "-all", which no receiver reads;
 *  - on IPv6 only, the IPv4 reverse DNS failed the whole page and the score counted the A record not needed;
 *  - containsAddress gave every word of hex digits, dots and colons to InetAddress.getByName, which reads "127.1"
 *    and "3600" as addresses and asks the DNS for a name such as "cafe.face.".
 *
 * The addresses are placeholders: no packet is sent to them. The IPv6 documentation prefixes cannot be used, since
 * the panel rightly takes them for no server's address.
 *
 * Part 1 (the rules, pure) needs nothing; parts 2-7 need the test MySQL (-Dmysql.port=...).
 */
public class DnsRecordsCheckTest {

    static int failed = 0;
    static boolean tried = true;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String DOMAIN = "dnscheck-test.test";
    static final String IP4 = "5.6.7.8";
    static final String IP6 = "2a02:25:0:1::25";

    /** What the stand-in dig answers: "TYPE name" -> its lines; a missing key answers nothing (NOERROR, no data). */
    static final Map<String, String> answers = new HashMap<>();
    /** The queries the stand-in dig cannot ask: it ends as dig does when no server answers. */
    static final List<String> unreachable = new java.util.ArrayList<>();
    static String serverIp4 = IP4, serverIp6 = IP6;
    static IpFamily.Family family = IpFamily.Family.BOTH;

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        rules();

        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("\n  (parts 2-7 not tried: they need the test MySQL, -Dmysql.port=...)");
            tried = false;
        } else {
            verification(port);
        }
        if (!tried) {
            System.out.println(failed == 0 ? "\nALL OK, parts 2-7 NOT TRIED" : "\n" + failed + " CHECKS FAILED");
            System.exit(failed == 0 ? 2 : 1);
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** Part 1: the SPF's passing mechanisms, ip6 prefixes, the addresses in a dig output. */
    static void rules() {
        System.out.println("== 1. The rules ==");
        check("passing: the order and the qualifiers ("
                        + DnsRules.passing("v=spf1 +mx ?a ~ip4:1.2.3.4 -ip6:2a02:25::1 include:x.test -all ip4:5.6.7.8") + ")",
                DnsRules.passing("v=spf1 +mx ?a ~ip4:1.2.3.4 -ip6:2a02:25::1 include:x.test -all ip4:5.6.7.8")
                        .equals(List.of("+mx", "include:x.test")));
        check("passing: a modifier is not a mechanism", DnsRules.passing("v=spf1 redirect=_spf.x.test").isEmpty());
        check("a refused ip4 is not an authorization", !DnsRules.authorizeIp4("v=spf1 -ip4:5.6.7.8 -all", IP4));
        check("an ip4 after -all is never read", !DnsRules.authorizeIp4("v=spf1 -all ip4:5.6.7.8", IP4));
        check("an ip4 prefix authorizes", DnsRules.authorizeIp4("v=spf1 ip4:5.6.7.0/24 -all", IP4));
        check("an ip6 prefix covers the address", DnsRules.authorizeIp6("v=spf1 ip6:2a02:25:0:1::/64 -all", IP6));
        check("  and not one outside it", !DnsRules.authorizeIp6("v=spf1 ip6:2a02:25:0:2::/64 -all", IP6));
        check("  one address, written another way", DnsRules.authorizeIp6("v=spf1 ip6:2a02:0025:0:1:0:0:0:0025 -all", IP6));
        check("  /0 covers any IPv6, /129 nothing", DnsRules.ip6Covers("::/0", IP6) && !DnsRules.ip6Covers("2a02::/129", IP6));
        check("  never an IPv4", !DnsRules.ip6Covers("::/0", IP4));
        check("authorizes(): each address by its family", DnsRules.authorizes("v=spf1 ip4:5.6.7.8 ip6:2a02::/16 -all", IP4)
                && DnsRules.authorizes("v=spf1 ip4:5.6.7.8 ip6:2a02::/16 -all", IP6));
        DnsRules.SpfOutcome mx = DnsRules.analyzeSpf(List.of("v=spf1 mx -all"));
        DnsRules.SpfOutcome mxLate = DnsRules.analyzeSpf(List.of("v=spf1 -all mx"));
        check("an mx before -all passes, after it it does not", mx.viaMx && !mxLate.viaMx);
        DnsRules.SpfOutcome ip4Only = DnsRules.analyzeSpf(List.of("v=spf1 ip4:5.6.7.8 -all"));
        check("spfLeavesOut: an ip4-only SPF leaves the IPv6 out (" + DnsRules.spfLeavesOut(ip4Only, List.of(IP4, IP6)) + ")",
                DnsRules.spfLeavesOut(ip4Only, List.of(IP4, IP6)).equals(List.of(IP6)));
        check("  an mx leaves nothing out", DnsRules.spfLeavesOut(mx, List.of(IP4, IP6)).isEmpty());

        check("containsAddress: past a CNAME's name", DnsRecordsGenerator.containsAddress("edge.cdn.test.\n5.6.7.8", IP4));
        check("  an IPv6 written another way", DnsRecordsGenerator.containsAddress("2a02:0025:0:1:0:0:0:0025", IP6));
        check("  \"127.1\" is not 127.0.0.1", !DnsRecordsGenerator.containsAddress("127.1", "127.0.0.1"));
        check("  \"3600\" is not 0.0.14.16", !DnsRecordsGenerator.containsAddress("3600", "0.0.14.16"));
        check("  a name of hex letters is not an address, and is never looked up",
                DnsRecordsGenerator.literalAddress("cafe.face.") == null && DnsRecordsGenerator.literalAddress("bad.cafe") == null);
        check("addressesIn: the addresses, as written, without the names ("
                        + DnsRecordsGenerator.addressesIn("edge.cdn.test.\n5.6.7.9\n2a02:25::99") + ")",
                DnsRecordsGenerator.addressesIn("edge.cdn.test.\n5.6.7.9\n2a02:25::99").equals(List.of("5.6.7.9", "2a02:25::99")));
        check("documentation addresses are not public: 2001:db8::/32 and 3fff::/20 (RFC 9637)",
                !DnsRecordsGenerator.isPublicIpv6("2001:db8::25") && !DnsRecordsGenerator.isPublicIpv6("3fff::25")
                        && !DnsRecordsGenerator.isPublicIpv6("3fff:fff:ffff::1") && DnsRecordsGenerator.isPublicIpv6("3ffe::25")
                        && DnsRecordsGenerator.isPublicIpv6("3fff:1000::1")
                        && DnsRecordsGenerator.isPublicIpv6(IP6));
        check("  so the SPF value leaves one out", DnsRecordsGenerator.spfValue(IP4, "3fff::25", IpFamily.Family.BOTH)
                .equals("v=spf1 ip4:" + IP4 + " mx -all"));
        check("sendingAddresses: the IPv6 only when mail leaves over IPv6",
                DnsRecordsGenerator.sendingAddresses(IP4, IP6, IpFamily.Family.IPV4).equals(List.of(IP4))
                        && DnsRecordsGenerator.sendingAddresses(IP4, IP6, IpFamily.Family.IPV6_OUT).equals(List.of(IP4, IP6))
                        && DnsRecordsGenerator.sendingAddresses(IP4, IP6, IpFamily.Family.IPV6).equals(List.of(IP6)));
    }

    static void verification(String port) throws Exception {
        Path dir = Files.createTempDirectory("dns-check");
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        String mail = db.getSetting("mail_hostname", "mail." + DOMAIN);
        System.out.println("  (the mail server's name in the test database: " + mail + ")");

        var keepDig = DnsRecordsCheck.digCommand;
        var keepFamily = DnsRecordsCheck.familyInUse;
        var keepRecord = DnsRecordsCheck.stsRecord;
        var keepPolicy = DnsRecordsCheck.stsPolicy;
        var keepLookup = ReverseDns.lookup;
        try {
            DnsRecordsCheck.digCommand = q -> {
                String key = String.join(" ", q);
                if (unreachable.contains(key))
                    return new Shell.Result(9, ";; connection timed out; no servers could be reached\n", false, List.of("dig"));
                String a = answers.get(key);
                return new Shell.Result(0, a == null ? "" : a + "\n", false, List.of("dig"));
            };
            DnsRecordsCheck.familyInUse = () -> family;
            DnsRecordsCheck.stsRecord = d -> MtaStsSetup.parseTxt(0, ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n");
            DnsRecordsCheck.stsPolicy = d -> new JSONObject().put("ok", false);
            // The IPv6 reverse DNS (ReverseDns): the server's IPv6 gives the mail name, and the name gives it back
            ReverseDns.lookup = (type, name) -> "PTR".equals(type) ? mail + "."
                    : "AAAA".equals(type) && name.equalsIgnoreCase(mail) ? serverIp6 : "";
            DnsRecordsGenerator generator = new DnsRecordsGenerator(db) {
                @Override public String detectServerIp() { return serverIp4; }
                @Override public String detectServerIpv6() { return serverIp6; }
            };
            DnsRecordsCheck check = generator.verification;

            System.out.println("\n== 2. The A and AAAA rows ==");
            good(mail);
            answers.put("A " + mail, "edge.cdn.test.\n" + IP4);
            DnsRecordsGenerator.DnsCheck a = row(check.verifyAllRecords(DOMAIN), "A", null);
            check("a mail name that is a CNAME: green (" + a.message + ")", a.passed);
            answers.put("A " + mail, "5.6.7.9\n" + IP4);
            a = row(check.verifyAllRecords(DOMAIN), "A", null);
            check("two addresses, the server's the second: green (" + a.message + ")", a.passed);
            answers.put("A " + mail, "edge.cdn.test.\n5.6.7.9");
            a = row(check.verifyAllRecords(DOMAIN), "A", null);
            check("another address: red, naming the address, not the CNAME's target (" + a.message + ")",
                    !a.passed && a.message.contains("5.6.7.9") && !a.message.contains("edge.cdn.test"));
            answers.put("A " + mail, IP4);
            serverIp4 = "";
            a = row(check.verifyAllRecords(DOMAIN), "A", null);
            check("the server's IPv4 not known: red, saying so, not \"Wrong IP\" (" + a.message + ")",
                    !a.passed && a.message.equals(I18n.tr("server.dnsg.ipNotDetected")));
            serverIp4 = IP4;
            answers.put("AAAA " + mail, "edge.cdn.test.\n" + IP6);
            DnsRecordsGenerator.DnsCheck aaaa = row(check.verifyAllRecords(DOMAIN), "AAAA", null);
            check("an AAAA past a CNAME: green (" + aaaa.message + ")", aaaa.passed);
            answers.put("AAAA " + mail, "edge.cdn.test.\n2a02:25::99");
            aaaa = row(check.verifyAllRecords(DOMAIN), "AAAA", null);
            check("another IPv6: red, naming the address (" + aaaa.message + ")",
                    !aaaa.passed && aaaa.message.contains("2a02:25::99") && !aaaa.message.contains("edge.cdn.test"));

            System.out.println("\n== 3. The MX row ==");
            good(mail);
            answers.put("MX " + DOMAIN, "0 .");
            DnsRecordsGenerator.DnsCheck mx = row(check.verifyAllRecords(DOMAIN), "MX", null);
            check("a null MX: red, saying the domain receives no mail (" + mx.message + ")", !mx.passed
                    && mx.message.equals(I18n.tr("server.dnsg.mxNull", Map.of("h", mail))));
            answers.put("MX " + DOMAIN, "0 .\n10 " + mail + ".");
            mx = row(check.verifyAllRecords(DOMAIN), "MX", null);
            check("a null MX next to the server's: still red", !mx.passed && mx.message.contains("RFC 7505"));
            answers.put("MX " + DOMAIN, "10 " + mail + ".");
            mx = row(check.verifyAllRecords(DOMAIN), "MX", null);
            check("the server's MX: green (" + mx.message + ")", mx.passed);
            answers.put("MX " + DOMAIN, "10 other.test.");
            mx = row(check.verifyAllRecords(DOMAIN), "MX", null);
            check("an MX elsewhere: red, naming it", !mx.passed && mx.message.contains("other.test"));
            unreachable.add("MX " + DOMAIN);
            mx = row(check.verifyAllRecords(DOMAIN), "MX", null);
            check("a DNS that does not answer: red, saying it could not ask (" + mx.message + ")", !mx.passed
                    && mx.message.equals(I18n.tr("server.dnsg.dnsNotAsked", Map.of("m", "connection timed out; no servers could be reached"))));
            unreachable.clear();

            System.out.println("\n== 4. The SPF row, by the family ==");
            good(mail);
            family = IpFamily.Family.BOTH;
            DnsRecordsGenerator.DnsCheck spf = spfWith(check, "v=spf1 ip4:5.6.7.8 -all");
            check("mail leaves over IPv6 too, an ip4-only SPF: red, naming the IPv6 (" + spf.message + ")",
                    !spf.passed && spf.message.contains(IP6) && !spf.message.contains(IP4));
            check("  the record shown as expected has the ip6 (" + spf.expectedValue + ")",
                    spf.expectedValue.equals("v=spf1 ip4:" + IP4 + " ip6:" + IP6 + " mx -all"));
            spf = spfWith(check, "v=spf1 ip4:5.6.7.8 ip6:2a02:25:0:1::/64 -all");
            check("ip4 and ip6: green, naming both (" + spf.message + ")", spf.passed && spf.message.contains(IP4) && spf.message.contains(IP6));
            spf = spfWith(check, "v=spf1 mx -all");
            check("mx: green (" + spf.message + ")", spf.passed && spf.message.equals(I18n.tr("server.dnsg.spfOkMx")));
            family = IpFamily.Family.IPV6_OUT;
            spf = spfWith(check, "v=spf1 ip4:5.6.7.8 -all");
            check("IPv6 outbound only, an ip4-only SPF: red", !spf.passed && spf.message.contains(IP6));
            family = IpFamily.Family.IPV4;
            spf = spfWith(check, "v=spf1 ip4:5.6.7.8 -all");
            check("IPv4 only, an ip4 SPF: green (" + spf.message + ")", spf.passed);
            spf = spfWith(check, "v=spf1 -ip4:5.6.7.8 -all");
            check("a refused ip4: red (" + spf.message + ")", !spf.passed);
            spf = spfWith(check, "v=spf1 -all mx");
            check("an mx after -all: red", !spf.passed);
            spf = spfWith(check, "v=spf1 include:_spf.example.test -all");
            check("an include: green, stated as it is (" + spf.message + ")", spf.passed
                    && spf.message.startsWith(I18n.tr("server.dnsg.spfInclude.one")));
            family = IpFamily.Family.IPV6;
            spf = spfWith(check, "v=spf1 ip6:2a02:25:0:1::25 -all");
            check("IPv6 only, an ip6 SPF: green (" + spf.message + ")", spf.passed && spf.message.contains(IP6));
            spf = spfWith(check, "v=spf1 ip4:5.6.7.8 -all");
            check("IPv6 only, an ip4-only SPF: red, naming the IPv6 (" + spf.message + ")", !spf.passed
                    && spf.message.contains(IP6) && !spf.message.contains(IP4));
            serverIp4 = "";
            serverIp6 = "";
            spf = spfWith(check, "v=spf1 ip4:5.6.7.8 -all");
            check("no address known: red, saying so (" + spf.message + ")", !spf.passed
                    && spf.message.equals(I18n.tr("server.dnsg.ipNotDetected")));
            serverIp4 = IP4;
            serverIp6 = IP6;

            System.out.println("\n== 5. IPv6 only: the IPv4 reverse DNS and the score ==");
            family = IpFamily.Family.IPV6;
            good(mail);
            answers.remove("A " + mail);
            serverIp4 = "";
            DnsRecordsGenerator.DnsVerificationResult r = check.verifyAllRecords(DOMAIN);
            DnsRecordsGenerator.DnsCheck ptr4 = row(r, "PTR", "");
            check("the IPv4 reverse DNS is shown, red (" + (ptr4 == null ? null : ptr4.message) + ")", ptr4 != null && !ptr4.passed);
            check("  but the page is all green: IPv4 is not used (" + failing(r) + ")", r.allPassed);
            check("  and the score counts the AAAA, not the A (" + r.score + ")", r.score == 100);
            serverIp4 = IP4;
            family = IpFamily.Family.BOTH;
            good(mail);
            r = check.verifyAllRecords(DOMAIN);
            check("both families, every record right: all green, score 100 (" + failing(r) + ", " + r.score + ")",
                    r.allPassed && r.score == 100);
            answers.remove("A " + mail);
            r = check.verifyAllRecords(DOMAIN);
            check("both families without the A: not all green, score 80 (" + r.score + ")", !r.allPassed && r.score == 80);

            System.out.println("\n== 6. The IPv4 reverse DNS ==");
            good(mail);
            DnsRecordsGenerator.DnsCheck ptr = row(check.verifyAllRecords(DOMAIN), "PTR", IP4);
            check("PTR and its A back to the server: green (" + ptr.message + ")", ptr.passed);
            answers.put("-x " + IP4, "other.test.");
            ptr = row(check.verifyAllRecords(DOMAIN), "PTR", IP4);
            check("a PTR naming another host: red (" + ptr.message + ")", !ptr.passed && ptr.message.contains("other.test"));

            System.out.println("\n== 7. Every row asked through the stand-in ==");
            good(mail);
            answers.clear();
            unreachable.clear();
            List<String> asked = new java.util.ArrayList<>();
            DnsRecordsCheck.digCommand = q -> {
                asked.add(String.join(" ", q));
                return new Shell.Result(0, "", false, List.of("dig"));
            };
            check.verifyAllRecords(DOMAIN);
            check("the verification asked dig only through DnsRecordsCheck.digCommand (" + asked.size() + " queries)",
                    asked.size() >= 9 && asked.contains("MX " + DOMAIN) && asked.contains("A " + mail));
        } finally {
            DnsRecordsCheck.digCommand = keepDig;
            DnsRecordsCheck.familyInUse = keepFamily;
            DnsRecordsCheck.stsRecord = keepRecord;
            DnsRecordsCheck.stsPolicy = keepPolicy;
            ReverseDns.lookup = keepLookup;
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }
    }

    /** Every record right for the domain, as the panel would publish it. */
    static void good(String mail) {
        answers.clear();
        unreachable.clear();
        serverIp4 = IP4;
        serverIp6 = IP6;
        answers.put("A " + mail, IP4);
        answers.put("AAAA " + mail, IP6);
        answers.put("MX " + DOMAIN, "10 " + mail + ".");
        answers.put("TXT " + DOMAIN, "\"v=spf1 ip4:" + IP4 + " ip6:" + IP6 + " mx -all\"");
        answers.put("TXT mail._domainkey." + DOMAIN, "\"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\"");
        answers.put("TXT _dmarc." + DOMAIN, "\"v=DMARC1; p=none\"");
        answers.put("-x " + IP4, mail + ".");
    }

    static DnsRecordsGenerator.DnsCheck spfWith(DnsRecordsCheck check, String record) {
        answers.put("TXT " + DOMAIN, "\"" + record + "\"");
        return row(check.verifyAllRecords(DOMAIN), "SPF", null);
    }

    /** The row of that type (and that name, when given). */
    static DnsRecordsGenerator.DnsCheck row(DnsRecordsGenerator.DnsVerificationResult r, String type, String name) {
        for (DnsRecordsGenerator.DnsCheck c : r.checks)
            if (type.equals(c.recordType) && (name == null || name.equals(c.recordName))) return c;
        throw new IllegalStateException("no " + type + " row" + (name == null ? "" : " for " + name));
    }

    static String failing(DnsRecordsGenerator.DnsVerificationResult r) {
        StringBuilder b = new StringBuilder();
        for (DnsRecordsGenerator.DnsCheck c : r.checks)
            if (!c.passed && !c.informational) b.append(b.length() == 0 ? "" : "; ").append(c.recordType).append(" ").append(c.recordName);
        return b.length() == 0 ? "none failing" : "failing: " + b;
    }
}
