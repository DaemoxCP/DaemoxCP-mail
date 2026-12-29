package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.util.List;

/**
 * Tests the logic the MTA-STS plan uses to decide, with the server's real cases. It does not test
 * that the code compiles: it tests that it tells the truth.
 *
 * Reading the TXT record is tested in two ways. The meaning of every dig output, with real recorded
 * outputs (plus variants built on them): it holds everywhere, even without a network. Then the real
 * DNS: if it can be reached from here the real facts are required (on gmail.com the record is
 * there, a SERVFAIL is not "absent"), otherwise the reading is required to say NOT_ASKED and never a
 * made-up ABSENT. Before, the test took the DNS for granted and failed on every machine that did not
 * have it, while the reading answered right.
 *
 * Two v=STSv1 records on the same name are worth zero for senders (RFC 8461 §3.1): the reading must
 * say TOO_MANY, and the record step in the plan must not show as done.
 *
 * The panel's texts are read in English (I18n.setCurrent): outside a request it writes Italian.
 */
public class MtaStsTest {

    static int failed = 0;

    static void require(String what, boolean condition) {
        System.out.println((condition ? "  OK   " : "  FAILED ") + what);
        if (!condition) failed++;
    }

    static void randomBytes(String what, int digOutput, String printed, MtaStsDns.TxtOutcome outcome, String content) {
        MtaStsDns.TxtReading l = MtaStsDns.parseTxt(digOutput, printed);
        require(what + " -> " + l.outcome + (l.content.isEmpty() ? "" : " \"" + l.content + "\""),
                l.outcome == outcome && l.content.equals(content));
    }

    /** The state of dig's answer for a TXT (NOERROR, NXDOMAIN, SERVFAIL...), or "". */
    static String digState(String name) {
        try {
            ProcessBuilder pb = new ProcessBuilder("dig", "+noall", "+comments", "+time=3", "+tries=1", "TXT", name);
            Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes());
            p.waitFor();
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("status:\\s*([A-Z]+)").matcher(out);
            return m.find() ? m.group(1) : "";
        } catch (Exception e) {
            return "";
        }
    }

    /** Does dig reach a DNS from here? It asks who serves the root, with little patience. */
    static boolean digAnswers() {
        try {
            ProcessBuilder pb = new ProcessBuilder("dig", "+short", "+time=3", "+tries=1", ".", "NS");
            Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes()).trim();
            return p.waitFor() == 0 && !out.isEmpty();
        } catch (Exception e) {
            return false;   // dig not there
        }
    }

    /** The "txt" step among those testAndTxtSteps() returns. */
    static MtaStsPlan.Step txtStep(List<MtaStsPlan.TxtReview> reviews, String expected) {
        for (MtaStsPlan.Step p : MtaStsPlan.testAndTxtSteps(reviews, expected))
            if ("txt".equals(p.key)) return p;
        throw new IllegalStateException("the txt step is missing");
    }

    static MtaStsDns.NameReview e(String d, MtaStsDns.NameState s, String m,
                                    boolean resolves, boolean proxy, boolean crooked) {
        return new MtaStsDns.NameReview(d, s, m, resolves, proxy, crooked);
    }

    public static void main(String[] a) throws Exception {

        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        System.out.println("\n== split(): the real case of domain-d.test ==");
        // mta-sts.domain-d.test is not in the zone; the wildcard *.domain-d.test answers, proxied.
        var rip = MtaStsSetup.split(List.of(
                e("domain-d.test", MtaStsDns.NameState.ABSENT, "not in the zone", true, true, false)));
        require("the domain ends up among the absent ones", rip.absent.size() == 1);
        require("and ALSO among those that go through the proxy (it was the false green)", rip.proxied.size() == 1);
        require("the plan knows the proxy comes from a wildcard", rip.proxyFromWildcard);
        require("the proxy line names the wildcard", rip.proxied.get(0).contains("*.domain-d.test"));

        System.out.println("\n== split(): a record both WRONG and PROXIED ==");
        // Before, it ended up only in the proxy count, because the reason contained "Cloudflare": the
        // CNAME step declared "all present and right" a record that pointed elsewhere.
        rip = MtaStsSetup.split(List.of(
                e("x.it", MtaStsDns.NameState.TO_FIX,
                  "points to \"other.host\" instead of \"mail.domain-b.test\"; goes through Cloudflare",
                  true, true, true)));
        require("it appears among the crooked ones", rip.crooked.size() == 1);
        require("it ALSO appears among the proxied ones", rip.proxied.size() == 1);
        require("the proxy does not come from a wildcard", !rip.proxyFromWildcard);

        System.out.println("\n== split(): right record but proxied ==");
        rip = MtaStsSetup.split(List.of(
                e("y.it", MtaStsDns.NameState.TO_FIX, "goes through Cloudflare", true, true, false)));
        require("it is not crooked", rip.crooked.isEmpty());
        require("it is proxied", rip.proxied.size() == 1);

        System.out.println("\n== split(): blind, propagating, all in place ==");
        rip = MtaStsSetup.split(List.of(
                e("c.it", MtaStsDns.NameState.BLIND, "zone not visible", false, false, false),
                e("p.it", MtaStsDns.NameState.RIGHT, "points straight", false, false, false),
                e("ok.it", MtaStsDns.NameState.RIGHT, "points straight", true, false, false)));
        require("the blind one stays blind", rip.blind.size() == 1);
        require("the right one that does not resolve yet is propagating", rip.propagating.size() == 1);
        require("the right one that resolves appears nowhere",
                rip.absent.isEmpty() && rip.crooked.isEmpty() && rip.proxied.isEmpty());

        System.out.println("\n== parseTxt(): what every dig output means ==");
        // REAL outputs of "dig +noall +comments +answer TXT _mta-sts.<domain>", recorded on 2/10/2026
        // with BIND 9.18 and the resolver 8.8.8.8 (which validates DNSSEC).
        String published = ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 32535\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 512\n;; ANSWER SECTION:\n_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"v=STSv1; id=0fec393151a7c577266a\"\n\n";
        String servfail = ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 37005\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 512\n; EDE: 9 (DNSKEY Missing): (No DNSKEY matches DS RRs of dnssec-failed.org)\n";
        String nxdomain = ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 2902\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 512\n";
        String withoutTxt = ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 19074\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 512\n";
        String unreachable = ";; communications error to 192.0.2.1#53: connection refused\n;; no servers could be reached\n";
        randomBytes("domain-d.test, record published", 0, published,
                MtaStsDns.TxtOutcome.PRESENT, "v=STSv1; id=0fec393151a7c577266a");
        randomBytes("dnssec-failed.org, SERVFAIL: the DNS does not say what is there", 0, servfail,
                MtaStsDns.TxtOutcome.NOT_ASKED, "");
        randomBytes("non-existent name (NXDOMAIN)", 0, nxdomain, MtaStsDns.TxtOutcome.ABSENT, "");
        randomBytes("example.com, the name is there but without TXT", 0, withoutTxt, MtaStsDns.TxtOutcome.ABSENT, "");
        randomBytes("DNS not answering (dig exits with 9)", 9, unreachable, MtaStsDns.TxtOutcome.NOT_ASKED, "");
        // The plan writes the why next to the domain: a SERVFAIL is looked for in the zone, a DNS
        // that does not answer in this server's network.
        String why = MtaStsDns.parseTxt(0, servfail).reason;
        require("the plan says the DNS answered SERVFAIL: \"" + why + "\"", why.contains("SERVFAIL"));
        why = MtaStsDns.parseTxt(9, unreachable).reason;
        require("and that no DNS answered: \"" + why + "\"", why.equals("no DNS answers"));
        // Variants built on domain-d.test's real answer.
        String line = "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"v=STSv1; id=0fec393151a7c577266a\"";
        randomBytes("record split into two strings", 0,
                published.replace(line, "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"v=STSv1; \" \"id=0fec393151a7c577266a\""),
                MtaStsDns.TxtOutcome.PRESENT, "v=STSv1; id=0fec393151a7c577266a");
        randomBytes("next to another TXT on the same name", 0,
                published.replace(line, "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"google-site-verification=abc\"\n" + line),
                MtaStsDns.TxtOutcome.PRESENT, "v=STSv1; id=0fec393151a7c577266a");
        randomBytes("behind a CNAME", 0,
                published.replace(line, "_mta-sts.domain-d.test.\t300\tIN\tCNAME\t_mta-sts.other.net.\n_mta-sts.other.net.\t300\tIN\tTXT\t\"v=STSv1; id=7\""),
                MtaStsDns.TxtOutcome.PRESENT, "v=STSv1; id=7");
        randomBytes("upper case", 0, published.replace("v=STSv1; id=0fec393151a7c577266a", "V=STSV1; id=2"),
                MtaStsDns.TxtOutcome.PRESENT, "V=STSV1; id=2");
        randomBytes("only other TXT records", 0, published.replace(line, "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"google-site-verification=abc\""),
                MtaStsDns.TxtOutcome.ABSENT, "");
        randomBytes("REFUSED", 0, servfail.replace("SERVFAIL", "REFUSED"), MtaStsDns.TxtOutcome.NOT_ASKED, "");
        randomBytes("output without the answer's state", 0, "something that is not dig\n", MtaStsDns.TxtOutcome.NOT_ASKED, "");
        // With "dig +short" (as it was) SERVFAIL and NXDOMAIN print the same thing, that is nothing:
        // that is why the reading asks for the answer's state.
        randomBytes("the dig +short output of a SERVFAIL is not enough to say ABSENT", 0, "", MtaStsDns.TxtOutcome.NOT_ASKED, "");

        System.out.println("\n== parseTxt(): two v=STSv1 records on the same name ==");
        // For senders they are worth zero (RFC 8461 §3.1). Before, the reading took the first and said
        // PRESENT: here the first is exactly the right one, the most deceiving case.
        String old = "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"v=STSv1; id=1700000000000\"";
        String two = published.replace(line, line + "\n" + old);
        randomBytes("the right one and one with the old id", 0, two, MtaStsDns.TxtOutcome.TOO_MANY, "");
        MtaStsDns.TxtReading l2 = MtaStsDns.parseTxt(0, two);
        require("and it reports both: " + l2.values,
                l2.values.equals(List.of("v=STSv1; id=0fec393151a7c577266a", "v=STSv1; id=1700000000000")));
        randomBytes("one written in upper case (mailauth counts it)", 0,
                published.replace(line, line + "\n_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"V=STSV1; id=2\""),
                MtaStsDns.TxtOutcome.TOO_MANY, "");
        randomBytes("two records and a TXT that has nothing to do with it", 0,
                published.replace(line, "_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"google-site-verification=abc\"\n"
                        + line + "\n" + old),
                MtaStsDns.TxtOutcome.TOO_MANY, "");
        randomBytes("same text, but two records (one split): they are two", 0,
                published.replace(line, line + "\n_mta-sts.domain-d.test.\t3498\tIN\tTXT\t\"v=STSv1; \" \"id=0fec393151a7c577266a\""),
                MtaStsDns.TxtOutcome.TOO_MANY, "");
        randomBytes("two records behind a CNAME", 0,
                published.replace(line, "_mta-sts.domain-d.test.\t300\tIN\tCNAME\t_mta-sts.other.net.\n"
                        + "_mta-sts.other.net.\t300\tIN\tTXT\t\"v=STSv1; id=7\"\n"
                        + "_mta-sts.other.net.\t300\tIN\tTXT\t\"v=STSv1; id=8\""),
                MtaStsDns.TxtOutcome.TOO_MANY, "");

        System.out.println("\n== testAndTxtSteps(): the record step in the plan ==");
        String expected = "v=STSv1; id=0fec393151a7c577266a";
        MtaStsDns.TxtReading one = MtaStsDns.parseTxt(0, published);
        MtaStsPlan.Step p = txtStep(List.of(
                new MtaStsPlan.TxtReview("domain-d.test", true, one)), expected);
        require("a right record and the policy answering: done (" + p.detail + ")", "done".equals(p.state));
        // One record, but with the id of a policy that is no longer the one served (the old panel's fixed id):
        // senders would not notice the next change, so the step is not done.
        MtaStsDns.TxtReading oldId =
                MtaStsDns.parseTxt(0, published.replace("id=0fec393151a7c577266a", "id=1700000000000"));
        p = txtStep(List.of(new MtaStsPlan.TxtReview("domain-d.test", true, oldId)), expected);
        require("one record with an old id: NOT done, its id to update (" + p.detail + ")", "todo".equals(p.state)
                && p.detail.contains("domain-d.test " + org.daemoxcp.mail.i18n.I18n.tr("server.sts.idToUpdate")));
        p = txtStep(List.of(new MtaStsPlan.TxtReview("domain-d.test", true, l2)), expected);
        require("two records, even with the first right: NOT done -> " + p.state + " (" + p.detail + ")",
                "todo".equals(p.state));
        require("the detail names both records",
                p.detail.contains("id=0fec393151a7c577266a") && p.detail.contains("id=1700000000000"));
        require("and the reason says why it matters", p.reason != null && p.reason.contains("RFC 8461"));
        p = txtStep(List.of(new MtaStsPlan.TxtReview("domain-d.test", true, l2),
                             new MtaStsPlan.TxtReview("domain-a.test", true, one)), expected);
        require("a domain in place does not cover the one with two records: " + p.state, "todo".equals(p.state));
        p = txtStep(List.of(new MtaStsPlan.TxtReview("domain-d.test", false, l2)), expected);
        require("two records and the policy not answering: reported as not kept (" + p.detail + ")",
                "todo".equals(p.state) && p.detail.contains("NOT kept"));
        p = txtStep(List.of(new MtaStsPlan.TxtReview("domain-d.test", true,
                MtaStsDns.parseTxt(0, servfail))), expected);
        require("a SERVFAIL stays uncertain, with the reason (" + p.detail + ")",
                "uncertain".equals(p.state) && p.detail.contains("SERVFAIL"));

        System.out.println("\n== readTxt(): the real DNS, on a public domain that publishes MTA-STS ==");
        // gmail.com publishes _mta-sts with "v=STSv1; id=...": a public fact, not a domain of ours.
        if (digAnswers()) {
            for (String d : new String[]{"gmail.com", "name-that-does-not-exist-99887.invalid"}) {
                MtaStsDns.TxtReading l = MtaStsDns.readTxt(d);
                System.out.println("  " + d + " -> " + l.outcome + "  \"" + l.content + "\"");
                if (d.equals("gmail.com")) {
                    require("on gmail.com the TXT is SEEN (before, the plan did not get there)",
                            l.outcome == MtaStsDns.TxtOutcome.PRESENT);
                    require("and its content is read", l.content.startsWith("v=STSv1"));
                }
                if (d.endsWith(".invalid"))
                    require("a non-existent name is ABSENT, not NOT_ASKED",
                            l.outcome == MtaStsDns.TxtOutcome.ABSENT);
            }
            // resolves(): the name answers with at least one value. A name that does not exist and a name that
            // exists with nothing of that type (_mta-sts.gmail.com has only its TXT) both answer with nothing.
            require("resolves(): a name with an address resolves", MtaStsDns.resolves("gmail.com"));
            require("resolves(): a name that does not exist does not",
                    !MtaStsDns.resolves("name-that-does-not-exist-99887.invalid"));
            require("resolves(): a name without an address does not", !MtaStsDns.resolves("_mta-sts.gmail.com"));
            // missing(): what the MTA-STS and Autoconfig pages ask before saying that a name is not in the DNS.
            require("missing(): a name that does not exist is missing, one with an address is not",
                    MtaStsDns.missing("name-that-does-not-exist-99887.invalid") && !MtaStsDns.missing("gmail.com"));
            // dnssec-failed.org has a deliberately broken DNSSEC: a validating resolver answers
            // SERVFAIL. If this one does, the reading must say NOT_ASKED, not ABSENT.
            if (digState("_mta-sts.dnssec-failed.org").equals("SERVFAIL")) {
                MtaStsDns.TxtReading l = MtaStsDns.readTxt("dnssec-failed.org");
                System.out.println("  dnssec-failed.org -> " + l.outcome + " (" + l.reason + ")");
                require("a SERVFAIL is NOT_ASKED, not ABSENT", l.outcome == MtaStsDns.TxtOutcome.NOT_ASKED);
            } else {
                System.out.println("  (this machine's resolver does not validate DNSSEC: SERVFAIL tested only above)");
            }
        } else {
            // dig missing or network closed: nobody was asked anything, and the reading must say so.
            // An ABSENT here would make it propose publishing a record that may already be there.
            System.out.println("  from here dig does not reach a DNS: the reading must say NOT_ASKED");
            for (String d : new String[]{"domain-d.test", "name-that-does-not-exist-99887.invalid"}) {
                MtaStsDns.TxtReading l = MtaStsDns.readTxt(d);
                require(d + " -> " + l.outcome + ", neither ABSENT nor PRESENT",
                        l.outcome == MtaStsDns.TxtOutcome.NOT_ASKED);
                require(d + ": not called missing, the DNS was not asked", !MtaStsDns.missing(d));
            }
        }

        System.out.println("\n== The server takes another name, in a policy somebody changed by hand ==");
        String theirs = "version: STSv1\r\nmode: enforce\r\nmx: old.example.net\r\nmx: *.example.org\r\nmax_age: 86400\r\n";
        require("only the line with the name of before changes", theirs.replace("old.example.net", "new.example.net").equals(WebProtection.withName(theirs, "old.example.net", "new.example.net")));
        require("one that already has the new name stays as it is", theirs.equals(WebProtection.withName(theirs, "older.example.net", "OLD.example.net")));
        require("neither name in it: not known where to write", WebProtection.withName(theirs, "other.example.net", "new.example.net") == null
                && WebProtection.withName(theirs, "", "new.example.net") == null && WebProtection.withName(theirs, "old.example.net", "") == null);
        require("a name that only ends the same is another one", WebProtection.withName("mx: an.old.example.net\n", "old.example.net", "new.example.net") == null);
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("policy"), policy = java.nio.file.Files.writeString(dir.resolve("mta-sts.txt"), theirs);
        try {
            var said = WebProtection.policyRenamed(policy, "old.example.net", "new.example.net");
            require("written in their file", said.getBoolean("success") && java.nio.file.Files.readString(policy).contains("mx: new.example.net\r\nmx: *.example.org"));
            said = WebProtection.policyRenamed(policy, "old.example.net", "third.example.net");
            require("nowhere to write it: said, with the line to add, and the file stays", !said.getBoolean("success") && said.getString("error").contains("mx: third.example.net")
                    && java.nio.file.Files.readString(policy).contains("mx: new.example.net"));
        } finally {
            java.nio.file.Files.deleteIfExists(policy);
            java.nio.file.Files.deleteIfExists(dir);
        }

        System.out.println("\n" + (failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED"));
        if (failed > 0) System.exit(1);
    }
}
