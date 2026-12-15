package org.daemoxcp.mail.security;

import java.util.*;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

/**
 * What the public DNS answers for a domain's records, each compared with what the panel would publish: MX, SPF,
 * DKIM, DMARC, the clients' discovery, PTR and forward-confirmed reverse DNS, MTA-STS.
 *
 * <p>Split out of {@link DnsRecordsGenerator} (CLASS-SPLIT.md, stage 4f). Made with it, which it holds in generator;
 * it holds this in verification.
 */
public final class DnsRecordsCheck {

    private final DnsRecordsGenerator generator;

    DnsRecordsCheck(DnsRecordsGenerator generator) {
        this.generator = generator;
    }

    /** How dig is asked: Shell.digShort. The tests give a stand-in that answers from a table. */
    static java.util.function.Function<String[], org.daemoxcp.mail.util.Shell.Result> digCommand =
            org.daemoxcp.mail.util.Shell::digShort;
    /** The address family in use. The tests choose one. */
    static java.util.function.Supplier<org.daemoxcp.mail.system.IpFamily.Family> familyInUse =
            org.daemoxcp.mail.system.IpFamily::effective;
    /** The MTA-STS record's reading and the policy's test, both asked of the network. The tests give stand-ins. */
    static java.util.function.Function<String, org.daemoxcp.mail.system.MtaStsSetup.TxtReading> stsRecord =
            org.daemoxcp.mail.system.MtaStsSetup::readTxt;
    static java.util.function.Function<String, org.json.JSONObject> stsPolicy = org.daemoxcp.mail.system.MtaSts::publicTest;

    // ============== DNS Verification ==============

    /**
     * Verify all DNS records for a domain
     */
    public DnsRecordsGenerator.DnsVerificationResult verifyAllRecords(String domain) {
        DnsRecordsGenerator.DnsVerificationResult result = new DnsRecordsGenerator.DnsVerificationResult();
        result.domain = domain;
        result.checks = new ArrayList<>();
        result.allPassed = true;

        // Get expected values
        String serverIp = generator.detectServerIp();
        String mailHostname = generator.database.getSetting("mail_hostname", "mail." + domain);

        // 1. Check A record for mail hostname - verify it points to our server
        DnsRecordsGenerator.DnsCheck aCheck = verifyRecord(mailHostname, "A");
        aCheck.recordType = "A";
        aCheck.expectedValue = serverIp;
        addressRow(aCheck, mailHostname, serverIp, "server.dnsg.noA");
        // With IPv6 only the A record is not needed: the check is still shown, but does not count.
        org.daemoxcp.mail.system.IpFamily.Family family = familyInUse.get();
        result.checks.add(aCheck);
        if (!aCheck.passed && family.v4()) result.allPassed = false;

        // 1-bis. AAAA, when mail uses IPv6 (even outbound only: a single name, which has the AAAA and the reverse DNS;
        // whoever tries to deliver over IPv6 is refused right away by pf) and the server has a public IPv6 (with IPv6
        // only, always).
        String ip6Now = family.sends6() ? generator.detectServerIpv6() : "";
        String serverIp6 = ip6Now;
        if (family == org.daemoxcp.mail.system.IpFamily.Family.IPV6 || !serverIp6.isEmpty()) {
            DnsRecordsGenerator.DnsCheck aaaa = verifyRecord(mailHostname, "AAAA");
            aaaa.recordType = "AAAA";
            aaaa.expectedValue = serverIp6;
            addressRow(aaaa, mailHostname, serverIp6, "server.dnsg.noAaaa");
            result.checks.add(aaaa);
            if (!aaaa.passed) result.allPassed = false;
        }

        // 2. Check MX - verify it points to our mail server
        DnsRecordsGenerator.DnsCheck mxCheck = verifyRecord(domain, "MX");
        mxCheck.expectedValue = "10 " + mailHostname + ".";
        if (mxCheck.passed && mxCheck.currentValue != null) {
            // A domain can have several MX records: it is enough that ONE points here. But the comparison is
            // exact on the target name, not by containment: an MX pointing to
            // "xmail.esempio.it" contains "mail.esempio.it" and passed as correct, while the
            // mail would have ended up at a server that is not this one.
            java.util.List<String> elsewhere = new java.util.ArrayList<>();
            boolean ours = false, nullMx = false;
            for (String line : mxCheck.currentValue.split("\n")) {
                String t = line.trim();
                if (t.isEmpty()) continue;
                String[] fields = t.split("\\s+");
                String target = fields.length >= 2 ? fields[1] : fields[0];
                if (target.equals(".")) nullMx = true;
                else if (DnsRules.sameName(target, mailHostname)) ours = true;
                else elsewhere.add(target);
            }
            // A null MX ("0 .", RFC 7505) says the domain receives no mail, and senders give up at once; it must
            // stand alone, so next to an MX pointing here it is still a fault. Until 15/12/2026 it read as an MX
            // pointing elsewhere: "they point to .".
            if (nullMx) {
                mxCheck.passed = false;
                mxCheck.message = I18n.tr("server.dnsg.mxNull", java.util.Map.of("h", String.valueOf(mailHostname)));
            } else if (ours) {
                mxCheck.passed = true;
                mxCheck.message = I18n.tr("server.dnsg.mxOk", java.util.Map.of("h", String.valueOf(mailHostname)))
                        + (elsewhere.isEmpty() ? "" : ". " + I18n.tr("server.dnsg.mxOthers", java.util.Map.of("list", String.valueOf(String.join(", ", elsewhere)))));
            } else {
                mxCheck.passed = false;
                mxCheck.message = elsewhere.isEmpty()
                        ? I18n.tr("server.dnsg.mxNone", java.util.Map.of("h", String.valueOf(mailHostname)))
                        : I18n.tr("server.dnsg.mxElsewhere", java.util.Map.of("h", String.valueOf(mailHostname), "list", String.valueOf(String.join(", ", elsewhere))));
            }
        }
        result.checks.add(mxCheck);
        if (!mxCheck.passed) result.allPassed = false;

        // 3. Check SPF - verify it authorizes the addresses mail leaves from: the IPv4, and the IPv6 when mail leaves
        // over IPv6. Until 15/12/2026 only the IPv4 was looked at, and the record shown as expected had only that: an
        // "ip4:" SPF read "OK" while the mail that left over IPv6 failed it.
        java.util.List<String> sending = DnsRecordsGenerator.sendingAddresses(serverIp, serverIp6, family);
        String expectedSpf = DnsRecordsGenerator.spfValue(serverIp, serverIp6, family);
        if (expectedSpf == null) expectedSpf = "v=spf1 mx -all";
        // The raw TXT is read and the rules of RFC 7208 are applied, instead of searching for
        // substrings. The old check did contains("mx"): an SPF like
        // "v=spf1 include:_spf.mxlogic.com -all", which does NOT authorize this server, passed
        // because the word "mx" appears inside a domain name. A check that says
        // "all good" in front of an SPF that does not authorize you is worse than no check.
        DnsRecordsGenerator.DnsCheck spfCheck = verifyRecord(domain, "TXT");
        spfCheck.recordType = "SPF";
        spfCheck.recordName = domain;
        spfCheck.expectedValue = expectedSpf;
        if (spfCheck.currentValue != null) {
            DnsRules.SpfOutcome e = DnsRules.analyzeSpf(DnsRules.recordTxt(spfCheck.currentValue));
            if (e.record != null) spfCheck.currentValue = e.record;
            if (!e.valid) {
                spfCheck.passed = false;
                spfCheck.message = e.problem;
            } else {
                spfCheck.passed = true;
                java.util.List<String> leftOut = new java.util.ArrayList<>();
                for (String ip : sending) if (!DnsRules.authorizes(e.record, ip)) leftOut.add(ip);
                if (!sending.isEmpty() && leftOut.isEmpty()) {
                    spfCheck.message = I18n.tr("server.dnsg.spfOkIp", java.util.Map.of("ip", String.join(", ", sending)));
                } else if (e.viaMx) {
                    spfCheck.message = I18n.tr("server.dnsg.spfOkMx");
                } else if (e.viaA) {
                    spfCheck.message = I18n.tr("server.dnsg.spfOkA");
                } else if (e.include > 0) {
                    // Neither passed nor failed: stated as it is. Failing an SPF that delegates to
                    // third parties would lead to "fixing" a record that works.
                    spfCheck.message = e.include == 1
                            ? I18n.tr("server.dnsg.spfInclude.one")
                            : I18n.tr("server.dnsg.spfInclude.other", java.util.Map.of("n", String.valueOf(e.include)));
                } else if (sending.isEmpty()) {
                    spfCheck.passed = false;
                    spfCheck.message = I18n.tr("server.dnsg.ipNotDetected");
                } else {
                    spfCheck.passed = false;
                    spfCheck.message = I18n.tr("server.dnsg.spfNotAuth", java.util.Map.of("ip", String.join(", ", leftOut)));
                }
            }
            if (!e.warnings.isEmpty())
                spfCheck.message = (spfCheck.message == null ? "" : spfCheck.message + " ")
                                 + String.join(" ", e.warnings);

        } else if (spfCheck.message != null && spfCheck.message.startsWith(I18n.tr("server.dnsg.notFound"))) {
            spfCheck.message = I18n.tr("server.dnsg.noSpf");
        }
        result.checks.add(spfCheck);
        if (!spfCheck.passed) result.allPassed = false;

        // 4. Check DKIM - verify public key present
        MailDatabase.Domain dbDomain = null;
        try {
            dbDomain = generator.database.domainStore.getDomainByName(domain);
        } catch (Exception e) {
            // ignore
        }

        String selector = (dbDomain != null && dbDomain.dkimSelector != null) ? dbDomain.dkimSelector : "mail";
        String wait = (dbDomain == null || dbDomain.dkimPublicKey == null)
                ? null : dbDomain.dkimPublicKey.replaceAll("\\s+", "");

        DnsRecordsGenerator.DnsCheck dkimCheck = verifyRecord(selector + "._domainkey." + domain, "TXT");
        dkimCheck.recordType = "DKIM";
        dkimCheck.recordName = selector + "._domainkey." + domain;
        if (wait != null)
            // substring(0, 20) without a safety net: with a corrupted key shorter than
            // twenty characters it raised an exception that escaped the whole method and made
            // the ENTIRE verification page disappear, not just this row.
            dkimCheck.expectedValue = "v=DKIM1; k=rsa; p="
                    + wait.substring(0, Math.min(20, wait.length())) + "...";

        if (dkimCheck.currentValue != null) {
            // 2048-bit keys exceed 255 characters, so in DNS they sit in several
            // strings that must be joined without spaces (RFC 7208 Section 3.3). Comparing the raw
            // output of dig would mean comparing the quotes in the middle too.
            java.util.List<String> txt = DnsRules.recordTxt(dkimCheck.currentValue);
            java.util.List<String> keys = DnsRules.onlyDkim(txt);

            if (keys.isEmpty()) {
                dkimCheck.passed = false;
                dkimCheck.message = I18n.tr("server.dnsg.dkimNotKey");
            } else if (keys.size() > 1) {
                dkimCheck.passed = false;
                dkimCheck.message = I18n.tr("server.dnsg.dkimMany", java.util.Map.of("n", String.valueOf(keys.size())));
            } else {
                dkimCheck.currentValue = keys.get(0);
                String published = DnsRules.dkimKey(keys.get(0));
                dkimCheck.passed = true;
                if (published == null || published.isEmpty()) {
                    dkimCheck.passed = false;
                    dkimCheck.message = I18n.tr("server.dnsg.dkimRevoked");
                } else if (wait == null) {
                    dkimCheck.message = I18n.tr("server.dnsg.dkimPublished");
                } else if (published.equals(wait)) {
                    // FULL comparison, not the first 50 characters: a key correct at the start
                    // and corrupted at the end passed the old check and signed nothing.
                    dkimCheck.message = I18n.tr("server.dnsg.dkimOk");
                } else {
                    dkimCheck.passed = false;
                    dkimCheck.message = I18n.tr("server.dnsg.dkimMismatch", java.util.Map.of("p", String.valueOf(published.length()), "a", String.valueOf(wait.length())));
                }
            }
        } else if (dkimCheck.message != null && dkimCheck.message.startsWith(I18n.tr("server.dnsg.notFound"))) {
            dkimCheck.message = I18n.tr("server.dnsg.noDkim", java.util.Map.of("name", String.valueOf(selector + "._domainkey." + domain)));
        }
        result.checks.add(dkimCheck);
        if (!dkimCheck.passed) result.allPassed = false;

        // 5. Check DMARC - verify policy present
        // The record is read by its tags, not by searching for "p=none" inside the string: "p=none"
        // appears as a substring in "sp=none" too, and the verdict would come out wrong.
        // And p=none is NOT a "weak policy": RFC 9989 Section 5.1.5 says to start from there.
        DnsRecordsGenerator.DnsCheck dmarcCheck = verifyRecord("_dmarc." + domain, "TXT");
        dmarcCheck.recordType = "DMARC";
        dmarcCheck.recordName = "_dmarc." + domain;
        dmarcCheck.expectedValue = "v=DMARC1; p=none; rua=mailto:dmarc@" + domain;
        if (dmarcCheck.currentValue != null) {
            DnsRules.DmarcOutcome e = DnsRules.analyzeDmarc(
                    DnsRules.recordTxt(dmarcCheck.currentValue), domain);
            if (e.record != null) dmarcCheck.currentValue = e.record;
            if (!e.valid) {
                dmarcCheck.passed = false;
                dmarcCheck.message = e.problem;
            } else {
                dmarcCheck.passed = true;
                String p = e.policy == null ? "none" : e.policy.toLowerCase();
                if (p.equals("none"))
                    dmarcCheck.message = I18n.tr("server.dnsg.dmarcNone");
                else if (p.equals("quarantine"))
                    dmarcCheck.message = I18n.tr("server.dnsg.dmarcQuarantine");
                else if (p.equals("reject"))
                    dmarcCheck.message = I18n.tr("server.dnsg.dmarcReject");
                else
                    dmarcCheck.message = I18n.tr("server.dnsg.dmarcPresent");

                // RFC 9990 Section 4: if rua points outside the domain, authorization is needed, otherwise
                // the reports do not go out and nobody notices. Here we do not guess: we look.
                for (String authName : e.toAuthorize) {
                    DnsRecordsGenerator.DnsCheck authorization = verifyRecord(authName, "TXT");
                    boolean granted = authorization.currentValue != null
                            && !DnsRules.onlyDmarc(DnsRules.recordTxt(authorization.currentValue)).isEmpty();
                    if (!granted) {
                        // It is FLAGGED without failing. To know whether the authorization is really needed
                        // one must compare the ORGANIZATIONAL domains, which RFC 9989 Section 4.10 derives
                        // with the "tree walk": two sibling subdomains (a.esempio.it and b.esempio.it)
                        // belong to the same organizational domain and require nothing.
                        // Without that computation, failing would mean declaring broken a DMARC
                        // that works, and pushing people to "fix" what is already fine.
                        dmarcCheck.message += " " + I18n.tr("server.dnsg.ruaCheck", java.util.Map.of("name", String.valueOf(authName)));
                    } else {
                        dmarcCheck.message += " " + I18n.tr("server.dnsg.ruaAuthOk", java.util.Map.of("name", String.valueOf(authName)));
                    }
                }
            }
            if (!e.warnings.isEmpty())
                dmarcCheck.message = (dmarcCheck.message == null ? "" : dmarcCheck.message + " ")
                                   + String.join(" ", e.warnings);
        } else if (dmarcCheck.message != null && dmarcCheck.message.startsWith(I18n.tr("server.dnsg.notFound"))) {
            dmarcCheck.message = I18n.tr("server.dnsg.noDmarc");
        }
        result.checks.add(dmarcCheck);
        if (!dmarcCheck.passed) result.allPassed = false;

        // 6. Check Autoconfig for Thunderbird (CNAME)
        DnsRecordsGenerator.DnsCheck autoconfigCheck = verifyRecord("autoconfig." + domain, "CNAME");
        autoconfigCheck.recordType = "Autoconfig";
        autoconfigCheck.expectedValue = mailHostname + ".";
        if (autoconfigCheck.currentValue != null) {
            String pointsTo = autoconfigCheck.currentValue.trim().split("\\s+")[0];
            if (DnsRules.sameName(pointsTo, mailHostname)) {
                autoconfigCheck.passed = true;
                autoconfigCheck.message = "OK: autoconfig → " + mailHostname;
            } else {
                autoconfigCheck.passed = false;
                autoconfigCheck.message = I18n.tr("server.dnsg.pointsInstead", java.util.Map.of("a", String.valueOf(pointsTo), "h", String.valueOf(mailHostname)));
            }
        } else if (autoconfigCheck.message != null && autoconfigCheck.message.startsWith(I18n.tr("server.dnsg.notFound"))) {
            autoconfigCheck.passed = false;
            autoconfigCheck.informational = true;
            autoconfigCheck.message = I18n.tr("server.dnsg.autoconfigOff", java.util.Map.of("d", String.valueOf(domain)));
        } else {
            // A precise error ("dig not reachable") is NOT overwritten with "not
            // configured": they are two different faults and send you looking in opposite places.
            autoconfigCheck.passed = false;
        }
        result.checks.add(autoconfigCheck);
        // Don't fail overall for optional records
        // if (!autoconfigCheck.passed) result.allPassed = false;

        // 8. Check PTR / Reverse DNS + FCrDNS (Forward-Confirmed reverse DNS)
        //    CRITICAL for deliverability -- Gmail and Outlook REJECT or mark as spam
        //    mail coming from IPs without a PTR or with broken FCrDNS.
        DnsRecordsGenerator.DnsCheck ptrCheck = checkPtrAndFcrdns(serverIp, mailHostname);
        result.checks.add(ptrCheck);
        // With IPv6 only the IPv4 reverse DNS is not needed, as the A record: shown, but it does not count.
        if (!ptrCheck.passed && family.v4()) result.allPassed = false;

        // 8-bis. The IPv6 reverse DNS, when mail also goes out over IPv6: Gmail ("550 5.7.1 ... IPv6 sending
        // guidelines regarding PTR records") and Microsoft (450 4.7.25) require it. The check above looks for an A,
        // and for an IPv6 it could never work: this one looks for an AAAA (ReverseDns).
        if (family.sends6() && !ip6Now.isEmpty()) {
            String want = mailHostname;
            ReverseDns.Check r6 = ReverseDns.check(ip6Now, want);
            DnsRecordsGenerator.DnsCheck ptr6 = new DnsRecordsGenerator.DnsCheck();
            ptr6.recordType = "PTR";
            ptr6.recordName = ip6Now;
            ptr6.expectedValue = want;
            ptr6.currentValue = r6.ptr();
            ptr6.passed = r6.ok();
            ptr6.message = r6.ok() ? "OK: " + ip6Now + " → " + want
                    : I18n.tr("server.dnsg.ptr6", java.util.Map.of("ip", ip6Now, "h", String.valueOf(want), "why", I18n.tr(r6.reason())));
            result.checks.add(ptr6);
            if (!ptr6.passed) result.allPassed = false;
        }

        // 9. Check MTA-STS (optional but recommended)
        // Note: MTA-STS ID is just a version timestamp, doesn't need to match exactly
        DnsRecordsGenerator.DnsCheck mtaStsCheck = mtaStsCheck(domain, stsRecord.apply(domain), stsPolicy);
        mtaStsCheck.expectedValue = org.daemoxcp.mail.system.MtaSts.currentTxtRecord();
        result.checks.add(mtaStsCheck);
        // Don't fail overall for optional records
        // if (!mtaStsCheck.passed) result.allPassed = false;

        // 9. Check SRV records for IMAP and SMTP submission
        DnsRecordsGenerator.DnsCheck srvImapCheck = verifyRecord("_imaps._tcp." + domain, "SRV");
        srvImapCheck.recordType = "SRV (_imaps)";
        srvImapCheck.expectedValue = "0 1 993 " + mailHostname + ".";
        checkSrv(srvImapCheck, mailHostname, 993, I18n.tr("server.dnsg.incoming"));
        result.checks.add(srvImapCheck);

        DnsRecordsGenerator.DnsCheck srvSmtpCheck = verifyRecord("_submission._tcp." + domain, "SRV");
        srvSmtpCheck.recordType = "SRV (_submission)";
        srvSmtpCheck.expectedValue = "0 1 587 " + mailHostname + ".";
        checkSrv(srvSmtpCheck, mailHostname, 587, I18n.tr("server.dnsg.outgoing"));
        result.checks.add(srvSmtpCheck);

        // The score counts the essential records: A, MX, SPF, DKIM, DMARC; with IPv6 only, AAAA in place of A (as
        // for allPassed: until 15/12/2026 the score of a domain on IPv6 only counted the A it does not need).
        //
        // Before, it counted them BY POSITION, "the first five in the list". It worked, but it only
        // takes someone inserting a check in the middle or moving one for the score to start
        // measuring something else entirely without anything breaking and without anyone
        // noticing: it would remain a plausible number, and it would be false. Now each check says
        // of itself whether it counts, and the position no longer has anything to do with it.
        for (DnsRecordsGenerator.DnsCheck c : result.checks) {
            String t = c.recordType == null ? "" : c.recordType;
            c.indispensable = (t.equals("A") && family.v4())
                            || (t.equals("AAAA") && family == org.daemoxcp.mail.system.IpFamily.Family.IPV6)
                            || t.equals("MX") || t.equals("SPF") || t.equals("DKIM") || t.equals("DMARC");
        }
        int indispensable = 0, passed = 0;
        for (DnsRecordsGenerator.DnsCheck c : result.checks)
            if (c.indispensable) { indispensable++; if (c.passed) passed++; }
        result.score = indispensable == 0 ? 0 : (passed * 100) / indispensable;

        return result;
    }

    /**
     * An A or AAAA row read: passed when the name's addresses include the server's. dig +short prints the names of a
     * CNAME chain before the addresses, and a name can have several addresses: until 15/12/2026 the A row took the
     * first line and compared it as text, so a mail name that is a CNAME read "Wrong IP: <the CNAME's target>" with
     * the right address on the next line, and so did a name whose first address was another of the server's.
     */
    private static void addressRow(DnsRecordsGenerator.DnsCheck row, String name, String serverIp, String noRecordKey) {
        if (row.passed && row.currentValue != null) {
            if (serverIp == null || serverIp.isEmpty()) {
                row.passed = false;
                row.message = I18n.tr("server.dnsg.ipNotDetected");
            } else if (DnsRecordsGenerator.containsAddress(row.currentValue, serverIp)) {
                row.message = "OK: " + name + " → " + serverIp;
            } else {
                row.passed = false;
                java.util.List<String> found = DnsRecordsGenerator.addressesIn(row.currentValue);
                row.message = I18n.tr("server.dnsg.wrongIp", java.util.Map.of("found",
                        found.isEmpty() ? row.currentValue.trim() : String.join(", ", found), "expected", serverIp));
            }
        } else if (row.message == null || row.message.equals(I18n.tr("server.dnsg.notFound"))) {
            // Only if the query succeeded and found nothing. If instead it had failed, the precise message is already
            // there, and overwriting it with "not found" turns a broken tool into a missing DNS record: two problems
            // with two opposite remedies, and the reader goes looking in the wrong place.
            row.message = I18n.tr(noRecordKey, java.util.Map.of("h", String.valueOf(name)));
        }
    }

    /**
     * Check PTR (reverse DNS) + FCrDNS (Forward-Confirmed reverse DNS).
     *
     * What it checks:
     *  1. Does the server's IP have a public PTR record?
     *  2. Does the PTR point exactly to the configured mail hostname?
     *  3. FCrDNS: resolving the PTR obtained, do we get back to the same IP?
     *     (e.g. PTR of 1.2.3.4 = mail.dom.tld; A of mail.dom.tld = 1.2.3.4)
     *
     * Without these:
     *  - Gmail puts all your mail in spam (or rejects it)
     *  - Outlook applies a very low reputation score
     *  - Some providers reject SMTP delivery outright
     *
     * To fix the PTR: only the hosting provider can do it (it requires a ticket or
     * the cloud panel, it CANNOT be managed from classic DNS).
     */
    private DnsRecordsGenerator.DnsCheck checkPtrAndFcrdns(String serverIp, String mailHostname) {
        DnsRecordsGenerator.DnsCheck check = new DnsRecordsGenerator.DnsCheck();
        check.recordType = "PTR";
        check.recordName = serverIp;
        check.expectedValue = mailHostname;

        if (serverIp == null || serverIp.isEmpty()) {
            check.passed = false;
            check.message = I18n.tr("server.dnsg.ipNotDetected");
            return check;
        }

        try {
            // 1. Reverse lookup: dig -x <IP>
            java.util.List<String> reverse = dig(check, "-x", serverIp);
            if (reverse == null) return check;
            String revOut = String.join("\n", reverse);

            if (revOut.isEmpty()) {
                check.passed = false;
                check.currentValue = null;
                check.message = I18n.tr("server.dnsg.noPtr", java.util.Map.of("ip", String.valueOf(serverIp)));
                return check;
            }

            // Take the first PTR (there could be several, an anomaly)
            String ptr = revOut.split("\n")[0].trim();
            // Remove the trailing dot typical of DNS answers
            if (ptr.endsWith(".")) ptr = ptr.substring(0, ptr.length() - 1);
            check.currentValue = ptr;

            // 2. PTR matches mail hostname?
            boolean ptrMatches = ptr.equalsIgnoreCase(mailHostname);
            if (!ptrMatches) {
                check.passed = false;
                check.message = I18n.tr("server.dnsg.ptrMismatch", java.util.Map.of("ptr", String.valueOf(ptr), "h", String.valueOf(mailHostname)));
                return check;
            }

            // 3. FCrDNS -- resolve the PTR and check that it leads back to the same IP
            java.util.List<String> forward = dig(check, "A", ptr);
            if (forward == null) return check;
            String fwdOut = String.join("\n", forward);

            boolean fcrdnsOk = false;
            if (!fwdOut.isEmpty()) {
                for (String ipLine : fwdOut.split("\n")) {
                    if (ipLine.trim().equals(serverIp)) { fcrdnsOk = true; break; }
                }
            }

            if (!fcrdnsOk) {
                check.passed = false;
                check.message = I18n.tr("server.dnsg.fcrdnsBad", java.util.Map.of("ptr", String.valueOf(ptr), "ip", String.valueOf(serverIp), "fwd", String.valueOf(fwdOut.replace("\n", ", "))));
                return check;
            }

            check.passed = true;
            check.message = I18n.tr("server.dnsg.ptrOk", java.util.Map.of("ptr", String.valueOf(ptr), "ip", String.valueOf(serverIp)));
            return check;

        } catch (Exception e) {
            check.passed = false;
            check.message = I18n.tr("server.dnsg.ptrError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DnsRecordsGenerator", e)));
            return check;
        }
    }

    /**
     * Checks an SRV record for real: target AND PORT.
     *
     * The previous check only looked at whether the host name appeared somewhere
     * in the line. Two things escaped it: an SRV pointing to "xmail.esempio.it" (which
     * CONTAINS "mail.esempio.it") passed as correct, and the port was not looked at at all
     * -- while the port is the only reason that record exists.
     */
    private void checkSrv(DnsRecordsGenerator.DnsCheck check, String mailHostname, int expectedPort, String purpose) {
        if (check.currentValue == null) {
            check.passed = false;
            if (check.message != null && check.message.startsWith(I18n.tr("server.dnsg.notFound")))
                check.message = I18n.tr("server.dnsg.optionalOff");
            return;
        }
        DnsRules.Srv s = DnsRules.analyzeSrv(check.currentValue.trim().split("\n")[0]);
        if (s == null) {
            check.passed = false;
            check.message = I18n.tr("server.dnsg.notSrv", java.util.Map.of("v", String.valueOf(check.currentValue.trim())));
            return;
        }
        boolean host = DnsRules.sameName(s.destination, mailHostname);
        boolean port = s.port == expectedPort;
        if (host && port) {
            check.passed = true;
            check.message = I18n.tr("server.dnsg.srvOk", java.util.Map.of("what", String.valueOf(purpose), "h", String.valueOf(mailHostname), "port", String.valueOf(expectedPort)));
            return;
        }
        check.passed = false;
        if (!host && !port)
            check.message = I18n.tr("server.dnsg.srvBoth", java.util.Map.of("dest", String.valueOf(s.destination), "port", String.valueOf(s.port), "h", String.valueOf(mailHostname), "wait", String.valueOf(expectedPort)));
        else if (!host)
            check.message = I18n.tr("server.dnsg.srvHost", java.util.Map.of("dest", String.valueOf(s.destination), "h", String.valueOf(mailHostname)));
        else
            check.message = I18n.tr("server.dnsg.srvPort", java.util.Map.of("port", String.valueOf(s.port), "wait", String.valueOf(expectedPort)));
    }

    /**
     * The MTA-STS row of the DNS page, from what DNS says about the record and from how the
     * policy answers.
     *
     * The record is read with the same function as the MTA-STS plan (MtaStsSetup.readTxt).
     * Before, it was enough here for "v=STSv1" to appear in the output of "dig +short": two records,
     * which for senders count as zero (RFC 8461 Section 3.1), gave "Active", and a SERVFAIL gave
     * "Not active". It stands on its own so that the tests can check it without DNS and without the
     * real policy.
     */
    static DnsRecordsGenerator.DnsCheck mtaStsCheck(String domain, org.daemoxcp.mail.system.MtaStsSetup.TxtReading txtSts,
                                    java.util.function.Function<String, org.json.JSONObject> publicTest) {
        DnsRecordsGenerator.DnsCheck mtaStsCheck = new DnsRecordsGenerator.DnsCheck();
        mtaStsCheck.recordName = "_mta-sts." + domain;
        mtaStsCheck.recordType = "MTA-STS";
        if (!txtSts.values.isEmpty()) mtaStsCheck.currentValue = String.join("  ||  ", txtSts.values);
        if (txtSts.outcome == org.daemoxcp.mail.system.MtaStsSetup.TxtOutcome.PRESENT) {
            // The record is there: now we go and ASK for the policy. Looking only at the TXT said
            // "done" on domains that publicly declare a protection and then do not
            // serve it. It is a broken promise, and the panel showed it as a positive
            // outcome -- measuring the sign instead of the thing.
            org.json.JSONObject test = publicTest.apply(domain);
            if (test.optBoolean("ok", false)) {
                mtaStsCheck.passed = true;
                mtaStsCheck.message = I18n.tr("server.dnsg.stsActive");
            } else {
                mtaStsCheck.passed = false;
                mtaStsCheck.message = I18n.tr("server.dnsg.stsNotServed", java.util.Map.of("d", String.valueOf(domain), "e", String.valueOf(test.optString("error", I18n.tr("server.dnsg.unreachable")))));
            }
        } else if (txtSts.outcome == org.daemoxcp.mail.system.MtaStsSetup.TxtOutcome.TOO_MANY) {
            mtaStsCheck.passed = false;
            mtaStsCheck.message = I18n.tr("server.dnsg.stsMany", java.util.Map.of("n", String.valueOf(txtSts.values.size()), "d", String.valueOf(domain)));
        } else if (txtSts.outcome == org.daemoxcp.mail.system.MtaStsSetup.TxtOutcome.NOT_ASKED) {
            // "not active" is NOT written for a question left without an answer: they are two different
            // faults and send you looking in opposite places (as for autoconfig, in verifyAllRecords).
            mtaStsCheck.passed = false;
            mtaStsCheck.message = I18n.tr("server.dnsg.stsUnknown", java.util.Map.of("why", String.valueOf(txtSts.reason)));
        } else {
            mtaStsCheck.passed = false;
            mtaStsCheck.informational = true;
            mtaStsCheck.message = I18n.tr("server.dnsg.stsOff", java.util.Map.of("d", String.valueOf(domain)));
        }
        return mtaStsCheck;
    }

    /**
     * Verify a specific DNS record using dig
     */
    private DnsRecordsGenerator.DnsCheck verifyRecord(String name, String type) {
        DnsRecordsGenerator.DnsCheck check = new DnsRecordsGenerator.DnsCheck();
        check.recordType = type;
        check.recordName = name;

        try {
            java.util.List<String> answers = dig(check, type, name);
            if (answers == null) return check;
            String result = String.join("\n", answers);
            if (result.isEmpty()) {
                check.passed = false;
                check.message = I18n.tr("server.dnsg.notFound");
                check.currentValue = null;
            } else {
                check.passed = true;
                check.message = I18n.tr("server.dnsg.found");
                check.currentValue = result;
            }

        } catch (Exception e) {
            check.passed = false;
            String m = e.getMessage() == null ? "" : e.getMessage();
            check.message = m.contains("Cannot run program")
                    ? I18n.tr("server.dnsg.noDig")
                    : I18n.tr("server.dnsg.checkError", java.util.Map.of("m", String.valueOf(m)));
        }

        return check;
    }

    /**
     * dig +short with a time limit, its answer read by Shell.digAnswers. When the DNS could not be asked, the check is
     * failed with a message that says so, and the method returns null.
     *
     * Until 15/12/2026 the panel waited for dig without a limit, and took dig's own lines for the record's value when no
     * server answered (";; communications error to ...: timed out", ";; no servers could be reached", exit 9): the row
     * read "Record found", then "the MX points to communications" or "wrong IP".
     */
    private static java.util.List<String> dig(DnsRecordsGenerator.DnsCheck check, String... query) {
        org.daemoxcp.mail.util.Shell.Result r = digCommand.apply(query);
        java.util.List<String> answers = org.daemoxcp.mail.util.Shell.digAnswers(r);
        if (answers != null) return answers;
        check.passed = false;
        check.currentValue = null;
        check.message = digTrouble(r);
        return null;
    }

    /** Why dig could not ask, for the page: not a missing record, and not to be read as one. */
    static String digTrouble(org.daemoxcp.mail.util.Shell.Result r) {
        if (r.exitCode() == -2 && r.output().contains("Cannot run program")) return I18n.tr("server.dnsg.noDig");
        if (r.timedOut())
            return I18n.tr("server.dnsg.dnsTimedOut",
                    java.util.Map.of("s", String.valueOf(org.daemoxcp.mail.util.Shell.DIG_LIMIT.toSeconds())));
        // dig's last line about itself: "no servers could be reached"
        String said = "";
        for (String line : r.output().split("\n")) {
            String t = line.trim();
            if (t.startsWith(";;")) said = t.substring(2).trim();
            else if (said.isEmpty() && !t.isEmpty()) said = t;
        }
        if (said.isEmpty()) said = "exit " + r.exitCode();
        return I18n.tr("server.dnsg.dnsNotAsked", java.util.Map.of("m", said));
    }
}
