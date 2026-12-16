package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.i18n.I18n;

/**
 * The DNS questions the handlers ask with dig, and how they read and show the answers.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Static methods only: they use nothing of the
 * server's, so there is no instance.
 */
final class DnsAnswers {

    private DnsAnswers() {
    }

    /**
     * The answer of dig +short for a page: its lines, an empty list for none, null when the DNS could not be asked
     * (Shell.digShort, Shell.digAnswers). Until 15/12/2026 dig's own lines (";; communications error to ...: timed out",
     * ";; no servers could be reached") came back as the answer: the webmail page read a DNS that did not answer as a
     * name that resolves through a proxy.
     */
    static java.util.List<String> dig(String... query) {
        return org.daemoxcp.mail.util.Shell.digAnswers(org.daemoxcp.mail.util.Shell.digShort(query));
    }

    /** dig's answer as a page shows it: the values, "Not found", or that the DNS did not answer. */
    static String shown(java.util.List<String> answers) {
        if (answers == null) return I18n.tr("server.dns.notAsked");
        return answers.isEmpty() ? I18n.tr("server.dns.notFound") : String.join(" ", answers);
    }

    /** One of the answers is the name (case and the final dot aside): an MX's target, a PTR. Not a piece of it. */
    static boolean answersName(java.util.List<String> answers, String name) {
        if (answers == null) return false;
        for (String a : answers) {
            String[] f = a.trim().split("\\s+");
            if (org.daemoxcp.mail.security.DnsRules.sameName(f[f.length - 1], name)) return true;
        }
        return false;
    }
}
