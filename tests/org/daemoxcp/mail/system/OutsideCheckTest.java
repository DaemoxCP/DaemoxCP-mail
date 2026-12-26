package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;

import java.net.http.HttpHeaders;
import java.util.List;
import java.util.Map;

/**
 * What a stranger gets from the panel's name (OutsideCheck): each answer told apart, and for each one what was found and
 * what to do, in both languages, with nothing left to fill in.
 *
 * The headers are those measured on a real server behind a Cloudflare rule that lets in only its owner's addresses
 * (23/12/2026): 403, no Content-Security-Policy. The panel's own answers always carry it.
 *
 * Runs anywhere:  java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.OutsideCheckTest
 */
public class OutsideCheckTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String CSP = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

    static OutsideCheck.Answer answer(int status, String... headers) {
        Map<String, List<String>> h = new java.util.HashMap<>();
        for (int i = 0; i < headers.length; i += 2) h.put(headers[i], List.of(headers[i + 1]));
        return OutsideCheck.judge(OutsideCheck.read(status, HttpHeaders.of(h, (a, b) -> true)));
    }

    static void is(String what, OutsideCheck.Answer expected, OutsideCheck.Answer got) {
        check(what + ": " + expected + (got == expected ? "" : ", got " + got), got == expected);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== What came back ==");
        is("Cloudflare's block page, as measured", OutsideCheck.Answer.CLOSED,
                answer(403, "server", "cloudflare", "cf-ray", "8a1b2c3d4e5f6a7b-MXP", "referrer-policy", "same-origin", "x-frame-options", "SAMEORIGIN"));
        is("a challenge is not a block", OutsideCheck.Answer.CHALLENGED, answer(403, "server", "cloudflare", "cf-mitigated", "challenge"));
        is("the panel's sign-in page", OutsideCheck.Answer.OPEN, answer(200, "Content-Security-Policy", CSP));
        is("  sent on to it", OutsideCheck.Answer.OPEN, answer(302, "Content-Security-Policy", CSP));
        is("  a 403 of the panel itself (an address it bans) is not Cloudflare's", OutsideCheck.Answer.OPEN, answer(403, "Content-Security-Policy", CSP));
        is("  and its 503 while a part starts is still the panel", OutsideCheck.Answer.OPEN, answer(503, "Content-Security-Policy", CSP));
        is("a panel that does not know the name", OutsideCheck.Answer.OTHER_NAME, answer(421, "Content-Security-Policy", CSP));
        is("  an older mail panel's 421 too, without that header", OutsideCheck.Answer.OTHER_NAME, answer(421));
        is("another site", OutsideCheck.Answer.NOT_THE_PANEL, answer(200, "Content-Security-Policy", "default-src *"));
        is("  a redirect of someone else", OutsideCheck.Answer.NOT_THE_PANEL, answer(301));
        is("521", OutsideCheck.Answer.REFUSED, answer(521));
        for (int s : new int[]{522, 523, 524}) is(String.valueOf(s), OutsideCheck.Answer.NOT_REACHED, answer(s));
        is("525", OutsideCheck.Answer.NO_TLS, answer(525));
        is("526", OutsideCheck.Answer.BAD_CERTIFICATE, answer(526));
        for (int s : new int[]{500, 502, 520, 530}) is(String.valueOf(s), OutsideCheck.Answer.CLOUDFLARE_ERROR, answer(s));

        System.out.println("\n== What the name says before asking ==");
        is("no name", OutsideCheck.Answer.NO_NAME, OutsideCheck.beforeAsking(false, false, 2096));
        is("not in the DNS", OutsideCheck.Answer.NOT_FOUND, OutsideCheck.beforeAsking(true, null, 2096));
        is("without the proxy", OutsideCheck.Answer.DNS_ONLY, OutsideCheck.beforeAsking(true, false, 2096));
        is("  whatever the port: without the proxy every port passes", OutsideCheck.Answer.DNS_ONLY, OutsideCheck.beforeAsking(true, false, 9000));
        is("a port Cloudflare does not carry", OutsideCheck.Answer.WRONG_PORT, OutsideCheck.beforeAsking(true, true, 9000));
        for (int port : new int[]{443, 2053, 2083, 2087, 2096, 8443})
            check("port " + port + ": asked", OutsideCheck.beforeAsking(true, true, port) == null);
        is("just added, the resolver still says there is none", OutsideCheck.Answer.NOT_YET, OutsideCheck.withTheZone(OutsideCheck.Answer.NOT_FOUND, true, 2096));
        is("the proxy just turned on, the resolver still gives the server's address", OutsideCheck.Answer.NOT_YET, OutsideCheck.withTheZone(OutsideCheck.Answer.DNS_ONLY, true, 2096));
        is("  on a port Cloudflare does not carry", OutsideCheck.Answer.WRONG_PORT, OutsideCheck.withTheZone(OutsideCheck.Answer.DNS_ONLY, true, 9000));
        is("just added without the proxy", OutsideCheck.Answer.DNS_ONLY, OutsideCheck.withTheZone(OutsideCheck.Answer.NOT_FOUND, false, 2096));
        is("the proxy just turned off", OutsideCheck.Answer.DNS_ONLY, OutsideCheck.withTheZone(null, false, 2096));
        check("both say Cloudflare: asked", OutsideCheck.withTheZone(null, true, 2096) == null);
        for (OutsideCheck.Answer a : OutsideCheck.Answer.values())
            check("the zone does not say: the resolver's answer stays (" + a + ")", OutsideCheck.withTheZone(a, null, 2096) == a);

        for (String bad : new String[]{"127.0.0.1", "::1", "", "localhost", "*.example.net", null}) {
            OutsideCheck.Result r = OutsideCheck.beforeAsking(bad, 2096);
            check("\"" + bad + "\" is not a name: said without a request", r != null && r.answer() == OutsideCheck.Answer.NO_NAME);
        }

        System.out.println("\n== Asked by a program of its own, never by root ==");
        check("a name that is not one, or a port Cloudflare does not carry: not asked", "invalid".equals(OutsideCheck.askFor("127.0.0.1", 2096).optString("error"))
                && "invalid".equals(OutsideCheck.askFor("mail1.example.net", 22).optString("error")) && "invalid".equals(OutsideCheck.askFor("", 0).optString("error")));
        OutsideCheck.Reply reply = OutsideCheck.fromChild("{\"status\":403,\"challenge\":false,\"panel\":true}\n");
        check("its answer, as it is", reply.status() == 403 && !reply.challenge() && reply.panel());
        check("  its last line, whatever Java says before", OutsideCheck.fromChild("Picked up JAVA_TOOL_OPTIONS: -Xmx64m\n{\"status\":200,\"challenge\":false,\"panel\":true}").status() == 200);
        for (String bad : new String[]{null, "", "not JSON", "{}", "{\"error\":\"network\"}", "{\"status\":\"403\",\"challenge\":false,\"panel\":true}", "{\"status\":403}",
                "{\"status\":7,\"challenge\":false,\"panel\":true}", "{\"status\":200,\"challenge\":\"no\",\"panel\":true}", "{\"status\":200,"}) {
            boolean refused = false;
            try { OutsideCheck.fromChild(bad); } catch (javax.net.ssl.SSLException e) { refused = false; } catch (java.io.IOException e) { refused = true; }
            check("  " + bad + ": taken for no answer", refused);
        }
        boolean tls = false;
        try { OutsideCheck.fromChild("{\"error\":\"tls\"}"); } catch (javax.net.ssl.SSLException e) { tls = true; }
        check("  a certificate refused: said as such", tls);
        String source = java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/org/daemoxcp/mail/system/OutsideCheck.java"));
        check("root starts it as nobody", source.contains("NOBODY = \"nobody\"") && source.contains("RunAs.line(NOBODY, NOBODY, java"));

        System.out.println("\n== A name that leads to another machine ==");
        List<String> own = List.of("198.51.100.7", "2001:db8:0:0:0:0:0:7");
        check("to one of the server's addresses: no", !OutsideCheck.elsewhere(List.of("198.51.100.7", "203.0.113.9"), own)
                && !OutsideCheck.elsewhere(List.of("2001:db8:0:0:0:0:0:7"), own));
        check("to none of them: yes", OutsideCheck.elsewhere(List.of("203.0.113.9"), own));
        check("one of the two not known: nothing is said", !OutsideCheck.elsewhere(List.of(), own) && !OutsideCheck.elsewhere(List.of("203.0.113.9"), List.of()));

        check("an address nobody reaches from outside (a home network, a provider's NAT, this machine) is not one to compare",
                java.util.stream.Stream.of("192.168.1.5", "10.0.0.2", "100.64.0.1", "100.127.255.254", "127.0.0.1", "169.254.1.1", "fe80::1", "fd00::1", "not one")
                        .noneMatch(OutsideCheck::everyoneReaches)
                && java.util.stream.Stream.of("9.9.9.9", "100.63.255.255", "100.128.0.1", "2620:fe::9").allMatch(OutsideCheck::everyoneReaches));

        System.out.println("\n== The texts ==");
        for (String lang : new String[]{"en", "it"}) {
            I18n.setCurrent(lang);
            StringBuilder bad = new StringBuilder();
            java.util.Set<String> all = new java.util.HashSet<>();
            for (OutsideCheck.Answer a : OutsideCheck.Answer.values()) {
                for (String addresses : new String[]{"198.51.100.7, 2001:db8::7", ""}) {
                    OutsideCheck.Result r = new OutsideCheck.Result(a, "mail1.example.net", 2096, 520, addresses);
                    for (String s : new String[]{r.text(), r.fix()}) {
                        if (s.isBlank() || s.contains("server.outside") || s.contains("{") || s.contains("}")) bad.append(' ').append(a);
                        all.add(s);
                    }
                }
            }
            check(lang + ": every answer has its text and what to do, with nothing left to fill in" + (bad.isEmpty() ? "" : ":" + bad), bad.isEmpty());
            check("  and no two say the same (" + all.size() + ")", all.size() >= OutsideCheck.Answer.values().length * 2);
            String found = new OutsideCheck.Result(OutsideCheck.Answer.NOT_FOUND, "mail1.example.net", 2096, 0, "198.51.100.7").fix();
            check("  a name that is not in the DNS: the record to add, with the name and the server's address",
                    found.contains("mail1.example.net") && found.contains("198.51.100.7") && found.contains("AAAA"));
        }
        I18n.setCurrent("en");
        org.json.JSONObject j = new OutsideCheck.Result(OutsideCheck.Answer.OPEN, "mail1.example.net", 2096, 200, "").json();
        check("for the page: the answer, its state, the text and what to do (" + j.keySet() + ")", "open".equals(j.optString("answer"))
                && "look".equals(j.optString("state")) && !j.optString("text").isEmpty() && !j.optString("fix").isEmpty() && j.optBoolean("success"));

        System.out.println(failed == 0 ? "\n  ALL OK" : "\n  " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
