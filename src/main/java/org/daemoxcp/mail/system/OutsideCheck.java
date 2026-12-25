package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.CloudflareRanges;
import org.daemoxcp.mail.security.RunAs;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/**
 * What a stranger gets from the panel's name. The server asks for its own panel by name, through Cloudflare: its own
 * address is not in the owner's list, so it stands where a stranger stands. Cloudflare's block page means that the rule
 * "only my addresses" works; the panel's page means that everyone sees the sign-in page; Cloudflare's own errors (521,
 * 522, 525, 526) each say which step of the installation went wrong, and what to do about it.
 *
 * <p>Measured on a real server behind such a rule (23/12/2026): 403, "server: cloudflare", a cf-ray, and none of the
 * panel's own headers. The panel's answers carry its Content-Security-Policy, which tells them apart.
 *
 * <p>The request is never root's: root starts this class again as a small program of its own ({@link #main}), with the
 * user nobody, who owns nothing on the server, and reads the one line it prints. The same check in DaemoxCP Web, where
 * the work part makes it. One GET, no cookie, nothing written.
 */
public final class OutsideCheck {

    /** How good an answer is: as it should be, worth a look, wrong, not known. */
    public enum State { OK, LOOK, WRONG, UNKNOWN }

    /** What a stranger gets. The name in lower camel case is the text's key (server.outside.<name>). */
    public enum Answer {
        /** Cloudflare's block page. */
        CLOSED("closed", State.OK),
        /** Cloudflare's challenge, not a block. */
        CHALLENGED("challenged", State.LOOK),
        /** The panel's own page. */
        OPEN("open", State.LOOK),
        /** A panel that does not know this name (421). */
        OTHER_NAME("otherName", State.WRONG),
        /** Something else than the panel. */
        NOT_THE_PANEL("notThePanel", State.WRONG),
        /** The name goes straight to the server: "DNS only". */
        DNS_ONLY("dnsOnly", State.LOOK),
        /** Without the proxy, and to an address that is not one of the server's. */
        ELSEWHERE("elsewhere", State.LOOK),
        /** No name: an address, or nothing. */
        NO_NAME("noName", State.WRONG),
        /** Cloudflare does not carry the panel's port. */
        WRONG_PORT("wrongPort", State.WRONG),
        /** The name is not in the DNS (or the DNS does not answer: Java does not tell them apart). */
        NOT_FOUND("notFound", State.WRONG),
        /** Right in the zone itself, and not seen yet by this server's resolver. */
        NOT_YET("notYet", State.LOOK),
        /** 521: the server refuses the port. */
        REFUSED("refused", State.WRONG),
        /** 522, 523, 524: the server is not reached. */
        NOT_REACHED("notReached", State.WRONG),
        /** 525: no TLS with the panel. */
        NO_TLS("noTls", State.WRONG),
        /** 526: the panel's certificate is refused. */
        BAD_CERTIFICATE("badCertificate", State.WRONG),
        /** Cloudflare has no certificate for the name itself. */
        NO_EDGE_CERTIFICATE("noEdgeCertificate", State.WRONG),
        /** Another of Cloudflare's errors. */
        CLOUDFLARE_ERROR("cloudflareError", State.WRONG),
        /** No answer: perhaps the server may not go out on that port. */
        NO_ANSWER("noAnswer", State.UNKNOWN);

        public final String key;
        public final State state;

        Answer(String key, State state) {
            this.key = key;
            this.state = state;
        }
    }

    /** What came back: the status, whether Cloudflare's block or challenge, whether with the panel's own headers. */
    record Reply(int status, boolean challenge, boolean panel) {}

    /** The answer and what is needed to say it. */
    public record Result(Answer answer, String name, int port, int status, String addresses) {
        public State state() { return answer.state; }

        /** What was found, in the language of the page or of the terminal. */
        public String text() { return I18n.tr("server.outside." + answer.key, params()); }

        /** What to do about it; never empty: when all is well, the last test. */
        public String fix() { return I18n.tr("server.outside." + answer.key + ".fix", params()); }

        private Map<String, String> params() {
            return Map.of("name", name.isEmpty() ? "-" : name, "port", String.valueOf(port), "status", String.valueOf(status),
                    "addresses", addresses.isEmpty() ? I18n.tr("server.outside.thisServer") : addresses,
                    "ports", OutsideCheck.ports(),
                    "service", Product.ID);
        }

        public JSONObject json() {
            return new JSONObject().put("success", true).put("answer", answer.key).put("state", answer.state.name().toLowerCase(java.util.Locale.ROOT))
                    .put("name", name).put("port", port).put("status", status).put("text", text()).put("fix", fix());
        }
    }

    /** The ports Cloudflare's proxy carries HTTPS on (developers.cloudflare.com, "Network ports"). */
    static final java.util.SortedSet<Integer> HTTPS_PORTS = new java.util.TreeSet<>(java.util.List.of(443, 2053, 2083, 2087, 2096, 8443));

    /** The same, to be shown. */
    public static String ports() {
        return HTTPS_PORTS.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining(", "));
    }

    /** Cloudflare gives up on a server that does not answer after 15 seconds or so: longer than that. */
    static final Duration LIMIT = Duration.ofSeconds(35);

    private OutsideCheck() {}

    /** The answer from what came back. Pure. */
    static Answer judge(Reply r) {
        if (r.challenge()) return Answer.CHALLENGED;
        if (r.panel()) return r.status() == 421 ? Answer.OTHER_NAME : Answer.OPEN;
        return switch (r.status()) {
            case 403 -> Answer.CLOSED;
            case 421 -> Answer.OTHER_NAME;
            case 521 -> Answer.REFUSED;
            case 522, 523, 524 -> Answer.NOT_REACHED;
            case 525 -> Answer.NO_TLS;
            case 526 -> Answer.BAD_CERTIFICATE;
            default -> r.status() >= 500 ? Answer.CLOUDFLARE_ERROR : Answer.NOT_THE_PANEL;
        };
    }

    /** What the name says before asking anything: null when the question can be asked. Pure. */
    static Answer beforeAsking(boolean dnsName, Boolean throughCloudflare, int port) {
        if (!dnsName) return Answer.NO_NAME;
        if (throughCloudflare == null) return Answer.NOT_FOUND;
        if (!throughCloudflare) return Answer.DNS_ONLY;
        return HTTPS_PORTS.contains(port) ? null : Answer.WRONG_PORT;
    }

    /**
     * The same with what the zone's own name servers say (ZoneDns; null when they do not): what was just put right at
     * Cloudflare counts at once, also while the resolver still gives the old answer. Pure.
     */
    static Answer withTheZone(Answer first, Boolean zone, int port) {
        if (zone == null || first == Answer.NO_NAME) return first;
        if (!zone) return Answer.DNS_ONLY;
        if (first != Answer.NOT_FOUND && first != Answer.DNS_ONLY) return first;
        return HTTPS_PORTS.contains(port) ? Answer.NOT_YET : Answer.WRONG_PORT;
    }

    /** The request, replaced by the tests. */
    interface Asker { Reply ask(String name, int port) throws Exception; }
    static volatile Asker asker = OutsideCheck::askWhereItBelongs;

    private static final String NOBODY = "nobody";

    /** From the jar: the small program, as nobody. Without one (the test classes) the request is made here. */
    private static Reply askWhereItBelongs(String name, int port) throws Exception {
        String jar = PanelSeparation.jarPath(), java = PanelSeparation.javaPath();
        if (jar == null || java == null || !"root".equals(System.getProperty("user.name"))) return ask(name, port);
        Shell.Result r = Shell.run(LIMIT.plusSeconds(15), RunAs.line(NOBODY, NOBODY, java, "-Xmx64m", "-XX:+UseSerialGC",
                "-cp", jar, OutsideCheck.class.getName(), name, String.valueOf(port)));
        return fromChild(r.output());
    }

    /** The small program's answer: its last line, taken only if it is one of those it can give. Pure. */
    static Reply fromChild(String output) throws java.io.IOException {
        String line = output == null ? "" : output.lines().map(String::trim).filter(l -> l.startsWith("{")).reduce((x, y) -> y).orElse("");
        JSONObject a;
        try {
            a = new JSONObject(line);
        } catch (org.json.JSONException e) {
            throw new java.io.IOException("no answer");
        }
        if ("tls".equals(a.opt("error"))) throw new javax.net.ssl.SSLException("no certificate for the name");
        if (!(a.opt("status") instanceof Integer status) || status < 100 || status > 999
                || !(a.opt("challenge") instanceof Boolean challenge) || !(a.opt("panel") instanceof Boolean panel))
            throw new java.io.IOException("no answer");
        return new Reply(status, challenge, panel);
    }

    /** The small program: a name and a port, one line of JSON. */
    public static void main(String[] args) {
        int port = args.length == 2 && args[1].matches("[0-9]{1,5}") ? Integer.parseInt(args[1]) : 0;
        System.out.println(askFor(args.length == 2 ? args[0] : "", port));
    }

    /** What {@link #main} prints. */
    static JSONObject askFor(String name, int port) {
        if (!org.daemoxcp.mail.security.PemTls.dnsName(name) || !HTTPS_PORTS.contains(port)) return new JSONObject().put("error", "invalid");
        try {
            Reply r = ask(name, port);
            return new JSONObject().put("status", r.status()).put("challenge", r.challenge()).put("panel", r.panel());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new JSONObject().put("error", "network");
        } catch (Exception e) {
            return new JSONObject().put("error", tls(e) ? "tls" : "network");
        }
    }

    private static boolean tls(Exception e) {
        return e instanceof javax.net.ssl.SSLException || e.getCause() instanceof javax.net.ssl.SSLException;
    }

    /**
     * What the name says by itself, without asking the panel: in the DNS, through Cloudflare, on a port Cloudflare
     * carries. Null when there is nothing to say.
     */
    public static Result beforeAsking(String host, int port) {
        String name = host == null ? "" : host.trim().toLowerCase(java.util.Locale.ROOT);
        boolean dns = org.daemoxcp.mail.security.PemTls.dnsName(name);
        Answer first = beforeAsking(dns, dns ? CloudflareRanges.throughCloudflare(name) : Boolean.FALSE, port);
        if (dns) first = withTheZone(first, org.daemoxcp.mail.security.ZoneDns.zoneSaysCloudflare(name), port);
        if (first == Answer.DNS_ONLY && elsewhere(leadsTo(name), ownAddresses())) first = Answer.ELSEWHERE;
        return first == null ? null : result(first, name, port, 0);
    }

    /** Whether a name leads to none of the server's addresses; false when one of the two is not known. Pure. */
    static boolean elsewhere(java.util.List<String> found, java.util.List<String> own) {
        return !found.isEmpty() && !own.isEmpty() && found.stream().noneMatch(own::contains);
    }

    /** The addresses the DNS gives for a name, from its own zone first; empty when there are none, or no answer. */
    public static java.util.List<String> leadsTo(String name) {
        java.util.List<java.net.InetAddress> found = org.daemoxcp.mail.security.ZoneDns.addresses(name);
        try {
            if (found.isEmpty()) found = java.util.List.of(java.net.InetAddress.getAllByName(name));
        } catch (java.net.UnknownHostException e) {
            return java.util.List.of();
        }
        return found.stream().map(a -> a.getHostAddress().replaceFirst("%.*", "")).toList();
    }

    /** The server's addresses that everyone reaches, written as Java writes them, so that two can be compared. */
    static java.util.List<String> ownAddresses() {
        return java.util.Arrays.stream(addresses.get().split(", ")).filter(OutsideCheck::everyoneReaches)
                .map(a -> java.net.InetAddress.ofLiteral(a).getHostAddress().replaceFirst("%.*", "")).toList();
    }

    /** False for an address of a home or office network (a test server): the DNS never leads to it. */
    private static boolean everyoneReaches(String address) {
        try {
            java.net.InetAddress a = java.net.InetAddress.ofLiteral(address);
            boolean uniqueLocal = a instanceof java.net.Inet6Address && (a.getAddress()[0] & 0xFE) == 0xFC;
            return !a.isSiteLocalAddress() && !a.isLinkLocalAddress() && !a.isLoopbackAddress() && !uniqueLocal;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** The check of the panel's name and port. It may take as long as {@link #LIMIT}. */
    public static Result check(String host, int port) {
        Result first = beforeAsking(host, port);
        if (first != null) return first;
        String name = host.trim().toLowerCase(java.util.Locale.ROOT);
        try {
            Reply r = asker.ask(name, port);
            return result(judge(r), name, port, r.status());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return result(Answer.NO_ANSWER, name, port, 0);
        } catch (Exception e) {
            return result(tls(e) ? Answer.NO_EDGE_CERTIFICATE : Answer.NO_ANSWER, name, port, 0);
        }
    }

    /** With the server's own addresses, for the answers that say where the record must lead. */
    private static Result result(Answer answer, String name, int port, int status) {
        boolean needed = switch (answer) {
            case NOT_FOUND, NOT_REACHED, OTHER_NAME, NOT_THE_PANEL, ELSEWHERE -> true;
            default -> false;
        };
        return new Result(answer, name, port, status, needed ? addresses.get() : "");
    }

    /** The server's public addresses, IPv4 then IPv6; replaced by the tests. */
    static volatile java.util.function.Supplier<String> addresses = () -> {
        ServerAddresses.State s = ServerAddresses.read();
        java.util.List<String> all = new java.util.ArrayList<>(s.v4().addresses());
        all.addAll(s.v6().addresses());
        return String.join(", ", all);
    };

    private static Reply ask(String name, int port) throws Exception {
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build()) {
            // A number of its own in the address: never an answer from a cache.
            HttpRequest q = HttpRequest.newBuilder(URI.create("https://" + name + ":" + port + "/?outside=" + Long.toHexString(System.nanoTime())))
                    .timeout(LIMIT).header("User-Agent", Product.SLUG + "-outside-check").GET().build();
            HttpResponse<Void> a = http.send(q, HttpResponse.BodyHandlers.discarding());
            return read(a.statusCode(), a.headers());
        }
    }

    /**
     * What tells the answers apart: the panel's own Content-Security-Policy (SecurityHeaders), which
     * Cloudflare's pages do not have, and Cloudflare's word for a challenge. Pure.
     */
    static Reply read(int status, java.net.http.HttpHeaders h) {
        boolean panel = h.firstValue("content-security-policy").orElse("").contains("frame-ancestors 'none'");
        return new Reply(status, "challenge".equalsIgnoreCase(h.firstValue("cf-mitigated").orElse("")), panel);
    }
}
