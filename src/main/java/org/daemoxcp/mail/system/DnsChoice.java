package org.daemoxcp.mail.system;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Whom this server asks for the addresses of names (29/12/2026): itself, a public service, its network's servers, or
 * addresses somebody typed. Only what can be said without touching the server; {@link DnsSetup} does the rest. The same class
 * in DaemoxCP Mail and in DaemoxCP Web.
 *
 * @param encrypted asked with TLS, the service's certificate checked against its name
 */
public record DnsChoice(Kind kind, List<String> servers, boolean encrypted) {

    /** NONE: resolv.conf names no server. OTHER: another program of this server's answers on 127.0.0.1. */
    public enum Kind { OWN, CLOUDFLARE, GOOGLE, QUAD9, NETWORK, CUSTOM, OTHER, NONE }

    /** A public service: its name, the name its certificate has, its addresses. */
    record Service(String name, String certificate, List<String> v4, List<String> v6) {}

    static final Map<Kind, Service> SERVICES = new EnumMap<>(Map.of(
            Kind.CLOUDFLARE, new Service("Cloudflare", "cloudflare-dns.com", List.of("1.1.1.1", "1.0.0.1"), List.of("2606:4700:4700::1111", "2606:4700:4700::1001")),
            Kind.GOOGLE, new Service("Google", "dns.google", List.of("8.8.8.8", "8.8.4.4"), List.of("2001:4860:4860::8888", "2001:4860:4860::8844")),
            Kind.QUAD9, new Service("Quad9", "dns.quad9.net", List.of("9.9.9.9", "149.112.112.112"), List.of("2620:fe::fe", "2620:fe::9"))));

    /** resolv.conf(5) reads three servers and no more. */
    public static final int MOST = 3;

    private static final Pattern NAMESERVER = Pattern.compile("(?m)^[ \\t]*nameserver[ \\t]+(\\S+)");
    /** What FreeBSD's local-unbound-setup leaves of the servers that were there before the server asked itself. */
    private static final Pattern ASIDE = Pattern.compile("(?m)^#[ \\t]*nameserver[ \\t]+(\\S+)");
    private static final Pattern FORWARD = Pattern.compile("(?m)^[ \\t]*forward-addr:[ \\t]*([0-9A-Fa-f.:]+)");
    private static final Pattern WITH_TLS = Pattern.compile("(?m)^[ \\t]*forward-tls-upstream:[ \\t]*yes\\b");

    /** One of the public services, with the addresses this server can reach. */
    static DnsChoice of(Kind service, boolean v4, boolean v6) {
        Service s = SERVICES.get(service);
        List<String> a = new ArrayList<>();
        if (v4 || !v6) a.addAll(s.v4());
        if (v6) a.addAll(s.v6());
        return new DnsChoice(service, List.copyOf(a), true);
    }

    static DnsChoice own() { return new DnsChoice(Kind.OWN, List.of(), false); }

    /** The addresses somebody typed, as they typed them: {@link #problem} says what is wrong with them. */
    static DnsChoice typed(List<String> servers) {
        return new DnsChoice(Kind.CUSTOM, List.copyOf(servers), false);
    }

    /** Does this server's own resolver stand between it and them? It checks the signatures, and can encrypt. */
    boolean throughOwn() { return kind == Kind.OWN || !servers.isEmpty() && kind != Kind.NETWORK; }

    /**
     * Is what the server asks what was wanted? The addresses decide: the network's servers, or the ones typed, can be a
     * service's own, and then it is the service that is named. resolv.conf(5) reads the first three.
     */
    boolean is(DnsChoice want) {
        List<String> mine = servers.stream().limit(MOST).map(DnsChoice::plain).toList(), theirs = want.servers.stream().limit(MOST).map(DnsChoice::plain).toList();
        boolean named = kind == want.kind || (want.kind == Kind.CUSTOM || want.kind == Kind.NETWORK) && kind != Kind.OWN && kind != Kind.OTHER && kind != Kind.NONE;
        return named && encrypted == want.encrypted && mine.equals(theirs);
    }

    /** The address as everybody writes it, so that two of them can be compared; the text itself when it is not one. */
    static String plain(String address) {
        try {
            return InetAddress.ofLiteral(address).getHostAddress().replaceFirst("(^|:)0(:0)+(:|$)", "::");
        } catch (IllegalArgumentException e) {
            return address;
        }
    }

    /** What is wrong with an address typed: null, or the last part of a text's key (dns.wrong.…). Never a name, never looked up. */
    static String wrong(String address) {
        if (address == null || address.length() > 45 || !address.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")) return "address";
        InetAddress a;
        try {
            a = InetAddress.ofLiteral(address);
        } catch (IllegalArgumentException e) {
            return "address";
        }
        // 010.0.0.1 is 8.0.0.1 for some programs and 10.0.0.1 for others.
        if (address.indexOf(':') < 0 && !a.getHostAddress().equals(address)) return "address";
        if (a.isLoopbackAddress()) return "itself";
        if (a.isAnyLocalAddress() || a.isMulticastAddress() || address.equals("255.255.255.255")) return "address";
        return a.isLinkLocalAddress() ? "link" : null;
    }

    /** What is wrong with the addresses typed: null, or the key's last part and the address it is about. */
    static String[] problem(List<String> servers) {
        if (servers.isEmpty()) return new String[]{"none", ""};
        if (servers.size() > MOST) return new String[]{"many", ""};
        List<String> seen = new ArrayList<>();
        for (String s : servers) {
            String w = wrong(s);
            if (w != null) return new String[]{w, s};
            if (seen.contains(plain(s))) return new String[]{"twice", s};
            seen.add(plain(s));
        }
        return null;
    }

    /** The servers a resolv.conf names, in its order; with their zone (fe80::1%vtnet0). */
    static List<String> named(String resolvConf) { return all(NAMESERVER, resolvConf); }

    /** The servers a resolv.conf keeps aside, commented: those of before the server asked itself. */
    static List<String> aside(String resolvConf) { return all(ASIDE, resolvConf); }

    static List<String> forwarders(String forwardConf) { return all(FORWARD, forwardConf); }

    private static List<String> all(Pattern p, String text) {
        List<String> out = new ArrayList<>();
        Matcher m = p.matcher(text == null ? "" : text);
        while (m.find()) if (!out.contains(m.group(1))) out.add(m.group(1));
        return out;
    }

    static boolean loopback(String address) {
        return address.equals("::1") || address.matches("127(\\.[0-9]{1,3}){3}");
    }

    /**
     * Whom the server asks now, read in its files: nobody's word is taken for it.
     *
     * @param ownOn        FreeBSD's own resolver (local_unbound) is running
     * @param ours         resolv.conf was written by a panel: its addresses are a choice, not the network's
     */
    static DnsChoice inUse(String resolvConf, boolean ownOn, String forwardConf, boolean ours) {
        List<String> n = named(resolvConf);
        if (n.isEmpty()) return new DnsChoice(Kind.NONE, List.of(), false);
        if (loopback(n.get(0))) {
            if (!ownOn) return new DnsChoice(Kind.OTHER, List.of(n.get(0)), false);
            List<String> f = forwarders(forwardConf);
            return f.isEmpty() ? own() : known(f, WITH_TLS.matcher(forwardConf).find(), Kind.CUSTOM);
        }
        return known(n, false, ours ? Kind.CUSTOM : Kind.NETWORK);
    }

    /** With the name of the service all of them are of, or else of this kind. */
    private static DnsChoice known(List<String> servers, boolean encrypted, Kind otherwise) {
        for (Map.Entry<Kind, Service> e : SERVICES.entrySet()) {
            List<String> theirs = new ArrayList<>(e.getValue().v4());
            theirs.addAll(e.getValue().v6());
            List<String> as = theirs.stream().map(DnsChoice::plain).toList();
            if (servers.stream().allMatch(s -> as.contains(plain(s)))) return new DnsChoice(e.getKey(), servers, encrypted);
        }
        return new DnsChoice(otherwise, servers, encrypted);
    }

    /** As rc.conf's local_unbound_forwarders wants them: the port and the certificate's name only with TLS. */
    String forRcConf() {
        if (servers.isEmpty()) return "none";
        Service s = SERVICES.get(kind);
        return String.join(" ", servers.stream().map(a -> encrypted && s != null ? a + "@853#" + s.certificate() : a).toList());
    }

    /** For the logs and the audit, in English. */
    @Override public String toString() {
        return kind.name().toLowerCase(java.util.Locale.ROOT) + (servers.isEmpty() ? "" : " " + String.join(" ", servers)) + (encrypted ? " (encrypted)" : "");
    }
}
