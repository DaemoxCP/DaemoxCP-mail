package org.daemoxcp.mail.security;

import org.json.JSONArray;
import org.json.JSONObject;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The provider's firewall in front of the server, and the Cloudflare addresses to put in it (finding 245).
 *
 * <p>The panel (2096) and the webmail (8443), when their names go through the Cloudflare proxy: in the provider's
 * firewall (Hetzner Cloud or another) those two ports must be open only to the Cloudflare ranges, and that list changes
 * now and then. Without the proxy (25/12/2026: until then the card closed them to everyone but Cloudflare also there)
 * the panel's port is for the administrator's addresses only, like SSH, and the webmail's for everyone. The
 * Hetzner Cloud firewall does have an API, but its token is "Read" or "Read &amp; Write" on the whole project: a
 * token that can change the firewall can also delete the server, and must not be on the mail server. So the
 * list is updated by hand, and the panel helps: it downloads it from cloudflare.com, shows it ready to paste, with the
 * rules to create (derived from the real ports: sshd, mail, POP3 if it is on, the panel and the webmail), and remembers
 * the fingerprint of the list the administrator said they put in. When Cloudflare changes it, Diagnostics says so
 * until the administrator confirms again.
 *
 * <p>Not every provider has one (25/12/2026). Until then, on a server of such a provider, Diagnostics asked for ever to
 * put the list in a firewall that is not there. The administrator says so once, and may take it back: this server's own
 * pf does the work then.
 *
 * <p>The panel does not see the provider's firewall: "confirmed" only means that someone said they did it.
 * The fingerprint is the SHA-256 of the sorted list; the state is in a root file, 0600.
 */
public final class ProviderFirewall {

    private ProviderFirewall() {}

    static final Path STATE = Path.of("/var/db/daemoxcp-mail/provider-firewall.json");
    static final String URL_V4 = "https://www.cloudflare.com/ips-v4";
    static final String URL_V6 = "https://www.cloudflare.com/ips-v6";
    /** Like UpdateManager.cloudflareRanges: below these thresholds the response is broken, not a new list. */
    static final int MIN_V4 = 10, MIN_V6 = 5;
    static final Duration CACHE = Duration.ofHours(1);
    static final Pattern FINGERPRINT = Pattern.compile("[0-9a-f]{64}");

    /** The official list. */
    public record Official(List<String> v4, List<String> v6) {}

    /** Where the list comes from: cloudflare.com, or a fake list in tests. */
    interface Source {
        Official download() throws Exception;
    }

    static Source source = () -> new Official(
            org.daemoxcp.mail.system.FreebsdPatches.downloadIntervals(URL_V4, true),
            org.daemoxcp.mail.system.FreebsdPatches.downloadIntervals(URL_V6, false));
    static Path statePath = STATE;

    private static Official cached;
    private static Instant cachedAt = Instant.EPOCH;

    /** The SHA-256 of the sorted list, IPv4 then IPv6. */
    static String fingerprint(Official o) {
        List<String> all = new ArrayList<>(new TreeSet<>(o.v4()));
        all.add("--");
        all.addAll(new TreeSet<>(o.v6()));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\n", all).getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The list downloaded now, or the one from the last hour; null if cloudflare.com does not give a credible list. */
    static synchronized Official official(boolean fresh) {
        if (!fresh && cached != null && Instant.now().isBefore(cachedAt.plus(CACHE))) return cached;
        try {
            Official o = source.download();
            if (o == null || o.v4().size() < MIN_V4 || o.v6().size() < MIN_V6) return null;
            cached = new Official(List.copyOf(o.v4()), List.copyOf(o.v6()));
            cachedAt = Instant.now();
            return cached;
        } catch (Exception e) {
            return null;
        }
    }

    /** The confirmed fingerprint and when, or null. */
    static JSONObject acknowledged() {
        JSONObject j = saved();
        return j != null && FINGERPRINT.matcher(j.optString("fingerprint", "")).matches() ? j : null;
    }

    /** When the administrator said that the provider has no firewall, or null. */
    static JSONObject none() {
        JSONObject j = saved();
        return j != null && j.opt("none") == Boolean.TRUE ? j : null;
    }

    /** What the administrator said last, or null. */
    private static JSONObject saved() {
        try {
            if (!Files.isRegularFile(statePath, LinkOption.NOFOLLOW_LINKS) || Files.size(statePath) > 4096) return null;
            return new JSONObject(Files.readString(statePath, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    /** The panel or the webmail: its port, its name, and whether that goes through Cloudflare's proxy (null: not in the DNS). */
    record Door(int port, String name, Boolean cloudflare) {
        static Door of(int port, String name) {
            String n = name == null ? "" : name.trim();
            // Without a name it is opened by its address, straight.
            return new Door(port, n, PemTls.dnsName(n) ? ZoneDns.throughCloudflare(n) : Boolean.FALSE);
        }
    }

    /**
     * The rules to create in the provider's firewall, from this server's real ports. "cloudflare": the ports for the
     * list; "yours": for the administrator's addresses, like SSH; "everyone"; "unknown": the names not in the DNS yet.
     */
    static JSONObject rules(SortedSet<Integer> ssh, Door panel, Door webmail, boolean pop3) {
        SortedSet<Integer> mail = new TreeSet<>(PfPolicy.FIXED);
        if (pop3) mail.addAll(List.of(110, 995));
        SortedSet<Integer> sshPorts = ssh.isEmpty() ? new TreeSet<>(List.of(22)) : ssh;
        JSONObject web = new JSONObject();
        for (Door d : List.of(panel, webmail)) {
            if (d.port() <= 0) continue;
            // A webmail on 443 shares it with MTA-STS, which every mail server asks for: that port is open to everyone, and
            // a rule for Cloudflare only beside it would say the opposite.
            String from = mail.contains(d.port()) ? "everyone"
                    : d.cloudflare() == null ? "unknown" : d.cloudflare() ? "cloudflare" : d == panel ? "yours" : "everyone";
            web.put(d == panel ? "panel" : "webmail", new JSONObject().put("port", d.port()).put("name", d.name()).put("from", from));
        }
        return new JSONObject().put("ssh", new JSONArray(sshPorts)).put("open", new JSONArray(mail)).put("web", web).put("pop3", pop3);
    }

    /** The state for the page and for Diagnostics. */
    public static JSONObject state() {
        JSONObject r = new JSONObject().put("success", true);
        SortedSet<Integer> ssh = PfPolicy.sshPorts(Shell.run(Duration.ofSeconds(15), "sockstat", "-46l", "-P", "tcp").output());
        JSONObject rules = rules(ssh, Door.of(port(configValue("panel_port")), configValue("panel_host")),
                Door.of(port(configValue("roundcube_port")), configValue("roundcube_domain")), org.daemoxcp.mail.system.Pop3.wanted());
        r.put("rules", rules);
        JSONObject none = none();
        if (none != null) return r.put("state", "none").put("at", none.optString("at", ""));
        return throughCloudflare(rules) ? withList(r, official(false), acknowledged()) : r.put("state", "direct");
    }

    /** Whether Cloudflare's list is of use: with neither name through its proxy there is nothing to copy or to confirm. */
    static boolean throughCloudflare(JSONObject rules) {
        JSONObject web = rules.getJSONObject("web");
        return web.keySet().stream().anyMatch(k -> "cloudflare".equals(web.getJSONObject(k).getString("from")));
    }

    /** The part about the list and the comparison with the confirmed one: pure with respect to its arguments. */
    static JSONObject withList(JSONObject r, Official o, JSONObject ack) {
        if (ack != null) r.put("acknowledged", new JSONObject().put("fingerprint", ack.optString("fingerprint"))
                .put("at", ack.optString("at", "")));
        if (o == null) return r.put("state", "unknown").put("error", I18n.tr("pfw.downloadFailed"));
        String fp = fingerprint(o);
        r.put("listV4", new JSONArray(o.v4())).put("listV6", new JSONArray(o.v6())).put("fingerprint", fp);
        List<String> all = new ArrayList<>(o.v4());
        all.addAll(o.v6());
        r.put("commaList", String.join(", ", all));
        if (ack == null) return r.put("state", "never");
        return r.put("state", fp.equals(ack.optString("fingerprint")) ? "current" : "changed");
    }

    /**
     * The administrator says they put into the provider's firewall the list they saw (its fingerprint). It is
     * downloaded again: if the list has changed in the meantime, a list that is not the current one is not confirmed.
     */
    public static JSONObject acknowledge(String fp) {
        if (fp == null || !FINGERPRINT.matcher(fp).matches())
            return new JSONObject().put("success", false).put("error", I18n.tr("pfw.badFingerprint"));
        Official o = official(true);
        if (o == null) return new JSONObject().put("success", false).put("error", I18n.tr("pfw.downloadFailed"));
        if (!fp.equals(fingerprint(o)))
            return new JSONObject().put("success", false).put("error", I18n.tr("pfw.listChanged"));
        return save(new JSONObject().put("fingerprint", fp));
    }

    /** The administrator says that the provider has no firewall; false takes it back, and the rules are to create again. */
    public static JSONObject noFirewall(boolean none) {
        if (none) return save(new JSONObject().put("none", true));
        try {
            if (none() != null) Files.deleteIfExists(statePath);
        } catch (IOException e) {
            return new JSONObject().put("success", false).put("error", I18n.tr("pfw.notSaved"));
        }
        return state();
    }

    private static JSONObject save(JSONObject said) {
        try {
            write(statePath, said.put("at", Instant.now().toString()).toString());
        } catch (IOException e) {
            return new JSONObject().put("success", false).put("error", I18n.tr("pfw.notSaved"));
        }
        return state();
    }

    /** Atomic write, 0600 owned by root: a temporary file in the same folder, then rename. */
    static void write(Path file, String text) throws IOException {
        Path dir = file.getParent();
        Files.createDirectories(dir);
        Path tmp = TemporaryFiles.file(dir, ".provider-firewall-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(tmp, text, StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static int port(String v) {
        if (v == null || !v.trim().matches("[0-9]{1,5}")) return 0;
        int p = Integer.parseInt(v.trim());
        return p > 0 && p < 65536 ? p : 0;
    }

    private static String configValue(String column) {
        if (org.daemoxcp.mail.Main.dbManager == null) return null;
        try (java.sql.ResultSet r = org.daemoxcp.mail.Main.dbManager.get_data_config()) {
            return r != null && r.next() ? r.getString(column) : null;
        } catch (Exception e) {
            return null;
        }
    }
}
