package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The certificate in place: what it says (names, dates, issuer, self-signed or not), what the panel saved about it,
 * and the services that present it, checked, reloaded and looked at live (the serial each one serves).
 *
 * <p>Split out of {@link AcmeManager} (CLASS-SPLIT.md, stage 4k). Made with it, which it holds in acme; it holds this
 * in inPlace.
 */
public final class AcmeInstalled {

    private final AcmeManager acme;

    AcmeInstalled(AcmeManager acme) {
        this.acme = acme;
    }

    /**
     * The names covered by the certificate CURRENTLY in use. They are needed for renewal: an order redefines the set of
     * names, so renewing without rereading them would make the mta-sts.* and autoconfig.* disappear.
     */
    public List<String> installedCertificateNames() {
        X509Certificate c = AcmeManager.installedLeaf();
        return c == null ? new ArrayList<>() : PemTls.names(c);
    }

    private static boolean nameCharacter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '.' || c == '-';
    }

    /** Only letters, digits, dots and hyphens: what a DNS name can contain. */
    static boolean allowedName(String n) {
        if (n == null || n.isBlank() || n.length() > 253) return false;
        for (int i = 0; i < n.length(); i++) if (!nameCharacter(n.charAt(i))) return false;
        return n.indexOf('.') > 0 && !n.startsWith("-") && !n.startsWith(".") && !n.endsWith(".");
    }

    /**
     * The DNS names of an openssl subjectAltName text ({@code -ext} or {@code -text}): every "DNS:" followed by the
     * characters of a name and closed by a comma or the end of the line.
     */
    public static List<String> namesFromSubjectAltName(String opensslOutput) {
        List<String> names = new ArrayList<>();
        if (opensslOutput == null) return names;
        final int end = opensslOutput.length();
        int i = 0;
        while ((i = opensslOutput.indexOf("DNS:", i)) >= 0) {
            i += 4;
            int j = i;
            while (j < end && nameCharacter(opensslOutput.charAt(j))) j++;
            char after = j < end ? opensslOutput.charAt(j) : '\n';
            boolean closed = (after == ',' || after == '\n' || after == '\r');
            String name = opensslOutput.substring(i, j);
            if (closed && allowedName(name) && !names.contains(name)) names.add(name);
            i = j;
        }
        return names;
    }

    /** The installed certificate, read in Java (before: four openssl commands through a shell). Dates in UTC. */
    public AcmeManager.CertificateInfo getCertificateInfo() {
        X509Certificate c = AcmeManager.installedLeaf();
        if (c == null) return null;
        AcmeManager.CertificateInfo info = new AcmeManager.CertificateInfo();
        info.installed = true;
        info.certPath = MailCertificate.fullchain().toString();
        info.keyPath = MailCertificate.key().toString();
        info.commonName = rdn(c.getSubjectX500Principal().getName(), "CN");
        String issuer = c.getIssuerX500Principal().getName();
        String issuerOrg = rdn(issuer, "O"), issuerCn = rdn(issuer, "CN");
        if (issuerOrg != null && issuerCn != null) info.issuer = issuerOrg + " (" + issuerCn + ")";
        else info.issuer = issuerOrg != null ? issuerOrg : issuerCn;
        String org = issuerOrg == null ? "" : issuerOrg.toLowerCase(Locale.ROOT);
        info.letsEncrypt = org.contains("let's encrypt") || org.contains("lets encrypt");
        info.issuedAt = LocalDateTime.ofInstant(c.getNotBefore().toInstant(), ZoneOffset.UTC);
        info.expiresAt = LocalDateTime.ofInstant(c.getNotAfter().toInstant(), ZoneOffset.UTC);
        Instant now = Instant.now();
        info.daysUntilExpiry = (int) Math.floorDiv(Duration.between(now, c.getNotAfter().toInstant()).toSeconds(), 86400L);
        info.expired = now.isAfter(c.getNotAfter().toInstant());
        info.expiringSoon = !info.expired && info.daysUntilExpiry <= (acme.database == null ? AcmeManager.RENEWAL_THRESHOLD_DAYS_DEFAULT : acme.renewal.getRenewalThresholdDays());
        List<String> names = PemTls.names(c);
        if (!names.isEmpty()) info.subjectAltNames = names;
        info.serial = c.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
        info.algorithm = c.getSigAlgName();
        return info;
    }

    /** The value of one attribute of an RFC 2253 name (CN, O), or null. Pure. */
    static String rdn(String name, String attribute) {
        try {
            for (javax.naming.ldap.Rdn r : new javax.naming.ldap.LdapName(name).getRdns())
                if (r.getType().equalsIgnoreCase(attribute)) return String.valueOf(r.getValue());
        } catch (Exception ignored) {
            // not a name that reads: no value
        }
        return null;
    }

    /** The installed certificate is its own issuer. */
    public boolean isSelfSigned() {
        X509Certificate c = AcmeManager.installedLeaf();
        return c != null && c.getIssuerX500Principal().equals(c.getSubjectX500Principal());
    }

    /** What the page shows of the certificate's origin. {@code method} null: unchanged. */
    void saveCertificateInfo(String mailHostname, AcmeManager.Method method) {
        // How it was validated, for the renewal: in the settings the orders use (the database on the server).
        if (method != null && acme.settings != null)
            acme.settings.set(AcmeManager.SETTING_CHALLENGE, switch (method) { case HTTP -> "http"; case CLOUDFLARE -> "cloudflare"; case MANUAL -> "dns-manual"; });
        if (acme.database == null) return;
        try {
            int dot = mailHostname.indexOf('.');
            acme.database.setSetting("ssl_domain", dot > 0 ? mailHostname.substring(dot + 1) : mailHostname);
            acme.database.setSetting("ssl_hostname", mailHostname);
            acme.database.setSetting("ssl_issued_at", LocalDateTime.now().toString());
            acme.database.setSetting("ssl_type", "letsencrypt");
        } catch (Exception e) {
            AcmeManager.LOGGER.warning("[ACME] certificate info not saved: " + e.getMessage());
        }
    }

    // ===================== the services =====================

    /**
     * The services that present the mail certificate, after the files have changed: each one checked and
     * reloaded on its own, then looked at live. Returns the problems (empty if everything is fine); in out, what
     * happened.
     *
     * Before, the deploy rewrote conf.d/10-ssl.conf with Dovecot 2.3 syntax and reloaded everything with
     * "service X reload 2>/dev/null || echo". On 2026-11-17, at the first real renewal on the server with Dovecot
     * 2.4, the Dovecot configuration became invalid (ssl_cert: Unknown setting), the reload was refused without
     * anyone knowing, 993 kept presenting the old certificate, and at the first restart Dovecot would not have come
     * back up. The configurations are written by the installation, and already point to these files: they are not
     * touched here.
     */
    List<String> reloadAndVerify(StringBuilder out) {
        List<String> problems = new ArrayList<>();
        Duration t = Duration.ofSeconds(60);
        List<int[]> ports = new ArrayList<>();
        List<String> portNames = new ArrayList<>();
        String certFile = MailCertificate.fullchain().toString();

        // First the configuration check and the reload; only with a good configuration does it make sense to ask which
        // file it uses (when it is broken, doveconf does not answer and it would look like "does not use the
        // certificate").
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "dovecot", "status").success()) {
            if (reloadChecked("Dovecot", "dovecot", problems, out)) {
                String file = org.daemoxcp.mail.util.Shell.runShell(t,
                        "doveconf -h ssl_server_cert_file 2>/dev/null || doveconf -h ssl_cert 2>/dev/null").outputTrim();
                if (!certFile.equals(file.replaceFirst("^<", "").trim()))
                    problems.add(I18n.tr("server.acme.notUsing", Map.of("s", "Dovecot", "f", certFile)));
            }
            ports.add(new int[]{993});
            portNames.add("Dovecot");
        }
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "postfix", "status").success()) {
            if (reloadChecked("Postfix", "postfix", problems, out)) {
                String files = org.daemoxcp.mail.util.Shell.runShell(t,
                        "postconf -h smtpd_tls_chain_files smtpd_tls_cert_file 2>/dev/null").output();
                if (files == null || !files.contains(certFile))
                    problems.add(I18n.tr("server.acme.notUsing", Map.of("s", "Postfix", "f", certFile)));
            }
            ports.add(new int[]{465});
            portNames.add("Postfix");
        }
        String sni443 = null;
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "nginx", "status").success()) {
            reloadChecked("nginx", "nginx", problems, out);
            sni443 = AcmeManager.sniFor443(installedCertificateNames());
            if (sni443 != null) {
                ports.add(new int[]{443});
                portNames.add("nginx");
            }
        }
        if (!problems.isEmpty()) return problems;

        // The look that counts: what whoever connects is really presented with. Dovecot reloads at a moment of its own,
        // so it retries for a few seconds before saying that it still has the previous certificate.
        String expected = serialOf(MailCertificate.fullchain());
        if (expected == null) {
            problems.add(I18n.tr("server.acme.unreadable", Map.of("f", certFile)));
            return problems;
        }
        for (int i = 0; i < ports.size(); i++) {
            int port = ports.get(i)[0];
            String sni = port == 443 ? sni443 : null;
            String seen = null;
            for (int attempt = 0; attempt < 15; attempt++) {
                seen = servedSerial("127.0.0.1", port, sni, 5000);
                if (expected.equals(seen)) break;
                try { Thread.sleep(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
            }
            out.append(portNames.get(i)).append(" on ").append(port).append(": ")
                    .append(expected.equals(seen) ? "the new certificate" : "certificate " + seen).append('\n');
            if (!expected.equals(seen))
                problems.add(I18n.tr("server.acme.stillOld", Map.of("s", portNames.get(i), "p", String.valueOf(port))));
        }
        return problems;
    }

    /** The service's configuration check, written whole: its error (stderr) kept, what it prints when it goes well dropped. */
    private static org.daemoxcp.mail.util.Shell.Result configCheck(String service, Duration t) {
        return switch (service) {
            case "dovecot" -> org.daemoxcp.mail.util.Shell.runShell(t, "doveconf -n 2>&1 >/dev/null");
            case "postfix" -> org.daemoxcp.mail.util.Shell.runShell(t, "postfix check 2>&1 >/dev/null");
            case "nginx" -> org.daemoxcp.mail.util.Shell.runShell(t, "nginx -t 2>&1 >/dev/null");
            default -> throw new IllegalArgumentException("no configuration check for " + service);
        };
    }

    /**
     * The configuration check, then the reload; a refusal becomes a stated problem, never a "reloaded".
     * True if the service was reloaded. Of the check, the error (stderr) is kept, not what it prints when it goes
     * well (doveconf -n prints the whole configuration).
     */
    private static boolean reloadChecked(String name, String service, List<String> problems, StringBuilder out) {
        Duration t = Duration.ofSeconds(60);
        org.daemoxcp.mail.util.Shell.Result c = configCheck(service, t);
        if (!c.success()) {
            String why = lastLine(c.outputTrim());
            out.append(name).append(": configuration refused, not reloaded: ").append(why).append('\n');
            problems.add(I18n.tr("server.acme.serviceRefused", Map.of("s", name, "e", why)));
            return false;
        }
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.runShellWith(t, "service \"$1\" reload 2>&1", service);
        out.append(name).append(": ").append(r.success() ? "reloaded" : "reload failed: " + lastLine(r.outputTrim())).append('\n');
        if (!r.success())
            problems.add(I18n.tr("server.acme.reloadFailed", Map.of("s", name, "e", lastLine(r.outputTrim()))));
        return r.success();
    }

    static String lastLine(String text) {
        if (text == null || text.isBlank()) return "?";
        String[] lines = text.trim().split("\n");
        String l = lines[lines.length - 1].trim();
        return l.length() > 300 ? l.substring(0, 300) : l;
    }

    /** The serial number (hexadecimal, uppercase) of the first certificate in the file, or null. */
    static String serialOf(Path pem) {
        try (java.io.InputStream in = Files.newInputStream(pem, LinkOption.NOFOLLOW_LINKS)) {
            X509Certificate c = (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
            return c.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The serial number of the certificate presented by whoever listens on host:port (TLS straight away, like 993,
     * 465 and 443), or null. It is only read: no trust is needed to look at a certificate, and nothing is sent.
     */
    static String servedSerial(String host, int port, String sni, int timeoutMs) {
        try {
            javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            try (java.net.Socket raw = new java.net.Socket()) {
                raw.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
                raw.setSoTimeout(timeoutMs);
                try (javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, false)) {
                    if (sni != null) {
                        javax.net.ssl.SSLParameters p = s.getSSLParameters();
                        p.setServerNames(List.of(new javax.net.ssl.SNIHostName(sni)));
                        s.setSSLParameters(p);
                    }
                    s.startHandshake();
                    java.security.cert.Certificate[] chain = s.getSession().getPeerCertificates();
                    return ((X509Certificate) chain[0]).getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
                }
            }
        } catch (Exception e) {
            return null;
        }
    }
}
