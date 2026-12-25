package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The panel's TLS certificate and key in PEM: reading and checking (finding 243).
 *
 * <p>The panel certificate is set only from menu option 2, and the panel used it as it was: a
 * certificate that does not cover the panel's name, expired, or a key that is not its own were discovered only at the first
 * startup, with the server not starting or with the browser (and Cloudflare in Full (strict) mode) rejecting it. Now
 * menu option 2 checks them before saving, and certificate and key can also be given as the path of a file (for
 * example the Cloudflare Origin Certificate copied with scp), instead of pasting them into a three-line box.
 *
 * <p>Reading the key is what the TLS server already did (SSLMailServer), moved here so that the server and
 * the check read the same way: PKCS#8 (RSA or EC), PKCS#1 RSA and SEC1 EC converted to PKCS#8. Before, the key
 * {@code BEGIN EC PRIVATE KEY} (the one from {@code openssl ecparam -genkey}) was announced as read and then
 * never read: it is SEC1, not PKCS#8. The same reading and the same check as the web panel.
 */
public final class PemTls {

    private PemTls() {}

    /** A PEM file is small: a certificate with its chain fits in a few KB. */
    public static final long MAX_FILE = 64 << 10;

    /** Lines with the normal line ending, without spaces at the edges and without empty lines. */
    public static String normalize(String pem) {
        if (pem == null) return null;
        pem = pem.replace("\r\n", "\n").replace("\r", "\n");
        StringBuilder sb = new StringBuilder();
        for (String line : pem.split("\n")) {
            line = line.trim();
            if (!line.isEmpty()) sb.append(line).append("\n");
        }
        return sb.toString();
    }

    /** True if the text is the path of a file instead of the PEM itself: a single line starting with /. */
    public static boolean isPath(String text) {
        String t = text == null ? "" : text.trim();
        return t.startsWith("/") && !t.contains("\n") && !t.contains("-----BEGIN");
    }

    /**
     * The PEM in a file: a regular file (no links), at most {@link #MAX_FILE}, with a BEGIN line.
     *
     * @throws IOException with a message to show to whoever wrote the path
     */
    public static String readFile(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
            throw new IOException(I18n.tr("console.tls.fileNotFile", Map.of("path", String.valueOf(file))));
        if (Files.size(file) > MAX_FILE)
            throw new IOException(I18n.tr("console.tls.fileTooBig", Map.of("path", String.valueOf(file))));
        String s = Files.readString(file, StandardCharsets.US_ASCII);
        if (!s.contains("-----BEGIN"))
            throw new IOException(I18n.tr("console.tls.fileNoPem", Map.of("path", String.valueOf(file))));
        return s;
    }

    /** Who issued a certificate, for what it is worth to the browsers. */
    public enum Issuer { OTHER, ITSELF, CLOUDFLARE_PROXY }

    /**
     * Self-signed, one of Cloudflare's Origin Server (only Cloudflare's proxy trusts it: a browser that arrives without
     * the proxy warns), or anybody else's. An unreadable one is anybody else's: the check of the certificate says it.
     */
    public static Issuer issuer(String pem) {
        try {
            X509Certificate leaf = certificates(pem).get(0);
            if (leaf.getIssuerX500Principal().equals(leaf.getSubjectX500Principal())) return Issuer.ITSELF;
            return leaf.getIssuerX500Principal().getName().contains("CloudFlare Origin ") ? Issuer.CLOUDFLARE_PROXY : Issuer.OTHER;
        } catch (Exception e) {
            return Issuer.OTHER;
        }
    }

    /** The certificates of the PEM, in order (the first one is the server's). */
    public static List<X509Certificate> certificates(String pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>();
        try (ByteArrayInputStream in = new ByteArrayInputStream(normalize(pem).getBytes(StandardCharsets.US_ASCII))) {
            Collection<? extends java.security.cert.Certificate> all = cf.generateCertificates(in);
            for (java.security.cert.Certificate c : all) out.add((X509Certificate) c);
        }
        if (out.isEmpty()) throw new IllegalArgumentException("No valid certificates found in certificate content");
        return out;
    }

    private static final String PKCS8_BEGIN = "-----BEGIN PRIVATE KEY-----", PKCS8_END = "-----END PRIVATE KEY-----";
    private static final String RSA_BEGIN = "-----BEGIN RSA PRIVATE KEY-----", RSA_END = "-----END RSA PRIVATE KEY-----";
    private static final String EC_BEGIN = "-----BEGIN EC PRIVATE KEY-----", EC_END = "-----END EC PRIVATE KEY-----";

    /** True if the text contains a private key in one of the formats the panel reads. */
    public static boolean looksLikeKey(String keyContent) {
        return keyContent != null && (keyContent.contains(PKCS8_BEGIN) || keyContent.contains(RSA_BEGIN) || keyContent.contains(EC_BEGIN));
    }

    /** The private key of the PEM: PKCS#8 (RSA or EC), PKCS#1 RSA or SEC1 EC. */
    public static PrivateKey privateKey(String keyContent) throws Exception {
        if (keyContent == null || keyContent.trim().isEmpty())
            throw new IllegalArgumentException("Private key content is empty");
        if (!looksLikeKey(keyContent))
            throw new IllegalArgumentException("Unsupported private key format. Expected PKCS#8, RSA, or EC format.");
        if (keyContent.contains(PKCS8_BEGIN)) {
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(base64(keyContent, PKCS8_BEGIN, PKCS8_END));
            try {
                return KeyFactory.getInstance("RSA").generatePrivate(spec);
            } catch (Exception e) {
                return KeyFactory.getInstance("EC").generatePrivate(spec);
            }
        }
        if (keyContent.contains(RSA_BEGIN)) {
            byte[] pkcs1 = base64(keyContent, RSA_BEGIN, RSA_END);
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs1ToPkcs8(pkcs1)));
        }
        byte[] sec1 = base64(keyContent, EC_BEGIN, EC_END);
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(sec1ToPkcs8(sec1)));
    }

    /** The base64 between BEGIN and END of the first block of that type (a file can have other things before or after). */
    private static byte[] base64(String pem, String begin, String end) {
        int from = pem.indexOf(begin);
        int to = pem.indexOf(end, from);
        if (from < 0 || to < 0) throw new IllegalArgumentException("Incomplete PEM block: " + begin);
        return Base64.getDecoder().decode(pem.substring(from + begin.length(), to).replaceAll("\\s", ""));
    }

    // ===================== DER, as much as is needed =====================

    /** DER tag and length in front of the content: short form below 128 bytes, long form above. */
    static byte[] der(int tag, byte[]... parts) {
        int length = 0;
        for (byte[] p : parts) length += p.length;
        byte[] head;
        if (length < 128) head = new byte[]{(byte) tag, (byte) length};
        else if (length < 256) head = new byte[]{(byte) tag, (byte) 0x81, (byte) length};
        else if (length < 65536) head = new byte[]{(byte) tag, (byte) 0x82, (byte) (length >> 8), (byte) length};
        else head = new byte[]{(byte) tag, (byte) 0x83, (byte) (length >> 16), (byte) (length >> 8), (byte) length};
        byte[] out = new byte[head.length + length];
        System.arraycopy(head, 0, out, 0, head.length);
        int pos = head.length;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    private static final byte[] VERSION_0 = {0x02, 0x01, 0x00};
    private static final byte[] OID_RSA = {0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01};
    private static final byte[] OID_EC = {0x06, 0x07, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x02, 0x01};
    private static final byte[] NULL = {0x05, 0x00};

    /** PKCS#1 RSA inside the PKCS#8 wrapper ({@code rsaEncryption}), with DER lengths of every size. */
    public static byte[] pkcs1ToPkcs8(byte[] pkcs1) {
        return der(0x30, VERSION_0, der(0x30, OID_RSA, NULL), der(0x04, pkcs1));
    }

    /**
     * SEC1 EC ({@code ECPrivateKey}, RFC 5915) inside the PKCS#8 wrapper: the algorithm is {@code id-ecPublicKey}
     * with the curve the key carries in its [0] field. A SEC1 key without the curve cannot be read: it says so.
     */
    public static byte[] sec1ToPkcs8(byte[] sec1) {
        // ECPrivateKey ::= SEQUENCE { version INTEGER, privateKey OCTET STRING, [0] parameters, [1] publicKey }
        int[] seq = header(sec1, 0, 0x30);
        int pos = seq[0];
        int end = seq[0] + seq[1];
        byte[] curve = null;
        while (pos < end) {
            int tag = sec1[pos] & 0xFF;
            int[] h = header(sec1, pos, tag);
            if (tag == 0xA0) {
                int[] oid = header(sec1, h[0], 0x06);
                curve = java.util.Arrays.copyOfRange(sec1, h[0], oid[0] + oid[1]);
            }
            pos = h[0] + h[1];
        }
        if (curve == null) throw new IllegalArgumentException("EC private key without its curve");
        return der(0x30, VERSION_0, der(0x30, OID_EC, curve), der(0x04, sec1));
    }

    /** The start of the content and its length, for the DER element at {@code at} with the expected tag. */
    private static int[] header(byte[] b, int at, int expectedTag) {
        if (at + 2 > b.length || (b[at] & 0xFF) != expectedTag) throw new IllegalArgumentException("Malformed DER");
        int first = b[at + 1] & 0xFF;
        if (first < 0x80) return new int[]{at + 2, first};
        int n = first & 0x7F;
        if (n == 0 || n > 3 || at + 2 + n > b.length) throw new IllegalArgumentException("Malformed DER");
        int length = 0;
        for (int i = 0; i < n; i++) length = (length << 8) | (b[at + 2 + i] & 0xFF);
        if (at + 2 + n + length > b.length) throw new IllegalArgumentException("Malformed DER");
        return new int[]{at + 2 + n, length};
    }

    // ===================== The check before saving =====================

    /**
     * The outcome of the check: errors stop the save, warnings are shown in the confirmation, the information
     * lines say what is being saved.
     */
    public record Check(List<String> errors, List<String> warnings, List<String> info) {
        public boolean ok() { return errors.isEmpty(); }
    }

    /** The names the certificate covers: the DNS entries of the Subject Alternative Names, or the CN if there are none. */
    public static List<String> names(X509Certificate c) {
        List<String> out = new ArrayList<>();
        try {
            Collection<List<?>> sans = c.getSubjectAlternativeNames();
            if (sans != null)
                for (List<?> san : sans)
                    if (san.size() >= 2 && Integer.valueOf(2).equals(san.get(0)) && san.get(1) instanceof String s)
                        out.add(s.toLowerCase(Locale.ROOT));
        } catch (Exception ignored) {
            // no readable SAN: look at the CN
        }
        if (out.isEmpty()) {
            for (String part : c.getSubjectX500Principal().getName().split(","))
                if (part.trim().startsWith("CN=")) out.add(part.trim().substring(3).toLowerCase(Locale.ROOT));
        }
        return out;
    }

    /** The IP addresses the certificate covers (the IP-type SANs: the panel's self-signed certificate has them). */
    public static List<String> addresses(X509Certificate c) {
        List<String> out = new ArrayList<>();
        try {
            Collection<List<?>> sans = c.getSubjectAlternativeNames();
            if (sans != null)
                for (List<?> san : sans)
                    if (san.size() >= 2 && Integer.valueOf(7).equals(san.get(0)) && san.get(1) instanceof String s)
                        out.add(s.toLowerCase(Locale.ROOT));
        } catch (Exception ignored) {
            // no readable SAN
        }
        return out;
    }

    /** The name is covered by one of the certificate's names: equal, or a * that stands for a single label. */
    public static boolean covers(List<String> names, String host) {
        String h = host.toLowerCase(Locale.ROOT);
        for (String n : names) {
            if (n.equals(h)) return true;
            if (n.startsWith("*.")) {
                int dot = h.indexOf('.');
                if (dot > 0 && h.substring(dot + 1).equals(n.substring(2))) return true;
            }
        }
        return false;
    }

    /** A real DNS name (with at least one dot, not an IP address, not 0.0.0.0). */
    public static boolean dnsName(String host) {
        if (host == null || host.isBlank() || !host.contains(".")) return false;
        if (host.matches("^[0-9.]+$") || host.contains(":")) return false;
        return host.matches("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$");
    }

    /**
     * Certificate and key for the panel with the host name: the certificate can be read, is valid now, covers the name,
     * and the key really is its own (a signature made with the key verifies with the certificate's public key).
     */
    public static Check check(String host, String certPem, String keyPem, Instant now) {
        return check("panel", host, certPem, keyPem, null, now);
    }

    /** The same check for another name (whose: "panel", "webmail" or "mail"), reported in messages in the console language. */
    public static Check check(String whose, String host, String certPem, String keyPem, Instant now) {
        return check(whose, host, certPem, keyPem, null, now);
    }

    /** The same check with the CA chain: if present, it must be made of certificates that can be read. */
    public static Check check(String whose, String host, String certPem, String keyPem, String chainPem, Instant now) {
        List<String> errors = new ArrayList<>(), warnings = new ArrayList<>(), info = new ArrayList<>();
        List<X509Certificate> chain;
        try {
            chain = certificates(certPem);
        } catch (Exception e) {
            errors.add(I18n.tr("console.tls.unreadable"));
            return new Check(errors, warnings, info);
        }
        X509Certificate leaf = chain.get(0);
        info.add(I18n.tr("console.tls.for", Map.of("names", covered(leaf))));
        info.add(I18n.tr("console.tls.issuer", Map.of("issuer", leaf.getIssuerX500Principal().getName())));
        info.add(I18n.tr("console.tls.until", Map.of("date", leaf.getNotAfter().toInstant().toString().substring(0, 10))));
        errors.addAll(leafErrors(whose, host, leaf, now));
        if (!dnsName(host))
            warnings.add("webmail".equals(whose) ? I18n.tr("console.tls.notDomainWebmail", Map.of("host", host))
                    : I18n.tr("console.tls.notDomainPanel", Map.of("host", host)));
        if (leaf.getIssuerX500Principal().equals(leaf.getSubjectX500Principal()))
            warnings.add(I18n.tr("console.tls.selfSigned"));
        if (chainPem != null && !chainPem.isBlank()) {
            try {
                info.add(I18n.tr("console.tls.chain", Map.of("count", certificates(chainPem).size())));
            } catch (Exception e) {
                errors.add(I18n.tr("console.tls.chainUnreadable"));
            }
        }
        try {
            if (keyFits(leaf, keyPem)) info.add(I18n.tr("console.tls.keyMatches"));
            else errors.add(I18n.tr("console.tls.keyOther"));
        } catch (Exception e) {
            errors.add(I18n.tr("console.tls.keyUnreadable", Map.of("why", e.getClass().getSimpleName())));
        }
        return new Check(errors, warnings, info);
    }

    /** What is wrong with the certificate by itself, without its key: unreadable, expired, for another name. */
    public static List<String> certificateErrors(String whose, String host, String certPem, Instant now) {
        try {
            return leafErrors(whose, host, certificates(certPem).get(0), now);
        } catch (Exception e) {
            return List.of(I18n.tr("console.tls.unreadable"));
        }
    }

    /** The names and the addresses the certificate covers, in one line. */
    private static String covered(X509Certificate leaf) {
        List<String> all = new ArrayList<>(names(leaf));
        all.addAll(addresses(leaf));
        return String.join(", ", all);
    }

    private static List<String> leafErrors(String whose, String host, X509Certificate leaf, Instant now) {
        List<String> errors = new ArrayList<>();
        if (now.isAfter(leaf.getNotAfter().toInstant())) errors.add(I18n.tr("console.tls.expired"));
        // Ten minutes of tolerance: a freshly issued certificate (the Cloudflare Origin Certificate) starts in the
        // second it is born, and a server clock running a little behind must not reject it.
        if (now.plus(Duration.ofMinutes(10)).isBefore(leaf.getNotBefore().toInstant()))
            errors.add(I18n.tr("console.tls.notYet"));
        if (dnsName(host) && !covers(names(leaf), host)) {
            String what = switch (whose) {
                case "webmail" -> I18n.tr("console.tls.webmailName");
                case "mail" -> I18n.tr("console.tls.mailName");
                default -> I18n.tr("console.tls.panelName");
            };
            errors.add(I18n.tr("console.tls.notCovered", Map.of("what", what, "host", host, "names", covered(leaf))));
        }
        return errors;
    }

    /**
     * Whether the key is the certificate's own: a signature made with the key verifies with the certificate's public
     * key. RSA and EC alike (acme.sh makes EC keys); throws when the key is not read.
     */
    public static boolean keyFits(X509Certificate leaf, String keyPem) throws Exception {
        PrivateKey key = privateKey(normalize(keyPem));
        String alg = "EC".equals(key.getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
        byte[] probe = "daemoxcp-mail-key-check".getBytes(StandardCharsets.US_ASCII);
        Signature s = Signature.getInstance(alg);
        s.initSign(key);
        s.update(probe);
        byte[] sig = s.sign();
        Signature v = Signature.getInstance(alg);
        try {
            v.initVerify(leaf.getPublicKey());
            v.update(probe);
            return v.verify(sig);
        } catch (java.security.InvalidKeyException | java.security.SignatureException e) {
            // A key of another kind than the certificate's (EC against RSA): not its own.
            return false;
        }
    }
}
