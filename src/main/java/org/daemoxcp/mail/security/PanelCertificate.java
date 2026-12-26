package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.logging.Logger;

/**
 * The certificate the panel, or the webmail, makes for itself when none was given: self-signed, for its own name. The
 * browser warns about it, rightly, because no authority signed it; the traffic is encrypted and the page opens, and a
 * real certificate takes its place later.
 *
 * <p>Until 26/12/2026 the installation gave the panel the mail server's own self-signed certificate, which has the mail
 * server's name and no alternative names, while the menu said "the panel makes itself one". And a panel started without
 * any certificate stopped.
 *
 * <p>With openssl, which is in FreeBSD's base. The alternative names are always there: without them a browser refuses the
 * certificate whatever its subject says. Besides the name, localhost and the machine itself.
 */
public final class PanelCertificate {

    private static final Logger LOGGER = Logger.getLogger(PanelCertificate.class.getName());

    private PanelCertificate() {}

    /** Ten years: it is there until a real one takes its place, and nothing renews it. */
    public static final int DAYS = 3650;

    /** The certificate and its private key, in PEM. */
    public record Pair(String certificate, String key) {}

    /**
     * A new self-signed certificate for this name; for localhost when it is not a name (no name chosen yet: 0.0.0.0).
     * Null if openssl did not make one: the caller says so.
     */
    public static Pair generate(String host) {
        String name = PemTls.dnsName(host) ? host : "localhost";
        Path dir = null;
        try {
            // A folder of its own, 700 from its creation (Java's default for a temporary one): nobody else reads the key.
            dir = TemporaryFiles.folder(TemporaryFiles.system(), "panel-tls-");
            Path key = dir.resolve("key.pem"), certificate = dir.resolve("certificate.pem");
            Files.createFile(key, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Shell.Result made = Shell.run(Duration.ofSeconds(60), "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
                    "-days", String.valueOf(DAYS), "-keyout", key.toString(), "-out", certificate.toString(), "-subj", "/CN=" + name,
                    "-addext", "subjectAltName=" + names(name),
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                    "-addext", "extendedKeyUsage=serverAuth");
            if (!made.success()) {
                LOGGER.warning("[PanelCertificate] openssl made no certificate: " + made.outputTrim());
                return null;
            }
            Pair pair = new Pair(Files.readString(certificate, StandardCharsets.US_ASCII), Files.readString(key, StandardCharsets.US_ASCII));
            List<String> wrong = PemTls.check("panel", name, pair.certificate(), pair.key(), java.time.Instant.now()).errors();
            if (!wrong.isEmpty()) {
                LOGGER.warning("[PanelCertificate] what openssl made cannot be used: " + String.join(" ", wrong));
                return null;
            }
            return pair;
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[PanelCertificate] no certificate made: " + e.getMessage());
            return null;
        } finally {
            remove(dir);
        }
    }

    /** The alternative names: the name, localhost and the machine itself. */
    static String names(String name) {
        return (name.equals("localhost") ? "" : "DNS:" + name + ",") + "DNS:localhost,IP:127.0.0.1,IP:::1";
    }

    private static void remove(Path dir) {
        if (dir == null) return;
        for (String f : List.of("key.pem", "certificate.pem", ""))
            try {
                Files.deleteIfExists(f.isEmpty() ? dir : dir.resolve(f));
            } catch (IOException e) {
                LOGGER.warning("[PanelCertificate] not removed: " + e.getMessage());
            }
    }
}
