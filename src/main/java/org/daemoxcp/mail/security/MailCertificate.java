package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.logging.Logger;

/**
 * The mail server's certificate checked, then installed for Postfix, Dovecot and nginx.
 *
 * <p>Checked before anything is written ({@link #problems}): the chain reads, the certificate is valid now, every name
 * asked is covered, the key is really its own, and, for a certificate the panel got itself, it chains to a root the
 * system trusts ({@link #untrusted}). Before, only the public keys were compared: a certificate for other names, expired,
 * or self-signed reached the services as a success.
 *
 * <p>Installed atomically ({@link #install}): the previous files kept, the new ones written with their owner and modes
 * (a temporary file, then a rename: no shell, no moment with a half-written file), then the services' checks, reloads
 * and the live look. A refusal of any of them puts the previous files back and reloads again; before, only a key that did
 * not match did.
 */
public final class MailCertificate {

    private static final Logger LOGGER = Logger.getLogger(MailCertificate.class.getName());

    private MailCertificate() {}

    /** The services' folder; the tests give their own. */
    static Path dir = Path.of("/usr/local/etc/ssl/mail");
    /** Where the previous files are kept. */
    static Path previous = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG + "/ssl-previous");
    /** The system's roots: base's bundle first, then the ca_root_nss package's. */
    static List<Path> systemRoots = List.of(Path.of("/etc/ssl/cert.pem"), Path.of("/usr/local/share/certs/ca-root-nss.crt"));
    /** The owner and group of the files; the tests run as root too. */
    static String owner = "root", group = "wheel";

    public static Path fullchain() { return dir.resolve("fullchain.pem"); }
    public static Path key() { return dir.resolve("privkey.pem"); }
    /** Written by earlier versions, read by no service: removed at the next install. */
    static Path oldCa() { return dir.resolve("ca.pem"); }

    /** The most a chain or a key may be. */
    static final int MAX_PEM = 1 << 20;

    /**
     * Null when the chain fits; otherwise what is wrong, in the page's language. {@code names}: every name the
     * certificate must cover; {@code trusted}: it must chain to a root the system trusts (every certificate the panel
     * gets from Let's Encrypt).
     */
    public static String problems(List<String> names, String chainPem, String keyPem, Instant now, boolean trusted) {
        List<X509Certificate> chain;
        try {
            chain = PemTls.certificates(chainPem);
        } catch (Exception e) {
            return I18n.tr("server.acme.check.unreadable");
        }
        X509Certificate leaf = chain.get(0);
        List<String> errors = new ArrayList<>();
        if (now.isAfter(leaf.getNotAfter().toInstant())) errors.add(I18n.tr("server.acme.check.expired"));
        if (now.plus(Duration.ofMinutes(10)).isBefore(leaf.getNotBefore().toInstant())) errors.add(I18n.tr("server.acme.check.notYet"));
        List<String> covered = PemTls.names(leaf);
        for (String n : names)
            if (!PemTls.covers(covered, n))
                errors.add(I18n.tr("server.acme.check.notCovered", Map.of("name", n, "names", String.join(", ", covered))));
        if (!keyMatches(leaf, keyPem)) errors.add(I18n.tr("server.acme.check.otherKey"));
        if (errors.isEmpty() && trusted) {
            String why = untrusted(chain, now);
            if (why != null) errors.add(why);
        }
        return errors.isEmpty() ? null : String.join(" ", errors);
    }

    /** The key signs what the certificate's public key verifies: they are a pair. */
    static boolean keyMatches(X509Certificate leaf, String keyPem) {
        try {
            PrivateKey key = PemTls.privateKey(PemTls.normalize(keyPem));
            String alg = "EC".equals(key.getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
            byte[] probe = "daemoxcp-mail-certificate".getBytes(StandardCharsets.US_ASCII);
            Signature s = Signature.getInstance(alg);
            s.initSign(key);
            s.update(probe);
            byte[] sig = s.sign();
            Signature v = Signature.getInstance(alg);
            v.initVerify(leaf.getPublicKey());
            v.update(probe);
            return v.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Null when the certificate chains, through the chain given, to a root the system trusts, now; otherwise why not.
     * acme's output is a value from outside: a certificate it made up for root's key would be refused by every client.
     */
    static String untrusted(List<X509Certificate> chain, Instant now) {
        try {
            Set<TrustAnchor> anchors = new HashSet<>();
            for (X509Certificate root : roots()) anchors.add(new TrustAnchor(root, null));
            if (anchors.isEmpty()) return I18n.tr("server.acme.check.noRoots");
            // The path stops before a certificate that is itself a trusted root (Let's Encrypt's chains may end with one):
            // the trust store decides on it, as for any anchor, whose dates PKIX does not read.
            List<X509Certificate> certs = new ArrayList<>();
            for (X509Certificate c : chain) {
                boolean isAnchor = false;
                for (TrustAnchor a : anchors) if (a.getTrustedCert().equals(c)) { isAnchor = true; break; }
                if (isAnchor && !certs.isEmpty()) break;
                certs.add(c);
            }
            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);
            params.setDate(Date.from(now));
            CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509").generateCertPath(certs), params);
            return null;
        } catch (java.security.cert.CertPathValidatorException e) {
            // The reason's name (NO_TRUST_ANCHOR, EXPIRED...), not the exception's text, goes to the page (r19).
            LOGGER.warning("[MailCertificate] the chain does not reach a trusted root: " + e.getMessage());
            return I18n.tr("server.acme.check.untrusted", Map.of("why", String.valueOf(e.getReason())));
        } catch (Exception e) {
            return I18n.tr("server.acme.check.untrusted", Map.of("why", e.getClass().getSimpleName()));
        }
    }

    /** The roots of the first bundle that reads. */
    static List<X509Certificate> roots() {
        for (Path p : systemRoots) {
            try {
                if (!Files.isRegularFile(p) || Files.size(p) > 8L * MAX_PEM) continue;
                return PemTls.certificates(Files.readString(p, StandardCharsets.US_ASCII));
            } catch (Exception e) {
                LOGGER.warning("[MailCertificate] the system's roots not read from " + p + ": " + e.getClass().getSimpleName());
            }
        }
        return List.of();
    }

    /** What an install did. {@code problem} null: installed; otherwise why not, and whether the previous files are back. */
    public record Outcome(String problem, boolean putBack, String output) {
        public boolean ok() { return problem == null; }
    }

    /**
     * The chain and its key written for the services, then {@code reload} (the services' checks, reloads and live look:
     * the problems, empty when all went well). Any problem, or a write that fails, puts the previous files back and runs
     * {@code reload} again.
     */
    public static synchronized Outcome install(String chainPem, String keyPem, Function<StringBuilder, List<String>> reload) {
        StringBuilder out = new StringBuilder();
        String oldChain = readOwn(fullchain()), oldKey = readOwn(key());
        // A file there that is not root's own (a link, another owner, a second name): it could not be put back, so
        // nothing is written over it.
        if ((oldChain == null && Files.exists(fullchain(), LinkOption.NOFOLLOW_LINKS))
                || (oldKey == null && Files.exists(key(), LinkOption.NOFOLLOW_LINKS)))
            return new Outcome(I18n.tr("server.acme.install.notOwn"), false, out.toString());
        // Nothing is touched for texts that could not be written, or a folder that is not the services' own.
        if (!pem(chainPem) || !pem(keyPem)) return new Outcome(I18n.tr("server.acme.install.notWritten"), false, out.toString());
        try {
            folder();
            keepPrevious(oldChain, oldKey);
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[MailCertificate] the services' folder or the copy of the previous files: " + e.getMessage());
            return new Outcome(I18n.tr("server.acme.install.notWritten"), false, out.toString());
        }
        try {
            write(key(), keyPem, "rw-------");
            write(fullchain(), chainPem, "rw-r--r--");
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[MailCertificate] the new files not written: " + e.getMessage());
            boolean back = putBack(oldChain, oldKey);
            return new Outcome(I18n.tr("server.acme.install.notWritten"), back, out.toString());
        }
        List<String> problems = reload.apply(out);
        if (problems.isEmpty()) {
            try { Files.deleteIfExists(oldCa()); } catch (IOException ignored) { /* read by nothing */ }
            return new Outcome(null, false, out.toString());
        }
        boolean back = putBack(oldChain, oldKey);
        out.append(back ? "the previous certificate put back\n" : "the previous certificate NOT put back\n");
        if (back) reload.apply(out);
        // Said as it is: with the previous files back the new certificate is not in place anywhere.
        String list = String.join(" ", problems);
        return new Outcome(I18n.tr(back ? "server.acme.notInstalledPutBack" : "server.acme.deployIncomplete", Map.of("list", list)),
                back, out.toString());
    }

    /** The previous files back, as they were; true when they are (or there were none). */
    private static boolean putBack(String oldChain, String oldKey) {
        try {
            if (oldKey != null) write(key(), oldKey, "rw-------");
            if (oldChain != null) write(fullchain(), oldChain, "rw-r--r--");
            return true;
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[MailCertificate] the previous files not put back: " + e.getMessage());
            return false;
        }
    }

    /** A copy of the previous files, kept for the administrator (the key root's alone). */
    private static void keepPrevious(String oldChain, String oldKey) throws IOException {
        if (oldChain == null && oldKey == null) return;
        if (!Files.exists(previous, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(previous);
        if (Files.isSymbolicLink(previous) || !Files.isDirectory(previous, LinkOption.NOFOLLOW_LINKS))
            throw new IOException(previous + " is not a folder");
        Files.setPosixFilePermissions(previous, PosixFilePermissions.fromString("rwx------"));
        if (oldChain != null) atomic(previous.resolve("fullchain.pem"), oldChain, "rw-------");
        if (oldKey != null) atomic(previous.resolve("privkey.pem"), oldKey, "rw-------");
    }

    /** The services' folder: root's, 0755, never a link. */
    private static void folder() throws IOException {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(dir);
        if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) throw new IOException(dir + " is not a folder");
    }

    /** A text that can be one of the services' files: not empty, at most {@link #MAX_PEM}, PEM. */
    private static boolean pem(String text) {
        return text != null && text.length() <= MAX_PEM && text.contains("-----BEGIN");
    }

    /** A file of the services' folder written whole, with root's owner and these modes. */
    private static void write(Path target, String text, String mode) throws IOException {
        if (!pem(text)) throw new IOException("not a PEM text");
        atomic(target, text.endsWith("\n") ? text : text + "\n", mode);
    }

    /** A temporary file in the same folder, its owner and modes set, then renamed over the target (never followed). */
    static void atomic(Path target, String text, String mode) throws IOException {
        Path tmp = Files.createTempFile(target.getParent(), "." + target.getFileName() + ".", ".new");
        try {
            Files.writeString(tmp, text, StandardCharsets.US_ASCII);
            PosixFileAttributeView v = Files.getFileAttributeView(tmp, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            var lookup = tmp.getFileSystem().getUserPrincipalLookupService();
            v.setOwner(lookup.lookupPrincipalByName(owner));
            v.setGroup(lookup.lookupPrincipalByGroupName(group));
            v.setPermissions(PosixFilePermissions.fromString(mode));
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            tmp = null;
        } finally {
            if (tmp != null) Files.deleteIfExists(tmp);
        }
    }

    /** One of the services' files, root's own, read without following a link; null when it is not there or not one. */
    public static String readOwn(Path f) {
        return AcmeKeys.read(f, MAX_PEM);
    }
}
