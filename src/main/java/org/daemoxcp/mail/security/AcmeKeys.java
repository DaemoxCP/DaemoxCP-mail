package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Set;

/**
 * The certificate's key and its request, made by root: a new EC P-256 key at every order ({@code openssl req}), kept in
 * a folder only root reads, and a request acme.sh signs ({@code --signcsr}) without ever seeing the key. Before, acme.sh
 * made the key itself in acme's folder and root copied it from there into the services' file: acme had the mail
 * server's key.
 *
 * <p>The key stays in root's folder until the certificate signed for it is installed, then goes: a refused install keeps
 * it, for another try of the same certificate. Root reads it without following a link, and refuses anything that is not
 * a file of root's alone.
 */
public final class AcmeKeys {

    private AcmeKeys() {}

    /** Root's keys: root:wheel 0700. */
    static Path keys = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG + "/acme-keys");
    /** The requests acme.sh signs: root:acme 0750, each file 0640. Under /var/db, which acme can cross. */
    static Path requests = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG + "-acme-requests");
    /** The group of the requests' folder; the tests give their own. */
    static String requestsGroup = AcmeUser.USER;

    /** The most a key or a request file may be. */
    static final int MAX_FILE = 64 << 10;

    public static Path key(String host) { return keys.resolve(lower(host) + ".key"); }
    public static Path request(String host) { return requests.resolve(lower(host) + ".csr"); }

    private static String lower(String host) {
        if (!AcmeSh.name(host)) throw new IllegalArgumentException("not a host name");
        return host.toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * The key and its request for the names (the first is the subject when it fits one, 64 characters; every name is in
     * its subjectAltName): null when both are there, otherwise why not, in English (the log's words).
     */
    public static String newKeyAndRequest(List<String> names) throws IOException {
        if (names == null || names.isEmpty()) return "no names";
        for (String n : names) if (!AcmeSh.name(n)) return "not a host name: " + AcmeOrder.shown(String.valueOf(n));
        String host = names.get(0);
        folders();
        Path work = Files.createTempDirectory(keys, "new.");
        try {
            Path k = work.resolve("key.pem"), r = work.resolve("request.pem");
            StringBuilder san = new StringBuilder("subjectAltName=");
            for (int i = 0; i < names.size(); i++) san.append(i == 0 ? "" : ",").append("DNS:").append(names.get(i).toLowerCase(java.util.Locale.ROOT));
            Shell.Result res = Shell.run(Duration.ofSeconds(60), "/usr/bin/openssl", "req", "-new", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", k.toString(), "-out", r.toString(),
                    "-subj", host.length() <= 64 ? "/CN=" + lower(host) : "/", "-addext", san.toString());
            if (!res.success() || !Files.isRegularFile(k, LinkOption.NOFOLLOW_LINKS) || !Files.isRegularFile(r, LinkOption.NOFOLLOW_LINKS))
                return "openssl did not make the key: " + lastLine(res.outputTrim());
            Files.setPosixFilePermissions(k, PosixFilePermissions.fromString("rw-------"));
            Files.move(k, key(host), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            String req = read(r, MAX_FILE);
            if (req == null || !req.contains("-----BEGIN CERTIFICATE REQUEST-----")) return "openssl did not make the request";
            Path tmp = Files.createTempFile(requests, "." + lower(host) + ".", ".new");
            try {
                Files.writeString(tmp, req, StandardCharsets.US_ASCII);
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-r-----"));
                Files.move(tmp, request(host), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                tmp = null;
            } finally {
                if (tmp != null) Files.deleteIfExists(tmp);
            }
            return null;
        } finally {
            try (var s = Files.list(work)) {
                for (Path p : s.toList()) Files.deleteIfExists(p);
            }
            Files.deleteIfExists(work);
        }
    }

    /** The key of the name's pending order, or null when there is none (or it is not a file of root's alone). */
    public static String readKey(String host) {
        return read(key(host), MAX_FILE);
    }

    /** The order's key and request gone: the certificate is installed, or the order failed before one was signed. */
    public static void forget(String host) {
        try { Files.deleteIfExists(key(host)); } catch (IOException ignored) { /* the next order makes a new one */ }
        try { Files.deleteIfExists(request(host)); } catch (IOException ignored) { /* the next order writes it again */ }
    }

    /**
     * Root's folders, made or put right: the keys' (root:wheel 0700) and the requests' (root:acme 0750). A link or a file
     * in their place is not a folder of root's: IOException, and nothing is made.
     */
    static void folders() throws IOException {
        folder(keys, "rwx------", "wheel");
        folder(requests, "rwxr-x---", requestsGroup);
    }

    private static void folder(Path p, String mode, String group) throws IOException {
        if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(p);
        if (Files.isSymbolicLink(p) || !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) throw new IOException(p + " is not a folder");
        PosixFileAttributeView v = Files.getFileAttributeView(p, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        var lookup = p.getFileSystem().getUserPrincipalLookupService();
        v.setOwner(lookup.lookupPrincipalByName("root"));
        v.setGroup(lookup.lookupPrincipalByGroupName(group));
        v.setPermissions(PosixFilePermissions.fromString(mode));
    }

    /**
     * A file of root's read whole, without following a link: null when it is missing, a link, not a regular file, with
     * another name (a hard link), not root's, or over {@code max} bytes.
     */
    static String read(Path f, int max) {
        try (SeekableByteChannel c = Files.newByteChannel(f, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            PosixFileAttributes a = Files.readAttributes(f, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            Object links = Files.getAttribute(f, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile() || !"root".equals(a.owner().getName()) || !(links instanceof Integer n) || n != 1) return null;
            if (c.size() > max) return null;
            try (InputStream in = Channels.newInputStream(c)) {
                byte[] b = in.readNBytes(max + 1);
                return b.length > max ? null : new String(b, StandardCharsets.US_ASCII);
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String lastLine(String text) {
        if (text == null || text.isBlank()) return "no answer";
        String[] lines = text.trim().split("\n");
        String l = lines[lines.length - 1].trim().replaceAll("[^\\x20-\\x7E]", "?");
        return l.length() > 200 ? l.substring(0, 200) : l;
    }
}
