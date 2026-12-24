package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The webmail's own certificate, in the folder the panel keeps for it: nginx reads the files from there. Written by the
 * Webmail page and by menu option 3, which until 23/12/2026 only remembered where the files of whoever installs were, and
 * they had to stay there.
 */
public final class WebmailCertificate {

    /** Replaced in the tests. */
    static Path dir = Path.of("/usr/local/etc/ssl/roundcube");

    private WebmailCertificate() {}

    public static Path folder() { return dir; }
    public static Path fullchain() { return dir.resolve("fullchain.pem"); }
    public static Path key() { return dir.resolve("privkey.pem"); }
    /** The CA chain by itself, for reference: it is in the full chain too. */
    public static Path chain() { return dir.resolve("chain.pem"); }

    /**
     * Each file put whole, with its owner and mode from the first byte (install -S). The key was written with the panel's
     * umask and closed to 600 afterwards: readable by everyone in between, and half written while nginx could read it.
     */
    public static void save(String certificate, String key, String chain) throws IOException {
        Files.createDirectories(dir);
        String full = certificate;
        if (!chain.isEmpty()) {
            full = certificate + "\n" + chain;   // the certificate first, then the intermediate authorities
            ServiceFolderFile.put(chain(), chain, "root", "wheel", "644", null);
        }
        ServiceFolderFile.put(fullchain(), full, "root", "wheel", "644", null);
        ServiceFolderFile.put(key(), key, "root", "wheel", "600", null);
    }
}
