package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The webmail's own certificate, in the folder the panel keeps for it: nginx reads the files from there. Written by the
 * Webmail page and by the terminal menu, which until 23/12/2026 only remembered where the files of whoever installs were, and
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

    /** What the webmail starts with: the panel's certificate, one made here, or neither. */
    public enum First { PANELS, MADE, NONE }

    /** No certificate was given: no paths, or those of one made here before (in this folder, see {@link #madeHere}). */
    public static boolean none(String certificate, String key) {
        if (certificate == null || certificate.isBlank() || key == null || key.isBlank()) return true;
        try {
            return certificate.strip().equals(fullchain().toString()) && madeHere(Files.readString(fullchain()));
        } catch (IOException e) {
            return true;
        }
    }

    /**
     * Made by {@link PanelCertificate}: self-signed, and for the machine itself too (localhost), which nobody asks for. Until
     * 28/12/2026 every self-signed one was taken for that, and the installation replaced the one it had been given.
     */
    static boolean madeHere(String pem) {
        if (PemTls.issuer(pem) != PemTls.Issuer.ITSELF) return false;
        try {
            java.util.Collection<java.util.List<?>> names = PemTls.certificates(pem).get(0).getSubjectAlternativeNames();
            return names != null && names.stream().anyMatch(n -> "localhost".equals(n.get(1)));
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * The certificate of a webmail that was given none, put in its folder: the panel's if it covers the webmail's name
     * too and its key is its own, otherwise a self-signed one for that name ({@link PanelCertificate}). Until 26/12/2026
     * it was the panel's whatever names it had, or the mail server's.
     */
    public static First first(String name, String panels, String panelsKey, String panelsChain) throws IOException {
        if (covers(name, panels, panelsKey)) {
            save(panels.strip() + "\n", panelsKey.strip() + "\n", panelsChain == null || panelsChain.isBlank() ? "" : panelsChain.strip() + "\n");
            return First.PANELS;
        }
        PanelCertificate.Pair own = PanelCertificate.generate(name);
        if (own == null) return First.NONE;
        save(own.certificate(), own.key(), "");
        return First.MADE;
    }

    /** The panel's certificate is good for the webmail too: it covers its name, is valid now, and the key is its own. Pure. */
    public static boolean covers(String name, String certificate, String key) {
        return certificate != null && !certificate.isBlank() && key != null && !key.isBlank()
                && PemTls.issuer(certificate) != PemTls.Issuer.ITSELF
                && PemTls.check("webmail", name, certificate, key, java.time.Instant.now()).errors().isEmpty();
    }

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
