package org.daemoxcp.mail.security;

import java.nio.file.Path;

/** What the tests of other packages need moved out of the real server's folders. */
public final class TestHooks {

    private TestHooks() {}

    /** The panel's secrets in this folder, and none of the ones already read. */
    public static void secretsIn(Path folder) {
        PanelSecrets.dir = folder;
        PanelSecrets.reset();
    }

    /** pf.conf in this folder, where there is none: whatever closes the server's ports finds pf not in use and leaves it. */
    public static void pfConfIn(Path folder) {
        PfConfFile.conf = folder.resolve("pf.conf");
    }

    /** An installation gone through by a test does not set up the server's own fail2ban. */
    public static void noFail2ban() {
        Fail2banAutoSetup.notHere = true;
    }

    /** The webmail's certificate in this folder; the folder. */
    public static Path webmailCertificateIn(Path folder) {
        WebmailCertificate.dir = folder;
        ServiceFolderFile.staging = folder.resolveSibling("staging");
        return folder;
    }
}
