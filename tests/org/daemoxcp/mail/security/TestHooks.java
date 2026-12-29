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

    /** The webmail's certificate in this folder; the folder. */
    public static Path webmailCertificateIn(Path folder) {
        WebmailCertificate.dir = folder;
        ServiceFolderFile.staging = folder.resolveSibling("staging");
        return folder;
    }
}
