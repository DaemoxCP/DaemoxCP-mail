package org.daemoxcp.mail.security;

import java.nio.file.Path;

/** What the tests of other packages need moved out of the real server's folders. */
public final class TestHooks {

    private TestHooks() {}

    /** The webmail's certificate in this folder; the folder. */
    public static Path webmailCertificateIn(Path folder) {
        WebmailCertificate.dir = folder;
        return folder;
    }
}
