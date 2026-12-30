package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/** {@link Fail2banRefusal}: fail2ban's words, as fail2ban-client 1.1.1 printed them on 29/12/2026. */
public class Fail2banRefusalTest {

    private static int failed;

    private static void check(String what, boolean ok) {
        if (!ok) failed++;
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
    }

    public static void main(String[] args) throws Exception {
        String at = "2026-12-29 16:08:55,017 fail2ban                [98213]: ERROR   Failed during configuration: ", end = "\nERROR: test configuration failed\n";
        String twice = "While reading from '/usr/local/etc/fail2ban/jail.local' [line 12]: section 'my-own' already exists";
        check("a section written twice: the file and the line", Fail2banRefusal.said(at + twice + end).equals(twice));
        check("a complaint on three lines: in one", Fail2banRefusal.said(at + "File contains no section headers.\nfile: '/usr/local/etc/fail2ban/jail.local', line: 1\n'enabled = true\\n'" + end)
                .equals("File contains no section headers. file: '/usr/local/etc/fail2ban/jail.local', line: 1 'enabled = true\\n'"));
        check("accepted, or nothing printed: nothing", Fail2banRefusal.said("OK: configuration test is successful\n").isEmpty() && Fail2banRefusal.said("").isEmpty() && Fail2banRefusal.said(null).isEmpty());
        check("a very long one is cut", Fail2banRefusal.said(at + "x".repeat(5000) + end).length() == 403);

        Path program = Files.createTempFile("fail2ban-client", "");
        try {
            Files.setPosixFilePermissions(program, PosixFilePermissions.fromString("rwx------"));
            Fail2banRefusal.client = program.toString();
            Files.writeString(program, "#!/bin/sh\n[ \"$1\" = -t ] || exit 9\necho '" + at + "bad' >&2\necho 'ERROR: test configuration failed'\nexit 255\n");
            check("asked with -t: its complaint", Fail2banRefusal.now().equals("bad"));
            Files.writeString(program, "#!/bin/sh\necho 'OK: configuration test is successful'\n");
            check("  accepted: nothing", Fail2banRefusal.now().isEmpty());
        } finally {
            Files.delete(program);
        }
        Fail2banRefusal.client = "/nonexistent/fail2ban-client";
        check("no fail2ban-client: nothing", Fail2banRefusal.now().isEmpty());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
