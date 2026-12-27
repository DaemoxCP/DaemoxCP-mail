package org.daemoxcp.mail.util;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

/**
 * A switch of rc.conf read as FreeBSD reads it (RcValue): "true", "on" and "1" are on too. Until 27/12/2026 some pages took
 * only "YES", and said that a service would not start at boot while it does. In the sources: nobody compares with "YES" alone.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.RcValueTest     (from the project's folder)
 */
public class RcValueTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        check("on: yes, true, on, 1, in any letters, with sysrc's new line", Stream.of("YES", "yes", "Yes\n", "true", "TRUE", "on", "On", "1", " 1 ").allMatch(RcValue::on));
        check("off: everything else", Stream.of("NO", "no", "false", "off", "0", "", " ", "2", "yes no", "yess", "sysrc: unknown variable 'x'").noneMatch(RcValue::on) && !RcValue.on(null));
        Path rcSubr = Path.of("/etc/rc.subr");
        if (Files.isRegularFile(rcSubr)) {
            String system = Files.readString(rcSubr);
            for (String v : List.of("YES", "true", "On", "1", "NO", "false", "0", "yess")) {
                Shell.Result r = Shell.run(java.time.Duration.ofSeconds(20), "/bin/sh", "-c", ". /etc/rc.subr; x=\"$1\"; checkyesno x 2>/dev/null", "sh", v);
                check("  as this server's rc.subr: " + v, r.success() == RcValue.on(v));
            }
            check("  (its checkyesno is there)", system.contains("checkyesno()"));
        }
        Path src = Path.of("src/main/java");
        if (Files.isDirectory(src)) try (Stream<Path> s = Files.walk(src)) {
            List<String> alone = s.filter(f -> f.toString().endsWith(".java")).filter(f -> {
                try {
                    String t = Files.readString(f).replaceAll("\\s+", " ");
                    return t.contains("_enable\").output().trim().equalsIgnoreCase") || t.contains("\"YES\".equalsIgnoreCase(enabled") || t.contains("_enable 2>/dev/null)\" = \"YES\"");
                } catch (Exception e) { throw new RuntimeException(e); }
            }).map(f -> f.getFileName().toString()).toList();
            check("no source takes only YES: " + alone, alone.isEmpty());
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
