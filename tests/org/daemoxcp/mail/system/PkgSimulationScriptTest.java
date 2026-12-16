package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/**
 * Runs tests/pkg-simulation-test.sh: the update plan simulated on a COPY of pkg's database, against a fake pkg
 * (PackagePlanTest's "simulation", "family-new-catalog" and "family-real-conflict"). Until 16/12/2026 nothing ran it:
 * the suite runs classes, and the script had to be started by hand, so the simulation's own path (the copy, the
 * unlock in it, the packages given to pkg) was tested only when someone remembered.
 *
 * <p>It gives the script this Java and this class path, and passes on its result: the three parts must each end
 * with ALL OK, and no check may say NO. On the VM, from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PkgSimulationScriptTest
 */
public class PkgSimulationScriptTest {

    public static void main(String[] a) throws Exception {
        Path script = Path.of("tests/pkg-simulation-test.sh");
        if (!Files.isRegularFile(script)) {
            System.out.println("NOT RUN HERE: tests/pkg-simulation-test.sh is not in this folder");
            System.exit(2);
        }
        // The output to a file of its own, read at the end: a pipe read to its end would wait for a script that
        // hangs, past any timeout.
        Path log = Files.createTempFile("pkg-simulation-", ".log");
        String text;
        boolean ended;
        Process p;
        try {
            ProcessBuilder pb = new ProcessBuilder("sh", script.toString()).redirectErrorStream(true)
                    .redirectOutput(log.toFile())
                    .redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
            pb.environment().put("JAVA", ProcessHandle.current().info().command().orElse("java"));
            pb.environment().put("CP", System.getProperty("java.class.path"));
            p = pb.start();
            ended = p.waitFor(600, TimeUnit.SECONDS);
            if (!ended) {
                p.descendants().forEach(ProcessHandle::destroyForcibly);
                p.destroyForcibly();
            }
            text = Files.readString(log, StandardCharsets.UTF_8);
        } finally {
            Files.deleteIfExists(log);
        }
        System.out.print(text);
        long allOk = text.lines().filter(l -> l.equals("ALL OK")).count();
        boolean ok = ended && p.exitValue() == 0 && allOk == 3 && text.lines().noneMatch(l -> l.startsWith("  NO "));
        System.out.println(ok ? "\nALL OK" : "\nFAILED: exit " + (ended ? p.exitValue() : "none (timed out)")
                + ", " + allOk + " of 3 parts ALL OK");
        System.exit(ok ? 0 : 1);
    }
}
