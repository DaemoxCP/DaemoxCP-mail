package org.daemoxcp.mail;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * The rehearsal's drivers for this panel (tools/rehearsal/src/org/daemoxcp) still compile against the panel's jar.
 *
 * They are compiled only on the day of a rehearsal, against the jar of that day, so nothing else sees them:
 * CLASS-SPLIT.md stage 1 moved UpdateManager.panelRcScript to PanelBootStart, stage 4a moved Main.createFirstAdmin to
 * ConsoleCommands, and RehearsalCurrentSetup kept calling them where they had been, until stage 4a found it by hand.
 * The drivers of the old panel (src/org/mail_panel) are compiled against the old jar and are not read here.
 *
 * From the project root, after mvn package:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.RehearsalSourcesTest
 */
public class RehearsalSourcesTest {

    static int failed = 0;

    public static void main(String[] args) throws Exception {
        Path jar = Path.of("target/daemoxcp-mail.jar");
        if (!Files.isRegularFile(jar)) {
            System.out.println("no target/daemoxcp-mail.jar: run it from the project root after mvn package");
            System.exit(2);
        }
        List<Path> sources = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("tools/rehearsal/src/org/daemoxcp"))) {
            s.filter(p -> p.toString().endsWith(".java")).sorted(Comparator.naturalOrder()).forEach(sources::add);
        }

        System.out.println("== 0. The check finds a driver that calls what is no longer there");
        Path wrongDir = Files.createTempDirectory("rehearsal-wrong");
        Path wrong = wrongDir.resolve("Wrong.java");
        Files.writeString(wrong, "class Wrong { Object x() { return "
                + "org.daemoxcp.mail.system.UpdateManager.panelRcScript(true); } }\n");
        String wrongOut = compile(List.of(wrong), jar);
        check("a call to UpdateManager.panelRcScript, gone since stage 1, does not compile", wrongOut != null);

        System.out.println("\n== 1. The drivers of this panel");
        check("drivers found: " + sources.size(), !sources.isEmpty());
        String out = compile(sources, jar);
        check("they compile against the panel's jar" + (out == null ? "" : ":\n" + out), out == null);

        deleteTree(wrongDir);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** Null if the sources compile against the jar, otherwise what the compiler said. */
    static String compile(List<Path> sources, Path jar) throws Exception {
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        Path classes = Files.createTempDirectory("rehearsal-classes");
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        List<String> a = new ArrayList<>(List.of("-nowarn", "-encoding", "UTF-8", "-cp", jar.toString(),
                "-d", classes.toString()));
        for (Path p : sources) a.add(p.toString());
        int code = javac.run(null, null, err, a.toArray(new String[0]));
        deleteTree(classes);
        return code == 0 ? null : err.toString(StandardCharsets.UTF_8).strip();
    }

    static void deleteTree(Path dir) throws Exception {
        try (Stream<Path> s = Files.walk(dir)) {
            for (Path p : s.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }

    static void check(String name, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + name);
        if (!ok) failed++;
    }
}
