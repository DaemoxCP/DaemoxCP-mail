package org.daemoxcp.mail.util;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/** FileText: every file comes back byte for byte, UTF-8 or not, and what is not changed in it stays as it was. */
public class FileTextTest {

    private static int failed;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static boolean same(byte[] b) { return Arrays.equals(FileText.bytes(FileText.of(b)), b); }

    public static void main(String[] args) throws Exception {
        String plain = "# caff\u00e8 \u20ac \ud83d\ude00\nkey = value\n";
        byte[] utf = plain.getBytes(StandardCharsets.UTF_8), latin = "# caff\u00e8 perch\u00e9\nkey = value\n".getBytes(StandardCharsets.ISO_8859_1);
        check("UTF-8: the text it is, a character of four bytes too", FileText.of(utf).equals(plain) && same(utf) && FileText.shown(plain).equals(plain));
        String t = FileText.of(latin);
        check("one byte a letter: read, and written back the same", t.contains("key = value") && same(latin));
        check("  a line changed: every other byte stays", Arrays.equals(FileText.bytes(t.replace("value", "other")),
                new String(latin, StandardCharsets.ISO_8859_1).replace("value", "other").getBytes(StandardCharsets.ISO_8859_1)));
        check("  for a page: its letters", FileText.shown(t).equals("# caff\u00e8 perch\u00e9\nkey = value\n"));
        byte[] both = new byte[utf.length + latin.length];
        System.arraycopy(utf, 0, both, 0, utf.length);
        System.arraycopy(latin, 0, both, utf.length, latin.length);
        check("both in one file", same(both) && FileText.of(both).startsWith(plain));
        java.util.Random r = new java.util.Random(29122026);
        int wrong = 0;
        for (int i = 0; i < 20_000; i++) {
            byte[] b = new byte[r.nextInt(24)];
            r.nextBytes(b);
            if (!same(b)) { wrong++; if (wrong == 1) System.out.println("  first: " + Arrays.toString(b)); }
        }
        check("20,000 files of any bytes: the same (" + wrong + " not)", wrong == 0);
        check("empty, and cut in the middle of a letter", same(new byte[0]) && same(new byte[]{'a', (byte) 0xE2, (byte) 0x82}) && same(new byte[]{(byte) 0xF0}));
        Path dir = Files.createTempDirectory("filetext-"), file = dir.resolve("a.conf");
        try {
            Files.write(file, latin);
            List<String> lines = FileText.lines(file);
            lines.add("more");
            check("from a file: its text and its lines", FileText.read(file).equals(t) && lines.size() == 3 && lines.get(1).equals("key = value"));
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(dir);
        }
        // Read with FileText and written with Files.writeString: refused, or the letters gone (pf.conf's copy, 29/12/2026).
        java.util.regex.Pattern plainly = java.util.regex.Pattern.compile("Files\\.writeString\\([^;,]*(\\([^()]*\\))?[^;,]*, *(\\w+|\\w+\\.matcher\\([^;]*),");
        List<String> plainWriters = new java.util.ArrayList<>();
        int readers = 0;
        try (var walk = Files.walk(Path.of("src/main/java"))) {
            for (Path f : walk.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String s = Files.readString(f);
                if (!s.matches("(?s).*FileText\\.(read|lines|of)\\(.*")) continue;
                readers++;
                for (java.util.regex.Matcher m = plainly.matcher(s); m.find(); ) if (!m.group(2).matches("DEFAULT_ALIASES|eicar")) plainWriters.add(f.getFileName() + ": " + m.group());
            }
        }
        check("a class that reads somebody's file (" + readers + ") writes a text with FileText.bytes " + plainWriters, readers > 20 && plainWriters.isEmpty());
        check("  the look itself", plainly.matcher("Files.writeString(b, current, StandardCharsets.UTF_8);").find()
                && !plainly.matcher("Files.writeString(b, \"on\\n\", StandardCharsets.UTF_8);").find());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
