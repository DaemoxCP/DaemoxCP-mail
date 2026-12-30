package org.daemoxcp.mail.system;

import org.daemoxcp.mail.system.HandEdits.Place;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * What an administrator writes by hand stays, and the page shows it (HandEdits, 29/12/2026). In a folder of its own:
 *  1. nobody touched it: the panel writes its own, also when it is a new version that wants something else;
 *  2. somebody changed it, or took it away: it stays, at every start, and the list has both texts;
 *  3. the first look after an update from a version that already wrote the same; from one that did not;
 *  4. a change in a file of somebody's: only the panel's lines count;
 *  5. "use the panel's" with its copy, and the way back when it does not succeed; "leave mine";
 *  6. a choice of a page follows the file; a package's update is nobody's hand; the notes cannot be read;
 *  7. a folder that is a link, letters that are not in UTF-8, the copies put aside;
 *  8. the end of an installation, the panel's own great works; the secrets hidden on the page.
 *   java -cp "tests:target/…jar" org.daemoxcp.mail.system.HandEditsTest
 */
public class HandEditsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path dir;
    static String wanted;
    static int repairs;

    static Path file(String name) { return dir.resolve(name); }

    static void write(Path f, String text) {
        repairs++;
        try {
            if (text == null) Files.deleteIfExists(f); else Files.writeString(f, text);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static Place whole(String name) { return Place.whole(name, file(name), () -> wanted, () -> write(file(name), wanted)); }

    static String is(String name) throws IOException { return HandEdits.text(file(name)); }

    static List<Path> copies() throws IOException {
        if (!Files.isDirectory(file("by-hand"))) return List.of();
        try (var in = Files.list(file("by-hand"))) { return in.sorted().toList(); }
    }

    static boolean listed(Place p, String yours, String panels) {
        List<HandEdits.Edit> l = HandEdits.list(List.of(p));
        return l.size() == 1 && java.util.Objects.equals(l.get(0).yours(), yours) && java.util.Objects.equals(l.get(0).panels(), panels) && !l.get(0).kept();
    }

    /** A class with a text made around a value, for the jar of before. */
    static class Written {
        static String text(int n) { return "four\n# kept for the test: " + n + ", and so on\n"; }
    }

    static void jar(Path at, String version) throws IOException {
        Files.createDirectories(at.getParent());
        try (var z = new ZipOutputStream(Files.newOutputStream(at))) {
            z.putNextEntry(new ZipEntry("build-info.properties"));
            z.write(("version=" + version + "\nbuild=7\n").getBytes());
            z.closeEntry();
            z.putNextEntry(new ZipEntry("org/daemoxcp/Written.class"));
            try (var in = HandEditsTest.class.getResourceAsStream("HandEditsTest$Written.class")) { in.transferTo(z); }
            z.closeEntry();
        }
    }

    public static void main(String[] a) throws Exception {
        dir = Files.createTempDirectory("by-hand-test").toRealPath();
        HandEdits.in(dir);
        HandEdits.previous = () -> null;

        System.out.println("== 1. Nobody touched it");
        wanted = "one\n";
        check("not there: written, and nothing to put aside", HandEdits.tend(whole("a")) && is("a").equals("one\n") && copies().isEmpty());
        check("  as wanted: nothing written", !HandEdits.tend(whole("a")));
        wanted = "two\n";
        check("a new version of the panel wants something else: written", HandEdits.tend(whole("a")) && is("a").equals("two\n"));
        check("  the notes are root's alone", PosixFilePermissions.toString(Files.getPosixFilePermissions(file("by-hand.json"))).equals("rw-------"));
        Files.writeString(file("b"), "of the package\n");
        check("a file nothing is known of: written, with a copy of what was there", HandEdits.tend(whole("b")) && is("b").equals("two\n") && copies().size() == 1
                && Files.readString(copies().get(0).resolve("b")).equals("of the package\n"));
        check("  the copy is root's alone", PosixFilePermissions.toString(Files.getPosixFilePermissions(copies().get(0))).equals("rwx------")
                && PosixFilePermissions.toString(Files.getPosixFilePermissions(copies().get(0).resolve("b"))).equals("rw-------"));

        System.out.println("\n== 2. Somebody changed it");
        Files.writeString(file("a"), "two\nand mine\n");
        repairs = 0;
        check("it stays", !HandEdits.tend(whole("a")) && is("a").equals("two\nand mine\n") && repairs == 0);
        check("  and is said to be somebody's", HandEdits.theirs(whole("a")));
        wanted = "three\n";
        check("  with a new version of the panel too", !HandEdits.tend(whole("a")) && !HandEdits.tend(whole("a")) && is("a").equals("two\nand mine\n") && repairs == 0);
        check("  the page has both texts", listed(whole("a"), "two\nand mine\n", "three\n"));
        HandEdits.settle(List.of(whole("a")));
        check("  what the panel notes of its own works does not take it over", !HandEdits.tend(whole("a")) && repairs == 0);
        Files.delete(file("b"));
        check("a file taken away stays away, and the page says so", !HandEdits.tend(whole("b")) && !Files.exists(file("b")) && listed(whole("b"), null, "three\n"));
        wanted = "two\nand mine\n";
        check("what somebody wrote is what the panel wants now: it is the panel's again", !HandEdits.tend(whole("a")) && !HandEdits.theirs(whole("a")));
        wanted = "four\n";
        check("  and goes on with it", HandEdits.tend(whole("a")) && is("a").equals("four\n"));

        System.out.println("\n== 3. The first look after an update");
        HandEdits.previous = () -> "1.0.9";
        Files.writeString(file("c"), "# of 1.0.9\nmine\n");
        wanted = "# of today\nfour\n";
        check("the version of before wrote the same at every start: changed since, it stays", !HandEdits.tend(whole("c").since("1.0.9")) && is("c").equals("# of 1.0.9\nmine\n"));
        HandEdits.previous = () -> null;
        check("  and at the starts after it", !HandEdits.tend(whole("c").since("1.0.9")) && listed(whole("c").since("1.0.9"), "# of 1.0.9\nmine\n", wanted));
        HandEdits.previous = () -> "1.0.9";
        Files.writeString(file("d"), "# of 1.0.9\nfour\n");
        check("only its comments differ: the panel's own, brought up to date", HandEdits.tend(whole("d").since("1.0.9")) && is("d").equals(wanted));
        HandEdits.wrote = () -> { throw new IOException("not read"); };
        Files.writeString(file("d4"), "# another\nfour\n");
        check("  that version's program is there and cannot be read: left as it is", !HandEdits.tend(whole("d4").since("1.0.9")) && is("d4").equals("# another\nfour\n"));
        HandEdits.wrote = () -> java.util.Set.of("# of 1.0.9", ": the addresses that are refused, one for each line", "four", "made");
        Files.writeString(file("d2"), "# of 1.0.9\n# Made by the panel: the addresses that are refused, one for each line.\nfour\n");
        check("  with that version's program at hand, also of lines it made of pieces", HandEdits.tend(whole("d2").since("1.0.9")) && is("d2").equals(wanted));
        String noted = "# of 1.0.9\nfour\n# four, because the old router made five\n";
        Files.writeString(file("d3"), noted);
        check("  a comment of somebody's own: it stays, and the page shows it", !HandEdits.tend(whole("d3").since("1.0.9")) && is("d3").equals(noted) && listed(whole("d3").since("1.0.9"), noted, wanted));
        HandEdits.wrote = () -> null;
        Files.writeString(file("e"), "of before\n");
        int before = copies().size();
        check("the version of before did not write it: today's news, with a copy", HandEdits.tend(whole("e").since("1.1.0")) && is("e").equals(wanted) && copies().size() == before + 1);
        HandEdits.previous = () -> { throw new IOException("not read"); };
        Files.writeString(file("f"), "x\n");
        check("the version of before cannot be read: left as it is", !HandEdits.tend(whole("f").since("1.0.9")) && is("f").equals("x\n"));
        HandEdits.previous = () -> null;
        check("versions compared as numbers", HandEdits.reaches("1.0.10", "1.0.9") && HandEdits.reaches("1.0.9", "1.0.9") && HandEdits.reaches("1.1", "1.0.9")
                && !HandEdits.reaches("1.0.8", "1.0.9") && !HandEdits.reaches(null, "1.0.9") && !HandEdits.reaches("1.0.9", null));
        jar(file("up/panel-20260101-000000/previous.jar"), "1.0.8");
        jar(file("up/panel-20261228-101011/previous.jar"), "1.0.9");
        Files.createDirectories(file("up/panel-20261229-000000"));
        check("the version of before is in the last jar the updates put aside", "1.0.9".equals(HandEdits.before(file("up"), "panel-"))
                && HandEdits.before(file("up"), "other-") == null && HandEdits.before(file("nowhere"), "panel-") == null);
        java.util.Set<String> texts = HandEdits.texts(file("up"), "panel-");
        check("  and the texts of its classes, cut where a value goes: " + texts.size(), texts.contains("# kept for the test:") && texts.contains(", and so on")
                && texts.stream().noneMatch(t -> t.contains("\n") || t.isBlank()) && HandEdits.texts(file("nowhere"), "panel-") == null);

        System.out.println("\n== 3b. Back to a panel that kept no notes, and here again");
        HandEdits.in(file("again"));
        Path noteFile = file("again/by-hand.json"), drawing = file("again/drawn/site"), rules = file("again/pf.conf.written");
        HandEdits.updatesIn(file("up"), "panel-");
        Files.writeString(file("r"), "of before\n");
        HandEdits.tend(whole("r").since("1.0.8"));
        HandEdits.again(whole("r"));
        HandEdits.settle(List.of(whole("r")));
        Files.createDirectories(drawing.getParent());
        Files.writeString(drawing, "a site\n");
        Files.writeString(rules, "a fingerprint\n");
        String noted3 = Files.readString(noteFile);
        check("the notes say after which update they were begun", noted3.contains("panel-20261228-101011"));
        HandEdits.updatesIn(file("up"), "panel-");
        check("  the same one: they stay", Files.readString(noteFile).equals(noted3) && Files.exists(drawing) && Files.exists(rules));
        jar(file("up/panel-20261230-000000/previous.jar"), "1.1.0");
        HandEdits.updatesIn(file("up"), "panel-");
        check("  after a panel that keeps them too: they stay", Files.readString(noteFile).equals(noted3) && Files.exists(drawing) && Files.exists(rules));
        jar(file("up/panel-20261231-000000/previous.jar"), "1.0.9");
        write(file("r"), "# four of 1.0.9\n" + wanted);
        check("  the older panel's text would be taken for a hand's", HandEdits.theirs(whole("r")));
        HandEdits.updatesIn(file("up"), "panel-");
        check("after one that kept none ran again: the notes are begun anew", Files.readString(noteFile).contains("panel-20261231-000000")
                && !Files.readString(noteFile).contains("left") && !Files.exists(drawing) && !Files.exists(rules));
        HandEdits.wrote = () -> java.util.Set.of("# four of 1.0.9");
        check("  and what it wrote is the panel's news", HandEdits.tend(whole("r").since("1.0.9")) && is("r").equals(wanted));
        HandEdits.previous = () -> null;
        HandEdits.wrote = () -> null;
        file("up/panel-20261231-000000/previous.jar").toFile().delete();
        file("up/panel-20261230-000000/previous.jar").toFile().delete();
        HandEdits.updatesIn(file("nowhere"), "panel-");
        HandEdits.previous = () -> null;
        HandEdits.wrote = () -> null;
        HandEdits.in(dir);

        System.out.println("\n== 4. A change in a file of somebody's");
        Files.writeString(file("g"), "theirs 1\ntokens on\ntheirs 2\n");
        Place g = Place.change("g", file("g"), t -> t == null ? null : t.contains("tokens off") ? t : t.replaceAll("tokens .*\n", "") + "tokens off\n",
                () -> { try { write(file("g"), is("g").replaceAll("tokens .*\n", "") + "tokens off\n"); } catch (IOException e) { throw new IllegalStateException(e); } });
        check("written, the rest as it was", HandEdits.tend(g) && is("g").equals("theirs 1\ntheirs 2\ntokens off\n"));
        Files.writeString(file("g"), "theirs 1\nmore of theirs\ntheirs 2\ntokens off\n");
        check("other lines of theirs are nothing of the panel's", !HandEdits.tend(g) && HandEdits.list(List.of(g)).isEmpty() && !HandEdits.theirs(g));
        Files.writeString(file("g"), "theirs 1\nmore of theirs\ntheirs 2\ntokens build\n");
        check("the panel's line changed: it stays, and the page has that line alone", !HandEdits.tend(g) && is("g").contains("tokens build") && listed(g, "tokens build", "tokens off"));
        Files.writeString(file("g"), "theirs 1\nmore of theirs\ntheirs 2\n");
        check("the panel's line taken away: it stays away", !HandEdits.tend(g) && !is("g").contains("tokens") && HandEdits.theirs(g));

        System.out.println("\n== 5. The two buttons");
        wanted = "five\n";
        Files.writeString(file("a"), "mine\n");
        Files.setPosixFilePermissions(file("a"), PosixFilePermissions.fromString("rw-r-----"));
        Place h = whole("a");
        HandEdits.keep(h);
        check("\"leave mine\": no longer brought forward, and still there", HandEdits.list(List.of(h)).get(0).kept() && is("a").equals("mine\n"));
        Files.writeString(file("a"), "mine again\n");
        check("  until it changes", !HandEdits.list(List.of(h)).get(0).kept());
        String copy = HandEdits.use(h);
        check("\"use the panel's\": written, and what was there in the copy it names", is("a").equals("five\n") && Files.readString(Path.of(copy, "a")).equals("mine again\n"));
        check("  nothing left of the work", !Files.exists(file(".a.by-hand")) && HandEdits.list(List.of(h)).isEmpty() && !HandEdits.theirs(h));
        Files.writeString(file("a"), "mine\n");
        Files.setPosixFilePermissions(file("a"), PosixFilePermissions.fromString("rw-r-----"));
        boolean said = false;
        try {
            HandEdits.use(Place.whole("a", file("a"), () -> wanted, () -> write(file("a"), "half")));
        } catch (IOException e) {
            said = e.getMessage().contains("a is still not as the panel writes it");
        }
        check("the panel's could not be written: the file is back as it was, its rights too", said && is("a").equals("mine\n")
                && PosixFilePermissions.toString(Files.getPosixFilePermissions(file("a"))).equals("rw-r-----") && HandEdits.theirs(h));
        boolean[] seen = new boolean[1];
        HandEdits.use(Place.whole("a", file("a"), () -> wanted, () -> { seen[0] = HandEdits.theirs(h); write(file("a"), wanted); }));
        check("while the button works the place is nobody's by hand", !seen[0]);

        System.out.println("\n== 6. Pages, packages, notes");
        String[] choice = {"off"};
        wanted = null;
        Place i = Place.part("i", file("i"), () -> is("i"), () -> choice[0], () -> write(file("i"), choice[0]))
                .follow(() -> { try { choice[0] = is("i"); } catch (IOException e) { throw new IllegalStateException(e); } });
        HandEdits.tend(i);
        Files.writeString(file("i"), "on");
        repairs = 0;
        HandEdits.tend(i);
        check("a choice of a page: the page follows the file", choice[0].equals("on") && is("i").equals("on") && HandEdits.list(List.of(i)).isEmpty());
        choice[0] = "off";
        check("  and the page's choice is written as always", HandEdits.tend(i) && is("i").equals("off"));
        Files.writeString(file("i"), "on");
        HandEdits.follow(i);
        check("  before a page shows it", choice[0].equals("on"));
        String[] version = {"1"};
        wanted = "ours\n";
        Place j = whole("j").version(() -> version[0]);
        HandEdits.tend(j);
        Files.writeString(file("j"), "of the package\n");
        check("changed with the same package: by hand", HandEdits.theirs(j));
        version[0] = "2";
        check("  with another version of it: the package's own, written again", !HandEdits.theirs(j) && HandEdits.tend(j) && is("j").equals("ours\n"));
        String[] own = {"ours\n"};
        Place n = whole("n:one.example.net").mine(t -> t.equals(own[0]));
        Files.writeString(file("n:one.example.net"), "older, of the panel\n");
        own[0] = "older, of the panel\n";
        check("where the panel already knows its own writing: brought up to date", HandEdits.tend(n) && is("n:one.example.net").equals("ours\n"));
        Files.writeString(file("n:one.example.net"), "not of the panel\n");
        check("  and somebody's left, whatever the notes say", !HandEdits.tend(n) && HandEdits.theirs(n) && is("n:one.example.net").equals("not of the panel\n"));
        repairs = 0;
        Files.writeString(file("k"), "x\n");
        check("only shown: never written by itself", !HandEdits.tend(whole("k").shownOnly()) && repairs == 0 && listed(whole("k").shownOnly(), "x\n", "ours\n"));
        check("not wanted on this server: nothing done, nothing shown", !HandEdits.tend(Place.whole("l", file("k"), () -> null, () -> { }))
                && HandEdits.list(List.of(Place.whole("l", file("k"), () -> null, () -> { }))).isEmpty());
        repairs = 0;
        check("a place that cannot be read is left as it is", !HandEdits.tend(Place.part("m", file("m"), () -> { throw new IOException("no"); }, () -> "x", () -> repairs++))
                && repairs == 0);
        String notes = Files.readString(file("by-hand.json"));
        Files.writeString(file("by-hand.json"), "{ half");
        Files.writeString(file("j"), "mine\n");
        check("the notes cannot be read: nothing written over", !HandEdits.tend(j) && is("j").equals("mine\n") && HandEdits.theirs(j));
        Files.writeString(file("by-hand.json"), notes);

        wanted = "ours\n";
        Files.writeString(file("theirs"), "ours\nmine\n");
        Files.createSymbolicLink(file("link"), file("theirs"));
        Place link = Place.part("link", file("link"), () -> is("link"), () -> wanted, () -> write(file("link"), wanted));
        check("a link of somebody's: nothing written where it leads", !HandEdits.tend(link) && HandEdits.theirs(link) && Files.isSymbolicLink(file("link")) && is("theirs").equals("ours\nmine\n"));
        check("  the page is told where it leads", HandEdits.shown(List.of(link)).getJSONObject(0).getString("link").equals(file("theirs").toRealPath().toString()));
        Place refused = Place.part("link", file("link"), () -> is("link"), () -> wanted, () -> write(file("link"), "half\n"));
        String why = "";
        try { HandEdits.use(refused); } catch (IOException e) { why = e.getMessage(); }
        check("  the panel's asked for, and not taken: the link again", !why.isEmpty() && Files.isSymbolicLink(file("link")) && is("theirs").equals("ours\nmine\n"));
        HandEdits.use(link);
        check("  no link any more", HandEdits.shown(List.of(Place.part("link", file("link"), () -> "another\n", () -> wanted, () -> { }))).getJSONObject(0).isNull("link"));
        check("  asked for: a file of its own, theirs as it was", !Files.isSymbolicLink(file("link")) && is("link").equals("ours\n") && is("theirs").equals("ours\nmine\n")
                && !Files.exists(file(".link.by-hand"), java.nio.file.LinkOption.NOFOLLOW_LINKS) && !Files.exists(file(".link.copy")));

        // A line of the panel's in a file of somebody's that a link leads to (rc.conf in git), which says nothing of it yet
        Files.writeString(file("theirs-rc"), "host=mine\n");
        Files.createSymbolicLink(file("rc"), file("theirs-rc"));
        HandEdits.Text says = () -> is("rc").lines().filter(l -> l.startsWith("flags=")).findFirst().orElse("");
        Place line = Place.part("line", file("rc"), says, () -> "flags=-ss", () -> write(file("theirs-rc"), "host=mine\nflags=-ss\n"));
        int kept = copies().size();
        check("a linked file that says nothing of it: nobody's by hand, written where it leads, no copy of nothing", !HandEdits.theirs(line) && HandEdits.tend(line)
                && is("theirs-rc").equals("host=mine\nflags=-ss\n") && Files.isSymbolicLink(file("rc")) && copies().size() == kept);
        Files.writeString(file("theirs-rc"), "host=mine\n");
        check("  taken away there afterwards: it stays away, and is shown", !HandEdits.tend(line) && HandEdits.theirs(line) && is("theirs-rc").equals("host=mine\n") && listed(line, "", "flags=-ss"));
        Files.writeString(file("theirs-rc"), "host=mine\nflags=-l\n");
        check("  another value there: theirs", !HandEdits.tend(line) && listed(line, "flags=-l", "flags=-ss"));

        System.out.println("\n== 7. A folder that is a link, letters that are not in UTF-8, copies");
        Files.createDirectory(file("git"));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
        Files.setPosixFilePermissions(file("git"), PosixFilePermissions.fromString("rwxr-xr-x"));
        Files.createSymbolicLink(file("conf"), file("git"));
        Path inside = file("conf").resolve("in.conf");
        Place f = Place.whole("folder", inside, () -> wanted, () -> write(inside, wanted));
        check("a file that is not there yet, in a folder that is a link: written there", HandEdits.tend(f) && Files.readString(file("git").resolve("in.conf")).equals("ours\n"));
        wanted = "ours of today\n";
        check("  from then on it is in a folder of theirs: nothing written by itself", !HandEdits.tend(f) && Files.readString(inside).equals("ours\n") && HandEdits.theirs(f));
        JSONObject told = HandEdits.shown(List.of(f)).getJSONObject(0);
        check("  the page is told that it is the folder, and where it leads", told.getBoolean("folder") && told.getString("link").equals(file("git").resolve("in.conf").toString()));
        copy = HandEdits.use(f);
        check("  asked for: in their file, with a copy", Files.isSymbolicLink(file("conf")) && Files.readString(file("git").resolve("in.conf")).equals("ours of today\n")
                && Files.readString(Path.of(copy, "in.conf")).equals("ours\n") && HandEdits.list(List.of(f)).isEmpty() && file("git").toFile().list().length == 1);
        Files.setPosixFilePermissions(file("git"), PosixFilePermissions.fromString("rwxrwxrwx"));
        wanted = "ours again\n";
        why = "";
        try { HandEdits.use(f); } catch (IOException e) { why = e.getMessage(); }
        check("  a folder others can change: nothing made there (" + why + ")", why.contains("is not root's alone") && Files.readString(inside).equals("ours of today\n") && file("git").toFile().list().length == 1);

        wanted = "ours\n";
        HandEdits.tend(whole("q"));
        byte[] latin = "caff\u00e8\n".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        Files.write(file("q"), latin);
        check("letters that are not in UTF-8: read, and left as they are", !HandEdits.tend(whole("q")) && java.util.Arrays.equals(Files.readAllBytes(file("q")), latin) && HandEdits.theirs(whole("q")));
        check("  the page has the letters", HandEdits.shown(List.of(whole("q"))).getJSONObject(0).getJSONArray("yours").getString(0).equals("caff\u00e8"));
        copy = HandEdits.putAside(whole("q"));
        check("  a copy of it, byte for byte", copy != null && java.util.Arrays.equals(Files.readAllBytes(Path.of(copy, "q")), latin));

        HandEdits.tend(whole("r"));
        int had = copies().size();
        check("nothing of theirs to put aside: no copy", HandEdits.putAside(whole("r")) == null && copies().size() == had);
        wanted = "ours of tomorrow\n";
        check("what the panel is about to write is nobody's by hand", HandEdits.list(List.of(whole("r"))).isEmpty());
        Files.writeString(file("t"), "level=theirs\nother=x\n");
        Place level = Place.part("t", file("t"), () -> is("t").lines().filter(l -> l.startsWith("level=")).findFirst().orElse(null), () -> "level=ours",
                () -> {
                    try {
                        if (!is("t").contains("level=")) write(file("t"), is("t") + "level=ours\n");
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                })
                .before(() -> write(file("t"), is("t").replaceAll("level=.*\n", "")));
        check("a value chosen before the panel came, which it leaves alone: said", !HandEdits.tend(level) && is("t").startsWith("level=theirs\n")
                && HandEdits.list(List.of(level)).size() == 1 && HandEdits.list(List.of(level)).getFirst().yours().equals("level=theirs"));
        HandEdits.use(level);
        check("  the panel's, asked for: written, and said no more", is("t").equals("other=x\nlevel=ours\n") && HandEdits.list(List.of(level)).isEmpty());
        write(file("t"), "other=x\n");
        check("  not there: the panel's to write, nothing to say", HandEdits.list(List.of(Place.part("t2", file("t"), () -> null, () -> "level=ours", () -> { }).before(() -> { }))).isEmpty());
        Files.writeString(file("r"), "mine\n");
        copy = HandEdits.putAside(whole("r"));
        check("theirs: the copy, and the file as it was", copy != null && Files.readString(Path.of(copy, "r")).equals("mine\n") && is("r").equals("mine\n"));
        String[] pool = {"[a]\n"};
        Place s = Place.elsewhere("pool:a", "a jail", () -> "a", () -> "b", () -> { }).copied(() -> "; a comment\n" + pool[0]).mine(x -> false);
        check("something in no file of the server's: the whole of it in the copy", Files.readString(Path.of(HandEdits.putAside(s), "was.txt")).equals("; a comment\n[a]\n"));

        wanted = "ours\n";
        System.out.println("\n== 8. Installations and great works");
        Files.writeString(file("o"), "mine\n");
        HandEdits.anew(whole("o").since("1.0.9"));
        HandEdits.anew(whole("p"));
        check("a program just installed: what is missing is put there", is("p").equals("ours\n"));
        Files.writeString(file("p"), "mine\n");
        HandEdits.anew(whole("p"));
        check("  what somebody changed stays", is("p").equals("mine\n"));
        Files.delete(file("p"));
        HandEdits.anew(whole("p"));
        check("  and what went away with the program of before is put back", is("p").equals("ours\n"));
        Place gone = whole("taken").mine(t -> t != null && t.equals("ours\n"));
        check("where the panel knows its own writing, a file taken away stays away too", !HandEdits.tend(gone) && !Files.exists(file("taken")));
        Files.writeString(file("j"), "ours\n");
        HandEdits.installed(List.of(j));
        wanted = "ours, later\n";
        check("an installation wrote everything: what was noted of the server before it is gone", !Files.readString(file("by-hand.json")).contains("\"a\"")
                && HandEdits.tend(j) && is("j").equals("ours, later\n"));
        Files.writeString(file("q"), "half, as the installation leaves it\n");
        Files.writeString(file("r"), "half, as the installation leaves it\n");
        HandEdits.installed(List.of(j, whole("q"), whole("r")));
        Files.writeString(file("r"), "half, and mine\n");
        int aside = copies().size();
        check("  what the panel's first start completes: nobody's by hand, no copy of it", HandEdits.tend(whole("q")) && is("q").equals("ours, later\n") && copies().size() == aside);
        check("  changed between the installation and that start: it stays, and is shown", !HandEdits.tend(whole("r")) && listed(whole("r"), "half, and mine\n", "ours, later\n"));
        Files.writeString(file("j"), "written anew by a work of the panel's\n");
        HandEdits.again(j);
        check("after a work of the panel's that wrote the file anew: as the panel wants", is("j").equals("ours, later\n") && !HandEdits.theirs(j));
        check("the page does not show what follows a secret's name", HandEdits.hidden("password = \"abc\";").equals("password = \u2026")
                && HandEdits.hidden("$config['des_key'] = 'abc';").equals("$config['des_key'] = \u2026") && HandEdits.hidden("inet_protocols = all").equals("inet_protocols = all")
                && HandEdits.hidden("ssl_certificate_key /usr/local/etc/ssl/a.key;").equals("ssl_certificate_key /usr/local/etc/ssl/a.key;"));
        String conf = "[global]\n  time = 7s\n; time = 3s\n[www]\ntime = 9s\n";
        check("the panel's line in place of a value somebody chose, only in its section, the rest as it was",
                HandEdits.replaced(conf, "global", "time\\s*=.*", "time\\s*=\\s*10s", "time = 10s").equals(conf.replace("7s", "10s"))
                && HandEdits.replaced(conf, null, "time\\s*=.*", "time\\s*=\\s*7s", "time = 10s").equals(conf.replace("9s", "10s"))
                && HandEdits.replaced(conf, "global", "time\\s*=.*", "time\\s*=\\s*7s", "time = 10s").equals(conf));
        check("lines compared with how many times they are there", HandEdits.only(List.of("a", "b", "a"), List.of("a")).equals(List.of("b", "a"))
                && HandEdits.lines("a  \n\n b\n").equals(List.of("a", " b")));

        try (var all = Files.walk(dir)) { all.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete()); }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
