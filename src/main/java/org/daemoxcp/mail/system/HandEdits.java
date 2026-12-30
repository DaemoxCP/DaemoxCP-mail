package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.DiskCopy;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.LinkTarget;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.constantpool.Utf8Entry;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;

/**
 * What an administrator changes by hand in the server's configuration stays (29/12/2026). Until then the panel put its own
 * values back at every start, whatever one had written: whoever knows FreeBSD would have been right not to want it.
 *
 * <p>The panel looks after some {@linkplain Place places}: a value, a few lines, a whole file. Each time it finds one as it
 * wants it, or has just put it so, it notes what it left there. When it would write one by itself, at a start for example:
 * <ul>
 *   <li>as wanted: there is nothing to do;</li>
 *   <li>different, and as the panel left it: nobody touched it, it is the panel that now wants something else (a new version,
 *       another port): it writes it;</li>
 *   <li>different, and not as the panel left it: somebody changed it. It stays, the log says so once, and the page shows
 *       both texts. Only the page's button writes the panel's, after putting a copy of the other aside;</li>
 *   <li>different, in a file that somebody made a link to one of theirs: it stays too, whatever is noted;</li>
 *   <li>never noted, at the first start after an earlier version: if that version already wrote the same there at each of its
 *       starts, somebody changed it since, and it stays, also when all they wrote is a comment ({@link #commented}); otherwise it is
 *       this version's news, written with a copy of what was there. After that start ({@link #started}) it is something new of the
 *       panel's.</li>
 * </ul>
 * A choice that has its own place on a page (POP3, for one) follows the file: the page shows what is written there.
 *
 * <p>The notes are in {@code by-hand.json} in the panel's state folder, root's alone, as fingerprints: when they cannot be read
 * nothing is written over. The same class in both panels.
 */
public final class HandEdits {

    private static final Logger LOGGER = Logger.getLogger(HandEdits.class.getName());

    /** What reads a place: its text, or null. An error means "not known", and then nothing is written. */
    @FunctionalInterface
    public interface Text { String get() throws Exception; }

    /** Something to do that may fail. */
    @FunctionalInterface
    public interface Step { void run() throws Exception; }

    /** Something the panel looks after, in one of three ways: a part of a file, a whole file, or the change it makes in one. */
    public static final class Place {
        public final String id;
        private final Text now, wanted;
        private final UnaryOperator<String> change;
        private final Runnable repair;
        private String where;
        private List<Path> files, away = List.of();
        private Step before;
        private Runnable follow;
        private Text version;
        private String since, service, again;
        private Predicate<String> mine;
        private Text copied;
        private boolean shownOnly;

        private Place(String id, String where, List<Path> files, Text now, Text wanted, UnaryOperator<String> change, Runnable repair) {
            this.id = id;
            this.where = where;
            this.files = files;
            this.now = now;
            this.wanted = wanted;
            this.change = change;
            this.repair = repair;
        }

        /** A value or some lines of a file: what there is (null: none), and what the panel wants (null: nothing, on this server). */
        public static Place part(String id, Path file, Text now, Text wanted, Runnable repair) {
            return new Place(id, file.toString(), List.of(file), now, wanted, null, repair);
        }

        /** A whole file. */
        public static Place whole(String id, Path file, Text wanted, Runnable repair) {
            Place p = new Place(id, file.toString(), List.of(file), () -> text(file), wanted, null, repair);
            p.away = p.files;
            return p;
        }

        /** What the panel changes in a file of somebody's: from the file's text to the one it wants; null, or the same, when it is right. */
        public static Place change(String id, Path file, UnaryOperator<String> change, Runnable repair) {
            return new Place(id, file.toString(), List.of(file), () -> text(file), null, change, repair);
        }

        /** Something that is in no file, with the words that say where. */
        public static Place elsewhere(String id, String where, Text now, Text wanted, Runnable repair) {
            return new Place(id, where, List.of(), now, wanted, null, repair);
        }

        /** Where it is, for who reads, and all the files the repair may write: a copy of them is put aside first. */
        public Place in(String words, Path... all) { where = words; files = List.of(all); return this; }

        /** For the page's button: the files to take out of the way, when the repair leaves alone one that is not the panel's. */
        public Place away(Path... all) { away = List.of(all); return this; }

        /** For the page's button: what to do before the repair, when it leaves alone a value that is not the panel's. */
        public Place before(Step step) { before = step; return this; }

        /** The service that reads the files again, when the button's work failed and they are put back. */
        public Place service(String name) { service = name; again = "reload"; return this; }

        /** The same for one that reads its files only when it starts. */
        public Place restarted(String name) { service = name; again = "restart"; return this; }

        /** A choice made on a page: how the panel takes on what is written in the file. */
        public Place follow(Runnable how) { follow = how; return this; }

        /** What updates of the system or of a package put back to their own: its version. With another one, nobody changed it by hand. */
        public Place version(Text of) { version = of; return this; }

        /** How the panel tells its own writing there, where it already keeps that itself: these notes are not asked then. */
        public Place mine(Predicate<String> how) { mine = how; return this; }

        /** For something in no file of the server's own: the whole of it as it is, for the copy put aside. */
        public Place copied(Text as) { copied = as; return this; }

        /** The version of the panel from which it wants what it wants today. */
        public Place since(String panel) { since = panel; return this; }

        /** Never written at a start: only shown, and compared before the panel's own work on it. */
        public Place shownOnly() { shownOnly = true; return this; }

        public String where() { return where; }

        private State read() throws Exception {
            String text = now.get();
            if (change == null) return new State(text, wanted.get(), null);
            String next = change.apply(text);
            if (next == null) next = text;
            List<String> had = lines(text), then = lines(next);
            return new State(text == null ? null : String.join("\n", only(had, then)), next == null ? null : String.join("\n", only(then, had)), had);
        }
    }

    /** What there is and what the panel wants; for a change only the lines that differ, with all those of the file. */
    private record State(String now, String wanted, List<String> all) {
        boolean right() { return Objects.equals(now, wanted) || all != null && now != null && now.isEmpty() && "".equals(wanted); }
        boolean differs() { return wanted != null && !right(); }
        /** Something is written there that the panel does not write. */
        boolean others() { return now != null && !only(lines(now), lines(wanted)).isEmpty(); }
        String mark() { return print(all == null ? now : now + "\n\n" + wanted); }
    }

    /** A place somebody changed. {@code kept}: the administrator said to leave it so. */
    public record Edit(Place place, String yours, String panels, boolean kept) {}

    /** The panel's state folder; the tests are started with one of their own, so that they never note anything of the server's. */
    private static final Path STATE = Path.of(System.getProperty("daemoxcp.by.hand.dir", Followers.STATE.toString()));
    private static Path file = STATE.resolve("by-hand.json");
    /** What was there before the panel wrote its own: root's alone. */
    private static Path copies = STATE.resolve("by-hand");

    /** For the tests: a folder of their own. */
    public static void in(Path folder) {
        folder.toFile().mkdirs();
        file = folder.resolve("by-hand.json");
        copies = folder.resolve("by-hand");
    }

    /** The panel's version that ran here before the last update, or null: {@link #before(Path, String)}. */
    static Text previous = () -> null;

    /** The texts in that version's program ({@link #texts(Path, String)}), read once and only while they are needed; null: not known. */
    static Callable<Set<String>> wrote = () -> null;
    private static Set<String> read;

    /** Where the panel's updates put the program they replace. */
    static void updatesIn(Path folder, String prefix) {
        previous = () -> before(folder, prefix);
        wrote = () -> texts(folder, prefix);
        synchronized (HandEdits.class) { read = null; }
        try {
            if (Files.isWritable(folder())) startAgain(folder, prefix);
        } catch (Exception e) {
            LOGGER.info("[HandEdits] whether an older panel ran here since " + file + " was written is not known: " + e.getMessage());
        }
    }

    /** The first version that keeps these notes, of either panel. */
    private static final String KEEPS_NOTES = "1.1.0";

    /** Noted with the rest: the update that brought this panel in the place of one that kept none. Null when none did. */
    private static final String AFTER = "@after";
    private static String after;

    /**
     * A panel that keeps no notes writes its own at each start. When one ran here after this one (somebody went back to it, or an update
     * did, and then updated again), these notes are of texts it has replaced since: each of them would seem changed by hand. They go, with
     * the panel's drawings beside them, and the server is looked at as after a first update.
     */
    private static synchronized void startAgain(Path updates, String prefix) throws IOException {
        after = null;
        Path last = last(updates, prefix);
        if (last == null || reaches(before(updates, prefix), KEEPS_NOTES)) return;
        after = last.getParent().getFileName().toString();
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS) || after.equals(read().optString(AFTER))) return;
        Path drawn = folder().resolve("drawn");
        if (Files.isDirectory(drawn, LinkOption.NOFOLLOW_LINKS))
            try (var in = Files.list(drawn)) {
                for (Path f : in.toList()) Files.deleteIfExists(f);
            }
        for (String f : List.of("pf.conf.written.text", "pf.conf.written")) Files.deleteIfExists(folder().resolve(f));
        place(file, (new JSONObject().put(AFTER, after).toString(1) + "\n").getBytes(StandardCharsets.UTF_8));
        LOGGER.info("[HandEdits] an older panel ran here since the notes were written: they are made anew, as after a first update");
    }

    /** The place the page's button is writing now: nobody's by hand meanwhile, whatever is there. */
    private static final ThreadLocal<String> asked = new ThreadLocal<>();

    /** Noted of a place somebody had changed before this panel first looked at it. */
    private static final String CHANGED_BEFORE = "changed before";

    /** Noted once every place was looked at: which panel ran here before no longer says anything of what is found from then on. */
    private static final String LOOKED = "@looked";

    private HandEdits() {}

    /** A file's text; null when it is not there. A link is followed. */
    public static String text(Path file) throws IOException {
        return Files.isRegularFile(file) ? FileText.read(file) : null;
    }

    /** Where the panel's updates keep what they replaced: the version of the last jar of before; null when there is none. */
    static String before(Path updates, String prefix) throws IOException {
        Path last = last(updates, prefix);
        if (last == null) return null;
        try (var jar = new ZipFile(last.toFile())) {
            var entry = jar.getEntry("build-info.properties");
            if (entry == null) return null;
            var info = new java.util.Properties();
            try (var in = jar.getInputStream(entry)) { info.load(in); }
            return info.getProperty("version");
        }
    }

    private static Path last(Path updates, String prefix) throws IOException {
        if (!Files.isDirectory(updates)) return null;
        try (var in = Files.list(updates)) {
            return in.filter(d -> d.getFileName().toString().startsWith(prefix)).map(d -> d.resolve("previous.jar")).filter(Files::isRegularFile)
                    .max(java.util.Comparator.comparing(j -> j.getParent().getFileName().toString())).orElse(null);
        }
    }

    /** What the panel's own classes in that jar hold as text, line by line and cut where a value goes: what it wrote in its files is made of them. */
    static Set<String> texts(Path updates, String prefix) throws IOException {
        Path last = last(updates, prefix);
        if (last == null) return null;
        Set<String> out = new HashSet<>();
        try (var jar = new ZipFile(last.toFile())) {
            for (var e : java.util.Collections.list(jar.entries())) {
                if (!e.getName().startsWith("org/daemoxcp/") || !e.getName().endsWith(".class")) continue;
                byte[] program;
                try (var in = jar.getInputStream(e)) { program = in.readAllBytes(); }
                for (var c : ClassFile.of().parse(program).constantPool())
                    if (c instanceof Utf8Entry text)
                        for (String l : text.stringValue().split("[\n\u0001]|%[0-9$]*[sd]|@@\\w+@@")) if (!l.isBlank()) out.add(l.strip());
            }
        }
        return out;
    }

    /**
     * Somebody wrote a comment of their own: one that is in neither this version's text nor the texts of the one before. That version made
     * its lines of pieces: one that is for the half at least of long pieces of its is its own. False when they are not known.
     */
    static boolean commented(String now, String wanted) throws Exception {
        List<String> comments = only(lines(now), lines(wanted)).stream().map(String::strip).filter(l -> l.matches(COMMENT)).toList();
        if (comments.isEmpty()) return false;
        Set<String> texts;
        synchronized (HandEdits.class) { texts = read = read == null ? wrote.call() : read; }
        return texts != null && comments.stream().anyMatch(c -> !texts.contains(c) && !ofPieces(c, texts));
    }

    private static boolean ofPieces(String line, Set<String> texts) {
        String rest = line;
        for (String t : texts.stream().filter(t -> t.length() >= 12 && line.contains(t)).sorted(java.util.Comparator.comparing(String::length).reversed()).toList())
            rest = rest.replace(t, "");
        return rest.length() * 2 <= line.length();
    }

    /** The first version is the second, or a later one. Pure. */
    static boolean reaches(String version, String since) {
        if (version == null || since == null) return false;
        List<Integer> a = numbers(version), b = numbers(since);
        for (int i = 0; i < Math.max(a.size(), b.size()); i++) {
            int one = i < a.size() ? a.get(i) : 0, other = i < b.size() ? b.get(i) : 0;
            if (one != other) return one > other;
        }
        return true;
    }

    private static List<Integer> numbers(String version) {
        List<Integer> out = new ArrayList<>();
        for (String s : version.split("\\.")) out.add(s.matches("[0-9]{1,8}") ? Integer.parseInt(s) : 0);
        return out;
    }

    // ===================== when the panel writes by itself =====================

    /**
     * Whether somebody changed it since the panel last left it. A panel that never looked at it asks which version ran before:
     * one that already wrote the same there at each start would have put it back, so whoever changed it did it since.
     */
    private static boolean byHand(Place p, State s) throws Exception {
        if (p.id.equals(asked.get())) return false;
        if (s.right() || s.wanted == null && s.now == null) return false;
        // What a linked file says is of whoever keeps it. Where it says nothing of this place, only the notes below know of a hand in it.
        if (s.now != null && !s.now.isBlank() && p.files.stream().anyMatch(f -> LinkTarget.link(f) != null)) return true;
        if (p.mine != null) return !p.mine.test(s.now);
        JSONObject noted = noted(p);
        String left = noted.optString("left", null);
        if (left == null) return !looked() && s.wanted != null && s.now != null && reaches(previous.get(), p.since)
                && (!said(s.now).equals(said(s.wanted)) || commented(s.now, s.wanted));
        if (left.equals(CHANGED_BEFORE)) return s.wanted != null;
        if (p.version != null && noted.has("version") && !noted.getString("version").equals(p.version.get())) return false;
        if (s.all == null) return !left.equals(print(s.now));
        Set<String> then = new HashSet<>(Arrays.asList(left.split(" ")));
        return lines(s.now).stream().anyMatch(l -> !then.contains(brief(l))) || lines(s.wanted).stream().anyMatch(l -> then.contains(brief(l)));
    }

    /** The panel's own writing of a place, unless somebody changed it. Says whether it was written; never an error of its own. */
    public static boolean tend(Place p) {
        String copy = null;
        State s;
        try {
            s = p.read();
            if (p.follow != null && s.now != null && s.differs() && (byHand(p, s) || noted(p).isEmpty())) {
                p.follow.run();
                s = p.read();
                if (s.right()) LOGGER.info("[HandEdits] " + p.where + " was changed by hand: the panel's page follows it (" + p.id + ")");
            }
            if (byHand(p, s)) {
                JSONObject noted = noted(p);
                if (!s.mark().equals(noted.optString("said"))) {
                    LOGGER.info("[HandEdits] " + p.where + " was changed by hand, and stays so: the panel writes its own only if asked to,"
                            + " on its page (" + p.id + ")");
                    if (!noted.has("left")) noted.put("left", CHANGED_BEFORE);
                    note(Map.of(p.id, noted.put("said", s.mark())));
                }
                return false;
            }
            if (p.shownOnly) {
                settle(List.of(p));
                return false;
            }
            if (s.differs() && s.now != null && (s.all != null || !s.now.isBlank()) && !noted(p).has("left")) copy = aside(p, s.now);
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + p.where + " could not be compared, and is left as it is (" + p.id + "): " + e.getMessage());
            return false;
        }
        p.repair.run();
        boolean written = false;
        try {
            State then = p.read();
            written = !Objects.equals(s.now, then.now);
            if (copy != null) {
                if (!written) forgetCopy(copy);
                else LOGGER.info("[HandEdits] " + p.where + " is as this version writes it (" + p.id + "); what was there is in " + copy);
            }
            // The panel took away what is no longer wanted here: that it is not there is the panel's doing.
            if (then.wanted == null && s.now != null && then.now == null) note(Map.of(p.id, new JSONObject().put("left", print(null))));
            else settle(List.of(p));
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + p.where + ": what is there now could not be noted (" + p.id + "): " + e.getMessage());
        }
        return written;
    }

    /** Whether a place is somebody's now: for the panel's own work on it, which then leaves the rest of it alone. */
    public static boolean theirs(Place p) {
        try {
            return byHand(p, p.read());
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + p.where + " could not be compared, and is taken as changed by hand (" + p.id + "): " + e.getMessage());
            return true;
        }
    }

    /** Before a page shows a choice of its own: as it is written in the file, if somebody changed it there. */
    public static void follow(Place p) {
        try {
            State s = p.read();
            if (s.now == null || !byHand(p, s)) return;
            p.follow.run();
            settle(List.of(p));
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + p.where + " could not be compared (" + p.id + "): " + e.getMessage());
        }
    }

    /**
     * The places that are as the panel wants them, noted as left by the panel: after its own writings, asked for on a page or done
     * by the installation. Never an error of its own.
     */
    public static void settle(List<Place> places) {
        Map<String, JSONObject> out = new LinkedHashMap<>();
        for (Place p : places) {
            try {
                State s = p.read();
                if (s.wanted == null || !s.right()) continue;
                JSONObject now = new JSONObject().put("left", s.all == null ? print(s.now)
                        : String.join(" ", new LinkedHashSet<>(s.all.stream().map(HandEdits::brief).toList())));
                if (p.version != null) now.put("version", Objects.toString(p.version.get(), ""));
                if (!now.similar(noted(p))) out.put(p.id, now);
            } catch (Exception e) {
                LOGGER.info("[HandEdits] " + p.where + ": what is there now could not be noted (" + p.id + "): " + e.getMessage());
            }
        }
        try {
            if (!out.isEmpty()) note(out);
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + file + " was not written: " + e.getMessage());
        }
    }

    /** At the end of an installation, which wrote everything anew: what was noted of the server before it no longer counts. */
    public static void installed(List<Place> places) {
        try {
            synchronized (HandEdits.class) { Files.deleteIfExists(file); }
            note(Map.of(LOOKED, new JSONObject().put("by", "an installation")));
        } catch (IOException e) {
            LOGGER.info("[HandEdits] " + file + " was not made anew: " + e.getMessage());
        }
        settle(places);
        // What the panel's first start completes is as the installation wrote it, nobody's by hand: unless it changes before that start.
        Map<String, JSONObject> out = new LinkedHashMap<>();
        for (Place p : places) {
            try {
                State s = p.read();
                if (s.differs() && s.all == null && s.now != null && !s.now.isBlank() && p.files.stream().noneMatch(f -> LinkTarget.link(f) != null)) {
                    JSONObject now = new JSONObject().put("left", print(s.now));
                    if (p.version != null) now.put("version", Objects.toString(p.version.get(), ""));
                    out.put(p.id, now);
                }
            } catch (Exception e) {
                LOGGER.info("[HandEdits] " + p.where + ": what is there now could not be noted (" + p.id + "): " + e.getMessage());
            }
        }
        try {
            if (!out.isEmpty()) note(out);
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + file + " was not written: " + e.getMessage());
        }
    }

    /**
     * At the end of a start: the places as they are, noted. After the first one of this panel's, what no note speaks of is of a program
     * installed since, and nobody's by hand; a file that could not be compared at that start is taken as somebody's.
     */
    public static void started(List<Place> places) {
        settle(places);
        try {
            if (looked()) return;
            Map<String, JSONObject> out = new LinkedHashMap<>();
            for (Place p : places) {
                if (p.mine != null || !noted(p).isEmpty()) continue;
                boolean theirs;
                try {
                    theirs = byHand(p, p.read());
                } catch (Exception e) {
                    theirs = p.files.stream().anyMatch(Files::exists);
                }
                if (theirs) out.put(p.id, new JSONObject().put("left", CHANGED_BEFORE));
            }
            out.put(LOOKED, new JSONObject().put("by", "a start"));
            note(out);
            synchronized (HandEdits.class) { read = null; }
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + file + " was not written: " + e.getMessage());
        }
    }

    private static boolean looked() throws IOException { return read().has(LOOKED); }

    /** The program of a place was just installed, and what is missing of the panel's there is new, not taken away by hand. */
    public static void anew(Place p) {
        try {
            String now = p.read().now;
            if (now == null || now.isEmpty()) again(p);
            else tend(p);
        } catch (Exception e) {
            LOGGER.info("[HandEdits] " + p.where + " could not be compared, and is left as it is (" + p.id + "): " + e.getMessage());
        }
    }

    /** Where the panel's notes of these places are. */
    static Path folder() { return file.getParent(); }

    /** The files of a place were just written anew by the panel's own work: it is put as the panel wants, whatever is there. */
    public static void again(Place p) {
        asked.set(p.id);
        try {
            p.repair.run();
        } finally {
            asked.remove();
        }
        settle(List.of(p));
    }

    // ===================== the page =====================

    /**
     * The places somebody changed, as they are at this moment. One that differs with nobody's hand in it (the panel is about to write it, or
     * its service refused what it wrote) is not among them: the panel's log speaks of it. One that is only shown always is, and so is a value
     * the repair leaves alone ({@link Place#before}), chosen before the panel first came too.
     */
    public static List<Edit> list(List<Place> places) {
        List<Edit> out = new ArrayList<>();
        for (Place p : places) {
            if (p.follow != null) follow(p);
            try {
                State s = p.read();
                if (s.differs() && (p.shownOnly || byHand(p, s) || p.before != null && s.others())) out.add(new Edit(p, s.now, s.wanted, s.mark().equals(noted(p).optString("kept"))));
            } catch (Exception e) {
                LOGGER.info("[HandEdits] " + p.where + " could not be compared (" + p.id + "): " + e.getMessage());
            }
        }
        return out;
    }

    /** The one of the place's files that is a link of somebody's, or in a folder that is; null when none is. */
    private static Path linked(Place p) {
        for (Path f : p.files) if (LinkTarget.link(f) != null) return f;
        return null;
    }

    /** Where that one leads; null when there is none. */
    private static String leadsTo(Place p) {
        Path f = linked(p);
        if (f != null) {
            try {
                return f.toRealPath().toString();
            } catch (IOException e) {
                try { return Files.readSymbolicLink(f).toString(); } catch (IOException gone) { return null; }
            }
        }
        return null;
    }

    /** For the page: each place with the lines that differ, their secrets hidden. */
    public static JSONArray shown(List<Place> places) {
        JSONArray out = new JSONArray();
        for (Edit e : list(places)) {
            List<String> yours = lines(e.yours), panels = lines(e.panels);
            String id = e.place.id;
            Path linked = linked(e.place);
            out.put(new JSONObject().put("id", id).put("link", leadsTo(e.place)).put("folder", linked != null && !Files.isSymbolicLink(linked)).put("where", e.place.where).put("what", I18n.tr("hand." + id.replaceFirst("(-[0-9]+|:.*)$", "")))
                    .put("kept", e.kept).put("gone", e.yours == null)
                    .put("yours", new JSONArray(only(yours, panels).stream().map(HandEdits::hidden).toList()))
                    .put("panels", new JSONArray(only(panels, yours).stream().map(HandEdits::hidden).toList())));
        }
        return out;
    }

    /** "Leave mine": the page no longer brings it forward, until it changes again. */
    public static void keep(Place p) throws Exception {
        note(Map.of(p.id, noted(p).put("kept", p.read().mark())));
    }

    /** "Use the panel's": a copy of what is there, then the panel's writing. Says where the copy is, "" without one; or throws why not. */
    public static String use(Place p) throws Exception {
        // In a folder that is a link nothing is made, not even the copy to go back to, where somebody other than root could change it
        for (Path f : p.files) if (!Files.isSymbolicLink(f)) LinkTarget.of(f);
        State s = p.read();
        String copy = s.now == null ? "" : aside(p, s.now);
        Map<Path, Path> kept = new LinkedHashMap<>();
        asked.set(p.id);
        try {
            for (Path f : p.files) {
                if (!Files.isSymbolicLink(f) || !Files.isRegularFile(f)) continue;
                // A link: its file is not touched, and a copy of it takes the link's place, for the panel to write in.
                Path link = f.resolveSibling("." + f.getFileName() + ".by-hand"), there = f.resolveSibling("." + f.getFileName() + ".copy");
                Files.copy(f, link, LinkOption.NOFOLLOW_LINKS, StandardCopyOption.REPLACE_EXISTING);
                DiskCopy.copy(f, there, StandardCopyOption.COPY_ATTRIBUTES, StandardCopyOption.REPLACE_EXISTING);
                LinkTarget.rootsOwn(there);
                org.daemoxcp.mail.util.LinkKept.replace(f, there);
                kept.put(f, link);
            }
            for (Path f : p.before == null ? p.away : p.files) {
                if (kept.containsKey(f)) continue;
                if (!Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) continue;
                Path there = f.resolveSibling("." + f.getFileName() + ".by-hand");
                DiskCopy.copy(f, there, StandardCopyOption.COPY_ATTRIBUTES, StandardCopyOption.REPLACE_EXISTING);
                kept.put(f, there);
            }
            for (Path f : p.away) Files.deleteIfExists(f);
            if (p.before != null) p.before.run();
            p.repair.run();
            if (p.read().differs()) throw new IOException(p.where + " is still not as the panel writes it: the last lines of the panel's log say why");
            settle(List.of(p));
            for (Path there : kept.values()) Files.deleteIfExists(there);
            return copy;
        } catch (Exception e) {
            for (Map.Entry<Path, Path> f : kept.entrySet()) {
                if (Files.isSymbolicLink(f.getValue())) org.daemoxcp.mail.util.LinkKept.giveBack(f.getKey(), f.getValue());
                else Files.move(f.getValue(), f.getKey(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
            if (!kept.isEmpty() && p.service != null) org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(120), "service", p.service, p.again);
            throw e;
        } finally {
            asked.remove();
        }
    }

    /** A copy of what somebody wrote in a place, before a choice of theirs on a page takes it away: where it is, null when nobody did. */
    public static String putAside(Place p) throws IOException {
        try {
            State s = p.read();
            return s.now != null && !(s.now.isEmpty() && p.files.stream().noneMatch(Files::isRegularFile)) && byHand(p, s) ? wentAside(p, aside(p, s.now)) : null;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(p.where + " could not be put aside: " + e.getMessage(), e);
        }
    }

    private static String wentAside(Place p, String copy) {
        LOGGER.info("[HandEdits] " + p.where + " was changed by hand: a copy of it is in " + copy + " (" + p.id + ")");
        return copy;
    }

    // ===================== texts =====================

    /**
     * The text with the panel's line in place of each that sets the same thing otherwise: what a page offers for a value somebody
     * chose. section: the [name] those lines are under, null for the whole text; line: what sets it; right: what of that is as the
     * panel wants it. The same text when there is none. Pure.
     */
    static String replaced(String text, String section, String line, String right, String panels) {
        String in = null;
        String[] all = text.split("\n", -1);
        for (int i = 0; i < all.length; i++) {
            String l = all[i].strip();
            if (l.matches("\\[[^\\]]+\\].*")) in = l.substring(1, l.indexOf(']')).strip().toLowerCase(java.util.Locale.ROOT);
            else if ((section == null || section.equals(in)) && l.matches(line) && !l.matches(right))
                all[i] = all[i].substring(0, all[i].length() - all[i].stripLeading().length()) + panels;
        }
        return String.join("\n", all);
    }

    /** The lines of a text, without the spaces at their ends. Pure. */
    static List<String> lines(String text) {
        return text == null ? List.of() : text.lines().map(String::stripTrailing).filter(l -> !l.isBlank()).toList();
    }

    /** The lines of the first that are not in the second, each as many times as it is there more, in order. Pure. */
    static List<String> only(List<String> first, List<String> second) {
        List<String> rest = new ArrayList<>(second), out = new ArrayList<>();
        for (String l : first) if (!rest.remove(l)) out.add(l);
        return out;
    }

    private static final String COMMENT = "(#|;|//|--( |$)).*";

    /** The lines that are not comments: the panel's version of before may have written the same with others. */
    static List<String> said(String text) {
        return lines(text).stream().filter(l -> !l.strip().matches(COMMENT)).toList();
    }

    private static final Pattern SECRET = Pattern.compile("(?i)^(.*(?:password|passwd|secret|des_key|(?<!ssl_certificate)_key|token|X-[A-Za-z-]*Key)[A-Za-z0-9_'\"\\]]*\\s*(?:=>|=|:|\\s)\\s*)\\S.*$");

    /** A line for the page: what follows a password's name is not shown. Pure. */
    static String hidden(String line) {
        return FileText.shown(SECRET.matcher(line).replaceFirst("$1\u2026"));
    }

    static String print(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(FileText.bytes((text == null) + "\n" + Objects.toString(text, ""))));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String brief(String line) { return print(line).substring(0, 16); }

    // ===================== the file =====================

    /** What is noted of a place: empty when nothing is. */
    private static synchronized JSONObject noted(Place p) throws IOException {
        JSONObject o = read().optJSONObject(p.id);
        return o == null ? new JSONObject() : o;
    }

    private static synchronized void note(Map<String, JSONObject> places) throws IOException {
        JSONObject all = read();
        if (after != null) all.put(AFTER, after);
        places.forEach(all::put);
        place(file, (all.toString(1) + "\n").getBytes(StandardCharsets.UTF_8));
    }

    private static synchronized JSONObject read() throws IOException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) return new JSONObject();
        try {
            return new JSONObject(FileText.read(file));
        } catch (org.json.JSONException e) {
            throw new IOException(file + " cannot be read: " + e.getMessage());
        }
    }

    /** What is there, in a folder of its own, root's alone: the files as they are, or the text when there are none. */
    private static String aside(Place p, String now) throws IOException {
        var owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
        if (!Files.isDirectory(copies, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(copies, owner);
        String name = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").format(ZonedDateTime.now(ZoneOffset.UTC)) + "-" + p.id;
        Path to = copies.resolve(name);
        for (int n = 2; Files.exists(to, LinkOption.NOFOLLOW_LINKS); n++) to = copies.resolve(name + "." + n);
        Files.createDirectory(to, owner);
        for (Path f : p.files) if (Files.isRegularFile(f)) place(to.resolve(f.getFileName()), Files.readAllBytes(f));
        if (p.files.isEmpty()) {
            String all = now;
            try {
                if (p.copied != null) all = p.copied.get();
            } catch (Exception e) {
                throw new IOException(p.where + " not read for its copy: " + e.getMessage(), e);
            }
            place(to.resolve("was.txt"), FileText.bytes(all.endsWith("\n") ? all : all + "\n"));
        }
        return to.toString();
    }

    /** A copy of something that was not changed after all. */
    private static void forgetCopy(String copy) throws IOException {
        try (var in = Files.list(Path.of(copy))) {
            for (Path f : in.toList()) Files.delete(f);
        }
        Files.delete(Path.of(copy));
    }

    private static void place(Path to, byte[] content) throws IOException {
        // The two folders are root's alone: nobody else can put a file of this name there.
        Path half = to.resolveSibling("." + to.getFileName() + ".new");
        Files.deleteIfExists(half);
        Files.createFile(half, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.write(half, content);
            try (java.nio.channels.FileChannel c = java.nio.channels.FileChannel.open(half, java.nio.file.StandardOpenOption.WRITE)) {
                c.force(true);
            }
            Files.move(half, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(half);
        }
    }
}
