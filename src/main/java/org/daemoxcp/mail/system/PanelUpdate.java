package org.daemoxcp.mail.system;

import org.daemoxcp.mail.security.TemporaryFiles;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * The panel's update with one click, from the Updates page, and the program that does it.
 *
 * <p>The program is {@value #RESOURCE}, a sh script this jar carries: at every start the panel installs it as
 * {@code /usr/local/sbin/daemoxcp-mail-update} (root:wheel, 0755), with a rename, so that an upgrade already running
 * keeps reading the copy it opened. The script downloads the release's signed description and the jar, checks the
 * signature with the project's public key written inside it and the jar's SHA-256, then runs the round of
 * tools/upgrade/upgrade-panel.sh: snapshot, boot environment, copy of the panel, the new jar, two starts, the state
 * compared. After the swap a wrong sign brings back the panel from before by itself. From the server's terminal it is
 * the same program ({@code daemoxcp-mail-update upgrade}).
 *
 * <p>The button starts it detached with daemon(8): new session, no terminal, the output in
 * /var/log/daemoxcp-mail/panel-update-STAMP.log, outside the boot environment. The script stops the panel and starts
 * it again; it writes where it is in {@value #STATUS_NAME}, which the panel reads, also after its own restart. Only the
 * version that {@link ReleaseCheck} found newer is installed: the request names it, and it must be that one.
 *
 * <p>What the panel never passes: --source and --trust-key, the script's options for the tests.
 */
public final class PanelUpdate {

    private static final Logger LOGGER = Logger.getLogger(PanelUpdate.class.getName());

    private PanelUpdate() {}

    /** The script inside the jar. */
    static final String RESOURCE = "/upgrade/daemoxcp-mail-update.sh";

    /** Where it is installed: root's, in the system's PATH for the terminal. The tests move it. */
    static Path script = Path.of("/usr/local/sbin/daemoxcp-mail-update");

    /** The folder of its state and its logs, outside the boot environment (as ReinstallJob's). The tests move it. */
    static Path stateDir = Path.of(System.getProperty("daemoxcp.mail.reinstall.dir", "/var/log/daemoxcp-mail"));

    static final String STATUS_NAME = "panel-update.status";

    /** The script's lock (lockf): one upgrade or rollback at a time. The tests move it. */
    static Path lock = Path.of("/var/run/daemoxcp-mail-update.lock");

    /**
     * How long a start written by the panel counts as running without the script's pid: the script writes its own
     * state within a second of its start; if it has not after this, it did not start.
     */
    static final Duration STARTING = Duration.ofSeconds(60);

    /** daemon(8) of the base system. */
    static String daemon = "/usr/sbin/daemon";

    /** How many logs of past updates are kept. */
    static final int KEEP = 10;

    /** A version as the script accepts it: three numbers and an optional pre-release suffix. */
    public static final Pattern VERSION = Pattern.compile("[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}(-[0-9A-Za-z]{1,18}(\\.[0-9A-Za-z]{1,18}){0,4})?");

    /** The keys the script writes, in its order; nothing else is read. */
    static final List<String> KEYS = List.of("state", "step", "command", "version", "from", "work", "boot_environment",
            "pid", "updated", "message");

    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmmss").withZone(ZoneOffset.UTC);

    // ===================== the program on the disk =====================

    /** The script this jar carries. */
    static byte[] carried() throws IOException {
        try (InputStream in = PanelUpdate.class.getResourceAsStream(RESOURCE)) {
            if (in == null) throw new IOException(RESOURCE + " is not in the jar");
            return in.readAllBytes();
        }
    }

    /**
     * At startup: the script installed, or rewritten when it is not this jar's or its rights are not root's 0755.
     * Nothing is said when it is already right: the second start of an upgrade must be silent.
     */
    public static void ensureAtBoot() {
        settleInterrupted(PanelInfo.build().version());
        try {
            if (!Files.isDirectory(script.getParent())) return;
            if (install(script, carried()))
                LOGGER.info("[PanelUpdate] DONE: " + script + " is this panel's update program (version "
                        + PanelInfo.build().version() + "): the Updates page installs a new release with it");
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[PanelUpdate] Cannot install " + script + ": " + e.getMessage());
        }
    }

    /**
     * An update of the panel cut in the middle (the power, a killed process: its "running" is on the disk and its process
     * is gone) says at the panel's next start how it ended, because by then it has: the new jar comes in one rename, so
     * the version that starts is either the new one, and its start has just made the migrations, or the one from before,
     * and nothing was changed. The folder and the boot environment to go back with stay named. A way back cut in the
     * middle is left as it is, for a person to look at.
     */
    static void settleInterrupted(String current) {
        Path file = stateDir.resolve(STATUS_NAME);
        Map<String, String> st = readStatus(file);
        // The copies of an update that was cut and begun again at once, before the panel said how the first had ended. An
        // hour old: not those of somebody who checks a release at the terminal now.
        if (!running(st, Instant.now())) removeCopies(Duration.ofHours(1));
        String pid = st.getOrDefault("pid", ""), step = st.getOrDefault("step", "");
        if (!"running".equals(st.get("state")) || !"upgrade".equals(st.get("command")) || "rollback".equals(step)
                || pid.isEmpty() || alive(pid)) return;
        boolean arrived = current.equals(st.get("version")), before = current.equals(st.get("from"));
        if (arrived == before) return;
        st.put("state", arrived ? "done" : "failed");
        if (arrived) st.put("step", "done");
        st.put("pid", "");
        st.put("updated", String.valueOf(Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)));
        String message = "interrupted at " + step + (arrived ? "; " + current + " started by itself and runs"
                : "; nothing was changed, " + current + " runs");
        st.put("message", message);
        StringBuilder text = new StringBuilder();
        for (String k : KEYS) text.append(k).append('=').append(st.getOrDefault(k, "")).append('\n');
        removeCopies(Duration.ZERO);
        try {
            replaceStatus(text.toString());
            LOGGER.info("[PanelUpdate] DONE: the update to " + st.get("version") + ", " + message);
        } catch (IOException e) {
            LOGGER.warning("[PanelUpdate] The interrupted update's state not written: " + e.getMessage());
        }
    }

    /** Where the program copies the release it installs, and the mailbox's password it signs in with to try the webmail. A variable only for the tests. */
    static Path temporary = Path.of("/var/tmp");
    private static final Pattern COPY = Pattern.compile("(daemoxcp-mail-update|panel-upgrade)\\.[A-Za-z0-9]{6}");

    /**
     * The release's copy that the interrupted program had no time to remove, 30 MB each time (23/12/2026): only a folder
     * with that program's name, of this user, {@code older} than this start, and only the files in it. Anything else in it
     * stays, and the folder with it.
     */
    private static void removeCopies(Duration older) {
        // Asked of a new handle: the clock is set right at a boot, FreeBSD then moves every process's start with it, and the
        // JVM's own handle, which remembers the one from before, answers nothing any more (measured on 23/12/2026).
        Instant start = ProcessHandle.of(ProcessHandle.current().pid()).flatMap(h -> h.info().startInstant()).orElse(Instant.EPOCH).minus(older);
        try (java.nio.file.DirectoryStream<Path> all = Files.newDirectoryStream(temporary, f -> COPY.matcher(f.getFileName().toString()).matches())) {
            for (Path folder : all) {
                try {
                    PosixFileAttributes a = Files.readAttributes(folder, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (!a.isDirectory() || !a.owner().getName().equals(System.getProperty("user.name")) || !a.lastModifiedTime().toInstant().isBefore(start)) continue;
                    try (java.nio.file.DirectoryStream<Path> files = Files.newDirectoryStream(folder)) {
                        for (Path f : files) if (Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) Files.delete(f);
                    }
                    Files.delete(folder);
                } catch (IOException | java.nio.file.DirectoryIteratorException e) {
                    // One that stays does not keep the others: the order a folder is read in is the disk's, not ours.
                    LOGGER.warning("[PanelUpdate] The interrupted update's copy of the release not removed: " + e.getMessage());
                }
            }
        } catch (IOException | java.nio.file.DirectoryIteratorException e) {
            LOGGER.warning("[PanelUpdate] The interrupted updates' copies of the release not looked for: " + e.getMessage());
        }
    }

    /**
     * Writes {@code content} at {@code target} with a rename (a new file: whoever has the old one open keeps reading
     * it), root:wheel 0755. False if it was already so.
     */
    static boolean install(Path target, byte[] content) throws IOException {
        if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && Arrays.equals(Files.readAllBytes(target), content)
                && rightsOk(target)) return false;
        Path tmp = TemporaryFiles.file(target.getParent(), "." + target.getFileName() + ".", ".tmp");
        try {
            Files.write(tmp, content);
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rwxr-xr-x"));
            if (root()) {
                var users = tmp.getFileSystem().getUserPrincipalLookupService();
                Files.setOwner(tmp, users.lookupPrincipalByName("root"));
                Files.setAttribute(tmp, "posix:group", users.lookupPrincipalByGroupName("wheel"));
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
        return true;
    }

    /** rwxr-xr-x, and root's when the panel is root: nobody else may change what root will run. */
    static boolean rightsOk(Path p) throws IOException {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!PosixFilePermissions.toString(a.permissions()).equals("rwxr-xr-x")) return false;
        return !root() || ("root".equals(a.owner().getName()) && "wheel".equals(a.group().getName()));
    }

    private static boolean root() {
        return "root".equals(System.getProperty("user.name"));
    }

    // ===================== where it is =====================

    /** The last state the script wrote, key by key, only the known keys with printable values; empty if none. */
    static Map<String, String> readStatus(Path file) {
        Map<String, String> m = new LinkedHashMap<>();
        try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 16 * 1024) return m;
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String k = line.substring(0, eq), v = line.substring(eq + 1);
                if (KEYS.contains(k) && v.matches("[\\x20-\\x7E]{0,1000}")) m.putIfAbsent(k, v);
            }
        } catch (IOException e) {
            return new LinkedHashMap<>();
        }
        return m;
    }

    /**
     * Running: the script wrote "running" and its process is still there; or the panel has just started it and the
     * script has not written its own state yet (no pid, written less than {@link #STARTING} ago).
     */
    static boolean running(Map<String, String> st, Instant now) {
        if (!"running".equals(st.get("state"))) return false;
        String pid = st.getOrDefault("pid", "");
        if (!pid.isEmpty()) return alive(pid);
        try {
            Instant at = Instant.parse(st.getOrDefault("updated", ""));
            return !at.isAfter(now.plusSeconds(5)) && at.plus(STARTING).isAfter(now);
        } catch (java.time.format.DateTimeParseException e) {
            return false;
        }
    }

    /** The process that wrote "running" is still there, and it is the update script. */
    static boolean alive(String pid) {
        if (pid == null || !pid.matches("[0-9]{1,10}")) return false;
        return ProcessHandle.of(Long.parseLong(pid)).filter(ProcessHandle::isAlive)
                .map(h -> h.info().commandLine().map(c -> c.contains("daemoxcp-mail-update")).orElse(true))
                .orElse(false);
    }

    /**
     * For the Updates page: whether the program is there, whether an update is running, the last one (running,
     * done, failed, rolled_back, rollback_failed, or interrupted when its process is gone), and whether the
     * button can be pressed now (canInstall), or why not (notNow, a code the page translates).
     */
    public static JSONObject status() {
        JSONObject r = new JSONObject().put("success", true).put("installed", Files.isExecutable(script));
        Map<String, String> st = readStatus(stateDir.resolve(STATUS_NAME));
        boolean running = false;
        if (!st.isEmpty()) {
            JSONObject last = new JSONObject();
            st.forEach((k, v) -> { if (!"pid".equals(k)) last.put(camel(k), v); });
            if ("running".equals(st.get("state"))) {
                if (running(st, Instant.now())) running = true;
                else last.put("state", "interrupted");
            }
            r.put("last", last);
        }
        r.put("running", running);
        String why = notNow(running, ReleaseCheck.available());
        r.put("canInstall", why == null);
        if (why != null) r.put("notNow", why);
        return r;
    }

    private static String camel(String k) {
        int i = k.indexOf('_');
        return i < 0 ? k : k.substring(0, i) + Character.toUpperCase(k.charAt(i + 1)) + k.substring(i + 2);
    }

    /** Why the button cannot be pressed now, or null. */
    static String notNow(boolean running, JSONObject newest) {
        if (running) return "running";
        if (newest == null) return "nothing_newer";
        if (!Files.isExecutable(script)) return "not_installed";
        if (!new File(daemon).canExecute()) return "no_daemon";
        if (PackageQueue.planNotNow() != null) return "package_job";
        if (VersionJump.halfWay()) return "jump";
        if (ServerReboot.interrupted() != null) return "package_job";
        return null;
    }

    // ===================== the button =====================

    /**
     * "Install": the release {@code version}, which must be the one {@link ReleaseCheck} found newer. The script is
     * started detached and the answer comes at once; the page follows {@link #status()}.
     */
    public static JSONObject start(String version) {
        return start(version, ReleaseCheck.available());
    }

    /** {@link #start(String)} with the release the check found newer ({@code newest}, null if none). */
    static JSONObject start(String version, JSONObject newest) {
        JSONObject no = new JSONObject().put("success", false);
        if (version == null || !VERSION.matcher(version).matches()) return no.put("error", "bad_version");
        if (newest == null || !version.equals(newest.optString("version"))) return no.put("error", "not_newest");
        Map<String, String> st = readStatus(stateDir.resolve(STATUS_NAME));
        String why = notNow(running(st, Instant.now()), newest);
        if (why != null) return no.put("error", why);
        try {
            writeStarting(version, newest.optString("current", ""));
            Path log = launch(version);
            LOGGER.info("[PanelUpdate] Update to " + version + " started detached, log " + log);
            return new JSONObject().put("success", true).put("version", version).put("log", log.toString());
        } catch (IOException e) {
            LOGGER.warning("[PanelUpdate] Cannot start the update to " + version + ": " + e.getMessage());
            return no.put("error", "cannot_start");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return no.put("error", "cannot_start");
        }
    }

    /**
     * The state the page reads until the script writes its own: running, at the first step, without a pid. Without it
     * the page, asking a moment after the button, would read the last update's outcome and offer the button again.
     */
    static void writeStarting(String version, String from) throws IOException {
        Files.createDirectories(stateDir);
        Files.setPosixFilePermissions(stateDir, PosixFilePermissions.fromString("rwx------"));
        String text = "state=running\nstep=download\ncommand=upgrade\nversion=" + version + "\nfrom="
                + (VERSION.matcher(from).matches() ? from : "") + "\nwork=\nboot_environment=\npid=\nupdated="
                + Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS) + "\nmessage=started from the panel\n";
        replaceStatus(text);
    }

    /** The state file, whole or not at all, readable by root only. */
    private static void replaceStatus(String text) throws IOException {
        Path tmp = TemporaryFiles.file(stateDir, ".panel-update.", ".tmp");
        try {
            Files.writeString(tmp, text, StandardCharsets.UTF_8);
            Files.move(tmp, stateDir.resolve(STATUS_NAME), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * For a test server only: the release taken from a folder and trusted with a test key, given to the panel's Java
     * by root (rc.conf: daemoxcp_mail_opts="-Ddaemoxcp.mail.update.source=DIR -Ddaemoxcp.mail.update.trustKey=FILE").
     * Both, or nothing: a real server downloads from GitHub and trusts only the key written in the script.
     */
    static List<String> testOptions() {
        String source = System.getProperty("daemoxcp.mail.update.source", ""), key = System.getProperty("daemoxcp.mail.update.trustKey", "");
        if (source.isBlank() || key.isBlank()) return List.of();
        return List.of("--source", source, "--trust-key", key);
    }

    /** daemon(8), the script and its two words: "upgrade --version V". Returns its log. */
    static Path launch(String version) throws IOException, InterruptedException {
        Files.createDirectories(stateDir);
        Files.setPosixFilePermissions(stateDir, PosixFilePermissions.fromString("rwx------"));
        prune();
        Path log = stateDir.resolve("panel-update-" + STAMP.format(Instant.now()) + ".log");
        if (Files.exists(log, LinkOption.NOFOLLOW_LINKS)) throw new IOException("an update started in this same second: " + log);
        Files.createFile(log, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        List<String> cmd = new java.util.ArrayList<>(List.of(daemon, "-f", "-o", log.toString(), "-t", "daemoxcp-mail-update",
                "/bin/sh", script.toString(), "upgrade", "--version", version));
        List<String> test = testOptions();
        if (!test.isEmpty()) {
            cmd.addAll(test);
            LOGGER.info("[PanelUpdate] Test release: from " + test.get(1) + ", trusted with " + test.get(3));
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        org.daemoxcp.mail.util.Shell.applyPath(pb);
        pb.environment().put("DAEMOXCP_MAIL_UPDATE_STATE", stateDir.toString());
        pb.environment().put("DAEMOXCP_MAIL_UPDATE_LOCK", lock.toString());
        pb.directory(new File("/"));
        pb.redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null")));
        pb.redirectErrorStream(true);
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        Process p = pb.start();
        if (!p.waitFor(20, java.util.concurrent.TimeUnit.SECONDS)) {
            org.daemoxcp.mail.util.ProcessStop.force(p);
            throw new IOException(daemon + " did not answer");
        }
        if (p.exitValue() != 0) throw new IOException(daemon + " exited " + p.exitValue());
        return log;
    }

    /** The logs of past updates beyond the newest {@link #KEEP}. */
    static void prune() {
        try (var files = Files.list(stateDir)) {
            List<Path> logs = files.filter(f -> f.getFileName().toString().matches("panel-update-[0-9-]+\\.log")).sorted().toList();
            for (int i = 0; i < logs.size() - KEEP; i++) Files.deleteIfExists(logs.get(i));
        } catch (IOException e) {
            LOGGER.fine("[PanelUpdate] old logs not pruned: " + e.getMessage());
        }
    }
}
