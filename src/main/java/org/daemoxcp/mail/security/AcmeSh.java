package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * acme.sh, from FreeBSD's package ({@code security/acme.sh}), run as its own user {@code acme}: requesting a certificate
 * needs no root, and in 2023 an ACME server could make acme.sh run commands (CVE-2023-38198).
 *
 * <p>Started without a shell and without the panel's environment: {@code chroot -u acme -g acme -G acme /} with RunAs's
 * environment, then {@code env -i -C /var/db/acme PATH=... HOME=/var/db/acme}, the arguments as an array. Its output is
 * read up to a megabyte; more, or a run past its time, stops acme.sh and every process it started. What it prints is a
 * value from outside (AcmeOrder), and its files are read only as acme ({@link #chain}): root never opens a file in a
 * folder acme writes. It never sees a key or a token: root makes the key and its request (AcmeKeys), the panel writes
 * the DNS records (AcmeDns).
 *
 * <p>Never as root: an installation that still has acme.sh in /root (moved by AcmeUser at the start) is "not moved yet"
 * until a start has moved it.
 */
public final class AcmeSh {

    private static final Logger LOGGER = Logger.getLogger(AcmeSh.class.getName());

    private AcmeSh() {}

    public static final String USER = AcmeUser.USER;
    /** The answer DNS manual mode needs to go on (acme.sh prints the records, someone else writes them). */
    static final String MANUAL = "--yes-I-know-dns-manual-mode-enough-go-ahead-please";

    /** acme's home, made by the package (acme:acme). */
    static Path home = Path.of(AcmeUser.BASE);
    /** Let's Encrypt's production directory, on every command; the tests give Pebble's. */
    static String server = "https://acme-v02.api.letsencrypt.org/directory";
    /** The CA bundle for the server's TLS: null, the system's; the tests give Pebble's. */
    static String caBundle = null;
    /** The program the package installs. The tests put another in its place. */
    static Path program = Path.of(AcmeUser.SCRIPT);
    /** Where an installation before the package kept acme.sh, as root: while it is there, nothing runs. */
    static Path oldProgram = Path.of(AcmeUser.OLD_HOME, "acme.sh");

    /** The most acme.sh may print, and the most a chain read as acme may be. */
    static final int MAX_OUTPUT = 1 << 20;

    static Path acmeHome() { return home.resolve(".acme.sh"); }
    static Path certHome() { return home.resolve("certs"); }

    /** acme's folder of a name's certificate (EC keys only: acme.sh calls it {@code <name>_ecc}). */
    static Path folder(String host) {
        if (!name(host)) throw new IllegalArgumentException("not a host name");
        return certHome().resolve(host.toLowerCase(java.util.Locale.ROOT) + "_ecc");
    }

    /** A host name with at least one dot, as a certificate's names are. Pure. */
    static boolean name(String host) {
        return host != null && host.indexOf('.') > 0 && InputValidator.isValidHostname(host);
    }

    /**
     * The account acme.sh keeps for {@link #server}: the file it writes when the registration succeeds, in
     * {@code ca/<host>/<path>} (acme.sh drops the port: {@code https://localhost:14000/dir} is {@code ca/localhost/dir}).
     */
    static Path accountFile() {
        java.net.URI u = java.net.URI.create(server);
        String path = u.getPath() == null ? "" : u.getPath().replaceAll("/+", "/").replaceFirst("^/", "").replaceFirst("/$", "");
        Path ca = acmeHome().resolve("ca").resolve(String.valueOf(u.getHost()));
        return (path.isEmpty() ? ca : ca.resolve(path)).resolve("account.json");
    }

    /** acme.sh is still root's, in /root: the start moves it (AcmeUser); until then nothing runs. */
    public static boolean notMovedYet() {
        return Files.isRegularFile(oldProgram, LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * True when the package is there, moved: its program, and acme's home acme's. Whose program it is does not matter to
     * root: root never runs it, chroot runs it as acme.
     */
    public static boolean installed() {
        try {
            return !notMovedYet() && Files.isRegularFile(program, LinkOption.NOFOLLOW_LINKS)
                    && Files.isDirectory(home, LinkOption.NOFOLLOW_LINKS)
                    && USER.equals(Files.getOwner(home, LinkOption.NOFOLLOW_LINKS).getName());
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** What acme.sh did. */
    public record Run(int exit, String output, boolean timedOut, boolean tooLong) {
        public boolean ok() { return exit == 0 && !timedOut && !tooLong; }
        /** Why it did not end well, for the log and the page (English: acme.sh's words are English too). */
        public String why() {
            if (timedOut) return "it did not end in its time and was stopped";
            if (tooLong) return "it printed more than a megabyte and was stopped";
            return "exit " + exit;
        }
    }

    /** The environment acme.sh gets after the drop: a PATH and its home, nothing of the panel's. */
    static Map<String, String> environment() {
        Map<String, String> env = new TreeMap<>();
        env.put("PATH", RunAs.PATH);
        env.put("HOME", home.toString());
        return env;
    }

    /** The whole command: chroot to acme, env -i, acme.sh with its folders and the server, then {@code args}. Pure. */
    static List<String> command(List<String> args) {
        List<String> acme = new ArrayList<>(List.of(program.toString(), "--home", acmeHome().toString(),
                "--cert-home", certHome().toString(), "--server", server));
        if (caBundle != null) acme.addAll(List.of("--ca-bundle", caBundle));
        acme.addAll(args);
        return RunAs.argv(USER, USER, RunAs.afterDrop(home.toString(), environment(), acme));
    }

    /** acme.sh with these arguments, as acme, at most {@code timeout}; refused while it is still root's. */
    static Run run(Duration timeout, String... args) {
        if (notMovedYet()) return new Run(-4, "acme.sh is still in " + AcmeUser.OLD_HOME + ": the next start moves it", false, false);
        return bounded(timeout, command(List.of(args)));
    }

    /**
     * acme.sh's account made known to the server before every order ({@code --register-account}): acme.sh registers by
     * itself only when it has no account saved, so a server that no longer knows the saved one would refuse every order.
     * With {@code email} (the installation) the account gets it as its contact; null keeps the one saved.
     */
    public static Run register(String email) {
        return email == null ? run(Duration.ofMinutes(2), "--register-account")
                : run(Duration.ofMinutes(2), "--register-account", "-m", email);
    }

    /**
     * The order for root's request ({@code --signcsr}) in DNS manual mode: exit 3 with the TXT records it needs
     * (AcmeOrder.records), or 0 with the certificate when every name is still validated from an earlier order.
     */
    public static Run orderDns(Path request) {
        return run(Duration.ofMinutes(5), "--signcsr", "--csr", request.toString(), "--dns", MANUAL, "--force");
    }

    /**
     * The order for root's request with the HTTP challenge in acme.sh's stateless mode: acme.sh writes no file, the
     * panel answers each challenge on port 80 with the key authorization (AcmeUser.Challenge, opened by the caller with
     * the account's {@link #thumbprint}), and acme.sh ends with the certificate, or fails.
     */
    public static Run orderHttp(Path request) {
        return run(Duration.ofMinutes(5), "--signcsr", "--csr", request.toString(), "--stateless", "--force");
    }

    private static final java.util.regex.Pattern THUMBPRINT = java.util.regex.Pattern.compile("ACCOUNT_THUMBPRINT='([A-Za-z0-9_-]{43})'");

    /**
     * The account key's thumbprint that {@code --register-account} prints (RFC 7638, base64url of a SHA-256: 43
     * characters), or null when the output has none of that shape.
     */
    public static String thumbprint(Run registered) {
        if (registered == null || !registered.ok()) return null;
        java.util.regex.Matcher m = THUMBPRINT.matcher(registered.output());
        String found = null;
        while (m.find()) {
            if (found != null && !found.equals(m.group(1))) return null;
            found = m.group(1);
        }
        return found;
    }

    /** A DNS order finished once its TXT records are in place: 0 once the certificate is in acme's folder. */
    public static Run finish(String host) {
        return run(Duration.ofMinutes(5), "--renew", "-d", host.toLowerCase(java.util.Locale.ROOT), "--ecc", MANUAL, "--force");
    }

    /**
     * The name's chain as acme.sh wrote it ({@code fullchain.cer}: the certificate, then its issuers), read as acme with
     * {@code head -c}: null when there is none, or it is over a megabyte. Root never opens a file in acme's folders,
     * where acme could put a link to anything of root's.
     */
    public static String chain(String host) {
        Path f = folder(host).resolve("fullchain.cer");
        Run r = asAcme(Duration.ofSeconds(30), "/usr/bin/head", "-c", String.valueOf(MAX_OUTPUT + 1), f.toString());
        if (!r.ok() || r.output().length() > MAX_OUTPUT || !r.output().contains("-----BEGIN CERTIFICATE-----")) return null;
        return r.output();
    }

    /** {@code Le_Webroot='...'} in acme.sh's file of a name: how it validated the name the last time. */
    private static final java.util.regex.Pattern WEBROOT = java.util.regex.Pattern.compile("^Le_Webroot='([A-Za-z0-9_./-]{1,200})'$");

    /**
     * How acme.sh validated the name the last time, as it saved it ({@code Le_Webroot} in {@code <name>.conf}): "dns"
     * for records by hand, "dns_cf" (or another dns_*) for a DNS plugin, a folder or "no" for HTTP. Read as acme, like
     * the chain; null when there is nothing to read. Only for certificates of earlier versions: the panel saves its own.
     */
    public static String savedWebroot(String host) {
        if (!name(host)) return null;
        String h = host.toLowerCase(java.util.Locale.ROOT);
        Run r = asAcme(Duration.ofSeconds(30), "/usr/bin/head", "-c", "65536", folder(h).resolve(h + ".conf").toString());
        if (!r.ok()) return null;
        for (String line : r.output().split("\n")) {
            java.util.regex.Matcher m = WEBROOT.matcher(line.trim());
            if (m.matches()) return m.group(1);
        }
        return null;
    }

    /**
     * The key acme.sh made itself for the name, before root made the keys, removed as acme: once a certificate for root's
     * key is installed, the old key in acme's folder is no longer anybody's.
     */
    public static void removeOwnKey(String host) {
        Path k = folder(host).resolve(host.toLowerCase(java.util.Locale.ROOT) + ".key");
        Run r = asAcme(Duration.ofSeconds(30), "/bin/rm", "-f", "--", k.toString());
        if (!r.ok()) LOGGER.warning("[AcmeSh] the key acme.sh made for " + host + " not removed: " + r.why());
    }

    /** A command as acme, in its home, with its environment. */
    static Run asAcme(Duration timeout, String... command) {
        return bounded(timeout, RunAs.argv(USER, USER, RunAs.afterDrop(home.toString(), environment(), List.of(command))));
    }

    /**
     * A command with its output read up to {@link #MAX_OUTPUT}: past it, or past its time, the process and everything it
     * started are stopped. stdin /dev/null, stderr with stdout, the environment RunAs's (chroot reads nothing of the
     * panel's).
     */
    static Run bounded(Duration timeout, List<String> cmd) {
        ProcessBuilder pb = new ProcessBuilder(new ArrayList<>(cmd));
        Shell.applyPath(pb);
        pb.environment().clear();
        pb.environment().putAll(RunAs.environment());
        pb.redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
        pb.redirectErrorStream(true);
        Process p;
        try {
            p = pb.start();
        } catch (IOException e) {
            return new Run(-2, "not started: " + e.getMessage(), false, false);
        }
        CompletableFuture<byte[]> out = CompletableFuture.supplyAsync(() -> read(p.getInputStream()), READER);
        boolean timedOut = false, tooLong = false;
        byte[] bytes = new byte[0];
        try {
            bytes = out.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            tooLong = bytes.length > MAX_OUTPUT;
        } catch (java.util.concurrent.TimeoutException e) {
            timedOut = true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            timedOut = true;
        } catch (java.util.concurrent.ExecutionException e) {
            bytes = new byte[0];
        }
        if (timedOut || tooLong) stop(p);
        int exit;
        try {
            exit = p.waitFor(timedOut || tooLong ? 5 : 30, TimeUnit.SECONDS) ? p.exitValue() : -1;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            exit = -3;
        }
        if (exit == -1 && !timedOut && !tooLong) {
            stop(p);
            timedOut = true;
        }
        String text = new String(bytes, 0, Math.min(bytes.length, MAX_OUTPUT), StandardCharsets.UTF_8);
        return new Run(exit, text, timedOut, tooLong);
    }

    /** Where each command's output is read: a virtual thread of its own. */
    private static final java.util.concurrent.Executor READER = r -> Thread.ofVirtual().name("acme.sh-output").start(r);

    /** The process and its descendants stopped (acme.sh starts curl and openssl), the deepest first. */
    static void stop(Process p) {
        List<ProcessHandle> all = new ArrayList<>(p.descendants().toList());
        java.util.Collections.reverse(all);
        for (ProcessHandle h : all) h.destroyForcibly();
        p.destroyForcibly();
    }

    /** At most one byte past MAX_OUTPUT: enough to know it was too much. */
    private static byte[] read(InputStream in) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        try {
            int n;
            while ((n = in.read(buf)) > 0) {
                int room = MAX_OUTPUT + 1 - b.size();
                b.write(buf, 0, Math.min(n, room));
                if (b.size() > MAX_OUTPUT) break;
            }
        } catch (IOException ignored) {
            // the process ended or was stopped: what was read is the output
        }
        return b.toByteArray();
    }
}
