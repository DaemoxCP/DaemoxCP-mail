package org.daemoxcp.mail.security;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.daemoxcp.mail.util.DiskCopy;
import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * acme.sh with its own user.
 *
 * <p>Requesting a certificate does not need root: you talk to the CA, write a file or a DNS record, receive the
 * certificate. Root is needed only afterwards, to put it where Postfix, Dovecot and nginx read it and to reload them.
 * acme.sh, instead, is a nine-thousand-line shell program that reads the answers from the network, and it has already
 * happened that it executed them: before 3.0.6 an ACME server could make it execute commands through an {@code eval}
 * (CVE-2023-38198, exploited in June 2023). As root, those commands had the machine.
 *
 * <p>So acme.sh comes from the security/acme.sh package, which creates the {@code acme} user (uid 169) with its home in
 * /var/db/acme and installs the program in /usr/local/sbin, updated with the other packages. The panel runs it as acme
 * (AcmeSh), and root never writes or reads a file in acme's folders: acme could put a link there to anything of root's.
 *
 * <p>The HTTP challenge: acme cannot open port 80, so the panel opens it for the duration of the order ({@link
 * Challenge}) and answers each challenge with its key authorization, the token and the account key's thumbprint (RFC
 * 8555 8.3): acme.sh's stateless mode, in which acme.sh writes no file and the panel reads none.
 *
 * <p>Renewals are done by the panel, once a day: acme.sh's own cron is not used.
 *
 * <p>At startup ({@link #ensureAtBoot()}) a server installed before the package moves away from /root/.acme.sh: the
 * package is installed, acme.sh's line is removed from root's cron, and /root/.acme.sh gets another name (it is not
 * deleted: its keys are inside). Nothing is copied into acme's home: every order makes a new key (AcmeKeys), and the
 * account is registered again at the first order. At the first step that fails everything is put back, and a later
 * start tries again; until then the panel orders nothing (AcmeSh.notMovedYet).
 */
public final class AcmeUser {

    private static final Logger LOGGER = Logger.getLogger(AcmeUser.class.getName());

    public static final String USER = "acme";
    public static final String BASE = "/var/db/acme";
    public static final String HOME = BASE + "/.acme.sh";
    public static final String CERT_HOME = BASE + "/certs";
    public static final String SCRIPT = "/usr/local/sbin/acme.sh";
    public static final String PACKAGE = "security/acme.sh";
    /** Where the previous installation put it, as root. */
    public static final String OLD_HOME = "/root/.acme.sh";
    /** The name /root/.acme.sh takes after the migration: it stays, but nobody runs it any more. */
    public static final String MOVED_HOME = OLD_HOME + ".moved-to-var-db-acme";
    static final String BACKUP_DIR = "/var/db/daemoxcp-mail/service-users-backup";

    private AcmeUser() {}

    // ===================== where acme.sh lives =====================

    /** The program, its folders and whether it runs as acme: what the page of the paths and ServiceUsers show. */
    public record Layout(String script, String home, String certHome, boolean asAcme) {}

    /**
     * What there is on this machine. /root/.acme.sh with the program inside means that the migration has not happened
     * yet (or did not succeed). null: acme.sh is not there.
     */
    public static Layout layout() {
        if (Files.isRegularFile(Path.of(OLD_HOME, "acme.sh"), LinkOption.NOFOLLOW_LINKS))
            return new Layout(OLD_HOME + "/acme.sh", OLD_HOME, OLD_HOME, false);
        if (Files.isRegularFile(Path.of(SCRIPT)) && userExists())
            return new Layout(SCRIPT, HOME, CERT_HOME, true);
        return null;
    }

    static boolean userExists() {
        return Shell.run(Duration.ofSeconds(10), "pw", "usershow", USER).success();
    }

    // ===================== the HTTP challenge on port 80 =====================

    /**
     * Port 80 for the duration of an order: {@code /.well-known/acme-challenge/TOKEN} answered with
     * {@code TOKEN.THUMBPRINT}, the key authorization Let's Encrypt expects (RFC 8555 8.1 and 8.3), and nothing else.
     * The token is made of base64url characters: anything else is a 404. No file is read: the answer is computed, so
     * nothing of acme's (a link, a file it wrote) is ever opened by root. It closes by itself at the end of the try.
     */
    public static final class Challenge implements AutoCloseable {
        private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{1,256}");
        static final String PREFIX = "/.well-known/acme-challenge/";
        /** The port Let's Encrypt connects to; the tests give Pebble's. */
        static int port = 80;
        private final HttpServer server;

        private Challenge(HttpServer server) { this.server = server; }

        /** Port 80 answering for the account with this thumbprint (43 base64url characters, from AcmeSh.register). */
        public static Challenge open(String thumbprint) throws IOException {
            return open(port, thumbprint);
        }

        static Challenge open(int port, String thumbprint) throws IOException {
            if (!AcmeOrder.challengeValue(thumbprint)) throw new IllegalArgumentException("not a thumbprint");
            HttpServer s = HttpServer.create(new InetSocketAddress(port), 16);
            s.createContext("/", ex -> answer(ex, thumbprint));
            s.setExecutor(null);
            s.start();
            return new Challenge(s);
        }

        private static void answer(HttpExchange ex, String thumbprint) throws IOException {
            try (ex) {
                String path = ex.getRequestURI().getRawPath();
                boolean get = "GET".equals(ex.getRequestMethod()) || "HEAD".equals(ex.getRequestMethod());
                String token = path != null && path.startsWith(PREFIX) ? path.substring(PREFIX.length()) : "";
                if (!get || !TOKEN.matcher(token).matches()) {
                    ex.sendResponseHeaders(404, -1);
                    return;
                }
                byte[] body = (token + "." + thumbprint).getBytes(StandardCharsets.US_ASCII);
                ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
                boolean head = "HEAD".equals(ex.getRequestMethod());
                ex.sendResponseHeaders(200, head ? -1 : body.length);
                if (!head) try (OutputStream o = ex.getResponseBody()) { o.write(body); }
            }
        }

        @Override public void close() { server.stop(0); }
    }

    // ===================== the boot migration =====================

    enum Outcome { NOTHING, NOT_YET, BOTH_PLACES, DONE, ROLLED_BACK }

    record Report(Outcome outcome, String detail) {}

    /** Where things are: fixed on the server, temporary folders in the test. */
    record Places(Path oldHome, Path movedHome, Path backupDir) {
        static Places real() {
            return new Places(Path.of(OLD_HOME), Path.of(MOVED_HOME), Path.of(BACKUP_DIR));
        }
    }

    /** What is needed from pkg and cron, kept separate so it can be tested without touching them. */
    interface Services {
        /** The program of the package and the acme user are there. */
        boolean packageInstalled();
        Shell.Result installPackage();
        /** Root's cron, "" if it has none, null if it cannot be read. */
        String rootCrontab();
        boolean writeRootCrontab(String content);
    }

    public static void ensureAtBoot() {
        try {
            Report r = migrate(Places.real(), new RealServices());
            if (r.outcome() == Outcome.NOTHING) return;
            String line = "[AcmeUser] " + r.outcome() + ": " + r.detail();
            if (r.outcome() == Outcome.BOTH_PLACES) LOGGER.info(org.daemoxcp.mail.system.AsItIs.line("AcmeUser", r.detail()));
            else if (r.outcome() == Outcome.DONE) LOGGER.info(line);
            else LOGGER.warning(line);
        } catch (Throwable t) {
            LOGGER.warning("[AcmeUser] failed: " + t);
        }
    }

    static Report migrate(Places at, Services sv) {
        if (!Files.isDirectory(at.oldHome(), LinkOption.NOFOLLOW_LINKS)) return new Report(Outcome.NOTHING, "");
        if (Files.exists(at.movedHome(), LinkOption.NOFOLLOW_LINKS))
            return new Report(Outcome.BOTH_PLACES, "both " + at.oldHome() + " and " + at.movedHome() + " exist: nothing moved");

        if (!sv.packageInstalled()) {
            Shell.Result r = sv.installPackage();
            if (!sv.packageInstalled())
                return new Report(Outcome.NOT_YET, "cannot install " + PACKAGE + " (" + r.outputTrim().lines().reduce((a, b) -> b).orElse("")
                        + "): no certificate is ordered until a later start installs it");
        }

        String crontabBefore = sv.rootCrontab();
        if (crontabBefore == null) return new Report(Outcome.ROLLED_BACK, "cannot read root's crontab: nothing moved, retrying at the next start");
        String crontabAfter = withoutAcmeCron(crontabBefore, at.oldHome().toString());
        boolean cronChanged = !crontabAfter.equals(crontabBefore);
        if (cronChanged) {
            backup(at, "root-crontab", crontabBefore);
            if (!sv.writeRootCrontab(crontabAfter) || !crontabAfter.equals(sv.rootCrontab()))
                return putBack(sv, crontabBefore, "cannot rewrite root's crontab");
        }
        try {
            Files.move(at.oldHome(), at.movedHome());
        } catch (IOException | RuntimeException e) {
            return cronChanged ? putBack(sv, crontabBefore, at.oldHome() + " not renamed: " + e)
                    : new Report(Outcome.ROLLED_BACK, at.oldHome() + " not renamed: " + e + "; nothing changed");
        }
        return new Report(Outcome.DONE, "acme.sh runs as " + USER + " from " + HOME + " (its account is registered again at the"
                + " first order), root's crontab no longer runs it, the old folder is " + at.movedHome() + " (it can be deleted)");
    }

    private static Report putBack(Services sv, String crontabBefore, String why) {
        String now = sv.rootCrontab();
        boolean back = crontabBefore.equals(now) || sv.writeRootCrontab(crontabBefore);
        return new Report(Outcome.ROLLED_BACK, why + "; everything put back, retrying at the next start"
                + (back ? "" : " EXCEPT: root's crontab not put back"));
    }

    /** Root's cron without the line with which acme.sh ran itself from /root (--cron --home ...). */
    static String withoutAcmeCron(String crontab, String oldHome) {
        List<String> keep = crontab.lines()
                .filter(l -> l.trim().startsWith("#") || !(l.contains(oldHome) && l.contains("--cron")))
                .toList();
        if (keep.size() == crontab.lines().count()) return crontab;
        String s = String.join("\n", keep);
        return keep.isEmpty() ? "" : crontab.endsWith("\n") ? s + "\n" : s;
    }

    private static void backup(Places at, String name, String content) {
        try {
            Path dir = at.backupDir().resolve("acme-" + LocalDate.now(ZoneOffset.UTC));
            Files.createDirectories(dir);
            DiskCopy.write(dir.resolve(name), org.daemoxcp.mail.util.FileText.bytes(content));
        } catch (IOException e) {
            LOGGER.warning("[AcmeUser] cannot keep a copy of " + name + ": " + e.getMessage());
        }
    }

    // ===================== the real services =====================

    private static final class RealServices implements Services {
        private static final Duration SHORT = Duration.ofSeconds(20);

        @Override public boolean packageInstalled() {
            return Files.isRegularFile(Path.of(SCRIPT)) && userExists();
        }

        @Override public Shell.Result installPackage() {
            return Shell.run(Duration.ofMinutes(10), "pkg", "install", "-y", PACKAGE);
        }

        @Override public String rootCrontab() {
            try {
                // Through a file: what a program writes is read as UTF-8, and a letter of another kind in somebody's own line would be lost.
                Path tmp = TemporaryFiles.file(TemporaryFiles.system(), "daemoxcp-mail-crontab", "");
                try {
                    Shell.Result r = Shell.run(SHORT, "/bin/sh", "-c", "exec crontab -l -u root > \"$1\"", "sh", tmp.toString());
                    if (r.success()) return org.daemoxcp.mail.util.FileText.read(tmp);
                    // Without a cron for root, crontab exits 1 and says so.
                    return r.output().contains("no crontab") ? "" : null;
                } finally {
                    Files.deleteIfExists(tmp);
                }
            } catch (IOException e) {
                return null;
            }
        }

        @Override public boolean writeRootCrontab(String content) {
            try {
                Path tmp = TemporaryFiles.file(TemporaryFiles.system(), "daemoxcp-mail-crontab", "");
                try {
                    Files.write(tmp, org.daemoxcp.mail.util.FileText.bytes(content.endsWith("\n") || content.isEmpty() ? content : content + "\n"));
                    return Shell.run(SHORT, "crontab", "-u", "root", tmp.toString()).success();
                } finally {
                    Files.deleteIfExists(tmp);
                }
            } catch (IOException e) {
                return false;
            }
        }
    }
}
