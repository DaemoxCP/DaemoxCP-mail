package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.FileText;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The plaintext copy of the Cloudflare token that acme.sh kept for itself: removed.
 *
 * When the challenge went through acme.sh's Cloudflare module (dns_cf), acme.sh saved the token it received
 * (SAVED_CF_Token, and SAVED_CF_Account_ID) in its account.conf. Seen on the production server on 2026-11-17, in
 * /var/db/acme/.acme.sh/account.conf, after the one in the database had been encrypted: a token that writes the DNS of
 * every zone of the account, in plaintext on disk. acme.sh no longer gets the token (the panel writes the records
 * itself: AcmeDns), so no new copy is made; the start removes the ones written before.
 *
 * Only the SAVED_CF_ lines are removed; the rest of the file stays as it was. acme's own file is changed as acme
 * (sed run by acme: root never writes in acme's folders, where acme could put a link to a file of root's); the copy in
 * root's old folder (/root/.acme.sh, renamed by AcmeUser) by root, written alongside and renamed into place. A file that
 * is a link, or has several names, is left alone and reported.
 */
public final class AcmeCloudflareCopy {

    private static final Logger LOGGER = Logger.getLogger(AcmeCloudflareCopy.class.getName());

    /** A line of account.conf with a copy saved by the Cloudflare module. */
    static final Pattern SAVED = Pattern.compile("(?m)^SAVED_CF_([A-Za-z_]+)=.*(?:\\r?\\n|$)");

    /** {@code LINK}: somebody's, and it stays so. */
    enum Outcome { NOTHING, DONE, LINK, LEFT }

    record Report(Outcome outcome, String detail) {}

    private AcmeCloudflareCopy() {}

    static Report forget(Path accountConf) throws IOException {
        if (!Files.exists(accountConf, LinkOption.NOFOLLOW_LINKS)) return new Report(Outcome.NOTHING, "");
        if (!SafeOwnership.safeToChange(accountConf) || Files.isDirectory(accountConf, LinkOption.NOFOLLOW_LINKS))
            return new Report(Outcome.LINK, accountConf + " is a link or has more than one name: left as it is");
        String text = FileText.read(accountConf);
        Matcher m = SAVED.matcher(text);
        List<String> keys = new ArrayList<>();
        while (m.find()) keys.add("SAVED_CF_" + m.group(1));
        if (keys.isEmpty()) return new Report(Outcome.NOTHING, "");
        Path next = accountConf.resolveSibling("." + accountConf.getFileName() + ".panel-new");
        try {
            Files.deleteIfExists(next);
            Files.writeString(next, SAVED.matcher(text).replaceAll(""), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            PosixFileAttributes a = Files.readAttributes(accountConf, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            PosixFileAttributeView v = Files.getFileAttributeView(next, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            v.setPermissions(a.permissions());
            v.setOwner(a.owner());
            v.setGroup(a.group());
            Files.move(next, accountConf, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(next);
        }
        return new Report(Outcome.DONE, accountConf + ": removed " + keys);
    }

    /** At startup: the copies written before this version, in acme's home and in root's old folder. */
    public static void ensureAtBoot() {
        report(Path.of(AcmeUser.MOVED_HOME, "account.conf"));
        report(Path.of(AcmeUser.OLD_HOME, "account.conf"));
        if (AcmeSh.installed()) {
            try {
                Report r = forgetAsAcme(AcmeSh.acmeHome().resolve("account.conf"));
                if (r.outcome() != Outcome.NOTHING) {
                    String line = "[AcmeCloudflareCopy] " + r.outcome() + ": " + r.detail();
                    if (r.outcome() == Outcome.LEFT) LOGGER.warning(line);
                    else LOGGER.info(r.outcome() == Outcome.LINK ? org.daemoxcp.mail.system.AsItIs.line("AcmeCloudflareCopy", r.detail()) : line);
                }
            } catch (Throwable t) {
                LOGGER.warning("[AcmeCloudflareCopy] acme's account.conf: " + t);
            }
        }
    }

    /**
     * acme's account.conf without the SAVED_CF_ lines, read and changed as acme. The token is never logged: only the
     * names of the keys.
     */
    static Report forgetAsAcme(Path accountConf) {
        AcmeSh.Run read = AcmeSh.asAcme(java.time.Duration.ofSeconds(30), "/usr/bin/head", "-c", String.valueOf(AcmeKeys.MAX_FILE + 1), accountConf.toString());
        if (!read.ok()) return new Report(Outcome.NOTHING, "");
        List<String> keys = savedKeys(read.output());
        if (keys.isEmpty()) return new Report(Outcome.NOTHING, "");
        AcmeSh.Run sed = AcmeSh.asAcme(java.time.Duration.ofSeconds(30), "/usr/bin/sed", "-i", "", "-E", "/^SAVED_CF_[A-Za-z_]+=/d", accountConf.toString());
        AcmeSh.Run again = AcmeSh.asAcme(java.time.Duration.ofSeconds(30), "/usr/bin/head", "-c", String.valueOf(AcmeKeys.MAX_FILE + 1), accountConf.toString());
        if (!sed.ok() || !again.ok() || !savedKeys(again.output()).isEmpty())
            return new Report(Outcome.LEFT, accountConf + ": " + keys + " not removed (" + sed.why() + ")");
        return new Report(Outcome.DONE, accountConf + ": removed " + keys);
    }

    /** The names of the SAVED_CF_ keys in an account.conf. Pure. */
    static List<String> savedKeys(String text) {
        List<String> keys = new ArrayList<>();
        Matcher m = SAVED.matcher(text == null ? "" : text);
        while (m.find()) keys.add("SAVED_CF_" + m.group(1));
        return keys;
    }

    private static void report(Path accountConf) {
        try {
            Report r = forget(accountConf);
            if (r.outcome() == Outcome.NOTHING) return;
            String line = "[AcmeCloudflareCopy] " + r.outcome() + ": " + r.detail();
            if (r.outcome() == Outcome.LEFT) LOGGER.warning(line); else LOGGER.info(line);
        } catch (Throwable t) {
            LOGGER.warning("[AcmeCloudflareCopy] " + accountConf + ": " + t);
        }
    }
}
