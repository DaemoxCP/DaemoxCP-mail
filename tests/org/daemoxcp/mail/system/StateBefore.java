package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * Puts one part of a throwaway server back as the panel's older versions left it, for the tests that start there and that
 * every new installation refuses with STOPPED: only on a clone made to be deleted, as root, with -De2e.vm=yes.
 *   rspamd     redis on port 6379, clamd's socket open, the controller without a password (RspamdBackendsE2ETest)
 *   php        the webmail's pool without the limit, config.inc.php without cipher_method (PhpRoundcubeE2ETest)
 *   lmtp       Dovecot's lmtp on port 24 and Postfix on it (LmtpSocketE2ETest)
 *   home       every mailbox's Dovecot home in the mail root (DovecotHomeE2ETest)
 *   dovecot23  Dovecot 2.3 from the catalog in place of 2.4, with the configuration the panel writes for it
 *              (Dovecot24MoveE2ETest)
 * From the panel's folder:
 *   java -De2e.vm=yes -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.system.StateBefore rspamd
 */
public class StateBefore {

    private static final Path DOVECOT = Path.of("/usr/local/etc/dovecot");

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm")) || !"root".equals(System.getProperty("user.name")) || args.length != 1) {
            System.out.println("Only with -De2e.vm=yes, as root, on a throwaway clone, with the part to put back.");
            System.exit(2);
        }
        switch (args[0]) {
            case "rspamd" -> rspamd();
            case "php" -> php();
            case "lmtp" -> lmtp();
            case "home" -> home();
            case "dovecot23" -> dovecot23();
            default -> throw new IllegalArgumentException("no such part: " + args[0]);
        }
        System.out.println("STATE BEFORE: " + args[0]);
        System.exit(0);
    }

    /** The text with one piece replaced: the piece has to be there, once. */
    private static String replaced(String text, String now, String before, String what) {
        int at = text.indexOf(now);
        if (at < 0 || text.indexOf(now, at + 1) >= 0) throw new IllegalStateException("not found once: " + what);
        return text.substring(0, at) + before + text.substring(at + now.length());
    }

    private static void must(String command) {
        Shell.Result r = Shell.runShell(Duration.ofSeconds(900), command);
        if (!r.success()) throw new IllegalStateException(command + ": exit " + r.exitCode() + "\n" + r.outputTrim());
    }

    private static void rspamd() throws Exception {
        RspamdBackendsE2ETest.redisBefore(Files.readString(Path.of(RedisSocket.REDIS_CONF + ".sample")), "servers = \"127.0.0.1\";\n");
        String clamd = Files.readString(ClamdSocket.CLAMD_CONF);
        RspamdBackendsE2ETest.clamdBefore(clamd.replaceAll("(?m)^LocalSocket(Group|Mode)\\s.*\\n", ""));
        RspamdBackendsE2ETest.controllerBefore();
    }

    private static void php() throws Exception {
        PhpHardening.Services php = PhpHardening.real();
        String pool = Files.readString(PhpHardening.POOL);
        php.write(PhpHardening.POOL, pool.replace(PhpHardening.LIMIT_COMMENT, "").replace(PhpHardening.LIMIT, ""));
        String config = Files.readString(RoundcubeCipher.CONFIG);
        int from = config.indexOf("$config['des_key']"), last = config.indexOf("$config['cipher_method']");
        if (from < 0 || last < from) throw new IllegalStateException("config.inc.php is not the panel's");
        String key = RoundcubeCipher.newKey().substring(0, 24);
        // Written over the file there is: its owner and mode stay
        Files.writeString(RoundcubeCipher.CONFIG, config.substring(0, from) + "$config['des_key'] = '" + key + "';\n"
                + config.substring(config.indexOf('\n', last) + 1));
        php.fpmReload();
    }

    private static void lmtp() throws Exception {
        LmtpSocket.Services real = LmtpSocket.real();
        String master = Files.readString(LmtpSocket.MASTER_CONF), main = Files.readString(LmtpSocket.DOVECOT_CONF);
        boolean v24 = main.contains("dovecot_config_version");
        real.write(LmtpSocket.MASTER_CONF, replaced(master, LmtpSocket.NEW, v24 ? LmtpSocket.OLD24 : LmtpSocket.OLD23, "the lmtp block"));
        real.write(LmtpSocket.DOVECOT_CONF, replaced(main, LmtpSocket.UIDS_RANGE, LmtpSocket.UIDS, "last_valid_uid"));
        must("service dovecot restart");
        if (!real.setTransport(LmtpSocket.OLD_TRANSPORT)) throw new IllegalStateException("Postfix refused the transport of before");
    }

    private static void home() throws Exception {
        String conf = Files.readString(DovecotHome.authSql);
        boolean v24 = conf.contains(DovecotHome.NEW24);
        String now = v24 ? DovecotHome.NEW24 : DovecotHome.NEW23;
        Files.writeString(DovecotHome.authSql, replaced(conf, now, now.substring(0, now.length() - ("/" + DovecotHome.DIR).length()), "the home"));
        must("service dovecot reload");
    }

    /** As a server installed from a catalog without 2.4: the packages, the configuration the panel writes for them, its users. */
    private static void dovecot23() throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        org.daemoxcp.mail.Main.dbManager = org.daemoxcp.mail.sqli.dataBaseManager.readOnly();
        java.lang.reflect.Method connect = org.daemoxcp.mail.Main.class.getDeclaredMethod("connectFromConfig");
        connect.setAccessible(true);
        String noMysql = (String) connect.invoke(null);
        if (noMysql != null) throw new IllegalStateException("MySQL: " + noMysql);
        Path aside = Files.createTempDirectory(Path.of("/root"), "dovecot-2.4-before.");
        must("service dovecot stop; pkg unlock -qy $(pkg query %n | grep '^dovecot24-'); pkg delete -fy $(pkg query %n | grep '^dovecot24-')");
        // Nothing of 2.4 stays beside what 2.3 reads
        must("cp -Rp " + DOVECOT + "/. " + aside + "/ && find " + DOVECOT + " -mindepth 1 -delete");
        must("env ASSUME_ALWAYS_YES=yes pkg install -y dovecot-mysql dovecot-pigeonhole-mysql && pkg lock -qy dovecot-mysql dovecot-pigeonhole-mysql");
        // What the panel makes once and only reads after: the master user's file, the certificate's parameters
        must("cd " + aside + " && for f in *; do case \"$f\" in dovecot.conf|dovecot-sql.conf|conf.d) ;; *) [ -e " + DOVECOT + "/\"$f\" ] || cp -Rp \"$f\" "
                + DOVECOT + "/; ;; esac; done");
        java.util.Map<String, String> password = java.util.Map.of("DB_PASS", UpdateManager.panelDbPassword());
        Path script = Files.createTempFile(Path.of("/root"), "dovecot-2.3-config.", ".sh");
        Files.writeString(script, "#!/bin/sh\nset -e\n" + org.daemoxcp.mail.scripts.DovecotConfig.fromPanelConfig().scriptFragment() + "\n");
        UpdateManager.Job job = new UpdateManager.Job("state-before", "dovecot_config");
        int code = UpdateManager.runLoggedWith(job, "sh \"$1\"", 300, null, password, script.toString());
        Files.delete(script);
        if (code != 0) throw new IllegalStateException("the 2.3 configuration: exit " + code + "\n" + job.toJson());
        must("service dovecot start");
        MailDbUsers.ensureAtBoot();
        Pop3.ensureAtBoot();
        System.out.println(LmtpSocket.alignPostfix());
        SieveBinaries.refreshNow();
        must("doveconf -n > /dev/null");
        if (!Files.readString(DOVECOT.resolve("dovecot.conf"), StandardCharsets.UTF_8).contains("2.3")) System.out.println("(dovecot.conf does not name 2.3)");
    }
}
