package org.daemoxcp.mail.scripts;

/**
 * The whole installation of the mail server on FreeBSD, the only installer the panel runs: written at every start as
 * ./install_scripts/install_mail_server.sh (InstallScripts) and run by the console menu's installation
 * (ServerInstallation) and by the detached reinstallation (Main --reinstall).
 *
 * <ul>
 *   <li>MySQL 8.4 (mysql84-server): the mail database; the panel keeps it on 127.0.0.1 (MysqlListen).</li>
 *   <li>Postfix with the MySQL maps: 25, 587 and 465; SASL through Dovecot; delivery to Dovecot's LMTP socket.</li>
 *   <li>Dovecot (2.4 where the catalog has it, else 2.3) with Pigeonhole: IMAP on 143 and 993, mailboxes in
 *       /var/vmail/domain/user.</li>
 *   <li>Rspamd as Postfix's milter on 127.0.0.1:11332, with Redis (its Unix socket only) and ClamAV (clamd's
 *       socket, for the clamav group).</li>
 *   <li>fail2ban, dig (bind-tools) and the local recursive resolver (LocalResolverScript).</li>
 *   <li>nginx, PHP 8.4 and Roundcube: the webmail.</li>
 *   <li>A self-signed certificate, only until the panel gets a real one (the SSL certificates page).</li>
 * </ul>
 *
 * <p>The script's text is in one class per phase, in the order it runs: MailInstallOpening, MailInstallPackages,
 * MailInstallFirewall, MailInstallDatabase, MailInstallFolders, MailInstallPostfix, MailInstallDovecot,
 * MailInstallSpamFilter, MailInstallWebmail, MailInstallServices.
 */
public class FullMailServerScript {

    public boolean written = false;
    private static final String SCRIPT_PATH = "./install_scripts/install_mail_server.sh";

    /** The packages it installs, by name, without Dovecot's, which it chooses while it runs. */
    public static java.util.List<String> packages() { return MailInstallPackages.packages(); }

    /** The files and folders it writes, for the question asked before it (InstallQuestion) and for the archive it makes. */
    public static java.util.List<String> written() { return java.util.List.of(MailInstallPackages.WRITTEN); }

    /**
     * The script, phase by phase, each part in a class of its own (CLASS-SPLIT.md, stage 4q). Each part is an
     * expression of its own too: when the whole script was one, its fixed parts ended up in a single
     * invokedynamic "recipe", which cannot exceed 64 KB (reached on 2026-11-20).
     */
    private final String data = MailInstallOpening.text()
            + MailInstallPackages.text()
            + MailInstallFirewall.text()
            + MailInstallDatabase.text()
            + MailInstallFolders.text()
            + MailInstallPostfix.text()
            + MailInstallDovecot.text()
            + MailInstallSpamFilter.text()
            + MailInstallWebmail.text()
            + MailInstallServices.text();

    /** Always, all or nothing, with the jar's fingerprint (InstallScripts): never a script from a previous version. */
    public void write_file() {
        this.written = InstallScripts.write(SCRIPT_PATH, this.data);
    }

    public String getScriptContent() {
        return this.data;
    }
}
