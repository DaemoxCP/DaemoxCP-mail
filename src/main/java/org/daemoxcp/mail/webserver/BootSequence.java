package org.daemoxcp.mail.webserver;

import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.integration.RoundcubeSsoManager;
import org.daemoxcp.mail.integration.RspamdManager;
import org.daemoxcp.mail.integration.SieveGenerator;
import org.daemoxcp.mail.monitoring.LogManager;
import org.daemoxcp.mail.monitoring.MailQueueManager;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.security.DkimManager;
import org.daemoxcp.mail.security.DkimRotationScheduler;
import org.daemoxcp.mail.security.DnsRecordsGenerator;
import org.daemoxcp.mail.security.Fail2banManager;

/**
 * What the panel does once it serves, in the root part or alone (SSLMailServer.start): the managers made, the
 * repairs of servers installed earlier, each after what it needs, and the panel's timers started. The order is the
 * point: every comment below says why a step comes where it is, and the tests that check an order read this file.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4i). Made with it, which it holds in server; it holds
 * this in bootSequence.
 */
final class BootSequence {

    private final SSLMailServer server;

    BootSequence(SSLMailServer server) {
        this.server = server;
    }

    void initializeManagers() {
        if (Main.mailDatabase != null && Main.mysqlAvailable) {
            server.dkimManager = new DkimManager(Main.mailDatabase);
            server.cloudflareManager = new org.daemoxcp.mail.security.CloudflareManager(Main.mailDatabase);
            server.dkimManager.setCloudflareManager(server.cloudflareManager);
            server.dnsGenerator = new DnsRecordsGenerator(Main.mailDatabase);
            server.acmeManager = new AcmeManager(Main.mailDatabase);
            server.logManager = new LogManager();
            server.queueManager = new MailQueueManager();
            server.ssoManager = new RoundcubeSsoManager();
            server.ssoManager.setPanelPort(server.port);
            server.fail2banManager = new Fail2banManager();
            server.firewallManager = new org.daemoxcp.mail.security.PfFirewallManager();
            server.rspamdManager = new RspamdManager();
            server.sieveGenerator = new SieveGenerator();

            // The columns of later versions (the login tables are set up by Main before startup)
            ensureSchemaUpgrades();

            // The Cloudflare tokens written in clear text by earlier versions: encrypted, one row at a time, only
            // if nobody changed it in the meantime (CloudflareTokens). After the columns, which create the table.
            org.daemoxcp.mail.security.CloudflareTokens.ensureAtBoot(Main.mailDatabase);

            // Auto-setup Fail2ban: log file + filter + jail + log rotation + reload
            // Idempotent, fail-safe: skips everything if Fail2ban is not installed.
            org.daemoxcp.mail.security.Fail2banAutoSetup.run();

            // pf lets in only what is needed (SSH as before, mail, web, webmail, panel): on the
            // panel's pf.conf, after Fail2banAutoSetup, which adds the anchor and the permaban table to it.
            org.daemoxcp.mail.security.PfPolicy.ensureAtBoot();

            // The public surface on 443 with today's name (daemoxcp-mail-public) on servers
            // installed earlier: nginx, its log, fail2ban's filter and jail, all together or
            // nothing. After Fail2banAutoSetup, which reloads fail2ban on its own.
            org.daemoxcp.mail.system.PublicSurfaceRename.ensureAtBoot();

            // The MTA-STS policy readable by nginx on servers where it was created with the service's
            // permissions (0700 and 0600): nginx answered 403, and MTA-STS did not activate (finding 250).
            // Only permissions, never through links.
            org.daemoxcp.mail.system.PublicPolicyAccess.ensureAtBoot();

            // The signatures of the panel's files in English on servers installed earlier: comment lines
            // only, so no reload. After the rename, which brings the files to today's names.
            org.daemoxcp.mail.system.PanelMarker.ensureAtBoot();

            // The comments that a rename done on the text had damaged in php.ini, nginx.conf,
            // in the permaban list and in the installation scripts: here too, comments only.
            org.daemoxcp.mail.system.CommentRepair.ensureAtBoot();

            // The resolver's forward.conf that earlier versions made immutable: root can change it again.
            org.daemoxcp.mail.system.ForwardConfUnlocked.ensureAtBoot();

            // The backup copies of configuration files beyond the last ten per file: earlier versions did not
            // delete any (on the production server hundreds of pf.conf and of the firewall anchor). After
            // PfPolicy and Fail2banAutoSetup, which can make one (ConfigBackups).
            org.daemoxcp.mail.system.ConfigBackups.ensureAtBoot();
            // And of the Java of before, the last package only.
            org.daemoxcp.mail.system.JavaUpdate.forgetOldCopies();

            // MySQL root with its own password on servers installed before the installer
            // set it: without it, anyone with a user on the machine got in as root. Before
            // everything that later talks to MySQL as root (RoundcubeDbUser, the updater).
            org.daemoxcp.mail.database.MysqlRoot.ensureAtBoot();

            // The Dovecot process that looks up passwords no longer runs as root: it looks them up in MySQL,
            // it does not need root. It is verified with a real lookup, and if that fails it is put back as it
            // was.
            org.daemoxcp.mail.system.DovecotAuthWorker.ensureAtBoot();

            // The Dovecot sockets open to everyone (0666) that the panel does not use: indexer, imap-urlauth,
            // auth-token. Only in 2.4; a restart is needed, verified, and if Dovecot does not come back up the
            // file is removed (DovecotSockets).
            org.daemoxcp.mail.system.DovecotSockets.ensureAtBoot();

            // ManageSieve (4190) only on 127.0.0.1, where the webmail uses it: before, it listened on all
            // interfaces and only pf stopped it. Restart verified, and if something does not add up the file is
            // removed (ManageSieveLocal).
            org.daemoxcp.mail.system.ManageSieveLocal.ensureAtBoot();

            // nginx does not reveal its version and the webmail sends HSTS, nosniff and Referrer-Policy: on servers
            // installed earlier only the missing lines are added, with nginx -t, reload and a real request;
            // otherwise it goes back as it was. And the visitor's own address behind Cloudflare (NginxRealIp), in the file
            // nginx.conf includes.
            org.daemoxcp.mail.system.NginxMain.ensureAtBoot();
            org.daemoxcp.mail.system.NginxRealIp.ensureAtBoot();
            // nginx's logs rotated every night, as nothing else does on FreeBSD
            org.daemoxcp.mail.security.NginxLogs.ensureQuietly();
            // The package catalogs a change of branch cut halfway had put aside
            org.daemoxcp.mail.system.PkgBranch.dropCatalogsLeft();

            // nginx asks the panel for the mail programs' settings on the port the panel has now: it was always 2096.
            // Only those lines, with nginx -t and a reload; otherwise the files go back as they were.
            org.daemoxcp.mail.system.PanelProxy.ensureAtBoot();
            // The site of port 443 answers 429 to whoever goes over its limits, which its jail counts: before, nginx's own
            // 503, that no jail counted. Same way: those lines only, nginx -t, reload, or as it was.
            org.daemoxcp.mail.system.WebProtection.ensureAtBoot();

            // VRFY off: it told anyone on port 25 which mailboxes exist (r6). postconf -e, postfix check, reload
            // and a real VRFY that must get 502; otherwise it goes back as it was (PostfixVrfy).
            org.daemoxcp.mail.system.PostfixVrfy.ensureAtBoot();

            // AUTH only on the submission ports (587, 465), not on 25: only if master.cf turns it on for both,
            // with the real test with STARTTLS; otherwise it goes back as it was (PostfixSubmissionAuth).
            org.daemoxcp.mail.system.PostfixSubmissionAuth.ensureAtBoot();
            // A change of DNS cut halfway is undone; then the spam filter and its lists follow the server's DNS.
            org.daemoxcp.mail.system.Followers.start();
            org.daemoxcp.mail.system.PackageDownloads.start();
            org.daemoxcp.mail.system.VulnerabilityList.start();
            // DANE for outgoing mail, with the local resolver that validates DNSSEC (PostfixDane).
            org.daemoxcp.mail.system.PostfixDane.ensureAtBoot();

            // POP3 as the administrator chose it, off if no choice was made: nobody used it, and its ports
            // were only targets (Pop3 verifies and rolls back).
            org.daemoxcp.mail.system.Pop3.ensureAtBoot();

            // /var/mail with the sticky bit: whoever has the mail group (postfix, clamav, dma) can no longer
            // rename the folder of the panel's Sieve rules to put another one in its place. Before
            // SieveForcedKeep: root writes the rules only if nobody else can change the path (RootOnlyPath).
            // And Dovecot's mailbox processes without the mail group, which was needed only for mbox INBOXes
            // (finding 221; both verify and roll back). Even before that, the rules folder owned by root
            // again, where the earlier installation had given it to vmail: otherwise RootOnlyPath does not
            // write there and MailSpoolSticky reports it (finding 225; it touches nothing if it finds links
            // or files of others, and if something does not add up it puts things back as they were).
            org.daemoxcp.mail.system.SieveRulesOwner.ensureAtBoot();
            org.daemoxcp.mail.system.MailSpoolSticky.ensureAtBoot();
            org.daemoxcp.mail.system.DovecotPrivilegedGroup.ensureAtBoot();

            // Dovecot's home for each mailbox in its home/ folder, not in the mail root: Dovecot's files
            // (the memory of auto-replies and forwards) showed up among the webmail's folders (DovecotHome
            // moves them into the home as vmail, verifies with doveadm user, and if it fails goes back as it
            // was).
            org.daemoxcp.mail.system.DovecotHome.ensureAtBoot();

            // The empty Maildir/ folders that the mailbox script created and Dovecot did not use (the mail is in
            // the root of the mailbox): removed with rmdir as vmail, which removes nothing that is not empty
            // (UnusedMaildir).
            org.daemoxcp.mail.system.UnusedMaildir.ensureAtBoot();

            // Postfix delivers to Dovecot through the socket in its own queue (0600, its own) and no longer
            // through port 24 or the 0666 socket, from which any process on the machine could deliver into any
            // mailbox (finding 234). In three stages, the mail is never left without a route; if something goes
            // wrong it goes back as it was.
            org.daemoxcp.mail.system.LmtpSocket.ensureAtBoot();
            // The user's Sieve scripts (ManageSieve, the webmail's "Filters") in their mail folder, and the
            // panel's rules before them: before, nothing was saved, the folder belonged to root (SieveStorage
            // verifies and rolls back).
            org.daemoxcp.mail.system.SieveStorage.ensureAtBoot();
            // The panel's Sieve rules already written without the forced keep at the end: with that, "Move" also
            // left the message in the INBOX and "Forward" without a copy kept one (SieveForcedKeep recompiles,
            // and if sievec does not accept it goes back as it was).
            org.daemoxcp.mail.system.SieveForcedKeep.ensureAtBoot();
            // The panel's rules rewritten from the database the way it writes them now, where they differ:
            // "Move" and "Copy" create the folder that does not exist (finding 229). Only the panel's files;
            // on the second boot it writes nothing.
            org.daemoxcp.mail.system.SieveRulesRefresh.ensureAtBoot(server.sieveGenerator);
            // The rules of mailboxes deleted before 27/12/2026, which stayed on disk for the next mailbox with the same
            // address (SieveRulesLeftBehind).
            org.daemoxcp.mail.system.SieveRulesLeftBehind.sweepNow();
            // The compiled form of the panel's rules that the auto-reply reset removed: without it, Dovecot
            // recompiles them at every delivery and writes an error in the maillog (VacationTracking recompiles
            // only the rules in that state).
            org.daemoxcp.mail.system.VacationTracking.ensureAtBoot();
            // The compiled form of the panel's rules made by another Pigeonhole (2.3 before the move to 2.4):
            // Dovecot recompiled them at every delivery with two errors in the maillog. It is replaced only where
            // it differs from what the installed sievec produces (finding 241); on the second boot it writes
            // nothing.
            org.daemoxcp.mail.system.SieveBinaries.ensureAtBoot();
            // The special folders (Drafts, Sent, Trash, Junk) marked for mail clients, and the spam that Rspamd
            // flags filed into Junk before any rule: no auto-reply nor forward on spam (SpecialFolders verifies
            // with IMAP, and if it fails goes back as it was).
            org.daemoxcp.mail.system.SpecialFolders.ensureAtBoot();
            // Rspamd learns from users: moved into Junk is spam, moved out of Junk is good mail (SpamLearning,
            // Dovecot 2.4: IMAPSieve deposits the message, the root part hands it to Rspamd with SpamLearner,
            // after RspamdController).
            org.daemoxcp.mail.system.SpamLearning.ensureAtBoot();

            // MySQL only from this machine and without the X protocol (33060 on all addresses),
            // syslogd without port 514, the mail in /var/vmail readable only by vmail, inside too.
            // Each one is verified, and if it fails goes back as it was; on the second boot they do nothing.
            org.daemoxcp.mail.system.MysqlListen.ensureAtBoot();
            // Postfix and Dovecot in MySQL with their own users, which read only the columns they use, and no
            // longer with the panel's one: after MysqlRoot (it needs MySQL's root) and MysqlListen (MySQL as it
            // really is).
            org.daemoxcp.mail.system.MailDbUsers.ensureAtBoot();
            // Every mailbox points to itself after the aliases (MailboxAddressMap): a catch-all takes only the
            // addresses that are neither aliases nor mailboxes. After MailDbUsers: the map copies the connection
            // of the aliases map.
            org.daemoxcp.mail.system.MailboxAddressMap.ensureAtBoot();
            // Whoever authenticates sends only from their own addresses (the mailbox, the aliases pointing to
            // it): before, a mailbox could send as another one, DKIM-signed, or as anyone (SenderLoginMap). Same
            // connection.
            org.daemoxcp.mail.system.SenderLoginMap.ensureAtBoot();

            // Mailbox quotas enforced by Dovecot 2.4, and checked by Postfix before accepting (DovecotQuota).
            // After MailDbUsers: Dovecot's MySQL user must already be able to read quota_mb.
            org.daemoxcp.mail.system.DovecotQuota.ensureAtBoot();

            // The mailboxes' sending limits: the panel acts as a policy service for Postfix (SendingLimits),
            // then Postfix asks it before every message that a mailbox sends.
            if (org.daemoxcp.mail.system.SendingLimits.start()) org.daemoxcp.mail.system.SendingLimits.ensurePostfix();

            // The counts of sent and received mail, from Postfix's log, every minute (MailLogStats): the
            // Statistics page reads them from email_statistics.
            org.daemoxcp.mail.system.MailLogStats.start();
            // The report's sender of earlier versions, saved when it is a real mailbox (PeriodicReport).
            org.daemoxcp.mail.system.ReportSender.ensureSenderAtBoot();
            org.daemoxcp.mail.system.SyslogNetwork.ensureAtBoot();
            org.daemoxcp.mail.system.VmailPermissions.ensureAtBoot();
            // rspamd entirely with its own user, the main process included: its ports are above 1023 and
            // its files are already its own (RspamdUser, with a real scan before and after).
            org.daemoxcp.mail.system.RspamdUser.ensureAtBoot();
            // The services behind rspamd only for it: redis on the Unix socket of the redis group (RedisSocket,
            // finding 235), clamd on the socket of the clamav group (ClamdSocket, 237), the controller only with
            // the password (RspamdController, 236).
            org.daemoxcp.mail.system.RedisSocket.ensureAtBoot();
            org.daemoxcp.mail.system.ClamdSocket.ensureAtBoot();
            org.daemoxcp.mail.system.RspamdController.ensureAtBoot();
            // Whoever authenticates writes in From only an address of their own: the envelope is checked by
            // Postfix (SenderLoginMap), the From by an Rspamd rule, which knows from the milter who authenticated
            // (HeaderFromCheck).
            org.daemoxcp.mail.system.HeaderFromCheck.ensureAtBoot();
            // Rspamd signs only the domains with their own DKIM key: no more "cannot load dkim key" for the
            // others (DkimFallback).
            org.daemoxcp.mail.system.DkimFallback.ensureAtBoot();
            // The messages that users move into Junk or out of it, to Rspamd with the controller's password
            // (SpamLearning).
            org.daemoxcp.mail.system.SpamLearner.start();

            // Auto-setup Postfix aliases: creates /etc/aliases (or /etc/mail/aliases) if missing
            // + compiles the .db. Fixes the common error "open database /etc/aliases.db: No such file".
            // Idempotent: if everything is OK it does nothing.
            try {
                new org.daemoxcp.mail.security.PostfixAliasesManager().ensureAtBoot();
            } catch (Throwable t) {
                SSLMailServer.LOGGER.warning("PostfixAliases ensureAtBoot failed: " + t.getMessage());
            }

            // Postfix as the local MTA on servers installed before the installer did it:
            // after the aliases, because without aliases.db the system mail would stay in the queue.
            // Idempotent, and it activates nothing if the system mail would bounce.
            org.daemoxcp.mail.system.LocalMtaRepair.ensureAtBoot();
            // The Cloudflare record comments written in Italian before 2026-10-30 switch to English
            // (finding 211): only the comment, in a thread of its own.
            org.daemoxcp.mail.security.CloudflareCommentsEnglish.ensureAtBoot(server.cloudflareManager, Main.mailDatabase);
            // inet_protocols written explicitly with the value in use: without it, the script of every postfix
            // update writes ipv4 and on restart IPv6 disappears (findings 42, 207). It changes nothing in what
            // Postfix does.
            org.daemoxcp.mail.system.PostfixInetProtocols.ensureAtBoot();
            // The address family chosen in Settings (IpFamily): Postfix, Dovecot, nginx. Without a choice it does
            // nothing.
            org.daemoxcp.mail.system.IpFamily.ensureAtBoot();
            // The jar name without a version (0.9.0): on earlier servers, the daemoxcp-mail.jar link.
            org.daemoxcp.mail.system.JarName.ensureAtBoot();

            // Roundcube with its own user and its own php-fpm pool, no longer with nginx's user: on
            // servers installed earlier. Before the SSO plugin, which gives its configuration to the group
            // the webmail runs with.
            // php.ini if missing (the production server ran on the values compiled in) and
            // security.limit_extensions in Roundcube's pool (PhpHardening, finding 238); before RoundcubeUser,
            // which goes over the owners again.
            org.daemoxcp.mail.system.PhpHardening.ensureAtBoot();
            org.daemoxcp.mail.system.RoundcubeUser.ensureAtBoot();
            // php-fpm's master as roundcube, not root (after RoundcubeUser: the pool must be its own already).
            org.daemoxcp.mail.system.PhpFpmMaster.ensureAtBoot();

            // The Dovecot master user with which "Open webmail" logs in: the installation scripts
            // left it without a hash (or in a file that Dovecot could not read). Before the SSO plugin
            // and whatever later tries a real login with it.
            org.daemoxcp.mail.system.DovecotMasterUser.ensureAtBoot();

            // Start auto-renewal for certificates (before that, in the same thread, acme.sh moves from root
            // to the acme user: AcmeUser.ensureAtBoot)
            server.acmeManager.startAutoRenewal();

            // Start DKIM rotation scheduler (polls DNS propagation hourly)
            server.dkimRotationScheduler = new DkimRotationScheduler(Main.mailDatabase, server.dkimManager);
            server.dkimRotationScheduler.start();

            // The periodic report: it can read the certificate only if it is given to it.
            org.daemoxcp.mail.system.PeriodicReport.link(server.acmeManager);
            server.periodicReport = new org.daemoxcp.mail.system.PeriodicReport();
            server.periodicReport.start();

            // A new version of the panel among the GitHub releases, once a day (ReleaseCheck): the dashboard, the
            // Updates page and the periodic report say so. The check downloads nothing: the Install button does.
            org.daemoxcp.mail.system.ReleaseCheck.start();
            org.daemoxcp.mail.system.TimeSetup.follow();
            // The program that installs a new release (PanelUpdate): this jar's own, in /usr/local/sbin, for the
            // Updates page's button and for the terminal. Rewritten with a rename: an upgrade running reads its copy.
            org.daemoxcp.mail.system.PanelUpdate.ensureAtBoot();

            // Cloudflare's addresses kept up to date, once a day (CloudflareRanges): the trust in CF-Connecting-IP
            // and pf's table of the panel's port follow the official lists, when they pass the checks.
            org.daemoxcp.mail.security.CloudflareRanges.start();

            // Auto-install/update Roundcube SSO plugin if Roundcube is installed
            // (and the webmail password change that goes through the panel)
            autoInstallSsoPlugin();

            // The webmail logs into MySQL with its own user (roundcube, only Roundcube's database) and
            // no longer with the panel's: on servers installed earlier. After the SSO plugin,
            // because the check does a real login like the "Open webmail" button.
            org.daemoxcp.mail.system.RoundcubeDbUser.ensureAtBoot(server.ssoManager);
            // AES-256-CBC for the IMAP password in the Roundcube session, not DES-EDE3-CBC (RoundcubeCipher,
            // finding 239).
            org.daemoxcp.mail.system.RoundcubeCipher.ensureAtBoot(server.ssoManager);
            // Its name without a trademark, and each person's own language.
            org.daemoxcp.mail.system.RoundcubeWelcome.ensureAtBoot();

            // The password of the panel's MySQL user changed once: on servers installed earlier it sat for years
            // in the webmail's config.inc.php (finding 232). After RoundcubeDbUser and MailDbUsers: nobody else
            // uses it any more. With MySQL's dual password nothing stops; if something does not add up, MySQL
            // goes back as it was.
            org.daemoxcp.mail.system.PanelDbPassword.ensureAtBoot();

            // After: the webmail no longer writes passwords in clear text, the remaining ones get fixed
            repairPlaintextMailboxPasswords();

            // Which user each service runs as, and the warnings in the log: the renewal thread
            // reports it, after the acme.sh migration (AcmeManager.startAutoRenewal).
        }
    }

    /**
     * The mailboxes whose password the webmail had written in clear text (the sql driver of Roundcube's
     * password plugin, algorithm 'clear'): bcrypt hash and copy into the vault. On an already running
     * server it happens at the first boot of the new version; after that it finds nothing more.
     */
    private void repairPlaintextMailboxPasswords() {
        try {
            int n = Main.mailDatabase.mailboxStore.repairPlaintextMailboxPasswords();
            if (n > 0) {
                SSLMailServer.LOGGER.warning("Mailbox passwords stored in clear text by the webmail: " + n + " rewritten as bcrypt hash with the encrypted copy");
                server.audit.logAudit("MAILBOX_PASSWORDS_REPAIRED", "127.0.0.1", "count=" + n);
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Repairing clear-text mailbox passwords failed", e);
        }
    }

    /** The columns added by later versions, for earlier installations. */
    private void ensureSchemaUpgrades() {
        try {
            Main.mailDatabase.schema.ensureColumnUpgrades();
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Schema upgrade failed", e);
        }
        // The dates earlier versions wrote an hour early, when MySQL's session was not in UTC: once, after the columns
        // and before anything below writes one
        org.daemoxcp.mail.database.UtcSession.atBoot(Main.mailDatabase);
        // The readable copies of the passwords: none and no keys where they are not wanted, whoever wrote it so. Where they
        // are, the key pair, then the earlier copies re-encrypted with the public key.
        try {
            org.daemoxcp.mail.security.PasswordCopies.atBoot(Main.mailDatabase);
            if (!org.daemoxcp.mail.security.PasswordCopies.kept()) return;
            org.daemoxcp.mail.security.PasswordVault.ensureKeyPair();
            org.daemoxcp.mail.security.PasswordVault.Reencrypted r = org.daemoxcp.mail.security.PasswordVault.reencryptOldCopies(Main.mailDatabase);
            if (r.failed() > 0)
                SSLMailServer.LOGGER.warning("[PasswordVault] " + r.failed() + " password copies of before not readable: they stay as they are (master.key, root only)");
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "[PasswordVault] the copies of before were not encrypted again", e);
        }
    }

    /**
     * Automatically install or update the Roundcube SSO plugin at startup.
     * This ensures the plugin is always up-to-date with the panel version.
     */
    private void autoInstallSsoPlugin() {
        if (server.ssoManager == null) return;

        // Only the log reads what comes back, and the log is English: at startup the process language is Italian, and
        // until 15/12/2026 a failure reached the log in Italian
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        try {
            RoundcubeSsoManager.SsoStatus status = server.ssoManager.getStatus();

            // If Roundcube is installed, ensure SSO plugin is installed and up-to-date
            if (status.roundcubeInstalled) {
                SSLMailServer.LOGGER.info("Roundcube detected, checking SSO plugin...");

                // Always reinstall to ensure plugin is up-to-date
                RoundcubeSsoManager.InstallResult result = server.ssoManager.installPlugin();

                if (result.success) {
                    SSLMailServer.LOGGER.info("Roundcube SSO plugin installed/updated successfully");
                } else {
                    SSLMailServer.LOGGER.warning("Failed to install SSO plugin: " + result.error);
                }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Error during SSO plugin auto-install: " + e.getMessage());
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }
}
