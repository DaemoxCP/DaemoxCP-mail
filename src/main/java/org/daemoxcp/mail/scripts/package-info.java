/**
 * The installation scripts the panel writes and runs, and the shell pieces they share.
 *
 * <ul>
 *   <li>FullMailServerScript: the whole installation (MySQL, Redis, Postfix, Dovecot, Rspamd, ClamAV, Roundcube),
 *       written as ./install_scripts/install_mail_server.sh; its text is in one class per phase, MailInstallOpening
 *       to MailInstallServices.</li>
 *   <li>SetTimeOnSystem and SetTimeOnSystemScript: time zone, NTP and the first DNS resolver, written as
 *       ./install_scripts/setup_timezone_and_dns.sh.</li>
 *   <li>InstallScripts: writes both at every start of the jar, and sets aside as name.sh.retired the scripts of
 *       older versions that nobody writes any more (the per-component installers of Roundcube, Rspamd, ClamAV and
 *       Dovecot, and the Let's Encrypt one).</li>
 *   <li>The pieces, each in one place: PackageInstall (install_packages), DovecotConfig, LocalMtaScript,
 *       LocalResolverScript, PostfixLevelScript, PostfixMaps, RoundcubeDbAccountScript.</li>
 *   <li>ConfigRegeneratorScript: the mail folders and the reloads after a change in the database.</li>
 * </ul>
 *
 * Every script uses Postfix as the MTA.
 */
package org.daemoxcp.mail.scripts;
