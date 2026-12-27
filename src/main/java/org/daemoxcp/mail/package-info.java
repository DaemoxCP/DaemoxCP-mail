/**
 * DaemoxCP Mail: the control panel of a mail server on FreeBSD 15, made of FreeBSD's own packages, without containers.
 *
 * <ul>
 *   <li><b>Postfix</b>: ports 25 (between servers), 587 and 465 (the users' programs). Domains, mailboxes and aliases are
 *       read from MySQL. Mail goes to Dovecot through the unix socket {@code private/dovecot-lmtp}, and through Rspamd's
 *       milter before that.</li>
 *   <li><b>Dovecot</b>: IMAP on 143 and 993, sign-in for Postfix, Sieve. The mailboxes are in
 *       {@code /var/vmail/<domain>/<user>}.</li>
 *   <li><b>Rspamd</b>, with ClamAV for the viruses and Redis (a unix socket) for what it has to remember.</li>
 *   <li><b>MySQL</b> 8.4, or 8.0 on a server installed before: the domains, the mailboxes, the aliases, the rules, the
 *       panel's administrators and its log.</li>
 *   <li><b>nginx</b> with PHP-FPM and Roundcube: the webmail.</li>
 *   <li>The server's certificate: {@code /usr/local/etc/ssl/mail/fullchain.pem} and {@code privkey.pem}. The installation
 *       makes a self-signed one, to be replaced from the SSL page.</li>
 *   <li>The panel's own settings: {@code database/daemoxcp-mail.db} (SQLite), beside the jar.</li>
 * </ul>
 *
 * The panel answers on HTTPS, port 2096 unless another one is chosen. It runs in two parts: the one the network speaks
 * to, without root, and the one that does what needs root.
 *
 * @author Pietro Giuseppe D'Amico
 */
package org.daemoxcp.mail;
