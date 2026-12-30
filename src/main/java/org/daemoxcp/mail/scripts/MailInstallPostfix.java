package org.daemoxcp.mail.scripts;

import org.daemoxcp.mail.system.SpamFilterStopped;

/**
 * Phase 6 of the mail server's installation script: Postfix, its main.cf and master.cf, its MySQL maps and its
 * compatibility level.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallPostfix {

    private MailInstallPostfix() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 6: CONFIGURE POSTFIX
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 6/10] Configuring Postfix...${NC}"

# Disable sendmail
sysrc sendmail_enable="NO"
sysrc sendmail_submit_enable="NO"
sysrc sendmail_outbound_enable="NO"
sysrc sendmail_msp_queue_enable="NO"

# myorigin = localhost: the addresses without a domain -- root, postmaster, that is the mail of
# cron and periodic -- stay on this machine. They become @localhost, which is in
# mydestination, and Postfix delivers them in /var/mail as dma did. With myorigin = $mydomain
# they became @$MAIL_HOSTNAME, which is not local: measured on the VM on 23/10/2026, Postfix
# sent them over SMTP to itself and bounced them ("loops back to myself").
# The other road, $myhostname in mydestination, is the manuals' one, and it was dropped
# for two reasons. It opens the system accounts to the Internet: measured from the Mac, outside
# mynetworks, "RCPT TO:<root@$MAIL_HOSTNAME>" went from 454 Relay access denied to 250, and a
# missing user gave 550 "User unknown in local recipient table", that is the list of the
# accounts can be read from SMTP. And if the server's name matched a domain the panel
# manages, all the mail of that domain would be delivered to the system users instead
# of the mailboxes. With localhost, from outside, nothing changes: root@localhost stays 504 because of
# reject_non_fqdn_recipient.
# The price of localhost, settled with smtp_generic_maps: system mail leaving the
# machine (root forwarded by the panel to an outside address, a cron MAILTO) would have
# had the sender root@localhost, which other servers refuse. In the SMTP client, and only
# there, @localhost becomes @$myhostname: local delivery stays as it is, and the name is read at
# every use, so it follows what the panel rewrites in myhostname.

# main.cf
cat > /usr/local/etc/postfix/main.cf << POSTFIX_MAIN
# Postfix - DaemoxCP Mail
# Generated automatically

# Basic settings
myhostname = $MAIL_HOSTNAME
mydomain = $MAIL_HOSTNAME
# Addresses without a domain (root, postmaster) delivered here: see the installation script
myorigin = localhost
mydestination = localhost
# Outgoing, root@localhost becomes root@<server name>: see the installation script
smtp_generic_maps = inline:{ @localhost=@\\$myhostname }
mynetworks = 127.0.0.0/8 [::1]/128
# Spelled out: without it, the script of every postfix upgrade writes inet_protocols = ipv4 (finding 207)
inet_protocols = all

# Virtual mailbox settings
virtual_mailbox_domains = mysql:/usr/local/etc/postfix/mysql-virtual-domains.cf
virtual_mailbox_maps = mysql:/usr/local/etc/postfix/mysql-virtual-mailboxes.cf
# The aliases, then every mailbox pointing to itself: a catch-all (alias @domain) takes only the addresses that
# are neither aliases nor mailboxes (MailboxAddressMap)
virtual_alias_maps = mysql:/usr/local/etc/postfix/mysql-virtual-aliases.cf, mysql:/usr/local/etc/postfix/""" + PostfixMaps.MAILBOX_ADDRESSES_FILE + "\n" + """
virtual_transport = lmtp:unix:private/dovecot-lmtp

# TLS settings
smtpd_tls_cert_file = /usr/local/etc/ssl/mail/fullchain.pem
smtpd_tls_key_file = /usr/local/etc/ssl/mail/privkey.pem
smtpd_tls_security_level = may
smtpd_tls_auth_only = yes
smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1
smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1
smtpd_tls_loglevel = 1

# DANE for outgoing mail: where the destination publishes DNSSEC-signed TLSA records, TLS and a matching
# certificate are required; elsewhere TLS stays opportunistic. local_unbound validates DNSSEC (PostfixDane does the
# same on servers installed before).
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1
smtp_tls_loglevel = 1

# SASL authentication via Dovecot
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
# AUTH only on the sending ports: master.cf turns it on for submission (587) and smtps (465); port 25 is where the
# other servers deliver (PostfixSubmissionAuth does the same on servers installed before).
smtpd_sasl_auth_enable = no
smtpd_sasl_security_options = noanonymous
smtpd_sasl_local_domain = \\$myhostname
broken_sasl_auth_clients = yes

# Restrictions
# VRFY off: it told anyone on port 25 which mailboxes exist (rule r6; PostfixVrfy does the same on servers
# installed before).
disable_vrfy_command = yes
smtpd_helo_required = yes
smtpd_helo_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_invalid_helo_hostname,
    reject_non_fqdn_helo_hostname

# Who signs in sends only from its own addresses (its mailbox, the aliases that point to it): the check is on the
# submission ports in master.cf (587, 465), where clients sign in; on port 25 nobody signs in. SenderLoginMap does the
# same on servers installed before.
smtpd_sender_login_maps = mysql:/usr/local/etc/postfix/""" + PostfixMaps.SENDER_LOGIN_FILE + "\n" + """
smtpd_sender_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_non_fqdn_sender,
    reject_unknown_sender_domain

smtpd_recipient_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_unauth_destination,
    reject_non_fqdn_recipient,
    reject_unknown_recipient_domain

# Milter (Rspamd). While it does not answer the mail waits: "tempfail". The administrator chooses in the panel's Settings,
# "If the spam filter stops", which writes only this value (SpamFilterStopped). What the server itself writes, the sign-in
# codes among it, leaves anyway.
smtpd_milters =\s""" + SpamFilterStopped.MILTER + "\n" + """
non_smtpd_milters =\s""" + SpamFilterStopped.OWN_LEAVES + "\n" + """
milter_protocol = 6
milter_default_action =\s""" + SpamFilterStopped.WAITS + "\n" + """

# Limits
message_size_limit = 52428800
mailbox_size_limit = 0
virtual_mailbox_limit = 0

# Queue
maximal_queue_lifetime = 5d
bounce_queue_lifetime = 5d

# Misc
biff = no
append_dot_mydomain = no
recipient_delimiter = +
compatibility_level = 3.6
POSTFIX_MAIN

# master.cf
cat > /usr/local/etc/postfix/master.cf << 'POSTFIX_MASTER'
# Postfix master process configuration

# SMTP (port 25)
smtp      inet  n       -       n       -       -       smtpd

# Submission (port 587)
submission inet n       -       n       -       -       smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_tls_auth_only=yes
  -o smtpd_reject_unlisted_recipient=no
  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  -o smtpd_sender_restrictions=""" + PostfixMaps.SUBMISSION_SENDER_RESTRICTIONS + "\n" + """
  -o milter_macro_daemon_name=ORIGINATING

# SMTPS (port 465)
smtps     inet  n       -       n       -       -       smtpd
  -o syslog_name=postfix/smtps
  -o smtpd_tls_wrappermode=yes
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_reject_unlisted_recipient=no
  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  -o smtpd_sender_restrictions=""" + PostfixMaps.SUBMISSION_SENDER_RESTRICTIONS + "\n" + """
  -o milter_macro_daemon_name=ORIGINATING

# Local services
pickup    unix  n       -       n       60      1       pickup
cleanup   unix  n       -       n       -       0       cleanup
qmgr      unix  n       -       n       300     1       qmgr
tlsmgr    unix  -       -       n       1000?   1       tlsmgr
rewrite   unix  -       -       n       -       -       trivial-rewrite
bounce    unix  -       -       n       -       0       bounce
defer     unix  -       -       n       -       0       bounce
trace     unix  -       -       n       -       0       bounce
verify    unix  -       -       n       -       1       verify
flush     unix  n       -       n       1000?   0       flush
proxymap  unix  -       -       n       -       -       proxymap
proxywrite unix -       -       n       -       1       proxymap
smtp      unix  -       -       n       -       -       smtp
relay     unix  -       -       n       -       -       smtp
showq     unix  n       -       n       -       -       showq
error     unix  -       -       n       -       -       error
retry     unix  -       -       n       -       -       error
discard   unix  -       -       n       -       -       discard
local     unix  -       n       n       -       -       local
virtual   unix  -       n       n       -       -       virtual
lmtp      unix  -       -       n       -       -       lmtp
anvil     unix  -       -       n       -       1       anvil
scache    unix  -       -       n       -       1       scache
postlog   unix-dgram n  -       n       -       1       postlogd
POSTFIX_MASTER

# The maps hold the database's password: from the moment they are made only root and Postfix read them.
for map in mysql-virtual-domains.cf mysql-virtual-mailboxes.cf mysql-virtual-aliases.cf \\
    """ + PostfixMaps.MAILBOX_ADDRESSES_FILE + " " + PostfixMaps.SENDER_LOGIN_FILE + "\n" + """
do
    install -o root -g postfix -m 640 /dev/null "/usr/local/etc/postfix/$map" || exit 1
done

# MySQL virtual domains
cat > /usr/local/etc/postfix/mysql-virtual-domains.cf << MYSQL_DOMAINS
user = $MYSQL_USER
password = $MYSQL_PASSWORD
hosts = 127.0.0.1
dbname = $MYSQL_DATABASE
query = SELECT domain FROM domains WHERE domain='%s' AND active=1
MYSQL_DOMAINS

# MySQL virtual mailboxes
cat > /usr/local/etc/postfix/mysql-virtual-mailboxes.cf << MYSQL_MAILBOXES
user = $MYSQL_USER
password = $MYSQL_PASSWORD
hosts = 127.0.0.1
dbname = $MYSQL_DATABASE
query = SELECT CONCAT(SUBSTRING_INDEX(email,'@',-1),'/',SUBSTRING_INDEX(email,'@',1),'/') FROM mailboxes WHERE email='%s' AND active=1 AND receive_enabled=1
MYSQL_MAILBOXES

# MySQL virtual aliases
cat > /usr/local/etc/postfix/mysql-virtual-aliases.cf << MYSQL_ALIASES
user = $MYSQL_USER
password = $MYSQL_PASSWORD
hosts = 127.0.0.1
dbname = $MYSQL_DATABASE
query = SELECT destination FROM aliases WHERE source='%s' AND active=1
MYSQL_ALIASES

# Every mailbox, active or not, points to itself (after the aliases in virtual_alias_maps)
cat > /usr/local/etc/postfix/""" + PostfixMaps.MAILBOX_ADDRESSES_FILE + " << MYSQL_MAILBOX_ADDRESSES\n" + """
user = $MYSQL_USER
password = $MYSQL_PASSWORD
hosts = 127.0.0.1
dbname = $MYSQL_DATABASE
""" + "query = " + PostfixMaps.MAILBOX_ADDRESSES_QUERY + "\n" + """
MYSQL_MAILBOX_ADDRESSES

# Who owns each sender address (smtpd_sender_login_maps): the mailbox itself, and an alias's destination
cat > /usr/local/etc/postfix/""" + PostfixMaps.SENDER_LOGIN_FILE + " << MYSQL_SENDER_LOGIN\n" + """
user = $MYSQL_USER
password = $MYSQL_PASSWORD
hosts = 127.0.0.1
dbname = $MYSQL_DATABASE
""" + "query = " + PostfixMaps.SENDER_LOGIN_QUERY + "\n" + """
MYSQL_SENDER_LOGIN

# Set permissions
chmod 640 /usr/local/etc/postfix/mysql-*.cf
chown root:postfix /usr/local/etc/postfix/mysql-*.cf

# Create Postfix spool directory for Dovecot SASL socket
# This is CRITICAL - Dovecot needs this directory to create the auth socket
mkdir -p /var/spool/postfix/private
chown postfix:postfix /var/spool/postfix/private
chmod 710 /var/spool/postfix/private

sysrc postfix_enable="YES"

"""
            // Postfix as the local MTA: without it, the system mail goes out through dma.
            + LocalMtaScript.SHELL
            // The compatibility level the installed Postfix asks for, if examined (finding 251), after main.cf.
            + PostfixLevelScript.shell() + """

echo "${GREEN}  Postfix configured${NC}"

""";
    }
}
