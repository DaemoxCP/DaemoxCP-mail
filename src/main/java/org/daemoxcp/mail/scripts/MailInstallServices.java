package org.daemoxcp.mail.scripts;

/**
 * Phase 10 of the mail server's installation script: the services started in their order, fail2ban restarted so
 * that its pf rules are made, then the checks: each service, sendmail(8) handing over to Postfix, and the local
 * resolver.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallServices {

    private MailInstallServices() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 10: START SERVICES
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 10/10] Starting services...${NC}"

service mysql-server start 2>/dev/null || true
sleep 2
service redis start 2>/dev/null || true
service clamav_freshclam start 2>/dev/null || true
service clamav_clamd start 2>/dev/null || true
service rspamd start 2>/dev/null || true
sleep 2
service dovecot start 2>/dev/null || true
sleep 1
service postfix start 2>/dev/null || true
service php_fpm start 2>/dev/null || true
service nginx start 2>/dev/null || true
# Fail2ban starts now, even if the panel's jail is not there yet: the panel writes it
# at its start and then runs "fail2ban-client reload". The mail jails instead are
# already in jail.d.
#
# RESTART, not start, and the reason is measured: a jail's pf action creates its own
# rule in "actionstart", only once, when the jail starts. If pf was not there that time,
# fail2ban writes in its log
#   ERROR stderr: 'pfctl: /dev/pf: No such file or directory'
#   ERROR Error starting action Jail('daemoxcp-mail-auth')/pf
# and NEVER tries again: neither a reload nor a "service start" on a service already
# running. From there on "actionban" seems to succeed -- it creates the table itself -- and
# pf keeps a table WITHOUT the rule reading it, that is nothing. Measured: with
# the action failed, "pfctl -a f2b/daemoxcp-mail-auth -s rules" is empty while
# fail2ban-client says "Banned IP list: 203.0.113.77"; after a restart the rule is there.
# It happens at every REINSTALLATION, because there fail2ban is already running from before.
service fail2ban restart 2>/dev/null || service fail2ban start 2>/dev/null || true

sleep 3

echo ""
echo "Verifying services..."

SERVICES_OK=true

if service postfix status >/dev/null 2>&1; then
    echo "  ${GREEN}[OK]${NC} Postfix is running"
else
    echo "  ${RED}[FAIL]${NC} Postfix is NOT running"
    SERVICES_OK=false
fi

if service dovecot status >/dev/null 2>&1; then
    echo "  ${GREEN}[OK]${NC} Dovecot is running"
else
    echo "  ${RED}[FAIL]${NC} Dovecot is NOT running"
    SERVICES_OK=false
fi

if service rspamd status >/dev/null 2>&1; then
    echo "  ${GREEN}[OK]${NC} Rspamd is running"
else
    echo "  ${RED}[FAIL]${NC} Rspamd is NOT running"
    SERVICES_OK=false
fi

if service nginx status >/dev/null 2>&1; then
    echo "  ${GREEN}[OK]${NC} Nginx is running"
else
    echo "  ${RED}[FAIL]${NC} Nginx is NOT running"
    SERVICES_OK=false
fi

# It is not a service, but without it system mail goes out through dma (LocalMtaScript.java).
if grep -Eq '^sendmail[[:space:]]+/usr/local/sbin/sendmail([[:space:]]|$)' /usr/local/etc/mail/mailer.conf 2>/dev/null; then
    echo "  ${GREEN}[OK]${NC} sendmail(8) hands over to Postfix"
else
    echo "  ${RED}[FAIL]${NC} sendmail(8) does NOT hand over to Postfix (dma)"
    SERVICES_OK=false
fi

# The local resolver for rspamd (LocalResolverScript.java): that it answers, and as a recursive one.
# A few attempts: with a cold cache the first query to Spamhaus can fail (measured).
DNS_RESOLVER_OK=no
for attempt in 1 2 3 4 5; do
    if drill @127.0.0.1 2.0.0.127.zen.spamhaus.org A 2>/dev/null | grep -Eq "IN[[:space:]]+A[[:space:]]+127[.]0[.]0[.][0-9]+"; then DNS_RESOLVER_OK=yes; break; fi
    sleep 2
done
if [ "$DNS_RESOLVER_OK" = "yes" ]; then
    echo "  ${GREEN}[OK]${NC} Local DNS resolver answers, Spamhaus included"
else
    echo "  ${RED}[FAIL]${NC} Local DNS resolver does NOT answer for Spamhaus (DNS blocklists will not work)"
    SERVICES_OK=false
fi

echo ""
echo "${GREEN}=============================================================================${NC}"
echo "${GREEN}           Mail Server Installation Complete! (Postfix)${NC}"
echo "${GREEN}=============================================================================${NC}"
echo ""
echo "Services:"
echo "  Postfix (SMTP)      - ports 25, 587, 465"
echo "  Dovecot (IMAP) - ports 143, 993"
echo "  Rspamd (Anti-Spam)  - port 11332"
echo "  Roundcube           - https://$ROUNDCUBE_DOMAIN:$ROUNDCUBE_PORT"
echo ""
echo "Mail hostname: $MAIL_HOSTNAME"
echo ""

exit 0
""";
    }
}
