package org.daemoxcp.mail.scripts;

/**
 * Phase 8 of the mail server's installation script: Rspamd as Postfix's milter, with Redis on its Unix socket
 * only, ClamAV, the check of the From header and the local recursive resolver the lists are asked through.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallSpamFilter {

    private MailInstallSpamFilter() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 8: CONFIGURE RSPAMD + CLAMAV + REDIS
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 8/10] Configuring Rspamd, ClamAV, Redis...${NC}"

"""
            // The local recursive resolver, before rspamd starts (phase 10): without it, the Spamhaus
            // lists do not answer.
            + LocalResolverScript.SHELL + """

# Redis only on the Unix socket, 0770 of the redis group, and rspamd in that group: the package's redis.conf
# listens on 127.0.0.1:6379 and ::1 without a password, and the whole machine read and wrote rspamd's data.
# The lines are those of RedisSocket.java (finding 235), which does the same on servers installed before.
# On servers installed before, the mark says "reperto" (Italian for finding): both forms count.
if ! grep -qE '(reperto|finding) 235[)]' /usr/local/etc/redis.conf 2>/dev/null; then
    cat >> /usr/local/etc/redis.conf << 'REDIS_SOCKET'

""" + org.daemoxcp.mail.system.RedisSocket.FINAL + """
REDIS_SOCKET
fi
pw groupmod redis -m rspamd
sysrc redis_enable="YES"
service redis start 2>/dev/null || true

# ClamAV
mkdir -p /var/run/clamav
chown clamav:clamav /var/run/clamav

# clamd's socket only for the clamav group, 0660, and rspamd in that group: the package's clamd.conf leaves it
# to everyone (0666). The lines are those of ClamdSocket.java (finding 237; "reperto 237" before).
if ! grep -qE '(reperto|finding) 237[)]' /usr/local/etc/clamd.conf 2>/dev/null; then
    cat >> /usr/local/etc/clamd.conf << 'CLAMD_SOCKET'

""" + org.daemoxcp.mail.system.ClamdSocket.BLOCK + """
CLAMD_SOCKET
fi
pw groupmod clamav -m rspamd

if [ -f /usr/local/etc/rc.d/clamav_clamd ]; then
    sysrc clamav_clamd_enable="YES"
    sysrc clamav_freshclam_enable="YES"
fi

freshclam 2>/dev/null || true

# Rspamd
mkdir -p /usr/local/etc/rspamd/local.d
mkdir -p /usr/local/etc/rspamd/override.d
mkdir -p /var/log/rspamd
mkdir -p /var/run/rspamd
chown rspamd:rspamd /var/log/rspamd /var/run/rspamd

cat > /usr/local/etc/rspamd/local.d/worker-proxy.inc << 'RSPAMD_PROXY'
bind_socket = "127.0.0.1:11332";
milter = yes;
timeout = 120s;
upstream "local" {
  default = yes;
  self_scan = yes;
}
RSPAMD_PROXY

cat > /usr/local/etc/rspamd/local.d/worker-normal.inc << 'RSPAMD_WORKER'
bind_socket = "127.0.0.1:11333";
RSPAMD_WORKER

cat > /usr/local/etc/rspamd/local.d/redis.conf << 'RSPAMD_REDIS'
servers = "/var/run/redis/redis.sock";
RSPAMD_REDIS

# The package's controller (11334) lets 127.0.0.1 and ::1 in without a password: the panel generates the
# password at its first start and keeps it in root's secrets (RspamdController.java, finding 236).

cat > /usr/local/etc/rspamd/local.d/antivirus.conf << 'RSPAMD_AV'
clamav {
  action = "reject";
  symbol = "CLAM_VIRUS";
  type = "clamav";
  servers = "/var/run/clamav/clamd.sock";
}
RSPAMD_AV

# Whoever authenticates writes only an address of their own in the From header: Postfix checks the envelope
# (smtpd_sender_login_maps), this Rspamd rule the From, knowing from the milter who authenticated (HeaderFromCheck).
mkdir -p /usr/local/etc/rspamd/lua.local.d
cat > /usr/local/etc/rspamd/lua.local.d/daemoxcp-header-from.lua << 'RSPAMD_HEADER_FROM'
""" + org.daemoxcp.mail.system.HeaderFromCheck.content() + """
RSPAMD_HEADER_FROM

sysrc rspamd_enable="YES"

echo "${GREEN}  Rspamd configured${NC}"

""";
    }
}
