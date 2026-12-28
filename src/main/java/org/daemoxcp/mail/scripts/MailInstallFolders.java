package org.daemoxcp.mail.scripts;

/**
 * Phases 4 and 5 of the mail server's installation script: the folders of the mail services, and the
 * self-signed certificate they start with until the panel gets a real one.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallFolders {

    private MailInstallFolders() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 4: CREATE DIRECTORIES
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 4/10] Creating directories...${NC}"

mkdir -p /usr/local/etc/ssl/mail
mkdir -p /usr/local/etc/postfix
mkdir -p /var/vmail
mkdir -p /var/run/dovecot
mkdir -p /var/db/daemoxcp-mail

"""
            // The mail folders to vmail without giving it other people's files: no hard links, no symbolic links
            // (finding 252)
            + org.daemoxcp.mail.security.SafeOwnership.shell("/var/vmail", "vmail", "vmail") + """
chmod 770 /var/vmail
chown root:dovecot /var/run/dovecot
chmod 755 /var/run/dovecot

echo "${GREEN}  Directories created${NC}"

# =============================================================================
# PHASE 5: GENERATE SSL CERTIFICATE
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 5/10] Generating self-signed SSL certificate...${NC}"

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \\
    -keyout /usr/local/etc/ssl/mail/privkey.pem \\
    -out /usr/local/etc/ssl/mail/fullchain.pem \\
    -subj "/CN=$MAIL_HOSTNAME" -addext "subjectAltName=DNS:$MAIL_HOSTNAME"

chmod 600 /usr/local/etc/ssl/mail/privkey.pem
chmod 644 /usr/local/etc/ssl/mail/fullchain.pem

echo "${GREEN}  SSL certificate generated${NC}"

""";
    }
}
