package org.daemoxcp.mail.scripts;

/**
 * Phase 7 of the mail server's installation script: Dovecot, with the panel's configuration and its master
 * user.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallDovecot {

    private MailInstallDovecot() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 7: CONFIGURE DOVECOT
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 7/10] Configuring Dovecot...${NC}"

# The Dovecot configuration is written further on, in a single block.

"""
            // Dovecot's master user for "Open webmail". It runs here before dovecot.conf, and that is why
            // it uses "doveadm -O".
            + org.daemoxcp.mail.system.DovecotMasterUser.shell() + """

# SQL config
"""
            // SINGLE source of the Dovecot configuration, written AFTER master-users
            // because auth-master.conf.ext references it. Before, this script had
            // its own copy of the configuration, diverging from the other two.
            + DovecotConfig.fromPanelConfig().scriptFragment() + """

sysrc dovecot_enable="YES"

echo "${GREEN}  Dovecot configured${NC}"

""";
    }
}
