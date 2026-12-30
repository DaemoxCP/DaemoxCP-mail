package org.daemoxcp.mail.scripts;

/**
 * The mail server's installation script, after the packages: pf, the firewall, without which fail2ban's bans
 * stop nothing.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallFirewall {

    private MailInstallFirewall() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# pf, the firewall: without it, fail2ban's bans stop nothing
# =============================================================================
# Measured on a freshly installed FreeBSD 15.1: /etc/pf.conf does NOT exist, the pf module is not
# loaded and pf_enable is not set. The panel's jail has "action = pf[...]", so
# fail2ban writes its rules in the "f2b/*" anchor and, without any of this,
# fail2ban-client declares an address blocked while pf has nothing. "It blocks and says
# it blocked" is the worst case: it leaves no trace to notice it by.
#
# It can be done here because installing a mail server is an explicit action. The panel
# does not do it at START: that recurs at every restart, on a machine that meanwhile may have
# changed configuration at someone else's hand, and there it only says so.
echo ""
echo "${YELLOW}Setting up pf, so that a ban actually blocks...${NC}"

if [ "$(sysctl -n security.jail.jailed 2>/dev/null)" = 1 ]; then
    # Inside a jail modules do not load and the firewall belongs to the host: it is not a fault.
    echo "${YELLOW}  Inside a FreeBSD jail: pf belongs to the host, leaving it alone.${NC}"
elif [ "$(sysctl -n net.inet.ip.fw.enable 2>/dev/null)" = 1 ] || sysrc -n firewall_enable 2>/dev/null | grep -qix yes; then
    # This machine already has a firewall. Turning on a second one is not done by surprise.
    echo "${YELLOW}  ipfw is this machine's firewall: left as it is, and pf not turned on.${NC}"
    echo "  To use fail2ban's bans, add an ipfw rule for its table, or switch to pf."
elif [ "$(sysrc -n pf_rules 2>/dev/null || echo /etc/pf.conf)" != /etc/pf.conf ]; then
    # pf reads somebody's own file: another one is not written beside it, and pf is not turned on with rules nobody here has read.
    echo "${YELLOW}  pf reads its rules from $(sysrc -n pf_rules) (pf_rules in rc.conf): left as it is.${NC}"
    echo "  The panel's Fail2ban page says which lines the bans need."
else
    if ! kldstat 2>/dev/null | grep -q pf.ko; then
        # Without the module, pfctl does not talk to the kernel: not even the syntax test starts
        # ("pfctl: /dev/pf: No such file or directory").
        kldload pf 2>/dev/null || true
    fi
    if ! kldstat 2>/dev/null | grep -q pf.ko; then
        echo "${RED}  WARNING: cannot load the pf kernel module. Fail2ban will record bans"
        echo "  that block nothing. Check 'kldload pf' by hand.${NC}"
    else
        # The minimal file: it blocks NO service, so turning pf on locks nobody
        # out. The only block comes from the anchor, that is from the addresses fail2ban
        # puts in its table, and from the panel's <permaban> table. Made aside: in its place it is whole.
        cat > /etc/pf.conf.daemoxcp-new << 'PFCONF'
# /etc/pf.conf, written by the DaemoxCP Mail installation.
#
# MINIMAL and SAFE configuration for fail2ban + pf:
#  - no service is blocked, so turning pf on locks nobody out;
#  - the only block comes from the addresses fail2ban puts in its anchor and from the
#    panel's <permaban> table.
#
# To customize it: edit this file and then run 'pfctl -f /etc/pf.conf'.

# The loopback is not filtered.
set skip on lo

# The list of the panel's permanent blocks.
table <permaban> persist file "/var/db/daemoxcp-mail/permaban.list"
block in quick from <permaban>

# fail2ban's anchor: the jail's pf action puts its "block in quick" rules there.
# It must come BEFORE the pass, and its rules have "quick".
anchor "f2b/*"

# Default: everything passes. Nothing is blocked except the above.
pass
PFCONF
        chmod 644 /etc/pf.conf.daemoxcp-new
        mkdir -p /var/db/daemoxcp-mail
        [ -f /var/db/daemoxcp-mail/permaban.list ] || : > /var/db/daemoxcp-mail/permaban.list
        chmod 640 /var/db/daemoxcp-mail/permaban.list
        if [ -e /etc/pf.conf ] && ! cmp -s /etc/pf.conf /etc/pf.conf.daemoxcp-new; then
            # It is already there: someone else wrote those rules and they are not rewritten, and pf is NOT
            # turned on, because it is not known what they would block. The lines the bans need are added
            # by the Fail2ban page, when somebody asks it to. The same as ours is ours: an installation cut
            # before it turned pf on.
            rm -f /etc/pf.conf.daemoxcp-new
            if pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
                echo "${YELLOW}  /etc/pf.conf already exists: left untouched. pf is on.${NC}"
            else
                echo "${YELLOW}  /etc/pf.conf already exists: left untouched, and pf NOT enabled.${NC}"
                echo "  Enable pf yourself when you have checked those rules: sysrc pf_enable=YES && service pf start"
            fi
            echo "  The panel's Fail2ban page says which lines the bans need, and adds them if you ask it to."
        else
            mv /etc/pf.conf.daemoxcp-new /etc/pf.conf
            # Syntax test before turning on: a refused pf.conf leaves pf off, not
            # halfway.
            if pfctl -nf /etc/pf.conf 2>&1; then
                sysrc pf_enable="YES" >/dev/null
                service pf start 2>/dev/null || pfctl -e -f /etc/pf.conf 2>/dev/null || true
                if pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
                    echo "${GREEN}  pf is on, with a ruleset that blocks nothing by itself.${NC}"
                else
                    echo "${RED}  WARNING: pf did not come up. Fail2ban will record bans that block"
                    echo "  nothing. Check 'service pf start' by hand.${NC}"
                fi
            else
                echo "${RED}  WARNING: the generated /etc/pf.conf was refused by pfctl: pf left off.${NC}"
            fi
        fi
    fi
fi

""";
    }
}
