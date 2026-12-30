package org.daemoxcp.mail.scripts;

/**
 * The packages of the mail server's installation script: all of them downloaded while nothing is touched yet, then
 * phases 1 and 2: the services and the files of an installation of before stopped and removed, the packages, each
 * through install_packages, and the vmail user that owns the mail folders.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallPackages {

    private MailInstallPackages() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        String phases = phases();
        return download(phases) + phases;
    }

    /**
     * Every package of phase 2 downloaded before phase 1. Until 28/12/2026 phase 1 came first: with the packages'
     * servers out of reach the installation had already stopped the services and deleted their configurations and the
     * mail. The names are read from phase 2 itself, so there is one list only.
     */
    private static String download(String phases) {
        String names = names(phases);
        return """
# =============================================================================
# THE PACKAGES, ALL DOWNLOADED BEFORE ANYTHING IS STOPPED OR DELETED
# =============================================================================
echo "${YELLOW}[DOWNLOAD] Downloading every package first: until this is done nothing is stopped or deleted...${NC}"

not_downloaded() {
    echo ""
    echo "${RED}  ERROR: the packages could not be downloaded.${NC}"
    echo "  Nothing was stopped and nothing was deleted."
    exit 1
}

pkg update || not_downloaded

"""
            + DovecotConfig.packagesShell() + """

pkg install -F -y\s""" + names + " || not_downloaded\n" + """
echo "${GREEN} \s""" + PackageInstall.DOWNLOADED + """
${NC}"
echo ""

"""
            + MailInstallDatabase.alreadyHere();
    }

    private static String names(String phases) {
        return phases.lines().filter(l -> l.startsWith("install_packages ")).map(l -> l.substring("install_packages ".length()).trim())
                .collect(java.util.stream.Collectors.joining(" "));
    }

    /** The packages by name, without Dovecot's, which the script chooses while it runs. */
    static java.util.List<String> packages() {
        return java.util.Arrays.stream(names(phases()).split("\\s+")).filter(n -> !n.startsWith("$")).toList();
    }

    /** The configuration that the installation deletes or writes from the start. */
    static final String[] WRITTEN = {"/usr/local/etc/postfix", "/usr/local/etc/dovecot", "/usr/local/etc/rspamd", "/usr/local/etc/rspamd/local.d", "/usr/local/etc/nginx",
            "/usr/local/etc/nginx/nginx.conf", "/usr/local/etc/mysql", "/usr/local/etc/mysql/my.cnf", "/usr/local/etc/redis.conf", "/usr/local/etc/clamd.conf",
            "/usr/local/etc/php.ini", "/usr/local/etc/php-fpm.conf", "/usr/local/etc/php-fpm.d", "/usr/local/etc/php-fpm.d/www.conf",
            "/usr/local/etc/php-fpm.d/roundcube.conf", "/usr/local/etc/newsyslog.conf.d/php-errors.conf", "/usr/local/etc/newsyslog.conf.d/roundcube.conf", "/usr/local/www/roundcube/config/config.inc.php", "/usr/local/etc/ssl/mail"};

    /**
     * Before anything is touched: that configuration in one archive that only root reads. A folder or file of the list that
     * is a link goes in with what it leads to (-H); the links inside a folder go in as links, and what they lead to stays.
     */
    static String keepBefore() {
        return """
echo "${YELLOW}[KEEP] The configuration of before...${NC}"
KEPT=""
for f in %s; do [ ! -e "/$f" ] || KEPT="$KEPT $f"; done
if [ -n "$KEPT" ]; then
    mkdir -p /var/db/daemoxcp-mail
    KEPT_IN=/var/db/daemoxcp-mail/config-before-install-$(date -u +%%Y%%m%%dT%%H%%M%%SZ).tar.gz
    if ! ( umask 077; tar -cHzf "$KEPT_IN" -C / $KEPT ); then
        rm -f "$KEPT_IN"
        echo "${RED}  ERROR: the copy of the configuration could not be written.${NC}"
        echo "  Nothing was stopped and nothing was deleted."
        exit 1
    fi
    echo "  Copied into $KEPT_IN"
else
    echo "  None: nothing to keep"
fi
""".formatted(String.join(" ", java.util.Arrays.stream(WRITTEN).map(p -> p.substring(1)).toList()));
    }

    private static String phases() {
        return keepBefore() + """
# =============================================================================
# PHASE 1: CLEANUP
# =============================================================================
echo "${YELLOW}[PHASE 1/10] Cleaning up existing installation...${NC}"

# Stop all services. Only the ones whose rc.d script is there: on a new server none is, and service(8)
# wrote "<name> does not exist in /etc/rc.d ..." eight times on stdout (clean install of 18/11/2026).
for svc in postfix dovecot rspamd clamav_clamd clamav_freshclam redis nginx php_fpm; do
    if [ -x "/usr/local/etc/rc.d/$svc" ] || [ -x "/etc/rc.d/$svc" ]; then
        service "$svc" stop 2>/dev/null || true
    fi
done

# What did not stop by itself: only the processes of exactly that name, and never those of a jail (-j none).
for left in master postfix dovecot nginx php-fpm; do
    pkill -9 -x -j none "$left" 2>/dev/null || true
done
sleep 2
# On the disk before anything is deleted: if the power goes, the log says that the installation had begun.
sync

# A link to somebody's own file or folder: a copy takes its place, and theirs is neither written nor deleted.
""" + org.daemoxcp.mail.util.LinkTarget.shell(WRITTEN) + """

# Remove old configs. The packages' own samples stay: pkg does not put back a file of a package that is there already.
rm -f /usr/local/etc/postfix/*.cf 2>/dev/null || true
for folder in /usr/local/etc/dovecot /usr/local/etc/rspamd/local.d; do
    find "$folder" -mindepth 1 ! -type d ! -name '*.sample' ! -name '*.example' -delete 2>/dev/null || true
done
rm -rf /usr/local/etc/ssl/mail/* 2>/dev/null || true

# Remove mailbox data
rm -rf /var/vmail/* 2>/dev/null || true

echo "${GREEN}  Cleanup complete${NC}"

# =============================================================================
# PHASE 2: INSTALL PACKAGES
# =============================================================================
# Every package goes through install_packages, never a bare "pkg install": pkg can drop
# a requested package and exit with 0, and below it really did so (Dovecot).
"""
            + PackageInstall.shellFunction() + """

""" + WholePackages.SHELL + """

echo ""
echo "${YELLOW}[PHASE 2/10] Installing packages...${NC}"
packages_begin || exit 1

# MySQL
install_packages mysql84-server mysql84-client

# Postfix with MySQL support (postfix-mysql replaces postfix)
install_packages postfix-mysql

# Dovecot with MySQL support, and the Sieve BUILT FOR THAT Dovecot.
# The mail/dovecot port has flavours that exclude each other (dovecot, dovecot-mysql,
# dovecot-pgsql: the same files, /usr/local/bin/doveadm included), and Pigeonhole has them
# too: dovecot-pigeonhole depends on "dovecot", dovecot-pigeonhole-mysql on dovecot-mysql.
# Asking for dovecot-mysql together with dovecot-pigeonhole is asking for two Dovecots: measured on
# 24/10/2026, pkg solved the conflict by silently removing dovecot-mysql, and the installed
# server answered "auth: Fatal: Support not compiled in for passdb driver 'sql'" to
# every IMAP login and closed 587 ("no SASL authentication mechanisms").
# Where the catalog offers 2.4 (latest branch) that one is installed (DovecotConfig.packagesShell, finding 215):
# chosen before the download, above.
install_packages $DOVECOT_PACKAGES

# Anti-spam and antivirus
install_packages rspamd redis clamav

# Fail2ban. Fifteen of the panel's files use it -- Fail2banManager, Fail2banAutoSetup,
# BanActionRepair, WebProtection, the Firewall page -- and nobody installed it: after
# a full installation "pkg info | grep fail2ban" found nothing, and the jails the
# panel writes at its start ended up in a folder that does not exist.
# It is named by ORIGIN: the package name carries the Python version in front
# ("py312-fail2ban" today) and changes by itself.
install_packages security/py-fail2ban
sysrc fail2ban_enable="YES"

# dig. The panel calls it in six files -- the DNS records, DKIM, the block lists, MTA-STS,
# autoconfig, Unbound's checks -- and the base system does not have it (only drill and host):
# measured on 29/10/2026 on a freshly installed machine, "which dig" found nothing.
# And the code treats the error as an empty answer (digRecord in SSLMailServer returns
# ""), that is as a record that is not there: read in the code, not measured from the page.
install_packages dns/bind-tools

# SSL: the security/openssl port is NOT installed.
# The FreeBSD ports' default is ssl=base, that is the binary packages are built against
# the system's OpenSSL, which is in /usr/lib and is not a package. Installing the port too
# adds a second copy in /usr/local/lib that nobody uses: checked on 31/08/2026 on
# this server with three independent measures (no package declared it, none of the 12
# processes with TLS had it open, and the "openssl" command in the PATH already resolved to
# the base's /usr/bin/openssl). Besides, the port was stuck at 3.0, which leaves support on
# 07/09/2026, while the base is on 3.5 LTS, supported until 08/04/2030.
# Source: https://openssl-library.org/policies/releasestrat/

# Roundcube
install_packages nginx php84 php84-extensions
install_packages roundcube-php84
# Before, this line ended with "2>/dev/null || true": if ONE name had not been in the
# catalog, pkg would have refused the whole line and Roundcube would have stayed without mysqli or
# pdo_mysql, silently. All thirteen exist (installed on the FreeBSD 15.1 test VM
# on 24/10/2026): if one day one disappears from the catalog, the installation must say so.
install_packages php84-mysqli php84-mbstring php84-intl php84-xml php84-zip php84-pdo php84-pdo_mysql php84-session php84-fileinfo php84-dom php84-iconv php84-curl php84-gd
packages_end

# Create vmail user
pw groupshow vmail > /dev/null 2>&1 || pw groupadd vmail -g 5000
pw usershow vmail > /dev/null 2>&1 || pw useradd vmail -u 5000 -g vmail -d /var/vmail -s /usr/sbin/nologin -c "Virtual Mail"
# Dovecot takes the mail's user by its numbers: with others, no mail would be delivered.
if [ "$(id -u vmail 2>/dev/null):$(id -g vmail 2>/dev/null)" != "5000:5000" ]; then
    echo "${RED}ERROR: the mail's user, vmail, must be 5000:5000, and those numbers belong to somebody else on this server${NC}"
    exit 1
fi
mkdir -p /var/vmail
"""
            // The mail folders to vmail without giving it other people's files: no hard links, no symbolic links
            // (finding 252)
            + org.daemoxcp.mail.security.SafeOwnership.shell("/var/vmail", "vmail", "vmail") + """
chmod 770 /var/vmail

echo "${GREEN}  Packages installed${NC}"

""";
    }
}
