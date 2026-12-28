package org.daemoxcp.mail.scripts;

/**
 * Phase 3 of the mail server's installation script: MySQL started and checked, root's password, then the panel's
 * database, its MySQL user and its tables.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
public final class MailInstallDatabase {

    private MailInstallDatabase() {
    }

    /** What the menu tells in the words of whoever reads it: the MySQL that is here does not start, or does not let the panel in. */
    public static final String BROKEN = "the MySQL that is here already does not start", OTHERS = "its root has a password the panel does not know";
    /** Before the command that puts that MySQL's databases aside. */
    public static final String ASIDE = "To put its databases aside, whole: ";

    /**
     * Before anything is deleted: a MySQL that is here already must start and let the panel in. Until 28/12/2026 the
     * installation found out in phase 3, with the configurations and the mail deleted already.
     */
    static String alreadyHere() {
        return MysqlDataFolder.SHELL + """

MYSQL_DATA=$(sysrc -n mysql_dbdir 2>/dev/null || true)
[ -n "$MYSQL_DATA" ] || MYSQL_DATA=/var/db/mysql

mysql_answers() {
    mysql_attempt=0
    while [ $mysql_attempt -lt 30 ]; do
        mysqladmin --no-defaults ping >/dev/null 2>&1 && return 0
        mysql_attempt=$((mysql_attempt + 1))
        # Ended by itself: waiting longer changes nothing.
        if [ $mysql_attempt -ge 5 ] && ! service mysql-server onestatus >/dev/null 2>&1; then return 1; fi
        sleep 1
    done
    return 1
}

if [ -d "$MYSQL_DATA/mysql" ] && [ -x /usr/local/libexec/mysqld ] && [ -x /usr/local/bin/mysqladmin ]; then
    service mysql-server onestatus >/dev/null 2>&1 || service mysql-server onestart >/dev/null 2>&1 || true
    if ! mysql_answers; then
        echo "${RED}  ERROR:\s""" + BROKEN + """
. Nothing was stopped and nothing was deleted. Its own words:${NC}"
        mysql_words
        echo " \s""" + ASIDE + """
mv $MYSQL_DATA $MYSQL_DATA.old"
        exit 1
    fi
    if ! mysql --no-defaults -u root -e "SELECT 1" >/dev/null 2>&1 \\
        && ! MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql --no-defaults -u root -e "SELECT 1" >/dev/null 2>&1; then
        echo "${RED}  ERROR: MySQL is here already, and\s""" + OTHERS + """
.${NC}"
        echo "  Nothing was stopped and nothing was deleted. The panel wants a MySQL of its own, and the next attempt makes it."
        echo " \s""" + ASIDE + """
service mysql-server onestop && mv $MYSQL_DATA $MYSQL_DATA.old"
        exit 1
    fi
fi

""";
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 3: CONFIGURE MySQL
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 3/10] Configuring MySQL...${NC}"

# Only from this machine from its first start, and without the X protocol: MySQL's own defaults are every address.
if [ ! -e /usr/local/etc/mysql/my.cnf ] && [ ! -e /usr/local/etc/my.cnf ]; then
    install -d -m 755 /usr/local/etc/mysql
    cat > /usr/local/etc/mysql/my.cnf << 'EOMYCNF' || exit 1
""" + org.daemoxcp.mail.system.MysqlListen.ONLY_HERE + """
EOMYCNF
    chmod 644 /usr/local/etc/mysql/my.cnf
fi
make_mysql_data || exit 1
# With the server only now: before, a restart in the middle would have FreeBSD's own script make a MySQL whose root has
# no password.
sysrc mysql_enable="YES"
service mysql-server start 2>/dev/null || service mysql-server restart 2>/dev/null || true

# The server must really answer, launching the start command is not enough.
# Without this check phases 3, 9 and 10 failed one by one and the installation
# declared itself successful anyway, leaving a system without a database.
if ! mysql_answers; then
    echo "${RED}  ERROR: the MySQL server is not answering, and Postfix, Dovecot and the webmail need it. Its own words:${NC}"
    mysql_words
    exit 1
fi

# A private folder for the two files holding a secret: root's credentials
# file and the SQL script. mktemp -d creates it 700 whatever the mask, so no other
# user gets in, and the content is sheltered from the moment it is born. Before, the SQL script
# was in /tmp and was set to 600 AFTER being written: in between there was a window
# in which anyone could read it. The global mask is not touched: further on the script
# writes files that must stay readable by roundcube and postfix.
# What an attempt cut by a power failure left goes first: it holds root's password.
find /var/tmp -mindepth 1 -maxdepth 1 -type d -user root -name 'daemoxcp-mail-mysql.*' -exec rm -rf {} + 2>/dev/null || true
MYSQL_WORK=$(mktemp -d /var/tmp/daemoxcp-mail-mysql.XXXXXXXX) || {
    echo "${RED}Error: cannot create the temporary folder${NC}"; exit 1; }
trap 'rm -rf "$MYSQL_WORK"' EXIT HUP INT TERM
MYSQL_ROOT_CNF="$MYSQL_WORK/root.cnf"
MYSQL_SETUP_SQL="$MYSQL_WORK/setup.sql"

# root's password. The one this script makes has it from the first moment (make_mysql_data, above). One that was
# already here, made by FreeBSD's own script, leaves root WITHOUT a password, and
# while it stays so any local user -- roundcube included, which runs the webmail -- has
# full powers over the database. Before, nobody set it: the script ran "mysql -u root"
# and, if it failed, "mysql -u root --password=".
#
# If it gets in without a password, this MySQL is new and the password is set now. If it does
# not, a password is already there and must be the panel's: no guessing.
# Without any password option and without options files (--no-defaults): so it really tries
# "root without a password", and MySQL does not print "Using a password on the command line
# interface can be insecure", which with an empty --password= showed up in the installation log.
if mysql --no-defaults -u root -e "SELECT 1" >/dev/null 2>&1; then
    echo "  Fresh MySQL: setting the root password"
    # Here-document NOT quoted: $MYSQL_ROOT_PASSWORD expands only once, so a
    # dollar INSIDE the password is not expanded again. The generator's alphabet has no
    # apostrophe, quotes, backslash or backtick, which would break the line here.
    if ! mysql --no-defaults -u root << EOROOT
ALTER USER 'root'@'localhost' IDENTIFIED BY '$MYSQL_ROOT_PASSWORD';
FLUSH PRIVILEGES;
EOROOT
    then
        echo "${RED}  ERROR: cannot set the MySQL root password.${NC}"
        exit 1
    fi
fi

# From here on root is ALWAYS used this way: the password in a 600 file read by mysql, never
# in "-p..." on the command line, which "ps" shows to everyone. The quotes around the
# value are needed because in MySQL's options files an unquoted '#' starts a comment.
cat > "$MYSQL_ROOT_CNF" << EOCNF
[client]
user=root
password="$MYSQL_ROOT_PASSWORD"
EOCNF

if ! mysql --defaults-extra-file="$MYSQL_ROOT_CNF" -e "SELECT 1" >/dev/null 2>&1; then
    echo "${RED}  ERROR: the MySQL root password does not work.${NC}"
    echo "  MySQL was already here with a root password that the panel does not know."
    echo "  Set it to the one in the panel secrets file, or let the panel install MySQL."
    exit 1
fi

# Create database and tables
cat > "$MYSQL_SETUP_SQL" << EOSQL
CREATE DATABASE IF NOT EXISTS $MYSQL_DATABASE CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$MYSQL_USER'@'localhost' IDENTIFIED BY '$MYSQL_PASSWORD';
CREATE USER IF NOT EXISTS '$MYSQL_USER'@'127.0.0.1' IDENTIFIED BY '$MYSQL_PASSWORD';
ALTER USER '$MYSQL_USER'@'localhost' IDENTIFIED BY '$MYSQL_PASSWORD';
ALTER USER '$MYSQL_USER'@'127.0.0.1' IDENTIFIED BY '$MYSQL_PASSWORD';
GRANT ALL PRIVILEGES ON $MYSQL_DATABASE.* TO '$MYSQL_USER'@'localhost';
GRANT ALL PRIVILEGES ON $MYSQL_DATABASE.* TO '$MYSQL_USER'@'127.0.0.1';
FLUSH PRIVILEGES;
USE $MYSQL_DATABASE;

SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS audit_log, rspamd_training, email_statistics, roundcube_tokens;
DROP TABLE IF EXISTS auto_responders, sieve_filters, forwarding_rules, rate_limits;
DROP TABLE IF EXISTS admin_passkeys, panel_sessions, login_code_email, login_code_console, stepup_code, email_change_code;
DROP TABLE IF EXISTS panel_settings, panel_admin, installed_components;
DROP TABLE IF EXISTS aliases, mailboxes, domains;
SET FOREIGN_KEY_CHECKS = 1;

-- Domains
CREATE TABLE domains (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    description TEXT,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    dkim_selector VARCHAR(50) DEFAULT 'mail',
    dkim_private_key TEXT,
    dkim_public_key TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Mailboxes
CREATE TABLE mailboxes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain_id INT NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    name VARCHAR(255),
    quota_mb INT DEFAULT 1024,
    active BOOLEAN DEFAULT TRUE,
    receive_enabled BOOLEAN DEFAULT TRUE,
    junk_expunge_days SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    trash_expunge_days SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP NULL,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Aliases
CREATE TABLE aliases (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain_id INT NOT NULL,
    source VARCHAR(255) NOT NULL,
    destination VARCHAR(255) NOT NULL,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    UNIQUE KEY unique_alias (source, destination)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Panel admin
-- No password: passkeys and email codes. The panel adds its login tables when it starts.
CREATE TABLE panel_admin (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email_enc VARCHAR(512) NULL,
    email_index CHAR(64) CHARACTER SET ascii NULL,
    user_handle VARCHAR(64) CHARACTER SET ascii NULL,
    created_at DATETIME NULL,
    last_login DATETIME NULL,
    active BOOLEAN DEFAULT TRUE,
    role ENUM('superadmin', 'admin', 'operator', 'viewer') DEFAULT 'admin',
    theme VARCHAR(10) DEFAULT 'auto',
    language VARCHAR(5) NULL,
    UNIQUE KEY uq_admin_email_index (email_index),
    UNIQUE KEY uq_admin_user_handle (user_handle)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Panel settings
CREATE TABLE panel_settings (
    setting_key VARCHAR(64) PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Rate limits
CREATE TABLE rate_limits (
    id INT AUTO_INCREMENT PRIMARY KEY,
    target_type ENUM('global', 'domain', 'mailbox') NOT NULL,
    target_id INT NULL,
    max_per_hour INT DEFAULT 100,
    max_per_day INT DEFAULT 1000,
    max_recipients INT DEFAULT 50,
    enabled BOOLEAN DEFAULT TRUE,
    no_limit BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_target (target_type, target_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- The global sending limits, saved from the first start: a new server never sends without a limit. The page changes
-- them; a mailbox gets a limit of its own, or none, from the same page.
INSERT INTO rate_limits (target_type, target_id, max_per_hour, max_per_day, max_recipients, enabled, no_limit)
VALUES ('global', 0, 50, 500, 50, TRUE, FALSE);

-- Auto-responders
CREATE TABLE auto_responders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    mailbox_id INT NOT NULL UNIQUE,
    enabled BOOLEAN DEFAULT FALSE,
    subject VARCHAR(255) NOT NULL DEFAULT 'Out of Office',
    body TEXT NOT NULL,
    start_date DATE NULL,
    end_date DATE NULL,
    interval_hours INT DEFAULT 24,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Forwarding rules
CREATE TABLE forwarding_rules (
    id INT AUTO_INCREMENT PRIMARY KEY,
    mailbox_id INT NOT NULL,
    destination VARCHAR(255) NOT NULL,
    keep_copy BOOLEAN DEFAULT TRUE,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Installed components
CREATE TABLE installed_components (
    id INT AUTO_INCREMENT PRIMARY KEY,
    component_name VARCHAR(50) NOT NULL UNIQUE,
    version VARCHAR(20),
    installed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status ENUM('installed', 'uninstalled', 'failed') DEFAULT 'installed'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Sieve filters
CREATE TABLE sieve_filters (
    id INT AUTO_INCREMENT PRIMARY KEY,
    mailbox_id INT NOT NULL,
    name VARCHAR(100) NOT NULL,
    priority INT DEFAULT 0,
    enabled BOOLEAN DEFAULT TRUE,
    conditions JSON NOT NULL,
    actions JSON NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Roundcube tokens
CREATE TABLE roundcube_tokens (
    token VARCHAR(64) PRIMARY KEY,
    mailbox_id INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    used BOOLEAN DEFAULT FALSE,
    FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Email statistics
CREATE TABLE email_statistics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    stat_date DATE NOT NULL,
    mailbox_id INT NULL,
    domain_id INT NULL,
    sent_count INT DEFAULT 0,
    received_count INT DEFAULT 0,
    spam_count INT DEFAULT 0,
    virus_count INT DEFAULT 0,
    bounced_count INT DEFAULT 0,
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    UNIQUE KEY unique_daily_stat (stat_date, mailbox_id, domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Rspamd training
CREATE TABLE rspamd_training (
    id INT AUTO_INCREMENT PRIMARY KEY,
    message_id VARCHAR(255) NOT NULL,
    trained_as ENUM('spam', 'ham') NOT NULL,
    trained_by INT NULL,
    trained_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (trained_by) REFERENCES panel_admin(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Audit log
CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    action VARCHAR(100) NOT NULL,
    username VARCHAR(255),
    ip_address VARCHAR(45) NOT NULL,
    details TEXT,
    user_agent VARCHAR(512),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_action (action),
    INDEX idx_username (username),
    INDEX idx_ip (ip_address),
    INDEX idx_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
EOSQL

# "-p''" collapsed into a bare "-p" and made the operator be asked for the password, with the
# error message hidden by 2>/dev/null. Now root has a password and it is passed
# through the credentials file, so there is nothing left to guess and nothing to hide.
# And no "|| true": if the database is not created there is nothing to stand on.
if ! mysql --defaults-extra-file="$MYSQL_ROOT_CNF" < "$MYSQL_SETUP_SQL"; then
    echo "${RED}  ERROR: cannot create the database and its tables.${NC}"
    exit 1
fi
rm -f "$MYSQL_SETUP_SQL"

echo "${GREEN}  MySQL configured${NC}"

""";
    }
}
