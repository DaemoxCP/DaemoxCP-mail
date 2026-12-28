package org.daemoxcp.mail.scripts;

/**
 * Phase 9 of the mail server's installation script: Roundcube, the webmail, with its database account, PHP and
 * its own PHP-FPM pool, and nginx.
 *
 * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only
 * in a class of its own.
 */
final class MailInstallWebmail {

    private MailInstallWebmail() {
    }

    /** This part of the script, as the installation runs it. */
    static String text() {
        return """
# =============================================================================
# PHASE 9: CONFIGURE ROUNDCUBE
# =============================================================================
echo ""
echo "${YELLOW}[PHASE 9/10] Configuring Roundcube...${NC}"

# Its tables are whole when Roundcube's own list of versions, the last thing its script writes, is there. An attempt cut
# while it made them left a part of them, and MySQL refused the script ever after ("Table 'session' already exists"),
# which nobody said: made again from nothing, unless somebody's contacts are already in it.
webmail_whole() {
    [ -n "$(mysql --defaults-extra-file="$MYSQL_ROOT_CNF" -N -e "SELECT value FROM roundcubemail.system WHERE name='roundcube-version'" 2>/dev/null)" ]
}
if ! webmail_whole; then
    WEBMAIL_USERS=$(mysql --defaults-extra-file="$MYSQL_ROOT_CNF" -N -e "SELECT COUNT(*) FROM roundcubemail.users" 2>/dev/null || true)
    if [ "${WEBMAIL_USERS:-0}" != 0 ]; then
        echo "${RED}  ERROR: the webmail's database, roundcubemail, is not whole, and it holds the settings of $WEBMAIL_USERS people.${NC}"
        echo "  Put it back from a copy, or rename it, then try again."
        exit 1
    fi
    mysql --defaults-extra-file="$MYSQL_ROOT_CNF" -e "DROP DATABASE IF EXISTS roundcubemail" || exit 1
fi

# Roundcube's database, and its MySQL user: roundcube, with privileges on roundcubemail and
# nothing else. Before, the webmail got in as the panel's user, which also has the mail
# database (mailboxes, password hashes, administrators): whoever took the webmail read the
# password in config.inc.php and with it everything else. On a reinstallation the panel's
# user loses the privileges on roundcubemail that the previous version had given it.
if ! mysql --defaults-extra-file="$MYSQL_ROOT_CNF" << ROUNDCUBE_DB
CREATE DATABASE IF NOT EXISTS roundcubemail CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
""" + org.daemoxcp.mail.scripts.RoundcubeDbAccountScript.sql("$ROUNDCUBE_DB_PASSWORD", "$MYSQL_USER") + """
FLUSH PRIVILEGES;
ROUNDCUBE_DB
then
    echo "${RED}  ERROR: cannot create the webmail database or its MySQL user.${NC}"
    exit 1
fi

if ! webmail_whole; then
    # root creates Roundcube's tables, from the credentials file: "-p$MYSQL_PASSWORD"
    # also put this password on the command line, where anyone reads it with "ps".
    if ! mysql --defaults-extra-file="$MYSQL_ROOT_CNF" roundcubemail < /usr/local/www/roundcube/SQL/mysql.initial.sql || ! webmail_whole; then
        echo "${RED}  ERROR: the webmail's tables could not be made.${NC}"
        exit 1
    fi
fi

# 32 characters for AES-256-CBC (RoundcubeCipher.java, finding 239): DES-EDE3-CBC, Roundcube's default, is there
# only for compatibility.
ROUNDCUBE_DES_KEY=$(openssl rand -base64 48 | tr -d '/+=' | head -c 32)

# It holds the database's password: root's alone from the moment it is made.
( umask 077; : > /usr/local/www/roundcube/config/config.inc.php )
cat > /usr/local/www/roundcube/config/config.inc.php << ROUNDCUBE_CONFIG
<?php
\\$config['db_dsnw'] = 'mysql://roundcube:$ROUNDCUBE_DB_PASSWORD@127.0.0.1/roundcubemail';
\\$config['imap_host'] = 'ssl://127.0.0.1:993';
\\$config['imap_auth_type'] = 'LOGIN';
\\$config['imap_conn_options'] = array(
    'ssl' => array('verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true)
);
\\$config['smtp_host'] = 'tls://127.0.0.1:587';
\\$config['smtp_user'] = '%u';
\\$config['smtp_pass'] = '%p';
\\$config['smtp_auth_type'] = 'LOGIN';
\\$config['smtp_conn_options'] = array(
    'ssl' => array('verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true)
);
\\$config['product_name'] = 'Webmail';
\\$config['des_key'] = '$ROUNDCUBE_DES_KEY';
\\$config['cipher_method'] = 'AES-256-CBC';
\\$config['skin'] = 'elastic';
\\$config['language'] = null;   // the browser's
\\$config['enable_installer'] = false;
\\$config['default_charset'] = 'UTF-8';
\\$config['create_default_folders'] = true;
\\$config['plugins'] = array('archive', 'zipdownload');
ROUNDCUBE_CONFIG

# Who can read config.inc.php (the database password, the des_key), temp and logs is decided
# further on by RoundcubeUser's piece, after the pool: root:roundcube 640, no longer root:www.
chmod 600 /usr/local/www/roundcube/config/config.inc.php

# Generate SSO key. Only the panel reads it: the plugin has the secret in its configuration.
if [ ! -f /var/db/daemoxcp-mail/roundcube_sso.key ]; then
    ( umask 077; openssl rand 32 > /var/db/daemoxcp-mail/roundcube_sso.key )
fi
chmod 600 /var/db/daemoxcp-mail/roundcube_sso.key
chown root:wheel /var/db/daemoxcp-mail/roundcube_sso.key

# php.ini
#
# The php84 package does NOT install it: /usr/local/etc only has the samples
# php.ini-production and php.ini-development, and without php.ini PHP starts on the default
# values compiled in. Checked after a full installation: the file was not
# there and php-fpm ran anyway. Those defaults are the reason why a 3 MB attachment
# could not be sent (upload_max_filesize = 2M) and PHP did not know which time zone
# it was in.
#
# The upload limits are set on Postfix's message_size_limit (50 MB, defined
# above in this same script): the real ceiling stays that one, PHP must not be the
# bottleneck hiding it. post_max_size is above upload_max_filesize because
# the rest of the form travels in the same request.
cat > /usr/local/etc/php.ini << 'PHPINIEOF'
""" + org.daemoxcp.mail.system.PhpHardening.INI + """
PHPINIEOF

if [ ! -f /usr/local/etc/php.ini ]; then
    echo "${RED}  ERROR: cannot write /usr/local/etc/php.ini${NC}"
    exit 1
fi
chmod 644 /usr/local/etc/php.ini

# Roundcube's sessions folder and PHP's error log.
# They belong to roundcube, which writes there: RoundcubeUser's piece sets owner and permissions,
# after the pool.
mkdir -p /var/db/daemoxcp-mail/php_sessions
chmod 700 /var/db/daemoxcp-mail/php_sessions
touch /var/log/php_errors.log
chmod 640 /var/log/php_errors.log

# The rotation, otherwise that log grows without end. The folder is created: on a
# freshly installed FreeBSD it is not there, but /etc/newsyslog.conf already includes it.
mkdir -p /usr/local/etc/newsyslog.conf.d
cat > /usr/local/etc/newsyslog.conf.d/php-errors.conf << 'PHPLOGEOF'
# PHP's error log (written by the DaemoxCP Mail installation)
/var/log/php_errors.log    roundcube:roundcube    640    7    1024    *    BCJN
PHPLOGEOF

echo "${GREEN}  php.ini written${NC}"

# PHP-FPM: Roundcube's pool, with its own user (before, it was the www pool, nginx's user).
"""
            + org.daemoxcp.mail.system.RoundcubeUser.shellPool() + """

# Determine SSL for Roundcube
if [ -n "$ROUNDCUBE_SSL_CERT" ] && [ -f "$ROUNDCUBE_SSL_CERT" ]; then
    RC_SSL_CERT="$ROUNDCUBE_SSL_CERT"
    RC_SSL_KEY="$ROUNDCUBE_SSL_KEY"
else
    RC_SSL_CERT="/usr/local/etc/ssl/mail/fullchain.pem"
    RC_SSL_KEY="/usr/local/etc/ssl/mail/privkey.pem"
fi

# Nginx
mkdir -p /usr/local/etc/nginx /var/log/nginx
# The file is the one the panel writes too (NginxMain, a single source): the default_server block that answers 444
# to the other names, server_tokens off and the webmail's security headers. The values go in place of the
# placeholders with sed; & | and \\ in the paths are escaped, because they mean something to sed.
cat > /usr/local/etc/nginx/nginx.conf << 'NGINX_CONF'
""" + org.daemoxcp.mail.system.NginxMain.template() + """
NGINX_CONF
RC_ROOT=/usr/local/www/roundcube
if [ -d /usr/local/www/roundcube/public_html ]; then
    RC_ROOT=/usr/local/www/roundcube/public_html
    echo "  Roundcube 1.7 or later: nginx root set to public_html"
fi
sed_value() { printf '%s' "$1" | sed -e 's/[&|\\\\]/\\\\&/g'; }
sed -i '' -e "s|__RC_DOMAIN__|$(sed_value "$ROUNDCUBE_DOMAIN")|g" -e "s|__RC_PORT__|$(sed_value "$ROUNDCUBE_PORT")|g" \\
    -e "s|__RC_CERT__|$(sed_value "$RC_SSL_CERT")|g" -e "s|__RC_KEY__|$(sed_value "$RC_SSL_KEY")|g" \\
    -e "s|__RC_ROOT__|$(sed_value "$RC_ROOT")|g" /usr/local/etc/nginx/nginx.conf
if grep -q '__RC_' /usr/local/etc/nginx/nginx.conf; then
    echo "${RED}  nginx.conf still has a placeholder${NC}"
fi

sysrc nginx_enable="YES"
sysrc php_fpm_enable="YES"
"""
            + org.daemoxcp.mail.system.RoundcubeUser.shellOwnership() + """
echo "${GREEN}  Roundcube configured${NC}"

""";
    }
}
