package org.daemoxcp.mail.scripts;

/**
 * MySQL's data folder made whole, or not there at all: the shell function {@code make_mysql_data}, for the script that
 * installs MySQL. The same in both panels.
 *
 * <p>Until 28/12/2026 MySQL prepared it in its place, for some seconds: with the server restarted in the middle (measured,
 * terminal menu, "Try again") there was half a folder that MySQL refused from then on ("the database was not shut down
 * cleanly after creating the data files"), and every new attempt ended there. Now it is made in a folder of its own inside
 * and its files are moved to their place when it is finished, the {@code mysql} folder, which says that a database is
 * there, last. Whatever the instant it is cut at, the next attempt goes on from there or begins again. root has its
 * password from the first moment. Nothing that was in the folder before is ever deleted.
 */
public final class MysqlDataFolder {

    private MysqlDataFolder() {}

    /** The function; whoever calls it has MYSQL_DATA (the folder) and MYSQL_ROOT_PASSWORD set. It answers 1, with the reason said, when there is no database at the end. */
    public static final String SHELL = """
# make_mysql_data: MySQL's data folder, $MYSQL_DATA, where there is no database yet. It is made in its .being-made and moved
# to its place when it is finished, the "mysql" folder last: cut at any instant (the server restarted, the power gone),
# the next attempt goes on from there or begins again. root has its password ($MYSQL_ROOT_PASSWORD) from the start.
make_mysql_data() {
    mysql_new="$MYSQL_DATA/.being-made"
    mysql_say="$MYSQL_DATA.first"
    # Left there only by a cut: the power, a kill
    rm -rf "$mysql_say"
    [ -d "$MYSQL_DATA/mysql" ] && return 0
    [ -d "$MYSQL_DATA" ] || install -d -o mysql -g mysql -m 750 "$MYSQL_DATA" || return 1
    if [ ! -e "$mysql_new/.whole" ]; then
        rm -rf "$mysql_new"
        if [ -n "$(ls "$MYSQL_DATA")" ]; then
            echo "ERROR: $MYSQL_DATA holds files but no MySQL database, and nothing in it was touched. Its files:"
            ls -A "$MYSQL_DATA" | head -20
            echo "If they are of no use, move the folder away (mv $MYSQL_DATA $MYSQL_DATA.old) and try again."
            return 1
        fi
        echo "Making MySQL's data folder..."
        # mkdir and chown -h follow no link that the user mysql, whose folder this is, could have put there
        mkdir -m 750 "$mysql_new" && chown -h mysql:mysql "$mysql_new" || return 1
        # root's password in a file that only root writes and mysql reads, beside MySQL's folder, where only root writes:
        # never among a program's arguments, and gone however this ends
        (
            mkdir -m 710 "$mysql_say" || exit 1
            trap 'rm -rf "$mysql_say"' EXIT
            trap 'exit 1' HUP INT TERM
            ( umask 027; printf "ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '%s';\\n" "$MYSQL_ROOT_PASSWORD" > "$mysql_say/root.sql" ) || exit 1
            chgrp mysql "$mysql_say" "$mysql_say/root.sql" || exit 1
            /usr/local/libexec/mysqld --initialize-insecure --init-file="$mysql_say/root.sql" --user=mysql --basedir=/usr/local \\
                --datadir="$mysql_new" --innodb-data-home-dir="$mysql_new" --innodb-log-group-home-dir="$mysql_new"
        )
        mysql_made=$?
        if [ "$mysql_made" -ne 0 ]; then
            echo "ERROR: MySQL's data folder was not made (mysqld exited $mysql_made)."
            rm -rf "$mysql_new"
            return 1
        fi
        sync
        mkdir "$mysql_new/.whole" || return 1
    fi
    for mysql_file in "$mysql_new"/*; do
        [ "${mysql_file##*/}" = mysql ] && continue
        [ -e "$mysql_file" ] || continue
        mv "$mysql_file" "$MYSQL_DATA/" || return 1
    done
    mv "$mysql_new/mysql" "$MYSQL_DATA/" || return 1
    rm -rf "$mysql_new"
    chmod 750 "$MYSQL_DATA"
}

# mysql_answers: 0 once MySQL answers; 1 once its process has been gone for five seconds. As long as it lives it is waited
# for, up to ten minutes: stopped by a power cut it puts its databases right before it answers and before it writes its
# number, and "service mysql-server status" calls it "not running" all that time (measured, 29/12/2026).
mysql_answers() {
    mysql_waited=0
    mysql_gone=0
    while [ "$mysql_waited" -lt 600 ]; do
        /usr/local/bin/mysqladmin --no-defaults ping >/dev/null 2>&1 && return 0
        if pgrep -j none -x mysqld >/dev/null; then mysql_gone=0; else mysql_gone=$((mysql_gone + 1)); fi
        [ "$mysql_gone" -lt 5 ] || return 1
        mysql_waited=$((mysql_waited + 1))
        [ "$mysql_waited" -ne 20 ] || echo "MySQL is still starting: after a sudden stop it puts its databases right first, and that can take minutes..."
        sleep 1
    done
    return 1
}

# mysql_words: why MySQL does not start: the first two errors of its last start, the ones the others come from. A folder with no database but MySQL's own, left
# halfway by an installation of before 28/12/2026, can be put aside: how is said, and it is left to whoever reads.
mysql_words() {
    mysql_log=$(ls -t "$MYSQL_DATA"/*.err /var/log/mysql/error.log 2>/dev/null | head -1)
    [ -z "$mysql_log" ] || awk '/starting as process/ { n = 0 } /\\[ERROR\\]/ && n < 2 { said[++n] = $0 }
        END { for (i = 1; i <= n; i++) print said[i] }' "$mysql_log" \\
        | sed 's/^[^[]*\\[ERROR\\] *//'
    mysql_others=$(find "$MYSQL_DATA" -mindepth 1 -maxdepth 1 -type d ! -name mysql ! -name performance_schema ! -name sys ! -name '#*' ! -name '.*' 2>/dev/null)
    [ -n "$mysql_others" ] || echo "There is no database of yours in $MYSQL_DATA: with \\"mv $MYSQL_DATA $MYSQL_DATA.old\\" the next attempt makes a new one."
}
""";
}
