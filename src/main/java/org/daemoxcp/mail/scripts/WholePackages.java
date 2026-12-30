package org.daemoxcp.mail.scripts;

/**
 * The packages an installation puts in, whole even when it was cut: the shell functions {@code packages_begin} and
 * {@code packages_end}, to go around what installs them. The same in both panels.
 *
 * <p>pkg writes in its own list, on the disk at once, that a package is installed; the package's files reach the disk up to
 * five seconds later. If the power goes in between, the server believes installed a package whose files are empty, or whose own
 * script never ran, and the next attempt found it there and went on (measured on 30/12/2026: ClamAV, seven seconds into the
 * packages). Now the list of before is kept while they are put in: found there, the attempt before this one was cut, and what
 * it had put in is installed again.
 */
public final class WholePackages {

    private WholePackages() {}

    /** The two functions. {@code packages_begin} answers 1, with the reason said, when a package could not be installed again: the list stays, for the next attempt. */
    public static final String SHELL = """
# packages_begin and packages_end, around what installs packages. pkg's own list is on the disk at once, a package's files up
# to five seconds later: if the power goes in between, the package is there for pkg and its files are empty. The list of
# before stays in $PACKAGES_AT_WORK until everything is on the disk; found at the beginning, the attempt before this one
# was cut, and the packages it had put in are installed again. Not the Java that was here already: it may be running this.
PACKAGES_AT_WORK=/var/db/daemoxcp-mail/packages-at-work
packages_list() {
    pkg query '%n %v %t' | LC_ALL=C sort
}
packages_begin() {
    if [ -s "$PACKAGES_AT_WORK" ]; then
        packages_again=$(packages_list | awk 'NR == FNR { had[$1] = $0; next }
            { was = ($1 in had); if (!(was && had[$1] == $0) && !(was && $1 ~ /^openjdk/)) print $1 }' "$PACKAGES_AT_WORK" -)
        [ -n "$packages_again" ] || return 0
        echo "  The attempt before this one was cut while it put in packages. Installed again, so that their files are whole:"
        echo "  "$packages_again
        packages_locked=$(for p in $packages_again; do pkg query '%k %n' "$p"; done | sed -n 's/^1 //p')
        [ -z "$packages_locked" ] || pkg unlock -q -y $packages_locked
        pkg install -f -y -U $packages_again
        packages_status=$?
        [ -z "$packages_locked" ] || pkg lock -q -y $packages_locked
        [ "$packages_status" -eq 0 ] && return 0
        echo "  ERROR: they could not be installed again (pkg exited $packages_status)."
        return 1
    fi
    [ -d "${PACKAGES_AT_WORK%/*}" ] || install -d -m 755 "${PACKAGES_AT_WORK%/*}"
    packages_list > "$PACKAGES_AT_WORK.new" && fsync "$PACKAGES_AT_WORK.new" &&
        mv -f "$PACKAGES_AT_WORK.new" "$PACKAGES_AT_WORK" && fsync "$PACKAGES_AT_WORK" && return 0
    echo "  ERROR: $PACKAGES_AT_WORK could not be written."
    return 1
}
packages_end() {
    sync
    zpool sync 2>/dev/null
    rm -f "$PACKAGES_AT_WORK"
}
""";
}
