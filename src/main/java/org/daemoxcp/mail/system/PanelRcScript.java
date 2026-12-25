package org.daemoxcp.mail.system;

/**
 * The panel's startup script in /usr/local/etc/rc.d, in a single place: it is written by the "Automatic start"
 * page (UpdateManager.panelRcScript) and by the switch to the new name (PanelServiceRename), and it must be the
 * same text.
 *
 * <p>The service is named like the product where the hyphen cannot be used (Product.ID): rc.subr calls the
 * variables ${name}_enable, ${name}_jar and so on, and a shell variable name has no hyphens. The text is in
 * English, like everything the panel writes outside the language files, and carries the panel's signature
 * (PanelMarker.WRITTEN): RcScriptRepair touches only the scripts that carry it.
 */
public final class PanelRcScript {

    public static final String NAME = Product.ID;
    public static final String PATH = "/usr/local/etc/rc.d/" + NAME;
    public static final String PIDFILE = "/var/run/" + NAME + ".pid";
    /** Where daemon(8) writes what the panel prints (the service log). */
    public static final String LOG = DataFolderRename.NEW + "/panel.log";

    /** The script's two messages (RcScriptRepair recognises the earlier ones). */
    static final String STARTING = "echo \"Starting ${name} (web only). Log: ${" + NAME + "_log}\"";
    static final String RUNNING = "echo \"${name}: already running (pid $(cat ${pidfile}))\"";

    /**
     * Before the start: the java the panel runs with is there and works, and the panel has answered on it. Otherwise the
     * copy made before its last update is put back: the power cut while the Java package was being replaced left a panel
     * that could never start again, and with it nobody to complete the update (23/12/2026); and one that comes before the
     * panel has answered on the new Java leaves a Java nobody has tried. While the update's script is at work nothing is
     * done here: it starts the panel itself, on the new Java, to ask it for an answer (pgrep -a: it is then an ancestor of
     * these lines, and pgrep leaves its ancestors out; seen on the test VM on 24/12/2026). Written by text() and by
     * RcScriptRepair in the scripts of before.
     */
    static final String JAVA_BACK =
              "\t# While the panel's Java is being updated, way-back names the copy made before. There, with nobody at work on\n"
            + "\t# that update: the server stopped before the panel had answered on the new Java. That copy is put back, and so\n"
            + "\t# is the last one when the java does not start at all, or the panel could never start again. The update can\n"
            + "\t# then be repeated.\n"
            + "\t_jdk=" + JavaUpdate.JDK_DIR + "\n"
            + "\t_copy=\n"
            + "\tif ! pgrep -qaf \"^/bin/sh ${_jdk}/.*/upgrade-jdk[.]sh\"; then\n"
            + "\t\t[ ! -f \"${_jdk}/way-back\" ] || _copy=$(head -1 \"${_jdk}/way-back\")\n"
            + "\t\tif [ ! -f \"${_copy}\" ] && ! \"${" + NAME + "_java}\" -version >/dev/null 2>&1; then\n"
            + "\t\t\t_copy=$(ls -1t \"${_jdk}\"/*/*.pkg 2>/dev/null | head -1)\n"
            + "\t\tfi\n"
            + "\tfi\n"
            + "\tif [ -f \"${_copy}\" ]; then\n"
            + "\t\techo \"${name}: putting back the Java from before: ${_copy}\"\n"
            + "\t\t_pkg=$(/usr/sbin/pkg query -F \"${_copy}\" %n)\n"
            + "\t\t_locked=$(/usr/sbin/pkg query %k \"${_pkg}\")\n"
            + "\t\t/usr/sbin/pkg unlock -qy \"${_pkg}\"\n"
            + "\t\t/usr/sbin/pkg add -f \"${_copy}\" && rm -f \"${_jdk}/way-back\"\n"
            + "\t\t[ \"${_locked}\" != 1 ] || /usr/sbin/pkg lock -qy \"${_pkg}\"\n"
            + "\tfi\n";
    /** The same lines as version 1.0.7 wrote them: only a java that did not start was put back. */
    static final String JAVA_BACK_107 =
              "\t# The java it runs with does not start (the power cut while it was being updated): the copy made before\n"
            + "\t# that update is put back, or the panel could never start again. The update can then be repeated.\n"
            + "\tif ! \"${" + NAME + "_java}\" -version >/dev/null 2>&1; then\n"
            + "\t\t_copy=$(ls -1t " + JavaUpdate.JDK_DIR + "/*/*.pkg 2>/dev/null | head -1)\n"
            + "\t\tif [ -n \"${_copy}\" ]; then\n"
            + "\t\t\techo \"${name}: ${" + NAME + "_java} does not start; putting back ${_copy}\"\n"
            + "\t\t\t/usr/sbin/pkg add -f \"${_copy}\"\n"
            + "\t\tfi\n"
            + "\tfi\n";
    /** The line JAVA_BACK goes before. */
    static final String JAVA_BACK_BEFORE = "\tmkdir -p \"$(dirname \"${" + NAME + "_log}\")\"\n";

    private PanelRcScript() {}

    /**
     * The script with JAVA_BACK, in place of version 1.0.7's lines or where they go; or as it is if it has it already, if
     * somebody changed those lines, or if it is not shaped as text() writes it. Pure.
     */
    static String withJavaBack(String script) {
        if (script.contains(JAVA_BACK_107)) return script.replace(JAVA_BACK_107, JAVA_BACK);
        int at = script.indexOf(JAVA_BACK_BEFORE);
        return at < 0 || script.contains(JavaUpdate.JDK_DIR) ? script : script.substring(0, at) + JAVA_BACK + script.substring(at);
    }

    /**
     * The script's text. Pure.
     *
     * @param dir  the folder the panel starts from (database/, install_scripts/ are relative to it)
     * @param java the java it runs with
     * @param jar  the jar
     * @param opts the virtual machine's options
     */
    public static String text(String dir, String java, String jar, String opts) {
        String v = NAME;
        return "#!/bin/sh\n"
             + "#\n"
             + "# PROVIDE: " + v + "\n"
             + "# REQUIRE: LOGIN\n"
             + "# KEYWORD: shutdown\n"
             + "#\n"
             + "# " + PanelMarker.WRITTEN + ". " + Product.NAME + " in web-only mode (--web): no menu on\n"
             + "# the screen, no terminal needed. For the menu: service " + v + " stop, then start the jar by hand\n"
             + "# without --web.\n"
             + "#\n"
             + "# Enable it with:  sysrc " + v + "_enable=YES\n"
             + "\n"
             + ". /etc/rc.subr\n"
             + "\n"
             + "# Started by rc.d the panel gets PATH=/sbin:/bin:/usr/sbin:/usr/bin, without /usr/local, where half of the\n"
             + "# tools it uses live (mysql, doveadm, postmap, rspamadm, fail2ban-client, nginx). The panel completes the PATH\n"
             + "# of what it runs by itself; setting it here too makes the environment plain to whoever reads this file.\n"
             + "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n"
             + "export PATH\n"
             + "\n"
             + "name=" + v + "\n"
             + "rcvar=" + v + "_enable\n"
             + "\n"
             + "load_rc_config $name\n"
             + "\n"
             + ": ${" + v + "_enable:=\"NO\"}\n"
             + ": ${" + v + "_dir:=\"" + dir + "\"}\n"
             + ": ${" + v + "_java:=\"" + java + "\"}\n"
             + ": ${" + v + "_jar:=\"" + jar + "\"}\n"
             + ": ${" + v + "_opts:=\"" + opts + "\"}\n"
             + ": ${" + v + "_log:=\"" + LOG + "\"}\n"
             + "\n"
             + "pidfile=\"/var/run/${name}.pid\"\n"
             + "# rc.subr compares the pid in the pidfile with procname: daemon -p writes the pid of the child, which is java\n"
             + "# after the exec. With /usr/sbin/daemon here, status would always say the panel is not running.\n"
             + "procname=\"${" + v + "_java}\"\n"
             + "\n"
             + "start_cmd=\"${name}_start\"\n"
             + "stop_postcmd=\"${name}_poststop\"\n"
             + "\n"
             + v + "_start()\n"
             + "{\n"
             + "\t# kill -0 rather than pgrep -F: POSIX, the same everywhere, and it can be tested.\n"
             + "\tif [ -f \"${pidfile}\" ] && kill -0 \"$(cat \"${pidfile}\")\" 2>/dev/null; then\n"
             + "\t\t" + RUNNING + "\n"
             + "\t\treturn 1\n"
             + "\tfi\n"
             + JAVA_BACK
             + JAVA_BACK_BEFORE
             + "\t# The log grows by appending: past 10 MB it is set aside.\n"
             + "\tif [ -f \"${" + v + "_log}\" ] && [ $(stat -f %z \"${" + v + "_log}\") -gt 10485760 ]; then\n"
             + "\t\tmv \"${" + v + "_log}\" \"${" + v + "_log}.1\"\n"
             + "\tfi\n"
             + "\t" + STARTING + "\n"
             + "\t/usr/sbin/daemon -f -o \"${" + v + "_log}\" -p \"${pidfile}\" -t \"${name}\" \\\n"
             + "\t\t/bin/sh -c \"cd '${" + v + "_dir}' && exec '${" + v + "_java}' ${" + v + "_opts} -jar '${" + v + "_jar}' --web\"\n"
             + "}\n"
             + "\n"
             + v + "_poststop()\n"
             + "{\n"
             + "\trm -f \"${pidfile}\"\n"
             + "}\n"
             + "\n"
             + "run_rc_command \"$1\"\n";
    }
}
