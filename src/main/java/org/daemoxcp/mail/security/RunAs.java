package org.daemoxcp.mail.security;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * A command as a user without privileges, from root: {@code chroot -u <user> -g <group> -G <group> /}, with an
 * environment of the panel's choosing.
 *
 * <p>Why the environment matters: chroot(8) starts as root and drops to the user only after it has started. Until then
 * the dynamic linker reads LD_PRELOAD, LD_LIBRARY_PATH and their kin from the environment and loads what they name into
 * that root process (rtld(1) ignores them only for set-user-ID programs, and chroot is not one). So chroot always gets
 * {@link #environment()}, which nobody else writes, and whatever the command itself needs is set after the drop
 * ({@code /usr/bin/env -i NAME=VALUE ...}).
 *
 * <p>Why {@code -G}: without it the command keeps root's supplementary groups, wheel and operator, and operator reads the
 * raw disks.
 */
public final class RunAs {

    private RunAs() {}

    /** FreeBSD's PATH with /usr/local: what a command run as another user finds. */
    public static final String PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin";

    /** A user or group as chroot takes it: a system name or a number. */
    private static final Pattern NAME = Pattern.compile("[a-z_][a-z0-9_-]{0,31}|[0-9]{1,10}");

    /** The environment chroot starts with: a PATH and the language of the C library, nothing else. */
    public static Map<String, String> environment() {
        Map<String, String> env = new TreeMap<>();
        env.put("PATH", PATH);
        env.put("LANG", "C.UTF-8");
        return Collections.unmodifiableMap(env);
    }

    /**
     * {@code /usr/sbin/chroot -u <user> -g <group> -G <group> /}, then the command. IllegalArgumentException for a name
     * that is not a system name or a number.
     */
    public static List<String> argv(String user, String group, List<String> command) {
        if (user == null || !NAME.matcher(user).matches()) throw new IllegalArgumentException("not a user: " + user);
        if (group == null || !NAME.matcher(group).matches()) throw new IllegalArgumentException("not a group: " + group);
        List<String> argv = new ArrayList<>(List.of("/usr/sbin/chroot", "-u", user, "-g", group, "-G", group, "/"));
        argv.addAll(command);
        return argv;
    }

    /**
     * The whole command line for Shell.run: {@code /usr/bin/env -i} with {@link #environment()} first, so that chroot
     * starts with nothing of the panel's environment, then {@link #argv}, then the command with the same PATH and LANG.
     */
    public static String[] line(String user, String group, String... command) {
        List<String> all = new ArrayList<>(List.of("/usr/bin/env", "-i"));
        for (Map.Entry<String, String> e : environment().entrySet()) all.add(e.getKey() + "=" + e.getValue());
        all.addAll(argv(user, group, afterDrop(null, environment(), List.of(command))));
        return all.toArray(String[]::new);
    }

    /**
     * {@code /usr/bin/env -i [-C folder] NAME=VALUE ... command}: what the command gets, set after the drop. A name must be
     * a variable's name, so that env(1) cannot read it as an option or as the command. Values are seen by anyone who
     * lists the processes: never a secret.
     */
    public static List<String> afterDrop(String folder, Map<String, String> environment, List<String> command) {
        List<String> argv = new ArrayList<>(List.of("/usr/bin/env", "-i"));
        if (folder != null) argv.addAll(List.of("-C", folder));
        for (Map.Entry<String, String> e : new TreeMap<>(environment).entrySet()) {
            if (!e.getKey().matches("[A-Za-z_][A-Za-z0-9_]{0,63}")) throw new IllegalArgumentException("not a variable: " + e.getKey());
            argv.add(e.getKey() + "=" + e.getValue());
        }
        // A program with "=" in its name would be one more variable to env(1), and the next argument the program.
        if (command.isEmpty() || command.get(0).contains("=") || command.get(0).startsWith("-"))
            throw new IllegalArgumentException("not a program: " + (command.isEmpty() ? "" : command.get(0)));
        argv.addAll(command);
        return argv;
    }
}
