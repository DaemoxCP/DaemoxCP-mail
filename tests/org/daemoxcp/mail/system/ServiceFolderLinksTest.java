package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Root never goes through a link that a service's user can put in its own folder. Those folders belong to the service:
 * /usr/local/www/roundcube/logs is roundcube's, /var/vmail vmail's, /var/unbound and its conf.d unbound's, and the DKIM
 * keys' folder was rspamd's on the first installer's machines. Whoever owns the folder can put in place of any name a
 * symbolic link, or a hard link (on FreeBSD anyone can make one to another user's file on the same file system). Root
 * that writes, chowns or chmods by the name does it to the other file. Here the service's user plants the links, as an
 * attacker that has taken the service over would, and the files they point to are checked afterwards:
 *   0. on a new server the folder where the content waits is not there yet: it is made, 755;
 *   1. ServiceFolderFile (the shared way to put a file there, install -S): a link, a hard link and an immutable file in
 *      place of the name are replaced, the files they pointed to untouched; read refuses a link and a hard link;
 *   2. the webmail's login log (Fail2banJailSetup): roundcube links userlogins.log to a root file; enabling the
 *      Roundcube jail's logging must not give that file to roundcube; without the link the log is made, roundcube's, 640;
 *   3. the mail's permissions (VmailPermissions, at boot and in the scripts): vmail links a root file among its own;
 *      taking group and other permissions away must not touch it, and still does it on vmail's own files;
 *   4. giving a folder away (SafeOwnership.shell): a folder swapped for a link to another one just before chown runs
 *      (made by a chown that swaps first, put first in PATH): the other folder must stay root's;
 *   5. the comments' rewrite at boot (PanelMarker.rewrite) in a folder another user owns: a link and a hard link to a
 *      root file are refused, the root file untouched; a real file is rewritten keeping owner, group, mode and schg;
 *   6. Unbound's conf.d file written by the installation (LocalResolverScript): a link in place of the file, and conf.d
 *      itself swapped for a link to another folder;
 *   7. turning Unbound's forwarder off (UnboundHandlers): unbound links /var/unbound/forward.conf to a root file with a
 *      forward-zone in it; the root file must not be read into a copy, written, or made immutable; and rc.conf keeps
 *      local_unbound_forwarders="none" (taken out, local-unbound-setup read the forwarders from resolv.conf again);
 *   8. a DKIM key written in the keys' folder as the first installer made it (rspamd's): rspamd links the key's name to a
 *      root file; the root file must not get the key, nor go to rspamd;
 *   9. the Logs page (LogManager) on a log in a service's folder: a link to a root file is not shown, the service's
 *      own log is.
 * The sections that use what only the new panel has (1, 5's attribute checks) fail with the old one; the others say
 * whether the old panel went through the links.
 *
 * ONLY on the TEST VM, as root, with the panel installed (Roundcube, vmail, unbound), and with -De2e.vm=yes: without it
 * the test says so and exits with 2. Section 7 restarts local_unbound: never next to other tests that use DNS. Run from
 * the repository, with the classes compiled from tests/:
 *   java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceFolderLinksTest
 */
public class ServiceFolderLinksTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Shell.Result sh(String script) {
        return Shell.run(Duration.ofSeconds(120), "/bin/sh", "-c", script);
    }

    /** A command as a service's user, with chroot like the panel: what that user could do itself. */
    static Shell.Result as(String user, String... cmd) {
        List<String> all = new ArrayList<>(List.of("/usr/bin/env", "-i", "PATH=/sbin:/bin:/usr/sbin:/usr/bin",
                "/usr/sbin/chroot", "-u", user, "-g", user, "-G", user, "/"));
        all.addAll(List.of(cmd));
        return Shell.run(Duration.ofSeconds(30), all.toArray(String[]::new));
    }

    /** Owner, group, mode, flags and text of a file, without following a link. */
    static String state(Path p) {
        try {
            PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            // uarch is ZFS's archive flag on every new file: only the others say something here.
            List<String> kept = new ArrayList<>();
            for (String f : Shell.run(Duration.ofSeconds(5), "/usr/bin/stat", "-f", "%Sf", p.toString()).outputTrim().split(","))
                if (!f.isBlank() && !f.equals("-") && !f.equals("uarch")) kept.add(f);
            String flags = kept.isEmpty() ? "-" : String.join(",", kept);
            String text = a.isRegularFile() ? Files.readString(p) : "(not a file)";
            return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions())
                    + " [" + flags + "] " + text;
        } catch (Exception e) {
            return "(" + e.getMessage() + ")";
        }
    }

    /** A root file, mode 600, with this text: what the links point to. */
    static Path victim(Path base, String name, String text) throws Exception {
        Path v = base.resolve(name);
        Files.writeString(v, text);
        sh("chown root:wheel '" + v + "' && chmod 600 '" + v + "'");
        return v;
    }

    /** A folder owned by a service's user, that it can enter. */
    static Path folderOf(Path base, String name, String user) throws Exception {
        Path d = base.resolve(name);
        Files.createDirectories(d);
        sh("chown " + user + ":" + user + " '" + d + "' && chmod 755 '" + d + "'");
        return d;
    }

    static void section(String title, ThrowingRunnable body) {
        System.out.println("\n== " + title);
        try {
            body.run();
        } catch (Throwable t) {
            check("the section ran (" + t + ")", false);
        }
    }

    interface ThrowingRunnable { void run() throws Throwable; }

    /**
     * A constant read from the jar the test runs with: written in the test, javac would copy the text of the jar it was
     * compiled against, and the old panel would be tested with the new text.
     */
    static String constant(Class<?> c, String name) throws Exception {
        return (String) c.getField(name).get(null);
    }

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm")) || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("Only on the TEST VM, as root, with -De2e.vm=yes: it plants links in the services' folders"
                    + " and restarts local_unbound.");
            System.exit(2);
        }
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "service-folder-links-test");
        // The services' users must reach their folders inside, not list base.
        sh("chmod 711 '" + base + "'");
        try {
            section("0. ServiceFolderFile on a new server: the panel's folder is not there yet", () -> {
                java.lang.reflect.Field f = org.daemoxcp.mail.security.ServiceFolderFile.class.getDeclaredField("staging");
                f.setAccessible(true);
                Path before = (Path) f.get(null), made = base.resolve("new-server/panel");
                f.set(null, made);
                try {
                    org.daemoxcp.mail.security.ServiceFolderFile.put(base.resolve("first"), "text\n", "root", "wheel", "600", null);
                } finally {
                    f.set(null, before);
                }
                check("the file is in place", state(base.resolve("first")).equals("root:wheel rw------- [-] text\n"));
                check("the panel's folder was made, 755", state(made).startsWith("root:wheel rwxr-xr-x"));
                try (var left = Files.list(made)) {
                    check("nothing left in it", left.findAny().isEmpty());
                }
            });
            section("1. ServiceFolderFile: install -S in place of a link, a hard link, an immutable file", () -> {
                Path svc = folderOf(base, "svc1", "nobody");
                Path v1 = victim(base, "victim1", "root only\n"), v2 = victim(base, "victim2", "root only too\n");
                String before1 = state(v1), before2 = state(v2);
                as("nobody", "/bin/ln", "-s", v1.toString(), svc.resolve("linked").toString());
                Files.createLink(svc.resolve("hard"), v2);
                org.daemoxcp.mail.security.ServiceFolderFile.put(svc.resolve("linked"), "new\n", "root", "wheel", "644", null);
                org.daemoxcp.mail.security.ServiceFolderFile.put(svc.resolve("hard"), "new\n", "root", "wheel", "644", null);
                check("the root file behind the link untouched (" + state(v1) + ")", state(v1).equals(before1));
                check("the root file behind the hard link untouched", state(v2).equals(before2));
                check("both names are now a new file, root:wheel 644", state(svc.resolve("linked")).equals("root:wheel rw-r--r-- [-] new\n")
                        && state(svc.resolve("hard")).equals("root:wheel rw-r--r-- [-] new\n"));
                org.daemoxcp.mail.security.ServiceFolderFile.put(svc.resolve("hard"), "again\n", "root", "wheel", "644", "schg");
                org.daemoxcp.mail.security.ServiceFolderFile.put(svc.resolve("hard"), "third\n", "root", "wheel", "644", "schg");
                check("an immutable file replaced, immutable again (" + state(svc.resolve("hard")) + ")",
                        state(svc.resolve("hard")).equals("root:wheel rw-r--r-- [schg] third\n"));
                sh("chflags -h noschg '" + svc.resolve("hard") + "'");
                as("nobody", "/bin/ln", "-sf", v1.toString(), svc.resolve("linked").toString());
                Files.createLink(svc.resolve("hard2"), v2);
                boolean linkRefused = false, hardRefused = false;
                try { org.daemoxcp.mail.security.ServiceFolderFile.read(svc.resolve("linked"), 1024); } catch (java.io.IOException e) { linkRefused = true; }
                try { org.daemoxcp.mail.security.ServiceFolderFile.read(svc.resolve("hard2"), 1024); } catch (java.io.IOException e) { hardRefused = true; }
                check("read refuses a link and a hard link", linkRefused && hardRefused);
                check("read gives a real file's text", org.daemoxcp.mail.security.ServiceFolderFile.read(svc.resolve("hard"), 1024).equals("third\n"));
            });

            section("2. The webmail's login log (Fail2banJailSetup)", () -> {
                org.daemoxcp.mail.security.Fail2banManager f2b = new org.daemoxcp.mail.security.Fail2banManager();
                String name = f2b.setup.getRoundcubeUserloginsPath();
                check("Roundcube is installed (" + name + ")", name != null);
                Path log = Path.of(name), aside = Path.of(name + ".test-aside");
                boolean had = Files.exists(log, LinkOption.NOFOLLOW_LINKS);
                if (had) Files.move(log, aside);
                try {
                    Path v = victim(base, "victim-webmail", "root only\n");
                    String before = state(v);
                    as("roundcube", "/bin/ln", "-s", v.toString(), log.toString());
                    f2b.setup.ensureRoundcubeLoggingEnabled();
                    check("the root file behind the log's link stays root's (" + state(v) + ")", state(v).equals(before));
                    Files.delete(log);
                    f2b.setup.ensureRoundcubeLoggingEnabled();
                    check("without a link the log is made, roundcube's, 640 (" + state(log) + ")",
                            state(log).startsWith("roundcube:roundcube rw-r----- "));
                } finally {
                    Files.deleteIfExists(log);
                    if (had) Files.move(aside, log);
                }
            });

            section("3. The mail's permissions (VmailPermissions)", () -> {
                Path tree = folderOf(base, "vmail-tree", "vmail");
                sh("chmod 770 '" + tree + "'");
                Path v = victim(base, "victim-vmail", "root, readable by all\n");
                sh("chmod 644 '" + v + "'");
                String before = state(v);
                as("vmail", "/bin/ln", "-s", v.toString(), tree.resolve("planted").toString());
                as("vmail", "/bin/sh", "-c", "umask 022; echo mail > '" + tree.resolve("own") + "'");
                // Who runs the chmod: vmail cannot enter a folder of its own with mode 000, root can. The file in there
                // stays open only if the chmod ran as vmail (a link is never followed by root then, not even one swapped
                // in on the way, which the test cannot time).
                Path locked = tree.resolve("locked"), inner = locked.resolve("inner");
                as("vmail", "/bin/sh", "-c", "umask 022; mkdir '" + locked + "' && echo mail > '" + inner + "' && chmod 000 '" + locked + "'");
                Path saved = VmailPermissions.root;
                VmailPermissions.root = tree;
                try {
                    VmailPermissions.ensureAtBoot();
                } finally {
                    VmailPermissions.root = saved;
                }
                check("at boot: the root file behind vmail's link untouched (" + state(v) + ")", state(v).equals(before));
                check("at boot: vmail's own file closed (" + state(tree.resolve("own")) + ")",
                        state(tree.resolve("own")).startsWith("vmail:vmail rw------- "));
                check("at boot: the chmod ran as vmail, its file in a folder it cannot enter left as it is (" + state(inner) + ")",
                        state(inner).startsWith("vmail:vmail rw-r--r-- "));
                sh("chmod 644 '" + inner + "'");
                Path v2 = victim(base, "victim-vmail2", "root, readable by all\n");
                sh("chmod 644 '" + v2 + "'");
                String before2 = state(v2);
                as("vmail", "/bin/ln", "-s", v2.toString(), tree.resolve("planted2").toString());
                as("vmail", "/bin/sh", "-c", "chmod 644 '" + tree.resolve("own") + "'");
                Shell.Result r = sh(constant(VmailPermissions.class, "SHELL").replace("/var/vmail", tree.toString()));
                check("in the scripts: the root file behind vmail's link untouched (" + state(v2) + ")", state(v2).equals(before2));
                check("in the scripts: vmail's own file closed (" + r.exitCode() + ")",
                        state(tree.resolve("own")).startsWith("vmail:vmail rw------- "));
                check("in the scripts: the chmod ran as vmail, its file in a folder it cannot enter left as it is (" + state(inner) + ")",
                        state(inner).startsWith("vmail:vmail rw-r--r-- "));
            });

            section("4. Giving a folder away (SafeOwnership.shell), a folder swapped for a link just before chown", () -> {
                Path tree = base.resolve("own-tree"), old = tree.resolve("domain/olddir");
                Files.createDirectories(old);
                Files.writeString(old.resolve("f"), "mail\n");
                Path victimDir = base.resolve("victim-dir");
                Files.createDirectories(victimDir);
                Files.writeString(victimDir.resolve("f"), "root only\n");
                sh("chown -R root:wheel '" + tree + "' '" + victimDir + "' && chmod 600 '" + victimDir.resolve("f") + "'");
                String before = state(victimDir) + " | " + state(victimDir.resolve("f"));
                Path shim = base.resolve("shim");
                Files.createDirectories(shim);
                // The new owner's swap, made just before the chown that names the folder (after find has listed it as a
                // folder): the race won every time. Made at the first chown, find would list the link and leave it out.
                Files.writeString(shim.resolve("chown"), "#!/bin/sh\n"
                        + "for a in \"$@\"; do case \"$a\" in *olddir) if [ ! -e \"$SWAP_DONE\" ]; then : > \"$SWAP_DONE\";"
                        + " mv \"$SWAP_FROM\" \"$SWAP_FROM.aside\"; ln -s \"$SWAP_TO\" \"$SWAP_FROM\"; fi ;; esac; done\n"
                        + "exec /usr/sbin/chown \"$@\"\n");
                sh("chmod 755 '" + shim.resolve("chown") + "'");
                Shell.Result r = Shell.run(Duration.ofSeconds(60), "/usr/bin/env", "PATH=" + shim + ":/sbin:/bin:/usr/sbin:/usr/bin",
                        "SWAP_DONE=" + base.resolve("swapped"), "SWAP_FROM=" + old, "SWAP_TO=" + victimDir,
                        "/bin/sh", "-c", org.daemoxcp.mail.security.SafeOwnership.shell(tree.toString(), "nobody", "nobody"));
                check("the swap happened", Files.exists(base.resolve("swapped")) && Files.isSymbolicLink(old));
                String after = state(victimDir) + " | " + state(victimDir.resolve("f"));
                check("the folder behind the link and its file stay root's (" + after + ")", after.equals(before));
                check("the rest given away, the starting folder too (" + r.exitCode() + ")",
                        state(tree).startsWith("nobody:nobody ") && state(tree.resolve("domain")).startsWith("nobody:nobody "));
                // The piece hides chown's complaints (2>/dev/null): run again without, on a fresh tree, nothing to say.
                Path fresh = base.resolve("own-tree-2");
                Files.createDirectories(fresh.resolve("a/b"));
                Files.writeString(fresh.resolve("a/b/-R"), "a name like an option\n");
                sh("chown -R root:wheel '" + fresh + "'");
                Shell.Result loud = Shell.run(Duration.ofSeconds(60), "/bin/sh", "-c",
                        org.daemoxcp.mail.security.SafeOwnership.shell(fresh.toString(), "nobody", "nobody").replace(" 2>/dev/null", ""));
                check("chown says nothing wrong, a file named -R included (" + loud.outputTrim().replace('\n', ' ') + ")",
                        !loud.outputTrim().contains("chown") && state(fresh).startsWith("nobody:nobody ")
                                && state(fresh.resolve("a/b/-R")).startsWith("nobody:nobody "));
            });

            section("5. The comments' rewrite (PanelMarker.rewrite) in a folder another user owns", () -> {
                Path svc = folderOf(base, "svc5", "nobody");
                Path v = victim(base, "victim-marker", "# old name\nkey = value\n");
                Path v2 = victim(base, "victim-marker2", "# old name\nkey = value\n");
                String before = state(v), before2 = state(v2);
                as("nobody", "/bin/ln", "-s", v.toString(), svc.resolve("linked.conf").toString());
                Files.createLink(svc.resolve("hard.conf"), v2);
                Path own = svc.resolve("own.conf");
                Files.writeString(own, "# old name\nkey = value\n");
                sh("chown root:nobody '" + own + "' && chmod 640 '" + own + "' && chflags schg '" + own + "'");
                List<String> done = new ArrayList<>(), problems = new ArrayList<>();
                for (Path p : List.of(svc.resolve("linked.conf"), svc.resolve("hard.conf"), own))
                    PanelMarker.rewrite(p, s -> s.replace("# old name", "# new name"), done, problems);
                check("the root file behind the link untouched (" + state(v) + ")", state(v).equals(before));
                check("the root file behind the hard link untouched (" + state(v2) + ")", state(v2).equals(before2));
                check("the link and the hard link are said as problems (" + problems + ")", problems.size() == 2);
                check("the real file rewritten, its owner, group, mode and schg kept (" + state(own) + ")",
                        state(own).equals("root:nobody rw-r----- [schg] # new name\nkey = value\n"));
                sh("chflags -h noschg '" + own + "'");
            });

            section("6. Unbound's conf.d file in the installation (LocalResolverScript)", () -> {
                String shell = constant(org.daemoxcp.mail.scripts.LocalResolverScript.class, "SHELL");
                int from = shell.indexOf("mkdir -p /var/unbound/conf.d"), to = shell.indexOf("if service local_unbound status");
                check("the piece is there", from > 0 && to > from);
                Path unbound = folderOf(base, "unbound", "unbound"), conf = folderOf(base.resolve("unbound"), "conf.d", "unbound");
                Path tmp = base.resolve("tmp");
                Files.createDirectories(tmp);
                // /tmp/ first: the test's folder is under /var/tmp, and would be changed too.
                String piece = shell.substring(from, to).replace("/tmp/", tmp + "/").replace("/var/unbound/", unbound + "/");
                Path v = victim(base, "victim-unbound-conf", "root only\n");
                String before = state(v);
                as("unbound", "/bin/ln", "-s", v.toString(), conf.resolve("daemoxcp-mail.conf").toString());
                sh(piece);
                check("the root file behind the link untouched (" + state(v) + ")", state(v).equals(before));
                check("the file is a new one, root:unbound 644 (" + state(conf.resolve("daemoxcp-mail.conf")).replace('\n', ' ') + ")",
                        state(conf.resolve("daemoxcp-mail.conf")).startsWith("root:unbound rw-r--r-- [-] server:\n"));
                Path elsewhere = Files.createDirectories(base.resolve("elsewhere"));
                sh("rm -rf '" + conf + "'");
                as("unbound", "/bin/ln", "-s", elsewhere.toString(), conf.toString());
                Shell.Result r = sh(piece);
                check("conf.d swapped for a link: nothing written in the other folder (" + r.outputTrim().replace('\n', ' ') + ")",
                        !Files.exists(elsewhere.resolve("daemoxcp-mail.conf"), LinkOption.NOFOLLOW_LINKS));
            });

            section("7. Turning Unbound's forwarder off (UnboundHandlers)", () -> {
                Path fc = Path.of("/var/unbound/forward.conf");
                check("the VM has no forward.conf of its own", !Files.exists(fc, LinkOption.NOFOLLOW_LINKS));
                Path v = victim(base, "victim-forward", "forward-zone:\n    name: \".\"\n    forward-addr: 192.0.2.1\n");
                String before = state(v);
                // The handler also writes local_unbound_forwarders in rc.conf, at the end of the file: rc.conf is
                // put back byte for byte, its lines in their order (sysrc would put the value back, not the place).
                Path rcConf = Path.of("/etc/rc.conf");
                byte[] rcBefore = Files.readAllBytes(rcConf);
                String rcHead = state(rcConf).replaceAll("(?s)^(\\S+ \\S+ \\[[^]]*\\]).*", "$1");
                // Absent, as on a machine whose forwarder was turned off by an earlier panel: the switch must set it.
                Shell.run(Duration.ofSeconds(10), "sysrc", "-x", "local_unbound_forwarders");
                as("unbound", "/bin/ln", "-s", v.toString(), fc.toString());
                try {
                    Class<?> c = Class.forName("org.daemoxcp.mail.webserver.UnboundHandlers");
                    Constructor<?> k = c.getDeclaredConstructor(Class.forName("org.daemoxcp.mail.webserver.SSLMailServer"));
                    k.setAccessible(true);
                    Object h = k.newInstance((Object) null);
                    Method m = c.getDeclaredMethod("disableUnboundForwarder");
                    m.setAccessible(true);
                    Object result = m.invoke(h);
                    System.out.println("    " + String.valueOf(result).replaceAll("\\s+", " ").replaceAll("(.{300}).*", "$1..."));
                    check("the root file behind the link untouched, not immutable (" + state(v).replace('\n', ' ') + ")",
                            state(v).equals(before));
                    check("forward.conf is the panel's file now, root:unbound 644, and root can change it (" + state(fc).replace('\n', ' ') + ")",
                            state(fc).startsWith("root:unbound rw-r--r-- [") && !state(fc).contains("schg") && state(fc).contains("] # DaemoxCP Mail"));
                    sh("chflags schg " + fc);
                    ForwardConfUnlocked.ensureAtBoot();
                    check("  locked by a version until 1.0.9: unlocked at the start", !state(fc).contains("schg") && state(fc).contains("# DaemoxCP Mail"));
                    sh("chflags noschg " + fc + "; echo 'server:' > " + fc + "; chflags schg " + fc);
                    ForwardConfUnlocked.ensureAtBoot();
                    check("  another file somebody locked: left as it is", state(fc).contains("schg"));
                    sh("chflags noschg " + fc + "; rm -f " + fc + "; ln -s '" + v + "' " + fc + "; chflags -h schg " + fc);
                    ForwardConfUnlocked.ensureAtBoot();
                    check("  a link in its place: neither it nor what it leads to is touched", state(v).equals(before)
                            && sh("ls -ldo " + fc).output().contains("schg"));
                    String copies = sh("ls /var/unbound | grep -c '^forward.conf.bak' || true").outputTrim();
                    check("no copy of the root file next to it (" + copies + ")", copies.equals("0"));
                    String now = Shell.run(Duration.ofSeconds(10), "sysrc", "-n", "local_unbound_forwarders").outputTrim();
                    check("rc.conf: local_unbound_forwarders is \"none\", what keeps local-unbound-setup recursive (" + now + ")",
                            now.equals("none"));
                } finally {
                    sh("chflags -h noschg /var/unbound/forward.conf; chflags noschg '" + v + "'; rm -f /var/unbound/forward.conf /var/unbound/forward.conf.bak.*");
                    // A new file next to it, then renamed over it: rc.conf is never half written
                    Path back = Files.createTempFile(rcConf.getParent(), "rc.conf.test-", "",
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--")));
                    Files.write(back, rcBefore);
                    Files.move(back, rcConf, java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
                check("rc.conf back byte for byte, its lines in their order",
                        java.util.Arrays.equals(Files.readAllBytes(rcConf), rcBefore));
                String rcHeadAfter = state(rcConf).replaceAll("(?s)^(\\S+ \\S+ \\[[^]]*\\]).*", "$1");
                check("and with the same owner, mode and flags (" + rcHeadAfter + ")", rcHeadAfter.equals(rcHead));
            });

            // A keys' folder of the test's own, rspamd's: until 15/12/2026 the section made the VM's real
            // /usr/local/etc/mail/dkim and removed it at the end with whatever another test had left in it
            section("8. A DKIM key in a keys' folder that is rspamd's, as the first installer made it (DkimManager)", () -> {
                Path dir = folderOf(base, "dkim-keys", "rspamd");
                sh("chmod 750 '" + dir + "'");
                Path v = victim(base, "victim-dkim", "root only\n");
                String before = state(v);
                as("rspamd", "/bin/ln", "-s", v.toString(), dir.resolve("example.test.dkim1.key").toString());
                Object dkim = Class.forName("org.daemoxcp.mail.security.DkimManager")
                        .getConstructor(Class.forName("org.daemoxcp.mail.database.MailDatabase")).newInstance((Object) null);
                java.lang.reflect.Field keys = dkim.getClass().getDeclaredField("keysDir");
                keys.setAccessible(true);
                keys.set(dkim, dir);
                Method w = dkim.getClass().getDeclaredMethod("writePrivateKeyFile", String.class, String.class, String.class);
                w.setAccessible(true);
                w.invoke(dkim, "example.test", "dkim1", "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n");
                check("the root file behind rspamd's link untouched (" + state(v).replace('\n', ' ') + ")", state(v).equals(before));
                check("the key is a new file, rspamd's, 600 (" + state(dir.resolve("example.test.dkim1.key")).replace('\n', ' ') + ")",
                        state(dir.resolve("example.test.dkim1.key")).startsWith("rspamd:rspamd rw------- [-] -----BEGIN PRIVATE KEY-----"));
            });

            section("9. The Logs page on a log in a service's folder (LogManager)", () -> {
                Path svc = folderOf(base, "svc-log", "nobody");
                Path v = victim(base, "victim-log", "a root secret line\n");
                as("nobody", "/bin/ln", "-s", v.toString(), svc.resolve("linked.log").toString());
                as("nobody", "/bin/sh", "-c", "umask 027; echo 'the service line' > '" + svc.resolve("own.log") + "'");
                org.daemoxcp.mail.monitoring.LogManager logs = new org.daemoxcp.mail.monitoring.LogManager();
                Method reg = org.daemoxcp.mail.monitoring.LogManager.class.getDeclaredMethod("registerLogFile",
                        String.class, String.class, String.class, org.daemoxcp.mail.monitoring.LogManager.LogType.class);
                reg.setAccessible(true);
                reg.invoke(logs, "linked", svc.resolve("linked.log").toString(), "x", org.daemoxcp.mail.monitoring.LogManager.LogType.SYSTEM);
                reg.invoke(logs, "own", svc.resolve("own.log").toString(), "x", org.daemoxcp.mail.monitoring.LogManager.LogType.SYSTEM);
                String read = String.valueOf(logs.readLog("linked", 10, null).stream().map(e -> e.raw).toList());
                String searched = String.valueOf(logs.searchLogs("linked", "secret", 10, null, null).stream().map(e -> e.raw).toList());
                check("the root file behind the link is not shown, read or searched (" + read + " " + searched + ")",
                        !read.contains("secret") && !searched.contains("secret"));
                String own = String.valueOf(logs.readLog("own", 10, null).stream().map(e -> e.raw).toList());
                check("the service's own log is read (" + own + ")", own.contains("the service line"));
            });
        } finally {
            sh("chflags -R noschg '" + base + "'; rm -rf '" + base + "'");
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
