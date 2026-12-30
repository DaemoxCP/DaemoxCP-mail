package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.JailSection;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * The changes of the Fail2ban page on the real fail2ban of this server (27/12/2026): what the page says is what is.
 *  1. an address always allowed, beside one that begins with it, is still there after fail2ban read its files again, and
 *     removed it does not come back; [DEFAULT]'s addresses stay in force for a jail that had no line of its own;
 *  2. a filter that is not there is refused: the jail goes on with the one it had, its file as it was; one that is there
 *     is taken;
 *  3. the values given to every jail leave recidive's;
 *  4. an unban that fail2ban does not take is not "unbanned"; stop and start say what the service does.
 * fail2ban's files are put back at the end, and it is running.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banChangesE2ETest     (root, on the VM)
 */
public class Fail2banChangesE2ETest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(60);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String get(String jail, String what) {
        return Shell.run(LIMIT, Fail2banClient.PATH, "get", jail, what).outputTrim();
    }

    static boolean reload() {
        boolean good = Shell.run(LIMIT, Fail2banClient.PATH, "reload").success();
        for (int i = 0; i < 40 && !Shell.run(LIMIT, Fail2banClient.PATH, "ping").success(); i++) pause(250);
        return good;
    }

    static void pause(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { throw new RuntimeException(e); }
    }

    public static void main(String[] args) throws Exception {
        Fail2banManager m = new Fail2banManager();
        if (!"root".equals(System.getProperty("user.name")) || !m.isInstalled() || !m.isRunning()) {
            System.out.println("NOT RUN HERE: needs root and a running fail2ban");
            System.exit(2);
        }
        I18n.setCurrent("en");
        Map<Path, Path> kept = new LinkedHashMap<>();
        Path aside = Files.createTempDirectory(Path.of("/var/tmp"), "f2b-changes.");
        List<Path> files = new java.util.ArrayList<>(List.of(Path.of("/usr/local/etc/fail2ban/jail.local")));
        try (Stream<Path> s = Files.list(Path.of(Fail2banManager.JAIL_D))) { s.filter(Files::isRegularFile).forEach(files::add); }
        for (Path f : files) if (Files.isRegularFile(f)) {
            Path copy = aside.resolve(kept.size() + "");
            Files.copy(f, copy, StandardCopyOption.COPY_ATTRIBUTES);
            kept.put(f, copy);
        }
        try {
            List<String> jails = m.getJailList().activeJails;
            String jail = jails.contains("dovecot") ? "dovecot" : jails.stream().filter(j -> !j.equals("recidive")).findFirst().orElse("");
            check("the active jails: " + jails, !jail.isEmpty());
            if (jail.isEmpty()) return;

            System.out.println("\n== 1. Always allowed ==");
            List<String> before = m.settings.getIgnoreIps(jail);
            for (String ip : List.of("203.0.113.10", "203.0.113.1")) {
                Fail2banManager.BanAction a = m.settings.addIgnoreIp(jail, ip);
                check(ip + " added to " + jail + ": " + a.message, a.success && a.message.equals(I18n.tr("server.f2bm.ignoreAdded", Map.of("ip", ip, "j", jail))));
            }
            check("fail2ban read its files again", reload());
            List<String> after = m.settings.getIgnoreIps(jail);
            check("  both are there: " + after.size() + " addresses, " + before.size() + " before", after.contains("203.0.113.10") && after.contains("203.0.113.1"));
            check("  and every one of before", before.stream().allMatch(b -> after.stream().anyMatch(x -> Fail2banJailSettings.sameAddress(x, b))));
            check("  one of them never banned", m.settings.removeIgnoreIp(jail, "203.0.113.1").success && reload()
                    && !m.settings.getIgnoreIps(jail).contains("203.0.113.1") && m.settings.getIgnoreIps(jail).contains("203.0.113.10"));

            // A name somebody has written in the jail's own list, by hand: fail2ban takes it, the page adds addresses only.
            String name = "friend.example.net";
            Path own = files.stream().filter(f -> { try { return JailSection.value(Files.readString(f), jail, "ignoreip") != null; } catch (Exception e) { return false; } }).reduce((x, y) -> y).orElseThrow();
            String said = Files.readString(own);
            Files.writeString(own, JailSection.with(said, jail, "ignoreip", List.of(String.join(" ", JailSection.value(said, jail, "ignoreip")).trim() + " " + name)));
            check("a name somebody has put there: read", reload() && m.settings.getIgnoreIps(jail).containsAll(List.of(name, "203.0.113.10")));
            check("  an address added beside it: both stay, after fail2ban has read its files again", m.settings.addIgnoreIp(jail, "203.0.113.20").success && reload()
                    && m.settings.getIgnoreIps(jail).containsAll(List.of(name, "203.0.113.20")));
            check("  a name that is not there: refused", !m.settings.removeIgnoreIp(jail, "other.example.net").success && !m.settings.removeIgnoreIp(jail, name + ";id").success);
            check("  this one taken away", m.settings.removeIgnoreIp(jail, name).success && reload() && !m.settings.getIgnoreIps(jail).contains(name) && m.settings.getIgnoreIps(jail).contains("203.0.113.20"));

            System.out.println("\n== 2. A filter ==");
            Path file = files.stream().filter(f -> { try { return Files.readString(f).contains("[" + jail + "]"); } catch (Exception e) { return false; } }).findFirst().orElseThrow();
            String text = Files.readString(file), regex = get(jail, "failregex");
            Fail2banManager.BanAction no = m.settings.setJailFilter(jail, "no-such-filter-here");
            check("one that is not there: refused (" + no.message.split("\n")[0] + ")", !no.success && no.message.startsWith("Filter 'no-such-filter-here' not set"));
            check("  the file as it was, the jail working with the filter it had", Files.readString(file).equals(text) && !regex.isBlank() && get(jail, "failregex").equals(regex));
            Fail2banManager.BanAction yes = m.settings.setJailFilter(jail, jail.equals("dovecot") ? "dovecot[mode=aggressive]" : "sshd");
            check("one that is there: taken (" + yes.message + ")", yes.success && Shell.run(LIMIT, Fail2banClient.PATH, "status", jail).success());

            System.out.println("\n== 3. The same values for every jail ==");
            if (!jails.contains("recidive")) System.out.println("  (recidive is not active here: its values are looked at in Fail2banIgnoredTest)");
            else {
                String find = get("recidive", "findtime"), ban = get("recidive", "bantime"), tries = get("recidive", "maxretry");
                Fail2banManager.BulkJailConfigResult all = m.settings.updateAllJailsConfig(7, 660, 3900);
                check("given to " + all.successCount + " jails of " + jails.size(), all.success && all.failCount == 0 && all.successCount == jails.size() - 1 && get(jail, "maxretry").equals("7"));
                check("  recidive as it was: " + tries + " bans in " + find + " s, for " + ban + " s", get("recidive", "findtime").equals(find) && get("recidive", "bantime").equals(ban)
                        && get("recidive", "maxretry").equals(tries) && !find.equals("660"));
            }

            System.out.println("\n== 4. What did not happen is not said ==");
            Fail2banManager.BanAction stop = m.stop();
            check("stopped: " + stop.message, stop.success && !Shell.run(LIMIT, "service", "fail2ban", "status").success());
            String unban = "";
            try { m.bans.unban("203.0.113.77"); } catch (IllegalArgumentException e) { unban = e.getMessage(); }
            check("the end of a ban with fail2ban stopped: not done (" + unban + ")", unban.equals(org.daemoxcp.mail.i18n.I18n.tr("server.guard.notBanned")));
            Fail2banManager.BanAction start = m.start();
            check("started: " + start.message, start.success && Shell.run(LIMIT, "service", "fail2ban", "status").success());
        } finally {
            for (Map.Entry<Path, Path> e : kept.entrySet()) Files.copy(e.getValue(), e.getKey(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
            if (!Shell.run(LIMIT, "service", "fail2ban", "status").success()) Shell.run(LIMIT, "service", "fail2ban", "start");
            reload();
            check("fail2ban as it was, running", Shell.run(LIMIT, "service", "fail2ban", "status").success());
            try (Stream<Path> s = Files.walk(aside)) { s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete()); }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
