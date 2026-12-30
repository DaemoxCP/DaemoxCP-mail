package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * What the terminal menu's steps do on the server (28/12/2026), on files and commands of the test's own: the choices kept;
 * the time zone in use, read where every program reads it; the panel started as a service, and why when it does not start; how far an installation is, as its job writes it.
 *
 * Run it from the project's folder: java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MenuPartsTest
 */
public class MenuPartsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        Path dir = Files.createTempDirectory("menu-parts").toRealPath();
        MenuFiles.in(dir.resolve("files"));

        System.out.println("== The choices ==");
        check("none yet", MenuChoices.get(MenuChoices.LANGUAGE).isEmpty());
        MenuChoices.set(MenuChoices.LANGUAGE, "it");
        MenuChoices.set(MenuChoices.TIME, "no");
        check("kept, one beside the other", MenuChoices.get(MenuChoices.LANGUAGE).equals("it") && MenuChoices.get(MenuChoices.TIME).equals("no"));
        check("root's only", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("files/menu-choices"))).equals("rw-------"));
        MenuChoices.set(MenuChoices.TIME, "yes");
        check("changed", MenuChoices.get(MenuChoices.TIME).equals("yes") && MenuChoices.get(MenuChoices.LANGUAGE).equals("it"));

        System.out.println("\n== The time zone in use ==");
        Path info = Files.createDirectories(dir.resolve("zoneinfo/Europe")).getParent(), local = dir.resolve("localtime"), written = dir.resolve("written");
        Files.writeString(info.resolve("Europe/Rome"), "TZif Rome");
        Files.writeString(info.resolve("Europe/Paris"), "TZif Paris");
        Files.writeString(info.resolve("UTC"), "TZif UTC");
        check("no /etc/localtime: UTC, whatever was written down", SystemTimeZone.current(local, Files.writeString(written, "Europe/Rome\n"), info).equals("UTC"));
        Files.createSymbolicLink(local, info.resolve("Europe/Paris"));
        check("a link: where it leads, not the name written down", SystemTimeZone.current(local, written, info).equals("Europe/Paris"));
        Files.delete(local);
        Files.writeString(local, "TZif Rome");
        check("a copy: the name written down, when it is that zone", SystemTimeZone.current(local, written, info).equals("Europe/Rome"));
        Files.writeString(written, "Europe/Paris\n");
        check("  and the zone that is the same when it is not", SystemTimeZone.current(local, written, info).equals("Europe/Rome"));
        Files.writeString(local, "TZif made by hand");
        check("a zone made by hand: the name written down", SystemTimeZone.current(local, written, info).equals("Europe/Paris"));

        System.out.println("\n== The same from the Server page ==");
        var page = TimeSetup.status();
        int zones = 0, here = 0;
        for (Object area : page.getJSONArray("areas")) for (Object z : ((org.json.JSONObject) area).getJSONArray("zones")) {
            zones++;
            if (((org.json.JSONObject) z).getString("zone").equals(page.getString("zone"))) here++;
        }
        check("the clock as its reader writes it (" + page.getString("now") + "), its zone and every zone once (" + zones + "), the one of now among them", page.getBoolean("success") && page.getString("now").matches("(?!\\d{4}-).*\\b20\\d\\d\\b.*\\d:\\d\\d.* [A-Z0-9+-]{2,6}")
                && zones == SystemTimeZone.all().size() && (zones == 0 || here == 1));
        for (String wrong : List.of("", "Mars/Olympus", "../../etc/passwd", " Europe/Rome", "Europe/Rome; reboot")) {
            var no = TimeSetup.change(wrong);
            check("  \"" + wrong + "\" refused before anything runs", !no.getBoolean("success") && !no.getString("error").isBlank());
        }

        System.out.println("\n== The panel as a service ==");
        ServiceStart.script = dir.resolve("rc-script");
        ServiceStart.log = dir.resolve("panel.log");
        Files.writeString(ServiceStart.script, "hand made\n");
        Files.writeString(ServiceStart.log, "an old line\n");
        List<String> ran = new ArrayList<>();
        String[] enable = {"NO"};
        int free;
        try (ServerSocket s = new ServerSocket(0)) { free = s.getLocalPort(); }
        ServiceStart.port = () -> free;
        ServiceStart.run = c -> {
            ran.add(String.join(" ", c));
            if (c[0].endsWith("sysrc") && c[1].equals("-n")) return new Shell.Result(0, enable[0] + "\n", false, List.of(c));
            if (c[0].endsWith("sysrc")) { enable[0] = "YES"; return new Shell.Result(0, "", false, List.of(c)); }
            return new Shell.Result(1, "it cannot be executed", false, List.of(c));
        };
        String why = ServiceStart.on(false);
        check("rc refuses it: why (" + why + ")", why != null && why.contains("it cannot be executed"));
        check("  enabled at every start before that, the script changed by hand left alone", ran.contains("/usr/sbin/sysrc daemoxcp_mail_enable=YES") && ServiceStart.atBoot()
                && Files.readString(ServiceStart.script).equals("hand made\n") && ran.contains("/usr/sbin/service daemoxcp_mail start"));
        var refuses = ServiceStart.run;
        ServiceStart.run = c -> {
            if (!c[0].endsWith("service")) return refuses.apply(c);
            try {
                Files.writeString(ServiceStart.log, "an old line\nstarting\nPort busy\nbye\n");
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
            return new Shell.Result(0, "", false, List.of(c));
        };
        why = ServiceStart.on(false);
        check("it stops while it starts: the last lines of this start, not of the one before (" + why.replace("\n", " / ") + ")", why.contains("starting\nPort busy\nbye") && !why.contains("an old line"));
        check("  not on", !ServiceStart.on());
        var stops = ServiceStart.run;
        ServiceStart.patience = Duration.ofSeconds(4);
        ServiceStart.run = c -> {
            if (c[0].endsWith("service")) Thread.ofPlatform().daemon().start(() -> {
                try {
                    Thread.sleep(700);
                    Files.writeString(ServiceStart.pidFile, ProcessHandle.current().pid() + "\n");
                } catch (Exception e) { throw new IllegalStateException(e); }
            });
            return refuses.apply(c[0].endsWith("service") ? new String[] { "sysrc", "-n" } : c);
        };
        why = ServiceStart.on(false);
        check("its process a moment late with its number: waited for, not \"stopped\" (" + why + ")", why != null && why.contains(String.valueOf(free)));
        Files.delete(ServiceStart.pidFile);
        ServiceStart.run = stops;
        Files.writeString(ServiceStart.pidFile, ProcessHandle.current().pid() + "\n");
        check("on while its process is there; asked again, nothing is done", ServiceStart.on() && ServiceStart.on(false) == null);
        PanelSeparation.runDir = Files.createDirectories(dir.resolve("run"));
        check("its start not complete yet: not started", !ServiceStart.started());
        Files.writeString(StartedMark.file(), "1\n");
        check("  nor by the mark of the panel of before", !ServiceStart.started());
        StartedMark.write();
        check("  started when it has said so itself", ServiceStart.started());
        ServiceStart.patience = Duration.ofSeconds(2);
        why = ServiceStart.on(true);
        check("its process there but no answer: said, with the log", why != null && why.contains(String.valueOf(free)) && why.contains(ServiceStart.log.toString()));
        Files.writeString(ServiceStart.pidFile, "not a number\n");
        check("a pid file that is not one: off", !ServiceStart.on());
        if (System.getProperty("os.name").equals("FreeBSD")) {
            Files.delete(ServiceStart.pidFile);
            try (ServerSocket taken = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
                ServiceStart.port = taken::getLocalPort;
                why = ServiceStart.on(false);
                check("another program on its port: said before starting (" + why + ")", why != null && why.contains(String.valueOf(taken.getLocalPort())) && why.contains("sockstat"));
            }

        }

        System.out.println("\n== How far the installation is ==");
        List<String> parts = List.of("base", "packages", "services", "check");
        SetupState.begin(parts);
        SetupState.at("packages");
        check("without the lock nothing is written: an installation started without the menu", !SetupState.takenUp());
        AutoCloseable work = MenuFiles.atWork();
        SetupState.at("base");
        SetupState.at("services");
        check("a part begins: the ones before it are done, one that was never said too " + states(), states().equals("[DONE, DONE, RUNNING, WAITING]"));
        SetupState.at("no such part");
        check("  one that is not in the list changes nothing", states().equals("[DONE, DONE, RUNNING, WAITING]"));
        SetupState.over("it broke", "mend it");
        check("it ends badly: the part at work has the reason and what to do", states().equals("[DONE, DONE, FAILED, WAITING]") && SetupState.read().failed().why().equals("it broke")
                && SetupState.read().failed().fix().equals("mend it") && SetupState.read().left().equals(List.of("services", "check")));
        SetupState.at("services");
        SetupState.over(null, null);
        check("it ends well: all done", SetupState.read().done());
        work.close();

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static String states() { return SetupState.read().parts().stream().map(SetupState.Part::state).toList().toString(); }
}
