package org.daemoxcp.mail.system;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;
import java.util.Map;
import java.util.Set;

/** What the weekly report says of the services: stopped, turned off on purpose, running but not set to start. Touches nothing. */
public class ReportServicesTest {
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK       " : "  FAILED   ") + what);
        if (!ok) failed++;
    }

    static JSONArray with(Set<String> installed, Set<String> running, Set<String> notSet, ReportServices.Service... services) {
        ReportServices.server = new ReportServices.Ask() {
            @Override public boolean installed(String name) { return installed.contains(name); }
            @Override public boolean runs(String name) { return running.contains(name); }
            @Override public String missing(String name) { return notSet.contains(name) ? name + "_enable=YES" : null; }
        };
        return ReportServices.look(services.length == 0 ? ReportServices.GUARDS : List.of(services));
    }

    public static void main(String[] args) {
        System.out.println("== The services in the weekly report ==");
        ReportServices.Ask real = ReportServices.server;
        Set<String> all = Set.of("pf", "fail2ban", "local_unbound", "ntpd"), none = Set.of();
        JSONArray a = with(all, all, none);
        check("what protects the server, all running: " + ReportServices.running(a), ReportServices.running(a).equals(List.of("pf", "fail2ban", "local_unbound", "ntpd"))
                && ReportServices.stopped(a).isEmpty() && ReportServices.notAtStart(a) == null);
        a = with(all, Set.of("local_unbound", "ntpd"), none);
        check("the firewall and fail2ban stopped: news", ReportServices.stopped(a).equals(List.of("pf", "fail2ban")) && ReportServices.named(a, true).isEmpty());
        check("  with what each is for", ReportServices.named(a, false).get(0).matches("pf \\(.+\\)"));
        JSONObject down = ReportServices.down(a, Set.of("pf"), "HOME");
        check("  a thing to do at once, and where: Home for what has a button there, the command for the rest: " + down.getString("where"), down.getInt("urgency") == 0
                && down.getString("where").startsWith("HOME; ") && down.getString("where").contains("service fail2ban start") && !down.getString("where").contains("service pf"));
        check("  nothing stopped: nothing to do", ReportServices.down(with(all, all, none), Set.of(), "HOME") == null);
        a = with(all, Set.of("ntpd"), Set.of("pf", "fail2ban", "local_unbound"));
        check("turned off on purpose: said as such, no alarm", ReportServices.stopped(a).isEmpty() && ReportServices.named(a, true).size() == 2);
        check("  the server's own DNS, where another was chosen: not a word", a.toString().indexOf("local_unbound") < 0 && a.length() == 3);
        a = with(all, all, Set.of("pf", "ntpd"));
        JSONObject todo = ReportServices.notAtStart(a);
        check("running, and not after a restart: a thing to do, with its command", ReportServices.stopped(a).isEmpty() && todo != null
                && todo.getString("title").contains("pf, ntpd") && todo.getString("where").contains("sysrc pf_enable=YES ntpd_enable=YES"));
        check("not installed: nothing", with(none, none, none).isEmpty());
        ReportServices.Service needed = new ReportServices.Service("mail.report.service.pf", ReportServices.Off.NEWS, "x-y", "x_y");
        check("one that is always needed: news also when it is not set to start", ReportServices.stopped(with(Set.of("x_y"), none, Set.of("x_y"), needed)).equals(List.of("x_y")));
        check("  its script's other name found, once", with(Set.of("x_y", "x-y"), Set.of("x-y"), none, needed).length() == 1);
        a = with(Set.of("unbound", "local_unbound"), Set.of("local_unbound"), Set.of("unbound"));
        check("the package's resolver there and off, FreeBSD's on: that one", ReportServices.running(a).equals(List.of("local_unbound")));
        for (String lang : List.of("en", "it")) for (ReportServices.Service s : ReportServices.GUARDS)
            check(lang + ": " + org.daemoxcp.mail.i18n.I18n.t(lang, s.what()), !org.daemoxcp.mail.i18n.I18n.t(lang, s.what(), Map.of()).equals(s.what()));
        ReportServices.server = real;
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
