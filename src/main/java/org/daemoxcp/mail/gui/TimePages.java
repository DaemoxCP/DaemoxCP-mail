package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.DnsChoice;
import org.daemoxcp.mail.system.DnsSetup;
import org.daemoxcp.mail.system.SystemTimeZone;
import org.daemoxcp.mail.system.TimeSetup;

import java.util.List;
import java.util.Map;

/**
 * The menu's first step (29/12/2026): the server's time zone, its clock and its DNS as they are now, each changed by itself,
 * whenever one wants. The same class in DaemoxCP Mail and in DaemoxCP Web.
 */
public final class TimePages {

    private static final int ZONE = 1, CLOCK = 2, DNS = 3, CUSTOM = 90;

    private TimePages() {}

    /** True when it was left with "Done". {@code first}: nobody went through it yet, and the page leads from one to the next. */
    public static boolean open(MultiWindowTextGUI gui, String title, boolean first) {
        int next = first ? ZONE : Page.BUTTON;
        while (true) {
            boolean clock = TimeSetup.clockKept();
            int c = page(gui, title, TimeSetup.clockNow(), SystemTimeZone.current(), clock, DnsSetup.name(DnsSetup.now())).open(next).show(gui);
            switch (c) {
                case ZONE -> { if (zone(gui)) next = !first ? ZONE : clock ? DNS : CLOCK; }
                case CLOCK -> { if (clock(gui, clock)) next = first ? DNS : CLOCK; }
                case DNS -> { if (dns(gui)) next = Page.BUTTON; }
                default -> { return c == Page.BUTTON; }
            }
        }
    }

    static Page page(MultiWindowTextGUI gui, String title, String now, String zone, boolean clock, String dns) {
        return new Page(title).on(gui).gap().text(I18n.tr("console.time.now", Map.of("now", now)), Page.Look.STRONG).gap()
                .entry(ZONE, '1', I18n.tr("console.tz.title"), zone, Page.Look.DONE)
                .entry(CLOCK, '2', I18n.tr("console.time.clock"), clock ? Page.done(I18n.tr("console.state.on")) : I18n.tr("console.state.todo"), clock ? Page.Look.DONE : Page.Look.NEXT)
                .entry(DNS, '3', I18n.tr("dns.title"), dns, Page.Look.DONE).gap()
                .text(I18n.tr("console.time.what")).gap().buttons(I18n.tr("console.time.done"), I18n.tr("console.toMenu")).hint(I18n.tr("console.time.hint"));
    }

    private static boolean zone(MultiWindowTextGUI gui) {
        String title = I18n.tr("console.tz.title");
        String zone = ZoneList.choose(gui, SystemTimeZone.current(), was -> Main.showTextInputDialogWithDefault(gui, title, I18n.tr("console.tz.ask"), was));
        if (zone == null) return false;
        if (zone.equals(SystemTimeZone.current())) return true;
        String why = MenuPages.wait(gui, title, I18n.tr("console.time.setting"), say -> TimeSetup.setZone(zone));
        MenuPages.say(gui, title, why != null ? why : I18n.tr("console.time.set", Map.of("zone", zone, "now", TimeSetup.clockNow())));
        return why == null;
    }

    private static boolean clock(MultiWindowTextGUI gui, boolean kept) {
        String title = I18n.tr("console.time.clock");
        if (kept) {
            MenuPages.say(gui, title, I18n.tr("console.time.clock.on"));
            return true;
        }
        if (!MenuPages.ask(gui, title, I18n.tr("console.time.clock.why"), I18n.tr("console.time.clock.turn"))) return false;
        String why = MenuPages.wait(gui, title, I18n.tr("console.time.clock.turning"), say -> TimeSetup.keepClock());
        MenuPages.say(gui, title, why != null ? why : I18n.tr("console.time.clock.on"));
        return why == null;
    }

    /** True when the DNS is what was wanted, also for having been left as it is. */
    private static boolean dns(MultiWindowTextGUI gui) {
        String title = I18n.tr("dns.title"), typed = "";
        int at = -1;
        while (true) {
            DnsChoice now = DnsSetup.now();
            List<DnsChoice> all = DnsSetup.options();
            for (int i = 0; at < 0 && i < all.size(); i++) if (all.get(i).kind() == now.kind()) at = i;
            int c = dnsPage(gui, title, now, all).open(at < 0 ? CUSTOM : at).show(gui);
            if (c == Page.BUTTON) return true;
            if (c != CUSTOM && (c < 0 || c >= all.size())) return false;
            at = c;
            DnsChoice want;
            if (c != CUSTOM) want = all.get(c);
            else {
                typed = Main.showTextInputDialogWithDefault(gui, title, I18n.tr("console.dns.ask"), typed.isEmpty() && now.kind() == DnsChoice.Kind.CUSTOM ? String.join(" ", now.servers()) : typed);
                if (typed == null) { typed = ""; continue; }
                want = DnsSetup.chosen("custom", typed);
                String wrong = DnsSetup.wrong(want);
                if (wrong != null) { MenuPages.say(gui, title, wrong); continue; }
            }
            if (!MenuPages.ask(gui, title, I18n.tr("console.dns.sure", Map.of("dns", DnsSetup.line(want), "why", DnsSetup.why(want))), I18n.tr("console.dns.set"))) continue;
            DnsSetup.Outcome o = MenuPages.wait(gui, title, I18n.tr("dns.step.checking"), say -> DnsSetup.change(want, say));
            Page p = new Page(title).on(gui).gap().text(o.text(), o.done() ? Page.Look.DONE : Page.Look.BAD).gap();
            for (DnsSetup.Check k : o.checks())
                p.text(switch (k.state()) { case OK -> "\u2713 "; case NOTE -> "! "; case BAD -> "\u2717 "; } + k.text(), k.state() == DnsSetup.State.BAD ? Page.Look.BAD : Page.Look.PLAIN);
            p.gap().buttons(I18n.tr("console.back")).show(gui);
            if (o.done()) return true;
        }
    }

    static Page dnsPage(MultiWindowTextGUI gui, String title, DnsChoice now, List<DnsChoice> all) {
        Page p = new Page(title).on(gui).gap().text(I18n.tr("console.dns.intro", Map.of("dns", DnsSetup.line(now)))).gap();
        for (int i = 0; i < all.size(); i++) {
            DnsChoice.Kind k = all.get(i).kind();
            boolean used = k == now.kind();
            p.entry(i, '\0', DnsSetup.name(all.get(i)), used ? I18n.tr("dns.current") : k == DnsChoice.Kind.OWN ? I18n.tr("dns.recommended") : "", used ? Page.Look.DONE : Page.Look.PLAIN);
        }
        boolean own = now.kind() == DnsChoice.Kind.CUSTOM;
        return p.entry(CUSTOM, '\0', I18n.tr("console.dns.custom"), own ? I18n.tr("dns.current") : "", own ? Page.Look.DONE : Page.Look.PLAIN).gap()
                .buttons(I18n.tr("console.dns.leave"));
    }
}
