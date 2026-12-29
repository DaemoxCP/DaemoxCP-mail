package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.SystemTimeZone;
import org.json.JSONArray;
import org.json.JSONObject;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.UnaryOperator;

/**
 * The time zone chosen from the list of them all: first the area (Europe, America...), then the city, each with its
 * distance from UTC now. The one the server has is selected in both, so two Enters keep it. Esc goes back by one page.
 *
 * <p>Until 26/12/2026 the name had to be written, and known. It still can be: the last entry of the first page. The
 * list is every zone that both FreeBSD and Java know ({@link SystemTimeZone#all}), the short and historical names
 * (GB, Etc/GMT+5, US/Eastern) under "Other names". The first letters typed go to the entry
 * ({@link Page#letters}). Both pages fit in a terminal of 80 x 24. The same class in DaemoxCP Mail and in DaemoxCP Web.
 */
public final class ZoneList {

    /** The areas of the IANA database, in the order they are shown; the texts are console.tz.area.NAME. */
    static final List<String> AREAS = List.of("Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia",
            "Europe", "Indian", "Pacific");
    static final String UTC = "UTC", OTHER = "Other";

    /** The last entry of the first page: the name is written. */
    static final String WRITE = "write";

    private ZoneList() {}

    /** The area of a zone: one of AREAS, UTC, or OTHER. Pure. */
    static String areaOf(String zone) {
        if (UTC.equals(zone)) return UTC;
        int slash = zone.indexOf('/');
        String first = slash < 0 ? "" : zone.substring(0, slash);
        return AREAS.contains(first) ? first : OTHER;
    }

    /** Every zone under its area, each area in alphabetical order. Pure. */
    static Map<String, List<String>> byArea(List<String> zones) {
        Map<String, List<String>> m = new TreeMap<>();
        for (String z : zones) m.computeIfAbsent(areaOf(z), k -> new ArrayList<>()).add(z);
        m.values().forEach(l -> l.sort(null));
        return m;
    }

    /** "Rome", "Argentina / Buenos Aires"; the whole name for the other ones. Pure. */
    static String city(String zone) {
        String area = areaOf(zone);
        if (area.equals(OTHER) || area.equals(UTC)) return zone;
        return zone.substring(area.length() + 1).replace("/", " / ").replace('_', ' ');
    }

    /** "UTC+01:00", "UTC-03:30", "UTC+00:00": how far the zone is at that moment. Pure. */
    static String distance(String zone, Instant when) {
        ZoneOffset o = ZoneId.of(zone).getRules().getOffset(when);
        return "UTC" + (o.getTotalSeconds() == 0 ? "+00:00" : o.getId());
    }

    /** Every zone that can be chosen, area by area, as the Server page lists them: the names, and how far each is now. */
    public static JSONArray groups(List<String> zones) {
        Map<String, List<String>> all = byArea(zones);
        List<String> areas = new ArrayList<>(AREAS);
        areas.add(UTC);
        areas.add(OTHER);
        Instant now = Instant.now();
        JSONArray groups = new JSONArray();
        for (String a : areas) {
            if (!all.containsKey(a)) continue;
            JSONArray cities = new JSONArray();
            for (String z : all.get(a)) cities.put(new JSONObject().put("zone", z).put("city", city(z)).put("distance", distance(z, now)));
            groups.put(new JSONObject().put("area", areaText(a)).put("zones", cities));
        }
        return groups;
    }

    static String areaText(String area) {
        return area.equals(UTC) ? "UTC" : I18n.tr("console.tz.area." + area);
    }

    /**
     * The zone chosen, which can be used ({@link SystemTimeZone#problem}), or null if it was given up. {@code write} asks
     * for a name to write, proposing the one given, and returns it or null; a wrong one is said and asked again.
     */
    public static String choose(MultiWindowTextGUI gui, String current, UnaryOperator<String> write) {
        return choose(gui, current, write, SystemTimeZone.all(), SystemTimeZone::problem);
    }

    /** The name written, right, or null. Checked as typed: a space at its edge is refused, never trimmed (rule r4). */
    private static String written(MultiWindowTextGUI gui, String proposed, UnaryOperator<String> write, UnaryOperator<String> problem) {
        while (true) {
            String name = write.apply(proposed);
            if (name == null) return null;
            String wrong = problem.apply(name);
            if (wrong == null) return name;
            MenuPages.say(gui, I18n.tr("console.tz.title"), wrong);
            proposed = name;
        }
    }

    static String choose(MultiWindowTextGUI gui, String current, UnaryOperator<String> write, List<String> zones,
                         UnaryOperator<String> problem) {
        Map<String, List<String>> all = byArea(zones);
        List<String> areas = new ArrayList<>();
        for (String a : AREAS) if (all.containsKey(a)) areas.add(a);
        if (all.containsKey(UTC)) areas.add(UTC);
        if (all.containsKey(OTHER)) areas.add(OTHER);
        // Nothing to list (no zoneinfo on this system): the name is written, as before.
        if (areas.isEmpty()) return written(gui, current, write, problem);

        String selected = areaOf(current);
        while (true) {
            List<String> labels = new ArrayList<>();
            for (String a : areas) labels.add(areaText(a));
            labels.add(I18n.tr("console.tz.write"));
            int i = list(gui, I18n.tr("console.tz.title"), I18n.tr("console.tz.chooseArea", Map.of("zone", current)), "", labels, Collections.nCopies(labels.size(), ""),
                    selected.equals(WRITE) ? areas.size() : areas.indexOf(selected));
            if (i < 0) return null;
            if (i == areas.size()) {
                String name = written(gui, current, write, problem);
                if (name != null) return name;
                selected = WRITE;
                continue;
            }
            selected = areas.get(i);
            if (selected.equals(UTC)) return UTC;

            List<String> here = all.get(selected);
            Instant now = Instant.now();
            // What to do is below the buttons: above, a long list would push it out of the page.
            i = list(gui, I18n.tr("console.tz.title") + " - " + areaText(selected), "", I18n.tr("console.tz.chooseCity"), here.stream().map(ZoneList::city).toList(),
                    here.stream().map(z -> distance(z, now)).toList(), here.indexOf(current));
            if (i >= 0) return here.get(i);
            // Esc or Cancel: back to the areas
        }
    }

    /** A page with a list and Cancel: the place chosen, or -1. {@code states} are what is written beside each. */
    private static int list(MultiWindowTextGUI gui, String title, String text, String hint, List<String> entries, List<String> states, int selected) {
        Page p = new Page(title).on(gui).letters();
        if (!text.isEmpty()) p.gap().text(text).gap();
        for (int i = 0; i < entries.size(); i++)
            p.entry(i, '\0', entries.get(i), states.get(i), i == selected ? Page.Look.DONE : Page.Look.PLAIN);
        int c = p.buttons(I18n.tr("console.cancel")).hint(hint).open(Math.max(0, selected)).show(gui);
        return c < entries.size() ? c : -1;
    }
}
