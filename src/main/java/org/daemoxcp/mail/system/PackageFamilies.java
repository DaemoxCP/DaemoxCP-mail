package org.daemoxcp.mail.system;

import java.util.ArrayList;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The families of packages that go together (mysql84-server and mysql84-client) and the services each package
 * belongs to.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
final class PackageFamilies {

    private PackageFamilies() {}


    // ===================== guided update of a single package =====================

    /**
     * Packages that must move TOGETHER.
     *
     * It is not an aesthetic preference: mysql80-server depends on mysql80-client, and if the
     * client stays locked a "pkg upgrade mysql80-server" finds a locked dependency and does
     * not complete. The same goes for php84 with its twenty-eight extensions, which carry the
     * version number in their name. Treating them as separate steps means proposing
     * an operation that cannot succeed.
     */
    private static final String[][] FAMILIES = {
        {"^mysql[0-9]+-(server|client)$",  "server.um.step.1"},
        {"^php[0-9]+(-.+)?$",              "server.um.step.2"},
        {"^dovecot[0-9]*(-.+)?$",          "server.um.family.dovecot"},
    };

    /**
     * Which service depends on which package. It is needed for the part that cost dearly yesterday:
     * updating a package does NOT update the running process, which keeps using the
     * files already loaded in memory. Without a restart, the vulnerability stays open while
     * appearing fixed.
     */
    private static final String[][] SERVICE_OF = {
        {"^postfix.*",                        "postfix"},
        {"^dovecot[0-9]*(-[a-z]+)?$",         "dovecot"},
        {"^dovecot[0-9]*-pigeonhole.*",       "dovecot"},
        {"^rspamd$",                          "rspamd"},
        {"^redis.*",                          "redis"},
        // The same package runs two daemons, and both load libclamav. With only the clamd
        // line, measured on latest on 2026-10-24: clamav 1.5.4_1,1 -> 1.5.4_2,1, clamd
        // restarted, and freshclam still with the previous program (procstat no longer found
        // its executable) under a "clamav in service".
        {"^clamav.*",                         "clamav_clamd"},
        {"^clamav.*",                         "clamav_freshclam"},
        {"^nginx.*",                          "nginx"},
        {"^php[0-9]+.*",                      "php_fpm"},
        {"^mysql[0-9]+-server$",              "mysql-server"},
        {"^py[0-9]+-fail2ban$",               "fail2ban"},
        {"^unbound$",                         "unbound"},
    };

    /** The expression of the family the package belongs to, or null if it stands alone. */
    static String familyOf(String name) {
        for (String[] f : FAMILIES) if (name.matches(f[0])) return f[0];
        return null;
    }

    static String familyReason(String name) {
        for (String[] f : FAMILIES) if (name.matches(f[0])) return I18n.tr(f[1]);
        return "";
    }

    /**
     * An ALREADY installed package that is "the same thing at another version" as 'nome', or
     * null. PackagePlan needs it to recognize when pkg works around a lock by installing
     * another member of the family: the reason is on PackagePlan.familyAddition.
     *
     * Two conditions, both necessary, because either one alone gets it wrong:
     *
     *  - **the same declared family** (FAMIGLIE). Without this, python311 and python312
     *    would look like twins, and instead they coexist perfectly well.
     *  - **the same skeleton**, that is the same name with the digits replaced: mysql97-client
     *    and mysql84-client both become "mysql#-client", while mysql84-server becomes
     *    "mysql#-server". Without this, the twin of mysql97-client could turn out to be
     *    mysql84-server, which is of the same family but does not occupy the same place.
     */
    static String installedFamilyTwin(String name) {
        if (!UpdateManager.isValidName(name)) return null;
        String family = familyOf(name);
        if (family == null) return null;
        String skeleton = nameSkeleton(name);
        for (String line : UpdateManager.sh("pkg query %n 2>/dev/null", 30).split("\n")) {
            String t = line.trim();
            if (!UpdateManager.isValidName(t) || t.equals(name) || !t.matches(family)) continue;
            if (skeleton.equals(nameSkeleton(t))) return t;
        }
        return null;
    }

    /** The name with the digits replaced: "mysql84-client" -> "mysql#-client". */
    static String nameSkeleton(String name) {
        return name == null ? "" : name.replaceAll("[0-9]+", "#");
    }

    /** All the INSTALLED packages that belong to the same family. At least the package itself. */
    static java.util.List<String> familyMembers(String name) {
        java.util.List<String> members = new ArrayList<>();
        String fam = familyOf(name);
        if (fam == null) { members.add(name); return members; }
        for (String line : UpdateManager.sh("pkg query %n 2>/dev/null", 30).split("\n")) {
            String t = line.trim();
            if (UpdateManager.isValidName(t) && t.matches(fam)) members.add(t);
        }
        if (members.isEmpty()) members.add(name);
        return members;
    }

    /** All the services of a package: a package can run more than one (clamav). */
    private static java.util.List<String> directServices(String pkgName) {
        java.util.List<String> r = new ArrayList<>();
        for (String[] row : SERVICE_OF) if (pkgName.matches(row[0])) r.add(row[1]);
        return r;
    }

    /**
     * The services to restart after updating a package. For a shared library like openssl
     * it is not enough to look at the package itself: pkg is asked WHO depends on it and
     * those packages are translated into services. A hand-written list would age in
     * silence, and a forgotten service means a vulnerability that stays open.
     */
    static java.util.List<String> servicesToRestart(String pkgName) {
        java.util.LinkedHashSet<String> services = new java.util.LinkedHashSet<>();
        services.addAll(directServices(pkgName));
        if (!UpdateManager.isValidName(pkgName)) return new ArrayList<>(services);
        for (String line : UpdateManager.sh("pkg query %rn " + pkgName + " 2>/dev/null", 30).split("\n")) {
            String dependents = line.trim();
            if (!UpdateManager.isValidName(dependents)) continue;
            services.addAll(directServices(dependents));
        }
        return new ArrayList<>(services);
    }

    /** Actual name of the rc.d script among the candidates, or null if the service is not there. */
    static String realServiceName(String logical) {
        for (String[] candidates : UpdateManager.SERVICES) {
            boolean belongs = false;
            for (String c : candidates) if (c.equals(logical)) belongs = true;
            if (!belongs) continue;
            for (String c : candidates) {
                if (UpdateManager.ok("test -f /usr/local/etc/rc.d/" + c + " -o -f /etc/rc.d/" + c, 10)) return c;
            }
            return null;
        }
        return UpdateManager.ok("test -f /usr/local/etc/rc.d/" + logical + " -o -f /etc/rc.d/" + logical, 10) ? logical : null;
    }
}
