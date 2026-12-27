package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The change of package branch with the real pkg and the package servers out of reach (27/12/2026, CatalogAside): the
 * branch, its configuration and its catalog are the ones from before. pkg throws a repository's catalog away when its
 * address changes, before it has the new one: the server was left without one, and the page said it was still there.
 *
 * <p>On FreeBSD, as root. "Out of reach" is a proxy on a closed port of this machine, given to pkg alone: nothing of the
 * network is touched. First the same change without putting the catalog aside, to see that pkg does lose it.
 *
 *   java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PkgBranchE2ETest
 */
public class PkgBranchE2ETest {

    private static int failed = 0;
    private static final Duration T = Duration.ofSeconds(300);

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static String out(String script) {
        return Shell.runShellWith(T, script).outputTrim();
    }

    /** What pkg finds in the catalog without the network: how many packages, and pkg's own version. */
    private static String catalog() {
        return out("pkg rquery -U -a '%n' 2>/dev/null | wc -l | tr -d ' '; pkg rquery -U '%n-%v' pkg 2>/dev/null");
    }

    /** The real system, with pkg update alone behind a proxy that does not answer. */
    private static PkgBranch.SystemAccess unreachable(CatalogAside catalogs) {
        PkgBranch.SystemAccess real = PkgBranch.real();
        return new PkgBranch.SystemAccess() {
            public String pkgVv() { return real.pkgVv(); }
            public String read(Path p) { return real.read(p); }
            public List<String> fileConf(Path folder) { return real.fileConf(folder); }
            public void write(Path p, String content) throws IOException { real.write(p, content); }
            public void delete(Path p) throws IOException { real.delete(p); }
            public String pkgVersions() { return real.pkgVersions(); }
            public Instant now() { return real.now(); }
            public CatalogAside catalogs() { return catalogs; }
            public PkgBranch.Outcome pkgUpdate(PkgBranch.LineSink log) {
                String p = "=http://127.0.0.1:9";
                return PkgBranch.run(log, 120, "env", "http_proxy" + p, "https_proxy" + p, "HTTP_PROXY" + p, "HTTPS_PROXY" + p, PkgBranch.PKG, "update", "-f");
            }
        };
    }

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("SKIPPED: only on the test VM (-De2e.vm=yes)");
            return;
        }
        I18n.setProcessLanguage("en");
        PkgBranch.SystemAccess real = PkgBranch.real();
        JSONObject now = PkgBranch.state(real);
        String from = now.optString("branch"), to = from.equals("latest") ? "quarterly" : "latest";
        String before = catalog(), configuration = real.pkgVv(), file = real.read(PkgBranch.FILE);
        if (!now.optBoolean("changeable") || !before.contains("pkg-")) throw new IllegalStateException("no catalog, or a branch the panel does not change: " + now);
        Path nowhere = Files.createTempDirectory(Path.of("/var/tmp"), "branch-e2e-");
        // pkg's own folder, saved: what the first change loses is put back from here
        Path saved = nowhere.resolve("saved");
        out("cp -Rp /var/db/pkg/repos " + saved);
        try {
            List<String> log = new ArrayList<>();
            // Nothing to put aside in that folder: what pkg does by itself
            JSONObject r = PkgBranch.change(unreachable(new CatalogAside(nowhere.resolve("none"), nowhere.resolve("aside"))), log::add, to, now.getString("fingerprint"));
            check("without putting it aside pkg loses the catalog (" + catalog().replace('\n', ' ') + "), and it is said: " + r.optString("error"),
                    !r.optBoolean("success") && !catalog().equals(before) && r.optString("error").endsWith(I18n.tr("server.branch.catalogGone")));
        } finally {
            out("rm -r /var/db/pkg/repos && mv " + saved + " /var/db/pkg/repos; rm -r " + nowhere);
        }
        check("  (put back for the next one)", catalog().equals(before));

        List<String> log = new ArrayList<>();
        JSONObject r = PkgBranch.change(unreachable(CatalogAside.real()), log::add, to, PkgBranch.state(real).getString("fingerprint"));
        check(from + " to " + to + " with the servers out of reach: refused, and it says the catalog is back: " + r.optString("error"),
                !r.optBoolean("success") && r.optString("error").endsWith(I18n.tr("server.branch.catalogBack")));
        check("  the catalog from before: " + catalog().replace('\n', ' '), catalog().equals(before));
        check("  the configuration from before", configuration.equals(real.pkgVv()) && java.util.Objects.equals(file, real.read(PkgBranch.FILE)));
        check("  nothing left aside", !Files.exists(CatalogAside.ASIDE, LinkOption.NOFOLLOW_LINKS));
        check("  pkg says it is the repository's own (" + out("pkg update 2>&1 | tail -1") + ")", Shell.runShellWith(T, "pkg update -q").success() && !catalog().startsWith("0"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
