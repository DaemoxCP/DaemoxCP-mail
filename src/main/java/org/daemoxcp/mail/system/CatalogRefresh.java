package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.logging.Logger;

/**
 * "pkg update" for the pages and the report: one at a time for the whole panel, with the time it really takes.
 *
 * <p>Since pkg 2.9 an update also downloads the list of every package's files (the repository's "filesite") and loads
 * it into the catalog. Measured on 17/12/2026: minutes on the test VM, and more than two on the real server, where the
 * 120 seconds the panel gave it ran out at every try ("Shell timeout after 120,000ms: [sh, -c, pkg update -q]", on
 * 9/12 and 14/12). The limit stopped the shell, not pkg: pkg went on by itself, holding the catalog's lock while the
 * panel thought it had stopped, and the report said the catalog had not been refreshed.
 *
 * <p>Now the update runs in a thread of its own, with pkg itself as the process (no shell between: the limit stops
 * pkg) and {@link #LIMIT_SECONDS} as its limit. It holds the package turn, like every package job: a job asked
 * meanwhile is refused with the usual message ("a package job is already running (download of the package catalog,
 * ...)") instead of finding pkg's lock taken. Whoever needs a fresh catalog waits as long as it can: the automatic
 * report the whole time, a page at most {@link #PAGE_WAIT_SECONDS}, since a request through Cloudflare ends after
 * 100 seconds and the page still has its own work after the update. Whoever stops waiting does not stop the update:
 * it ends by itself, and the next look finds the catalog fresh. Two that ask together wait for the same update.
 */
public final class CatalogRefresh {

    private static final Logger LOGGER = Logger.getLogger(CatalogRefresh.class.getName());

    private CatalogRefresh() {}

    /** The limit of every "pkg update" of the panel, here and in the jobs that run one (PkgBranch, the search). */
    public static final int LIMIT_SECONDS = 1800;

    /** The longest a page waits for the update before answering with the catalog there is. */
    public static final int PAGE_WAIT_SECONDS = 45;

    /** How the catalog stands for whoever asked. */
    public enum Outcome {
        /** Updated now (by this request or by one that ended while it waited). */
        REFRESHED,
        /** pkg update ended with an error, or did not end within its limit: the previous catalog stays. */
        FAILED,
        /** Still downloading when the wait ended: it goes on by itself, the previous catalog for now. */
        STILL_RUNNING,
        /** Another package job holds the turn: no update now, the previous catalog. */
        BUSY
    }

    /** The update itself, true if it succeeded: pkg, with its limit. A test puts another one in its place. */
    static volatile java.util.function.IntPredicate update =
            limit -> Shell.run(Duration.ofSeconds(limit), "pkg", "update", "-q").success();

    /** The update running now, or the last one (done). Touched only with the class lock. */
    private static CompletableFuture<Boolean> current;

    /**
     * Refreshes the catalog and waits for it at most waitSeconds. Never more than one update at a time: one asked
     * while another runs waits for that one.
     */
    public static Outcome refresh(int waitSeconds) {
        CompletableFuture<Boolean> running;
        synchronized (CatalogRefresh.class) {
            if (current == null || current.isDone()) {
                String id = "catalog-" + System.currentTimeMillis();
                String refusal = PackageQueue.take(id, I18n.tr("server.catalog.turn"));
                if (refusal != null) return Outcome.BUSY;
                CompletableFuture<Boolean> mine = new CompletableFuture<>();
                current = mine;
                try {
                    PackageQueue.start(id, "catalog-refresh", () -> {
                        long start = System.nanoTime();
                        boolean ok = false;
                        try {
                            ok = update.test(LIMIT_SECONDS);
                        } finally {
                            long s = (System.nanoTime() - start) / 1_000_000_000L;
                            LOGGER.info("[CatalogRefresh] pkg update " + (ok ? "done" : "failed") + " in " + s + " s");
                            mine.complete(ok);
                        }
                    });
                } catch (RuntimeException | Error e) {
                    // The turn is already released by start
                    mine.complete(false);
                    throw e;
                }
            }
            running = current;
        }
        try {
            return running.get(Math.max(0, waitSeconds), TimeUnit.SECONDS) ? Outcome.REFRESHED : Outcome.FAILED;
        } catch (TimeoutException e) {
            return Outcome.STILL_RUNNING;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.STILL_RUNNING;
        } catch (ExecutionException e) {
            return Outcome.FAILED;
        }
    }
}
