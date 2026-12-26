package org.daemoxcp.mail.system;

import java.util.function.Supplier;

/**
 * A check made right after a service was told to read its configuration again (26/12/2026).
 *
 * <p>{@code service dovecot reload} only sends the signal and comes back: measured on the VM, for about 40 ms the
 * authentication of before still answers, with the configuration of before, or nobody answers. Looked at once in that
 * moment, a change that went well seems refused, and it would be put back. So a wrong answer counts only if it stays.
 */
final class AfterReload {

    /** How many times the check is made, and how long between two: ten seconds in all. */
    static final int TIMES = 20;
    static long pauseMs = 500;

    private AfterReload() {}

    /** Null as soon as the check gives null; otherwise what it said the last time. */
    static String settled(Supplier<String> check) throws InterruptedException {
        String said = check.get();
        for (int i = 1; said != null && i < TIMES; i++) {
            Thread.sleep(pauseMs);
            said = check.get();
        }
        return said;
    }
}
