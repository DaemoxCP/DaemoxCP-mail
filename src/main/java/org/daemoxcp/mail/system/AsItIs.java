package org.daemoxcp.mail.system;

/**
 * How a start says that something of the server is somebody's own, and stays so. Without the outcome in capitals
 * ("[Tag] LEFT: ..."), which the program of the updates takes for a change made at that start: the second start of a new version
 * must make none, and this is said at every start.
 */
public final class AsItIs {

    private AsItIs() {}

    public static String line(String tag, String detail) { return "[" + tag + "] left as it is: " + detail; }
}
