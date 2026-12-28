package org.daemoxcp.mail.system;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Outbound port 25: can the server deliver mail to the other servers? (finding 246)
 *
 * <p>Many providers close it on new accounts: Hetzner Cloud closes 25 and 465 outbound and opens them on
 * request, after the first paid invoice. With 25 closed, incoming mail works and outgoing mail stays in the
 * queue without anything saying so clearly. Here we connect to port 25 of three large mail servers, read only
 * the greeting (220), write QUIT and close: no message, no address. One successful connection is enough to say
 * that the port is open; if nobody answers and the names resolve, it is closed.
 */
public final class OutboundSmtp {

    private OutboundSmtp() {}

    /** Servers that always answer on 25: Gmail, iCloud, Outlook.com (their MX). */
    static final List<String> HOSTS = List.of("gmail-smtp-in.l.google.com", "mx01.mail.icloud.com",
            "outlook-com.olc.protection.outlook.com");
    static final int TIMEOUT_MS = 8000;
    /** For all the addresses of one server: behind a closed port none of them answers, and some names have five or six. */
    static final int SERVER_MS = 20_000;

    /** A server's greeting on port 25, or an exception. */
    interface Dialer {
        String banner(String host) throws IOException;
    }

    /**
     * We connect with the addresses of the family Postfix uses (IpFamily): with IPv6 only, a connection over IPv4
     * would succeed anyway (the system goes out over IPv4), and would call open a port that Postfix does not use.
     */
    static Dialer dialer = host -> {
        IpFamily.Family f = IpFamily.effective();
        IOException last = null;
        long end = System.nanoTime() + SERVER_MS * 1_000_000L;
        for (java.net.InetAddress a : java.net.InetAddress.getAllByName(host)) {
            boolean six = a instanceof java.net.Inet6Address;
            // Outbound, what matters is whether Postfix sends in that family (even with IPv6 mail outbound only).
            if (six ? !f.sends6() : !f.v4()) continue;
            long left = (end - System.nanoTime()) / 1_000_000L;
            if (left <= 0) break;
            try {
                return bannerAt(a, (int) Math.min(TIMEOUT_MS, left));
            } catch (IOException e) {
                last = e;
            }
        }
        throw last != null ? last : new IOException(host + " has no " + f.key + " address");
    };

    private static String bannerAt(java.net.InetAddress address, int timeout) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(address, 25), timeout);
            s.setSoTimeout(TIMEOUT_MS);
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            String line;
            try {
                line = in.readLine();
            } catch (java.net.SocketTimeoutException e) {
                line = "";   // connected, but no greeting in time: the port is open anyway
            }
            OutputStream out = s.getOutputStream();
            out.write("QUIT\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            return line == null ? "" : line;
        }
    }

    private record Answer(String host, String result) {}

    /** What one server did: greeted, answered (connected, so the port is open, even with a refusal), noName, noConnection. */
    private static String ask(String host) {
        try {
            return dialer.banner(host).startsWith("220") ? "greeted" : "answered";
        } catch (UnknownHostException e) {
            return "noName";
        } catch (IOException | RuntimeException e) {
            return "noConnection";
        }
    }

    /**
     * open (at least one successful connection), blocked (names resolved, no connection), unknown (no name resolved).
     * The servers are asked together and the first connection is enough. Until 28/12/2026 they were asked one after the
     * other, address by address: with the port closed that took a minute and a half.
     */
    public static JSONObject check() {
        java.util.concurrent.BlockingQueue<Answer> answers = new java.util.concurrent.LinkedBlockingQueue<>();
        for (String host : HOSTS) Thread.ofVirtual().start(() -> answers.add(new Answer(host, ask(host))));
        JSONArray tried = new JSONArray();
        boolean resolved = false;
        String openOn = "";
        try {
            for (int i = 0; i < HOSTS.size() && openOn.isEmpty(); i++) {
                Answer a = answers.take();
                tried.put(new JSONObject().put("host", a.host()).put("result", a.result()));
                if (!a.result().equals("noName")) resolved = true;
                if (a.result().equals("greeted") || a.result().equals("answered")) openOn = a.host();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            resolved = false;
        }
        return new JSONObject().put("success", true).put("state", !openOn.isEmpty() ? "open" : resolved ? "blocked" : "unknown")
                .put("tried", tried).put("openOn", openOn);
    }
}
