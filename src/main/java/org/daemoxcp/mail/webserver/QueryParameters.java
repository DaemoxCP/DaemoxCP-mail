package org.daemoxcp.mail.webserver;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/**
 * A request's query parameters, read and decoded: by name, and the id.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Static methods only: they use nothing of the
 * server's, so there is no instance.
 */
final class QueryParameters {

    private QueryParameters() {
    }

    /** A query parameter (raw), decoded; null if absent. */
    static String queryParameter(String rawQuery, String name) {
        if (rawQuery == null) return null;
        for (String pair : rawQuery.split("&")) {
            int same = pair.indexOf('=');
            if (same > 0 && pair.substring(0, same).equals(name)) {
                try {
                    return java.net.URLDecoder.decode(pair.substring(same + 1), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }
        }
        return null;
    }

    static int extractIdFromQuery(String query) {
        if (query == null) return -1;
        for (String param : query.split("&")) {
            if (param.startsWith("id=")) {
                try {
                    return Integer.parseInt(param.substring(3));
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /**
     * Extract and URL-decode a parameter from query string
     * Prevents URL encoding attacks by properly decoding values
     */
    static String extractParamFromQuery(String query, String param) {
        if (query == null) return null;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && kv[0].equals(param)) {
                try {
                    // URL decode the value to handle encoded characters
                    return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                } catch (Exception e) {
                    SSLMailServer.LOGGER.warning("Failed to decode URL parameter: " + param);
                    return null;
                }
            }
        }
        return null;
    }
}
