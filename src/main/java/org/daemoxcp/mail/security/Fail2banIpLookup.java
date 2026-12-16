package org.daemoxcp.mail.security;

import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;

/**
 * What the panel knows about one address: the jails that ban it and where it is (GeoIP).
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in ipLookup.
 */
public final class Fail2banIpLookup {

    private final Fail2banManager manager;

    Fail2banIpLookup(Fail2banManager manager) {
        this.manager = manager;
    }


    /**
     * Get IP info (whois lookup)
     */
    public Fail2banManager.IpInfo getIpInfo(String ip) {
        Fail2banManager.IpInfo info = new Fail2banManager.IpInfo();
        info.ip = ip;

        try {
            // SECURITY: validate before shell concatenation
            if (!manager.isValidIp(ip)) {
                info.found = false;
                return info;
            }

            // 1. Whois -- provides REGISTRATION data (organization, netRange, country of registration)
            // whois with the address as a word of its own (no shell), its first 50 lines
            String output = String.join("\n", manager.command("whois", ip).lines().limit(50).toList());
            String whoisCountry = null;

            if (!output.isEmpty()) {
                info.found = true;
                info.rawWhois = output;

                // Parse common fields
                Pattern countryPattern = Pattern.compile("(?:country|Country):\\s*(.+)", Pattern.CASE_INSENSITIVE);
                java.util.regex.Matcher countryMatcher = countryPattern.matcher(output);
                if (countryMatcher.find()) {
                    whoisCountry = countryMatcher.group(1).trim();
                    info.country = whoisCountry;
                }

                Pattern orgPattern = Pattern.compile("(?:OrgName|org-name|Organization):\\s*(.+)", Pattern.CASE_INSENSITIVE);
                java.util.regex.Matcher orgMatcher = orgPattern.matcher(output);
                if (orgMatcher.find()) {
                    info.organization = orgMatcher.group(1).trim();
                }

                Pattern netPattern = Pattern.compile("(?:NetRange|inetnum):\\s*(.+)", Pattern.CASE_INSENSITIVE);
                java.util.regex.Matcher netMatcher = netPattern.matcher(output);
                if (netMatcher.find()) {
                    info.netRange = netMatcher.group(1).trim();
                }
            }

            // 2. GeoIP via ip-api.com -- provides the real PHYSICAL location of the IP
            //    (whois returns the country of REGISTRATION, which is often the registered office,
            //    not where the IP is actually assigned. E.g. 80.94.95.242 is registered
            //    in the UK but is physically in Romania).
            enrichWithGeoIP(info, ip, whoisCountry);

        } catch (Exception e) {
            info.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banIpLookup", e);
        }

        return info;
    }

    /**
     * Enriches IpInfo with geolocation data from ipapi.co (HTTPS).
     * Best-effort: if the API is offline / rate-limited / the panel has no
     * internet access, info stays as it is (whois only).
     * Free tier: 1000 req/day, HTTPS, no auth required.
     *
     * Endpoint: https://ipapi.co/<ip>/json/
     * Relevant fields: country_code, country_name, region, city, org, asn, latitude, longitude
     * Error (e.g. private IP): {"error": true, "reason": "...", "message": "..."}
     */
    private void enrichWithGeoIP(Fail2banManager.IpInfo info, String ip, String whoisCountry) {
        try {
            String urlStr = "https://ipapi.co/" + ip + "/json/";
            java.net.URL url = new java.net.URI(urlStr).toURL();
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "DaemoxCP-Mail/1.0");
            conn.setRequestProperty("Accept", "application/json");
            int code = conn.getResponseCode();
            // ipapi.co uses 200 even for lookup errors ("error: true" field in the body),
            // but can return 429 for rate limiting
            java.io.InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            if (is == null) {
                if (whoisCountry != null) info.geoSource = "whois (geoip http " + code + ")";
                return;
            }
            String body;
            try (java.io.InputStream stream = is) {
                body = new String(stream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
            org.json.JSONObject json = new org.json.JSONObject(body);

            // Explicit error from ipapi.co (e.g. private IP, rate limited)
            if (json.optBoolean("error", false)) {
                String reason = json.optString("reason", json.optString("message", "unknown"));
                if (whoisCountry != null) info.geoSource = "whois (geoip: " + reason + ")";
                return;
            }

            // GeoIP is more accurate for the physical location: it prevails over the whois country
            info.country = json.optString("country_code", info.country);
            info.countryName = json.optString("country_name", null);
            info.region = json.optString("region", null);
            info.city = json.optString("city", null);
            info.asn = json.optString("asn", null);
            // ipapi.co does not distinguish ISP from org -- use "org" for both
            String org = json.optString("org", null);
            if (org != null && !org.isEmpty()) {
                if (info.isp == null) info.isp = org;
                if (info.organization == null || info.organization.isEmpty()) {
                    info.organization = org;
                }
            }
            if (json.has("latitude") && !json.isNull("latitude")) info.latitude = json.getDouble("latitude");
            if (json.has("longitude") && !json.isNull("longitude")) info.longitude = json.getDouble("longitude");
            info.geoSource = (whoisCountry != null) ? "ipapi.co + whois" : "ipapi.co";
        } catch (Exception e) {
            // Not fatal -- whois data stays available
            if (whoisCountry != null) info.geoSource = "whois " + I18n.tr("server.f2bm.geoipDown");
        }
    }
}
