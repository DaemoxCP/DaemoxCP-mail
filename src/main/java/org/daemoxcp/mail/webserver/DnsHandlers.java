package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.DkimManager;
import org.daemoxcp.mail.security.DnsRecordsGenerator;
import org.daemoxcp.mail.system.ConfigJobs;
import org.daemoxcp.mail.system.PanelBootStart;
import org.daemoxcp.mail.system.UpdateManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * DNS: the records the server needs, DKIM's keys and their rotation, Cloudflare's token and records, the automatic
 * DNS.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in dnsHandlers.
 */
final class DnsHandlers {

    private final SSLMailServer server;

    DnsHandlers(SSLMailServer server) {
        this.server = server;
    }

    // ============== DKIM API ==============

    /**
     * Serializes a {@link java.sql.Timestamp} as ISO 8601 UTC ("2026-05-15T21:00:00Z").
     * Built from the epoch milliseconds, completely bypassing the JVM's timezone.
     */
    private static String tsIso(java.sql.Timestamp ts) {
        return ts == null ? null : java.time.Instant.ofEpochMilli(ts.getTime()).toString();
    }

    /**
     * Helper that writes a timestamp to JSON as TWO fields:
     *   key       -> ISO 8601 UTC ("2026-05-15T21:00:00Z")
     *   key + "_ms" -> epoch milliseconds (long, unambiguous)
     * The browser prefers _ms when present, otherwise the ISO fallback.
     */
    private static void putTs(org.json.JSONObject obj, String key, java.sql.Timestamp ts) {
        if (ts == null) return;
        obj.put(key, tsIso(ts));
        obj.put(key + "_ms", ts.getTime());
    }

    void handleApiDkim(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.dkimManager == null) {
            server.sendJsonError(exchange, 503, I18n.tr("server.partNotReady", Map.of("part", "DKIM")));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                // Get DKIM info for a domain
                String query = exchange.getRequestURI().getQuery();
                int domainId = server.extractIdFromQuery(query);

                if (domainId > 0) {
                    DkimManager.DkimInfo info = server.dkimManager.getDkimInfo(domainId);
                    if (info != null) {
                        response.put("success", true);
                        response.put("domain", info.domain);
                        response.put("selector", info.selector);
                        response.put("configured", info.configured);
                        if (info.configured) {
                            response.put("dns_record_name", info.dnsRecordName);
                            response.put("dns_record_value", info.dnsRecordValue);
                            response.put("key_file_exists", info.keyFileExists);
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domainNotFound"));
                    }
                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.domain.idRequired"));
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject req = new JSONObject(body);
                String action = req.optString("action", "generate");

                if ("generate".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    String selector = req.optString("selector", "mail");

                    MailDatabase.Domain domain = Main.mailDatabase.domainStore.getDomain(domainId);
                    if (domain == null) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domainNotFound"));
                    } else if (domain.hasDkim) {
                        // SAFETY: 'generate' is only for the INITIAL SETUP. If DKIM is already configured,
                        // overwriting the key without a rotation would cause DKIM-fail on mail in transit.
                        // The user MUST use 'rotate_start' to change the key on a domain that is already active.
                        response.put("success", false);
                        response.put("error",
                            I18n.tr("server.dkim.alreadyConfigured", Map.of("selector", String.valueOf(domain.dkimSelector))));
                    } else {
                        DkimManager.DkimResult result = server.dkimManager.generateDkimKeys(domainId, domain.domain, selector);
                        response.put("success", result.success);
                        if (result.success) {
                            response.put("selector", result.selector);
                            response.put("dns_record", result.dnsRecord);
                            response.put("message", I18n.tr("server.dkim.generated"));
                        } else {
                            response.put("error", result.error);
                        }
                    }

                } else if ("verify".equals(action)) {
                    String domain = req.optString("domain", "");
                    String selector = req.optString("selector", "mail");

                    DkimManager.DkimVerifyResult result = server.dkimManager.verifyDkimDns(domain, selector);
                    response.put("success", true);
                    response.put("valid", result.valid);
                    response.put("message", result.message);

                } else if ("delete".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    boolean deleted = server.dkimManager.deleteDkim(domainId);
                    response.put("success", deleted);

                } else if ("rotate_start".equals(action)) {
                    // PHASE 1: generate a new pending key, return the DNS record to publish.
                    // If "auto"=true and Cloudflare is configured, the record is created through the API.
                    int domainId = req.optInt("domain_id", 0);
                    boolean auto = req.optBoolean("auto", false);
                    DkimManager.RotationStartResult r = server.dkimManager.startRotation(domainId, auto);
                    response.put("success", r.success);
                    if (r.success) {
                        response.put("pending_selector", r.pendingSelector);
                        response.put("dns_record_name", r.dnsRecordName);
                        response.put("dns_record_value", r.dnsRecordValue);
                        // r.error is used here as a non-blocking "warning" (e.g. CF not found)
                        if (r.error != null && !r.error.isEmpty()) {
                            response.put("warning", r.error);
                            response.put("message", I18n.tr("server.dkim.generatedWarning", Map.of("warning", String.valueOf(r.error))));
                        } else if (auto && server.cloudflareManager != null && server.cloudflareManager.hasAccountForDomain(domainId)) {
                            response.put("message", I18n.tr("server.dkim.generatedPublished"));
                        } else {
                            response.put("message", I18n.tr("server.dkim.generatedAddRecord"));
                        }
                    } else {
                        response.put("error", r.error);
                    }

                } else if ("rotate_check".equals(action)) {
                    // PHASE 2: check the DNS propagation of the pending key
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.PropagationCheckResult r = server.dkimManager.checkPropagation(domainId);
                    response.put("success", r.success);
                    response.put("propagated", r.propagated);
                    response.put("message", r.message);
                    if (r.rawDigOutput != null && !r.rawDigOutput.isEmpty()) {
                        response.put("raw_output", r.rawDigOutput);
                    }

                } else if ("rotate_activate".equals(action)) {
                    // PHASE 3: pending -> active, active -> previous, reload Rspamd
                    int domainId = req.optInt("domain_id", 0);
                    boolean force = req.optBoolean("force", false);
                    DkimManager.RotationActionResult r = server.dkimManager.activatePending(domainId, force);
                    response.put("success", r.success);
                    response.put("message", r.message);

                } else if ("rotate_complete".equals(action)) {
                    // PHASE 4: removes the previous key (end of the grace period)
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.RotationActionResult r = server.dkimManager.completeRotation(domainId);
                    response.put("success", r.success);
                    response.put("message", r.message);

                } else if ("rotate_cancel".equals(action)) {
                    // Cancel a rotation before activation
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.RotationActionResult r = server.dkimManager.cancelRotation(domainId);
                    response.put("success", r.success);
                    response.put("message", r.message);

                } else if ("rotate_status".equals(action)) {
                    // Current state of the rotation (for the UI)
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.RotationInfo info = server.dkimManager.getRotationInfo(domainId);
                    if (info == null) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domainNotFound"));
                    } else {
                        response.put("success", true);
                        response.put("domain", info.domain);
                        response.put("has_dkim", info.hasDkim);
                        // Current schedule (for the "next rotation" banner)
                        DkimManager.ScheduleResult sched = server.dkimManager.getRotationSchedule(domainId);
                        if (sched != null && sched.success) {
                            response.put("schedule_interval_days", sched.intervalDays);
                            putTs(response, "schedule_last_rotation_at", sched.lastRotationAt);
                            putTs(response, "schedule_next_rotation_at", sched.nextRotationAt);
                        }
                        // Cloudflare account assigned to this domain (if any)
                        if (server.cloudflareManager != null) {
                            MailDatabase.CloudflareAccount acct = server.cloudflareManager.getAccountForDomain(domainId);
                            response.put("cloudflare_configured", acct != null);
                            if (acct != null) {
                                response.put("cloudflare_account_label", acct.label);
                                if (acct.email != null && !acct.email.isEmpty())
                                    response.put("cloudflare_account_email", acct.email);
                            }
                        } else {
                            response.put("cloudflare_configured", false);
                        }
                        response.put("current_selector", info.currentSelector);
                        response.put("rotation_state", info.rotationState == null ? "" : info.rotationState);
                        // The two durations are ALWAYS sent, not only in the grace-period branch:
                        // the card already shows them in the "propagated" state, to say when
                        // the automatic activation kicks in. Without them, it would fall back on the 24
                        // and 7 written in the page: numbers that are right today and silently wrong
                        // the day someone changes the constants.
                        response.put("auto_activate_after_hours",
                            org.daemoxcp.mail.security.DkimRotationScheduler.AUTO_ACTIVATE_AFTER_HOURS);
                        response.put("grace_period_days",
                            org.daemoxcp.mail.security.DkimRotationScheduler.GRACE_PERIOD_DAYS);
                        // The scheduler lives inside this web server: if the panel does not
                        // restart on its own after a reboot, steps 3 and 4 stay stuck. The
                        // card must be able to SAY so, not leave it to be discovered.
                        response.put("auto_start",
                            PanelBootStart.autoStart().optBoolean("active", false));
                        putTs(response, "started_at", info.startedAt);
                        if (info.activatedAt != null) {
                            putTs(response, "activated_at", info.activatedAt);
                            response.put("grace_period_days", org.daemoxcp.mail.security.DkimRotationScheduler.GRACE_PERIOD_DAYS);
                            response.put("grace_period_over",
                                org.daemoxcp.mail.security.DkimRotationScheduler.isGracePeriodOver(info.activatedAt));
                        }
                        if (info.pendingSelector != null) {
                            response.put("pending_selector", info.pendingSelector);
                            response.put("pending_dns_name", info.pendingDnsName);
                            response.put("pending_dns_value", info.pendingDnsValue);
                        }
                        if (info.previousSelector != null) {
                            response.put("previous_selector", info.previousSelector);
                            response.put("previous_dns_name", info.previousDnsName);
                            // The card stated "the old key must stay in the DNS for
                            // 7 days" without checking whether it was there. On domain-b.test it
                            // was already missing before the rotation -- the panel had checked it
                            // three times and written it in the log -- and the card stated it anyway.
                            // An instruction to follow about something that does not exist sends
                            // you looking for a fault where there is none, and hides the real one:
                            // that the key was never published.
                            try {
                                DkimManager.DkimVerifyResult pv =
                                    server.dkimManager.verifyDkimDns(info.domain, info.previousSelector);
                                response.put("previous_in_dns", pv != null && pv.valid);
                            } catch (Exception e) {
                                // Not knowing is neither yes nor no: the field is omitted and the
                                // card goes back to saying the cautious thing.
                            }
                        }
                    }

                } else if ("orphans_scan".equals(action)) {
                    // Scans Cloudflare to find ALL the _domainkey records of the domain,
                    // telling current/pending/previous (active) apart from orphan (to be cleaned up).
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.OrphanScanResult r = server.dkimManager.scanDkimRecords(domainId);
                    response.put("success", r.success);
                    if (!r.success) {
                        response.put("error", r.message);
                    } else {
                        response.put("domain", r.domain);
                        if (r.cloudflareAccountLabel != null) response.put("cloudflare_account_label", r.cloudflareAccountLabel);
                        if (r.currentSelector != null)  response.put("current_selector",  r.currentSelector);
                        if (r.pendingSelector != null)  response.put("pending_selector",  r.pendingSelector);
                        if (r.previousSelector != null) response.put("previous_selector", r.previousSelector);
                        JSONArray arr = new JSONArray();
                        for (DkimManager.DkimRecordEntry e : r.records) {
                            JSONObject o = new JSONObject();
                            o.put("record_id", e.recordId);
                            o.put("name", e.name);
                            o.put("selector", e.selector);
                            o.put("content_preview", e.contentPreview);
                            if (e.comment != null) o.put("comment", e.comment);
                            o.put("is_current",  e.isCurrent);
                            o.put("is_pending",  e.isPending);
                            o.put("is_previous", e.isPrevious);
                            o.put("is_orphan",   e.isOrphan);
                            o.put("in_grace_period", e.inGracePeriod);
                            putTs(o, "deactivated_at",       e.deactivatedAt);
                            putTs(o, "grace_period_ends_at", e.gracePeriodEndsAt);
                            arr.put(o);
                        }
                        response.put("records", arr);
                        response.put("grace_period_days", org.daemoxcp.mail.security.DkimRotationScheduler.GRACE_PERIOD_DAYS);
                    }

                } else if ("orphans_delete".equals(action)) {
                    // Deletes a single record (by record_id) via the Cloudflare API.
                    int domainId = req.optInt("domain_id", 0);
                    String recordId = req.optString("record_id", "");
                    if (domainId <= 0 || recordId.isEmpty()) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.dkim.idsRequired"));
                    } else {
                        DkimManager.RotationActionResult r = server.dkimManager.deleteDkimRecordById(domainId, recordId);
                        response.put("success", r.success);
                        response.put("message", r.message);
                    }

                } else if ("last_rotation_reset".equals(action)) {
                    // Overwrites dkim_last_rotation_at with NOW (Java JVM clock).
                    // Use it to clean up "fossil" values stored with the wrong tz.
                    int domainId = req.optInt("domain_id", 0);
                    if (domainId <= 0) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domain.idRequired"));
                    } else {
                        Main.mailDatabase.dkimStore.markDkimRotationActivated(domainId);
                        response.put("success", true);
                        response.put("message", I18n.tr("server.dkim.rotationReset"));
                    }

                } else if ("last_rotation_clear".equals(action)) {
                    // Reset to NULL -- the UI will show "Never done"
                    int domainId = req.optInt("domain_id", 0);
                    if (domainId <= 0) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domain.idRequired"));
                    } else {
                        Main.mailDatabase.dkimStore.clearDkimLastRotation(domainId);
                        response.put("success", true);
                        response.put("message", I18n.tr("server.dkim.lastRotationCleared"));
                    }

                } else if ("schedule_get".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.ScheduleResult s = server.dkimManager.getRotationSchedule(domainId);
                    response.put("success", s.success);
                    if (!s.success) {
                        response.put("error", s.message);
                    } else {
                        response.put("interval_days", s.intervalDays);
                        putTs(response, "last_rotation_at", s.lastRotationAt);
                        putTs(response, "next_rotation_at", s.nextRotationAt);
                        // Server clock in epoch ms (to diagnose drift against the browser)
                        response.put("server_now_ms", System.currentTimeMillis());
                        // If a rotation is ALREADY in progress, the "Next rotation" box
                        // must know it: without this field it kept writing "Due, starts
                        // at the next check" while the new key had already been generated
                        // and published. A promise about the future on something that had
                        // already happened.
                        try {
                            DkimManager.RotationInfo ri = server.dkimManager.getRotationInfo(domainId);
                            if (ri != null && ri.rotationState != null && !ri.rotationState.isBlank()) {
                                response.put("rotation_state", ri.rotationState);
                                if (ri.pendingSelector != null)
                                    response.put("rotation_pending_selector", ri.pendingSelector);
                            }
                        } catch (Exception ignore) {
                            // No state: the box goes back to saying the cautious thing.
                        }
                        response.put("auto_activate_after_hours", org.daemoxcp.mail.security.DkimRotationScheduler.AUTO_ACTIVATE_AFTER_HOURS);
                        response.put("grace_period_days", org.daemoxcp.mail.security.DkimRotationScheduler.GRACE_PERIOD_DAYS);
                        // If the domain has a Cloudflare account, THIS response says so.
                        //
                        // The card read it from a global variable that was set by
                        // ANOTHER loader, the rotation-state one. If that one arrived
                        // first, the global was still false and the warning "without CF
                        // the schedule stays inactive" appeared -- right under the box that
                        // said "linked account: <name>". A value read out of thin air depends
                        // on the order of two requests, and sooner or later that order changes.
                        response.put("auto_start",
                            PanelBootStart.autoStart().optBoolean("active", false));
                        try {
                            response.put("cloudflare_configured",
                                server.dkimManager.getRotationInfo(domainId) != null
                                && Main.mailDatabase.domainStore.getDomain(domainId) != null
                                && Main.mailDatabase.domainStore.getDomain(domainId).cloudflareAccountId > 0);
                        } catch (Exception ignore) { }
                        // Recommended presets (for the UI)
                        JSONArray presets = new JSONArray();
                        presets.put(new JSONObject().put("days", 0).put("label", I18n.tr("server.dkim.preset.off")));
                        presets.put(new JSONObject().put("days", DkimManager.PRESET_AGGRESSIVE).put("label", I18n.tr("server.dkim.preset.monthly")));
                        presets.put(new JSONObject().put("days", DkimManager.PRESET_RECOMMENDED).put("label", I18n.tr("server.dkim.preset.quarterly")));
                        presets.put(new JSONObject().put("days", DkimManager.PRESET_BALANCED).put("label", I18n.tr("server.dkim.preset.halfYearly")));
                        presets.put(new JSONObject().put("days", DkimManager.PRESET_MINIMAL).put("label", I18n.tr("server.dkim.preset.yearly")));
                        response.put("presets", presets);
                    }

                } else if ("schedule_set".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    int days = req.optInt("interval_days", 0);
                    DkimManager.ScheduleResult s = server.dkimManager.setRotationSchedule(domainId, days);
                    response.put("success", s.success);
                    response.put("message", s.success
                        ? (days == 0 ? I18n.tr("server.dkim.scheduleOff")
                                     : I18n.tr("server.dkim.scheduleEvery", Map.of("days", days)))
                        : s.message);
                    response.put("interval_days", s.intervalDays);
                    putTs(response, "last_rotation_at", s.lastRotationAt);
                    putTs(response, "next_rotation_at", s.nextRotationAt);

                } else if ("rotate_history".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    int limit = req.optInt("limit", 50);
                    if (domainId <= 0) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domain.idRequired"));
                    } else {
                        java.util.List<MailDatabase.DkimRotationEvent> events =
                            Main.mailDatabase.dkimStore.getDkimRotationHistory(domainId, limit);
                        JSONArray arr = new JSONArray();
                        for (MailDatabase.DkimRotationEvent ev : events) {
                            JSONObject o = new JSONObject();
                            o.put("id", ev.id);
                            o.put("event_type", ev.eventType);
                            if (ev.selector != null) o.put("selector", ev.selector);
                            if (ev.mode != null) o.put("mode", ev.mode);
                            if (ev.triggeredBy != null) o.put("triggered_by", ev.triggeredBy);
                            if (ev.cloudflareAccountLabel != null) o.put("cloudflare_account_label", ev.cloudflareAccountLabel);
                            o.put("success", ev.success);
                            if (ev.message != null) o.put("message", ev.message);
                            putTs(o, "occurred_at", ev.occurredAt);
                            arr.put(o);
                        }
                        response.put("success", true);
                        response.put("events", arr);
                    }

                } else if ("domains_summary".equals(action)) {
                    // Queries the DNS once per domain: it is as slow as a single check
                    // multiplied by the number of domains, and that is the price of a
                    // true answer instead of a database read.
                    response = server.dkimManager.allDomainsSummary();

                } else if ("verify_active_dns".equals(action)) {
                    int domainId = req.optInt("domain_id", 0);
                    DkimManager.ActiveKeyVerifyResult vr = server.dkimManager.verifyActiveKeyInDns(domainId);
                    response.put("success", vr.success);
                    response.put("match", vr.match);
                    if (vr.domain != null) response.put("domain", vr.domain);
                    if (vr.selector != null) response.put("selector", vr.selector);
                    if (vr.dnsRecordName != null) response.put("dns_record_name", vr.dnsRecordName);
                    if (vr.message != null) response.put("message", vr.message);
                    if (vr.expectedPublicKey != null) response.put("expected_public_key", vr.expectedPublicKey);
                    if (vr.actualPublicKey != null) response.put("actual_public_key", vr.actualPublicKey);
                    if (vr.rawDigOutput != null && !vr.rawDigOutput.isEmpty()) response.put("raw_output", vr.rawDigOutput);

                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.badAction"));
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiDkim", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== DNS API ==============

    void handleApiDns(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.dnsGenerator == null) {
            server.sendJsonError(exchange, 503, I18n.tr("server.partNotReady", Map.of("part", "DNS")));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                String query = exchange.getRequestURI().getQuery();
                String domain = server.extractParamFromQuery(query, "domain");

                if (domain == null || domain.isEmpty()) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.domain.required"));
                } else {
                    // Get server IP and hostname
                    String serverIp = server.dnsGenerator.detectServerIp();
                    String mailHostname = Main.mailDatabase.getSetting("mail_hostname", "mail." + domain);

                    // Only for display, for whoever writes the records by hand: a placeholder you can
                    // see, not an empty "ip4:". None of this goes to Cloudflare (AutoDns computes the
                    // SPF on its own and does not write it without an IP).
                    DnsRecordsGenerator.DnsRecordSet records = server.dnsGenerator.generateAllRecords(domain, mailHostname,
                            serverIp.isEmpty() ? "YOUR_SERVER_IP" : serverIp);

                    response.put("success", true);
                    response.put("domain", records.domain);
                    response.put("server_ip", records.serverIp);
                    response.put("mail_hostname", records.mailServerHostname);

                    JSONArray recordsArray = new JSONArray();
                    for (DnsRecordsGenerator.DnsRecord record : records.records) {
                        JSONObject recordJson = new JSONObject();
                        recordJson.put("type", record.type);
                        recordJson.put("name", record.name);
                        recordJson.put("value", record.value);
                        recordJson.put("ttl", record.ttl);
                        recordJson.put("description", record.description);
                        recordJson.put("required", record.required);
                        if (record.checkType != null) recordJson.put("checkType", record.checkType);
                        if (record.fullValue != null) recordJson.put("fullValue", record.fullValue);
                        if (record.dnsZone != null) {
                            recordJson.put("dnsZone", record.dnsZone);
                        }
                        if (record.explanation != null) {
                            recordJson.put("explanation", record.explanation);
                        }
                        recordsArray.put(recordJson);
                    }
                    response.put("records", recordsArray);
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject req = new JSONObject(body);
                String action = req.optString("action", "verify");

                if ("verify".equals(action)) {
                    String domain = req.optString("domain", "");

                    DnsRecordsGenerator.DnsVerificationResult result = server.dnsGenerator.verifyAllRecords(domain);

                    response.put("success", true);
                    response.put("domain", result.domain);
                    response.put("all_passed", result.allPassed);
                    response.put("score", result.score);

                    JSONArray checksArray = new JSONArray();
                    for (DnsRecordsGenerator.DnsCheck check : result.checks) {
                        JSONObject checkJson = new JSONObject();
                        checkJson.put("type", check.recordType);
                        checkJson.put("name", check.recordName);
                        checkJson.put("passed", check.passed);
                        checkJson.put("informational", check.informational);
                        checkJson.put("message", check.message);
                        if (check.currentValue != null) {
                            checkJson.put("current_value", check.currentValue);
                        }
                        if (check.expectedValue != null) {
                            checkJson.put("expected_value", check.expectedValue);
                        }
                        checksArray.put(checkJson);
                    }
                    response.put("checks", checksArray);

                } else if ("set_hostname".equals(action)) {
                    String hostname = req.optString("hostname", "");
                    if (!hostname.isEmpty()) {
                        Main.mailDatabase.setSetting("mail_hostname", hostname);
                        // Keep SQLite in sync
                        if (Main.dbManager != null) {
                            Main.dbManager.setMailHostname(hostname);
                        }
                        response.put("success", true);
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.hostnameRequired"));
                    }

                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.badAction"));
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiDns", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== Cloudflare API integration ==============

    /**
     * Endpoint /api/cloudflare -- multi-account.
     *
     * GET                                 -> account list + domain assignment
     * POST { action: "test", token }      -> verify token (no save)
     * POST { action: "add", label, email, token } -> add account (verify and save)
     * POST { action: "update", account_id, label, email, token? } -> update account
     * POST { action: "delete", account_id } -> delete account (unlinks the domains)
     * POST { action: "assign", domain_id, account_id } -> link a domain to an account (account_id=0 = manual)
     */
    void handleApiCloudflare(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        if (server.cloudflareManager == null) {
            server.sendJsonError(exchange, 503, I18n.tr("server.partNotReady", Map.of("part", "Cloudflare")));
            return;
        }
        String method = exchange.getRequestMethod();
        org.json.JSONObject response = new org.json.JSONObject();

        try {
            if ("GET".equals(method)) {
                org.json.JSONArray accounts = new org.json.JSONArray();
                for (MailDatabase.CloudflareAccount a : server.cloudflareManager.listAccounts()) {
                    org.json.JSONObject obj = new org.json.JSONObject();
                    obj.put("id", a.id);
                    obj.put("label", a.label == null ? "" : a.label);
                    obj.put("email", a.email == null ? "" : a.email);
                    obj.put("token_masked", org.daemoxcp.mail.security.CloudflareManager.maskToken(a.apiToken));
                    if (a.verifiedAt != null) obj.put("verified_at", a.verifiedAt.toString());
                    if (a.createdAt != null)  obj.put("created_at", a.createdAt.toString());
                    accounts.put(obj);
                }
                response.put("success", true);
                response.put("accounts", accounts);

                // List of domains with the current assignment
                org.json.JSONArray domains = new org.json.JSONArray();
                for (MailDatabase.Domain d : Main.mailDatabase.domainStore.getDomains()) {
                    org.json.JSONObject obj = new org.json.JSONObject();
                    obj.put("id", d.id);
                    obj.put("domain", d.domain);
                    obj.put("cloudflare_account_id", d.cloudflareAccountId);
                    domains.put(obj);
                }
                response.put("domains", domains);

                // Mail server (Mail Hostname): the SSL certificate is issued for this
                // hostname, whose base domain may NOT be among the mail domains.
                org.json.JSONObject mailServer = new org.json.JSONObject();
                String mailHostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : null;
                mailServer.put("hostname", mailHostname == null ? "" : mailHostname);
                // Return the id only if the account really exists: that way badge/select stay
                // consistent with the renewal logic (which ignores orphan ids).
                int msAccId = server.acmeManager != null ? server.acmeManager.getMailCertCloudflareAccountId() : 0;
                if (msAccId > 0 && Main.mailDatabase.cloudflareStore.getCloudflareAccount(msAccId) == null) {
                    msAccId = 0;
                }
                mailServer.put("cloudflare_account_id", msAccId);
                response.put("mail_server", mailServer);

                server.sendJsonResponse(exchange, response);
                return;
            }

            if (!"POST".equals(method)) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            org.json.JSONObject req = new org.json.JSONObject(body);
            String action = req.optString("action", "");

            if ("test".equals(action)) {
                String token = req.optString("token", "").trim();
                if (token.isEmpty()) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.cf.tokenMissing"));
                } else {
                    org.daemoxcp.mail.security.CloudflareManager.TokenCheck tc = server.cloudflareManager.verifyToken(token);
                    response.put("success", tc.valid);
                    response.put("message", tc.message);
                    if (tc.status != null) response.put("status", tc.status);
                }

            } else if ("add".equals(action)) {
                String label = req.optString("label", "").trim();
                String email = req.optString("email", "").trim();
                String token = req.optString("token", "").trim();
                org.daemoxcp.mail.security.CloudflareManager.AddAccountResult r =
                    server.cloudflareManager.addAccount(label, email, token);
                response.put("success", r.success);
                response.put("message", r.message);
                if (r.success) response.put("account_id", r.accountId);

            } else if ("update".equals(action)) {
                int id = req.optInt("account_id", 0);
                String label = req.optString("label", null);
                String email = req.optString("email", null);
                String token = req.has("token") ? req.optString("token", "").trim() : null;
                org.daemoxcp.mail.security.CloudflareManager.AddAccountResult r =
                    server.cloudflareManager.updateAccount(id, label, email, token);
                response.put("success", r.success);
                response.put("message", r.message);

            } else if ("delete".equals(action)) {
                int id = req.optInt("account_id", 0);
                if (id <= 0) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.cf.accountIdRequired"));
                } else {
                    boolean ok = server.cloudflareManager.deleteAccount(id);
                    response.put("success", ok);
                    response.put("message", ok ? I18n.tr("server.cf.accountRemoved") : I18n.tr("server.cf.accountNotFound"));
                }

            } else if ("assign".equals(action)) {
                int domainId = req.optInt("domain_id", 0);
                int accountId = req.optInt("account_id", 0); // 0 = manual
                if (domainId <= 0) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.domain.idRequired"));
                } else {
                    boolean ok = server.cloudflareManager.assignDomain(domainId, accountId);
                    response.put("success", ok);
                    response.put("message", ok
                        ? (accountId > 0 ? I18n.tr("server.cf.domainAssigned") : I18n.tr("server.cf.domainManual"))
                        : I18n.tr("server.operationFailed"));
                }

            } else if ("test_mailserver".equals(action)) {
                // Checks that the chosen account: (1) has a valid token and (2) manages
                // the DNS zone of the Mail Hostname (so the dns_cf renewal will really work).
                int accountId = req.optInt("account_id", 0);
                String mh = Main.dbManager != null ? Main.dbManager.getMailHostname() : null;
                if (mh == null || mh.isBlank()) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.cf.noMailHostname"));
                } else if (accountId <= 0) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.cf.chooseAccount"));
                } else {
                    MailDatabase.CloudflareAccount acct = Main.mailDatabase.cloudflareStore.getCloudflareAccount(accountId);
                    if (acct == null || acct.apiToken == null || acct.apiToken.isBlank()) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.cf.accountOrTokenMissing"));
                    } else {
                        org.daemoxcp.mail.security.CloudflareManager.TokenCheck tc =
                            server.cloudflareManager.verifyToken(acct.apiToken);
                        if (!tc.valid) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.cf.tokenInvalid", Map.of("reason", String.valueOf(tc.message))));
                        } else {
                            org.daemoxcp.mail.security.CloudflareManager.ZoneLookup zl =
                                server.cloudflareManager.findZone(acct.apiToken, mh);
                            if (zl.found) {
                                response.put("success", true);
                                response.put("zone", zl.zoneName);
                                response.put("message", I18n.tr("server.cf.zoneOkRenewal", Map.of("zone", String.valueOf(zl.zoneName), "name", mh)));
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.cf.zoneMissing", Map.of("name", mh, "error", String.valueOf(zl.error))));
                            }
                        }
                    }
                }

            } else if ("test_domain".equals(action)) {
                // Checks that the account assigned to a mailbox domain has a valid
                // token and manages the DNS zone of that domain.
                int domainId = req.optInt("domain_id", 0);
                if (domainId <= 0) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.domain.idRequired"));
                } else {
                    MailDatabase.Domain dom = Main.mailDatabase.domainStore.getDomain(domainId);
                    MailDatabase.CloudflareAccount acct = server.cloudflareManager.getAccountForDomain(domainId);
                    if (dom == null) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domainNotFound"));
                    } else if (acct == null || acct.apiToken == null || acct.apiToken.isBlank()) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.cf.noAccountForDomain"));
                    } else {
                        org.daemoxcp.mail.security.CloudflareManager.TokenCheck tc =
                            server.cloudflareManager.verifyToken(acct.apiToken);
                        if (!tc.valid) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.cf.tokenInvalid", Map.of("reason", String.valueOf(tc.message))));
                        } else {
                            org.daemoxcp.mail.security.CloudflareManager.ZoneLookup zl =
                                server.cloudflareManager.findZone(acct.apiToken, dom.domain);
                            if (zl.found) {
                                response.put("success", true);
                                response.put("zone", zl.zoneName);
                                response.put("message", I18n.tr("server.cf.zoneOk", Map.of("zone", String.valueOf(zl.zoneName), "name", dom.domain)));
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.cf.zoneMissing", Map.of("name", dom.domain, "error", String.valueOf(zl.error))));
                            }
                        }
                    }
                }

            } else if ("assign_mailserver".equals(action)) {
                // Cloudflare account for the mail server's certificate (Mail Hostname)
                int accountId = req.optInt("account_id", 0); // 0 = manual
                if (server.acmeManager == null) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.acme.notReady"));
                } else if (accountId > 0 && Main.mailDatabase.cloudflareStore.getCloudflareAccount(accountId) == null) {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.cf.accountNotFound"));
                } else {
                    server.acmeManager.setMailCertCloudflareAccountId(accountId);
                    response.put("success", true);
                    response.put("message", accountId > 0
                        ? I18n.tr("server.cf.mailCertLinked")
                        : I18n.tr("server.cf.mailCertManual"));
                }

            } else {
                response.put("success", false);
                response.put("error", I18n.tr("server.badAction"));
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiCloudflare", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== ADMIN MANAGEMENT API ==============

    /**
     * The periodic report belongs to the SETTINGS, not to the updates: recipient,
     * sender and frequency are choices, not diagnosis. It had ended up in the Updates
     * page only because the call plumbing already existed there -- convenient for
     * whoever writes the code, not for whoever uses it -- and on top of that the email
     * footer already said to look for it here.
     */
    /**
     * Automatic creation on Cloudflare of the records that until now were added by hand.
     * The automation already existed, but only inside the DKIM rotation: same tools, not
     * connected to anything else.
     */
    void handleApiAutoDns(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        if (!"POST".equals(exchange.getRequestMethod())) { server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed")); return; }
        String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
        String ip = server.getClientIp(exchange);
        JSONObject req;
        try { req = new JSONObject(body); }
        catch (Exception e) { server.sendJsonError(exchange, 400, I18n.tr("server.badJson")); return; }

        org.daemoxcp.mail.security.AutoDns auto =
                new org.daemoxcp.mail.security.AutoDns(Main.mailDatabase,
                        new org.daemoxcp.mail.security.CloudflareManager(Main.mailDatabase));
        int domainId = req.optInt("domain_id", 0);
        JSONObject response;
        switch (req.optString("action", "")) {
            case "status" -> response = auto.state(domainId);
            case "create" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                String which = req.optString("which", "");
                // The default is "none", not "quarantine": RFC 9989 section 5.1.5. A default
                // value that blocks mail is a trap for whoever presses without choosing.
                response = auto.create(domainId, which, req.optString("policy", "none"));
                server.logAudit("AUTODNS_CREATE", ip, which + " on domain " + domainId
                        + (response.optBoolean("success") ? " - created" : " - NOT created: "
                           + response.optString("error", "?")));
            }
            case "change_policy" -> {
                response = auto.changePolicy(domainId, req.optString("policy", ""),
                        "CHANGE".equals(req.optString("confirm", "")));
                if ("CHANGE".equals(req.optString("confirm", "")))
                    server.logAudit("AUTODNS_POLICY", ip, "domain " + domainId + " -> p="
                            + req.optString("policy", "") + (response.optBoolean("success")
                            ? " - done" : " - NOT done: " + response.optString("error", "?")));
            }
            case "mtasts_status" -> response = org.daemoxcp.mail.system.MtaSts.state();
            case "mtasts_mode" -> response = org.daemoxcp.mail.system.MtaSts.setMode(req.optString("mode", ""));
            case "mtasts_txt" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                response = auto.createTxtMtaSts(domainId);
                // The extra MTA-STS records that the write removes are deletions in the DNS:
                // they stay written here too, not only in the response.
                JSONArray removed = response.optJSONArray("removed");
                server.logAudit("MTASTS_TXT", ip, "domain " + domainId
                        + (response.optBoolean("success") ? " - published" : " - NOT published: "
                           + response.optString("error", "?"))
                        + (removed == null || removed.length() == 0 ? ""
                           : " - removed " + removed.length() + " extra MTA-STS records: " + removed.join("  ||  ")));
            }
            case "create_optional" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                String q = req.optString("which", "");
                response = auto.createOptional(domainId, q);
                server.logAudit("AUTODNS_OPTIONAL", ip, q + " on domain " + domainId
                        + (response.optBoolean("success") ? " - created" : " - NOT created: "
                           + response.optString("error", "?")));
            }
            // The DNS page must be able to follow the job it has just started: without this
            // case it would be left with an identifier and no way to know how it ended.
            case "job_status" -> response = UpdateManager.jobStatus(req.optString("jobId", ""));
            case "configure_all" -> {
                if (!"CONFIGURE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                // Before touching anything: a Cloudflare account that sees the zone, assigned to the domain
                // if it is the only one that sees it (finding 250).
                org.daemoxcp.mail.system.DomainSetup.CloudflareChoice cfc = org.daemoxcp.mail.system.DomainSetup.cloudflareFor(domainId);
                if (!cfc.ready()) {
                    response = new JSONObject().put("success", false).put("error", cfc.error());
                    server.logAudit("DOMAIN_CONFIGURE", ip, "domain " + domainId + " - NOT started: no Cloudflare account that sees its zone");
                    break;
                }
                if (cfc.assigned() != null)
                    server.logAudit("CLOUDFLARE_ASSIGN", ip, "domain " + domainId + " to Cloudflare account " + cfc.assigned().id
                            + " (the only one whose token sees the zone)");
                response = ConfigJobs.startDomainSetup(domainId);
                server.logAudit("DOMAIN_CONFIGURE", ip, "domain " + domainId
                        + " - started as job " + response.optString("jobId", ""));
            }
            case "mailboxes" -> response = auto.availableMailboxes();
            case "mailbox_create" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                response = auto.createReportMailbox(domainId);
                server.logAudit("AUTODNS_MAILBOX", ip, "mailbox dmarc@ domain " + domainId
                        + (response.optBoolean("success") ? " - created" : " - NOT created: "
                           + response.optString("error", "?")));
            }
            case "alias_create" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                String target = req.optString("destination", "");
                response = auto.createReportAlias(domainId, target);
                server.logAudit("AUTODNS_ALIAS", ip, "alias dmarc@ domain " + domainId + " to " + target
                        + (response.optBoolean("success") ? " - created" : " - NOT created: "
                           + response.optString("error", "?")));
            }
            default -> response = new JSONObject().put("success", false).put("error", I18n.tr("server.unknownAction"));
        }
        server.sendJsonResponse(exchange, response);
    }
}
