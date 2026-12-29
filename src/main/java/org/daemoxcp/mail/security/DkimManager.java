package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.FileText;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * DKIM Key Manager for DaemoxCP Mail
 *
 * Generates RSA 2048-bit key pairs for DKIM signing.
 * Stores keys in database and writes to filesystem for Rspamd.
 *
 * DKIM (DomainKeys Identified Mail) allows the receiver to check
 * that an email was indeed sent and authorized by the owner of that domain.
 */
public class DkimManager {

    // DKIM key storage paths
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(DkimManager.class.getName());
    private static final String DKIM_KEY_DIR = "/usr/local/etc/mail/dkim";
    private static final String RSPAMD_DKIM_CONFIG = "/usr/local/etc/rspamd/local.d/dkim_signing.conf";

    // RSA key size (2048 is the minimum recommended, 4096 for higher security)
    static final int RSA_KEY_SIZE = 2048;

    /**
     * Recommended rotation presets (in days).
     * Reference: NIST SP 800-177 and M3AAWG Email Authentication best practices:
     *  - aggressive: every month (high security)
     *  - recommended: every 3 months (industry best practice)
     *  - balanced: every 6 months
     *  - minimal: every 12 months (less often than this is not recommended)
     */
    public static final int PRESET_AGGRESSIVE   = 30;
    public static final int PRESET_RECOMMENDED  = 90;
    public static final int PRESET_BALANCED     = 180;
    public static final int PRESET_MINIMAL      = 365;
    // The groups split out of this class (CLASS-SPLIT.md, stage 4e), each made with it
    public final DkimRotation rotation = new DkimRotation(this);
    public final DkimRecordCleanup recordCleanup = new DkimRecordCleanup(this);
    public final DkimDnsCheck dnsCheck = new DkimDnsCheck(this);


    final MailDatabase database;
    CloudflareManager cloudflare;

    public DkimManager(MailDatabase database) {
        this.database = database;
    }

    /** Optional: attaches a CloudflareManager for automatic rotation. */
    public void setCloudflareManager(CloudflareManager cf) {
        this.cloudflare = cf;
    }

    /**
     * Trigger context: tracks "who" started the current operation
     * ("user" = UI click / API call, "scheduler" = automatic timer).
     * The caller sets it with the try-finally pattern (API handler or scheduler).
     */
    public static final ThreadLocal<String> CURRENT_TRIGGER = new ThreadLocal<>();

    /** Returns the current trigger, default "user" if not set. */
    private static String currentTrigger() {
        String t = CURRENT_TRIGGER.get();
        return (t == null || t.isEmpty()) ? "user" : t;
    }

    /**
     * Events that are part of the "rotation chain" and must inherit the mode
     * from the domain's {@code dkim_rotation_mode} (if not specified explicitly).
     */
    private static final java.util.Set<String> ROTATION_CHAIN_EVENTS = java.util.Set.of(
        "dns_published", "dns_propagated", "key_activated",
        "rotation_completed", "rotation_cancelled"
    );

    /**
     * Helper: records an event in the rotation history.
     * If `mode` is null and the event is part of the rotation chain, it inherits
     * the mode from the domain's `dkim_rotation_mode` field.
     * Silently catches any errors (logging must not block the workflow).
     */
    void logEvent(MailDatabase.Domain d, String eventType, String selector,
                          String mode, boolean success, String message) {
        logEventWithPrevious(d, eventType, selector, null, mode, success, message);
    }

    /**
     * Variant of logEvent that also records the previous_selector. To be used for
     * key_activated, so we know when a selector was deactivated.
     */
    void logEventWithPrevious(MailDatabase.Domain d, String eventType, String selector,
                                      String previousSelector, String mode, boolean success, String message) {
        try {
            String effectiveMode = mode;
            if (effectiveMode == null && d != null && d.dkimRotationMode != null
                && ROTATION_CHAIN_EVENTS.contains(eventType)) {
                effectiveMode = d.dkimRotationMode;
            }
            Integer cfId = null;
            String cfLabel = null;
            if (cloudflare != null && d != null) {
                try {
                    MailDatabase.CloudflareAccount acct = cloudflare.getAccountForDomain(d.id);
                    if (acct != null) {
                        cfId = acct.id;
                        cfLabel = acct.label;
                    }
                } catch (Exception ignore) {}
            }
            database.dkimStore.logDkimRotationEvent(
                d == null ? 0 : d.id,
                d == null ? "" : d.domain,
                eventType, selector, previousSelector, effectiveMode, currentTrigger(),
                cfId, cfLabel, success, message);
        } catch (Exception e) {
            LOGGER.warning("[DKIM-Rotation] logEvent failed: " + e.getMessage());
        }
    }

    /**
     * Generate DKIM keys for a domain
     *
     * @param domainId Database ID of the domain
     * @param domain Domain name (e.g., example.com)
     * @param selector DKIM selector (default: "mail")
     * @return DkimResult with success status and public key for DNS
     */
    public DkimResult generateDkimKeys(int domainId, String domain, String selector) {
        try {
            NewKey k = newKey(selector);
            install(domainId, domain, k);
            return new DkimResult(true, selector, k.publicKeyDns(), k.dnsRecord(), null);

        } catch (Exception e) {
            return new DkimResult(false, selector, null, null, org.daemoxcp.mail.util.ErrorText.forPage("DkimManager", e));
        }
    }

    /** A freshly made key pair, in memory only: nobody uses it until it is installed. */
    public record NewKey(String selector, String privateKeyPem, String publicKeyDns, String dnsRecord) {}

    /** A new RSA pair, without touching the database, files or rspamd. */
    public NewKey newKey(String selector) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(RSA_KEY_SIZE, new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();
        String publicKeyDns = formatPublicKeyDns(keyPair.getPublic());
        return new NewKey(selector, formatPrivateKeyPem(keyPair.getPrivate()), publicKeyDns, buildDkimDnsRecord(publicKeyDns));
    }

    /** The outcome of the DKIM step of "Configure everything": succeeded or not, and the sentence to show. */
    public record RecordStep(boolean ok, String message) {}

    public interface NewKeySource { NewKey make(String selector) throws Exception; }

    public interface KeyInstaller { void install(NewKey k) throws Exception; }

    /**
     * The domain's DKIM key and its record, in this order: signing happens only with a key whose record is really
     * in the zone. Before, the key was saved and rspamd signed right away, then publishing was attempted: if there was
     * already a record on that name, or Cloudflare refused, mail went out signed with a key nobody could verify. And
     * the next round said "present" only because the key was in the database.
     *
     * With a key already in the database: if its record is there, all good; if on that name there is a record with
     * another key, this is reported and that record is left alone; if there is nothing, the record of the existing
     * key is published. Without a key: if the name is taken nothing is done; otherwise a new key in memory, record,
     * read back, and only then the installer (database, file, signing). A zone that cannot be read throws
     * ZoneReadException and nothing is written.
     */
    public static RecordStep ensurePublished(CloudflareManager cf, String token, String zoneId, String domain,
                                             String selector, String publicKey,
                                             NewKeySource newKey, KeyInstaller installer) throws Exception {
        boolean hasKey = selector != null && !selector.isBlank() && publicKey != null && !publicKey.isBlank();
        String sel = hasKey ? selector : "mail";
        String name = sel + "._domainkey." + domain;
        java.util.List<String> here = dkimContents(cf, token, zoneId, name);

        if (hasKey) {
            String expected = "p=" + publicKey.replaceAll("\\s", "");
            for (String c : here)
                if (c.replaceAll("\\s", "").contains(expected))
                    return new RecordStep(true, I18n.tr("server.cfgdom.dkimPresent", java.util.Map.of("s", sel)));
            if (!here.isEmpty())
                return new RecordStep(false, I18n.tr("server.cfgdom.dkimOtherKey", java.util.Map.of("name", name, "d", domain)));
            // The key exists and already signs, but its record is missing: publish the one for the existing key.
            return publishThenInstall(cf, token, zoneId, name, "v=DKIM1; k=rsa; p=" + publicKey, null, null);
        }

        if (!here.isEmpty())
            return new RecordStep(false, I18n.tr("server.cfgdom.dkimExists", java.util.Map.of("name", name)));
        NewKey k = newKey.make(sel);
        return publishThenInstall(cf, token, zoneId, name, k.dnsRecord(), k, installer);
    }

    /** The contents of the TXT records that sit exactly on that name. */
    static java.util.List<String> dkimContents(CloudflareManager cf, String token, String zoneId, String name) {
        java.util.List<String> out = new java.util.ArrayList<>();
        for (CloudflareManager.TxtRecordInfo t : cf.listTxtRecordsContaining(token, zoneId, name))
            if (t.name != null && t.name.equalsIgnoreCase(name)) out.add(DnsRules.cloudflareContent(t.content));
        return out;
    }

    /** Creates the record, reads it back, and only if it is there installs the new key (if there is one). */
    private static RecordStep publishThenInstall(CloudflareManager cf, String token, String zoneId, String name,
                                                 String value, NewKey k, KeyInstaller installer) throws Exception {
        CloudflareManager.RecordOp op = cf.createTxtRecord(token, zoneId, name, value, 3600);
        if (op == null || !op.success)
            return new RecordStep(false, I18n.tr("server.cfgdom.dkimRejected", java.util.Map.of("err",
                    String.valueOf(op == null ? I18n.tr("server.cfgdom.noAnswer") : op.error))));
        String key = value.substring(value.indexOf("p=")).replaceAll("\\s", "");
        boolean seen = false;
        for (String c : dkimContents(cf, token, zoneId, name))
            if (c.replaceAll("\\s", "").contains(key)) seen = true;
        if (!seen)
            return new RecordStep(false, I18n.tr("server.cfgdom.dkimNotConfirmed", java.util.Map.of("name", name)));
        if (k != null && installer != null) installer.install(k);
        return new RecordStep(true, I18n.tr("server.cfgdom.dkimPublished", java.util.Map.of("name", name)));
    }

    /**
     * The key becomes the domain's key and rspamd starts signing with it. "Configure everything" installs it only
     * after seeing its record published (DomainSetup): signing earlier would mean sending mail with a signature that
     * nobody can verify, if publishing then fails.
     */
    public void install(int domainId, String domain, NewKey k) throws Exception {
        // The file first: a key in the database without its file made the domain look signed while rspamd, at its next
        // configuration, could not load the key (try_fallback = false: the domain's mail went out unsigned). If the
        // database then refuses, the file goes: no key of this domain uses that name yet.
        readyFor(domain, k.selector());
        writePrivateKeyFile(domain, k.selector(), k.privateKeyPem());
        try {
            database.dkimStore.setDkim(domainId, k.selector(), k.privateKeyPem(), k.publicKeyDns());
        } catch (Exception e) {
            try { Files.deleteIfExists(keyFile(domain, k.selector())); } catch (Exception ignore) { }
            throw e;
        }
        updateRspamdConfig();
    }

    /**
     * Format private key as PEM
     */
    String formatPrivateKeyPem(PrivateKey privateKey) {
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN RSA PRIVATE KEY-----\n");

        String base64 = Base64.getEncoder().encodeToString(privateKey.getEncoded());
        // Split into 64-character lines
        for (int i = 0; i < base64.length(); i += 64) {
            pem.append(base64.substring(i, Math.min(i + 64, base64.length())));
            pem.append("\n");
        }

        pem.append("-----END RSA PRIVATE KEY-----\n");
        return pem.toString();
    }

    /**
     * Format public key for DNS TXT record (base64, no line breaks)
     */
    String formatPublicKeyDns(PublicKey publicKey) {
        // Extract the raw RSA public key (SubjectPublicKeyInfo format)
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    /**
     * Build the complete DKIM DNS TXT record value
     */
    String buildDkimDnsRecord(String publicKeyBase64) {
        return "v=DKIM1; k=rsa; p=" + publicKeyBase64;
    }

    /**
     * The key file of a domain with a selector. Domain and selector come from MySQL, which, with the panel
     * separated, the web part can also write: here, where root turns them into a path, they must have the shape of a
     * domain and of a selector (SafeNames), and the file must stay inside the keys folder. Before, a domain
     * like {@code ../x} made root write or delete a file outside the folder.
     *
     * @throws IllegalArgumentException if either of the two names does not pass
     */
    Path keyFile(String domain, String selector) {
        if (!SafeNames.domain(domain) || !SafeNames.selector(selector))
            throw new IllegalArgumentException("invalid DKIM domain or selector");
        return SafeNames.under(keysDir, domain + "." + selector + ".key");
    }

    /**
     * The keys' folder: the tests put their own folder in place. Until 15/12/2026 it was fixed, and a test that started
     * a rotation on the test database wrote its keys into the VM's real folder and left them there.
     */
    Path keysDir = Paths.get(DKIM_KEY_DIR);

    /**
     * The private key in the keys' folder, for rspamd: rspamd's from the start, 600, put by ServiceFolderFile (install -S).
     * The folder was rspamd's on the installations of the first installer (install_rspamd.sh, retired), and root wrote
     * the key by its name, then ran chown and chmod on that name: a link put there in its place made root write a
     * private key on any file of the system and give that file to rspamd. And between the write and the chmod the key
     * was readable by everyone, with the panel's umask.
     */
    void writePrivateKeyFile(String domain, String selector, String privateKeyPem) throws IOException {
        Files.createDirectories(keysDir);
        ServiceFolderFile.put(keyFile(domain, selector), privateKeyPem, "rspamd", "rspamd", "600", null);
    }

    /**
     * Update Rspamd DKIM signing configuration with all domains.
     *
     * For each domain ONLY the currently active selector (dkim_*) is written.
     * The "pending" key is not used for signing yet: it is only published in DNS.
     * The "previous" key no longer signs (mail in transit is validated by the recipients
     * with the TXT record we leave in DNS during the grace period).
     *
     * True if rspamd took it. Until 15/12/2026 the file was written in place and given 0644 afterwards, and the reload
     * had no time limit and an outcome nobody looked at: a key was "activated" while rspamd went on signing with the
     * old one.
     *
     * A file somebody changed by hand is not written whole: only the keys are brought up to date in it (DkimFile).
     */
    public boolean updateRspamdConfig() throws Exception {
        String config = org.daemoxcp.mail.system.HandEdits.theirs(place(this)) ? inTheirs(keys()) : rspamdConfigText();

        // Written beside it and renamed over it: rspamd never reads half a file, nor one with the root part's 0600
        // (0644: rspamd reads it with its own user). A temporary left by a stop halfway (or a link in its place) goes.
        Files.createDirectories(rspamdConfig.getParent());
        Path at = org.daemoxcp.mail.util.LinkTarget.of(rspamdConfig), tmp = at.resolveSibling("." + at.getFileName() + ".tmp");
        Files.deleteIfExists(tmp);
        Files.write(tmp, FileText.bytes(config));
        Files.setPosixFilePermissions(tmp, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
        Files.move(tmp, at, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        org.daemoxcp.mail.system.HandEdits.settle(List.of(place(this)));

        org.daemoxcp.mail.util.Shell.Result r = rspamdReload.get();
        if (r == null || !r.success()) {
            LOGGER.warning("[DKIM] rspamd reload failed" + (r == null ? "" : r.timedOut() ? " (timed out)" : " (exit " + r.exitCode() + ")")
                + ": the signing configuration is written, rspamd applies it at its next reload");
            return false;
        }
        return true;
    }

    /** Before anything is changed for a key: a file changed by hand in a way the key cannot go in it is said now, not halfway. */
    void readyFor(String domain, String selector) throws Exception {
        if (!org.daemoxcp.mail.system.HandEdits.theirs(place(this))) return;
        Map<String, DkimFile.Key> keys = keys();
        keys.put(domain, new DkimFile.Key(keyFile(domain, selector).toString(), selector));
        inTheirs(keys);
    }

    private String inTheirs(Map<String, DkimFile.Key> keys) throws Exception {
        String now = org.daemoxcp.mail.system.HandEdits.text(rspamdConfig);
        // Taken away by hand: nothing of anybody's is in the way of a key asked for now
        if (now == null) return rspamdConfigText();
        String next = DkimFile.merged(now, keys, keysDir.toString());
        if (next == null) throw new IOException(I18n.tr("server.dkimm.byHand", Map.of("file", rspamdConfig.toString())));
        return next;
    }

    /** The file as the panel writes it: written again at a start only while it is the panel's (HandEdits). */
    static org.daemoxcp.mail.system.HandEdits.Place place() {
        return place(new DkimManager(org.daemoxcp.mail.Main.mailDatabase));
    }

    private static org.daemoxcp.mail.system.HandEdits.Place place(DkimManager m) {
        return org.daemoxcp.mail.system.HandEdits.Place.whole("dkim", m.rspamdConfig, () -> m.database == null || !m.wantsFile() ? null : m.rspamdConfigText(), () -> {
            org.daemoxcp.mail.system.DkimFallback.ensureAtBoot();
            try {
                String now = org.daemoxcp.mail.system.HandEdits.text(m.rspamdConfig);
                if (m.database != null && (now == null ? !m.keys().isEmpty() : now.startsWith(CONFIG_HEADER) && !now.equals(m.rspamdConfigText()))) m.updateRspamdConfig();
            } catch (Exception e) {
                LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(e), "[DKIM] " + m.rspamdConfig + " not written: " + e.getMessage());
            }
        }).since("1.0.9");
    }

    private boolean wantsFile() throws java.sql.SQLException {
        return Files.exists(rspamdConfig) || org.daemoxcp.mail.system.DkimFallback.signs() || !keys().isEmpty();
    }

    /** Where the signing configuration goes: the tests put their own folder in place. */
    Path rspamdConfig = Paths.get(RSPAMD_DKIM_CONFIG);

    /** How rspamd is reloaded, with a time limit: the tests put a fake in place. */
    java.util.function.Supplier<org.daemoxcp.mail.util.Shell.Result> rspamdReload =
        () -> org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(120), "service", "rspamd", "reload");

    /** The line that makes Rspamd sign only the domains with their own key (system.DkimFallback). */
    public static final String NO_FALLBACK = "try_fallback = false;";
    public static final String CONFIG_PATH = RSPAMD_DKIM_CONFIG;
    /** The start of the file as {@link #rspamdConfigText()} writes it. */
    public static final String CONFIG_HEADER = "# DKIM Signing Configuration\n# Auto-generated by ";

    /**
     * The text of dkim_signing.conf: the domains with DKIM, each with its active selector. try_fallback = false: a
     * domain that is not here is not signed, instead of looking for a key in /var/db/rspamd/dkim (which is not there:
     * an error in the Rspamd log for every local or authenticated message of that domain, for example root's
     * reports).
     */
    public String rspamdConfigText() throws java.sql.SQLException {
        StringBuilder config = new StringBuilder();
        config.append("# DKIM Signing Configuration\n");
        config.append("# Auto-generated by DaemoxCP Mail\n");
        config.append("# What you change by hand stays: a new key only changes its own domain's path and selector.\n\n");
        config.append("allow_username_mismatch = true;\n");
        config.append(NO_FALLBACK).append("\n\n");
        config.append("domain {\n");

        for (Map.Entry<String, DkimFile.Key> k : keys().entrySet()) config.append(DkimFile.block(k.getKey(), k.getValue()));
        config.append("}\n");
        return config.toString();
    }

    /** What each domain with DKIM is signed with: its active key. */
    private Map<String, DkimFile.Key> keys() throws java.sql.SQLException {
        Map<String, DkimFile.Key> out = new java.util.LinkedHashMap<>();
        for (MailDatabase.Domain domain : database.domainStore.getDomains()) {
            if (!domain.hasDkim || domain.dkimPrivateKey == null) continue;
            // Domain and selector from MySQL inside the rspamd configuration: only with their proper shape.
            if (!SafeNames.domain(domain.domain) || !SafeNames.selector(domain.dkimSelector)) {
                LOGGER.warning("[DKIM] domain id " + domain.id + " has an invalid name or selector: left out of the signing configuration");
                continue;
            }
            out.put(domain.domain, new DkimFile.Key(keyFile(domain.domain, domain.dkimSelector).toString(), domain.dkimSelector));
        }
        return out;
    }

    public static class ActiveKeyVerifyResult {
        public boolean success;     // check ran without errors
        public boolean match;       // DB key == DNS key
        public String domain;
        public String selector;
        public String dnsRecordName;
        public String expectedPublicKey;
        public String actualPublicKey;
        public String rawDigOutput;
        public String message;
    }

    public static class ScheduleResult {
        public boolean success;
        public String message;
        public int intervalDays;
        public java.sql.Timestamp lastRotationAt;
        public java.sql.Timestamp nextRotationAt;
        public ScheduleResult(boolean success, String message, int intervalDays,
                              java.sql.Timestamp lastRotationAt, java.sql.Timestamp nextRotationAt) {
            this.success = success;
            this.message = message;
            this.intervalDays = intervalDays;
            this.lastRotationAt = lastRotationAt;
            this.nextRotationAt = nextRotationAt;
        }
    }

    public static class OrphanScanResult {
        public boolean success;
        public String message;
        public String domain;
        public String zoneId;
        public String cloudflareAccountLabel;
        public String currentSelector;
        public String pendingSelector;
        public String previousSelector;
        public java.util.List<DkimRecordEntry> records = new java.util.ArrayList<>();
    }

    public static class DkimRecordEntry {
        public String recordId;
        public String name;
        public String selector;
        public String contentPreview;
        public String comment;
        public boolean isCurrent;
        public boolean isPending;
        public boolean isPrevious;
        public boolean isOrphan;
        // For orphans: if the selector was deactivated recently, it is still
        // in the "extended grace period" and must be protected from manual removal.
        public boolean inGracePeriod;
        public java.sql.Timestamp deactivatedAt;
        public java.sql.Timestamp gracePeriodEndsAt;
    }

    /**
     * Get DKIM info for a domain (for display in UI)
     */
    public DkimInfo getDkimInfo(int domainId) throws Exception {
        MailDatabase.Domain domain = database.domainStore.getDomain(domainId);
        if (domain == null) {
            return null;
        }

        DkimInfo info = new DkimInfo();
        info.domain = domain.domain;
        info.selector = domain.dkimSelector != null ? domain.dkimSelector : "mail";
        info.configured = domain.hasDkim;

        if (domain.hasDkim && domain.dkimPublicKey != null) {
            info.publicKey = domain.dkimPublicKey;
            info.dnsRecordName = info.selector + "._domainkey." + domain.domain;
            info.dnsRecordValue = buildDkimDnsRecord(domain.dkimPublicKey);

            // Check if key file exists
            try {
                info.keyFileExists = Files.exists(keyFile(domain.domain, info.selector));
            } catch (IllegalArgumentException invalid) {
                info.keyFileExists = false;
            }
        }

        return info;
    }

    /** How long dig may take for the DNS check: 2 tries of 5 seconds, and a margin. */
    static final java.time.Duration DIG_TIMEOUT = java.time.Duration.ofSeconds(15);

    /** Runs dig; the tests put a fake in its place. */
    java.util.function.Function<String[], org.daemoxcp.mail.util.Shell.Result> dig =
        cmd -> org.daemoxcp.mail.util.Shell.run(DIG_TIMEOUT, cmd);

    /**
     * Whether the server's resolver finds, on selector._domainkey.domain, a TXT record that holds this public key:
     * null if it could not be asked (dig failed or ran out of time) or there is no key to look for. Until 15/12/2026
     * the check (verifyDkimDns) took any record with v=DKIM1, k=rsa and p= for good, also one holding another key, ran
     * dig with no time limit, and its texts were English only.
     */
    public Boolean keyInDns(String domain, String selector, String publicKey) {
        if (domain == null || selector == null || publicKey == null || publicKey.isBlank()) return null;
        String name = selector + "._domainkey." + domain;
        org.daemoxcp.mail.util.Shell.Result r = dig.apply(new String[] {"dig", "+short", "+time=5", "+tries=2", "TXT", name});
        if (r == null || !r.success()) return null;
        String key = publicKey.replaceAll("\\s", "");
        for (String value : DnsRules.recordTxt(r.output()))
            if (key.equals(dkimKey(value))) return true;
        return false;
    }

    /** The public resolvers the rotation asks, in this order: away from the server's own cache. */
    static final String[] PUBLIC_RESOLVERS = { "@1.1.1.1", "@8.8.8.8" };

    /** The TXT values on a name as a public resolver answers them, or null if it could not be asked. */
    java.util.List<String> publicTxt(String resolver, String name) {
        org.daemoxcp.mail.util.Shell.Result r = dig.apply(new String[] {"dig", resolver, "+short", "+time=5", "+tries=2", "TXT", name});
        if (r == null || !r.success()) return null;
        return DnsRules.recordTxt(r.output());
    }

    /** The key (the p= tag, without spaces) of a DKIM record's value, or null if it has none. */
    static String dkimKey(String value) {
        if (value == null) return null;
        for (String tag : value.replaceAll("\\s", "").split(";"))
            if (tag.startsWith("p=")) return tag.substring(2);
        return null;
    }

    // ============== Result Classes ==============

    public static class DkimResult {
        public final boolean success;
        public final String selector;
        public final String publicKey;
        public final String dnsRecord;
        public final String error;

        public DkimResult(boolean success, String selector, String publicKey, String dnsRecord, String error) {
            this.success = success;
            this.selector = selector;
            this.publicKey = publicKey;
            this.dnsRecord = dnsRecord;
            this.error = error;
        }
    }

    public static class DkimInfo {
        public String domain;
        public String selector;
        public boolean configured;
        public String publicKey;
        public String dnsRecordName;
        public String dnsRecordValue;
        public boolean keyFileExists;
    }

    /** Result of startRotation: contains the new selector and the DNS record to publish. */
    public static class RotationStartResult {
        public final boolean success;
        public final String pendingSelector;
        public final String dnsRecordName;
        public final String dnsRecordValue;
        public final String error;

        public RotationStartResult(boolean success, String pendingSelector, String dnsRecordName,
                                    String dnsRecordValue, String error) {
            this.success = success;
            this.pendingSelector = pendingSelector;
            this.dnsRecordName = dnsRecordName;
            this.dnsRecordValue = dnsRecordValue;
            this.error = error;
        }
    }

    /** Outcome of checkPropagation. */
    public static class PropagationCheckResult {
        public final boolean success;     // the check ran without errors
        public final boolean propagated;  // the DNS record matches the pending key
        public final String message;
        public final String rawDigOutput; // useful for debugging in the UI

        public PropagationCheckResult(boolean success, boolean propagated, String message, String rawDigOutput) {
            this.success = success;
            this.propagated = propagated;
            this.message = message;
            this.rawDigOutput = rawDigOutput;
        }
    }

    /** Generic outcome for activatePending / completeRotation / cancelRotation. */
    public static class RotationActionResult {
        public final boolean success;
        public final String message;

        public RotationActionResult(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }

    /** Aggregated rotation info, for the UI. */
    public static class RotationInfo {
        public String domain;
        public boolean hasDkim;
        public String currentSelector;

        public String rotationState;             // null, "pending_dns", "propagated", "active_grace"
        public java.sql.Timestamp startedAt;
        public java.sql.Timestamp activatedAt;

        public String pendingSelector;
        public String pendingDnsName;
        public String pendingDnsValue;
        /** The panel itself put the pending key's record on Cloudflare: false in manual mode, and when publishing failed. */
        public boolean pendingPublished;

        public String previousSelector;
        public String previousDnsName;
        /** Not sent to the page: for the check that its record is still in DNS. */
        public String previousPublicKey;
    }
}
