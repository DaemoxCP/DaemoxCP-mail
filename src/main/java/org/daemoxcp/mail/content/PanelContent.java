package org.daemoxcp.mail.content;

import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

import org.daemoxcp.mail.security.AddressBans;
import org.daemoxcp.mail.security.BanList;

/**
 * The panel's pages, and how each is put together. Their HTML, CSS and JavaScript are files of
 * src/main/resources/pages/ (CLASS-SPLIT.md, stage 3): here stay which parts a page has, in which order, and the
 * values that Java computes for them (fill). generateAllContent writes the pages when the panel starts; the server
 * completes them at every request with the frame and the texts in the language of whoever asks (Layout, I18n).
 */
public class PanelContent {
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(PanelContent.class.getName());


    /**
     * Reads a piece of interface from the jar's resources.
     *
     * The pages' HTML, CSS and JavaScript are all files of the jar (CLASS-SPLIT.md, stage 3), not Java literals: a
     * literal stops at 65535 bytes per constant of the .class format, and javac merges the literals joined by a "+",
     * so a page in Java had to be split again at every addition. A file has no such limit, is read with the right
     * accents, and opens in an editor that knows what it is.
     *
     * The content is fixed at compile time, so no path ever comes
     * from the network: here there is nothing to filter, unlike the /fa and /vendor route.
     */
    private static String resource(String path) {
        try (java.io.InputStream in = PanelContent.class.getResourceAsStream("/" + path)) {
            if (in == null) {
                LOGGER.warning("[Content] resource missing from the jar: " + path);
                return "<!-- missing resource: " + path + " -->";
            }
            return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            LOGGER.warning("[Content] cannot read " + path + ": " + e.getMessage());
            return "<!-- unreadable resource: " + path + " -->";
        }
    }

    /**
     * A file of the jar with each {{part:name}} in it replaced by the value given for that name: the pages' parts
     * that Java computes (the head, the footer, a card, a script), in the order the file has them, each once
     * (CLASS-SPLIT.md, stage 3). The value goes in as it is, never read again for parts, as + joined it before.
     */
    static String fill(String path, String... namesAndValues) {
        String text = resource(path);
        StringBuilder out = new StringBuilder(text.length() + 4096);
        int at = 0, k = 0;
        while (true) {
            int p = text.indexOf("{{part:", at);
            if (p < 0) break;
            int q = text.indexOf("}}", p);
            String name = q < 0 ? "" : text.substring(p + 7, q);
            if (q < 0 || k + 1 >= namesAndValues.length || !name.equals(namesAndValues[k]))
                throw new IllegalStateException(path + ": {{part:" + name + "}} is not the next part given");
            out.append(text, at, p).append(namesAndValues[k + 1]);
            at = q + 2;
            k += 2;
        }
        if (k != namesAndValues.length) throw new IllegalStateException(path + ": " + (namesAndValues.length - k) / 2 + " parts given that it does not have");
        return out.append(text, at, text.length()).toString();
    }

    /**
     * The style of the pages the server shows outside the panel's frame (SSLMailServer): MySQL does not
     * answer, or a path the panel does not have. As a file: it is seen even before logging in. It is here
     * because generateAllContent writes the files.
     */
    public static final String UNAVAILABLE_STYLE = PageAssets.stylesheet(
            "body{background:#0b1527;color:#e8eefb;font-family:\"Helvetica Neue\",Helvetica,Arial,\"Liberation Sans\",sans-serif;"
            + "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:1.5rem}"
            + ".c{max-width:38rem;background:#101d35;border:1px solid #2b3f69;border-top:6px solid #e3212b;border-radius:6px;padding:2rem}"
            + "h1{font-size:1.3rem;margin:0 0 1rem;color:#ffffff}"
            + "p{line-height:1.6;margin:0 0 1rem}a{color:#9dbdff}", true);

    private static String getJarDirectory() throws URISyntaxException {
        String jarPath = PanelContent.class.getProtectionDomain().getCodeSource().getLocation().toURI().getPath();
        return new File(jarPath).getParent();
    }

    public static void generateAllContent() {
        try {
            String jarDir = getJarDirectory();
            String adminDir = jarDir + "/admin";
            Path adminPath = Paths.get(adminDir);

            Files.createDirectories(adminPath);
            readableByPanel(adminPath, true);

            page(adminDir, "index.html", getIndexHtml(), true);
            page(adminDir, "setup.html", getSetupHtml(), true);
            page(adminDir, "home.html", getHomeHtml(), false);
            page(adminDir, "domains.html", getDomainsHtml(), false);
            page(adminDir, "mailboxes.html", getMailboxesHtml(), false);
            page(adminDir, "aliases.html", getAliasesHtml(), false);
            page(adminDir, "dns.html", getDnsHtml(), false);
            page(adminDir, "ssl.html", getSslHtml(), false);
            page(adminDir, "logs.html", getLogsHtml(), false);
            page(adminDir, "queue.html", getQueueHtml(), false);
            page(adminDir, "security.html", getSecurityHtml(), false);
            page(adminDir, "firewall.html", getFirewallHtml(), false);
            page(adminDir, "cloudflare.html", getCloudflareHtml(), false);
            page(adminDir, "paths.html", getPathsHtml(), false);
            // The Install page no longer exists (finding 230): it was written but no route served it (/install ends
            // up on /home), and its buttons called /api/install, which does not exist (installation is done from the
            // terminal menu). The file left by earlier versions is removed, because in the pages folder only what the
            // panel serves remains.
            Files.deleteIfExists(adminPath.resolve("install.html"));
            page(adminDir, "settings.html", getSettingsHtml(), false);
            page(adminDir, "account.html", getAccountHtml(), false);
            page(adminDir, "statistics.html", getStatisticsHtml(), false);
            page(adminDir, "admins.html", getAdminsHtml(), false);
            page(adminDir, "ratelimits.html", getRateLimitsHtml(), false);
            page(adminDir, "updates.html", getUpdatesHtml(), false);
            page(adminDir, "diagnostics.html", getDiagnosticsHtml(), false);
            page(adminDir, "forbidden.html", getForbiddenHtml(), false);
            // The scripts and styles that the pages above have put into files (PageAssets), those
            // of the frame (Layout) and of the "unavailable" page, and away with those of an earlier version.
            Layout.registerAssets();
            PageAssets.writeAll(adminPath);

        } catch (IOException | URISyntaxException e) {
            // Silent fail
        }
    }

    /**
     * A page on disk, with its scripts and styles in files (PageAssets): no inline code,
     * for the Content-Security-Policy without 'unsafe-inline' (finding 178).
     * @param open true for the pages seen before logging in
     */
    private static void page(String adminDir, String name, String html, boolean open) throws IOException {
        writeFile(adminDir + "/" + name, PageAssets.externalize(html, open));
    }

    private static void writeFile(String filePath, String content) throws IOException {
        Path path = Paths.get(filePath);
        Files.writeString(path, content, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        readableByPanel(path, false);
    }

    /**
     * The pages and their files are read only by the panel: folders 0750, files 0640, with the folder's group.
     * Permissions written and not left to the umask: the service runs with 077, and the files born that way (0600)
     * could not be read by the web part of the separated panel, which runs with the daemoxcp_mail user and its group
     * (measured on the VM on 2026-11-07: the login page without its scripts). On FreeBSD a new file
     * takes the folder's group, which with the separated panel is daemoxcp_mail (PanelSeparation).
     */
    public static void readableByPanel(Path p, boolean dir) {
        try {
            Files.setPosixFilePermissions(p, java.nio.file.attribute.PosixFilePermissions.fromString(dir ? "rwxr-x---" : "rw-r-----"));
        } catch (IOException | UnsupportedOperationException e) {
            // File system without POSIX permissions, or not ours: it stays as it is
        }
    }

    // ============== COMMON TEMPLATES FOR PAGES ==============

    /** The project's and its author's links, one file: in the footer of every page, the sign-in page's too (18/12/2026). */
    private static final String FOOTER_LINKS = resource("pages/footer-links.html");

    /**
     * The styles of the signed-in pages, before the page's own: panel.css (the dark theme of Bootstrap's parts, the
     * sidebar, the top bar, the tables on a phone), the few only this panel has (mail.css), and every page's shape.
     */
    private static final String FIRST_CSS = resource("pages/panel.css") + resource("pages/mail.css") + resource("pages/page-shape.css");

    /**
     * The styles of every page, the sign-in and the first-run page too, after the page's own: the colours readable in
     * both themes, the notices, the footer's links and the icons of a state and of a role (frame.css), the project's
     * look, and last the targets of 44 px and the text of 16 px under a finger and no motion for who asked for less.
     * Every file but mail.css is, byte for byte, the one of DaemoxCP Web, linked there in the same order (PageShapeTest).
     */
    private static final String LAST_CSS = resource("pages/readable.css") + resource("pages/frame.css") + resource("pages/look.css")
            + resource("pages/touch-and-motion.css");

    /**
     * The start of every page with the frame: the <head> and the placeholder of the sidebar and of the
     * top bar, which the server completes at every request (Layout.expand) together with the texts in the
     * language of whoever asks (I18n.render).
     * @param titleKey the key of the title in the language files
     * @param pageName the page, to highlight it in the menu (e.g., "home", "domains")
     * @param extraStyles CSS of this page only (can be empty)
     */
    private static String getHead(String titleKey, String pageName, String extraStyles) {
        // {{THEME}} and {{COLOR_SCHEME}} are written by the server at every request (handleProtectedPage):
        // the admin's preference arrives inside the page, and the theme is applied here in the <head>,
        // before the first paint. Before, the script at the bottom of the page applied it, and only after
        // a call to /api/theme: until then the browser painted the page light, that is,
        // the white flash at every page change. The color-scheme meta covers the moment before
        // the CSS arrives: it is what tells the browser what colour the empty page is.
        return fill("pages/head.html",
                "title-key", titleKey,
                "page-assets-actions", PageAssets.ACTIONS,
                "first-css", FIRST_CSS,
                "extra-styles", (extraStyles != null ? extraStyles : ""),
                "last-css", LAST_CSS,
                "page-name", pageName,
                "placeholder", Layout.placeholder(pageName));
    }

    /**
     * Common footer section with inline footer HTML and logout script
     */
    private static String getFooterSection() {
        return fill("pages/footer-section.html", "footer-links", FOOTER_LINKS);
    }

    /**
     * Script section start - includes csrfToken variable
     */
    private static String getScriptStart() {
        return resource("pages/script-start.html");
    }

    /**
     * Script section end
     */
    private static String getScriptEnd() {
        return resource("pages/script-end.html");
    }

    /**
     * The WebAuthn options arrive from the server in JSON (base64url, from the Yubico library): the browser
     * wants ArrayBuffer. And the authenticator's response goes back to the server in JSON. Functions shared
     * by the login page and Settings (registration and confirmation with the passkey).
     */
    static String getWebAuthnScript() {
        return resource("pages/web-authn-script.js");
    }

    // ============== INDEX.HTML (Login Page) ==============
    public static String getIndexHtml() {
        int year = java.time.Year.now().getValue();
        return fill("pages/index.html",
                "page-assets-actions", PageAssets.ACTIONS,
                "last-css", LAST_CSS,
                "footer-links", FOOTER_LINKS,
                "web-authn-script", getWebAuthnScript()).replace("{{YEAR}}", String.valueOf(year));
    }

    // ============== SETUP.HTML ==============
    /**
     * The panel has no administrator yet. The page does not create one: whoever reached it
     * first would become administrator. It shows the command to run on the server (--create-admin),
     * which creates the first superadmin and prints a one-time access code.
     */
    public static String getSetupHtml() {
        return fill("pages/setup.html",
                "page-assets-actions", PageAssets.ACTIONS,
                "last-css", LAST_CSS);
    }

    // ============== HOME.HTML ==============
    public static String getHomeHtml() {
        return fill("pages/home.html",
                "head", getHead("nav.home", "home", ""),
                "home-panel-card", resource("pages/home-panel-card.html"),
                "service-line", serviceLine("postfix", "postfix", "fa-paper-plane", "Postfix (SMTP)", "Postfix"),
                "service-line-2", serviceLine("dovecot", "dovecot", "fa-inbox", "Dovecot (IMAP)", "Dovecot"),
                "service-line-3", serviceLine("mysql", "mysql-server", "fa-database", "MySQL (Database)", "MySQL"),
                "service-line-4", serviceLine("rspamd", "rspamd", "fa-shield-alt", "Rspamd (Anti-Spam)", "Rspamd"),
                "service-line-5", serviceLine("redis", "redis", "fa-memory", "Redis ({{t:home.redisRole}})", "Redis"),
                "service-line-6", serviceLine("clamav", "clamav", "fa-bug", "ClamAV (Antivirus)", "ClamAV"),
                "service-line-7", serviceLine("roundcube", "roundcube", "fa-envelope-open-text", "Roundcube (Webmail)", "{{t:home.theWebmail}}"),
                "home-status-card", resource("pages/home-status-card.html"),
                "footer-section", getFooterSection(),
                "script-start", getScriptStart(),
                "versions-js", getVersionsJs(),
                "home-status", resource("pages/home-status.js"),
                "home-panel", resource("pages/home-panel.js"),
                "script-end", getScriptEnd());
    }

    /**
     * A row of "Mail Services" in the Home page: the name, the version (loadVersions writes it), the
     * state (checkStatus) and the three commands, with their name for whoever uses a screen reader.
     * A single definition for all the rows.
     */
    private static String serviceLine(String key, String service, String icon, String name, String who) {
        return resource("pages/service-line.html").formatted(icon, name, key, key, service, who, service, who, service, who);
    }

    /**
     * The versions in the Home page (SoftwareVersions on the server): the Version column of "Mail Services"
     * and the "Other software" table. All with textContent: the versions come from programs and
     * files of the server, and must not be able to become HTML.
     */
    private static String getVersionsJs() {
        return resource("pages/versions.js");
    }

    // ============== DOMAINS.HTML ==============
    public static String getDomainsHtml() {
        return fill("pages/domains.html",
                "head", getHead("nav.domains", "domains", ""),
                "footer-section", getFooterSection());
    }

    // ============== MAILBOXES.HTML ==============
    /**
     * "Email Client Configuration" modal -- credentials + IMAP/SMTP server, POP3 only if on (Pop3),
     * with copy buttons for every field and reveal of the password if in the vault.
     */
    private static String getMailConfigModal() {
        return resource("pages/mail-config-modal.html");
    }

    /**
     * "Password Generator" modal -- reusable UI to generate passwords with detailed options.
     * When the user clicks "Use this password", it invokes the callback registered in
     * window.__pwGenCallback (set by whoever opens the modal).
     */
    private static String getPasswordGeneratorModal() {
        return resource("pages/password-generator-modal.html").replace("{{PW_MIN}}", String.valueOf(org.daemoxcp.mail.webserver.SecurityUtils.MAILBOX_PASSWORD_MIN));
    }

    /**
     * Password field of a mailbox, with its tools: show/hide, Generate (opens the
     * Password Generator), Copy, and the warning if a character is not allowed.
     *
     * The same component for "Add Mailbox" and "Edit Mailbox". Before, the second had the
     * tools and the first did not: the password of a new mailbox was typed blind, without being able
     * to generate it or copy it for whoever would use it. The component's code is getPasswordFieldJs().
     */
    private static String passwordField(String id, String placeholder) {
        return resource("pages/password-field.html").formatted(id, placeholder);
    }

    /**
     * The code of the password field (passwordField). The character rule comes from SecurityUtils
     * when the page is generated: it is the same one the server applies, which remains the only one to decide.
     */
    private static String getPasswordFieldJs() {
        // Built here and not in the file: the rule is SecurityUtils', the one the server applies.
        String rule = "        const PW_CHARACTER = /^" + org.daemoxcp.mail.webserver.SecurityUtils.PASSWORD_CHARACTERS + "$/;\n"
                + "        const PW_MIN = " + org.daemoxcp.mail.webserver.SecurityUtils.MAILBOX_PASSWORD_MIN
                + ", PW_MAX = " + org.daemoxcp.mail.webserver.SecurityUtils.PASSWORD_MAX + ";\n"
                + "        const PW_SYMBOLS = '" + org.daemoxcp.mail.webserver.SecurityUtils.PASSWORD_SYMBOLS
                        .replace("\\", "\\\\").replace("'", "\\'") + "';\n";
        return fill("pages/password-field.js", "rule", rule);
    }

    /** "Transform into mailbox" window of the Aliases page (AddressTransform on the server). */
    private static String getAliasToMailboxModal() {
        return fill("pages/alias-to-mailbox-modal.html",
                "password-field", passwordField("acPass", ""));
    }

    /** The script of "Transform into mailbox": preview from the server, then the request with its fingerprint. */
    private static String getAliasToMailboxJs() {
        return resource("pages/alias-to-mailbox.js");
    }

    /** "Transform into alias" window of the Mailboxes page (AddressTransform on the server). */
    private static String getMailboxToAliasModal() {
        return resource("pages/mailbox-to-alias-modal.html");
    }

    /** The script of "Transform into alias": preview of what is lost and what remains, written confirmation. */
    private static String getMailboxToAliasJs() {
        return resource("pages/mailbox-to-alias.js");
    }

    /**
     * The code of the Password Generator (getPasswordGeneratorModal): with passwordField and
     * getPasswordFieldJs it is the shared component for mailbox passwords, in "Add
     * mailbox", "Edit mailbox" and "Transform into mailbox" (Aliases page).
     */
    private static String getPasswordGeneratorJs() {
        return resource("pages/password-generator.js");
    }

    /** The windows of the Mailboxes page after the client configuration one. */
    static String mailboxPageModals() {
        return resource("pages/mailbox-page-modals.html");
    }

    /**
     * The automatic emptying of Junk and Trash in the mailbox window: never (the default) or after 7-90
     * days, like MailDatabase.CLEANUP_DAYS.
     */
    static String mailboxCleanupFields() {
        return resource("pages/mailbox-cleanup-fields.html");
    }

    /** "Bulk password change" modal of the /mailboxes page; {{PW_MIN}}, the least length of a mailbox password. */
    private static String getBulkRotateMailboxesModal() {
        return resource("pages/bulk-rotate-mailboxes-modal.html").replace("{{PW_MIN}}", String.valueOf(org.daemoxcp.mail.webserver.SecurityUtils.MAILBOX_PASSWORD_MIN));
    }

    /**
     * JS functions for the mailboxes' "Bulk password change".
     */
    private static String getBulkRotateMailboxesJs() {
        return resource("pages/bulk-rotate-mailboxes.js");
    }

    public static String getMailboxesHtml() {
        String extraStyles = resource("pages/mailboxes.css");
        return fill("pages/mailboxes.html",
                "head", getHead("nav.mailboxes", "mailboxes", extraStyles),
                "password-field", passwordField("mbPass", ""),
                "password-field-2", passwordField("editMbPass", "{{t:mbx.newPassPh}}"),
                "mailbox-cleanup-fields", mailboxCleanupFields(),
                "bulk-rotate-mailboxes-modal", getBulkRotateMailboxesModal(),
                "password-generator-modal", getPasswordGeneratorModal(),
                "mailbox-to-alias-modal", getMailboxToAliasModal(),
                "mail-config-modal", getMailConfigModal(),
                "mailbox-page-modals", mailboxPageModals(),
                "footer-section", getFooterSection(),
                "password-field-js", getPasswordFieldJs(),
                "password-generator-js", getPasswordGeneratorJs(),
                "mailbox-to-alias-js", getMailboxToAliasJs(),
                "bulk-rotate-mailboxes-js", getBulkRotateMailboxesJs(),
                "apple-profile", resource("pages/apple-profile.js"));
    }

    // ============== ALIASES.HTML ==============
    // The page only showed the list: there was no way to create an alias, and "Delete" was not
    // wired to anything, while /api/aliases could already do both.
    public static String getAliasesHtml() {
        return fill("pages/aliases.html",
                "head", getHead("nav.aliases", "aliases", ""),
                "alias-to-mailbox-modal", getAliasToMailboxModal(),
                "password-generator-modal", getPasswordGeneratorModal(),
                "footer-section", getFooterSection(),
                "password-field-js", getPasswordFieldJs(),
                "password-generator-js", getPasswordGeneratorJs(),
                "alias-to-mailbox-js", getAliasToMailboxJs());
    }

    // ============== DNS.HTML - Full DNS Records Page ==============
    /** JS block of the DKIM timezone diagnostics. */
    private static String getDnsJsTzDiag() {
        return resource("pages/dns-tz-diag.js");
    }

    /**
     * HTML markup of the modal for choosing the DKIM rotation mode (Cloudflare vs Manual).
     */
    private static String getDnsRotateModeChooserModal() {
        return resource("pages/dns-rotate-mode-chooser-modal.html");
    }

    /**
     * The access tabs in Settings: the email the codes arrive at, the passkeys and the
     * open sessions. No password: it no longer exists.
     */
    private static String getAccountCards() {
        return resource("pages/account-cards.html");
    }

    /** The access windows: passkey name, new name, confirmation of a sensitive operation. */
    private static String getAccountModals() {
        return resource("pages/account-modals.html");
    }

    /** The "Change username" card of the Account page. */
    private static String getChangeUsernameCard() {
        return resource("pages/change-username-card.html");
    }

    /** The ClamAV health check card of the Security page. */
    private static String getClamavHealthCard() {
        return resource("pages/clamav-health-card.html");
    }

    private static String getJailConfigurationJs() {
        return resource("pages/jail-configuration.js");
    }

    private static String getJailConfigurationCard() {
        return resource("pages/jail-configuration-card.html");
    }

    /** HTML markup of the card on the readable copies of the passwords (kept or not, backup of the key, rotation). */
    private static String getVaultManagementCard() {
        return resource("pages/vault-management-card.html");
    }

    /**
     * Root's SSH keys (RootSshKeys, /api/ssh-keys): the list, a new key, removing one. Adding and
     * removing ask for a recent confirmation (withIdentity), like the vault.
     */
    private static String getRootSshKeysCard() {
        return resource("pages/root-ssh-keys-card.html");
    }

    /**
     * The access scripts in Settings: login email, passkeys, sessions, username,
     * identity confirmation and vault key. Everything goes through /api/account (and /api/admins for the
     * vault); the CSRF token is added to every fetch by the script in the <head>.
     */
    private static String getSettingsAuthJs() {
        return resource("pages/settings-auth.js");
    }

    public static String getDnsHtml() {
        String extraStyles = resource("pages/dns.css");
        return fill("pages/dns.html",
                "head", getHead("nav.dns", "dns", extraStyles),
                "autodns-card", resource("pages/autodns-card.html"),
                "autoconfig-card", resource("pages/autoconfig-card.html"),
                "mtasts-card", resource("pages/mtasts-card.html"),
                "dkim-summary-card", resource("pages/dkim-summary-card.html"),
                "dns-rotate-mode-chooser-modal", getDnsRotateModeChooserModal(),
                "footer-section", getFooterSection(),
                "dns-js-tz-diag", getDnsJsTzDiag(),
                "dns", resource("pages/dns.js"),
                "dkim-check", resource("pages/dkim-check.js"),
                "dkim-rotation", resource("pages/dkim-rotation.js"),
                "autodns", resource("pages/autodns.js"),
                "autoconfig", resource("pages/autoconfig.js"),
                "mtasts", resource("pages/mtasts.js"),
                "upd-api", resource("pages/upd-api.js"),
                "enable-mtasts", resource("pages/enable-mtasts.js"));
    }

    // ============== SSL.HTML - SSL Certificate Management ==============
    public static String getSslHtml() {
        String extraStyles = resource("pages/ssl.css");
        return fill("pages/ssl.html",
                "head", getHead("nav.ssl", "ssl", extraStyles),
                "acme-card", resource("pages/acme-card.html"),
                "footer-section", getFooterSection(),
                "acme", resource("pages/acme.js"));
    }

    // ============== LOGS.HTML - Logs & Monitoring Page ==============
    public static String getLogsHtml() {
        String extraStyles = resource("pages/logs.css");
        return fill("pages/logs.html",
                "head", getHead("nav.logs", "logs", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== SETTINGS.HTML ==============
    public static String getSettingsHtml() {
        return fill("pages/settings.html",
                "head", getHead("nav.settings", "settings", ""),
                "panel-door-card", resource("pages/panel-door-card.html"),
                "report-card", resource("pages/report-card.html"),
                "vault-management-card", getVaultManagementCard(),
                "root-ssh-keys-card", getRootSshKeysCard(),
                "filter-stopped-card", resource("pages/filter-stopped-card.html"),
                "account-modals", getAccountModals(),
                "footer-section", getFooterSection(),
                "web-authn-script", getWebAuthnScript(),
                "settings-auth-js", getSettingsAuthJs(),
                "settings-hostname-js", getSettingsHostnameJs(),
                "report", resource("pages/report.js"),
                "upd-api", resource("pages/upd-api.js"),
                "port465", resource("pages/port465.js"),
                "server-addresses", resource("pages/server-addresses.js"),
                "check-notice", resource("pages/check-notice.js"),
                "panel-door", resource("pages/panel-door.js"),
                "filter-stopped", resource("pages/filter-stopped.js"));
    }

    /** JS of the Settings page for changing the hostname and the Roundcube domain. */
    private static String getSettingsHostnameJs() {
        return resource("pages/settings-hostname.js");
    }

    // ============== QUEUE.HTML ==============
    public static String getQueueHtml() {
        String extraStyles = resource("pages/queue.css");
        return fill("pages/queue.html",
                "head", getHead("nav.queue", "queue", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== SECURITY.HTML (FAIL2BAN) ==============
    public static String getSecurityHtml() {
        String extraStyles = resource("pages/security.css");
        return fill("pages/security.html",
                "head", getHead("nav.security", "security", extraStyles),
                "bans-card", resource("pages/bans-card.html")
                        .replace("{{ban-address-input}}", field(BanList.ADDRESS_PATTERN, BanList.LONGEST_ADDRESS))
                        .replace("{{ban-note-input}}", field(BanList.NOTE_PATTERN, BanList.LONGEST_NOTE)),
                "clamav-health-card", getClamavHealthCard(),
                "jail-configuration-card", getJailConfigurationCard(),
                "pf-comparison-card", resource("pages/pf-comparison-card.html"),
                "bans-about", resource("pages/bans-about.html").replace("{{bans-file}}", AddressBans.FILE).replace("{{bans-table}}", AddressBans.TABLE),
                "footer-section", getFooterSection(),
                "security-bans", resource("pages/security-bans.js"),
                "jail-configuration-js", getJailConfigurationJs(),
                "security-jail", resource("pages/security-jail.js"),
                "pf-comparison", resource("pages/pf-comparison.js"),
                "security-health", resource("pages/security-health.js"));
    }

    /** What a field takes, as its attributes: the server checks the same (r4). */
    private static String field(String pattern, int longest) {
        return "pattern=\"" + pattern + "\" maxlength=\"" + longest + "\"";
    }

    // ============== STATISTICS.HTML ==============
    public static String getStatisticsHtml() {
        String extraStyles = resource("pages/statistics.css");
        return fill("pages/statistics.html",
                "head", getHead("nav.statistics", "statistics", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== ROLES: WHO CAN DO WHAT ==============
    /**
     * The panel's areas in the roles table: the name key, the permission to see and
     * the one to change ("" if there is nothing to change in the area).
     */
    private static final String[][] ROLE_AREAS = {
        {"adm.area.home", "home.view", ""},
        {"adm.area.mailboxes", "mail.view", "mailboxes.manage"},
        {"adm.area.domains", "mail.view", "domains.manage"},
        {"adm.area.queue", "queue.view", "queue.manage"},
        {"adm.area.dns", "dns.view", "dns.manage"},
        {"adm.area.security", "security.view", "security.manage"},
        {"adm.area.system", "system.view", "system.manage"},
        {"adm.area.settings", "settings.manage", "settings.manage"},
        {"adm.area.admins", "admins.manage", "admins.manage"},
        {"adm.area.ssh", "ssh.manage", "ssh.manage"},
    };

    /** The name of a role in the language files (adm.rSuperadmin, adm.rAdmin...). */
    private static String roleKey(String role) {
        return "adm.r" + Character.toUpperCase(role.charAt(0)) + role.substring(1);
    }

    /**
     * The "who can do what" table, built from the real permissions (AuthStore): it cannot say
     * anything different from what the server applies.
     */
    static String roleMatrix() {
        StringBuilder head = new StringBuilder();
        for (String role : org.daemoxcp.mail.security.AuthStore.ROLES)
            head.append("<th scope=\"col\" class=\"text-center\"><span class=\"badge role-badge role-").append(role)
                .append("\">{{t:").append(roleKey(role)).append("}}</span></th>");
        StringBuilder rows = new StringBuilder();
        for (String[] area : ROLE_AREAS) {
            rows.append("<tr><th scope=\"row\">{{t:").append(area[0]).append("}}</th>");
            for (String role : org.daemoxcp.mail.security.AuthStore.ROLES) {
                java.util.Set<String> p = org.daemoxcp.mail.security.AuthStore.permissionsOf(role);
                String cell = !area[2].isEmpty() && p.contains(area[2])
                        ? "<i class=\"fas fa-pen text-success\" aria-hidden=\"true\"></i><span class=\"ms-1 matrix-label\">{{t:adm.can.manage}}</span>"
                        : p.contains(area[1])
                        ? "<i class=\"fas fa-eye text-primary\" aria-hidden=\"true\"></i><span class=\"ms-1 matrix-label\">{{t:adm.can.view}}</span>"
                        : "<i class=\"fas fa-minus text-muted\" aria-hidden=\"true\"></i><span class=\"ms-1 text-muted matrix-label\">{{t:adm.can.none}}</span>";
                rows.append("<td class=\"text-center\" data-role=\"").append(role).append("\">").append(cell).append("</td>");
            }
            rows.append("</tr>\n");
        }
        return "<div class=\"table-responsive\"><table class=\"table table-sm align-middle mb-0\" id=\"roleMatrix\">"
             + "<caption class=\"visually-hidden\">{{t:adm.tableRoles}}</caption>"
             + "<thead class=\"table-light\"><tr><th scope=\"col\">{{t:adm.area}}</th>" + head + "</tr></thead><tbody>" + rows + "</tbody></table></div>"
             + "<p class=\"small text-muted mt-2 mb-0 d-sm-none\" aria-hidden=\"true\">"
             + "<i class=\"fas fa-pen text-success\" aria-hidden=\"true\"></i> {{t:adm.can.manage}} &middot; "
             + "<i class=\"fas fa-eye text-primary\" aria-hidden=\"true\"></i> {{t:adm.can.view}} &middot; "
             + "<i class=\"fas fa-minus\" aria-hidden=\"true\"></i> {{t:adm.can.none}}</p>";
    }

    // ============== ACCOUNT.HTML ==============
    /**
     * One's own account: login email, passkeys, sessions and username. Every role gets there
     * from the button with their own name at the top. Before, it was inside Settings, which is now for the
     * superadmin only.
     */
    public static String getAccountHtml() {
        return fill("pages/account.html",
                "head", getHead("nav.account", "account", ""),
                "account-cards", getAccountCards(),
                "change-username-card", getChangeUsernameCard(),
                "account-modals", getAccountModals(),
                "footer-section", getFooterSection(),
                "web-authn-script", getWebAuthnScript(),
                "settings-auth-js", getSettingsAuthJs());
    }

    // ============== ACCESS DENIED ==============
    /** The page that answers, with 403, whoever opens a page their role cannot see. */
    public static String getForbiddenHtml() {
        return fill("pages/forbidden.html",
                "head", getHead("access.title", "forbidden", ""),
                "footer-section", getFooterSection());
    }

    // ============== ADMINS.HTML ==============
    public static String getAdminsHtml() {
        // On a phone five columns of words do not fit: in the roles table the icons
        // remain (screen readers read the text, the legend is below) and the role names
        // at the top of the columns go vertical.
        String extraStyles = resource("pages/admins.css");
        return fill("pages/admins.html",
                "head", getHead("nav.admins", "admins", extraStyles),
                "role-matrix", roleMatrix(),
                "footer-section", getFooterSection());
    }

    // ============== RATELIMITS.HTML ==============
    public static String getRateLimitsHtml() {
        String extraStyles = resource("pages/rate-limits.css");
        return fill("pages/rate-limits.html",
                "head", getHead("nav.rateLimits", "ratelimits", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== FIREWALL.HTML -- pf geo-firewall with country + CIDR whitelist ==============
    public static String getFirewallHtml() {
        String extraStyles = resource("pages/firewall.css");
        return fill("pages/firewall.html",
                "head", getHead("nav.firewall", "firewall", extraStyles),
                "provider-firewall-card", resource("pages/provider-firewall-card.html"),
                "footer-section", getFooterSection(),
                "firewall-js", getFirewallJs(),
                "upd-api", resource("pages/upd-api.js"),
                "web443", resource("pages/web443.js"),
                "provider-firewall", resource("pages/provider-firewall.js"));
    }

    /** JS of the /firewall page. */
    private static String getFirewallJs() {
        return resource("pages/firewall.js");
    }

    // ============== CLOUDFLARE.HTML -- Cloudflare account/API token management ==============
    public static String getCloudflareHtml() {
        String extraStyles = resource("pages/cloudflare.css");
        return fill("pages/cloudflare.html",
                "head", getHead("nav.cloudflare", "cloudflare", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== PATHS.HTML -- Diagnostic page with all the paths used by the panel ==============
    public static String getPathsHtml() {
        String extraStyles = resource("pages/paths.css");
        return fill("pages/paths.html",
                "head", getHead("nav.paths", "paths", extraStyles),
                "footer-section", getFooterSection());
    }

    // ============== UPDATES AND PACKAGE PROTECTION ==============
    /** The styles of the updates and diagnostics pages: the logs, the verdicts, the packages table. */
    private static String updatesStyles() {
        return resource("pages/updates.css");
    }

    public static String getUpdatesHtml() {
        return fill("pages/updates.html",
                "head", getHead("nav.updates", "updates", updatesStyles()),
                "update-center-card", resource("pages/update-center-card.html"),
                "panel-release-card", resource("pages/panel-release-card.html"),
                "branch-card", resource("pages/branch-card.html"),
                "footer-section", getFooterSection(),
                "updates-script", getUpdatesScript());
    }

    /**
     * Diagnostics (finding 193): the tabs that read the system and change nothing, plus a few targeted
     * repairs, taken out of the updates page. Same actions as /api/updates, same permission; the script is
     * the updates one, which on every page does only what it finds (elements that are not there are skipped).
     */
    public static String getDiagnosticsHtml() {
        return fill("pages/diagnostics.html",
                "head", getHead("nav.diagnostics", "diagnostics", updatesStyles()),
                "cf-ranges-card", resource("pages/cf-ranges-card.html"),
                "footer-section", getFooterSection(),
                "updates-script", getUpdatesScript());
    }

    /** The script of the updates and diagnostics pages: the updates' own, then the one of each card. */
    private static String getUpdatesScript() {
        return resource("pages/upd-api.js")
                + fill("pages/updates.js",
                        "standards-watch", resource("pages/standards-watch.js"),
                        "web-diagnostics", resource("pages/web-diagnostics.js"),
                        "service-users", resource("pages/service-users.js"),
                        "cf-ranges", resource("pages/cf-ranges.js"))
                + getUpdatesScriptPackages() + resource("pages/branch.js") + resource("pages/os-update.js") + resource("pages/guided.js")
                + resource("pages/update-center.js") + resource("pages/diag-all.js") + resource("pages/check-notice.js") + resource("pages/install-check.js") + resource("pages/by-hand.js") + resource("pages/server-time.js") + resource("pages/server-dns.js")
                + resource("pages/panel-release.js");
    }

    /** The packages table and the update window of a package. */
    private static String getUpdatesScriptPackages() {
        return resource("pages/updates-script-packages.js");
    }
}
