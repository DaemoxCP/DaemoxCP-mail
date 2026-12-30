package org.daemoxcp.mail.integration;

import org.daemoxcp.mail.util.FileText;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;

/**
 * Roundcube Single Sign-On Manager for DaemoxCP Mail
 *
 * Implements secure SSO between the mail panel and Roundcube webmail.
 * Uses encrypted tokens to authenticate users without exposing passwords.
 *
 * Flow:
 * 1. User clicks "Open Webmail" in panel
 * 2. Panel generates encrypted SSO token with user email + timestamp
 * 3. User is redirected to Roundcube with token
 * 4. Roundcube plugin validates token and auto-logs user in
 *
 * Security:
 * - the token is encrypted with AES-256-GCM, with a key that only root and the group Roundcube's PHP runs with read
 *   (the panel's file and the plugin's configuration);
 * - it holds the address, Dovecot's master password and its time: the plugin refuses it after 60 seconds, and the
 *   second time (since 14/12/2026: it travels in the address, so it stays in the browser's history and in nginx's
 *   log); the master password logs in only from the machine itself (DovecotMasterUser.LOCAL_ONLY);
 * - a token that is not valid changes nothing: until 14/12/2026 any "_sso=" signed the webmail's user out.
 * Until 14/12/2026 this comment said 30 seconds, single use and bound to the address that asked for it: it was none
 * of them.
 */
public class RoundcubeSsoManager {

    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(RoundcubeSsoManager.class.getName());

    // Paths
    private static final String ROUNDCUBE_PATH = "/usr/local/www/roundcube";
    private static final String ROUNDCUBE_CONFIG = ROUNDCUBE_PATH + "/config/config.inc.php";
    private static final String ROUNDCUBE_PLUGINS = ROUNDCUBE_PATH + "/plugins";
    /** The name of the plugin, of its folder and of its PHP class: Roundcube wants them to match. */
    static final String PLUGIN = org.daemoxcp.mail.system.Product.ID + "_sso";
    private static final String SSO_PLUGIN_PATH = ROUNDCUBE_PLUGINS + "/" + PLUGIN;
    private static final String SSO_SECRET_FILE = "/var/db/daemoxcp-mail/roundcube_sso.key";

    // Token settings
    private static final int TOKEN_EXPIRY_SECONDS = 60;
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    // Master user settings. In Roundcube whoever logs in this way is "mailbox*admin" (the users row and the
    // access log say so): RoundcubeDbUser uses it to choose the test mailbox.
    public static final String MASTER_USER = "admin";
    public static final String MASTER_PASSWORD_FILE = "/var/db/daemoxcp-mail/dovecot_master.key";

    private SecretKey secretKey;
    private String roundcubeUrl = "https://mail.example.com";
    private String masterPassword = null;
    /** The panel's HTTPS port: the webmail sends it the password changes and the passwords of those who log in. */
    private int panelPort = 0;

    public RoundcubeSsoManager() {
        loadOrGenerateSecret();
        loadRoundcubeUrlFromConfig();
        loadMasterPassword();
    }

    /**
     * Load Dovecot master password for admin SSO
     */
    private void loadMasterPassword() {
        try {
            Path masterPath = Paths.get(MASTER_PASSWORD_FILE);
            if (Files.exists(masterPath)) {
                masterPassword = Files.readString(masterPath).trim();
                LOGGER.fine("Dovecot master password loaded for SSO");
            }
        } catch (Exception e) {
            LOGGER.warning("Failed to load master password: " + e.getMessage());
        }
    }

    /**
     * Load Roundcube URL from database config
     */
    private void loadRoundcubeUrlFromConfig() {
        try {
            // Try to get Roundcube domain and port from dbManager
            if (org.daemoxcp.mail.Main.dbManager != null) {
                String domain = org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain();
                String port = org.daemoxcp.mail.Main.dbManager.getRoundcubePort();

                if (domain != null && !domain.isEmpty()) {
                    // Build URL: https://domain:port
                    StringBuilder url = new StringBuilder("https://");
                    url.append(domain);
                    if (port != null && !port.isEmpty() && !port.equals("443")) {
                        url.append(":").append(port);
                    }
                    // No /webmail - nginx serves Roundcube at root /
                    this.roundcubeUrl = url.toString();
                    LOGGER.fine("Roundcube SSO URL loaded from config: " + this.roundcubeUrl);
                }
            }
        } catch (Exception e) {
            LOGGER.warning("Failed to load Roundcube URL from config: " + e.getMessage());
            // Keep default URL
        }
    }

    /**
     * Set the Roundcube URL
     */
    public void setPanelPort(int port) {
        this.panelPort = port;
    }

    public void setRoundcubeUrl(String url) {
        this.roundcubeUrl = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    /**
     * The tokens' key: read from its file, or made and written there the first time. The file is root's, 0600, and
     * is written whole with those permissions from the start, never through a link (RootOnlyPath); until 14/12/2026
     * it was written with the process's umask and closed afterwards by a shell. A key that is not a real file of
     * 32 bytes is not used: the key is then only in memory, and the plugin is installed with that one.
     */
    private void loadOrGenerateSecret() {
        try {
            Path secretPath = Paths.get(SSO_SECRET_FILE);
            if (Files.exists(secretPath, LinkOption.NOFOLLOW_LINKS)) {
                byte[] keyBytes = org.daemoxcp.mail.security.RootOnlyPath.read(secretPath, 64);
                if (keyBytes.length != 32) throw new IOException(SSO_SECRET_FILE + " does not hold a key of 32 bytes");
                secretKey = new SecretKeySpec(keyBytes, "AES");
            } else {
                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(256, new SecureRandom());
                SecretKey made = keyGen.generateKey();
                org.daemoxcp.mail.security.RootOnlyPath.replace(secretPath.getParent(), secretPath.getFileName().toString(),
                        made.getEncoded(), null, null, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
                secretKey = made;
            }
        } catch (Exception e) {
            LOGGER.warning("Failed to load/generate SSO secret: " + e.getMessage());
            // Generate in-memory key as fallback
            try {
                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(256, new SecureRandom());
                secretKey = keyGen.generateKey();
            } catch (Exception ex) {
                throw new RuntimeException("Cannot generate secret key", ex);
            }
        }
    }

    /**
     * Generate SSO token for user using master user (admin access)
     * Uses Dovecot master user to login as any user without knowing their password
     */
    public SsoToken generateToken(String email, String clientIp) {
        // Always try to reload master password in case it was created after panel start
        // (e.g., after reinstalling mail server)
        if (masterPassword == null || masterPassword.isEmpty()) {
            loadMasterPassword();
        }

        // Use master user for admin SSO
        if (masterPassword == null || masterPassword.isEmpty()) {
            SsoToken result = new SsoToken();
            result.success = false;
            result.error = org.daemoxcp.mail.i18n.I18n.tr("server.sso.noMaster");
            return result;
        }

        // Refresh URL from config in case it was updated
        loadRoundcubeUrlFromConfig();

        try {
            // Token data: JSON format with master user credentials
            // Roundcube will login as: email*admin with master password
            long timestamp = Instant.now().getEpochSecond();
            String tokenData = String.format(
                "{\"email\":\"%s\",\"password\":\"%s\",\"master_user\":\"%s\",\"timestamp\":%d}",
                escapeJson(email),
                escapeJson(masterPassword),
                escapeJson(MASTER_USER),
                timestamp
            );

            // Encrypt with AES-256-GCM
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            byte[] iv = new byte[GCM_IV_LENGTH];
            new SecureRandom().nextBytes(iv);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);

            byte[] encrypted = cipher.doFinal(tokenData.getBytes(StandardCharsets.UTF_8));

            // Combine IV + encrypted data (tag is appended by GCM mode)
            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

            // Base64 URL-safe encode
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(combined);

            SsoToken result = new SsoToken();
            result.success = true;
            result.token = token;
            result.redirectUrl = roundcubeUrl + "/?_sso=" + token;
            result.expiresAt = timestamp + TOKEN_EXPIRY_SECONDS;

            return result;

        } catch (Exception e) {
            SsoToken result = new SsoToken();
            result.success = false;
            result.error = org.daemoxcp.mail.i18n.I18n.tr("server.sso.tokenFailed", java.util.Map.of("e", org.daemoxcp.mail.util.ErrorText.detail("RoundcubeSsoManager.generateToken", e)));
            return result;
        }
    }

    /**
     * Escape special characters for JSON string
     */
    private String escapeJson(String input) {
        if (input == null) return "";
        return input
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t");
    }

    /**
     * Install SSO plugin in Roundcube
     * Always overwrites existing plugin to ensure it's up-to-date
     */
    public InstallResult installPlugin() { return installPlugin(this::configure); }

    /** The same, with what brings Roundcube's own configuration up to date: at a start, only while nobody changed it by hand. */
    public InstallResult installPlugin(Runnable configuration) {
        InstallResult result = new InstallResult();

        try {
            // Check Roundcube exists
            if (!Files.exists(Paths.get(ROUNDCUBE_PATH))) {
                result.success = false;
                result.error = org.daemoxcp.mail.i18n.I18n.tr("server.sso.noRoundcube", java.util.Map.of("path", ROUNDCUBE_PATH));
                return result;
            }

            LOGGER.fine("[SSO] Installing Roundcube SSO plugin...");

            // The plugin with the previous name (section "roundcubePlugin" of legacy-names.json): if the panel wrote it
            // (its class has that name) it goes away, and in Roundcube's configuration it takes the current name.
            for (String old : org.daemoxcp.mail.system.LegacyNames.oldNamesOf("roundcubePlugin", PLUGIN)) {
                Path oldPhp = Paths.get(ROUNDCUBE_PLUGINS, old, old + ".php");
                if (Files.isRegularFile(oldPhp, LinkOption.NOFOLLOW_LINKS) && FileText.read(oldPhp).contains("class " + old + " extends rcube_plugin"))
                    org.daemoxcp.mail.util.Shell.run(Duration.ofSeconds(60), "rm", "-rf", "--", ROUNDCUBE_PLUGINS + "/" + old);
            }

            writePluginFiles(Paths.get(ROUNDCUBE_PLUGINS), generatePluginPhp(), generatePluginConfig(),
                    org.daemoxcp.mail.system.RoundcubeUser.runtimeGroup());
            LOGGER.fine("[SSO] Plugin files written");

            // The automatic emptying in the webmail settings: first the plugin's files, then the block that turns it on
            boolean cleanupChanged = false;
            try {
                cleanupChanged = WebmailCleanupPlugin.install(Paths.get(SSO_PLUGIN_PATH).getParent());
            } catch (IOException e) {
                LOGGER.warning("[SSO] The automatic emptying plugin could not be written: " + e.getMessage());
            }

            configuration.run();
            // With opcache.validate_timestamps=0 PHP-FPM would keep the previous files
            if (cleanupChanged) reloadPhp();

            result.success = true;
            result.message = org.daemoxcp.mail.i18n.I18n.tr("server.sso.installed");
            result.pluginPath = SSO_PLUGIN_PATH;
            LOGGER.fine("[SSO] Plugin installation complete");

        } catch (Exception e) {
            result.success = false;
            result.error = org.daemoxcp.mail.i18n.I18n.tr("server.sso.installFailed", java.util.Map.of("e", org.daemoxcp.mail.util.ErrorText.detail("RoundcubeSsoManager.installPlugin", e)));
            LOGGER.log(java.util.logging.Level.WARNING, "[SSO] Plugin installation failed", e);
        }

        return result;
    }

    /**
     * The plugin's folder and its two files under plugins, each written whole with its owner and permissions from the
     * start and never through a link (RootOnlyPath): the folder root's, 0755; the code root's, 0644, so that whoever
     * runs as the webmail cannot change it; the configuration, with the tokens' key and the vault's, root's and of
     * the group Roundcube's PHP runs with (roundcube, www before RoundcubeUser's migration), 0640. Until 14/12/2026
     * they were written with the process's umask and closed afterwards by a shell: for that moment the configuration
     * could be read by everyone. A folder that anyone but root can change makes it fail, with nothing written.
     */
    static void writePluginFiles(Path plugins, String php, String config, String group) throws IOException {
        Path dir = org.daemoxcp.mail.security.RootOnlyPath.folders(plugins, PLUGIN);
        java.nio.file.attribute.UserPrincipalLookupService names = dir.getFileSystem().getUserPrincipalLookupService();
        java.nio.file.attribute.UserPrincipal root = names.lookupPrincipalByName("root");
        org.daemoxcp.mail.security.RootOnlyPath.replace(dir, PLUGIN + ".php", php.getBytes(StandardCharsets.UTF_8), root,
                names.lookupPrincipalByGroupName("wheel"), java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
        org.daemoxcp.mail.security.RootOnlyPath.replace(dir, "config.inc.php", config.getBytes(StandardCharsets.UTF_8), root,
                names.lookupPrincipalByGroupName(group), java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
    }

    /**
     * Generate Roundcube SSO plugin PHP code
     * Uses master user authentication for admin SSO access
     */
    public static String generatePluginPhp() {
        // The name of the header with the key goes in afterwards: inside a text block a " + ... + " stays written
        // as it is, and that happened with the rename of 2026-11-17 (b287bcbd): Guzzle refused the header and
        // the copy into the vault after a webmail login no longer started.
        return """
<?php
/**
 * DaemoxCP Mail SSO Plugin for Roundcube
 * Auto-login users from DaemoxCP Mail with encrypted tokens
 * Uses Dovecot master user for authentication
 */
class daemoxcp_mail_sso extends rcube_plugin
{
    public $task = 'login|mail';
    private $sso_user = null;
    private $sso_pass = null;

    function init()
    {
        $this->load_config();
        $this->add_hook('startup', array($this, 'startup'));
        $this->add_hook('authenticate', array($this, 'authenticate'));
        $this->add_hook('login_after', array($this, 'login_after'));
    }

    /**
     * After a login with the mailbox's own password (not the panel's master-user login), the
     * panel stores the encrypted copy of that password if it is missing or out of date, so the
     * password can always be shown in the panel. It is asked first, with the mailbox's name alone,
     * whether it needs it: the password leaves the webmail only then. The panel checks it against
     * the bcrypt hash first. If the panel does not answer, the login goes on as usual.
     */
    function login_after($args)
    {
        if ($this->sso_user) {
            return $args;
        }
        $rcmail = rcmail::get_instance();
        $url = $rcmail->config->get('daemoxcp_mail_vault_url');
        $key = $rcmail->config->get('daemoxcp_mail_vault_key');
        $user = $rcmail->get_user_name();
        $pass = $rcmail->get_user_password();
        if (empty($url) || empty($key) || empty($user) || !is_string($pass) || $pass === '' || strpos($user, '*') !== false) {
            return $args;
        }
        try {
            $client = $rcmail->get_http_client(array('verify' => false, 'timeout' => 5, 'http_errors' => false));
            $headers = array('@KEY_HEADER@' => $key);
            $answer = $client->request('POST', $url, array('form_params' => array('user' => $user), 'headers' => $headers));
            if ($answer->getStatusCode() === 200 && trim((string) $answer->getBody()) === 'needed') {
                $client->request('POST', $url, array(
                    'form_params' => array('user' => $user, 'pass' => $pass),
                    'headers' => $headers,
                ));
            }
        } catch (Exception $e) {
            rcube::write_log('errors', 'daemoxcp_mail_sso: DaemoxCP Mail did not answer the password copy request');
        }
        return $args;
    }

    function startup($args)
    {
        $rcmail = rcmail::get_instance();

        // Check for SSO token in URL
        $token = rcube_utils::get_input_value('_sso', rcube_utils::INPUT_GET);

        if ($token) {
            $validation = $this->validate_token($token);

            if ($validation['valid']) {
                // Another mailbox signed in in this browser: out, then in as the token says. Only for a valid token:
                // until 14/12/2026 any link with "_sso=" signed out whoever opened it.
                if ($rcmail->user->ID) {
                    $rcmail->kill_session();
                }
                // Store credentials for authenticate hook
                $this->sso_user = $validation['email'];
                $this->sso_pass = $validation['password'];

                // Force login task
                $args['task'] = 'login';
                $args['action'] = 'login';

                // Set POST values for login form
                $_POST['_user'] = $this->sso_user;
                $_POST['_pass'] = $this->sso_pass;
                $_POST['_task'] = 'login';
                $_POST['_action'] = 'login';
                $_REQUEST['_task'] = 'login';
                $_REQUEST['_action'] = 'login';
            } else {
                error_log('daemoxcp_mail_sso: Token validation failed - ' . ($validation['error'] ?? 'unknown'));
            }
        }

        return $args;
    }

    /**
     * Authenticate hook - inject SSO credentials into login process
     * This is the proper way to do SSO in Roundcube
     */
    function authenticate($args)
    {
        if ($this->sso_user && $this->sso_pass) {
            $args['user'] = $this->sso_user;
            $args['pass'] = $this->sso_pass;
            $args['cookiecheck'] = false;
            $args['valid'] = true;
        }
        return $args;
    }

    /**
     * True the first time a token (its random IV, 12 bytes) is seen, false afterwards: a file named after it, made
     * with "x" (O_CREAT|O_EXCL, atomic even with two requests at once) in Roundcube's temp_dir, a folder of
     * Roundcube's own. Files older than two minutes are of no use (the token lasts 60 seconds) and go.
     */
    private function first_use($iv)
    {
        $dir = rtrim((string) rcmail::get_instance()->config->get('temp_dir'), '/');
        if (!is_dir($dir)) {
            error_log('daemoxcp_mail_sso: no temp_dir to remember the used tokens');
            return false;
        }
        $now = time();
        foreach ((array) glob($dir . '/daemoxcp-sso-*') as $old) {
            if (is_file($old) && $now - (int) @filemtime($old) > 120) {
                @unlink($old);
            }
        }
        $f = @fopen($dir . '/daemoxcp-sso-' . bin2hex($iv), 'x');
        if ($f === false) {
            return false;
        }
        fclose($f);
        return true;
    }

    private function validate_token($token)
    {
        $rcmail = rcmail::get_instance();
        $secret = $rcmail->config->get('daemoxcp_mail_sso_secret');

        if (empty($secret)) {
            error_log('daemoxcp_mail_sso: Secret not configured');
            return array('valid' => false, 'error' => 'SSO not configured');
        }

        try {
            // Base64 URL decode
            $token = str_replace(array('-', '_'), array('+', '/'), $token);
            $padding = 4 - (strlen($token) % 4);
            if ($padding < 4) {
                $token .= str_repeat('=', $padding);
            }
            $combined = base64_decode($token, true);

            if ($combined === false || strlen($combined) < 28) {
                error_log('daemoxcp_mail_sso: Invalid token length: ' . strlen($combined));
                return array('valid' => false, 'error' => 'Invalid token');
            }

            // Extract IV (12 bytes) and encrypted data with tag
            $iv = substr($combined, 0, 12);
            $ciphertext_with_tag = substr($combined, 12);

            // GCM tag is last 16 bytes
            $tag = substr($ciphertext_with_tag, -16);
            $ciphertext = substr($ciphertext_with_tag, 0, -16);

            // Decrypt with AES-256-GCM
            $key = base64_decode($secret);

            $decrypted = openssl_decrypt(
                $ciphertext,
                'aes-256-gcm',
                $key,
                OPENSSL_RAW_DATA,
                $iv,
                $tag
            );

            if ($decrypted === false) {
                error_log('daemoxcp_mail_sso: Decryption failed - ' . openssl_error_string());
                return array('valid' => false, 'error' => 'Decryption failed');
            }

            // Parse JSON format
            $data = json_decode($decrypted, true);

            if (!$data || !isset($data['email']) || !isset($data['timestamp'])) {
                error_log('daemoxcp_mail_sso: Invalid token content');
                return array('valid' => false, 'error' => 'Invalid token format');
            }

            // Check expiry (60 seconds)
            if (time() - intval($data['timestamp']) > 60) {
                error_log('daemoxcp_mail_sso: Token expired');
                return array('valid' => false, 'error' => 'Token expired');
            }

            // Once only: the token is in the address, so in the browser's history and in the web server's log
            if (!$this->first_use($iv)) {
                error_log('daemoxcp_mail_sso: Token already used');
                return array('valid' => false, 'error' => 'Token already used');
            }

            $email = $data['email'];
            $password = isset($data['password']) ? $data['password'] : '';
            $master_user = isset($data['master_user']) ? $data['master_user'] : '';

            // If master user is provided, use master authentication
            if (!empty($master_user) && !empty($password)) {
                $login_user = $email . '*' . $master_user;
                return array(
                    'valid' => true,
                    'email' => $login_user,
                    'password' => $password
                );
            }

            // Direct password login
            if (!empty($password)) {
                return array(
                    'valid' => true,
                    'email' => $email,
                    'password' => $password
                );
            }

            error_log('daemoxcp_mail_sso: Empty password in token');
            return array('valid' => false, 'error' => 'Empty password');

        } catch (Exception $e) {
            error_log('daemoxcp_mail_sso: Exception - ' . $e->getMessage());
            return array('valid' => false, 'error' => $e->getMessage());
        }
    }
}
""".replace("@KEY_HEADER@", WebmailPasswordConfig.KEY_HEADER);
    }

    /**
     * Generate plugin config with shared secret
     */
    private String generatePluginConfig() {
        String base64Secret = Base64.getEncoder().encodeToString(secretKey.getEncoded());
        String vault = panelPort > 0
                ? "$config['daemoxcp_mail_vault_url'] = 'https://127.0.0.1:" + panelPort + WebmailPasswordConfig.VAULT_PATH + "';\n"
                  + "$config['daemoxcp_mail_vault_key'] = '" + org.daemoxcp.mail.security.PanelSecrets.webmailKey() + "';\n"
                : "";
        return String.format("""
<?php
// DaemoxCP Mail SSO Configuration
// Part of DaemoxCP Mail, like its own program: it is put back as it was at each start.

$config['daemoxcp_mail_sso_secret'] = '%s';
$config['daemoxcp_mail_sso_enabled'] = true;
$config['daemoxcp_mail_sso_token_expiry'] = %d;
""", base64Secret, TOKEN_EXPIRY_SECONDS) + vault;
    }

    /** config.inc.php with the plugins turned on, and the change of the password that goes through the panel; the same text when it is so. */
    public String configured(String config) {
        String next = withPlugin(config);
        return panelPort > 0 ? WebmailPasswordConfig.apply(next, panelPort, org.daemoxcp.mail.security.PanelSecrets.webmailKey()) : next;
    }

    /** What a way back to a panel of before 1.1.0 left of the panel's lines there: taken away before anybody asks who wrote them. */
    public static void withoutLeftover() {
        try {
            WebmailPasswordConfig.withoutLeftover(Paths.get(ROUNDCUBE_CONFIG));
        } catch (Exception e) {
            LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(e), "[SSO] the lines an older panel left were not taken away: " + e.getMessage());
        }
    }

    /** The same, written. Never an error of its own: said in the log. */
    public void configure() {
        try {
            enablePluginInConfig();
            if (panelPort > 0 && WebmailPasswordConfig.ensure(Paths.get(ROUNDCUBE_CONFIG), panelPort, org.daemoxcp.mail.security.PanelSecrets.webmailKey())) reloadPhp();
        } catch (Exception e) {
            LOGGER.warning("[SSO] Roundcube's configuration was not brought up to date: " + e.getMessage());
        }
    }

    private static void reloadPhp() { org.daemoxcp.mail.util.Shell.run(Duration.ofSeconds(60), "service", "php_fpm", "reload"); }

    private void enablePluginInConfig() throws Exception {
        Path configPath = Paths.get(ROUNDCUBE_CONFIG);
        if (!Files.exists(configPath)) {
            throw new Exception("Roundcube config not found");
        }
        String before = FileText.read(configPath), config = withPlugin(before);
        if (config.equals(before)) LOGGER.fine("[SSO] Plugin already enabled in config");
        else replaceKeepingRights(configPath, config);
    }

    /** config.inc.php with the panel's plugin in the list of plugins; the same text when it is there. Pure. */
    static String withPlugin(String config) {
        // The plugin with the previous name in the plugin list: it becomes the current one, in the same place.
        for (String old : org.daemoxcp.mail.system.LegacyNames.oldNamesOf("roundcubePlugin", PLUGIN))
            config = config.replace("'" + old + "'", "'" + PLUGIN + "'");
        if (config.contains(PLUGIN)) return config;
        if (!config.contains("$config['plugins']"))
            return config + "\n\n// DaemoxCP Mail SSO Plugin\n$config['plugins'] = ['" + PLUGIN + "'];\n";
        // Both forms: $config['plugins'] = [ ... and = array( ..., with the first name on the same line or on the next one
        if (config.contains("['plugins'] = ["))
            return config.replaceFirst("(\\$config\\['plugins'\\]\\s*=\\s*\\[)", "$1\n    '" + PLUGIN + "',");
        String next = config.replaceFirst("(\\$config\\['plugins'\\]\\s*=\\s*array\\()'", "$1'" + PLUGIN + "', '");
        return next.contains(PLUGIN) ? next
                : next.replaceFirst("(\\$config\\['plugins'\\]\\s*=\\s*array\\()", "$1'" + PLUGIN + "', ");
    }

    /**
     * Roundcube's configuration (it holds its database's password) written whole, with the owner, group and
     * permissions it has, never through a link (RootOnlyPath): PHP reads either the old one or the new one. Until
     * 14/12/2026 it was rewritten in place.
     */
    private static void replaceKeepingRights(Path file, String text) throws IOException {
        java.nio.file.attribute.PosixFileAttributes now = Files.readAttributes(file,
                java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!now.isRegularFile()) throw new IOException(file + " is not a file");
        org.daemoxcp.mail.security.RootOnlyPath.replace(file.getParent(), file.getFileName().toString(),
                FileText.bytes(text), now.owner(), now.group(), now.permissions());
    }

    /**
     * Check if SSO is configured
     */
    public SsoStatus getStatus() {
        SsoStatus status = new SsoStatus();

        try {
            // Check Roundcube installation
            status.roundcubeInstalled = Files.exists(Paths.get(ROUNDCUBE_PATH));
            status.roundcubePath = ROUNDCUBE_PATH;

            // Check plugin installation
            status.pluginInstalled = Files.exists(Paths.get(SSO_PLUGIN_PATH, "daemoxcp_mail_sso.php"));
            status.pluginPath = SSO_PLUGIN_PATH;

            // Check secret file
            status.secretConfigured = Files.exists(Paths.get(SSO_SECRET_FILE));

            // Check if plugin enabled in config
            if (Files.exists(Paths.get(ROUNDCUBE_CONFIG))) {
                String config = FileText.read(Paths.get(ROUNDCUBE_CONFIG));
                status.pluginEnabled = config.contains("daemoxcp_mail_sso");
            }

            status.configured = status.roundcubeInstalled &&
                               status.pluginInstalled &&
                               status.secretConfigured &&
                               status.pluginEnabled;

            status.roundcubeUrl = roundcubeUrl;

        } catch (Exception e) {
            status.error = org.daemoxcp.mail.util.ErrorText.detail("RoundcubeSsoManager", e);
        }

        return status;
    }

    // Result classes
    public static class SsoToken {
        public boolean success;
        public String token;
        public String redirectUrl;
        public long expiresAt;
        public String error;
    }

    public static class InstallResult {
        public boolean success;
        public String message;
        public String pluginPath;
        public String error;
    }

    public static class SsoStatus {
        public boolean configured;
        public boolean roundcubeInstalled;
        public String roundcubePath;
        public boolean pluginInstalled;
        public String pluginPath;
        public boolean secretConfigured;
        public boolean pluginEnabled;
        public String roundcubeUrl;
        public String error;
    }
}
