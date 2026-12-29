package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.integration.RoundcubeSsoManager;
import org.daemoxcp.mail.integration.SieveGenerator;
import org.daemoxcp.mail.scripts.DovecotConfig;
import org.daemoxcp.mail.security.BanPlaces;
import org.daemoxcp.mail.system.HandEdits.Place;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.logging.Logger;

/**
 * Everything in the server's configuration that the panel looks after by itself, one place at a time: where it is, what is
 * written there, what the panel wants, how it writes it. At every start each one goes through {@link HandEdits#tend}: what an
 * administrator changed by hand stays, and the page shows it.
 */
public final class HandPlaces {

    private static final Logger LOGGER = Logger.getLogger(HandPlaces.class.getName());

    /** The last version of the panel that wrote these again at every start, the same as today. */
    private static final String BEFORE = "1.0.9";

    private static final Path MAIN_CF = Path.of("/usr/local/etc/postfix/main.cf"), MASTER_CF = Path.of("/usr/local/etc/postfix/master.cf");
    private static final Path CONF_D = Path.of(DovecotAuthWorker.CONF_D), DOVECOT_CONF = Path.of(Pop3.DOVECOT_CONF);
    private static final Path WEBMAIL_CONFIG = RoundcubeCipher.CONFIG;

    static {
        // Where the updates of the panel keep the jar of before: beside its folder.
        Path here = Path.of("").toAbsolutePath().getParent();
        if (here != null) HandEdits.previous = () -> HandEdits.before(here, "panel-upgrade-");
    }

    private HandPlaces() {}

    // ===================== Postfix =====================

    static Place vrfy() {
        return setting("vrfy", PostfixVrfy.SETTING, v -> PostfixVrfy.needed(v) ? "yes" : v, PostfixVrfy::ensureAtBoot);
    }

    static Place port25() {
        return Place.part("port25", MAIN_CF, () -> postfix() ? askedAt(false) : null, () -> postfix() ? askedAt(true) : null, PostfixSubmissionAuth::ensureAtBoot)
                .since(BEFORE).in(MAIN_CF + ", " + MASTER_CF.getFileName(), MAIN_CF, MASTER_CF)
                // Only once 587 and 465 ask for the password by themselves: otherwise nobody could send any more
                .before(PostfixSubmissionAuth::sendingPortsAsk).service("postfix");
    }

    /** Where a mailbox's password is asked for: main.cf's word, for port 25, and master.cf's for each sending port that is there; as they are, or as the panel wants them. */
    private static String askedAt(boolean wanted) throws IOException {
        String main = value(PostfixSubmissionAuth.SETTING);
        StringBuilder sending = new StringBuilder();
        int there = 0;
        for (String port : PostfixSubmissionAuth.SENDING) {
            if (own("-M", port).isEmpty()) continue;   // taken away by hand: nothing to ask of it
            there++;
            String now = own("-Ph", port + "/" + PostfixSubmissionAuth.SETTING), v = wanted && !now.equalsIgnoreCase("yes") ? "yes" : now;
            if (!v.isEmpty()) sending.append('\n').append(line(port + "/" + PostfixSubmissionAuth.SETTING, v));
        }
        boolean off = wanted && there == PostfixSubmissionAuth.SENDING.size() && !main.equalsIgnoreCase("no");
        return line(PostfixSubmissionAuth.SETTING, off ? "no" : main) + sending;
    }

    static Place dane() {
        return Place.part("dane", MAIN_CF, () -> !postfix() ? null : (written(PostfixDane.LEVEL, "dane") + "\n" + written(PostfixDane.DNS, "dnssec")).strip(),
                () -> {
                    if (!postfix()) return null;
                    String level = value(PostfixDane.LEVEL), dns = value(PostfixDane.DNS);
                    boolean ready = PostfixDane.localResolver(HandEdits.text(Path.of("/etc/resolv.conf"))) && PostfixDane.validates();
                    return level.equals("dane") && dns.equals("dnssec") || ready ? line(PostfixDane.LEVEL, "dane") + "\n" + line(PostfixDane.DNS, "dnssec") : null;
                }, PostfixDane::ensureAtBoot).before(() -> postconf("-X", PostfixDane.LEVEL, PostfixDane.DNS)).service("postfix");   // the repair itself leaves a value that is not Postfix's own
    }

    static Place limits() {
        return setting("limits", "smtpd_data_restrictions", v -> SendingLimits.answering() ? SendingLimits.withPolicy(v) : null, SendingLimits::ensurePostfix);
    }

    static Place quotaCheck() {
        String name = "smtpd_recipient_restrictions";
        return setting("quota-check", name, v -> !Files.exists(DovecotQuota.QUOTA) ? null : or(DovecotQuota.withPolicy(v), DovecotQuota.withPolicy(DovecotQuota.RECIPIENT)),
                DovecotQuota::ensurePostfix)
                .before(() -> { if (DovecotQuota.withPolicy(value(name)) == null) postconf("-e", name + " = " + DovecotQuota.RECIPIENT); }).service("postfix");
    }

    static Place addressMap() {
        return Place.part("address-map", MAIN_CF, () -> {
            Path dir = panelsPostfix();
            return dir == null ? null : line("virtual_alias_maps", tables(value("virtual_alias_maps"))) + "\n" + there(dir.resolve(MailboxAddressMap.FILE));
        }, () -> {
            Path dir = panelsPostfix();
            // From a table of the aliases that is somebody's own, the panel cannot make its second one: that one is as it is
            String map = dir == null ? null : or(MailboxAddressMap.mapText(HandEdits.text(dir.resolve(MailboxAddressMap.ALIASES))), there(dir.resolve(MailboxAddressMap.FILE)));
            return map == null ? null : line("virtual_alias_maps", "mysql:" + dir + "/" + MailboxAddressMap.ALIASES + ", mysql:" + dir + "/" + MailboxAddressMap.FILE) + "\n" + map;
        }, MailboxAddressMap::ensureAtBoot).in(MAIN_CF + ", " + MailboxAddressMap.FILE, MAIN_CF, MAIN_CF.resolveSibling(MailboxAddressMap.FILE))
                .before(() -> postconf("-e", "virtual_alias_maps = mysql:" + panelsPostfix() + "/" + MailboxAddressMap.ALIASES)).service("postfix").since(BEFORE);
    }

    static Place senderMap() {
        List<String> services = SenderLoginMap.SUBMISSION_SERVICES;
        return Place.part("sender-map", MAIN_CF, () -> {
            Path dir = panelsPostfix();
            return dir == null ? null : line("smtpd_sender_login_maps", tables(value("smtpd_sender_login_maps"))) + "\n"
                    + line("smtpd_sender_restrictions", tables(value("smtpd_sender_restrictions"))) + "\n"
                    + line(services.get(0) + "/smtpd_sender_restrictions", tables(SenderLoginMap.masterSetting(services.get(0)))) + "\n"
                    + line(services.get(1) + "/smtpd_sender_restrictions", tables(SenderLoginMap.masterSetting(services.get(1)))) + "\n"
                    + there(dir.resolve(SenderLoginMap.FILE));
        }, () -> {
            Path dir = panelsPostfix();
            String map = dir == null ? null : or(MailboxAddressMap.mapText(HandEdits.text(dir.resolve(MailboxAddressMap.ALIASES)), SenderLoginMap.QUERY), there(dir.resolve(SenderLoginMap.FILE)));
            String port = String.join(", ", SenderLoginMap.WANTED_SENDER);
            return map == null ? null : line("smtpd_sender_login_maps", "mysql:" + dir + "/" + SenderLoginMap.FILE) + "\n"
                    + line("smtpd_sender_restrictions", String.join(", ", SenderLoginMap.PANEL_SENDER)) + "\n"
                    + line(services.get(0) + "/smtpd_sender_restrictions", port) + "\n" + line(services.get(1) + "/smtpd_sender_restrictions", port) + "\n" + map;
        }, SenderLoginMap::ensureAtBoot).in(MAIN_CF + ", " + MASTER_CF.getFileName() + ", " + SenderLoginMap.FILE, MAIN_CF, MASTER_CF, MAIN_CF.resolveSibling(SenderLoginMap.FILE))
                .before(() -> {
                    postconf("-X", "smtpd_sender_login_maps");
                    postconf("-e", "smtpd_sender_restrictions = " + String.join(", ", SenderLoginMap.PANEL_SENDER));
                    for (String s : services) if (!SenderLoginMap.masterSetting(s).isEmpty()) postconf("-PX", s + "/smtpd_sender_restrictions");
                }).service("postfix").since(BEFORE);
    }

    /** Which program sendmail(8) is. */
    static Place systemMail() {
        Path file = Path.of(LocalMtaRepair.MAILER_CONF);
        return Place.part("system-mail", file, () -> {
            String t = HandEdits.text(file);
            return t == null ? null : t.lines().map(String::strip).filter(l -> l.matches("sendmail\\s.*")).map(l -> l.replaceAll("\\s+", " ")).findFirst().orElse("");
        }, () -> LocalMtaRepair.wanted() ? "sendmail " + LocalMtaRepair.POSTFIX_SENDMAIL : null, LocalMtaRepair::ensureAtBoot).since(BEFORE);
    }

    // ===================== Dovecot =====================

    static Place authWorker() {
        return Place.part("auth-worker", CONF_D.resolve(DovecotAuthWorker.FILE_NAME), () -> workerUser(false), () -> workerUser(true), DovecotAuthWorker::ensureAtBoot).since(BEFORE);
    }

    private static String workerUser(boolean wanted) {
        String user = DovecotAuthWorker.user(wanted);
        return user == null ? null : "service auth-worker { user = " + user + " }";
    }

    static Place sockets() {
        return Place.whole("sockets", CONF_D.resolve(DovecotSockets.FILE_NAME), () -> dovecot24() ? DovecotSockets.fileContent() : null, DovecotSockets::ensureAtBoot).since(BEFORE);
    }

    static Place manageSieve() {
        return Place.whole("managesieve", CONF_D.resolve(ManageSieveLocal.FILE_NAME), () -> dovecot() == null || !dovecot().contains("managesieve-login") ? null
                : ManageSieveLocal.fileContent(dovecot24()), ManageSieveLocal::ensureAtBoot).since(BEFORE);
    }

    static Place specialFolders() {
        Path file = CONF_D.resolve(SpecialFolders.FILE_NAME);
        return Place.part("special-folders", file, () -> both(file, SpecialFolders.SCRIPT), () -> {
            String conf = dovecot();
            boolean v24 = dovecot24();
            return conf == null || !SpecialFolders.panelSieve(conf, v24) || SpecialFolders.otherNamespace(conf, Files.exists(file)) ? null
                    : SpecialFolders.fileContent(v24) + SpecialFolders.scriptContent();
        }, SpecialFolders::ensureAtBoot).in(file + ", " + SpecialFolders.SCRIPT, file, SpecialFolders.SCRIPT).since(BEFORE);
    }

    static Place learn() {
        Path conf = SpamLearning.conf(), spam = SpamLearning.spamScriptPath(), ham = SpamLearning.hamScriptPath(), program = SpamLearning.program();
        return Place.part("learn", conf, () -> both(conf, spam, ham, program),
                () -> dovecot24() && Files.isRegularFile(CONF_D.resolve(SpecialFolders.FILE_NAME))
                        ? SpamLearning.confContent() + SpamLearning.spamScript() + SpamLearning.hamScript() + SpamLearning.programContent() : null,
                SpamLearning::ensureAtBoot).in(conf + ", " + spam + ", " + ham + ", " + program, conf, spam, ham, program).away(conf).since(BEFORE);
    }

    static Place quota() {
        return Place.part("quota", DovecotQuota.QUOTA, () -> !dovecot24() ? null : EnglishComments.english(both(DovecotQuota.QUOTA, DovecotQuota.AUTH_SQL)), () -> {
            String now = !dovecot24() ? null : EnglishComments.english(HandEdits.text(DovecotQuota.AUTH_SQL)), sql = DovecotQuota.withQuotaUserdb(now);
            return now == null ? null : DovecotConfig.QUOTA_FILE + or(sql, now + "\n" + DovecotConfig.QUOTA_USERDB);   // one of somebody's own: shown, and the button says it cannot write there
        }, DovecotQuota::ensureAtBoot).in(DovecotQuota.QUOTA + ", " + DovecotQuota.AUTH_SQL, DovecotQuota.QUOTA, DovecotQuota.AUTH_SQL).since(BEFORE);
    }

    /** A choice of the Settings page: written by hand, the page follows it. */
    static Place pop3() {
        return Place.part("pop3", DOVECOT_CONF, () -> Pop3.line(HandEdits.text(DOVECOT_CONF)), () -> {
            String now = HandEdits.text(DOVECOT_CONF), next = Pop3.withPop3(now, Pop3.wanted());
            return Pop3.line(next == null ? now : next);
        }, Pop3::ensureAtBoot).follow(Pop3::fromFile).since(BEFORE);
    }

    static Place mailGroup() {
        return Place.change("mail-group", DOVECOT_CONF, orSame(DovecotPrivilegedGroup::migrated), DovecotPrivilegedGroup::ensureAtBoot).since(BEFORE);
    }

    /** The choice of the Settings page for IPv4 and IPv6: once it is made. */
    static Place families() {
        return Place.part("families", MAIN_CF, () -> IpFamily.lines(false), () -> IpFamily.lines(true), IpFamily::ensureAtBoot)
                .in(MAIN_CF + ", " + DOVECOT_CONF + ", " + NginxMain.conf, MAIN_CF, DOVECOT_CONF, NginxMain.conf).since(BEFORE);
    }

    // ===================== nginx =====================

    static Place nginx() {
        return Place.change("nginx", NginxMain.conf, NginxMain::panels, () -> NginxMain.ensure(true)).before(NginxMain::takeOver).since(BEFORE);
    }

    static Place nginxVisitors() {
        return Place.change("nginx-visitors", NginxMain.conf, t -> NginxMain.hardened(t, false), () -> NginxMain.ensure(false));
    }

    static Place realIp() {
        return Place.whole("realip", NginxRealIp.file, NginxRealIp::wanted, NginxRealIp::ensureAtBoot);
    }

    /** The port the mail programs' settings are asked to: in whichever file nginx reads. */
    static Place panelPort() {
        return Place.part("panel-port", NginxMain.conf, () -> PanelProxy.lines(false), () -> PanelProxy.lines(true), PanelProxy::ensureAtBoot)
                .in("nginx", NginxMain.conf).since(BEFORE);
    }

    /** The site of port 443; null when nginx does not read one of the panel's. */
    static Place publicSite() {
        Path file = WebProtection.site();
        return file == null ? null : Place.change("public-site", file, t -> t == null ? null : WebProtection.overLimitSaid(t), WebProtection::overLimitAtBoot);
    }

    static Place policy() {
        Path file = Path.of(WebProtection.POLICY_FILE);
        return Place.whole("mta-sts", file, () -> {
            String host = MtaSts.mailHost(), mode = MtaSts.currentMode();
            return host == null || host.isBlank() || !Files.isRegularFile(file) ? null : MtaSts.policy(host, mode, MtaSts.recommendedMaxAge(mode));
        }, WebProtection::policyAtBoot).away().follow(MtaSts::fromFile).since(BEFORE);
    }

    // ===================== the rest =====================

    static Place mysql() {
        return Place.change("mysql-listen", MysqlListen.myCnf, t -> Files.isExecutable(Path.of(MysqlListen.MYSQLD)) ? MysqlListen.panels(t) : t,
                MysqlListen::ensureAtBoot).before(MysqlListen::takeOver).since(BEFORE);
    }

    static Place syslog() {
        return Place.part("syslog", Path.of("/etc/rc.conf"), () -> inRcConf("syslogd_flags") || SyslogNetwork.closed(rc("syslogd_flags")) ? "syslogd_flags=\"" + rc("syslogd_flags") + "\"" : "",
                () -> SyslogNetwork.confLines().stream().anyMatch(l -> SyslogNetwork.FORWARD.matcher(l).find()) ? null
                        : "syslogd_flags=\"" + (SyslogNetwork.closed(rc("syslogd_flags")) ? rc("syslogd_flags") : "-ss") + "\"",
                SyslogNetwork::ensureAtBoot).before(() -> Shell.run(Duration.ofSeconds(10), "sysrc", "syslogd_flags=-s")).service("syslogd").since(BEFORE);
    }

    static Place rspamdUser() {
        return Place.part("rspamd-user", Path.of("/etc/rc.conf"), () -> rspamd() && !rc("rspamd_user").isEmpty() ? "rspamd_user=\"" + rc("rspamd_user") + "\"" : null,
                () -> rspamd() && RspamdUser.looksAfter(rc("rspamd_user"), RspamdUser.mainUser()) ? "rspamd_user=\"" + RspamdUser.USER + "\"" : null,
                RspamdUser::ensureAtBoot).before(RspamdUser::takeOver).since(BEFORE);
    }

    static Place redis() {
        Path conf = RedisSocket.REDIS_CONF, rspamd = RedisSocket.RSPAMD_REDIS;
        return Place.part("redis", conf, () -> {
            String t = EnglishComments.english(HandEdits.text(conf)), r = HandEdits.text(rspamd);
            return t == null || r == null ? null : RedisSocket.lines(t) + r;
        }, () -> HandEdits.text(conf) == null || HandEdits.text(rspamd) == null ? null : RedisSocket.FINAL + RedisSocket.NEW_RSPAMD,
                RedisSocket::ensureAtBoot).in(conf + ", " + rspamd, conf, rspamd).before(RedisSocket::takeOver).restarted("redis").since(BEFORE);
    }

    static Place clamd() {
        Path conf = ClamdSocket.CLAMD_CONF;
        return Place.part("clamd", conf, () -> ClamdSocket.lines(HandEdits.text(conf)), () -> HandEdits.text(conf) == null ? null : ClamdSocket.LINES, ClamdSocket::ensureAtBoot)
                .before(() -> org.daemoxcp.mail.util.WholeFile.write(conf, ClamdSocket.withoutLines(HandEdits.text(conf)))).restarted("clamav_clamd").since(BEFORE);
    }

    /** The password the panel asks Rspamd with: the file is another at every new one, so what is looked at is whether it works. */
    static Place controller() {
        Path file = RspamdController.OVERRIDE;
        return Place.whole("rspamd-controller", file, () -> {
            if (!rspamd()) return null;
            String now = HandEdits.text(file);
            return RspamdController.right(now) ? now : RspamdController.text("\u2026");
        }, RspamdController::ensureAtBoot).since(BEFORE);
    }

    static Place headerFrom() {
        return Place.whole("header-from", HeaderFromCheck.DIR.resolve(HeaderFromCheck.FILE_NAME), () -> {
            String proxy = HandEdits.text(HeaderFromCheck.PROXY);
            return rspamd() && proxy != null && HeaderFromCheck.MILTER.matcher(proxy).find() ? HeaderFromCheck.content() : null;
        }, HeaderFromCheck::ensureAtBoot).since(BEFORE);
    }

    private static final Path ANTIVIRUS = Path.of("/usr/local/etc/rspamd/local.d/antivirus.conf");
    /** The installation writes it, and a button of the antivirus page. */
    public static final String ANTIVIRUS_TEXT = """
            # Written by DaemoxCP Mail: Rspamd has the mail looked at by ClamAV.
            clamav {
              action = "reject";
              symbol = "CLAM_VIRUS";
              type = "clamav";
              servers = "/var/run/clamav/clamd.sock";
              scan_mime_parts = true;
              scan_text_mime = false;
              scan_image_mime = false;
            }
            """;

    /**
     * What the panel wants there, null without the file. Up to 1.0.9 the installation and the button wrote the same settings in
     * two other ways, without Rspamd's own defaults or with another first line: those stay, and are nobody's by hand. Pure.
     */
    static String antivirusWanted(String now) {
        if (now == null) return null;
        String settings = ANTIVIRUS_TEXT.substring(ANTIVIRUS_TEXT.indexOf('\n') + 1);
        boolean before = now.equals("# Managed by DaemoxCP Mail: Rspamd \u2192 ClamAV\n" + settings) || now.equals(settings.replaceAll("(?m)^  scan_.*\n", ""));
        return before ? now : ANTIVIRUS_TEXT;
    }

    /** Written by the installation and by a button of the antivirus page, never at a start. */
    public static Place antivirus() {
        return Place.whole("antivirus", ANTIVIRUS, () -> rspamd() ? antivirusWanted(HandEdits.text(ANTIVIRUS)) : null, () -> {
            try {
                writeAntivirus();
                Shell.run(Duration.ofSeconds(120), "service", "rspamd", "reload");
            } catch (IOException e) {
                LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(e), "[HandPlaces] " + ANTIVIRUS + " not written: " + e.getMessage());
            }
        }).away().shownOnly().since(BEFORE);
    }

    public static void writeAntivirus() throws IOException {
        Files.createDirectories(ANTIVIRUS.getParent());
        if (Files.exists(ANTIVIRUS)) ConfigBackups.copy(ANTIVIRUS);
        org.daemoxcp.mail.util.WholeFile.write(ANTIVIRUS, ANTIVIRUS_TEXT);
        HandEdits.settle(List.of(antivirus()));
    }

    static Place phpIni() {
        return Place.whole("php-ini", PhpHardening.PHP_INI, () -> Files.isDirectory(Path.of(RoundcubeUser.ROUNDCUBE_DIR)) ? PhpHardening.INI : null, PhpHardening::ensureAtBoot)
                .service("php_fpm").since(BEFORE);
    }

    static Place phpPool() {
        Path pool = PhpHardening.POOL, conf = Path.of(PhpFpmMaster.FPM_CONF);
        return Place.part("php-pool", pool, () -> PhpFpmMaster.lines(false), () -> PhpFpmMaster.lines(true), PhpFpmMaster::ensureAtBoot).in(pool + ", " + conf, pool, conf)
                .before(PhpFpmMaster::takeOver).service("php_fpm").since(BEFORE);
    }

    static Place webmailCipher() {
        return Place.part("webmail-cipher", WEBMAIL_CONFIG, () -> cipher(false), () -> cipher(true), () -> RoundcubeCipher.ensureAtBoot(sso()))
                .before(() -> org.daemoxcp.mail.util.WholeFile.write(WEBMAIL_CONFIG, RoundcubeCipher.unset(HandEdits.text(WEBMAIL_CONFIG)))).since(BEFORE);
    }

    private static String cipher(boolean wanted) throws IOException {
        String t = HandEdits.text(WEBMAIL_CONFIG);
        if (t == null) return null;
        String now = t.lines().filter(l -> RoundcubeCipher.CIPHER.matcher(l).find()).findFirst().orElse("");
        return !wanted ? now : now.isEmpty() && !RoundcubeCipher.DES_KEY.matcher(t).find() ? null : "$config['cipher_method'] = '" + RoundcubeCipher.METHOD + "';";
    }

    static Place webmailName() {
        return Place.change("webmail-name", WEBMAIL_CONFIG, t -> t == null ? null : RoundcubeWelcome.panels(t), RoundcubeWelcome::ensureAtBoot).before(RoundcubeWelcome::takeOver);
    }

    /** The panel's two plugins turned on, and the change of the password that goes through the panel. */
    static Place webmailPlugins() {
        return Place.change("webmail-plugins", WEBMAIL_CONFIG, t -> t == null || sso() == null ? t : sso().configured(t), () -> { if (sso() != null) sso().configure(); }).since(BEFORE);
    }

    /** A mailbox's rules file. */
    public static Place filters(int id, String email) {
        SieveGenerator g = sieve();
        Path file = Path.of(SieveGenerator.SIEVE_DIR, email.replaceFirst(".*@", ""), email.replaceFirst("@.*", ""), SieveGenerator.SCRIPT);
        return Place.part("filters-" + id, file, () -> g == null ? null : g.getSieveScript(email), () -> {
            String wanted = rules(g, id, email);
            return wanted == null || wanted.equals(SieveGenerator.REQUIRE) && !Files.exists(file) ? null : wanted;
        }, () -> {
            String wanted = rules(g, id, email);
            if (wanted != null) g.saveSieveScript(email, wanted);
        }).away(file).since(BEFORE);
    }

    /** The rules as the panel writes them: sievec is asked only when the file says something else. */
    private static String rules(SieveGenerator g, int id, String email) {
        if (g == null || Main.mailDatabase == null) return null;
        String all = g.generateSieveScript(id, Main.mailDatabase.mailRuleStore);
        return all == null || all.equals(g.getSieveScript(email)) ? all : g.acceptedScript(id, Main.mailDatabase.mailRuleStore, new ArrayList<>());
    }

    // ===================== all together =====================

    private static final Map<String, java.util.function.Supplier<Place>> PLACES = new java.util.LinkedHashMap<>();

    static {
        PLACES.put("vrfy", HandPlaces::vrfy);
        PLACES.put("port25", HandPlaces::port25);
        PLACES.put("dane", HandPlaces::dane);
        PLACES.put("limits", HandPlaces::limits);
        PLACES.put("quota-check", HandPlaces::quotaCheck);
        PLACES.put("address-map", HandPlaces::addressMap);
        PLACES.put("sender-map", HandPlaces::senderMap);
        PLACES.put("system-mail", HandPlaces::systemMail);
        PLACES.put("auth-worker", HandPlaces::authWorker);
        PLACES.put("sockets", HandPlaces::sockets);
        PLACES.put("managesieve", HandPlaces::manageSieve);
        PLACES.put("special-folders", HandPlaces::specialFolders);
        PLACES.put("learn", HandPlaces::learn);
        PLACES.put("quota", HandPlaces::quota);
        PLACES.put("pop3", HandPlaces::pop3);
        PLACES.put("mail-group", HandPlaces::mailGroup);
        PLACES.put("families", HandPlaces::families);
        PLACES.put("nginx", HandPlaces::nginx);
        PLACES.put("nginx-visitors", HandPlaces::nginxVisitors);
        PLACES.put("realip", HandPlaces::realIp);
        PLACES.put("panel-port", HandPlaces::panelPort);
        PLACES.put("mta-sts", HandPlaces::policy);
        PLACES.put("mysql-listen", HandPlaces::mysql);
        PLACES.put("syslog", HandPlaces::syslog);
        PLACES.put("rspamd-user", HandPlaces::rspamdUser);
        PLACES.put("redis", HandPlaces::redis);
        PLACES.put("clamd", HandPlaces::clamd);
        PLACES.put("rspamd-controller", HandPlaces::controller);
        PLACES.put("header-from", HandPlaces::headerFrom);
        PLACES.put("antivirus", HandPlaces::antivirus);
        PLACES.put("php-ini", HandPlaces::phpIni);
        PLACES.put("php-pool", HandPlaces::phpPool);
        PLACES.put("webmail-cipher", HandPlaces::webmailCipher);
        PLACES.put("webmail-name", HandPlaces::webmailName);
        PLACES.put("webmail-plugins", HandPlaces::webmailPlugins);
        PLACES.put("public-site", HandPlaces::publicSite);
    }

    private static List<Place> filters() {
        List<Place> out = new ArrayList<>();
        if (Main.mailDatabase == null || !Main.mysqlAvailable || sieve == null) return out;
        try {
            for (var m : Main.mailDatabase.mailboxStore.getAllMailboxes())
                if (org.daemoxcp.mail.security.SafeNames.address(m.email)) out.add(filters(m.id, m.email));
        } catch (Exception e) {
            LOGGER.info("[HandPlaces] the mailboxes' rules were not looked at: " + e.getMessage());
        }
        return out;
    }

    /** Every place, as it is to be looked at now. */
    public static List<Place> all() {
        List<Place> out = new ArrayList<>();
        for (var p : PLACES.values()) {
            Place place = p.get();
            if (place != null) out.add(place);
        }
        out.addAll(BanPlaces.all());
        out.addAll(filters());
        return out;
    }

    private static Place named(String id) {
        var one = PLACES.get(id);
        return one != null ? one.get() : all().stream().filter(p -> p.id.equals(id)).findFirst().orElse(null);
    }

    /** At a start: the panel's own writing of this place, unless somebody changed it by hand. */
    public static boolean tend(String id) {
        var one = PLACES.get(id);
        if (one == null) throw new IllegalArgumentException("no place called " + id);
        Place p = one.get();
        return p != null && HandEdits.tend(p);
    }

    /** At a start: the rules of every mailbox. */
    public static void tendFilters() {
        int written = 0;
        for (Place p : filters()) if (HandEdits.tend(p)) written++;
        if (written > 0) LOGGER.info("[HandPlaces] the rules of " + written + " mailbox(es) written again as this version writes them");
    }

    private static JSONArray shown;
    private static long shownAt;

    /** For the pages: what is not as the panel writes it. Looked at again after a minute, or after a change. */
    public static synchronized JSONArray shown() {
        String lang = org.daemoxcp.mail.i18n.I18n.current();
        if (shown == null || System.nanoTime() - shownAt > 60_000_000_000L || !lang.equals(shownIn)) {
            shown = HandEdits.shown(all());
            shownAt = System.nanoTime();
            shownIn = lang;
        }
        return shown;
    }

    private static String shownIn;

    private static synchronized void forget() { shown = null; }

    /** "Leave mine" (use false) or "use the panel's": what the page's answer says. */
    public static JSONObject choose(String id, boolean use) {
        Place p = named(id);
        if (p == null) return new JSONObject().put("success", false).put("error", org.daemoxcp.mail.i18n.I18n.tr("server.badRequest"));
        try {
            String copy = "";
            if (use) copy = HandEdits.use(p);
            else HandEdits.keep(p);
            return new JSONObject().put("success", true).put("copy", copy);
        } catch (Exception e) {
            LOGGER.warning("[HandPlaces] " + p.where() + " (" + id + "): " + e.getMessage());
            return new JSONObject().put("success", false).put("error", org.daemoxcp.mail.i18n.I18n.tr("server.hand.notWritten", Map.of("where", p.where())));
        } finally {
            forget();
        }
    }

    private static boolean waiting;

    /** A little after a change made on a page: what is as the panel wants it is noted as the panel's. */
    public static void soon() {
        forget();
        synchronized (HandPlaces.class) {
            if (waiting) return;
            waiting = true;
        }
        Thread.ofVirtual().name("hand-places").start(() -> {
            try {
                Thread.sleep(Duration.ofSeconds(20));
            } catch (InterruptedException e) {
                return;
            } finally {
                synchronized (HandPlaces.class) { waiting = false; }
            }
            settle();
        });
    }

    /** After a work of the panel's that wrote these files anew. */
    public static void again(String... ids) {
        for (String id : ids) {
            Place p = PLACES.get(id).get();
            if (p != null) HandEdits.again(p);
        }
        forget();
    }

    /** Before a page shows a choice of its own: as it is written in the files. */
    public static void follow(String id) {
        Place p = PLACES.get(id).get();
        if (p != null) HandEdits.follow(p);
    }

    /** Whether a place is somebody's now. */
    public static boolean theirs(String id) {
        Place p = PLACES.get(id).get();
        return p != null && HandEdits.theirs(p);
    }

    /** At the end of a start: every place was looked at, and what differs from now on was changed by somebody. */
    public static void started() {
        if (Main.mysqlAvailable) HandEdits.started(all());
        else HandEdits.settle(all());   // what depends on the database was not looked at: the next start will
        forget();
    }

    /** At the end of the installation. */
    public static void installed() { HandEdits.installed(all()); }

    public static void settle() {
        HandEdits.settle(all());
        forget();
    }

    // ===================== reading =====================

    private static Place setting(String id, String name, UnaryOperator<String> wanted, Runnable repair) {
        return Place.part(id, MAIN_CF, () -> postfix() ? written(name, wanted.apply(value(name))) : null, () -> {
            String w = postfix() ? wanted.apply(value(name)) : null;
            return w == null ? null : line(name, w);
        }, repair).since(BEFORE);
    }

    private static boolean postfix() { return Files.isExecutable(Path.of(PostfixVrfy.POSTCONF)); }

    /** The folder of the panel's Postfix; null when Postfix is not there, or not with the panel's tables. */
    private static Path panelsPostfix() throws IOException {
        if (!postfix()) return null;
        Path dir = Path.of(value("config_directory"));
        return Files.isRegularFile(dir.resolve(MailboxAddressMap.ALIASES)) ? dir : null;
    }

    private static String value(String setting) throws IOException { return postconf("-h", setting); }

    /** What main.cf says of a setting; "" when it says nothing of it and Postfix's own value is not the panel's. */
    private static String written(String name, String panels) throws IOException {
        String v = value(name);
        return v.equals(panels) || !postconf("-n", name).isEmpty() ? line(name, v) : "";
    }

    /** A value of master.cf, "" when it says none: postconf's own messages are not values. */
    private static String own(String... args) {
        try {
            return SenderLoginMap.masterValue(postconf(args));
        } catch (IOException e) {
            return "";
        }
    }

    private static String postconf(String... args) throws IOException {
        List<String> cmd = new ArrayList<>(List.of(PostfixVrfy.POSTCONF));
        cmd.addAll(List.of(args));
        Shell.Result r = Shell.run(Duration.ofSeconds(15), cmd.toArray(String[]::new));
        if (!r.success()) throw new IOException("postconf " + String.join(" ", args) + ": " + r.outputTrim());
        return r.outputTrim();
    }

    private static String line(String name, String value) { return name + " = " + value; }

    private static String tables(String value) { return String.join(", ", MailboxAddressMap.tables(value)); }

    private static String there(Path file) throws IOException { return or(HandEdits.text(file), ""); }

    /** The texts of some files, one after the other; null when none is there. */
    private static String both(Path... files) throws IOException {
        StringBuilder out = new StringBuilder();
        boolean any = false;
        for (Path f : files) {
            String t = HandEdits.text(f);
            any |= t != null;
            out.append(or(t, ""));
        }
        return any ? out.toString() : null;
    }

    private static String or(String text, String other) { return text == null ? other : text; }

    private static UnaryOperator<String> orSame(UnaryOperator<String> change) { return t -> or(change.apply(t), t); }

    private static boolean dovecot24() {
        if (!Files.isExecutable(Path.of(ManageSieveLocal.DOVECOT))) return false;
        Shell.Result v = Shell.run(Duration.ofSeconds(15), ManageSieveLocal.DOVECOT, "--version");
        return v.success() && ManageSieveLocal.is24(v.outputTrim());
    }

    /** Dovecot's configuration as it reads it; null when it is not there or does not read it. */
    private static String dovecot() {
        if (!Files.isExecutable(Path.of(DovecotAuthWorker.DOVECONF))) return null;
        Shell.Result r = Shell.run(Duration.ofSeconds(15), DovecotAuthWorker.DOVECONF, "-n");
        return r.success() ? r.output() : null;
    }

    private static boolean rspamd() { return Files.isExecutable(Path.of("/usr/local/bin/rspamd")); }

    private static String rc(String name) {
        Shell.Result r = Shell.run(Duration.ofSeconds(10), "sysrc", "-n", name);
        return r.success() ? r.outputTrim() : "";
    }

    /** Whether one of the server's own files says it, and not only FreeBSD's defaults. */
    private static boolean inRcConf(String name) {
        Shell.Result r = Shell.run(Duration.ofSeconds(10), "sysrc", "-nF", name);
        return r.success() && !r.outputTrim().startsWith("/etc/defaults/");
    }

    private static volatile RoundcubeSsoManager sso;
    private static volatile SieveGenerator sieve;

    /** The two parts of the server some places are written with. */
    public static void with(RoundcubeSsoManager webmail, SieveGenerator rules) {
        sso = webmail;
        sieve = rules;
    }

    private static RoundcubeSsoManager sso() { return sso; }

    private static SieveGenerator sieve() { return sieve; }
}
