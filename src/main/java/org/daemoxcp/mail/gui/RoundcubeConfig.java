package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.*;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogButton;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.security.WebmailCertificate;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.system.InstallNames;
import org.daemoxcp.mail.system.OwnPorts;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Menu option 2, the webmail: its name, port and certificate, needed before installing the mail server.
 *
 * <p>One question at a time, like the panel's ({@link GuidedSetup}, 23/12/2026): the certificate and the key are pasted, or
 * read from a file, and the panel keeps its own copy (WebmailCertificate). In the whole form they are the paths of two
 * files that must stay where they are, because nginx reads them from there.
 */
public class RoundcubeConfig implements GuidedSetup.Form {
    private FormLayout.Box domainBox;
    private FormLayout.Box portBox;
    private FormLayout.Box certBox;
    private FormLayout.Box keyBox;
    private FormLayout.Box chainBox;

    private Button submitButton;
    private Button exitButton;
    private final dataBaseManager database_manager;
    private MultiWindowTextGUI gui;
    private Window window;

    private static final Pattern PORT_PATTERN = Pattern.compile("^[0-9]{1,5}$");
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9.-]+$");
    private static final Pattern PATH_PATTERN = Pattern.compile("^[a-zA-Z0-9./_-]*$");

    /** The port it has now, and the panel's: a new one is checked against them (OwnPorts). */
    private int savedPort = -1, panelPort = -1;

    public RoundcubeConfig(dataBaseManager dbmanager) {
        this.database_manager = dbmanager;
        initializeComponents();
        loadDataFromDatabase();
    }

    private void initializeComponents() {
        this.domainBox = new FormLayout.Box(1);
        this.portBox = new FormLayout.Box(1);
        this.certBox = new FormLayout.Box(1);
        this.keyBox = new FormLayout.Box(1);
        this.chainBox = new FormLayout.Box(1);

        domainBox.setValidationPattern(Pattern.compile("[a-zA-Z0-9.-]*"));
        portBox.setValidationPattern(Pattern.compile("[0-9]*"));
        for (TextBox path : List.of(certBox, keyBox, chainBox)) path.setValidationPattern(Pattern.compile("[a-zA-Z0-9./_-]*"));

        this.submitButton = new Button(I18n.tr("console.save"), this::onSubmit);
        this.exitButton = new Button(I18n.tr("console.cancel"), this::onExit);
    }

    private void loadDataFromDatabase() {
        portBox.setText("8443");
        try (ResultSet result = this.database_manager.get_data_config()) {
            if (result.next()) {
                setTextSafe(domainBox, result.getString("roundcube_domain"));
                String port = result.getString("roundcube_port");
                savedPort = OwnPorts.number(port);
                panelPort = OwnPorts.number(result.getString("panel_port"));
                if (port != null && !port.isEmpty()) portBox.setText(port);
                setTextSafe(certBox, result.getString("roundcube_ssl_cert"));
                setTextSafe(keyBox, result.getString("roundcube_ssl_key"));
                setTextSafe(chainBox, result.getString("roundcube_ssl_chain"));
            }
        } catch (SQLException e) {
            // Also a database of before these columns: the fields keep their defaults
            System.out.println(I18n.tr("console.cfg.loadFailed", Map.of("e", String.valueOf(e.getMessage()))));
        }
    }

    private static void setTextSafe(TextBox textBox, String value) {
        textBox.setText(value == null ? "" : value);
    }

    // ===================== One question at a time =====================

    /**
     * One question at a time, or the whole form. With the mail server already installed nothing is asked: what is saved here
     * is what the panel takes for the webmail in use, and nginx would not have moved (29/12/2026: the port that pf lets in
     * did). Its name and its certificate change from the panel, which moves everything.
     */
    public void open(MultiWindowTextGUI gui) {
        if (org.daemoxcp.mail.system.ReinstallJob.mailServerHere(database_manager.isServiceInstalled("postfix"))) {
            MenuPages.say(gui, I18n.tr("console.rc.title"), I18n.tr("console.rc.alreadyInstalled"));
            return;
        }
        int how = MenuPages.pick(gui, I18n.tr("console.rc.title"), I18n.tr("console.guide.choose"),
                I18n.tr("console.guide.stepByStep"), I18n.tr("console.guide.allTogether"), I18n.tr("console.cancel"));
        if (how == 0) new GuidedSetup(gui, this).run();
        else if (how == 1) show(gui);
    }

    @Override public String whose() { return "webmail"; }
    @Override public String name() { return domainBox.getText(); }
    @Override public String certificate() { return certBox.getText(); }
    @Override public String key() { return keyBox.getText(); }

    @Override public int port() {
        return PORT_PATTERN.matcher(portBox.getText()).matches() ? Integer.parseInt(portBox.getText()) : 8443;
    }

    @Override public String nameProblem(String name) {
        return GuidedSetup.nameProblem(whose(), name, Map.of("mail", text(database_manager.getMailHostname()), "panel", panel("panel_host")));
    }

    /**
     * With a real certificate on the panel the webmail wants one too: the panel's, when it covers its name, or its own.
     * With none on the panel, the installation makes a self-signed one (WebmailCertificate).
     */
    @Override public String withoutCertificate(String name) {
        String panels = panel("panel_ssl_cert");
        if (panels.isEmpty() || PemTls.issuer(panels) == PemTls.Issuer.ITSELF) return null;
        List<String> errors = PemTls.certificateErrors(whose(), name, panels, java.time.Instant.now());
        return errors.isEmpty() ? null : I18n.tr("console.guide.webmail.cert.panels") + "\n" + String.join("\n", errors);
    }

    /** What the webmail gets when it is given none: the panel's, if it covers its name too, or one made at the installation. */
    private String withoutOne(String name) {
        boolean panels = WebmailCertificate.covers(name, panel("panel_ssl_cert"), text(database_manager.panelTlsKey()));
        return I18n.tr(panels ? "console.rc.sslPanels" : "console.rc.sslMade", Map.of("name", name));
    }

    private String panel(String column) {
        try (ResultSet r = database_manager.get_data_config()) {
            return r.next() ? text(r.getString(column)) : "";
        } catch (SQLException e) {
            return "";
        }
    }

    private static String text(String s) {
        return s == null ? "" : s.strip();
    }

    @Override public String saved() {
        return I18n.tr("console.guide.webmail.saved", Map.of("url", url()));
    }

    private String url() {
        return "https://" + domainBox.getText() + ":" + portBox.getText();
    }

    /** The name, and the certificate copied where the panel keeps the webmail's: the file it came from is not needed any more. */
    @Override public boolean save(MultiWindowTextGUI gui, String name, String certificate, String key) {
        this.gui = gui;
        String full, own;
        PemTls.Check check = null;
        try {
            full = GuidedSetup.pem(certificate).strip();
            own = GuidedSetup.pem(key).strip();
        } catch (java.io.IOException e) {
            say("console.invalidTitle", e.getMessage());
            return false;
        }
        if (!full.isEmpty()) {
            check = PemTls.check(whose(), name, full, own, java.time.Instant.now());
            if (!check.ok()) {
                say("console.invalidTitle", String.join("\n", check.errors()));
                return false;
            }
        }
        String port = String.valueOf(port());
        if (!confirmed(name, port, check == null ? withoutOne(name) + "\n" : ModifyData.about(check))) return false;
        try {
            if (check != null) WebmailCertificate.save(full + "\n", own + "\n", "");
        } catch (java.io.IOException e) {
            say("console.errorTitle", I18n.tr("console.rc.certNotWritten", Map.of("folder", WebmailCertificate.folder().toString(), "e", String.valueOf(e.getMessage()))));
            return false;
        }
        domainBox.setText(name);
        portBox.setText(port);
        certBox.setText(check == null ? "" : WebmailCertificate.fullchain().toString());
        keyBox.setText(check == null ? "" : WebmailCertificate.key().toString());
        chainBox.setText("");
        return saveDataToDatabase();
    }

    // ===================== The whole form =====================

    public void show(MultiWindowTextGUI gui) {
        this.gui = gui;
        String files = I18n.tr("console.rc.sslPathsHint") + "\n" + I18n.tr("console.rc.sslEmptyHint");
        FormLayout form = new FormLayout()
                .add(I18n.tr("console.rc.domain"), domainBox, "webmail.example.net")
                .add(I18n.tr("console.hint.port"), portBox, I18n.tr("console.rc.portExamples"))
                .add(I18n.tr("console.rc.certPath"), certBox, files)
                .add(I18n.tr("console.rc.keyPath"), keyBox, files)
                .add(I18n.tr("console.rc.chainPath"), chainBox, files);
        this.window = form.window(gui.getScreen().getTerminalSize(), I18n.tr("console.rc.title"), I18n.tr("console.rc.required"),
                I18n.tr("console.rc.settings"), I18n.tr("console.examples"), this::onExit, submitButton, exitButton);
        gui.addWindowAndWait(window);
    }

    /** The fields as typed: what is checked and what is saved, never trimmed. */
    record Typed(String domain, String port, String cert, String key, String chain) { }

    private Typed typed() {
        return new Typed(domainBox.getText(), portBox.getText(), certBox.getText(), keyBox.getText(), chainBox.getText());
    }

    /** What is wrong with the fields as typed, one line each; empty if nothing. Pure: the files are read afterwards. */
    static List<String> problems(Typed t) {
        List<String> out = new ArrayList<>();
        if (t.domain().isEmpty()) out.add(I18n.tr("console.rc.domainRequired"));
        else if (!HOST_PATTERN.matcher(t.domain()).matches()) out.add(I18n.tr("console.rc.domainChars"));
        // The factory name is not a name (finding 244): the installation would not start.
        else if (t.domain().equalsIgnoreCase(InstallNames.DEFAULT_WEBMAIL)) out.add(I18n.tr("console.rc.domainExample"));

        if (t.port().isEmpty()) out.add(I18n.tr("console.rc.portRequired"));
        else if (!PORT_PATTERN.matcher(t.port()).matches()) out.add(I18n.tr("console.rc.portDigits"));
        else if (Integer.parseInt(t.port()) < 1 || Integer.parseInt(t.port()) > 65535) out.add(I18n.tr("console.rc.portRange"));

        // The paths are optional, but certificate and key go together
        if (!PATH_PATTERN.matcher(t.cert()).matches()) out.add(I18n.tr("console.rc.certChars"));
        if (!PATH_PATTERN.matcher(t.key()).matches()) out.add(I18n.tr("console.rc.keyChars"));
        if (!t.cert().isEmpty() && t.key().isEmpty()) out.add(I18n.tr("console.rc.keyNeeded"));
        if (t.cert().isEmpty() && !t.key().isEmpty()) out.add(I18n.tr("console.rc.certNeeded"));
        if (!PATH_PATTERN.matcher(t.chain()).matches()) out.add(I18n.tr("console.rc.chainChars"));
        return out;
    }

    private PemTls.Check certCheck;

    /**
     * The fields, then the webmail's certificate like the panel's (finding 243): the files exist, the certificate covers
     * the webmail's name, it is valid now and the key is its own. nginx reads them from there: they must stay there.
     */
    private String validateInputs() {
        Typed t = typed();
        List<String> errors = new ArrayList<>(problems(t));
        int port = OwnPorts.number(t.port());
        String taken = port < 1 ? null : OwnPorts.problem(whose(), port, savedPort, panelPort, OwnPorts::listening);
        if (taken != null) errors.add(taken);
        certCheck = null;
        if (errors.isEmpty() && !t.cert().isEmpty()) {
            try {
                certCheck = PemTls.check(whose(), t.domain(), PemTls.readFile(java.nio.file.Path.of(t.cert())),
                        PemTls.readFile(java.nio.file.Path.of(t.key())), java.time.Instant.now());
                errors.addAll(certCheck.errors());
            } catch (java.io.IOException e) {
                errors.add(e.getMessage());
            }
        }
        return errors.isEmpty() ? null : "- " + String.join("\n- ", errors);
    }

    private void onSubmit() {
        String validationErrors = validateInputs();
        if (validationErrors != null) {
            say("console.invalidTitle", I18n.tr("console.invalidText") + "\n\n" + validationErrors);
            return;
        }
        String about = certCheck == null ? withoutOne(domainBox.getText()) + "\n" : I18n.tr("console.rc.sslTheseFiles") + "\n" + ModifyData.about(certCheck);
        if (!confirmed(domainBox.getText(), portBox.getText(), about)) return;
        if (saveDataToDatabase()) {
            say("console.savedTitle", I18n.tr("console.rc.saved", Map.of("url", url())));
            window.close();
        }
    }

    /** What is about to be saved; Cancel first: it is the button that has the focus. */
    private boolean confirmed(String domain, String port, String aboutCertificate) {
        String message = I18n.tr("console.rc.domain") + " " + domain + "\n" + I18n.tr("console.hint.port") + " " + port + "\n\n" + aboutCertificate;
        return new Welcome(I18n.tr("console.confirmTitle"), I18n.tr("console.rc.confirmSave") + "\n\n" + message,
                MessageDialogButton.Cancel, MessageDialogButton.OK).show(gui) == MessageDialogButton.OK;
    }

    private void say(String title, String text) {
        new Welcome(I18n.tr(title), text).show(gui);
    }

    private void onExit() {
        MessageDialogButton result = new Welcome(I18n.tr("console.exitTitle"), I18n.tr("console.rc.exitText"),
                MessageDialogButton.Cancel, MessageDialogButton.OK).show(gui);
        if (result == MessageDialogButton.OK) window.close();
    }

    /** True when saved; otherwise it is said. */
    private boolean saveDataToDatabase() {
        if (database_manager.updateRoundcubeConfig(domainBox.getText(), portBox.getText(), certBox.getText(), keyBox.getText(), chainBox.getText())) return true;
        say("console.errorTitle", I18n.tr("console.rc.saveFailed"));
        return false;
    }
}
