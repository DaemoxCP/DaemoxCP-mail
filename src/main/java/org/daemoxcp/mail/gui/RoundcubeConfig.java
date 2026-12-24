package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.*;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogButton;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.security.WebmailCertificate;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.system.InstallNames;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Menu option 3: the webmail's name, port and certificate, needed before installing the mail server.
 *
 * <p>One question at a time, like option 2 ({@link GuidedSetup}, 23/12/2026): the certificate and the key are pasted, or
 * read from a file, and the panel keeps its own copy (WebmailCertificate). In the whole form they are the paths of two
 * files that must stay where they are, because nginx reads them from there.
 */
public class RoundcubeConfig implements GuidedSetup.Form {
    private TextBox domainBox;
    private TextBox portBox;
    private TextBox certBox;
    private TextBox keyBox;
    private TextBox chainBox;

    private Button submitButton;
    private Button exitButton;
    private final dataBaseManager database_manager;
    private WindowBasedTextGUI gui;
    private Window window;

    private static final Pattern PORT_PATTERN = Pattern.compile("^[0-9]{1,5}$");
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9.-]+$");
    private static final Pattern PATH_PATTERN = Pattern.compile("^[a-zA-Z0-9./_-]*$");

    public RoundcubeConfig(dataBaseManager dbmanager) {
        this.database_manager = dbmanager;
        initializeComponents();
        loadDataFromDatabase();
    }

    private void initializeComponents() {
        this.domainBox = new TextBox(new TerminalSize(40, 1));
        this.portBox = new TextBox(new TerminalSize(40, 1));
        this.certBox = new TextBox(new TerminalSize(40, 1));
        this.keyBox = new TextBox(new TerminalSize(40, 1));
        this.chainBox = new TextBox(new TerminalSize(40, 1));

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
     * Menu option 3: one question at a time, or the whole form. With the mail server already installed it is said first
     * that these are the next installation's: the webmail in use changes from its page in the panel.
     */
    public void open(MultiWindowTextGUI gui) {
        String text = (database_manager.isServiceInstalled("roundcube") ? I18n.tr("console.rc.alreadyInstalled") + "\n\n" : "")
                + I18n.tr("console.guide.choose");
        int how = GuidedSetup.choose(gui, I18n.tr("console.rc.title"), text,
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
     * Without one of its own the webmail takes the panel's (ServerInstallation), which must cover its name too, or
     * Cloudflare refuses it; without either, the installation makes a self-signed one.
     */
    @Override public String withoutCertificate(String name) {
        String panels = panel("panel_ssl_cert");
        if (panels.isEmpty()) return null;
        List<String> errors = PemTls.certificateErrors(whose(), name, panels, java.time.Instant.now());
        return errors.isEmpty() ? null : I18n.tr("console.guide.webmail.cert.panels") + "\n" + String.join("\n", errors);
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
        if (!confirmed(name, port, check == null ? I18n.tr("console.rc.sslDefault") + "\n" : ModifyData.about(check))) return false;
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
        this.window = new BasicWindow(I18n.tr("console.rc.title"));

        Panel mainPanel = new Panel(new GridLayout(1).setVerticalSpacing(0));
        mainPanel.addComponent(new Label(Welcome.wrap(I18n.tr("console.rc.required"), ModifyData.HINT_WIDTH)));
        mainPanel.addComponent(createFormPanel().withBorder(Borders.singleLine(I18n.tr("console.rc.settings"))));
        mainPanel.addComponent(createHintsPanel().withBorder(Borders.singleLine(I18n.tr("console.examples"))));

        Panel buttonPanel = new Panel(new LinearLayout(Direction.HORIZONTAL));
        buttonPanel.addComponent(submitButton);
        buttonPanel.addComponent(new EmptySpace(new TerminalSize(1, 0)));
        buttonPanel.addComponent(exitButton);
        mainPanel.addComponent(buttonPanel);

        window.setComponent(mainPanel.withBorder(Borders.doubleLine()));
        window.setHints(Arrays.asList(Window.Hint.CENTERED));
        this.gui = gui;
        // Esc does what "Cancel" does: the form asks before it leaves what was typed.
        window.addWindowListener(new WindowListenerAdapter() {
            @Override
            public void onUnhandledInput(Window w, com.googlecode.lanterna.input.KeyStroke key, java.util.concurrent.atomic.AtomicBoolean handled) {
                if (key.getKeyType() != com.googlecode.lanterna.input.KeyType.Escape) return;
                handled.set(true);
                onExit();
            }
        });
        gui.addWindowAndWait(window);
    }

    private Panel createFormPanel() {
        Panel formPanel = new Panel(new GridLayout(2).setHorizontalSpacing(3).setVerticalSpacing(0));
        ModifyData.addField(formPanel, I18n.tr("console.rc.domain"), domainBox);
        ModifyData.addField(formPanel, I18n.tr("console.hint.port"), portBox);
        ModifyData.addField(formPanel, I18n.tr("console.rc.certPath"), certBox);
        ModifyData.addField(formPanel, I18n.tr("console.rc.keyPath"), keyBox);
        ModifyData.addField(formPanel, I18n.tr("console.rc.chainPath"), chainBox);
        return formPanel;
    }

    private Panel createHintsPanel() {
        Panel hintsPanel = new Panel(new GridLayout(2).setHorizontalSpacing(2).setVerticalSpacing(0));
        ModifyData.addHint(hintsPanel, I18n.tr("console.rc.domain"), "webmail.example.net");
        ModifyData.addHint(hintsPanel, I18n.tr("console.hint.port"), I18n.tr("console.rc.portExamples"));
        ModifyData.addHint(hintsPanel, I18n.tr("console.rc.sslPaths"), I18n.tr("console.rc.sslPathsHint"));
        ModifyData.addHint(hintsPanel, "", I18n.tr("console.rc.sslEmptyHint"));
        return hintsPanel;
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
        String about = certCheck == null ? I18n.tr("console.rc.sslDefault") + "\n" : I18n.tr("console.rc.sslTheseFiles") + "\n" + ModifyData.about(certCheck);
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
