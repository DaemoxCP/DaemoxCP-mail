package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.*;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogButton;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.system.Product;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Menu option 2: name, port and certificate of the panel (MySQL and the mail are the installation's). The same as in
 * DaemoxCP Web:
 * <ul>
 *   <li>certificate, key and chain are pasted as PEM or given as the path of a file, and before saving they are checked
 *       (PemTls): readable, valid now, covering the panel's name, a key that really is the certificate's own;</li>
 *   <li>every message goes through {@link Welcome}, which wraps it: a long one was cut by the edge of the terminal;</li>
 *   <li>one question at a time ({@link GuidedSetup}), which the option proposes first (23/12/2026), or the whole form.</li>
 * </ul>
 */
public class ModifyData implements GuidedSetup.Form {
    private TextBox panelPort;
    private TextBox panelHost;
    private TextBox panelSslCert;
    private TextBox panelSslCertKey;
    private TextBox panelSslChain;
    private TextBox panelSessionPrefix;

    private Button submitButton;
    private Button exitButton;
    private final dataBaseManager database_manager;
    private WindowBasedTextGUI gui;
    private Window window;

    private static final Pattern PORT_PATTERN = Pattern.compile("^[0-9]{1,5}$");
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9.-]+$");
    private static final Pattern PREFIX_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,20}$");

    /** The hints wrap here: the form is then no wider than its fields. */
    static final int HINT_WIDTH = 78;
    private static final String PORT_HINT = "[0-9] (1-65535)";

    public ModifyData(dataBaseManager dbmanager) {
        this.database_manager = dbmanager;
        initializeComponents();
        loadDataFromDatabase();
    }

    private void initializeComponents() {
        this.panelPort = new TextBox(new TerminalSize(40, 1));
        this.panelHost = new TextBox(new TerminalSize(40, 1));
        this.panelSslCert = new TextBox(new TerminalSize(40, 3));
        this.panelSslCertKey = new TextBox(new TerminalSize(40, 3));
        this.panelSslChain = new TextBox(new TerminalSize(40, 2));
        this.panelSessionPrefix = new TextBox(new TerminalSize(40, 1));

        // While typing only the allowed characters get through; the real check is in validateInputs
        panelPort.setValidationPattern(Pattern.compile("[0-9]*"));
        panelHost.setValidationPattern(Pattern.compile("[a-zA-Z0-9.-]*"));
        panelSessionPrefix.setValidationPattern(Pattern.compile("[a-zA-Z0-9_-]*"));

        this.submitButton = new Button(I18n.tr("console.save"), this::onSubmit);
        this.exitButton = new Button(I18n.tr("console.exit"), this::onExit);
    }

    private void loadDataFromDatabase() {
        try (ResultSet result = this.database_manager.get_data_config()) {
            if (result.next()) {
                setTextSafe(panelPort, result.getString("panel_port"));
                setTextSafe(panelHost, result.getString("panel_host"));
                setTextSafe(panelSslCert, result.getString("panel_ssl_cert"));
                setTextSafe(panelSslCertKey, database_manager.panelTlsKey());
                // panel_ssl_chain might not exist in older databases
                try {
                    setTextSafe(panelSslChain, result.getString("panel_ssl_chain"));
                } catch (SQLException e) {
                    panelSslChain.setText("");
                }
                setTextSafe(panelSessionPrefix, result.getString("panel_sessions_prefix"));
            }
        } catch (SQLException e) {
            System.out.println(I18n.tr("console.cfg.loadFailed", Map.of("e", String.valueOf(e.getMessage()))));
            // Don't crash, just use default empty values
        }
    }

    /** setText(null) crashes Lanterna: a missing value is an empty box. */
    private static void setTextSafe(TextBox textBox, String value) {
        textBox.setText(value == null ? "" : value);
    }

    // ===================== One question at a time =====================

    /** Menu option 2: one question at a time, or the whole form. */
    public void open(MultiWindowTextGUI gui) {
        int how = GuidedSetup.choose(gui, I18n.tr("console.cfg.title"), I18n.tr("console.guide.choose"),
                I18n.tr("console.guide.stepByStep"), I18n.tr("console.guide.allTogether"), I18n.tr("console.cancel"));
        if (how == 0) new GuidedSetup(gui, this).run();
        else if (how == 1) show(gui);
    }

    @Override public String whose() { return "panel"; }
    @Override public String name() { return panelHost.getText(); }
    @Override public String certificate() { return panelSslCert.getText(); }
    @Override public String key() { return panelSslCertKey.getText(); }

    @Override public int port() {
        return PORT_PATTERN.matcher(panelPort.getText()).matches() ? Integer.parseInt(panelPort.getText()) : 2096;
    }

    @Override public String nameProblem(String name) {
        return GuidedSetup.nameProblem(whose(), name, Map.of("mail", text(database_manager.getMailHostname()),
                "webmail", text(database_manager.getRoundcubeDomain())));
    }

    private static String text(String s) {
        return s == null ? "" : s.strip();
    }

    /** It can: at its start the panel makes a self-signed one. */
    @Override public String withoutCertificate(String name) { return null; }

    @Override public String saved() {
        return I18n.tr("console.guide.saved", Map.of("service", Product.ID));
    }

    /**
     * What the guided version asked, checked and saved as the form does; everything else stays as it was. A chain
     * belongs to its certificate: a new certificate goes without the chain of the one before.
     */
    @Override public boolean save(MultiWindowTextGUI gui, String name, String certificate, String key) {
        this.gui = gui;
        if (!certificate.strip().equals(typed().cert().strip())) panelSslChain.setText("");
        panelHost.setText(name);
        panelSslCert.setText(certificate);
        panelSslCertKey.setText(key);
        return submit();
    }

    // ===================== The whole form =====================

    public void show(MultiWindowTextGUI gui) {
        this.window = new BasicWindow(I18n.tr("console.cfg.title"));

        Panel mainPanel = new Panel(new GridLayout(1).setVerticalSpacing(0));
        mainPanel.addComponent(createFormPanel().withBorder(Borders.singleLine(I18n.tr("console.cfg.settings"))));
        mainPanel.addComponent(createHintsPanel().withBorder(Borders.singleLine(I18n.tr("console.allowedChars"))));

        Panel buttonPanel = new Panel(new LinearLayout(Direction.HORIZONTAL));
        buttonPanel.addComponent(submitButton);
        buttonPanel.addComponent(new EmptySpace(new TerminalSize(1, 0)));
        buttonPanel.addComponent(exitButton);
        mainPanel.addComponent(buttonPanel);

        window.setComponent(mainPanel.withBorder(Borders.doubleLine()));
        window.setHints(Arrays.asList(Window.Hint.CENTERED));
        this.gui = gui;
        // Esc does what "Exit" does: the form asks before it leaves what was typed.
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
        addField(formPanel, I18n.tr("console.cfg.port"), panelPort);
        addField(formPanel, I18n.tr("console.cfg.host"), panelHost);
        addField(formPanel, I18n.tr("console.cfg.cert"), panelSslCert);
        addField(formPanel, I18n.tr("console.cfg.key"), panelSslCertKey);
        addField(formPanel, I18n.tr("console.cfg.chain"), panelSslChain);
        addField(formPanel, I18n.tr("console.cfg.prefix"), panelSessionPrefix);
        return formPanel;
    }

    private Panel createHintsPanel() {
        Panel hintsPanel = new Panel(new GridLayout(2).setHorizontalSpacing(2).setVerticalSpacing(0));
        addHint(hintsPanel, I18n.tr("console.hint.port"), PORT_HINT);
        addHint(hintsPanel, I18n.tr("console.hint.host"), I18n.tr("console.cfg.hostHint"));
        addHint(hintsPanel, I18n.tr("console.hint.prefix"), I18n.tr("console.cfg.prefixHint"));
        addHint(hintsPanel, I18n.tr("console.hint.certKey"), I18n.tr("console.cfg.pemHint"));
        return hintsPanel;
    }

    /** A field with its name and the button that empties it; the webmail's form has the same. */
    static void addField(Panel panel, String labelText, TextBox textBox) {
        panel.addComponent(new Label(labelText));
        panel.addComponent(Panels.horizontal(textBox, new EmptySpace(new TerminalSize(1, 1)),
                new Button(I18n.tr("console.clear"), () -> textBox.setText(""))));
    }

    static void addHint(Panel panel, String label, String hint) {
        panel.addComponent(new Label(label));
        panel.addComponent(new Label(Welcome.wrap(hint, HINT_WIDTH)));
    }

    private String resolvedCert = "", resolvedKey = "", resolvedChain = "";
    private PemTls.Check certCheck;

    /** The fields as typed: what is checked and what is saved, never trimmed. */
    record Typed(String port, String host, String prefix, String cert, String key, String chain) { }

    private Typed typed() {
        return new Typed(panelPort.getText(), panelHost.getText(), panelSessionPrefix.getText(), panelSslCert.getText(),
                panelSslCertKey.getText(), panelSslChain.getText());
    }

    /**
     * What is wrong with the fields as typed, one line each; empty if nothing. Rule r4: a value with a space at its
     * start or its end is refused with its field's name, never trimmed. A path follows the same rule; a pasted PEM keeps
     * the line ends around it, which are the PEM's own text. Pure: the files of a path are read afterwards.
     */
    static List<String> problems(Typed t) {
        List<String> out = new ArrayList<>();
        String port = t.port();
        if (port.isEmpty()) out.add(I18n.tr("console.cfg.portRequired"));
        else if (!port.equals(port.strip())) out.add(edge("console.cfg.field.port"));
        else if (!PORT_PATTERN.matcher(port).matches()) out.add(I18n.tr("console.cfg.portDigits"));
        else if (Integer.parseInt(port) < 1 || Integer.parseInt(port) > 65535) out.add(I18n.tr("console.cfg.portRange"));

        String host = t.host();
        if (host.isEmpty()) out.add(I18n.tr("console.cfg.hostRequired"));
        else if (!host.equals(host.strip())) out.add(edge("console.cfg.field.host"));
        else if (!HOST_PATTERN.matcher(host).matches()) out.add(I18n.tr("console.cfg.hostBad", Map.of("hint", I18n.tr("console.cfg.hostHint"))));

        String prefix = t.prefix();
        if (prefix.isEmpty()) out.add(I18n.tr("console.cfg.prefixRequired"));
        else if (!prefix.equals(prefix.strip())) out.add(edge("console.cfg.field.prefix"));
        else if (!PREFIX_PATTERN.matcher(prefix).matches()) out.add(I18n.tr("console.cfg.prefixBad", Map.of("hint", I18n.tr("console.cfg.prefixHint"))));

        // Certificate and key go together. Both empty is allowed: at startup the panel makes a self-signed one.
        String cert = t.cert().strip(), key = t.key().strip();
        if (!cert.isEmpty() && key.isEmpty()) out.add(I18n.tr("console.cfg.keyNeeded"));
        if (cert.isEmpty() && !key.isEmpty()) out.add(I18n.tr("console.cfg.certNeeded"));
        pathAsTyped(t.cert(), "console.cfg.certName", out);
        pathAsTyped(t.key(), "console.cfg.keyName", out);
        pathAsTyped(t.chain(), "console.cfg.chainName", out);
        return out;
    }

    static String edge(String field) {
        return I18n.tr("console.cfg.edgeSpaces", Map.of("field", I18n.tr(field)));
    }

    /** A path typed in a PEM's field: as typed, never trimmed. */
    private static void pathAsTyped(String text, String field, List<String> out) {
        String s = text.strip();
        if (PemTls.isPath(s) && !s.equals(text)) out.add(edge(field));
    }

    /**
     * All the fields (problems), then certificate, key and chain: the pasted PEM, or read from the file whose path was
     * typed; then the check before saving (finding 243): readable, valid now, covers the name, its own key.
     *
     * @return the errors, one line each, or null if everything is fine
     */
    private String validateInputs() {
        Typed t = typed();
        List<String> errors = new ArrayList<>(problems(t));
        resolvedCert = resolve(t.cert().strip(), I18n.tr("console.cfg.certName"), errors);
        resolvedKey = resolve(t.key().strip(), I18n.tr("console.cfg.keyName"), errors);
        resolvedChain = resolve(t.chain().strip(), I18n.tr("console.cfg.chainName"), errors);
        certCheck = null;
        if (errors.isEmpty() && !resolvedCert.isEmpty() && !resolvedKey.isEmpty()) {
            certCheck = PemTls.check(whose(), t.host(), resolvedCert, resolvedKey, resolvedChain, java.time.Instant.now());
            errors.addAll(certCheck.errors());
        }
        return errors.isEmpty() ? null : "- " + String.join("\n- ", errors);
    }

    /** The field's PEM: as is, or read from the file if the field is a path. "" if empty; an error if the file is unusable. */
    private static String resolve(String text, String what, List<String> errors) {
        if (text.isEmpty()) return "";
        try {
            return GuidedSetup.pem(text).strip();
        } catch (java.io.IOException e) {
            errors.add(what + ": " + e.getMessage());
            return "";
        }
    }

    private void onSubmit() {
        if (submit()) {
            say("console.savedTitle", I18n.tr("console.savedText"));
            window.close();
        }
    }

    private void say(String title, String text) {
        new Welcome(I18n.tr(title), text).show(gui);
    }

    /** The fields checked, the summary, and saved after a yes. True when saved. */
    private boolean submit() {
        String validationErrors = validateInputs();
        if (validationErrors != null) {
            say("console.invalidTitle", I18n.tr("console.invalidText") + "\n\n" + validationErrors);
            return false;
        }

        StringBuilder message = new StringBuilder();
        message.append(I18n.tr("console.cfg.port")).append(" ").append(panelPort.getText()).append("\n");
        message.append(I18n.tr("console.cfg.host")).append(" ").append(panelHost.getText()).append("\n");
        message.append(I18n.tr("console.cfg.prefix")).append(" ").append(panelSessionPrefix.getText()).append("\n\n");
        message.append(certCheck == null ? I18n.tr("console.cfg.selfSignedAtStart") + "\n" : about(certCheck));

        // Cancel first: it is the button that has the focus
        MessageDialogButton result = new Welcome(I18n.tr("console.confirmTitle"), I18n.tr("console.confirmSave") + "\n\n" + message,
                MessageDialogButton.Cancel, MessageDialogButton.OK).show(gui);
        if (result != MessageDialogButton.OK) return false;
        if (saveDataToDatabase()) return true;
        say("console.errorTitle", I18n.tr("console.saveFailed"));
        return false;
    }

    /** What a certificate that passed the check is: whose, by whom, until when, and what to know about it. */
    static String about(PemTls.Check c) {
        StringBuilder b = new StringBuilder();
        for (String line : c.info()) b.append(line).append("\n");
        for (String w : c.warnings()) b.append(I18n.tr("console.warning")).append(" ").append(w).append("\n");
        return b.toString();
    }

    private void onExit() {
        MessageDialogButton result = new Welcome(I18n.tr("console.exitTitle"), I18n.tr("console.exitText"),
                MessageDialogButton.Cancel, MessageDialogButton.OK).show(gui);
        if (result == MessageDialogButton.OK) window.close();
    }

    private boolean saveDataToDatabase() {
        return database_manager.update_panel_config(panelHost.getText(), panelPort.getText(), resolvedCert, resolvedKey,
                resolvedChain, panelSessionPrefix.getText());
    }
}
