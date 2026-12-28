package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.system.InstallNames;
import org.daemoxcp.mail.system.OutsideCheck;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Menu option 2 one question at a time: a name, its certificate, the key; for the panel and for the webmail, with
 * the same windows. Each answer is checked before the next question, with what to do about it: the name in the DNS and
 * through Cloudflare, the certificate for that name, the key that belongs to it. Asked for by the owner (23/12/2026): the
 * installation must be understood by whoever does it for the first time, and must say what went wrong while it can still
 * be put right. The same in DaemoxCP Web.
 *
 * <p>The windows fit in a terminal of 80 x 24. What is saved goes through the form ({@link ModifyData},
 * {@link RoundcubeConfig}): the same checks, the same summary, the same way of saving.
 */
public final class GuidedSetup {

    /** Where a step leads. */
    enum Go { NEXT, BACK, CANCEL }

    /** A name to ask: the panel's, the webmail's, the mail's. */
    interface Named {
        /** "panel", "webmail" or "mail": whose words ({@link GuidedSetup#key}), and whose name in the certificate's errors. */
        String whose();

        /** The name it has now. */
        String name();

        /** What is wrong with the name before looking in the DNS, or null. */
        String nameProblem(String name);

        /** What is not right with the name in the DNS, and what to do; null when it is right. */
        String inTheDns(String name);
    }

    /** What the three questions are about: the panel or the webmail. */
    interface Form extends Named {
        String certificate();
        String key();
        int port();

        @Override default String inTheDns(String name) {
            OutsideCheck.Result r = lookUp.apply(name, port());
            // The webmail straight to the server is as good: the mail's name shows its address to everyone anyway.
            return r == null || r.answer() == OutsideCheck.Answer.NOT_YET || whose().equals("webmail") && r.answer() == OutsideCheck.Answer.DNS_ONLY
                    ? null : aboutTheDns(whose(), r);
        }

        /** Why the certificate cannot stay empty, or null when it can. */
        String withoutCertificate(String name);

        /** Checked again, shown, saved after a yes. True when saved. */
        boolean save(MultiWindowTextGUI gui, String name, String certificate, String key);

        /** What to say after saving. */
        String saved();
    }

    private final MultiWindowTextGUI gui;
    private final Form form;
    private String name, certificate, key;

    /** What the DNS says about a name; the tests put their own. */
    static volatile java.util.function.BiFunction<String, Integer, OutsideCheck.Result> lookUp = OutsideCheck::beforeAsking;

    GuidedSetup(MultiWindowTextGUI gui, Form form) {
        this.gui = gui;
        this.form = form;
        this.name = proposed(form.name());
        this.certificate = form.certificate();
        this.key = form.key();
    }

    /** The key of one of the questions' texts: the panel's are console.guide.*, the webmail's console.guide.webmail.*. Pure. */
    static String key(String whose, String part) {
        return "console.guide." + (whose.equals("panel") ? "" : whose + ".") + part;
    }

    /** The name to propose: what the panel is known as before anyone names it (127.0.0.1), and the examples, are not one. Pure. */
    static String proposed(String now) {
        return PemTls.dnsName(now) && !now.toLowerCase(Locale.ROOT).endsWith(".example.com") ? now : "";
    }

    /**
     * Only a name, asked and looked up like the first of the three questions: the mail server's, before its installation.
     * Null when given up.
     */
    static String onlyName(MultiWindowTextGUI gui, Named named) {
        Asked a = askName(gui, named, proposed(named.name()));
        return a.go() == Go.NEXT ? a.value() : null;
    }

    /** The first administrator of the panel: the name one signs in with, and the email that receives the access codes. */
    public record Who(String username, String email) {}

    /** The first administrator, asked until both answers are right; null when given up. */
    public static Who administrator(MultiWindowTextGUI gui, Who now) {
        String username = now.username(), email = now.email();
        while (true) {
            Asked a = ask(gui, "panel", "who.title", I18n.tr("console.guide.who.text"), false, true, username, email);
            if (a.go() != Go.NEXT) return null;
            username = a.values().get(0);
            email = a.values().get(1);
            String problem = whoProblem(username, email);
            if (problem == null) return new Who(username, email);
            say(gui, "panel", "who.title", problem);
        }
    }

    /** What is wrong with the first administrator's name and email, or null: the rules of --create-admin. Pure. */
    static String whoProblem(String username, String email) {
        if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidUsername(username)) return I18n.tr("console.admin.badName");
        return org.daemoxcp.mail.security.LoginCodes.validEmail(email) ? null : I18n.tr("console.admin.badEmail");
    }

    void run() {
        int step = 1;
        while (true) {
            Go go = switch (step) {
                case 1 -> {
                    Asked a = askName(gui, form, name);
                    if (a.go() == Go.NEXT) name = a.value();
                    yield a.go();
                }
                case 2 -> askCertificate();
                default -> askKey();
            };
            if (go == Go.CANCEL) return;
            if (go == Go.BACK) { step = Math.max(1, step - 1); continue; }
            // The key is asked only with a certificate.
            if (step == 2 && certificate.isBlank()) key = "";
            else if (step < 3) { step++; continue; }
            if (form.save(gui, name, certificate, key)) {
                new Welcome(I18n.tr("console.savedTitle"), form.saved()).show(gui);
                return;
            }
        }
    }

    // ===================== The three questions =====================

    private static Asked askName(MultiWindowTextGUI gui, Named named, String now) {
        String name = now;
        while (true) {
            Asked a = ask(gui, named.whose(), "name.title", I18n.tr(key(named.whose(), "name.text")), false, name);
            if (a.go() != Go.NEXT) return a;
            name = a.value().toLowerCase(Locale.ROOT);
            String problem = named.nameProblem(name);
            if (problem != null) { say(gui, named.whose(), "name.title", problem); continue; }
            if (lookedUp(gui, named, name)) return new Asked(Go.NEXT, name);
        }
    }

    /**
     * What is wrong with a name before looking in the DNS, or null. The panel, the webmail and the mail each want one of
     * their own: the mail's goes straight to the server, and the rule that closes the panel must not close the webmail.
     * others: whose they are (panel, webmail, mail) and the names. Pure.
     */
    static String nameProblem(String whose, String name, Map<String, String> others) {
        if (!PemTls.dnsName(name)) return I18n.tr(key(whose, "name.notName"), Map.of("name", name));
        if (name.equalsIgnoreCase(InstallNames.DEFAULT_WEBMAIL)) return I18n.tr("console.rc.domainExample");
        for (Map.Entry<String, String> o : new java.util.TreeMap<>(others).entrySet())
            if (name.equalsIgnoreCase(o.getValue())) return I18n.tr("console.guide.name.taken." + o.getKey(), Map.of("name", name));
        return null;
    }

    /** The name in the DNS: true when it is right or accepted as it is, false to ask it again. */
    private static boolean lookedUp(MultiWindowTextGUI gui, Named named, String name) {
        while (true) {
            String problem = waiting(gui, named, name);
            if (problem == null) return true;
            int answer = choose(gui, I18n.tr(key(named.whose(), "name.title")), problem,
                    I18n.tr("console.guide.again"), I18n.tr("console.guide.back"), I18n.tr("console.guide.goOn"));
            if (answer == 2) return true;
            if (answer != 0) return false;
        }
    }

    /** What the DNS says and what to do; for the webmail, what is not about the panel in its own words. Pure. */
    static String aboutTheDns(String whose, OutsideCheck.Result r) {
        if (!whose.equals("webmail") || r.answer() != OutsideCheck.Answer.WRONG_PORT) return r.text() + "\n\n" + r.fix();
        Map<String, String> v = Map.of("name", r.name(), "port", String.valueOf(r.port()), "ports", OutsideCheck.ports());
        return I18n.tr("server.installCheck.webmailPort.text", v) + "\n\n" + I18n.tr("server.installCheck.webmailPort.fix", v);
    }

    /** The DNS asked with a window that says so: without an answer it can take some seconds. */
    private static String waiting(MultiWindowTextGUI gui, Named named, String name) {
        BasicWindow w = new BasicWindow(I18n.tr(key(named.whose(), "name.title")));
        w.setComponent(new Label(I18n.tr("console.guide.name.looking")));
        w.setHints(Arrays.asList(Window.Hint.CENTERED));
        gui.addWindow(w);
        try {
            gui.updateScreen();
            return named.inTheDns(name);
        } catch (java.io.IOException e) {
            return null;
        } finally {
            w.close();
        }
    }

    private Go askCertificate() {
        while (true) {
            Asked a = ask(gui, form.whose(), "cert.title", I18n.tr(key(form.whose(), "cert.text"), Map.of("name", name)), true, certificate);
            if (a.go() != Go.NEXT) return a.go();
            certificate = a.value().strip();
            String problem = certificate.isEmpty() ? form.withoutCertificate(name)
                    : certificateProblem(form.whose(), name, certificate, java.time.Instant.now());
            if (problem == null) return Go.NEXT;
            say(gui, form.whose(), "cert.title", problem);
        }
    }

    /** What is wrong with the certificate by itself, before its key, or null. */
    static String certificateProblem(String whose, String name, String typed, java.time.Instant now) {
        String pem;
        try {
            pem = pem(typed);
        } catch (java.io.IOException e) {
            return e.getMessage();
        }
        if (pem.contains("PRIVATE KEY-----") && !pem.contains("BEGIN CERTIFICATE-----")) return I18n.tr("console.guide.cert.isKey");
        List<String> errors = PemTls.certificateErrors(whose, name, pem, now);
        return errors.isEmpty() ? null : String.join("\n", errors);
    }

    private Go askKey() {
        GivenKey given = new GivenKey();
        while (true) {
            Asked a = ask(gui, form.whose(), "key.title", I18n.tr("console.guide.key.text"), true, given.shown(key));
            if (a.go() != Go.NEXT) return a.go();
            key = given.meant(a.value()).strip();
            String problem = keyProblem(form.whose(), name, certificate, key, java.time.Instant.now());
            if (problem == null) return Go.NEXT;
            say(gui, form.whose(), "key.title", problem);
        }
    }

    /** What is wrong with the key for this certificate, or null. */
    static String keyProblem(String whose, String name, String certificate, String typed, java.time.Instant now) {
        if (typed.isEmpty()) return I18n.tr("console.guide.key.empty");
        try {
            String pem = pem(typed);
            if (pem.contains("BEGIN CERTIFICATE-----") && !pem.contains("PRIVATE KEY-----")) return I18n.tr("console.guide.key.isCert");
            List<String> errors = PemTls.check(whose, name, pem(certificate), pem, now).errors();
            return errors.isEmpty() ? null : String.join("\n", errors);
        } catch (java.io.IOException e) {
            return e.getMessage();
        }
    }

    /** What was given: the PEM as it is, or what the file at that path holds. */
    static String pem(String given) throws java.io.IOException {
        if (!PemTls.isPath(given)) return given;
        try {
            return PemTls.readFile(java.nio.file.Path.of(given));
        } catch (java.nio.file.InvalidPathException e) {
            throw new java.io.IOException(e.getMessage(), e);
        }
    }

    // ===================== The windows =====================

    /** The answer to a question: where to go, and what was typed. */
    private record Asked(Go go, List<String> values) {
        Asked(Go go, String value) { this(go, List.of(value)); }
        String value() { return values.get(0); }
    }

    /** One field: of several lines for a PEM. */
    private static Asked ask(MultiWindowTextGUI gui, String whose, String title, String text, boolean pem, String value) {
        return ask(gui, whose, title, text, pem, false, value);
    }

    /**
     * A window with its text, one field or the administrator's two with their names ({@code who}), and Back, Next, Cancel.
     * Enter in a field of one line goes to Next's button; Esc cancels.
     */
    private static Asked ask(MultiWindowTextGUI gui, String whose, String title, String text, boolean pem, boolean who, String... values) {
        TerminalSize screen = gui.getScreen().getTerminalSize();
        int width = Welcome.width(screen.getColumns());
        Asked[] answer = {new Asked(Go.CANCEL, "")};
        BasicWindow w = new BasicWindow(I18n.tr(key(whose, title)));
        Panel p = new Panel(new LinearLayout(Direction.VERTICAL));
        String shown = Welcome.wrap(text, width);
        p.addComponent(new Label(shown));
        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));
        // What is left of the screen under the text, for a PEM: at least three lines, at most eight.
        int lines = pem ? Math.max(3, Math.min(8, screen.getRows() - shown.split("\n", -1).length - 7)) : 1;
        TextBox[] boxes = new TextBox[values.length];
        for (int i = 0; i < values.length; i++) {
            boxes[i] = new TextBox(new TerminalSize(width - 2, lines), values[i] == null ? "" : values[i],
                    pem ? TextBox.Style.MULTI_LINE : TextBox.Style.SINGLE_LINE);
            if (who) p.addComponent(new Label(I18n.tr(i == 0 ? "console.guide.who.name" : "console.guide.who.email")));
            else if (!pem) boxes[i].setValidationPattern(Pattern.compile("[a-zA-Z0-9.:\\[\\]/-]*"));
            p.addComponent(boxes[i]);
        }
        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));
        Panel buttons = new Panel(new LinearLayout(Direction.HORIZONTAL));
        java.util.function.Consumer<Go> done = go -> {
            answer[0] = new Asked(go, Arrays.stream(boxes).map(TextBox::getText).toList());
            w.close();
        };
        buttons.addComponent(new Button(I18n.tr("console.guide.next"), () -> done.accept(Go.NEXT)));
        if (!title.equals("name.title") && !who) buttons.addComponent(new Button(I18n.tr("console.guide.back"), () -> done.accept(Go.BACK)));
        if (pem) buttons.addComponent(new Button(I18n.tr("console.clear"), () -> { boxes[0].setText(""); boxes[0].takeFocus(); }));
        buttons.addComponent(new Button(I18n.tr("console.cancel"), () -> done.accept(Go.CANCEL)));
        p.addComponent(buttons);
        w.setComponent(p);
        w.setHints(Arrays.asList(Window.Hint.CENTERED));
        w.setCloseWindowWithEscape(true);
        gui.addWindowAndWait(w);
        return answer[0];
    }

    private static void say(MultiWindowTextGUI gui, String whose, String title, String text) {
        new Welcome(I18n.tr(key(whose, title)), text).show(gui);
    }

    /** A text and its buttons, the first one selected: which was pressed, -1 for Esc. */
    static int choose(MultiWindowTextGUI gui, String title, String text, String... labels) {
        int[] answer = {-1};
        BasicWindow w = new BasicWindow(title);
        Panel p = new Panel(new LinearLayout(Direction.VERTICAL));
        p.addComponent(new Label(Welcome.wrap(text, Welcome.width(gui.getScreen().getTerminalSize().getColumns()))));
        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));
        for (int i = 0; i < labels.length; i++) {
            int n = i;
            p.addComponent(new Button(labels[i], () -> { answer[0] = n; w.close(); }));
        }
        w.setComponent(p);
        w.setHints(Arrays.asList(Window.Hint.CENTERED));
        w.setCloseWindowWithEscape(true);
        gui.addWindowAndWait(w);
        return answer[0];
    }
}
