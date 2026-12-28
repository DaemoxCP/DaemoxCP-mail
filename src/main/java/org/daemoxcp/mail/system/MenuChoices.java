package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.WholeFile;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.TreeMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * What was chosen in the terminal menu and the panel cannot know by looking at the server (28/12/2026): the menu's
 * language, that the server's clock is kept by something else, the first administrator until there is a MySQL. A file of "name=value"
 * lines, root's only. DaemoxCP Web has the same.
 */
public final class MenuChoices {

    private static final Logger LOGGER = Logger.getLogger(MenuChoices.class.getName());

    /** The menu's language, one of the panel's. */
    public static final String LANGUAGE = "language";
    /** The first administrator, asked for before there is a MySQL to write them in: until the installation makes them. */
    public static final String ADMIN = "admin", ADMIN_EMAIL = "admin-email";
    /** The mail server's name given for the installation, to try it again with the same. */
    public static final String MAIL_NAME = "mail-name";
    /** "done" once the menu's first step was gone through, whatever was chosen in it. */
    public static final String TIME = "time";

    static Path file = Path.of(SetupState.DIR, "menu-choices");

    private MenuChoices() {}

    /** The choice, or "" when there is none (or the file cannot be read: the menu asks again). */
    public static synchronized String get(String name) { return read().getProperty(name, "").strip(); }

    public static synchronized void set(String name, String value) {
        Properties all = read();
        if (value.equals(all.getProperty(name))) return;
        all.setProperty(name, value);
        StringBuilder text = new StringBuilder("# " + PanelMarker.WRITTEN + ": the choices made in the terminal menu.\n");
        new TreeMap<>(all).forEach((k, v) -> text.append(k).append('=').append(v).append('\n'));
        try {
            Files.createDirectories(file.getParent());
            WholeFile.writePrivate(file, text.toString());
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "The menu's choice was not written: " + name, e);
        }
    }

    private static Properties read() {
        Properties p = new Properties();
        try {
            if (Files.isRegularFile(file)) p.load(new StringReader(Files.readString(file)));
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.log(Level.WARNING, "The menu's choices cannot be read: " + file, e);
        }
        return p;
    }
}
