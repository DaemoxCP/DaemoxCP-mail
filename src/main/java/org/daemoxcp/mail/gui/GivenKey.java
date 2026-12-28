package org.daemoxcp.mail.gui;

import org.daemoxcp.mail.i18n.I18n;

/**
 * A private key in a field of the terminal menu: one that was already given, or saved, is never written on the screen, where
 * a shared window or a recorded session would keep it. In its place a sentence says that it is there; left as it is, the key
 * stays the one it was, and what is typed or pasted beside the sentence takes its place. The same in both panels.
 */
final class GivenKey {

    private String given = "";

    /** What the field shows for this key: the sentence for a PEM, a path as it is. */
    String shown(String key) {
        given = key == null ? "" : key;
        return given.contains("PRIVATE KEY-----") ? sentence() : given;
    }

    /** What the field means: the key already given, or what was typed. */
    String meant(String typed) {
        if (!typed.contains(sentence())) return typed;
        String rest = typed.replace(sentence(), "").strip();
        return rest.isEmpty() ? given : rest;
    }

    private static String sentence() { return I18n.tr("console.guide.key.given"); }
}
