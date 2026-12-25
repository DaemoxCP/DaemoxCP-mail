package org.daemoxcp.mail.content;

/**
 * The panel's colours for text, readable in both themes: every text at least 4.5:1 against what is behind it, 3:1
 * when large (WCAG 1.4.3, the minimum the template promises).
 *
 * <p>Bootstrap's own colours do not all get there: its info and warning used as text (2.0:1 and 1.6:1 on white),
 * its pink for code on the tinted boxes, its grey on light grey, white on its info background. And its dark colours
 * belong to {@code data-bs-theme}, which the panel does not use (it has its own {@code data-theme}): in the dark
 * theme the texts Bootstrap paints with its secondary colour (form-text, text-body-secondary, text-muted) stayed
 * near black on the dark cards. Here they are set once, for every page that has the theme: the panel's pages and the
 * sign-in page. Measured on every page, in both themes, by tests/contrast-browser-test.js.
 */
public final class ReadableColors {

    private ReadableColors() {
    }

    public static final String CSS = """
        /* ===== READABLE COLOURS (ReadableColors): 4.5:1 for text, 3:1 when large, in both themes ===== */
        :root {
            /* Darker than Bootstrap's, so white on them and they on white both read: #0a58ca 6.4:1, #146c43 6.4:1,
               #b02a37 6.5:1, #0b7285 5.6:1 (Bootstrap's info, #0dcaf0, is 2.0:1), #5c636a 6.1:1. */
            --bs-primary-rgb: 10, 88, 202;
            --bs-success-rgb: 20, 108, 67;
            --bs-danger-rgb: 176, 42, 55;
            --bs-info-rgb: 11, 114, 133;
            --bs-secondary-rgb: 92, 99, 106;
            --bs-link-color: #0a58ca;
            --bs-code-color: #a61e5d;
            --text-muted: #5c636a;
            /* The panel's own red: as a background under white text (5.5:1, #e94560 is 3.8:1), and as text */
            --accent-bg: #c42d47;
            --accent-text: #b81f3b;
        }
        [data-theme="dark"] {
            /* Bootstrap keeps these for data-bs-theme: without them the secondary text (form-text) is near black,
               links dark on the dark cards */
            --bs-secondary-color: #adb5bd;
            --bs-link-color: #8bb9fe;
            --bs-link-color-rgb: 139, 185, 254;
            --bs-link-hover-color: #b5d2fe;
            --bs-link-hover-color-rgb: 181, 210, 254;
            --text-muted: #adb5bd;
            --accent-text: #ff8fa2;
        }
        /* Text in a colour: the light theme's yellow darker, the dark theme's colours lighter */
        .text-warning { color: #664d03 !important; }
        [data-theme="dark"] .text-primary { color: #8bb9fe !important; }
        [data-theme="dark"] .text-success { color: #8fd1b0 !important; }
        [data-theme="dark"] .text-danger { color: #f1aeb5 !important; }
        [data-theme="dark"] .text-warning { color: #ffda6a !important; }
        [data-theme="dark"] .text-info { color: #6edff6 !important; }
        /* On a coloured background the text takes that background's own colour: white, or black on yellow */
        .text-white-50 { color: rgba(255, 255, 255, .85) !important; }
        .bg-warning, .badge.bg-warning, .bg-warning :is(strong, b, p, span, small, label, h1, h2, h3, h4, h5, h6, .modal-title, .text-muted):not(.btn, .btn *) { color: #000 !important; }
        /* The info background is darker here (#0b7285) so that white reads on it: the dark text Bootstrap pairs with its
           light cyan (bg-info text-dark, sixteen places in the pages) is 2.8:1 on it, white 5.6:1. Measured 13/12/2026
           on Updates by contrast-browser-test.js, with packages whose update is the panel's own procedure. */
        .bg-info.text-dark { color: #fff !important; }
        .btn :is(strong, b, p, label, small, .text-muted, .text-body-secondary) { color: inherit !important; }
        /* A coloured mark inside a button (the recommended value's star) takes the button's own colour when the button
           fills, under the pointer or pressed: green on the filled grey is 1.1:1 */
        .btn:is(:hover, :active, .active) :is(.text-success, .text-danger, .text-warning, .text-info, .text-primary, .text-secondary) { color: inherit !important; }
        [data-theme="dark"] .alert :is(.text-muted, .text-body-secondary, small.text-muted) { color: inherit !important; }
        /* The outlined buttons: their text in the colours above, filled with the same colour on hover */
        .btn-outline-primary { --bs-btn-color: #0a58ca; --bs-btn-border-color: #0a58ca; --bs-btn-hover-color: #fff; --bs-btn-hover-bg: #0a58ca; --bs-btn-hover-border-color: #0a58ca; --bs-btn-active-color: #fff; --bs-btn-active-bg: #0a58ca; --bs-btn-active-border-color: #0a58ca; --bs-btn-disabled-color: #0a58ca; --bs-btn-disabled-border-color: #0a58ca; }
        .btn-outline-secondary { --bs-btn-color: #5c636a; --bs-btn-border-color: #5c636a; --bs-btn-hover-color: #fff; --bs-btn-hover-bg: #5c636a; --bs-btn-hover-border-color: #5c636a; --bs-btn-active-color: #fff; --bs-btn-active-bg: #5c636a; --bs-btn-active-border-color: #5c636a; --bs-btn-disabled-color: #5c636a; --bs-btn-disabled-border-color: #5c636a; }
        .btn-outline-success { --bs-btn-color: #146c43; --bs-btn-border-color: #146c43; --bs-btn-hover-color: #fff; --bs-btn-hover-bg: #146c43; --bs-btn-hover-border-color: #146c43; --bs-btn-active-color: #fff; --bs-btn-active-bg: #146c43; --bs-btn-active-border-color: #146c43; --bs-btn-disabled-color: #146c43; --bs-btn-disabled-border-color: #146c43; }
        .btn-outline-danger { --bs-btn-color: #b02a37; --bs-btn-border-color: #b02a37; --bs-btn-hover-color: #fff; --bs-btn-hover-bg: #b02a37; --bs-btn-hover-border-color: #b02a37; --bs-btn-active-color: #fff; --bs-btn-active-bg: #b02a37; --bs-btn-active-border-color: #b02a37; --bs-btn-disabled-color: #b02a37; --bs-btn-disabled-border-color: #b02a37; }
        .btn-outline-info { --bs-btn-color: #055160; --bs-btn-border-color: #0b7285; --bs-btn-hover-color: #fff; --bs-btn-hover-bg: #055160; --bs-btn-hover-border-color: #055160; --bs-btn-active-color: #fff; --bs-btn-active-bg: #055160; --bs-btn-active-border-color: #055160; --bs-btn-disabled-color: #055160; --bs-btn-disabled-border-color: #0b7285; }
        .btn-outline-warning { --bs-btn-color: #664d03; --bs-btn-border-color: #997404; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #ffc107; --bs-btn-hover-border-color: #ffc107; --bs-btn-active-color: #000; --bs-btn-active-bg: #ffc107; --bs-btn-active-border-color: #ffc107; --bs-btn-disabled-color: #664d03; --bs-btn-disabled-border-color: #997404; }
        [data-theme="dark"] .btn-outline-primary { --bs-btn-color: #8bb9fe; --bs-btn-border-color: #8bb9fe; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #8bb9fe; --bs-btn-hover-border-color: #8bb9fe; --bs-btn-active-color: #000; --bs-btn-active-bg: #8bb9fe; --bs-btn-active-border-color: #8bb9fe; --bs-btn-disabled-color: #8bb9fe; --bs-btn-disabled-border-color: #8bb9fe; }
        [data-theme="dark"] .btn-outline-secondary { --bs-btn-color: #adb5bd; --bs-btn-border-color: #6c757d; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #adb5bd; --bs-btn-hover-border-color: #adb5bd; --bs-btn-active-color: #000; --bs-btn-active-bg: #adb5bd; --bs-btn-active-border-color: #adb5bd; --bs-btn-disabled-color: #adb5bd; --bs-btn-disabled-border-color: #6c757d; }
        [data-theme="dark"] .btn-outline-success { --bs-btn-color: #8fd1b0; --bs-btn-border-color: #8fd1b0; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #8fd1b0; --bs-btn-hover-border-color: #8fd1b0; --bs-btn-active-color: #000; --bs-btn-active-bg: #8fd1b0; --bs-btn-active-border-color: #8fd1b0; --bs-btn-disabled-color: #8fd1b0; --bs-btn-disabled-border-color: #8fd1b0; }
        [data-theme="dark"] .btn-outline-danger { --bs-btn-color: #f1aeb5; --bs-btn-border-color: #f1aeb5; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #f1aeb5; --bs-btn-hover-border-color: #f1aeb5; --bs-btn-active-color: #000; --bs-btn-active-bg: #f1aeb5; --bs-btn-active-border-color: #f1aeb5; --bs-btn-disabled-color: #f1aeb5; --bs-btn-disabled-border-color: #f1aeb5; }
        [data-theme="dark"] .btn-outline-info { --bs-btn-color: #6edff6; --bs-btn-border-color: #6edff6; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #6edff6; --bs-btn-hover-border-color: #6edff6; --bs-btn-active-color: #000; --bs-btn-active-bg: #6edff6; --bs-btn-active-border-color: #6edff6; --bs-btn-disabled-color: #6edff6; --bs-btn-disabled-border-color: #6edff6; }
        [data-theme="dark"] .btn-outline-warning { --bs-btn-color: #ffda6a; --bs-btn-border-color: #ffda6a; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #ffda6a; --bs-btn-hover-border-color: #ffda6a; --bs-btn-active-color: #000; --bs-btn-active-bg: #ffda6a; --bs-btn-active-border-color: #ffda6a; --bs-btn-disabled-color: #ffda6a; --bs-btn-disabled-border-color: #ffda6a; }
        [data-theme="dark"] .btn-outline-dark { --bs-btn-color: #dee2e6; --bs-btn-border-color: #adb5bd; --bs-btn-hover-color: #000; --bs-btn-hover-bg: #dee2e6; --bs-btn-hover-border-color: #dee2e6; --bs-btn-active-color: #000; --bs-btn-active-bg: #dee2e6; --bs-btn-active-border-color: #dee2e6; --bs-btn-disabled-color: #dee2e6; --bs-btn-disabled-border-color: #adb5bd; }
        """;
}
