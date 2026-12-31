// The "the server needs a restart" strip at the top of every page, the restart window and a confirmation
// window for the whole panel (finding 185). The frame (Layout.rebootFrame) adds them for those who see the
// system; the button and the windows only for those who can change it.
//
// Before, the restart was at the bottom of the system card, on the Updates page, and asked to
// type a phrase in a browser window; that it was needed was said only by a tag in the same
// card. Installed kernel patches stayed without effect until someone happened to come by.
var panelReboot = { state: null, poll: null, at: 0, sawDown: false };

function panelRebootApi(action, extra) {
    var token = document.getElementById('csrf_token');
    return fetch('/api/updates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.assign({ action: action, csrf_token: token ? token.value : '' }, extra || {}))
    }).then(function (r) {
        // A response that is not JSON (Cloudflare when the origin is down: 52x in HTML) counts as
        // the server not answering.
        return r.json().then(function (j) { j.status = r.status; return j; },
                             function () { return { success: false, network: true, status: r.status }; });
    }).catch(function (e) { return { success: false, network: true, error: t('common.networkError', { message: e.message }) }; });
}

function panelRebootEl(tag, className, text) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
}

// The words of a button or a title written by a script, after a decorative icon (icons everywhere, 18/12/2026):
// in place of textContent, which would take the icon away with the old words.
function panelIconText(el, icon, text) {
    var i = panelRebootEl('i', 'fas ' + icon + ' me-1');
    i.setAttribute('aria-hidden', 'true');
    el.replaceChildren(i, document.createTextNode(String(text)));
}

function panelRebootButton(className, icon, label, action) {
    var b = panelRebootEl('button', className);
    b.type = 'button';
    var i = panelRebootEl('i', 'fas ' + icon + ' me-1');
    i.setAttribute('aria-hidden', 'true');
    b.append(i, label);
    b.setAttribute('data-on-click', action);
    return b;
}

// When the window's content changes, the pressed button may disappear: focus would go outside
// the window, and Esc would no longer close it (Bootstrap listens for keys on the window). It is put
// back on the close button (r9: focus is never lost).
function panelRebootKeepFocus() {
    var modal = document.getElementById('panelRebootModal');
    if (modal && modal.classList.contains('show') && !modal.contains(document.activeElement)) {
        var close = modal.querySelector('.btn-close');
        if (close) close.focus();
    }
}

function panelRebootWhy(r) {
    if (r.state === 'needed') return t('rb.needed', { installed: r.installedKernel, running: r.runningKernel });
    if (r.state === 'advised') return t('rb.advised');
    return '';
}

// The strip: it appears only if needed (or if a restart is already scheduled), and it is reread after every action.
function panelRebootRefresh() {
    var box = document.getElementById('panelRebootBanner');
    if (!box) return Promise.resolve(null);
    return panelRebootApi('reboot_state').then(function (r) {
        panelReboot.state = r;
        panelRestartLock(!!(r && r.success && r.scheduled));
        // A restart scheduled from another page or by someone else: this page too follows it, and lands on the sign-in,
        // which says that the server has been restarted (as in DaemoxCP Web; until 31/12/2026 only the page that had
        // scheduled it did, the others went to a sign-in that spoke of an ended session).
        if (r && r.success && r.scheduled && r.at && !panelReboot.poll) {
            panelReboot.at = panelRebootAt(r);
            panelReboot.sawDown = false;
            panelRebootWatch();
        }
        document.dispatchEvent(new CustomEvent('panel:reboot', { detail: r }));
        if (window.panelRebootPending) return r;
        if (!r || !r.success || (r.state === 'none' && !r.scheduled)) {
            box.hidden = true;
            box.replaceChildren();
            return r;
        }
        var alert = panelRebootEl('div', 'alert ' + (r.state === 'advised' && !r.scheduled ? 'alert-info' : 'alert-warning')
            + ' d-flex flex-wrap align-items-center gap-2 mb-0');
        alert.setAttribute('role', 'status');
        var icon = panelRebootEl('i', 'fas ' + (r.scheduled ? 'fa-clock' : 'fa-rotate-right'));
        icon.setAttribute('aria-hidden', 'true');
        var text = panelRebootEl('span', 'flex-grow-1', r.scheduled
            ? (r.at ? t('rb.lockedAt', { time: panelRebootTime(r.at) }) : t('rb.locked')) : panelRebootWhy(r));
        alert.append(icon, text);
        if (box.getAttribute('data-can-reboot') === 'true') {
            alert.append(r.scheduled
                ? panelRebootButton('btn btn-sm btn-outline-dark', 'fa-ban', t('rb.cancel'), 'panelRebootCancel()')
                : panelRebootButton('btn btn-sm btn-warning', 'fa-rotate-right', t('rb.open'), 'panelRebootOpen()'));
        } else {
            alert.append(panelRebootEl('span', 'small', t('rb.askSuperadmin')));
        }
        box.replaceChildren(alert);
        box.hidden = false;
        return r;
    });
}

// The restart time in the viewer's time zone (r13: it is converted only to show it).
function panelRebootTime(ms) {
    return new Intl.DateTimeFormat(window.I18N_LANG || undefined, { hour: '2-digit', minute: '2-digit', timeZoneName: 'short' })
        .format(new Date(ms));
}

// With the scheduled restart the panel is read-only (RestartLock on the server, which refuses anyway): the
// page's buttons look switched off and do nothing, and whoever presses one reads why and what they can do.
// The restart strip, its windows, the menu, the tabs and the parts to open and close remain: only the
// page's content (#main) is locked.
function panelRestartLock(on) {
    document.body.classList.toggle('panel-restart-locked', on);
}

function panelRestartBlocked(e) {
    if (!document.body.classList.contains('panel-restart-locked')) return;
    var el = e.type === 'submit' ? e.target
        : e.target.closest && e.target.closest('button, input[type="submit"], input[type="button"], input[type="checkbox"], input[type="radio"], [data-on-click]');
    if (!el || !el.closest('#main')) return;
    if (el.closest('#panelRebootBanner, .modal, .panel-notices, [data-bs-toggle], [data-bs-dismiss], summary, .btn-close')) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (!panelReboot.notice || !panelReboot.notice.isConnected) {
        panelReboot.notice = panelSay('warning', t('rb.lockedClick'));
    }
}
document.addEventListener('click', panelRestartBlocked, true);
document.addEventListener('submit', panelRestartBlocked, true);

// The window: why, what stops, when; then the countdown and the server's return.
function panelRebootOpen() {
    var body = document.getElementById('panelRebootBody');
    var go = document.getElementById('panelRebootGo');
    var when = document.getElementById('panelRebootWhen');
    if (!body || !go) return;
    body.replaceChildren(panelRebootEl('p', 'text-muted mb-0', t('rb.reading')));
    go.disabled = true;
    go.hidden = false;
    when.hidden = false;
    bootstrap.Modal.getOrCreateInstance(document.getElementById('panelRebootModal')).show();
    panelRebootApi('reboot_preview').then(function (r) {
        body.replaceChildren();
        if (!r.success) {
            body.append(panelRebootEl('div', 'alert alert-danger mb-0', r.error || t('common.errorShort')));
            when.hidden = true;
            go.hidden = true;
            return;
        }
        var why = panelRebootWhy(panelReboot.state || {});
        if (why) body.append(panelRebootEl('p', '', why));
        var services = (r.services || []).join(', ');
        if (services) body.append(panelRebootEl('p', '', t('rb.stops', { list: services })));
        body.append(panelRebootEl('p', '', t('rb.mailDown')));
        body.append(panelRebootEl('p', '', t('rb.panelBack')));
        if (r.noshutdownWarning) body.append(panelRebootEl('div', 'alert alert-warning mb-0', r.noshutdownWarning));
        go.disabled = false;
    });
}

function panelRebootGo() {
    var go = document.getElementById('panelRebootGo');
    var body = document.getElementById('panelRebootBody');
    var picked = document.querySelector('input[name="panelRebootMinutes"]:checked');
    var minutes = picked ? Number(picked.value) : 1;
    go.disabled = true;
    panelRebootApi('reboot_now', { confirm: 'REBOOT THE SERVER', minutes: minutes }).then(function (r) {
        if (!r.success) {
            body.append(panelRebootEl('div', 'alert alert-danger mt-2 mb-0', r.error || t('common.errorShort')));
            go.disabled = false;
            return;
        }
        panelReboot.at = Date.now() + minutes * 60000;
        panelReboot.sawDown = false;
        body.replaceChildren(panelRebootEl('p', 'fw-semibold', t('rb.at', { time: panelRebootTime(panelReboot.at) })),
            panelRebootButton('btn btn-outline-secondary', 'fa-ban', t('rb.cancel'), 'panelRebootCancel()'));
        go.hidden = true;
        document.getElementById('panelRebootWhen').hidden = true;
        panelRebootKeepFocus();
        panelRebootRefresh();
        panelRebootWatch();
    });
}

function panelRebootCancel() {
    panelRebootApi('reboot_cancel').then(function (r) {
        if (panelReboot.poll) { clearInterval(panelReboot.poll); panelReboot.poll = null; }
        window.panelRebootPending = false;
        var body = document.getElementById('panelRebootBody');
        if (body) body.replaceChildren(panelRebootEl('div', 'alert alert-' + (r.success ? 'success' : 'danger') + ' mb-0',
            r.success ? t('rb.cancelled') : (r.error || t('common.errorShort'))));
        panelRebootKeepFocus();
        panelRebootRefresh();
    });
}

// After the restart time: while the server is shutting down (it still answers, but without a session: MySQL
// has already stopped) or is down (it does not answer), it says that it is restarting. When it comes back,
// after having been down, the session is gone (it is valid for one run only): it goes to the login, which
// says that the server has been restarted. If after ten minutes it has never been down, the restart did
// not happen.
// A page that slept meanwhile (a closed laptop, a hidden tab) finds the server back without having seen it down: long after
// the time a lost session is not the shutdown's any more, and it goes to the sign-in too. One cancelled or moved from
// another page: asked every 30 seconds before the time; once it has come, over after a minute and a half (a server that
// shuts down may answer so for a moment).
function panelRebootWaiting() {
    var box = document.getElementById('panelRebootBanner');
    var line = panelRebootEl('div', 'alert alert-warning mb-0', t('rb.waiting'));
    line.setAttribute('role', 'status');
    if (box) { box.replaceChildren(line); box.hidden = false; }
    var body = document.getElementById('panelRebootBody');
    if (body) body.replaceChildren(panelRebootEl('p', 'mb-0', t('rb.waiting')));
}

// The restart's time by this browser's clock, which may be minutes away from the server's: what is counted here starts from it.
function panelRebootAt(r) {
    return r.now ? Date.now() + (r.at - r.now) : r.at;
}

// The one that was followed is no more: the strip is read again, and follows the new one if there is one.
function panelRebootAgain() {
    clearInterval(panelReboot.poll);
    panelReboot.poll = null;
    window.panelRebootPending = false;
    panelRebootRefresh();
}

function panelRebootWatch() {
    if (panelReboot.poll) clearInterval(panelReboot.poll);
    panelReboot.asked = Date.now();
    panelReboot.poll = panelRepeat(function () {
        var early = Date.now() < panelReboot.at;
        if (early && Date.now() - panelReboot.asked < 30000) return;
        panelReboot.asked = Date.now();
        // From here a lost session is the restart's, not a reason to leave at once (head.html reads this).
        if (!early) window.panelRebootPending = true;
        panelRebootApi('reboot_state').then(function (r) {
            if (!panelReboot.poll) return;
            var known = r && r.success && !r.scheduledUnknown, on = known && r.scheduled && r.at;
            if (early) {
                if (known && (!r.scheduled || (on && Math.abs(panelRebootAt(r) - panelReboot.at) > 30000))) panelRebootAgain();
                return;
            }
            if (r && r.network) {
                panelReboot.sawDown = true;
                panelRebootWaiting();
            } else if (r && r.status === 401) {
                if (panelReboot.sawDown || Date.now() > panelReboot.at + 3 * 60000) {
                    clearInterval(panelReboot.poll);
                    location.replace('/index?session=' + (panelReboot.sawDown ? 'rebooted' : 'ended'));
                } else {
                    panelRebootWaiting();
                }
            } else if (on && panelRebootAt(r) > Date.now()) {
                panelRebootAgain();
            } else if (Date.now() > panelReboot.at + (known && !r.scheduled ? 1.5 : 10) * 60000) {
                panelRebootAgain();
            }
        });
    }, 5000);
}

// A panel confirmation, instead of prompt(): title, text and the button that does the thing.
// Returns a promise: true if the button was pressed, false otherwise.
function panelAsk(options) {
    var modal = document.getElementById('panelAskModal');
    if (!modal) return Promise.resolve(window.confirm(options.text || ''));
    panelIconText(document.getElementById('panelAskTitle'), options.danger ? 'fa-triangle-exclamation' : 'fa-circle-question', options.title || '');
    var body = document.getElementById('panelAskBody');
    body.replaceChildren();
    String(options.text || '').split('\n').forEach(function (line) { if (line.trim()) body.append(panelRebootEl('p', '', line)); });
    var go = document.getElementById('panelAskGo');
    go.className = 'btn ' + (options.danger ? 'btn-danger' : 'btn-primary');
    panelIconText(go, options.danger ? 'fa-triangle-exclamation' : 'fa-check', options.confirm || t('common.confirm'));
    return new Promise(function (resolve) {
        var answered = false;
        panelAsk.resolve = function (value) { if (!answered) { answered = true; resolve(value); } };
        modal.addEventListener('hidden.bs.modal', function () { panelAsk.resolve(false); }, { once: true });
        bootstrap.Modal.getOrCreateInstance(modal).show();
    });
}

// A one-sentence confirmation, instead of confirm() (finding 198): "Go ahead?", the sentence, and the button;
// red when something is removed. Returns a promise, like panelAsk.
function panelConfirm(text, danger) {
    return panelAsk({ title: t('gd.confirmTitle'), text: text, confirm: t(danger ? 'gd.confirmDanger' : 'gd.confirmGo'), danger: !!danger });
}

// How a script scrolls the page: smoothly, unless the system asks for less motion (r9; the styles' own rule is in
// touch-and-motion.css). el.scrollIntoView({ block: 'start', behavior: panelScrollBehavior() }).
function panelScrollBehavior() {
    return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
}

// A panel notice, instead of alert() (finding 198): it does not stop the page, screen readers read it (role
// alert for errors and requests, status for outcomes), the color says what it is and so does the hidden word.
// Successful outcomes disappear by themselves after 10 s; errors and requests stay until they are closed.
// It gives back the notice, for whoever wants to take it away before.
function panelSay(kind, text) {
    var s = String(text === undefined || text === null ? '' : text);
    var k = { success: 1, danger: 1, warning: 1, info: 1 }[kind] ? kind : 'info';
    // A text that starts with a mark says its kind with it (the panel's answers, written for alert() before): the kind
    // is taken from the mark, which then goes, because the notice's icon says it (frame.css).
    var mark = /^([\u2713\u2717\u26a0])\ufe0f?\s*/.exec(s);
    if (mark) { k = { '\u2713': 'success', '\u2717': 'danger', '\u26a0': 'warning' }[mark[1]]; s = s.slice(mark[0].length); }
    var box = panelNoticeBox();
    var n = panelRebootEl('div', 'alert alert-' + k + ' alert-dismissible shadow-sm mb-2');
    n.setAttribute('role', k === 'danger' || k === 'warning' ? 'alert' : 'status');
    n.append(panelRebootEl('span', 'visually-hidden', t('notice.' + k) + ': '));
    s.split('\n').forEach(function (line) { if (line.trim()) n.append(panelRebootEl('p', 'mb-1', line)); });
    var close = document.createElement('button');
    close.type = 'button';
    close.className = 'btn-close';
    close.setAttribute('aria-label', t('common.close'));
    close.addEventListener('click', function () { panelNoticeDrop(n); });
    n.append(close);
    box.append(n);
    // In a window taller than the screen, the notice in sight, next to the buttons that asked for it.
    if (box.id !== 'panelNotices' && n.scrollIntoView) n.scrollIntoView({ block: 'nearest' });
    if (k === 'success' || k === 'info') setTimeout(function () { panelNoticeDrop(n); }, 10000);
    return n;
}

// A refused answer said as one, for the pages that draw what comes back (a report, a table, the next step) and would
// otherwise draw it empty and say nothing: true, after a red notice with the server's words, when the server answered
// success false. Until 15/12/2026 a refused DNS check, "fix everything" or hostname change showed an empty result.
function panelRefused(data) {
    if (!data || data.success !== false) return false;
    panelSay('danger', '\u2717 ' + (data.error || data.message || t('common.errorShort')));
    return true;
}

// Something copied for whoever asks; done once it is. A browser that does not let it be copied is said: until 29/12/2026 it was
// silence, and what was pasted afterwards was whatever had been copied before (tests/silent-copies.js looks for it).
async function panelCopy(text, done) {
    try {
        await navigator.clipboard.writeText(text);
    } catch (e) {
        panelSay('warning', t('common.notCopied'));
        return;
    }
    if (done) done();
}

// The outcome of a request, said as what it is: green when the server answered success, red when it did not, with the
// server's own words (a refusal's summary and its reason, when it gives both). For whoever only says how it went: the
// kind comes from the answer, never written beside the words. Until 25/12/2026 a service started from Home, the reload
// of the permanent bans and the mail jails' installation said "Done" in red, and a refused ban was blue, as if done
// (tests/notice-kinds.js looks for every call that fixes the kind of words that depend on the answer).
function panelSayAnswer(data) {
    var ok = !!data && data.success === true;
    var words = !data ? [] : ok ? [data.message] : [data.message, data.error];
    words = words.filter(function (w, i) { return w && words.indexOf(w) === i; });
    panelSay(ok ? 'success' : 'danger', words.join('\n') || t(ok ? 'common.done' : 'common.errorShort'));
    return ok;
}

// A notice taken away. Inside a window, if it had the focus (its own close button), the focus goes to the window:
// left on the body, Escape no longer closed the window (sieve-rules-browser-test.js, 15/12/2026).
function panelNoticeDrop(n) {
    var m = n.closest('.modal');
    var had = n.contains(document.activeElement);
    n.remove();
    if (m && had && m.classList.contains('show')) m.focus();
}

// Where a notice goes. With a window open, inside the one on top, just above its buttons. Above the page, the notices
// covered the windows: three refusals on the Firewall page, and the "Yes" of the question that came after them could
// not be pressed (15/12/2026); the errors of the Mailboxes windows lay over the windows' own fields; and for a screen
// reader an open window (aria-modal) hides the rest of the page, so a notice outside it was not read. Without a
// window, at the top of the page. The page's notices, while a window is open, are under it (frame.css).
function panelNoticeBox(except) {
    var open = Array.prototype.filter.call(document.querySelectorAll('.modal.show'),
        function (m) { return m !== except; });
    var top = open.length ? open[open.length - 1] : null;
    var box;
    if (top) {
        box = top.querySelector('.panel-dialog-notices');
        if (box) return box;
        box = document.createElement('div');
        box.className = 'panel-dialog-notices';
        var foot = top.querySelector('.modal-footer');
        if (foot) foot.parentNode.insertBefore(box, foot);
        else (top.querySelector('.modal-body') || top.querySelector('.modal-content') || top).append(box);
        return box;
    }
    box = document.getElementById('panelNotices');
    if (!box) {
        box = document.createElement('div');
        box.id = 'panelNotices';
        box.className = 'panel-notices';
        document.body.appendChild(box);
    }
    return box;
}

// A window that closes gives its notices to what is left: the window below, or the page. An error stays until it is
// closed, and a page that says something and then closes the window would have said it where nobody sees it.
document.addEventListener('hide.bs.modal', function (e) {
    if (e.defaultPrevented || !e.target.querySelector) return;
    var box = e.target.querySelector('.panel-dialog-notices');
    if (!box) return;
    var notices = Array.prototype.slice.call(box.children);
    box.remove();
    if (!notices.length) return;
    var to = panelNoticeBox(e.target);
    notices.forEach(function (n) { to.append(n); });
});

// The same, with the red button: for what removes, revokes or resets.
function panelConfirmDanger(text) {
    return panelConfirm(text, true);
}

function panelAskYes() {
    if (panelAsk.resolve) panelAsk.resolve(true);
    bootstrap.Modal.getOrCreateInstance(document.getElementById('panelAskModal')).hide();
}

// What had the focus may go away with its line: a ban ended, a file deleted, a list drawn again. The browser then leaves
// the focus on nothing, and whoever listens to the page starts again from its top. It goes to the title of the card, or of
// the window, the thing was in (28/12/2026). What a script chooses itself wins: this runs after it.
var panelFocused = { el: null, above: [] };
function panelAbove(el) {
    var above = [];
    for (var n = el && el.parentElement; n && n !== document.body; n = n.parentElement) above.push(n);
    return above;
}
function panelFocusNear(above) {
    for (var i = 0; i < above.length; i++) {
        var title = above[i].isConnected && Array.prototype.find.call(above[i].querySelectorAll('h1, h2, h3, h4, h5'), function (h) { return h.offsetParent !== null; });
        if (!title) continue;
        if (!title.hasAttribute('tabindex')) title.tabIndex = -1;
        title.focus({ preventScroll: true });
        return;
    }
}
document.addEventListener('focusin', function (e) { panelFocused = { el: e.target, above: panelAbove(e.target) }; });
new MutationObserver(function () {
    if (!panelFocused.el || panelFocused.el.isConnected) return;
    var above = panelFocused.above;
    panelFocused = { el: null, above: [] };
    if (!document.activeElement || document.activeElement === document.body) panelFocusNear(above);
}).observe(document.documentElement, { childList: true, subtree: true });

// Focus goes back to where it was when a window closes (r9). Bootstrap gives it back by itself only to windows
// opened with data-bs-toggle, and when a window opens on top of another it removes the latter's Tab trap without
// ever giving it back. The panel's windows opened by code on top of another ("Go ahead?", the recent
// confirmation: revealing a password, the keys) thus left focus on the body: the window below no longer heard
// Esc, and whoever uses the keyboard or a screen reader was left outside, behind (test from a clean server,
// 2026-11-18). On opening, it remembers who had focus; on closing, the window still open below takes back the
// trap, and focus returns to whoever had it or, if that is gone, to the window itself; with no window left, to the title
// of the card it was in.
document.addEventListener('show.bs.modal', function (e) {
    var a = document.activeElement;
    e.target.panelFocusBefore = a && a !== document.body ? a : null;
    e.target.panelFocusAbove = panelAbove(e.target.panelFocusBefore);
});
// Opened on top of another, the new window did not even take focus: Bootstrap 5.3.0's trap moves it onto
// the new window BEFORE switching off the trap of the window below, which takes it back immediately. The
// question was not read, and Enter and Esc went to the window behind. Once fully open, if focus is not its
// own, its trap restarts (now it is the only one) and takes it.
document.addEventListener('shown.bs.modal', function (e) {
    if (e.target.contains(document.activeElement)) return;
    var inst = window.bootstrap && bootstrap.Modal.getInstance(e.target);
    var trap = inst && inst._focustrap;
    if (trap) { trap.deactivate(); trap.activate(); }
    if (!e.target.contains(document.activeElement)) e.target.focus();
});
document.addEventListener('hidden.bs.modal', function (e) {
    var open = Array.prototype.filter.call(document.querySelectorAll('.modal.show'), function (m) { return m !== e.target; });
    var top = open.length ? open[open.length - 1] : null;
    if (top && window.bootstrap) {
        var inst = bootstrap.Modal.getInstance(top);
        var trap = inst && inst._focustrap;
        if (trap) { trap.deactivate(); trap.activate(); }
    }
    var back = e.target.panelFocusBefore;
    e.target.panelFocusBefore = null;
    // Disabled (the button that asked for the confirmation and is now working) does not take focus: then the window.
    var usable = back && document.contains(back) && back.offsetParent !== null && !back.disabled && (!top || top.contains(back));
    if (usable) back.focus();
    if (top && !top.contains(document.activeElement)) top.focus();
    if (!top && back && !document.contains(back)) panelFocusNear(e.target.panelFocusAbove);
});

// The windows are in a <template> (Layout.rebootFrame) and are put at the end of the page: inside the
// page, before its title, their <h2> came before the page's own.
document.addEventListener('DOMContentLoaded', function () {
    var tpl = document.getElementById('panelRebootTemplates');
    if (tpl) document.body.appendChild(tpl.content.cloneNode(true));
    panelRebootRefresh();
});
