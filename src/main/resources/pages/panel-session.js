// The warning before the session ends for inactivity (r9, on r14's half hour). The server ends a session after
// half an hour without a request of the administrator's (WebSessions.IDLE_SECONDS); it writes the time at most once a
// minute, so the page counts a minute less (data-session-seconds). Two minutes before, a dialog says so and offers to
// stay: staying is one request (GET /api/session). Closing the dialog is staying too: whoever closes it is there.
// Nobody answers: the page signs out by itself, so the session ends when the page says it does, and the sign-in page
// says why. A refresh the page does on a timer is not activity (panelRepeat in head.html), as for the server.
// The panel's tabs tell each other their last request (BroadcastChannel): a tab left alone does not warn, nor sign
// out, while another one is used.
(function () {
    var template = document.getElementById('panelSessionTemplate');
    if (!template) return;
    document.body.appendChild(template.content.cloneNode(true));
    var modal = document.getElementById('panelSessionModal');
    var sessionMs = Number(modal.getAttribute('data-session-seconds')) * 1000;
    var minutes = Number(modal.getAttribute('data-session-minutes'));
    var warnMs = 120 * 1000;
    if (!(sessionMs > warnMs)) return;
    var last = window.panelLastActivity || Date.now();
    var told = 0;
    var shown = false;
    var leaving = false;
    var opener = null;
    var channel = null;
    try { channel = new BroadcastChannel('daemoxcp-mail-session'); } catch (e) { channel = null; }
    if (channel) {
        channel.onmessage = function (e) {
            // Another tab's last request: a time, and not one from the future.
            if (typeof e.data !== 'number' || e.data - Date.now() > 5000) return;
            last = Math.max(last, e.data);
        };
    }

    function left() {
        return last + sessionMs - Date.now();
    }

    function clock(ms) {
        var s = Math.max(0, Math.ceil(ms / 1000));
        return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    }

    function say(ms) {
        document.getElementById('panelSessionText').textContent = t('session.idleText', { minutes: minutes, left: clock(ms) });
    }

    function show(ms) {
        say(ms);
        if (shown) return;
        shown = true;
        opener = document.activeElement;
        bootstrap.Modal.getOrCreateInstance(modal).show();
    }

    function hide() {
        if (!shown) return;
        bootstrap.Modal.getOrCreateInstance(modal).hide();
    }

    function stay() {
        fetch('/api/session', { headers: { 'Accept': 'application/json' } }).catch(function () { });
    }

    // where: '/index?session=idle' when the time ran out, '/' when the administrator chose to sign out.
    function signOut(where) {
        if (leaving) return;
        leaving = true;
        // The 401 of an already ended session must not take the page elsewhere first (head.html).
        window.panelSessionEnded = true;
        var field = document.getElementById('csrf_token');
        fetch('/api/logout', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ csrf_token: field ? field.value : '' })
        }).catch(function () { }).then(function () { location.replace(where); });
    }

    modal.addEventListener('shown.bs.modal', function () {
        document.getElementById('panelSessionStay').focus();
    });
    modal.addEventListener('hidden.bs.modal', function () {
        shown = false;
        if (!leaving && left() <= warnMs) stay();
        if (opener && document.contains(opener) && typeof opener.focus === 'function') opener.focus();
        opener = null;
    });
    document.getElementById('panelSessionStay').addEventListener('click', hide);
    document.getElementById('panelSessionLeave').addEventListener('click', function () { signOut('/'); });

    setInterval(function () {
        var own = window.panelLastActivity || 0;
        if (own > last) last = own;
        if (channel && own > told) {
            told = own;
            channel.postMessage(own);
        }
        if (leaving) return;
        var ms = left();
        if (ms <= 0) signOut('/index?session=idle');
        else if (ms <= warnMs) show(ms);
        else hide();
    }, 1000);
})();
