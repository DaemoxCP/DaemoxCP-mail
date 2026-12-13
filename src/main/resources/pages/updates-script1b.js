// The outcome arrives as a server code; here the name in the language of the page.
function updOutcome(v) {
    return ({ consistent: t('up.eConsistent'), DIVERGES: t('up.eDiverges'), MIXED: t('up.eMixed'), absent: t('up.eMissing'),
              'port-beside-base': t('up.ePortBeside') })[v] || v;
}

async function defCheck() {
    const el = document.getElementById('def-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.comparing')) + '';
    const r = await updApi('defaults_check');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const rm = r.branch || {};
    let h = '';
    if (rm.branch) {
        h += '<div class="alert alert-' + (rm.branch === 'quarterly' ? 'warning' : rm.branch === 'latest' ? 'info' : 'secondary')
           + ' py-2"><strong>' + escHtml(t('up.branchIs', { branch: rm.branch })) + '</strong>'
           + (rm.url ? ' &mdash; <code>' + updEsc(rm.url) + '</code>' : '')
           + '<br><span class="small">' + updEsc(rm.explanation) + '</span>'
           + '<br><span class="small text-muted">' + updEsc(rm.where) + '</span></div>';
    }
    h += '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><thead><tr>'
          + '<th scope="col">' + escHtml(t('up.colComponent')) + '</th><th scope="col">' + escHtml(t('up.colFbsdDefault')) + '</th><th scope="col">' + escHtml(t('up.colInstalled')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th></tr></thead><tbody>';
    (r.lines || []).forEach(x => {
        const cls = x.outcome === 'consistent' ? 'upd-badge-ok'
                  : (x.outcome === 'DIVERGES' ? 'upd-badge-stop' : 'upd-badge-warn');
        const outside = x.outsideDefault
            ? '<br><span class="small text-danger">' + escHtml(t('up.outsideDefault')) + ' <code>'
              + updEsc(x.outsideDefault) + '</code></span>' : '';
        let dependentsHtml = '';
        (x.dependents || []).forEach(d => {
            const q = d.requiredBy || [];
            // "it can be removed" was a conclusion, not a measurement: %rn only says who
            // DECLARES it. Here we say exactly this, and for the openssl port we offer the
            // real measurement, which looks at what the live processes have really opened.
            dependentsHtml += '<br><span class="small ' + (q.length ? 'text-muted' : 'text-muted') + '">'
                 + '<code>' + updEsc(d.pkgName) + '</code> '
                 + (q.length
                    ? escHtml(t('up.declaredBy', { list: q.join(', ') }))
                    : escHtml(t('up.declaredByNone')))
                 + '</span>';
            if (d.pkgName === 'openssl') {
                dependentsHtml += '<br><button class="btn btn-sm btn-outline-primary mt-1" data-on-click="sslUsage()">'
                     + '<i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i>' + escHtml(t('up.whoUses')) + '</button>';
            }
        });
        h += '<tr class="upd-cell"><td><strong>' + updEsc(x.component) + '</strong><br>'
           + '<span class="small text-muted">' + updEsc(x.why) + '</span></td>'
           + '<td><code>' + updEsc(x.defaultValue) + '</code></td>'
           + '<td><code>' + updEsc(x.installed || '-') + '</code></td>'
           + '<td><span class="badge ' + cls + '">' + escHtml(updOutcome(x.outcome)) + '</span>' + outside + dependentsHtml + '</td></tr>';
    });
    h += '</tbody></table></div>'
       + '<div id="ssl-usage" class="mb-2"></div>'
       + '<div class="small text-muted"><strong>' + escHtml(t('up.source')) + '</strong> ' + updEsc(r.source) + '<br>'
       + '<i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + updEsc(r.caveat) + '</div>';
    el.innerHTML = h;
}

// ---------- who really uses the openssl port ----------
async function sslUsage() {
    const el = document.getElementById('ssl-usage');
    el.innerHTML = '<div class="alert alert-secondary py-2 mb-0"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>'
                 + escHtml(t('up.lookingProcs')) + '</div>';
    const r = await updApi('ssl_usage');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const cls = r.verdict === 'NOBODY_USES' ? 'success'
              : (r.verdict === 'IN_USE_NOW' || r.verdict === 'REQUIRED') ? 'danger' : 'warning';
    // "COMMAND_IS_ITS" and "UNDETERMINED" stay yellow: they are not a prohibition,
    // but not a green light either.
    let h = '<div class="alert alert-' + cls + ' py-2 mb-2">'
          + '<strong>' + updEsc(updVerdict(r.verdict)) + '</strong> &mdash; ' + updEsc(r.explanation) + '</div>'
          + '<div class="alert alert-info py-2 small mb-2">' + updEsc(r.note) + '</div>'
          + (r.whyItIsHere
             ? '<div class="alert alert-secondary py-2 small mb-2"><strong>' + escHtml(t('up.whyHere')) + '</strong> '
               + updEsc(r.whyItIsHere) + '</div>' : '');
    // The libraries are half of the question. The other half is the command: an "openssl x509"
    // lasts milliseconds and procstat never catches it, but it runs all the same.
    const bn = r.binaries || [];
    if (bn.length || r.commandInPath) {
        h += '<h6 class="mt-2 mb-1">' + t('up.opensslCommand.html') + '</h6>'
           + '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
           + '<th scope="col">' + escHtml(t('up.colExecutable')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th></tr></thead><tbody>';
        bn.forEach(b => {
            const wins = b.path === r.commandInPath;
            h += '<tr class="upd-cell"><td><code>' + updEsc(b.path) + '</code></td>'
               + '<td class="small">' + updEsc(b.version) + '</td>'
               + '<td class="small">' + updEsc(b.pkgName || t('up.baseSystem')) + '</td>'
               + '<td>' + (wins
                  ? '<span class="badge ' + (b.fromPort ? 'upd-badge-warn' : 'upd-badge-ok') + '">'
                    + escHtml(t('up.winsPath')) + '</span>'
                  : '<span class="badge upd-badge-info">' + escHtml(t('up.presentNotChosen')) + '</span>') + '</td></tr>';
        });
        h += '</tbody></table></div>'
           + '<div class="small text-muted mb-3">' + updEsc(r.whoInvokesIt) + '</div>';
    }
    if (r.installed) {
        h += '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>'
           + '<tr><td class="small">' + escHtml(t('up.portVersion')) + '</td><td><code>'
           + updEsc(r.version) + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.portLibs')) + '</td><td><code>'
           + updEsc((r.portSoname || []).join(' ') || '-') + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.baseLibs')) + '</td><td><code>'
           + updEsc((r.baseSoname || []).join(' ') || '-') + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.sameNames')) + '</td><td>'
           + (r.ambiguous
              ? '<span class="badge upd-badge-warn">' + escHtml(t('up.yesList', { list: (r.sharedSoname || []).join(' ') })) + '</span>'
                + '<br><span class="small text-muted">' + escHtml(t('up.ambiguous')) + '</span>'
              : '<span class="badge upd-badge-ok">' + escHtml(t('acf.no')) + '</span>') + '</td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.procsTls')) + '</td><td>'
           + '<strong>' + updEsc(r.processesWithTls) + '</strong>'
           + '<br><span class="small text-muted">' + updEsc(r.howMeasured) + '</span></td></tr>'
           + '</tbody></table></div>';
        const pr = r.processes || [];
        if (pr.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
               + '<th scope="col">PID</th><th scope="col">' + escHtml(t('up.colProcess')) + '</th><th scope="col">' + escHtml(t('up.colWhichOpenssl')) + '</th></tr></thead><tbody>';
            pr.forEach(x => {
                h += '<tr class="upd-cell"><td><code>' + updEsc(x.pid) + '</code></td>'
                   + '<td>' + updEsc(x.command) + '</td><td class="small">'
                   + (x.libraries || []).map(l => '<code>' + updEsc(l) + '</code>').join('<br>')
                   + (x.usesThePort
                      ? '<br><span class="badge upd-badge-stop">' + escHtml(t('up.usesPort')) + '</span>'
                      : '<br><span class="badge upd-badge-ok">' + escHtml(t('up.baseSystem')) + '</span>')
                   + '</td></tr>';
            });
            h += '</tbody></table></div>';
        }
    }
    if (r.panel && r.panel.success) {
        h += '<h6 class="mt-2 mb-1">' + escHtml(t('up.panelUses')) + '</h6>'
           + rmBox(r.panel);
    }
    h += '<div class="alert alert-secondary py-2 small mb-0 mt-2"><strong>' + escHtml(t('up.ifRemoved')) + '</strong> '
       + updEsc(r.howToRemove) + '</div>';
    el.innerHTML = h;
}

// ---------- procedure cards: closed until they are needed ----------
// The DIAGNOSTICS cards always stay open: they are read at a glance.
// The PROCEDURES do not: they have finished their job and become useful again only when there is
// a new release, a new Roundcube, a new JVM. Keeping them wide open means
// scrolling every time through things already done to reach the ones to read.
const PROCEDURE = ['proc-release', 'proc-python', 'proc-jvm',
                   'proc-roundcube', 'proc-mysql'];

function procOpen(id, forced) {
    const c = document.getElementById(id), tog = document.getElementById(id + '-tog');
    if (!c) return;
    const closed = c.style.display === 'none';
    const open = forced === undefined ? closed : forced;
    c.style.display = open ? '' : 'none';
    if (tog) { tog.innerHTML = '<i class="fas fa-chevron-' + (open ? 'up' : 'down') + '" aria-hidden="true"></i>'; tog.setAttribute('aria-expanded', String(open)); }
    try { localStorage.setItem('mp-' + id, open ? 'open' : 'closed'); } catch (e) { }
}

function procInit() {
    PROCEDURE.forEach(id => {
        const c = document.getElementById(id);
        if (!c) return;
        let wanted = null;
        try { wanted = localStorage.getItem('mp-' + id); } catch (e) { }
        // Closed by default: they open if you opened them.
        procOpen(id, wanted === 'open');
        // And they open BY THEMSELVES when they have something to say: pressing a button
        // in the header writes into the body, and a hidden body would not be seen.
        try {
            new MutationObserver(() => {
                if (c.style.display === 'none') procOpen(id, true);
            }).observe(c, { childList: true, subtree: true, characterData: true });
        } catch (e) { }
    });
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', procInit);
} else {
    procInit();
}

// ---------- the maximum analysis time: has it ever been reached? ----------
async function rsTimeout() {
    const el = document.getElementById('rs-timeout');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingRspamdLog')) + '';
    const r = await updApi('rspamd_timeout');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const cls = r.verdict === 'NO_SCAN_INTERRUPTED' ? 'success'
              : (r.verdict === 'SCANS_INTERRUPTED' ? 'danger'
              : (r.verdict === "NO_TRACE_SHORT_LOG" ? 'info' : 'secondary'));
    let h = '<div class="alert alert-' + cls + ' py-2 small mb-2"><strong>' + updEsc(updVerdict(r.verdict))
          + '</strong> &mdash; ' + updEsc(r.explanation) + '</div>';
    if (r.warns) {
        h += '<div class="small text-muted mb-1">task_timeout <code>' + updEsc(r.taskTimeout)
           + '</code> &middot; ' + escHtml(t('up.cacheMax')) + ' <code>' + updEsc(r.theoreticalMax) + '</code></div>';
    }
    if (r.logLines2 !== undefined) {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.sample', { n: r.logLines2 }))
           + (r.since ? ' ' + escHtml(t('up.fromTo', { from: r.since, to: r.until })) : '')
           + ' &middot; ' + escHtml(t('up.olderRotations', { n: r.rotations || 0 }))
           + ((r.compressedRotations || 0) > 0
              ? ' (' + escHtml(t('up.compressedRead', { n: r.compressedRotations })) + ')' : '') + '</div>';
    }
    const sy = r.symbols || [];
    if (sy.length) {
        h += '<div class="small mb-1">' + escHtml(t('up.symbolLimits')) + '</div>'
           + '<div class="mb-2">' + sy.map(x => '<span class="badge upd-badge-info me-1">'
             + updEsc(x.name) + ' ' + updEsc(x.seconds) + 's</span>').join(' ') + '</div>';
    }
    const g = r.inLog || [];
    if (g.length) {
        h += '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
           + '<th scope="col" class="text-end">' + escHtml(t('up.colTimes')) + '</th><th scope="col">' + escHtml(t('up.colLogMessage')) + '</th></tr></thead><tbody>';
        g.forEach(x => {
            h += '<tr class="upd-cell"><td class="text-end">' + updEsc(x.times) + '</td>'
               + '<td class="small">'
               + '<span class="badge ' + (x.isWarning ? 'upd-badge-info' : 'upd-badge-stop') + ' me-1">'
               + escHtml(x.isWarning ? t('up.theWarning') : t('up.scanCut')) + '</span><br>'
               + '<code>' + updEsc(x.messageText) + '</code></td></tr>';
        });
        h += '</tbody></table></div>';
    }
    h += '<div class="alert alert-secondary py-2 small mb-1">' + updEsc(r.ifNeeded) + '</div>'
       + '<div class="small text-muted">' + updEsc(r.source) + '</div>';
    el.innerHTML = h;
}

// ---------- raising the Postfix compatibility level ----------
async function pfRaise(levelValue, opened) {
    const noticeText = opened > 0 ? tn('up.paramsChange', opened) : t('up.paramsSame');
    if (!await updConfirm(t('up.confirmLevel', { level: levelValue, note: noticeText }), t('up.wRaise'))) return;
    const el = document.getElementById('pf-outcome');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.raising')) + '';
    const r = await updApi('postfix_level', { confirm: 'RAISE', level: levelValue });
    let h = '<div class="alert alert-' + (r.success ? (r.warningVia === false ? 'warning' : 'success') : 'danger')
          + ' py-2 small mb-1">' + updEsc(r.error || r.note || t('shu.unknownResult')) + '</div>';
    if (r.before !== undefined) {
        h += '<div class="small text-muted">compatibility_level: <code>' + updEsc(r.before)
           + '</code> &rarr; <code>' + updEsc(r.after) + '</code>'
           + (r.active !== undefined
              ? ' &middot; Postfix ' + (r.active ? escHtml(t('up.running')) : '<span class="text-danger">' + escHtml(t('up.notRunning')) + '</span>')
              : '') + '</div>';
    }
    if (r.log) h += '<pre class="upd-log mt-1">' + updEsc(r.log) + '</pre>';
    el.innerHTML = h;
    // The card above still shows the state from BEFORE: leaving it there means
    // having people read "the level is behind, 3.6" under an outcome that says 3.11.
    // Everything is re-read, and the outcome just shown is attached again at the bottom.
    if (r.success) {
        const outcomeValue = h;
        await updCompat();
        const newOne = document.getElementById('pf-outcome');
        if (newOne) newOne.innerHTML = outcomeValue;
    }
}

// ---------- preview of the Dovecot 2.4 configuration ----------
async function where24() {
    const el = document.getElementById('where24-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.buildingPreview')) + '';
    const r = await updApi('dovecot24_preview');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    let h = '<div class="alert alert-info py-2 small">' + updEsc(r.caveat) + '</div>';

    const v = r.checks || [];
    const conf = v.filter(x => x.state === 'confirmed');
    const doubtful = v.filter(x => x.state !== 'confirmed');
    h += '<h6 class="mb-1">' + escHtml(t('up.verifiedDocs')) + '</h6>'
       + '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>';
    conf.forEach(x => {
        h += '<tr class="upd-cell"><td data-style="width:12rem"><span class="badge upd-badge-ok">' + escHtml(t('up.sConfirmed')) + '</span></td>'
           + '<td><code class="small">' + updEsc(x.setting) + '</code><br>'
           + '<span class="small text-muted">' + updEsc(x.note) + '</span></td></tr>';
    });
    doubtful.forEach(x => {
        h += '<tr class="upd-cell"><td><span class="badge ' + (x.state === 'criterion' ? 'upd-badge-info' : 'upd-badge-warn')
           + '">' + escHtml(({ criterion: t('up.sCriterion') })[x.state] || x.state) + '</span></td>'
           + '<td><code class="small">' + updEsc(x.setting) + '</code><br>'
           + '<span class="small text-muted">' + updEsc(x.note) + '</span></td></tr>';
    });
    h += '</tbody></table></div>';

    h += '<h6 class="mb-1">' + escHtml(t('up.filesAsWritten')) + '</h6>';
    (r.file || []).forEach(f => {
        h += '<div class="small text-muted mt-2"><code>' + updEsc(f.path) + '</code></div>'
           + '<pre class="upd-log mb-0">' + updEsc(f.content) + '</pre>';
    });
    el.innerHTML = h;
}

// ---------- panel environment ----------
async function envCheck() {
    const el = document.getElementById('env-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.checkingPath')) + '';
    const r = await updApi('panel_env');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const cls = r.unreachable ? 'danger' : (r.absent ? 'warning' : 'success');
    let h = '<div class="alert alert-' + cls + ' py-2 small mb-2">' + updEsc(r.explanation) + '</div>'
          + '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>'
          + '<tr><td class="small">' + escHtml(t('up.pathInherited')) + '</td>'
          + '<td><code class="small">' + updEsc(r.inheritedPath || t('up.empty')) + '</code></td></tr>'
          + '<tr><td class="small">' + escHtml(t('up.pathUsed')) + '</td>'
          + '<td><code class="small">' + updEsc(r.pathUsed) + '</code>'
          + (r.inheritedPath !== r.pathUsed
             ? '<br><span class="small text-muted">' + escHtml(t('up.pathCompleted')) + '</span>' : '') + '</td></tr>'
          + '</tbody></table></div>'
          + '<div class="table-responsive"><table class="table table-sm mb-0"><thead><tr>'
          + '<th scope="col">' + escHtml(t('up.colCommand')) + '</th><th scope="col">' + escHtml(t('up.colWhatFor')) + '</th><th scope="col">' + escHtml(t('up.colResolves')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th>'
          + '</tr></thead><tbody>';
    (r.tools || []).forEach(x => {
        const b = x.state === 'reachable' ? 'upd-badge-ok'
                : (x.state === 'not-installed' ? 'upd-badge-warn' : 'upd-badge-stop');
        h += '<tr class="upd-cell"><td><code>' + updEsc(x.command) + '</code></td>'
           + '<td class="small text-muted">' + updEsc(x.purpose) + '</td>'
           + '<td class="small"><code>' + updEsc(x.resolved || '-') + '</code>'
           + (!x.resolved && x.onDisk
              ? '<br><span class="small text-danger">' + escHtml(t('up.existsIn', { dir: x.expectedIn })) + '</span>' : '')
           + '</td>'
           + '<td><span class="badge ' + b + '">' + escHtml(({ reachable: t('up.sReachable'), 'not-installed': t('up.notInstalled'),
                                                                "NOT_IN_PATH": t('up.sUnreachable') })[x.state] || x.state) + '</span></td></tr>';
    });
    h += '</tbody></table></div>';
    el.innerHTML = h;
}

// ---------- before removing a package ----------
async function rmCandidates() {
    const el = document.getElementById('rim-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.lookingUndeclared')) + '';
    const r = await updApi('removal_candidates');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const c = r.candidates || [];
    let h = '<p class="small text-muted">' + updEsc(r.explanation) + '</p>';
    if (!c.length) {
        h += '<div class="alert alert-info py-2 mb-0">' + escHtml(t('up.noCandidates')) + '</div>';
        el.innerHTML = h; return;
    }
    if (r.caution) {
        h += '<div class="alert alert-warning py-2 small"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>'
           + updEsc(r.caution) + '</div>';
    }
    h += '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><thead><tr>'
       + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col">' + escHtml(t('up.colRole')) + '</th><th scope="col">' + escHtml(t('up.colLocked')) + '</th>'
       + '<th scope="col">' + escHtml(t('up.colPanelUses')) + '</th></tr></thead><tbody>';
    c.forEach((x, i) => {
        h += '<tr class="upd-cell"><td><code>' + updEsc(x.name) + '</code></td>'
           + '<td class="small">' + updEsc(x.version) + '</td>'
           + '<td class="small">' + (x.essential
              ? '<span class="badge upd-badge-stop">' + escHtml(t('up.doNotTouch')) + '</span><br>' + updEsc(x.warning)
              : (x.role
                 ? '<span class="badge upd-badge-warn">' + updEsc(x.role) + '</span>'
                 : '<span class="text-muted">' + escHtml(t('up.noneKnown')) + '</span>')) + '</td>'
           + '<td>' + (x.isProtected
              ? '<span class="badge upd-badge-ok">' + escHtml(t('dns.yes')) + '</span>'
              : '<span class="badge upd-badge-warn">' + escHtml(t('acf.no')) + '</span>') + '</td>'
           + '<td><button class="btn btn-sm btn-outline-primary" data-name="' + escHtml(x.name) + '" data-i="' + i + '" data-on-click="rmUse(this.dataset.name, Number(this.dataset.i))">'
           + '<i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i>' + escHtml(t('up.check')) + '</button>'
           + '<div id="rim-outcome-' + i + '" class="mt-1"></div></td></tr>';
    });
    h += '</tbody></table></div>';
    el.innerHTML = h;
}

// The box that explains the outcome, reused both here and inside the openssl card.
function rmBox(r) {
    const cls = r.verdict === 'PANEL_DOES_NOT_USE' ? 'success'
              : r.verdict === "USES_NO_SPARE" ? 'danger'
              : r.verdict === 'USES' ? 'warning'
              : r.verdict === "LIBRARY_ONLY" ? 'info'
              : r.verdict === 'NAMES_NOT_THEIRS' ? 'success' : 'secondary';
    let h = '<div class="alert alert-' + cls + ' py-2 mb-1 small"><strong>' + updEsc(updVerdict(r.verdict))
          + '</strong> &mdash; ' + updEsc(r.explanation) + '</div>';
    const lb = r.providesLibraries || [];
    if (lb.length) {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.sharedLibs')) + ' '
           + lb.map(x => '<code>' + updEsc(x) + '</code>').join(' ') + '</div>';
    }
    const u = r.commandsUsed || [];
    if (u.length) {
        h += '<div class="table-responsive"><table class="table table-sm mb-1"><thead><tr>'
           + '<th scope="col">' + escHtml(t('up.colCommand')) + '</th><th scope="col">' + escHtml(t('up.colNamed')) + '</th><th scope="col">' + escHtml(t('up.colIfRemoved')) + '</th></tr></thead><tbody>';
        u.forEach(x => {
            h += '<tr class="upd-cell"><td><code>' + updEsc(x.path) + '</code></td>'
               + '<td class="small">' + escHtml(t('up.timesWord', { n: x.occurrences }))
               + (x.withArguments ? '<br>' + escHtml(t('up.withArgs', { n: x.withArguments })) : '')
               + '</td>'
               + '<td class="small">'
               + (!x.isItsOwn
                  ? '<span class="badge upd-badge-ok">' + escHtml(t('up.noEffect')) + '</span>'
                  : (x.wouldStay ? '<span class="badge upd-badge-warn">' + escHtml(t('up.changesBinary')) + '</span>'
                                  : '<span class="badge upd-badge-stop">' + escHtml(t('up.disappears')) + '</span>'))
               + '<br>' + updEsc(x.effect || '')
               + (x.inUseNow ? '<br>' + escHtml(t('up.inUseNowColon')) + ' <code>' + updEsc(x.inUseNow) + '</code>' : '')
               + '</td></tr>';
        });
        h += '</tbody></table></div>';
    }
    // The button appears ONLY where the measurement says it can be done: we do not offer an action
    // that the check just made would refuse.
    if (r.pkgName && (r.verdict === 'PANEL_DOES_NOT_USE'
                     || r.verdict === 'NAMES_NOT_THEIRS')) {
        // The in-depth analysis comes BEFORE the button that removes, and it is the only one that
        // looks at the scripts on disk: those run later, and the jar does not contain them.
        h += '<button class="btn btn-sm btn-outline-primary mb-1 me-1" data-pkg="' + escHtml(r.pkgName) + '" data-on-click="rmDeep(this.dataset.pkg)">'
           + '<i class="fas fa-microscope me-1" aria-hidden="true"></i>' + escHtml(t('up.deepScan')) + '</button>'
           + '<button class="btn btn-sm btn-outline-danger mb-1" data-pkg="' + escHtml(r.pkgName) + '" data-on-click="rmRemove(this.dataset.pkg)">'
           + '<i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('up.removePkg', { pkg: r.pkgName })) + '</button>'
           + '<div id="rim-prof-' + updEsc(r.pkgName) + '" class="mt-1"></div>'
           + '<div id="rim-esec-' + updEsc(r.pkgName) + '" class="mt-1"></div>';
    }
    h += '<div class="small text-muted">' + t('up.scanStats.html', { bytes: updEsc(r.bytesRead), jar: updEsc(r.jar || '?'), n: updEsc(r.runnablesFound), how: updEsc(r.asListed) }) + '</div>';
    return h;
}

async function rmUse(entryName, i) {
    const el = document.getElementById('rim-outcome-' + i);
    el.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('sj.inProgress')) + '</span>';
    const r = await updApi('panel_uses', { name: entryName });
    el.innerHTML = r.success ? rmBox(r)
                             : '<span class="text-danger small">' + updEsc(r.error) + '</span>';
}

// ---------- in-depth analysis: where its files are really named ----------
async function rmDeep(entryName) {
    const el = document.getElementById('rim-prof-' + entryName);
    el.innerHTML = '<div class="alert alert-secondary py-2 small mb-0">'
                 + '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.deepScanning')) + '</div>';
    const r = await updApi('deep_scan', { name: entryName });
    if (!r.success) { el.innerHTML = '<span class="text-danger small">' + updEsc(r.error) + '</span>'; return; }
    let h = '<div class="alert alert-' + (r.blocking ? 'danger' : 'success') + ' py-2 small mb-1">'
          + '<strong>' + updEsc(updVerdict(r.verdict)) + '</strong> &mdash; ' + updEsc(r.explanation) + '</div>'
          + '<div class="small text-muted mb-1">' + escHtml(t('up.searchedRefs')) + ' '
          + (r.searched || []).map(x => '<code>' + updEsc(x) + '</code>').join(' ') + '</div>';

    const ds = r.declareSoname || [];
    h += '<div class="small mb-1"><strong>' + escHtml(t('up.pkgsDeclaringLibs')) + '</strong> '
       + (ds.length
          ? '<span class="text-danger">' + ds.map(x => updEsc(x.pkgName) + ' (' + updEsc(x.library) + ')').join(', ') + '</span>'
          : '<span class="text-success">' + escHtml(t('up.none')) + '</span>') + '</div>';
    h += '<div class="small mb-1"><strong>' + escHtml(t('up.inRunningJar')) + '</strong> '
       + (!r.jarRead
          ? '<span class="text-warning">' + escHtml(t('up.notRead')) + '</span>'
          : ((r.inJar || []).length
             ? r.inJar.map(x => (x.selfReference
                  ? '<span class="text-muted"><code>' + updEsc(x.className)
                    + '</code> (' + escHtml(t('up.selfRef')) + ')</span>'
                  : '<span class="text-danger"><code>' + updEsc(x.className) + '</code></span>')).join(', ')
             : '<span class="text-success">' + escHtml(t('up.noAbsRef')) + '</span>')
            + ' <span class="text-muted">(' + escHtml(t('up.classBytes', { n: r.jarBytes })) + ')</span>') + '</div>';

    h += '<div class="table-responsive"><table class="table table-sm mb-1"><thead><tr>'
       + '<th scope="col">' + escHtml(t('up.colWhere')) + '</th><th scope="col" class="text-end">' + escHtml(t('up.colTextFiles')) + '</th>'
       + '<th scope="col" class="text-end">' + escHtml(t('up.colWouldBreak')) + '</th><th scope="col" class="text-end">' + escHtml(t('up.colHold')) + '</th></tr></thead><tbody>';
    (r.places || []).forEach(x => {
        h += '<tr class="upd-cell"><td><code>' + updEsc(x.where) + '</code><br>'
           + '<span class="small text-muted">' + updEsc(x.whatItContains) + '</span></td>'
           + '<td class="text-end">' + updEsc(x.filesReviewed) + '</td>'
           + '<td class="text-end">' + ((x.breakOnes || []).length
              ? '<span class="badge upd-badge-stop">' + updEsc(x.breakOnes.length) + '</span>'
              : '<span class="badge upd-badge-ok">0</span>') + '</td>'
           + '<td class="text-end small text-muted">' + updEsc(x.hold) + '</td></tr>';
        (x.breakOnes || []).forEach(lineItem => {
            h += '<tr class="upd-cell"><td colspan="4" class="small text-danger">'
               + '<code>' + updEsc(lineItem) + '</code></td></tr>';
        });
    });
    h += '</tbody></table></div>'
       + '<div class="small text-muted">' + t('up.holdNote.html') + '<br>'
       + '<i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + updEsc(r.caveat) + '</div>';
    el.innerHTML = h;
}

// ---------- removing a package, from the panel ----------
async function rmRemove(entryName) {
    if (!await updConfirm(t('up.confirmRemovePkg', { pkg: entryName }), t('up.wRemove'))) return;
    const el = document.getElementById('rim-esec-' + entryName);
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removingChecking')) + '';
    const r = await updApi('pkg_remove', { confirm: 'REMOVE', name: entryName });
    let h = '<div class="alert alert-' + (!r.success ? 'danger' : (r.fault ? 'danger' : 'success'))
          + ' py-2 small mb-1">' + updEsc(r.error || r.note || t('shu.unknownResult')) + '</div>';
    if (r.before !== undefined) {
        h += '<div class="small text-muted">' + escHtml(t('up.pkgCount', { before: r.before, after: r.after })) + '</div>';
    }
    const sv = r.services || [];
    if (sv.length) {
        const down = sv.filter(x => !x.active);
        h += '<div class="small ' + (down.length ? 'text-danger' : 'text-success') + '">'
           + (down.length
              ? escHtml(t('up.servicesDown', { list: down.map(x => x.name).join(', ') }))
              : escHtml(tn('up.servicesUp', sv.length)))
           + '</div>';
    }
    if (r.log) h += '<pre class="upd-log mt-1">' + updEsc(r.log) + '</pre>';
    el.innerHTML = h;
}

// ---------- missing libraries ----------
async function libsCheck() {
    const el = document.getElementById('libs-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.checkingLibs')) + '';
    const r = await updApi('broken_libs');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    const pk = r.packages || [];
    if (!pk.length) {
        el.innerHTML = '<div class="alert alert-success py-2 mb-0"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                     + escHtml(t('up.libsOk')) + '</div>';
        return;
    }
    let h = '<div class="alert alert-danger py-2"><strong>' + escHtml(tn('up.libsMissing', pk.length)) + '</strong> '
          + escHtml(t('up.libsMissingNote')) + '</div>'
          + '<ul class="small">';
    pk.forEach(p => { h += '<li>' + t('up.requires.html', { pkg: updEsc(p.name), lib: updEsc(p.lib) }) + '</li>'; });
    h += '</ul><button class="btn btn-danger" data-on-click="libsRelink()">'
       + '<i class="fas fa-link me-1" aria-hidden="true"></i>' + escHtml(t('up.relink')) + '</button>';
    el.innerHTML = h;
}

async function libsRelink() {
    if (!await updConfirm(t('up.confirmRelink'), t('up.wRelink'))) return;
    const el = document.getElementById('libs-body');
    const pre = document.getElementById('libs-log');
    const r = await updApi('relink', { confirm: 'RELINK' });
    if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
    el.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.relinking')) + '</span>';
    pre.style.display = 'block';
    planPoll(r.jobId, el, pre);
}

async function libsDiag() {
    const el = document.getElementById('libs-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.collectingDecl')) + '';
    const r = await updApi('mysql_client_diag');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    let h = '<h6 class="small">' + escHtml(t('up.mysqlPkgs')) + '</h6><ul class="small">';
    (r.mysqlPackages || []).forEach(p => { h += '<li><code>' + updEsc(p.name) + '</code> ' + updEsc(p.version) + '</li>'; });
    h += '</ul>';
    h += '<h6 class="small mt-2">' + escHtml(t('up.clientUsers')) + '</h6>';
    (r.dependents || []).forEach(d => {
        h += '<div class="small mb-2"><code>' + updEsc(d.name) + '</code> ' + updEsc(d.version) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.depsInstalled')) + '</span> ' + updEsc(d.installedDependencies) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.depsRepo')) + '</span> ' + updEsc(d.repositoryDependencies) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.libsRequired')) + '</span> ' + updEsc(d.requiredLibraries) + '</div>';
    });
    h += '<h6 class="small mt-2">' + escHtml(t('up.contestedLib')) + '</h6><div class="small">'
       + '<span class="text-muted">' + escHtml(t('up.belongsTo')) + '</span> ' + updEsc(r.provideLib || t('fw.none')) + '<br>'
       + '<span class="text-muted">' + escHtml(t('up.fileColon')) + '</span> <code>' + updEsc(r.fileLib || t('up.absent')) + '</code></div>';
    if (r.hasConflicts) {
        h += '<h6 class="small mt-2">' + escHtml(t('up.fileIntegrity')) + '</h6>'
           + '<pre class="upd-log mt-1">' + updEsc(r.hasConflicts) + '</pre>';
    }
    // If there are two clients and one is of no use to anyone, it can be cleaned up.
    const cl = (r.mysqlPackages || []).filter(p => /-client$/.test(p.name)).map(p => p.name);
    if (cl.length > 1) {
        const correct = cl.find(n => (r.dependents || []).some(d =>
            (d.repositoryDependencies || '').indexOf(n) >= 0));
        const foreign = cl.find(n => n !== correct);
        if (correct && foreign) {
            h += '<div class="alert alert-warning py-2 mt-2 small">'
               + t('up.twoClients.html', { good: updEsc(correct), bad: updEsc(foreign) }) + '</div>'
               + '<button class="btn btn-warning" data-bad="' + escHtml(foreign) + '" data-good="' + escHtml(correct) + '" data-on-click="cleanClient(this.dataset.bad, this.dataset.good)">'
               + '<i class="fas fa-broom me-1" aria-hidden="true"></i>' + escHtml(t('up.cleanClient', { bad: foreign, good: correct })) + '</button>';
        }
    }
    el.innerHTML = h;
}

// The maintenance plan card is gone: "Update the server" is that list, and every row does its own
// thing in place (finding 193). What remains is planPoll, with which the procedures follow their jobs.
async function planPoll(id, el, pre, after) {
    const s = await updApi('job_status', { jobId: id });
    // The panel no longer knows the job: it restarted in the meantime. Before, the page asked forever;
    // now it says so, and says where the log is, which stays on disk (finding 196).
    if (s.unknown) {
        el.innerHTML = '<div class="alert alert-warning py-2"><strong>' + escHtml(t('jr.lostTitle')) + '</strong> '
            + escHtml(t('jr.lostText')) + '</div>'
            + (document.getElementById('ucList') ? '<button type="button" class="btn btn-sm btn-outline-primary" data-on-click="ucLoad(true)">' + escHtml(t('uc.reread')) + '</button>' : '');
        return;
    }
    if (s.success && s.job) {
        pre.textContent = s.job.consoleLog || '';
        pre.scrollTop = pre.scrollHeight;
        if (s.job.status === 'completed') {
            el.innerHTML = '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                         + escHtml(t('up.stepDone', { s: s.job.elapsedSeconds })) + '</span>';
            // Whoever waits receives the job: the outcome (job.result) is theirs, to show (finding 197).
            setTimeout(() => (after || (() => ucLoad(true)))(s.job), 1500);
            return;
        }
        if (s.job.status === 'error') {
            // It went wrong: the message stays in view (re-reading the card would cover it).
            el.innerHTML = '<div class="alert alert-danger py-2"><strong>' + escHtml(t('up.stepFailed')) + '</strong> '
                         + updEsc(s.job.errorMessage) + '<br>' + escHtml(t('up.readLogFirst')) + '</div>'
                         + (document.getElementById('ucList') ? '<button type="button" class="btn btn-sm btn-outline-primary" data-on-click="ucLoad(true)">' + escHtml(t('uc.reread')) + '</button>' : '');
            return;
        }
    }
    setTimeout(() => planPoll(id, el, pre, after), 3000);
}
{{part:updates-script1bb}}