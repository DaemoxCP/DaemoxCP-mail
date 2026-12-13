        // The verdicts arrive as codes: the server and the page compare them as they are,
        // and the text to read is chosen here, in the language of the page.
        function updVerdict(v) {
            return ({
                "LEVEL_BEHIND": t('up.vLevelBehind'),
                'ALIGNED': t('up.vAligned'),
                'LOG_UNREADABLE': t('up.vLogUnreadable'),
                'SCANS_INTERRUPTED': t('up.vScansInterrupted'),
                'NO_SCAN_INTERRUPTED': t('up.vNoScanInterrupted'),
                "NO_TRACE_SHORT_LOG": t('up.vNoTraceShortLog'),
                "INVALID_CONSTRUCT": t('up.vInvalidConstruct'),
                'BEHAVIOR_DIFFS': t('up.vBehaviorDiffs'),
                'NOTHING_TO_REPORT': t('up.vNothingToReport'),
                'REFS_WOULD_BREAK': t('up.vRefsWouldBreak'),
                'NO_REF_BREAKS': t('up.vNoRefBreaks'),
                'UNDETERMINED': t('up.vUndetermined'),
                "LIBRARY_ONLY": t('up.vLibraryOnly'),
                'PANEL_DOES_NOT_USE': t('up.vPanelDoesNotUse'),
                'NAMES_NOT_THEIRS': t('up.vNamesNotTheirs'),
                "USES_NO_SPARE": t('up.vUsesNoSpare'),
                'USES': t('up.vUses'),
                'IN_USE_NOW': t('up.vInUseNow'),
                'REQUIRED': t('up.vRequired'),
                "COMMAND_IS_ITS": t('up.vCommandIsIts'),
                'NOBODY_USES': t('up.vNobodyUses')
            })[v] || v;
        }

        function updBadge(level) {
            if (level === 'ok') return '<span class="badge upd-badge-ok">OK</span>';
            // "NOTE" is different from "CHECK": CHECK asks something of the reader, NOTE
            // only tells what the procedure will do. Put under the same yellow
            // label, a purely descriptive line looks like something left to do.
            if (level === 'note') return '<span class="badge upd-badge-info">' + escHtml(t('up.bNote')) + '</span>';
            if (level === 'review') return '<span class="badge upd-badge-warn">' + escHtml(t('up.bCheck')) + '</span>';
            return '<span class="badge upd-badge-stop">' + escHtml(t('up.bWait')) + '</span>';
        }

{{part:standards-watch}}{{part:web-diagnostics}}{{part:service-users}}{{part:cf-ranges}}// ---------- compatibility ----------
async function updCompat() {
    const el = document.getElementById('upd-compat');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingConfig')) + '';
    const r = await updApi('compatibility');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    let h = '';

    const d = r.dovecot || {};
    h += '<h6 class="mb-1"><i class="fas fa-inbox me-1"></i>Dovecot</h6>';
    h += '<div class="small text-muted mb-2">' + escHtml(t('up.dvLine', { installed: d.installed || '?', available: d.available || '?', n: d.configFilesScanned || 0 })) + '</div>';

    if ((d.repoPackages || []).length) {
        h += '<div class="small mb-2"><strong>' + escHtml(t('up.dvRepoPkgs')) + '</strong> '
           + d.repoPackages.map(p => updEsc(p.name) + ' ' + updEsc(p.version)).join(' &middot; ')
           + '</div>';
    }

    if (d.doveconfAvailable === false) {
        h += '<div class="small text-muted mb-2">' + escHtml(t('up.noDoveconf')) + '</div>';
    } else if (d.doveconfOk) {
        h += '<div class="small text-success mb-2"><i class="fas fa-check me-1" aria-hidden="true"></i>'
           + t('up.doveconfOk.html') + '</div>';
    } else {
        h += '<div class="alert alert-warning py-2 small mb-2"><strong>' + escHtml(t('up.doveconfWarn')) + '</strong>'
           + '<pre class="upd-log mt-1 mb-0">' + updEsc(d.doveconfOutput || '') + '</pre></div>';
    }
    if (!d.scanned) {
        h += '<div class="alert alert-secondary py-2 small">' + updEsc(d.note || t('up.configNotFound')) + '</div>';
    } else if (d.compatible24) {
        h += '<div class="alert alert-success py-2 small"><i class="fas fa-check me-1" aria-hidden="true"></i>'
           + escHtml(t(d.on24 ? 'up.dvOn24' : 'up.dvCompatOk')) + '</div>';
    } else {
        // Version 2.4 as a separate package (dovecot24 in the latest branch): nothing moves to it by itself,
        // and the installed package stays on 2.3. It is something to prepare, not a fault: yellow, and we
        // say so (finding 212).
        const sep = (d.repoPackages || []).find(p => /^dovecot2[4-9]$/.test(p.name));
        if (!d.breakingUpgradeAvailable && sep) {
            h += '<div class="alert alert-warning py-2 small mb-2">' + t('up.dvNotReady.html') + ' '
               + escHtml(t('up.dvBreakSeparate', { name: sep.name, version: sep.version })) + '</div>';
        } else {
            h += '<div class="alert alert-danger py-2 small mb-2">' + t('up.dvBreak.html') + ' '
               + escHtml(d.breakingUpgradeAvailable ? t('up.dvBreakNow') : t('up.dvBreakLater'))
               + '</div>';
        }
        h += '<div class="table-responsive"><table class="table table-sm"><thead><tr>'
           + '<th scope="col" data-style="width:30%">' + escHtml(t('up.colConstruct')) + '</th><th scope="col">' + escHtml(t('up.colWants24')) + '</th><th scope="col" data-style="width:30%">' + escHtml(t('up.colWhere')) + '</th></tr></thead><tbody>';
        (d.issues || []).forEach(i => {
            h += '<tr class="upd-cell"><td><code>' + updEsc(i.construct) + '</code></td>'
               + '<td>' + updEsc(i.replacement) + '</td>'
               + '<td class="small text-muted">' + (i.files || []).map(f => updEsc(f)).join('<br>') + '</td></tr>';
        });
        h += '</tbody></table></div>';
        h += '<p class="small text-muted">' + t('up.dvBlock.html') + '</p>';
        if (d.source) {
            h += '<p class="small text-muted"><strong>' + escHtml(t('up.source')) + '</strong> ' + updEsc(d.source) + '</p>';
        }
        h += '<button class="btn btn-sm btn-outline-primary" data-on-click="where24()">'
           + '<i class="fas fa-file-lines me-1" aria-hidden="true"></i>' + escHtml(t('up.see24')) + '</button>'
           + '<div id="where24-body" class="mt-2"></div>';
    }

    // ---------- Postfix: not an announced breakage, but the safety net ----------
    const pf = r.postfix || {};
    h += '<hr><h6 class="mb-1"><i class="fas fa-paper-plane me-1"></i>Postfix</h6>';
    if (!pf.present) {
        h += '<div class="small text-muted">' + updEsc(pf.note || t('up.notInstalled')) + '</div>';
    } else if (!pf.readable) {
        h += '<div class="alert alert-warning py-2 small mb-2">' + updEsc(pf.note) + '</div>';
    } else {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.pfLine', { pkg: pf.package, version: pf.version, repo: pf.repoVersion || '?', level: pf.level || '?' }))
           + ' ' + escHtml(pf.explicitLevel ? t('up.inMainCf') : t('up.defaultValue')) + '</div>'
           + '<div class="alert alert-' + (pf.verdict === 'ALIGNED' ? 'success' : 'warning')
           + ' py-2 small mb-2"><strong>' + updEsc(updVerdict(pf.verdict)) + '</strong> &mdash; '
           + updEsc(pf.explanation) + '</div>';
        const cb = pf.changes || [];
        if (cb.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
               + '<th scope="col">' + escHtml(t('up.colLevel')) + '</th><th scope="col">' + escHtml(t('up.colWouldChange')) + '</th></tr></thead><tbody>';
            cb.forEach(x => {
                h += '<tr class="upd-cell"><td><code>' + updEsc(x.level) + '</code></td>'
                   + '<td class="small">' + updEsc(x.change)
                   + '<div class="mt-1">' + (x.parameters || []).map(pp =>
                        pp.alreadyDecided
                          ? '<span class="badge upd-badge-ok me-1">' + updEsc(pp.name)
                            + ' = ' + updEsc(pp.value) + ' (' + escHtml(t('up.decidedByYou')) + ')</span>'
                          : (!pp.relevant
                             ? '<span class="badge upd-badge-info me-1">' + updEsc(pp.name)
                               + ' (' + escHtml(t('up.irrelevant', { gate: pp.gate, value: pp.gateValue || 'no' })) + ')</span>'
                             : '<span class="badge upd-badge-warn me-1">' + updEsc(pp.name)
                               + ' (' + escHtml(t('up.defaultDecides')) + ')</span>')).join(' ')
                   + '</div></td></tr>';
            });
            h += '</tbody></table></div>';
            if (pf.effectHere) {
                h += '<div class="alert alert-' + (pf.openHere ? 'warning' : 'success')
                   + ' py-2 small mb-2"><strong>' + escHtml(t('up.onThisServer')) + '</strong> ' + updEsc(pf.effectHere) + '</div>';
            }
        }
        if (pf.back && pf.recommended) {
            h += '<button class="btn btn-sm btn-outline-warning mb-1" data-level="' + escHtml(pf.recommended) + '" data-open="' + Number(pf.openHere || 0) + '"'
               + ' data-on-click="pfRaise(this.dataset.level, Number(this.dataset.open))">'
               + '<i class="fas fa-arrow-up me-1" aria-hidden="true"></i>' + escHtml(t('up.raiseLevel', { level: pf.recommended }))
               + '</button><div id="pf-outcome" class="mt-1"></div>'
               + '<div class="small text-muted mb-2">' + t('up.raiseNote.html') + '</div>';
        }
        const ap = pf.supports || [];
        if (ap.length) {
            h += '<div class="small mb-1">' + escHtml(t('up.pfLegacy')) + '</div>'
               + '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>';
            ap.forEach(x => { h += '<tr class="upd-cell"><td><code class="small">' + updEsc(x) + '</code></td></tr>'; });
            h += '</tbody></table></div>';
        }
        // Double condition on purpose: the field may be missing (it has happened already),
        // but empty content is a fact that is always visible.
        if (!pf.cleanCheck && pf.check) {
            h += '<div class="small mb-1"><strong>postfix check:</strong></div>'
               + '<pre class="upd-log mb-2">' + updEsc(pf.check) + '</pre>';
        } else {
            h += '<div class="small text-muted mb-2">' + t('up.pfCheckClean.html') + '</div>';
        }
        h += '<div class="small text-muted mb-2"><strong>' + escHtml(t('up.source')) + '</strong> ' + updEsc(pf.source) + '</div>';
    }

    // ---------- Rspamd: the behaviour changes, not the syntax ----------
    const rs = r.rspamd || {};
    h += '<hr><h6 class="mb-1"><i class="fas fa-shield-halved me-1"></i>Rspamd</h6>';
    if (!rs.present) {
        h += '<div class="small text-muted">' + updEsc(rs.note || t('up.notInstalled')) + '</div>';
    } else {
        const cls = rs.verdict === 'NOTHING_TO_REPORT' ? 'success'
                  : (rs.verdict === 'BEHAVIOR_DIFFS' ? 'info' : 'danger');
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.rsLine', { version: rs.version, repo: rs.repoVersion || '?', n: rs.filesRead })) + '</div>'
           + '<div class="alert alert-' + cls + ' py-2 small mb-2"><strong>' + updEsc(updVerdict(rs.verdict))
           + '</strong> &mdash; ' + updEsc(rs.explanation) + '</div>';
        const is = rs.issues || [];
        if (is.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
               + '<th scope="col">' + escHtml(t('up.colConstruct')) + '</th><th scope="col">' + escHtml(t('up.colChanges')) + '</th><th scope="col">' + escHtml(t('up.colWhere')) + '</th></tr></thead><tbody>';
            is.forEach(x => {
                h += '<tr class="upd-cell"><td><code class="small">' + updEsc(x.construct) + '</code><br>'
                   + '<span class="badge ' + (x.type === 'broken' ? 'upd-badge-stop'
                        : (x.type === 'default' ? 'upd-badge-info' : 'upd-badge-warn'))
                   + '">' + escHtml(x.type === 'broken' ? t('up.noLongerValid')
                        : (x.type === 'default' ? t('up.pkgDefaultOnly') : t('up.behaviour')))
                   + '</span></td>'
                   + '<td class="small">' + updEsc(x.whatChanges) + '</td>'
                   + '<td class="small">'
                   + ((x.files || []).length
                      ? '<strong>' + escHtml(t('up.inYourFiles')) + '</strong><br>' + x.files.map(f => updEsc(f)).join('<br>')
                      : '<span class="text-muted">' + escHtml(t('up.inNoFile')) + '</span>')
                   + ((x.packageFiles || []).length
                      ? '<br><span class="text-muted">' + escHtml(t('up.pkgFilesOnly')) + '<br>' + x.packageFiles.map(f => updEsc(f)).join('<br>')
                        + '</span>'
                      : '')
                   + '</td></tr>';
            });
            h += '</tbody></table></div>';
        }
        h += '<button class="btn btn-sm btn-outline-primary mb-2" data-on-click="rsTimeout()">'
           + '<i class="fas fa-stopwatch me-1" aria-hidden="true"></i>' + escHtml(t('up.everTimedOut')) + '</button>'
           + '<div id="rs-timeout" class="mb-2"></div>';
        h += '<div class="small mb-1"><strong>rspamadm configtest:</strong> '
           + (rs.configtestOk
              ? '<span class="badge upd-badge-ok">' + escHtml(t('up.configValid')) + '</span>'
              : '<span class="badge upd-badge-warn">' + escHtml(t('up.toLookAt')) + '</span>')
           + '</div><pre class="upd-log mb-2">' + updEsc(rs.configtest) + '</pre>'
           + '<div class="small text-muted mb-1"><strong>' + escHtml(t('up.bayes')) + '</strong> ' + updEsc(rs.bayes) + '</div>'
           + '<div class="small text-muted mb-2"><strong>' + escHtml(t('up.source')) + '</strong> ' + updEsc(rs.source) + '</div>';
    }

    const m = r.mysql || {};
    h += '<hr><h6 class="mb-1"><i class="fas fa-database me-1"></i>MySQL</h6>';
    if (!m.present) {
        h += '<div class="small text-muted">' + updEsc(m.note || t('up.notInstalled')) + '</div>';
    } else {
        h += '<div class="small text-muted mb-2">' + updEsc(m.package) + ' ' + updEsc(m.version) + '</div>';
        if (m.eol) {
            h += '<div class="alert alert-warning py-2 small">' + t('up.my80Eol.html') + '</div>';
        }
        if ((m.issues || []).length) {
            h += '<div class="alert alert-danger py-2 small"><strong>' + escHtml(tn('up.mycnfRemoved', m.issues.length)) + '</strong> '
               + escHtml(t('up.mycnfOneEnough')) + '<ul class="mb-0 mt-1">';
            m.issues.forEach(i => { h += '<li><code>' + updEsc(i.option) + '</code> &rarr; ' + updEsc(i.replacement) + '</li>'; });
            h += '</ul></div>';
        } else if (m.mycnfPresent) {
            h += '<div class="small text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.mycnfClean')) + '</div>';
        }
    }

    const w = r.webmail || {};
    h += '<hr><h6 class="mb-1"><i class="fas fa-globe me-1" aria-hidden="true"></i>' + escHtml(t('up.webmailPhp')) + '</h6>';
    h += '<div class="small text-muted mb-2">' + updEsc(w.php || t('up.phpMissing')) + ' ' + updEsc(w.phpVersion || '')
       + ' &middot; ' + updEsc(w.roundcube || t('up.rcMissing')) + ' ' + updEsc(w.roundcubeVersion || '') + '</div>';
    if (w.consistent) {
        h += '<div class="small text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.phpConsistent')) + '</div>';
    } else {
        h += '<div class="alert alert-warning py-2 small"><ul class="mb-0">'
           + (w.notes || []).map(n => '<li>' + updEsc(n) + '</li>').join('') + '</ul></div>';
    }
    el.innerHTML = h;
}

async function updDumpDovecot() {
    const el = document.getElementById('upd-dovecot-dump');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingFiles')) + '';
    const r = await updApi('dovecot_config_dump');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    let h = '<hr><div class="small text-muted mb-2">' + escHtml(t('up.filesRead', { n: r.count })) + '</div>';
    (r.files || []).forEach(f => {
        h += '<details class="mb-1"><summary class="small"><code>' + updEsc(f.path) + '</code> '
           + '<span class="text-muted">(' + escHtml(tn('sj.lines', f.lines)) + ')</span></summary>'
           + '<pre class="upd-log mt-1">' + updEsc(f.content) + '</pre></details>';
    });
    el.innerHTML = h;
}

async function updRegenDovecot() {
    if (!await updConfirm(t('up.confirmRegenDovecot'), t('up.wRegen'))) return;
    const el = document.getElementById('upd-status');
    const pre = document.getElementById('upd-log');
    const r = await updApi('dovecot_config_regen', { confirm: 'REGENERATE' });
    if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
    el.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.regenRunning')) + '</span>';
    pre.style.display = 'block';
    updPoll(r.jobId, el, pre);
}

async function cleanClient(foreign, correct) {
    if (!await updConfirm(t('up.confirmCleanClient', { bad: foreign, good: correct }), t('up.wRemove'))) return;
    const el = document.getElementById('libs-body');
    const pre = document.getElementById('libs-log');
    const r = await updApi('clean_client', { confirm: 'REMOVE', foreign: foreign, correct: correct });
    if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
    el.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.cleaning')) + '</span>';
    pre.style.display = 'block';
    planPoll(r.jobId, el, pre);
}

// ---------- consistency with the defaults ----------
// ---------- server restart ----------
// The restart is done from the panel's dialog (Layout, panel-reboot.js): the same one as the strip
// at the top, with what stops and when (finding 185).
function rebPrev() { panelRebootOpen(); }


// ---------- automatic start of the panel (rc.d) ----------
async function rcPrev() {
    const el = document.getElementById('os-body'), pre = document.getElementById('os-log');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.preparingScript')) + '';
    const r = await updApi('rc_preview');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    pre.style.display = 'block';
    pre.textContent = r.text;
    let h = '<p class="small text-muted mb-2">' + t('up.rcdIntro.html', { path: updEsc(r.path) }) + '</p>'
          + '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>'
          + '<tr class="upd-cell"><td data-style="width:12rem"><strong>' + escHtml(t('up.workDir')) + '</strong></td><td><code>' + updEsc(r.dir) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>Java</strong></td><td><code>' + updEsc(r.java) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>Jar</strong></td><td><code>' + updEsc(r.jar) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>' + escHtml(t('up.alreadyInstalled')) + '</strong></td><td>' + escHtml(r.exists ? t('dns.yes') : t('acf.no'))
          + (r.enabled ? '  &mdash; daemoxcp_mail_enable=' + updEsc(r.enabled) : '') + '</td></tr>'
          + '</tbody></table></div>'
          + '<div class="alert alert-info py-2">' + t('up.rcNotStarted.html') + '</div>'
          + '<button class="btn btn-warning" data-on-click="rcGo()"><i class="fas fa-power-off me-1" aria-hidden="true"></i>' + escHtml(t('up.installEnable')) + '</button>'
          // The way out is shown only when there is something to remove: a
          // button that, when pressed, answers "there is nothing to do" is a button
          // that should not have been shown.
          + ((r.exists || r.enabled)
             ? ' <button class="btn btn-outline-danger ms-2" data-on-click="rcRemovePrev()"><i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('up.removeAutostart')) + '</button>'
             : '');
    el.innerHTML = h;
}

// ---------- removing the automatic start ----------
// It exists because a button that can only be pressed one way is not a choice:
// it is a one-way door. The web panel has had the removal since this morning, here
// it was missing.
async function rcRemovePrev() {
    const el = document.getElementById('os-body'), pre = document.getElementById('os-log');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.lookingRemove')) + '';
    const r = await updApi('rc_remove_preview');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    pre.style.display = 'none';
    if (r.nothingToDo) {
        el.innerHTML = '<div class="alert alert-info py-2 mb-0">' + updEsc(r.note) + '</div>'
                     + '<button class="btn btn-sm btn-outline-secondary mt-2" data-on-click="rcPrev()">' + escHtml(t('up.back')) + '</button>';
        return;
    }
    el.innerHTML = '<div class="alert alert-warning py-2 mb-2"><strong>' + escHtml(t('up.whatHappens')) + '</strong> '
        + updEsc(r.note) + '</div>'
        + '<div class="table-responsive"><table class="table table-sm mb-2"><tbody>'
        + '<tr class="upd-cell"><td data-style="width:14rem"><strong>' + escHtml(t('up.rcScript')) + '</strong></td><td>'
        + (r.installed ? '<code>' + updEsc(r.path) + '</code> &mdash; ' + escHtml(t('up.willBeDeleted'))
                        : '<span class="text-muted">' + escHtml(t('up.notPresent')) + '</span>') + '</td></tr>'
        + '<tr class="upd-cell"><td><strong>daemoxcp_mail_enable</strong></td><td>'
        + (r.variableExists ? '<code>' + updEsc((r.before && r.before.sysrcValue) || '') + '</code> &mdash; ' + escHtml(t('up.willLeaveRcConf'))
                             : '<span class="text-muted">' + escHtml(t('up.notSetUntouched')) + '</span>') + '</td></tr>'
        + '<tr class="upd-cell"><td><strong>' + escHtml(t('up.backupCopy')) + '</strong></td><td><code>' + updEsc(r.copy) + '</code>'
        + '<div class="small text-muted">' + escHtml(t('up.noCopyNoDelete')) + '</div></td></tr>'
        + '</tbody></table></div>'
        + '<div class="alert alert-info py-2 mb-2"><i class="fas fa-circle-info me-1" aria-hidden="true"></i>'
        + t('up.rcRemoveInfo.html') + '</div>'
        + '<button class="btn btn-danger" data-on-click="rcRemoveGo()"><i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('up.removeAutostart')) + '</button>'
        + ' <button class="btn btn-outline-secondary ms-2" data-on-click="rcPrev()">' + escHtml(t('common.cancel')) + '</button>';
}

async function rcRemoveGo() {
    if (!await updConfirm(t('up.confirmRemoveRc'), t('up.wRemoveRc'))) return;
    const el = document.getElementById('os-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removingAutostart')) + '';
    const r = await updApi('rc_remove', { confirm: 'REMOVE RC' });
    el.innerHTML = '<div class="alert alert-' + (r.success ? 'success' : 'danger') + ' py-2 mb-0">'
        + updEsc(r.note || r.error) + '</div>'
        + '<button class="btn btn-sm btn-outline-secondary mt-2" data-on-click="rcPrev()">'
        + '<i class="fas fa-rotate me-1" aria-hidden="true"></i>' + escHtml(t('up.rereadState')) + '</button>';
}

async function rcGo() {
    if (!await updConfirm(t('up.confirmInstallRc'), t('up.wInstallRc'))) return;
    const el = document.getElementById('os-body'), pre = document.getElementById('os-log');
    const r = await updApi('rc_install', { confirm: 'INSTALL RC' });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    pre.style.display = 'block';
    pre.textContent = 'service daemoxcp_mail rcvar:\n' + (r.rcvar || '');
    el.innerHTML = '<div class="alert alert-' + (r.loaded ? 'success' : 'warning') + ' py-2 mb-0">'
        + (r.loaded
           ? '<strong>' + escHtml(t('up.installed')) + '</strong> ' + escHtml(t('up.rcLoaded', { value: r.enabledNow })) + ' '
           : '<strong>' + escHtml(t('up.installedNotRecognized')) + '</strong> ' + escHtml(t('up.lookBelow')) + ' ')
        + updEsc(r.note) + '</div>';
}

// ---------- operating system ----------
async function osState() {
    const el = document.getElementById('os-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingOs')) + '';
    const r = await updApi('os_status');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    let h = '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><tbody>'
          + '<tr class="upd-cell"><td data-style="width:16rem"><strong>' + escHtml(t('up.kernelInstalled')) + '</strong></td><td><code>'
          + updEsc(r.installedKernel) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>' + escHtml(t('up.kernelRunning')) + '</strong></td><td><code>'
          + updEsc(r.uname) + '</code>' + (r.restartNeeded
              ? ' <span class="badge upd-badge-warn ms-2">' + escHtml(t('up.kernelMismatch')) + '</span>'
              : ' <span class="badge upd-badge-ok ms-2">' + escHtml(t('up.kernelMatch')) + '</span>') + '</td></tr>'
          + '<tr class="upd-cell"><td><strong>Userland</strong></td><td><code>' + updEsc(r.userland) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>' + escHtml(t('up.arch')) + '</strong></td><td><code>' + updEsc(r.arch) + '</code></td></tr>'
          + '<tr class="upd-cell"><td><strong>' + escHtml(t('up.eos')) + '</strong></td><td>'
          + (r.endOfSupport
             ? '<strong>' + updEsc(r.endOfSupport) + '</strong> <span class="small text-muted">' + updEsc(r.supportNotes) + '</span>'
             : '<span class="text-warning">' + escHtml(t('up.seriesUnknown', { series: r.series })) + '</span>')
          + '</td></tr></tbody></table></div>'
          + '<p class="small text-muted">' + escHtml(t('up.sourceIs', { source: r.supportSource })) + '</p>';
    if (r.updatableWithFreebsdUpdate) {
        // What is ready and the button that installs it (finding 185). Before, the card could only
        // download: the patches stayed there, and a line of freebsd-update said so.
        h += r.readyExist
            ? '<div class="alert alert-warning py-2"><strong>' + escHtml(t('osp.ready', { target: r.readyTarget || '?' })) + '</strong>'
              + (r.readyKernel ? ' ' + escHtml(t('osp.readyKernel')) : '') + '</div>'
            : '<div class="alert alert-secondary py-2">' + escHtml(t('osp.nothingReady')) + '</div>';
        // Only the state here: the patches are installed from "Updates", which guides one step at a time
        // (finding 196).
        if (r.readyExist) h += '<p class="small mb-0">' + escHtml(t('osu.installFromUpdates')) + '</p>';
    } else {
        h += '<div class="alert alert-info py-2 mb-0">' + updEsc(r.updatesNote) + '</div>';
    }
    el.innerHTML = h;
}

// The patches: a confirmation, the progress in one line, the log collapsed below, and at the end the
// outcome with the step that remains (the restart, if the kernel changed) and its button (finding 196).
async function osInstall() {
    const yes = await panelAsk({ title: t('osp.askTitle'), text: t('osp.askText'), confirm: t('osp.askGo') });
    if (!yes) return;
    const el = document.getElementById('os-body'), pre = document.getElementById('os-log');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('osu.installingPatches'));
    pre.textContent = '';
    osLogBox('os-log-box', true);
    const r = await updApi('os_patch_install', { confirm: 'INSTALL PATCHES' });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.errorShort')) + '</div>'; return; }
    planPoll(r.jobId, el, pre, osPatchOutcome);
}

// ---------- deleting a boot environment ----------
async function beDelete(entryName) {
    if (!await updConfirm(t('up.confirmBeDelete', { name: entryName }), t('up.wDelete'))) return;
    const el = document.getElementById('up-body');
    const r = await updApi('be_destroy', { confirm: 'DELETE', name: entryName });
    const box = document.createElement('div');
    box.className = 'alert alert-' + (r.success ? 'success' : 'danger') + ' py-2 mt-2';
    box.textContent = r.note || r.error || t('shu.unknownResult');
    el.appendChild(box);
    if (r.success) upCheck();
}

async function upCheck() {
    const el = document.getElementById('up-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.comparingInventory')) + '';
    const r = await updApi('os_upgrade_verify');
    if (!r.success) { el.innerHTML = '<div class="alert alert-warning py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    let h = '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><thead><tr>'
          + '<th scope="col" data-style="width:8rem">' + escHtml(t('up.colResult')) + '</th><th scope="col" data-style="width:16rem">' + escHtml(t('up.colCheck')) + '</th><th scope="col">' + escHtml(t('up.colDetail')) + '</th></tr></thead><tbody>';
    (r.checks || []).forEach(c => {
        h += '<tr class="upd-cell"><td>' + updBadge(c.level === 'block' ? 'wait' : c.level) + '</td>'
           + '<td><strong>' + updEsc(c.label) + '</strong></td><td>' + updEsc(c.detail) + '</td></tr>';
    });
    h += '</tbody></table></div>'
       + (r.allGood
          ? '<div class="alert alert-success py-2 mb-0">' + escHtml(t('up.allStillThere')) + '</div>'
          : '<div class="alert alert-danger py-2 mb-0">' + escHtml(t('up.somethingOff')) + '</div>');

    // Boot environments deserve a table of their own: "bectl list" is unreadable
    // for those who do not already know what they are looking at.
    const be = r.environments;
    if (be && be.success) {
        h += '<h6 class="mt-4 mb-1">' + escHtml(t('up.yourWaysBack')) + '</h6>'
           + '<p class="small text-muted mb-2">' + updEsc(be.whatTheyAre) + '</p>'
           + '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><thead><tr>'
           + '<th scope="col">' + escHtml(t('up.colEnv')) + '</th><th scope="col">' + escHtml(t('up.colWhatIs')) + '</th><th scope="col">' + escHtml(t('set.colState')) + '</th>'
           + '<th scope="col" class="text-end">' + escHtml(t('up.colSpace')) + '</th><th scope="col">' + escHtml(t('adm.created')) + '</th></tr></thead><tbody>';
        (be.environments || []).forEach(x => {
            const badge = x.inUse
                ? '<span class="badge upd-badge-ok">' + escHtml(t('up.inUseNow')) + '</span>'
                : (x.atRestart
                   ? '<span class="badge upd-badge-warn">' + escHtml(t('up.atReboot')) + '</span>'
                   : '<span class="badge upd-badge-info">' + escHtml(t('up.spare')) + '</span>');
            h += '<tr class="upd-cell"><td><code>' + updEsc(x.name) + '</code><br>'
               + '<span class="small text-muted">' + updEsc(x.origin) + '</span></td>'
               + '<td class="small">' + updEsc(x.explanation) + '</td>'
               + '<td>' + badge + '<br><span class="small text-muted">' + updEsc(x.why) + '</span></td>'
               + '<td class="text-end">' + updEsc(x.space) + '</td>'
               + '<td class="small">' + updEsc(x.created)
               + (x.deletable
                  ? '<br><button class="btn btn-sm btn-outline-danger mt-1" data-name="' + escHtml(x.name) + '" data-on-click="beDelete(this.dataset.name)">'
                    + '<i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('common.delete')) + '</button>'
                  : '')
               + '</td></tr>';
        });
        h += '</tbody></table></div>'
           + '<div class="alert alert-secondary py-2 small mb-0"><strong>' + escHtml(t('up.toGoBack')) + '</strong> '
           + updEsc(be.howToGoBack) + '<br><strong>' + escHtml(t('up.whenDelete')) + '</strong> ' + updEsc(be.whenToDelete)
           + '</div>';
    }
    el.innerHTML = h;
}

// ---------- system report ----------
async function repGen() {
    const st = document.getElementById('rep-state'), pre = document.getElementById('rep-text');
    st.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.collecting')) + '';
    const r = await updApi('system_report');
    if (!r.success && !r.partial) { st.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    pre.style.display = 'block';
    pre.textContent = r.text || r.partial;
    document.getElementById('rep-copy').style.display = '';
    st.innerHTML = r.success
        ? '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.reportReady', { n: (r.text || '').length })) + '</span>'
        : '<span class="text-warning">' + escHtml(t('up.reportCut', { error: r.error })) + '</span>';
}

async function repCopy() {
    const textValue = document.getElementById('rep-text').textContent;
    try {
        await navigator.clipboard.writeText(textValue);
        document.getElementById('rep-state').innerHTML = '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('fw.copied')) + '</span>';
    } catch (e) {
        // Without HTTPS or without permission there is no clipboard: the text is selected by hand.
        const el = document.getElementById('rep-text');
        const sel = window.getSelection(); const rg = document.createRange();
        rg.selectNodeContents(el); sel.removeAllRanges(); sel.addRange(rg);
        document.getElementById('rep-state').innerHTML = '<span class="text-warning">' + escHtml(t('up.clipboardBlocked')) + '</span>';
    }
}
{{part:updates-script1b}}