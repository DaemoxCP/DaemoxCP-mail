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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    let h = '';

    const d = r.dovecot || {};
    h += '<h3 class="h6 mb-1"><i class="fas fa-inbox me-1" aria-hidden="true"></i>Dovecot</h3>';
    h += '<div class="small text-muted mb-2">' + escHtml(t('up.dvLine', { installed: d.installed || '?', available: d.available || '?', n: d.configFilesScanned || 0 })) + '</div>';

    if ((d.repoPackages || []).length) {
        h += '<div class="small mb-2"><strong>' + escHtml(t('up.dvRepoPkgs')) + '</strong> '
           + d.repoPackages.map(p => escHtml(p.name) + ' ' + escHtml(p.version)).join(' &middot; ')
           + '</div>';
    }

    if (d.doveconfAvailable === false) {
        h += '<div class="small text-muted mb-2">' + escHtml(t('up.noDoveconf')) + '</div>';
    } else if (d.doveconfOk) {
        h += '<div class="small text-success mb-2"><i class="fas fa-check me-1" aria-hidden="true"></i>'
           + t('up.doveconfOk.html') + '</div>';
    } else {
        h += '<div class="alert alert-warning py-2 small mb-2"><strong>' + escHtml(t('up.doveconfWarn')) + '</strong>'
           + '<pre class="upd-log mt-1 mb-0">' + escHtml(d.doveconfOutput || '') + '</pre></div>';
    }
    if (!d.scanned) {
        h += '<div class="alert alert-secondary py-2 small">' + escHtml(d.note || t('up.configNotFound')) + '</div>';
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
        h += '<div class="table-responsive"><table class="table table-sm"><caption class="visually-hidden">' + escHtml(t('up.tableDovecotWants')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col" data-style="width:30%">' + escHtml(t('up.colConstruct')) + '</th><th scope="col">' + escHtml(t('up.colWants24')) + '</th><th scope="col" data-style="width:30%">' + escHtml(t('up.colWhere')) + '</th></tr></thead><tbody>';
        (d.issues || []).forEach(i => {
            h += '<tr class="upd-cell"><td><code>' + escHtml(i.construct) + '</code></td>'
               + '<td>' + escHtml(i.replacement) + '</td>'
               + '<td class="small text-muted">' + (i.files || []).map(f => escHtml(f)).join('<br>') + '</td></tr>';
        });
        h += '</tbody></table></div>';
        h += '<p class="small text-muted">' + t('up.dvBlock.html') + '</p>';
        if (d.source) {
            h += '<p class="small text-muted"><strong>' + escHtml(t('up.source')) + '</strong> ' + escHtml(d.source) + '</p>';
        }
        h += '<button class="btn btn-sm btn-outline-primary" data-on-click="where24()">'
           + '<i class="fas fa-file-lines me-1" aria-hidden="true"></i>' + escHtml(t('up.see24')) + '</button>'
           + '<div id="where24-body" class="mt-2"></div>';
    }

    // ---------- Postfix: not an announced breakage, but the safety net ----------
    const pf = r.postfix || {};
    h += '<hr><h3 class="h6 mb-1"><i class="fas fa-paper-plane me-1" aria-hidden="true"></i>Postfix</h3>';
    if (!pf.present) {
        h += '<div class="small text-muted">' + escHtml(pf.note || t('up.notInstalled')) + '</div>';
    } else if (!pf.readable) {
        h += '<div class="alert alert-warning py-2 small mb-2">' + escHtml(pf.note) + '</div>';
    } else {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.pfLine', { pkg: pf.package, version: pf.version, repo: pf.repoVersion || '?', level: pf.level || '?' }))
           + ' ' + escHtml(pf.explicitLevel ? t('up.inMainCf') : t('up.defaultValue')) + '</div>'
           + '<div class="alert alert-' + (pf.verdict === 'ALIGNED' ? 'success' : 'warning')
           + ' py-2 small mb-2"><strong>' + escHtml(updVerdict(pf.verdict)) + '</strong> &mdash; '
           + escHtml(pf.explanation) + '</div>';
        const cb = pf.changes || [];
        if (cb.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tablePfChanges')) + '</caption><thead class="table-light"><tr>'
               + '<th scope="col">' + escHtml(t('up.colLevel')) + '</th><th scope="col">' + escHtml(t('up.colWouldChange')) + '</th></tr></thead><tbody>';
            cb.forEach(x => {
                h += '<tr class="upd-cell"><td><code>' + escHtml(x.level) + '</code></td>'
                   + '<td class="small">' + escHtml(x.change)
                   + '<div class="mt-1">' + (x.parameters || []).map(pp =>
                        pp.alreadyDecided
                          ? '<span class="badge upd-badge-ok me-1">' + escHtml(pp.name)
                            + ' = ' + escHtml(pp.value) + ' (' + escHtml(t('up.decidedByYou')) + ')</span>'
                          : (!pp.relevant
                             ? '<span class="badge upd-badge-info me-1">' + escHtml(pp.name)
                               + ' (' + escHtml(t('up.irrelevant', { gate: pp.gate, value: pp.gateValue || 'no' })) + ')</span>'
                             : '<span class="badge upd-badge-warn me-1">' + escHtml(pp.name)
                               + ' (' + escHtml(t('up.defaultDecides')) + ')</span>')).join(' ')
                   + '</div></td></tr>';
            });
            h += '</tbody></table></div>';
            if (pf.effectHere) {
                h += '<div class="alert alert-' + (pf.openHere ? 'warning' : 'success')
                   + ' py-2 small mb-2"><strong>' + escHtml(t('up.onThisServer')) + '</strong> ' + escHtml(pf.effectHere) + '</div>';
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
               + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tablePfLegacy')) + '</caption><tbody>';
            ap.forEach(x => { h += '<tr class="upd-cell"><td><code class="small">' + escHtml(x) + '</code></td></tr>'; });
            h += '</tbody></table></div>';
        }
        // Double condition on purpose: the field may be missing (it has happened already),
        // but empty content is a fact that is always visible.
        if (!pf.cleanCheck && pf.check) {
            h += '<div class="small mb-1"><strong>postfix check:</strong></div>'
               + '<pre class="upd-log mb-2">' + escHtml(pf.check) + '</pre>';
        } else {
            h += '<div class="small text-muted mb-2">' + t('up.pfCheckClean.html') + '</div>';
        }
        h += '<div class="small text-muted mb-2"><strong>' + escHtml(t('up.source')) + '</strong> ' + escHtml(pf.source) + '</div>';
    }

    // ---------- Rspamd: the behaviour changes, not the syntax ----------
    const rs = r.rspamd || {};
    h += '<hr><h3 class="h6 mb-1"><i class="fas fa-shield-halved me-1" aria-hidden="true"></i>Rspamd</h3>';
    if (!rs.present) {
        h += '<div class="small text-muted">' + escHtml(rs.note || t('up.notInstalled')) + '</div>';
    } else {
        const cls = rs.verdict === 'NOTHING_TO_REPORT' ? 'success'
                  : (rs.verdict === 'BEHAVIOR_DIFFS' ? 'info' : 'danger');
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.rsLine', { version: rs.version, repo: rs.repoVersion || '?', n: rs.filesRead })) + '</div>'
           + '<div class="alert alert-' + cls + ' py-2 small mb-2"><strong>' + escHtml(updVerdict(rs.verdict))
           + '</strong> &mdash; ' + escHtml(rs.explanation) + '</div>';
        const is = rs.issues || [];
        if (is.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableRspamdIssues')) + '</caption><thead class="table-light"><tr>'
               + '<th scope="col">' + escHtml(t('up.colConstruct')) + '</th><th scope="col">' + escHtml(t('up.colChanges')) + '</th><th scope="col">' + escHtml(t('up.colWhere')) + '</th></tr></thead><tbody>';
            is.forEach(x => {
                h += '<tr class="upd-cell"><td><code class="small">' + escHtml(x.construct) + '</code><br>'
                   + '<span class="badge ' + (x.type === 'broken' ? 'upd-badge-stop'
                        : (x.type === 'default' ? 'upd-badge-info' : 'upd-badge-warn'))
                   + '">' + escHtml(x.type === 'broken' ? t('up.noLongerValid')
                        : (x.type === 'default' ? t('up.pkgDefaultOnly') : t('up.behaviour')))
                   + '</span></td>'
                   + '<td class="small">' + escHtml(x.whatChanges) + '</td>'
                   + '<td class="small">'
                   + ((x.files || []).length
                      ? '<strong>' + escHtml(t('up.inYourFiles')) + '</strong><br>' + x.files.map(f => escHtml(f)).join('<br>')
                      : '<span class="text-muted">' + escHtml(t('up.inNoFile')) + '</span>')
                   + ((x.packageFiles || []).length
                      ? '<br><span class="text-muted">' + escHtml(t('up.pkgFilesOnly')) + '<br>' + x.packageFiles.map(f => escHtml(f)).join('<br>')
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
           + '</div><pre class="upd-log mb-2">' + escHtml(rs.configtest) + '</pre>'
           + '<div class="small text-muted mb-1"><strong>' + escHtml(t('up.bayes')) + '</strong> ' + escHtml(rs.bayes) + '</div>'
           + '<div class="small text-muted mb-2"><strong>' + escHtml(t('up.source')) + '</strong> ' + escHtml(rs.source) + '</div>';
    }

    const m = r.mysql || {};
    h += '<hr><h3 class="h6 mb-1"><i class="fas fa-database me-1" aria-hidden="true"></i>MySQL</h3>';
    if (!m.present) {
        h += '<div class="small text-muted">' + escHtml(m.note || t('up.notInstalled')) + '</div>';
    } else {
        h += '<div class="small text-muted mb-2">' + escHtml(m.package) + ' ' + escHtml(m.version) + '</div>';
        if (m.eol) {
            h += '<div class="alert alert-warning py-2 small">' + t('up.my80Eol.html') + '</div>';
        }
        if ((m.issues || []).length) {
            h += '<div class="alert alert-danger py-2 small"><strong>' + escHtml(tn('up.mycnfRemoved', m.issues.length)) + '</strong> '
               + escHtml(t('up.mycnfOneEnough')) + '<ul class="mb-0 mt-1">';
            m.issues.forEach(i => { h += '<li><code>' + escHtml(i.option) + '</code> &rarr; ' + escHtml(i.replacement) + '</li>'; });
            h += '</ul></div>';
        } else if (m.mycnfPresent) {
            h += '<div class="small text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.mycnfClean')) + '</div>';
        }
    }

    const w = r.webmail || {};
    h += '<hr><h3 class="h6 mb-1"><i class="fas fa-globe me-1" aria-hidden="true"></i>' + escHtml(t('up.webmailPhp')) + '</h3>';
    h += '<div class="small text-muted mb-2">' + escHtml(w.php || t('up.phpMissing')) + ' ' + escHtml(w.phpVersion || '')
       + ' &middot; ' + escHtml(w.roundcube || t('up.rcMissing')) + ' ' + escHtml(w.roundcubeVersion || '') + '</div>';
    if (w.consistent) {
        h += '<div class="small text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.phpConsistent')) + '</div>';
    } else {
        h += '<div class="alert alert-warning py-2 small"><ul class="mb-0">'
           + (w.notes || []).map(n => '<li>' + escHtml(n) + '</li>').join('') + '</ul></div>';
    }
    el.innerHTML = h;
}

async function updDumpDovecot() {
    const el = document.getElementById('upd-dovecot-dump');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingFiles')) + '';
    const r = await updApi('dovecot_config_dump');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    let h = '<hr><div class="small text-muted mb-2">' + escHtml(t('up.filesRead', { n: r.count })) + '</div>';
    (r.files || []).forEach(f => {
        h += '<details class="mb-1"><summary class="small"><code>' + escHtml(f.path) + '</code> '
           + '<span class="text-muted">(' + escHtml(tn('sj.lines', f.lines)) + ')</span></summary>'
           + '<pre class="upd-log mt-1">' + escHtml(f.content) + '</pre></details>';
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    pre.style.display = 'block';
    pre.textContent = r.text;
    let h = '<p class="small text-muted mb-2">' + t('up.rcdIntro.html', { path: escHtml(r.path) }) + '</p>'
          + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableRcPreview')) + '</caption><tbody>'
          + '<tr class="upd-cell"><th scope="row" data-style="width:12rem"><strong>' + escHtml(t('up.workDir')) + '</strong></th><td><code>' + escHtml(r.dir) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>Java</strong></th><td><code>' + escHtml(r.java) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>Jar</strong></th><td><code>' + escHtml(r.jar) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>' + escHtml(t('up.alreadyInstalled')) + '</strong></th><td>' + escHtml(r.exists ? t('dns.yes') : t('acf.no'))
          + (r.enabled ? '  &mdash; daemoxcp_mail_enable=' + escHtml(r.enabled) : '') + '</td></tr>'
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    pre.style.display = 'none';
    if (r.nothingToDo) {
        el.innerHTML = '<div class="alert alert-info py-2 mb-0">' + escHtml(r.note) + '</div>'
                     + '<button class="btn btn-sm btn-outline-secondary mt-2" data-on-click="rcPrev()"><i class="fas fa-arrow-left me-1" aria-hidden="true"></i>' + escHtml(t('up.back')) + '</button>';
        return;
    }
    el.innerHTML = '<div class="alert alert-warning py-2 mb-2"><strong>' + escHtml(t('up.whatHappens')) + '</strong> '
        + escHtml(r.note) + '</div>'
        + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableRcRemove')) + '</caption><tbody>'
        + '<tr class="upd-cell"><th scope="row" data-style="width:14rem"><strong>' + escHtml(t('up.rcScript')) + '</strong></th><td>'
        + (r.installed ? '<code>' + escHtml(r.path) + '</code> &mdash; ' + escHtml(t('up.willBeDeleted'))
                        : '<span class="text-muted">' + escHtml(t('up.notPresent')) + '</span>') + '</td></tr>'
        + '<tr class="upd-cell"><th scope="row"><strong>daemoxcp_mail_enable</strong></th><td>'
        + (r.variableExists ? '<code>' + escHtml((r.before && r.before.sysrcValue) || '') + '</code> &mdash; ' + escHtml(t('up.willLeaveRcConf'))
                             : '<span class="text-muted">' + escHtml(t('up.notSetUntouched')) + '</span>') + '</td></tr>'
        + '<tr class="upd-cell"><th scope="row"><strong>' + escHtml(t('up.backupCopy')) + '</strong></th><td><code>' + escHtml(r.copy) + '</code>'
        + '<div class="small text-muted">' + escHtml(t('up.noCopyNoDelete')) + '</div></td></tr>'
        + '</tbody></table></div>'
        + '<div class="alert alert-info py-2 mb-2"><i class="fas fa-circle-info me-1" aria-hidden="true"></i>'
        + t('up.rcRemoveInfo.html') + '</div>'
        + '<button class="btn btn-danger" data-on-click="rcRemoveGo()"><i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('up.removeAutostart')) + '</button>'
        + ' <button class="btn btn-outline-secondary ms-2" data-on-click="rcPrev()"><i class="fas fa-xmark me-1" aria-hidden="true"></i>' + escHtml(t('common.cancel')) + '</button>';
}

async function rcRemoveGo() {
    if (!await updConfirm(t('up.confirmRemoveRc'), t('up.wRemoveRc'))) return;
    const el = document.getElementById('os-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removingAutostart')) + '';
    const r = await updApi('rc_remove', { confirm: 'REMOVE RC' });
    el.innerHTML = '<div class="alert alert-' + (r.success ? 'success' : 'danger') + ' py-2 mb-0">'
        + escHtml(r.note || r.error) + '</div>'
        + '<button class="btn btn-sm btn-outline-secondary mt-2" data-on-click="rcPrev()">'
        + '<i class="fas fa-rotate me-1" aria-hidden="true"></i>' + escHtml(t('up.rereadState')) + '</button>';
}

async function rcGo() {
    if (!await updConfirm(t('up.confirmInstallRc'), t('up.wInstallRc'))) return;
    const el = document.getElementById('os-body'), pre = document.getElementById('os-log');
    const r = await updApi('rc_install', { confirm: 'INSTALL RC' });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    pre.style.display = 'block';
    pre.textContent = 'service daemoxcp_mail rcvar:\n' + (r.rcvar || '');
    el.innerHTML = '<div class="alert alert-' + (r.loaded ? 'success' : 'warning') + ' py-2 mb-0">'
        + (r.loaded
           ? '<strong>' + escHtml(t('up.installed')) + '</strong> ' + escHtml(t('up.rcLoaded', { value: r.enabledNow })) + ' '
           : '<strong>' + escHtml(t('up.installedNotRecognized')) + '</strong> ' + escHtml(t('up.lookBelow')) + ' ')
        + escHtml(r.note) + '</div>';
}

// ---------- operating system ----------
async function osState() {
    const el = document.getElementById('os-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.readingOs')) + '';
    const r = await updApi('os_status');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    let h = '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableKernel')) + '</caption><tbody>'
          + '<tr class="upd-cell"><th scope="row" data-style="width:16rem"><strong>' + escHtml(t('up.kernelInstalled')) + '</strong></th><td><code>'
          + escHtml(r.installedKernel) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>' + escHtml(t('up.kernelRunning')) + '</strong></th><td><code>'
          + escHtml(r.uname) + '</code>' + (r.restartNeeded
              ? ' <span class="badge upd-badge-warn ms-2">' + escHtml(t('up.kernelMismatch')) + '</span>'
              : ' <span class="badge upd-badge-ok ms-2">' + escHtml(t('up.kernelMatch')) + '</span>') + '</td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>Userland</strong></th><td><code>' + escHtml(r.userland) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>' + escHtml(t('up.arch')) + '</strong></th><td><code>' + escHtml(r.arch) + '</code></td></tr>'
          + '<tr class="upd-cell"><th scope="row"><strong>' + escHtml(t('up.eos')) + '</strong></th><td>'
          + (r.endOfSupport
             ? '<strong>' + escHtml(panelDate(r.endOfSupport)) + '</strong> <span class="small text-muted">' + escHtml(r.supportNotes) + '</span>'
             : '<span class="text-warning">' + escHtml(t('up.seriesUnknown', { series: r.series })) + '</span>')
          + '</td></tr></tbody></table></div>'
          + '<p class="small text-muted">' + escHtml(t('up.sourceIs', { source: r.supportSource })) + '</p>';
    if (r.updatableWithFreebsdUpdate) {
        // What is ready and the button that installs it (finding 185). Before, the card could only
        // download: the patches stayed there, and a line of freebsd-update said so.
        h += r.halfway ? '<div class="alert alert-warning py-2">' + escHtml(t('uc.osHalfway')) + '</div>'
            : r.readyExist
            ? '<div class="alert alert-warning py-2"><strong>' + escHtml(t('osp.ready', { target: r.readyTarget || '?' })) + '</strong>'
              + (r.readyKernel ? ' ' + escHtml(t('osp.readyKernel')) : '') + '</div>'
            : '<div class="alert alert-secondary py-2">' + escHtml(t('osp.nothingReady')) + '</div>';
        // Only the state here: the patches are installed from "Updates", which guides one step at a time
        // (finding 196).
        if (r.readyExist && !r.halfway) h += '<p class="small mb-0">' + escHtml(t('osu.installFromUpdates')) + '</p>';
    } else {
        h += '<div class="alert alert-info py-2 mb-0">' + escHtml(r.updatesNote) + '</div>';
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
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.errorShort')) + '</div>'; return; }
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
    if (!r.success) { el.innerHTML = '<div class="alert alert-warning py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    let h = '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableUpgradeChecks')) + '</caption><thead class="table-light"><tr>'
          + '<th scope="col" data-style="width:8rem">' + escHtml(t('up.colResult')) + '</th><th scope="col" data-style="width:16rem">' + escHtml(t('up.colCheck')) + '</th><th scope="col">' + escHtml(t('up.colDetail')) + '</th></tr></thead><tbody>';
    (r.checks || []).forEach(c => {
        h += '<tr class="upd-cell"><td>' + updBadge(c.level === 'block' ? 'wait' : c.level) + '</td>'
           + '<td><strong>' + escHtml(c.label) + '</strong></td><td>' + escHtml(c.detail) + '</td></tr>';
    });
    h += '</tbody></table></div>'
       + (r.allGood
          ? '<div class="alert alert-success py-2 mb-0">' + escHtml(t('up.allStillThere')) + '</div>'
          : '<div class="alert alert-danger py-2 mb-0">' + escHtml(t('up.somethingOff')) + '</div>');

    // Boot environments deserve a table of their own: "bectl list" is unreadable
    // for those who do not already know what they are looking at.
    const be = r.environments;
    if (be && be.success) {
        h += '<h3 class="h6 mt-4 mb-1"><i class="fas fa-clock-rotate-left me-1" aria-hidden="true"></i>' + escHtml(t('up.yourWaysBack')) + '</h3>'
           + '<p class="small text-muted mb-2">' + escHtml(be.whatTheyAre) + '</p>'
           + '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableBootEnvs')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col">' + escHtml(t('up.colEnv')) + '</th><th scope="col">' + escHtml(t('up.colWhatIs')) + '</th><th scope="col">' + escHtml(t('set.colState')) + '</th>'
           + '<th scope="col" class="text-end">' + escHtml(t('up.colSpace')) + '</th><th scope="col">' + escHtml(t('adm.created')) + '</th></tr></thead><tbody>';
        (be.environments || []).forEach(x => {
            const badge = x.inUse
                ? '<span class="badge upd-badge-ok">' + escHtml(t('up.inUseNow')) + '</span>'
                : (x.atRestart
                   ? '<span class="badge upd-badge-warn">' + escHtml(t('up.atReboot')) + '</span>'
                   : '<span class="badge upd-badge-info">' + escHtml(t('up.spare')) + '</span>');
            h += '<tr class="upd-cell"><td><code>' + escHtml(x.name) + '</code><br>'
               + '<span class="small text-muted">' + escHtml(x.origin) + '</span></td>'
               + '<td class="small">' + escHtml(x.explanation) + '</td>'
               + '<td>' + badge + '<br><span class="small text-muted">' + escHtml(x.why) + '</span></td>'
               + '<td class="text-end">' + escHtml(x.space) + '</td>'
               + '<td class="small">' + escHtml(x.created)
               + (x.deletable
                  ? '<br><button class="btn btn-sm btn-outline-danger mt-1" data-name="' + escHtml(x.name) + '" data-on-click="beDelete(this.dataset.name)">'
                    + '<i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('common.delete')) + '</button>'
                  : '')
               + '</td></tr>';
        });
        h += '</tbody></table></div>'
           + '<div class="alert alert-secondary py-2 small mb-0"><strong>' + escHtml(t('up.toGoBack')) + '</strong> '
           + escHtml(be.howToGoBack) + '<br><strong>' + escHtml(t('up.whenDelete')) + '</strong> ' + escHtml(be.whenToDelete)
           + '</div>';
    }
    el.innerHTML = h;
}

// ---------- system report ----------
async function repGen() {
    const st = document.getElementById('rep-state'), pre = document.getElementById('rep-text');
    st.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.collecting')) + '';
    const r = await updApi('system_report');
    if (!r.success && !r.partial) { st.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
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
// The outcome arrives as a server code; here the name in the language of the page.
function updOutcome(v) {
    return ({ consistent: t('up.eConsistent'), DIVERGES: t('up.eDiverges'), MIXED: t('up.eMixed'), absent: t('up.eMissing'), 'built-too': t('up.eBuiltToo'),
              'port-beside-base': t('up.ePortBeside') })[v] || v;
}

async function defCheck() {
    const el = document.getElementById('def-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.comparing')) + '';
    const r = await updApi('defaults_check');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const rm = r.branch || {};
    let h = '';
    if (rm.branch) {
        h += '<div class="alert alert-' + (rm.branch === 'quarterly' ? 'warning' : rm.branch === 'latest' ? 'info' : 'secondary')
           + ' py-2"><strong>' + escHtml(t('up.branchIs', { branch: rm.branch })) + '</strong>'
           + (rm.url ? ' &mdash; <code>' + escHtml(rm.url) + '</code>' : '')
           + '<br><span class="small">' + escHtml(rm.explanation) + '</span>'
           + '<br><span class="small text-muted">' + escHtml(rm.where) + '</span></div>';
    }
    h += '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableDefaults')) + '</caption><thead class="table-light"><tr>'
          + '<th scope="col">' + escHtml(t('up.colComponent')) + '</th><th scope="col">' + escHtml(t('up.colFbsdDefault')) + '</th><th scope="col">' + escHtml(t('up.colInstalled')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th></tr></thead><tbody>';
    (r.lines || []).forEach(x => {
        const cls = x.outcome === 'consistent' || x.outcome === 'built-too' ? 'upd-badge-ok'
                  : (x.outcome === 'DIVERGES' ? 'upd-badge-stop' : 'upd-badge-warn');
        const outside = x.outsideDefault
            ? '<br><span class="small text-danger">' + escHtml(t('up.outsideDefault')) + ' <code>'
              + escHtml(x.outsideDefault) + '</code></span>' : '';
        let dependentsHtml = '';
        (x.dependents || []).forEach(d => {
            const q = d.requiredBy || [];
            // "it can be removed" was a conclusion, not a measurement: %rn only says who
            // DECLARES it. Here we say exactly this, and for the openssl port we offer the
            // real measurement, which looks at what the live processes have really opened.
            dependentsHtml += '<br><span class="small ' + (q.length ? 'text-muted' : 'text-muted') + '">'
                 + '<code>' + escHtml(d.pkgName) + '</code> '
                 + (q.length
                    ? escHtml(t('up.declaredBy', { list: q.join(', ') }))
                    : escHtml(t('up.declaredByNone')))
                 + '</span>';
            if (d.pkgName === 'openssl') {
                dependentsHtml += '<br><button class="btn btn-sm btn-outline-primary mt-1" data-on-click="sslUsage()">'
                     + '<i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i>' + escHtml(t('up.whoUses')) + '</button>';
            }
        });
        h += '<tr class="upd-cell"><td><strong>' + escHtml(x.component) + '</strong><br>'
           + '<span class="small text-muted">' + escHtml(x.why) + '</span></td>'
           + '<td><code>' + escHtml(x.defaultValue) + '</code></td>'
           + '<td><code>' + escHtml(x.installed || '-') + '</code></td>'
           + '<td><span class="badge ' + cls + '">' + escHtml(updOutcome(x.outcome)) + '</span>' + outside + dependentsHtml + '</td></tr>';
    });
    h += '</tbody></table></div>'
       + '<div id="ssl-usage" class="mb-2"></div>'
       + '<div class="small text-muted"><strong>' + escHtml(t('up.source')) + '</strong> ' + escHtml(r.source) + '<br>'
       + '<i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(r.caveat) + '</div>';
    el.innerHTML = h;
}

// ---------- who really uses the openssl port ----------
async function sslUsage() {
    const el = document.getElementById('ssl-usage');
    el.innerHTML = '<div class="alert alert-secondary py-2 mb-0"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>'
                 + escHtml(t('up.lookingProcs')) + '</div>';
    const r = await updApi('ssl_usage');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const cls = r.verdict === 'NOBODY_USES' ? 'success'
              : (r.verdict === 'IN_USE_NOW' || r.verdict === 'REQUIRED') ? 'danger' : 'warning';
    // "COMMAND_IS_ITS" and "UNDETERMINED" stay yellow: they are not a prohibition,
    // but not a green light either.
    let h = '<div class="alert alert-' + cls + ' py-2 mb-2">'
          + '<strong>' + escHtml(updVerdict(r.verdict)) + '</strong> &mdash; ' + escHtml(r.explanation) + '</div>'
          + '<div class="alert alert-info py-2 small mb-2">' + escHtml(r.note) + '</div>'
          + (r.whyItIsHere
             ? '<div class="alert alert-secondary py-2 small mb-2"><strong>' + escHtml(t('up.whyHere')) + '</strong> '
               + escHtml(r.whyItIsHere) + '</div>' : '');
    // The libraries are half of the question. The other half is the command: an "openssl x509"
    // lasts milliseconds and procstat never catches it, but it runs all the same.
    const bn = r.binaries || [];
    if (bn.length || r.commandInPath) {
        h += '<h3 class="h6 mt-2 mb-1"><i class="fas fa-terminal me-1" aria-hidden="true"></i>' + t('up.opensslCommand.html') + '</h3>'
           + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableOpensslPrograms')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col">' + escHtml(t('up.colExecutable')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th></tr></thead><tbody>';
        bn.forEach(b => {
            const wins = b.path === r.commandInPath;
            h += '<tr class="upd-cell"><td><code>' + escHtml(b.path) + '</code></td>'
               + '<td class="small">' + escHtml(b.version) + '</td>'
               + '<td class="small">' + escHtml(b.pkgName || t('up.baseSystem')) + '</td>'
               + '<td>' + (wins
                  ? '<span class="badge ' + (b.fromPort ? 'upd-badge-warn' : 'upd-badge-ok') + '">'
                    + escHtml(t('up.winsPath')) + '</span>'
                  : '<span class="badge upd-badge-info">' + escHtml(t('up.presentNotChosen')) + '</span>') + '</td></tr>';
        });
        h += '</tbody></table></div>'
           + '<div class="small text-muted mb-3">' + escHtml(r.whoInvokesIt) + '</div>';
    }
    if (r.installed) {
        h += '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableOpensslCallers')) + '</caption><tbody>'
           + '<tr><td class="small">' + escHtml(t('up.portVersion')) + '</td><td><code>'
           + escHtml(r.version) + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.portLibs')) + '</td><td><code>'
           + escHtml((r.portSoname || []).join(' ') || '-') + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.baseLibs')) + '</td><td><code>'
           + escHtml((r.baseSoname || []).join(' ') || '-') + '</code></td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.sameNames')) + '</td><td>'
           + (r.ambiguous
              ? '<span class="badge upd-badge-warn">' + escHtml(t('up.yesList', { list: (r.sharedSoname || []).join(' ') })) + '</span>'
                + '<br><span class="small text-muted">' + escHtml(t('up.ambiguous')) + '</span>'
              : '<span class="badge upd-badge-ok">' + escHtml(t('acf.no')) + '</span>') + '</td></tr>'
           + '<tr><td class="small">' + escHtml(t('up.procsTls')) + '</td><td>'
           + '<strong>' + escHtml(r.processesWithTls) + '</strong>'
           + '<br><span class="small text-muted">' + escHtml(r.howMeasured) + '</span></td></tr>'
           + '</tbody></table></div>';
        const pr = r.processes || [];
        if (pr.length) {
            h += '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableTlsProcesses')) + '</caption><thead class="table-light"><tr>'
               + '<th scope="col">PID</th><th scope="col">' + escHtml(t('up.colProcess')) + '</th><th scope="col">' + escHtml(t('up.colWhichOpenssl')) + '</th></tr></thead><tbody>';
            pr.forEach(x => {
                h += '<tr class="upd-cell"><td><code>' + escHtml(x.pid) + '</code></td>'
                   + '<td>' + escHtml(x.command) + '</td><td class="small">'
                   + (x.libraries || []).map(l => '<code>' + escHtml(l) + '</code>').join('<br>')
                   + (x.usesThePort
                      ? '<br><span class="badge upd-badge-stop">' + escHtml(t('up.usesPort')) + '</span>'
                      : '<br><span class="badge upd-badge-ok">' + escHtml(t('up.baseSystem')) + '</span>')
                   + '</td></tr>';
            });
            h += '</tbody></table></div>';
        }
    }
    if (r.panel && r.panel.success) {
        h += '<h3 class="h6 mt-2 mb-1"><i class="fas fa-plug me-1" aria-hidden="true"></i>' + escHtml(t('up.panelUses')) + '</h3>'
           + rmBox(r.panel);
    }
    h += '<div class="alert alert-secondary py-2 small mb-0 mt-2"><strong>' + escHtml(t('up.ifRemoved')) + '</strong> '
       + escHtml(r.howToRemove) + '</div>';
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const cls = r.verdict === 'NO_SCAN_INTERRUPTED' ? 'success'
              : (r.verdict === 'SCANS_INTERRUPTED' ? 'danger'
              : (r.verdict === "NO_TRACE_SHORT_LOG" ? 'info' : 'secondary'));
    let h = '<div class="alert alert-' + cls + ' py-2 small mb-2"><strong>' + escHtml(updVerdict(r.verdict))
          + '</strong> &mdash; ' + escHtml(r.explanation) + '</div>';
    if (r.warns) {
        h += '<div class="small text-muted mb-1">task_timeout <code>' + escHtml(r.taskTimeout)
           + '</code> &middot; ' + escHtml(t('up.cacheMax')) + ' <code>' + escHtml(r.theoreticalMax) + '</code></div>';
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
             + escHtml(x.name) + ' ' + escHtml(x.seconds) + 's</span>').join(' ') + '</div>';
    }
    const g = r.inLog || [];
    if (g.length) {
        h += '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableLogMessages')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col" class="text-end">' + escHtml(t('up.colTimes')) + '</th><th scope="col">' + escHtml(t('up.colLogMessage')) + '</th></tr></thead><tbody>';
        g.forEach(x => {
            h += '<tr class="upd-cell"><td class="text-end">' + escHtml(x.times) + '</td>'
               + '<td class="small">'
               + '<span class="badge ' + (x.isWarning ? 'upd-badge-info' : 'upd-badge-stop') + ' me-1">'
               + escHtml(x.isWarning ? t('up.theWarning') : t('up.scanCut')) + '</span><br>'
               + '<code>' + escHtml(x.messageText) + '</code></td></tr>';
        });
        h += '</tbody></table></div>';
    }
    h += '<div class="alert alert-secondary py-2 small mb-1">' + escHtml(r.ifNeeded) + '</div>'
       + '<div class="small text-muted">' + escHtml(r.source) + '</div>';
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
          + ' py-2 small mb-1">' + escHtml(r.error || r.note || t('shu.unknownResult')) + '</div>';
    if (r.before !== undefined) {
        h += '<div class="small text-muted">compatibility_level: <code>' + escHtml(r.before)
           + '</code> &rarr; <code>' + escHtml(r.after) + '</code>'
           + (r.active !== undefined
              ? ' &middot; Postfix ' + (r.active ? escHtml(t('up.running')) : '<span class="text-danger">' + escHtml(t('up.notRunning')) + '</span>')
              : '') + '</div>';
    }
    if (r.log) h += '<pre class="upd-log mt-1">' + escHtml(r.log) + '</pre>';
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    let h = '<div class="alert alert-info py-2 small">' + escHtml(r.caveat) + '</div>';

    const v = r.checks || [];
    const conf = v.filter(x => x.state === 'confirmed');
    const doubtful = v.filter(x => x.state !== 'confirmed');
    h += '<h4 class="h6 mb-1"><i class="fas fa-book me-1" aria-hidden="true"></i>' + escHtml(t('up.verifiedDocs')) + '</h4>'
       + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableSettings24')) + '</caption><tbody>';
    conf.forEach(x => {
        h += '<tr class="upd-cell"><td data-style="width:12rem"><span class="badge upd-badge-ok">' + escHtml(t('up.sConfirmed')) + '</span></td>'
           + '<td><code class="small">' + escHtml(x.setting) + '</code><br>'
           + '<span class="small text-muted">' + escHtml(x.note) + '</span></td></tr>';
    });
    doubtful.forEach(x => {
        h += '<tr class="upd-cell"><td><span class="badge ' + (x.state === 'criterion' ? 'upd-badge-info' : 'upd-badge-warn')
           + '">' + escHtml(({ criterion: t('up.sCriterion') })[x.state] || x.state) + '</span></td>'
           + '<td><code class="small">' + escHtml(x.setting) + '</code><br>'
           + '<span class="small text-muted">' + escHtml(x.note) + '</span></td></tr>';
    });
    h += '</tbody></table></div>';

    h += '<h4 class="h6 mb-1"><i class="fas fa-file-lines me-1" aria-hidden="true"></i>' + escHtml(t('up.filesAsWritten')) + '</h4>';
    (r.file || []).forEach(f => {
        h += '<div class="small text-muted mt-2"><code>' + escHtml(f.path) + '</code></div>'
           + '<pre class="upd-log mb-0">' + escHtml(f.content) + '</pre>';
    });
    el.innerHTML = h;
}

// ---------- panel environment ----------
async function envCheck() {
    const el = document.getElementById('env-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.checkingPath')) + '';
    const r = await updApi('panel_env');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const cls = r.unreachable ? 'danger' : (r.absent ? 'warning' : 'success');
    let h = '<div class="alert alert-' + cls + ' py-2 small mb-2">' + escHtml(r.explanation) + '</div>'
          + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tablePath')) + '</caption><tbody>'
          + '<tr><td class="small">' + escHtml(t('up.pathInherited')) + '</td>'
          + '<td><code class="small">' + escHtml(r.inheritedPath || t('up.empty')) + '</code></td></tr>'
          + '<tr><td class="small">' + escHtml(t('up.pathUsed')) + '</td>'
          + '<td><code class="small">' + escHtml(r.pathUsed) + '</code>'
          + (r.inheritedPath !== r.pathUsed
             ? '<br><span class="small text-muted">' + escHtml(t('up.pathCompleted')) + '</span>' : '') + '</td></tr>'
          + '</tbody></table></div>'
          + '<div class="table-responsive"><table class="table table-sm mb-0"><caption class="visually-hidden">' + escHtml(t('up.tableCommands')) + '</caption><thead class="table-light"><tr>'
          + '<th scope="col">' + escHtml(t('up.colCommand')) + '</th><th scope="col">' + escHtml(t('up.colWhatFor')) + '</th><th scope="col">' + escHtml(t('up.colResolves')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th>'
          + '</tr></thead><tbody>';
    (r.tools || []).forEach(x => {
        const b = x.state === 'reachable' ? 'upd-badge-ok'
                : (x.state === 'not-installed' ? 'upd-badge-warn' : 'upd-badge-stop');
        h += '<tr class="upd-cell"><td><code>' + escHtml(x.command) + '</code></td>'
           + '<td class="small text-muted">' + escHtml(x.purpose) + '</td>'
           + '<td class="small"><code>' + escHtml(x.resolved || '-') + '</code>'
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const c = r.candidates || [];
    let h = '<p class="small text-muted">' + escHtml(r.explanation) + '</p>';
    if (!c.length) {
        h += '<div class="alert alert-info py-2 mb-0">' + escHtml(t('up.noCandidates')) + '</div>';
        el.innerHTML = h; return;
    }
    if (r.caution) {
        h += '<div class="alert alert-warning py-2 small"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>'
           + escHtml(r.caution) + '</div>';
    }
    h += '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><caption class="visually-hidden">' + escHtml(t('up.tableRemovable')) + '</caption><thead class="table-light"><tr>'
       + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col">' + escHtml(t('up.colRole')) + '</th><th scope="col">' + escHtml(t('up.colLocked')) + '</th>'
       + '<th scope="col">' + escHtml(t('up.colPanelUses')) + '</th></tr></thead><tbody>';
    c.forEach((x, i) => {
        h += '<tr class="upd-cell"><td><code>' + escHtml(x.name) + '</code></td>'
           + '<td class="small">' + escHtml(x.version) + '</td>'
           + '<td class="small">' + (x.essential
              ? '<span class="badge upd-badge-stop">' + escHtml(t('up.doNotTouch')) + '</span><br>' + escHtml(x.warning)
              : (x.role
                 ? '<span class="badge upd-badge-warn">' + escHtml(x.role) + '</span>'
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
    let h = '<div class="alert alert-' + cls + ' py-2 mb-1 small"><strong>' + escHtml(updVerdict(r.verdict))
          + '</strong> &mdash; ' + escHtml(r.explanation) + '</div>';
    const lb = r.providesLibraries || [];
    if (lb.length) {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.sharedLibs')) + ' '
           + lb.map(x => '<code>' + escHtml(x) + '</code>').join(' ') + '</div>';
    }
    const u = r.commandsUsed || [];
    if (u.length) {
        h += '<div class="table-responsive"><table class="table table-sm mb-1"><caption class="visually-hidden">' + escHtml(t('up.tableCommandsUsed')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col">' + escHtml(t('up.colCommand')) + '</th><th scope="col">' + escHtml(t('up.colNamed')) + '</th><th scope="col">' + escHtml(t('up.colIfRemoved')) + '</th></tr></thead><tbody>';
        u.forEach(x => {
            h += '<tr class="upd-cell"><td><code>' + escHtml(x.path) + '</code></td>'
               + '<td class="small">' + escHtml(t('up.timesWord', { n: x.occurrences }))
               + (x.withArguments ? '<br>' + escHtml(t('up.withArgs', { n: x.withArguments })) : '')
               + '</td>'
               + '<td class="small">'
               + (!x.isItsOwn
                  ? '<span class="badge upd-badge-ok">' + escHtml(t('up.noEffect')) + '</span>'
                  : (x.wouldStay ? '<span class="badge upd-badge-warn">' + escHtml(t('up.changesBinary')) + '</span>'
                                  : '<span class="badge upd-badge-stop">' + escHtml(t('up.disappears')) + '</span>'))
               + '<br>' + escHtml(x.effect || '')
               + (x.inUseNow ? '<br>' + escHtml(t('up.inUseNowColon')) + ' <code>' + escHtml(x.inUseNow) + '</code>' : '')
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
           + '<div id="rim-prof-' + escHtml(r.pkgName) + '" class="mt-1"></div>'
           + '<div id="rim-esec-' + escHtml(r.pkgName) + '" class="mt-1"></div>';
    }
    h += '<div class="small text-muted">' + t('up.scanStats.html', { bytes: escHtml(r.bytesRead), jar: escHtml(r.jar || '?'), n: escHtml(r.runnablesFound), how: escHtml(r.asListed) }) + '</div>';
    return h;
}

async function rmUse(entryName, i) {
    const el = document.getElementById('rim-outcome-' + i);
    el.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('sj.inProgress')) + '</span>';
    const r = await updApi('panel_uses', { name: entryName });
    el.innerHTML = r.success ? rmBox(r)
                             : '<span class="text-danger small">' + escHtml(r.error) + '</span>';
}

// ---------- in-depth analysis: where its files are really named ----------
async function rmDeep(entryName) {
    const el = document.getElementById('rim-prof-' + entryName);
    el.innerHTML = '<div class="alert alert-secondary py-2 small mb-0">'
                 + '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.deepScanning')) + '</div>';
    const r = await updApi('deep_scan', { name: entryName });
    if (!r.success) { el.innerHTML = '<span class="text-danger small">' + escHtml(r.error) + '</span>'; return; }
    let h = '<div class="alert alert-' + (r.blocking ? 'danger' : 'success') + ' py-2 small mb-1">'
          + '<strong>' + escHtml(updVerdict(r.verdict)) + '</strong> &mdash; ' + escHtml(r.explanation) + '</div>'
          + '<div class="small text-muted mb-1">' + escHtml(t('up.searchedRefs')) + ' '
          + (r.searched || []).map(x => '<code>' + escHtml(x) + '</code>').join(' ') + '</div>';

    const ds = r.declareSoname || [];
    h += '<div class="small mb-1"><strong>' + escHtml(t('up.pkgsDeclaringLibs')) + '</strong> '
       + (ds.length
          ? '<span class="text-danger">' + ds.map(x => escHtml(x.pkgName) + ' (' + escHtml(x.library) + ')').join(', ') + '</span>'
          : '<span class="text-success">' + escHtml(t('up.none')) + '</span>') + '</div>';
    h += '<div class="small mb-1"><strong>' + escHtml(t('up.inRunningJar')) + '</strong> '
       + (!r.jarRead
          ? '<span class="text-warning">' + escHtml(t('up.notRead')) + '</span>'
          : ((r.inJar || []).length
             ? r.inJar.map(x => (x.selfReference
                  ? '<span class="text-muted"><code>' + escHtml(x.className)
                    + '</code> (' + escHtml(t('up.selfRef')) + ')</span>'
                  : '<span class="text-danger"><code>' + escHtml(x.className) + '</code></span>')).join(', ')
             : '<span class="text-success">' + escHtml(t('up.noAbsRef')) + '</span>')
            + ' <span class="text-muted">(' + escHtml(t('up.classBytes', { n: r.jarBytes })) + ')</span>') + '</div>';

    h += '<div class="table-responsive"><table class="table table-sm mb-1"><caption class="visually-hidden">' + escHtml(t('up.tableNamingFiles')) + '</caption><thead class="table-light"><tr>'
       + '<th scope="col">' + escHtml(t('up.colWhere')) + '</th><th scope="col" class="text-end">' + escHtml(t('up.colTextFiles')) + '</th>'
       + '<th scope="col" class="text-end">' + escHtml(t('up.colWouldBreak')) + '</th><th scope="col" class="text-end">' + escHtml(t('up.colHold')) + '</th></tr></thead><tbody>';
    (r.places || []).forEach(x => {
        h += '<tr class="upd-cell"><td><code>' + escHtml(x.where) + '</code><br>'
           + '<span class="small text-muted">' + escHtml(x.whatItContains) + '</span></td>'
           + '<td class="text-end">' + escHtml(x.filesReviewed) + '</td>'
           + '<td class="text-end">' + ((x.breakOnes || []).length
              ? '<span class="badge upd-badge-stop">' + escHtml(x.breakOnes.length) + '</span>'
              : '<span class="badge upd-badge-ok">0</span>') + '</td>'
           + '<td class="text-end small text-muted">' + escHtml(x.hold) + '</td></tr>';
        (x.breakOnes || []).forEach(lineItem => {
            h += '<tr class="upd-cell"><td colspan="4" class="small text-danger">'
               + '<code>' + escHtml(lineItem) + '</code></td></tr>';
        });
    });
    h += '</tbody></table></div>'
       + '<div class="small text-muted">' + t('up.holdNote.html') + '<br>'
       + '<i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(r.caveat) + '</div>';
    el.innerHTML = h;
}

// ---------- removing a package, from the panel ----------
async function rmRemove(entryName) {
    if (!await updConfirm(t('up.confirmRemovePkg', { pkg: entryName }), t('up.wRemove'))) return;
    const el = document.getElementById('rim-esec-' + entryName);
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removingChecking')) + '';
    const r = await updApi('pkg_remove', { confirm: 'REMOVE', name: entryName });
    let h = '<div class="alert alert-' + (!r.success ? 'danger' : (r.fault ? 'danger' : 'success'))
          + ' py-2 small mb-1">' + escHtml(r.error || r.note || t('shu.unknownResult')) + '</div>';
    if (r.before !== undefined) {
        h += '<div class="small text-muted">' + escHtml(t('up.pkgCount', { before: r.before, after: r.after })) + '</div>';
    }
    const sv = r.services || [];
    if (sv.length) {
        const down = sv.filter(x => !x.active && !x.off);
        h += '<div class="small ' + (down.length ? 'text-danger' : 'text-success') + '">'
           + (down.length
              ? escHtml(t('up.servicesDown', { list: down.map(x => x.name).join(', ') }))
              : escHtml(tn('up.servicesUp', sv.filter(x => x.active).length)))
           + '</div>';
    }
    if (r.log) h += '<pre class="upd-log mt-1">' + escHtml(r.log) + '</pre>';
    el.innerHTML = h;
}

// ---------- missing libraries ----------
async function libsCheck() {
    const el = document.getElementById('libs-body');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.checkingLibs')) + '';
    const r = await updApi('broken_libs');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    const pk = r.packages || [];
    if (!pk.length) {
        el.innerHTML = '<div class="alert alert-success py-2 mb-0"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                     + escHtml(t('up.libsOk')) + '</div>';
        return;
    }
    let h = '<div class="alert alert-danger py-2"><strong>' + escHtml(tn('up.libsMissing', pk.length)) + '</strong> '
          + escHtml(t('up.libsMissingNote')) + '</div>'
          + '<ul class="small">';
    pk.forEach(p => { h += '<li>' + t('up.requires.html', { pkg: escHtml(p.name), lib: escHtml(p.lib) }) + '</li>'; });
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
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    let h = '<h3 class="h6 small"><i class="fas fa-box me-1" aria-hidden="true"></i>' + escHtml(t('up.mysqlPkgs')) + '</h3><ul class="small">';
    (r.mysqlPackages || []).forEach(p => { h += '<li><code>' + escHtml(p.name) + '</code> ' + escHtml(p.version) + '</li>'; });
    h += '</ul>';
    h += '<h3 class="h6 small mt-2"><i class="fas fa-users me-1" aria-hidden="true"></i>' + escHtml(t('up.clientUsers')) + '</h3>';
    (r.dependents || []).forEach(d => {
        h += '<div class="small mb-2"><code>' + escHtml(d.name) + '</code> ' + escHtml(d.version) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.depsInstalled')) + '</span> ' + escHtml(d.installedDependencies) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.depsRepo')) + '</span> ' + escHtml(d.repositoryDependencies) + '<br>'
           + '<span class="text-muted">' + escHtml(t('up.libsRequired')) + '</span> ' + escHtml(d.requiredLibraries) + '</div>';
    });
    h += '<h3 class="h6 small mt-2"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('up.contestedLib')) + '</h3><div class="small">'
       + '<span class="text-muted">' + escHtml(t('up.belongsTo')) + '</span> ' + escHtml(r.provideLib || t('fw.none')) + '<br>'
       + '<span class="text-muted">' + escHtml(t('up.fileColon')) + '</span> <code>' + escHtml(r.fileLib || t('up.absent')) + '</code></div>';
    if (r.hasConflicts) {
        h += '<h3 class="h6 small mt-2"><i class="fas fa-file-shield me-1" aria-hidden="true"></i>' + escHtml(t('up.fileIntegrity')) + '</h3>'
           + '<pre class="upd-log mt-1">' + escHtml(r.hasConflicts) + '</pre>';
    }
    // If there are two clients and one is of no use to anyone, it can be cleaned up.
    const cl = (r.mysqlPackages || []).filter(p => /-client$/.test(p.name)).map(p => p.name);
    if (cl.length > 1) {
        const correct = cl.find(n => (r.dependents || []).some(d =>
            (d.repositoryDependencies || '').indexOf(n) >= 0));
        const foreign = cl.find(n => n !== correct);
        if (correct && foreign) {
            h += '<div class="alert alert-warning py-2 mt-2 small">'
               + t('up.twoClients.html', { good: escHtml(correct), bad: escHtml(foreign) }) + '</div>'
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
            + (document.getElementById('ucList') ? '<button type="button" class="btn btn-sm btn-outline-primary" data-on-click="ucLoad(true)"><i class="fas fa-rotate-right me-1" aria-hidden="true"></i>' + escHtml(t('uc.reread')) + '</button>' : '');
        return;
    }
    if (s.success && s.job) {
        pre.textContent = s.job.consoleLog || '';
        pre.scrollTop = pre.scrollHeight;
        if (s.job.status === 'completed') {
            el.innerHTML = '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                         + escHtml(t('up.stepDone', { s: s.job.elapsedSeconds })) + '</span>';
            // Whoever waits receives the job: the outcome (job.result) is theirs, to show (finding 197).
            panelLater(() => (after || (() => ucLoad(true)))(s.job), 1500);
            return;
        }
        if (s.job.status === 'error') {
            // It went wrong: the message stays in view (re-reading the card would cover it).
            el.innerHTML = '<div class="alert alert-danger py-2"><strong>' + escHtml(t('up.stepFailed')) + '</strong> '
                         + escHtml(s.job.errorMessage) + '<br>' + escHtml(t('up.readLogFirst')) + '</div>'
                         + (document.getElementById('ucList') ? '<button type="button" class="btn btn-sm btn-outline-primary" data-on-click="ucLoad(true)"><i class="fas fa-rotate-right me-1" aria-hidden="true"></i>' + escHtml(t('uc.reread')) + '</button>' : '');
            return;
        }
    }
    panelLater(() => planPoll(id, el, pre, after), 3000);
}

// ---------- Python migration ----------
// ---------- leftovers of the old Python family ----------
async function pyLeftovers() {
    const el = document.getElementById('py-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.lookingLeftovers')) + '';
    const r = await updApi('python_leftovers');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    if (r.nothing) { el.innerHTML = '<div class="alert alert-success py-2 mb-0">' + escHtml(r.note) + '</div>'; return; }
    let h = '<p class="small text-muted mb-2">' + t('up.pyLeftIntro.html') + '</p>'
          + '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><caption class="visually-hidden">' + escHtml(t('up.tablePythonLeft')) + '</caption><thead class="table-light"><tr>'
          + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col" class="text-end">KB</th><th scope="col">' + escHtml(t('set.colState')) + '</th></tr></thead><tbody>';
    let free = 0;
    (r.detail || []).forEach(d => {
        if (d.free) free++;
        h += '<tr class="upd-cell"><td><code>' + escHtml(d.name) + '</code></td><td>' + escHtml(d.version) + '</td>'
           + '<td class="text-end">' + escHtml(d.kb) + '</td><td>'
           + (d.free ? '<span class="badge upd-badge-ok">' + escHtml(t('up.canRemove')) + '</span>'
                       : '<span class="badge upd-badge-warn">' + escHtml(t('up.requiredBy', { list: (d.heldBackBy || []).join(', ') })) + '</span>')
           + '</td></tr>';
    });
    h += '</tbody></table></div>';
    // Who names the old interpreter among what REMAINS: it is what pkg does not know.
    const refEl = r.references || {};
    const prob = refEl.issues || [];
    h += '<h3 class="h6 mt-3 mb-1"><i class="fas fa-link me-1" aria-hidden="true"></i>' + escHtml(t('up.whoRefsOld')) + '</h3>'
       + '<p class="small text-muted mb-2">' + t('up.refsExamined.html', { n: escHtml(refEl.reviewed || 0), gone: escHtml((refEl.harmless || []).length) }) + '</p>';
    const quoteList = refEl.quotes || [];
    if (quoteList.length) {
        h += '<div class="alert alert-secondary py-2 small mb-2">' + t('up.citations.html', { n: quoteList.length }) + ' '
           + quoteList.map(x => '<code>' + escHtml(x.file) + '</code>').join(' ') + '</div>';
    }
    if (prob.length === 0) {
        h += '<div class="alert alert-success py-2">' + t('up.noOldRefs.html') + '</div>';
    } else {
        h += '<div class="alert alert-danger py-2"><strong>' + escHtml(tn('up.oldRefs', prob.length)) + '</strong> '
           + escHtml(t('up.oldRefsBlock')) + '</div>'
           + '<div class="table-responsive"><table class="table table-sm mb-2"><caption class="visually-hidden">' + escHtml(t('up.tableOldRefs')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col">' + escHtml(t('up.colFileLine')) + '</th><th scope="col">' + escHtml(t('up.colBelongs')) + '</th></tr></thead><tbody>';
        prob.forEach(x => { h += '<tr class="upd-cell"><td><code>' + escHtml(x.file) + '</code>'
           + (x.line ? '<br><span class="small text-muted">' + escHtml(x.line) + '</span>' : '')
           + '</td><td>' + escHtml(x.owner) + '</td></tr>'; });
        h += '</tbody></table></div>';
    }
    h += (free > 0 && prob.length === 0)
       ? '<button class="btn btn-warning" data-on-click="pyLeftoversGo()"><i class="fas fa-broom me-1" aria-hidden="true"></i>' + escHtml(tn('up.removeFree', free)) + '</button>'
       : (free === 0
          ? '<div class="alert alert-info py-2 mb-0">' + escHtml(t('up.noneFree')) + '</div>'
          : '');
    el.innerHTML = h;
}

async function pyLeftoversGo() {
    if (!await panelAsk({ title: t('gd.pyCleanTitle'), text: t('gd.pyCleanText'), confirm: t('gd.pyCleanGo') })) return;
    const el = document.getElementById('py-pre'), pre = document.getElementById('py-log');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removing')) + '';
    const r = await updApi('python_leftovers_clean', { confirm: 'CLEAN PYTHON' });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    pre.style.display = 'block';
    pre.textContent = t('up.removedList', { list: (r.removed || []).join(', ') || t('fw.none') })
        + '\n' + t('up.failedList', { list: (r.failed || []).join(', ') || t('fw.none') })
        + '\n' + t('up.stillPresent', { n: r.stillPresent });
    el.innerHTML = '<div class="alert alert-' + ((r.failed || []).length ? 'warning' : 'success')
        + ' py-2 mb-0">' + escHtml(tn('up.removedN', (r.removed || []).length)) + ' ' + escHtml(t('up.pressLeftoversAgain')) + '</div>';
}

// The fingerprint of the plan read in the card: the job starts only if the recomputed plan is the same.
let pySignature = '';

async function pyPre() {
    const el = document.getElementById('py-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.pyChecks')) + '';
    const r = await updApi('python_preflight');
    pySignature = '';
    pyPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    pySignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.nothingToMove'),
        go: { label: t('up.moveTo', { to: 'py' + r.newVersion }), action: 'pyRun()' } });
}

let pyPlan = null;

async function pyRun() {
    const to = 'py' + ((pyPlan && pyPlan.newVersion) || '');
    if (!await panelAsk({ title: t('gd.pyAskTitle', { to: to }), text: t('gd.pyAskText') + '\n' + gdPlanLines(pyPlan),
        confirm: t('up.moveTo', { to: to }) })) return;
    const el = document.getElementById('py-pre');
    const r = await updApi('python_move', { confirm: 'MOVE PYTHON', signature: pySignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('python', 'py-pre', 'py-log-box', 'py-log', r.jobId, t('up.runningKeepOpen'));
}

// ---------- JVM update ----------
// The fingerprint of the plan read in the card: the update starts only if the recomputed plan is the same
// (finding 195: before, pkg also updated libraries that the page did not show).
let jvSignature = '';

async function jvPre() {
    const el = document.getElementById('jv-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.jvmChecks')) + '';
    const r = await updApi('java_preflight');
    jvSignature = '';
    jvPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    jvSignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.latestAlready'),
        note: t('up.pageWillStopShort') + ' ' + t('up.jvmStopNote'), go: { label: t('up.jvmRun'), action: 'jvRun()' } });
}

let jvPlan = null;

async function jvRun() {
    if (!await panelAsk({ title: t('gd.jvAskTitle'), text: t('up.javaStops') + ' ' + t('up.jvmStopNote') + '\n' + gdPlanLines(jvPlan),
        confirm: t('up.jvmRun') })) return;
    const el = document.getElementById('jv-pre');
    const r = await updApi('java_update', { confirm: 'UPGRADE JAVA', signature: jvSignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.failed')) + '</div>'; return; }
    el.innerHTML = '<div class="alert alert-warning mb-0"><strong>' + escHtml(t('up.started')) + '</strong> ' + escHtml(t('up.panelStopping')) + ' '
        + escHtml(r.note || '') + '<br>' + t('up.reportWrittenIn.html', { path: escHtml(r.log || '') }) + '</div>';
}

async function jvState() {
    const pre = document.getElementById('jv-log');
    pre.style.display = 'block';
    pre.textContent = t('up.reading');
    const r = await updApi('java_status');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    if (!r.present) { pre.textContent = t('up.noJvmRun'); return; }
    pre.textContent = r.text + (r.finished ? '' : '\n\n' + t('up.stillRunning'));
}

// ---------- Roundcube update ----------
// ---------- nginx: the 1.7 assets go through static.php ----------
async function rcNginx() {
    const pre = document.getElementById('rc-log');
    const el = document.getElementById('rc-pre');
    pre.style.display = 'block';
    pre.textContent = t('up.readingNginx');
    const r = await updApi('roundcube_nginx_preview');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    if (r.alreadyOk) { pre.textContent = r.note; return; }
    pre.textContent =
        t('up.fileLines', { file: r.file, from: r.from, to: r.to }) + '\n'
      + 'use_secure_urls in Roundcube: ' + (r.safeUrls ? t('up.running') : t('adm.notActive')) + '\n\n'
      + '=== ' + t('up.nowIs') + ' ===\n' + r.current + '\n\n'
      + '=== ' + t('up.wouldBe') + ' ===\n' + r.proposed;
    el.innerHTML = '<div class="alert alert-info py-2">' + t('up.nginxChange.html') + '</div>'
      + '<button class="btn btn-warning" data-on-click="rcNginxGo()"><i class="fas fa-wrench me-1" aria-hidden="true"></i>' + escHtml(t('up.apply')) + '</button>';
}

async function rcNginxGo() {
    if (!await updConfirm(t('up.confirmFixNginx'), t('up.wFixNginx'))) return;
    const pre = document.getElementById('rc-log');
    const el = document.getElementById('rc-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('sj.inProgress')) + '';
    const r = await updApi('roundcube_nginx_fix', { confirm: 'FIX NGINX' });
    if (!r.success) {
        el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>';
        return;
    }
    const css = r.css || {};
    el.innerHTML = css.ok
      ? '<div class="alert alert-success py-2 mb-0"><strong>' + escHtml(t('up.doneShort')) + '</strong> ' + escHtml(t('up.cssOk')) + ' '
        + escHtml(css.answer) + '<br>' + escHtml(t('up.prevConfigCopy')) + ' <code>' + escHtml(r.backup) + '</code>'
        + '<br>' + escHtml(t('up.reloadWebmail')) + '</div>'
      : '<div class="alert alert-warning py-2 mb-0">' + escHtml(r.caution || t('up.cssNotOk'))
        + '</div>';
}

async function rcDiag() {
    const pre = document.getElementById('rc-log');
    pre.style.display = 'block';
    pre.textContent = t('up.rcDiagRunning');
    const r = await updApi('roundcube_diag');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    pre.textContent = (r.entries || []).map(v => '=== ' + v.title + ' ===\n' + v.text).join('\n\n');
}

let rcSignature = '';

async function rcPre() {
    const el = document.getElementById('rc-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.rcChecks')) + '';
    const r = await updApi('roundcube_preflight');
    rcSignature = '';
    rcPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    rcSignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.nothingToDoTitle') + ' ' + t('up.rcLatest'),
        unknownText: r.unknown ? t('up.repoUnknown') : '', note: t('up.rcDowntime'), go: { label: t('up.rcRun'), action: 'rcRun()' } });
}

let rcPlan = null;

async function rcRun() {
    if (!await panelAsk({ title: t('gd.rcAskTitle'), text: t('up.rcDowntime') + '\n' + gdPlanLines(rcPlan), confirm: t('up.rcRun') })) return;
    const el = document.getElementById('rc-pre');
    const r = await updApi('roundcube_update', { confirm: 'UPGRADE ROUNDCUBE', signature: rcSignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('roundcube', 'rc-pre', 'rc-log-box', 'rc-log', r.jobId, t('up.upgradingKeepOpen'));
}

// ---------- MySQL 8.4 migration: check only ----------
let my84Signature = '';

async function my84Pre() {
    const el = document.getElementById('my84-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.my84Checks')) + '';
    const r = await updApi('mysql84_preflight');
    my84Signature = '';
    my84Plan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    my84Signature = r.signature || '';
    let extra = '';
    if ((r.dependents || []).length) {
        extra = '<div class="small mb-2"><strong>' + escHtml(t('up.linkedPkgs')) + '</strong><ul class="mb-0">';
        r.dependents.forEach(d => {
            extra += '<li>' + t('up.requires.html', { pkg: escHtml(d.name), lib: escHtml(d.requires) }) + ' '
               + (d.compatible ? '<span class="text-success">' + escHtml(t('up.compatible')) + '</span>'
                                : '<span class="text-danger">' + escHtml(t('up.notCompatible84')) + '</span>') + '</li>';
        });
        extra += '</ul></div>';
    }
    el.innerHTML = gdReady(r, { already: r.alreadyDone, alreadyText: t('up.already84'), extra: extra,
        note: t('up.migrationNote'), go: { label: t('up.migrate84'), action: 'my84Run()' } });
}

let my84Plan = null;

async function my84Run() {
    if (!await panelAsk({ title: t('gd.myAskTitle'), text: t('up.migrationNote') + '\n' + gdPlanLines(my84Plan), confirm: t('up.migrate84') })) return;
    const el = document.getElementById('my84-pre');
    // The log in the box OF THIS card, collapsed below: before it ended up in the plan's one, in another
    // part of the page. A log that exists but is not where you look for it is a lost log.
    const r = await updApi('mysql84_migrate', { confirm: 'MIGRATE TO 8.4', signature: my84Signature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('mysql', 'my84-pre', 'my84-log-box', 'my84-log', r.jobId, t('up.migrating'));
}

// ---------- switch to Dovecot 2.4 (finding 213) ----------
let dc24Signature = '', dc24Plan = null;

async function dc24Pre() {
    const el = document.getElementById('dc24-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.dc24Checks'));
    const r = await updApi('dovecot24_preflight');
    dc24Signature = '';
    dc24Plan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error) + '</div>'; return; }
    dc24Signature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.alreadyDone, alreadyText: t('up.dc24Already'),
        note: t('up.dc24Note'), go: { label: t('up.dc24Run'), action: 'dc24Run()' } });
}

async function dc24Run() {
    if (!await panelAsk({ title: t('gd.dcAskTitle'), text: t('up.dc24Note') + '\n' + gdPlanLines(dc24Plan), confirm: t('up.dc24Run') })) return;
    const el = document.getElementById('dc24-pre');
    const r = await updApi('dovecot24_move', { confirm: 'MOVE TO DOVECOT 2.4', signature: dc24Signature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('dovecot', 'dc24-pre', 'dc24-log-box', 'dc24-log', r.jobId, t('up.dc24Running'));
}

// ---------- guided update ----------

/*
 * The checks on every package the plan removes: a harmless replacement, or a removal
 * that the panel does not carry out (there is no way to confirm it).
 */
function updReplacementsHtml(pn) {
    const rs = (pn && pn.replacements) || [];
    if (!rs.length) return '';
    let h = '<div class="small fw-bold mt-2 mb-1">' + escHtml(t('up.replTitle')) + '</div>';
    rs.forEach(v => {
        const key = v.name + ' ' + v.version;
        h += '<div class="small border rounded p-2 mb-2"><code>' + escHtml(key) + '</code> '
           + (v.safe ? '<span class="badge bg-success">' + escHtml(t('up.replSafe')) + '</span>'
                     : '<span class="badge bg-danger">' + escHtml(t('up.replRefused')) + '</span>')
           + '<ul class="mb-1 mt-1">'
           + (v.evidence || []).map(e => '<li><i class="fas fa-check text-success me-1" aria-hidden="true"></i>' + escHtml(e) + '</li>').join('')
           + (v.problems || []).map(e => '<li><i class="fas fa-triangle-exclamation text-danger me-1" aria-hidden="true"></i>' + escHtml(e) + '</li>').join('')
           + '</ul>'
           + (!v.safe
                ? '<div class="text-danger fw-bold"><i class="fas fa-ban me-1" aria-hidden="true"></i>' + escHtml(t('up.replNever')) + '</div>'
                : '')
           + '</div>';
    });
    return h;
}

/* The exact pkg plan: every package that changes, from which version to which. */
function updPlanHtml(pn, signature) {
    if (!pn) return '';
    if (!pn.measured) {
        return '<div class="alert alert-danger py-2 small mb-2">' + escHtml(t('up.planUnavailable')) + ' '
             + escHtml(pn.error || pn.error || '?') + '</div>';
    }
    const kindName = { upgrade: t('up.tUpgrade'), install: t('up.tInstall'), reinstall: t('up.tReinstall'),
                       remove: t('up.tRemove'), downgrade: t('up.tDowngrade') };
    const kindCls = { upgrade: 'bg-primary', install: 'bg-info text-dark', reinstall: 'bg-secondary',
                      remove: 'bg-danger', downgrade: 'bg-danger' };
    let h = '';
    if ((pn.changes || []).length) {
        h += '<div class="small fw-bold mb-1">' + escHtml(tn('up.exactPlanN', pn.changes.length)) + '</div>'
           + '<div class="table-responsive" data-style="max-height:24rem;overflow:auto"><table class="table table-sm align-middle mb-1"><caption class="visually-hidden">' + escHtml(t('up.tablePlan')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col" data-style="width:8rem"><span class="visually-hidden">' + escHtml(t('up.colAction')) + '</span></th><th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colFrom')) + '</th><th scope="col">' + escHtml(t('up.colTo')) + '</th><th scope="col">' + escHtml(t('up.colNote')) + '</th></tr></thead><tbody>';
        pn.changes.forEach(c => {
            h += '<tr class="upd-cell"><td><span class="badge ' + (kindCls[c.type] || 'bg-secondary') + '">'
               + escHtml(kindName[c.type] || c.type) + '</span></td>'
               + '<td><code>' + escHtml(c.name) + '</code></td>'
               + '<td class="small">' + escHtml(c.from || '-') + '</td>'
               + '<td class="small">' + escHtml(c.to || '-') + '</td>'
               + '<td class="small">' + escHtml(c.reason || '')
               + (c.stillVulnerable ? ' <span class="badge bg-danger">' + escHtml(t('up.stillVulnerable')) + '</span>' : '')
               + (c.repo ? ' <span class="text-muted">[' + escHtml(c.repo) + ']</span>' : '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
    } else {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.planNoChange')) + '</div>';
    }
    h += updReplacementsHtml(pn);
    (pn.blockers || []).forEach(x => {
        h += '<div class="small text-warning-emphasis"><i class="fas fa-lock me-1" aria-hidden="true"></i><code>' + escHtml(x.name)
           + '</code>: ' + escHtml(x.reason) + '</div>';
    });
    h += '<div class="small text-muted mb-2">' + t('up.computedWith.html', { cmd: escHtml(pn.command || '') })
       + (pn.onBackup ? ' ' + escHtml(t('up.onCopy', { list: (pn.unlockedPackages || []).join(', ') })) : '.')
       + (signature ? ' ' + t('up.fingerprint.html', { sig: escHtml(signature) }) : '') + '</div>';
    return h;
}

// ---------- package protection ----------
// There is a single packages table, in the list under the "Packages" row of "Update the server"
// (finding 202): whoever asked to re-read the protections re-reads that one.
function updPackages() { pkOverview(); }

async function updLockOne(entryName, doLock) {
    const r = await updApi('packages_lock', { lock: doLock, package: entryName });
    if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
    updPackages();
}

async function updLockAll(doLock) {
    if (!doLock && !await panelConfirm(t('up.confirmUnlockAll'))) return;
    // In the outcome box of the packages card: 'upd-packages' no longer existed, and the button
    // stopped at the first line without saying anything (found with the id check, finding 193).
    const el = document.getElementById('pk-result');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(doLock ? t('up.locking') : t('up.unlocking'));
    const r = await updApi('packages_lock', { lock: doLock, package: '' });
    // The button is also in the "Packages" row, with the list collapsed (finding 202): the error is also
    // reported outside the list, where it can be seen.
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; panelSay('danger', r.error || t('common.failed')); return; }
    el.textContent = '';
    updPackages();
}

// ---------- updates and vulnerabilities ----------
/*
 * The signature of the plan read in the card: it is sent at the start, and the server runs that
 * or nothing. Without it, the update of the unprotected ones was the only one that started
 * blindly. Empty until the card has been read: the button says so.
 */
let updUnprotectedSignature = '';
async function updStatus() {
    const el = document.getElementById('upd-status');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.simulating')) + '';
    const r = await updApi('updates_status');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    updUnprotectedSignature = r.signature || '';
    let h = '';
    if (r.blockedReason) {
        h += '<div class="alert alert-danger py-2 small"><strong>'
           + escHtml(t('up.notRunnableUpdate')) + '</strong> ' + escHtml(r.blockedReason) + '</div>';
    }

    if (r.rebootPending) {
        h += '<div class="alert alert-warning py-2 small"><strong>' + escHtml(t('up.rebootMissing')) + '</strong> '
           + escHtml(t('up.kernelDiffers', { kernel: r.kernel, running: r.running })) + '</div>';
    }

    const vuln = r.vulnerable || [];
    if (vuln.length) {
        h += '<div class="alert alert-danger py-2 small"><strong>' + escHtml(tn('up.vulnPkgs', vuln.length)) + '</strong><ul class="mb-0 mt-1">';
        vuln.forEach(v => {
            // The header states the same verdict as the details: when there is the comparison
            // with VuXML, it knows whether the update is enough or not. The lock is a separate
            // piece of information, not a verdict: the button also updates a locked package.
            const vc0 = v.fix;
            const updatable = vc0 && (vc0.verdict === 'fixed-by-upgrade' || vc0.verdict === 'upgrade-not-enough');
            h += '<li class="mb-2"><div class="d-flex flex-wrap align-items-center gap-1"><code>' + escHtml(v.name) + '</code>'
               + (v.role ? ' <span class="text-muted">(' + escHtml(v.role) + ')</span>' : '')
               + (vc0 && vc0.verdict
                    ? ' ' + pkVulnBadge(vc0)
                    : (v.locked
                        ? (v.updateAvailable
                            ? ' &mdash; ' + t('up.lockedHasUpdate.html')
                            : ' &mdash; ' + t('up.lockedNoUpdate.html'))
                        : ' &mdash; ' + escHtml(v.fixedByUpgrade ? t('up.fixedByUpgrade') : t('up.noUpdateInCatalog'))))
               + (v.locked && vc0 && vc0.verdict ? ' <span class="badge bg-secondary"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.locked')) + '</span>' : '')
               + (updatable ? '<button type="button" class="btn btn-sm btn-warning ms-auto" data-pkg="' + escHtml(v.name) + '" data-on-click="pkUpdOpen(this.dataset.pkg)">'
                    + '<i class="fas fa-arrow-up me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.update', { v: vc0.catalog || '' })) + '</button>' : '')
               + '</div>';
            if ((v.cve || []).length) {
                h += '<br><span class="badge bg-dark me-1">'
                   + v.cve.map(c => escHtml(c)).join('</span><span class="badge bg-dark me-1">')
                   + '</span>';
            }
            if (v.description) {
                h += '<br><span class="text-muted">' + escHtml(v.description) + '</span>';
            }
            // The real question: is the fix there? The VuXML ranges say it,
            // placed next to the version the catalogue offers.
            if (v.fix) h += '<br><span>' + escHtml(v.fix.explanation || '') + '</span>';
            (v.references || []).forEach(u => {
                h += '<br><a href="' + escHtml(u) + '" target="_blank" rel="noopener noreferrer" class="small">'
                   + escHtml(u) + '</a>';
            });
            h += '</li>';
        });
        h += '</ul>';
        if (r.fixesError) {
            h += '<div class="small text-muted">' + escHtml(t('up.fixUnknown')) + ' '
               + escHtml(r.fixesError) + '</div>';
        }
        if (r.restartNote) {
            h += '<div class="mt-2 pt-2 border-top small"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>'
               + '<strong>' + escHtml(r.restartNote) + '</strong></div>';
        }
        h += '</div>';
    } else if (r.vulnRead === false) {
        h += '<div class="alert alert-warning py-2 small"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('up.vulnNotRead')) + '</div>';
    } else {
        h += '<div class="alert alert-success py-2 small"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.noVulns')) + '</div>';
    }
    if (r.vulnListWhy && r.vulnRead !== false)
        h += '<div class="alert alert-secondary py-2 small">' + escHtml(t('up.vulnOldList', { why: r.vulnListWhy })) + '</div>';

    const locked = r.lockedUpdates || [];
    if (locked.length) {
        h += '<h3 class="h6 mt-3"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(t('up.lockedUpdates')) + '</h3>'
           + '<div class="small text-muted mb-2">' + escHtml(t('up.lockedUpdatesNote')) + '</div>'
           + '<div class="table-responsive"><table class="table table-sm"><caption class="visually-hidden">' + escHtml(t('up.tableLocked')) + '</caption><thead class="table-light"><tr>'
           + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colFrom')) + '</th><th scope="col">' + escHtml(t('up.colTo')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th><th scope="col">' + escHtml(t('up.colWhy')) + '</th></tr></thead><tbody>';
        locked.forEach(p => {
            const a = p.advisory;
            h += '<tr class="upd-cell"><td><code>' + escHtml(p.name) + '</code><br><span class="small text-muted">'
               + escHtml(p.role) + '</span></td>'
               + '<td class="small">' + escHtml(p.current) + '</td>'
               + '<td class="small">' + escHtml(p.available)
               + (p.majorJump ? ' <span class="badge bg-secondary">' + escHtml(t('up.major')) + '</span>' : '') + '</td>'
               + '<td>' + (a ? updBadge(a.level) : '<span class="badge bg-secondary">-</span>') + '</td>'
               + '<td class="small">' + (a ? escHtml(a.text) : '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
    }

    const aff = r.affectedMailPackages || [];
    if (aff.length) {
        h += '<div class="small mb-2"><strong>' + escHtml(t('up.affected')) + '</strong> '
           + aff.map(p => escHtml(p.name) + (p.locked ? ' (' + escHtml(t('up.locked')) + ')' : '')).join(', ') + '</div>';
    }

    /*
     * The exact plan with its signature, as in the other two cards. The raw output
     * of pkg stays below, folded: it is the detail, not the decision.
     */
    if (r.plan) h += updPlanHtml(r.plan, r.signature);
    h += '<details class="mt-2"><summary class="small text-muted">' + escHtml(t('up.fullSim')) + '</summary>'
       + '<pre class="upd-log mt-2">' + escHtml(r.dryRun) + '</pre></details>';
    if (r.audit) {
        h += '<details class="mt-1"><summary class="small text-muted">' + escHtml(t('up.fullAudit')) + '</summary>'
           + '<pre class="upd-log mt-2">' + escHtml(r.audit) + '</pre></details>';
    }
    el.innerHTML = h;
}

async function updApply() {
    /*
     * Without the signature nothing starts: it means the card has not been read, that is
     * that nobody has seen the plan about to be executed.
     */
    if (!updUnprotectedSignature) { panelSay('warning', t('up.readFirst')); return; }
    if (!await panelConfirm(t('up.confirmApply'))) return;
    const el = document.getElementById('upd-status');
    const pre = document.getElementById('upd-log');
    const r = await updApi('updates_apply', { confirm: 'UPDATE', signature: updUnprotectedSignature });
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + escHtml(r.error) + '</span>'; return; }
    el.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.upgradingKeepOpen')) + '</span>';
    pre.style.display = 'block';
    updPoll(r.jobId, el, pre);
}

async function updPoll(id, el, pre) {
    const s = await updApi('job_status', { jobId: id });
    if (s.success && s.job) {
        pre.textContent = s.job.consoleLog || '';
        pre.scrollTop = pre.scrollHeight;
        if (s.job.status === 'completed') {
            el.innerHTML = '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                         + escHtml(t('up.opDone', { s: s.job.elapsedSeconds })) + '</span>';
            updPackages();
            return;
        }
        if (s.job.status === 'error') {
            el.innerHTML = '<div class="alert alert-danger py-2 mb-0"><strong>' + escHtml(t('up.opFailed')) + '</strong> '
                         + escHtml(s.job.errorMessage) + '<br>' + escHtml(t('up.readLogWhere')) + '</div>';
            updPackages();
            return;
        }
    }
    panelLater(() => updPoll(id, el, pre), 3000);
}
