        // ===== Check the active key in DNS =====
        function verifyActiveDkim() {
            if (!currentDomainId) return;
            const out = document.getElementById('dkimVerifyResult');
            out.innerHTML = '<div class="alert alert-info py-2 mb-0"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('dns.askingPublic')) + '</div>';
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'verify_active_dns', domain_id: parseInt(currentDomainId) })
            }).then(r => r.json()).then(data => {
                if (!data.success) {
                    out.innerHTML = '<div class="alert alert-danger py-2 mb-0"><i class="fas fa-times-circle me-1" aria-hidden="true"></i>' + escHtml(data.message || data.error || t('common.errorShort')) + '</div>';
                    return;
                }
                let html = '';
                if (data.match) {
                        html += '<div class="alert alert-success py-2 mb-2">'
                             + '<i class="fas fa-check-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.verifiable')) + '</strong> '
                             + escHtml(t('dns.verifiableHint'))
                             + '<div class="small mt-1">' + escHtml(data.message || '') + '</div></div>';
                } else {
                        html += '<div class="alert alert-danger py-2 mb-2">'
                             + '<i class="fas fa-exclamation-triangle me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.notVerifiable')) + '</strong> '
                             + escHtml(t('dns.notVerifiableHint'))
                             + '<div class="small mt-1">' + escHtml(data.message || '') + '</div>'
                             + '<div class="small mt-1">' + escHtml(t('dns.notVerifiableFix')) + '</div></div>';
                }
                html += '<table class="table table-sm mb-0 small"><caption class="visually-hidden">' + escHtml(t('dns.tableDkimCheck')) + '</caption><tbody>';
                html += '<tr><th scope="row" data-style="width:180px">' + escHtml(t('dns.queriedRecord')) + '</th><td><code>' + escHtml(data.dns_record_name || '') + '</code></td></tr>';
                html += '<tr><th scope="row">' + escHtml(t('dns.activeSelector')) + '</th><td><code>' + escHtml(data.selector || '') + '</code></td></tr>';
                if (data.expected_public_key) {
                    const exp = data.expected_public_key;
                    const trunc = exp.length > 60 ? exp.substring(0, 60) + '…' : exp;
                    html += '<tr><th scope="row">' + escHtml(t('dns.expectedKey')) + '</th><td><code data-style="word-break:break-all">' + escHtml(trunc) + '</code> <small class="text-muted">' + escHtml(t('dns.chars', { n: exp.length })) + '</small></td></tr>';
                }
                if (data.actual_public_key) {
                    const act = data.actual_public_key;
                    const trunc = act.length > 60 ? act.substring(0, 60) + '…' : act;
                    html += '<tr><th scope="row">' + escHtml(t('dns.foundKey')) + '</th><td><code data-style="word-break:break-all">' + escHtml(trunc) + '</code> <small class="text-muted">' + escHtml(t('dns.chars', { n: act.length })) + '</small></td></tr>';
                }
                html += '</tbody></table>';
                if (data.raw_output) {
                    html += '<details class="mt-2"><summary class="small text-muted">' + escHtml(t('dns.digOutput')) + '</summary><pre class="small mt-2" data-style="white-space:pre-wrap;word-break:break-all">' + escHtml(data.raw_output) + '</pre></details>';
                }
                out.innerHTML = html;
                // The history now includes a "key_verified" event: reload it
                loadDkimHistory(currentDomainId);
            }).catch(e => {
                out.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(t('common.networkError', { message: e.message })) + '</div>';
            });
        }

        // ===== Cleanup of orphan DKIM records =====
        // The two collapsible sections load when they open, if a domain is chosen. It was an if
        // in the inline handler; the handlers now only call functions (panel-actions.js, finding 178).
        function dkimOrphansToggled(details) {
            if (details.open && currentDomainId) scanDkimOrphans();
        }
        function dkimHistoryToggled(details) {
            if (details.open && currentDomainId) loadDkimHistory(currentDomainId);
        }

        function scanDkimOrphans() {
            if (!currentDomainId) { panelSay('warning', t('dns.chooseDomainFirst')); return; }
            const btn = document.getElementById('scanDkimOrphansBtn');
            const out = document.getElementById('dkimOrphansResult');
            const originalBtn = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>' + escHtml(t('dns.scanning'));
            out.innerHTML = '';
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'orphans_scan', domain_id: parseInt(currentDomainId) })
            }).then(r => r.json()).then(data => {
                btn.disabled = false;
                btn.innerHTML = originalBtn;
                if (!data.success) {
                    out.innerHTML = '<div class="alert alert-danger py-2 mb-0"><i class="fas fa-times-circle me-1" aria-hidden="true"></i>' + escHtml(data.error || t('common.unknownError')) + '</div>';
                    return;
                }
                const records = data.records || [];
                if (records.length === 0) {
                    out.innerHTML = '<div class="alert alert-info py-2 mb-0"><i class="fas fa-info-circle me-1" aria-hidden="true"></i>' + escHtml(t('dns.orphNone', { name: '*._domainkey.' + data.domain, account: data.cloudflare_account_label || '?' })) + '</div>';
                    return;
                }
                const orphanCount      = records.filter(r => r.is_orphan).length;
                const removableCount   = records.filter(r => r.is_orphan && !r.in_grace_period).length;
                const graceProtCount   = records.filter(r => r.is_orphan && r.in_grace_period).length;
                const activeCount = records.length - orphanCount;
                const graceDays = data.grace_period_days || 7;
                // The scan looks at ONE zone, the one of the selected domain: scanDkimRecords
                // receives a domainId, finds its zone and keeps only the records that end with
                // that exact domain. It never opens the other zones of the same account.
                //
                // But it said "total DKIM records in the account". With five domains on the same
                // account, reading "found 1 total DKIM records in the account `<name>`" leads to
                // concluding that the other four have no DKIM -- while they do. A
                // correct count under a label that promises a wider scope than
                // the one measured is a false number.
                let html = '<div class="alert ' + (removableCount > 0 ? 'alert-warning' : 'alert-success') + ' py-2 mb-2"><i class="fas fa-info-circle me-1" aria-hidden="true"></i>'
                    + escHtml(t('dns.orphSummary', { zone: data.domain || '?', total: records.length, active: activeCount, grace: graceProtCount, removable: removableCount, account: data.cloudflare_account_label || '?' }))
                    + ' <span class="text-muted">' + escHtml(t('dns.orphOneZone')) + '</span></div>';
                html += '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><caption class="visually-hidden">' + escHtml(t('dns.tableOrphans')) + '</caption>';
                html += '<thead class="table-light"><tr><th scope="col">' + escHtml(t('dns.colSelector')) + '</th><th scope="col">' + escHtml(t('que.colState')) + '</th><th scope="col">' + escHtml(t('dns.colPreview')) + '</th><th scope="col" class="text-end">' + escHtml(t('home.colActions')) + '</th></tr></thead><tbody>';
                records.forEach(r => {
                    html += '<tr>';
                    html += '<td><code>' + escHtml(r.selector || '') + '</code><br><small class="text-muted">' + escHtml(r.name || '') + '</small></td>';
                    let badge;
                    let stateExtra = '';
                    if (r.is_current)       badge = '<span class="badge bg-success">' + escHtml(t('rl.active')) + '</span>';
                    else if (r.is_pending)  badge = '<span class="badge bg-warning text-dark">' + escHtml(t('dns.pending')) + '</span>';
                    else if (r.is_previous) badge = '<span class="badge bg-info text-dark">' + escHtml(t('dns.grace')) + '</span>';
                    else if (r.in_grace_period) {
                        badge = '<span class="badge bg-info text-dark">' + escHtml(tn('dns.graceDays', graceDays)) + '</span>';
                        // Show the end date of the grace period
                        const endsTs = (typeof pickTs === 'function') ? pickTs(r, 'grace_period_ends_at') : null;
                        if (endsTs) {
                            const endsStr = (typeof formatPanelDate === 'function') ? formatPanelDate(endsTs) : endsTs.toLocaleString(window.I18N_LANG);
                            stateExtra = '<br><small class="text-muted">' + escHtml(t('dns.removableFrom', { date: endsStr })) + '</small>';
                        }
                    } else {
                        badge = '<span class="badge bg-danger">' + escHtml(t('dns.orphan')) + '</span>';
                    }
                    html += '<td>' + badge + stateExtra + '</td>';
                    html += '<td><code class="small" data-style="word-break:break-all">' + escHtml(r.content_preview || '') + '</code></td>';
                    if (r.is_orphan && !r.in_grace_period) {
                        // Removable ORPHAN (grace period expired or never active)
                        html += '<td class="text-end"><button class="btn btn-sm btn-outline-danger" data-record-id="' + escHtml(r.record_id) + '" data-selector="' + escHtml(r.selector) + '" data-on-click="deleteDkimOrphan(this.dataset.recordId, this.dataset.selector)"><i class="fas fa-trash me-1" aria-hidden="true"></i>' + escHtml(t('common.delete')) + '</button></td>';
                    } else if (r.is_orphan && r.in_grace_period) {
                        // ORPHAN but in an extended grace period: NOT removable
                        html += '<td class="text-end"><span class="text-muted small" title="' + escHtml(t('dns.graceProtectedHint')) + '"><i class="fas fa-shield-alt me-1" aria-hidden="true"></i>' + escHtml(t('dns.graceProtected')) + '</span></td>';
                    } else {
                        // Active / Pending / Previous: protected
                        html += '<td class="text-end"><span class="text-muted small"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(t('dns.protected')) + '</span></td>';
                    }
                    html += '</tr>';
                });
                html += '</tbody></table></div>';
                out.innerHTML = html;
            }).catch(e => {
                btn.disabled = false;
                btn.innerHTML = originalBtn;
                out.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + escHtml(t('common.networkError', { message: e.message })) + '</div>';
            });
        }

        async function deleteDkimOrphan(recordId, selector) {
            if (!currentDomainId) return;
            if (!await panelConfirmDanger(t('dns.confirmOrphanDelete', { selector: selector }))) return;
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'orphans_delete', domain_id: parseInt(currentDomainId), record_id: recordId })
            }).then(r => r.json()).then(data => {
                panelSay('danger', (data.success ? '✓ ' : '✗ ') + (data.message || data.error || ''));
                if (data.success) {
                    // Re-scan to update the list
                    scanDkimOrphans();
                    // Also update the history (an orphan_record_deleted event was logged)
                    if (typeof loadDkimHistory === 'function') loadDkimHistory(currentDomainId);
                }
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        // ===== DKIM rotation history =====
        function loadDkimHistory(domainId) {
            const body = document.getElementById('dkimHistoryBody');
            body.innerHTML = '<p class="text-muted small mb-0"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('common.loading')) + '</p>';
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_history', domain_id: parseInt(domainId), limit: 100 })
            }).then(r => r.json()).then(data => {
                if (!data.success) {
                    body.innerHTML = '<div class="text-muted small">' + escHtml(t('dns.historyUnavailable', { message: data.error || '' })) + '</div>';
                    return;
                }
                const events = data.events || [];
                if (events.length === 0) {
                    body.innerHTML = '<div class="text-muted small">' + escHtml(t('dns.noRotation')) + '</div>';
                    return;
                }
                // Readable labels and colors per event
                const labels = {
                    rotation_started:   { txt: t('dns.evStarted'),     badge: 'bg-primary' },
                    dns_published:      { txt: t('dns.evPublished'),   badge: 'bg-info text-dark' },
                    dns_propagated:     { txt: t('dns.evPropagated'),  badge: 'bg-info text-dark' },
                    key_activated:      { txt: t('dns.evActivated'),   badge: 'bg-success' },
                    rotation_completed: { txt: t('dns.evCompleted'),   badge: 'bg-success' },
                    rotation_cancelled: { txt: t('dns.evCancelled'),   badge: 'bg-secondary' },
                    key_verified:       { txt: t('dns.evVerified'),    badge: 'bg-secondary' },
                    orphan_record_deleted: { txt: t('dns.evOrphan'),   badge: 'bg-warning text-dark' },
                    schedule_changed:   { txt: t('dns.evSchedule'),    badge: 'bg-secondary' }
                };
                // Labels + colors for the "DNS mode" (how the record is managed in DNS)
                const modeLabels = {
                    automatic: { txt: 'Cloudflare',             badge: 'bg-info text-dark',         title: t('dns.modeCfHint') },
                    manual:    { txt: t('dns.modeManual'),      badge: 'bg-light text-dark border', title: t('dns.modeManualHint') },
                    forced:    { txt: t('dns.modeForced'),      badge: 'bg-warning text-dark',      title: t('dns.modeForcedHint') }
                };
                // Labels for "Origin" (who started the operation)
                const triggerLabels = {
                    user:      { txt: t('dns.trigUser'),      icon: 'user',  badge: 'bg-primary', title: t('dns.trigUserHint') },
                    scheduler: { txt: t('dns.trigScheduler'), icon: 'robot', badge: 'bg-dark',    title: t('dns.trigSchedulerHint') }
                };
                let html = '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><caption class="visually-hidden">' + escHtml(t('dns.tableDkimHistory')) + '</caption>';
                html += '<thead class="table-light"><tr>';
                html += '<th scope="col">' + escHtml(t('dns.colWhen')) + '</th>';
                html += '<th scope="col">' + escHtml(t('dns.colEvent')) + '</th>';
                html += '<th scope="col">' + escHtml(t('dns.colSelector')) + '</th>';
                html += '<th scope="col" title="' + escHtml(t('dns.colOriginHint')) + '" data-style="cursor:help">' + escHtml(t('dns.colOrigin')) + ' <i class="fas fa-info-circle text-muted small" aria-hidden="true"></i></th>';
                html += '<th scope="col" title="' + escHtml(t('dns.colModeHint')) + '" data-style="cursor:help">' + escHtml(t('dns.colMode')) + ' <i class="fas fa-info-circle text-muted small" aria-hidden="true"></i></th>';
                html += '<th scope="col">' + escHtml(t('dns.colCfAccount')) + '</th>';
                html += '<th scope="col">' + escHtml(t('dns.colOutcome')) + '</th>';
                html += '<th scope="col">' + escHtml(t('dns.colNotes')) + '</th>';
                html += '</tr></thead><tbody>';
                events.forEach(ev => {
                    const lbl = labels[ev.event_type] || { txt: ev.event_type, badge: 'bg-secondary' };
                    const mode = ev.mode ? modeLabels[ev.mode] : null;
                    const trig = ev.triggered_by ? triggerLabels[ev.triggered_by] : null;
                    html += '<tr>';
                    // Timestamp formatted in local time (prefers occurred_at_ms if present)
                    const tsDate = (typeof pickTs === 'function') ? pickTs(ev, 'occurred_at')
                        : (typeof parseTs === 'function' ? parseTs(ev.occurred_at) : null);
                    const tsDisplay = tsDate
                        ? (typeof formatPanelDate === 'function' ? formatPanelDate(tsDate) : tsDate.toLocaleString(window.I18N_LANG))
                        : (ev.occurred_at || '');
                    html += '<td><small class="text-nowrap">' + escHtml(tsDisplay) + '</small></td>';
                    html += '<td><span class="badge ' + lbl.badge + '">' + escHtml(lbl.txt) + '</span></td>';
                    html += '<td>' + (ev.selector ? '<code>' + escHtml(ev.selector) + '</code>' : '<span class="text-muted">—</span>') + '</td>';
                    // Origin column
                    if (trig) {
                        html += '<td><span class="badge ' + trig.badge + '" title="' + escHtml(trig.title) + '" data-style="cursor:help"><i class="fas fa-' + trig.icon + ' me-1" aria-hidden="true"></i>' + escHtml(trig.txt) + '</span></td>';
                    } else if (ev.triggered_by) {
                        html += '<td><span class="badge bg-secondary">' + escHtml(ev.triggered_by) + '</span></td>';
                    } else {
                        html += '<td><span class="text-muted" title="' + escHtml(t('dns.noOriginHint')) + '" data-style="cursor:help">—</span></td>';
                    }
                    // DNS mode column
                    if (mode) {
                        html += '<td><span class="badge ' + mode.badge + '" title="' + escHtml(mode.title) + '" data-style="cursor:help">' + escHtml(mode.txt) + '</span></td>';
                    } else if (ev.mode) {
                        html += '<td><span class="badge bg-light text-dark border">' + escHtml(ev.mode) + '</span></td>';
                    } else {
                        html += '<td><span class="text-muted" title="' + escHtml(t('dns.notApplicable')) + '" data-style="cursor:help">—</span></td>';
                    }
                    html += '<td>' + (ev.cloudflare_account_label ? escHtml(ev.cloudflare_account_label) : '<span class="text-muted">—</span>') + '</td>';
                    html += '<td>' + (ev.success
                        ? '<span class="badge bg-success" title="' + escHtml(t('dns.succeeded')) + '"><i class="fas fa-check" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('dns.succeeded')) + '</span></span>'
                        : '<span class="badge bg-danger" title="' + escHtml(t('dns.failed')) + '"><i class="fas fa-times" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('dns.failed')) + '</span></span>') + '</td>';
                    html += '<td><small>' + escHtml(ev.message || '') + '</small></td>';
                    html += '</tr>';
                });
                html += '</tbody></table></div>';

                // Compact legend under the table
                html += '<div class="small text-muted mt-2">';
                html += '<div class="mb-1"><i class="fas fa-info-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.colOrigin')) + ':</strong> ';
                html += '<span class="badge bg-primary"><i class="fas fa-user me-1" aria-hidden="true"></i>' + escHtml(t('dns.trigUser')) + '</span> = ' + escHtml(t('dns.legUser')) + ' · ';
                html += '<span class="badge bg-dark"><i class="fas fa-robot me-1" aria-hidden="true"></i>' + escHtml(t('dns.trigScheduler')) + '</span> = ' + escHtml(t('dns.legScheduler')) + ' · ';
                html += '<span class="text-muted">—</span> = ' + escHtml(t('dns.legNoOrigin')) + '';
                html += '</div>';
                html += '<div><i class="fas fa-info-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.colMode')) + ':</strong> ';
                html += '<span class="badge bg-info text-dark">Cloudflare</span> = ' + escHtml(t('dns.legCf')) + ' · ';
                html += '<span class="badge bg-light text-dark border">' + escHtml(t('dns.modeManual')) + '</span> = ' + escHtml(t('dns.legManual')) + ' · ';
                html += '<span class="badge bg-warning text-dark">' + escHtml(t('dns.modeForced')) + '</span> = ' + escHtml(t('dns.legForced')) + ' · ';
                html += '<span class="text-muted">—</span> = ' + escHtml(t('dns.legNa')) + '';
                html += '</div></div>';

                body.innerHTML = html;
            }).catch(e => {
                body.innerHTML = '<div class="text-danger small">' + escHtml(t('common.networkError', { message: e.message })) + '</div>';
            });
        }

