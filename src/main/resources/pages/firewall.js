        let __fwCsrf = '';
        let __fwState = null;     // last state received from the server
        let __fwCatalog = [];     // country list from the catalogue

        // CSRF token: reuse the app's global one if present
        try {
            const el = document.getElementById('csrf_token');
            if (el && el.value) __fwCsrf = el.value;
        } catch (e) {}

        // Available modes (name + description, in the language of the page)
        const FW_MODES = [
            { value: 'CIDR_ONLY',     label: t('fw.mCidr'),  desc: t('fw.mCidrDesc'), icon: 'fa-network-wired' },
            { value: 'GEO_WHITELIST', label: t('fw.mGeoWl'), desc: t('fw.mGeoWlDesc'), icon: 'fa-earth-europe', recommended: true },
            { value: 'GEO_BLACKLIST', label: t('fw.mGeoBl'), desc: t('fw.mGeoBlDesc'), icon: 'fa-ban' },
            { value: 'DISABLED',      label: t('fw.mOff'),   desc: t('fw.mOffDesc'), icon: 'fa-power-off' }
        ];

        // The presets' icons (Font Awesome: a flag emoji is drawn as two letters on some systems).
        const FW_GROUP_ICON = { italy: 'fa-flag', eu27: 'fa-earth-europe', eu_efta: 'fa-earth-europe', g7: 'fa-globe',
            nato: 'fa-shield-halved', usa: 'fa-flag', north_am: 'fa-earth-americas' };
        // The presets arrive from the server with name and description in Italian: here the page's ones.
        const FW_GROUP_TEXT = {
            italy:    { label: t('fw.gItaly'),   desc: t('fw.gItalyDesc') },
            eu27:     { label: t('fw.gEu27'),    desc: t('fw.gEu27Desc') },
            eu_efta:  { label: t('fw.gEuEfta'),  desc: t('fw.gEuEftaDesc') },
            g7:       { desc: t('fw.gG7Desc') },
            nato:     { desc: t('fw.gNatoDesc') },
            usa:      { label: t('fw.gUsa'),     desc: t('fw.gUsaDesc') },
            north_am: { label: t('fw.gNorthAm'), desc: t('fw.gNorthAmDesc') }
        };
        function fwGroupLabel(g) { return (FW_GROUP_TEXT[g.id] && FW_GROUP_TEXT[g.id].label) || g.label || g.id; }
        function fwGroupDesc(g) { return (FW_GROUP_TEXT[g.id] && FW_GROUP_TEXT[g.id].desc) || g.description || ''; }

        // The country name in the language of the page (Intl), with the catalogue's one as a fallback.
        let __fwRegionNames = null;
        try { __fwRegionNames = new Intl.DisplayNames([window.I18N_LANG], { type: 'region' }); } catch (e) {}
        function fwCountryName(c) {
            try {
                const n = __fwRegionNames && __fwRegionNames.of(String(c.code).toUpperCase());
                if (n && n.toUpperCase() !== String(c.code).toUpperCase()) return n;
            } catch (e) {}
            return c.name;
        }

        // ===== Status JSON loader =====
        function loadFirewall() {
            fetch('/api/firewall').then(r => r.json()).then(data => {
                if (!data.success) {
                    document.getElementById('fwStatusBody').innerHTML =
                        '<div class="text-danger">' + escHtml(t('common.error', { message: data.error || t('common.unknownError') })) + '</div>';
                    return;
                }
                __fwState = data;
                __fwCatalog = data.country_catalog || [];
                renderFwStatus();
                renderFwModes();
                renderFwAutoSync();
                renderFwPresetGroups();
                renderFwCountries();
                renderFwCodeEditor();
                renderFwCidrList('wl', data.whitelist_cidrs || []);
                renderFwCidrList('bl', data.blacklist_cidrs || []);
                // port25 toggle visibility
                const showPort25 = (data.mode === 'GEO_WHITELIST');
                document.getElementById('fwPort25Row').style.display = showPort25 ? '' : 'none';
                document.getElementById('fwPort25Geo').checked = !!data.apply_geo_to_port25;
            }).catch(e => {
                document.getElementById('fwStatusBody').innerHTML =
                    '<div class="text-danger">' + escHtml(t('common.networkError', { message: e.message })) + '</div>';
            });
        }


        function renderFwStatus() {
            const s = __fwState;
            const ts = s.table_sizes || {};
            const enabledBadge = s.enabled
                ? '<span class="badge bg-success">' + escHtml(t('fw.on')) + '</span>'
                : '<span class="badge bg-secondary"><i class="fas fa-power-off me-1" aria-hidden="true"></i>' + escHtml(t('fw.off')) + '</span>';
            const mode = FW_MODES.find(m => m.value === s.mode);
            const modeBadge = '<span class="badge bg-primary"><i class="fas ' + (mode ? mode.icon : 'fa-shield-halved') + ' me-1" aria-hidden="true"></i>' + escHtml(mode ? mode.label : s.mode) + '</span>';
            const item = (label, value) => '<div><strong>' + escHtml(label) + '</strong> ' + value + '</div>';
            document.getElementById('fwStatusBody').innerHTML =
                '<div class="d-flex flex-wrap gap-3 align-items-center">' +
                item(t('fw.state'), enabledBadge) +
                item(t('fw.modeLabel'), modeBadge) +
                item(t('fw.wlShort'), escHtml(tn('fw.rules', ts.panel_wl_cidrs || 0))) +
                item(t('fw.blShort'), escHtml(tn('fw.rules', ts.panel_bl_cidrs || 0))) +
                item(t('fw.geoWlShort'), escHtml(tn('fw.ips', ts.panel_geo_wl || 0))) +
                item(t('fw.geoBlShort'), escHtml(tn('fw.ips', ts.panel_geo_bl || 0))) +
                '</div>';
        }

        function renderFwModes() {
            const container = document.getElementById('fwModeContainer');
            container.innerHTML = FW_MODES.map(m => {
                const active = (m.value === __fwState.mode);
                const recommended = m.recommended
                    ? '<span class="badge bg-success ms-1" data-style="font-size:.65rem"><i class="fas fa-star me-1" aria-hidden="true"></i>' + escHtml(t('fw.recommended')) + '</span>' : '';
                return '<div class="col-md-6">' +
                    '<button type="button" class="fw-mode-card' + (active ? ' active' : '') + '" aria-pressed="' + active + '"'
                    + ' data-mode="' + escHtml(m.value) + '" data-on-click="fwSetMode(this.dataset.mode)">' +
                    '<span class="d-block"><strong><i class="fas ' + m.icon + ' me-1" aria-hidden="true"></i>' + escHtml(m.label) + '</strong>' + recommended + '</span>' +
                    '<span class="d-block small text-muted mt-1">' + escHtml(m.desc) + '</span>' +
                    '</button></div>';
            }).join('');
        }

        function fwSetMode(mode) {
            fwPost({ action: 'set_mode', mode: mode }, () => loadFirewall());
        }

        function fwSetPort25Geo(value) {
            fwPost({ action: 'set_port25_geo', value: value }, () => loadFirewall());
        }

        // ============================================================
        // COUNTRY CODE EDITOR -- two-way synchronisation with the
        // visual selection. The user writes/deletes codes in the textarea
        // -> after an 800ms pause we parse the codes, compute the diff with
        // the current selection, and apply via bulk_add / bulk_remove.
        // Conversely, when the user clicks a country in the grid, the
        // state is updated and renderFwCodeEditor() regenerates the text.
        // ============================================================
        let __fwCodeApplyTimer = null;
        let __fwCodeEditorSelfUpdate = false; // flag to avoid loops

        function fwExtractCodesFromText(text) {
            if (!text) return [];
            // Pattern: 2 consecutive isolated letters (with word-boundary).
            // Matches country codes from any format (CSV, JSON array, Cloudflare expression, one per line).
            // NB: \b in the regex must be written \\b in the Java text block to reach the JS as \b.
            const re = /\b([A-Za-z]{2})\b/g;
            const seen = new Set();
            const out = [];
            let m;
            while ((m = re.exec(text)) !== null) {
                const cc = m[1].toLowerCase();
                if (!seen.has(cc)) { seen.add(cc); out.push(cc); }
            }
            return out;
        }

        function renderFwCodeEditor() {
            const ta = document.getElementById('fwCodeEditor');
            if (!ta) return;
            const selected = (__fwState && __fwState.geo_countries) ? __fwState.geo_countries.slice() : [];
            // Sort alphabetically for a stable output
            selected.sort();
            const upper = selected.map(c => c.toUpperCase());
            const fmtEl = document.getElementById('fwCodeFormat');
            const fmt = fmtEl ? fmtEl.value : 'csv';
            let text;
            if (upper.length === 0) {
                text = '';
            } else if (fmt === 'cf_ne') {
                text = '(' + upper.map(c => 'ip.geoip.country ne "' + c + '"').join(' and ') + ')';
            } else if (fmt === 'cf_eq') {
                text = '(' + upper.map(c => 'ip.geoip.country eq "' + c + '"').join(' or ') + ')';
            } else if (fmt === 'json') {
                text = JSON.stringify(upper);
            } else if (fmt === 'lines') {
                text = upper.join('\n');
            } else { // csv
                text = upper.join(', ');
            }
            // Update the textarea WITHOUT triggering the apply (we are the ones writing, not the user)
            __fwCodeEditorSelfUpdate = true;
            ta.value = text;
            __fwCodeEditorSelfUpdate = false;
            // Status: show how many codes are in the text
            const statusEl = document.getElementById('fwCodeEditorStatus');
            if (statusEl) {
                statusEl.textContent = upper.length === 0
                    ? t('fw.noneSelected')
                    : tn('fw.inText', upper.length);
                statusEl.className = 'small mt-1 text-muted';
            }
        }

        function fwScheduleCodeApply() {
            if (__fwCodeEditorSelfUpdate) return; // we are the ones writing, ignore
            const statusEl = document.getElementById('fwCodeEditorStatus');
            if (statusEl) {
                statusEl.textContent = t('fw.waitingPause');
                statusEl.className = 'small mt-1 text-warning';
            }
            if (__fwCodeApplyTimer) clearTimeout(__fwCodeApplyTimer);
            __fwCodeApplyTimer = setTimeout(fwApplyCodeEditor, 800);
        }

        /** Bypass the debounce: apply IMMEDIATELY what is in the textarea. */
        function fwApplyCodeEditorNow() {
            if (__fwCodeApplyTimer) { clearTimeout(__fwCodeApplyTimer); __fwCodeApplyTimer = null; }
            fwApplyCodeEditor();
        }

        function fwApplyCodeEditor() {
            const ta = document.getElementById('fwCodeEditor');
            const statusEl = document.getElementById('fwCodeEditorStatus');
            if (!ta) return;
            const setStatus = (msg, cls) => {
                if (statusEl) {
                    statusEl.textContent = msg;
                    statusEl.className = 'small ' + (cls || 'text-muted');
                }
            };
            try {
                const text = ta.value || '';
                const codes = fwExtractCodesFromText(text);

                if (!__fwCatalog || __fwCatalog.length === 0) {
                    setStatus(t('fw.noCatalog'), 'text-warning');
                    return;
                }

                const catalogSet = new Set(__fwCatalog.map(c => c.code));
                const validCodes = codes.filter(c => catalogSet.has(c));
                const invalidCodes = codes.filter(c => !catalogSet.has(c));

                const current = new Set(__fwState && __fwState.geo_countries ? __fwState.geo_countries : []);
                const target = new Set(validCodes);

                const toAdd = validCodes.filter(c => !current.has(c));
                const toRemove = [...current].filter(c => !target.has(c));

                if (toAdd.length === 0 && toRemove.length === 0) {
                    setStatus(invalidCodes.length > 0
                        ? t('fw.noChangeInvalid', { codes: invalidCodes.map(c => c.toUpperCase()).join(', ') })
                        : t('fw.noChange'),
                        invalidCodes.length > 0 ? 'text-warning' : 'text-success');
                    return;
                }

                setStatus(t('fw.applying', { add: toAdd.length, remove: toRemove.length }), 'text-info');

                // POST helper with explicit error handling
                const post = (action, countries) => {
                    if (!countries || countries.length === 0) return Promise.resolve({ success: true, skipped: true });
                    return fetch('/api/firewall', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ action: action, countries: countries, csrf_token: __fwCsrf })
                    }).then(r => {
                        if (!r.ok) throw new Error('HTTP ' + r.status + ' (' + r.statusText + ')');
                        return r.json();
                    }).then(data => {
                        if (data && data.success === false) {
                            throw new Error(data.error || data.message || t('fw.serverFailed'));
                        }
                        return data;
                    });
                };

                // Sequential: first add, then remove
                post('bulk_add_countries', toAdd)
                    .then(() => post('bulk_remove_countries', toRemove))
                    .then(() => {
                        setStatus(t('fw.applied', { add: toAdd.length, remove: toRemove.length })
                            + (invalidCodes.length > 0 ? '. ' + t('fw.ignored', { codes: invalidCodes.map(c => c.toUpperCase()).join(', ') }) : ''),
                            'text-success');
                        loadFirewall();
                    })
                    .catch(e => {
                        setStatus(t('fw.applyFailed', { message: e && e.message ? e.message : t('common.unknownError') }), 'text-danger');
                    });
            } catch (e) {
                setStatus(t('common.error', { message: e && e.message ? e.message : t('common.unknownError') }), 'text-danger');
            }
        }

        function fwCopyCodeEditor() {
            const ta = document.getElementById('fwCodeEditor');
            if (!ta) return;
            ta.select();
            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(ta.value);
                } else {
                    document.execCommand('copy');
                }
                const statusEl = document.getElementById('fwCodeEditorStatus');
                if (statusEl) {
                    statusEl.textContent = t('fw.copied');
                    statusEl.className = 'small mt-1 text-success';
                }
            } catch (e) {}
        }

        // ===== Helper: freschezza GeoIP =====
        function fmtAgo(seconds) {
            if (!seconds || seconds < 0) return t('fw.never');
            const rtf = new Intl.RelativeTimeFormat(window.I18N_LANG, { numeric: 'auto', style: 'short' });
            if (seconds < 60) return rtf.format(-Math.floor(seconds), 'second');
            if (seconds < 3600) return rtf.format(-Math.floor(seconds / 60), 'minute');
            if (seconds < 86400) return rtf.format(-Math.floor(seconds / 3600), 'hour');
            return rtf.format(-Math.floor(seconds / 86400), 'day');
        }

        function renderFreshnessBadge(freshness, cidrCount, agoSec) {
            if (!freshness || freshness === 'NEVER') {
                return '<span class="text-danger"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('fw.neverSynced')) + '</span>';
            }
            const ago = escHtml(fmtAgo(agoSec));
            if (freshness === 'FRESH') {
                return '<span class="text-success"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>' + cidrCount + ' CIDR · ' + ago + '</span>';
            }
            if (freshness === 'AGING') {
                return '<span class="text-warning"><i class="fas fa-clock me-1" aria-hidden="true"></i>' + cidrCount + ' CIDR · ' + ago + '</span>';
            }
            if (freshness === 'STALE') {
                return '<span class="text-warning"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('fw.old')) + ' · ' + ago + '</span>';
            }
            return '<span class="text-danger"><i class="fas fa-circle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('fw.obsolete')) + ' · ' + ago + '</span>';
        }

        // ===== Auto-sync GeoIP =====
        function renderFwAutoSync() {
            const a = (__fwState && __fwState.auto_sync) || {};
            const statusEl = document.getElementById('fwAutoSyncStatus');
            const summaryEl = document.getElementById('fwAutoSyncSummary');
            const enabledEl = document.getElementById('fwAutoSyncEnabled');
            const intervalEl = document.getElementById('fwAutoSyncInterval');

            if (enabledEl) enabledEl.checked = !!a.enabled;
            if (intervalEl) intervalEl.value = String(a.interval_days || 7);

            // Status badge in header
            if (statusEl) {
                statusEl.innerHTML = a.enabled
                    ? '<span class="badge bg-success ms-2">' + escHtml(tn('fw.autoEvery', a.interval_days || 7)) + '</span>'
                    : '<span class="badge bg-secondary ms-2"><i class="fas fa-power-off me-1" aria-hidden="true"></i>' + escHtml(t('fw.off')) + '</span>';
            }

            // Summary
            if (summaryEl) {
                const lines = [];
                if (a.last_check_ms) {
                    const checkAgo = fmtAgo((Date.now() - a.last_check_ms) / 1000);
                    lines.push('<i class="fas fa-clock me-1 text-muted" aria-hidden="true"></i>' + escHtml(t('fw.lastCheck')) + ' <strong>' + escHtml(checkAgo) + '</strong>');
                }
                if (a.last_run_ms) {
                    const runAgo = fmtAgo((Date.now() - a.last_run_ms) / 1000);
                    lines.push('<i class="fas fa-cloud-download-alt me-1 text-muted" aria-hidden="true"></i>' + escHtml(t('fw.lastRun')) + ' <strong>' + escHtml(runAgo) + '</strong>');
                } else {
                    lines.push('<i class="fas fa-cloud-download-alt me-1 text-muted" aria-hidden="true"></i>' + escHtml(t('fw.noRunYet')));
                }
                if (a.stale_countries_count > 0) {
                    lines.push('<i class="fas fa-exclamation-triangle me-1 text-warning" aria-hidden="true"></i><span class="text-warning">' + escHtml(tn('fw.staleCount', a.stale_countries_count)) + '</span>');
                } else if (__fwState.geo_countries && __fwState.geo_countries.length > 0) {
                    lines.push('<i class="fas fa-check-circle me-1 text-success" aria-hidden="true"></i><span class="text-success">' + escHtml(t('fw.allFresh')) + '</span>');
                }
                summaryEl.innerHTML = lines.join(' &nbsp;·&nbsp; ');
            }
        }

        function fwSaveAutoSync() {
            const enabled = document.getElementById('fwAutoSyncEnabled').checked;
            const interval = parseInt(document.getElementById('fwAutoSyncInterval').value, 10) || 7;
            fwPost({ action: 'set_auto_sync', enabled: enabled, interval_days: interval }, (data) => {
                if (data.success === true) panelSay('success', '\u2713 ' + (data.message || t('fw.saved')));
                loadFirewall();
            });
        }

        // ===== Preset groups (EU, G7, `NATO`...) =====
        function renderFwPresetGroups() {
            const container = document.getElementById('fwPresetGroups');
            if (!container) return;
            const groups = __fwState.preset_groups || [];
            const selected = new Set(__fwState.geo_countries || []);
            container.innerHTML = groups.map(g => {
                const codes = g.codes || [];
                // How many countries of the group are currently selected
                let matchCount = 0;
                for (const c of codes) if (selected.has(c)) matchCount++;
                // "fully contained" = all the countries of the preset are present in the selection
                // (even if there are other extra ones)
                const isFullyContained = (matchCount === codes.length && codes.length > 0);
                // "exact match" = the selection MATCHES the preset (replace mode is the right one)
                const isExactMatch = isFullyContained && selected.size === codes.length;

                let cls = 'btn-outline-primary';
                let badge;
                if (isExactMatch) {
                    // Selection = exactly the preset
                    cls = 'btn-primary';
                    badge = '<i class="fas fa-check ms-1" aria-hidden="true"></i><span class="visually-hidden"> ' + escHtml(t('fw.exactMatch')) + '</span>';
                } else if (isFullyContained) {
                    // The whole preset is in the selection + other extras
                    cls = 'btn-success';
                    badge = '<i class="fas fa-check-double ms-1" aria-hidden="true"></i><span class="visually-hidden"> ' + escHtml(t('fw.contained')) + '</span>';
                } else if (matchCount > 0) {
                    // Only some countries of the preset selected
                    badge = '<span class="badge bg-light text-dark ms-1" data-style="font-size:.65rem" title="' + escHtml(t('fw.partial', { n: matchCount, total: codes.length })) + '">' + matchCount + '/' + codes.length + '</span>';
                } else {
                    // No country of the preset selected
                    badge = '<span class="badge bg-light text-dark ms-1" data-style="font-size:.65rem">' + codes.length + '</span>';
                }
                return '<button type="button" class="btn btn-sm ' + cls + '" '
                     + 'data-group="' + escHtml(g.id) + '" data-on-click="fwApplyPresetGroup(this.dataset.group)" '
                     + 'title="' + escHtml(fwGroupDesc(g)) + '">'
                     + '<i class="fas ' + (FW_GROUP_ICON[g.id] || 'fa-globe') + ' me-1" aria-hidden="true"></i>' + escHtml(fwGroupLabel(g)) + badge
                     + '</button>';
            }).join('');
        }

        // Helper: makes a list of country codes readable (e.g. "🇮🇹 Italy (IT), 🇺🇸 United States (US)")
        function fwFormatCountryList(codes, maxShow) {
            if (!codes || codes.length === 0) return t('fw.none');
            const catalogMap = new Map();
            (__fwCatalog || []).forEach(c => catalogMap.set(c.code, c));
            const formatted = codes.map(code => {
                const meta = catalogMap.get(code);
                if (meta) return meta.flag + ' ' + fwCountryName(meta) + ' (' + code.toUpperCase() + ')';
                return code.toUpperCase();
            });
            if (maxShow && formatted.length > maxShow) {
                const shown = formatted.slice(0, maxShow).join(', ');
                return shown + ', ' + t('fw.andMore', { n: formatted.length - maxShow });
            }
            return formatted.join(', ');
        }

        async function fwApplyPresetGroup(groupId) {
            const grp = (__fwState.preset_groups || []).find(g => g.id === groupId);
            if (!grp) return;
            const modeEl = document.querySelector('input[name="fwPresetMode"]:checked');
            const mode = modeEl ? modeEl.value : 'replace';

            if (mode === 'add') {
                // ADD mode
                const existing = new Set(__fwState.geo_countries || []);
                const toAdd = grp.codes.filter(c => !existing.has(c));
                if (toAdd.length === 0) {
                    panelSay('info', t('fw.presetAllSelected', { preset: fwGroupLabel(grp) }));
                    return;
                }
                const msg = tn('fw.confirmPresetAdd', toAdd.length, { preset: fwGroupLabel(grp), list: fwFormatCountryList(toAdd, 20),
                                                                       current: existing.size, total: existing.size + toAdd.length });
                if (!await panelConfirm(msg)) return;
                fwPost({ action: 'bulk_add_countries', countries: toAdd }, () => loadFirewall());
            } else {
                // REPLACE mode: we detail who is added and who is removed
                const existing = new Set(__fwState.geo_countries || []);
                const targetSet = new Set(grp.codes);
                const toAdd = grp.codes.filter(c => !existing.has(c));
                const toRemove = [...existing].filter(c => !targetSet.has(c));

                let msg = tn('fw.confirmPresetReplace', grp.codes.length, { preset: fwGroupLabel(grp) }) + '\n\n';
                if (toRemove.length > 0) {
                    msg += tn('fw.willRemove', toRemove.length, { list: fwFormatCountryList(toRemove, 15) }) + '\n\n';
                }
                if (toAdd.length > 0) {
                    msg += tn('fw.willAdd', toAdd.length, { list: fwFormatCountryList(toAdd, 15) }) + '\n\n';
                }
                if (toAdd.length === 0 && toRemove.length === 0) {
                    msg += t('fw.noChangePreset');
                }
                if (!await panelConfirm(msg)) return;
                fwPost({ action: 'apply_preset_group', group_id: groupId }, () => loadFirewall());
            }
        }

        // ===== Bulk select/deselect of the VISIBLE countries (respects the filter) =====
        function fwGetVisibleCountryCodes() {
            const codes = [];
            document.querySelectorAll('.fw-country-item').forEach(el => {
                if (el.style.display !== 'none') {
                    const cc = el.getAttribute('data-cc');
                    if (cc) codes.push(cc);
                }
            });
            return codes;
        }

        async function fwSelectAllVisible() {
            const codes = fwGetVisibleCountryCodes();
            if (codes.length === 0) { panelSay('warning', t('fw.noVisible')); return; }
            const alreadySelected = new Set(__fwState.geo_countries || []);
            const toAdd = codes.filter(c => !alreadySelected.has(c));
            if (toAdd.length === 0) { panelSay('warning', t('fw.allVisibleSelected')); return; }
            if (!await panelConfirm(tn('fw.confirmAddN', toAdd.length))) return;
            fwPost({ action: 'bulk_add_countries', countries: toAdd }, () => loadFirewall());
        }

        async function fwDeselectAllVisible() {
            const codes = fwGetVisibleCountryCodes();
            const selected = new Set(__fwState.geo_countries || []);
            const toRemove = codes.filter(c => selected.has(c));
            if (toRemove.length === 0) { panelSay('warning', t('fw.noVisibleSelected')); return; }
            if (!await panelConfirmDanger(tn('fw.confirmDeselectN', toRemove.length))) return;
            fwPost({ action: 'bulk_remove_countries', countries: toRemove }, () => loadFirewall());
        }

        async function fwClearAllCountries() {
            const n = (__fwState.geo_countries || []).length;
            if (n === 0) { panelSay('warning', t('fw.noneSelected')); return; }
            if (!await panelConfirmDanger(tn('fw.confirmClear', n))) return;
            fwPost({ action: 'clear_countries' }, () => loadFirewall());
        }

        // ===== Countries: SINGLE GRID =====
        function renderFwCountries() {
            const selected = new Set(__fwState.geo_countries || []);
            const detailMap = {};
            (__fwState.geo_detail || []).forEach(d => { detailMap[d.code] = d; });

            const renderItem = (c) => {
                const detail = detailMap[c.code];
                const cidrCount = detail ? detail.cidr_count : 0;
                const freshness = detail ? detail.freshness : null;
                const agoSec = detail ? detail.ago_seconds : 0;
                const isSelected = selected.has(c.code);
                const cidrBadge = isSelected
                    ? '<span class="badge-cidr">' + renderFreshnessBadge(freshness, cidrCount, agoSec) + '</span>'
                    : '';
                const isChecked = isSelected ? ' checked' : '';
                const selClass = isSelected ? ' selected' : '';
                const name = fwCountryName(c);
                const nameHtml = isSelected
                    ? '<strong>' + escHtml(name) + '</strong>'
                    : escHtml(name);
                // The search finds the country by the page's name and by the catalogue's one.
                const searchable = (name + ' ' + c.name).toLowerCase();
                return '<label class="fw-country-item' + selClass + '" data-cc="' + escHtml(c.code) + '" data-name="' + escHtml(searchable) + '" data-common="' + (c.common ? '1' : '0') + '">' +
                       '<input type="checkbox" data-on-change="fwToggleCountry(this.closest(\'label\').dataset.cc, this.checked)"' + isChecked + '>' +
                       '<span class="flag" aria-hidden="true">' + escHtml(c.flag) + '</span>' +
                       '<span>' + nameHtml + '</span>' +
                       '<span class="text-muted small">(' + escHtml(c.code) + ')</span>' +
                       cidrBadge +
                       '</label>';
            };

            // SINGLE list in alphabetical order, in the language of the page
            const all = __fwCatalog.slice().sort((a, b) => fwCountryName(a).localeCompare(fwCountryName(b), window.I18N_LANG));
            const grid = document.getElementById('fwCountriesGrid');
            grid.innerHTML = all.map(renderItem).join('');

            // Update the selected counter in the header
            document.getElementById('fwCountriesCount').textContent = selected.size;
            fwFilterCountries();
        }

        // State of the "selected only" toggle
        let __fwOnlySelected = false;

        function fwToggleOnlySelected() {
            __fwOnlySelected = !__fwOnlySelected;
            const btn = document.getElementById('fwToggleOnlySelected');
            if (__fwOnlySelected) {
                btn.classList.remove('btn-outline-secondary');
                btn.classList.add('btn-secondary');
                btn.innerHTML = '<i class="fas fa-filter me-1" aria-hidden="true"></i>' + escHtml(t('fw.showAll'));
            } else {
                btn.classList.add('btn-outline-secondary');
                btn.classList.remove('btn-secondary');
                btn.innerHTML = '<i class="fas fa-filter me-1" aria-hidden="true"></i>' + escHtml(t('fw.onlySelected'));
            }
            btn.setAttribute('aria-pressed', String(__fwOnlySelected));
            fwFilterCountries();
        }

        function fwFilterCountries() {
            const q = (document.getElementById('fwCountrySearch').value || '').toLowerCase().trim();
            const selectedSet = new Set(__fwState && __fwState.geo_countries ? __fwState.geo_countries : []);

            let visible = 0;
            let total = 0;
            document.querySelectorAll('.fw-country-item').forEach(el => {
                const cc = el.getAttribute('data-cc') || '';
                const name = el.getAttribute('data-name') || '';
                let show = true;
                if (q && !cc.includes(q) && !name.includes(q)) show = false;
                if (show && __fwOnlySelected && !selectedSet.has(cc)) show = false;
                el.style.display = show ? '' : 'none';
                total++;
                if (show) visible++;
            });

            // Selected counter in the header card
            document.getElementById('fwCountriesCount').textContent = selectedSet.size;

            // Label above the grid: shows "X countries (Y visible)" if a filter is active
            const labelEl = document.getElementById('fwGridLabel');
            const filterActive = q.length > 0 || __fwOnlySelected;
            if (labelEl && total > 0) {
                labelEl.textContent = filterActive
                    ? t('fw.availableVisible', { visible: visible, total: total })
                    : t('fw.availableTotal', { total: total });
            }
        }

        function fwToggleCountry(cc, checked) {
            fwPost({ action: checked ? 'add_country' : 'remove_country', country: cc }, () => loadFirewall());
        }

        async function fwSyncAll() {
            const selectedCount = (__fwState && __fwState.geo_countries) ? __fwState.geo_countries.length : 0;
            if (selectedCount === 0) {
                panelSay('warning', t('fw.syncNoCountries'));
                return;
            }
            if (!await panelConfirm(tn('fw.confirmSync', selectedCount, { seconds: Math.max(2, selectedCount * 2) }))) return;
            fwPost({ action: 'sync_geo_all' }, (data) => {
                let msg = (data.success === true ? '\u2713 ' : '\u2717 ')
                    + (data.message || data.error || t('common.errorShort'));
                if (Array.isArray(data.results)) {
                    msg += '\n\n' + data.results.map(r => (r.success ? '✓' : '✗') + ' ' + r.country + ': ' + (r.message || '')).join('\n');
                }
                // The mark at its start makes it a success or a refusal (panelSay)
                panelSay('info', msg);
                loadFirewall();
            }, true);
        }

        // ===== CIDR (whitelist/blacklist) =====
        function renderFwCidrList(kind, cidrs) {
            const list = document.getElementById(kind === 'wl' ? 'fwWlList' : 'fwBlList');
            const count = document.getElementById(kind === 'wl' ? 'fwWlCount' : 'fwBlCount');
            count.textContent = cidrs.length;
            if (cidrs.length === 0) {
                list.innerHTML = '<span class="text-muted small">' + escHtml(kind === 'wl' ? t('fw.noWl') : t('fw.noBl')) + '</span>';
                return;
            }
            list.innerHTML = cidrs.map(c =>
                '<span class="fw-cidr-item"><code>' + escHtml(c) + '</code>' +
                '<button type="button" class="btn-remove" data-kind="' + escHtml(kind) + '" data-cidr="' + escHtml(c) + '" data-on-click="fwRemoveCidr(this.dataset.kind, this.dataset.cidr)"'
                + ' title="' + escHtml(t('fw.removeCidr', { cidr: c })) + '" aria-label="' + escHtml(t('fw.removeCidr', { cidr: c })) + '"><i class="fas fa-times" aria-hidden="true"></i></button>' +
                '</span>'
            ).join('');
        }

        function fwAddCidr(kind) {
            const input = document.getElementById(kind === 'wl' ? 'fwWlInput' : 'fwBlInput');
            const cidr = (input.value || '').trim();
            if (!cidr) { panelSay('warning', t('jc.needIp')); return; }
            fwPost({ action: kind === 'wl' ? 'add_cidr_wl' : 'add_cidr_bl', cidr: cidr }, (data) => {
                if (data.success === true) input.value = '';
                loadFirewall();
            });
        }

        async function fwRemoveCidr(kind, cidr) {
            if (!await panelConfirmDanger(kind === 'wl' ? t('fw.confirmRemoveWl', { cidr: cidr }) : t('fw.confirmRemoveBl', { cidr: cidr }))) return;
            fwPost({ action: kind === 'wl' ? 'remove_cidr_wl' : 'remove_cidr_bl', cidr: cidr }, () => loadFirewall());
        }

        // ===== Apply =====
        async function fwApply() {
            if (!await panelConfirm(t('fw.confirmApply'))) return;
            fwPost({ action: 'apply' }, (data) => {
                let msg = data.message || data.error || t('common.errorShort');
                if (data.backup_path) msg += '\n\n' + t('fw.backup', { path: data.backup_path });
                // The mark at its start makes it a success or a refusal (panelSay)
                panelSay('info', (data.success === true ? '\u2713 ' : '\u2717 ') + msg);
                loadFirewall();
            }, true);
        }

        // ===== HTTP helper =====
        // Every answer of /api/firewall: a refusal is said here, as a refusal, in the server's words (its error or its
        // message); then onAnswer gets the answer, whatever it is, and says what a success adds. A caller that says
        // both outcomes itself (the sync, the apply) passes saysItself. Until 15/12/2026 most callers only reloaded
        // the page: a mode, a country, an address or a group the server refused changed nothing, without a word.
        function fwPost(body, onAnswer, saysItself) {
            const payload = Object.assign({ csrf_token: __fwCsrf }, body);
            fetch('/api/firewall', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            }).then(r => r.json()).then(data => {
                if (data.success !== true && !saysItself)
                    panelSay('danger', '\u2717 ' + (data.error || data.message || t('common.errorShort')));
                if (onAnswer) onAnswer(data);
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        // Init
        loadFirewall();
