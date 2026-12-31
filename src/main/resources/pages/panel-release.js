
        // ---------- the panel version and the GitHub releases (ReleaseCheck) ----------
        // The server reads the last outcome without the network; "Check now" asks GitHub (at most once a
        // minute). Of the release only version and date are shown, and the server builds the link from the tag.
        // The instants arrive in UTC (r13) and are shown here, in the page's language, with the time zone next
        // to them. The calls go direct (updSend), not queued behind pkg's slow jobs (updApi): reading the
        // outcome does not touch the network, and the check has its own button that cannot be pressed again
        // while it works.
        function relLang() {
            return window.I18N_LANG || document.documentElement.lang || undefined;
        }

        function relDate(iso, withTime) {
            const d = new Date(iso);
            if (!iso || isNaN(d.getTime())) return '';
            const o = withTime ? { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }
                               : { day: 'numeric', month: 'long', year: 'numeric' };
            try {
                return new Intl.DateTimeFormat(relLang(), o).format(d);
            } catch (e) {
                return panelDateTime(d);
            }
        }

        function relEl(tag, className, text) {
            const el = document.createElement(tag);
            if (className) el.className = className;
            if (text !== undefined) el.textContent = text;
            return el;
        }

        // The link to the release: only if it really is the page of a release of the panel's repository.
        function relLink(release, text) {
            const url = String(release && release.url || '');
            if (!/^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/releases\/tag\/[A-Za-z0-9._-]+$/.test(url)) return null;
            const a = relEl('a', 'alert-link', text);
            a.href = url;
            a.rel = 'noopener noreferrer';
            return a;
        }

        // Every text with its key written in full: that is how I18nTest finds them in both languages.
        function relReason(r) {
            const code = String(r.error || '');
            if (/^http_\d{3}$/.test(code)) return t('rel.err.http', { code: code.slice(5) });
            switch (code) {
                case 'network': return t('rel.err.network');
                case 'no_ipv4': return t('rel.err.no_ipv4');
                case 'not_found': return t('rel.err.not_found', { repository: r.repository || '' });
                case 'rate_limited': return t('rel.err.rate_limited');
                case 'invalid': return t('rel.err.invalid');
                case 'too_large': return t('rel.err.too_large');
                case 'unknown_version': return t('rel.err.unknown_version');
                default: return code;
            }
        }

        function relRender(r, note) {
            const out = document.getElementById('relOutcome');
            if (!out) return;
            document.getElementById('relRunning').textContent = /^\d+\.\d+\.\d+/.test(r.current || '')
                ? t('rel.running', { version: r.current }) : t('rel.runningUnknown');
            const auto = document.getElementById('relAuto');
            auto.checked = !!r.enabled;
            auto.disabled = false;
            document.getElementById('relAutoHint').textContent = t('rel.autoHint', { repository: r.repository || '' });
            document.getElementById('relAutoState').textContent = r.enabled ? t('rel.autoOn') : t('rel.autoOff');

            out.replaceChildren();
            if (r.newest) {
                const box = relEl('div', 'alert alert-info mb-2');
                box.append(relEl('i', 'fas fa-gift me-2'));
                box.firstChild.setAttribute('aria-hidden', 'true');
                const said = { version: r.newest.version, date: relDate(r.newest.publishedAt, false) || '?' };
                box.append(relEl('span', '', r.newest.preRelease ? t('rel.availablePre', said) : t('rel.available', said)));
                const a = relLink(r.newest, t('rel.link'));
                if (a) box.append(' ', a);
                out.append(box);
            }
            if (!r.checkedAt) {
                out.append(relEl('p', 'small text-muted mb-2', t('rel.never')));
            } else if (r.ok === false) {
                out.append(relEl('p', 'small text-danger mb-2', t('rel.failed', { date: relDate(r.checkedAt, true), reason: relReason(r) })));
            } else if (!r.newest) {
                out.append(relEl('p', 'small text-success mb-2', t('rel.upToDate', { date: relDate(r.checkedAt, true) })));
            } else {
                out.append(relEl('p', 'small text-muted mb-2', t('rel.lastCheck', { date: relDate(r.checkedAt, true) })));
            }
            if (note) out.append(relEl('p', 'small text-muted mb-2', note));
            if (r.update) relUpdateRender(r, r.update);
        }

        // ---------- the update with one click (PanelUpdate) ----------
        // The server starts daemoxcp-mail-update detached and answers at once; the page asks where it is every few
        // seconds. The program stops the panel: while it is down the requests fail, and the page says it is
        // restarting; when the panel answers again the session is gone (a restart signs everyone out), so the page
        // offers to sign in, and after that the card shows how it ended, from the program's own state file.
        const REL_STEPS = ['download', 'signature', 'checks', 'snapshot', 'stop', 'boot_environment', 'copy', 'swap',
            'first_start', 'compare_first', 'second_start', 'compare_second'];
        let relPollTimer = null;
        let relPollBusy = false;
        let relShownStep = '';

        function relStepText(step) {
            switch (step) {
                case 'download': return t('rel.upd.step.download');
                case 'signature': return t('rel.upd.step.signature');
                case 'checks': return t('rel.upd.step.checks');
                case 'snapshot': return t('rel.upd.step.snapshot');
                case 'stop': return t('rel.upd.step.stop');
                case 'boot_environment': return t('rel.upd.step.boot_environment');
                case 'copy': return t('rel.upd.step.copy');
                case 'swap': return t('rel.upd.step.swap');
                case 'first_start': return t('rel.upd.step.first_start');
                case 'compare_first': return t('rel.upd.step.compare_first');
                case 'second_start': return t('rel.upd.step.second_start');
                case 'compare_second': return t('rel.upd.step.compare_second');
                case 'rollback': return t('rel.upd.step.rollback');
                case 'done': return t('rel.upd.step.done');
                default: return String(step || '?');
            }
        }

        function relNotNow(code) {
            switch (code) {
                case 'running': return t('rel.upd.no.running');
                case 'not_installed': return t('rel.upd.no.not_installed');
                case 'no_daemon': return t('rel.upd.no.no_daemon');
                case 'package_job': return t('rel.upd.no.package_job');
                case 'jump': return t('rel.upd.no.jump');
                case 'not_newest': return t('rel.upd.no.not_newest');
                case 'bad_version': return t('rel.upd.no.bad_version');
                case 'cannot_start': return t('rel.upd.no.cannot_start');
                case 'nothing_newer': return t('rel.upd.no.nothing_newer');
                default: return String(code || '?');
            }
        }

        // A command to type on the server, as code the reader can select.
        function relCommand(text) {
            const pre = relEl('pre', 'small p-2 border rounded mb-0');
            pre.append(relEl('code', '', text));
            return pre;
        }

        // How the last update ended, from the program's state file. The detail is the program's own English line.
        function relLastOutcome(last) {
            const said = { version: last.version || '?', from: last.from || '?', date: relDate(last.updated, true) || '?',
                step: relStepText(last.step), be: last.bootEnvironment || '?', work: last.work || '?' };
            let cls = 'alert-warning', text, command = '', detail = true;
            switch (last.state) {
                case 'done':
                    cls = 'alert-success'; text = t('rel.upd.done', said); detail = false;
                    if (last.work) command = 'daemoxcp-mail-update rollback';
                    break;
                case 'rolled_back':
                    if (last.command === 'rollback') { cls = 'alert-info'; text = t('rel.upd.rolledBackByHand', said); detail = false; break; }
                    text = t('rel.upd.rolledBack', said); command = 'daemoxcp-mail-update rollback --full ' + (last.work || '');
                    break;
                case 'failed':
                    // A way back asked at the terminal ends here too: there something may have changed already.
                    if (last.command === 'rollback') { text = t('rel.upd.backFailed', said); command = 'daemoxcp-mail-update status'; break; }
                    text = t('rel.upd.failed', said); break;
                case 'rollback_failed':
                    cls = 'alert-danger'; text = t('rel.upd.rollbackFailed', said);
                    command = 'daemoxcp-mail-update rollback --full ' + (last.work || '');
                    break;
                case 'interrupted':
                    cls = 'alert-danger'; text = t('rel.upd.interrupted', said); command = 'daemoxcp-mail-update status';
                    break;
                default: return null;
            }
            const box = relEl('div', 'alert ' + cls + ' mb-2');
            box.append(relEl('p', 'mb-1', text));
            if (last.state === 'done' && last.work) box.append(relEl('p', 'small mb-1', t('rel.upd.keptForBack', said)));
            if (command) box.append(relCommand(command));
            if (detail && last.message) {
                box.append(relEl('p', 'small mb-1 mt-2', t('rel.upd.detail')));
                box.append(relCommand(last.message));
            }
            return box;
        }

        // The steps, the ones done, the one in progress and the ones to do, each said in words too (r9).
        function relProgress(last) {
            const box = document.getElementById('relUpdate');
            if (!box || relShownStep === (last.step || '') + '|' + (last.version || '')) return;
            relShownStep = (last.step || '') + '|' + (last.version || '');
            box.replaceChildren();
            const wrap = relEl('div', 'border rounded p-3');
            wrap.append(relEl('p', 'fw-semibold mb-2', t('rel.upd.running', { version: last.version || '?', from: last.from || '?' })));
            const at = REL_STEPS.indexOf(last.step);
            const list = relEl('ol', 'list-unstyled mb-0');
            const steps = last.step === 'rollback' ? REL_STEPS.concat(['rollback']) : REL_STEPS;
            steps.forEach((step, i) => {
                const now = step === last.step, done = at >= 0 ? i < at : step !== 'rollback' && last.step === 'rollback';
                const li = relEl('li', 'mb-1' + (now ? ' fw-semibold' : done ? '' : ' text-muted'));
                const icon = relEl('i', 'fas me-2 ' + (now ? 'fa-spinner fa-spin' : done ? 'fa-check text-success' : 'fa-circle fa-2xs'));
                icon.setAttribute('aria-hidden', 'true');
                li.append(icon, relStepText(step), relEl('span', 'visually-hidden', ' (' + (now ? t('rel.upd.stepNow') : done ? t('rel.upd.stepDone') : t('rel.upd.stepNext')) + ')'));
                list.append(li);
            });
            wrap.append(list);
            box.append(wrap);
        }

        function relUpdateNote(text, cls) {
            const box = document.getElementById('relUpdate');
            if (!box) return;
            relShownStep = '';
            box.replaceChildren(relEl('p', 'mb-0 ' + (cls || 'text-muted'), text));
        }

        function relUpdateRender(release, u) {
            const box = document.getElementById('relUpdate');
            if (!box || !u) return;
            if (u.running && u.last) { relProgress(u.last); relPoll(); return; }
            relShownStep = '';
            box.replaceChildren();
            const last = u.last ? relLastOutcome(u.last) : null;
            if (last) box.append(last);
            if (!release || !release.newest) return;
            if (u.canInstall) {
                const button = relEl('button', 'btn btn-primary');
                panelIconText(button, 'fa-download', t('rel.upd.install', { version: release.newest.version }));
                button.type = 'button';
                button.id = 'relInstallButton';
                button.addEventListener('click', () => relInstall(release.newest.version, release.current));
                box.append(button, relEl('p', 'small text-muted mt-2 mb-0', t('rel.upd.what')));
            } else if (u.notNow && u.notNow !== 'nothing_newer') {
                box.append(relEl('p', 'small text-muted mb-0', relNotNow(u.notNow)));
            }
        }

        async function relInstall(version, current) {
            if (!await panelConfirm(t('rel.upd.confirm', { version: version }))) return;
            const button = document.getElementById('relInstallButton');
            if (button) button.disabled = true;
            const r = await updSend('panel_update_start', { version: version, confirm: 'INSTALL' });
            if (!r || !r.success) {
                const why = relNotNow(r && r.error);
                if (!button || !button.isConnected) { relUpdateNote(why, 'text-danger'); return; }
                // The button stays, the reason under it: "a package job is running" must leave something to press when
                // the job has finished, as in DaemoxCP Web. Until 31/12/2026 the reason took the button's place, and
                // only a reload of the page brought it back.
                button.disabled = false;
                let note = document.getElementById('relInstallRefused');
                if (!note) {
                    note = relEl('p', 'text-danger mt-2 mb-0');
                    note.id = 'relInstallRefused';
                    note.setAttribute('role', 'alert');
                    button.after(note);
                }
                const icon = relEl('i', 'fas fa-circle-exclamation me-2');
                icon.setAttribute('aria-hidden', 'true');
                note.replaceChildren(icon, why);
                return;
            }
            relProgress({ step: 'download', version: version, from: current });
            relPoll();
        }

        // While it runs the panel restarts and this session ends with it: the 401 is the page's to tell (head.html
        // would otherwise go to the sign-in page at once, without saying the panel is back).
        function relPoll() {
            window.panelUpdatePending = true;
            if (!relPollTimer) relPollTimer = panelRepeat(relPollOnce, 3000);
        }

        function relPollStop() {
            if (relPollTimer) clearInterval(relPollTimer);
            relPollTimer = null;
            window.panelUpdatePending = false;
        }

        // Straight with fetch, not updSend: a panel that is down, and one that is back without this session, are
        // told apart from the answer itself. One request at a time: a slow answer is not asked again over itself.
        async function relPollOnce() {
            if (relPollBusy) return;
            relPollBusy = true;
            try {
                let res;
                try {
                    res = await fetch('/api/updates', {
                        method: 'POST',
                        signal: AbortSignal.timeout(20000), // the panel stops while it answers: no answer ever comes on that connection
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ action: 'panel_update_status', csrf_token: document.getElementById('csrf_token').value })
                    });
                } catch (e) {
                    relUpdateNote(t('rel.upd.restarting'));
                    return;
                }
                if (res.status === 401 || res.status === 403) {
                    relPollStop();
                    // The page stays as it is until the administrator signs in again: the other requests of this page,
                    // refused too now, must not take it to the sign-in page before the note below is read.
                    window.panelUpdatePending = true;
                    relShownStep = '';
                    const box = document.getElementById('relUpdate');
                    const a = relEl('a', 'btn btn-primary btn-sm ms-2', t('rel.upd.signInButton'));
                    // The sign-in page brings back here afterwards, to the update's outcome (index.html, "then").
                    a.href = '/index?then=updates';
                    const p = relEl('p', 'mb-0', t('rel.upd.signIn'));
                    p.append(a);
                    box.replaceChildren(p);
                    return;
                }
                const u = res.ok ? await res.json().catch(() => null) : null;
                if (!u || !u.success) { relUpdateNote(t('rel.upd.restarting')); return; }
                if (u.running && u.last) { relProgress(u.last); return; }
                relPollStop();
                relLoad();
            } finally {
                relPollBusy = false;
            }
        }

        function relError(message) {
            const out = document.getElementById('relOutcome');
            if (!out) return;
            const said = relEl('p', 'small text-danger mb-2', t('rel.notRead', { error: message || '?' }));
            said.setAttribute('role', 'alert');
            out.replaceChildren(said);
        }

        async function relLoad() {
            const r = await updSend('panel_release');
            if (!r || !r.success) { relError(r && r.error); return; }
            relRender(r);
        }

        async function relCheckNow() {
            const button = document.getElementById('relCheckButton');
            const icon = document.getElementById('relCheckIcon');
            button.disabled = true;
            icon.className = 'fas fa-spinner fa-spin me-1';
            const out = document.getElementById('relOutcome');
            out.replaceChildren(relEl('p', 'small text-muted mb-2', t('rel.checking')));
            try {
                const r = await updSend('panel_release_check');
                // Without a repository the response is not the check's (a missing permission, the page's network).
                if (!r || !r.repository) { relError(r && r.error); return; }
                relRender(r, r.justChecked ? t('rel.justChecked') : (!r.success ? relReason(r) : ''));
            } finally {
                button.disabled = false;
                icon.className = 'fas fa-magnifying-glass me-1';
            }
        }

        async function relSetAuto(input) {
            const wanted = !!input.checked;
            input.disabled = true;
            const r = await updSend('panel_release_auto', { enabled: wanted });
            if (!r || !r.success) {
                input.checked = !wanted;
                input.disabled = false;
                document.getElementById('relAutoState').textContent = r && r.error ? r.error : t('rel.notRead', { error: '?' });
                return;
            }
            relRender(r);
        }

        document.addEventListener('DOMContentLoaded', () => { if (document.getElementById('panelRelease')) relLoad(); });
