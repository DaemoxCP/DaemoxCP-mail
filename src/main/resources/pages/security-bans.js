        // Who is banned, by whom and until when; a ban by hand for as long as one chooses (28/12/2026). What the server
        // said last:
        let bansState = { bans: [], notRead: [], strange: [] };
        // Something was changed here: the list is drawn again whatever has the focus.
        let bansChanged = true;

        function banEl(id) { return document.getElementById(id); }

        function banSaid(id, text) {
            banEl(id).textContent = text || '';
            banEl(id).hidden = !text;
        }

        function bansLoad() {
            return fetch('/api/fail2ban?action=banned').then(r => r.json()).then(data => {
                if (!data.success) throw new Error(data.error || data.message || t('common.unknownError'));
                bansState = data;
                bansWarnings();
                banSshShow();
                // Read again every minute by itself: never under the hands of whoever is on a button of the list.
                if (bansChanged || !banEl('bansBody').contains(document.activeElement)) bansShow();
                bansChanged = false;
            }).catch(e => {
                banEl('bansCount').textContent = '-';
                banSaid('bansNotRead', t('common.error', { message: e.message }));
            });
        }

        // ---------- a time in words ----------

        // The two largest units of a time: "1 hour 30 minutes", "2 days".
        function banSpan(seconds) {
            let left = Math.max(0, Math.round(seconds));
            const out = [];
            [[86400, n => tn('securityPage.span.days', n)], [3600, n => tn('securityPage.span.hours', n)],
                [60, n => tn('securityPage.span.minutes', n)], [1, n => tn('securityPage.span.seconds', n)]].forEach(function (u) {
                const n = Math.floor(left / u[0]);
                if (n && out.length < 2) { out.push(u[1](n)); left -= n * u[0]; }
                else if (out.length) out.push('');
            });
            return out.filter(Boolean).join(' ') || tn('securityPage.span.seconds', 0);
        }

        function banUntil(ban) {
            if (!ban.until) return t('securityPage.forEver');
            const left = (new Date(ban.until) - new Date(bansState.now)) / 1000;
            return t('securityPage.untilValue', { date: panelDateTime(ban.until), left: left > 0 ? banSpan(Math.max(60, left)) : banSpan(0) });
        }

        // ---------- what stands in the way ----------

        function bansWarnings() {
            const s = bansState, say = [];
            if (s.ipfw) say.push(t('securityPage.warn.ipfw'));
            // Their rules are in a file the panel does not write: no button of this page can put the lines there
            else if (s.theirFile && !(s.pf && s.rule)) say.push(t('securityPage.warn.theirFile', { file: s.theirFile, table: s.table }));
            else if (!s.pf) say.push(t('securityPage.warn.pfOff'));
            else if (!s.rule) say.push(t('securityPage.warn.noRule', { table: s.table }));
            if (!s.installed) say.push(t('securityPage.warn.notInstalled'));
            else if (!s.running) say.push(s.refused ? t('securityPage.warn.refused', { said: s.refused }) : t('securityPage.warn.stopped'));
            if (s.strange.length) say.push(t('securityPage.warn.strange', { file: s.file, lines: s.strange.join(' / ') }));
            banEl('bansWarnings').replaceChildren(...say.map(function (text) {
                const p = panelRebootEl('div', 'alert alert-warning py-2');
                panelIconText(p, 'fa-triangle-exclamation', text);
                return p;
            }));
        }

        // ---------- what a ban closes ----------

        function banSshShow() {
            const g = bansState.guard, go = banEl('banSshGo');
            go.hidden = g.ssh === 'other';
            if (g.ssh === 'other') {
                banEl('banSsh').textContent = g.jail && g.action ? t('securityPage.ssh.handmade', { file: g.file, line: g.action }) : t('securityPage.ssh.noJail', { file: g.file });
                return;
            }
            const open = g.ssh === 'open', ports = (open ? g.leftOpen : g.sshPorts).join(', ');
            const moved = open && g.sshPorts.some(function (p) { return !g.leftOpen.includes(p); });
            banEl('banSsh').textContent = moved ? t('securityPage.ssh.moved', { open: ports, now: g.sshPorts.join(', ') })
                : open ? t('securityPage.ssh.open', { ports: ports }) : t('securityPage.ssh.closed', { ports: ports });
            panelIconText(go, open && !moved ? 'fa-lock' : 'fa-lock-open', moved ? t('securityPage.ssh.follow') : open ? t('securityPage.ssh.close') : t('securityPage.ssh.leave'));
            go.dataset.closed = String(open && !moved);
        }

        async function banSshChange() {
            const go = banEl('banSshGo'), closed = go.dataset.closed === 'true';
            if (!await panelConfirm(t(closed ? 'securityPage.ssh.confirmClose' : 'securityPage.ssh.confirmLeave'))) return;
            go.disabled = true;
            try {
                const d = await banAsk({ action: 'ban_ssh', closed: closed });
                if (!panelRefused(d)) panelSay('success', t('securityPage.ssh.saved'));
            } catch (e) {
                panelSay('danger', t('common.networkError', { message: e.message }));
            } finally {
                go.disabled = false;
            }
            loadStatus();
        }

        // ---------- the list ----------

        function banCell(label, ...content) {
            const td = panelRebootEl('td');
            td.dataset.label = label;
            td.append(...content);
            return td;
        }

        function banButton(cls, icon, text, call, address) {
            const b = panelRebootEl('button', 'btn btn-sm ' + cls);
            b.type = 'button';
            b.dataset.address = address;
            b.setAttribute('data-on-click', call + '(this.dataset.address)');
            panelIconText(b, icon, text);
            b.append(panelRebootEl('span', 'visually-hidden', ' ' + address));
            return b;
        }

        function bansShow() {
            const bans = bansState.bans, notRead = bansState.notRead;
            banEl('bansCount').textContent = String(bans.length);
            banSaid('bansNotRead', notRead.length ? t('securityPage.bans.notRead', { jails: notRead.join(', ') }) : '');
            if (!bans.length) {
                const td = panelRebootEl('td', 'text-muted', t(notRead.length ? 'securityPage.bans.unknown' : 'securityPage.bans.nobody'));
                td.colSpan = 4;
                const tr = panelRebootEl('tr');
                tr.append(td);
                banEl('bansBody').replaceChildren(tr);
                return;
            }
            banEl('bansBody').replaceChildren(...bans.map(function (ban) {
                const tr = panelRebootEl('tr'), address = panelRebootEl('th');
                address.scope = 'row';
                address.dataset.label = t('securityPage.address');
                address.append(panelRebootEl('span', 'ip-badge', ban.address));
                const by = [panelRebootEl('span', '', ban.jail ? t('securityPage.byJail', { jail: ban.jail }) : t('securityPage.byHand'))];
                if (ban.note) by.push(panelRebootEl('div', 'small text-muted text-long', ban.note));
                if (ban.since) by.push(panelRebootEl('div', 'small text-muted', t('securityPage.since', { date: panelDateTime(ban.since) })));
                const buttons = panelRebootEl('div', 'd-flex flex-wrap gap-2');
                buttons.append(banButton('btn-outline-secondary', 'fa-stopwatch', t('securityPage.change'), 'banAgain', ban.address),
                    banButton('btn-outline-success', 'fa-unlock', t('securityPage.unban'), 'banEnd', ban.address),
                    banButton('btn-outline-secondary', 'fa-circle-info', t('sec.ipInfo'), 'banWho', ban.address));
                tr.append(address, banCell(t('securityPage.by'), ...by), banCell(t('securityPage.until'), banUntil(ban)), banCell(t('home.colActions'), buttons));
                return tr;
            }));
        }

        // Of a network, whose it is: its first address says it.
        function banWho(address) { showIpInfo(address.split('/')[0]); }

        // ---------- by hand ----------

        function banUnitChanged() { banEl('banNumber').disabled = banEl('banUnit').value === '0'; }

        function banFits(input) { return input.value !== '' && !input.validity.patternMismatch && !input.validity.tooLong; }

        function banAsk(body) {
            return fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            }).then(r => r.json());
        }

        async function banAdd() {
            const address = banEl('banAddress'), note = banEl('banNote'), unit = Number(banEl('banUnit').value), many = banEl('banNumber').value;
            banSaid('banError', '');
            if (!banFits(address)) { banSaid('banError', t('server.guard.address.address')); address.focus(); return; }
            if (note.value && !banFits(note)) { banSaid('banError', t('server.guard.note')); note.focus(); return; }
            if (unit && !(/^[0-9]{1,8}$/.test(many) && Number(many) > 0)) { banSaid('banError', t('server.guard.lasts')); banEl('banNumber').focus(); return; }
            const seconds = unit * Number(many);
            if (!await panelConfirmDanger(t(seconds ? 'securityPage.confirmBan' : 'securityPage.confirmBanForEver', { address: address.value, time: banSpan(seconds) }))) return;
            banEl('banGo').disabled = true;
            try {
                const d = await banAsk({ action: 'ban_add', address: address.value, seconds: seconds, note: note.value });
                if (!d.success) { banSaid('banError', d.error || d.message || t('common.errorShort')); return; }
                panelSay('success', t('securityPage.banned', { address: d.address }));
                banEl('banForm').reset();
                banUnitChanged();
                bansChanged = true;
                loadStatus();
            } catch (e) {
                banSaid('banError', t('common.networkError', { message: e.message }));
            } finally {
                banEl('banGo').disabled = false;
            }
        }

        // Another time for an address of the list: the form with it, ready.
        function banAgain(address) {
            const ban = bansState.bans.find(function (b) { return b.address === address; });
            banEl('banAddress').value = address;
            banEl('banNote').value = ban && ban.note || '';
            banEl('banForm').scrollIntoView({ block: 'center', behavior: panelScrollBehavior() });
            (banEl('banUnit').value === '0' ? banEl('banUnit') : banEl('banNumber')).focus({ preventScroll: true });
        }

        async function banEnd(address) {
            if (!await panelConfirm(t('securityPage.confirmUnban', { address: address }))) return;
            try {
                const d = await banAsk({ action: 'ban_remove', address: address });
                if (!panelRefused(d)) panelSay(d.still ? 'warning' : 'success', d.still || t('securityPage.unbanned', { address: address }));
            } catch (e) {
                panelSay('danger', t('common.networkError', { message: e.message }));
            }
            bansChanged = true;
            loadStatus();
        }

