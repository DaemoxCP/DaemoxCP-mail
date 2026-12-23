        // "Who can open this panel" (Settings): the administrator's addresses, the Cloudflare rule that lets in only those, ready
        // to copy, and the check of what everyone else gets (OutsideCheck, asked by the server through Cloudflare). The addresses
        // stay in the page: nothing is saved or sent. The same in DaemoxCP Web.

        let door = null, doorAddresses = [];

        // One address as the rule wants it: { ok: '198.51.100.7' }, or { error: a text's name }. An IPv6 address becomes its /64
        // network, because the address a home connection uses changes within it; an address of a home network (192.168...) is
        // refused: Cloudflare never sees it, and the rule would shut its owner out.
        function doorAddress(text) {
            const parts = String(text).trim().split('/');
            if (parts.length > 2 || (parts.length === 2 && !/^\d{1,3}$/.test(parts[1]))) return { error: 'bad' };
            const given = parts.length === 2 ? Number(parts[1]) : null;
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(parts[0])) {
                const n = parts[0].split('.').map(Number);
                if (n.some(x => x > 255) || (given !== null && given > 32)) return { error: 'bad' };
                if (n[0] === 0 || n[0] === 10 || n[0] === 127 || n[0] >= 224 || (n[0] === 172 && n[1] >= 16 && n[1] < 32) || (n[0] === 192 && n[1] === 168)
                    || (n[0] === 169 && n[1] === 254) || (n[0] === 100 && n[1] >= 64 && n[1] < 128)) return { error: 'home' };
                if (given !== null && given < 16) return { error: 'wide' };
                return { ok: n.join('.') + (given === null || given === 32 ? '' : '/' + given) };
            }
            if (!/^[0-9a-fA-F:]+$/.test(parts[0]) || parts[0].indexOf(':') < 0) return { error: 'bad' };
            let groups;
            try { groups = doorGroups(new URL('http://[' + parts[0] + ']/').hostname.slice(1, -1)); } catch (e) { return { error: 'bad' }; }
            if (given !== null && given > 128) return { error: 'bad' };
            if (groups[0] < 0x2000 || groups[0] > 0x3fff) return { error: 'home' };
            const prefix = given === null ? 64 : given;
            if (prefix < 32) return { error: 'wide' };
            const kept = groups.map((g, i) => { const bits = Math.max(0, Math.min(16, prefix - 16 * i)); return g & (0xffff << (16 - bits)) & 0xffff; });
            return { ok: new URL('http://[' + kept.map(g => g.toString(16)).join(':') + ']/').hostname.slice(1, -1) + (prefix === 128 ? '' : '/' + prefix) };
        }
        function doorGroups(address) {
            const half = address.split('::');
            const left = half[0] ? half[0].split(':') : [], right = half.length > 1 && half[1] ? half[1].split(':') : [];
            const middle = half.length > 1 ? new Array(8 - left.length - right.length).fill('0') : [];
            return left.concat(middle, right).map(g => parseInt(g, 16));
        }

        // The rule. With the port too: a browser writes it after the name when it is not 443.
        function doorRuleText(scope, name, port, addresses) {
            const mine = 'not ip.src in {' + addresses.join(' ') + '}';
            return scope === 'name' ? '(http.host in {"' + name + '" "' + name + ':' + port + '"} and ' + mine + ')' : '(' + mine + ')';
        }

        function doorError(name) {
            return ({ bad: t('door.error.bad'), home: t('door.error.home'), wide: t('door.error.wide'), twice: t('door.error.twice') })[name];
        }

        function doorDraw() {
            const list = document.getElementById('door-list');
            list.replaceChildren(...doorAddresses.map((a, i) => {
                const li = panelRebootEl('li', 'd-flex flex-wrap align-items-center gap-2 mb-1');
                li.append(panelRebootEl('code', 'text-break', a.value));
                if (a.here) li.append(panelRebootEl('span', 'badge bg-info text-dark', t('door.here')));
                const b = panelRebootEl('button', 'btn btn-sm btn-outline-danger');
                b.type = 'button';
                b.setAttribute('data-on-click', 'doorRemove(' + i + ')');
                panelIconText(b, 'fa-trash-can', t('door.remove'));
                b.setAttribute('aria-label', t('door.removeOne', { address: a.value }));
                li.append(b);
                return li;
            }));
            const scope = document.querySelector('input[name="door-scope"]:checked');
            const rule = document.getElementById('door-rule'), copy = document.getElementById('door-copy');
            const none = doorAddresses.length === 0;
            rule.textContent = none ? t('door.ruleNone') : doorRuleText(scope ? scope.value : 'domain', door.name, door.port, doorAddresses.map(a => a.value));
            copy.disabled = none;
            document.getElementById('door-without-you').hidden = none || doorAddresses.some(a => a.here);
        }

        // What the guide needs to know (GET), or what everyone else gets (POST, action check).
        async function doorApi(action) {
            try {
                const r = await fetch('/api/panel-door', action ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: action }) } : {});
                return await r.json();
            } catch (e) {
                return { success: false, error: t('common.networkError', { message: e.message }) };
            }
        }

        async function doorLoad() {
            const box = document.getElementById('door-body');
            if (!box) return;
            const r = await doorApi();
            if (panelRefused(r)) return;
            door = r;
            const here = doorAddress(r.address);
            doorAddresses = here.ok ? [{ value: here.ok, here: true }] : [];
            document.getElementById('door-scope-' + (r.shared ? 'name' : 'domain')).checked = true;
            document.getElementById('door-scope-name-label').textContent = t('door.scope.name', { name: r.name });
            document.getElementById('door-shared').hidden = !r.shared;
            document.getElementById('door-no-name').hidden = r.named;
            const v4 = r.server.find(a => a.indexOf(':') < 0) || (r.server[0] ? '[' + r.server[0] + ']' : '');
            document.getElementById('door-direct').hidden = !v4;
            document.getElementById('door-direct-command').textContent = 'curl -sk -m 8 -o /dev/null https://' + v4 + ':' + r.port + '/ && echo '
                + t('door.direct.open') + ' || echo ' + t('door.direct.closed');
            box.hidden = !r.named;
            doorDraw();
        }

        function doorAdd() {
            const input = document.getElementById('door-address'), error = document.getElementById('door-address-error');
            const a = doorAddress(input.value);
            const wrong = a.error || (doorAddresses.some(x => x.value === a.ok) ? 'twice' : '');
            error.textContent = wrong ? doorError(wrong) : '';
            input.setAttribute('aria-invalid', wrong ? 'true' : 'false');
            if (wrong) { input.focus(); return; }
            doorAddresses.push({ value: a.ok, here: door && doorAddress(door.address).ok === a.ok });
            input.value = '';
            doorDraw();
            input.focus();
        }

        async function doorCopy() {
            const rule = document.getElementById('door-rule'), said = document.getElementById('door-copied');
            try {
                await navigator.clipboard.writeText(rule.textContent);
                said.textContent = t('door.copied');
            } catch (e) {
                // Without permission for the clipboard: it is selected, and copied by hand.
                window.getSelection().selectAllChildren(rule);
                said.textContent = t('door.copyFailed');
            }
        }

        async function doorCheck() {
            const box = document.getElementById('door-result');
            const wait = panelRebootEl('p', 'mb-3');
            const spin = panelRebootEl('i', 'fas fa-spinner fa-spin me-1');
            spin.setAttribute('aria-hidden', 'true');
            wait.append(spin, document.createTextNode(t('door.checking')));
            box.replaceChildren(wait);
            const r = await doorApi('check');
            box.replaceChildren();
            if (panelRefused(r)) return;
            box.replaceChildren(checkNotice(r.state, r.text, r.fix));
        }

        function doorRemove(index) {
            doorAddresses.splice(index, 1);
            doorDraw();
            document.getElementById('door-address').focus();
        }

        function doorKey(event) {
            if (event.key === 'Enter') { event.preventDefault(); doorAdd(); }
        }
