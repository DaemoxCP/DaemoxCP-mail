
        // ---------- Who the panel recognizes as Cloudflare (CloudflareRanges) and the panel's port (PfPolicy) ----------
        // The list in use is always drawn: it is what the panel trusts now, and reading it needs no network. When a
        // check fails or is refused, it is the list that stays, so it is needed most then.

        // A group of ranges, one badge each.
        function cfList(title, entries, cls) {
            if (!entries || !entries.length) return '';
            const badge = 'badge bg-' + cls + (cls === 'warning' ? ' text-dark' : '');
            return '<div class="small fw-bold mt-2 mb-1">' + escHtml(title) + '</div><div class="mb-1">'
                 + entries.map(c => '<span class="' + badge + ' me-1 mb-1">' + escHtml(c) + '</span>').join('') + '</div>';
        }

        // An instant of the server (UTC, ISO 8601) in the page's language.
        function cfWhen(iso) {
            const d = new Date(iso || '');
            return isNaN(d.getTime()) ? String(iso || '') : d.toLocaleString(document.documentElement.lang || undefined);
        }

        // Where the list in use comes from: Cloudflare's official lists (and when), or the ranges compiled into the panel.
        function cfSource(r) {
            return r.source === 'cloudflare.com' && r.updatedAt
                ? t('cfi.fromCloudflare.html', { date: escHtml(cfWhen(r.updatedAt)) })
                : t('cfi.builtIn.html', { date: escHtml(r.builtInOn || '?') });
        }

        // Every text with its key written in full: that is how I18nTest finds them in both languages.
        function cfRefusal(code) {
            const family = String(code || '').endsWith('v6') ? 'IPv6' : 'IPv4';
            switch (String(code || '').replace(/_v[46]$/, '')) {
                case 'too_few': return t('cfi.refused.tooFew', { family: family });
                case 'invalid': return t('cfi.refused.invalid', { family: family });
                case 'too_wide': return t('cfi.refused.tooWide', { family: family });
                case 'half_gone': return t('cfi.refused.halfGone', { family: family });
                default: return String(code || '');
            }
        }

        // Why the lists could not be read: a code with its details (CloudflareRanges.download).
        function cfError(l) {
            const v = { url: l.url || '', status: l.status, valid: l.valid, detail: l.detail || '' };
            switch (l.error) {
                case 'status': return t('cfi.error.status', v);
                case 'few': return t('cfi.error.few', v);
                case 'network': return t('cfi.error.network', v);
                default: return String(l.error || '?');
            }
        }

        // The last check, in a line: when, and whether it could not read the lists or did not take them.
        function cfLast(l) {
            if (!l) return '<p class="small text-muted mb-2">' + escHtml(t('cfi.neverChecked')) + '</p>';
            const date = cfWhen(l.checkedAt);
            if (l.refused) return '<div class="alert alert-warning py-2 small mb-2"><i class="fas fa-hand me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.refused', { date: date, reason: cfRefusal(l.refused) })) + '</div>';
            if (l.ok === false) return '<div class="alert alert-secondary py-2 small mb-2"><i class="fas fa-circle-question me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.unread', { date: date, error: cfError(l) })) + '</div>';
            return '<p class="small text-muted mb-2">' + escHtml(t('cfi.checked', { date: date })) + '</p>';
        }

        // What the last check added and removed, family by family.
        function cfChanges(l) {
            if (!l || !l.v4 || !l.v6) return '';
            return cfList(t('cfi.added', { family: 'IPv4' }), l.v4.added, 'success')
                 + cfList(t('cfi.added', { family: 'IPv6' }), l.v6.added, 'success')
                 + cfList(t('cfi.removed', { family: 'IPv4' }), l.v4.removed, 'warning')
                 + cfList(t('cfi.removed', { family: 'IPv6' }), l.v6.removed, 'warning');
        }

        // Lists kept aside because more than half of a family would go: what they change, and the button to take them.
        function cfPending(r) {
            if (!r.pending) return '';
            return cfChanges(r.last)
                 + '<div class="alert alert-info py-2 small mb-2"><p class="mb-2">' + escHtml(t('cfi.pending')) + '</p>'
                 + '<button type="button" class="btn btn-sm btn-warning" data-on-click="cfAccept()">'
                 + '<i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('cfi.take')) + '</button></div>';
        }

        // The list in use, the addresses it comes from, and how an address is matched.
        function cfLists(r) {
            return '<p class="small text-muted mb-2">' + cfSource(r) + '</p>'
                 + cfList('Cloudflare IPv4' + ' (' + (r.v4 || []).length + ')', r.v4, 'secondary')
                 + cfList('Cloudflare IPv6' + ' (' + (r.v6 || []).length + ')', r.v6, 'secondary')
                 + '<p class="small text-muted mt-2 mb-1">' + t('cfi.sources.html', { url4: escHtml(r.urlV4 || ''), url6: escHtml(r.urlV6 || '') }) + '</p>'
                 + '<p class="small text-muted mb-0">' + t('cfi.bitwise.html') + '</p>';
        }

        // The panel's port: only from Cloudflare, open because its name does not go through Cloudflare, or open by choice.
        function panelPortRender(pp) {
            const state = document.getElementById('panel-port-state');
            const input = document.getElementById('panel-port-cloudflare');
            if (!state || !input || !pp) return;
            const v = { port: pp.port, name: pp.name || '?' };
            state.textContent = pp.from === 'everyone' ? t('cfi.panelPort.everyone', v)
                : pp.cloudflareOnly ? t('cfi.panelPort.cloudflare', v)
                : pp.resolved === false ? t('cfi.panelPort.unresolved', v)
                : !pp.viaCloudflare ? t('cfi.panelPort.notVia', v)
                : t('cfi.panelPort.notWritten', v);
            state.className = 'small mb-2 ' + (pp.cloudflareOnly ? 'text-success' : pp.from === 'everyone' ? 'text-warning-emphasis' : 'text-muted');
            input.checked = pp.from !== 'everyone';
            input.disabled = false;
        }

        async function panelPortSet(input) {
            const wanted = input.checked ? 'cloudflare' : 'everyone';
            input.disabled = true;
            const r = await updApi('panel_port_from', { from: wanted });
            if (!r || !r.success) {
                input.checked = !input.checked;
                input.disabled = false;
                document.getElementById('panel-port-state').textContent = (r && r.error) || t('cfi.failed');
                return;
            }
            panelPortRender(r);
        }

        // The list in use, without the network: when the page opens.
        async function cfStatus() {
            const el = document.getElementById('cf-body');
            const r = await updApi('cf_intervals');
            if (!r || !r.success) {
                el.innerHTML = '<div class="alert alert-secondary py-2 small mb-0">' + escHtml((r && r.error) || t('cfi.failed')) + '</div>';
                return;
            }
            panelPortRender(r.panelPort);
            el.innerHTML = cfLast(r.last) + cfBehind(r) + cfPending(r) + cfLists(r);
        }

        // The new list taken: whether pf and nginx go by it too.
        function cfInForce(r) {
            return r.behind ? '' : ' ' + escHtml(t('cfi.inForce'));
        }

        // pf or nginx did not take the list: said until they have it.
        function cfBehind(r) {
            return r.behind ? '<div class="alert alert-warning py-2 small mb-2" role="alert"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.behind', { what: r.behind })) + '</div>' : '';
        }

        // The lists kept aside, taken after a person has looked at them (a recent confirmation, the audit log).
        async function cfAccept() {
            if (!await panelConfirmDanger(t('cfi.takeConfirm'))) return;
            const el = document.getElementById('cf-body');
            const r = await updApi('cf_accept');
            if (!r || !r.success) {
                el.insertAdjacentHTML('afterbegin', '<div class="alert alert-danger py-2 small mb-2" role="alert">'
                    + escHtml((r && r.error) || t('cfi.failed')) + '</div>');
                return;
            }
            panelPortRender(r.panelPort);
            const l = r.last || {};
            el.innerHTML = '<div class="alert alert-success py-2 small mb-2" role="status"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.taken', { added: l.v4.added.length + l.v6.added.length, removed: l.v4.removed.length + l.v6.removed.length })) + cfInForce(r) + '</div>' + cfBehind(r)
                + cfChanges(l) + cfLists(r);
        }

        // "Check now": the official lists downloaded and, if they pass the checks, taken (at most once a minute).
        async function cfCheck() {
            const el = document.getElementById('cf-body');
            el.innerHTML = '<span class="small"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('cfi.downloading')) + '</span>';
            const r = await updApi('cf_check');
            if (!r || !r.success) {
                el.innerHTML = '<div class="alert alert-secondary py-2 small mb-0">' + escHtml((r && r.error) || t('cfi.failed')) + '</div>';
                return;
            }
            panelPortRender(r.panelPort);
            const l = r.last || {};
            let head;
            if (r.justChecked) head = '<p class="small text-muted mb-2">' + escHtml(t('cfi.justChecked')) + '</p>' + cfLast(r.last);
            else if (l.ok === false || l.refused) head = cfLast(l);
            else if (r.changed) head = '<div class="alert alert-success py-2 small mb-2"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.updated', { added: l.v4.added.length + l.v6.added.length, removed: l.v4.removed.length + l.v6.removed.length })) + cfInForce(r) + '</div>';
            else head = '<div class="alert alert-success py-2 small mb-2"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>'
                + escHtml(t('cfi.unchanged')) + '</div>';
            el.innerHTML = head + cfBehind(r) + (r.pending ? cfPending(r) : r.justChecked ? '' : cfChanges(l)) + cfLists(r);
        }

        document.addEventListener('DOMContentLoaded', () => {
            if (!document.getElementById('cf-body')) return;
            const input = document.getElementById('panel-port-cloudflare');
            if (input) input.addEventListener('change', () => panelPortSet(input));
            cfStatus();
        });
