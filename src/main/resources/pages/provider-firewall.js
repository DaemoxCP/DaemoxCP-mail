
        // ---------- The provider's firewall (finding 245) ----------
        // The rules to create in the provider's firewall, from this server's real ports. The port of a name that goes
        // through Cloudflare's proxy (panel, webmail) is for Cloudflare's addresses: their official list, ready to
        // paste. "I've added it" remembers its fingerprint: when Cloudflare changes the list, this card and Diagnostics
        // say so until it is confirmed again. Without the proxy there is no list, and no button. Who has a provider without
        // a firewall says it, and there is nothing to create: pf, on this server, does the work.
        let pfwFingerprint = '', pfwNoFirewall = false;

        function pfwPorts(list) { return (list || []).join(', '); }

        // The panel's port and the webmail's, in one row when they are for the same addresses.
        function pfwWebRows(web) {
            const panel = web.panel, webmail = web.webmail;
            const sources = d => t({ cloudflare: 'pfw.srcCloudflare', yours: 'pfw.srcYours', everyone: 'pfw.srcAny' }[d.from] || 'pfw.srcUnknown',
                { name: d.name });
            if (panel && webmail && panel.from === 'cloudflare' && webmail.from === 'cloudflare') return [[t('pfw.rowWeb'),
                pfwPorts([...new Set([panel.port, webmail.port])]), sources(panel)]];
            return [[t('pfw.rowPanel'), panel], [t('pfw.rowWebmail'), webmail]].filter(x => x[1]).map(x => [x[0], String(x[1].port), sources(x[1])]);
        }

        async function pfwLoad() {
            const state = document.getElementById('pfw-state');
            if (!state) return;
            state.innerHTML = '<span class="small text-muted"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>'
                + escHtml(t('pfw.loading')) + '</span>';
            const r = await updApi('provider_firewall');
            const rules = r.rules || {};
            const body = document.getElementById('pfw-rules');
            const row = (what, ports, sources, plain) => '<tr><th scope="row" class="fw-normal">' + escHtml(what) + '</th><td>'
                + (plain ? escHtml(ports) : '<code>' + escHtml(ports) + '</code>') + '</td><td>' + escHtml(sources) + '</td></tr>';
            // ICMP: no port. Without this rule the Hetzner Cloud firewall drops every ping, over IPv4 and IPv6
            // (seen on the production server): there is no way to check whether the server is reachable, and IPv6
            // lacks its service messages. It opens no service.
            body.innerHTML = row(t('pfw.rowSsh'), pfwPorts(rules.ssh), t('pfw.srcYourIp'))
                + row(t(rules.pop3 ? 'pfw.rowMailPop3' : 'pfw.rowMail'), pfwPorts(rules.open), t('pfw.srcAny'))
                + pfwWebRows(rules.web || {}).map(x => row(...x)).join('')
                + row(t('pfw.rowIcmp'), t('pfw.icmpPorts'), t('pfw.srcAny'), true);
            document.getElementById('pfw-cloudflare').hidden = r.state === 'direct';
            pfwNoFirewall = r.state === 'none';
            document.getElementById('pfw-todo').hidden = pfwNoFirewall;
            const none = document.getElementById('pfw-none');
            none.querySelector('span').textContent = t(pfwNoFirewall ? 'pfw.noneBack' : 'pfw.none');
            none.querySelector('i').className = 'fas me-1 ' + (pfwNoFirewall ? 'fa-shield-halved' : 'fa-ban');
            none.disabled = !r.success;
            const list = document.getElementById('pfw-list');
            list.value = r.commaList || '';
            pfwFingerprint = r.fingerprint || '';
            document.getElementById('pfw-ack').disabled = !pfwFingerprint || r.state === 'current';
            const said = r.at || (r.acknowledged && r.acknowledged.at);
            const at = said ? new Date(said).toLocaleString(window.I18N_LANG) : '';
            const box = (cls, icon, text) => '<div class="alert alert-' + cls + ' py-2 small mb-2"><i class="fas ' + icon
                + ' me-1" aria-hidden="true"></i>' + escHtml(text) + '</div>';
            if (r.state === 'current') state.innerHTML = box('success', 'fa-circle-check', t('pfw.stCurrent', { date: at }));
            else if (r.state === 'changed') state.innerHTML = box('warning', 'fa-triangle-exclamation', t('pfw.stChanged', { date: at }));
            else if (r.state === 'never') state.innerHTML = box('info', 'fa-circle-right', t('pfw.stNever'));
            else if (r.state === 'none') state.innerHTML = box('info', 'fa-circle-info', t('pfw.stNone', { date: at }));
            else if (r.state === 'direct') state.innerHTML = box('info', 'fa-circle-info', t('pfw.stDirect'));
            else state.innerHTML = box('secondary', 'fa-circle-question', r.error || t('pfw.downloadFailed'));
        }

        async function pfwCopy() {
            const list = document.getElementById('pfw-list');
            try {
                await navigator.clipboard.writeText(list.value);
                panelSay('success', t('pfw.copied'));
            } catch (e) {
                list.focus();
                list.select();
                panelSay('warning', t('pfw.copyByHand'));
            }
        }

        async function pfwAck() {
            if (!pfwFingerprint) return;
            if (!await updConfirm(t('pfw.ackConfirm'), t('pfw.ackGo'))) return;
            pfwSave({ fingerprint: pfwFingerprint }, 'pfw.saved');
        }

        // The provider has no firewall; or it has one after all, and the rules are to create.
        async function pfwNone() {
            const none = !pfwNoFirewall;
            if (none && !await updConfirm(t('pfw.noneConfirm'), t('pfw.ackGo'))) return;
            pfwSave({ none: none }, none ? 'pfw.savedNone' : 'pfw.savedBack');
        }

        async function pfwSave(what, done) {
            const el = document.getElementById('pfw-outcome');
            el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('pfw.saving'));
            const r = await updApi('provider_firewall_ack', Object.assign({ confirm: 'UPDATED' }, what));
            el.innerHTML = '<div class="alert alert-' + (r.success ? 'success' : 'danger') + ' py-2 small mb-0">'
                + escHtml(r.success ? t(done) : (r.error || t('pfw.notSaved'))) + '</div>';
            pfwLoad();
        }

        document.addEventListener('DOMContentLoaded', pfwLoad);
