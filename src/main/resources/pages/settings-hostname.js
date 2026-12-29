        // ========== IPv4 and IPv6 (IpFamily) ==========

        function ipfName(k) {
            switch (k) {
                case 'ipv4': return t('set.ipfV4');
                case 'ipv6': return t('set.ipfV6');
                case 'ipv6out': return t('set.ipfOut6');
                default: return t('set.ipfBoth');
            }
        }

        function ipfSay(text, kind) {
            const el = document.getElementById('ipfStatus');
            el.className = 'small mb-2 text-' + kind;
            el.textContent = text;
        }

        function ipfLock(locked) {
            document.querySelectorAll('input[name="ipFamily"]').forEach(r => { r.disabled = locked; });
            document.getElementById('ipfApply').disabled = locked;
        }

        function ipfShow(d) {
            const current = d.chosen || d.effective;
            document.querySelectorAll('input[name="ipFamily"]').forEach(r => { r.checked = r.value === current; });
        }

        function ipfLoad() {
            fetch('/api/ip-family').then(r => r.json()).then(d => {
                if (!d.success) { ipfSay(d.error || t('set.ipfFailed', { e: '' }), 'danger'); return; }
                ipfShow(d);
                ipfLock(false);
                ipfSay((d.chosen ? t('set.ipfChosen', { f: ipfName(d.chosen) }) : t('set.ipfNotChosen', { f: ipfName(d.effective) })) + (d.byHand ? ' ' + t('set.ipfByHand') : ''), 'muted');
            }).catch(() => ipfSay(t('set.ipfFailed', { e: '' }), 'danger'));
        }

        function ipfCancel() {
            document.getElementById('ipfWarnings').classList.add('d-none');
            ipfLock(false);
            ipfLoad();
        }

        function ipfApply(confirmed) {
            const r = document.querySelector('input[name="ipFamily"]:checked');
            if (!r) return;
            const want = r.value;
            ipfLock(true);
            document.getElementById('ipfWarnings').classList.add('d-none');
            ipfSay(t('set.ipfApplying'), 'muted');
            fetch('/api/ip-family', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ family: want, confirmed: confirmed, csrf_token: csrfToken })
            }).then(r => r.json()).then(d => {
                if (d.confirm) {
                    const list = document.getElementById('ipfWarningList');
                    list.replaceChildren();
                    (d.warnings || []).forEach(w => { const li = document.createElement('li'); li.textContent = w; list.appendChild(li); });
                    document.getElementById('ipfWarnings').classList.remove('d-none');
                    ipfSay('', 'muted');
                    return;
                }
                ipfLock(false);
                if (d.success) { ipfShow({ chosen: want }); ipfSay(t('set.ipfDone', { f: ipfName(want) }), 'success'); }
                else { ipfShow({ effective: d.effective }); ipfSay(t('set.ipfFailed', { e: d.error || '' }), 'danger'); }
            }).catch(() => { ipfLock(false); ipfSay(t('set.ipfFailed', { e: '' }), 'danger'); });
        }

        // ========== POP3 ==========

        function pop3Say(text, kind) {
            const el = document.getElementById('pop3Status');
            el.className = 'small mb-2 text-' + kind;
            el.textContent = text;
        }

        function pop3Load() {
            fetch('/api/pop3').then(r => r.json()).then(d => {
                const sw = document.getElementById('pop3Switch');
                if (!d.success) { pop3Say(d.error || t('set.pop3Failed'), 'danger'); return; }
                sw.checked = !!d.enabled;
                sw.disabled = false;
                pop3Say(d.enabled ? t('set.pop3On') : t('set.pop3Off'), 'muted');
            }).catch(() => pop3Say(t('set.pop3Failed'), 'danger'));
        }

        function pop3Toggle() {
            const sw = document.getElementById('pop3Switch');
            const want = sw.checked;
            sw.disabled = true;
            pop3Say(t('set.pop3Applying'), 'muted');
            fetch('/api/pop3', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ enabled: want, csrf_token: csrfToken })
            }).then(r => r.json()).then(d => {
                sw.disabled = false;
                sw.checked = d.success ? !!d.enabled : !want;
                if (d.success) pop3Say(d.enabled ? t('set.pop3On') : t('set.pop3Off'), 'success');
                else pop3Say(d.error || t('set.pop3Failed'), 'danger');
            }).catch(() => {
                sw.disabled = false;
                sw.checked = !want;
                pop3Say(t('set.pop3Failed'), 'danger');
            });
        }

        // ========== HOSTNAME CHANGE FUNCTIONS ==========

        let hostnameChangeData = null;

        function checkHostnameConsistency() {
            fetch('/api/hostname')
                .then(r => r.json())
                .then(data => {
                    if (!data.success) return;
                    const div = document.getElementById('hostnameConsistency');
                    if (!data.consistent && data.sqlite_hostname) {
                        div.style.display = 'block';
                        div.innerHTML = '<div class="alert alert-warning alert-sm py-1 px-2 mb-0">' +
                            '<i class="fas fa-exclamation-triangle me-1" aria-hidden="true"></i>' +
                            '<small>' + escHtml(t('set.hostnameMismatch')) + '</small></div>';
                    } else {
                        div.style.display = 'none';
                    }
                });
        }

        // A status icon with its meaning for those who cannot see it.
        function setMark(icon, text) {
            return '<i class="fas fa-' + icon + '" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(text) + '</span>';
        }

        function openChangeHostname() {
            // Reset to step 1
            document.getElementById('hostnameStep1').style.display = 'block';
            document.getElementById('hostnameStep2').style.display = 'none';
            document.getElementById('hostnameStep3').style.display = 'none';

            // Load current state
            fetch('/api/hostname')
                .then(r => r.json())
                .then(data => {
                    if (!data.success) return;

                    const setCell = (id, val) => {
                        const el = document.getElementById(id);
                        el.textContent = val || t('server.notConfigured');
                    };
                    const setIcon = (id, val, ref) => {
                        const el = document.getElementById(id);
                        if (!val || !ref) {
                            el.innerHTML = setMark('minus text-muted', t('set.na'));
                        } else if (val === ref) {
                            el.innerHTML = setMark('check-circle text-success', t('set.aligned'));
                        } else {
                            el.innerHTML = setMark('times-circle text-danger', t('set.notAligned'));
                        }
                    };

                    const ref = data.sqlite_hostname || data.mysql_hostname || '';
                    setCell('hsCurSqlite', data.sqlite_hostname);
                    setCell('hsCurMysql', data.mysql_hostname);
                    setCell('hsCurPostfix', data.postfix_hostname);
                    setCell('hsCurSsl', data.ssl_cn || data.ssl_hostname || t('set.na'));

                    setIcon('hsCurSqliteIcon', data.sqlite_hostname, ref);
                    setIcon('hsCurMysqlIcon', data.mysql_hostname, ref);
                    setIcon('hsCurPostfixIcon', data.postfix_hostname, ref || data.postfix_hostname);
                    // SSL: compare with ref
                    const sslVal = data.ssl_cn || data.ssl_hostname || '';
                    if (sslVal && ref && sslVal === ref) {
                        document.getElementById('hsCurSslIcon').innerHTML = setMark('check-circle text-success', t('set.aligned'));
                    } else if (sslVal) {
                        document.getElementById('hsCurSslIcon').innerHTML = setMark('exclamation-circle text-warning', t('set.sslDiffers'));
                    } else {
                        document.getElementById('hsCurSslIcon').innerHTML = setMark('minus text-muted', t('set.na'));
                    }

                    // Pre-fill with current hostname
                    document.getElementById('newHostnameInput').value = ref;
                });

            new bootstrap.Modal(document.getElementById('changeHostnameModal')).show();
        }

        async function executeHostnameChange() {
            const newHostname = document.getElementById('newHostnameInput').value.trim().toLowerCase();
            if (!newHostname || !newHostname.includes('.')) {
                panelSay('warning', t('set.needHostname'));
                return;
            }

            const currentHostname = document.getElementById('mailHostnameDisplay').textContent.trim();
            if (newHostname === currentHostname) {
                if (!await panelConfirm(t('set.confirmRealignHost'))) return;
            } else {
                if (!await panelConfirm(t('set.confirmChangeHost', { from: currentHostname, to: newHostname }))) return;
            }

            // Show progress
            document.getElementById('hostnameStep1').style.display = 'none';
            document.getElementById('hostnameStep2').style.display = 'block';
            document.getElementById('hostnameStep3').style.display = 'none';

            fetch('/api/hostname', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'change',
                    hostname: newHostname,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                // Refused (a name not valid, a confirmation not given): back to the form, the reason said
                if (!(data.steps && data.steps.length) && panelRefused(data)) {
                    document.getElementById('hostnameStep2').style.display = 'none';
                    document.getElementById('hostnameStep1').style.display = 'block';
                    return;
                }
                hostnameChangeData = data;

                // Show results
                document.getElementById('hostnameStep2').style.display = 'none';
                document.getElementById('hostnameStep3').style.display = 'block';

                // Render auto steps
                const stepsDiv = document.getElementById('hostnameAutoSteps');
                if (data.steps) {
                    stepsDiv.innerHTML = data.steps.map(s => {
                        const icon = s.success
                            ? setMark('check-circle text-success me-2', t('dns.succeeded'))
                            : setMark('times-circle text-danger me-2', t('dns.failed'));
                        return '<div class="d-flex align-items-start mb-2">' + icon +
                            '<div><strong>' + escHtml(s.step) + '</strong><br><small class="text-muted">' +
                            escHtml(s.detail) + '</small></div></div>';
                    }).join('');
                }

                // Render manual actions
                const actionsDiv = document.getElementById('hostnameManualActions');
                if (data.manual_actions) {
                    actionsDiv.innerHTML = data.manual_actions.map((a, i) => {
                        let icon = '<i class="fas fa-globe text-primary me-2" aria-hidden="true"></i>';
                        if (a.type === 'ssl') icon = '<i class="fas fa-lock text-warning me-2" aria-hidden="true"></i>';
                        if (a.type === 'verify') icon = '<i class="fas fa-check-double text-info me-2" aria-hidden="true"></i>';
                        if (a.type === 'roundcube') icon = '<i class="fas fa-envelope-open-text text-info me-2" aria-hidden="true"></i>';
                        return '<div class="d-flex align-items-start mb-2 p-2 bg-light rounded">' +
                            '<div class="me-2"><strong>' + (i + 1) + '.</strong></div>' + icon +
                            '<div><strong>' + escHtml(a.action) + '</strong><br><small>' +
                            escHtml(a.detail) + '</small></div></div>';
                    }).join('');
                }

                // Update display on the settings page
                if (data.success && data.new_hostname) {
                    document.getElementById('mailHostnameDisplay').textContent = data.new_hostname;
                }
            })
            .catch(err => {
                document.getElementById('hostnameStep2').style.display = 'none';
                document.getElementById('hostnameStep1').style.display = 'block';
                panelSay('danger', t('common.error', { message: err.message }));
            });
        }

        function checkHostnameDns() {
            const hostname = hostnameChangeData ? hostnameChangeData.new_hostname : document.getElementById('mailHostnameDisplay').textContent.trim();
            const checksDiv = document.getElementById('hostnameDnsChecks');
            checksDiv.style.display = 'block';
            checksDiv.innerHTML = '<div class="text-center"><i class="fas fa-spinner fa-spin" aria-hidden="true"></i> ' + escHtml(t('set.checking')) + '</div>';

            fetch('/api/hostname', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'check_dns',
                    hostname: hostname,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                if (!data.success) {
                    checksDiv.innerHTML = '<div class="alert alert-danger">' + escHtml(data.error || t('common.errorShort')) + '</div>';
                    return;
                }

                let html = '<table class="table table-sm table-bordered mt-2"><caption class="visually-hidden">' + escHtml(t('set.tableHostnameDns')) + '</caption>';
                html += '<thead class="table-light"><tr><th scope="col">' + escHtml(t('set.colType')) + '</th><th scope="col">' + escHtml(t('set.colName')) + '</th><th scope="col">' + escHtml(t('set.colCurrent')) + '</th>'
                    + '<th scope="col">' + escHtml(t('set.colExpected')) + '</th><th scope="col">' + escHtml(t('set.colState')) + '</th></tr></thead><tbody>';
                data.checks.forEach(c => {
                    const icon = c.passed
                        ? setMark('check-circle text-success', t('dns.succeeded'))
                        : setMark('times-circle text-danger', t('dns.failed'));
                    html += '<tr><td><code>' + escHtml(c.type) + '</code></td><td>' + escHtml(c.name) +
                        '</td><td><small>' + escHtml(c.current) + '</small></td><td><small>' +
                        escHtml(c.expected) + '</small></td><td class="text-center">' + icon + '</td></tr>';
                });
                html += '</tbody></table>';

                if (data.all_passed) {
                    html += '<div class="alert alert-success mt-2"><i class="fas fa-check-circle me-2" aria-hidden="true"></i>' + escHtml(t('set.dnsAllOk')) + '</div>';
                } else {
                    html += '<div class="alert alert-warning mt-2"><i class="fas fa-exclamation-triangle me-2" aria-hidden="true"></i>' + escHtml(t('set.dnsSomeMissing')) + '</div>';
                }

                checksDiv.innerHTML = html;
            })
            .catch(err => {
                checksDiv.innerHTML = '<div class="alert alert-danger">' + escHtml(t('common.error', { message: err.message })) + '</div>';
            });
        }

        // ===== Roundcube Domain Functions =====
        let rcDomainChangeData = null;

        function checkRcDomainDnsStatus() {
            fetch('/api/roundcube-domain')
                .then(r => r.json())
                .then(data => {
                    if (!data.success) return;
                    const el = document.getElementById('rcDomainDns');
                    if (data.domain && data.domain !== t('server.notConfigured')) {
                        el.style.display = 'block';
                        if (data.dns_ok && data.dns_proxied) {
                            el.innerHTML = '<span class="badge bg-info"><i class="fas fa-cloud me-1" aria-hidden="true"></i>' + escHtml(t('set.dnsOkCdn')) + ' - ' + escHtml(data.domain) + ' -> ' + escHtml(data.dns_result) + '</span>';
                        } else if (data.dns_ok) {
                            el.innerHTML = '<span class="badge bg-success"><i class="fas fa-check-circle me-1" aria-hidden="true"></i>DNS OK - ' + escHtml(data.domain) + ' -> ' + escHtml(data.dns_result) + '</span>';
                        } else {
                            el.innerHTML = '<span class="badge bg-danger"><i class="fas fa-times-circle me-1" aria-hidden="true"></i>' + escHtml(t('set.dnsNotSetFor', { domain: data.domain })) + '</span>';
                        }
                    }
                });
        }

        function openChangeRcDomain() {
            // Reset modal state
            document.getElementById('rcDomainStep1').style.display = 'block';
            document.getElementById('rcDomainStep2').style.display = 'none';
            document.getElementById('rcDomainStep3').style.display = 'none';
            rcDomainChangeData = null;

            // Load current state
            fetch('/api/roundcube-domain')
                .then(r => r.json())
                .then(data => {
                    if (!data.success) return;
                    document.getElementById('rcDomainCurrent').textContent = data.domain || t('server.notConfigured');
                    document.getElementById('newRcDomainInput').value = data.domain || '';

                    const dnsEl = document.getElementById('rcDomainDnsStatus');
                    if (data.domain) {
                        dnsEl.style.display = 'block';
                        if (data.dns_ok && data.dns_proxied) {
                            dnsEl.innerHTML = '<div class="alert alert-info py-2 mb-0"><i class="fas fa-cloud me-1" aria-hidden="true"></i>' + escHtml(t('set.dnsOkCdn')) + ': <code>' + escHtml(data.domain) + '</code> -> <code>' + escHtml(data.dns_result) + '</code></div>';
                        } else if (data.dns_ok) {
                            dnsEl.innerHTML = '<div class="alert alert-success py-2 mb-0"><i class="fas fa-check-circle me-1" aria-hidden="true"></i>' + escHtml(t('set.dnsOk')) + ': <code>' + escHtml(data.domain) + '</code> -> <code>' + escHtml(data.dns_result) + '</code></div>';
                        } else {
                            dnsEl.innerHTML = '<div class="alert alert-danger py-2 mb-0"><i class="fas fa-times-circle me-1" aria-hidden="true"></i>' + escHtml(t('set.dnsNotSetFor', { domain: data.domain })) + '</div>';
                        }
                    }

                    // Populate SSL fields with file contents
                    document.getElementById('rcSslCertInput').value = data.ssl_cert_content || '';
                    // The key in place is never sent to the page: an empty field keeps it.
                    document.getElementById('rcSslKeyInput').value = '';
                    rcSslKeySet = data.ssl_key_set === true;
                    document.getElementById('rcSslKeyHelp').hidden = !rcSslKeySet;
                    document.getElementById('rcSslChainInput').value = data.ssl_chain_content || '';
                    const sslPath = data.nginx_ssl_cert || '';
                    document.getElementById('rcSslPathInfo').textContent = sslPath ? t('set.currentFiles', { files: sslPath + ', ' + (data.nginx_ssl_key || '') }) : '';
                });

            new bootstrap.Modal(document.getElementById('changeRcDomainModal')).show();
        }

        async function executeRcDomainChange() {
            const newDomain = document.getElementById('newRcDomainInput').value.trim().toLowerCase();
            if (!newDomain || !newDomain.includes('.')) {
                panelSay('warning', t('set.needDomain'));
                return;
            }

            const currentDomain = document.getElementById('rcDomainCurrent').textContent.trim();
            if (newDomain === currentDomain) {
                if (!await panelConfirm(t('set.confirmRealignRc'))) return;
            } else {
                if (!await panelConfirm(t('set.confirmChangeRc', { from: currentDomain, to: newDomain }))) return;
            }

            // Show progress
            document.getElementById('rcDomainStep1').style.display = 'none';
            document.getElementById('rcDomainStep2').style.display = 'block';
            document.getElementById('rcDomainStep3').style.display = 'none';

            fetch('/api/roundcube-domain', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'change',
                    domain: newDomain,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                // Refused (a name not valid, a confirmation not given): back to the form, the reason said
                if (!(data.steps && data.steps.length) && panelRefused(data)) {
                    document.getElementById('rcDomainStep2').style.display = 'none';
                    document.getElementById('rcDomainStep1').style.display = 'block';
                    return;
                }
                rcDomainChangeData = data;

                document.getElementById('rcDomainStep2').style.display = 'none';
                document.getElementById('rcDomainStep3').style.display = 'block';

                // Render auto steps
                const stepsDiv = document.getElementById('rcDomainAutoSteps');
                if (data.steps) {
                    stepsDiv.innerHTML = data.steps.map(s => {
                        const icon = s.success
                            ? setMark('check-circle text-success me-2', t('dns.succeeded'))
                            : setMark('times-circle text-danger me-2', t('dns.failed'));
                        return '<div class="d-flex align-items-start mb-2">' + icon +
                            '<div><strong>' + escHtml(s.step) + '</strong><br><small class="text-muted">' +
                            escHtml(s.detail) + '</small></div></div>';
                    }).join('');
                }

                // Render manual actions
                const actionsDiv = document.getElementById('rcDomainManualActions');
                if (data.manual_actions) {
                    actionsDiv.innerHTML = data.manual_actions.map((a, i) => {
                        let icon = '<i class="fas fa-globe text-primary me-2" aria-hidden="true"></i>';
                        if (a.type === 'ssl') icon = '<i class="fas fa-lock text-warning me-2" aria-hidden="true"></i>';
                        return '<div class="d-flex align-items-start mb-2 p-2 bg-light rounded">' +
                            '<div class="me-2"><strong>' + (i + 1) + '.</strong></div>' + icon +
                            '<div><strong>' + escHtml(a.action) + '</strong><br><small>' +
                            escHtml(a.detail) + '</small></div></div>';
                    }).join('');
                }

                // Update display
                if (data.success && data.new_domain) {
                    document.getElementById('rcDomainDisplay').textContent = data.new_domain;
                    checkRcDomainDnsStatus();
                }
            })
            .catch(err => {
                document.getElementById('rcDomainStep2').style.display = 'none';
                document.getElementById('rcDomainStep1').style.display = 'block';
                panelSay('danger', t('common.error', { message: err.message }));
            });
        }

        function checkRcDomainDns() {
            const domain = rcDomainChangeData ? rcDomainChangeData.new_domain : document.getElementById('rcDomainDisplay').textContent.trim();
            const checksDiv = document.getElementById('rcDomainDnsChecks');
            checksDiv.style.display = 'block';
            checksDiv.innerHTML = '<div class="text-center"><i class="fas fa-spinner fa-spin" aria-hidden="true"></i> ' + escHtml(t('set.checking')) + '</div>';

            fetch('/api/roundcube-domain', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'check_dns',
                    domain: domain,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                if (!data.success) {
                    checksDiv.innerHTML = '<div class="alert alert-danger">' + escHtml(data.error || t('common.errorShort')) + '</div>';
                    return;
                }

                let html = '';
                if (data.a_ok && data.a_proxied) {
                    html += '<div class="alert alert-info"><i class="fas fa-cloud me-2" aria-hidden="true"></i>' + escHtml(t('set.rcAProxied', { domain: data.domain })) + '</div>';
                } else if (data.a_ok) {
                    html += '<div class="alert alert-success"><i class="fas fa-check-circle me-2" aria-hidden="true"></i>' + escHtml(t('set.rcAOk', { domain: data.domain, ip: data.server_ip })) + '</div>';
                } else {
                    html += '<div class="alert alert-danger"><i class="fas fa-times-circle me-2" aria-hidden="true"></i>' + escHtml(t('set.rcANone', { domain: data.domain })) + '<br>';
                    html += '<small class="text-muted">' + escHtml(t('set.rcAHint', { name: String(data.domain || '').split('.')[0], ip: data.server_ip || t('set.serverIp') })) + '</small></div>';
                }
                checksDiv.innerHTML = html;
            })
            .catch(err => {
                checksDiv.innerHTML = '<div class="alert alert-danger">' + escHtml(t('common.error', { message: err.message })) + '</div>';
            });
        }

        // Whether the webmail has a key in place (the server says so, never sends it): then a certificate alone keeps it.
        let rcSslKeySet = false;

        async function executeRcSslChange() {
            const sslCert = document.getElementById('rcSslCertInput').value.trim();
            const sslKey = document.getElementById('rcSslKeyInput').value.trim();
            const sslChain = document.getElementById('rcSslChainInput').value.trim();

            if (!sslCert && !sslKey) {
                if (!await panelConfirm(t('set.confirmEmptySsl'))) return;
            }
            if ((sslCert && !sslKey && !rcSslKeySet) || (!sslCert && sslKey)) {
                panelSay('warning', t('set.needBoth'));
                return;
            }
            if (sslCert && !sslCert.includes('BEGIN')) {
                panelSay('info', t('set.certPem'));
                return;
            }
            if (sslKey && !sslKey.includes('BEGIN')) {
                panelSay('info', t('set.keyPem'));
                return;
            }

            // Show progress
            document.getElementById('rcDomainStep1').style.display = 'none';
            document.getElementById('rcDomainStep2').style.display = 'block';
            document.getElementById('rcDomainStep3').style.display = 'none';

            fetch('/api/roundcube-domain', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'update_ssl',
                    ssl_cert: sslCert,
                    ssl_key: sslKey,
                    ssl_chain: sslChain,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                // Refused (a name not valid, a confirmation not given): back to the form, the reason said
                if (!(data.steps && data.steps.length) && panelRefused(data)) {
                    document.getElementById('rcDomainStep2').style.display = 'none';
                    document.getElementById('rcDomainStep1').style.display = 'block';
                    return;
                }
                document.getElementById('rcDomainStep2').style.display = 'none';
                document.getElementById('rcDomainStep3').style.display = 'block';

                const stepsDiv = document.getElementById('rcDomainAutoSteps');
                if (data.steps) {
                    stepsDiv.innerHTML = data.steps.map(s => {
                        const icon = s.success
                            ? setMark('check-circle text-success me-2', t('dns.succeeded'))
                            : setMark('times-circle text-danger me-2', t('dns.failed'));
                        return '<div class="d-flex align-items-start mb-2">' + icon +
                            '<div><strong>' + escHtml(s.step) + '</strong><br><small class="text-muted">' +
                            escHtml(s.detail) + '</small></div></div>';
                    }).join('');
                }

                document.getElementById('rcDomainManualActions').innerHTML =
                    data.success
                        ? '<div class="alert alert-success py-2"><i class="fas fa-check-circle me-1" aria-hidden="true"></i>' + escHtml(t('set.sslUpdated')) + '</div>'
                        : '<div class="alert alert-danger py-2"><i class="fas fa-times-circle me-1" aria-hidden="true"></i>' + escHtml(t('common.error', { message: data.error || t('set.checkLogs') })) + '</div>';
            })
            .catch(err => {
                document.getElementById('rcDomainStep2').style.display = 'none';
                document.getElementById('rcDomainStep1').style.display = 'block';
                panelSay('danger', t('common.error', { message: err.message }));
            });
        }

