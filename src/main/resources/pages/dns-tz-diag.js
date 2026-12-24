        // ===== Timezone diagnostics =====
        function toggleTzDiag() {
            const body = document.getElementById('tzDiagBody');
            const isOpen = !body.classList.contains('d-none');
            body.classList.toggle('d-none', isOpen);
            document.getElementById('tzDiagToggle').setAttribute('aria-expanded', String(!isOpen));
            if (!isOpen) loadTzDiag();
        }

        function loadTzDiag() {
            const badge = document.getElementById('tzDiagStatusBadge');
            const table = document.getElementById('tzDiagTable');
            badge.innerHTML = '<span class="badge bg-light text-dark"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('dns.checking')) + '</span>';
            table.innerHTML = '<div class="text-muted small"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('common.loading')) + '</div>';

            fetch('/api/timezone-diag').then(r => r.json()).then(data => {
                renderTzDiag(data);
            }).catch(e => {
                badge.innerHTML = '<span class="badge bg-danger">' + escHtml(t('common.errorShort')) + '</span>';
                table.innerHTML = '<div class="alert alert-danger small mb-0">' + escHtml(t('common.error', { message: e.message })) + '</div>';
            });
        }

        function renderTzDiag(data) {
            const badge = document.getElementById('tzDiagStatusBadge');
            const table = document.getElementById('tzDiagTable');

            // The badge in the card's header
            const alignment = data.alignment || 'UNKNOWN';
            if (alignment === 'OK') {
                badge.innerHTML = '<span class="badge bg-success"><i class="fas fa-check-circle me-1" aria-hidden="true"></i>' + escHtml(t('dns.tzAligned')) + '</span>';
            } else if (alignment === 'MISMATCH') {
                const skewMin = Math.round((data.skew_mysql_vs_jvm_ms || 0) / 60000);
                badge.innerHTML = '<span class="badge bg-danger"><i class="fas fa-exclamation-triangle me-1" aria-hidden="true"></i>' + escHtml(t('dns.tzMisaligned', { min: skewMin })) + '</span>';
            } else {
                badge.innerHTML = '<span class="badge bg-secondary">?</span>';
            }

            // The table
            let html = '<table class="table table-sm align-middle mb-0"><caption class="visually-hidden">' + escHtml(t('dns.tableClocks')) + '</caption>';
            html += '<thead class="table-light"><tr><th scope="col">' + escHtml(t('dns.tzSource')) + '</th><th scope="col">' + escHtml(t('dns.tzTimestamp')) + '</th><th scope="col">' + escHtml(t('dns.tzZone')) + '</th></tr></thead><tbody>';

            // OS
            const osMs = data.os_now_ms;
            const osDate = osMs ? new Date(osMs) : null;
            html += '<tr><td><strong>' + escHtml(t('dns.tzOs')) + '</strong><br><small class="text-muted">' + escHtml(t('dns.tzOsHow')) + ' <code>date</code></small></td>';
            html += '<td>' + (osDate ? '<code>' + osDate.toISOString() + '</code><br><small>' + escHtml(t('dns.tzLocal', { time: osDate.toLocaleString(window.I18N_LANG) })) + '</small>' : '<em>' + escHtml(t('dns.tzUnavailable')) + '</em>') + '</td>';
            html += '<td>' + (data.os_offset ? '<code>' + escHtml(data.os_offset) + '</code>' : '') + ' ' + (data.os_tz ? '<small class="text-muted">' + escHtml(data.os_tz) + '</small>' : '') + '</td>';
            html += '</tr>';

            // JVM
            const jvmMs = data.jvm_now_ms;
            const jvmDate = jvmMs ? new Date(jvmMs) : null;
            html += '<tr><td><strong>Java (JVM)</strong><br><small class="text-muted">Instant.now()</small></td>';
            html += '<td>' + (jvmDate ? '<code>' + jvmDate.toISOString() + '</code>' : '') + '</td>';
            html += '<td><code>' + escHtml(data.jvm_default_zone || '?') + '</code> <small class="text-muted">(' + escHtml(data.jvm_offset || '?') + ')</small></td>';
            html += '</tr>';

            // MySQL
            const mysqlMs = data.mysql_now_ms;
            const mysqlDate = mysqlMs ? new Date(mysqlMs) : null;
            html += '<tr><td><strong>MySQL</strong><br><small class="text-muted">NOW() via UNIX_TIMESTAMP</small></td>';
            html += '<td>' + (mysqlDate ? '<code>' + mysqlDate.toISOString() + '</code><br><small>NOW(): ' + escHtml(data.mysql_now || '') + '</small><br><small>UTC: ' + escHtml(data.mysql_utc_now || '') + '</small>' : '<em class="text-danger">' + escHtml(data.mysql_error || t('dns.tzUnavailable')) + '</em>') + '</td>';
            html += '<td>session: <code>' + escHtml(data.mysql_session_tz || '?') + '</code><br>global: <code>' + escHtml(data.mysql_global_tz || '?') + '</code><br>system: <code>' + escHtml(data.mysql_system_tz || '?') + '</code></td>';
            html += '</tr>';

            // Browser (client)
            const browserNow = new Date();
            html += '<tr><td><strong>' + escHtml(t('dns.tzBrowser')) + '</strong><br><small class="text-muted">Date.now()</small></td>';
            html += '<td><code>' + browserNow.toISOString() + '</code><br><small>' + escHtml(t('dns.tzLocal', { time: browserNow.toLocaleString(window.I18N_LANG) })) + '</small></td>';
            html += '<td>' + escHtml(Intl.DateTimeFormat().resolvedOptions().timeZone || '?') + '</td>';
            html += '</tr>';

            html += '</tbody></table>';

            // Verdict
            if (alignment === 'MISMATCH') {
                const skewMs = data.skew_mysql_vs_jvm_ms || 0;
                const skewMin = Math.round(skewMs / 60000);
                const verdict = skewMs > 0 ? t('dns.tzAhead', { min: Math.abs(skewMin) }) : t('dns.tzBehind', { min: Math.abs(skewMin) });
                html += '<div class="alert alert-warning mt-3 mb-0"><i class="fas fa-exclamation-triangle me-2" aria-hidden="true"></i><strong>' + escHtml(verdict) + '</strong> ' + escHtml(t('dns.tzFixHint')) + '</div>';
            } else if (alignment === 'OK') {
                html += '<div class="alert alert-success mt-3 mb-0"><i class="fas fa-check-circle me-2" aria-hidden="true"></i>' + escHtml(t('dns.tzAllAligned')) + '</div>';
            }

            table.innerHTML = html;
        }

        // Load the diagnostics state right away (even if the body is collapsed,
        // the badge in the header must show OK/"Misaligned")
        loadTzDiag();

