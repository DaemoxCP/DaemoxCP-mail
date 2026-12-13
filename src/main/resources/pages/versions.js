        // ===== Software versions (SoftwareVersions on the server) =====
        function verCell(cell, v) {
            cell.textContent = '';
            if (!v || !v.installed) {
                const n = document.createElement('span');
                n.className = 'text-muted';
                n.textContent = t('ver.notInstalled');
                cell.appendChild(n);
                return;
            }
            const lineItem = document.createElement('div');
            const num = document.createElement('strong');
            num.textContent = v.version || t('ver.notRead');
            if (v.source) num.title = t('ver.readWith', { source: v.source });
            lineItem.appendChild(num);
            if (v.running) {
                const e = document.createElement('span');
                e.className = 'small text-muted ms-1';
                e.textContent = t('ver.running');
                lineItem.appendChild(e);
            }
            if (v.restart) {
                const b = document.createElement('span');
                b.className = 'badge bg-warning text-dark ms-1';
                b.textContent = t('ver.restartNeeded');
                lineItem.appendChild(b);
            }
            cell.appendChild(lineItem);
            [[v.detail, 'small text-muted'], [v.pkgName ? t('ver.package', { name: v.pkgName }) : '', 'small text-muted'],
             [v.restartNote, 'small text-caution'], [v.warning, 'small text-risk']].forEach(([textValue, cssClass]) => {
                if (!textValue) return;
                const d = document.createElement('div');
                d.className = cssClass;
                d.textContent = textValue;
                cell.appendChild(d);
            });
        }

        function loadVersions(freshRead) {
            const stateValue = document.getElementById('versionsState');
            const btn = document.getElementById('versionsReread');
            btn.disabled = true;
            stateValue.textContent = t('home.readingVersions');
            fetch('/api/versions' + (freshRead ? '?fresh=1' : '')).then(r => r.json()).then(d => {
                btn.disabled = false;
                if (!d.success) {
                    stateValue.textContent = t('ver.readFailed', { error: d.error || t('common.unknownError') });
                    return;
                }
                Object.keys(d.services).forEach(k => {
                    const cell = document.getElementById('ver-' + k);
                    if (cell) verCell(cell, d.services[k]);
                });
                const bodyText = document.getElementById('otherSoftware');
                bodyText.textContent = '';
                d.other.forEach(v => {
                    const tr = document.createElement('tr');
                    const entryName = document.createElement('td');
                    entryName.setAttribute('data-label', 'Software');
                    const strongEl = document.createElement('strong');
                    strongEl.textContent = v.name;
                    entryName.appendChild(strongEl);
                    const roleName = document.createElement('td');
                    roleName.setAttribute('data-label', t('home.colPurpose'));
                    roleName.textContent = v.role;
                    const ver = document.createElement('td');
                    ver.setAttribute('data-label', t('home.colVersion'));
                    verCell(ver, v);
                    tr.append(entryName, roleName, ver);
                    bodyText.appendChild(tr);
                });
                const toRestart = Object.values(d.services).concat(d.other).filter(v => v.restart).length;
                stateValue.textContent = t('ver.readAt', { time: d.readAt.substring(11, 19) })
                    + (toRestart > 0 ? ' ' + tn('ver.toRestart', toRestart) : '');
                if (d.branch) {
                    // Which branch the packages come from: it is changed in "Updates".
                    stateValue.appendChild(document.createTextNode(' ' + t('ver.branch') + ' '));
                    const a = document.createElement('a');
                    a.href = '/updates#branch';
                    a.textContent = d.branch === 'mixed' ? t('ver.branchMixed') : d.branch === 'none' ? t('ver.branchNone') : d.branch;
                    stateValue.appendChild(a);
                    stateValue.appendChild(document.createTextNode('.'));
                }
            }).catch(() => {
                btn.disabled = false;
                stateValue.textContent = t('ver.noAnswer');
            });
        }
        loadVersions(false);
