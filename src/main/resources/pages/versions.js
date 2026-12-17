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
                // Red and said in words, not by the colour alone: a restart is an emergency (18/12/2026).
                const b = document.createElement('span');
                b.className = 'badge bg-danger ms-1';
                const i = document.createElement('i');
                i.className = 'fas fa-triangle-exclamation me-1';
                i.setAttribute('aria-hidden', 'true');
                b.append(i, document.createTextNode(t('ver.restartNeeded')));
                lineItem.appendChild(b);
            }
            cell.appendChild(lineItem);
            [[v.detail, 'small text-muted'], [v.pkgName ? t('ver.package', { name: v.pkgName }) : '', 'small text-muted'],
             [v.restartNote, 'small text-risk fw-semibold'], [v.warning, 'small text-risk']].forEach(([textValue, cssClass]) => {
                if (!textValue) return;
                const d = document.createElement('div');
                d.className = cssClass;
                d.textContent = textValue;
                cell.appendChild(d);
            });
            if (v.restart) {
                const how = restartControl(v);
                if (how) { how.classList.add('mt-1'); cell.appendChild(how); }
            }
        }

        /**
         * The red button that restarts a program now (the Home page's own action, with its question first), or the red
         * link to the page where it is done (the server's reboot); null for a program the panel cannot restart.
         */
        function restartControl(v) {
            if (v.restartWith && typeof serviceAction === 'function') {
                const b = document.createElement('button');
                b.type = 'button';
                b.className = 'btn btn-danger btn-sm restart-now';
                const i = document.createElement('i');
                i.className = 'fas fa-rotate-right me-1';
                i.setAttribute('aria-hidden', 'true');
                b.append(i, document.createTextNode(t('ver.restartNow', { name: v.name })));
                b.addEventListener('click', () => serviceAction(v.restartWith, 'restart'));
                return b;
            }
            if (v.restartWhere) {
                const a = document.createElement('a');
                a.href = v.restartWhere;
                a.className = 'btn btn-danger btn-sm restart-now';
                const i = document.createElement('i');
                i.className = 'fas fa-power-off me-1';
                i.setAttribute('aria-hidden', 'true');
                a.append(i, document.createTextNode(t('ver.restartWhere')));
                return a;
            }
            return null;
        }

        /** The emergency at the top of the page: every program to restart, with its note and its red button. */
        function showRestartAlert(list) {
            const box = document.getElementById('restartAlert');
            const ul = document.getElementById('restartAlertList');
            if (!box || !ul) return;
            ul.textContent = '';
            list.forEach(v => {
                const li = document.createElement('li');
                li.className = 'mb-2';
                const name = document.createElement('strong');
                name.textContent = v.name;
                li.appendChild(name);
                if (v.restartNote) li.appendChild(document.createTextNode(': ' + v.restartNote));
                const how = restartControl(v);
                if (how) { li.appendChild(document.createElement('br')); how.classList.remove('btn-sm'); how.classList.add('mt-1'); li.appendChild(how); }
                ul.appendChild(li);
            });
            box.style.display = list.length ? '' : 'none';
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
                const restartList = Object.values(d.services).concat(d.other).filter(v => v.restart);
                const toRestart = restartList.length;
                showRestartAlert(restartList);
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
