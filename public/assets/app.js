(() => {
    'use strict';

    const form = document.getElementById('audit-form');
    const urlInput = document.getElementById('url-input');
    const submitBtn = document.getElementById('audit-submit');
    const errorBanner = document.getElementById('error-banner');
    const loadingBanner = document.getElementById('loading-banner');
    const reportSection = document.getElementById('report-section');

    const methodologyBtn = document.getElementById('btn-methodology');
    const methodologyCloseBtn = document.getElementById('btn-methodology-close');
    const methodologyPanel = document.getElementById('methodology-panel');

    const scoreRing = document.getElementById('score-ring');
    const scoreValue = document.getElementById('score-value');
    const scoreBadge = document.getElementById('score-badge');
    const reportUrl = document.getElementById('report-url');
    const reportMeta = document.getElementById('report-meta');
    const categoryBars = document.getElementById('category-bars');
    const severitySummary = document.getElementById('severity-summary');
    const comparisonCard = document.getElementById('comparison-card');
    const findingsContainer = document.getElementById('findings-container');
    const technicalAnnex = document.getElementById('technical-annex');
    const historyList = document.getElementById('history-list');
    const historyCount = document.getElementById('history-count');
    const btnExportJson = document.getElementById('btn-export-json');
    const btnPrint = document.getElementById('btn-print');

    let currentReport = null;

    const GROUP_META = [
        { key: 'high', label: 'Severidade Alta' },
        { key: 'medium', label: 'Severidade Média' },
        { key: 'low', label: 'Severidade Baixa' },
        { key: 'ok', label: 'Em conformidade (OK)' },
    ];

    const STATUS_LABELS = {
        ok: 'OK',
        warning: 'Alerta',
        fail: 'Falha',
    };

    const CATEGORY_LABELS = {
        privacy: 'Privacidade',
        cookies: 'Cookies',
        security: 'Segurança',
    };

    /**
     * Cria elementos DOM usando apenas textContent para dados externos (prevencao XSS).
     */
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }
        return node;
    }

    function clear(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function showError(message) {
        errorBanner.textContent = message;
        errorBanner.hidden = false;
    }

    function hideError() {
        errorBanner.hidden = true;
        errorBanner.textContent = '';
    }

    function formatDateTime(isoString) {
        if (!isoString) {
            return '—';
        }
        try {
            const date = new Date(isoString);
            return new Intl.DateTimeFormat('pt-BR', {
                dateStyle: 'short',
                timeStyle: 'medium',
            }).format(date);
        } catch {
            return isoString;
        }
    }

    function toggleMethodology(open) {
        const nextState = typeof open === 'boolean' ? open : methodologyPanel.hidden;
        methodologyPanel.hidden = !nextState;
        methodologyBtn.setAttribute('aria-expanded', String(nextState));
    }

    function renderComparison(comparison) {
        clear(comparisonCard);
        if (!comparison) {
            comparisonCard.hidden = true;
            return;
        }

        comparisonCard.hidden = false;
        const head = el('div', 'comparison-head');
        head.appendChild(el('h3', 'comparison-title', 'Comparação com a auditoria anterior'));

        const delta = Number(comparison.score_delta) || 0;
        const deltaText = delta > 0
            ? `+${delta} pts (subiu)`
            : delta < 0
                ? `${delta} pts (desceu)`
                : '0 pts (estável)';
        head.appendChild(el('span', `delta-pill ${comparison.direction || 'same'}`, deltaText));
        comparisonCard.appendChild(head);

        comparisonCard.appendChild(
            el(
                'p',
                'comparison-sub',
                `Auditoria anterior em ${formatDateTime(comparison.previous_created_at)} — nota anterior: ${comparison.previous_score}/100.`
            )
        );

        const lists = el('div', 'comparison-lists');
        const sections = [
            { title: 'Achados resolvidos', items: comparison.resolved || [], empty: 'Nenhum achado resolvido.' },
            { title: 'Novos achados', items: comparison.new_issues || [], empty: 'Nenhum novo achado.' },
        ];

        if ((comparison.improved || []).length > 0) {
            sections.push({ title: 'Melhoraram (Falha → Alerta)', items: comparison.improved, empty: '' });
        }
        if ((comparison.worsened || []).length > 0) {
            sections.push({ title: 'Pioraram (Alerta → Falha)', items: comparison.worsened, empty: '' });
        }

        sections.forEach((sec) => {
            const col = el('div', 'comparison-col');
            col.appendChild(el('h4', '', sec.title));
            if (sec.items.length === 0) {
                col.appendChild(el('span', '', sec.empty));
            } else {
                const ul = el('ul');
                sec.items.forEach((item) => {
                    ul.appendChild(el('li', '', item.title));
                });
                col.appendChild(ul);
            }
            lists.appendChild(col);
        });

        comparisonCard.appendChild(lists);
    }

    function wrapTable(table) {
        const wrap = el('div', 'table-wrap');
        wrap.appendChild(table);
        return wrap;
    }

    function renderTechnicalAnnex(report) {
        clear(technicalAnnex);
        const cookies = Array.isArray(report.cookies) ? report.cookies : [];
        const trackerFinding = (report.findings || []).find((f) => f.id === 'known_trackers');
        const trackers = Array.isArray(trackerFinding?.metadata?.trackers)
            ? trackerFinding.metadata.trackers
            : [];
        const tls = report.target?.tls || null;
        const redirects = Array.isArray(report.target?.redirect_chain) ? report.target.redirect_chain : [];

        technicalAnnex.hidden = false;
        technicalAnnex.appendChild(el('h3', '', 'Anexo técnico da coleta'));

        // 1. Certificado TLS e HTTP->HTTPS
        const tlsBlock = el('div', 'annex-block');
        tlsBlock.appendChild(el('h4', '', 'Transporte e Certificado TLS'));
        const kvGrid = el('div', 'kv-grid');

        const addKv = (label, value) => {
            const box = el('div', 'kv-box');
            box.appendChild(el('span', 'kv-label', label));
            box.appendChild(el('span', 'kv-val', value));
            kvGrid.appendChild(box);
        };

        addKv('Status TLS', tls?.valid ? 'Válido' : (tls?.available ? 'Inválido' : 'Indisponível'));
        addKv('Emissor', tls?.issuer || '—');
        addKv('Validade', tls?.valid_to ? `${formatDateTime(tls.valid_to)} (${tls.days_remaining} dias)` : '—');
        addKv('HTTP → HTTPS', report.target?.http_to_https?.detail || '—');
        tlsBlock.appendChild(kvGrid);
        technicalAnnex.appendChild(tlsBlock);

        // 2. Cookies na primeira visita
        const cookieBlock = el('div', 'annex-block');
        cookieBlock.appendChild(el('h4', '', `Cookies na primeira visita (${cookies.length})`));
        if (cookies.length === 0) {
            cookieBlock.appendChild(el('p', 'history-empty', 'Nenhum cookie emitido via Set-Cookie na primeira visita.'));
        } else {
            const table = el('table', 'data-table');
            const thead = el('thead');
            const headRow = el('tr');
            ['Nome', 'Domínio', 'Origem', 'Flags'].forEach((h) => headRow.appendChild(el('th', '', h)));
            thead.appendChild(headRow);
            table.appendChild(thead);

            const tbody = el('tbody');
            cookies.forEach((c) => {
                const tr = el('tr');
                tr.appendChild(el('td', 'mono', c.name));
                tr.appendChild(el('td', 'mono', c.domain));
                const originTd = el('td');
                originTd.appendChild(
                    el('span', `mini-tag ${c.is_third_party ? 'danger' : 'ok'}`, c.is_third_party ? 'Terceiro' : 'Primário')
                );
                tr.appendChild(originTd);

                const flags = [
                    c.secure ? 'Secure' : 'sem Secure',
                    c.http_only ? 'HttpOnly' : 'sem HttpOnly',
                    c.same_site ? `SameSite=${c.same_site}` : 'sem SameSite',
                ].join(' · ');
                tr.appendChild(el('td', 'mono', flags));
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            cookieBlock.appendChild(wrapTable(table));
        }
        technicalAnnex.appendChild(cookieBlock);

        // 3. Rastreadores detectados
        const trackerBlock = el('div', 'annex-block');
        trackerBlock.appendChild(el('h4', '', `Rastreadores detectados (${trackers.length})`));
        if (trackers.length === 0) {
            trackerBlock.appendChild(el('p', 'history-empty', 'Nenhuma assinatura conhecida de rastreador encontrada no HTML inicial.'));
        } else {
            const table = el('table', 'data-table');
            const thead = el('thead');
            const headRow = el('tr');
            ['Rastreador', 'Fornecedor', 'Categoria', 'Evidência'].forEach((h) => headRow.appendChild(el('th', '', h)));
            thead.appendChild(headRow);
            table.appendChild(thead);

            const tbody = el('tbody');
            trackers.forEach((t) => {
                const tr = el('tr');
                tr.appendChild(el('td', '', t.name));
                tr.appendChild(el('td', '', t.vendor));
                tr.appendChild(el('td', 'mono', t.category));
                tr.appendChild(el('td', 'mono', t.match));
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            trackerBlock.appendChild(wrapTable(table));
        }
        technicalAnnex.appendChild(trackerBlock);

        // 4. Cadeia de redirecionamentos
        if (redirects.length > 0) {
            const redirBlock = el('div', 'annex-block');
            redirBlock.appendChild(el('h4', '', `Cadeia de redirecionamentos (${redirects.length})`));
            const table = el('table', 'data-table');
            const thead = el('thead');
            const headRow = el('tr');
            ['Status', 'Origem', 'Destino'].forEach((h) => headRow.appendChild(el('th', '', h)));
            thead.appendChild(headRow);
            table.appendChild(thead);

            const tbody = el('tbody');
            redirects.forEach((r) => {
                const tr = el('tr');
                tr.appendChild(el('td', 'mono', String(r.status)));
                tr.appendChild(el('td', 'mono', r.from));
                tr.appendChild(el('td', 'mono', r.to));
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            redirBlock.appendChild(wrapTable(table));
            technicalAnnex.appendChild(redirBlock);
        }
    }

    function highlightActiveHistory(activeId) {
        const rows = historyList.querySelectorAll('.history-row');
        rows.forEach((row) => {
            const isMatch = activeId !== null && row.dataset.auditId === String(activeId);
            row.classList.toggle('is-active', isMatch);
        });
    }

    function renderReport(report) {
        currentReport = report;
        reportSection.hidden = false;

        const badgeCode = report.badge?.code || 'critical';
        const badgeLabel = report.badge?.label || 'Crítico';

        scoreValue.textContent = String(report.score ?? 0);
        scoreRing.className = `score-ring badge-${badgeCode}`;
        scoreBadge.className = `badge badge-${badgeCode}`;
        scoreBadge.textContent = badgeLabel;

        reportUrl.textContent = report.target?.final_url || '';
        const httpStatus = report.target?.http_status ?? '—';
        const redirectsCount = Array.isArray(report.target?.redirect_chain)
            ? report.target.redirect_chain.length
            : 0;
        reportMeta.textContent = `HTTP ${httpStatus} · ${redirectsCount} redirecionamento(s) · ${report.counts?.total ?? 0} verificações · Auditado em ${formatDateTime(report.created_at)}`;

        // Barras por categoria
        clear(categoryBars);
        const categories = report.categories || {};
        Object.values(categories).forEach((cat) => {
            const box = el('div', 'cat-bar-item');
            const head = el('div', 'cat-bar-head');
            head.appendChild(el('span', '', cat.label));
            head.appendChild(el('span', '', `${cat.earned}/${cat.max} pts`));

            const track = el('div', 'cat-bar-track');
            const fill = el('div', 'cat-bar-fill');
            const pct = Math.max(0, Math.min(100, Number(cat.percent) || 0));
            fill.style.width = `${pct}%`;
            track.appendChild(fill);

            box.appendChild(head);
            box.appendChild(track);
            categoryBars.appendChild(box);
        });

        // Resumo por severidade
        clear(severitySummary);
        const counts = report.counts || {};
        GROUP_META.forEach((group) => {
            const n = counts[group.key] ?? 0;
            severitySummary.appendChild(el('span', `sev-pill ${group.key}`, `${group.label}: ${n}`));
        });

        renderComparison(report.comparison || null);

        // Achados agrupados
        clear(findingsContainer);
        const grouped = report.grouped_findings || {};
        GROUP_META.forEach((group) => {
            const items = grouped[group.key] || [];
            if (items.length === 0) {
                return;
            }

            const section = el('section', 'finding-group');
            const header = el('div', `finding-group-header ${group.key}`);
            header.appendChild(el('span', '', group.label));
            header.appendChild(el('span', '', `${items.length} item(ns)`));
            section.appendChild(header);

            items.forEach((item) => {
                const row = el('article', 'finding-item');

                const top = el('div', 'finding-item-top');
                top.appendChild(el('h3', 'finding-title', item.title));

                const badges = el('div', 'finding-badges');
                badges.appendChild(el('span', 'mini-tag', CATEGORY_LABELS[item.category] || item.category));
                badges.appendChild(el('span', 'mini-tag', STATUS_LABELS[item.status] || item.status));
                badges.appendChild(el('span', 'mini-tag', `${item.earned_points}/${item.weight} pts`));
                top.appendChild(badges);

                const grid = el('div', 'finding-grid');

                const evRow = el('div', 'finding-row');
                evRow.appendChild(el('strong', '', 'O que foi encontrado: '));
                evRow.appendChild(el('span', '', item.evidence));

                const whyRow = el('div', 'finding-row');
                whyRow.appendChild(el('strong', '', 'Por que importa para a LGPD/privacidade: '));
                whyRow.appendChild(el('span', '', item.why_it_matters));

                const recRow = el('div', 'finding-row');
                recRow.appendChild(el('strong', '', 'Como corrigir: '));
                recRow.appendChild(el('span', '', item.recommendation));

                grid.appendChild(evRow);
                grid.appendChild(whyRow);
                grid.appendChild(recRow);

                row.appendChild(top);
                row.appendChild(grid);
                section.appendChild(row);
            });

            findingsContainer.appendChild(section);
        });

        renderTechnicalAnnex(report);
        highlightActiveHistory(report.id ?? null);
    }

    async function loadHistory() {
        try {
            const response = await fetch('/api/history');
            if (!response.ok) {
                return;
            }
            const data = await response.json();
            const items = Array.isArray(data.history) ? data.history : [];
            historyCount.textContent = `${items.length} registro(s)`;
            clear(historyList);

            if (items.length === 0) {
                historyList.appendChild(el('p', 'history-empty', 'Nenhuma auditoria completa registrada ainda.'));
                return;
            }

            items.forEach((item) => {
                const row = el('button', 'history-row');
                row.type = 'button';
                row.dataset.auditId = String(item.id);

                const main = el('div', 'history-row-main');
                main.appendChild(el('span', 'history-url', item.final_url));
                main.appendChild(el('span', 'history-date', formatDateTime(item.created_at)));

                const right = el('div', 'history-row-right');
                right.appendChild(el('span', 'history-score', `${item.score}/100`));
                right.appendChild(el('span', `badge badge-${item.badge?.code || 'critical'}`, item.badge?.label || '—'));

                row.appendChild(main);
                row.appendChild(right);

                row.addEventListener('click', () => openSavedAudit(item.id));
                historyList.appendChild(row);
            });

            highlightActiveHistory(currentReport?.id ?? null);
        } catch {
            // Falha silenciosa ao atualizar painel de historico.
        }
    }

    async function openSavedAudit(id) {
        hideError();
        try {
            const response = await fetch(`/api/audit/${encodeURIComponent(String(id))}`);
            const data = await response.json().catch(() => ({}));
            if (!response.ok || !data.report) {
                showError(data.error || 'Não foi possível abrir esta auditoria.');
                return;
            }
            renderReport(data.report);
            reportSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } catch {
            showError('Erro de comunicação ao abrir auditoria salva.');
        }
    }

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        hideError();

        const rawUrl = urlInput.value.trim();
        if (!rawUrl) {
            showError('Informe uma URL pública para auditar.');
            return;
        }

        submitBtn.disabled = true;
        loadingBanner.hidden = false;

        try {
            const response = await fetch('/api/audit', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: rawUrl }),
            });

            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                showError(data.error || 'Não foi possível concluir a auditoria.');
                return;
            }

            if (data.report) {
                renderReport(data.report);
                loadHistory();
            }
        } catch {
            showError('Falha de comunicação com o servidor local do scanner.');
        } finally {
            submitBtn.disabled = false;
            loadingBanner.hidden = true;
        }
    });

    methodologyBtn.addEventListener('click', () => toggleMethodology());
    methodologyCloseBtn.addEventListener('click', () => toggleMethodology(false));

    btnExportJson.addEventListener('click', () => {
        if (!currentReport) {
            return;
        }
        if (currentReport.id) {
            window.location.href = `/api/audit/${encodeURIComponent(String(currentReport.id))}/export`;
            return;
        }
        const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
        const downloadUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = downloadUrl;
        link.download = 'lgpd-scanner-report.json';
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(downloadUrl);
    });

    btnPrint.addEventListener('click', () => {
        window.print();
    });

    loadHistory();
})();
