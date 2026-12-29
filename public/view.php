<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LGPD Scanner — Auditoria de Sinais Públicos de Privacidade</title>
    <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
    <header class="topbar">
        <div class="container topbar-inner">
            <div class="brand">
                <span class="brand-mark" aria-hidden="true">§</span>
                <div>
                    <span class="brand-name">LGPD Scanner</span>
                    <span class="brand-sub">Auditoria de sinais públicos de privacidade</span>
                </div>
            </div>
            <div class="topbar-meta no-print">
                <button id="btn-methodology" type="button" class="btn btn-ghost" aria-expanded="false" aria-controls="methodology-panel">
                    Metodologia e pesos
                </button>
                <span class="tag-version">15 verificações · PHP 8.2</span>
            </div>
        </div>
    </header>

    <main class="container main-content">
        <section id="methodology-panel" class="card methodology-panel no-print" hidden aria-labelledby="methodology-heading">
            <div class="methodology-head">
                <h2 id="methodology-heading">Como a nota de 0 a 100 é calculada</h2>
                <button id="btn-methodology-close" type="button" class="btn btn-secondary">Fechar</button>
            </div>
            <p class="methodology-desc">
                Cada uma das 15 verificações tem um peso explícito definido em <code>config/weights.php</code> (soma total = <strong>100 pontos</strong>).
                O resultado de cada regra aplica um multiplicador transparente: <strong>OK = 100%</strong>, <strong>Alerta = 50%</strong> e <strong>Falha = 0%</strong>.
            </p>
            <div class="methodology-grid">
                <div class="method-col">
                    <h3>Privacidade / LGPD (40 pts)</h3>
                    <ul>
                        <li>Política de Privacidade — <strong>12 pts</strong></li>
                        <li>Banner/Aviso de Cookies (contextual) — <strong>8 pts</strong></li>
                        <li>Canal do DPO / Privacidade — <strong>8 pts</strong></li>
                        <li>Consentimento em Formulários — <strong>7 pts</strong></li>
                        <li>Termos de Uso — <strong>5 pts</strong></li>
                    </ul>
                </div>
                <div class="method-col">
                    <h3>Cookies e Rastreadores (22 pts)</h3>
                    <ul>
                        <li>Scripts/Pixels Rastreadores — <strong>8 pts</strong></li>
                        <li>Cookies na 1ª Visita / Terceiros — <strong>7 pts</strong></li>
                        <li>Flags Secure / HttpOnly / SameSite — <strong>7 pts</strong></li>
                    </ul>
                </div>
                <div class="method-col">
                    <h3>Segurança de Dados (38 pts)</h3>
                    <ul>
                        <li>HTTPS + Redirecionamento HTTP→HTTPS — <strong>10 pts</strong></li>
                        <li>Certificado TLS e Expiração (&lt;30d) — <strong>8 pts</strong></li>
                        <li>HSTS — <strong>5 pts</strong> · CSP — <strong>5 pts</strong></li>
                        <li>Clickjacking — <strong>4 pts</strong></li>
                        <li>X-Content-Type-Options — <strong>3 pts</strong> · Referrer-Policy — <strong>3 pts</strong></li>
                    </ul>
                </div>
            </div>
            <p class="methodology-badges">
                <strong>Selos qualitativos:</strong>
                0–39 Crítico · 40–69 Atenção · 70–84 Bom · 85–100 Excelente
            </p>
        </section>

        <section class="audit-panel no-print" aria-labelledby="audit-heading">
            <div class="audit-intro">
                <h1 id="audit-heading">Audite sinais públicos de privacidade e proteção de dados</h1>
                <p>Informe a URL de um site público para verificar transparência, consentimento, cookies, rastreadores e cabeçalhos de segurança ligados à LGPD.</p>
            </div>

            <form id="audit-form" class="audit-form" novalidate>
                <label class="sr-only" for="url-input">URL do site</label>
                <div class="input-group">
                    <input
                        id="url-input"
                        name="url"
                        type="url"
                        inputmode="url"
                        autocomplete="url"
                        placeholder="https://exemplo.com.br"
                        required
                    >
                    <button id="audit-submit" type="submit" class="btn btn-primary">
                        Auditar
                    </button>
                </div>
            </form>

            <div id="error-banner" class="alert alert-error" role="alert" hidden></div>
            <div id="loading-banner" class="alert alert-info" role="status" aria-live="polite" hidden>
                Validando endereço (anti-SSRF), coletando página, inspecionando TLS e executando as 15 verificações…
            </div>

            <p class="disclaimer-note">
                <strong>Aviso:</strong> ferramenta educacional de auditoria automatizada de sinais públicos.
                Não substitui parecer jurídico, consultoria especializada nem certificação de conformidade com a LGPD.
            </p>
        </section>

        <section id="report-section" class="report-section" hidden aria-live="polite">
            <div class="print-banner">
                <strong>LGPD Scanner</strong> — Relatório de Auditoria de Sinais Públicos de Privacidade
            </div>

            <div class="report-header card">
                <div class="report-score-col">
                    <div id="score-ring" class="score-ring">
                        <span id="score-value" class="score-value">0</span>
                        <span class="score-max">/100</span>
                    </div>
                    <span id="score-badge" class="badge"></span>
                </div>

                <div class="report-meta-col">
                    <div class="report-title-row">
                        <h2 id="report-url" class="report-url"></h2>
                        <div class="report-actions no-print">
                            <button id="btn-export-json" type="button" class="btn btn-secondary">Exportar JSON</button>
                            <button id="btn-print" type="button" class="btn btn-secondary">Imprimir / PDF</button>
                        </div>
                    </div>
                    <p id="report-meta" class="report-meta"></p>

                    <div id="category-bars" class="category-bars"></div>
                    <div id="severity-summary" class="severity-summary"></div>
                </div>
            </div>

            <div id="comparison-card" class="card comparison-card" hidden></div>

            <div id="findings-container" class="findings-container"></div>

            <div id="technical-annex" class="card technical-annex" hidden></div>

            <footer class="print-disclaimer">
                Relatório gerado pelo LGPD Scanner (ferramenta educacional de auditoria de sinais públicos — não constitui parecer jurídico nem certificação de conformidade com a LGPD).
            </footer>
        </section>

        <section class="card history-panel no-print" aria-labelledby="history-heading">
            <div class="history-header">
                <div>
                    <h2 id="history-heading">Histórico de auditorias</h2>
                    <p class="history-sub">Clique em uma auditoria salva para reabrir o relatório completo. Reauditar a mesma URL exibe a comparação automática.</p>
                </div>
                <span id="history-count" class="mini-tag">0 registros</span>
            </div>
            <div id="history-list" class="history-list"></div>
        </section>
    </main>

    <script src="/assets/app.js" defer></script>
</body>
</html>
