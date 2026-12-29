# LGPD Scanner

Aplicação web em **PHP 8.2+ puro** e **SQLite** que audita sinais públicos de privacidade, cookies, rastreadores e segurança de transporte ligados à LGPD a partir da URL de um site. Gera um relatório técnico com nota ponderada de 0 a 100, achados agrupados por severidade, recomendações acionáveis, histórico comparativo entre auditorias e exportação em JSON ou impressão/PDF.

![Tela de relatório do LGPD Scanner](docs/screenshot-report.png)

> **Aviso de uso responsável e limitação:** esta é uma **ferramenta educacional de auditoria automatizada de sinais públicos** (HTML inicial, cabeçalhos HTTP, cookies e certificado TLS). Ela **não constitui parecer jurídico**, consultoria especializada nem certificação de conformidade com a Lei Geral de Proteção de Dados (Lei nº 13.709/2018). Utilize apenas em sites públicos ou domínios que você tenha autorização para avaliar.

---

## O que o scanner verifica (15 regras isoladas)

Cada verificação é implementada como uma classe independente (`src/Checks/`), retornando `status` (`ok`, `warning`, `fail`), severidade, evidência curta, impacto para a LGPD/privacidade e recomendação prática.

### Privacidade / LGPD (40 pontos)
1. **Link para Política de Privacidade** (`privacy_policy` — 12 pts): procura links identificáveis (`privacidade`, `privacy`, `LGPD`, `proteção de dados`) priorizando o rodapé.
2. **Banner ou Aviso de Consentimento de Cookies — contextual** (`cookie_banner` — 8 pts): detecta CMPs conhecidas (OneTrust, Cookiebot, Adopt, CookieYes etc.) e banners semânticos. **Avaliação contextual:** se o site não emite cookies não essenciais nem carrega rastreadores conhecidos na primeira visita, a ausência de banner é considerada `ok` (*privacy by default*); se há rastreadores ou cookies de terceiros sem banner, marca `fail`.
3. **Canal do Encarregado (DPO) ou E-mail de Privacidade** (`dpo_contact` — 8 pts): busca e-mails dedicados (`dpo@`, `privacidade@`, `lgpd@`, `encarregado@`) ou links diretos para o canal de direitos do titular (LGPD Art. 41, §1º).
4. **Aviso de Privacidade/Consentimento em Formulários** (`forms_consent` — 7 pts): identifica `<form>` que coletam dados pessoais (e-mail, CPF/CNPJ, telefone, RG, data de nascimento, endereço) sem aviso de privacidade ou consentimento próximo.
5. **Página de Termos de Uso** (`terms_of_use` — 5 pts): verifica link público para Termos de Uso ou Condições de Serviço.

### Cookies e Rastreadores (22 pontos)
6. **Scripts e Pixels de Rastreamento Conhecidos** (`known_trackers` — 8 pts): compara scripts, iframes, pixels e links contra assinaturas configuráveis em `config/trackers.php` (Google Analytics, GTM, Meta Pixel, Hotjar, Microsoft Clarity, TikTok Pixel, LinkedIn Insight, Google Ads/DoubleClick, HubSpot, RD Station, Mixpanel, Segment, Pinterest, FullStory).
7. **Cookies na Primeira Visita e Terceiros** (`first_visit_cookies` — 7 pts): lista os cookies recebidos via `Set-Cookie` antes de qualquer interação, diferenciando origem primária e de terceiros e sinalizando identificadores de rastreamento.
8. **Flags de Segurança em Cookies** (`cookie_flags` — 7 pts): avalia `Secure`, `HttpOnly` (especialmente em cookies de sessão/autenticação) e `SameSite` (incluindo `SameSite=None` sem `Secure`).

### Segurança que protege dados pessoais (38 pontos)
9. **HTTPS Ativo e Redirecionamento HTTP → HTTPS** (`https_redirect` — 10 pts): confirma resposta final em HTTPS e sonda a porta 80 para verificar upgrade automático (tenta `HEAD` e faz fallback para `GET` leve se o servidor responder `403`/`405` ou resposta inconclusiva).
10. **Certificado TLS Válido e Expiração** (`tls_certificate` — 8 pts): inspeciona a cadeia X.509 via OpenSSL sobre o IP já validado, validando emissor e dias restantes (alerta se `< 30` dias, falha se expirado/inválido).
11. **Strict-Transport-Security (HSTS)** (`hsts` — 5 pts): verifica presença do cabeçalho em HTTPS e `max-age` mínimo recomendado (≥ 180 dias).
12. **Content-Security-Policy (CSP)** (`csp` — 5 pts): verifica presença da CSP (alerta para modo `Report-Only` ou `'unsafe-inline'`/`'unsafe-eval'` sem nonce/hash).
13. **Proteção contra Clickjacking** (`clickjacking` — 4 pts): aceita `X-Frame-Options` (`DENY`/`SAMEORIGIN`) ou diretiva CSP `frame-ancestors` restritiva.
14. **X-Content-Type-Options: nosniff** (`content_type_options` — 3 pts): previne MIME-sniffing.
15. **Referrer-Policy** (`referrer_policy` — 3 pts): avalia políticas que evitam vazamento de caminhos e parâmetros sensíveis para terceiros.

---

## Como a nota é calculada

Todos os pesos são declarados explicitamente em [`config/weights.php`](config/weights.php) e somam exatamente **100 pontos** (nenhum número mágico escondido no código):

$$\text{Nota Final} = \operatorname{round}\left(\sum_{i=1}^{15} \text{peso}_i \times \text{multiplicador}(\text{status}_i)\right)$$

- **Multiplicadores por status:** `ok = 1.0` (100%), `warning = 0.5` (50%), `fail = 0.0` (0%).
- **Selos qualitativos:**
  - `0 – 39`: **Crítico**
  - `40 – 69`: **Atenção**
  - `70 – 84`: **Bom**
  - `85 – 100`: **Excelente**

---

## Como rodar em 2 minutos

### Pré-requisitos
- **PHP 8.2+** com as extensões padrão: `curl`, `dom`, `json`, `libxml`, `mbstring`, `openssl`, `pdo_sqlite`.
- *(Opcional, apenas para rodar testes)* **Composer**.

### Executar localmente
```bash
git clone <url-do-repositorio> lgpd-scanner
cd lgpd-scanner
php -S localhost:8000 -t public
```

Abra [http://localhost:8000](http://localhost:8000) no navegador, cole uma URL pública (ex.: `https://www.php.net`) e clique em **Auditar**.

> O banco SQLite (`data/audits.sqlite`) e o arquivo de sal criptográfico do rate limiter (`data/.rate_limit_salt`) são criados automaticamente na primeira execução, fora de `public/` e ignorados pelo `.gitignore`.

---

## Como rodar os testes

Todos os testes são **100% offline** (usam fixtures HTML locais e dublês de DNS/transporte HTTP — nenhuma requisição de rede é disparada).

```bash
composer install
composer test
```

> **Dica no Windows (XAMPP):** se o `php.ini` não tiver `extension=zip` habilitada, rode a instalação com `php -d extension=zip path/to/composer.phar install` e em seguida `composer test`.

O que a suíte cobre (70 testes, 191 asserções):
- **Anti-SSRF (`UrlValidatorTest`)**: bloqueio de IPv4/IPv6 privados, loopback, link-local/IMDS (`169.254.169.254`), CGNAT, ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64, notações ofuscadas (decimal/hex/octal), esquemas proibidos (`file://`, `ftp://`, `gopher://`), portas fora de `80`/`443` e DNS misto com IP interno.
- **Transporte seguro (`SafeHttpClientTest`)**: IP pinning IPv6 (`host:port:[ipv6]`), fallback automático para IPv4 validado, revalidação anti-SSRF a cada redirecionamento (máx. 5) e fallback `HEAD → GET` leve na sondagem HTTP→HTTPS.
- **Todas as 15 verificações** contra fixtures `exemplary.html`, `problematic.html`, `malformed.html` e `empty.html` (incluindo ambos os cenários do `CookieBannerCheck` contextual).
- **Pontuação, histórico e diff (`ScoreCalculatorTest`, `AuditHistoryAndDiffTest`)**: soma de pesos = 100, faixas de selo, normalização de URL, detecção de achados resolvidos/novos e rejeição de auditorias parciais no histórico.
- **Rate limiter (`RateLimiterTest`)**: geração automática do sal externo sem valor fixo no código, hash HMAC-SHA256 dos IPs e expiração da janela deslizante.
- **Exportação JSON (`EndToEndReportTest`)**: integridade do payload e ausência de vazamento de valores brutos de cookies.

---

## Estrutura do projeto

```text
lgpd-scanner/
├── config/
│   ├── trackers.php          # Assinaturas de scripts/pixels rastreadores
│   └── weights.php           # Pesos (soma = 100), multiplicadores e selos
├── docs/
│   └── screenshot-report.png # Print da tela de relatório
├── public/
│   ├── index.php             # Front controller e wiring das 15 verificações
│   ├── view.php              # Template HTML principal (sem CDNs externos)
│   └── assets/
│       ├── app.css           # Tema claro editorial + responsivo + @media print
│       └── app.js            # Vanilla JS com renderização segura via textContent
├── src/
│   ├── bootstrap.php         # Autoload Composer + fallback PSR-4 nativo
│   ├── Http/                 # Router, headers de segurança e tratamento de erros
│   ├── Scanner/              # UrlValidator (anti-SSRF), SafeHttpClient, ScanContext, Engine
│   ├── Checks/               # 15 regras isoladas (Privacy/, Cookies/, Security/)
│   ├── Report/               # ScoreCalculator, AuditReport, AuditDiff
│   └── Storage/              # Database (PDO SQLite), AuditRepository, SaltProvider, RateLimiter
└── tests/
    ├── Fixtures/             # exemplary.html, problematic.html, malformed.html, empty.html
    └── Unit/                 # Suíte PHPUnit 100% offline
```

---

## Decisões técnicas

- **Anti-SSRF em profundidade (e prevenção contra DNS Rebinding):** um scanner que aceita URLs arbitrárias é alvo clássico de SSRF. Além de validar prefixos CIDR em nível binário (`inet_pton`) para todos os registros `A` e `AAAA` e restringir esquemas (`http`/`https`) e portas (`80`/`443`), o `SafeHttpClient` fixa o IP já validado diretamente no cURL via `CURLOPT_RESOLVE` (incluindo notação `[ipv6]` e fallback para IPv4 validado da mesma consulta DNS) e desativa `CURLOPT_FOLLOWLOCATION` para revalidar cada salto manualmente (máx. 5).
- **Regras isoladas e testáveis:** separar a coleta (`ScanContext`) da avaliação (`CheckInterface`) permite testar cada uma das 15 regras isoladamente contra fixtures HTML locais em milissegundos, sem acoplamento à rede.
- **SQLite via PDO + integridade do histórico:** SQLite oferece persistência transacional zero-configuração para projetos locais/portfólio. O `AuditRepository` só persiste e compara auditorias completas (com todas as 15 verificações), evitando distorções no histórico.
- **Privacidade do próprio scanner:** o front-end não carrega fontes nem scripts de CDNs externos, constrói todo o DOM com `textContent` (neutralizando XSS vindo de HTML hostil auditado) e envia cabeçalhos rígidos (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`). O rate limiter nunca armazena IPs em texto claro: calcula `HMAC-SHA256` usando um sal gerado automaticamente fora do banco SQLite e fora de `public/` (ou via `LGPD_SCANNER_SALT`).
- **PHP 8.2+ puro sem framework e front-end sem build:** mantém o projeto legível de ponta a ponta, reduz superfície de ataque de dependências e permite clonar e rodar com um único comando (`php -S localhost:8000 -t public`).

---

## Roadmap

- [ ] Auditoria de subpáginas descobertas automaticamente (ex.: validar se o link da Política de Privacidade realmente responde HTTP 200 e contém seções mínimas da LGPD).
- [ ] Exportação de PDF renderizado no servidor (além do CSS de impressão já incluso).
- [ ] Modo opcional de inspeção dinâmica com navegador headless para detectar cookies e rastreadores gravados apenas via JavaScript após o carregamento.
- [ ] API pública documentada (OpenAPI) com chaves de acesso e fila assíncrona para auditorias em lote.
