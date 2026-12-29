<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Checks\Cookies\CookieFlagsCheck;
use LgpdScanner\Checks\Cookies\FirstVisitCookiesCheck;
use LgpdScanner\Checks\Cookies\TrackersCheck;
use LgpdScanner\Checks\Privacy\CookieBannerCheck;
use LgpdScanner\Checks\Privacy\DpoContactCheck;
use LgpdScanner\Checks\Privacy\FormsConsentCheck;
use LgpdScanner\Checks\Privacy\PrivacyPolicyCheck;
use LgpdScanner\Checks\Privacy\TermsOfUseCheck;
use LgpdScanner\Checks\Security\ClickjackingCheck;
use LgpdScanner\Checks\Security\ContentTypeOptionsCheck;
use LgpdScanner\Checks\Security\CspCheck;
use LgpdScanner\Checks\Security\HstsCheck;
use LgpdScanner\Checks\Security\HttpsRedirectCheck;
use LgpdScanner\Checks\Security\ReferrerPolicyCheck;
use LgpdScanner\Checks\Security\TlsCertificateCheck;
use LgpdScanner\Report\AuditDiff;
use LgpdScanner\Report\ScoreCalculator;
use LgpdScanner\Scanner\DnsResolverInterface;
use LgpdScanner\Scanner\SafeHttpClient;
use LgpdScanner\Scanner\ScanContext;
use LgpdScanner\Scanner\ScannerEngine;
use LgpdScanner\Scanner\UrlValidator;
use LgpdScanner\Storage\AuditRepository;
use LgpdScanner\Storage\Database;
use PHPUnit\Framework\TestCase;

final class AuditHistoryAndDiffTest extends TestCase
{
    private function makeEngine(AuditRepository $repo, bool $fullSuite = true): ScannerEngine
    {
        $root = dirname(__DIR__, 2);
        $weights = require $root . '/config/weights.php';
        $trackers = require $root . '/config/trackers.php';

        $dns = new class implements DnsResolverInterface {
            public function resolve(string $hostname): array
            {
                return [];
            }
        };

        $httpClient = new SafeHttpClient(new UrlValidator($dns));
        $calculator = new ScoreCalculator($weights);

        $checks = [
            new PrivacyPolicyCheck(),
            new CookieBannerCheck($trackers),
            new TermsOfUseCheck(),
            new DpoContactCheck(),
            new FormsConsentCheck(),
        ];

        if ($fullSuite) {
            $checks = array_merge($checks, [
                new FirstVisitCookiesCheck(),
                new TrackersCheck($trackers),
                new CookieFlagsCheck(),
                new HttpsRedirectCheck(),
                new TlsCertificateCheck(),
                new HstsCheck(),
                new CspCheck(),
                new ContentTypeOptionsCheck(),
                new ClickjackingCheck(),
                new ReferrerPolicyCheck(),
            ]);
        }

        return new ScannerEngine($httpClient, $calculator, $checks, $repo);
    }

    public function testSavesCompleteAuditsAndComputesDiffOnReaudit(): void
    {
        $pdo = Database::connect(':memory:');
        $repo = new AuditRepository($pdo);
        $engine = $this->makeEngine($repo, fullSuite: true);

        $problematicHtml = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/problematic.html');
        $exemplaryHtml = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/exemplary.html');

        // 1a auditoria: site problematico (sem HTTPS nos headers simulados, sem politica, com rastreadores)
        $firstCtx = new ScanContext(
            submittedUrl: 'https://loja.exemplo.com.br',
            finalUrl: 'https://loja.exemplo.com.br/',
            finalHost: 'loja.exemplo.com.br',
            finalScheme: 'http',
            httpStatus: 200,
            headers: [],
            cookies: [
                ScanContext::parseSetCookieHeader('_ga=123; Domain=.ad.example; Path=/', 'loja.exemplo.com.br', 'loja.exemplo.com.br'),
            ],
            html: $problematicHtml
        );

        $firstReport = $engine->auditContext($firstCtx);
        self::assertNotNull($firstReport->id);
        self::assertNull($firstReport->comparison);
        self::assertLessThan(20, $firstReport->scoreBreakdown['score']);

        // 2a auditoria na mesma URL (sem barra final para testar normalizacao): agora exemplar!
        $secondCtx = new ScanContext(
            submittedUrl: 'https://loja.exemplo.com.br/',
            finalUrl: 'https://loja.exemplo.com.br',
            finalHost: 'loja.exemplo.com.br',
            finalScheme: 'https',
            httpStatus: 200,
            headers: [
                'strict-transport-security' => ['max-age=31536000; includeSubDomains'],
                'content-security-policy' => ["default-src 'self'; frame-ancestors 'none'"],
                'x-content-type-options' => ['nosniff'],
                'x-frame-options' => ['DENY'],
                'referrer-policy' => ['strict-origin-when-cross-origin'],
            ],
            cookies: [],
            html: $exemplaryHtml,
            redirectChain: [],
            tlsInfo: [
                'available' => true,
                'valid' => true,
                'subject' => 'loja.exemplo.com.br',
                'issuer' => "Let's Encrypt",
                'valid_from' => '2026-01-01T00:00:00Z',
                'valid_to' => '2027-06-01T00:00:00Z',
                'days_remaining' => 150,
                'error' => null,
            ],
            httpToHttpsProbe: [
                'checked' => true,
                'redirects_to_https' => true,
                'method' => 'HEAD',
                'status_code' => 301,
                'detail' => 'HTTP redireciona para HTTPS (301 via HEAD).',
            ]
        );

        $secondReport = $engine->auditContext($secondCtx);
        self::assertNotNull($secondReport->id);
        self::assertSame(100, $secondReport->scoreBreakdown['score']);
        self::assertNotNull($secondReport->comparison);
        self::assertSame('up', $secondReport->comparison['direction']);
        self::assertGreaterThan(80, $secondReport->comparison['score_delta']);
        self::assertNotEmpty($secondReport->comparison['resolved']);
        self::assertSame([], $secondReport->comparison['new_issues']);

        // Historico deve conter exatamente 2 registros completos.
        $history = $repo->listRecent(10);
        self::assertCount(2, $history);
        self::assertSame($secondReport->id, $history[0]['id']);
        self::assertSame($firstReport->id, $history[1]['id']);
    }

    public function testDoesNotPersistOrComparePartialAudits(): void
    {
        $pdo = Database::connect(':memory:');
        $repo = new AuditRepository($pdo);
        $partialEngine = $this->makeEngine($repo, fullSuite: false); // apenas 5 checks

        $exemplaryHtml = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/exemplary.html');
        $ctx = new ScanContext(
            submittedUrl: 'https://parcial.exemplo.com.br/',
            finalUrl: 'https://parcial.exemplo.com.br/',
            finalHost: 'parcial.exemplo.com.br',
            finalScheme: 'https',
            httpStatus: 200,
            headers: [],
            cookies: [],
            html: $exemplaryHtml
        );

        $partialReport = $partialEngine->auditContext($ctx);

        // Auditoria parcial nao deve ser salva no historico nem gerar diff.
        self::assertNull($partialReport->id);
        self::assertNull($partialReport->comparison);
        self::assertSame([], $repo->listRecent(10));
        self::assertNull($repo->saveComplete($partialReport));

        // AuditDiff tambem rejeita comparacao quando qualquer lado tem menos de 15 checks.
        self::assertNull(AuditDiff::compare($partialReport->toArray(), $partialReport->toArray()));
    }
}
