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
use LgpdScanner\Report\ScoreCalculator;
use LgpdScanner\Scanner\DnsResolverInterface;
use LgpdScanner\Scanner\SafeHttpClient;
use LgpdScanner\Scanner\ScanContext;
use LgpdScanner\Scanner\ScannerEngine;
use LgpdScanner\Scanner\UrlValidator;
use PHPUnit\Framework\TestCase;

/**
 * Valida a integracao completa das 15 verificacoes e a integridade da serializacao JSON do relatorio.
 */
final class EndToEndReportTest extends TestCase
{
    private function makeFullEngine(): ScannerEngine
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

        return new ScannerEngine(
            new SafeHttpClient(new UrlValidator($dns)),
            new ScoreCalculator($weights),
            [
                new PrivacyPolicyCheck(),
                new CookieBannerCheck($trackers),
                new TermsOfUseCheck(),
                new DpoContactCheck(),
                new FormsConsentCheck(),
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
            ]
        );
    }

    public function testJsonExportDoesNotLeakCookieValuesAndIncludesDisclaimer(): void
    {
        $engine = $this->makeFullEngine();
        $html = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/malformed.html');

        $ctx = new ScanContext(
            submittedUrl: 'https://teste.exemplo.com.br/',
            finalUrl: 'https://teste.exemplo.com.br/',
            finalHost: 'teste.exemplo.com.br',
            finalScheme: 'https',
            httpStatus: 200,
            headers: [],
            cookies: [
                ScanContext::parseSetCookieHeader(
                    'session_token=SUPER_SECRET_VALUE_999; Path=/; Secure; HttpOnly; SameSite=Lax',
                    'teste.exemplo.com.br',
                    'teste.exemplo.com.br'
                ),
            ],
            html: $html
        );

        $reportArray = $engine->auditContext($ctx)->toArray();
        $json = json_encode($reportArray, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        self::assertIsString($json);
        self::assertStringNotContainsString('SUPER_SECRET_VALUE_999', $json);
        self::assertSame(15, $reportArray['counts']['total']);
        self::assertStringContainsString('não constitui parecer jurídico', strtolower($reportArray['scanner']['disclaimer']));
        self::assertArrayHasKey('high', $reportArray['grouped_findings']);
        self::assertArrayHasKey('medium', $reportArray['grouped_findings']);
        self::assertArrayHasKey('low', $reportArray['grouped_findings']);
        self::assertArrayHasKey('ok', $reportArray['grouped_findings']);
    }
}
