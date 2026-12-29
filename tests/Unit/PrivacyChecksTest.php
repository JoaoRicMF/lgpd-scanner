<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Checks\Privacy\CookieBannerCheck;
use LgpdScanner\Checks\Privacy\DpoContactCheck;
use LgpdScanner\Checks\Privacy\FormsConsentCheck;
use LgpdScanner\Checks\Privacy\PrivacyPolicyCheck;
use LgpdScanner\Checks\Privacy\TermsOfUseCheck;
use LgpdScanner\Scanner\ScanContext;
use PHPUnit\Framework\TestCase;

final class PrivacyChecksTest extends TestCase
{
    /** @return list<array{id: string, name: string, vendor: string, category: string, patterns: list<string>}> */
    private function loadTrackers(): array
    {
        return require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'trackers.php';
    }

    /**
     * @param list<string> $rawSetCookies
     */
    private function contextFromHtml(string $html, array $rawSetCookies = []): ScanContext
    {
        $cookies = [];
        foreach ($rawSetCookies as $raw) {
            $parsed = ScanContext::parseSetCookieHeader($raw, 'exemplo.com.br', 'exemplo.com.br');
            if ($parsed !== null) {
                $cookies[] = $parsed;
            }
        }

        return new ScanContext(
            submittedUrl: 'https://exemplo.com.br/',
            finalUrl: 'https://exemplo.com.br/',
            finalHost: 'exemplo.com.br',
            finalScheme: 'https',
            httpStatus: 200,
            headers: ['content-type' => ['text/html; charset=utf-8']],
            cookies: $cookies,
            html: $html
        );
    }

    private function contextFromFixture(string $fixtureName): ScanContext
    {
        $path = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'Fixtures' . DIRECTORY_SEPARATOR . $fixtureName;
        $html = file_get_contents($path);
        self::assertIsString($html);

        return $this->contextFromHtml($html);
    }

    public function testExemplarySitePassesAllFivePrivacyChecks(): void
    {
        $context = $this->contextFromFixture('exemplary.html');

        self::assertSame(CheckResult::STATUS_OK, (new PrivacyPolicyCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_OK, (new CookieBannerCheck($this->loadTrackers()))->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_OK, (new TermsOfUseCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_OK, (new DpoContactCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_OK, (new FormsConsentCheck())->evaluate($context)->status);
    }

    public function testProblematicSiteFailsAllFivePrivacyChecks(): void
    {
        $context = $this->contextFromFixture('problematic.html');

        self::assertSame(CheckResult::STATUS_FAIL, (new PrivacyPolicyCheck())->evaluate($context)->status);
        // problematic.html possui rastreadores (GA, GTM, Meta Pixel, Hotjar) sem banner -> deve falhar!
        self::assertSame(CheckResult::STATUS_FAIL, (new CookieBannerCheck($this->loadTrackers()))->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new TermsOfUseCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new DpoContactCheck())->evaluate($context)->status);

        $formsResult = (new FormsConsentCheck())->evaluate($context);
        self::assertSame(CheckResult::STATUS_FAIL, $formsResult->status);
        self::assertStringContainsString('CPF/CNPJ', $formsResult->evidence);
        self::assertStringContainsString('e-mail', $formsResult->evidence);
    }

    public function testCookieBannerCheckIsContextualOkWhenNoTrackersAndNoNonEssentialCookies(): void
    {
        $cleanHtml = '<!DOCTYPE html><html><body><h1>Site institucional limpo</h1><p>Sem rastreadores.</p></body></html>';
        $context = $this->contextFromHtml($cleanHtml);

        $result = (new CookieBannerCheck($this->loadTrackers()))->evaluate($context);

        self::assertSame(CheckResult::STATUS_OK, $result->status);
        self::assertTrue($result->metadata['contextual_ok'] ?? false);
        self::assertStringContainsString('adequado neste contexto', $result->evidence);
    }

    public function testCookieBannerCheckFailsWhenTrackerOrThirdPartyCookieExistsWithoutBanner(): void
    {
        $check = new CookieBannerCheck($this->loadTrackers());

        // Cenario 1: rastreador conhecido no HTML sem banner
        $trackerHtml = '<html><head><script src="https://connect.facebook.net/pt_BR/fbevents.js"></script></head><body><h1>Sem banner</h1></body></html>';
        $trackerRes = $check->evaluate($this->contextFromHtml($trackerHtml));
        self::assertSame(CheckResult::STATUS_FAIL, $trackerRes->status);
        self::assertStringContainsString('Meta Pixel', $trackerRes->evidence);

        // Cenario 2: cookie de terceiro no Set-Cookie sem banner (mesmo sem script no HTML)
        $thirdPartyCookieCtx = $this->contextFromHtml(
            '<html><body><h1>Pagina limpa no HTML, mas com cookie de terceiro</h1></body></html>',
            ['ads_uid=999; Domain=.adnetwork.example; Path=/; Secure; SameSite=None']
        );
        $cookieRes = $check->evaluate($thirdPartyCookieCtx);
        self::assertSame(CheckResult::STATUS_FAIL, $cookieRes->status);
        self::assertStringContainsString('cookie de terceiro', $cookieRes->evidence);
    }

    public function testMalformedHtmlIsParsedSafelyWithoutErrors(): void
    {
        $context = $this->contextFromFixture('malformed.html');

        self::assertSame(CheckResult::STATUS_OK, (new PrivacyPolicyCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_OK, (new DpoContactCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new FormsConsentCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new TermsOfUseCheck())->evaluate($context)->status);
    }

    public function testEmptyHtmlDoesNotCrashAndHandlesContextualRulesGracefully(): void
    {
        $context = $this->contextFromFixture('empty.html');

        self::assertSame(CheckResult::STATUS_FAIL, (new PrivacyPolicyCheck())->evaluate($context)->status);
        // Sem rastreadores e sem cookies na pagina vazia -> banner contextualmente dispensavel (OK).
        self::assertSame(CheckResult::STATUS_OK, (new CookieBannerCheck($this->loadTrackers()))->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new TermsOfUseCheck())->evaluate($context)->status);
        self::assertSame(CheckResult::STATUS_FAIL, (new DpoContactCheck())->evaluate($context)->status);
        // Sem formularios na pagina vazia -> OK com evidencia clara.
        self::assertSame(CheckResult::STATUS_OK, (new FormsConsentCheck())->evaluate($context)->status);
    }
}
