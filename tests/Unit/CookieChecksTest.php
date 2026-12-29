<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Checks\Cookies\CookieFlagsCheck;
use LgpdScanner\Checks\Cookies\FirstVisitCookiesCheck;
use LgpdScanner\Checks\Cookies\TrackersCheck;
use LgpdScanner\Scanner\ScanContext;
use PHPUnit\Framework\TestCase;

final class CookieChecksTest extends TestCase
{
    /** @return list<array{id: string, name: string, vendor: string, category: string, patterns: list<string>}> */
    private function loadTrackersConfig(): array
    {
        return require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'trackers.php';
    }

    /**
     * @param list<string> $rawSetCookies
     */
    private function makeContext(string $html = '', array $rawSetCookies = [], string $finalHost = 'exemplo.com.br'): ScanContext
    {
        $cookies = [];
        foreach ($rawSetCookies as $raw) {
            $parsed = ScanContext::parseSetCookieHeader($raw, $finalHost, $finalHost);
            if ($parsed !== null) {
                $cookies[] = $parsed;
            }
        }

        return new ScanContext(
            submittedUrl: 'https://' . $finalHost . '/',
            finalUrl: 'https://' . $finalHost . '/',
            finalHost: $finalHost,
            finalScheme: 'https',
            httpStatus: 200,
            headers: [],
            cookies: $cookies,
            html: $html
        );
    }

    public function testFirstVisitCookiesOkWhenNoneSet(): void
    {
        $result = (new FirstVisitCookiesCheck())->evaluate($this->makeContext());
        self::assertSame(CheckResult::STATUS_OK, $result->status);
    }

    public function testFirstVisitCookiesWarnsOnFirstPartyOnlyAndFailsOnThirdPartyOrTracking(): void
    {
        $firstPartyCtx = $this->makeContext('', [
            'csrf_token=abc123; Path=/; Secure; HttpOnly; SameSite=Lax',
        ]);
        $firstPartyRes = (new FirstVisitCookiesCheck())->evaluate($firstPartyCtx);
        self::assertSame(CheckResult::STATUS_WARNING, $firstPartyRes->status);

        $thirdPartyCtx = $this->makeContext('', [
            'ad_id=xyz; Domain=.adnetwork.example; Path=/; Secure; SameSite=None',
            '_ga=GA1.2.123456; Domain=.exemplo.com.br; Path=/',
        ]);
        $thirdPartyRes = (new FirstVisitCookiesCheck())->evaluate($thirdPartyCtx);
        self::assertSame(CheckResult::STATUS_FAIL, $thirdPartyRes->status);
        self::assertSame(1, $thirdPartyRes->metadata['third_party_count']);
        self::assertStringContainsString('terceiros', $thirdPartyRes->evidence);
    }

    public function testTrackersCheckAgainstExemplaryAndProblematicFixtures(): void
    {
        $check = new TrackersCheck($this->loadTrackersConfig());

        $exemplaryHtml = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/exemplary.html');
        $exemplaryRes = $check->evaluate($this->makeContext($exemplaryHtml));
        self::assertSame(CheckResult::STATUS_OK, $exemplaryRes->status);
        self::assertSame([], $exemplaryRes->metadata['trackers']);

        $problematicHtml = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/problematic.html');
        $problematicRes = $check->evaluate($this->makeContext($problematicHtml));
        self::assertSame(CheckResult::STATUS_FAIL, $problematicRes->status);

        $ids = array_column($problematicRes->metadata['trackers'], 'id');
        self::assertContains('google_analytics', $ids);
        self::assertContains('google_tag_manager', $ids);
        self::assertContains('meta_pixel', $ids);
        self::assertContains('hotjar', $ids);
    }

    public function testTrackersCheckWarnsOnSingleAnalyticsTracker(): void
    {
        $check = new TrackersCheck($this->loadTrackersConfig());
        $html = '<html><head><script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script></head><body></body></html>';

        $res = $check->evaluate($this->makeContext($html));
        self::assertSame(CheckResult::STATUS_WARNING, $res->status);
    }

    public function testCookieFlagsEvaluatesSecureHttpOnlyAndSameSite(): void
    {
        $check = new CookieFlagsCheck();

        // Sem cookies -> OK
        self::assertSame(CheckResult::STATUS_OK, $check->evaluate($this->makeContext())->status);

        // Todos protegidos -> OK
        $goodCtx = $this->makeContext('', [
            'session_id=abc; Path=/; Secure; HttpOnly; SameSite=Lax',
        ]);
        self::assertSame(CheckResult::STATUS_OK, $check->evaluate($goodCtx)->status);

        // Sem SameSite explicito apenas -> Warning
        $warnCtx = $this->makeContext('', [
            'prefs=dark; Path=/; Secure; HttpOnly',
        ]);
        self::assertSame(CheckResult::STATUS_WARNING, $check->evaluate($warnCtx)->status);

        // Cookie de sessao sem Secure e sem HttpOnly -> Fail
        $badCtx = $this->makeContext('', [
            'PHPSESSID=12345; Path=/',
        ]);
        $badRes = $check->evaluate($badCtx);
        self::assertSame(CheckResult::STATUS_FAIL, $badRes->status);
        self::assertStringContainsString('Secure', $badRes->evidence);
        self::assertStringContainsString('HttpOnly', $badRes->evidence);
    }
}
