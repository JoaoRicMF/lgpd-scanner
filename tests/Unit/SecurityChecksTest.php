<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Checks\Security\ClickjackingCheck;
use LgpdScanner\Checks\Security\ContentTypeOptionsCheck;
use LgpdScanner\Checks\Security\CspCheck;
use LgpdScanner\Checks\Security\HstsCheck;
use LgpdScanner\Checks\Security\HttpsRedirectCheck;
use LgpdScanner\Checks\Security\ReferrerPolicyCheck;
use LgpdScanner\Checks\Security\TlsCertificateCheck;
use LgpdScanner\Scanner\ScanContext;
use PHPUnit\Framework\TestCase;

final class SecurityChecksTest extends TestCase
{
    /**
     * @param array<string, list<string>> $headers
     * @param array<string, mixed> $tls
     * @param array<string, mixed> $httpProbe
     */
    private function makeContext(
        string $scheme = 'https',
        array $headers = [],
        array $tls = [],
        array $httpProbe = []
    ): ScanContext {
        $defaultTls = [
            'available' => $scheme === 'https',
            'valid' => $scheme === 'https',
            'subject' => 'exemplo.com.br',
            'issuer' => "Let's Encrypt",
            'valid_from' => '2026-01-01T00:00:00Z',
            'valid_to' => '2027-06-01T00:00:00Z',
            'days_remaining' => 150,
            'error' => null,
        ];

        $defaultProbe = [
            'checked' => true,
            'redirects_to_https' => $scheme === 'https',
            'method' => 'HEAD',
            'status_code' => $scheme === 'https' ? 301 : 200,
            'detail' => $scheme === 'https' ? 'HTTP redireciona para HTTPS (301 via HEAD).' : 'Sem HTTPS.',
        ];

        return new ScanContext(
            submittedUrl: $scheme . '://exemplo.com.br/',
            finalUrl: $scheme . '://exemplo.com.br/',
            finalHost: 'exemplo.com.br',
            finalScheme: $scheme,
            httpStatus: 200,
            headers: $headers,
            cookies: [],
            html: '<html><body>ok</body></html>',
            redirectChain: [],
            tlsInfo: array_merge($defaultTls, $tls),
            httpToHttpsProbe: array_merge($defaultProbe, $httpProbe)
        );
    }

    public function testHttpsRedirectCheckCoversOkWarningAndFail(): void
    {
        $check = new HttpsRedirectCheck();

        self::assertSame(CheckResult::STATUS_OK, $check->evaluate($this->makeContext('https'))->status);
        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('http'))->status);

        $noRedirectCtx = $this->makeContext('https', [], [], [
            'checked' => true,
            'redirects_to_https' => false,
            'detail' => 'HTTP respondeu 200 sem redirecionar.',
        ]);
        self::assertSame(CheckResult::STATUS_WARNING, $check->evaluate($noRedirectCtx)->status);
    }

    public function testTlsCertificateCheckHandlesValidExpiringSoonAndExpired(): void
    {
        $check = new TlsCertificateCheck();

        // >= 30 dias -> OK
        self::assertSame(CheckResult::STATUS_OK, $check->evaluate($this->makeContext('https', [], ['days_remaining' => 45]))->status);

        // < 30 dias -> Warning
        $soonRes = $check->evaluate($this->makeContext('https', [], ['days_remaining' => 12]));
        self::assertSame(CheckResult::STATUS_WARNING, $soonRes->status);
        self::assertStringContainsString('12 dia(s)', $soonRes->evidence);

        // Expirado -> Fail
        $expiredRes = $check->evaluate($this->makeContext('https', [], ['valid' => false, 'days_remaining' => -3]));
        self::assertSame(CheckResult::STATUS_FAIL, $expiredRes->status);

        // HTTP sem TLS -> Fail
        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('http'))->status);
    }

    public function testHstsCheck(): void
    {
        $check = new HstsCheck();

        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('https', []))->status);
        self::assertSame(
            CheckResult::STATUS_WARNING,
            $check->evaluate($this->makeContext('https', ['strict-transport-security' => ['max-age=3600']]))->status
        );
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['strict-transport-security' => ['max-age=31536000; includeSubDomains']]))->status
        );
    }

    public function testCspCheck(): void
    {
        $check = new CspCheck();

        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('https', []))->status);
        self::assertSame(
            CheckResult::STATUS_WARNING,
            $check->evaluate($this->makeContext('https', ['content-security-policy-report-only' => ["default-src 'self'"]]))->status
        );
        self::assertSame(
            CheckResult::STATUS_WARNING,
            $check->evaluate($this->makeContext('https', ['content-security-policy' => ["default-src 'self'; script-src 'self' 'unsafe-inline'"]]))->status
        );
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['content-security-policy' => ["default-src 'self'; script-src 'self'"]]))->status
        );
    }

    public function testContentTypeOptionsCheck(): void
    {
        $check = new ContentTypeOptionsCheck();

        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('https', []))->status);
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['x-content-type-options' => ['nosniff']]))->status
        );
    }

    public function testClickjackingCheckAcceptsXfoOrCspFrameAncestors(): void
    {
        $check = new ClickjackingCheck();

        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('https', []))->status);
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['x-frame-options' => ['SAMEORIGIN']]))->status
        );
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['content-security-policy' => ["frame-ancestors 'none'"]]))->status
        );
        self::assertSame(
            CheckResult::STATUS_FAIL,
            $check->evaluate($this->makeContext('https', ['content-security-policy' => ['frame-ancestors *']]))->status
        );
    }

    public function testReferrerPolicyCheck(): void
    {
        $check = new ReferrerPolicyCheck();

        self::assertSame(CheckResult::STATUS_FAIL, $check->evaluate($this->makeContext('https', []))->status);
        self::assertSame(
            CheckResult::STATUS_FAIL,
            $check->evaluate($this->makeContext('https', ['referrer-policy' => ['unsafe-url']]))->status
        );
        self::assertSame(
            CheckResult::STATUS_WARNING,
            $check->evaluate($this->makeContext('https', ['referrer-policy' => ['origin']]))->status
        );
        self::assertSame(
            CheckResult::STATUS_OK,
            $check->evaluate($this->makeContext('https', ['referrer-policy' => ['strict-origin-when-cross-origin']]))->status
        );
    }
}
