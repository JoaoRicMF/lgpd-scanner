<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Scanner\Exceptions\RateLimitException;
use LgpdScanner\Storage\Database;
use LgpdScanner\Storage\RateLimiter;
use LgpdScanner\Storage\SaltProvider;
use PHPUnit\Framework\TestCase;

final class RateLimiterTest extends TestCase
{
    private string $tempSaltFile;

    protected function setUp(): void
    {
        $this->tempSaltFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'lgpd_test_salt_' . bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        if (is_file($this->tempSaltFile)) {
            @unlink($this->tempSaltFile);
        }
    }

    public function testSaltProviderAutoGeneratesExternalSaltAndReusesIt(): void
    {
        self::assertFileDoesNotExist($this->tempSaltFile);

        $provider = new SaltProvider($this->tempSaltFile, allowEnvOverride: false);
        $firstSalt = $provider->getSalt();
        $secondSalt = $provider->getSalt();

        self::assertFileExists($this->tempSaltFile);
        self::assertSame(64, strlen($firstSalt)); // 32 bytes hex = 256 bits
        self::assertSame($firstSalt, $secondSalt);
    }

    public function testEnforcesPerIpLimitExpiresWindowAndNeverStoresPlainIp(): void
    {
        $pdo = Database::connect(':memory:');
        $saltProvider = new SaltProvider($this->tempSaltFile, allowEnvOverride: false);
        $limiter = new RateLimiter($pdo, $saltProvider, maxRequests: 3, windowSeconds: 60);

        $baseTime = 1_700_000_000;
        $ip = '203.0.113.42';

        // 3 requisicoes permitidas dentro da janela.
        $limiter->assertAllowed($ip, $baseTime);
        $limiter->assertAllowed($ip, $baseTime + 5);
        $limiter->assertAllowed($ip, $baseTime + 10);

        // IP diferente nao e afetado.
        $limiter->assertAllowed('198.51.100.7', $baseTime + 12);

        // Confirma que o IP em texto claro nao esta salvo no SQLite.
        $storedHashes = $pdo->query('SELECT ip_hash FROM rate_limits')->fetchAll(\PDO::FETCH_COLUMN);
        self::assertNotContains($ip, $storedHashes);
        self::assertContains($limiter->hashIp($ip), $storedHashes);

        // 4a requisicao no mesmo IP dentro de 60s deve falhar com RateLimitException.
        try {
            $limiter->assertAllowed($ip, $baseTime + 15);
            self::fail('Era esperada RateLimitException ao exceder limite.');
        } catch (RateLimitException $e) {
            self::assertSame(429, $e->getHttpStatus());
            self::assertSame(45, $e->getRetryAfterSeconds());
        }

        // Apos a janela expirar (baseTime + 61s), volta a permitir.
        $limiter->assertAllowed($ip, $baseTime + 61);
        self::assertTrue(true);
    }
}
