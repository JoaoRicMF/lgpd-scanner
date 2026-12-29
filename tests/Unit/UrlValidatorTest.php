<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Scanner\DnsResolverInterface;
use LgpdScanner\Scanner\Exceptions\HostUnreachableException;
use LgpdScanner\Scanner\Exceptions\InvalidUrlException;
use LgpdScanner\Scanner\Exceptions\SsrfBlockedException;
use LgpdScanner\Scanner\UrlValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UrlValidatorTest extends TestCase
{
    /**
     * @param array<string, list<string>> $map
     */
    private function makeValidator(array $map = []): UrlValidator
    {
        $resolver = new class ($map) implements DnsResolverInterface {
            /** @param array<string, list<string>> $map */
            public function __construct(private readonly array $map)
            {
            }

            public function resolve(string $hostname): array
            {
                return $this->map[$hostname] ?? [];
            }
        };

        return new UrlValidator($resolver);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function blockedSsrfUrlsProvider(): array
    {
        return [
            'IPv4 loopback' => ['http://127.0.0.1/'],
            'IPv4 loopback range' => ['https://127.255.0.1/admin'],
            'IPv4 10/8 private' => ['http://10.0.0.1/'],
            'IPv4 172.16/12 lower' => ['http://172.16.0.1/'],
            'IPv4 172.16/12 upper' => ['http://172.31.255.254/'],
            'IPv4 192.168/16 private' => ['http://192.168.1.1/'],
            'IPv4 link-local cloud IMDS' => ['http://169.254.169.254/latest/meta-data/'],
            'IPv4 unspecified 0/8' => ['http://0.0.0.0/'],
            'IPv4 CGNAT 100.64/10' => ['http://100.64.0.1/'],
            'IPv4 multicast' => ['http://224.0.0.1/'],
            'IPv6 loopback' => ['http://[::1]/'],
            'IPv6 ULA fc00::/7' => ['https://[fc00::1]/'],
            'IPv6 ULA fd00::/8' => ['https://[fd12:3456:789a::1]/'],
            'IPv6 link-local fe80::/10' => ['http://[fe80::1]/'],
            'IPv4-mapped IPv6 loopback' => ['http://[::ffff:127.0.0.1]/'],
            'IPv4-mapped IPv6 IMDS' => ['http://[::ffff:169.254.169.254]/'],
            'IPv6 NAT64 private' => ['http://[64:ff9b::10.0.0.1]/'],
            'localhost hostname' => ['http://localhost/'],
            'subdomain localhost' => ['http://api.localhost/'],
            'internal hostname' => ['https://metadata.google.internal/'],
            'local mDNS hostname' => ['http://printer.local/'],
            'decimal obfuscated IPv4' => ['http://2130706433/'],
            'hex obfuscated IPv4' => ['http://0x7f000001/'],
            'octal obfuscated IPv4' => ['http://0177.0.0.1/'],
            'embedded credentials' => ['https://admin:secret@exemplo.com.br/'],
            'non-standard port 8080' => ['http://93.184.216.34:8080/'],
            'internal SSH port 22' => ['http://93.184.216.34:22/'],
        ];
    }

    #[DataProvider('blockedSsrfUrlsProvider')]
    public function testBlocksInternalAndSsrfUrlsWithoutNetworkAccess(string $url): void
    {
        $validator = $this->makeValidator();

        $this->expectException(SsrfBlockedException::class);
        $validator->validateAndResolve($url);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidSchemeUrlsProvider(): array
    {
        return [
            'file scheme' => ['file:///etc/passwd'],
            'ftp scheme' => ['ftp://exemplo.com.br/arquivo.txt'],
            'gopher scheme' => ['gopher://127.0.0.1:6379/_INFO'],
            'javascript scheme' => ['javascript:alert(1)'],
            'data URI' => ['data:text/html,<h1>x</h1>'],
            'empty string' => [''],
            'whitespace injection' => ["https://exemplo.com.br/\r\nX-Injected: 1"],
        ];
    }

    #[DataProvider('invalidSchemeUrlsProvider')]
    public function testRejectsInvalidSchemesAndMalformedUrls(string $url): void
    {
        $validator = $this->makeValidator();

        $this->expectException(InvalidUrlException::class);
        $validator->validateAndResolve($url);
    }

    public function testBlocksDomainWhenAnyResolvedDnsIpIsPrivate(): void
    {
        $validator = $this->makeValidator([
            'duplo.exemplo.com.br' => ['93.184.216.34', '10.0.0.5'],
        ]);

        $this->expectException(SsrfBlockedException::class);
        $validator->validateAndResolve('https://duplo.exemplo.com.br/');
    }

    public function testAllowsPublicDualStackDomainAndSeparatesIpv4AndIpv6(): void
    {
        $validator = $this->makeValidator([
            'publico.exemplo.com.br' => ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'],
        ]);

        $target = $validator->validateAndResolve('https://publico.exemplo.com.br/pagina?a=1');

        self::assertSame('https', $target->scheme);
        self::assertSame('publico.exemplo.com.br', $target->host);
        self::assertSame(443, $target->port);
        self::assertSame(['93.184.216.34'], $target->ipv4s);
        self::assertSame(['2606:2800:220:1:248:1893:25c8:1946'], $target->ipv6s);
        self::assertFalse($target->hostIsIpLiteral);
    }

    public function testThrowsHostUnreachableWhenDnsReturnsEmpty(): void
    {
        $validator = $this->makeValidator([]);

        $this->expectException(HostUnreachableException::class);
        $validator->validateAndResolve('https://inexistente.exemplo.invalid/');
    }

    public function testFormatsCurlResolveEntryCorrectlyForIpv4AndIpv6(): void
    {
        self::assertSame(
            'exemplo.com.br:443:93.184.216.34',
            UrlValidator::formatCurlResolveEntry('exemplo.com.br', 443, '93.184.216.34')
        );

        self::assertSame(
            'exemplo.com.br:443:[2606:2800:220:1:248:1893:25c8:1946]',
            UrlValidator::formatCurlResolveEntry('exemplo.com.br', 443, '2606:2800:220:1:248:1893:25c8:1946')
        );
    }

    public function testNormalizesHistoryUrlConsistently(): void
    {
        self::assertSame(
            'https://exemplo.com.br/',
            UrlValidator::normalizeForHistory('HTTPS://EXEMPLO.COM.BR:443')
        );
        self::assertSame(
            'https://exemplo.com.br/sobre',
            UrlValidator::normalizeForHistory('https://exemplo.com.br/sobre/#secao')
        );
    }
}
