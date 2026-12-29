<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Scanner\DnsResolverInterface;
use LgpdScanner\Scanner\Exceptions\HostUnreachableException;
use LgpdScanner\Scanner\Exceptions\SsrfBlockedException;
use LgpdScanner\Scanner\HttpResponse;
use LgpdScanner\Scanner\HttpTransportInterface;
use LgpdScanner\Scanner\ResolvedTarget;
use LgpdScanner\Scanner\SafeHttpClient;
use LgpdScanner\Scanner\UrlValidator;
use PHPUnit\Framework\TestCase;

final class SafeHttpClientTest extends TestCase
{
    /**
     * @param array<string, list<string>> $dnsMap
     */
    private function makeValidator(array $dnsMap): UrlValidator
    {
        $resolver = new class ($dnsMap) implements DnsResolverInterface {
            /** @param array<string, list<string>> $dnsMap */
            public function __construct(private readonly array $dnsMap)
            {
            }

            public function resolve(string $hostname): array
            {
                return $this->dnsMap[$hostname] ?? [];
            }
        };

        return new UrlValidator($resolver);
    }

    public function testPinsIpv6SuccessfullyWhenHostIsIpv6Only(): void
    {
        $ipv6 = '2606:2800:220:1:248:1893:25c8:1946';
        $validator = $this->makeValidator([
            'v6.exemplo.com.br' => [$ipv6],
        ]);

        $recordedPins = [];
        $tlsPin = null;

        $transport = new class ($recordedPins, $tlsPin) implements HttpTransportInterface {
            /** @param list<array{method: string, url: string, ip: string, resolve: string}> $recordedPins */
            public function __construct(private array &$recordedPins, private ?string &$tlsPin)
            {
            }

            public function request(
                ResolvedTarget $target,
                string $pinnedIp,
                string $method = 'GET',
                int $timeoutSeconds = 10,
                int $maxBodyBytes = 2_097_152,
                bool $truncateInsteadOfThrow = false
            ): HttpResponse {
                $this->recordedPins[] = [
                    'method' => $method,
                    'url' => $target->url,
                    'ip' => $pinnedIp,
                    'resolve' => UrlValidator::formatCurlResolveEntry($target->host, $target->port, $pinnedIp),
                ];

                if ($target->scheme === 'http') {
                    return new HttpResponse(301, ['location' => ['https://v6.exemplo.com.br/']], '', $pinnedIp);
                }

                return new HttpResponse(200, ['content-type' => ['text/html']], '<html><body>OK IPv6</body></html>', $pinnedIp);
            }

            public function inspectTlsCertificate(ResolvedTarget $target, string $pinnedIp, int $timeoutSeconds = 5): array
            {
                $this->tlsPin = $pinnedIp;
                return [
                    'available' => true,
                    'valid' => true,
                    'subject' => $target->host,
                    'issuer' => 'Test CA',
                    'valid_from' => '2026-01-01T00:00:00Z',
                    'valid_to' => '2027-01-01T00:00:00Z',
                    'days_remaining' => 120,
                    'error' => null,
                ];
            }
        };

        $client = new SafeHttpClient($validator, $transport);
        $context = $client->fetch('https://v6.exemplo.com.br/');

        self::assertSame($ipv6, $context->pinnedIp);
        self::assertSame($ipv6, $tlsPin);
        self::assertSame('v6.exemplo.com.br:443:[' . $ipv6 . ']', $recordedPins[0]['resolve']);
        self::assertTrue($context->httpToHttpsProbe['redirects_to_https']);
        self::assertSame('HEAD', $context->httpToHttpsProbe['method']);
    }

    public function testFallsBackFromIpv6ToValidatedIpv4OnConnectFailure(): void
    {
        $ipv6 = '2606:2800:220:1:248:1893:25c8:1946';
        $ipv4 = '93.184.216.34';

        $validator = $this->makeValidator([
            'dual.exemplo.com.br' => [$ipv4, $ipv6],
        ]);

        $attemptedIps = [];

        $transport = new class ($attemptedIps, $ipv6) implements HttpTransportInterface {
            /** @param list<string> $attemptedIps */
            public function __construct(private array &$attemptedIps, private readonly string $failingIpv6)
            {
            }

            public function request(
                ResolvedTarget $target,
                string $pinnedIp,
                string $method = 'GET',
                int $timeoutSeconds = 10,
                int $maxBodyBytes = 2_097_152,
                bool $truncateInsteadOfThrow = false
            ): HttpResponse {
                $this->attemptedIps[] = $method . ':' . $target->scheme . ':' . $pinnedIp;

                if ($pinnedIp === $this->failingIpv6) {
                    throw new HostUnreachableException('Sem rota IPv6 na rede local.');
                }

                if ($target->scheme === 'http') {
                    return new HttpResponse(301, ['location' => ['https://dual.exemplo.com.br/']], '', $pinnedIp);
                }

                return new HttpResponse(200, [], '<html><body>Fallback IPv4 OK</body></html>', $pinnedIp);
            }

            public function inspectTlsCertificate(ResolvedTarget $target, string $pinnedIp, int $timeoutSeconds = 5): array
            {
                return [
                    'available' => true,
                    'valid' => true,
                    'subject' => $target->host,
                    'issuer' => 'Test CA',
                    'valid_from' => '2026-01-01T00:00:00Z',
                    'valid_to' => '2027-01-01T00:00:00Z',
                    'days_remaining' => 90,
                    'error' => null,
                ];
            }
        };

        $client = new SafeHttpClient($validator, $transport, preferIpv6: true);
        $context = $client->fetch('https://dual.exemplo.com.br/');

        self::assertSame($ipv4, $context->pinnedIp);
        self::assertSame('GET:https:' . $ipv6, $attemptedIps[0]);
        self::assertSame('GET:https:' . $ipv4, $attemptedIps[1]);
    }

    public function testHttpToHttpsProbeFallsBackToLightweightGetWhenHeadReturns403Or405(): void
    {
        $validator = $this->makeValidator([
            'waf.exemplo.com.br' => ['93.184.216.34'],
        ]);

        $probeCalls = [];

        $transport = new class ($probeCalls) implements HttpTransportInterface {
            /** @param list<array{method: string, scheme: string, maxBytes: int, truncate: bool}> $probeCalls */
            public function __construct(private array &$probeCalls)
            {
            }

            public function request(
                ResolvedTarget $target,
                string $pinnedIp,
                string $method = 'GET',
                int $timeoutSeconds = 10,
                int $maxBodyBytes = 2_097_152,
                bool $truncateInsteadOfThrow = false
            ): HttpResponse {
                if ($target->scheme === 'http') {
                    $this->probeCalls[] = [
                        'method' => $method,
                        'scheme' => $target->scheme,
                        'maxBytes' => $maxBodyBytes,
                        'truncate' => $truncateInsteadOfThrow,
                    ];

                    if ($method === 'HEAD') {
                        return new HttpResponse(405, [], '', $pinnedIp);
                    }

                    return new HttpResponse(
                        301,
                        ['location' => ['https://waf.exemplo.com.br/']],
                        '',
                        $pinnedIp
                    );
                }

                return new HttpResponse(200, [], '<html><body>Site com WAF</body></html>', $pinnedIp);
            }

            public function inspectTlsCertificate(ResolvedTarget $target, string $pinnedIp, int $timeoutSeconds = 5): array
            {
                return [
                    'available' => true,
                    'valid' => true,
                    'subject' => $target->host,
                    'issuer' => 'Test CA',
                    'valid_from' => '2026-01-01T00:00:00Z',
                    'valid_to' => '2027-01-01T00:00:00Z',
                    'days_remaining' => 90,
                    'error' => null,
                ];
            }
        };

        $client = new SafeHttpClient($validator, $transport);
        $context = $client->fetch('https://waf.exemplo.com.br/');

        self::assertCount(2, $probeCalls);
        self::assertSame('HEAD', $probeCalls[0]['method']);
        self::assertSame('GET', $probeCalls[1]['method']);
        self::assertSame(SafeHttpClient::PROBE_GET_MAX_BYTES, $probeCalls[1]['maxBytes']);
        self::assertTrue($probeCalls[1]['truncate']);

        self::assertTrue($context->httpToHttpsProbe['redirects_to_https']);
        self::assertSame('GET_fallback', $context->httpToHttpsProbe['method']);
    }

    public function testRevalidatesAntiSsrfOnEveryRedirectHop(): void
    {
        $validator = $this->makeValidator([
            'publico.exemplo.com.br' => ['93.184.216.34'],
        ]);

        $transport = new class implements HttpTransportInterface {
            public function request(
                ResolvedTarget $target,
                string $pinnedIp,
                string $method = 'GET',
                int $timeoutSeconds = 10,
                int $maxBodyBytes = 2_097_152,
                bool $truncateInsteadOfThrow = false
            ): HttpResponse {
                // Simula redirecionamento malicioso para Cloud IMDS interno.
                return new HttpResponse(
                    302,
                    ['location' => ['http://169.254.169.254/latest/meta-data/']],
                    '',
                    $pinnedIp
                );
            }

            public function inspectTlsCertificate(ResolvedTarget $target, string $pinnedIp, int $timeoutSeconds = 5): array
            {
                return ['available' => false, 'valid' => false, 'subject' => null, 'issuer' => null, 'valid_from' => null, 'valid_to' => null, 'days_remaining' => null, 'error' => null];
            }
        };

        $client = new SafeHttpClient($validator, $transport);

        $this->expectException(SsrfBlockedException::class);
        $client->fetch('https://publico.exemplo.com.br/');
    }

    public function testAbortsWhenRedirectChainExceedsFiveHops(): void
    {
        $validator = $this->makeValidator([
            'loop.exemplo.com.br' => ['93.184.216.34'],
        ]);

        $counter = 0;
        $transport = new class ($counter) implements HttpTransportInterface {
            public function __construct(private int &$counter)
            {
            }

            public function request(
                ResolvedTarget $target,
                string $pinnedIp,
                string $method = 'GET',
                int $timeoutSeconds = 10,
                int $maxBodyBytes = 2_097_152,
                bool $truncateInsteadOfThrow = false
            ): HttpResponse {
                $this->counter++;
                return new HttpResponse(
                    302,
                    ['location' => ['/hop-' . $this->counter]],
                    '',
                    $pinnedIp
                );
            }

            public function inspectTlsCertificate(ResolvedTarget $target, string $pinnedIp, int $timeoutSeconds = 5): array
            {
                return ['available' => false, 'valid' => false, 'subject' => null, 'issuer' => null, 'valid_from' => null, 'valid_to' => null, 'days_remaining' => null, 'error' => null];
            }
        };

        $client = new SafeHttpClient($validator, $transport);

        $this->expectException(HostUnreachableException::class);
        $client->fetch('https://loop.exemplo.com.br/');
    }
}
