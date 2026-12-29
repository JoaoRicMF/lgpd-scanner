<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

use LgpdScanner\Scanner\Exceptions\HostUnreachableException;
use LgpdScanner\Scanner\Exceptions\InvalidUrlException;
use LgpdScanner\Scanner\Exceptions\SsrfBlockedException;

/**
 * Validador de URL com protecao Anti-SSRF em profundidade.
 *
 * Decisoes de seguranca:
 * 1. Aceita exclusivamente esquemas http/https e portas web padrao (80/443).
 * 2. Rejeita credenciais embutidas (user:pass@host) para evitar diferenciais de parser.
 * 3. Bloqueia notacoes ofuscadas de IP (decimal/hex/octal) que enganam validadores simples.
 * 4. Resolve TODOS os registros DNS (A e AAAA) e bloqueia se QUALQUER IP cair em faixa
 *    privada, loopback, link-local, CGNAT, multicast, reservada ou IPv4-mapped IPv6 privada.
 * 5. Usa comparacao binaria de prefixo CIDR via inet_pton() para evitar falhas de parsing textual.
 */
final class UrlValidator
{
    /** @var list<int> */
    private const ALLOWED_PORTS = [80, 443];

    /** @var list<string> */
    private const BLOCKED_IPV4_CIDRS = [
        '0.0.0.0/8',       // Rede atual / nao especificado (RFC 1122)
        '10.0.0.0/8',      // Privado (RFC 1918)
        '100.64.0.0/10',   // Carrier-Grade NAT (RFC 6598)
        '127.0.0.0/8',     // Loopback (RFC 1122)
        '169.254.0.0/16',  // Link-local / Cloud Metadata IMDS (RFC 3927)
        '172.16.0.0/12',   // Privado (RFC 1918)
        '192.0.0.0/24',    // Protocol assignments IETF
        '192.0.2.0/24',    // TEST-NET-1
        '192.168.0.0/16',  // Privado (RFC 1918)
        '198.18.0.0/15',   // Benchmarking
        '198.51.100.0/24', // TEST-NET-2
        '203.0.113.0/24',  // TEST-NET-3
        '224.0.0.0/4',     // Multicast
        '240.0.0.0/4',     // Reservado / Broadcast 255.255.255.255
    ];

    /** @var list<string> */
    private const BLOCKED_IPV6_CIDRS = [
        '::/128',          // Unspecified
        '::1/128',         // Loopback
        '::/96',           // IPv4-compatible IPv6 (depreciado)
        '64:ff9b::/96',    // NAT64 well-known prefix
        '100::/64',        // Discard-only
        '2001:db8::/32',   // Documentacao
        'fc00::/7',        // Unique Local Address (ULA)
        'fe80::/10',       // Link-local
        'fec0::/10',       // Site-local (depreciado)
        'ff00::/8',        // Multicast
    ];

    public function __construct(
        private readonly DnsResolverInterface $dnsResolver = new SystemDnsResolver()
    ) {
    }

    /**
     * Normaliza a entrada vinda do formulario web: se o usuario digitou apenas
     * "exemplo.com.br" (sem esquema explicito), prefixa com "https://".
     * Esquemas explicitos invalidos (ex: file://, ftp://, javascript:) sao preservados
     * para serem explicitamente rejeitados por validateAndResolve().
     */
    public function normalizeUserInput(string $input): string
    {
        $trimmed = trim($input);
        if ($trimmed === '') {
            throw new InvalidUrlException('Informe uma URL para auditar.');
        }

        // Se nao possui "esquema:", assume https:// para conveniencia do usuario.
        if (!preg_match('/^[a-z][a-z0-9+.-]*:/i', $trimmed)) {
            return 'https://' . ltrim($trimmed, '/');
        }

        return $trimmed;
    }

    public function validateAndResolve(string $url): ResolvedTarget
    {
        $url = trim($url);
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            throw new InvalidUrlException('A URL informada contém caracteres inválidos ou está vazia.');
        }

        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw new InvalidUrlException();
        }

        $scheme = isset($parts['scheme']) ? strtolower($parts['scheme']) : '';
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidUrlException('Apenas URLs com esquema http:// ou https:// são aceitas.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new SsrfBlockedException('URLs com credenciais embutidas (usuário/senha) não são permitidas.');
        }

        $rawHost = $parts['host'] ?? '';
        if ($rawHost === '') {
            throw new InvalidUrlException('A URL não possui um domínio válido.');
        }

        $host = strtolower(trim($rawHost));
        $unwrappedHost = (str_starts_with($host, '[') && str_ends_with($host, ']'))
            ? substr($host, 1, -1)
            : $host;

        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, self::ALLOWED_PORTS, true)) {
            throw new SsrfBlockedException(
                sprintf('A porta %d não é permitida. Apenas portas HTTP/HTTPS padrão (80 e 443) são aceitas.', $port)
            );
        }

        $path = $parts['path'] ?? '/';
        if ($path === '') {
            $path = '/';
        }
        $query = $parts['query'] ?? null;

        // Verifica se o host e um IP literal (IPv4 ou IPv6).
        $isIpLiteral = filter_var($unwrappedHost, FILTER_VALIDATE_IP) !== false;
        if ($isIpLiteral) {
            $this->assertPublicIp($unwrappedHost);

            $isV6 = str_contains($unwrappedHost, ':');
            $formattedHost = $isV6 ? '[' . $unwrappedHost . ']' : $unwrappedHost;
            $rebuiltUrl = $this->rebuildUrl($scheme, $formattedHost, $port, $path, $query);

            return new ResolvedTarget(
                url: $rebuiltUrl,
                scheme: $scheme,
                host: $unwrappedHost,
                port: $port,
                path: $path,
                query: $query,
                ipv4s: $isV6 ? [] : [$unwrappedHost],
                ipv6s: $isV6 ? [$unwrappedHost] : [],
                hostIsIpLiteral: true
            );
        }

        // Bloqueia notacoes ofuscadas de IP (decimal, octal ou hexadecimal) e hostnames internos.
        $this->assertSafeHostname($unwrappedHost);

        $resolvedIps = $this->dnsResolver->resolve($unwrappedHost);
        if ($resolvedIps === []) {
            throw new HostUnreachableException(
                sprintf('Não foi possível resolver o DNS para "%s".', $unwrappedHost)
            );
        }

        $ipv4s = [];
        $ipv6s = [];

        // Valida TODOS os IPs retornados pelo DNS; se qualquer um for privado, bloqueia.
        foreach ($resolvedIps as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                throw new SsrfBlockedException('O servidor DNS retornou um endereço IP inválido.');
            }
            $this->assertPublicIp($ip);

            if (str_contains($ip, ':')) {
                $ipv6s[] = $ip;
            } else {
                $ipv4s[] = $ip;
            }
        }

        $rebuiltUrl = $this->rebuildUrl($scheme, $unwrappedHost, $port, $path, $query);

        return new ResolvedTarget(
            url: $rebuiltUrl,
            scheme: $scheme,
            host: $unwrappedHost,
            port: $port,
            path: $path,
            query: $query,
            ipv4s: array_values(array_unique($ipv4s)),
            ipv6s: array_values(array_unique($ipv6s)),
            hostIsIpLiteral: false
        );
    }

    /**
     * Formata uma entrada para CURLOPT_RESOLVE compativel com IPv4 e IPv6.
     * No libcurl (7.57+), enderecos IPv6 em CURLOPT_RESOLVE devem vir entre colchetes:
     *   exemplo.com:443:[2606:2800:220:1:248:1893:25c8:1946]
     */
    public static function formatCurlResolveEntry(string $host, int $port, string $ip): string
    {
        $cleanHost = trim($host, '[]');
        $formattedIp = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;

        return sprintf('%s:%d:%s', $cleanHost, $port, $formattedIp);
    }

    /**
     * Normaliza a URL para agrupamento no historico de auditorias.
     */
    public static function normalizeForHistory(string $url): string
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || empty($parts['host'])) {
            return strtolower(trim($url));
        }

        $scheme = strtolower($parts['scheme'] ?? 'https');
        $host = strtolower($parts['host']);
        $port = $parts['port'] ?? null;
        $path = $parts['path'] ?? '/';
        $path = rtrim($path, '/');
        if ($path === '') {
            $path = '/';
        }

        $portSuffix = '';
        if ($port !== null && !(($scheme === 'http' && (int) $port === 80) || ($scheme === 'https' && (int) $port === 443))) {
            $portSuffix = ':' . (int) $port;
        }

        $query = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';

        return sprintf('%s://%s%s%s%s', $scheme, $host, $portSuffix, $path, $query);
    }

    public function isPublicIp(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }

        // IPv4 (4 bytes)
        if (strlen($packed) === 4) {
            foreach (self::BLOCKED_IPV4_CIDRS as $cidr) {
                if ($this->ipMatchesCidr($packed, $cidr)) {
                    return false;
                }
            }
            return true;
        }

        // IPv6 (16 bytes)
        if (strlen($packed) === 16) {
            // IPv4-mapped IPv6 (::ffff:0:0/96): extrai o IPv4 embutido e valida contra regras IPv4.
            if ($this->ipMatchesCidr($packed, '::ffff:0:0/96')) {
                $embeddedIpv4 = inet_ntop(substr($packed, 12, 4));
                return $embeddedIpv4 !== false && $this->isPublicIp($embeddedIpv4);
            }

            foreach (self::BLOCKED_IPV6_CIDRS as $cidr) {
                if ($this->ipMatchesCidr($packed, $cidr)) {
                    return false;
                }
            }
            return true;
        }

        return false;
    }

    private function assertPublicIp(string $ip): void
    {
        if (!$this->isPublicIp($ip)) {
            throw new SsrfBlockedException(
                'Acesso bloqueado pela proteção anti-SSRF: o endereço resolve para uma rede interna, loopback ou faixa reservada.'
            );
        }
    }

    private function assertSafeHostname(string $host): void
    {
        $trimmedHost = rtrim($host, '.');
        if ($trimmedHost === '') {
            throw new InvalidUrlException('O domínio informado é inválido.');
        }

        // Rejeita hostnames tipicamente locais/internos antes mesmo da resolucao DNS.
        if (
            $trimmedHost === 'localhost'
            || str_ends_with($trimmedHost, '.localhost')
            || str_ends_with($trimmedHost, '.local')
            || str_ends_with($trimmedHost, '.internal')
            || str_ends_with($trimmedHost, '.home.arpa')
        ) {
            throw new SsrfBlockedException('Domínios locais ou internos não são permitidos.');
        }

        // Rejeita formas numericas/hex/octais que alguns resolvers interpretam como IPv4 (ex: 2130706433, 0x7f000001, 0177.0.0.1).
        if (
            preg_match('/^(0x[0-9a-f]+|\d+)$/i', $trimmedHost) === 1
            || preg_match('/^((0x[0-9a-f]+|0[0-7]+|\d+)\.){1,3}(0x[0-9a-f]+|0[0-7]+|\d+)$/i', $trimmedHost) === 1
        ) {
            throw new SsrfBlockedException('Notações numéricas/ofuscadas de endereço IP não são permitidas.');
        }

        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i', $trimmedHost) !== 1) {
            throw new InvalidUrlException('O domínio informado não possui um formato válido.');
        }
    }

    /**
     * Comparacao binaria exata de prefixo CIDR para IPv4 (32 bits) e IPv6 (128 bits).
     */
    private function ipMatchesCidr(string $packedIp, string $cidr): bool
    {
        [$subnet, $prefixLengthStr] = explode('/', $cidr, 2);
        $packedSubnet = @inet_pton($subnet);
        if ($packedSubnet === false || strlen($packedSubnet) !== strlen($packedIp)) {
            return false;
        }

        $prefixLength = (int) $prefixLengthStr;
        $fullBytes = intdiv($prefixLength, 8);
        $remainingBits = $prefixLength % 8;

        if ($fullBytes > 0 && substr($packedIp, 0, $fullBytes) !== substr($packedSubnet, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits > 0) {
            $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
            $ipByte = ord($packedIp[$fullBytes]);
            $subnetByte = ord($packedSubnet[$fullBytes]);
            if (($ipByte & $mask) !== ($subnetByte & $mask)) {
                return false;
            }
        }

        return true;
    }

    private function rebuildUrl(string $scheme, string $host, int $port, string $path, ?string $query): string
    {
        $isDefaultPort = ($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443);
        $portPart = $isDefaultPort ? '' : ':' . $port;
        $queryPart = $query !== null && $query !== '' ? '?' . $query : '';

        return sprintf('%s://%s%s%s%s', $scheme, $host, $portPart, $path, $queryPart);
    }
}
