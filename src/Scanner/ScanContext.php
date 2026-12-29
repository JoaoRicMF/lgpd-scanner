<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

use DOMDocument;
use DOMXPath;

/**
 * Contexto imutavel de uma pagina coletada, passado a cada verificacao isolada.
 * Facilita testes unitarios a partir de fixtures HTML locais sem nenhuma requisicao de rede.
 */
final class ScanContext
{
    private ?DOMDocument $dom = null;
    private ?DOMXPath $xpath = null;

    /**
     * @param array<string, list<string>> $headers
     * @param list<array{
     *   name: string,
     *   domain: string,
     *   path: string,
     *   secure: bool,
     *   http_only: bool,
     *   same_site: ?string,
     *   is_third_party: bool,
     *   raw: string
     * }> $cookies
     * @param list<array{from: string, to: string, status: int}> $redirectChain
     * @param array{
     *   available: bool,
     *   valid: bool,
     *   subject: ?string,
     *   issuer: ?string,
     *   valid_from: ?string,
     *   valid_to: ?string,
     *   days_remaining: ?int,
     *   error: ?string
     * } $tlsInfo
     * @param array{
     *   checked: bool,
     *   redirects_to_https: bool,
     *   method: string,
     *   status_code: ?int,
     *   detail: string
     * } $httpToHttpsProbe
     */
    public function __construct(
        public readonly string $submittedUrl,
        public readonly string $finalUrl,
        public readonly string $finalHost,
        public readonly string $finalScheme,
        public readonly int $httpStatus,
        public readonly array $headers,
        public readonly array $cookies,
        public readonly string $html,
        public readonly array $redirectChain = [],
        public readonly array $tlsInfo = [
            'available' => false,
            'valid' => false,
            'subject' => null,
            'issuer' => null,
            'valid_from' => null,
            'valid_to' => null,
            'days_remaining' => null,
            'error' => null,
        ],
        public readonly array $httpToHttpsProbe = [
            'checked' => false,
            'redirects_to_https' => false,
            'method' => 'none',
            'status_code' => null,
            'detail' => '',
        ],
        public readonly string $pinnedIp = ''
    ) {
    }

    public function getFirstHeader(string $name): ?string
    {
        $values = $this->headers[strtolower($name)] ?? [];
        return $values[0] ?? null;
    }

    /**
     * @return list<string>
     */
    public function getHeaderValues(string $name): array
    {
        return $this->headers[strtolower($name)] ?? [];
    }

    /**
     * Faz parsing tolerante a HTML malformado (suprimindo avisos do libxml) e preserva UTF-8.
     */
    public function dom(): DOMDocument
    {
        if ($this->dom !== null) {
            return $this->dom;
        }

        $dom = new DOMDocument('1.0', 'UTF-8');
        $html = trim($this->html);

        if ($html !== '') {
            $prevState = libxml_use_internal_errors(true);
            $encoded = '<?xml encoding="UTF-8">' . $html;
            $dom->loadHTML($encoded, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($prevState);
        }

        $this->dom = $dom;
        return $this->dom;
    }

    public function xpath(): DOMXPath
    {
        if ($this->xpath === null) {
            $this->xpath = new DOMXPath($this->dom());
        }
        return $this->xpath;
    }

    /**
     * Retorna texto visivel aproximado da pagina (ignorando blocos script/style).
     */
    public function visibleText(): string
    {
        $nodes = $this->xpath()->query('//body//*[not(self::script) and not(self::style) and not(self::noscript)]/text()');
        if ($nodes === false || $nodes->length === 0) {
            return trim(strip_tags($this->html));
        }

        $parts = [];
        foreach ($nodes as $node) {
            $text = trim((string) $node->nodeValue);
            if ($text !== '') {
                $parts[] = $text;
            }
        }

        return preg_replace('/\s+/u', ' ', implode(' ', $parts)) ?? '';
    }

    /**
     * Faz o parsing de um cabecalho Set-Cookie e determina se o dominio e de terceiros.
     *
     * @return ?array{
     *   name: string,
     *   domain: string,
     *   path: string,
     *   secure: bool,
     *   http_only: bool,
     *   same_site: ?string,
     *   is_third_party: bool,
     *   raw: string
     * }
     */
    public static function parseSetCookieHeader(string $rawHeader, string $sourceHost, string $finalHost): ?array
    {
        $segments = array_map('trim', explode(';', $rawHeader));
        $nameValue = array_shift($segments);
        if ($nameValue === null || !str_contains($nameValue, '=')) {
            return null;
        }

        [$name] = explode('=', $nameValue, 2);
        $name = trim($name);
        if ($name === '') {
            return null;
        }

        $domain = strtolower($sourceHost);
        $path = '/';
        $secure = false;
        $httpOnly = false;
        $sameSite = null;

        foreach ($segments as $attr) {
            if ($attr === '') {
                continue;
            }
            if (str_contains($attr, '=')) {
                [$attrName, $attrVal] = explode('=', $attr, 2);
                $attrKey = strtolower(trim($attrName));
                $attrVal = trim($attrVal);

                if ($attrKey === 'domain' && $attrVal !== '') {
                    $domain = ltrim(strtolower($attrVal), '.');
                } elseif ($attrKey === 'path' && $attrVal !== '') {
                    $path = $attrVal;
                } elseif ($attrKey === 'samesite' && $attrVal !== '') {
                    $sameSite = ucfirst(strtolower($attrVal));
                }
            } else {
                $flag = strtolower($attr);
                if ($flag === 'secure') {
                    $secure = true;
                } elseif ($flag === 'httponly') {
                    $httpOnly = true;
                }
            }
        }

        return [
            'name' => $name,
            'domain' => $domain,
            'path' => $path,
            'secure' => $secure,
            'http_only' => $httpOnly,
            'same_site' => $sameSite,
            'is_third_party' => !self::isSameSiteDomain($domain, strtolower($finalHost)),
            'raw' => $rawHeader,
        ];
    }

    /**
     * Compara se o dominio do cookie pertence ao mesmo site registravel do host final.
     */
    public static function isSameSiteDomain(string $cookieDomain, string $siteHost): bool
    {
        $cookieDomain = ltrim(strtolower($cookieDomain), '.');
        $siteHost = ltrim(strtolower($siteHost), '.');

        if ($cookieDomain === $siteHost) {
            return true;
        }

        if (str_ends_with($siteHost, '.' . $cookieDomain) || str_ends_with($cookieDomain, '.' . $siteHost)) {
            return true;
        }

        return self::registrableBase($cookieDomain) === self::registrableBase($siteHost);
    }

    private static function registrableBase(string $host): string
    {
        $parts = explode('.', $host);
        $count = count($parts);
        if ($count <= 2) {
            return $host;
        }

        // Trata sufixos compostos comuns (ex: .com.br, .org.br, .gov.br, .co.uk).
        $lastTwo = $parts[$count - 2] . '.' . $parts[$count - 1];
        $multiPartTlds = ['com.br', 'org.br', 'net.br', 'gov.br', 'edu.br', 'co.uk', 'com.au', 'com.ar'];
        if (in_array($lastTwo, $multiPartTlds, true) && $count >= 3) {
            return $parts[$count - 3] . '.' . $lastTwo;
        }

        return $lastTwo;
    }
}
