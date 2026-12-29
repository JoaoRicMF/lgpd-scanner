<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

use LgpdScanner\Scanner\Exceptions\FetchTimeoutException;
use LgpdScanner\Scanner\Exceptions\HostUnreachableException;
use LgpdScanner\Scanner\Exceptions\InvalidUrlException;
use LgpdScanner\Scanner\Exceptions\ScannerException;

/**
 * Cliente HTTP seguro que orquestra:
 * - Validacao anti-SSRF antes de cada requisicao e a cada redirecionamento (max. 5 saltos)
 * - IP Pinning com suporte a IPv6 e fallback automatico para IPv4 validado (da mesma resolucao DNS)
 * - Coleta de cookies ao longo da cadeia de redirecionamentos
 * - Sondagem HTTP -> HTTPS (tenta HEAD e, se 403/405 ou inconclusivo, realiza GET leve antes de marcar falha)
 * - Inspecao de certificado TLS no IP fixado
 */
final class SafeHttpClient
{
    public const MAX_REDIRECTS = 5;
    public const MAX_BODY_BYTES = 2_097_152; // 2 MB
    public const DEFAULT_TIMEOUT = 10;
    public const PROBE_TIMEOUT = 5;
    public const PROBE_GET_MAX_BYTES = 8_192;

    public function __construct(
        private readonly UrlValidator $validator,
        private readonly HttpTransportInterface $transport = new CurlHttpTransport(),
        private readonly bool $preferIpv6 = true
    ) {
    }

    public function fetch(string $rawUrl): ScanContext
    {
        $normalizedInput = $this->validator->normalizeUserInput($rawUrl);
        $currentTarget = $this->validator->validateAndResolve($normalizedInput);

        $redirectChain = [];
        $collectedRawCookies = [];
        $finalResponse = null;
        $startedOnHttp = $currentTarget->scheme === 'http';

        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            $response = $this->requestWithValidatedIpFallback(
                $currentTarget,
                'GET',
                self::DEFAULT_TIMEOUT,
                self::MAX_BODY_BYTES,
                false
            );

            foreach ($response->getHeaderValues('set-cookie') as $setCookie) {
                $collectedRawCookies[] = [
                    'raw' => $setCookie,
                    'source_host' => $currentTarget->host,
                ];
            }

            if (!$response->isRedirect()) {
                $finalResponse = $response;
                break;
            }

            $location = $response->getFirstHeader('location');
            if ($location === null || trim($location) === '') {
                $finalResponse = $response;
                break;
            }

            if ($hop === self::MAX_REDIRECTS) {
                throw new HostUnreachableException(
                    sprintf('O site excedeu o limite máximo de %d redirecionamentos.', self::MAX_REDIRECTS)
                );
            }

            $nextUrl = $this->resolveRedirectUrl($currentTarget, $location);
            $redirectChain[] = [
                'from' => $currentTarget->url,
                'to' => $nextUrl,
                'status' => $response->statusCode,
            ];

            // Revalida anti-SSRF obrigatoriamente no destino de cada redirecionamento!
            $currentTarget = $this->validator->validateAndResolve($nextUrl);
        }

        if ($finalResponse === null) {
            throw new HostUnreachableException('Não foi possível obter resposta válida do site.');
        }

        // Inspecao do certificado TLS no mesmo IP ja validado e usado na resposta final.
        $tlsInfo = $this->transport->inspectTlsCertificate(
            $currentTarget,
            $finalResponse->pinnedIp,
            self::PROBE_TIMEOUT
        );

        // Verificacao de redirecionamento HTTP -> HTTPS.
        $httpToHttpsProbe = $this->evaluateHttpToHttpsRedirect(
            $startedOnHttp,
            $currentTarget,
            $redirectChain
        );

        $parsedCookies = [];
        foreach ($collectedRawCookies as $item) {
            $parsed = ScanContext::parseSetCookieHeader(
                $item['raw'],
                $item['source_host'],
                $currentTarget->host
            );
            if ($parsed !== null) {
                $parsedCookies[] = $parsed;
            }
        }

        return new ScanContext(
            submittedUrl: $normalizedInput,
            finalUrl: $currentTarget->url,
            finalHost: $currentTarget->host,
            finalScheme: $currentTarget->scheme,
            httpStatus: $finalResponse->statusCode,
            headers: $finalResponse->headers,
            cookies: $parsedCookies,
            html: $finalResponse->body,
            redirectChain: $redirectChain,
            tlsInfo: $tlsInfo,
            httpToHttpsProbe: $httpToHttpsProbe,
            pinnedIp: $finalResponse->pinnedIp
        );
    }

    /**
     * Tenta conectar usando cada IP validado do ResolvedTarget (IPv6 com pinning `[ipv6]`
     * e fallback automatico para IPv4 validado caso o transporte falhe por conectividade/timeout).
     *
     * Nunca faz fallback em erros de seguranca (SSRF) nem em resposta grande demais (413).
     */
    private function requestWithValidatedIpFallback(
        ResolvedTarget $target,
        string $method,
        int $timeoutSeconds,
        int $maxBodyBytes,
        bool $truncateInsteadOfThrow
    ): HttpResponse {
        $candidates = $target->candidateIps($this->preferIpv6);
        $lastException = null;

        foreach ($candidates as $index => $ip) {
            try {
                return $this->transport->request(
                    $target,
                    $ip,
                    $method,
                    $timeoutSeconds,
                    $maxBodyBytes,
                    $truncateInsteadOfThrow
                );
            } catch (HostUnreachableException|FetchTimeoutException $e) {
                $lastException = $e;
                $hasMoreCandidates = ($index + 1) < count($candidates);
                if (!$hasMoreCandidates) {
                    throw $e;
                }
                // Prossegue para o proximo IP ja validado (ex: IPv6 sem rota local -> IPv4 validado).
            }
        }

        throw $lastException ?? new HostUnreachableException();
    }

    /**
     * Verifica se acessos em HTTP simples redirecionam para HTTPS.
     * Se a sondagem HEAD retornar 403, 405 ou resposta inconclusiva, tenta um GET leve antes de marcar falha.
     *
     * @param list<array{from: string, to: string, status: int}> $redirectChain
     * @return array{checked: bool, redirects_to_https: bool, method: string, status_code: ?int, detail: string}
     */
    private function evaluateHttpToHttpsRedirect(
        bool $startedOnHttp,
        ResolvedTarget $finalTarget,
        array $redirectChain
    ): array {
        if ($finalTarget->scheme !== 'https') {
            return [
                'checked' => true,
                'redirects_to_https' => false,
                'method' => 'primary_chain',
                'status_code' => null,
                'detail' => 'O site respondeu em HTTP sem criptografia.',
            ];
        }

        // Se a requisicao principal ja iniciou em HTTP e chegou a HTTPS via redirecionamento, ja esta confirmado.
        if ($startedOnHttp && $redirectChain !== []) {
            return [
                'checked' => true,
                'redirects_to_https' => true,
                'method' => 'primary_chain',
                'status_code' => $redirectChain[0]['status'],
                'detail' => 'Redirecionamento HTTP → HTTPS confirmado durante a requisição principal.',
            ];
        }

        // Sonda http://<host><path> usando validacao anti-SSRF + IP pinning.
        $httpUrl = sprintf('http://%s%s', $finalTarget->host, $finalTarget->buildPathWithQuery());

        try {
            $probeTarget = $this->validator->validateAndResolve($httpUrl);
        } catch (ScannerException $e) {
            return [
                'checked' => false,
                'redirects_to_https' => false,
                'method' => 'skipped',
                'status_code' => null,
                'detail' => 'Sondagem HTTP ignorada: ' . $e->getMessage(),
            ];
        }

        // 1) Tenta HEAD leve.
        $headResult = $this->runHttpUpgradeProbe($probeTarget, 'HEAD');
        if ($headResult['conclusive']) {
            return [
                'checked' => true,
                'redirects_to_https' => $headResult['redirects_to_https'],
                'method' => 'HEAD',
                'status_code' => $headResult['status_code'],
                'detail' => $headResult['detail'],
            ];
        }

        // 2) HEAD retornou 403/405 ou resposta inconclusiva: tenta GET leve (limite 8 KB) antes de marcar falha.
        $getResult = $this->runHttpUpgradeProbe($probeTarget, 'GET');
        return [
            'checked' => $getResult['checked'],
            'redirects_to_https' => $getResult['redirects_to_https'],
            'method' => 'GET_fallback',
            'status_code' => $getResult['status_code'],
            'detail' => $getResult['detail'],
        ];
    }

    /**
     * Executa uma sondagem de redirecionamento HTTP->HTTPS (ate 2 saltos seguros).
     *
     * @return array{checked: bool, conclusive: bool, redirects_to_https: bool, status_code: ?int, detail: string}
     */
    private function runHttpUpgradeProbe(ResolvedTarget $initialTarget, string $method): array
    {
        $current = $initialTarget;
        $maxProbeHops = 2;

        for ($hop = 0; $hop < $maxProbeHops; $hop++) {
            try {
                $response = $this->requestWithValidatedIpFallback(
                    $current,
                    $method,
                    self::PROBE_TIMEOUT,
                    $method === 'GET' ? self::PROBE_GET_MAX_BYTES : 0,
                    true
                );
            } catch (ScannerException) {
                return [
                    'checked' => false,
                    'conclusive' => false,
                    'redirects_to_https' => false,
                    'status_code' => null,
                    'detail' => sprintf('Porta 80 não respondeu à sondagem %s.', $method),
                ];
            }

            if ($response->isRedirect()) {
                $location = $response->getFirstHeader('location');
                if ($location === null || trim($location) === '') {
                    return [
                        'checked' => true,
                        'conclusive' => false,
                        'redirects_to_https' => false,
                        'status_code' => $response->statusCode,
                        'detail' => sprintf('Resposta %d sem cabeçalho Location na sondagem %s.', $response->statusCode, $method),
                    ];
                }

                try {
                    $nextUrl = $this->resolveRedirectUrl($current, $location);
                    $nextTarget = $this->validator->validateAndResolve($nextUrl);
                } catch (ScannerException) {
                    return [
                        'checked' => true,
                        'conclusive' => false,
                        'redirects_to_https' => false,
                        'status_code' => $response->statusCode,
                        'detail' => 'Redirecionamento HTTP apontou para destino inválido ou bloqueado.',
                    ];
                }

                if ($nextTarget->scheme === 'https') {
                    return [
                        'checked' => true,
                        'conclusive' => true,
                        'redirects_to_https' => true,
                        'status_code' => $response->statusCode,
                        'detail' => sprintf(
                            'HTTP redireciona para HTTPS (%d via %s).',
                            $response->statusCode,
                            $method
                        ),
                    ];
                }

                $current = $nextTarget;
                continue;
            }

            // HEAD retornando 403, 405, 400, 501 ou 5xx e tratado como inconclusivo para tentar GET leve.
            if (
                $method === 'HEAD'
                && (
                    in_array($response->statusCode, [400, 403, 405, 501], true)
                    || $response->statusCode >= 500
                    || $response->statusCode < 200
                )
            ) {
                return [
                    'checked' => true,
                    'conclusive' => false,
                    'redirects_to_https' => false,
                    'status_code' => $response->statusCode,
                    'detail' => sprintf('Sondagem HEAD retornou HTTP %d (inconclusivo).', $response->statusCode),
                ];
            }

            if ($response->statusCode >= 200 && $response->statusCode < 300) {
                return [
                    'checked' => true,
                    'conclusive' => true,
                    'redirects_to_https' => false,
                    'status_code' => $response->statusCode,
                    'detail' => sprintf(
                        'HTTP respondeu com status %d via %s sem redirecionar para HTTPS.',
                        $response->statusCode,
                        $method
                    ),
                ];
            }

            return [
                'checked' => true,
                'conclusive' => $method === 'GET',
                'redirects_to_https' => false,
                'status_code' => $response->statusCode,
                'detail' => sprintf(
                    'HTTP retornou status %d via %s sem redirecionar para HTTPS.',
                    $response->statusCode,
                    $method
                ),
            ];
        }

        return [
            'checked' => true,
            'conclusive' => $method === 'GET',
            'redirects_to_https' => false,
            'status_code' => null,
            'detail' => sprintf('Sondagem %s seguiu redirecionamentos sem alcançar HTTPS.', $method),
        ];
    }

    /**
     * Resolve URLs absolutas, protocol-relative (//host/path) e relativas no cabecalho Location.
     */
    private function resolveRedirectUrl(ResolvedTarget $base, string $location): string
    {
        $location = trim($location);
        if ($location === '') {
            throw new InvalidUrlException('Redirecionamento com Location vazio.');
        }

        if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $location) === 1) {
            return $location;
        }

        if (str_starts_with($location, '//')) {
            return $base->scheme . ':' . $location;
        }

        $hostFormatted = $base->hostIsIpLiteral && str_contains($base->host, ':')
            ? '[' . $base->host . ']'
            : $base->host;
        $isDefaultPort = ($base->scheme === 'http' && $base->port === 80)
            || ($base->scheme === 'https' && $base->port === 443);
        $origin = $base->scheme . '://' . $hostFormatted . ($isDefaultPort ? '' : ':' . $base->port);

        if (str_starts_with($location, '/')) {
            return $origin . $location;
        }

        if (str_starts_with($location, '?')) {
            return $origin . $base->path . $location;
        }

        $baseDir = substr($base->path, 0, (int) strrpos($base->path, '/') + 1);
        if ($baseDir === '') {
            $baseDir = '/';
        }

        return $origin . $baseDir . $location;
    }
}
