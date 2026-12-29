<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

/**
 * Abstracao da camada de transporte HTTP/TLS.
 * Permite testar redirecionamentos, IP pinning (IPv6 + fallback IPv4) e sondagem HEAD->GET 100% offline.
 */
interface HttpTransportInterface
{
    /**
     * Executa uma unica requisicao HTTP/HTTPS conectando obrigatoriamente ao $pinnedIp ja validado.
     *
     * @param bool $truncateInsteadOfThrow Quando true (ex: sondagem GET leve), interrompe leitura no limite sem lancar excecao.
     */
    public function request(
        ResolvedTarget $target,
        string $pinnedIp,
        string $method = 'GET',
        int $timeoutSeconds = 10,
        int $maxBodyBytes = 2_097_152,
        bool $truncateInsteadOfThrow = false
    ): HttpResponse;

    /**
     * Inspeciona o certificado TLS do alvo conectado ao $pinnedIp validado.
     *
     * @return array{
     *   available: bool,
     *   valid: bool,
     *   subject: ?string,
     *   issuer: ?string,
     *   valid_from: ?string,
     *   valid_to: ?string,
     *   days_remaining: ?int,
     *   error: ?string
     * }
     */
    public function inspectTlsCertificate(
        ResolvedTarget $target,
        string $pinnedIp,
        int $timeoutSeconds = 5
    ): array;
}
