<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

use LgpdScanner\Scanner\Exceptions\FetchTimeoutException;
use LgpdScanner\Scanner\Exceptions\HostUnreachableException;
use LgpdScanner\Scanner\Exceptions\ResponseTooLargeException;

/**
 * Transporte real baseado em cURL e OpenSSL com:
 * - IP Pinning via CURLOPT_RESOLVE (suporte a IPv4 e IPv6 entre colchetes) contra DNS Rebinding
 * - Desativacao de redirecionamento automatico (CURLOPT_FOLLOWLOCATION = false)
 * - Limite rigoroso de bytes durante o streaming (CURLOPT_WRITEFUNCTION)
 * - Timeouts de conexao e leitura
 */
final class CurlHttpTransport implements HttpTransportInterface
{
    public const USER_AGENT = 'LGPD-Scanner/1.0 (+projeto de portfolio)';

    public function request(
        ResolvedTarget $target,
        string $pinnedIp,
        string $method = 'GET',
        int $timeoutSeconds = 10,
        int $maxBodyBytes = 2_097_152,
        bool $truncateInsteadOfThrow = false
    ): HttpResponse {
        $ch = curl_init($target->url);
        if ($ch === false) {
            throw new HostUnreachableException('Falha interna ao inicializar cliente HTTP.');
        }

        $headers = [];
        $body = '';
        $bytesRead = 0;
        $limitExceeded = false;

        $options = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeoutSeconds),
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_USERAGENT => self::USER_AGENT,
            CURLOPT_ENCODING => '',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => [
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language: pt-BR,pt;q=0.9,en;q=0.8',
            ],
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$headers): int {
                $length = strlen($headerLine);
                $trimmed = trim($headerLine);
                if ($trimmed === '' || str_starts_with(strtoupper($trimmed), 'HTTP/')) {
                    return $length;
                }
                $colonPos = strpos($trimmed, ':');
                if ($colonPos !== false) {
                    $name = strtolower(trim(substr($trimmed, 0, $colonPos)));
                    $value = trim(substr($trimmed, $colonPos + 1));
                    if ($name !== '') {
                        $headers[$name][] = $value;
                    }
                }
                return $length;
            },
        ];

        // IP Pinning: forca o cURL a conectar no IP ja validado (IPv4 ou [IPv6]),
        // bloqueando ataques de DNS Rebinding entre a validacao e a conexao real.
        if (!$target->hostIsIpLiteral) {
            $options[CURLOPT_RESOLVE] = [
                UrlValidator::formatCurlResolveEntry($target->host, $target->port, $pinnedIp),
            ];
        }

        if (strtoupper($method) === 'HEAD') {
            $options[CURLOPT_NOBODY] = true;
        } else {
            $options[CURLOPT_HTTPGET] = true;
            $options[CURLOPT_WRITEFUNCTION] = static function ($curl, string $chunk) use (
                &$body,
                &$bytesRead,
                &$limitExceeded,
                $maxBodyBytes,
                $truncateInsteadOfThrow
            ): int {
                $chunkLen = strlen($chunk);
                if ($bytesRead + $chunkLen > $maxBodyBytes) {
                    $limitExceeded = true;
                    if ($truncateInsteadOfThrow && $maxBodyBytes > $bytesRead) {
                        $body .= substr($chunk, 0, $maxBodyBytes - $bytesRead);
                        $bytesRead = $maxBodyBytes;
                    }
                    // Retornar 0 instrui o cURL a abortar o download imediatamente (CURLE_WRITE_ERROR).
                    return 0;
                }

                $body .= $chunk;
                $bytesRead += $chunkLen;
                return $chunkLen;
            };
        }

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($limitExceeded) {
            if ($truncateInsteadOfThrow) {
                return new HttpResponse($statusCode, $headers, $body, $pinnedIp);
            }
            throw new ResponseTooLargeException();
        }

        if ($ok === false) {
            if (in_array($errno, [CURLE_OPERATION_TIMEDOUT, CURLE_OPERATION_TIMEOUTED], true)) {
                throw new FetchTimeoutException();
            }

            if (in_array($errno, [
                CURLE_SSL_CONNECT_ERROR,
                CURLE_PEER_FAILED_VERIFICATION,
                CURLE_SSL_CACERT_BADFILE,
                CURLE_SSL_CERTPROBLEM,
            ], true)) {
                throw new HostUnreachableException(
                    'Falha na verificação TLS/SSL ao conectar ao site (certificado inválido ou expirado).'
                );
            }

            throw new HostUnreachableException(
                $error !== ''
                    ? 'Não foi possível conectar ao site informado.'
                    : 'Falha de comunicação ao acessar o site informado.'
            );
        }

        return new HttpResponse($statusCode, $headers, $body, $pinnedIp);
    }

    public function inspectTlsCertificate(
        ResolvedTarget $target,
        string $pinnedIp,
        int $timeoutSeconds = 5
    ): array {
        if ($target->scheme !== 'https') {
            return [
                'available' => false,
                'valid' => false,
                'subject' => null,
                'issuer' => null,
                'valid_from' => null,
                'valid_to' => null,
                'days_remaining' => null,
                'error' => 'O site não utiliza HTTPS.',
            ];
        }

        $address = str_contains($pinnedIp, ':')
            ? sprintf('ssl://[%s]:%d', $pinnedIp, $target->port)
            : sprintf('ssl://%s:%d', $pinnedIp, $target->port);

        // 1a tentativa: verificacao estrita de cadeia e hostname (SNI = host original).
        $verified = $this->fetchPeerCert($address, $target->host, $timeoutSeconds, true);
        if ($verified['cert'] !== null) {
            return $this->parseCertInfo($verified['cert'], true, null);
        }

        // 2a tentativa sem verify_peer apenas para diagnosticar motivo (ex: expirado ou autoassinado),
        // mantendo valid = false.
        $unverified = $this->fetchPeerCert($address, $target->host, $timeoutSeconds, false);
        if ($unverified['cert'] !== null) {
            return $this->parseCertInfo(
                $unverified['cert'],
                false,
                $verified['error'] ?? 'Certificado TLS não pôde ser validado pela cadeia confiável.'
            );
        }

        return [
            'available' => false,
            'valid' => false,
            'subject' => null,
            'issuer' => null,
            'valid_from' => null,
            'valid_to' => null,
            'days_remaining' => null,
            'error' => $verified['error'] ?? 'Não foi possível inspecionar o certificado TLS.',
        ];
    }

    /**
     * @return array{cert: mixed, error: ?string}
     */
    private function fetchPeerCert(string $address, string $sniHost, int $timeoutSeconds, bool $verifyPeer): array
    {
        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => $verifyPeer,
                'verify_peer_name' => $verifyPeer,
                'SNI_enabled' => true,
                'peer_name' => $sniHost,
                'allow_self_signed' => !$verifyPeer,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            $address,
            $errno,
            $errstr,
            $timeoutSeconds,
            STREAM_CLIENT_CONNECT,
            $context
        );

        if ($socket === false) {
            return ['cert' => null, 'error' => $errstr !== '' ? $errstr : 'Falha no handshake TLS.'];
        }

        $params = stream_context_get_params($socket);
        fclose($socket);

        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        return ['cert' => $cert, 'error' => null];
    }

    /**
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
    private function parseCertInfo(mixed $certResource, bool $chainVerified, ?string $verifyError): array
    {
        $parsed = @openssl_x509_parse($certResource);
        if (!is_array($parsed)) {
            return [
                'available' => false,
                'valid' => false,
                'subject' => null,
                'issuer' => null,
                'valid_from' => null,
                'valid_to' => null,
                'days_remaining' => null,
                'error' => 'Não foi possível ler os campos do certificado X.509.',
            ];
        }

        $now = time();
        $validFromTs = isset($parsed['validFrom_time_t']) ? (int) $parsed['validFrom_time_t'] : null;
        $validToTs = isset($parsed['validTo_time_t']) ? (int) $parsed['validTo_time_t'] : null;

        $daysRemaining = $validToTs !== null ? (int) floor(($validToTs - $now) / 86400) : null;
        $notYetValid = $validFromTs !== null && $now < $validFromTs;
        $expired = $validToTs !== null && $now > $validToTs;

        $isValid = $chainVerified && !$notYetValid && !$expired;
        $error = $verifyError;
        if ($expired) {
            $error = 'Certificado TLS expirado.';
        } elseif ($notYetValid) {
            $error = 'Certificado TLS ainda não entrou em vigência.';
        }

        $subjectCn = $parsed['subject']['CN'] ?? null;
        $issuerO = $parsed['issuer']['O'] ?? ($parsed['issuer']['CN'] ?? null);

        return [
            'available' => true,
            'valid' => $isValid,
            'subject' => is_string($subjectCn) ? $subjectCn : null,
            'issuer' => is_string($issuerO) ? $issuerO : null,
            'valid_from' => $validFromTs !== null ? gmdate('Y-m-d\TH:i:s\Z', $validFromTs) : null,
            'valid_to' => $validToTs !== null ? gmdate('Y-m-d\TH:i:s\Z', $validToTs) : null,
            'days_remaining' => $daysRemaining,
            'error' => $error,
        ];
    }
}
