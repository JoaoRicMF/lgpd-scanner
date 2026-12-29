<?php

declare(strict_types=1);

namespace LgpdScanner\Storage;

use LgpdScanner\Scanner\Exceptions\RateLimitException;
use PDO;

/**
 * Rate limiter simples por IP em janela deslizante usando SQLite.
 * O IP nunca e salvo em texto claro: e transformado via HMAC-SHA256 com sal externo
 * gerenciado pelo SaltProvider (fora do banco SQLite e fora de public/).
 */
final class RateLimiter
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly SaltProvider $saltProvider,
        private readonly int $maxRequests = 10,
        private readonly int $windowSeconds = 60
    ) {
    }

    /**
     * Valida e contabiliza uma requisicao para o IP informado.
     *
     * @param ?int $nowTimestamp Timestamp Unix injetavel para testes deterministas
     */
    public function assertAllowed(string $clientIp, ?int $nowTimestamp = null): void
    {
        $now = $nowTimestamp ?? time();
        $windowStart = $now - $this->windowSeconds;
        $ipHash = $this->hashIp($clientIp);

        // Remove registros expirados fora da janela deslizante.
        $cleanup = $this->pdo->prepare('DELETE FROM rate_limits WHERE requested_at <= :window_start');
        $cleanup->execute([':window_start' => $windowStart]);

        $countStmt = $this->pdo->prepare(
            'SELECT COUNT(*) AS cnt, MIN(requested_at) AS oldest
             FROM rate_limits
             WHERE ip_hash = :ip_hash AND requested_at > :window_start'
        );
        $countStmt->execute([
            ':ip_hash' => $ipHash,
            ':window_start' => $windowStart,
        ]);

        $row = $countStmt->fetch();
        $count = (int) ($row['cnt'] ?? 0);

        if ($count >= $this->maxRequests) {
            $oldest = (int) ($row['oldest'] ?? $now);
            $retryAfter = max(1, ($oldest + $this->windowSeconds) - $now);
            throw new RateLimitException($retryAfter);
        }

        $insert = $this->pdo->prepare(
            'INSERT INTO rate_limits (ip_hash, requested_at) VALUES (:ip_hash, :requested_at)'
        );
        $insert->execute([
            ':ip_hash' => $ipHash,
            ':requested_at' => $now,
        ]);
    }

    public function hashIp(string $clientIp): string
    {
        $normalized = strtolower(trim($clientIp));
        if ($normalized === '') {
            $normalized = 'unknown';
        }
        return hash_hmac('sha256', $normalized, $this->saltProvider->getSalt());
    }
}
