<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class RateLimitException extends ScannerException
{
    public function __construct(
        private readonly int $retryAfterSeconds,
        string $message = 'Muitas auditorias em pouco tempo. Aguarde alguns segundos antes de tentar novamente.'
    ) {
        parent::__construct($message, 429, 'rate_limit_exceeded');
    }

    public function getRetryAfterSeconds(): int
    {
        return $this->retryAfterSeconds;
    }
}
