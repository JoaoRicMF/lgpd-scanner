<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

use RuntimeException;

/**
 * Excecao base para erros controlados do scanner.
 * Sempre carrega uma mensagem segura e amigavel ao usuario final (sem stack trace).
 */
class ScannerException extends RuntimeException
{
    public function __construct(
        string $userMessage,
        private readonly int $httpStatus = 400,
        private readonly string $errorCode = 'scanner_error',
        ?\Throwable $previous = null
    ) {
        parent::__construct($userMessage, 0, $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }

    public function getErrorCode(): string
    {
        return $this->errorCode;
    }
}
