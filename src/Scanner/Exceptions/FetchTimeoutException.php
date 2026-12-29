<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class FetchTimeoutException extends ScannerException
{
    public function __construct(
        string $message = 'O site demorou demais para responder e a auditoria foi interrompida por tempo limite.'
    ) {
        parent::__construct($message, 504, 'fetch_timeout');
    }
}
