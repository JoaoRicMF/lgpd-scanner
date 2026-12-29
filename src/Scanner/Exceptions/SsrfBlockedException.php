<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class SsrfBlockedException extends ScannerException
{
    public function __construct(
        string $message = 'Endereço bloqueado pela proteção anti-SSRF: apenas sites públicos via HTTP/HTTPS são permitidos.'
    ) {
        parent::__construct($message, 403, 'ssrf_blocked');
    }
}
