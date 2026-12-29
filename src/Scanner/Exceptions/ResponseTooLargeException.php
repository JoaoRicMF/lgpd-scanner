<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class ResponseTooLargeException extends ScannerException
{
    public function __construct(
        string $message = 'A página excedeu o limite máximo de tamanho permitido para auditoria (2 MB).'
    ) {
        parent::__construct($message, 413, 'response_too_large');
    }
}
