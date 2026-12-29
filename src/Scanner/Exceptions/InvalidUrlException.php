<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class InvalidUrlException extends ScannerException
{
    public function __construct(string $message = 'A URL informada é inválida. Use um endereço HTTP ou HTTPS válido.')
    {
        parent::__construct($message, 400, 'invalid_url');
    }
}
