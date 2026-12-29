<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner\Exceptions;

final class HostUnreachableException extends ScannerException
{
    public function __construct(
        string $message = 'Não foi possível conectar ao site informado. Verifique se o domínio existe e está acessível.'
    ) {
        parent::__construct($message, 502, 'host_unreachable');
    }
}
