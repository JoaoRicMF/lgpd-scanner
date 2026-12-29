<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

/**
 * Abstracao para resolucao DNS (registros A e AAAA).
 * Permite injetar stubs deterministas nos testes unitarios sem acesso a rede.
 */
interface DnsResolverInterface
{
    /**
     * Retorna todos os enderecos IP (IPv4 e IPv6) associados ao hostname.
     *
     * @return list<string>
     */
    public function resolve(string $hostname): array;
}
