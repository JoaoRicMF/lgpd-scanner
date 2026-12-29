<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

/**
 * Representa uma URL validada com todos os seus IPs publicos ja resolvidos e aprovados.
 */
final readonly class ResolvedTarget
{
    /**
     * @param list<string> $ipv4s
     * @param list<string> $ipv6s
     */
    public function __construct(
        public string $url,
        public string $scheme,
        public string $host,
        public int $port,
        public string $path,
        public ?string $query,
        public array $ipv4s,
        public array $ipv6s,
        public bool $hostIsIpLiteral
    ) {
    }

    /**
     * Retorna a lista ordenada de IPs validados para tentar conexao com IP pinning.
     *
     * Quando ha IPv6 e IPv4, tenta IPv6 primeiro (com pinning `[ipv6]`) e permite
     * fallback automatico para IPv4 validado caso a rede local nao tenha rota IPv6.
     *
     * @return list<string>
     */
    public function candidateIps(bool $preferIpv6 = true): array
    {
        return $preferIpv6
            ? [...$this->ipv6s, ...$this->ipv4s]
            : [...$this->ipv4s, ...$this->ipv6s];
    }

    /**
     * @return list<string>
     */
    public function allIps(): array
    {
        return [...$this->ipv4s, ...$this->ipv6s];
    }

    public function buildPathWithQuery(): string
    {
        return $this->query !== null && $this->query !== ''
            ? $this->path . '?' . $this->query
            : $this->path;
    }
}
