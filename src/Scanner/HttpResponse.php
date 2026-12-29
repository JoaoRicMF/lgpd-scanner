<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

/**
 * Resposta HTTP bruta de um unico salto (sem redirecionamento automatico).
 */
final readonly class HttpResponse
{
    /**
     * @param array<string, list<string>> $headers Cabecalhos com chaves em minusculo preservando multiplos valores (ex: set-cookie)
     */
    public function __construct(
        public int $statusCode,
        public array $headers,
        public string $body,
        public string $pinnedIp
    ) {
    }

    public function getFirstHeader(string $name): ?string
    {
        $values = $this->headers[strtolower($name)] ?? [];
        return $values[0] ?? null;
    }

    /**
     * @return list<string>
     */
    public function getHeaderValues(string $name): array
    {
        return $this->headers[strtolower($name)] ?? [];
    }

    public function isRedirect(): bool
    {
        return in_array($this->statusCode, [301, 302, 303, 307, 308], true);
    }
}
