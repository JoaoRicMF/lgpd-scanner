<?php

declare(strict_types=1);

namespace LgpdScanner\Checks;

/**
 * Resultado padronizado de uma verificacao individual.
 */
final readonly class CheckResult
{
    public const STATUS_OK = 'ok';
    public const STATUS_WARNING = 'warning';
    public const STATUS_FAIL = 'fail';

    public const SEVERITY_HIGH = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW = 'low';

    /**
     * @param array<string, mixed> $metadata Dados estruturados extras (ex: lista de cookies, trackers, detalhes TLS)
     */
    public function __construct(
        public string $id,
        public string $category,
        public string $title,
        public string $status,
        public string $severity,
        public string $evidence,
        public string $whyItMatters,
        public string $recommendation,
        public array $metadata = []
    ) {
    }

    /**
     * Grupo de exibicao no relatorio: high | medium | low | ok.
     */
    public function displayGroup(): string
    {
        return $this->status === self::STATUS_OK ? 'ok' : $this->severity;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(int $weight = 0, float $earnedPoints = 0.0): array
    {
        return [
            'id' => $this->id,
            'category' => $this->category,
            'title' => $this->title,
            'status' => $this->status,
            'severity' => $this->severity,
            'group' => $this->displayGroup(),
            'weight' => $weight,
            'earned_points' => round($earnedPoints, 2),
            'evidence' => $this->evidence,
            'why_it_matters' => $this->whyItMatters,
            'recommendation' => $this->recommendation,
            'metadata' => $this->metadata,
        ];
    }
}
