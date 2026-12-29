<?php

declare(strict_types=1);

namespace LgpdScanner\Report;

use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Representacao completa de um relatorio de auditoria pronto para exibicao e exportacao JSON.
 */
final readonly class AuditReport
{
    /**
     * @param list<CheckResult> $results
     * @param array<string, mixed> $scoreBreakdown
     * @param ?array<string, mixed> $comparison
     */
    public function __construct(
        public ?int $id,
        public string $submittedUrl,
        public string $finalUrl,
        public string $normalizedUrl,
        public string $createdAt,
        public int $httpStatus,
        public array $results,
        public array $scoreBreakdown,
        public ScanContext $context,
        public ?array $comparison = null
    ) {
    }

    public function withPersistence(int $id, ?array $comparison): self
    {
        return new self(
            id: $id,
            submittedUrl: $this->submittedUrl,
            finalUrl: $this->finalUrl,
            normalizedUrl: $this->normalizedUrl,
            createdAt: $this->createdAt,
            httpStatus: $this->httpStatus,
            results: $this->results,
            scoreBreakdown: $this->scoreBreakdown,
            context: $this->context,
            comparison: $comparison
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $grouped = [
            'high' => [],
            'medium' => [],
            'low' => [],
            'ok' => [],
        ];

        $flatFindings = [];
        $checkScores = $this->scoreBreakdown['check_scores'] ?? [];

        foreach ($this->results as $result) {
            $weight = (int) ($checkScores[$result->id]['weight'] ?? 0);
            $earned = (float) ($checkScores[$result->id]['earned'] ?? 0.0);
            $serialized = $result->toArray($weight, $earned);
            $flatFindings[] = $serialized;

            $group = $result->displayGroup();
            if (isset($grouped[$group])) {
                $grouped[$group][] = $serialized;
            }
        }

        // Remove valores sensiveis brutos de cookies no relatorio publico/exportado.
        $publicCookies = array_map(static fn (array $c): array => [
            'name' => $c['name'],
            'domain' => $c['domain'],
            'path' => $c['path'],
            'secure' => $c['secure'],
            'http_only' => $c['http_only'],
            'same_site' => $c['same_site'],
            'is_third_party' => $c['is_third_party'],
        ], $this->context->cookies);

        return [
            'id' => $this->id,
            'scanner' => [
                'name' => 'LGPD Scanner',
                'version' => '1.0',
                'disclaimer' => 'Auditoria automatizada de sinais públicos com fins educacionais. Não constitui parecer jurídico nem certificação de conformidade com a LGPD.',
            ],
            'target' => [
                'submitted_url' => $this->submittedUrl,
                'final_url' => $this->finalUrl,
                'normalized_url' => $this->normalizedUrl,
                'http_status' => $this->httpStatus,
                'redirect_chain' => $this->context->redirectChain,
                'tls' => $this->context->tlsInfo,
                'http_to_https' => $this->context->httpToHttpsProbe,
            ],
            'created_at' => $this->createdAt,
            'score' => $this->scoreBreakdown['score'],
            'raw_earned' => $this->scoreBreakdown['raw_earned'],
            'max_possible' => $this->scoreBreakdown['max_possible'],
            'badge' => $this->scoreBreakdown['badge'],
            'categories' => $this->scoreBreakdown['categories'],
            'counts' => $this->scoreBreakdown['counts'],
            'findings' => $flatFindings,
            'grouped_findings' => $grouped,
            'cookies' => $publicCookies,
            'comparison' => $this->comparison,
        ];
    }
}
