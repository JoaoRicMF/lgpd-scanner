<?php

declare(strict_types=1);

namespace LgpdScanner\Report;

use LgpdScanner\Checks\CheckResult;

/**
 * Calcula a nota ponderada (0 a 100), subtotais por categoria e selo qualitativo
 * exclusivamente a partir dos pesos documentados em config/weights.php.
 */
final class ScoreCalculator
{
    /**
     * @param array<string, mixed> $weightsConfig Configuracao carregada de config/weights.php
     */
    public function __construct(
        private readonly array $weightsConfig
    ) {
    }

    /**
     * @param list<CheckResult> $results
     * @return array{
     *   score: int,
     *   raw_earned: float,
     *   max_possible: int,
     *   badge: array{code: string, label: string},
     *   categories: array<string, array{label: string, earned: float, max: int, percent: int}>,
     *   counts: array{high: int, medium: int, low: int, ok: int, total: int},
     *   check_scores: array<string, array{weight: int, earned: float}>
     * }
     */
    public function calculate(array $results): array
    {
        $multipliers = $this->weightsConfig['status_multipliers'] ?? [
            CheckResult::STATUS_OK => 1.0,
            CheckResult::STATUS_WARNING => 0.5,
            CheckResult::STATUS_FAIL => 0.0,
        ];
        $checksConfig = $this->weightsConfig['checks'] ?? [];
        $categoryLabels = $this->weightsConfig['categories'] ?? [];

        $totalWeight = 0;
        $totalEarned = 0.0;
        $categories = [];
        $checkScores = [];
        $counts = [
            'high' => 0,
            'medium' => 0,
            'low' => 0,
            'ok' => 0,
            'total' => count($results),
        ];

        foreach ($results as $result) {
            $weight = (int) ($checksConfig[$result->id]['weight'] ?? 0);
            $multiplier = (float) ($multipliers[$result->status] ?? 0.0);
            $earned = $weight * $multiplier;

            $totalWeight += $weight;
            $totalEarned += $earned;
            $checkScores[$result->id] = [
                'weight' => $weight,
                'earned' => $earned,
            ];

            $group = $result->displayGroup();
            if (isset($counts[$group])) {
                $counts[$group]++;
            }

            $cat = $result->category;
            if (!isset($categories[$cat])) {
                $categories[$cat] = [
                    'label' => (string) ($categoryLabels[$cat] ?? ucfirst($cat)),
                    'earned' => 0.0,
                    'max' => 0,
                    'percent' => 0,
                ];
            }
            $categories[$cat]['earned'] += $earned;
            $categories[$cat]['max'] += $weight;
        }

        foreach ($categories as $cat => $data) {
            $categories[$cat]['earned'] = round($data['earned'], 2);
            $categories[$cat]['percent'] = $data['max'] > 0
                ? (int) round(($data['earned'] / $data['max']) * 100)
                : 100;
        }

        // Normaliza para escala 0..100 com base nos pesos executados (quando todas as 15 regras rodam, totalWeight === 100).
        $score = $totalWeight > 0
            ? (int) round(($totalEarned / $totalWeight) * 100)
            : 0;
        $score = max(0, min(100, $score));

        return [
            'score' => $score,
            'raw_earned' => round($totalEarned, 2),
            'max_possible' => $totalWeight,
            'badge' => $this->resolveBadge($score),
            'categories' => $categories,
            'counts' => $counts,
            'check_scores' => $checkScores,
        ];
    }

    /**
     * @return array{code: string, label: string}
     */
    public function resolveBadge(int $score): array
    {
        $badges = $this->weightsConfig['badges'] ?? [
            ['min' => 85, 'code' => 'excellent', 'label' => 'Excelente'],
            ['min' => 70, 'code' => 'good', 'label' => 'Bom'],
            ['min' => 40, 'code' => 'attention', 'label' => 'Atenção'],
            ['min' => 0, 'code' => 'critical', 'label' => 'Crítico'],
        ];

        foreach ($badges as $badge) {
            if ($score >= (int) $badge['min']) {
                return [
                    'code' => (string) $badge['code'],
                    'label' => (string) $badge['label'],
                ];
            }
        }

        return ['code' => 'critical', 'label' => 'Crítico'];
    }
}
