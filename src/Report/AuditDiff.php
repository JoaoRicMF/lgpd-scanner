<?php

declare(strict_types=1);

namespace LgpdScanner\Report;

use LgpdScanner\Checks\CheckResult;

/**
 * Compara duas auditorias COMPLETAS (todas as 15 verificacoes) da mesma URL normalizada,
 * destacando evolucao da nota, achados resolvidos, novos achados e mudancas de severidade.
 */
final class AuditDiff
{
    public const EXPECTED_CHECKS_COUNT = 15;

    /**
     * @param array<string, mixed> $currentReport
     * @param array<string, mixed> $previousReport
     * @return ?array<string, mixed> Retorna null se qualquer auditoria for parcial (< 15 verificacoes).
     */
    public static function compare(array $currentReport, array $previousReport): ?array
    {
        $currentFindings = $currentReport['findings'] ?? [];
        $previousFindings = $previousReport['findings'] ?? [];

        if (
            !is_array($currentFindings)
            || !is_array($previousFindings)
            || count($currentFindings) !== self::EXPECTED_CHECKS_COUNT
            || count($previousFindings) !== self::EXPECTED_CHECKS_COUNT
        ) {
            // Auditorias parciais nao devem ser comparadas como se fossem completas.
            return null;
        }

        $prevById = [];
        foreach ($previousFindings as $item) {
            if (is_array($item) && isset($item['id'])) {
                $prevById[(string) $item['id']] = $item;
            }
        }

        $resolved = [];
        $newIssues = [];
        $improved = [];
        $worsened = [];

        foreach ($currentFindings as $curr) {
            if (!is_array($curr) || !isset($curr['id'])) {
                continue;
            }

            $id = (string) $curr['id'];
            if (!isset($prevById[$id])) {
                continue;
            }

            $prev = $prevById[$id];
            $prevStatus = (string) ($prev['status'] ?? '');
            $currStatus = (string) ($curr['status'] ?? '');

            if ($prevStatus === $currStatus) {
                continue;
            }

            $entry = [
                'id' => $id,
                'title' => (string) ($curr['title'] ?? $id),
                'previous_status' => $prevStatus,
                'current_status' => $currStatus,
                'severity' => (string) ($curr['severity'] ?? 'medium'),
            ];

            if ($currStatus === CheckResult::STATUS_OK && $prevStatus !== CheckResult::STATUS_OK) {
                $resolved[] = $entry;
            } elseif ($prevStatus === CheckResult::STATUS_OK && $currStatus !== CheckResult::STATUS_OK) {
                $newIssues[] = $entry;
            } elseif ($prevStatus === CheckResult::STATUS_FAIL && $currStatus === CheckResult::STATUS_WARNING) {
                $improved[] = $entry;
            } elseif ($prevStatus === CheckResult::STATUS_WARNING && $currStatus === CheckResult::STATUS_FAIL) {
                $worsened[] = $entry;
            }
        }

        $currentScore = (int) ($currentReport['score'] ?? 0);
        $previousScore = (int) ($previousReport['score'] ?? 0);
        $delta = $currentScore - $previousScore;

        $direction = 'same';
        if ($delta > 0) {
            $direction = 'up';
        } elseif ($delta < 0) {
            $direction = 'down';
        }

        return [
            'previous_audit_id' => $previousReport['id'] ?? null,
            'previous_created_at' => (string) ($previousReport['created_at'] ?? ''),
            'previous_score' => $previousScore,
            'current_score' => $currentScore,
            'score_delta' => $delta,
            'direction' => $direction,
            'resolved' => $resolved,
            'new_issues' => $newIssues,
            'improved' => $improved,
            'worsened' => $worsened,
        ];
    }
}
