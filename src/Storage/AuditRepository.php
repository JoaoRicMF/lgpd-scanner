<?php

declare(strict_types=1);

namespace LgpdScanner\Storage;

use LgpdScanner\Report\AuditDiff;
use LgpdScanner\Report\AuditReport;
use PDO;

/**
 * Repositorio SQLite para historico de auditorias.
 *
 * Regra de integridade: apenas auditorias COMPLETAS (todas as 15 verificacoes)
 * sao persistidas no historico e usadas em comparacoes futuras.
 */
final class AuditRepository
{
    public const EXPECTED_CHECKS_COUNT = AuditDiff::EXPECTED_CHECKS_COUNT;

    public function __construct(
        private readonly PDO $pdo
    ) {
    }

    /**
     * Persiste a auditoria somente se contiver o conjunto completo de 15 verificacoes.
     * Auditorias parciais retornam null e nao contaminam o historico nem o diff.
     */
    public function saveComplete(AuditReport $report): ?int
    {
        $checksCount = count($report->results);
        if ($checksCount !== self::EXPECTED_CHECKS_COUNT) {
            return null;
        }

        $reportArray = $report->toArray();
        $stmt = $this->pdo->prepare(
            'INSERT INTO audits (
                normalized_url,
                submitted_url,
                final_url,
                score,
                badge_code,
                badge_label,
                checks_count,
                summary_json,
                report_json,
                created_at
            ) VALUES (
                :normalized_url,
                :submitted_url,
                :final_url,
                :score,
                :badge_code,
                :badge_label,
                :checks_count,
                :summary_json,
                :report_json,
                :created_at
            )'
        );

        $stmt->execute([
            ':normalized_url' => $report->normalizedUrl,
            ':submitted_url' => $report->submittedUrl,
            ':final_url' => $report->finalUrl,
            ':score' => (int) $reportArray['score'],
            ':badge_code' => (string) ($reportArray['badge']['code'] ?? 'critical'),
            ':badge_label' => (string) ($reportArray['badge']['label'] ?? 'Crítico'),
            ':checks_count' => $checksCount,
            ':summary_json' => json_encode($reportArray['counts'] ?? [], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            ':report_json' => json_encode($reportArray, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            ':created_at' => $report->createdAt,
        ]);

        $id = (int) $this->pdo->lastInsertId();

        // Atualiza o campo "id" dentro do report_json salvo para exportacoes futuras consistentes.
        $reportArray['id'] = $id;
        $update = $this->pdo->prepare('UPDATE audits SET report_json = :report_json WHERE id = :id');
        $update->execute([
            ':report_json' => json_encode($reportArray, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            ':id' => $id,
        ]);

        return $id;
    }

    /**
     * Busca a auditoria COMPLETA mais recente para a mesma URL normalizada.
     *
     * @return ?array<string, mixed>
     */
    public function findLatestCompleteByNormalizedUrl(string $normalizedUrl, ?int $excludeId = null): ?array
    {
        if ($excludeId !== null) {
            $stmt = $this->pdo->prepare(
                'SELECT id, report_json FROM audits
                 WHERE normalized_url = :url AND checks_count = :expected AND id != :exclude_id
                 ORDER BY id DESC LIMIT 1'
            );
            $stmt->execute([
                ':url' => $normalizedUrl,
                ':expected' => self::EXPECTED_CHECKS_COUNT,
                ':exclude_id' => $excludeId,
            ]);
        } else {
            $stmt = $this->pdo->prepare(
                'SELECT id, report_json FROM audits
                 WHERE normalized_url = :url AND checks_count = :expected
                 ORDER BY id DESC LIMIT 1'
            );
            $stmt->execute([
                ':url' => $normalizedUrl,
                ':expected' => self::EXPECTED_CHECKS_COUNT,
            ]);
        }

        $row = $stmt->fetch();
        if (!is_array($row) || !isset($row['report_json'])) {
            return null;
        }

        $decoded = json_decode((string) $row['report_json'], true);
        if (!is_array($decoded)) {
            return null;
        }
        $decoded['id'] = (int) $row['id'];

        return $decoded;
    }

    /**
     * @return ?array<string, mixed>
     */
    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, report_json FROM audits WHERE id = :id AND checks_count = :expected LIMIT 1'
        );
        $stmt->execute([
            ':id' => $id,
            ':expected' => self::EXPECTED_CHECKS_COUNT,
        ]);

        $row = $stmt->fetch();
        if (!is_array($row) || !isset($row['report_json'])) {
            return null;
        }

        $decoded = json_decode((string) $row['report_json'], true);
        if (!is_array($decoded)) {
            return null;
        }
        $decoded['id'] = (int) $row['id'];

        return $decoded;
    }

    /**
     * Lista o resumo das auditorias completas mais recentes para exibicao no historico.
     *
     * @return list<array<string, mixed>>
     */
    public function listRecent(int $limit = 20): array
    {
        $safeLimit = max(1, min(100, $limit));
        $stmt = $this->pdo->prepare(
            'SELECT id, normalized_url, final_url, score, badge_code, badge_label, summary_json, created_at
             FROM audits
             WHERE checks_count = :expected
             ORDER BY id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':expected', self::EXPECTED_CHECKS_COUNT, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $stmt->execute();

        $rows = $stmt->fetchAll();
        $list = [];
        foreach ($rows as $row) {
            $summary = json_decode((string) ($row['summary_json'] ?? '{}'), true);
            $list[] = [
                'id' => (int) $row['id'],
                'normalized_url' => (string) $row['normalized_url'],
                'final_url' => (string) $row['final_url'],
                'score' => (int) $row['score'],
                'badge' => [
                    'code' => (string) $row['badge_code'],
                    'label' => (string) $row['badge_label'],
                ],
                'counts' => is_array($summary) ? $summary : [],
                'created_at' => (string) $row['created_at'],
            ];
        }

        return $list;
    }
}
