<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

use LgpdScanner\Checks\CheckInterface;
use LgpdScanner\Report\AuditDiff;
use LgpdScanner\Report\AuditReport;
use LgpdScanner\Report\ScoreCalculator;
use LgpdScanner\Storage\AuditRepository;

/**
 * Orquestra o fluxo completo de auditoria:
 * busca segura da URL -> execucao das 15 regras isoladas -> nota ponderada
 * -> comparacao com auditoria completa anterior -> persistencia no SQLite.
 */
final class ScannerEngine
{
    /**
     * @param list<CheckInterface> $checks
     */
    public function __construct(
        private readonly SafeHttpClient $httpClient,
        private readonly ScoreCalculator $scoreCalculator,
        private readonly array $checks,
        private readonly ?AuditRepository $repository = null
    ) {
    }

    public function auditUrl(string $rawUrl): AuditReport
    {
        $context = $this->httpClient->fetch($rawUrl);
        return $this->auditContext($context);
    }

    public function auditContext(ScanContext $context): AuditReport
    {
        $results = [];
        foreach ($this->checks as $check) {
            $results[] = $check->evaluate($context);
        }

        $scoreBreakdown = $this->scoreCalculator->calculate($results);
        $normalizedUrl = UrlValidator::normalizeForHistory($context->finalUrl);

        $report = new AuditReport(
            id: null,
            submittedUrl: $context->submittedUrl,
            finalUrl: $context->finalUrl,
            normalizedUrl: $normalizedUrl,
            createdAt: gmdate('Y-m-d\TH:i:s\Z'),
            httpStatus: $context->httpStatus,
            results: $results,
            scoreBreakdown: $scoreBreakdown,
            context: $context
        );

        // Regra de integridade: somente auditorias COMPLETAS (15 verificacoes) entram no historico e no diff.
        if ($this->repository !== null && count($results) === AuditRepository::EXPECTED_CHECKS_COUNT) {
            $previous = $this->repository->findLatestCompleteByNormalizedUrl($normalizedUrl);
            $comparison = $previous !== null
                ? AuditDiff::compare($report->toArray(), $previous)
                : null;

            $reportWithComparison = new AuditReport(
                id: null,
                submittedUrl: $report->submittedUrl,
                finalUrl: $report->finalUrl,
                normalizedUrl: $report->normalizedUrl,
                createdAt: $report->createdAt,
                httpStatus: $report->httpStatus,
                results: $report->results,
                scoreBreakdown: $report->scoreBreakdown,
                context: $report->context,
                comparison: $comparison
            );

            $savedId = $this->repository->saveComplete($reportWithComparison);
            if ($savedId !== null) {
                return $reportWithComparison->withPersistence($savedId, $comparison);
            }
        }

        return $report;
    }
}
