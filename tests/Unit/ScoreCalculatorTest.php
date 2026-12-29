<?php

declare(strict_types=1);

namespace LgpdScanner\Tests\Unit;

use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Report\ScoreCalculator;
use PHPUnit\Framework\TestCase;

final class ScoreCalculatorTest extends TestCase
{
    /** @return array<string, mixed> */
    private function loadWeights(): array
    {
        return require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'weights.php';
    }

    public function testConfiguredWeightsSumExactlyTo100Across15Checks(): void
    {
        $config = $this->loadWeights();
        $checks = $config['checks'];

        self::assertCount(15, $checks);

        $sum = 0;
        foreach ($checks as $item) {
            $sum += (int) $item['weight'];
        }

        self::assertSame(100, $sum);
    }

    public function testCalculatesWeightedScoreAndBadgesAccurately(): void
    {
        $config = $this->loadWeights();
        $calculator = new ScoreCalculator($config);

        // Todas OK -> 100 (Excelente)
        $allOk = [];
        foreach ($config['checks'] as $id => $meta) {
            $allOk[] = new CheckResult($id, $meta['category'], $id, CheckResult::STATUS_OK, CheckResult::SEVERITY_MEDIUM, 'ok', 'why', 'rec');
        }
        $okScore = $calculator->calculate($allOk);
        self::assertSame(100, $okScore['score']);
        self::assertSame('excellent', $okScore['badge']['code']);
        self::assertSame('Excelente', $okScore['badge']['label']);

        // Todas Warning (multiplicador 0.5) -> 50 (Atencao)
        $allWarn = [];
        foreach ($config['checks'] as $id => $meta) {
            $allWarn[] = new CheckResult($id, $meta['category'], $id, CheckResult::STATUS_WARNING, CheckResult::SEVERITY_MEDIUM, 'warn', 'why', 'rec');
        }
        $warnScore = $calculator->calculate($allWarn);
        self::assertSame(50, $warnScore['score']);
        self::assertSame('attention', $warnScore['badge']['code']);

        // Todas Fail -> 0 (Critico)
        $allFail = [];
        foreach ($config['checks'] as $id => $meta) {
            $allFail[] = new CheckResult($id, $meta['category'], $id, CheckResult::STATUS_FAIL, CheckResult::SEVERITY_HIGH, 'fail', 'why', 'rec');
        }
        $failScore = $calculator->calculate($allFail);
        self::assertSame(0, $failScore['score']);
        self::assertSame('critical', $failScore['badge']['code']);
    }

    public function testBadgeThresholdsAtBoundaries(): void
    {
        $calculator = new ScoreCalculator($this->loadWeights());

        self::assertSame('critical', $calculator->resolveBadge(0)['code']);
        self::assertSame('critical', $calculator->resolveBadge(39)['code']);
        self::assertSame('attention', $calculator->resolveBadge(40)['code']);
        self::assertSame('attention', $calculator->resolveBadge(69)['code']);
        self::assertSame('good', $calculator->resolveBadge(70)['code']);
        self::assertSame('good', $calculator->resolveBadge(84)['code']);
        self::assertSame('excellent', $calculator->resolveBadge(85)['code']);
        self::assertSame('excellent', $calculator->resolveBadge(100)['code']);
    }
}
