<?php

declare(strict_types=1);

namespace LgpdScanner\Checks;

use LgpdScanner\Scanner\ScanContext;

/**
 * Contrato unico para cada verificacao isolada do scanner.
 */
interface CheckInterface
{
    public function id(): string;

    /**
     * Categoria da regra: privacy | cookies | security.
     */
    public function category(): string;

    public function title(): string;

    public function evaluate(ScanContext $context): CheckResult;
}
