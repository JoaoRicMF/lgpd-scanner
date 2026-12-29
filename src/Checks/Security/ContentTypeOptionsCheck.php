<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica o cabecalho X-Content-Type-Options: nosniff.
 */
final class ContentTypeOptionsCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'content_type_options';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Header X-Content-Type-Options: nosniff';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'O cabeçalho X-Content-Type-Options: nosniff impede que navegadores interpretem arquivos com MIME-type diferente do declarado, evitando execução acidental de scripts maliciosos (MIME-sniffing XSS).';

        $value = $context->getFirstHeader('x-content-type-options');
        if ($value !== null && strtolower(trim($value)) === 'nosniff') {
            return $this->ok(
                CheckResult::SEVERITY_LOW,
                'Header X-Content-Type-Options configurado corretamente como "nosniff".',
                $why,
                'Mantenha "X-Content-Type-Options: nosniff" em todas as respostas HTML, scripts e downloads.'
            );
        }

        $evidence = $value === null
            ? 'Cabeçalho X-Content-Type-Options ausente.'
            : sprintf('Header X-Content-Type-Options com valor inesperado: "%s".', $this->snippet($value, 60));

        return $this->fail(
            CheckResult::SEVERITY_LOW,
            $evidence,
            $why,
            'Configure o servidor para enviar "X-Content-Type-Options: nosniff" em todas as respostas HTTP.'
        );
    }
}
