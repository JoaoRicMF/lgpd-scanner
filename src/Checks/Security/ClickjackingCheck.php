<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica protecao contra clickjacking via X-Frame-Options ou CSP frame-ancestors.
 */
final class ClickjackingCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'clickjacking';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Proteção contra Clickjacking (X-Frame-Options / frame-ancestors)';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Sem proteção contra clickjacking, páginas com formulários ou controles de consentimento podem ser embutidas em iframes invisíveis de terceiros, induzindo o titular a cliques ou autorizações indevidas.';

        $xfo = $context->getFirstHeader('x-frame-options');
        $csp = $context->getFirstHeader('content-security-policy');

        $hasValidCspFrameAncestors = false;
        $cspDirectiveSnippet = '';
        if ($csp !== null && preg_match('/\bframe-ancestors\s+([^;]+)/i', $csp, $m) === 1) {
            $directiveVal = trim($m[1]);
            $cspDirectiveSnippet = 'frame-ancestors ' . $directiveVal;
            if ($directiveVal !== '*' && !preg_match('/(?:^|\s)\*(?:\s|$)/', $directiveVal)) {
                $hasValidCspFrameAncestors = true;
            }
        }

        $hasValidXfo = false;
        $xfoClean = $xfo !== null ? strtoupper(trim($xfo)) : '';
        if ($xfoClean === 'DENY' || $xfoClean === 'SAMEORIGIN') {
            $hasValidXfo = true;
        }

        if ($hasValidCspFrameAncestors || $hasValidXfo) {
            $parts = [];
            if ($hasValidCspFrameAncestors) {
                $parts[] = 'CSP (' . $this->snippet($cspDirectiveSnippet, 70) . ')';
            }
            if ($hasValidXfo) {
                $parts[] = 'X-Frame-Options: ' . $xfoClean;
            }

            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Proteção contra clickjacking ativa via %s.', implode(' e ', $parts)),
                $why,
                'Mantenha a diretiva CSP frame-ancestors \'none\' (ou \'self\') acompanhada de X-Frame-Options para compatibilidade com navegadores antigos.'
            );
        }

        return $this->fail(
            CheckResult::SEVERITY_MEDIUM,
            'Nenhuma proteção válida contra clickjacking (X-Frame-Options: DENY/SAMEORIGIN ou CSP frame-ancestors) foi encontrada.',
            $why,
            'Adicione "Content-Security-Policy: frame-ancestors \'none\'" (ou \'self\') e "X-Frame-Options: DENY" (ou SAMEORIGIN) nas respostas HTTP.'
        );
    }
}
