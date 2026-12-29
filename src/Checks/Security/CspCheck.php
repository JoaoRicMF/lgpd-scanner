<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica a presenca e robustez basica do cabecalho Content-Security-Policy (CSP).
 */
final class CspCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'csp';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Header Content-Security-Policy (CSP)';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Uma Content-Security-Policy (CSP) restringe de onde scripts e recursos podem ser executados, reduzindo drasticamente o risco de ataques XSS e skimming de dados pessoais em formulários.';

        $csp = $context->getFirstHeader('content-security-policy');
        if ($csp === null || trim($csp) === '') {
            $reportOnly = $context->getFirstHeader('content-security-policy-report-only');
            if ($reportOnly !== null && trim($reportOnly) !== '') {
                return $this->warning(
                    CheckResult::SEVERITY_MEDIUM,
                    'Apenas Content-Security-Policy-Report-Only está presente (modo de monitoramento, sem bloqueio ativo).',
                    $why,
                    'Após validar os relatórios de violação, promova a política para o cabeçalho Content-Security-Policy em modo de bloqueio.'
                );
            }

            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                'Cabeçalho Content-Security-Policy ausente na resposta HTTP.',
                $why,
                'Defina uma CSP restritiva (ex.: "Content-Security-Policy: default-src \'self\'; script-src \'self\'; object-src \'none\'; base-uri \'self\'") e ajuste apenas as origens realmente necessárias.'
            );
        }

        // Avalia se ha diretivas permissivas demais em script-src ou default-src.
        $hasUnsafeInlineOrEval = preg_match('/(?:script-src|default-src)[^;]*\'unsafe-(?:inline|eval)\'/i', $csp) === 1;
        $hasNonceOrHash = preg_match('/\'(?:nonce-|sha256-|sha384-|sha512-)/i', $csp) === 1;

        if ($hasUnsafeInlineOrEval && !$hasNonceOrHash) {
            return $this->warning(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('CSP presente, mas enfraquecida por \'unsafe-inline\' ou \'unsafe-eval\': "%s".', $this->snippet($csp, 100)),
                $why,
                'Substitua \'unsafe-inline\' e \'unsafe-eval\' por nonces ou hashes criptográficos em scripts confiáveis para fortalecer a proteção contra XSS.'
            );
        }

        return $this->ok(
            CheckResult::SEVERITY_MEDIUM,
            sprintf('Header Content-Security-Policy presente: "%s".', $this->snippet($csp, 100)),
            $why,
            'Revise periodicamente as origens autorizadas na CSP para manter o princípio do menor privilégio.'
        );
    }
}
