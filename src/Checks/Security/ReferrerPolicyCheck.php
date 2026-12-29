<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica presenca e adequacao do cabecalho Referrer-Policy.
 */
final class ReferrerPolicyCheck extends AbstractCheck
{
    /** @var list<string> */
    private const STRONG_POLICIES = [
        'no-referrer',
        'same-origin',
        'strict-origin',
        'strict-origin-when-cross-origin',
    ];

    /** @var list<string> */
    private const PARTIAL_POLICIES = [
        'origin',
        'origin-when-cross-origin',
        'no-referrer-when-downgrade',
    ];

    public function id(): string
    {
        return 'referrer_policy';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Header Referrer-Policy';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'O cabeçalho Referrer-Policy controla quanto da URL atual é enviada em requisições para terceiros, evitando vazamento de rotas internas, tokens ou parâmetros contendo dados pessoais.';

        $header = $context->getFirstHeader('referrer-policy');
        if ($header === null || trim($header) === '') {
            return $this->fail(
                CheckResult::SEVERITY_LOW,
                'Cabeçalho Referrer-Policy ausente na resposta HTTP.',
                $why,
                'Adicione "Referrer-Policy: strict-origin-when-cross-origin" (ou "no-referrer") para evitar o vazamento de caminhos e parâmetros da URL a terceiros.'
            );
        }

        // Em listas separadas por virgula, o ultimo valor valido prevalece nos navegadores modernos.
        $tokens = array_values(array_filter(array_map(
            static fn (string $t): string => strtolower(trim($t)),
            explode(',', $header)
        )));
        $effective = $tokens !== [] ? $tokens[count($tokens) - 1] : '';

        if (in_array($effective, self::STRONG_POLICIES, true)) {
            return $this->ok(
                CheckResult::SEVERITY_LOW,
                sprintf('Header Referrer-Policy configurado com política segura: "%s".', $effective),
                $why,
                'Mantenha a política restritiva para impedir o envio de caminhos/parâmetros em links externos.'
            );
        }

        if (in_array($effective, self::PARTIAL_POLICIES, true)) {
            return $this->warning(
                CheckResult::SEVERITY_LOW,
                sprintf('Header Referrer-Policy presente, mas com política intermediária: "%s".', $effective),
                $why,
                'Prefira "strict-origin-when-cross-origin", "same-origin" ou "no-referrer" para evitar envio de URL completa entre domínios.'
            );
        }

        return $this->fail(
            CheckResult::SEVERITY_LOW,
            sprintf('Header Referrer-Policy permissivo ou inválido: "%s".', $this->snippet($header, 60)),
            $why,
            'Substitua por "Referrer-Policy: strict-origin-when-cross-origin" ou "no-referrer".'
        );
    }
}
