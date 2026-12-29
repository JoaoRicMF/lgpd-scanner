<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica a presenca e forca do cabecalho Strict-Transport-Security (HSTS).
 */
final class HstsCheck extends AbstractCheck
{
    private const RECOMMENDED_MIN_MAX_AGE = 15_552_000; // 180 dias

    public function id(): string
    {
        return 'hsts';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Header Strict-Transport-Security (HSTS)';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'O cabeçalho HSTS instrui navegadores a se conectarem apenas por HTTPS, mitigando ataques de downgrade SSL/TLS (SSL stripping) que podem interceptar dados pessoais e sessões.';

        if ($context->finalScheme !== 'https') {
            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                'Header HSTS não aplicável porque a resposta final não usa HTTPS.',
                $why,
                'Ative HTTPS primeiro e depois envie "Strict-Transport-Security: max-age=31536000; includeSubDomains".'
            );
        }

        $header = $context->getFirstHeader('strict-transport-security');
        if ($header === null || trim($header) === '') {
            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                'Cabeçalho Strict-Transport-Security ausente na resposta HTTPS.',
                $why,
                'Adicione o cabeçalho "Strict-Transport-Security: max-age=31536000; includeSubDomains" nas respostas HTTPS (comece com max-age curto ao testar em produção).'
            );
        }

        if (preg_match('/max-age\s*=\s*(\d+)/i', $header, $match) !== 1) {
            return $this->warning(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Header HSTS presente sem diretiva max-age válida: "%s".', $this->snippet($header, 90)),
                $why,
                'Corrija o cabeçalho para incluir max-age de pelo menos 6 meses (ex.: max-age=31536000; includeSubDomains).'
            );
        }

        $maxAge = (int) $match[1];
        if ($maxAge < self::RECOMMENDED_MIN_MAX_AGE) {
            return $this->warning(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Header HSTS presente, mas com max-age curto (%d s): "%s".', $maxAge, $this->snippet($header, 90)),
                $why,
                'Aumente o valor de max-age para ao menos 15552000 (6 meses) ou 31536000 (1 ano) após validar que todo o domínio suporta HTTPS.'
            );
        }

        return $this->ok(
            CheckResult::SEVERITY_MEDIUM,
            sprintf('Header HSTS configurado adequadamente: "%s".', $this->snippet($header, 100)),
            $why,
            'Mantenha o HSTS ativo e considere adicionar includeSubDomains caso todos os subdomínios já operem exclusivamente em HTTPS.'
        );
    }
}
