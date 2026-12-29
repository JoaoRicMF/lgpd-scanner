<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Privacy;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica presenca de link para Termos de Uso / Condicoes de Servico.
 */
final class TermsOfUseCheck extends AbstractCheck
{
    private const TEXT_PATTERN = '/\b(termos\s+de\s+uso|termos\s+e\s+condi[cç][oõ]es|termos\s+de\s+servi[cç]o|condi[cç][oõ]es\s+de\s+uso|terms\s+of\s+use|terms\s+of\s+service|terms\s+and\s+conditions|legal\s+terms)\b/iu';
    private const HREF_PATTERN = '/(termos-de-uso|termos-e-condicoes|termos-de-servico|\/termos\b|terms-of-use|terms-of-service|\/terms\b)/i';

    public function id(): string
    {
        return 'terms_of_use';
    }

    public function category(): string
    {
        return 'privacy';
    }

    public function title(): string
    {
        return 'Página de Termos de Uso';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Os Termos de Uso delimitam responsabilidades, regras do serviço e complementam a base legal de execução de contrato prevista no Art. 7º, V da LGPD.';
        $links = $this->extractLinks($context);

        foreach ($links as $link) {
            $combinedText = $link['text'] . ' ' . $link['aria'];
            if (
                preg_match(self::TEXT_PATTERN, $combinedText) === 1
                || preg_match(self::HREF_PATTERN, $link['href']) === 1
            ) {
                $label = $link['text'] !== '' ? $this->snippet($link['text'], 60) : $this->snippet($link['href'], 60);
                return $this->ok(
                    CheckResult::SEVERITY_LOW,
                    sprintf('Link para Termos de Uso identificado: "%s" (%s).', $label, $this->snippet($link['href'], 80)),
                    $why,
                    'Mantenha os Termos de Uso alinhados com a Política de Privacidade e exiba a data da última atualização.'
                );
            }
        }

        return $this->fail(
            CheckResult::SEVERITY_LOW,
            'Nenhum link para Termos de Uso ou Condições de Serviço foi encontrado na página.',
            $why,
            'Publique uma página de Termos de Uso acessível no rodapé (ex.: /termos-de-uso) descrevendo condições de utilização, responsabilidades e foro.'
        );
    }
}
