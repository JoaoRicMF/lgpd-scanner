<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Privacy;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica se ha link publico e identificavel para a Politica ou Aviso de Privacidade.
 */
final class PrivacyPolicyCheck extends AbstractCheck
{
    private const TEXT_PATTERN = '/\b(pol[ií]tica\s+de\s+privacidade|aviso\s+de\s+privacidade|privacidade|privacy\s+policy|privacy\s+notice|privacy|lgpd|prote[cç][aã]o\s+de\s+dados|data\s+protection)\b/iu';
    private const HREF_PATTERN = '/(privacidade|privacy|lgpd|politica-de-dados|protecao-de-dados|data-protection)/i';

    public function id(): string
    {
        return 'privacy_policy';
    }

    public function category(): string
    {
        return 'privacy';
    }

    public function title(): string
    {
        return 'Link para Política de Privacidade';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'A LGPD (Art. 6º, VI e Art. 9º) exige transparência e acesso facilitado às informações sobre finalidade, forma, duração e compartilhamento de dados pessoais.';
        $links = $this->extractLinks($context);

        $matches = [];
        foreach ($links as $link) {
            $combinedText = $link['text'] . ' ' . $link['aria'];
            if (
                preg_match(self::TEXT_PATTERN, $combinedText) === 1
                || preg_match(self::HREF_PATTERN, $link['href']) === 1
            ) {
                $matches[] = $link;
            }
        }

        if ($matches !== []) {
            // Prioriza links no rodape para evidencia mais clara.
            usort($matches, static fn (array $a, array $b): int => (int) $b['in_footer'] <=> (int) $a['in_footer']);
            $best = $matches[0];
            $label = $best['text'] !== '' ? $this->snippet($best['text'], 60) : $this->snippet($best['href'], 60);
            $location = $best['in_footer'] ? 'no rodapé' : 'na página';

            return $this->ok(
                CheckResult::SEVERITY_HIGH,
                sprintf('Link encontrado %s: "%s" (%s).', $location, $label, $this->snippet($best['href'], 80)),
                $why,
                'Mantenha a Política de Privacidade atualizada, acessível em todas as páginas e redigida em linguagem clara.',
                ['matches' => array_slice($matches, 0, 5)]
            );
        }

        return $this->fail(
            CheckResult::SEVERITY_HIGH,
            'Nenhum link identificável para Política ou Aviso de Privacidade foi encontrado na página.',
            $why,
            'Adicione um link visível no rodapé (ex.: "Política de Privacidade" apontando para /privacidade) detalhando quais dados são coletados, bases legais e direitos do titular.'
        );
    }
}
