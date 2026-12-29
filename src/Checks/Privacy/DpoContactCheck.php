<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Privacy;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica a divulgacao publica do canal de contato do Encarregado (DPO) ou e-mail de privacidade.
 */
final class DpoContactCheck extends AbstractCheck
{
    private const PRIVACY_EMAIL_PATTERN = '/\b(dpo|privacidade|privacy|lgpd|encarregado|protecaodedados|protecao\.dados|dataprotection)@[a-z0-9.-]+\.[a-z]{2,}\b/i';
    private const DPO_MENTION_PATTERN = '/\b(encarregado\s+pelo\s+tratamento|encarregado\s+de\s+dados|encarregado\s*\(dpo\)|data\s+protection\s+officer|\bdpo\b|canal\s+(da\s+)?lgpd|direitos\s+do\s+titular)\b/iu';
    private const DPO_HREF_PATTERN = '/(dpo|encarregado|canal-lgpd|direitos-do-titular|portal-de-privacidade|privacidade\/contato|privacy-request)/i';

    public function id(): string
    {
        return 'dpo_contact';
    }

    public function category(): string
    {
        return 'privacy';
    }

    public function title(): string
    {
        return 'Canal do Encarregado (DPO) ou E-mail de Privacidade';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'O Art. 41, §1º da LGPD determina que a identidade e as informações de contato do Encarregado pelo tratamento de dados (DPO) devem ser divulgadas publicamente, de forma clara e objetiva, preferencialmente no site do controlador.';

        $visible = $context->visibleText();
        $links = $this->extractLinks($context);

        // 1. Procura e-mails dedicados a privacidade/DPO em links mailto: ou no texto visivel.
        foreach ($links as $link) {
            if (str_starts_with(strtolower($link['href']), 'mailto:')) {
                $address = substr($link['href'], 7);
                $address = explode('?', $address, 2)[0];
                if (preg_match(self::PRIVACY_EMAIL_PATTERN, $address, $m) === 1) {
                    return $this->ok(
                        CheckResult::SEVERITY_MEDIUM,
                        sprintf('E-mail dedicado de privacidade/DPO encontrado em link mailto: %s.', $m[0]),
                        $why,
                        'Garanta que o canal do DPO responda às solicitações de titulares dentro dos prazos da LGPD e exiba também o nome do Encarregado.'
                    );
                }
            }
        }

        if (preg_match(self::PRIVACY_EMAIL_PATTERN, $visible, $emailMatch) === 1) {
            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('E-mail de privacidade/DPO visível na página: %s.', $emailMatch[0]),
                $why,
                'Mantenha o endereço monitorado e informe claramente o nome do Encarregado (DPO) responsável.'
            );
        }

        // 2. Procura link dedicado para canal do DPO / direitos do titular.
        foreach ($links as $link) {
            $combined = $link['text'] . ' ' . $link['aria'];
            if (
                preg_match(self::DPO_HREF_PATTERN, $link['href']) === 1
                || preg_match(self::DPO_MENTION_PATTERN, $combined) === 1
            ) {
                return $this->ok(
                    CheckResult::SEVERITY_MEDIUM,
                    sprintf(
                        'Canal dedicado ao DPO/direitos do titular identificado: "%s" (%s).',
                        $this->snippet($link['text'] !== '' ? $link['text'] : $link['href'], 60),
                        $this->snippet($link['href'], 80)
                    ),
                    $why,
                    'Verifique se o link leva diretamente ao formulário ou e-mail funcional do Encarregado.'
                );
            }
        }

        // 3. Menção ao DPO/Encarregado sem e-mail dedicado visivel na pagina inicial.
        if (preg_match(self::DPO_MENTION_PATTERN, $visible, $mentionMatch) === 1) {
            return $this->warning(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Menção a "%s" encontrada, mas sem e-mail dedicado (ex.: dpo@ ou privacidade@) ou link direto visível.', $this->snippet($mentionMatch[0], 60)),
                $why,
                'Divulgue de forma explícita um e-mail dedicado (ex.: dpo@seudominio.com.br) ou link direto para o canal do Encarregado.'
            );
        }

        return $this->fail(
            CheckResult::SEVERITY_MEDIUM,
            'Nenhum canal de contato do Encarregado (DPO) ou e-mail de privacidade foi identificado na página inicial.',
            $why,
            'Inclua no rodapé ou na seção de privacidade o nome do Encarregado (DPO) e um canal direto de contato (ex.: dpo@seudominio.com.br ou link para portal do titular).'
        );
    }
}
