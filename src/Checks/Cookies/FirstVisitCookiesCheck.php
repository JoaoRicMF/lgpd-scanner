<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Cookies;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Analisa cookies definidos na primeira visita (sem interacao do titular),
 * listando nome/dominio e sinalizando cookies de terceiros ou de rastreamento.
 */
final class FirstVisitCookiesCheck extends AbstractCheck
{
    private const TRACKING_COOKIE_PATTERN = '/^(_ga|_gid|_gat|_gcl_|_fbp|_fbc|_hj|_clck|_clsk|_tt_|_pin_|hubspotutk|__hs|__utma|__utmz|IDE|NID|fr|muc_ads|bcookie|li_gc|mp_)/i';

    public function id(): string
    {
        return 'first_visit_cookies';
    }

    public function category(): string
    {
        return 'cookies';
    }

    public function title(): string
    {
        return 'Cookies Definidos na Primeira Visita (e Terceiros)';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Gravar cookies não essenciais ou de terceiros logo no primeiro acesso, antes de qualquer escolha do titular, contraria os princípios da necessidade, adequação e transparência da LGPD (Art. 6º, III e VI).';

        $cookies = $context->cookies;
        if ($cookies === []) {
            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                'Nenhum cookie foi definido via Set-Cookie na primeira visita — excelente prática de privacidade por padrão.',
                $why,
                'Mantenha o carregamento inicial livre de cookies não essenciais, gravando identificadores de análise/marketing apenas após consentimento.',
                ['count' => 0, 'third_party_count' => 0, 'cookies' => []]
            );
        }

        $thirdParty = [];
        $trackingLike = [];
        $summaryList = [];

        foreach ($cookies as $cookie) {
            $label = sprintf('%s (%s%s)', $cookie['name'], $cookie['domain'], $cookie['is_third_party'] ? ', terceiro' : '');
            $summaryList[] = $label;

            if ($cookie['is_third_party']) {
                $thirdParty[] = $cookie['name'] . ' [' . $cookie['domain'] . ']';
            }
            if (preg_match(self::TRACKING_COOKIE_PATTERN, $cookie['name']) === 1) {
                $trackingLike[] = $cookie['name'];
            }
        }

        $meta = [
            'count' => count($cookies),
            'third_party_count' => count($thirdParty),
            'tracking_like' => array_values(array_unique($trackingLike)),
            'cookies' => array_map(static fn (array $c): array => [
                'name' => $c['name'],
                'domain' => $c['domain'],
                'is_third_party' => $c['is_third_party'],
            ], $cookies),
        ];

        $preview = implode(', ', array_slice($summaryList, 0, 6));
        if (count($summaryList) > 6) {
            $preview .= sprintf(' (+%d)', count($summaryList) - 6);
        }

        if ($thirdParty !== [] || $trackingLike !== []) {
            $details = [];
            if ($thirdParty !== []) {
                $details[] = sprintf('%d cookie(s) de terceiros (%s)', count($thirdParty), implode(', ', array_slice($thirdParty, 0, 4)));
            }
            if ($trackingLike !== []) {
                $details[] = sprintf('identificadores típicos de rastreamento (%s)', implode(', ', array_slice(array_unique($trackingLike), 0, 4)));
            }

            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                sprintf(
                    '%d cookie(s) definido(s) na primeira visita, incluindo %s. Lista: %s.',
                    count($cookies),
                    implode(' e ', $details),
                    $preview
                ),
                $why,
                'Bloqueie a gravação de cookies de terceiros e de rastreamento/marketing até que o usuário conceda consentimento explícito no banner de cookies.',
                $meta
            );
        }

        return $this->warning(
            CheckResult::SEVERITY_MEDIUM,
            sprintf('%d cookie(s) primário(s) definido(s) na primeira visita: %s.', count($cookies), $preview),
            $why,
            'Revise se todos os cookies iniciais são estritamente necessários ao funcionamento do site (como sessão/CSRF). Cookies de preferência ou estatística devem aguardar consentimento.',
            $meta
        );
    }
}
