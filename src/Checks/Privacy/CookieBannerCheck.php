<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Privacy;

use DOMElement;
use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica a presenca de banner/aviso ou plataforma de gestao de consentimento de cookies (CMP)
 * de forma CONTEXTUAL:
 * - Se ha banner/CMP -> OK.
 * - Se NAO ha banner, mas tambem NAO foram detectados cookies nao essenciais (terceiros/rastreamento)
 *   nem scripts rastreadores conhecidos -> OK (privacy by default: sem rastreamento nao essencial,
 *   um banner de cookies nao e necessario).
 * - Se NAO ha banner e HA rastreadores conhecidos ou cookies de terceiros/rastreamento -> FALHA.
 */
final class CookieBannerCheck extends AbstractCheck
{
    /** @var array<string, string> */
    private const KNOWN_CMPS = [
        'OneTrust' => '/onetrust|optanon/i',
        'Cookiebot' => '/cookiebot|consent\.cookiebot\.com/i',
        'Adopt' => '/goadopt\.io|adopt-disclaimer/i',
        'CookieYes' => '/cookieyes|cky-consent/i',
        'Usercentrics' => '/usercentrics/i',
        'Didomi' => '/didomi/i',
        'Klaro' => '/\bklaro\b/i',
        'Complianz' => '/cmplz-|complianz/i',
        'Osano' => '/osano\.com/i',
        'TrustArc' => '/trustarc|truste/i',
    ];

    private const CONTAINER_ATTR_PATTERN = '/(cookie[-_ ]?(banner|notice|consent|bar|popup|modal|wall)|consent[-_ ]?(banner|modal|manager|bar)|lgpd[-_ ]?(banner|cookie|consent)|gdpr[-_ ]?(banner|cookie|consent)|cc-window)/i';
    private const CONSENT_TEXT_PATTERN = '/(utilizamos\s+cookies|usamos\s+cookies|este\s+site\s+usa\s+cookies|pol[ií]tica\s+de\s+cookies|aceitar\s+(todos\s+os\s+)?cookies|gerenciar\s+(cookies|prefer[eê]ncias)|prefer[eê]ncias\s+de\s+cookies|rejeitar\s+cookies|we\s+use\s+cookies|cookie\s+settings|accept\s+(all\s+)?cookies|manage\s+cookies)/iu';
    private const ACTION_PATTERN = '/(aceitar|rejeitar|recusar|prefer[eê]ncias|configurar|gerenciar|accept|reject|decline|manage|settings)/iu';
    private const TRACKING_COOKIE_PATTERN = '/^(_ga|_gid|_gat|_gcl_|_fbp|_fbc|_hj|_clck|_clsk|_tt_|_pin_|hubspotutk|__hs|__utma|__utmz|IDE|NID|fr|muc_ads|bcookie|li_gc|mp_)/i';

    /** @var list<array{id: string, name: string, vendor: string, category: string, patterns: list<string>}> */
    private readonly array $trackerSignatures;

    /**
     * @param ?list<array{id: string, name: string, vendor: string, category: string, patterns: list<string>}> $trackerSignatures
     */
    public function __construct(?array $trackerSignatures = null)
    {
        if ($trackerSignatures !== null) {
            $this->trackerSignatures = $trackerSignatures;
        } else {
            $defaultPath = dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'trackers.php';
            $loaded = is_file($defaultPath) ? require $defaultPath : [];
            $this->trackerSignatures = is_array($loaded) ? $loaded : [];
        }
    }

    public function id(): string
    {
        return 'cookie_banner';
    }

    public function category(): string
    {
        return 'privacy';
    }

    public function title(): string
    {
        return 'Banner ou Aviso de Consentimento de Cookies';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Quando um site utiliza cookies não essenciais (terceiros, análise ou publicidade) ou rastreadores, informar claramente e oferecer escolha prévia atende aos princípios de transparência e autodeterminação informativa da LGPD. Sites sem rastreamento não essencial não precisam exibir banner.';

        $nonEssentialSignals = $this->detectNonEssentialTrackingSignals($context);

        // 1. Verifica scripts ou marcacoes de CMPs conhecidas.
        foreach (self::KNOWN_CMPS as $cmpName => $pattern) {
            if (preg_match($pattern, $context->html) === 1) {
                return $this->ok(
                    CheckResult::SEVERITY_MEDIUM,
                    sprintf('Plataforma de gestão de consentimento (CMP) detectada: %s.', $cmpName),
                    $why,
                    'Certifique-se de que scripts de rastreamento só sejam disparados após o consentimento efetivo e que rejeitar seja tão fácil quanto aceitar.',
                    ['cmp' => $cmpName, 'contextual_ok' => false]
                );
            }
        }

        // 2. Verifica elementos DOM semanticos de banner de cookies/consentimento.
        $nodes = $context->xpath()->query('//*[@id or @class or @aria-label or @role="dialog"]');
        if ($nodes !== false) {
            foreach ($nodes as $node) {
                if (!$node instanceof DOMElement) {
                    continue;
                }
                $attrs = $node->getAttribute('id') . ' ' . $node->getAttribute('class') . ' ' . $node->getAttribute('aria-label');
                $nodeText = trim((string) $node->textContent);

                if (preg_match(self::CONTAINER_ATTR_PATTERN, $attrs) === 1) {
                    return $this->ok(
                        CheckResult::SEVERITY_MEDIUM,
                        sprintf(
                            'Elemento de aviso/consentimento de cookies encontrado (<%s>: "%s").',
                            $node->tagName,
                            $this->snippet($nodeText !== '' ? $nodeText : $attrs, 90)
                        ),
                        $why,
                        'Garanta que o banner ofereça opções claras para aceitar, rejeitar e personalizar categorias de cookies.',
                        ['contextual_ok' => false]
                    );
                }
            }
        }

        // 3. Verifica texto visivel com aviso de cookies + acao de escolha.
        $visible = $context->visibleText();
        if (preg_match(self::CONSENT_TEXT_PATTERN, $visible, $match) === 1) {
            if (preg_match(self::ACTION_PATTERN, $visible) === 1) {
                return $this->ok(
                    CheckResult::SEVERITY_MEDIUM,
                    sprintf('Aviso de cookies com controles de consentimento detectado ("%s").', $this->snippet($match[0], 80)),
                    $why,
                    'Valide se os botões de recusa e personalização realmente bloqueiam cookies não essenciais.',
                    ['contextual_ok' => false]
                );
            }

            if ($nonEssentialSignals === []) {
                return $this->ok(
                    CheckResult::SEVERITY_MEDIUM,
                    sprintf('Menção informativa a cookies encontrada ("%s") e nenhum rastreador ou cookie não essencial foi detectado na primeira visita.', $this->snippet($match[0], 80)),
                    $why,
                    'Mantenha o carregamento inicial livre de rastreadores não essenciais; caso passe a utilizá-los, adicione controles de recusa e preferências.',
                    ['contextual_ok' => true]
                );
            }

            return $this->warning(
                CheckResult::SEVERITY_MEDIUM,
                sprintf(
                    'Menção a cookies identificada ("%s"), mas sem controles claros de consentimento/recusa diante de sinais de rastreamento (%s).',
                    $this->snippet($match[0], 70),
                    implode(', ', array_slice($nonEssentialSignals, 0, 4))
                ),
                $why,
                'Evolua o aviso meramente informativo para um controle de preferências que permita aceitar, recusar ou selecionar categorias de cookies.',
                ['signals' => $nonEssentialSignals]
            );
        }

        // 4. Avaliacao contextual quando nao ha banner:
        // Sem rastreadores conhecidos nem cookies de terceiros/rastreamento -> OK (privacy by default).
        if ($nonEssentialSignals === []) {
            $firstPartyNote = $context->cookies === []
                ? 'nenhum cookie nem rastreador conhecido foi detectado na primeira visita'
                : sprintf(
                    'apenas %d cookie(s) primário(s) sem assinatura de rastreamento e nenhum rastreador conhecido foram detectados na primeira visita',
                    count($context->cookies)
                );

            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Nenhum banner de cookies encontrado, o que é adequado neste contexto: %s.', $firstPartyNote),
                $why,
                'Sem cookies não essenciais ou rastreadores, o banner de cookies é dispensável. Caso passe a incorporar scripts de análise ou publicidade, implemente gestão de consentimento prévio.',
                ['contextual_ok' => true, 'signals' => []]
            );
        }

        // 5. Ha rastreador conhecido ou cookie nao essencial/terceiro SEM banner -> FALHA.
        return $this->fail(
            CheckResult::SEVERITY_MEDIUM,
            sprintf(
                'Nenhum banner/aviso de consentimento de cookies foi encontrado, apesar de detectar sinais não essenciais na primeira visita: %s.',
                implode(', ', array_slice($nonEssentialSignals, 0, 5))
            ),
            $why,
            'Implemente um mecanismo de consentimento de cookies com opções equivalentes de aceitar, rejeitar e personalizar (bloqueando rastreadores antes da escolha) — ou remova os rastreadores de terceiros.',
            ['contextual_ok' => false, 'signals' => $nonEssentialSignals]
        );
    }

    /**
     * Identifica sinais concretos de cookies nao essenciais (terceiros ou assinaturas de tracking)
     * ou rastreadores conhecidos no HTML inicial.
     *
     * @return list<string>
     */
    private function detectNonEssentialTrackingSignals(ScanContext $context): array
    {
        $signals = [];

        foreach ($context->cookies as $cookie) {
            if ($cookie['is_third_party']) {
                $signals[] = sprintf('cookie de terceiro "%s" (%s)', $cookie['name'], $cookie['domain']);
            } elseif (preg_match(self::TRACKING_COOKIE_PATTERN, $cookie['name']) === 1) {
                $signals[] = sprintf('cookie de rastreamento "%s"', $cookie['name']);
            }
        }

        if ($this->trackerSignatures !== []) {
            $html = $context->html;
            foreach ($this->trackerSignatures as $sig) {
                foreach ($sig['patterns'] as $pattern) {
                    if (preg_match($pattern, $html) === 1) {
                        $signals[] = sprintf('rastreador %s', $sig['name']);
                        break;
                    }
                }
            }
        }

        return array_values(array_unique($signals));
    }
}
