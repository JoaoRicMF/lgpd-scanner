<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Cookies;

use DOMElement;
use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Identifica scripts, iframes e pixels de rastreamento conhecidos a partir
 * da lista configuravel de assinaturas em config/trackers.php.
 */
final class TrackersCheck extends AbstractCheck
{
    /**
     * @param list<array{id: string, name: string, vendor: string, category: string, patterns: list<string>}> $trackerSignatures
     */
    public function __construct(
        private readonly array $trackerSignatures
    ) {
    }

    public function id(): string
    {
        return 'known_trackers';
    }

    public function category(): string
    {
        return 'cookies';
    }

    public function title(): string
    {
        return 'Scripts e Pixels de Rastreamento Conhecidos';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Rastreadores de terceiros (analytics, publicidade e gravação de sessão) compartilham identificadores e comportamento de navegação com agentes externos — exigindo transparência, base legal adequada e controle de consentimento pela LGPD.';

        $candidates = $this->collectResourceStrings($context);
        $detected = [];

        foreach ($this->trackerSignatures as $sig) {
            foreach ($sig['patterns'] as $pattern) {
                $matchedEvidence = $this->findMatch($candidates, $pattern);
                if ($matchedEvidence !== null) {
                    $detected[$sig['id']] = [
                        'id' => $sig['id'],
                        'name' => $sig['name'],
                        'vendor' => $sig['vendor'],
                        'category' => $sig['category'],
                        'match' => $this->snippet($matchedEvidence, 90),
                    ];
                    break;
                }
            }
        }

        $detectedList = array_values($detected);
        if ($detectedList === []) {
            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                'Nenhum script ou pixel de rastreamento conhecido foi detectado no HTML inicial.',
                $why,
                'Continue evitando o carregamento automático de rastreadores antes do consentimento do usuário.',
                ['trackers' => []]
            );
        }

        $names = array_map(
            static fn (array $t): string => sprintf('%s (%s)', $t['name'], $t['vendor']),
            $detectedList
        );
        $hasHighPrivacyImpact = false;
        foreach ($detectedList as $tracker) {
            if (in_array($tracker['category'], ['advertising', 'session_replay'], true)) {
                $hasHighPrivacyImpact = true;
                break;
            }
        }

        // 2+ rastreadores ou qualquer rastreador de publicidade/gravacao de sessao gera falha.
        if (count($detectedList) >= 2 || $hasHighPrivacyImpact) {
            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                sprintf(
                    '%d rastreador(es) conhecido(s) carregado(s) no HTML inicial: %s.',
                    count($detectedList),
                    implode(', ', $names)
                ),
                $why,
                'Condicione o disparo de scripts de marketing, publicidade e replay de sessão ao consentimento prévio (ex.: via Consent Mode / bloqueio na CMP) e documente cada fornecedor na Política de Privacidade.',
                ['trackers' => $detectedList]
            );
        }

        return $this->warning(
            CheckResult::SEVERITY_MEDIUM,
            sprintf('1 rastreador detectado no HTML inicial: %s.', $names[0]),
            $why,
            'Garanta que o rastreador respeite a recusa de cookies não essenciais (ou utilize alternativa focada em privacidade sem cookies) e informe seu uso na Política de Privacidade.',
            ['trackers' => $detectedList]
        );
    }

    /**
     * Extrai URLs de scripts/iframes/imagens e blocos inline de script para comparacao.
     *
     * @return list<string>
     */
    private function collectResourceStrings(ScanContext $context): array
    {
        $items = [];
        $xpath = $context->xpath();

        $queries = [
            '//script[@src]' => 'src',
            '//iframe[@src]' => 'src',
            '//img[@src]' => 'src',
            '//link[@href]' => 'href',
        ];

        foreach ($queries as $query => $attr) {
            $nodes = $xpath->query($query);
            if ($nodes === false) {
                continue;
            }
            foreach ($nodes as $node) {
                if ($node instanceof DOMElement) {
                    $val = trim($node->getAttribute($attr));
                    if ($val !== '') {
                        $items[] = $val;
                    }
                }
            }
        }

        $inlineScripts = $xpath->query('//script[not(@src)]');
        if ($inlineScripts !== false) {
            foreach ($inlineScripts as $node) {
                $code = trim((string) $node->textContent);
                if ($code !== '') {
                    $items[] = $code;
                }
            }
        }

        return $items;
    }

    /**
     * @param list<string> $candidates
     */
    private function findMatch(array $candidates, string $pattern): ?string
    {
        foreach ($candidates as $text) {
            if (preg_match($pattern, $text, $match) === 1) {
                return $match[0];
            }
        }
        return null;
    }
}
