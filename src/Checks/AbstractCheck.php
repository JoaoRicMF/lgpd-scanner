<?php

declare(strict_types=1);

namespace LgpdScanner\Checks;

use DOMElement;
use LgpdScanner\Scanner\ScanContext;

abstract class AbstractCheck implements CheckInterface
{
    protected function ok(
        string $severity,
        string $evidence,
        string $whyItMatters,
        string $recommendation,
        array $metadata = []
    ): CheckResult {
        return new CheckResult(
            id: $this->id(),
            category: $this->category(),
            title: $this->title(),
            status: CheckResult::STATUS_OK,
            severity: $severity,
            evidence: $evidence,
            whyItMatters: $whyItMatters,
            recommendation: $recommendation,
            metadata: $metadata
        );
    }

    protected function warning(
        string $severity,
        string $evidence,
        string $whyItMatters,
        string $recommendation,
        array $metadata = []
    ): CheckResult {
        return new CheckResult(
            id: $this->id(),
            category: $this->category(),
            title: $this->title(),
            status: CheckResult::STATUS_WARNING,
            severity: $severity,
            evidence: $evidence,
            whyItMatters: $whyItMatters,
            recommendation: $recommendation,
            metadata: $metadata
        );
    }

    protected function fail(
        string $severity,
        string $evidence,
        string $whyItMatters,
        string $recommendation,
        array $metadata = []
    ): CheckResult {
        return new CheckResult(
            id: $this->id(),
            category: $this->category(),
            title: $this->title(),
            status: CheckResult::STATUS_FAIL,
            severity: $severity,
            evidence: $evidence,
            whyItMatters: $whyItMatters,
            recommendation: $recommendation,
            metadata: $metadata
        );
    }

    /**
     * Normaliza texto (remove espacos duplicados e limita comprimento para evidencias curtas).
     */
    protected function snippet(string $text, int $maxLength = 110): string
    {
        $clean = trim(preg_replace('/\s+/u', ' ', $text) ?? '');
        if (mb_strlen($clean, 'UTF-8') <= $maxLength) {
            return $clean;
        }
        return mb_substr($clean, 0, $maxLength - 1, 'UTF-8') . '…';
    }

    /**
     * Extrai todos os links <a> com texto, href, aria-label e indicacao se estao no rodape.
     *
     * @return list<array{text: string, href: string, aria: string, in_footer: bool}>
     */
    protected function extractLinks(ScanContext $context): array
    {
        $nodes = $context->xpath()->query('//a[@href]');
        if ($nodes === false) {
            return [];
        }

        $links = [];
        foreach ($nodes as $node) {
            if (!$node instanceof DOMElement) {
                continue;
            }
            $href = trim($node->getAttribute('href'));
            if ($href === '' || str_starts_with(strtolower($href), 'javascript:')) {
                continue;
            }
            $text = trim(preg_replace('/\s+/u', ' ', (string) $node->textContent) ?? '');
            $aria = trim($node->getAttribute('aria-label') . ' ' . $node->getAttribute('title'));

            $inFooter = false;
            $parent = $node->parentNode;
            while ($parent instanceof DOMElement) {
                $tag = strtolower($parent->tagName);
                $idClass = strtolower($parent->getAttribute('id') . ' ' . $parent->getAttribute('class'));
                if ($tag === 'footer' || str_contains($idClass, 'footer') || str_contains($idClass, 'rodape')) {
                    $inFooter = true;
                    break;
                }
                $parent = $parent->parentNode;
            }

            $links[] = [
                'text' => $text,
                'href' => $href,
                'aria' => $aria,
                'in_footer' => $inFooter,
            ];
        }

        return $links;
    }
}
