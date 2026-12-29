<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Cookies;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Avalia se os cookies emitidos possuem as flags de seguranca adequadas:
 * Secure, HttpOnly (quando aplicavel) e SameSite.
 */
final class CookieFlagsCheck extends AbstractCheck
{
    private const SESSION_COOKIE_PATTERN = '/(sess|sid|token|auth|jwt|csrf|xsrf|login|account|remember)/i';

    public function id(): string
    {
        return 'cookie_flags';
    }

    public function category(): string
    {
        return 'cookies';
    }

    public function title(): string
    {
        return 'Flags de Segurança em Cookies (Secure, HttpOnly, SameSite)';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Cookies sem as flags Secure, HttpOnly e SameSite expõem sessões e identificadores de titulares a interceptação em rede, roubo via XSS e ataques CSRF (comprometendo o Art. 46 da LGPD).';

        $cookies = $context->cookies;
        if ($cookies === []) {
            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                'Nenhum cookie definido na primeira visita; não há cookies desprotegidos expostos.',
                $why,
                'Ao emitir cookies de sessão ou autenticação, defina sempre Secure, HttpOnly e SameSite=Lax (ou Strict).'
            );
        }

        $criticalIssues = [];
        $softIssues = [];

        foreach ($cookies as $cookie) {
            $name = $cookie['name'];
            $isSessionLike = preg_match(self::SESSION_COOKIE_PATTERN, $name) === 1;
            $missing = [];

            if (!$cookie['secure']) {
                $missing[] = 'Secure';
            }

            if ($cookie['same_site'] === null) {
                $missing[] = 'SameSite';
            } elseif (strcasecmp($cookie['same_site'], 'None') === 0 && !$cookie['secure']) {
                $missing[] = 'Secure (obrigatório com SameSite=None)';
            }

            if (!$cookie['http_only']) {
                if ($isSessionLike) {
                    $missing[] = 'HttpOnly (cookie de sessão/auth)';
                } else {
                    $softIssues[] = sprintf('%s sem HttpOnly', $name);
                }
            }

            if ($missing !== []) {
                $entry = sprintf('%s sem %s', $name, implode(', ', $missing));
                // Falta de Secure, SameSite=None sem Secure ou cookie de sessao sem HttpOnly sao falhas diretas.
                if (!$cookie['secure'] || ($isSessionLike && !$cookie['http_only'])) {
                    $criticalIssues[] = $entry;
                } else {
                    $softIssues[] = $entry;
                }
            }
        }

        if ($criticalIssues === [] && $softIssues === []) {
            return $this->ok(
                CheckResult::SEVERITY_MEDIUM,
                sprintf('Todos os %d cookie(s) emitidos apresentam flags Secure, HttpOnly e SameSite adequadas.', count($cookies)),
                $why,
                'Mantenha o padrão Secure; HttpOnly; SameSite=Lax/Strict em novos cookies.'
            );
        }

        if ($criticalIssues !== []) {
            return $this->fail(
                CheckResult::SEVERITY_MEDIUM,
                sprintf(
                    'Cookies com flags críticas ausentes: %s.',
                    implode('; ', array_slice($criticalIssues, 0, 5))
                ),
                $why,
                'Configure os cabeçalhos Set-Cookie com "Secure; HttpOnly; SameSite=Lax" (use SameSite=None apenas quando necessário entre domínios e sempre acompanhado de Secure).',
                ['critical_issues' => $criticalIssues, 'soft_issues' => $softIssues]
            );
        }

        return $this->warning(
            CheckResult::SEVERITY_MEDIUM,
            sprintf(
                'Cookies com endurecimento parcial recomendado: %s.',
                implode('; ', array_slice($softIssues, 0, 5))
            ),
            $why,
            'Defina explicitamente SameSite=Lax (ou Strict) em todos os cookies e adicione HttpOnly sempre que o cookie não precisar ser lido por JavaScript.',
            ['critical_issues' => [], 'soft_issues' => $softIssues]
        );
    }
}
