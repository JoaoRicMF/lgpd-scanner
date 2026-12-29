<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica se o site opera via HTTPS e se acessos em HTTP sao redirecionados para HTTPS.
 */
final class HttpsRedirectCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'https_redirect';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'HTTPS Ativo e Redirecionamento HTTP → HTTPS';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'O Art. 46 da LGPD exige medidas técnicas aptas a proteger dados pessoais de acessos não autorizados. Sem HTTPS e redirecionamento automático, formulários e cookies trafegam em texto claro pela rede.';

        if ($context->finalScheme !== 'https') {
            return $this->fail(
                CheckResult::SEVERITY_HIGH,
                sprintf('A página final respondeu via HTTP sem criptografia (%s).', $this->snippet($context->finalUrl, 90)),
                $why,
                'Habilite TLS/HTTPS com certificado válido (ex.: Let\'s Encrypt) e configure redirecionamento permanente 301 de http:// para https:// no servidor web.'
            );
        }

        $probe = $context->httpToHttpsProbe;
        if (($probe['redirects_to_https'] ?? false) === true) {
            return $this->ok(
                CheckResult::SEVERITY_HIGH,
                sprintf('HTTPS ativo e redirecionamento automático confirmado (%s).', $probe['detail'] ?: 'HTTP → HTTPS'),
                $why,
                'Mantenha o redirecionamento 301 de HTTP para HTTPS e combine-o com HSTS para proteger desde o primeiro acesso.'
            );
        }

        if (($probe['checked'] ?? false) === false) {
            return $this->warning(
                CheckResult::SEVERITY_HIGH,
                sprintf('HTTPS ativo, mas não foi possível confirmar redirecionamento na porta 80 (%s).', $probe['detail'] ?: 'porta 80 inacessível'),
                $why,
                'Verifique se a porta 80 redireciona requisições HTTP para HTTPS com status 301 para usuários que digitam o endereço sem https://.'
            );
        }

        return $this->warning(
            CheckResult::SEVERITY_HIGH,
            sprintf('HTTPS ativo, porém o acesso em HTTP não redirecionou automaticamente para HTTPS (%s).', $probe['detail'] ?: 'sem redirecionamento'),
            $why,
            'Configure o servidor web/proxy (Nginx, Apache ou CDN) para responder com HTTP 301 Location: https://... em todas as requisições recebidas na porta 80.'
        );
    }
}
