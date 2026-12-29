<?php

declare(strict_types=1);

namespace LgpdScanner\Checks\Security;

use LgpdScanner\Checks\AbstractCheck;
use LgpdScanner\Checks\CheckResult;
use LgpdScanner\Scanner\ScanContext;

/**
 * Verifica a validade do certificado TLS e alerta quando faltam menos de 30 dias para expirar.
 */
final class TlsCertificateCheck extends AbstractCheck
{
    public const EXPIRY_WARNING_DAYS = 30;

    public function id(): string
    {
        return 'tls_certificate';
    }

    public function category(): string
    {
        return 'security';
    }

    public function title(): string
    {
        return 'Certificado TLS Válido e Prazo de Expiração';
    }

    public function evaluate(ScanContext $context): CheckResult
    {
        $why = 'Um certificado TLS válido e em dia autentica o servidor e assegura a confidencialidade dos dados pessoais em trânsito (LGPD Art. 46). Certificados expirados ou inválidos expõem usuários a ataques man-in-the-middle.';

        if ($context->finalScheme !== 'https') {
            return $this->fail(
                CheckResult::SEVERITY_HIGH,
                'Não há certificado TLS ativo porque o site respondeu em HTTP.',
                $why,
                'Implante um certificado TLS emitido por Autoridade Certificadora confiável e automatize sua renovação (ex.: ACME / Let\'s Encrypt).'
            );
        }

        $tls = $context->tlsInfo;
        $days = $tls['days_remaining'] ?? null;
        $validTo = $tls['valid_to'] ?? null;
        $issuer = $tls['issuer'] ?? 'emissor não identificado';

        if (!($tls['available'] ?? false)) {
            return $this->fail(
                CheckResult::SEVERITY_HIGH,
                sprintf('Não foi possível validar o certificado TLS: %s.', $tls['error'] ?? 'falha no handshake TLS'),
                $why,
                'Verifique a instalação da cadeia completa de certificados (fullchain) e a compatibilidade TLS 1.2/1.3 no servidor.'
            );
        }

        if (!($tls['valid'] ?? false) || ($days !== null && $days < 0)) {
            $extra = $days !== null && $days < 0
                ? sprintf('Expirado há %d dia(s) (venceu em %s).', abs($days), $validTo ?? 'data desconhecida')
                : ($tls['error'] ?? 'cadeia inválida ou domínio incompatível.');

            return $this->fail(
                CheckResult::SEVERITY_HIGH,
                sprintf('Certificado TLS inválido (%s). Emissor: %s.', $extra, $issuer),
                $why,
                'Substitua imediatamente o certificado por um emitido por CA confiável para o domínio correto e habilite renovação automática.',
                $tls
            );
        }

        if ($days !== null && $days < self::EXPIRY_WARNING_DAYS) {
            return $this->warning(
                CheckResult::SEVERITY_HIGH,
                sprintf(
                    'Certificado TLS válido, mas expira em apenas %d dia(s) (em %s). Emissor: %s.',
                    $days,
                    $validTo ?? 'data desconhecida',
                    $issuer
                ),
                $why,
                'Renove o certificado antes do vencimento e configure automação/alertas de expiração para evitar indisponibilidade e quebra de segurança.',
                $tls
            );
        }

        return $this->ok(
            CheckResult::SEVERITY_HIGH,
            sprintf(
                'Certificado TLS válido (emissor: %s), com %d dia(s) restantes até expirar (%s).',
                $issuer,
                $days ?? 0,
                $validTo ?? 'data desconhecida'
            ),
            $why,
            'Mantenha a renovação automática ativa e monitore a expiração com antecedência mínima de 30 dias.',
            $tls
        );
    }
}
