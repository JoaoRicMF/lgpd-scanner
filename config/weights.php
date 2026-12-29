<?php

declare(strict_types=1);

/**
 * Configuracao transparente de pesos e faixas de pontuacao do LGPD Scanner.
 *
 * A soma dos pesos das 15 verificacoes e exatamente 100 pontos:
 * - Privacidade / LGPD: 40 pontos (5 verificacoes)
 * - Cookies e Rastreadores: 22 pontos (3 verificacoes)
 * - Seguranca que protege dados pessoais: 38 pontos (7 verificacoes)
 *
 * Formula:
 *   nota_check = peso_check * multiplicador[status]
 *   nota_final = round(soma(nota_check) / soma(pesos_executados) * 100)
 * Quando todas as 15 verificacoes rodam, soma(pesos_executados) === 100,
 * portanto nota_final = round(soma(nota_check)).
 */
return [
    'status_multipliers' => [
        'ok' => 1.0,
        'warning' => 0.5,
        'fail' => 0.0,
    ],

    'badges' => [
        ['min' => 85, 'code' => 'excellent', 'label' => 'Excelente'],
        ['min' => 70, 'code' => 'good', 'label' => 'Bom'],
        ['min' => 40, 'code' => 'attention', 'label' => 'Atenção'],
        ['min' => 0, 'code' => 'critical', 'label' => 'Crítico'],
    ],

    'categories' => [
        'privacy' => 'Privacidade / LGPD',
        'cookies' => 'Cookies e Rastreadores',
        'security' => 'Segurança de Dados',
    ],

    'checks' => [
        // Privacidade / LGPD (40 pontos)
        'privacy_policy' => [
            'weight' => 12,
            'category' => 'privacy',
            'rationale' => 'Transparência sobre coleta e tratamento de dados (LGPD Art. 6º, VI e Art. 9º).',
        ],
        'cookie_banner' => [
            'weight' => 8,
            'category' => 'privacy',
            'rationale' => 'Informação e gestão de consentimento sobre rastreamento não essencial.',
        ],
        'terms_of_use' => [
            'weight' => 5,
            'category' => 'privacy',
            'rationale' => 'Clareza contratual e regras de uso da plataforma.',
        ],
        'dpo_contact' => [
            'weight' => 8,
            'category' => 'privacy',
            'rationale' => 'Divulgação pública do canal do Encarregado/DPO (LGPD Art. 41, §1º).',
        ],
        'forms_consent' => [
            'weight' => 7,
            'category' => 'privacy',
            'rationale' => 'Aviso de finalidade e privacidade no ponto de coleta de dados pessoais (LGPD Art. 8º e 9º).',
        ],

        // Cookies e Rastreadores (22 pontos)
        'first_visit_cookies' => [
            'weight' => 7,
            'category' => 'cookies',
            'rationale' => 'Minimização de dados e prevenção de rastreamento antes de consentimento.',
        ],
        'known_trackers' => [
            'weight' => 8,
            'category' => 'cookies',
            'rationale' => 'Compartilhamento de dados de navegação com terceiros sem aviso prévio.',
        ],
        'cookie_flags' => [
            'weight' => 7,
            'category' => 'cookies',
            'rationale' => 'Proteção técnica de cookies contra interceptação, XSS e CSRF.',
        ],

        // Seguranca que protege dados pessoais (38 pontos)
        'https_redirect' => [
            'weight' => 10,
            'category' => 'security',
            'rationale' => 'Criptografia em trânsito obrigatória para proteger dados pessoais (LGPD Art. 46).',
        ],
        'tls_certificate' => [
            'weight' => 8,
            'category' => 'security',
            'rationale' => 'Autenticidade do servidor e continuidade da proteção criptográfica.',
        ],
        'hsts' => [
            'weight' => 5,
            'category' => 'security',
            'rationale' => 'Previne ataques de downgrade SSL/TLS (man-in-the-middle).',
        ],
        'csp' => [
            'weight' => 5,
            'category' => 'security',
            'rationale' => 'Mitiga XSS e injeção de scripts capazes de exfiltrar dados pessoais.',
        ],
        'content_type_options' => [
            'weight' => 3,
            'category' => 'security',
            'rationale' => 'Impede MIME-sniffing que pode levar à execução de conteúdo malicioso.',
        ],
        'clickjacking' => [
            'weight' => 4,
            'category' => 'security',
            'rationale' => 'Impede que formulários e consentimentos sejam sequestrados em iframes ocultos.',
        ],
        'referrer_policy' => [
            'weight' => 3,
            'category' => 'security',
            'rationale' => 'Evita vazamento de URLs sensíveis e parâmetros pessoais para terceiros.',
        ],
    ],
];
