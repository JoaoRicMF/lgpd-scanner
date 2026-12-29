<?php

declare(strict_types=1);

/**
 * Assinaturas de scripts e pixels de rastreamento conhecidos.
 *
 * Cada entrada define:
 * - name: nome amigavel exibido no relatorio
 * - vendor: empresa/fornecedor responsavel
 * - category: analytics | advertising | session_replay | tag_manager | marketing
 * - patterns: expressoes regulares aplicadas contra URLs de scripts/iframes/img e trechos inline
 */
return [
    [
        'id' => 'google_analytics',
        'name' => 'Google Analytics',
        'vendor' => 'Google',
        'category' => 'analytics',
        'patterns' => [
            '#google-analytics\.com/(?:analytics|ga)\.js#i',
            '#googletagmanager\.com/gtag/js#i',
            '#\bgtag\s*\(\s*[\'"]config[\'"]\s*,\s*[\'"](?:G|UA|AW)-[A-Z0-9-]+[\'"]#i',
        ],
    ],
    [
        'id' => 'google_tag_manager',
        'name' => 'Google Tag Manager',
        'vendor' => 'Google',
        'category' => 'tag_manager',
        'patterns' => [
            '#googletagmanager\.com/gtm\.js#i',
            '#googletagmanager\.com/ns\.html\?id=GTM-#i',
        ],
    ],
    [
        'id' => 'meta_pixel',
        'name' => 'Meta Pixel (Facebook)',
        'vendor' => 'Meta',
        'category' => 'advertising',
        'patterns' => [
            '#connect\.facebook\.net/[a-z_]+/fbevents\.js#i',
            '#facebook\.com/tr\?id=#i',
            '#\bfbq\s*\(\s*[\'"]init[\'"]#i',
        ],
    ],
    [
        'id' => 'hotjar',
        'name' => 'Hotjar',
        'vendor' => 'Contentsquare / Hotjar',
        'category' => 'session_replay',
        'patterns' => [
            '#static\.hotjar\.com/c/hotjar-#i',
            '#script\.hotjar\.com/#i',
        ],
    ],
    [
        'id' => 'microsoft_clarity',
        'name' => 'Microsoft Clarity',
        'vendor' => 'Microsoft',
        'category' => 'session_replay',
        'patterns' => [
            '#clarity\.ms/tag/#i',
        ],
    ],
    [
        'id' => 'tiktok_pixel',
        'name' => 'TikTok Pixel',
        'vendor' => 'ByteDance / TikTok',
        'category' => 'advertising',
        'patterns' => [
            '#analytics\.tiktok\.com/i18n/pixel/#i',
            '#\bttq\.load\s*\(#i',
        ],
    ],
    [
        'id' => 'linkedin_insight',
        'name' => 'LinkedIn Insight Tag',
        'vendor' => 'LinkedIn',
        'category' => 'advertising',
        'patterns' => [
            '#snap\.licdn\.com/li\.lms-analytics/insight\.min\.js#i',
            '#px\.ads\.linkedin\.com/collect#i',
        ],
    ],
    [
        'id' => 'google_ads_doubleclick',
        'name' => 'Google Ads / DoubleClick',
        'vendor' => 'Google',
        'category' => 'advertising',
        'patterns' => [
            '#googleadservices\.com/pagead/#i',
            '#googlesyndication\.com/pagead/js/adsbygoogle\.js#i',
            '#doubleclick\.net/#i',
        ],
    ],
    [
        'id' => 'hubspot',
        'name' => 'HubSpot Tracking',
        'vendor' => 'HubSpot',
        'category' => 'marketing',
        'patterns' => [
            '#js\.hs-scripts\.com/#i',
            '#js\.hs-analytics\.net/#i',
        ],
    ],
    [
        'id' => 'rd_station',
        'name' => 'RD Station Marketing',
        'vendor' => 'RD Station',
        'category' => 'marketing',
        'patterns' => [
            '#d335luupugsy2\.cloudfront\.net/js/loader-scripts/#i',
            '#d335luupugsy2\.cloudfront\.net/js/rdstation-forms/#i',
        ],
    ],
    [
        'id' => 'mixpanel',
        'name' => 'Mixpanel',
        'vendor' => 'Mixpanel',
        'category' => 'analytics',
        'patterns' => [
            '#cdn\.mxpnl\.com/libs/mixpanel#i',
        ],
    ],
    [
        'id' => 'segment',
        'name' => 'Segment Analytics',
        'vendor' => 'Twilio Segment',
        'category' => 'analytics',
        'patterns' => [
            '#cdn\.segment\.com/analytics\.js/#i',
        ],
    ],
    [
        'id' => 'pinterest_tag',
        'name' => 'Pinterest Tag',
        'vendor' => 'Pinterest',
        'category' => 'advertising',
        'patterns' => [
            '#s\.pinimg\.com/ct/core\.js#i',
        ],
    ],
    [
        'id' => 'fullstory',
        'name' => 'FullStory',
        'vendor' => 'FullStory',
        'category' => 'session_replay',
        'patterns' => [
            '#edge\.fullstory\.com/s/fs\.js#i',
        ],
    ],
];
