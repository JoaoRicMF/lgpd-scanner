<?php

declare(strict_types=1);

// Permite que o servidor embutido do PHP sirva arquivos estaticos em public/assets diretamente.
if (PHP_SAPI === 'cli-server') {
    $urlPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $staticFile = __DIR__ . $urlPath;
    if ($urlPath !== '/' && is_file($staticFile)) {
        return false;
    }
}

$projectRoot = dirname(__DIR__);
require_once $projectRoot . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use LgpdScanner\Checks\Cookies\CookieFlagsCheck;
use LgpdScanner\Checks\Cookies\FirstVisitCookiesCheck;
use LgpdScanner\Checks\Cookies\TrackersCheck;
use LgpdScanner\Checks\Privacy\CookieBannerCheck;
use LgpdScanner\Checks\Privacy\DpoContactCheck;
use LgpdScanner\Checks\Privacy\FormsConsentCheck;
use LgpdScanner\Checks\Privacy\PrivacyPolicyCheck;
use LgpdScanner\Checks\Privacy\TermsOfUseCheck;
use LgpdScanner\Checks\Security\ClickjackingCheck;
use LgpdScanner\Checks\Security\ContentTypeOptionsCheck;
use LgpdScanner\Checks\Security\CspCheck;
use LgpdScanner\Checks\Security\HstsCheck;
use LgpdScanner\Checks\Security\HttpsRedirectCheck;
use LgpdScanner\Checks\Security\ReferrerPolicyCheck;
use LgpdScanner\Checks\Security\TlsCertificateCheck;
use LgpdScanner\Http\Router;
use LgpdScanner\Report\ScoreCalculator;
use LgpdScanner\Scanner\CurlHttpTransport;
use LgpdScanner\Scanner\SafeHttpClient;
use LgpdScanner\Scanner\ScannerEngine;
use LgpdScanner\Scanner\SystemDnsResolver;
use LgpdScanner\Scanner\UrlValidator;
use LgpdScanner\Storage\AuditRepository;
use LgpdScanner\Storage\Database;
use LgpdScanner\Storage\RateLimiter;
use LgpdScanner\Storage\SaltProvider;

$weightsConfig = require $projectRoot . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'weights.php';
$trackerSignatures = require $projectRoot . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'trackers.php';

$dataDir = $projectRoot . DIRECTORY_SEPARATOR . 'data';
$pdo = Database::connect($dataDir . DIRECTORY_SEPARATOR . 'audits.sqlite');
$repository = new AuditRepository($pdo);
$saltProvider = new SaltProvider($dataDir . DIRECTORY_SEPARATOR . '.rate_limit_salt');
$rateLimiter = new RateLimiter($pdo, $saltProvider, maxRequests: 10, windowSeconds: 60);

$validator = new UrlValidator(new SystemDnsResolver());
$httpClient = new SafeHttpClient($validator, new CurlHttpTransport());
$scoreCalculator = new ScoreCalculator($weightsConfig);

// Conjunto completo das 15 verificacoes (soma dos pesos = 100 pontos).
$checks = [
    // Privacidade / LGPD (5)
    new PrivacyPolicyCheck(),
    new CookieBannerCheck($trackerSignatures),
    new TermsOfUseCheck(),
    new DpoContactCheck(),
    new FormsConsentCheck(),
    // Cookies e Rastreadores (3)
    new FirstVisitCookiesCheck(),
    new TrackersCheck($trackerSignatures),
    new CookieFlagsCheck(),
    // Seguranca que protege dados pessoais (7)
    new HttpsRedirectCheck(),
    new TlsCertificateCheck(),
    new HstsCheck(),
    new CspCheck(),
    new ContentTypeOptionsCheck(),
    new ClickjackingCheck(),
    new ReferrerPolicyCheck(),
];

$engine = new ScannerEngine($httpClient, $scoreCalculator, $checks, $repository);
$router = new Router($engine, $repository, $rateLimiter);

$clientIp = (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
$router->handle(
    $_SERVER['REQUEST_METHOD'] ?? 'GET',
    $_SERVER['REQUEST_URI'] ?? '/',
    $clientIp
);
