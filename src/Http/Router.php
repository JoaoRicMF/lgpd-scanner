<?php

declare(strict_types=1);

namespace LgpdScanner\Http;

use LgpdScanner\Scanner\Exceptions\RateLimitException;
use LgpdScanner\Scanner\Exceptions\ScannerException;
use LgpdScanner\Scanner\ScannerEngine;
use LgpdScanner\Storage\AuditRepository;
use LgpdScanner\Storage\RateLimiter;
use Throwable;

/**
 * Roteador leve sem framework.
 * Aplica cabecalhos rigorosos de seguranca, rate limit por IP na rota de auditoria
 * e converte excecoes em mensagens amigaveis sem vazar stack trace.
 */
final class Router
{
    public function __construct(
        private readonly ScannerEngine $engine,
        private readonly AuditRepository $repository,
        private readonly RateLimiter $rateLimiter
    ) {
    }

    public function handle(string $method, string $requestUri, string $clientIp = '127.0.0.1'): void
    {
        $path = parse_url($requestUri, PHP_URL_PATH) ?: '/';

        $this->sendSecurityHeaders();

        if ($method === 'GET' && ($path === '/' || $path === '/index.php')) {
            $this->renderHomePage();
            return;
        }

        if ($method === 'POST' && $path === '/api/audit') {
            $this->handleAudit($clientIp);
            return;
        }

        if ($method === 'GET' && $path === '/api/history') {
            $this->handleHistory();
            return;
        }

        if ($method === 'GET' && preg_match('#^/api/audit/(\d+)/export$#', $path, $m) === 1) {
            $this->handleExportAudit((int) $m[1]);
            return;
        }

        if ($method === 'GET' && preg_match('#^/api/audit/(\d+)$#', $path, $m) === 1) {
            $this->handleGetAudit((int) $m[1]);
            return;
        }

        $this->sendJson(['error' => 'Rota não encontrada.', 'code' => 'not_found'], 404);
    }

    private function handleAudit(string $clientIp): void
    {
        try {
            $this->rateLimiter->assertAllowed($clientIp);

            $rawBody = file_get_contents('php://input');
            $payload = [];
            if (is_string($rawBody) && trim($rawBody) !== '') {
                $decoded = json_decode($rawBody, true);
                if (is_array($decoded)) {
                    $payload = $decoded;
                }
            } elseif (isset($_POST['url'])) {
                $payload = $_POST;
            }

            $url = isset($payload['url']) && is_string($payload['url']) ? $payload['url'] : '';
            $report = $this->engine->auditUrl($url);

            $this->sendJson(['report' => $report->toArray()], 200);
        } catch (RateLimitException $e) {
            header('Retry-After: ' . $e->getRetryAfterSeconds());
            $this->sendJson([
                'error' => $e->getMessage(),
                'code' => $e->getErrorCode(),
                'retry_after' => $e->getRetryAfterSeconds(),
            ], $e->getHttpStatus());
        } catch (ScannerException $e) {
            $this->sendJson([
                'error' => $e->getMessage(),
                'code' => $e->getErrorCode(),
            ], $e->getHttpStatus());
        } catch (Throwable) {
            // Nunca vaza stack trace ou detalhes internos para o cliente.
            $this->sendJson([
                'error' => 'Ocorreu um erro inesperado ao processar a auditoria. Tente novamente.',
                'code' => 'internal_error',
            ], 500);
        }
    }

    private function handleHistory(): void
    {
        try {
            $this->sendJson(['history' => $this->repository->listRecent(25)], 200);
        } catch (Throwable) {
            $this->sendJson([
                'error' => 'Não foi possível carregar o histórico de auditorias.',
                'code' => 'history_error',
            ], 500);
        }
    }

    private function handleGetAudit(int $id): void
    {
        try {
            $report = $this->repository->findById($id);
            if ($report === null) {
                $this->sendJson(['error' => 'Auditoria não encontrada.', 'code' => 'not_found'], 404);
                return;
            }
            $this->sendJson(['report' => $report], 200);
        } catch (Throwable) {
            $this->sendJson([
                'error' => 'Não foi possível carregar a auditoria solicitada.',
                'code' => 'audit_load_error',
            ], 500);
        }
    }

    private function handleExportAudit(int $id): void
    {
        try {
            $report = $this->repository->findById($id);
            if ($report === null) {
                $this->sendJson(['error' => 'Auditoria não encontrada para exportação.', 'code' => 'not_found'], 404);
                return;
            }

            http_response_code(200);
            header('Content-Type: application/json; charset=UTF-8');
            header(sprintf('Content-Disposition: attachment; filename="lgpd-audit-%d.json"', $id));
            header('Cache-Control: no-store');
            echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        } catch (Throwable) {
            $this->sendJson([
                'error' => 'Não foi possível exportar o relatório.',
                'code' => 'export_error',
            ], 500);
        }
    }

    private function renderHomePage(): void
    {
        header('Content-Type: text/html; charset=UTF-8');
        require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'view.php';
    }

    /**
     * @param array<string, mixed> $data
     */
    private function sendJson(array $data, int $status): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    private function sendSecurityHeaders(): void
    {
        header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    }
}
