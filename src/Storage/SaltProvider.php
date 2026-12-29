<?php

declare(strict_types=1);

namespace LgpdScanner\Storage;

use RuntimeException;

/**
 * Gerencia o sal criptografico do rate limiter FORA do banco SQLite e FORA de public/.
 *
 * Ordem de resolucao:
 * 1. Variavel de ambiente LGPD_SCANNER_SALT (quando definida e nao vazia).
 * 2. Arquivo local ignorado pelo Git (padrao: data/.rate_limit_salt), gerado automaticamente
 *    na primeira execucao com 256 bits de entropia (random_bytes(32)).
 *
 * Nunca existe um sal padrao fixo hardcoded no codigo-fonte.
 */
final class SaltProvider
{
    public const ENV_VAR = 'LGPD_SCANNER_SALT';

    public function __construct(
        private readonly string $saltFilePath,
        private readonly bool $allowEnvOverride = true
    ) {
    }

    public function getSalt(): string
    {
        if ($this->allowEnvOverride) {
            $envSalt = getenv(self::ENV_VAR);
            if (is_string($envSalt) && trim($envSalt) !== '') {
                return trim($envSalt);
            }
        }

        if (is_file($this->saltFilePath)) {
            $existing = @file_get_contents($this->saltFilePath);
            if (is_string($existing) && strlen(trim($existing)) >= 32) {
                return trim($existing);
            }
        }

        return $this->generateAndPersistSalt();
    }

    private function generateAndPersistSalt(): string
    {
        $dir = dirname($this->saltFilePath);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new RuntimeException('Não foi possível criar o diretório local para armazenar o sal do rate limiter.');
        }

        $salt = bin2hex(random_bytes(32));
        $tmpFile = $this->saltFilePath . '.' . bin2hex(random_bytes(6)) . '.tmp';

        if (@file_put_contents($tmpFile, $salt . PHP_EOL, LOCK_EX) === false) {
            throw new RuntimeException('Não foi possível gravar o arquivo local de sal do rate limiter.');
        }

        @chmod($tmpFile, 0600);

        if (!@rename($tmpFile, $this->saltFilePath)) {
            @unlink($tmpFile);
            // Em caso de corrida na primeira execucao, rele se outro processo ja criou o arquivo.
            $existing = @file_get_contents($this->saltFilePath);
            if (is_string($existing) && strlen(trim($existing)) >= 32) {
                return trim($existing);
            }
            throw new RuntimeException('Não foi possível finalizar a criação do sal local do rate limiter.');
        }

        @chmod($this->saltFilePath, 0600);

        return $salt;
    }
}
