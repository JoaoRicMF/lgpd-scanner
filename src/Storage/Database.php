<?php

declare(strict_types=1);

namespace LgpdScanner\Storage;

use PDO;

/**
 * Gerencia a conexao SQLite via PDO e aplica migracao automatica do schema.
 */
final class Database
{
    public static function connect(string $sqlitePath): PDO
    {
        if ($sqlitePath !== ':memory:') {
            $dir = dirname($sqlitePath);
            if (!is_dir($dir)) {
                mkdir($dir, 0755, true);
            }
        }

        $pdo = new PDO('sqlite:' . $sqlitePath);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

        if ($sqlitePath !== ':memory:') {
            $pdo->exec('PRAGMA journal_mode = WAL;');
        }
        $pdo->exec('PRAGMA foreign_keys = ON;');

        self::migrate($pdo);

        return $pdo;
    }

    public static function migrate(PDO $pdo): void
    {
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                normalized_url TEXT NOT NULL,
                submitted_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                score INTEGER NOT NULL,
                badge_code TEXT NOT NULL,
                badge_label TEXT NOT NULL,
                checks_count INTEGER NOT NULL,
                summary_json TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )'
        );

        $pdo->exec(
            'CREATE INDEX IF NOT EXISTS idx_audits_url_complete
             ON audits (normalized_url, checks_count, id DESC)'
        );

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_hash TEXT NOT NULL,
                requested_at INTEGER NOT NULL
            )'
        );

        $pdo->exec(
            'CREATE INDEX IF NOT EXISTS idx_rate_limits_ip_time
             ON rate_limits (ip_hash, requested_at)'
        );
    }
}
