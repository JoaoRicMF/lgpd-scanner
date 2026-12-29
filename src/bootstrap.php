<?php

declare(strict_types=1);

$projectRoot = dirname(__DIR__);
$composerAutoload = $projectRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';

if (is_file($composerAutoload)) {
    require_once $composerAutoload;
} else {
    // Fallback PSR-4 minimo para que `php -S localhost:8000 -t public` funcione mesmo sem composer install.
    spl_autoload_register(static function (string $class) use ($projectRoot): void {
        $prefixes = [
            'LgpdScanner\\Tests\\' => $projectRoot . DIRECTORY_SEPARATOR . 'tests' . DIRECTORY_SEPARATOR,
            'LgpdScanner\\' => $projectRoot . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR,
        ];

        foreach ($prefixes as $prefix => $baseDir) {
            if (str_starts_with($class, $prefix)) {
                $relative = substr($class, strlen($prefix));
                $file = $baseDir . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
                if (is_file($file)) {
                    require_once $file;
                }
                return;
            }
        }
    });
}
