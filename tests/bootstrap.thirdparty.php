<?php

declare(strict_types=1);

$projectRoot = getenv('PIMCORE_PROJECT_ROOT') ?: (string) getcwd();

if (!is_file($projectRoot . '/vendor/autoload.php')) {
    fwrite(STDERR, "No vendor/autoload.php found. Run from a directory with the third-party packages installed or set PIMCORE_PROJECT_ROOT.\n");

    exit(1);
}

define('PIMCORE_PROJECT_ROOT', realpath($projectRoot));

require_once PIMCORE_PROJECT_ROOT . '/vendor/autoload.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'Portadesign\\PimcoreSecurityPatches\\Tests\\';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

    if (is_file($file)) {
        require_once $file;
    }
});
