<?php
// Dependency-free autoloader for running the tests without Composer.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Agit8or\\Connect\\';
    if (str_starts_with($class, $prefix)) {
        $f = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($f)) {
            require $f;
        }
    }
});
