<?php
// Minimal assertion harness (no dependencies), same output style as the repository's other suites.

final class T
{
    public static int $pass = 0;
    public static int $fail = 0;
    public static array $failures = [];
    public static string $group = '';

    public static function group(string $n): void
    {
        self::$group = $n;
        echo "\n{$n}\n";
    }

    public static function ok(bool $c, string $what): void
    {
        if ($c) {
            self::$pass++;
            return;
        }
        self::$fail++;
        self::$failures[] = self::$group . ' :: ' . $what;
        echo "  FAIL  {$what}\n";
    }

    public static function eq(mixed $expected, mixed $actual, string $what): void
    {
        $c = self::norm($expected) === self::norm($actual);
        self::ok($c, $what . ($c ? '' : "\n        expected " . json_encode(self::norm($expected)) . "\n        got      " . json_encode(self::norm($actual))));
    }

    private static function norm(mixed $v): mixed
    {
        if ($v instanceof \stdClass) {
            $v = get_object_vars($v);
        }
        if (is_array($v)) {
            if (!array_is_list($v)) {
                ksort($v, SORT_STRING);
            }
            return array_map([self::class, 'norm'], $v);
        }
        return $v;
    }

    /** 'valid' when $fn returns, else the ConnectError code. */
    public static function code(callable $fn): string
    {
        try {
            $fn();
            return 'valid';
        } catch (\Agit8or\Connect\ConnectError $e) {
            return $e->errorCode;
        }
    }

    public static function summary(): int
    {
        echo "\n" . str_repeat('-', 60) . "\n" . self::$pass . ' passed, ' . self::$fail . " failed\n";
        foreach (self::$failures as $f) {
            echo "  FAILED: " . strtok($f, "\n") . "\n";
        }
        return self::$fail === 0 ? 0 : 1;
    }
}
