<?php
/**
 * msp-* helpers (Agit8or\Connect\Msp) on the shared vectors, test-vectors/msp-contracts.json: the same results as
 * python/agit8or_connect/tests/test_msp.py and typescript/test/msp.test.ts.
 */

declare(strict_types=1);

require __DIR__ . '/autoload.php';
require __DIR__ . '/harness.php';

use Agit8or\Connect\{Catalog, ConnectError, Json, Msp};

$dir = getenv('AGIT8OR_CONNECT_VECTORS') ?: __DIR__ . '/../../test-vectors';
$v = Json::decode((string)file_get_contents("{$dir}/msp-contracts.json"));
$c = Catalog::load(realpath(__DIR__ . '/../../catalog'));

$run = static function (callable $fn): array {
    try {
        return [null, $fn()];
    } catch (ConnectError $e) {
        return [$e->errorCode, null];
    }
};
$lookup = static function (mixed $links): callable {
    $m = Json::members($links) ?? [];
    return static fn(string $key): ?array => $m[$key] ?? null;
};

T::group('msp constants');
T::ok(str_contains($v['notice'], 'TEST-ONLY'), 'vector file labelled test-only');
T::eq($v['resources'], Msp::RESOURCES, 'resources identical');
T::eq($v['sensitive_fields'], Msp::SENSITIVE_FIELDS, 'sensitive fields identical');

T::group('msp selectFields');
foreach ($v['select'] as $i => $k) {
    T::eq([$k['error'], $k['expect']], $run(fn() => Msp::selectFields($c, $k['schema'], $k['data'], $k['approved'])), "select {$i}");
}

T::group('msp export');
foreach ($v['export'] as $i => $k) {
    T::eq([$k['error'], $k['expect']], $run(fn() => Msp::export($c, $k['kind'], $k['negotiated'], $k['scopes'],
        $k['approved'], $k['selection'], $k['rows'])), "export {$i}");
}

T::group('msp preview');
foreach ($v['preview'] as $k) {
    T::eq([$k['error'], $k['expect']], $run(fn() => Msp::preview($c, $k['kind'], $k['binding'], $k['response'],
        $lookup($k['links']))), $k['name']);
}

T::group('msp apply');
foreach ($v['apply'] as $k) {
    $writes = [];
    $write = static function (string $action, array $row, ?string $target, array $fields) use (&$writes): void {
        $writes[] = [$action, $row['id'], $target, $fields];
    };
    T::eq([$k['error'], $k['expect']], $run(fn() => Msp::apply($c, $k['kind'], $k['binding'], $k['response'],
        $lookup($k['links']), $k['decision'], $write)), $k['name']);
    T::eq($k['writes'], $writes, $k['name'] . ' writes');
}

exit(T::summary());
