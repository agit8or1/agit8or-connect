<?php
/**
 * The application catalog and the opnmgr-clientst0r/1 contract fixtures, from PHP: the same checks as
 * python/agit8or_connect/tests/test_catalog.py (subset), plus a cross-language manifest digest.
 */

declare(strict_types=1);

require __DIR__ . '/autoload.php';
require __DIR__ . '/harness.php';

use Agit8or\Connect\{Catalog, Json, Keys};

$root = realpath(__DIR__ . '/../../catalog');
$P = 'opnmgr-clientst0r/1';

T::group('repository catalog');
$c = Catalog::load($root);
foreach (['clientst0r', 'opnmgr', 'rem0te', 'office-unbound', 'depl0y', 'st0r', 'm0nitor'] as $a) {
    T::ok(isset($c->applications[$a]), "{$a} listed");
}
T::eq('opnmgr', $c->application('OPNManager')['id'] ?? null, 'alias resolves');
T::ok(isset($c->profiles[$P]), 'profile listed');
$manifest = Json::decode((string)file_get_contents("{$root}/manifest.json"));
$digest = Catalog::manifestDigest($manifest);
T::eq($digest, Catalog::verifyRelease($root, pinnedManifestSha256: $digest)->version === $manifest['catalog_version'] ? $digest : 'mismatch', 'pinned digest verifies');
if (($py = trim((string)@shell_exec('command -v python3'))) !== '') {
    $out = (string)shell_exec(escapeshellarg($py) . ' ' . escapeshellarg(__DIR__ . '/../../tools/build_catalog.py') . ' --check 2>&1');
    T::ok(str_contains($out, "digest {$digest}"), 'manifest digest identical to the Python SDK');
}

T::group('contract fixtures');
foreach (glob("{$root}/examples/opnmgr-clientst0r-1/valid/*.json") as $f) {
    $env = Json::decode((string)file_get_contents($f))['envelope'];
    T::eq([], $c->validateEventData($P, $env['type'], $env['data']), 'sender valid ' . basename($f));
    [$clean, $errs] = $c->receiveEventData($P, $env['type'], $env['data']);
    T::ok($errs === [] && Json::canonical($clean) === Json::canonical($env['data']), 'receiver unchanged ' . basename($f));
}
foreach (glob("{$root}/examples/opnmgr-clientst0r-1/invalid/*.json") as $f) {
    $doc = Json::decode((string)file_get_contents($f));
    $env = $doc['envelope'];
    T::ok($c->validateEventData($P, $env['type'], $env['data']) !== [], 'sender refused ' . basename($f));
    [$clean, $errs] = $c->receiveEventData($P, $env['type'], $env['data']);
    if ($doc['receiver_outcome'] === 'refused') {
        T::ok($errs !== [], 'receiver refuses ' . basename($f));
    } else {
        $text = Json::canonical($clean);
        T::ok($errs === [] && !str_contains($text, 'psk') && !str_contains($text, 'private_note'), 'receiver drops unknown members ' . basename($f));
    }
}

T::group('msp-* contract fixtures');
foreach (['msp-asset/1', 'msp-ticket-sync/1', 'msp-endpoint-inventory/1'] as $pid) {
    $dir = "{$root}/examples/" . str_replace('/', '-', $pid);
    foreach (['valid', 'invalid'] as $kind) {
        $files = glob("{$dir}/{$kind}/*.json");
        T::ok($files !== [], "{$pid} {$kind} fixtures present");
        foreach ($files as $f) {
            $doc = Json::decode((string)file_get_contents($f));
            $env = $doc['envelope'];
            $sent = $c->validateEventData($pid, $env['type'], $env['data']);
            [$clean, $errs] = $c->receiveEventData($pid, $env['type'], $env['data']);
            if ($kind === 'valid') {
                T::eq([], $sent, 'sender valid ' . basename($f));
                T::ok($errs === [] && Json::canonical($clean) === Json::canonical($env['data']), 'receiver unchanged ' . basename($f));
            } elseif ($doc['receiver_outcome'] === 'refused') {
                T::ok($sent !== [] && $errs !== [], 'sender and receiver refuse ' . basename($f));
            } else {
                T::ok($sent !== [] && $errs === [] && !str_contains(Json::canonical($clean), $doc['dropped']),
                    'receiver drops unknown members ' . basename($f));
            }
        }
    }
}

T::group('release verification');
$tmp = sys_get_temp_dir() . '/a8c-cat-' . getmypid();
exec('rm -rf ' . escapeshellarg($tmp) . ' && cp -r ' . escapeshellarg($root) . ' ' . escapeshellarg($tmp));
$key = Keys::fromSeed(str_repeat("\x01", 32)); // test-only
$m = Json::decode((string)file_get_contents("{$tmp}/manifest.json"));
$sig = ['schema' => Catalog::SIGNATURE_SCHEMA, 'alg' => 'EdDSA', 'kid' => Keys::thumbprint($key),
        'manifest_sha256' => Catalog::manifestDigest($m), 'signature' => \Agit8or\Connect\Bytes::b64url($key->sign(Json::canonical($m)))];
file_put_contents("{$tmp}/manifest.sig.json", json_encode($sig));
$ring = [Keys::thumbprint($key) => $key->publicKey()];
T::eq('valid', T::code(fn() => Catalog::verifyRelease($tmp, $ring)), 'signed release verifies');
T::eq('catalog_untrusted', T::code(fn() => Catalog::verifyRelease($tmp)), 'a trust anchor is required');
T::eq('catalog_bad_signature', T::code(fn() => Catalog::verifyRelease($tmp, [Keys::thumbprint(Keys::generate()) => Keys::generate()->publicKey()])), 'untrusted key refused');
T::eq('catalog_rollback', T::code(fn() => Catalog::verifyRelease($tmp, $ring, minVersion: '99.0.0')), 'rollback guard');
$old = Catalog::load($tmp);
$app = Json::decode((string)file_get_contents("{$tmp}/applications/rem0te.json"));
$app['connect']['status'] = 'preview';
$app['connect']['scopes'] = [['scope' => 'connection:read', 'risk' => 'read', 'status' => 'preview']];
file_put_contents("{$tmp}/applications/rem0te.json", json_encode($app));
T::eq('catalog_files_mismatch', T::code(fn() => Catalog::verifyRelease($tmp, $ring)), 'a file changed after signing is refused');
$exp = Catalog::capabilityExpansions($old, Catalog::load($tmp));
T::ok((bool)array_filter($exp, fn($e) => str_contains($e, 'rem0te: connect.status planned -> preview')), 'capability expansion listed');
$app['connect']['status'] = 'planned';
file_put_contents("{$tmp}/applications/rem0te.json", json_encode($app));
T::eq('catalog_invalid', T::code(fn() => Catalog::load($tmp)), 'usable scope under planned Connect refused');
$app = Json::decode((string)file_get_contents("{$root}/applications/st0r.json"));
$app['granted_scopes'] = ['events:publish'];
file_put_contents("{$tmp}/applications/st0r.json", json_encode($app));
T::eq('catalog_invalid', T::code(fn() => Catalog::load($tmp)), 'an entry cannot carry a grant');
exec('rm -rf ' . escapeshellarg($tmp));

exit(T::summary());
