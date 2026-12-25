<?php
/**
 * The shared cross-language test vectors (test-vectors/), run against the PHP SDK.
 * Mirrors python/agit8or_connect/tests/test_vectors.py: every byte produced must equal the vector, and every
 * verification case must return the vector's expected code.
 *
 *   php php/tests/vectors_test.php            (AGIT8OR_CONNECT_VECTORS overrides the directory)
 */

declare(strict_types=1);

require __DIR__ . '/autoload.php';
require __DIR__ . '/harness.php';

use Agit8or\Connect\{Audit, ConnectError, Json, Keys, MemoryReplayStore, Pairing, Tokens, Webhooks};

$dir = getenv('AGIT8OR_CONNECT_VECTORS') ?: __DIR__ . '/../../test-vectors';
$load = static fn(string $n) => Json::decode((string)file_get_contents("{$dir}/{$n}"));

$K = $load('keys.json');
$priv = static fn(string $n) => Keys::fromSeed(hex2bin($K['keys'][$n]['seed_hex']));
$pub = static fn(string $n) => Keys::fromJwk($K['keys'][$n]['public_jwk']);
$tp = static fn(string $n) => $K['keys'][$n]['thumbprint'];

T::group('keys');
foreach ($K['keys'] as $name => $k) {
    T::eq($k['public_jwk'], Keys::publicJwk($priv($name)), "JWK {$name}");
    T::eq($k['thumbprint'], Keys::thumbprint($priv($name)), "thumbprint {$name}");
    T::eq($k['fingerprint'], Keys::fingerprint($priv($name)), "fingerprint {$name}");
}
T::eq('invalid_request', T::code(fn() => Keys::fromJwk($K['keys']['A']['public_jwk'] + ['d' => 'AAAA'])), 'private member refused');
T::eq('invalid_request', T::code(fn() => Keys::fromJwk(array_merge($K['keys']['A']['public_jwk'], ['kid' => $tp('B')]))), 'wrong kid refused');
$pem = Keys::toPem($priv('A'));
T::eq($tp('A'), Keys::thumbprint(Keys::fromPem($pem)), 'PEM round trip');

T::group('canonical JSON');
$raw = json_decode((string)file_get_contents("{$dir}/canonical-json.json"), false);
foreach ($raw->cases as $i => $case) {
    // Decode the input through the SDK's decoder (objects stay objects, -0.0 stays a float).
    $input = Json::decode(json_encode($case->input, JSON_PRESERVE_ZERO_FRACTION | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    T::eq($case->canonical, Json::canonical($input), "case {$i}");
}
T::eq('{"0":1}', Json::canonical(Json::decode('{"0":1}')), 'integer-like keys stay an object');
T::eq('{}', Json::canonical(Json::decode('{}')), 'empty object');
T::eq('[]', Json::canonical(Json::decode('[]')), 'empty list');
T::eq('[1.5e-7,0.000001,1.23e-18,0.5,-2.5,1e-7,123.456]', Json::canonical([1.5e-7, 0.000001, 1.23e-18, 0.5, -2.5, 1e-7, 123.456]), 'ECMAScript number forms');
T::eq('invalid_request', T::code(fn() => Json::canonical(1e21)), 'integral float beyond 2^53-1 refused (as the Python SDK)');
T::eq('invalid_request', T::code(fn() => Json::canonical(9007199254740992)), 'integer beyond 2^53-1 refused');
T::eq('invalid_request', T::code(fn() => Json::canonical(NAN)), 'NaN refused');

$v = $load('tokens.json');
T::group('client assertion');
$ca = $v['client_assertion'];
T::eq($ca['jws'], Tokens::buildClientAssertion($priv('A'), $ca['client_id'], $ca['token_endpoint'], $v['now'], 'assertion-jti-0001'), 'bytes');
$ringA = [$tp('A') => $pub('A')];
foreach ($ca['verify'] as $case) {
    $store = new MemoryReplayStore(fn() => $case['at']);
    $got = T::code(function () use ($case, $ca, $ringA, $store) {
        for ($i = 0; $i < (($case['replay_twice'] ?? false) ? 2 : 1); $i++) {
            Tokens::verifyClientAssertion($ca['jws'], $ringA, $ca['client_id'], $case['token_endpoint'] ?? $ca['token_endpoint'], $store, $case['at']);
        }
    });
    T::eq($case['expect'], $got, 'verify ' . json_encode($case));
}
T::eq($ca['tampered_expect'], T::code(fn() => Tokens::verifyClientAssertion($ca['tampered_jws'], $ringA, $ca['client_id'], $ca['token_endpoint'], new MemoryReplayStore(), $v['now'])), 'tampered');

T::group('access token');
$at = $v['access_token'];
[$tok] = Tokens::issueAccessToken($priv('B'), $at['issuer'], $at['claims']['client_id'], explode(' ', $at['claims']['scope']),
    $at['claims']['cnf']['jkt'], $v['now'], jti: 'access-token-jti-0001');
T::eq($at['jws'], $tok, 'bytes');
foreach ($at['verify'] as $case) {
    $ring = [$tp('B') => $pub($case['verify_with'] ?? 'B')];
    T::eq($case['expect'], T::code(fn() => Tokens::verifyAccessToken($at['jws'], $ring, $case['issuer'] ?? $at['issuer'], $case['at'])), 'verify ' . json_encode($case));
}

T::group('DPoP');
$d = $v['dpop'];
$tr = $d['token_request'];
$rr = $d['resource_request'];
T::eq($tr['jws'], Tokens::buildDpopProof($priv('A'), $tr['method'], $tr['url'], $v['now'], 'dpop-token-jti-0001'), 'token request proof bytes');
T::eq($rr['jws'], Tokens::buildDpopProof($priv('A'), $rr['method'], $rr['url'], $v['now'], 'dpop-api-jti-0001', $rr['access_token']), 'resource proof bytes');
T::eq($rr['ath'], Tokens::accessTokenHash($rr['access_token']), 'ath');
foreach ($d['htu_normalization'] as $n) {
    T::eq($n['out'], Tokens::normalizeHtu($n['in']), 'htu ' . $n['in']);
}
foreach ($d['verify'] as $case) {
    $store = new MemoryReplayStore(fn() => $case['at']);
    $jkt = $K['keys'][$case['expected_jkt_of'] ?? 'A']['thumbprint'];
    $got = T::code(function () use ($case, $rr, $store, $jkt) {
        for ($i = 0; $i < (($case['replay_twice'] ?? false) ? 2 : 1); $i++) {
            Tokens::verifyDpopProof($rr['jws'], $case['method'] ?? $rr['method'], $rr['url'], $store, $case['at'], $rr['access_token'], $jkt);
        }
    });
    T::eq($case['expect'], $got, 'verify ' . json_encode($case));
}

$p = $load('pairing.json');
T::group('pairing codes');
foreach ($p['codes'] as $c) {
    T::eq($c['normalized'], Pairing::normalizeCode($c['input']), 'normalize ' . $c['input']);
    T::eq($c['hmac_sha256'], Pairing::hashCode($c['input'], $p['pepper_utf8']), 'hmac ' . $c['input']);
}
foreach ($p['invalid_codes'] as $bad) {
    T::eq('invalid_pairing_code', T::code(fn() => Pairing::normalizeCode($bad)), 'invalid ' . json_encode($bad));
}

T::group('pairing messages and SAS');
[$claims, $jwk] = Pairing::verifyRequest($p['request']['jws'], $p['request']['responder_installation'], new MemoryReplayStore(), $p['now']);
T::eq($tp('A'), $jwk['kid'], 'request key');
[$ack, $rjwk] = Pairing::verifyAck($p['ack']['jws'], $claims['iss'], $claims['aud'], $claims['jti'], $p['now']);
$th = Pairing::transcriptHash($p['request']['jws'], $claims['jti'], $claims['iss'], $jwk['kid'], $claims['aud'], $rjwk['kid']);
T::eq($p['transcript_hash'], $th, 'transcript hash');
T::eq($p['sas'], Pairing::shortAuthenticationString($th), 'SAS');
$res = Pairing::verifyResult($p['result']['jws'], $pub('B'), $claims['iss'], $claims['aud'], $claims['jti'], $p['now']);
T::eq(['customers:read'], $res['granted_scopes'], 'result scopes');
Pairing::verifyPoll($p['poll']['jws'], $pub('A'), $claims['iss'], $claims['aud'], $ack['request_id'], new MemoryReplayStore(), $p['now']);
T::ok(true, 'poll verifies');
T::eq('7K3QM-9XD2P', Pairing::parseQrPayload($p['qr_payload'])['code'], 'QR payload');
$replayed = new MemoryReplayStore(fn() => $p['now']);
Pairing::verifyRequest($p['request']['jws'], $p['request']['responder_installation'], $replayed, $p['now']);
T::eq('replayed', T::code(fn() => Pairing::verifyRequest($p['request']['jws'], $p['request']['responder_installation'], $replayed, $p['now'])), 'request replay refused');

$w = $load('webhooks.json');
T::group('webhooks');
$h = Webhooks::sign($priv('A'), $w['connection_id'], $w['headers']['Agit8or-Event-Id'], $w['sender'], $w['receiver'], $w['body_utf8'], $w['now']);
T::eq($w['headers'], $h, 'headers');
foreach ($w['verify'] as $case) {
    $b = ($case['mutate_body'] ?? false) ? $w['body_utf8'] . ' ' : $w['body_utf8'];
    T::eq($case['expect'], T::code(fn() => Webhooks::verify($w['headers'], $b, $ringA, $w['sender'], $case['receiver'] ?? $w['receiver'], $w['connection_id'], $case['at'])), 'verify ' . json_encode($case));
}
T::eq($w['backoff_ceiling_seconds'], array_map(fn($n) => Webhooks::backoffSeconds($n, rng: fn() => 1.0), range(0, 9)), 'backoff ceilings');

T::group('audit chain');
$ac = $load('audit-chain.json');
$entries = array_map(fn($e) => [$e['record'], $e['prev_hash'], $e['hash']], $ac['chain']);
T::eq(null, Audit::verifyChain($entries), 'intact');
$tampered = $entries;
$tampered[0][0] = array_merge($tampered[0][0], ['result' => 'denied']);
T::eq(0, Audit::verifyChain($tampered), 'tampered entry found');

T::group('endorsed JWKS');
$j = $load('jwks.json');
$ring = Keys::verifyEndorsedJwks($j['document'], [$tp('A') => $pub('A')], $j['issuer'], $j['connection_id'], $j['now']);
T::ok(isset($ring[$tp('C')]), 'C is in the endorsed keyring');
foreach (['C', 'B'] as $only) {
    T::eq('invalid_signature', T::code(fn() => Keys::verifyEndorsedJwks($j['document'], [$tp($only) => $pub($only)], $j['issuer'], $j['connection_id'], $j['now'])), "endorsement by {$only} refused");
}
$own = Keys::endorsedJwks($priv('A'), [$pub('A'), $pub('C')], $j['issuer'], $j['connection_id'], $j['now']);
T::ok(count(Keys::verifyEndorsedJwks($own, [$tp('A') => $pub('A')], $j['issuer'], $j['connection_id'], $j['now'])) === 2, 'PHP-made JWKS verifies');

exit(T::summary());
