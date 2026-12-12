<?php
/**
 * End-to-end use of the PHP SDK (fresh keys, not vectors): pairing, tokens with DPoP, signed events, tenant
 * isolation, rotation and key protection; then interoperability with the Python SDK in both directions when
 * python3 and the repository's Python package are available.
 */

declare(strict_types=1);

require __DIR__ . '/autoload.php';
require __DIR__ . '/harness.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, KeyEnvelope, Keys, MemoryReplayStore, Pairing, Rotation, Tenants, Tokens, Webhooks};

$now = 1800000000;
$A = ['type' => 'opnmgr', 'version' => '3.86.0', 'display_name' => 'OPNManager', 'installation_id' => Bytes::uuid4()];
$B = ['type' => 'clientst0r', 'version' => '9.0.0', 'display_name' => 'Clientst0r', 'installation_id' => Bytes::uuid4()];
$kA = Keys::generate();
$kB = Keys::generate();
$connA = Bytes::uuid4();
$connB = Bytes::uuid4();

T::group('pairing round trip');
$pepper = random_bytes(32);
$code = Pairing::generateCode();
$stored = Pairing::hashCode($code, $pepper);
T::ok(Pairing::codeMatches(strtolower($code), $stored, $pepper), 'code matches case-insensitively');
T::ok(!Pairing::codeMatches(Pairing::generateCode(), $stored, $pepper), 'another code does not');
[$req, $reqClaims] = Pairing::buildRequest($kA, $A, $B['installation_id'], $code, $connA, 'https://opnmgr.example.test/.well-known/agit8or-connect',
    ['events:publish', 'connection:read'], [['id' => 'cust-5', 'label' => 'Example']], $now);
[$claims, $jwkA] = Pairing::verifyRequest($req, $B['installation_id'], null, $now);
T::ok(Pairing::codeMatches($claims['pairing_code'], $stored, $pepper), 'responder compares the code');
$replay = new MemoryReplayStore(fn() => $now);
Pairing::recordRequest($replay, $claims);
T::eq('replayed', T::code(fn() => Pairing::recordRequest($replay, $claims)), 'request recorded once');
$ack = Pairing::buildAck($kB, $B, $A['installation_id'], 'req-1', $claims['jti'], $connB, $now);
[$ackClaims, $jwkB] = Pairing::verifyAck($ack, $A['installation_id'], $B['installation_id'], $claims['jti'], $now);
$t1 = Pairing::transcriptHash($req, $claims['jti'], $A['installation_id'], $jwkA['kid'], $B['installation_id'], $jwkB['kid']);
T::eq(Pairing::shortAuthenticationString($t1), Pairing::shortAuthenticationString(
    Pairing::transcriptHash($req, $reqClaims['jti'], $A['installation_id'], Keys::thumbprint($kA), $B['installation_id'], Keys::thumbprint($kB))), 'both sides compute the same SAS');
$res = Pairing::buildResult($kB, $B['installation_id'], $A['installation_id'], 'req-1', $claims['jti'], 'approved', $connB, ['events:publish'],
    [['remote_tenant' => 'cust-5', 'local_tenant' => 'org-7', 'scopes' => ['events:publish']]], ['events:publish'], [], $now);
$r = Pairing::verifyResult($res, Keys::fromJwk($jwkB), $A['installation_id'], $B['installation_id'], $claims['jti'], $now);
T::eq(['events:publish'], $r['granted_scopes'], 'result granted scopes');
T::eq('invalid_signature', T::code(fn() => Pairing::verifyResult($res, $kA->publicKey(), $A['installation_id'], $B['installation_id'], $claims['jti'], $now)), 'result with the wrong key refused');

T::group('tokens and DPoP');
$tokenUrl = 'https://clientst0r.example.test/connect/v1/token';
$assertion = Tokens::buildClientAssertion($kA, $connB, $tokenUrl, $now);
$r1 = new MemoryReplayStore(fn() => $now);
[$ac] = Tokens::verifyClientAssertion($assertion, [Keys::thumbprint($kA) => $kA->publicKey()], $connB, $tokenUrl, $r1, $now);
T::eq($connB, $ac['sub'], 'assertion accepted');
T::eq('replayed', T::code(fn() => Tokens::verifyClientAssertion($assertion, [Keys::thumbprint($kA) => $kA->publicKey()], $connB, $tokenUrl, $r1, $now)), 'assertion single use');
$issuerKey = Keys::generate();
[$at] = Tokens::issueAccessToken($issuerKey, $B['installation_id'], $connB, ['events:publish'], Keys::thumbprint($kA), $now);
$api = 'https://clientst0r.example.test/connect/v1/test';
$proof = Tokens::buildDpopProof($kA, 'POST', $api, $now, accessToken: $at);
[$tc, $cid] = Tokens::authenticateResourceRequest("DPoP {$at}", $proof, 'POST', $api, $B['installation_id'],
    fn($c) => $c === $connB ? [Keys::thumbprint($issuerKey) => $issuerKey->publicKey()] : [], new MemoryReplayStore(fn() => $now), $now);
T::eq($connB, $cid, 'resource request authenticated');
T::eq('invalid_token', T::code(fn() => Tokens::authenticateResourceRequest("Bearer {$at}", $proof, 'POST', $api, $B['installation_id'], fn($c) => [], new MemoryReplayStore(), $now)), 'bearer refused');
$stolen = Tokens::buildDpopProof(Keys::generate(), 'POST', $api, $now, accessToken: $at);
T::eq('invalid_dpop_proof', T::code(fn() => Tokens::authenticateResourceRequest("DPoP {$at}", $stolen, 'POST', $api, $B['installation_id'],
    fn($c) => [Keys::thumbprint($issuerKey) => $issuerKey->publicKey()], new MemoryReplayStore(fn() => $now), $now)), 'stolen token with another key refused');
T::eq('invalid_token', T::code(fn() => Tokens::verifyAccessToken($at, [Keys::thumbprint($issuerKey) => $issuerKey->publicKey()], $B['installation_id'], $now + 300)), 'access token expires with no leeway (invalid_token, as Python)');

T::group('signed events');
$event = Webhooks::envelope('alert.raised', 'org-7', ['schema' => 'opnmgr.alert/1'], $A['installation_id'], occurredAt: $now);
$body = Webhooks::body($event);
$h = Webhooks::sign($kA, $connA, $event['id'], $A['installation_id'], $B['installation_id'], $body, $now);
[$eid] = Webhooks::verify($h, $body, [Keys::thumbprint($kA) => $kA->publicKey()], $A['installation_id'], $B['installation_id'], $connA, $now);
T::eq($event['id'], $eid, 'event verifies');
$e2 = Webhooks::validateEnvelope(Json::decode($body), $eid, $A['installation_id'], $B['installation_id']);
T::eq(false, $e2['loop'], 'not a loop');
T::eq('invalid_signature', T::code(fn() => Webhooks::verify($h, $body . ' ', [Keys::thumbprint($kA) => $kA->publicKey()], $A['installation_id'], $B['installation_id'], $connA, $now)), 'body tampering refused');
T::eq('expired', T::code(fn() => Webhooks::verify($h, $body, [Keys::thumbprint($kA) => $kA->publicKey()], $A['installation_id'], $B['installation_id'], $connA, $now + 121)), 'stale delivery refused');
T::eq('invalid_request', T::code(fn() => Webhooks::verify($h, $body, [Keys::thumbprint($kA) => $kA->publicKey()], $A['installation_id'], $B['installation_id'], Bytes::uuid4(), $now)), 'another connection id refused');
$loop = Webhooks::validateEnvelope(array_merge($event, ['origin' => $B['installation_id']]), $eid, $A['installation_id'], $B['installation_id']);
T::eq(true, $loop['loop'], 'origin == receiver is a loop');
T::eq('{}', Json::canonical(Webhooks::envelope('connect.test', '', [], $A['installation_id'], occurredAt: $now)['data']), 'empty data is an object');

T::group('tenant isolation');
$grants = ["{$connA}|cust-5" => ['connection_id' => $connA, 'remote_tenant_id' => 'cust-5', 'local_tenant' => 'org-7', 'scopes' => ['events:publish'], 'active' => true]];
$resolve = function ($c, $t) use (&$grants) { return $grants["{$c}|{$t}"] ?? null; };
T::eq('org-7', Tenants::authorize($resolve, $connA, 'cust-5', 'events:publish', ['events:publish'])['local_tenant'], 'granted tenant resolves');
T::eq('tenant_not_granted', T::code(fn() => Tenants::authorize($resolve, $connB, 'cust-5', 'events:publish', ['events:publish'])), 'same tenant id on another connection refused');
T::eq('tenant_not_granted', T::code(fn() => Tenants::authorize($resolve, $connA, 'org-7', 'events:publish', ['events:publish'])), 'receiver-side id never accepted as-is');
T::eq('insufficient_scope', T::code(fn() => Tenants::authorize($resolve, $connA, 'cust-5', 'customers:read', ['customers:read'])), 'scope outside the grant refused');
$grants["{$connA}|cust-5"]['active'] = false;
T::eq('tenant_not_granted', T::code(fn() => Tenants::authorize($resolve, $connA, 'cust-5', 'events:publish', ['events:publish'])), 'revoked grant refused');

T::group('rotation and key protection');
T::eq('active', Rotation::transition('staged', 'validated'), 'staged -> active');
T::eq('retiring', Rotation::transition('active', 'superseded'), 'active -> retiring');
T::ok((function () { try { Rotation::transition('retired', 'validated'); return false; } catch (\DomainException) { return true; } })(), 'invalid transition refused');
T::ok(Rotation::dueForRotation([['kid' => 'a', 'state' => 'active', 'activated_at' => $now - 91 * 86400]], $now, 90 * 86400), 'due after the interval');
T::ok(!Rotation::dueForRotation([['kid' => 'a', 'state' => 'active', 'activated_at' => $now - 91 * 86400], ['kid' => 'b', 'state' => 'staged']], $now, 90 * 86400), 'not while one is staged');
$env = new KeyEnvelope(['mk1' => random_bytes(32), 'mk2' => random_bytes(32)], 'mk1');
$blob = $env->encryptPrivateKey($kA, KeyEnvelope::rowAad('connect_connections', 'private_key', '1'));
T::ok(!str_contains($blob, Bytes::b64url($kA->seed())), 'ciphertext does not contain the seed');
$env2 = new KeyEnvelope(['mk1' => (fn() => $this->masterKeys['mk1'])->call($env), 'mk2' => (fn() => $this->masterKeys['mk2'])->call($env)], 'mk2');
T::ok($env2->needsRewrap($blob), 'needs rewrap after master key rotation');
$re = $env2->rewrap($blob, KeyEnvelope::rowAad('connect_connections', 'private_key', '1'));
T::eq(Keys::thumbprint($kA), Keys::thumbprint($env2->decryptPrivateKey($re, KeyEnvelope::rowAad('connect_connections', 'private_key', '1'))), 'rewrapped key decrypts');
T::ok((function () use ($kA) { try { serialize($kA); return false; } catch (\LogicException) { return true; } })(), 'private keys refuse serialization');
T::ok(!str_contains(print_r($kA, true), Bytes::b64url($kA->seed())), 'debug output shows only the kid');

// ---------------------------------------------------------------------------------------------------
$py = trim((string)@shell_exec('command -v python3'));
$sdk = realpath(__DIR__ . '/../../python');
if ($py !== '' && (string)@shell_exec(escapeshellarg($py) . ' -c "import cryptography, jwt; print(1)" 2>/dev/null') === "1\n") {
    T::group('interoperability with the Python SDK');
    $tmp = sys_get_temp_dir() . '/a8c-interop-' . getmypid() . '.json';
    // PHP -> Python: a pairing request, an access token + DPoP proof and a signed event made here verify in Python.
    file_put_contents($tmp, json_encode(['request' => $req, 'responder' => $B['installation_id'], 'now' => $now,
        'at' => $at, 'proof' => $proof, 'api' => $api, 'issuer' => $B['installation_id'], 'conn' => $connB,
        'issuer_jwk' => Keys::publicJwk($issuerKey), 'event_headers' => $h, 'event_body' => $body,
        'sender' => $A['installation_id'], 'receiver' => $B['installation_id'], 'event_conn' => $connA, 'a_jwk' => Keys::publicJwk($kA)]));
    $script = <<<'PY'
import json, sys
from agit8or_connect import keys, pairing, tokens, webhooks
from agit8or_connect.replay import MemoryReplayStore
d = json.load(open(sys.argv[1]))
c, jwk = pairing.verify_request(d['request'], responder_installation=d['responder'], replay=None, now=d['now'])
ik = keys.public_key_from_jwk(d['issuer_jwk'])
ring = {keys.thumbprint(ik): ik}
claims, cid = tokens.authenticate_resource_request(authorization='DPoP ' + d['at'], dpop=d['proof'], method='POST', url=d['api'],
    issuer=d['issuer'], token_keys_for=lambda x: ring, replay=MemoryReplayStore(clock=lambda: d['now']), now=d['now'])
a = keys.public_key_from_jwk(d['a_jwk'])
eid, kid = webhooks.verify(d['event_headers'], d['event_body'].encode(), {keys.thumbprint(a): a}, sender=d['sender'],
    receiver=d['receiver'], connection_id=d['event_conn'], now=d['now'])
# Python -> PHP: things made here, checked by the PHP side.
k = keys.generate_private_key()
env = webhooks.envelope(event_type='alert.resolved', tenant='org-7', data={'n': 1.5, 'e': 'é'}, sender=d['sender'], occurred_at=d['now'])
body = webhooks.body_of(env)
hdr = webhooks.sign(k, connection_id=d['event_conn'], event_id=env['id'], sender=d['sender'], receiver=d['receiver'], body=body, timestamp=d['now'])
assertion = tokens.build_client_assertion(k, 'conn-x', 'https://x.example.test/connect/v1/token', now=d['now'])
print(json.dumps({'ok': [c['iss'], cid, eid], 'jwk': keys.public_jwk(k), 'headers': hdr, 'body': body.decode(), 'assertion': assertion}))
PY;
    $out = shell_exec('cd ' . escapeshellarg($sdk) . ' && ' . escapeshellarg($py) . ' -c ' . escapeshellarg($script) . ' ' . escapeshellarg($tmp) . ' 2>&1');
    @unlink($tmp);
    $res = json_decode((string)$out, true);
    T::ok(is_array($res), 'Python verified the PHP request, token, proof and event' . (is_array($res) ? '' : ": {$out}"));
    if (is_array($res)) {
        T::eq([$A['installation_id'], $connB, $event['id']], [$res['ok'][0], $res['ok'][1], $res['ok'][2]], 'Python saw the same values');
        $pk = Keys::fromJwk($res['jwk']);
        [$peid] = Webhooks::verify($res['headers'], $res['body'], [Keys::thumbprint($pk) => $pk], $A['installation_id'], $B['installation_id'], $connA, $now);
        T::ok($peid !== '', 'PHP verified a Python-signed event');
        T::eq($res['body'], Json::canonical(Json::decode($res['body'])), 'PHP re-encodes the Python body byte for byte');
        [$pc] = Tokens::verifyClientAssertion($res['assertion'], [Keys::thumbprint($pk) => $pk], 'conn-x', 'https://x.example.test/connect/v1/token', new MemoryReplayStore(fn() => $now), $now);
        T::eq('conn-x', $pc['iss'], 'PHP verified a Python client assertion');
    }
} elseif (getenv('A8C_REQUIRE_PYTHON') === '1') {
    T::ok(false, 'interoperability with Python required (A8C_REQUIRE_PYTHON=1) but python3 with cryptography and PyJWT is not available');
} else {
    echo "\n(interoperability with Python skipped: python3 with cryptography and PyJWT not available)\n";
}

exit(T::summary());
