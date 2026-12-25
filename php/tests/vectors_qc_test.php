<?php
/**
 * Revision 1.1 and hardening vectors (test-vectors/qc-*.json, addresses.json, key-envelope.json, extensions.json,
 * audit-checkpoint.json) against the PHP SDK. Mirrors python/agit8or_connect/tests/test_qc_vectors.py and the
 * TypeScript hardening / p1 tests.
 */

declare(strict_types=1);

require __DIR__ . '/autoload.php';
require __DIR__ . '/harness.php';

use Agit8or\Connect\{Addresses, Audit, Bytes, ConnectError, Destinations, Extensions, Json, Jws, KeyEnvelope, Keys,
    MemoryReplayStore, NonceIssuer, Pairing, QuickConnect as QC, Tokens};

$dir = getenv('AGIT8OR_CONNECT_VECTORS') ?: __DIR__ . '/../../test-vectors';
$load = static fn(string $n) => Json::decode((string)file_get_contents("{$dir}/{$n}"));
$K = $load('keys.json');
$priv = static fn(string $n) => Keys::fromSeed(hex2bin($K['keys'][$n]['seed_hex']));
$pub = static fn(string $n) => Keys::fromJwk($K['keys'][$n]['public_jwk']);
$tp = static fn(string $n) => $K['keys'][$n]['thumbprint'];
$list = static fn($v) => $v instanceof \stdClass ? [] : $v;

// ---------------------------------------------------------------------------------------------------
T::group('qc invitation');
$v = $load('qc-invitation.json');
$c = $v['invitation']['claims'];
T::eq($v['pkce']['code_challenge'], QC::pkceChallenge($v['pkce']['code_verifier']), 'PKCE S256');
[$jws, $claims] = QC::buildInvitation($priv('A'), $c['app'], $c['aud'], $c['attempt'], $c['base'], $c['redirect_uri'],
    $c['egress'], $c['requested_scopes'], $c['code_challenge'], $c['nonce'], now: $c['iat'], jti: $c['jti']);
T::eq($v['invitation']['jws'], $jws, 'invitation bytes');
T::eq($c, $claims, 'invitation claims');
T::ok(strlen($jws) <= QC::MAX_INVITATION_LENGTH, 'fits in a URL');
T::eq($v['authorization_url'], QC::authorizationUrl($v['responder_origin'] . QC::AUTHORIZE_ENTRY_PATH, $jws, $v['state']), 'authorization URL');
T::eq(['invitation' => $jws, 'state' => $v['state']], QC::parseQuery($v['authorization_url']), 'parse query');
foreach ($v['cases'] as $case) {
    $store = new MemoryReplayStore(fn() => $case['at']);
    $got = T::code(function () use ($case, $v, $store) {
        for ($i = 0; $i < (($case['replay_twice'] ?? false) ? 2 : 1); $i++) {
            QC::verifyInvitation($case['jws'], $case['responder_origin'] ?? $v['responder_origin'], $store, $case['at'], $v['responder_installation']);
        }
    });
    T::eq($case['expect'], $got, 'case ' . $case['name']);
}
$x = $v['v1_verifier_refuses_invitation'];
T::eq($x['expect'], T::code(fn() => Pairing::verifyRequest($x['jws'], $x['responder_installation'], new MemoryReplayStore(), $x['at'])), 'v1 verifier refuses an invitation');
foreach ($v['net_normalization'] as $n) {
    T::eq($n['out'], QC::normalizeNet($n['in']), 'normalize ' . $n['in']);
    T::eq($n['out'], QC::checkNet($n['out']), 'check ' . $n['out']);
}
foreach ($v['net_malformed'] as $bad) {
    T::eq('invalid_egress', T::code(fn() => QC::normalizeNet($bad)), 'malformed ' . json_encode($bad));
}
foreach ($v['net_refused'] as $bad) {
    T::eq('invalid_egress', T::code(fn() => QC::checkNet($bad)), 'refused ' . json_encode($bad));
}
foreach ($v['net_private'] as $p) {
    T::eq($p['private'], QC::isPrivateNet($p['net']), 'private ' . $p['net']);
}
foreach ($v['base_valid'] as $u) {
    T::eq($u, QC::checkBase($u), 'base valid ' . $u);
}
foreach ($v['base_invalid'] as $u) {
    T::eq('invalid_base', T::code(fn() => QC::checkBase($u)), 'base invalid ' . json_encode($u));
}
foreach ($v['redirect_checks'] as $r) {
    T::eq($r['expect'], T::code(fn() => QC::checkRedirectUri($r['redirect_uri'], $r['base'])), 'redirect ' . json_encode($r));
}

// ---------------------------------------------------------------------------------------------------
T::group('qc accept and exchange');
$e = $load('qc-exchange.json');
$inv = $v;
[$invClaims, $invJwk] = QC::verifyInvitation($e['invitation_jws'], $inv['responder_origin'], new MemoryReplayStore(), $inv['now'] + 10);
$a = $e['accept'];
$acc = QC::buildAccept($priv('B'), $a['claims']['app'], $invClaims, $e['invitation_jws'], $a['connection_id'], $a['base'], $a['egress'], $e['code'], now: $a['built_at']);
T::eq($a['jws'], $acc, 'accept bytes');
T::eq($a['claims'], Jws::unverifiedPayload($acc), 'accept claims');
T::eq($e['authorization_response_url'], QC::authorizationResponseUrl($invClaims['redirect_uri'], $e['state'], $e['code'], $acc), 'authorization response URL');
T::eq(['code' => $e['code'], 'accept' => $acc, 'state' => $e['state']], QC::parseAuthorizationResponse($e['authorization_response_url'], $e['state']), 'parse authorization response');
T::eq('state_mismatch', T::code(fn() => QC::parseAuthorizationResponse($e['authorization_response_url'], str_repeat('x', 43))), 'state mismatch');
T::eq('access_denied', T::code(fn() => QC::parseAuthorizationResponse($e['authorization_error_url'], $e['state'])), 'access denied');
foreach ($e['accept_cases'] as $case) {
    T::eq($case['expect'], T::code(fn() => QC::verifyAccept($case['jws'], $invClaims, $e['invitation_jws'], $case['code'] ?? $e['code'], $case['at'])), 'accept ' . $case['name']);
}
$ex = $e['exchange']['claims'];
[$xjws] = QC::buildExchange($priv('A'), $invClaims, $a['claims'], $a['jws'], $e['code'], $e['code_verifier'], $ex['app'],
    $ex['discovery_url'], $ex['requested_scopes'], $ex['proposed_tenants'], $e['exchange']['built_at'], $ex['jti']);
T::eq($e['exchange']['jws'], $xjws, 'exchange bytes');
T::eq($e['exchange']['dpop'], Tokens::buildDpopProof($priv('A'), 'POST', $e['exchange_url'], $e['exchange']['built_at'], $e['exchange']['dpop_jti']), 'exchange DPoP bytes');
T::eq($e['code_sha256'], QC::exchangeCodeSha256($xjws), 'exchange code hash');
$verify = function (string $jws, string $dpop, int $at, MemoryReplayStore $store, array $over = []) use ($e, $invClaims, $invJwk) {
    return QC::verifyExchange($jws, $dpop, $e['exchange_url'], $invClaims, $invJwk, $e['accept']['jws'], $e['code_sha256'],
        $over['code_expires_at'] ?? $e['code_expires_at'], $over['responder_installation'] ?? $e['responder_installation'], $store, $at);
};
foreach ($e['exchange_cases'] as $case) {
    if (isset($case['sequence'])) {
        $store = new MemoryReplayStore(fn() => $case['sequence'][0]['at']);
        $got = array_map(fn($s) => T::code(fn() => $verify($s['jws'], $s['dpop'], $s['at'], $store)), $case['sequence']);
        T::eq($case['expect'], $got, 'exchange ' . $case['name']);
        continue;
    }
    $store = new MemoryReplayStore(fn() => $case['at']);
    $over = array_intersect_key($case, ['code_expires_at' => 1, 'responder_installation' => 1]);
    $got = T::code(function () use ($case, $verify, $store, $over) {
        for ($i = 0; $i < (($case['replay_twice'] ?? false) ? 2 : 1); $i++) {
            $verify($case['jws'], $case['dpop'], $case['at'], $store, $over);
        }
    });
    T::eq($case['expect'], $got, 'exchange ' . $case['name']);
}
$x = $e['v1_verifier_refuses_exchange'];
T::eq($x['expect'], T::code(fn() => Pairing::verifyRequest($x['jws'], $x['responder_installation'], new MemoryReplayStore(), $x['at'])), 'v1 verifier refuses an exchange');
[$ack, $ackJwk] = Pairing::verifyAck($e['ack']['jws'], $ex['iss'], $ex['aud'], $ex['jti'], $e['now'] + 41);
QC::checkAckKey($ackJwk, Jws::unverifiedHeader($e['accept']['jws'])['jwk']);
T::eq($e['accept']['connection_id'], $ack['connection_id'], 'v1 ack answers the exchange');
T::eq('key_mismatch', T::code(fn() => QC::checkAckKey($ackJwk, $K['keys']['C']['public_jwk'])), 'ack key mismatch');

// ---------------------------------------------------------------------------------------------------
T::group('qc transcript');
$t = $load('qc-transcript.json');
$in = $t['inputs'];
$th = fn(array $o) => QC::transcriptHash($o['invitation_jws'] ?? $t['invitation_jws'], $o['accept_jws'] ?? $t['accept_jws'], $o['exchange_jws'] ?? $t['exchange_jws'],
    $o['initiator_installation'], $o['initiator_jkt'], $o['initiator_egress'], $o['responder_installation'], $o['responder_jkt'],
    $o['responder_egress'], $o['destination_host'], $o['destination_port']);
T::eq($t['transcript_hash'], Bytes::sha256Hex($t['canonical_input']), 'canonical input hash');
T::eq($t['transcript_hash'], $th($in), 'transcript hash');
T::eq($t['transcript_hash'], QC::transcriptFromMessages($t['invitation_jws'], $t['accept_jws'], $t['exchange_jws']), 'transcript from messages');
T::eq($t['sas'], QC::sas($t['transcript_hash']), 'SAS');
foreach ($t['mutations'] as $m) {
    $h = $th(array_merge($in, Json::members($m['change']) ?? []));
    T::eq($m['transcript_hash'], $h, 'mutation ' . $m['name']);
    T::eq($m['sas'], QC::sas($h), 'mutation SAS ' . $m['name']);
}

// ---------------------------------------------------------------------------------------------------
T::group('qc discovery');
$d = $load('qc-discovery.json');
T::eq($d['ours'], QC::signedExtensions(), 'signed extensions');
T::eq($d['v1_1_endpoints'], QC::discoveryEndpoints('https://responder.example.test'), 'endpoints');
foreach ($d['negotiation'] as $cs) {
    $got = QC::negotiateExtensions(QC::advertisedExtensions($cs['discovery'], $d['discovery_url']));
    T::eq($list($cs['negotiated']), $got, 'negotiation ' . $cs['name']);
    T::eq($cs['flow'], QC::pairingFlow($got), 'flow ' . $cs['name']);
}
foreach ($d['downgrade'] as $cs) {
    $adv = QC::advertisedExtensions($cs['discovered'], $d['discovery_url']);
    T::eq($cs['expect'], T::code(fn() => QC::checkNoDowngrade($cs['signed'], $adv)), 'downgrade ' . $cs['name']);
}

// ---------------------------------------------------------------------------------------------------
T::group('qc diagnostics');
$g = $load('qc-diagnostics.json');
$at = $g['access_token'];
T::eq($at['jws'], Tokens::issueAccessToken($priv('B'), $g['issuer'], $at['claims']['client_id'], explode(' ', $at['claims']['scope']),
    $at['claims']['cnf']['jkt'], $g['now'], jti: $at['claims']['jti'])[0], 'probe access token bytes');
$ringB = [$tp('B') => $pub('B')];
foreach ($g['verify'] as $case) {
    $store = new MemoryReplayStore(fn() => $case['at']);
    $got = T::code(function () use ($case, $at, $g, $ringB, $store) {
        for ($i = 0; $i < (($case['replay_twice'] ?? false) ? 2 : 1); $i++) {
            Tokens::authenticateResourceRequest("DPoP {$at['jws']}", $case['dpop'], 'POST', $g['probe_url'], $g['issuer'], fn($cid) => $ringB, $store, $case['at']);
        }
    });
    T::eq($case['expect'], $got, 'probe ' . $case['name']);
}
$nonce = $g['request']['body']['nonce'];
T::eq($g['response'], QC::validateProbeResponse($g['response'], $nonce), 'probe response valid');
$r = $g['response'];
T::eq($r, QC::buildProbeResponse($r['observed_source'], $r['server_time'], $r['connection_state'], $r['checks']['source'],
    peerReachedAt: $r['peer_reached_at'], nonce: $nonce), 'probe response bytes');
foreach ($g['response_invalid'] as $bad) {
    T::eq('invalid_request', T::code(fn() => QC::validateProbeResponse($bad, $nonce)), 'invalid probe response ' . json_encode($bad));
}

// ---------------------------------------------------------------------------------------------------
T::group('addresses');
$ad = $load('addresses.json');
foreach ($ad['addresses'] as $x) {
    $info = Addresses::classify($x['input']);
    T::eq([$x['category'], $x['via'], $x['outbound_refused']], [$info['category'], $info['via'], $info['refused']], 'classify ' . $x['input']);
    T::eq($x['normalized'], Addresses::normalize($x['input']), 'normalize ' . $x['input']);
}
foreach ($ad['approved_networks'] as $n) {
    $got = T::code(fn() => Destinations::checkAddress(['net' => $n['net'], 'private' => $n['private']]));
    T::eq($n['valid'] ? 'valid' : $n['error'], $got, 'approved ' . $n['net'] . ($n['private'] ? ' (private)' : ''));
}
T::ok(QC::sourceInEgress('::ffff:203.0.113.10', [['net' => '203.0.113.10/32']]), 'mapped source matches IPv4 declaration');
T::ok(!QC::sourceInEgress('::ffff:203.0.113.11', [['net' => '203.0.113.10/32']]), 'and only that address');

// ---------------------------------------------------------------------------------------------------
T::group('key envelope');
$ke = $load('key-envelope.json');
$mks = [];
foreach ($ke['master_keys'] as $id => $b) {
    $mks[(string)$id] = Bytes::fromB64url($b);
}
$cipher = new KeyEnvelope($mks, 'test-mk-1');
T::eq($ke['plaintext_seed_hex'], bin2hex($cipher->decryptBytes($ke['envelope'], $ke['row_aad'])), 'decrypt vector');
T::eq($ke['envelope'], $cipher->encryptBytes(hex2bin($ke['plaintext_seed_hex']), $ke['row_aad'], Bytes::fromB64url($ke['nonce_b64url'])), 'encrypt bytes');
T::eq($ke['public_key_thumbprint'], Keys::thumbprint($cipher->decryptPrivateKey($ke['envelope'], $ke['row_aad'])), 'decrypted key thumbprint');
foreach ($ke['negative'] as $n) {
    T::eq($n['error'], T::code(fn() => $cipher->decryptBytes($n['envelope'] ?? $ke['envelope'], $n['row_aad'])), 'negative ' . $n['case']);
}
$k = Keys::generate();
$blob = $cipher->encryptPrivateKey($k, KeyEnvelope::rowAad('connect_key', 'private_key', 'r1'));
T::eq(Keys::thumbprint($k), Keys::thumbprint($cipher->decryptPrivateKey($blob, KeyEnvelope::rowAad('connect_key', 'private_key', 'r1'))), 'round trip');
T::eq('key_corrupt', T::code(fn() => $cipher->decryptBytes($blob, KeyEnvelope::rowAad('connect_key', 'private_key', 'r2'))), 'other row refused');

// ---------------------------------------------------------------------------------------------------
T::group('extensions');
$xv = $load('extensions.json');
$n = $xv['dpop_nonce'];
$iss = new NonceIssuer(hex2bin($n['secret_hex']), 300, fn() => $n['now']);
T::eq($n['nonce'], $iss->issue($n['context']), 'nonce bytes');
T::eq(false, $iss->valid($n['nonce'], $n['wrong_context']), 'wrong context');
T::eq(false, (new NonceIssuer(hex2bin($n['secret_hex']), 300, fn() => $n['valid_until_exclusive']))->valid($n['nonce'], $n['context']), 'expired window');
[$jkt] = Tokens::verifyDpopProof($n['proof'], $n['proof_method'], $n['proof_url'], new MemoryReplayStore(), $n['now'], nonceCheck: fn($x) => $iss->check($x, $n['context']));
T::eq($xv['keys']['A']['thumbprint'], $jkt, 'proof with nonce verifies');
$stale = new NonceIssuer(str_repeat("\x09", 32), 300, fn() => $n['now']);
T::eq('use_dpop_nonce', T::code(fn() => Tokens::verifyDpopProof($n['proof'], $n['proof_method'], $n['proof_url'], new MemoryReplayStore(), $n['now'], nonceCheck: fn($x) => $stale->check($x, $n['context']))), 'stale nonce');
$b = Keys::fromSeed(hex2bin($xv['keys']['B']['seed_hex']));
$claims = Tokens::verifyAccessToken($xv['actor']['access_token'], [Keys::thumbprint($b) => $b->publicKey()], $xv['actor']['issuer'], $xv['actor']['now']);
T::eq($xv['actor']['actor'], Extensions::actorOf($claims, ['actor' => 1]), 'actor');
T::eq('invalid_token', T::code(fn() => Extensions::actorOf($claims, [])), 'actor not negotiated');
foreach ($xv['actor']['invalid_actors'] as $bad) {
    T::eq('invalid_actor', T::code(fn() => Extensions::validateActor($bad)), 'invalid actor ' . json_encode($bad));
}
$proof = Tokens::buildDpopProof($b, 'GET', 'https://x.example.test/a', $n['now'], nonce: $n['nonce']);
T::eq($n['nonce'], Jws::unverifiedPayload($proof)['nonce'], 'nonce carried in proof');

// ---------------------------------------------------------------------------------------------------
T::group('audit checkpoint');
$av = $load('audit-checkpoint.json');
$akey = Keys::fromJwk($av['key']['public_jwk']);
T::eq(array_merge($av['head'], ['count' => 3]), Audit::verifyExport($av['export'], $akey, 'inst-audit'), 'export verifies');
foreach ($av['negative'] as $neg) {
    $bundle = array_merge($av['export'], ['entries' => $neg['entries'] ?? $av['export']['entries']]);
    T::eq($neg['error'], T::code(fn() => Audit::verifyExport($bundle, $akey, 'inst-audit', $neg['known_checkpoints'] ?? [])), 'negative ' . $neg['case']);
}
T::eq('audit_invalid', T::code(fn() => Audit::verifyExport($av['export'], Keys::generate()->publicKey(), 'inst-audit')), 'wrong key');
T::eq('audit_invalid', T::code(fn() => Audit::verifyExport($av['export'], $akey, 'other')), 'wrong issuer');

exit(T::summary());
