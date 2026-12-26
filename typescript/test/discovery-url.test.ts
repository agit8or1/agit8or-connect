import test from 'node:test';
import assert from 'node:assert/strict';
import { discoveryUrl, qcDiscoveryEndpoints } from '../src/index.ts';
import { stripTrailingSlashes } from '../src/url-utils.ts';

test('slash normalization preserves internal slashes and non-slash suffixes', () => {
  for (const [value, expected] of [['', ''], ['///', ''], ['a/b///', 'a/b'], ['a//b', 'a//b'], ['a/\n', 'a/\n']]) {
    assert.equal(stripTrailingSlashes(value), expected);
  }
});

test('both discovery entry points handle long suffixes without backtracking', () => {
  const base = 'https://example.test/sub';
  const slashes = '/'.repeat(100_000);
  assert.equal(discoveryUrl('  ' + base + slashes + ' '), discoveryUrl(base));
  assert.deepEqual(qcDiscoveryEndpoints(base + slashes), qcDiscoveryEndpoints(base));
  const internal = base + slashes + 'x';
  assert.equal(discoveryUrl(internal), internal + '/.well-known/agit8or-connect');
  assert.equal(stripTrailingSlashes(internal), internal);
});

test('host verification keeps rejecting invalid discovery origins and queries', () => {
  for (const value of ['http://example.test/', 'https://user@example.test/', 'https://example.test/?x=1', 'https://example.test/#x', '///']) {
    assert.throws(() => discoveryUrl(value), {code: 'invalid_request'});
  }
});
