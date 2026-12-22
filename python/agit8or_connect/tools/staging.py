"""Opt-in interactive v1 pairing of a disposable staging identity. Never starts a listener."""
import argparse
import ipaddress
import json
import sys
import time
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

from .. import discovery
from ..destinations import ApprovedAddress, MemoryDestinationStore, new_destination
from ..errors import ConnectError
from ..reference_peer import ReferencePeer
from ..scopes import Catalog, READ, Scope
from ..transport import GuardedTransport

READ_ONLY = ['connection:read']


class StagingNetwork:
    def __init__(self, transport, target, installation):
        self.transport, self.target, self.installation = transport, target, installation

    def register(self, base, handler):
        pass  # the operator serves only a static discovery document

    def request(self, method, url, headers=None, body=None, source=None):
        response = self.transport.request(method, url, headers=headers, body=body)
        if method == 'GET' and url == discovery.discovery_url(self.target) and response.status == 200:
            if len(response.body) > discovery.MAX_DOCUMENT:
                raise ConnectError('too_large', 'discovery document too large')
            info = discovery.parse_document(json.loads(response.body), url)
            if info.installation_id != self.installation or 'test' not in info.endpoints:
                raise ConnectError('identity_mismatch', 'unexpected discovery or missing test endpoint')
        return response


def client(base, network):
    return ReferencePeer(base, network, display_name='Temporary staging check', tenants={}, extensions={'dpop-nonce': [1]},
                         catalog=Catalog([Scope('connection:read', 'Test connection only', READ)]))


def exercise(peer, target, invitation, confirm):
    """Use a fresh reference peer. Confirm returns the SAS independently read on the target."""
    try:
        c = peer.start_pairing(target, invitation, requested_scopes=READ_ONLY)
        if confirm(c) != c.sas:
            raise ConnectError('identity_mismatch', 'verification codes differ')
        deadline = time.monotonic() + 120
        while peer.poll(c.id) == 'pending':
            if time.monotonic() >= deadline:
                raise ConnectError('timeout', 'approval expired')
            time.sleep(3)
        if (c.state != 'awaiting_local_approval' or c.outbound_scopes != READ_ONLY
                or c.peer_requested_scopes or c.result.get('tenant_grants')):
            raise ConnectError('invalid_scope', 'unexpected approval')
        peer.accept(c.id)
        result = peer.call(c.id, 'GET', c.remote_endpoints['test'])
        if result.status != 200 or json.loads(result.body).get('ok') is not True:
            raise ConnectError('test_failed', 'authenticated test failed')
    finally:
        for cid in list(peer.connections):
            peer.revoke(cid)


def base_url(value):
    p = urlsplit(value)
    if (p.scheme != 'https' or not p.hostname or p.username is not None or p.password is not None or
            p.query or p.fragment or p.path not in ('', '/') or p.port == 0):
        raise argparse.ArgumentTypeError('expected HTTPS origin')
    return value.rstrip('/')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=base_url, required=True)
    parser.add_argument('--identity', type=base_url, required=True)
    parser.add_argument('--document', type=Path, required=True)
    parser.add_argument('--installation', required=True)
    parser.add_argument('--ip', action='append', required=True, type=ipaddress.ip_address)
    parser.add_argument('--allow-private', action='store_true')
    parser.add_argument('--ca', type=Path)
    args = parser.parse_args()
    if not sys.stdin.isatty() or discovery.origin(args.target) == discovery.origin(args.identity):
        parser.error('requires an interactive terminal and two distinct origins')
    target = urlsplit(args.target)
    store = MemoryDestinationStore()
    addresses = [ApprovedAddress(f'{ip}/{ip.max_prefixlen}', private=args.allow_private and ip.is_private)
                 for ip in args.ip]
    store.put(new_destination('staging', target.hostname, target.port or 443, addresses,
                              ca_pem=args.ca.read_text() if args.ca else None))
    network = StagingNetwork(GuardedTransport(store, 'staging', total_timeout=15), args.target, args.installation)
    peer = client(args.identity, network)
    with args.document.open('x') as out:
        json.dump(peer.document(), out)
    print('Serve the generated public document at', discovery.discovery_url(args.identity))
    print('Compare the codes before approving connection:read only. No reciprocal or customer grants.')
    def confirm(c):
        print('Local verification code', c.sas)
        return input('Enter the matching code displayed by the target: ').strip()
    try:
        exercise(peer, args.target, getpass('Staging invitation code: '), confirm)
        print('PASS: pairing and authenticated test')
    finally:
        print('Remove the public document and revoke the disposable peer on the target.')


if __name__ == '__main__':
    try:
        main()
    except (ConnectError, ValueError, OSError, EOFError, KeyError, TypeError, AttributeError):
        sys.exit('Staging check failed. Check authorization, discovery and TLS settings.')
