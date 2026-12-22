"""Unavailable permissions must never survive the elevated-grant fallback."""
import unittest

from agit8or_connect.approvals import AdminAuth, ElevatedGrantPolicy, MemoryGrantApprovalStore
from agit8or_connect.scopes import Catalog, Scope


class ScopeAvailabilityTests(unittest.TestCase):
    def test_fallback_never_retains_disabled_or_unknown_scopes(self):
        now = 1800000000
        read, write, backup, run = 'customers:read', 'customers:write', 'backup:read', 'agents:run'
        catalog = Catalog([
            Scope(read, 'Read customers', 'read'),
            Scope(write, 'Write customers', 'write', available=False),
            Scope(backup, 'Read backups', 'read', available=False),
            Scope(run, 'Run actions', 'high_risk'),
        ])
        policy = ElevatedGrantPolicy(MemoryGrantApprovalStore(), catalog, clock=lambda: now)
        connection, fingerprint = 'connection', 'fingerprint'
        self.assertEqual(policy.authorized_scopes(connection, fingerprint, [write, backup]), [])
        self.assertEqual(policy.authorized_scopes(connection, fingerprint,
                         [write, read, backup, 'unknown:read', run, read]), [read])
        self.assertFalse(policy.is_authorized(connection, fingerprint, [read, write]))
        grant = policy.propose(connection_id=connection, fingerprint=fingerprint, scopes=[read, run],
                               proposer=AdminAuth('first', now))
        policy.approve(grant, approver=AdminAuth('second', now), current_fingerprint=fingerprint)
        self.assertEqual(policy.authorized_scopes(connection, fingerprint, [run, read]), [run, read])
        self.assertEqual(policy.authorized_scopes(connection, fingerprint, [run, write, read]), [read])
        catalog.by_name[run] = Scope(run, 'Withdrawn', 'high_risk', available=False)
        self.assertEqual(policy.authorized_scopes(connection, fingerprint, [run, read]), [read])
        catalog.by_name[read] = Scope(read, 'Withdrawn', 'read', available=False)
        self.assertEqual(policy.authorized_scopes(connection, fingerprint, [run, read]), [])
