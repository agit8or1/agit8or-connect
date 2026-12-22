"""msp-contracts.json: msp-company/1, msp-site/1, msp-contact/1 exports, previews and decisions, and approved members
of msp-* events (docs/profiles/MSP_SHARED_CONTRACTS.md). A new file; no existing vector changes."""
from __future__ import annotations

import os

from ..canonical import canonical_json, sha256_hex
from ..catalog import load_catalog
from ..errors import ConnectError
from .. import msp

NOTICE = 'TEST-ONLY. Synthetic records with example names and documentation values; no keys and no real data.'
CATALOG = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'catalog'))
NEGOTIATED = {'customer-directory': 1, 'msp-company': 1, 'msp-site': 1, 'msp-contact': 1}
SCOPES = ['customers:discover', 'companies:read', 'sites:read', 'contacts:read']
SCOPE = ['operator-1', 'connection-9', 'peer-installation-id']
BINDING = dict(owner_id=SCOPE[0], connection_id=SCOPE[1], peer_installation=SCOPE[2], active=True,
               negotiated=NEGOTIATED, scopes=SCOPES)
ADDRESS = {'lines': ['1 Example Street'], 'city': 'Example City', 'region': None, 'postal_code': 'EX1 1AA',
           'country': 'GB'}
COMPANY = {'id': 'account-7', 'revision': 3, 'code': 'EXAMPLE', 'status': 'active', 'timezone': 'Europe/London',
           'address': ADDRESS, 'business_phone': '+442079460000', 'business_email': 'office@example.com',
           'website': 'https://www.example.com/'}
SITE = {'id': 'site-3', 'customer': 'account-7', 'revision': 2, 'name': 'Head office', 'code': 'HQ',
        'status': 'active', 'timezone': 'Europe/London', 'address': ADDRESS}
CONTACT = {'id': 'ct-9', 'customer': 'account-7', 'revision': 1, 'display_name': 'Example Person', 'site': 'site-3',
           'role': 'site_contact', 'job_title': 'Office manager', 'business_email': 'person@example.com',
           'business_phone': '+442079460001'}


def _code(fn):
    try:
        return None, fn()
    except ConnectError as e:
        return e.code, None


def _key(*parts):
    return sha256_hex(canonical_json(SCOPE + list(parts)))


def _select_cases(c):
    inventory = {'schema': 'msp.endpoint.inventory/1', 'revision': 7, 'observed_at': 1767225600,
                 'device_id': 'device-17', 'removed': False, 'hostname': 'ws-017', 'last_user': 'EXAMPLE\\user17',
                 'agent_version': '1.0.0', 'network': [{'name': 'Ethernet', 'mac': '00:00:5e:00:53:17',
                                                        'addresses': ['192.0.2.17']}]}
    cases = [
        ('msp.endpoint.inventory-1', inventory, ['hostname', 'agent_version']),
        ('msp.endpoint.inventory-1', inventory, ['hostname', 'agent_version', 'last_user', 'network']),
        ('msp.endpoint.inventory-1', inventory, []),
        ('msp.endpoint.inventory-1', dict(inventory, local_admin_password='x'), ['hostname']),
        ('msp.endpoint.inventory-1', inventory, ['device_id']),
        ('msp.endpoint.inventory-1', inventory, ['hostname', 'hostname']),
        ('msp.endpoint.inventory-1', dict(inventory, hostname='ws\u0007017'), ['hostname']),
        ('msp.endpoint.inventory-1', dict(inventory, removed='no'), []),
        ('msp.company-1', COMPANY, ['code', 'address']),
        ('msp.company-1', dict(COMPANY, website='http://www.example.com/'), ['website']),
        ('msp.contact-1', CONTACT, ['role']),
        ('msp.unknown-1', CONTACT, []),
    ]
    out = []
    for schema, data, approved in cases:
        err, result = _code(lambda: msp.select_fields(c, schema, data, approved))
        out.append(dict(schema=schema, data=data, approved=approved, error=err, expect=result))
    return out


def _export_cases(c):
    all_company = ['address', 'business_email', 'business_phone', 'code', 'status', 'timezone', 'website']
    cases = [
        ('company', NEGOTIATED, SCOPES, ['timezone', 'code'], ['account-7'], [COMPANY]),
        ('company', NEGOTIATED, SCOPES, all_company, ['account-7'], [COMPANY]),
        ('company', NEGOTIATED, SCOPES, [], ['account-7'], [{'id': 'account-7', 'revision': 1}]),
        ('site', NEGOTIATED, SCOPES, ['address'], ['account-7'], [SITE]),
        ('contact', NEGOTIATED, SCOPES, ['role', 'business_email'], ['account-7'], [CONTACT]),
        ('contact', NEGOTIATED, SCOPES, [], [], []),
        ('company', NEGOTIATED, SCOPES, [], ['account-8'], [COMPANY]),
        ('site', NEGOTIATED, SCOPES, [], ['account-7'], [SITE, SITE]),
        ('company', NEGOTIATED, ['customers:discover'], [], ['account-7'], [COMPANY]),
        ('company', NEGOTIATED, ['companies:read'], [], ['account-7'], [COMPANY]),
        ('company', dict(NEGOTIATED, **{'msp-company': 2}), SCOPES, [], ['account-7'], [COMPANY]),
        ('company', {'msp-company': 1}, SCOPES, [], ['account-7'], [COMPANY]),
        ('contact', NEGOTIATED, SCOPES, ['private_notes'], ['account-7'], [CONTACT]),
        ('contact', NEGOTIATED, SCOPES, [], ['account-7'], [dict(CONTACT, private_notes='x')]),
        ('site', NEGOTIATED, SCOPES, [], ['account-7'], [dict(SITE, name='')]),
        ('company', NEGOTIATED, SCOPES, [], ['account-7'], [{'id': 'account-7', 'revision': 1}] * 501),
        ('invoice', NEGOTIATED, SCOPES, [], ['account-7'], []),
    ]
    out = []
    for kind, negotiated, scopes, approved, selection, rows in cases:
        err, result = _code(lambda: msp.export_records(c, kind, negotiated, scopes, approved, selection, rows))
        out.append(dict(kind=kind, negotiated=negotiated, scopes=scopes, approved=approved, selection=selection,
                        rows=rows, error=err, expect=result))
    return out


def _links():
    parent = {'local_id': 'company-42', 'local_label': 'Example Company', 'last_label': 'Example Company'}
    same = {'local_id': 'site-local-1', 'revision': 1,
            'local': {'name': 'Head office', 'code': 'HQ', 'address': ADDRESS},
            'last': {'name': 'Head office', 'code': 'HQ', 'address': ADDRESS}}
    return parent, same


def _preview_cases(c):
    parent, link = _links()
    site_response = {'schema': 'msp.site/1', 'fields': ['address', 'code'],
                     'sites': [dict(SITE, revision=2, code='HQ2', unknown_member='dropped')]}
    company_response = {'schema': 'msp.company/1', 'fields': ['code', 'timezone'],
                        'companies': [{'id': 'account-7', 'revision': 3, 'code': 'EXAMPLE',
                                       'timezone': 'Europe/London', 'business_email': 'office@example.com'}]}
    contact_response = {'schema': 'msp.contact/1', 'fields': ['role'],
                        'contacts': [{'id': 'ct-9', 'customer': 'account-9', 'revision': 1,
                                      'display_name': 'Example Person', 'role': 'primary'}]}
    pk, sk = _key('account-7'), _key('site', 'site-3')
    edited = dict(link, local=dict(link['local'], code='LOCAL'))
    cases = [
        ('new site under a linked company', 'site', ['address', 'code'], site_response, {pk: parent}),
        ('site update, no local edit', 'site', ['address', 'code'], site_response, {pk: parent, sk: link}),
        ('site conflict with a local edit', 'site', ['address', 'code'], site_response, {pk: parent, sk: edited}),
        ('stale revision', 'site', ['address', 'code'], site_response, {pk: parent, sk: dict(link, revision=5)}),
        ('equal revision, different data', 'site', ['address', 'code'], site_response,
         {pk: parent, sk: dict(link, revision=2)}),
        ('receiver did not approve code', 'site', ['address'], site_response, {pk: parent, sk: link}),
        ('company never imported through the directory', 'company', ['code', 'timezone'], company_response, {}),
        ('company details for a linked company', 'company', ['code', 'timezone'], company_response, {pk: parent}),
        ('contact under an unlinked company', 'contact', ['role'], contact_response, {pk: parent}),
        ('wrong schema', 'site', [], dict(site_response, schema='msp.company/1'), {}),
        ('unapproved scope on the receiver', 'site', [], site_response, {}),
        ('invalid member value', 'site', ['code'], dict(site_response, sites=[dict(SITE, code='bad code!')]), {}),
    ]
    out = []
    for name, kind, fields, response, links in cases:
        binding = dict(BINDING, fields=fields)
        if name == 'unapproved scope on the receiver':
            binding['scopes'] = ['customers:discover']
        err, result = _code(lambda: msp.preview_records(c, kind, binding, response, links.get))
        out.append(dict(name=name, kind=kind, binding=binding, response=response, links=links, error=err,
                        expect=result))
    return out


def _apply_cases(c):
    parent, link = _links()
    pk, sk = _key('account-7'), _key('site', 'site-3')
    site_response = {'schema': 'msp.site/1', 'fields': ['address', 'code'], 'sites': [dict(SITE, code='HQ2')]}
    company_response = {'schema': 'msp.company/1', 'fields': ['code'],
                        'companies': [{'id': 'account-7', 'revision': 3, 'code': 'EXAMPLE'}]}
    edited = dict(link, local=dict(link['local'], code='LOCAL'))
    binding = dict(BINDING, fields=['address', 'code'])
    company_binding = dict(BINDING, fields=['code'])
    new = {pk: parent}
    upd = {pk: parent, sk: link}
    con = {pk: parent, sk: edited}

    def review(kind, b, response, links):
        return msp.preview_records(c, kind, b, response, links.get)[0]['review']

    cases = [
        ('create a new site', 'site', binding, site_response, new, dict(action='create')),
        ('link a new site to an existing local site, accepting code', 'site', binding, site_response, new,
         dict(action='link', local_id='site-local-1', fields=['code'])),
        ('link without a local id', 'site', binding, site_response, new, dict(action='link', fields=[])),
        ('accept the remote code', 'site', binding, site_response, upd, dict(action='update', fields=['code'])),
        ('update with no field chosen', 'site', binding, site_response, upd, dict(action='update', fields=[])),
        ('update an unchanged field', 'site', binding, site_response, upd, dict(action='update', fields=['address'])),
        ('resolve a conflict for the remote value', 'site', binding, site_response, con,
         dict(action='update', fields=['code'])),
        ('create over an existing link', 'site', binding, site_response, upd, dict(action='create')),
        ('stale review', 'site', binding, site_response, upd, dict(action='update', fields=['code'], review='stale')),
        ('skip', 'site', binding, site_response, new, dict(action='skip', review='anything')),
        ('company details onto the directory-linked company', 'company', company_binding, company_response, new,
         dict(action='link', local_id='company-42', fields=['code'])),
        ('company details onto another company', 'company', company_binding, company_response, new,
         dict(action='link', local_id='company-43', fields=['code'])),
        ('a company is never created here', 'company', company_binding, company_response, new, dict(action='create')),
        ('site without its company', 'site', binding, site_response, {}, dict(action='create')),
    ]
    out = []
    for name, kind, b, response, links, decision in cases:
        decision = dict(decision)
        if 'review' not in decision:
            err, r = _code(lambda: review(kind, b, response, links))
            decision['review'] = r if r is not None else 'none'
        writes = []

        def write(action, row, target, fields):
            writes.append([action, row['id'], target, fields])

        err, result = _code(lambda: msp.apply_record(c, kind, b, response, links.get, decision, write))
        out.append(dict(name=name, kind=kind, binding=b, response=response, links=links, decision=decision,
                        error=err, expect=result, writes=writes))
    return out


def msp_files():
    c = load_catalog(CATALOG)
    return {'msp-contracts.json': {
        'notice': NOTICE,
        'description': 'msp-* helpers (python/agit8or_connect/msp.py): select_fields keeps the required and the '
                       'connection-approved members and validates strictly; export_records serves companies, sites '
                       'and contacts of the directory selection; preview_records and apply_record review imports. '
                       'error is the ConnectError code, or null with the result in expect. lookup(key) reads links.',
        'resources': {k: list(v) for k, v in msp.RESOURCES.items()},
        'sensitive_fields': msp.SENSITIVE_FIELDS,
        'select': _select_cases(c),
        'export': _export_cases(c),
        'preview': _preview_cases(c),
        'apply': _apply_cases(c),
    }}
