"""msp-company/1, msp-site/1, msp-contact/1 and approved members of msp-* events (docs/profiles/MSP_SHARED_CONTRACTS.md).

Records are informational. Nothing here grants access, matches by name, deletes, merges or starts a remote action.
Pass live authorization, the connection's approved fields and only rows the administrator selected for this peer.
"""
from .canonical import canonical_json, sha256_hex
from .catalog import schema_errors, strip_unknown
from .errors import ConnectError

DIRECTORY_EXTENSION = 'customer-directory'
DIRECTORY_SCOPE = 'customers:discover'
MAX_RECORDS = 500
# kind: (extension, scope, catalog schema, wire schema, list member)
RESOURCES = {
    'company': ('msp-company', 'companies:read', 'msp.company-1', 'msp.company/1', 'companies'),
    'site': ('msp-site', 'sites:read', 'msp.site-1', 'msp.site/1', 'sites'),
    'contact': ('msp-contact', 'contacts:read', 'msp.contact-1', 'msp.contact/1', 'contacts'),
}
# Never preselected; each needs its own approval (and step-up) on the sending side.
SENSITIVE_FIELDS = {
    'msp.contact-1': ['business_email', 'business_phone'],
    'msp.endpoint.inventory-1': ['last_user', 'network'],
}
_KEYS = ('id', 'customer', 'revision')


def _hash(parts):
    return sha256_hex(canonical_json(parts))


def _bad_text(value):
    if isinstance(value, str):
        return any(ord(c) < 32 or ord(c) == 127 or 0xd800 <= ord(c) <= 0xdfff for c in value)
    if isinstance(value, list):
        return any(_bad_text(v) for v in value)
    if isinstance(value, dict):
        return any(_bad_text(k) or _bad_text(v) for k, v in value.items())
    return False


def _schema(catalog, name):
    schema = catalog.schemas.get(name)
    if not isinstance(schema, dict):
        raise ConnectError('invalid_request', 'unknown msp schema')
    return schema


def _approved(schema, approved):
    optional = [k for k in schema['properties'] if k not in schema.get('required', [])]
    if (not isinstance(approved, list) or len(set(approved)) != len(approved)
            or not all(isinstance(f, str) and f in optional for f in approved)):
        raise ConnectError('invalid_request', 'invalid field approval')
    return approved


def select_fields(catalog, schema_name, data, approved):
    """Keep the required members and the members approved for this connection, then validate strictly.
    A sender passes its local record; a receiver passes data already cleaned by the catalog."""
    schema = _schema(catalog, schema_name)
    approved = _approved(schema, approved)
    if not isinstance(data, dict) or any(k not in schema['properties'] for k in data):
        raise ConnectError('invalid_request', 'undeclared member')
    required = schema.get('required', [])
    out = {k: v for k, v in data.items() if k in required or k in approved}
    if schema_errors(schema, out, catalog.schemas) or _bad_text(out):
        raise ConnectError('invalid_request', 'invalid record')
    return out


def _resource(kind):
    if kind not in RESOURCES:
        raise ConnectError('invalid_request', 'unknown msp resource')
    return RESOURCES[kind]


def _available(kind, negotiated, scopes):
    ext, scope = _resource(kind)[:2]
    ok = isinstance(negotiated, dict) and isinstance(scopes, (list, tuple, set))
    for name, need in ((ext, scope), (DIRECTORY_EXTENSION, DIRECTORY_SCOPE)):
        v = negotiated.get(name) if ok else None
        ok = ok and type(v) is int and v == 1 and need in scopes
    if not ok:
        raise ConnectError('insufficient_scope', 'msp records unavailable', 403)


def _parent(kind, row):
    return row['id'] if kind == 'company' else row['customer']


def export_records(catalog, kind, negotiated, scopes, approved, selection, rows):
    """Serve GET {api_base}/companies, /sites or /contacts after DPoP authentication and live connection checks.
    `selection` is this connection's customer-directory selection; every row must belong to it."""
    _available(kind, negotiated, scopes)
    _, _, schema_name, wire, member = _resource(kind)
    _approved(_schema(catalog, schema_name), approved)
    if not isinstance(selection, list) or not all(isinstance(s, str) for s in selection):
        raise ConnectError('invalid_request', 'invalid directory selection')
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
        raise ConnectError('invalid_request', f'expected at most {MAX_RECORDS} records')
    seen, out = set(), []
    for row in rows:
        clean = select_fields(catalog, schema_name, row, approved)
        if _parent(kind, clean) not in selection:
            raise ConnectError('invalid_request', 'record outside the directory selection')
        if clean['id'] in seen:
            raise ConnectError('invalid_request', 'duplicate record id')
        seen.add(clean['id'])
        out.append(clean)
    return {'schema': wire, 'fields': sorted(approved), member: out}


def _plan_rows(catalog, kind, binding, response):
    scope = [binding.get(k) for k in ('owner_id', 'connection_id', 'peer_installation')]
    if binding.get('active') is not True or not all(isinstance(v, str) and v for v in scope):
        raise ConnectError('invalid_request', 'inactive msp connection', 403)
    _available(kind, binding.get('negotiated'), binding.get('scopes'))
    _, _, schema_name, wire, member = _resource(kind)
    schema = _schema(catalog, schema_name)
    approved = _approved(schema, binding.get('fields'))
    if not isinstance(response, dict) or response.get('schema') != wire:
        raise ConnectError('invalid_request', 'invalid msp response')
    rows = response.get(member)
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
        raise ConnectError('invalid_request', f'expected at most {MAX_RECORDS} records')
    seen, out = set(), []
    for row in rows:
        clean = select_fields(catalog, schema_name, strip_unknown(schema, row, catalog.schemas), approved)
        if clean['id'] in seen:
            raise ConnectError('invalid_request', 'duplicate record id')
        seen.add(clean['id'])
        out.append(clean)
    return scope, out


def preview_records(catalog, kind, binding, response, lookup):
    """lookup(parent_key) returns the customer-directory link (local_id, ...) or None. lookup(key) returns the
    record link: local_id, revision, local (current local values) and last (values last applied), or None.
    Nothing is matched by name: a new row is linked only by an administrator's explicit choice."""
    scope, rows = _plan_rows(catalog, kind, binding, response)
    plan = []
    for row in rows:
        key = _hash(scope + [kind, row['id']])
        parent_key = _hash(scope + [_parent(kind, row)])
        parent, link = lookup(parent_key), lookup(key)
        fields = sorted(k for k in row if k not in _KEYS)
        local = link.get('local') if link is not None and isinstance(link.get('local'), dict) else {}
        last = link.get('last') if link is not None and isinstance(link.get('last'), dict) else {}
        changes = []
        for f in fields:
            remote = canonical_json(row[f])
            if link is None:
                state = 'new'
            elif remote == canonical_json(local.get(f)):
                state = 'unchanged'
            elif canonical_json(local.get(f)) == canonical_json(last.get(f)):
                state = 'update'
            else:
                state = 'conflict'
            changes.append({'field': f, 'remote': row[f], 'state': state})
        states = {c['state'] for c in changes}
        if parent is None:
            action = 'needs_parent'
        elif link is None:
            action = 'new'
        elif row['revision'] < link['revision']:
            action = 'stale'
        elif 'conflict' in states or (row['revision'] == link['revision'] and 'update' in states):
            action = 'conflict'
        elif 'update' in states:
            action = 'update'
        else:
            action = 'unchanged'
        summary = None if link is None else [link['local_id'], link['revision'],
                                             [[f, local.get(f), last.get(f)] for f in fields]]
        parent_id = parent['local_id'] if parent is not None else None
        plan.append({'id': row['id'], 'parent': _parent(kind, row), 'revision': row['revision'], 'key': key,
                     'parent_key': parent_key, 'action': action, 'local_id': link['local_id'] if link else None,
                     'parent_local_id': parent_id, 'changes': changes,
                     'review': _hash([key, parent_key, parent_id, row, summary])})
    return plan


def apply_record(catalog, kind, binding, response, lookup, decision, write):
    """Under host lock, recheck one administrator decision: create, link, update (chosen fields) or skip.
    write(action, row, target, fields) persists the record, its link and the audit entry in one transaction."""
    if not isinstance(decision, dict):
        raise ConnectError('invalid_request', 'invalid decision')
    action, chosen = decision.get('action'), decision.get('fields', [])
    if action == 'skip':
        return 'skipped'
    for row in preview_records(catalog, kind, binding, response, lookup):
        if row['review'] != decision.get('review'):
            continue
        changed = [c['field'] for c in row['changes'] if c['state'] != 'unchanged']
        valid = (isinstance(chosen, list) and len(set(chosen)) == len(chosen)
                 and all(isinstance(f, str) and f in changed for f in chosen))
        target = decision.get('local_id')
        if action == 'create' and row['action'] == 'new' and kind != 'company':
            write('create', row, None, changed)
            return 'applied'
        if (action == 'link' and row['action'] == 'new' and valid and isinstance(target, str) and target
                and (kind != 'company' or target == row['parent_local_id'])):
            write('link', row, target, chosen)
            return 'applied'
        if action == 'update' and row['action'] in ('update', 'conflict') and valid and chosen:
            write('update', row, row['local_id'], chosen)
            return 'applied'
    raise ConnectError('conflict', 'refresh msp preview', 409)
