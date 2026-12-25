/**
 * msp-company/1, msp-site/1, msp-contact/1 and approved members of msp-* events
 * (docs/profiles/MSP_SHARED_CONTRACTS.md). Records are informational: nothing here grants access, matches by name,
 * deletes, merges or starts a remote action. Supply live authorization, the connection's approved fields and only
 * rows the administrator selected for this peer.
 */
import { canonicalJson, sha256Hex, ConnectError } from './index.ts';
import { schemaErrors, stripUnknown } from './catalog.ts';
import type { Catalog } from './catalog.ts';

type Obj = Record<string, any>;
export type MspKind = 'company' | 'site' | 'contact';
export const MSP_DIRECTORY_EXTENSION = 'customer-directory';
export const MSP_DIRECTORY_SCOPE = 'customers:discover';
export const MSP_MAX_RECORDS = 500;
/** kind: [extension, scope, catalog schema, wire schema, list member] */
export const MSP_RESOURCES: Record<MspKind, readonly [string, string, string, string, string]> = {
  company: ['msp-company', 'companies:read', 'msp.company-1', 'msp.company/1', 'companies'],
  site: ['msp-site', 'sites:read', 'msp.site-1', 'msp.site/1', 'sites'],
  contact: ['msp-contact', 'contacts:read', 'msp.contact-1', 'msp.contact/1', 'contacts'],
};
/** Never preselected; each needs its own approval (and step-up) on the sending side. */
export const MSP_SENSITIVE_FIELDS: Record<string, string[]> = {
  'msp.contact-1': ['business_email', 'business_phone'],
  'msp.endpoint.inventory-1': ['last_user', 'network'],
};
const KEYS = ['id', 'customer', 'revision'];
const hash = (v: unknown[]) => sha256Hex(canonicalJson(v));
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const bad = (code: string, msg: string, status = 400) => new ConnectError(code, msg, status);

function badText(v: unknown): boolean {
  if (typeof v === 'string') return /[\x00-\x1f\x7f\ud800-\udfff]/u.test(v);
  if (Array.isArray(v)) return v.some(badText);
  if (isObj(v)) return Object.entries(v).some(([k, x]) => badText(k) || badText(x));
  return false;
}

function schemaOf(catalog: Catalog, name: string): Obj {
  const s = catalog.schemas[name];
  if (!isObj(s)) throw bad('invalid_request', 'unknown msp schema');
  return s;
}

function approvedFields(schema: Obj, approved: unknown): string[] {
  const required: string[] = schema.required ?? [];
  const optional = Object.keys(schema.properties).filter((k) => !required.includes(k));
  if (!Array.isArray(approved) || new Set(approved).size !== approved.length ||
      !approved.every((f) => typeof f === 'string' && optional.includes(f)))
    throw bad('invalid_request', 'invalid field approval');
  return approved as string[];
}

/** Keep the required members and those approved for this connection, then validate strictly. */
export function selectFields(catalog: Catalog, schemaName: string, data: unknown, approved: string[]): Obj {
  const schema = schemaOf(catalog, schemaName);
  approvedFields(schema, approved);
  if (!isObj(data) || Object.keys(data).some((k) => !Object.prototype.hasOwnProperty.call(schema.properties, k)))
    throw bad('invalid_request', 'undeclared member');
  const required: string[] = schema.required ?? [];
  const out: Obj = {};
  for (const [k, v] of Object.entries(data)) if (required.includes(k) || approved.includes(k)) out[k] = v;
  if (schemaErrors(schema, out, catalog.schemas).length || badText(out)) throw bad('invalid_request', 'invalid record');
  return out;
}

function resource(kind: string) {
  if (!Object.prototype.hasOwnProperty.call(MSP_RESOURCES, kind)) throw bad('invalid_request', 'unknown msp resource');
  return MSP_RESOURCES[kind as MspKind];
}

function available(kind: string, negotiated: unknown, scopes: unknown) {
  const [ext, scope] = resource(kind);
  const ok = isObj(negotiated) && Array.isArray(scopes) &&
    [[ext, scope], [MSP_DIRECTORY_EXTENSION, MSP_DIRECTORY_SCOPE]].every(([n, s]) => negotiated[n] === 1 && scopes.includes(s));
  if (!ok) throw bad('insufficient_scope', 'msp records unavailable', 403);
}

const parentOf = (kind: string, row: Obj): string => (kind === 'company' ? row.id : row.customer);

/** Serve GET {api_base}/companies, /sites or /contacts after DPoP authentication and live connection checks. */
export function exportMspRecords(catalog: Catalog, kind: MspKind, negotiated: Record<string, number>, scopes: string[],
    approved: string[], selection: string[], rows: unknown) {
  available(kind, negotiated, scopes);
  const [, , schemaName, wire, member] = resource(kind);
  approvedFields(schemaOf(catalog, schemaName), approved);
  if (!Array.isArray(selection) || !selection.every((s) => typeof s === 'string'))
    throw bad('invalid_request', 'invalid directory selection');
  if (!Array.isArray(rows) || rows.length > MSP_MAX_RECORDS)
    throw bad('invalid_request', `expected at most ${MSP_MAX_RECORDS} records`);
  const seen = new Set<string>();
  const out = rows.map((row) => {
    const clean = selectFields(catalog, schemaName, row, approved);
    if (!selection.includes(parentOf(kind, clean))) throw bad('invalid_request', 'record outside the directory selection');
    if (seen.has(clean.id)) throw bad('invalid_request', 'duplicate record id');
    seen.add(clean.id);
    return clean;
  });
  return { schema: wire, fields: [...approved].sort(), [member]: out };
}

export type MspBinding = { owner_id: string; connection_id: string; peer_installation: string; active: boolean;
  negotiated: Record<string, number>; scopes: string[]; fields: string[] };
export type MspLink = { local_id: string; revision: number; local: Obj; last: Obj };
export type MspLookup = (key: string) => Promise<Obj | null>;
export type MspPlanRow = { id: string; parent: string; revision: number; key: string; parent_key: string; action: string;
  local_id: string | null; parent_local_id: string | null; changes: { field: string; remote: unknown; state: string }[];
  review: string };

function planRows(catalog: Catalog, kind: MspKind, b: MspBinding, response: unknown) {
  const scope = [b?.owner_id, b?.connection_id, b?.peer_installation];
  if (b?.active !== true || !scope.every((v) => typeof v === 'string' && v.length))
    throw bad('invalid_request', 'inactive msp connection', 403);
  available(kind, b.negotiated, b.scopes);
  const [, , schemaName, wire, member] = resource(kind);
  const schema = schemaOf(catalog, schemaName);
  const approved = approvedFields(schema, b.fields);
  if (!isObj(response) || response.schema !== wire) throw bad('invalid_request', 'invalid msp response');
  const rows = response[member];
  if (!Array.isArray(rows) || rows.length > MSP_MAX_RECORDS)
    throw bad('invalid_request', `expected at most ${MSP_MAX_RECORDS} records`);
  const seen = new Set<string>();
  const out = rows.map((row) => {
    const clean = selectFields(catalog, schemaName, stripUnknown(schema, row, catalog.schemas), approved);
    if (seen.has(clean.id)) throw bad('invalid_request', 'duplicate record id');
    seen.add(clean.id);
    return clean;
  });
  return { scope: scope as string[], rows: out };
}

/** lookup(parentKey) returns the customer-directory link or null; lookup(key) the record link or null. */
export async function previewMspRecords(catalog: Catalog, kind: MspKind, b: MspBinding, response: unknown,
    lookup: MspLookup): Promise<MspPlanRow[]> {
  const { scope, rows } = planRows(catalog, kind, b, response);
  const plan: MspPlanRow[] = [];
  for (const row of rows) {
    const key = hash([...scope, kind, row.id]);
    const parentKey = hash([...scope, parentOf(kind, row)]);
    const parent = await lookup(parentKey);
    const link = (await lookup(key)) as MspLink | null;
    const fields = Object.keys(row).filter((k) => !KEYS.includes(k)).sort();
    const local = (f: string) => (link && isObj(link.local) ? link.local[f] ?? null : null);
    const last = (f: string) => (link && isObj(link.last) ? link.last[f] ?? null : null);
    const changes = fields.map((field) => {
      const remote = canonicalJson(row[field]);
      const state = !link ? 'new' : remote === canonicalJson(local(field)) ? 'unchanged'
        : canonicalJson(local(field)) === canonicalJson(last(field)) ? 'update' : 'conflict';
      return { field, remote: row[field], state };
    });
    const states = new Set(changes.map((c) => c.state));
    const action = !parent ? 'needs_parent' : !link ? 'new' : row.revision < link.revision ? 'stale'
      : states.has('conflict') || (row.revision === link.revision && states.has('update')) ? 'conflict'
      : states.has('update') ? 'update' : 'unchanged';
    const summary = link ? [link.local_id, link.revision, fields.map((f) => [f, local(f), last(f)])] : null;
    const parentId = parent ? (parent.local_id as string) : null;
    plan.push({ id: row.id, parent: parentOf(kind, row), revision: row.revision, key, parent_key: parentKey, action,
      local_id: link ? link.local_id : null, parent_local_id: parentId, changes,
      review: hash([key, parentKey, parentId, row, summary]) });
  }
  return plan;
}

/** Run under host lock. write persists the record, its link and the audit entry in one transaction. */
export async function applyMspRecord(catalog: Catalog, kind: MspKind, b: MspBinding, response: unknown, lookup: MspLookup,
    decision: { action: string; review?: string; local_id?: string; fields?: string[] },
    write: (action: string, row: MspPlanRow, target: string | null, fields: string[]) => Promise<void>) {
  if (!isObj(decision)) throw bad('invalid_request', 'invalid decision');
  const action = decision.action;
  const chosen: unknown = decision.fields ?? [];
  if (action === 'skip') return 'skipped';
  for (const row of await previewMspRecords(catalog, kind, b, response, lookup)) {
    if (row.review !== decision.review) continue;
    const changed = row.changes.filter((c) => c.state !== 'unchanged').map((c) => c.field);
    const valid = Array.isArray(chosen) && new Set(chosen).size === chosen.length &&
      chosen.every((f) => typeof f === 'string' && changed.includes(f));
    const target = decision.local_id;
    if (action === 'create' && row.action === 'new' && kind !== 'company') {
      await write('create', row, null, changed);
      return 'applied';
    }
    if (action === 'link' && row.action === 'new' && valid && typeof target === 'string' && target &&
        (kind !== 'company' || target === row.parent_local_id)) {
      await write('link', row, target, chosen as string[]);
      return 'applied';
    }
    if (action === 'update' && (row.action === 'update' || row.action === 'conflict') && valid && (chosen as string[]).length) {
      await write('update', row, row.local_id, chosen as string[]);
      return 'applied';
    }
  }
  throw bad('conflict', 'refresh msp preview', 409);
}
