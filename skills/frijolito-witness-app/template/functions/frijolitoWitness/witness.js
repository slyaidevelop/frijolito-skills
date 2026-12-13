// Frijolito app witness: pure helpers (no network). Shared by the function and its tests.
export const ENDPOINT = 'https://frijolito.app/api/functions/notarize_moment';
export const MAX_POINTERS = 20;

export async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Stable JSON: sorted keys, so the same stamps always hash the same.
export function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

/** Only Base44's own server fields. Record contents never leave the app. */
export function stampOf(entity, row) {
  if (!row || typeof row.id !== 'string' || typeof row.created_date !== 'string') return null;
  return { entity, id: row.id, created_date: row.created_date, updated_date: String(row.updated_date || row.created_date), created_by_id: String(row.created_by_id || '') };
}

export const since = (stamps, iso) => stamps.filter((s) => s.updated_date > iso).sort((a, b) => a.updated_date.localeCompare(b.updated_date));

export async function receiptBody(app, stamps) {
  const pointers = [];
  for (const s of stamps.slice(0, MAX_POINTERS)) pointers.push({ type: 'base44_record', ref: `base44:record/${s.entity}/${s.id}`, sha256: await sha256Hex(canonical(s)) });
  const last = stamps[stamps.length - 1].updated_date;
  return {
    moment_label: `${app}: Base44 recorded ${stamps.length} record${stamps.length === 1 ? '' : 's'} up to ${last}`.slice(0, 200),
    parties: [{ label: app.slice(0, 120), role: 'app' }, { label: 'Base44', role: 'platform' }, { label: 'Frijolito', role: 'witness' }],
    document_hash: await sha256Hex(canonical(stamps)),
    witness_model: 'frijolito-app-witness',
    external_ref: `app-witness:${app}:${last}`.slice(0, 200),
    evidence_pointers: pointers,
  };
}
