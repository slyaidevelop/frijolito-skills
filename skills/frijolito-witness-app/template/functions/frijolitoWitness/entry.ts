import { createClientFromRequest } from 'npm:@base44/sdk';
import { ENDPOINT, receiptBody, since, stampOf } from './witness.js';

// Frijolito app witness. Every 30 minutes: read Base44's own server stamps
// (id, created/updated time, creator id) on the entities you list, and seal
// them as one Frijolito receipt. Only those stamps are sent, never record
// contents. Secrets: FRIJOLITO_API_KEY (free at frijolito.app/keys) and
// FRIJOLITO_WITNESS_ENTITIES (comma list, e.g. "Order,AgentRun").
// Calling it again over the same stamps returns the same receipt.
Deno.serve(async (req) => {
  try {
    const key = Deno.env.get('FRIJOLITO_API_KEY');
    const entities = String(Deno.env.get('FRIJOLITO_WITNESS_ENTITIES') || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!key || !entities.length) return Response.json({ error: 'set FRIJOLITO_API_KEY and FRIJOLITO_WITNESS_ENTITIES' }, { status: 400 });
    const sr = createClientFromRequest(req).asServiceRole;
    const app = Deno.env.get('FRIJOLITO_WITNESS_APP') || Deno.env.get('BASE44_APP_ID') || 'base44-app';
    const from = new Date(Date.now() - 35 * 60_000).toISOString();
    const stamps = [];
    for (const e of entities) {
      const rows = (await sr.entities[e]?.list('-updated_date', 200).catch(() => [])) || [];
      for (const r of rows) { const s = stampOf(e, r); if (s) stamps.push(s); }
    }
    const fresh = since(stamps, from);
    if (!fresh.length) return Response.json({ sealed: null, records: 0 });
    const body = await receiptBody(app, fresh);
    const res = await fetch(ENDPOINT, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}`, 'idempotency-key': body.document_hash }, body: JSON.stringify(body) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) return Response.json({ error: out?.error || 'seal_failed', status: res.status }, { status: 502 });
    return Response.json({ records: fresh.length, sealed: out.receipt_id, verify_url: out.verify_url });
  } catch (error) {
    return Response.json({ error: String(error?.message || error).slice(0, 200) }, { status: 500 });
  }
});
