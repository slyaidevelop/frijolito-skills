// Random piles of receipts. Order must never matter, and a stranger must never change the answer.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkEvent } from '../lib/event.js';
let seed = 20261223; const rnd = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; let t = seed ^ (seed >>> 15); t = Math.imul(t, 2246822519); return ((t ^ (t >>> 13)) >>> 0) / 2 ** 32; };
const pick = (a) => a[Math.floor(rnd() * a.length)]; const often = (p) => rnd() < p; const T = 1e9;
const HOSTS = ['a.example', 'b.example', 'c.example']; let n = 0; const hx = () => (n += 1).toString(16).padStart(64, '0');
const make = (host, prev) => {
  const refs = (p) => (prev.length && often(p) ? Array.from({ length: often(0.8) ? 1 : 2 }, () => (often(0.1) ? { id: 'f'.repeat(64) } : { id: pick(prev).id })) : []);
  const own = prev.filter((x) => x.host === host); const type = pick(['order', 'payment', 'payment', 'request', 'refund', 'cancellation', 'status', 'odd']); const st = type === 'status';
  return { id: hx(), content: hx(), host, key: host, keys_at: host, demo: false, type, time: T + Math.floor(rnd() * 4000), op_id: often(0.3) ? pick(['1', '2', '3']) : null, name: own.length && often(0.03) ? pick(own).name : hx(), digest: !st && often(0.4) ? pick(['d1', 'd2']) : null, facts: !st && often(0.8) ? { amount: pick(['10', '10', '20']), currency: 'USD', ...(often(0.1) ? { status: pick(['void', 'paid', 'odd']) } : {}) } : {}, supersedes: own.length && often(0.15) ? [often(0.4) ? { host, name: pick(own).name } : { id: often(0.2) ? pick(own).content : pick(own).id }] : [], follows: refs(type === 'refund' ? 0.7 : 0.1), about: refs(0.6), told_by: refs(0.05), latest: st ? own.map((x) => x.id) : null, not_understood: [] };
};
const wrap = (s) => ({ signature: 'verified', signed: true, id: s.id, signer: { host: s.host }, statement: s });
const mix = (a) => a.map((x) => [rnd(), x]).sort((x, y) => x[0] - y[0]).map((x) => x[1]);
test('20,000 random piles', () => {
  const seen = {};
  for (let i = 0; i < 20000; i += 1) {
    const pile = []; for (let k = 0; k < 2 + rnd() * 6; k += 1) pile.push(make(pick(HOSTS), pile));
    const o = { expected: HOSTS.slice(0, often(0.5) ? 2 : 3).map((host) => ({ role: host[0], host })), now: T + 5000, ...(often(0.3) ? { asOf: T + Math.floor(rnd() * 4500) } : {}) };
    const mine = pile.filter((s) => o.expected.some((e) => e.host === s.host)); if (!mine.length) continue;
    const a = checkEvent(mine.map(wrap), o); const b = checkEvent(mix(mine).map(wrap), o);
    assert.deepEqual([b.answer, b.current, b.differ.length], [a.answer, a.current, a.differ.length]);
    const crowd = [...pile]; for (let k = 0; k < 3; k += 1) crowd.push(often(0.2) ? { ...pick(mine), host: 'x.example' } : make('x.example', crowd));
    const c = checkEvent(mix([...mine, ...crowd.filter((s) => s.host === 'x.example')]).map(wrap), o);
    assert.deepEqual([c.answer, c.current], [a.answer, a.current]);
    if (a.answer === 'agree') { // nothing from an expected signer may go unmentioned
      const told = new Set([...a.witnesses.flatMap((w) => [w.says, ...(w.later ?? []), ...(w.also ?? [])].map((s) => s?.content)), ...a.left_over.map((l) => mine.find((s) => s.id === l.id)?.content), ...a.findings.flatMap((f) => f.ids).map((id) => mine.find((s) => s.id === id)?.content)]);
      const gone = new Set(mine.flatMap((s) => s.supersedes.flatMap((r) => mine.filter((x) => x.host === s.host && (r.id ? [x.id, x.content].includes(r.id) : x.name === r.name)).map((x) => x.id))));
      for (const s of mine) if (s.type !== 'status' && !gone.has(s.id)) assert.ok(told.has(s.content), JSON.stringify(s));
    }
    seen[a.answer] = (seen[a.answer] ?? 0) + 1;
  }
  assert.ok(seen.agree > 20 && seen.disagree > 20, JSON.stringify(seen));
});
