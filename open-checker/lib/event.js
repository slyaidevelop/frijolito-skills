// Many witnesses, one event. Each receipt was checked on its own first. This file only decides
// which ones talk about the same thing, who hasn't spoken, where they disagree, and what each
// signer's latest word is as of a stated time. It never picks a winner and never votes.
// Rule for every doubt: say less. "agree" is only for a pile with nothing left over.
import { hostOf, lookalike, parentOf } from './names.js';

const DAY = 86400;
export const MAX_RECEIPTS = 500;
// What each kind of receipt is word of. Anything not on this list is shown, and never counts as a yes.
const KINDS = {
  approval: 'wants', request: 'wants',
  order: 'sold', sale: 'sold', operation: 'sold',
  payment: 'paid', capture: 'paid',
  refund: 'back', chargeback: 'back', return: 'back', reversal: 'back',
  cancellation: 'off', void: 'off',
  delivery: 'note', 'notary record': 'note',
};
const DONE = ['accepted', 'approved', 'authorized', 'captured', 'completed', 'confirmed', 'delivered', 'paid', 'settled', 'shipped'];
const YES = { wants: ['accepted', 'approved', 'confirmed', 'requested'], sold: DONE, paid: DONE, back: ['accepted', 'completed', 'confirmed', 'paid', 'settled'], off: ['accepted', 'completed', 'confirmed'], note: DONE };
const NO = ['void', 'declined', 'failed', 'rejected', 'refused', 'cancelled', 'canceled', 'expired', 'reversed'];
const word = (t) => (t ?? '').normalize('NFKC').toLowerCase().trim();
// A signer's own word, given instead of a type, is shown and never guessed at.
const kindOf = (s) => (s.step ? 'unclear' : Object.hasOwn(KINDS, word(s.type)) ? KINDS[word(s.type)] : 'unclear');
const stand = (s) => { const v = word(s.facts.status); const k = kindOf(s); return k === 'unclear' ? 'unclear' : v === '' || YES[k].includes(v) ? 'stands' : NO.includes(v) ? 'fell' : 'unclear'; };

// Amounts are compared as exact digits, never as floating point.
const units = (a) => { const [i, f = ''] = a.split('.'); return BigInt(i + f.padEnd(8, '0')); };
const written = (n) => { const s = String(n).padStart(9, '0'); return `${s.slice(0, -8)}.${s.slice(-8).replace(/0+$/, '').padEnd(2, '0')}`; };
const money = (f) => (f.amount ? `${f.amount} ${f.currency}` : null);
const words = (t) => word(t).replace(/\s+/g, ' ');
const push = (map, k, v) => { if (map.has(k)) map.get(k).push(v); else map.set(k, [v]); };
const union = (n) => { const p = [...Array(n).keys()]; const find = (i) => { while (p[i] !== i) i = p[i] = p[p[i]]; return i; }; return { find, join: (a, b) => { p[find(a)] = find(b); } }; };

/**
 * results   what checkReceipt (or checkFrijolito) returned, in any order
 * expected  [{ role, host }]: who YOU expect to hear from. Never take this from the receipts.
 * asOf      seconds. The moment you are asking about. Leave out for "now"
 * now       seconds. The real time, used to catch receipts from the future
 * freshFor  how old a signer's own "this is my latest" may be and still count. Default one hour
 * anchor    a receipt fingerprint (hex), when the receipts cover more than one event
 */
export function checkEvent(results, { expected = [], asOf, now = Math.floor(Date.now() / 1000), freshFor = 3600, skew = 300, anchor, demo = false, local = [] } = {}) {
  if (results.length > MAX_RECEIPTS) throw new Error(`Too many receipts at once. The limit is ${MAX_RECEIPTS}.`);
  const past = asOf !== undefined;
  const cut = past ? asOf : now + skew;
  asOf ??= now;
  const wanted = expected.map((e) => ({ role: e.role, host: hostOf(e.host, local) }));
  if (new Set(wanted.map((w) => w.host)).size !== wanted.length) throw new Error('Two expected witnesses share one address. One address is one voice.');
  const roleOf = (h) => wanted.find((w) => w.host === h)?.role ?? null;
  const who = (h) => roleOf(h) ?? h;
  const counts = (h) => !wanted.length || !!roleOf(h);
  const findings = [];
  const say = (kind, text, list = []) => { if (!findings.some((f) => f.kind === kind && f.text === text)) findings.push({ kind, text, ids: [...new Set(list.map((s) => s.id ?? s))] }); };
  const ofLine = (s) => [s.step ?? s.type, money(s.facts)].filter(Boolean).join(' ');

  // 1. Only verified receipts take part. The same content signed twice by one signer is one receipt.
  const set = new Map(); const byId = new Map(); const problems = []; let copies = 0;
  for (const r of results) {
    const s = r.statement;
    if (r.signature !== 'verified' || !s) { problems.push({ id: r.id ?? null, host: r.signer?.host ?? r.claims ?? null, code: r.code, why: r.why, signature: r.signature, claimed: !r.signed }); continue; }
    if (s.demo && !demo) { problems.push({ id: s.id, host: s.host, code: 'demo', why: 'It is marked as a demo, so it does not count.', signature: 'verified' }); continue; }
    const k = `${s.host} ${s.content}`;
    const first = set.get(k);
    if (first) { copies += 1; if (first.id !== s.id) push(byId, s.id, first); } else { set.set(k, s); push(byId, s.id, s); }
  }
  if (copies) say('copy', `${copies} ${copies === 1 ? 'receipt is a copy' : 'receipts are copies'} of another one here. A copy adds nothing.`);
  // A link may name what was signed (one receipt, one fingerprint) or the content alone, which is what a Frijolito-style ID is made from.
  for (const s of set.values()) if (s.content !== s.id && !(byId.get(s.content) ?? []).includes(s)) push(byId, s.content, s);
  let all = [...set.values()].sort((a, b) => a.time - b.time || (a.host + a.content < b.host + b.content ? -1 : 1));
  const refuse = (s, code, why) => { problems.push({ id: s.id, host: s.host, code, why, signature: 'verified' }); };
  const future = all.filter((s) => s.time > now + skew);
  for (const s of future) refuse(s, 'from_the_future', 'It is dated in the future.');
  all = all.filter((s) => !future.includes(s));

  // 2. Which receipts does a link mean? Prefer the author's own, then the witnesses you expect.
  // The same unsigned-for content at two addresses matches both: a copy must not hide the original.
  const byOp = new Map(); const byName = new Map();
  for (const s of all) { if (s.op_id !== null) push(byOp, JSON.stringify([s.host, s.op_id]), s); if (s.name) push(byName, JSON.stringify([s.host, s.name]), s); }
  const pickFrom = (hit, mine) => {
    const own = hit.filter((s) => s.host === mine);
    return own.length ? own : wanted.length ? hit.filter((s) => roleOf(s.host)) : hit;
  };
  const ghostKey = (mine, r) => (r.id ? `${mine} ${r.id}` : r.name ? `${mine} ${JSON.stringify(r.name)}` : null);
  const before = (s, list) => [...s.supersedes, ...s.follows].flatMap((r) => (r.id ? byId.get(r.id) ?? [] : r.op_id !== undefined ? (r.host === s.host && r.op_id === s.op_id ? list : []) : byName.get(JSON.stringify([r.host, r.name])) ?? [])).filter((t) => t !== s && list.includes(t));
  const held = (ref, mine) => {
    if (ref.op_id === undefined) return pickFrom(ref.id ? byId.get(ref.id) ?? [] : ref.name ? byName.get(JSON.stringify([ref.host, ref.name])) ?? [] : [], mine);
    // An order number means the order itself, not the refunds that came after it.
    const list = byOp.get(JSON.stringify([ref.host, ref.op_id])) ?? []; const first = list.filter((s) => !s.follows.length || !before({ ...s, supersedes: [] }, list).length);
    return pickFrom(first.length ? first : list, mine);
  };

  // 3. One operation number, one story. A refund or a correction may keep the number when it names the receipt it
  // comes after. Two receipts under one number that don't name each other contradict: neither may be believed.
  // The same goes for two different receipts under one ID, linked or not.
  const loose = (list) => {
    const start = list.filter((s) => !before(s, list).length);
    // One that names an earlier receipt we don't have isn't proof of a contradiction. The missing one is reported.
    const roots = start.filter((s) => ![...s.supersedes, ...s.follows].some((r) => !held(r, s.host).some((t) => t !== s)));
    return roots.length > 1 || !start.length;
  };
  const clashes = [];
  for (const [map, code, test, what] of [[byName, 'id_reused', (l) => l.length > 1, 'ID'], [byOp, 'number_reused', (l) => l.length > 1 && loose(l), 'operation number']]) for (const list of map.values()) {
    const then = list.filter((s) => s.time <= cut);
    if (test(then)) clashes.push(Object.assign(then, { code, what }));
    else if (test(list)) say('later_contradiction', `After the time you asked about, ${who(list[0].host)} signed a different receipt under the same ${what}.`, list);
  }
  const clashing = new Set();
  for (const list of clashes) for (const s of list) { if (!clashing.has(s)) refuse(s, list.code, list.code === 'id_reused' ? 'The same signer gave this ID to a different receipt.' : "The same signer used this operation number for a different receipt, and neither names the other."); clashing.add(s); }

  // A receipt that names another's fingerprint was signed after it, whatever the clocks say.
  for (const s of all) for (const r of [...s.supersedes, ...s.follows, ...s.about, ...s.told_by]) if (r.id) for (const t of held(r, s.host)) if (t !== s && t.time > s.time + skew) {
    say('clock', t.host === s.host ? `${who(s.host)} dated a receipt earlier than one of its own that it already names, so its clock can't be right.` : `${who(s.host)} names a receipt from ${who(t.host)} that is dated later than its own. One of those two clocks is wrong.`, [s, t]);
  }
  // Only a signer's own receipts may move its own date: another signer's clock is not proof against it.
  const dated = (s, seen = new Set()) => { if (seen.has(s)) return s.time; seen.add(s); return Math.max(s.time, ...[...s.supersedes, ...s.follows, ...s.about].filter((r) => r.id).flatMap((r) => held(r, s.host)).filter((t) => t.host === s.host && t !== s).map((t) => dated(t, seen))); };
  const later = all.filter((s) => dated(s) > cut);
  all = all.filter((s) => !later.includes(s) && !clashing.has(s));
  const here = new Set(all);
  const allStatus = all.filter((s) => s.type === 'status');
  const goneStatus = new Set(allStatus.flatMap((s) => s.supersedes.flatMap((r) => held(r, s.host)).filter((t) => t.host === s.host && t !== s)));
  const status = allStatus.filter((s) => !goneStatus.has(s));
  const nodes = all.filter((s) => s.type !== 'status');
  const at = new Map(nodes.map((s, i) => [s, i]));

  // 4. Corrections. Only the same signer can replace its own receipt.
  const line = union(nodes.length); const replacedBy = new Map(); const ghosts = new Map();
  for (const s of nodes) for (const r of s.supersedes) {
    const hit = (r.id ? byId.get(r.id) ?? [] : held(r, s.host)).filter((t) => t !== s);
    const old = hit.find((t) => t.host === s.host);
    if (old && at.has(old)) { push(replacedBy, old, s); line.join(at.get(old), at.get(s)); continue; }
    if (!old && hit.length) { say('not_theirs', `${who(s.host)} tried to replace a receipt signed by ${who(hit[0].host)}. Only ${who(hit[0].host)} can do that, so it was ignored.`, [s, hit[0]]); continue; }
    say('missing_earlier', `${who(s.host)} corrects an earlier receipt that isn't here.`, [s]);
    if (ghostKey(s.host, r)) push(ghosts, ghostKey(s.host, r), s); // its own later links to the missing one land on this correction
  }
  for (const list of ghosts.values()) for (const s of list.slice(1)) line.join(at.get(s), at.get(list[0]));
  const lines = new Map(); nodes.forEach((s, i) => push(lines, line.find(i), s));
  const L = [...lines.values()].map((list) => {
    const heads = list.filter((s) => !replacedBy.has(s));
    // Only the latest version's links count. A correction that carries none keeps the whole set before it.
    const linked = [...heads, ...[...list].reverse()].find((s) => s.about.length || s.follows.length || s.digest) ?? list[0];
    const l = { host: list[0].host, all: list, heads: heads.length ? heads : list, about: linked.about, follows: linked.follows, digest: linked.digest };
    l.split = l.heads.length !== 1; l.head = l.heads[0]; l.kind = kindOf(l.head); l.is = stand(l.head);
    l.after = ['back', 'off'].includes(l.kind);
    return l;
  });
  const lineOf = new Map(); L.forEach((l, i) => l.all.forEach((s) => lineOf.set(s, i)));
  const aims = (ref, mine) => {
    const hit = held(ref, mine).filter((s) => here.has(s) && lineOf.has(s)).map((s) => lineOf.get(s));
    if (hit.length > 8) return []; // one link that fits a crowd says nothing
    if (hit.length || !ghostKey(mine, ref)) return [...new Set(hit)];
    return [...new Set((ghosts.get(ghostKey(mine, ref)) ?? []).map((s) => lineOf.get(s)))];
  };

  // 5. Which of them talk about the same event? Every link is something a signer signed.
  // Each link belongs to the line that signed it. A shared request is a point both sides link to.
  const N = L.length; const links = L.map(() => []); const lost = new Set(); const points = new Map(); const vague = new Set();
  L.forEach((l, i) => {
    for (const [refs, how] of [[l.about, 'names its receipt'], [l.follows, 'follows it']]) for (const r of refs) {
      const hit = aims(r, l.host);
      if (!hit.length && !r.soft) { lost.add(i); say('missing_target', `${who(l.host)} points to a receipt that isn't here, or that can't be used.`, [l.head]); }
      for (const j of hit) if (j !== i) links[i].push({ to: j, how: r.op_id !== undefined ? 'names its order' : how });
    }
    if (l.digest && !l.after && counts(l.host)) { if (!points.has(l.digest)) points.set(l.digest, { at: N + points.size, by: [] }); points.get(l.digest).by.push(i); }
  });
  for (const p of points.values()) {
    const perHost = new Map(); for (const i of p.by) push(perHost, L[i].host, i);
    // Asking twice with one request is a retry. Selling twice for one request leaves that signer's link useless.
    for (const v of perHost.values()) if (v.length > 1 && perHost.size > 1 && v.some((i) => L[i].kind !== 'wants')) { v.forEach((i) => vague.add(i)); say('same_request_twice', `${who(L[v[0]].host)} signed ${v.length} separate records for one identical request, so the request can't show which of them belongs here.`, v.map((i) => L[i].head)); }
    p.by = p.by.filter((i) => !vague.has(i));
    for (const i of p.by) links[i].push({ to: p.at, how: 'signed the same request', point: p });
  }
  // A link joins receipts only when both ends are witnesses you expect. Otherwise any stranger
  // could sign one receipt naming two orders and glue them into one.
  const join = (skip) => { const g = union(N + points.size); links.forEach((ls, i) => { if (i !== skip && counts(L[i].host)) for (const e of ls) if (e.point || counts(L[e.to].host)) g.join(i, e.to); }); return g; };
  // Someone you do expect could try the same. A receipt that is the only thing holding together
  // two groups with separate records of one signer can't show which one it means.
  const torn = new Set();
  L.forEach((l, i) => {
    // A yes can be named by many asks, so naming one doesn't say which sale is meant.
    const firm = links[i].filter((e) => e.point || (counts(L[e.to].host) && L[e.to].kind !== 'wants'));
    if (firm.length < 2 || !counts(l.host)) return;
    const g = join(i); const parts = new Map();
    for (const e of firm) parts.set(g.find(e.to), new Set());
    if (parts.size < 2) return;
    L.forEach((m, j) => { if (j !== i && !m.after && m.host !== l.host && counts(m.host) && parts.has(g.find(j))) parts.get(g.find(j)).add(m.host); });
    const seen = new Set(); let twin = null;
    for (const hosts of parts.values()) for (const h of hosts) { if (seen.has(h)) twin ??= h; seen.add(h); }
    if (!twin) return;
    torn.add(i); l.aimed = links[i].map((e) => e.to); links[i] = [];
    say('names_two', `${who(l.host)} signed one receipt that points to separate records from ${who(twin)}, so it can't show which one it means.`, [l.head]);
  });
  const g = join(-1);
  const groups = new Map(); L.forEach((l, i) => { if (counts(l.host)) push(groups, g.find(i), i); });
  const list = [...groups.values()].map((m) => ({ m, voices: new Set(m.filter((i) => !L[i].after).map((i) => L[i].host)).size })).sort((a, b) => b.voices - a.voices);
  let main = null;
  if (anchor) main = list.find((x) => x.m.some((i) => L[i].all.some((s) => s.id === anchor || (byId.get(anchor) ?? []).includes(s))))?.m ?? null;
  else if (list.length && (list.length === 1 || list[0].voices > list[1].voices)) main = list[0].m;
  const inMain = new Set(main ?? []);
  const touch = (i, j) => links[i].some((e) => e.to === j) || links[j].some((e) => e.to === i);
  const aimedAt = (i) => new Set(links[i].map((e) => e.to));

  // 6. Inside the event: what each signer says it comes to.
  const extra = new Set(); // asks that led to nothing here
  const several = [];
  const base = [...inMain].filter((i) => !L[i].after);
  for (const h of new Set(base.map((i) => L[i].host))) {
    const mine = base.filter((i) => L[i].host === h);
    const u = union(mine.length);
    // Two records of one signer are parts of one thing when one names the other, or both name the same
    // record. Two sales never merge that way: two orders stay two orders.
    mine.forEach((i, x) => mine.slice(0, x).forEach((j, y) => {
      const [a, b] = [L[i], L[j]];
      const share = [...aimedAt(i)].some((t) => aimedAt(j).has(t) && (a.kind !== 'wants' || t >= N));
      if (touch(i, j) || (share && !(a.kind === 'sold' && b.kind === 'sold'))) u.join(x, y);
    }));
    const parts = new Map(); mine.forEach((i, x) => push(parts, u.find(x), i));
    if (parts.size > 1) {
      const led = [...parts.values()].filter((p) => p.some((i) => L[i].kind !== 'wants' || base.some((j) => L[j].host !== h && L[j].kind !== 'wants' && (touch(i, j) || [...aimedAt(i)].some((t) => t >= N && aimedAt(j).has(t))))));
      if (led.length === 1 && mine.every((i) => led[0].includes(i) || L[i].kind === 'wants')) mine.filter((i) => !led[0].includes(i)).forEach((i) => extra.add(i));
      else { several.push(h); say('several', `${who(h)} has more than one separate record tied in here, so this isn't one event.`, mine.map((i) => L[i].head)); }
    }
  }
  for (const i of inMain) if (L[i].split) say('split', `${who(L[i].host)} corrected one receipt in two different ways, so it has no single latest word.`, L[i].heads);

  const differ = []; const doubts = [];
  const doubt = (kind, text, l = []) => { doubts.push(kind); say(kind, text, l); };
  const sum = (ls) => ls.reduce((n, s) => n + units(s.facts.amount), 0n);
  const books = [...new Set([...inMain].filter((i) => !extra.has(i)).map((i) => L[i].host))].filter((h) => !several.includes(h)).map((host) => {
    const mine = [...inMain].filter((i) => L[i].host === host && !extra.has(i) && !L[i].split).map((i) => L[i]).sort((a, b) => a.head.time - b.head.time);
    const of = (k) => mine.filter((l) => l.kind === k);
    const b = { host, back: null, amount: {} };
    for (const l of mine) if (l.is === 'unclear') doubt('unclear', l.kind === 'unclear' ? `${who(host)} signed a "${l.head.step ?? l.head.type}". This checker doesn't know what that means for the sale.` : `${who(host)} says the status of its ${l.head.step ?? l.head.type} is "${l.head.facts.status}". This checker doesn't know if that means yes or no.`, [l.head]);
    const money2 = (k, ls) => {
      const given = ls.map((l) => l.head).filter((s) => s.facts.amount);
      if (!ls.length) return; b.amount[k] = null;
      if (given.length !== ls.length) return;
      if (new Set(given.map((s) => s.facts.currency)).size > 1) { doubt('currencies', `${who(host)} uses more than one currency, so its amounts can't be added up.`, given); return; }
      b.amount[k] = { n: k === 'wants' ? units(given.at(-1).facts.amount) : sum(given), currency: given[0].facts.currency, parts: given.length };
    };
    const paid = of('paid'); const live = paid.filter((l) => l.is === 'stands' && !(word(l.head.facts.status) === 'authorized' && paid.some((m) => m !== l && m.head.time > l.head.time)));
    const sold = of('sold').filter((l) => l.is === 'stands');
    if (sold.length > 1) doubt('two_sales', `${who(host)} signed ${sold.length} records of this sale without saying that one corrects the other. The newest is used.`, sold.map((l) => l.head));
    for (const l of of('note')) if (l.is === 'fell') doubt('note_fell', `${who(host)} says its ${l.head.type} was "${l.head.facts.status}".`, [l.head]); const wants = of('wants').filter((l) => l.is === 'stands' && !l.head.facts.max_amount);
    money2('wants', wants); money2('sold', sold.length ? [sold.at(-1)] : []); money2('paid', live);
    const back = of('back').filter((l) => l.is === 'stands').map((l) => l.head);
    if (back.length) {
      if (back.some((s) => !s.facts.amount)) doubt('back_no_amount', `${who(host)} signed that money went back, but not how much.`, back);
      else if (new Set(back.map((s) => s.facts.currency)).size > 1) doubt('currencies', `${who(host)} gave money back in more than one currency, so it can't be added up.`, back);
      else b.back = { n: sum(back), currency: back[0].facts.currency, count: back.length };
    }
    const acts = [...of('sold'), ...paid]; const off = of('off').some((l) => l.is === 'stands'); const gave = b.amount.paid ?? b.amount.sold;
    b.does = acts.length > 0;
    b.is = off ? 'fell' : !acts.length ? (of('wants').some((l) => l.is === 'fell') ? 'fell' : 'stands') : !sold.length && !live.length ? (acts.some((l) => l.is === 'unclear') ? 'unclear' : 'fell') : of('sold').some((l) => l.is === 'fell') ? 'fell' : 'stands';
    if (b.is === 'stands' && b.does && b.back && gave && b.back.currency === gave.currency && b.back.n >= gave.n) b.is = 'returned';
    b.word = off ? 'cancelled' : word(mine.find((l) => l.is === 'fell')?.head.facts.status);
    return b;
  });
  const down = books.filter((b) => b.is === 'fell'); const up = books.filter((b) => b.does && b.is === 'stands');
  if (down.length && up.length) differ.push({ about: 'whether it happened', sides: [...down.map((b) => ({ says: b.word, who: [who(b.host)] })), { says: 'stands', who: up.map((b) => who(b.host)) }] });
  if (books.length && !books.some((b) => b.does) && !books.some((b) => b.is === 'fell') && !base.some((i) => L[i].is === 'unclear')) doubt('nobody_did', 'Nobody here says it happened. They only say it was wanted.');

  // One price has to fit everybody. A payment fits with or without what that signer gave back,
  // because a price can be corrected and the difference returned.
  const text = (m) => `${written(m.n)} ${m.currency}`;
  const voicesOn = (k) => books.filter((b) => b.is !== 'fell' && b.amount[k]).map((b) => ({ b, k, m: b.amount[k] }));
  const [asked, soldAt, paidAt] = ['wants', 'sold', 'paid'].map(voicesOn);
  const fits = ({ b, k, m }) => [`${m.n} ${m.currency}`, ...(k === 'paid' && b.back?.currency === m.currency ? [`${m.n - b.back.n} ${m.currency}`] : [])];
  const firm = [...soldAt, ...paidAt]; const every = [...asked, ...firm];
  const price = firm.length ? fits(firm[0]).filter((p) => firm.every((x) => fits(x).includes(p))) : [];
  const gross = new Set(paidAt.map((x) => `${x.m.n} ${x.m.currency}`));
  const askFits = (x) => price.includes(fits(x)[0]) || (gross.size === 1 && gross.has(fits(x)[0]));
  const askedSame = new Set(asked.map((x) => fits(x)[0])).size <= 1;
  if (firm.length ? !price.length || !asked.every(askFits) : !askedSame) {
    const m = new Map(); for (const x of every) push(m, text(x.m), who(x.b.host));
    differ.push({ about: 'amount', sides: [...m].map(([says, w]) => ({ says, who: [...new Set(w)] })) });
  }
  const silentOn = books.filter((b) => b.is !== 'fell' && Object.values(b.amount).some((m) => m === null));
  if (silentOn.length) doubt('no_amount', `${silentOn.map((b) => who(b.host)).join(' and ')} gave no amount, so the amounts can't be compared.`);
  const standing = [...inMain].filter((i) => !L[i].after && !L[i].split && !extra.has(i) && L[i].is === 'stands' && !several.includes(L[i].host)).map((i) => ({ host: L[i].host, s: L[i].head }));
  const byItem = new Map(); for (const x of standing) if (x.s.facts.item) push(byItem, words(x.s.facts.item), x);
  if (byItem.size > 1) differ.push({ about: 'item', sides: [...byItem.values()].map((v) => ({ says: v[0].s.facts.item, who: [...new Set(v.map((x) => who(x.host)))] })) });
  for (const cap of standing.filter((x) => x.s.facts.max_amount)) {
    const c = cap.s.facts; const over = every.filter((x) => x.m.currency !== c.currency || x.m.n > units(c.max_amount));
    if (over.length) differ.push({ about: 'limit', sides: [{ says: `up to ${c.max_amount} ${c.currency}`, who: [who(cap.host)] }, ...over.map((x) => ({ says: text(x.m), who: [who(x.b.host)] }))] });
    else if (!every.length) doubt('limit_untested', `${who(cap.host)} set a limit of ${c.max_amount} ${c.currency}, but nobody gave an amount to hold against it.`, [cap.s]);
  }

  // Money that went back needs the same word from everyone who says the sale happened.
  const returned = books.filter((b) => b.back); const doers = books.filter((b) => b.does && b.is !== 'fell');
  const totals = returned.map((b) => ({ who: who(b.host), says: text(b.back), count: b.back.count }));
  if (new Set(totals.map((r) => r.says)).size > 1) differ.push({ about: 'refund', sides: totals.map((r) => ({ says: `gave back ${r.says}`, who: [r.who] })) });
  for (const b of returned) if (firm.length && !firm.some((x) => x.m.currency === b.back.currency && x.m.n >= b.back.n)) differ.push({ about: 'refund', sides: [{ says: `gave back ${text(b.back)}`, who: [who(b.host)] }, { says: `${text(firm[0].m)} changed hands`, who: [who(firm[0].b.host)] }] });
  const quietOnBack = returned.length ? doers.filter((b) => !b.back) : [];
  if (quietOnBack.length) say('refund_one_side', `${returned.map((b) => who(b.host)).join(' and ')} signed that money went back. ${quietOnBack.map((b) => who(b.host)).join(' and ')} ${quietOnBack.length > 1 ? "haven't" : "hasn't"} said so.`);

  // 7. Is it still their latest word? Only the signer can say so, and only for a moment.
  const currentOf = (i) => {
    const l = L[i];
    if (l.split) return { state: 'split' };
    const mine = [...inMain].filter((j) => L[j].host === l.host);
    const ids = new Set(mine.flatMap((j) => L[j].all));
    const lands = (s) => s.about.flatMap((r) => aims(r, s.host));
    const theirs = status.filter((s) => s.host === l.host).map((s) => ({ s, to: lands(s) }));
    const here2 = theirs.filter((x) => x.to.some((j) => inMain.has(j)));
    const unplaced = theirs.filter((x) => !x.to.length);
    if (!here2.length || L.some((m, j) => m.host === l.host && !inMain.has(j) && (m.split || lost.has(j) || torn.has(j) || vague.has(j)))) return { state: 'unknown' };
    const time = Math.max(...here2.map((x) => x.s.time));
    if (unplaced.some((x) => x.s.time >= time)) return { state: 'unknown', at: time };
    const top = here2.filter((x) => x.s.time === time).map((x) => x.s);
    if (new Set(top.map((s) => [...new Set(s.latest)].sort().join())).size > 1) return { state: 'unknown', at: time };
    const known = (id) => (byId.get(id) ?? []).some((s) => ids.has(s));
    const missing = top[0].latest.filter((id) => !known(id)).length;
    if (missing) return { state: 'outdated', at: time, missing };
    const listed = new Set(top[0].latest.flatMap((id) => byId.get(id)));
    if (mine.some((j) => L[j].heads.some((s) => !listed.has(s))) || [...ids].some((s) => s.time > time)) return { state: 'unknown', at: time };
    return { state: asOf - time <= freshFor ? 'confirmed' : 'stale', at: time };
  };

  const tieOf = (i) => {
    const out = [];
    for (const e of links[i]) if (e.point) { for (const j of e.point.by) if (L[j].host !== L[i].host && inMain.has(j) && links[j].some((x) => x.point === e.point)) out.push({ by: who(L[i].host), to: who(L[j].host), how: 'both signed the same request', both: true }); } else if (inMain.has(e.to) && L[e.to].host !== L[i].host) out.push({ by: who(L[i].host), to: who(L[e.to].host), how: e.how, both: links[e.to].some((x) => x.to === i) });
    links.forEach((ls, j) => { if (inMain.has(j) && L[j].host !== L[i].host) for (const e of ls) if (!e.point && e.to === i) out.push({ by: who(L[j].host), to: who(L[i].host), how: e.how, both: links[i].some((x) => x.to === j) }); });
    const seen = new Set(); const uniq = out.filter((x) => { const k = JSON.stringify(x); return !seen.has(k) && seen.add(k); });
    return { strength: !uniq.length ? 'alone' : uniq.some((x) => x.both) ? 'both' : 'one', links: uniq };
  };
  const like = (a, b) => a.facts.amount && b.facts.amount && a.facts.currency === b.facts.currency && units(a.facts.amount) === units(b.facts.amount) && Math.abs(a.time - b.time) < DAY;
  const maybe = (i) => vague.has(i) || base.some((j) => like(L[j].head, L[i].head) || (L[i].head.op_id !== null && L[j].head.op_id === L[i].head.op_id));

  // A signer that contradicted itself matters here only if one of the two would have been in this event.
  const touches = (s) => {
    const mine = [...inMain].flatMap((i) => L[i].all); const digestsHere = new Set(mine.filter((x) => x.host !== s.host).map((x) => x.digest).filter(Boolean));
    if (digestsHere.has(s.digest) || [...s.about, ...s.follows, ...s.supersedes].some((r) => held(r, s.host).some((t) => mine.includes(t)))) return true;
    // Being named by someone else only matters when this signer has no good word of its own here.
    return !base.some((i) => L[i].host === s.host) && mine.some((x) => x.host !== s.host && [...x.about, ...x.follows].some((r) => held(r, x.host).includes(s)));
  };
  const twoFaced = new Set();
  for (const c of clashes) {
    say('contradicts_itself', `${who(c[0].host)} signed ${c.length} different receipts under one ${c.what}${c.code === 'id_reused' ? '' : ' without linking them'}, so none of them can be believed.`, c);
    if (counts(c[0].host) && c.some(touches)) twoFaced.add(c[0].host);
  }

  const witness = ({ role, host }) => {
    const mine = base.filter((i) => L[i].host === host && !extra.has(i)); const row = { role, host };
    if (mine.length) {
      const b = books.find((x) => x.host === host);
      const i = [...mine].sort((x, y) => (L[y].is === 'stands') - (L[x].is === 'stands') || L[y].head.time - L[x].head.time)[0];
      const after = [...inMain].filter((j) => L[j].after && L[j].host === host).map((j) => ({ ...L[j].head, withdrawn: L[j].is === 'fell' })).sort((x, y) => x.time - y.time);
      const m = b && (b.amount.paid ?? b.amount.sold ?? b.amount.wants);
      const cur = mine.map(currentOf); const order = ['split', 'outdated', 'unknown', 'stale', 'confirmed'];
      return { ...row, state: twoFaced.has(host) ? 'contradicts' : b?.is === 'fell' ? 'fell' : mine.some((j) => L[j].is === 'unclear') ? 'unclear' : 'spoke', says: L[i].head, total: m ? text(m) : null, parts: mine.length, also: mine.filter((j) => j !== i).map((j) => L[j].head), replaced: mine.reduce((n, j) => n + L[j].all.length - L[j].heads.length, 0), later: after, tie: tieOf(i), current: cur.sort((x, y) => order.indexOf(x.state) - order.indexOf(y.state))[0] };
    }
    if (twoFaced.has(host)) return { ...row, state: 'contradicts' };
    const only = [...inMain].find((j) => L[j].host === host && L[j].after);
    if (only !== undefined) return { ...row, state: 'followed_up', says: L[only].head };
    const loose = L.map((l, i) => i).filter((i) => L[i].host === host && !inMain.has(i));
    if (loose.length) { const i = loose.find((j) => main && maybe(j)) ?? loose[0]; return { ...row, state: main && maybe(i) ? 'maybe' : 'apart', says: L[i].head }; }
    const p = problems.find((x) => x.host === host);
    if (p) return { ...row, state: 'problem', why: p.why, code: p.code };
    if (later.some((s) => s.host === host)) return { ...row, state: 'later' };
    return { ...row, state: 'silent' };
  };
  const rows = wanted.length ? wanted.map(witness) : [...new Set(base.map((i) => L[i].host))].map((host) => witness({ role: null, host }));

  // Anything else from a witness you expect is put on the table. Silence about it would be a lie.
  const shown = new Set(rows.filter((r) => !['spoke', 'fell', 'unclear'].includes(r.state)).map((r) => r.says).filter(Boolean));
  const left = [
    ...L.flatMap((l, i) => {
      if (!counts(l.host) || shown.has(l.head) || (inMain.has(i) && !extra.has(i))) return [];
      const why = extra.has(i) ? 'nothing here answers it' : torn.has(i) ? 'points to more than one order' : vague.has(i) ? 'the same request was used for another order' : lost.has(i) ? "points to a receipt that isn't here" : 'nothing signed ties it to this';
      return l.heads.map((s) => ({ host: l.host, what: ofLine(s), why, id: s.id, free: !l.split && !extra.has(i) && !lost.has(i) && !(torn.has(i) && l.aimed.some((t) => inMain.has(t) || t >= N)) && !vague.has(i) }));
    }),
    ...later.filter((s) => counts(s.host)).map((s) => ({ host: s.host, what: ofLine(s), why: 'signed after the time you asked about', id: s.id, late: true })),
    ...problems.filter((p) => p.host && counts(p.host) && !(p.claimed && p.signature === 'refused') && (!['number_reused', 'id_reused'].includes(p.code) || !twoFaced.has(p.host)) && rows.some((r) => r.host === p.host && r.state !== 'problem')).map((p) => ({ host: p.host, what: p.claimed ? 'a receipt that claims to be theirs' : 'a receipt', why: p.why, id: p.id })),
  ].map(({ host, ...x }) => ({ who: who(host), ...x }));
  const blocking = left.filter((x) => !x.late && !(anchor && x.free));
  for (const p of problems) if (p.claimed && p.signature === 'refused' && p.host && roleOf(p.host) && rows.some((r) => r.host === p.host && r.state !== 'problem')) say('false_claim', `A receipt here claims to be from ${who(p.host)}, but it failed its check. It isn't held against ${who(p.host)}.`, p.id ? [p.id] : []);

  // 8. Four signatures aren't four witnesses. Voices that share a key, a key list, an owner-like
  // address or a source collapse into one. What is left is the most there could be, not a promise.
  const voices = rows.filter((r) => ['spoke', 'fell', 'unclear'].includes(r.state));
  const v = union(voices.length); const why = [];
  const sourcesOf = (s) => new Set(s.told_by.flatMap((r) => [r.host, r.id, ...held(r, s.host).map((t) => t.host)]).filter(Boolean));
  for (let a = 0; a < voices.length; a += 1) for (let b = a + 1; b < voices.length; b += 1) {
    const [A, B] = [voices[a], voices[b]]; const [x, y] = [sourcesOf(A.says), sourcesOf(B.says)];
    const reason = A.says.key === B.says.key ? 'sign with the same key'
      : A.says.keys_at === B.says.keys_at ? 'keep their keys in the same place'
        : parentOf(A.host) === parentOf(B.host) ? 'share a parent address'
          : x.has(B.host) || y.has(A.host) || x.has(B.says.id) || y.has(A.says.id) ? 'share one source: one repeats what the other said'
            : [...x].some((k) => y.has(k)) ? 'say they were told by the same source' : null;
    if (reason) { v.join(a, b); why.push(`${who(A.host)} and ${who(B.host)} ${reason}.`); }
  }

  // 9. Strangers: shown, never counted.
  const strangers = wanted.length ? [...new Set([...all.map((s) => s.host), ...problems.map((p) => p.host).filter(Boolean)])].filter((h) => !roleOf(h)).map((host) => {
    const twin = wanted.map((w) => ({ w, how: lookalike(host, w.host) })).find((x) => x.how);
    if (twin) say('lookalike', `${host} is not ${twin.w.host}. It ${twin.how}.`);
    return { host, lookalike: twin ? twin.w.host : null };
  }) : [];

  const quiet = rows.filter((r) => !['spoke', 'fell'].includes(r.state));
  let answer;
  if (!main) answer = 'no_event';
  else if (differ.length || twoFaced.size || [...inMain].some((i) => L[i].split)) answer = 'disagree';
  else if (several.length) answer = 'several';
  else if (!wanted.length) answer = 'no_list';
  else if (quiet.some((r) => !(r.state === 'unclear' && r.says.step))) answer = 'incomplete';
  else if (blocking.length) answer = 'left_over';
  else if (quiet.length) answer = 'not_compared'; // spoke, in its own word for the step, which isn't read as a yes or a no
  else if (down.length) answer = 'withdrawn';
  else if (rows.some((x) => x.current?.state === 'outdated')) answer = 'outdated';
  else if (doubts.length) answer = 'not_compared';
  else if (quietOnBack.length) answer = 'refund_open';
  else answer = 'agree';
  const cur = rows.map((r) => r.current?.state);
  return {
    answer, as_of: asOf, current: cur.includes('outdated') ? 'outdated' : cur.length && cur.every((c) => c === 'confirmed') ? 'confirmed' : 'unknown',
    witnesses: rows, differ, refunds: totals, left_over: left.map(({ free, ...x }) => x),
    voices: { spoke: voices.length, expected: wanted.length || null, separate_at_most: new Set(voices.map((_, i) => v.find(i))).size, why },
    findings, problems, strangers,
  };
}
