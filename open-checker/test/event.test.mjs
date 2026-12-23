import test from 'node:test';
import assert from 'node:assert/strict';
import { checkReceipt, keysFromList } from '../lib/receipt.js';
import { checkEvent } from '../lib/event.js';
import { signer, draft, keysOf, fp, T0, DIGEST } from './sign.js';

const [you, agent, shop, pay, evil, shopp] = await Promise.all(['wallet.example', 'agent.example', 'shop.example', 'pay.example', 'evil.example', 'sh0p.example'].map((h) => signer(h)));
const keys = keysOf(you, agent, shop, pay, evil, shopp);
const EXPECT = [{ role: 'You', host: 'wallet.example' }, { role: 'Agent', host: 'agent.example' }, { role: 'Shop', host: 'shop.example' }, { role: 'Payment', host: 'pay.example' }];
const NOW = T0 + 86400;
const usd = (amount) => ({ amount, currency: 'USD' });
const yes = await you.say('approval', T0, { facts: { max_amount: '50.00', currency: 'USD' } });
const ask = await agent.say('request', T0 + 10, { about: [await fp(yes)], request_digest: DIGEST, facts: usd('48.00') });
const order = await shop.sign(draft({ iss: 'https://shop.example', type: 'order', iat: T0 + 20, facts: usd('48.00') }));
const paid = await pay.say('payment', T0 + 30, { about: [{ iss: 'https://shop.example', op_id: '1042' }], facts: usd('48.00') });
const SALE = [yes, ask, order, paid];
const check = async (list, o = {}, k = keys) => checkEvent(await Promise.all(list.map((j) => (typeof j === 'string' ? checkReceipt(j, { keysFor: keysFromList(k) }) : j))), { expected: EXPECT, now: NOW, ...o });
const state = (e) => Object.fromEntries(e.witnesses.map((w) => [w.role ?? w.host, w.state]));
const kinds = (e) => e.findings.map((f) => f.kind);

test('four witnesses, one event', async () => {
  const e = await check(SALE);
  assert.equal(e.answer, 'agree'); assert.equal(e.current, 'unknown'); assert.equal(e.voices.separate_at_most, 4); assert.deepEqual(e.findings, []);
  assert.equal(e.witnesses[1].tie.strength, 'both'); assert.equal(e.witnesses[3].tie.strength, 'one');
});
test('order of the files never changes the answer', async () => {
  const a = await check(SALE);
  for (const p of [[3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]]) assert.deepEqual(state(await check(p.map((i) => SALE[i]))), state(a));
});
test('one goes quiet', async () => { const e = await check(SALE.slice(0, 3)); assert.equal(e.answer, 'incomplete'); assert.equal(state(e).Payment, 'silent'); });
test('one disagrees, and nobody is voted down', async () => {
  const other = await pay.say('payment', T0 + 30, { about: [{ iss: 'shop.example', op_id: '1042' }], facts: usd('49.00') });
  const e = await check([yes, ask, order, other]);
  assert.equal(e.answer, 'disagree'); assert.deepEqual(e.differ, [{ about: 'amount', sides: [{ says: '48.00 USD', who: ['Agent', 'Shop'] }, { says: '49.00 USD', who: ['Payment'] }] }]);
});
test('48, 48.0 and 48.00 are the same amount; another currency is not', async () => {
  const p = (f) => pay.say('payment', T0 + 30, { about: [{ iss: 'shop.example', op_id: '1042' }], facts: f });
  assert.equal((await check([yes, ask, order, await p(usd('48'))])).answer, 'agree');
  assert.equal((await check([yes, ask, order, await p({ amount: '48.00', currency: 'EUR' })])).answer, 'disagree');
});
test('more than the person allowed', async () => {
  const small = await you.say('approval', T0, { facts: { max_amount: '40', currency: 'USD' } });
  const a = await agent.say('request', T0 + 10, { about: [await fp(small)], request_digest: DIGEST, facts: usd('48.00') });
  const e = await check([small, a, order, paid]);
  assert.equal(e.answer, 'disagree'); assert.equal(e.differ[0].about, 'limit');
});
test('a refund comes later. It corrects nothing', async () => {
  const refund = await shop.say('refund', T0 + 500, { follows: await fp(order), facts: usd('48.00') });
  const e = await check([...SALE, refund]);
  assert.equal(e.answer, 'refund_open'); // the payment company hasn't said the money went back
  assert.equal(e.witnesses[2].says.type, 'order'); assert.equal(e.witnesses[2].later.length, 1); assert.deepEqual(e.refunds, [{ who: 'Shop', says: '48.00 USD', count: 1 }]);
  const past = await check([...SALE, refund], { asOf: T0 + 100 });
  assert.equal(past.answer, 'agree'); assert.equal(past.left_over[0].late, true); assert.deepEqual(past.refunds, []);
});
test('refunds: parts add up, totals are compared, and too much is caught', async () => {
  const part = async (s, base, n) => s.say('refund', T0 + 500, { follows: await fp(base), facts: usd(n) });
  assert.equal((await check([...SALE, await part(shop, order, '20'), await part(shop, order, '28.00'), await part(pay, paid, '48')])).answer, 'agree');
  assert.equal((await check([...SALE, await part(shop, order, '48'), await part(pay, paid, '20')])).answer, 'disagree');
  assert.equal((await check([...SALE, await part(shop, order, '48.01')])).answer, 'disagree');
});
test('a correction replaces; the old one stops counting', async () => {
  const fix = await shop.say('order', T0 + 60, { supersedes: await fp(order), facts: usd('49.00') });
  const e = await check([...SALE, fix]);
  assert.equal(e.answer, 'disagree'); assert.equal(e.witnesses[2].says.facts.amount, '49.00'); assert.equal(e.witnesses[2].replaced, 1);
  assert.equal(e.witnesses[3].state, 'spoke'); // the payment still names the old order, and still ties
});
test('a refund of a receipt that was corrected still lands', async () => {
  const fix = await shop.say('order', T0 + 60, { supersedes: await fp(order), facts: usd('48.00') });
  const refund = await shop.say('refund', T0 + 500, { follows: await fp(order), facts: usd('48.00') });
  const e = await check([...SALE, fix, refund, await pay.say('refund', T0 + 600, { follows: await fp(paid), facts: usd('48.00') })]); assert.equal(e.answer, 'agree'); assert.equal(e.witnesses[2].later.length, 1);
});
test('a refund made by mistake can be withdrawn by correcting the refund', async () => {
  const refund = await shop.say('refund', T0 + 500, { follows: await fp(order), facts: usd('48.00') });
  const undo = await shop.say('refund', T0 + 600, { supersedes: await fp(refund), facts: { ...usd('48.00'), status: 'void' } });
  const e = await check([...SALE, refund, undo]); assert.equal(e.answer, 'agree'); assert.deepEqual(e.refunds, []);
});
test('two corrections of one receipt: no latest word, whichever is newer', async () => {
  const a = await shop.say('order', T0 + 60, { supersedes: await fp(order), facts: usd('49') }); const b = await shop.say('order', T0 + 90, { supersedes: await fp(order), facts: usd('48') });
  const e = await check([...SALE, a, b]); assert.equal(e.answer, 'disagree'); assert.ok(kinds(e).includes('split')); assert.equal(e.witnesses[2].current.state, 'split');
});
test("nobody can replace someone else's receipt", async () => {
  for (const who of [evil, pay]) {
    const e = await check([...SALE, await who.say('order', T0 + 60, { supersedes: await fp(order), facts: usd('1.00') })]);
    assert.equal(e.witnesses[2].says.facts.amount, '48.00'); assert.ok(kinds(e).includes('not_theirs'));
  }
});
test('a stranger is shown, never counted, and can not break or glue anything', async () => {
  const order2 = await shop.sign(draft({ iss: 'https://shop.example', type: 'order', op_id: '2000', request_digest: `${'c'.repeat(64)}`, iat: T0 + 25, facts: usd('9.00') }));
  const glue = await evil.say('payment', T0 + 30, { about: [{ iss: 'shop.example', op_id: '1042' }, { iss: 'shop.example', op_id: '2000' }], facts: usd('9.00') });
  const same1 = await evil.sign(draft({ iss: 'https://evil.example', op_id: 'a' })); const same2 = await evil.sign(draft({ iss: 'https://evil.example', op_id: 'b' }));
  const e = await check([...SALE, order2, glue, same1, same2]);
  assert.equal(e.answer, 'left_over'); assert.deepEqual(e.strangers.map((s) => s.host), ['evil.example']); assert.equal(e.left_over.length, 1);
  assert.equal((await check([...SALE, glue, same1, same2])).answer, 'agree');
});
test('a stranger republishing a key and a receipt can not blur a link', async () => {
  const plainOrder = await shop.sign(draft({ iat: T0 + 20 }));
  const k = { ...keys, 'evil.example': shop.jwks };
  const r = (from) => checkReceipt(plainOrder, { from, keysFor: keysFromList(k) });
  const e = await check([yes, ask, await r('shop.example'), await r('evil.example'), paid], {}, k);
  assert.equal(e.answer, 'not_compared'); assert.equal(state(e).Payment, 'spoke'); // a bare draft receipt carries no amount
});
test('lookalike shop', async () => {
  const fake = await shopp.sign(draft({ iss: 'https://sh0p.example', type: 'order', iat: T0 + 20, facts: usd('48.00') }));
  const e = await check([yes, ask, fake, paid]);
  assert.equal(state(e).Shop, 'silent'); assert.equal(e.answer, 'incomplete'); assert.equal(e.strangers[0].lookalike, 'shop.example');
});
test('one operation number, two receipts: neither is believed, and it shows', async () => {
  const twin = await shop.sign(draft({ iss: 'https://shop.example', type: 'order', iat: T0 + 21, facts: usd('99.00') }));
  const e = await check([...SALE, twin]);
  assert.equal(e.answer, 'disagree'); assert.equal(state(e).Shop, 'contradicts'); assert.ok(kinds(e).includes('contradicts_itself'));
});
test('the same request sent twice makes two orders, and the fingerprint alone no longer ties', async () => {
  const again = await shop.sign(draft({ iss: 'https://shop.example', type: 'order', op_id: '1043', iat: T0 + 22, facts: usd('48.00') }));
  const e = await check([yes, ask, order, again]);
  assert.ok(kinds(e).includes('same_request_twice')); assert.notEqual(state(e).Shop, 'spoke'); assert.equal(state(e).Shop, 'maybe');
});
test('one yes used for two orders is caught', async () => {
  const d2 = `${'d'.repeat(64)}`;
  const ask2 = await agent.say('request', T0 + 40, { about: [await fp(yes)], request_digest: d2, facts: usd('48.00') });
  const order2 = await shop.sign(draft({ iss: 'https://shop.example', type: 'order', op_id: '1099', request_digest: d2, iat: T0 + 50, facts: usd('48.00') }));
  const e = await check([...SALE, ask2, order2]); assert.equal(e.answer, 'several');
});
test('looks alike is only a maybe', async () => {
  const loose = await pay.say('payment', T0 + 30, { facts: usd('48.00') }); const far = await pay.say('payment', T0 + 30, { facts: usd('12.00') });
  let e = await check([yes, ask, order, loose]); assert.equal(state(e).Payment, 'maybe'); assert.equal(e.answer, 'incomplete');
  e = await check([yes, ask, order, far]); assert.equal(state(e).Payment, 'apart');
});
test('receipts that share nothing are not an event', async () => {
  const a = await shop.say('order', T0, { facts: usd('48.00') }); const b = await pay.say('payment', T0, { facts: usd('48.00') });
  assert.equal((await check([a, b])).answer, 'no_event');
});
test('time travel', async () => {
  const future = await pay.say('payment', NOW + 4000, { about: [await fp(order)], facts: usd('48.00') });
  let e = await check([yes, ask, order, future]); assert.equal(state(e).Payment, 'problem'); assert.equal(e.witnesses[3].code, 'from_the_future');
  const backdated = await pay.say('payment', T0 - 5000, { about: [await fp(order)], facts: usd('48.00') }); // names a receipt that did not exist yet
  e = await check([yes, ask, order, backdated]); assert.ok(kinds(e).includes('clock'));
  e = await check([yes, ask, order, backdated], { asOf: T0 - 1000 }); assert.equal(e.left_over.filter((x) => x.late).length, 3); assert.equal(e.answer, 'incomplete');
});
test('current: only the signer can say so, only for a moment, and only if nothing is missing', async () => {
  const latest = async (s, base, t, list) => s.say('status', t, { about: await fp(base), latest: await Promise.all(list.map(fp)) });
  const fresh = await Promise.all([[you, yes], [agent, ask], [shop, order], [pay, paid]].map(([s, b]) => latest(s, b, NOW - 60, [b])));
  let e = await check([...SALE, ...fresh]); assert.equal(e.current, 'confirmed'); assert.equal(e.answer, 'agree');
  e = await check([...SALE, ...fresh], { asOf: NOW, now: NOW, freshFor: 10 }); assert.equal(e.witnesses[2].current.state, 'stale'); assert.equal(e.current, 'unknown');
  const refund = await shop.say('refund', NOW - 200, { follows: await fp(order), facts: usd('48.00') });
  e = await check([...SALE, ...fresh.slice(0, 2), fresh[3], await latest(shop, order, NOW - 60, [order, refund])]);
  assert.equal(e.witnesses[2].current.state, 'outdated'); assert.equal(e.current, 'outdated'); // someone handed you the sale and left out the refund
  e = await check([...SALE, refund, ...fresh]); assert.equal(e.witnesses[2].current.state, 'unknown'); // the status forgot a refund we hold
  e = await check([...SALE, await latest(evil, order, NOW - 60, [order])]); assert.equal(e.witnesses[2].current.state, 'unknown');
});
test('four signatures from fewer than four voices', async () => {
  const same = await signer('twin.example'); const k = { ...keys, 'twin.example': { keys: [{ ...pay.jwk, kid: 'z' }] } };
  const t = { ...same, pair: pay.pair }; void t;
  const e1 = await check(SALE, {}, { ...keys, 'agent.example': { ...agent.jwks, keys_at: 'keys.example' }, 'pay.example': { ...pay.jwks, keys_at: 'keys.example' } });
  assert.equal(e1.voices.separate_at_most, 3); assert.match(e1.voices.why[0], /keep their keys in the same place/); void k;
  const relayed = await pay.say('payment', T0 + 30, { about: [await fp(order)], basis: 'told', told_by: [await fp(order)], facts: usd('48.00') });
  const e2 = await check([yes, ask, order, relayed]); assert.equal(e2.voices.separate_at_most, 3); assert.match(e2.voices.why[0], /share one source/);
});
test('same key behind two addresses is one voice', async () => {
  const one = await signer('one.example'); const two = await signer('two.example');
  const sign2 = { ...one, host: 'two.example' };
  const { signRaw } = await import('./sign.js');
  const a = await one.say('order', T0, { facts: usd('5.00') });
  const b = await signRaw(sign2, JSON.stringify({ alg: 'ES256', kid: one.kid }), JSON.stringify({ iss: 'two.example', jti: 'p', type: 'payment', iat: T0 + 1, about: await fp(a), facts: usd('5.00') }));
  const e = await check([a, b], { expected: [{ role: 'Shop', host: 'one.example' }, { role: 'Payment', host: 'two.example' }] }, { 'one.example': one.jwks, 'two.example': one.jwks });
  assert.equal(e.answer, 'agree'); assert.equal(e.voices.separate_at_most, 1); void two;
});
test('copies add nothing', async () => { const e = await check([...SALE, paid, paid]); assert.equal(e.voices.spoke, 4); assert.ok(kinds(e).includes('copy')); });
test('only a refund from the payment company is not word of the sale', async () => {
  const r = await pay.say('refund', T0 + 50, { follows: await fp(order), facts: usd('48.00') });
  const e = await check([yes, ask, order, r]); assert.equal(state(e).Payment, 'followed_up'); assert.equal(e.answer, 'incomplete');
});
test('with no list of who to expect, nobody is called missing', async () => { const e = await check(SALE, { expected: [] }); assert.equal(e.answer, 'no_list'); assert.equal(e.voices.spoke, 4); });
test('one address can not fill two seats', async () => assert.rejects(check(SALE, { expected: [{ role: 'a', host: 'shop.example' }, { role: 'b', host: 'SHOP.example' }] })));
test('a receipt that failed its own check never counts', async () => {
  const [h, p] = paid.split('.'); const forged = `${h}.${p}.${(await evil.say('x', T0)).split('.')[2]}`;
  const e = await check([yes, ask, order, forged]); assert.equal(state(e).Payment, 'problem'); assert.equal(e.answer, 'incomplete');
});
test('a big pile is still quick, and too big is refused', async () => {
  const [r] = await Promise.all([checkReceipt(order, { keysFor: keysFromList(keys) })]);
  const pile = Array.from({ length: 500 }, (_, i) => ({ ...r, statement: { ...r.statement, id: String(i).padStart(64, '0'), op_id: `n${i}`, digest: null, about: Array.from({ length: 16 }, (_x, j) => ({ id: String((i + j + 1) % 500).padStart(64, '0') })) } }));
  const t = Date.now(); checkEvent(pile, { expected: EXPECT, now: NOW }); assert.ok(Date.now() - t < 5000, `${Date.now() - t} ms`);
  assert.throws(() => checkEvent([...pile, r], { expected: EXPECT }));
});

// Every case below was found in a review that set out to fool an earlier version.
const TWO = { expected: EXPECT.slice(2) };
const S = await shop.say('order', T0, { request_digest: DIGEST, facts: usd('100.00') });
const P = await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: usd('100.00') });
const two = (list, o = {}) => check(list, { ...TWO, ...o });
test('a refund or a declined card is never word that the sale went through', async () => {
  assert.equal((await two([S, P])).answer, 'agree');
  assert.equal((await two([S, await pay.say('refund', T0 + 60, { about: [await fp(S)], facts: usd('100.00') })])).answer, 'incomplete');
  const no = await two([S, await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: { ...usd('100.00'), status: 'declined' } })]);
  assert.equal(no.answer, 'disagree'); assert.equal(no.differ[0].about, 'whether it happened');
  const odd = await two([S, await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: { ...usd('100.00'), status: 'wobbly' } })]);
  assert.equal(odd.answer, 'incomplete'); assert.equal(odd.witnesses[1].state, 'unclear');
  const v = { ...usd('100.00'), status: 'void' };
  assert.equal((await two([await shop.say('order', T0, { request_digest: DIGEST, facts: v }), await pay.say('payment', T0, { request_digest: DIGEST, facts: v })])).answer, 'withdrawn');
});
test('different goods for the same money is a difference; spacing and capitals are not', async () => {
  const item = (s, t, i) => s.say(t, T0, { request_digest: DIGEST, facts: { ...usd('9'), item: i } });
  assert.equal((await two([await item(shop, 'order', 'Blue  Mug'), await item(pay, 'payment', 'blue mug')])).answer, 'agree');
  assert.equal((await two([await item(shop, 'order', 'Blue mug'), await item(pay, 'payment', 'Gold watch')])).answer, 'disagree');
});
test('a refund larger than the sale is caught even when the refunder named no price', async () => {
  const p = await pay.say('payment', T0 + 60, { about: [await fp(S)] });
  assert.equal((await two([S, p, await pay.say('refund', T0 + 90, { follows: await fp(p), facts: usd('500.00') })])).answer, 'disagree');
});
test('nothing from an expected witness is set aside in silence', async () => {
  const cases = [
    [[S, P, await shop.say('refund', T0 + 400, { follows: await fp(S), facts: usd('100.00') })], { now: T0 + 200 }, (e) => e.refunds.length === 1],
    [[S, P, await pay.say('payment', T0 + 61, { facts: usd('500.00') })], {}, (e) => e.answer === 'left_over' && e.left_over[0].what === 'payment 500.00 USD'],
    [[S, P, await shop.say('refund', T0 + 90, { follows: `sha256:${'9'.repeat(64)}`, facts: usd('100.00') })], {}, (e) => e.answer === 'left_over'],
    [[S, P, await shop.sign({ iss: 'shop.example', jti: 'r', type: 'refund', iat: T0 + 90, follows: await fp(S), facts: usd('100.00') }, { kid: 'old-key' })], {}, (e) => e.answer === 'left_over'],
  ];
  for (const [l, o, ok] of cases) { const e = await two(l, o); assert.ok(ok(e), JSON.stringify([e.answer, e.left_over])); }
});
test("a signer's own links to a missing receipt land on its correction; nobody else's do", async () => {
  const gone = `sha256:${'9'.repeat(64)}`;
  const fix = await shop.say('order', T0 + 5, { supersedes: gone, request_digest: DIGEST, facts: usd('100.00') });
  const back = await shop.say('refund', T0 + 90, { follows: gone, facts: usd('100.00') });
  const good = await pay.say('payment', T0 + 60, { request_digest: DIGEST, facts: usd('100.00') });
  assert.equal((await two([fix, good, back])).refunds.length, 1);
  assert.notEqual((await two([fix, await pay.say('payment', T0 + 60, { about: [gone], facts: usd('100.00') })])).answer, 'agree');
  const claim = await agent.say('request', T0 + 6, { supersedes: gone, about: [await fp(S)], facts: usd('100.00') });
  const forX = await pay.say('payment', T0 + 60, { about: [gone], facts: usd('100.00') });
  assert.notEqual((await check([S, claim, forX], { expected: EXPECT.slice(1) })).answer, 'agree');
});
test('one dishonest witness can not bury a disagreement between the others', async () => {
  const three = { expected: EXPECT.slice(1) };
  const P5 = await pay.say('payment', T0 + 10, { request_digest: DIGEST, facts: usd('500.00') });
  const twice = await Promise.all([1, 2].map((n) => agent.say('request', T0 + n, { request_digest: DIGEST })));
  assert.equal((await check([S, P5, ...twice], three)).answer, 'disagree');
  const S2 = await shop.say('order', T0 + 3, { facts: usd('7.00') });
  const glue = await agent.say('request', T0 + 4, { about: [await fp(S), await fp(S2)] });
  let e = await check([S, S2, P5, glue], three); assert.equal(e.answer, 'disagree'); assert.match(e.findings.find((f) => f.kind === 'names_two').text, /^Agent /);
  const bare = await shop.sign(draft({ facts: usd('100.00') })); const k = { ...keys, 'agent.example': shop.jwks };
  const r = (from) => checkReceipt(bare, { from, keysFor: keysFromList(k) });
  const pp = await pay.say('payment', T0 + 10, { about: [await fp(bare)], facts: usd('500.00') });
  e = await check([await r('shop.example'), await r('agent.example'), pp], three, k); assert.equal(e.answer, 'disagree'); assert.equal(e.witnesses[1].state, 'spoke'); assert.ok(e.voices.separate_at_most <= 2);
});
test('a wrong link that was corrected no longer glues', async () => {
  const S2 = await shop.say('order', T0 + 3, { facts: usd('100.00') });
  const wrong = await pay.say('payment', T0 + 10, { about: [await fp(S2)], facts: usd('100.00') });
  const right = await pay.say('payment', T0 + 20, { supersedes: await fp(wrong), about: [await fp(S)], facts: usd('100.00') });
  const e = await two([S, S2, wrong, right], { anchor: (await fp(S)).slice(7) }); assert.equal(e.answer, 'agree'); assert.equal(e.left_over.length, 1);
});
test('never confirmed when a newer status exists that can not be placed', async () => {
  const n = T0 + 3600; const st = async (w, b, t, ...l) => w.say('status', t, { about: await fp(b), latest: await Promise.all(l.map(fp)) });
  const S9 = await shop.say('order', n - 600, { supersedes: await fp(S), facts: usd('900.00') });
  const okS = await st(shop, S, n - 1200, S); const okP = await st(pay, P, n - 60, P);
  assert.equal((await two([S, P, okS, okP], { asOf: n })).current, 'confirmed');
  assert.notEqual((await two([S, P, okS, okP, await st(shop, S9, n - 60, S9)], { asOf: n })).current, 'confirmed');
  const loose = await shop.say('refund', T0 + 90, { facts: usd('100.00') });
  assert.equal((await two([S, P, loose, okP, await st(shop, S, n - 60, S, loose)], { asOf: n })).current, 'outdated');
  const same = [okS, await st(shop, S, n - 1200, S), await st(shop, S, n - 1200, S, S9)];
  for (const o of [[0, 1, 2], [2, 1, 0], [1, 2, 0]]) assert.notEqual((await two([S, P, okP, ...o.map((i) => same[i])], { asOf: n })).current, 'confirmed');
});
test('a wrong clock is never pinned on the honest side', async () => {
  const s = await shop.say('order', T0 + 7200, { facts: usd('1') });
  const e = await two([s, await pay.say('payment', T0 + 5, { about: await fp(s), facts: usd('1') })]);
  assert.match(e.findings[0].text, /One of those two clocks is wrong/);
});
test('the one-number rule only bites where it should', async () => {
  const b = draft({ iss: 'https://shop.example', facts: usd('5') }); const p = await pay.say('payment', T0 + 1, { request_digest: DIGEST, facts: usd('5') });
  assert.equal((await two([await shop.sign(b), await shop.sign(b, { typ: 'JWT' }), p])).answer, 'agree');
  const other = (n) => shop.sign(draft({ iss: 'https://shop.example', op_id: 'far', request_digest: n.repeat(64), facts: usd('8') }));
  const e = await two([S, P, await other('e'), await other('f')]); assert.equal(e.witnesses[0].state, 'spoke'); assert.equal(e.answer, 'left_over');
  const lateTwin = await shop.sign({ ...b, iat: T0 + 900, facts: usd('6') });
  const past = await two([await shop.sign(b), p, lateTwin], { asOf: T0 + 60 }); assert.equal(past.answer, 'agree'); assert.ok(kinds(past).includes('later_contradiction'));
});
test('two witnesses told by the same source are one voice, even when that source is not here', async () => {
  const t = { basis: 'told', told_by: [{ iss: 'https://hub.example', op_id: '9' }], request_digest: DIGEST, facts: usd('5') };
  assert.equal((await two([await shop.say('order', T0, t), await pay.say('payment', T0, t)])).voices.separate_at_most, 1);
  assert.equal((await two([S, await pay.say('payment', T0, { about: await fp(S), told_by: { iss: 'shop.example', op_id: 'nope' }, facts: usd('100') })])).voices.separate_at_most, 1);
});
test('withdrawing a sale with a follow-up is still a withdrawal', async () => {
  const e = await two([S, P, await shop.say('order', T0 + 90, { follows: await fp(S), facts: { status: 'void' } })]); assert.equal(e.answer, 'disagree');
});

// And these in a second review, after the rewrite.
const S2 = await shop.say('order', T0 + 3, { facts: usd('7.00') });
const ans = async (l, o) => (await two(l, o)).answer;
test('a kind of receipt it does not know is never a yes', async () => {
  for (const t of ['payment_failed', 'decline', 'partial_refund', 'Refund ', 'void', 'constructor']) assert.notEqual(await ans([S, await pay.say(t, T0 + 60, { about: [await fp(S)], facts: usd('100.00') })]), 'agree', t);
  assert.notEqual(await ans([S, await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: { ...usd('100.00'), status: 'requested' } })]), 'agree');
});
test('what comes later changes the answer', async () => {
  const off = async (s, b) => s.say('cancellation', T0 + 90, { follows: await fp(b) });
  assert.equal(await ans([S, P, await off(shop, S), await off(pay, P)]), 'withdrawn');
  assert.equal(await ans([S, P, await off(shop, S)]), 'disagree');
  const yes150 = await you.say('approval', T0 - 5, { request_digest: DIGEST, facts: { max_amount: '150', currency: 'USD' } });
  const e = await check([yes150, S, P, await pay.say('payment', T0 + 90, { follows: await fp(P), facts: usd('500.00') })], { expected: [EXPECT[0], EXPECT[2], EXPECT[3]] });
  assert.equal(e.answer, 'disagree'); assert.deepEqual(e.differ.map((d) => d.about), ['amount', 'limit']);
  const auth = await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: { ...usd('100.00'), status: 'authorized' } });
  assert.equal(await ans([S, auth, await pay.say('capture', T0 + 90, { follows: await fp(auth), facts: { ...usd('100.00'), status: 'failed' } })]), 'disagree');
  assert.equal(await ans([S, auth, await pay.say('capture', T0 + 90, { follows: await fp(auth), facts: usd('100.00') })]), 'agree');
});
test('naming the event does not let a chargeback that names it slip away', async () => {
  const cb = await pay.say('chargeback', T0 + 90, { about: [await fp(S), await fp(S2)], facts: usd('107.00') });
  const e = await two([S, P, S2, cb], { anchor: (await fp(S)).slice(7) }); assert.equal(e.answer, 'left_over'); assert.match(JSON.stringify(e.left_over), /points to more than one order/);
  assert.equal(await ans([S, P, S2], { anchor: (await fp(S)).slice(7) }), 'agree');
});
test('a newer status counts wherever it points inside the event', async () => {
  const n = T0 + 3600; const st = async (w, b, t, l, x = {}) => w.say('status', t, { about: await fp(b), latest: l, ...x });
  const gone = `sha256:${'9'.repeat(64)}`; const okP = await st(pay, P, n - 60, [await fp(P)]); const a = await st(shop, S, n - 200, [await fp(S)]);
  assert.equal((await two([S, P, okP, a], { asOf: n })).current, 'confirmed');
  assert.equal((await two([S, P, okP, a, await st(shop, P, n - 100, [await fp(S), gone])], { asOf: n })).current, 'outdated');
  assert.equal((await two([S, P, okP, a, await st(shop, S, n - 201, [await fp(S), gone], { supersedes: await fp(a) })], { asOf: n })).current, 'outdated');
  const r = await checkReceipt(await st(shop, S, n - 60, [await fp(S)], { facts: { status: 'cancelled' } }), { keysFor: keysFromList(keys) }); assert.equal(r.code, 'bad_fields');
});
test('a missing amount is never the same amount', async () => {
  const P5 = await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: usd('500.00') });
  assert.equal(await ans([S, P5]), 'disagree');
  assert.equal(await ans([S, P5, await shop.say('order', T0 + 70, { supersedes: await fp(S), facts: { item: 'Mug' } })]), 'not_compared');
  const yes150 = await you.say('approval', T0, { request_digest: DIGEST, facts: { max_amount: '150', currency: 'USD' } });
  assert.equal((await check([yes150, await shop.say('order', T0, { request_digest: DIGEST })], { expected: [EXPECT[0], EXPECT[2]] })).answer, 'not_compared');
});
test('gluing by any mix of links is pinned on the one who signed it', async () => {
  const d2 = 'c'.repeat(64); const three = { expected: EXPECT.slice(1) };
  const T2 = await shop.say('order', T0 + 3, { request_digest: d2, facts: usd('7.00') }); const P2 = await pay.say('payment', T0 + 9, { about: [await fp(T2)], facts: usd('7.00') });
  const P5 = await pay.say('payment', T0 + 60, { about: [await fp(S)], facts: usd('500.00') });
  let e = await check([S, T2, P5, await agent.say('request', T0 + 4, { about: [await fp(S)], request_digest: d2 })], three);
  assert.equal(e.answer, 'disagree'); assert.match(e.findings.find((f) => f.kind === 'names_two').text, /^Agent /);
  e = await check([S, T2, P5, P2, await agent.say('request', T0 + 4, { about: [await fp(S), await fp(P2)] })], { ...three, anchor: (await fp(S)).slice(7) });
  assert.equal(e.answer, 'disagree'); assert.match(e.findings.find((f) => f.kind === 'names_two').text, /^Agent /);
});
test("a forged receipt in the shop's name is not held against the shop", async () => {
  const forged = await evil.sign({ iss: 'shop.example', jti: 'x', type: 'refund', iat: T0 }, { kid: shop.kid });
  const e = await two([S, P, forged]); assert.equal(e.answer, 'agree'); assert.ok(kinds(e).includes('false_claim'));
});
test('everyday sales', async () => {
  const p = async (n, t, x) => pay.say('payment', T0 + t, { about: [await fp(S)], facts: usd(n), ...x });
  assert.equal(await ans([S, await p('60', 60), await p('40', 70)]), 'agree'); // split payment
  const p60 = await p('60', 60); assert.equal(await ans([S, p60, await pay.say('payment', T0 + 70, { follows: await fp(p60), facts: usd('40') })]), 'agree');
  const no = await p('100', 60, { facts: { ...usd('100'), status: 'declined' } });
  assert.equal(await ans([S, no, await pay.say('payment', T0 + 70, { follows: await fp(no), facts: usd('100') })]), 'agree'); // declined, then paid
  const cheaper = await shop.say('order', T0 + 80, { supersedes: await fp(S), facts: usd('80') });
  const back = async (s, b, n) => s.say('refund', T0 + 90, { follows: await fp(b), facts: usd(n) });
  assert.equal(await ans([S, P, cheaper, await back(shop, S, '20'), await back(pay, P, '20')]), 'agree'); // price corrected, difference returned
  assert.equal(await ans([S, P, cheaper]), 'disagree');
  const V = async (s, b) => s.say(b === S ? 'order' : 'payment', T0 + 95, { supersedes: await fp(b), facts: { ...usd('100'), status: 'void' } });
  const wants = [await you.say('approval', T0 - 9, { request_digest: DIGEST, facts: { max_amount: '150', currency: 'USD' } }), await agent.say('request', T0 - 5, { request_digest: DIGEST, facts: usd('100') })];
  assert.equal((await check([...wants, S, P, await V(shop, S), await V(pay, P)])).answer, 'withdrawn');
  assert.equal(await ans([S, await pay.say('payment', T0 + 60, { follows: await fp(S), facts: usd('100') })]), 'agree'); // pay later
  assert.equal((await check([...wants, await agent.say('request', T0 - 4, { request_digest: DIGEST, facts: usd('100') }), S, P])).answer, 'agree'); // the agent retried
  const shopPaid = await shop.say('payment', T0 + 70, { follows: await fp(S), facts: usd('100') }); assert.equal(await ans([S, P, shopPaid]), 'agree');
  assert.equal(await ans([S, P, await back(shop, S, '30'), await back(shop, S, '20'), await back(pay, P, '50')]), 'agree'); // two part refunds
  const wrong = await pay.say('payment', T0 + 10, { about: [await fp(S2)], facts: usd('100') });
  assert.equal(await ans([S, S2, wrong, await pay.say('payment', T0 + 20, { supersedes: await fp(wrong), request_digest: DIGEST, facts: usd('100') })], { anchor: (await fp(S)).slice(7) }), 'agree');
});
test('a second sale record that names the first is never swallowed', async () => {
  const more = await shop.say('order', T0 + 70, { about: [await fp(S)], facts: usd('100.00') });
  const e = await two([S, P, more]); assert.equal(e.answer, 'not_compared'); assert.equal(e.witnesses[0].also.length, 1);
});
test("a receipt the shop did sign but got wrong is the shop's own, and holds the answer back", async () => {
  const e = await two([S, P, await shop.say('refund', T0 + 90, { follows: await fp(S), facts: { amount: '-5', currency: 'USD' } })]); assert.equal(e.answer, 'left_over'); assert.ok(!kinds(e).includes('false_claim'));
});
test('agreeing on old news is not agreeing', async () => {
  const st = await shop.say('status', T0 + 100, { about: await fp(S), latest: [await fp(S), `sha256:${'9'.repeat(64)}`] }); assert.equal(await ans([S, P, st]), 'outdated');
});
test('only wishes, no deeds', async () => {
  const e = await check([await you.say('approval', T0, { request_digest: DIGEST, facts: { max_amount: '5', currency: 'USD' } }), await agent.say('request', T0, { request_digest: DIGEST, facts: usd('5') })], { expected: EXPECT.slice(0, 2) });
  assert.equal(e.answer, 'not_compared');
});
