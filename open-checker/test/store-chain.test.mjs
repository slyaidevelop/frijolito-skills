// A store's later receipts: refunds, status changes, a bank transfer that clears. All made up, all throwaway keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { checkReceipt, keysFromList } from '../lib/receipt.js';
import { checkEvent } from '../lib/event.js';
import { checkStoreFile, isStoreFile } from '../lib/store-file.js';
import { canonical } from '../lib/frijolito.js';
import { hostOf, localHost, parentOf } from '../lib/names.js';
import { sha256Hex } from '../lib/bytes.js';
import { signer, draft, keysOf, fp, T0 } from './sign.js';

const shop = await signer('shop.example', { alg: 'EdDSA' }); const pay = await signer('pay.example'); const evil = await signer('evil.example');
const keysFor = keysFromList(keysOf(shop, pay, evil)); const iss = 'https://shop.example';
const read = (list) => Promise.all(list.map((j) => checkReceipt(j, { keysFor })));
const usd = (amount) => ({ amount, currency: 'USD' });
const expected = [{ role: 'Shop', host: 'shop.example' }]; const both = [...expected, { role: 'Payment', host: 'pay.example' }];
const ask = async (list, o = {}) => checkEvent(await read(list), { expected, now: T0 + 9999, ...o });
const has = (e, k) => e.findings.some((f) => f.kind === k);
// One store step, written the way a shop plugin might: its own ID, its own word for the step, one order number.
const step = (n, event, prev, extra = {}) => { const { request_digest, dpop_kid, ...rest } = draft({ iss, op_id: 'ord_7', rid: `rcpt_${n}`, event, seq: n, iat: T0 + n, ...extra }); return shop.sign({ ...rest, ...(prev ? { supersedes: prev } : { request_digest, dpop_kid }) }, { typ: 'poppy-receipt+jwt' }); };
const order = (o = {}) => shop.sign(draft({ iss, op_id: 'ord_7', type: 'order', facts: usd('48.00'), ...o }));
const later = (type, link, o = {}) => { const { request_digest, dpop_kid, ...rest } = draft({ iss, op_id: 'ord_7', type, iat: T0 + 50, ...o }); return shop.sign({ ...rest, ...link }); };

test('a chain of store steps reads as one order with one latest word', async () => {
  const chain = [await step(1, 'order_placed'), await step(2, 'payment_received', 'rcpt_1'), await step(3, 'partially_refunded', 'rcpt_2'), await step(4, 'refunded', 'rcpt_3')];
  const rs = await read(chain); assert.deepEqual(rs.map((r) => r.signature), ['verified', 'verified', 'verified', 'verified']);
  assert.match(rs[1].notes.join(), /carries no request_digest or dpop_kid/); assert.match(rs[1].notes.join(), /not by its hash/); assert.match(rs[0].notes.join(), /not one made from its hash/);
  for (const list of [chain, [...chain].reverse()]) { const e = await ask(list); assert.equal(e.answer, 'not_compared'); assert.equal(e.witnesses[0].says.step, 'refunded'); assert.equal(e.witnesses[0].replaced, 3); assert.ok(!has(e, 'contradicts_itself')); }
});
test('a refund may keep the order number when it follows the order, by fingerprint, content hash or ID', async () => {
  const o = await order({ jti: 'order-7' }); const content = await sha256Hex(Buffer.from(o.split('.')[1], 'base64url'));
  for (const link of [await fp(o), content, `FJ2-${content}`, 'order-7', { iss, op_id: 'ord_7' }]) {
    const e = await ask([o, await later('refund', { follows: link }, { jti: 'refund-1', facts: usd('10.00') })]);
    assert.equal(e.answer, 'agree', JSON.stringify(link) + JSON.stringify(e.findings)); assert.equal(e.refunds[0].says, '10.00 USD');
  }
});
test('two partial refunds on one order add up', async () => {
  const o = await order(); const f = { follows: await fp(o) };
  const e = await ask([o, await later('refund', f, { jti: 'refund-1', facts: usd('10.00') }), await later('refund', f, { jti: 'refund-2', iat: T0 + 60, facts: usd('5.00') })]);
  assert.equal(e.answer, 'agree'); assert.deepEqual([e.refunds[0].says, e.refunds[0].count], ['15.00 USD', 2]);
});
test("another witness that names the order number means the order, not its refunds", async () => {
  const o = await order(); const p = await pay.say('payment', T0 + 5, { about: { iss, op_id: 'ord_7' }, facts: usd('48.00') });
  const e = await ask([o, p, await later('refund', { follows: await fp(o) }, { facts: usd('10.00') })], { expected: both });
  assert.equal(e.answer, 'refund_open'); assert.ok(!has(e, 'names_two'));
});
test('a first receipt still needs its request, and the answer says which part is missing', async () => {
  const { request_digest, dpop_kid, ...rest } = draft({ iss }); const [r] = await read([await shop.sign(rest)]);
  assert.equal(r.code, 'not_receipt_fields'); assert.match(r.why, /signature is good.*request_digest and dpop_kid/);
});
test('two receipts under one number that name nothing still contradict each other', async () => {
  const e = await ask([await order(), await order({ facts: usd('1.00') })]); assert.ok(has(e, 'contradicts_itself')); assert.notEqual(e.answer, 'agree');
  const linked = await order(); const e3 = await ask([linked, await later('refund', { follows: await fp(linked) }, { facts: usd('10.00') }), await order({ facts: usd('1.00') })]);
  assert.ok(has(e3, 'contradicts_itself')); assert.notEqual(e3.answer, 'agree');
});
test('naming a receipt nobody has does not get a second story through', async () => {
  for (const link of [{ supersedes: 'f'.repeat(64) }, { follows: 'f'.repeat(64) }, { supersedes: 'rcpt_none' }, { follows: 'rcpt_none' }]) {
    const e = await ask([await order(), await later('order', link, { facts: usd('1.00') })]); assert.notEqual(e.answer, 'agree', JSON.stringify(link)); assert.ok(e.findings.length);
  }
});
test('naming the first receipt does not make a second price agree', async () => {
  const o = await order(); const e = await ask([o, await later('order', { follows: await fp(o) }, { facts: usd('1.00') })]); assert.notEqual(e.answer, 'agree');
  const c = await ask([o, await later('order', { supersedes: await fp(o) }, { facts: usd('40.00') })]); assert.equal(c.answer, 'agree'); assert.equal(c.witnesses[0].total, '40.00 USD'); // an open correction
});
test('one ID on two different receipts: neither counts, linked or not', async () => {
  const one = await step(1, 'order_placed'); const swapped = await step(1, 'order_placed', undefined, { op_id: 'ord_8' }); const next = await step(2, 'payment_received', 'rcpt_1');
  const e = await ask([one, swapped, next]); assert.ok(has(e, 'contradicts_itself')); assert.equal(e.problems.filter((p) => p.code === 'id_reused').length, 2); assert.notEqual(e.answer, 'agree');
});
test('two that replace each other by ID go round in a circle, so neither counts', async () => {
  const e = await ask([await step(1, 'refunded', 'rcpt_2'), await step(2, 'order_placed', 'rcpt_1')]); assert.ok(has(e, 'contradicts_itself')); assert.equal(e.answer, 'no_event');
});
test('two different next steps leave no latest word', async () => { const e = await ask([await step(1, 'order_placed'), await step(2, 'refunded', 'rcpt_1'), await step(3, 'cancelled', 'rcpt_1')]); assert.equal(e.answer, 'disagree'); assert.ok(has(e, 'split')); });
test("nobody else can use a store's IDs or number", async () => {
  const o = await order({ jti: 'order-7' }); const { request_digest, dpop_kid, ...rest } = draft({ iss: 'https://evil.example', op_id: 'ord_7', jti: 'refund-9', type: 'refund', iat: T0 + 9, supersedes: 'order-7', facts: usd('48.00') });
  const e = await ask([o, await evil.sign(rest)]); assert.equal(e.answer, 'agree'); assert.equal(e.refunds.length, 0); assert.equal(e.witnesses[0].replaced, 0);
});
test('a broken fingerprint is not read as an ID', async () => {
  for (const bad of [`sha256:${'a'.repeat(63)}`, 'a'.repeat(63), 'A'.repeat(64), `FJ2-${'a'.repeat(60)}`, 'abc', 'has space', 7]) { const [r] = await read([await later('refund', { supersedes: bad })]); assert.equal(r.code, 'bad_fields', String(bad)); }
});
test("a later step after the time you ask about isn't held against the order", async () => {
  const e = await ask([await order(), await later('refund', { follows: await fp(await order()) }, { iat: T0 + 500, facts: usd('5.00') })], { asOf: T0 + 100 }); assert.ok(!has(e, 'later_contradiction') && !has(e, 'contradicts_itself'));
});

// The same content as a Frijolito-shaped file, signed with a store's own key.
const k = generateKeyPairSync('ed25519'); const jwk = k.publicKey.export({ format: 'jwk' }); const kid = 'store-1'; const pq = ml_dsa65.keygen(new Uint8Array(32).fill(7)); const pqHex = Buffer.from(pq.publicKey).toString('hex');
const ring = keysFromList({ 'shop.example': { keys: [{ ...jwk, kid }] } });
const file = (body, over = {}) => { const h = createHash('sha256').update(canonical(body)).digest('hex'); return { bundle_version: 'frijolito-bundle/1', kind: 'fj2', receipt: { receipt_id: `FJ2-${h}`, receipt_hash: h, body, signature: { alg: 'Ed25519', key_id: kid, sig: sign(null, Buffer.from(h, 'hex'), k.privateKey).toString('hex') }, ...over }, root_proof: null }; };
const plain = () => draft({ iss, op_id: 'ord_7', rid: 'rcpt_1', event: 'order_placed' }); const full = () => ({ ...plain(), schema_version: '2.0' });
const look = (f, o = {}) => checkStoreFile(f, { keysFor: ring, ...o });
test('a store file with a good signature is told what it lacks, and does not pass', async () => {
  const r = await look(file(plain(), { receipt_id: 'rcpt_1' })); assert.deepEqual([r.signature, r.code, r.signed, r.missing, r.statement], ['refused', 'incomplete', true, ['version', 'id'], null]); assert.match(r.why, /signature is good/); assert.match(r.notes.join(), /schema_version.*FJ2-/);
  assert.deepEqual((await look(file(full(), { receipt_id: 'rcpt_1' }))).missing, ['id']); assert.deepEqual((await look(file(plain()))).missing, ['version']);
  const ok = await look(file(full())); assert.equal(ok.signature, 'verified', ok.why); assert.equal(ok.statement.host, 'shop.example'); assert.ok(!ok.statement.not_understood.includes('schema_version'));
});
test('a store file: swapped number, changed content, wrong signer', async () => {
  for (const id of [`FJ2-${'0'.repeat(64)}`, '0'.repeat(64), 'rcpt_2', undefined, 7]) for (const b of [plain(), full()]) assert.equal((await look(file(b, { receipt_id: id }))).code, 'id_binding', String(id));
  const x = file(full()); x.receipt.body.subject = 'someone-else'; assert.equal((await look(x)).code, 'hash_mismatch');
  const y = file(full()); y.receipt.signature.sig = `00${y.receipt.signature.sig.slice(2)}`; assert.equal((await look(y)).code, 'signature_invalid');
  const z = file(full()); z.receipt.signature.key_id = 'other'; assert.equal((await look(z)).signature, 'unchecked');
  const w = file(full()); w.receipt.signature.signer = 'https://evil.example'; assert.equal((await look(w)).code, 'signer_mismatch');
});
test('a store file: a second signature can not be taken off, added or faked', async () => {
  const body = { ...plain(), schema_version: '2.1' }; const h = file(body).receipt.receipt_hash; const pq_signature = { alg: 'ML-DSA-65', key_id: 'pq-1', sig: Buffer.from(ml_dsa65.sign(new Uint8Array(Buffer.from(h, 'hex')), pq.secretKey)).toString('hex') };
  const secondKey = (host, id) => (host === 'shop.example' && id === 'pq-1' ? pqHex : undefined);
  assert.equal((await look(file(body, { pq_signature }), { secondKey })).signature, 'verified');
  assert.equal((await look(file(body), { secondKey })).code, 'signature_policy'); // taken off
  assert.equal((await look(file(body, { pq_signature }))).signature, 'unchecked'); // no key for it: never waved through
  assert.equal((await look(file(body, { pq_signature: { ...pq_signature, sig: `00${pq_signature.sig.slice(2)}` } }), { secondKey })).code, 'signature_invalid');
  assert.equal((await look(file(full(), { pq_signature }), { secondKey })).code, 'signature_policy'); // added
  assert.equal((await look(file({ ...plain(), schema_version: '9.9' }))).code, 'unsupported_schema');
});
test("a file that says Frijolito signed it never takes the store's road", () => { assert.ok(!isStoreFile(file({ ...full(), issuer: 'frijolito-notary' }))); assert.ok(!isStoreFile({ ...file(full()), kind: 'fj1' })); for (const x of [null, 1, {}, { bundle_version: 'frijolito-bundle/1', kind: 'fj2' }]) assert.ok(!isStoreFile(x)); });

test('a test address counts only with its own keys in hand', async () => {
  assert.equal(localHost('https://127.0.0.1:8443'), '127.0.0.1:8443'); assert.equal(localHost('localhost:80'), 'localhost:80');
  for (const x of ['http://127.0.0.1:8443', 'https://127.0.0.2:1', 'https://shop.example:8443', 'https://x@localhost:1', 'https://localhost:1/x', 'https://192.168.0.1', 7]) assert.equal(localHost(x), null, String(x));
  assert.throws(() => hostOf('https://127.0.0.1:8443')); assert.throws(() => hostOf('https://127.0.0.1:8443', ['127.0.0.1:1'])); assert.equal(hostOf('https://127.0.0.1:8443', ['127.0.0.1:8443']), '127.0.0.1:8443');
  assert.equal(parentOf('127.0.0.1:1'), parentOf('localhost:2')); // two ports on one computer are one voice
});
test('command line: a test store, its key file, and the chain', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'orc-')); const bin = new URL('../bin/open-check.mjs', import.meta.url).pathname; const at = (n, v) => { writeFileSync(join(dir, n), typeof v === 'string' ? v : JSON.stringify(v)); return join(dir, n); };
  const go = (...a) => spawnSync(process.execPath, [bin, ...a, '--offline'], { encoding: 'utf8' }); const host = 'https://127.0.0.1:8443'; const body = { ...plain(), iss: host };
  const keys = at('k.json', { issuer_keys: [{ issuer: host, alg: 'Ed25519', key_id: kid, public_key: Buffer.from(jwk.x, 'base64url').toString('hex') }] });
  const part = go(at('a.json', file(body, { receipt_id: 'rcpt_1' })), '--keys', keys); assert.equal(part.status, 1); assert.match(part.stdout, /SIGNED, NOT COMPLETE {2}127\.0\.0\.1:8443/);
  const whole = at('b.json', file({ ...body, schema_version: '2.0' })); assert.equal(go(whole, '--keys', keys).status, 0); assert.equal(go(whole).status, 1);
  const r = go(at('c.txt', [await step(1, 'order_placed'), await step(2, 'refunded', 'rcpt_1')].join('\n')), '--keys', at('s.json', keysOf(shop)), '--expect', 'Shop=shop.example');
  assert.match(r.stdout, /after 1 earlier receipt it replaces/); assert.equal(r.status, 2);
});
