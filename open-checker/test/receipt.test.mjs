import test from 'node:test';
import assert from 'node:assert/strict';
import { checkReceipt, keysFromList } from '../lib/receipt.js';
import { toB64u, fromB64u, utf8, sha256Hex, digestHex, show } from '../lib/bytes.js';
import { hostOf, lookalike } from '../lib/names.js';
import { parseStrict } from '../lib/json.js';
import { signer, signRaw, draft, keysOf, fp, T0 } from './sign.js';

const shop = await signer('shop.example');
const ed = await signer('ed.example', { alg: 'EdDSA' });
const evil = await signer('evil.example', { kid: 'shop.example-1' });
const keys = keysOf(shop, ed, evil);
const run = (jws, o = {}) => checkReceipt(jws, { from: 'shop.example', keysFor: keysFromList(o.keys ?? keys), ...o });
const refused = async (p, code) => { const r = await p; assert.equal(r.signature, 'refused', r.code); assert.equal(r.code, code); assert.equal(r.statement, null); };
const unchecked = async (p, code) => { const r = await p; assert.equal(r.signature, 'unchecked', r.code); assert.equal(r.code, code); assert.equal(r.statement, null); };

test('a draft receipt verifies with ES256 and EdDSA, and never claims to be current', async () => {
  for (const [s, from] of [[shop, 'shop.example'], [ed, 'ed.example']]) {
    const r = await run(await s.sign(draft()), { from });
    assert.equal(r.signature, 'verified'); assert.equal(r.current, 'unknown'); assert.equal(r.signer.named_inside, false);
  }
});
test('it says when the signer is only your word', async () => {
  const copycat = { 'shop.example': shop.jwks, 'evil.example': shop.jwks };
  const jws = await shop.sign(draft());
  const r = await run(jws, { from: 'evil.example', keys: copycat }); // anyone can republish a public key
  assert.equal(r.signature, 'verified'); assert.match(r.notes.join(), /doesn't name its signer/);
  const named = await shop.sign(draft({ iss: 'https://shop.example' }));
  await refused(run(named, { from: 'evil.example', keys: copycat }), 'signer_mismatch');
});
test('without a signer named anywhere it asks, and does not guess', async () => unchecked(run(await shop.sign(draft()), { from: undefined }), 'signer_unknown'));
test('one changed character breaks it', async () => {
  const [h, p, s] = (await shop.sign(draft())).split('.');
  const body = JSON.parse(new TextDecoder().decode(fromB64u(p))); body.op_id = '1043';
  await refused(run([h, toB64u(utf8(JSON.stringify(body))), s].join('.')), 'signature_wrong');
});
test('signing methods: none, HMAC with the public key, RSA, and swapped types are all refused', async () => {
  for (const alg of ['none', 'HS256', 'RS256', 'ES256K', 'ES384', 'constructor', '__proto__', 7, null]) await refused(run(await shop.sign(draft(), { alg })), 'algorithm');
  await refused(run(await shop.sign(draft(), { alg: 'EdDSA' })), 'key_mismatch');
});
test('an EdDSA key can not be used to check ES256 and back', async () => {
  await refused(run(await ed.sign(draft(), { alg: 'ES256' }), { from: 'ed.example' }), 'key_mismatch');
});
test('its own key, key address or special handling never helps it', async () => {
  const r = await run(await evil.sign(draft(), { jwk: evil.jwk }));
  assert.equal(r.code, 'signature_wrong');
  for (const extra of [{ crit: ['x'], x: 1 }, { b64: false }, { zip: 'DEF' }]) await refused(run(await shop.sign(draft(), extra)), 'header_extra');
  await refused(run(await shop.sign(draft(), { typ: 'dpop+jwt' })), 'wrong_kind');
  await refused(run(await shop.sign(draft(), { typ: 'at+jwt' })), 'wrong_kind');
});
test('same key name, other key: refused', async () => refused(run(await evil.sign(draft())), 'signature_wrong'));
test('key lists: missing, doubled, leaked, weak and not for signing', async () => {
  const jws = await shop.sign(draft());
  const list = (...k) => ({ 'shop.example': { keys: k } });
  await unchecked(run(jws, { keys: list() }), 'key_not_listed');
  await unchecked(run(jws, { keys: list(shop.jwk, evil.jwk) }), 'key_ambiguous');
  await unchecked(run(jws, { keys: list({ ...shop.jwk, d: 'x' }) }), 'key_leaked');
  await refused(run(jws, { keys: list({ ...shop.jwk, use: 'enc' }) }), 'key_not_for_signing');
  await refused(run(jws, { keys: list({ ...shop.jwk, key_ops: ['sign'] }) }), 'key_not_for_signing');
  await refused(run(jws, { keys: list({ ...shop.jwk, alg: 'ES384' }) }), 'key_mismatch');
  await unchecked(run(jws, { keys: { 'shop.example': { keys: 'no' } } }), 'bad_key_list');
  await unchecked(run(jws, { keys: { 'shop.example': [] } }), 'bad_key_list');
  await unchecked(run(jws, { keys: {} }), 'no_keys_here');
  await unchecked(run(jws, { keys: list({ ...shop.jwk, x: toB64u(new Uint8Array(32)) }) }), 'bad_key');
  const weak = new Uint8Array(32); weak[0] = 1;
  const one = new Uint8Array(64); one[0] = 1; // with this key, this signature "verifies" for any message in some libraries
  const h = toB64u(utf8(JSON.stringify({ alg: 'EdDSA', kid: 'w' }))); const b = toB64u(utf8(JSON.stringify(draft())));
  for (const top of [0, 0x80]) { const x = weak.slice(); x[31] |= top; await unchecked(run(`${h}.${b}.${toB64u(one)}`, { keys: list({ kty: 'OKP', crv: 'Ed25519', kid: 'w', x: toB64u(x) }) }), 'key_weak'); }
});
test('content that two programs could read differently is refused', async () => {
  const raw = (p) => signRaw(shop, JSON.stringify({ alg: 'ES256', kid: shop.kid }), p);
  const j = JSON.stringify(draft());
  await refused(run(await raw(j.replace('{', '{"op_id":"9",'))), 'bad_payload');
  await refused(run(await raw(j.replace('{', '{"op\\u005fid":"9",'))), 'bad_payload');
  await refused(run(await raw(j.replace('{', '{"__proto__":{"op_id":"9"},'))), 'bad_payload');
  await refused(run(await raw(j.replace('{', '{"n":1e400,'))), 'bad_payload');
  await refused(run(await raw(j.replace('{', '{"n":9007199254740993,'))), 'bad_payload');
  await refused(run(await raw(j.replace('{', '{"n":"\\ud800",'))), 'bad_payload');
  await refused(run(await raw(Uint8Array.of(0xff, 0xfe))), 'bad_payload');
  await refused(run(await raw(`\ufeff${j}`)), 'bad_payload');
  await refused(run(await raw(`${'['.repeat(40)}${']'.repeat(40)}`)), 'bad_payload');
  await refused(run(await raw('[1]')), 'bad_payload');
  const dupHead = await signRaw(shop, `{"alg":"none","alg":"ES256","kid":"${shop.kid}"}`, j);
  await refused(run(dupHead), 'bad_header');
});
test('size and shape limits', async () => {
  await refused(run('a'.repeat(70000)), 'too_large');
  for (const t of ['', 'x', 'a.b', 'a.b.c.d', '..', null, 5]) await refused(run(t), 'not_a_receipt');
  const jws = await shop.sign(draft());
  await refused(run(`${jws}=`), 'bad_signature_text');
  assert.equal((await run(jws.slice(0, -4))).signature, 'refused');
});
test('required fields, times and amounts', async () => {
  for (const k of ['op_id', 'request_digest', 'scope', 'subject', 'dpop_kid', 'iat']) { const d = draft(); delete d[k]; await refused(run(await shop.sign(d)), 'not_receipt_fields'); }
  for (const o of [{ iat: '1' }, { iat: -1 }, { iat: T0 * 1000 }, { op_id: 7 }, { request_digest: 'nope' }, { facts: { amount: 48 } }, { facts: { amount: '-1', currency: 'USD' } }, { facts: { amount: '1e3', currency: 'USD' } }, { facts: { amount: '5' } }, { supersedes: 'x' }, { supersedes: [`${'a'.repeat(64)}`, `${'b'.repeat(64)}`] }, { about: [] }, { latest: [] }, { basis: 'vibes' }]) await refused(run(await shop.sign(draft(o))), 'bad_fields');
  await refused(run(await shop.sign({ sub: 'x', iat: T0, exp: T0 + 5 })), 'not_receipt_fields'); // an ordinary login token
});
test('unknown fields are named, not hidden', async () => {
  const r = await run(await shop.sign(draft({ refundable: false, facts: { note: 'hi', item: 'Mug' } })));
  assert.deepEqual(r.statement.not_understood, ['refundable', 'facts.note']);
});
test('content sent separately', async () => {
  const jws = await shop.sign(draft()); const [h, p, s] = jws.split('.');
  await unchecked(run(`${h}..${s}`), 'body_missing');
  assert.equal((await run(`${h}..${s}`, { body: fromB64u(p) })).signature, 'verified');
  await refused(run(jws, { body: 'x' }), 'two_bodies');
});
test('the request you hold must be the one it is for', async () => {
  const jws = await shop.sign(draft({ request_digest: await sha256Hex('POST /orders') }));
  assert.equal((await run(jws, { request: 'POST /orders' })).signature, 'verified');
  await refused(run(jws, { request: 'POST /order' }), 'request_mismatch');
});
test('a rewritten ES256 signature is the same receipt, not a second one', async () => {
  const jws = await shop.sign(draft()); const [h, p, s] = jws.split('.');
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const sig = Buffer.from(fromB64u(s)); const S = BigInt(`0x${sig.subarray(32).toString('hex')}`);
  const twin = `${h}.${p}.${toB64u(Buffer.concat([sig.subarray(0, 32), Buffer.from((n - S).toString(16).padStart(64, '0'), 'hex')]))}`;
  assert.notEqual(twin, jws);
  const [a, b] = [await run(jws), await run(twin)];
  assert.equal(b.signature, 'verified'); assert.equal(a.id, b.id);
});
test('addresses', () => {
  assert.equal(hostOf('https://Shop.Example/'), 'shop.example');
  assert.equal(hostOf('shop.example.'), 'shop.example');
  assert.equal(hostOf('bücher.example'), 'xn--bcher-kva.example');
  for (const a of ['http://shop.example', 'https://shop.example@evil.example', 'https://shop.example:8443', 'https://shop.example/x', 'https://shop.example?x', 'localhost', '127.0.0.1', '2130706433', '0x7f.1', '[::1]', 'printer.local', 'a b.example', 'shop.example\\@evil.example', '', 5, 'https://shop.example#x', 'db.internal', 'a.test']) assert.throws(() => hostOf(a), undefined, String(a));
});
test('lookalikes', () => {
  for (const h of ['sh0p.example', 'shop.evil', 'shop.example.evil.com', 'shoop.example', 'shpo.example', 's-hop.example', 'xn--shp-hsa.example', 'shop-example.com']) assert.ok(lookalike(h, 'shop.example'), h);
  for (const h of ['shop.example', 'pay.example', 'agent.example', 'eu.shop.example']) assert.equal(lookalike(h, 'shop.example'), null, h);
});
test('text from a receipt can not drive your screen', () => {
  assert.equal(show('\u001b[2Jok\u202Eevil'), '\ufffd[2Jok\ufffdevil');
  assert.equal(show('x'.repeat(200)).length, 80);
});
test('fingerprints in every accepted spelling', () => {
  const h = 'ab'.repeat(32);
  assert.equal(digestHex(h), h); assert.equal(digestHex(`sha256:${h}`), h); assert.equal(digestHex(toB64u(Buffer.from(h, 'hex'))), h);
  for (const x of [h.toUpperCase(), h.slice(1), '', null, `md5:${h}`]) assert.equal(digestHex(x), null);
});
test('ordinary JSON still reads', () => assert.deepEqual(parseStrict('{"a":[1,-2.5,{"b":"x\\"{","a":null}],"c":{"a":true}}'), { a: [1, -2.5, { b: 'x"{', a: null }], c: { a: true } }));

test('no signed field can hide behind others', async () => {
  const many = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`ref_${i}`, 'x']));
  const r = await run(await shop.sign(draft({ ...many, buyer_owes_extra: '900' })));
  assert.equal(r.statement.not_understood.length, 21); assert.match(r.notes.join(), /and 17 more/);
});
test('content sent separately must be bytes or text', async () => {
  for (const body of [3e8, -1, 9e15, {}, [1], null, true]) await refused(run('eyJhbGciOiJFUzI1NiIsImtpZCI6ImEifQ..AAAA', { body }), 'bad_payload');
});
