// Every receipt, key and address here is made up and signed on the spot.
// Most cases came from running this verifier against the draft's TypeScript
// reference on 2,870 altered receipts and key lists (Dec 19, 2026): each was
// accepted here and refused by the reference before the fix.
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { jcs, verifyDeliveryReceipt } from './verify-delivery-receipt.ts';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));
const te = new TextEncoder();
const b64 = (u: Uint8Array) => { let s = ''; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
const hex = async (s: string) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(s)))].map(b => b.toString(16).padStart(2, '0')).join('');
const pair = (n: number) => { const e = new Uint8Array(32).fill(n), m = ml_dsa65.keygen(new Uint8Array(32).fill(n + 100)); return { eSk: e, ePk: ed.getPublicKey(e), mSk: m.secretKey, mPk: m.publicKey }; };
const G = pair(1), K = pair(2);
const ISS = 'https://seller.example', T = 1797000000;
let pq = (msg: Uint8Array, sk: Uint8Array) => ml_dsa65.sign(msg, sk);
{ const t = te.encode('t'); let ok = false; try { ok = ml_dsa65.verify(pq(t, K.mSk), t, K.mPk); } catch { /* other argument order */ } if (!ok) pq = (msg, sk) => (ml_dsa65 as any).sign(sk, msg); }

const dir0 = () => ({ spec: 'x402-receipt-key-directory/1', issuer: ISS, epoch: 1, prevRoot: '0'.repeat(64), publishedAt: T - 1000,
  governanceKeys: [{ alg: 'ed25519', publicKey: b64(G.ePk) }, { alg: 'ml-dsa-65', publicKey: b64(G.mPk) }],
  keys: [{ kid: 'aaaa1111bbbb2222', alg: 'ed25519', publicKey: b64(K.ePk), use: 'x402-delivery-receipt', status: 'active', notBefore: T - 500, notAfter: null, revokedAt: null },
    { kid: 'cccc3333dddd4444', alg: 'ml-dsa-65', publicKey: b64(K.mPk), use: 'x402-delivery-receipt', status: 'active', notBefore: T - 500, notAfter: null, revokedAt: null }] } as any);
const pay0 = () => ({ version: 1, issuer: ISS, resourceUrl: ISS + '/api/thing', method: 'POST', scheme: 'exact', network: 'eip155:8453', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  payTo: '0x1111111111111111111111111111111111111111', amount: '10000', payer: '0x2222222222222222222222222222222222222222', transaction: '0x' + 'ab'.repeat(32), logIndex: 2, paymentId: null,
  responseStatus: 201, responseContentType: 'application/json', delivery: { mode: 'body', sha256: 'cd'.repeat(32) }, keyDirectoryEpoch: 1, keyDirectoryDigest: '', issuedAt: T } as any);

async function seal(d: any, p: any) {
  const so = (a: any[], f: string) => [...a].sort((x, y) => (x[f] < y[f] ? -1 : x[f] > y[f] ? 1 : 0));
  d.root = await hex(jcs({ spec: d.spec, issuer: d.issuer, epoch: d.epoch, prevRoot: d.prevRoot, publishedAt: d.publishedAt, governanceKeys: so(d.governanceKeys, 'alg'), keys: so(d.keys, 'kid') }));
  const gm = te.encode(`x402-receipt-key-directory/1\n${d.root}`);
  d.signatures = [{ alg: 'ed25519', signature: b64(ed.sign(gm, G.eSk)) }, { alg: 'ml-dsa-65', signature: b64(pq(gm, G.mSk)) }];
  p.keyDirectoryDigest = d.root;
  const m = te.encode(`x402-delivery-receipt/1\n${await hex(jcs(p))}`);
  return { payload: p, signatures: [{ alg: 'ed25519', kid: 'aaaa1111bbbb2222', signature: b64(ed.sign(m, K.eSk)) }, { alg: 'ml-dsa-65', kid: 'cccc3333dddd4444', signature: b64(pq(m, K.mSk)) }] };
}
const run = (r: any, d: any, path: 'session' | 'archival') => verifyDeliveryReceipt({ receipt: r, directory: d, directoryFetchedFrom: ISS, now: T + 10 }, { path, offline: true });
const core = (v: any) => ['integrity', 'authentic', 'trusted'].every(l => v.levels[l] === 'pass');
const eq = (a: unknown, b: unknown, m: string) => { if (a !== b) throw new Error(`${m}: got ${a}, wanted ${b}`); };
const flip = (s: string) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);

test('a well-formed receipt passes on both paths', async () => {
  const d = dir0(), r = await seal(d, pay0());
  eq(core(await run(r, d, 'session')), true, 'session'); eq(core(await run(r, d, 'archival')), true, 'archival');
});

test('archival refuses a receipt whose Ed25519 signature is broken (§6.1 no split verdict)', async () => {
  const d = dir0(), r = await seal(d, pay0());
  r.signatures[0].signature = flip(r.signatures[0].signature);
  const v = await run(r, d, 'archival');
  eq(v.levels.authentic, 'fail', 'archival authentic'); eq(v.reason?.code, 'SIGNATURE_INVALID', 'code');
});

test('archival refuses a receipt whose Ed25519 kid is not in the key list', async () => {
  const d = dir0(), r = await seal(d, pay0());
  r.signatures[0].kid = 'ffff0000ffff0000';
  eq((await run(r, d, 'archival')).reason?.code, 'KID_UNKNOWN', 'code');
});

test('archival refuses when the other algorithm\'s key was not authorized at signing time (§7.4)', async () => {
  const d = dir0(); d.keys[0].status = 'revoked'; d.keys[0].revokedAt = T - 100;
  const r = await seal(d, pay0());
  eq((await run(r, d, 'archival')).reason?.code, 'KEY_NOT_AUTHORIZED', 'archival'); 
});

for (const [name, f] of [
  ['an extra member on a key-list signature', (d: any) => { d.signatures[1].zz = 'x'; }],
  ['a duplicated key-list signature', (d: any) => { d.signatures.push({ ...d.signatures[0] }); }],
  ['a key-list signature with an unknown algorithm', (d: any) => { d.signatures[0].alg = 'ed25518'; }],
  ['a malformed key-list signature on the other path', (d: any) => { d.signatures[0].signature = d.signatures[0].signature.slice(0, -1); }],
  ['a missing key-list signature on the other path', (d: any) => { d.signatures.splice(0, 1); }],
] as const) {
  test(`both paths refuse ${name} (§7.3 exact shape)`, async () => {
    const d = dir0(), r = await seal(d, pay0()); f(d);
    for (const path of ['session', 'archival'] as const) { const v = await run(r, d, path); eq(core(v), false, path); eq(v.reason?.code, 'DIRECTORY_SHAPE', `${path} code`); }
  });
}

for (const [name, f] of [
  ['a small-order Ed25519 receipt key', (d: any) => { d.keys[0].publicKey = b64(new Uint8Array(32)); }],
  ['a non-canonical Ed25519 receipt key', (d: any) => { d.keys[0].publicKey = b64(new Uint8Array(32).fill(255)); }],
  ['the same public key under two kids', (d: any) => { d.keys.push({ ...d.keys[0], kid: 'zz' }); }],
  ['a key entry with an extra member', (d: any) => { d.keys[1].zz = 1; }],
  ['a negative publishedAt', (d: any) => { d.publishedAt = -1; }],
] as const) {
  test(`both paths refuse ${name}`, async () => {
    const d = dir0(); f(d); const r = await seal(d, pay0());
    for (const path of ['session', 'archival'] as const) eq(core(await run(r, d, path)), false, path);
  });
}

test('a negative response status is malformed', async () => {
  const d = dir0(), p = pay0(); p.responseStatus = -1; const r = await seal(d, p);
  eq((await run(r, d, 'session')).levels.integrity, 'fail', 'integrity');
});

test('the payment and the response body have to match what the client saw', async () => {
  const body = '{"ok":true}';
  const d = dir0(), p = pay0(); p.delivery.sha256 = await hex(body);
  const r = await seal(d, p);
  const settle = { success: true, transaction: p.transaction, network: p.network, payer: p.payer, amount: p.amount };
  const go = (more: any) => verifyDeliveryReceipt({ receipt: r, directory: d, directoryFetchedFrom: ISS, now: T + 10, settle, responseBody: body, ...more }, { path: 'session' });
  eq((await go({})).valid, true, 'as served');
  eq((await go({ responseBody: '{"ok":false}' })).reason?.code, 'DELIVERY_MISMATCH', 'another body');
  eq((await go({ settle: { ...settle, amount: '20000' } })).reason?.code, 'SETTLEMENT_MISMATCH', 'another amount');
  // An offer-receipt in the same settlement response has to name the same payment.
  const jws = (o: any) => `e30.${b64(te.encode(JSON.stringify(o))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}.sig`;
  const withOffer = (o: any) => ({ settle: { ...settle, extensions: { 'offer-receipt': { info: { receipt: { signature: jws(o) } } } } } });
  eq((await go(withOffer({ network: p.network, payer: p.payer, transaction: p.transaction }))).valid, true, 'same payment');
  eq((await go(withOffer({ network: p.network, payer: p.payer, transaction: '0x' + 'ee'.repeat(32) }))).reason?.code, 'OFFER_RECEIPT_MISMATCH', 'another payment');
});

// The draft publishes its own expected answers. Point X402_VECTORS at a copy of
// its delivery-receipt.vectors.json to run them too.
test('the draft\'s expected verdicts', { skip: !process.env.X402_VECTORS && 'set X402_VECTORS to run them' }, async () => {
  const vectors = JSON.parse(readFileSync(process.env.X402_VECTORS!, 'utf8'));
  const at = (ptr: string) => ptr.split('/').slice(1).reduce((o: any, k) => o[k.replace(/~1/g, '/').replace(/~0/g, '~')], vectors);
  for (const c of vectors.expectedVerdicts) {
    const inputs: any = {};
    for (const [k, v] of Object.entries(c.inputs) as [string, any][]) inputs[k] = v && typeof v === 'object' && '$ref' in v ? at(v.$ref) : v;
    const got: any = await verifyDeliveryReceipt(inputs, { path: c.path, offline: c.offline });
    for (const [l, want] of Object.entries(c.levels)) eq(got.levels[l], want, `${c.id} ${l}`);
    eq(got.valid, c.valid, `${c.id} valid`);
    eq(got.longTermEvidence, c.longTermEvidence, `${c.id} longTermEvidence`);
    eq(got.reason?.level, c.reason?.level, `${c.id} reason`);
  }
});
