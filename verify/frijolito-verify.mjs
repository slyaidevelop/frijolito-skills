#!/usr/bin/env node
// Frijolito open checker. Verifies a Frijolito receipt without trusting
// frijolito.app: every signature and hash is checked here, on your machine.
//
//   npx -y github:slyaidevelop/frijolito-skills FJ-20261212-011-f6b2c4234315
//   npx -y github:slyaidevelop/frijolito-skills ./FJ-....frijolito.json --offline
//
// Receipt ID: fetches the public proof, then checks the daily root (Ed25519 +
// SLH-DSA-SHA2-128s), that the receipt's hash is inside it (RFC 9162 Merkle
// inclusion), and that the ID matches that hash.
// Receipt file (frijolito-bundle/1): also re-hashes the full receipt body and
// checks the receipt's own Ed25519 + ML-DSA-65 signatures. With --offline it
// makes no network call at all and uses the keys pinned in this package.
import { createHash, createPublicKey, verify as nodeVerify } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

const BASE = 'https://frijolito.app/api/functions';
const PINNED = JSON.parse(readFileSync(new URL('./frijolito-keys.json', import.meta.url), 'utf8')).issuer_keys;
const HEX = /^[0-9a-f]{64}$/;
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const sha256 = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const canonical = (o) => o === null || typeof o !== 'object' ? JSON.stringify(o)
  : Array.isArray(o) ? '[' + o.map(canonical).join(',') + ']'
  : '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
const sha256Hex = (s) => createHash('sha256').update(s).digest('hex');

function ed25519(sigHex, msg, pubHex) {
  try {
    const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubHex, 'hex')]), format: 'der', type: 'spki' });
    return nodeVerify(null, Buffer.from(msg), key, Buffer.from(sigHex, 'hex'));
  } catch { return false; }
}
const pq = (fn, sigHex, msg, pubHex) => { try { return fn.verify(fromHex(sigHex), msg, fromHex(pubHex)); } catch { return false; } };

// RFC 9162 §2.1.3.2
function rootFromInclusion(leaf, index, size, path) {
  let fn = index, sn = size - 1, r = Buffer.from(leaf, 'hex');
  for (const p of path.map((x) => Buffer.from(x, 'hex'))) {
    if (sn === 0) return null;
    if ((fn & 1) === 1 || fn === sn) { r = sha256(Buffer.of(1), p, r); while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = sha256(Buffer.of(1), r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 ? r.toString('hex') : null;
}

// The signatures each receipt version must carry. A missing or extra one fails, so a signature can't be stripped off.
const MUST_SIGN = { '1.0': ['Ed25519'], '1.1': ['Ed25519', 'ML-DSA-65'], '2.0': ['Ed25519'], '2.1': ['Ed25519', 'ML-DSA-65'] };

const results = [];
const check = (label, ok, note = '') => { results.push({ label, ok }); console.log(`${ok ? '  PASS' : '  FAIL'}  ${label}${note ? `  (${note})` : ''}`); return ok; };
const info = (label) => console.log(`  ----  ${label}`);

async function getJson(url, body) {
  const r = await fetch(url, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
  if (!r.ok) throw new Error(`${url} answered ${r.status}`);
  return r.json();
}

async function keys(offline) {
  if (offline) return PINNED;
  const live = (await getJson(`${BASE}/notaryDescriptor`)).issuer_keys;
  for (const p of PINNED) {
    const l = live.find((k) => k.key_id === p.key_id);
    if (!l || l.public_key !== p.public_key) check(`published key ${p.alg} ${p.environment} matches the copy pinned in this checker`, false);
  }
  return live;
}
const findKey = (ks, alg, env, keyId) => ks.find((k) => k.alg === alg && k.environment === env && (!keyId || k.key_id === keyId));

function checkRoot(proof, ks, env) {
  const root = proof.root || proof;
  check('daily root body hashes to its root_hash', sha256Hex(canonical(root.body)) === root.root_hash);
  const msg = fromHex(root.root_hash);
  for (const s of root.signatures || []) {
    const k = findKey(ks, s.alg, env, s.key_id);
    if (!k) { check(`root ${s.alg} key is published`, false); continue; }
    const ok = s.alg === 'Ed25519' ? ed25519(s.sig, msg, k.public_key) : s.alg === 'SLH-DSA-SHA2-128s' ? pq(slh_dsa_sha2_128s, s.sig, msg, k.public_key) : false;
    check(`daily root #${root.root_seq ?? root.body?.root_seq} signed ${s.alg}`, ok);
  }
  const algs = (root.signatures || []).map((s) => s.alg);
  check('daily root carries both the classic and the post-quantum signature', algs.includes('Ed25519') && algs.includes('SLH-DSA-SHA2-128s'));
  const leaf = sha256(Buffer.of(0), Buffer.from(proof.receipt_hash, 'hex'), Buffer.from(proof.salt, 'hex')).toString('hex');
  check('receipt hash + salt give the committed leaf', leaf === proof.leaf);
  check('Merkle inclusion proof leads to the signed root (RFC 9162)', rootFromInclusion(proof.leaf, proof.leaf_index, root.body.leaf_count, proof.audit_path) === root.body.merkle_root);
  const heights = (proof.ots_proofs || []).flatMap((p) => p.bitcoin_heights || []);
  info(heights.length ? `Bitcoin anchor: OpenTimestamps proof confirmed at block ${Math.min(...heights)} (check with \`ots verify\`)` : `Bitcoin anchor: ${proof.anchor_status || 'pending'}`);
  if (proof.tsa_stamp) info(`RFC 3161 timestamp from ${proof.tsa_stamp.tsa} at ${proof.tsa_stamp.stamped_at}`);
  if (proof.rekor_entry) info(`Sigstore Rekor entry: ${proof.rekor_entry.url}`);
}

async function main() {
  const args = process.argv.slice(2);
  const offline = args.includes('--offline');
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) { console.log('Usage: frijolito-verify <FJ-receipt-id | receipt-file.json> [--offline]'); process.exit(2); }
  console.log(`\nfrijolito. open checker\n`);
  const ks = await keys(offline);

  if (existsSync(target)) {
    const file = JSON.parse(readFileSync(target, 'utf8'));
    const b = file.bundle || file;
    if (b.bundle_version !== 'frijolito-bundle/1') throw new Error('not a frijolito-bundle/1 file');
    const r = b.receipt;
    const env = b.root_proof?.root?.environment || (r.body?.demo === true ? 'demo' : 'production');
    console.log(`Receipt ${r.receipt_id} (${env})\n`);
    const must = MUST_SIGN[r.body?.schema_version];
    const has = (b.kind === 'fj1' ? r.signatures || [] : [r.signature, r.pq_signature]).filter(Boolean).map((s) => s.alg);
    check('receipt carries exactly the signatures its version requires', !!must && must.join() === has.join(), must ? must.join(' + ') : 'unknown version');
    if (b.kind === 'fj1') {
      const h = sha256Hex(canonical(r.body));
      check('receipt body hashes to its receipt hash', h === r.body_hash);
      check('receipt ID ends with that hash', r.receipt_id.endsWith('-' + h.slice(0, 12)));
      for (const s of r.signatures) {
        const k = findKey(ks, s.alg, env, s.key_id);
        const ok = !!k && (s.alg === 'Ed25519' ? ed25519(s.sig, fromHex(h), k.public_key) : s.alg === 'ML-DSA-65' ? pq(ml_dsa65, s.sig, fromHex(h), k.public_key) : false);
        check(`receipt signed ${s.alg}`, ok);
      }
      if (r.body.supersedes) info(`This receipt corrects ${r.body.supersedes}`);
    } else {
      const h = sha256Hex(canonical(r.body));
      check('receipt body hashes to its receipt hash', h === r.receipt_hash);
      check('receipt ID is that hash', r.receipt_id === `FJ2-${h}`);
      for (const s of [r.signature, r.pq_signature].filter(Boolean)) {
        const k = findKey(ks, s.alg, env, s.key_id);
        const ok = !!k && (s.alg === 'Ed25519' ? ed25519(s.sig, fromHex(r.receipt_hash), k.public_key) : pq(ml_dsa65, s.sig, fromHex(r.receipt_hash), k.public_key));
        check(`receipt signed ${s.alg}`, ok);
      }
    }
    if (b.root_proof) {
      check('the daily root proof is for this receipt', b.root_proof.receipt_hash === sha256Hex(canonical(r.body)));
      checkRoot(b.root_proof, ks, env);
    } else info('Not in a daily root yet (roots are built once a day).');
  } else {
    if (offline) throw new Error('--offline needs a receipt file; a receipt ID has to be looked up.');
    const v = await getJson(`${BASE}/verify_receipt`, { receipt_id: target });
    console.log(`Receipt ${target}\n`);
    if (!check(`frijolito.app says ${v.verdict}`, v.verdict === 'VALID')) process.exit(1);
    const env = v.demo ? 'demo' : 'production';
    if (v.root) {
      check('receipt ID ends with the hash committed in the root', target.endsWith('-' + (target.startsWith('FJ2-') ? v.root.receipt_hash : v.root.receipt_hash.slice(0, 12))));
      checkRoot(v.root, ks, env);
      info('Download the receipt file from its verify page to also check its own signatures offline.');
    } else info(`Not in a daily root yet (${v.root_reason}). Roots are built once a day; run this again tomorrow.`);
  }
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${failed ? `NOT VERIFIED: ${failed} check(s) failed` : `VERIFIED: ${results.length} checks passed`}\n`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(`\nCould not check: ${e.message}\n`); process.exit(2); });
