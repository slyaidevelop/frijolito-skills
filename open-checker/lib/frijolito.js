// Frijolito's own receipts (frijolito-bundle/1), checked offline with Frijolito's published keys.
// Same rules as Frijolito's receipt specification: hash, id, every required signature, daily root.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { isObject, own } from './json.js';
import { digestHex } from './bytes.js';

export const HOST = 'frijolito.app';
export const ISSUER = 'frijolito-notary';
const HASH = /^[0-9a-f]{64}$/;
const FJ1_FIELDS = ['schema_version', 'moment_label', 'parties', 'document_hash', 'evidence_pointers', 'witness_model', 'witness_operator', 'external_ref', 'created_at', 'ledger_seq', 'prev_hash', 'status', 'demo', 'minted_by'];
const ROOT_FIELDS = ['schema_version', 'issuer', 'environment', 'root_seq', 'window_start', 'window_end', 'leaf_count', 'leaf_scheme', 'tree_scheme', 'merkle_root', 'prev_root_hash', 'sources', 'built_at', 'signers', 'signature_policy'];
export const POLICY = { '1.0': ['Ed25519'], '1.1': ['Ed25519', 'ML-DSA-65'], '2.0': ['Ed25519'], '2.1': ['Ed25519', 'ML-DSA-65'] };

export const canonical = (v) => {
  if (v === undefined || (typeof v === 'number' && !Number.isSafeInteger(v))) throw new Error('not canonical');
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  return Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
};
const sha = (...p) => { const h = createHash('sha256'); for (const x of p) h.update(x); return h.digest(); };
const shaHex = (s) => sha(s).toString('hex');
const buf = (h) => Buffer.from(h, 'hex');
const HEXES = /^([0-9a-f]{2})+$/;

function signed(alg, sig, hash, pub) {
  if (typeof sig !== 'string' || !HEXES.test(sig)) return false;
  try {
    if (alg === 'Ed25519') return sig.length === 128 && verify(null, buf(hash), createPublicKey({ key: Buffer.concat([buf('302a300506032b6570032100'), buf(pub)]), format: 'der', type: 'spki' }), buf(sig));
    const m = { 'ML-DSA-65': ml_dsa65, 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s }[alg];
    return !!m && m.verify(new Uint8Array(buf(sig)), new Uint8Array(buf(hash)), new Uint8Array(buf(pub)));
  } catch { return false; }
}
const keyId = (k) => shaHex(canonical(k.alg === 'Ed25519' ? { environment: k.environment, public_key: k.public_key } : { alg: k.alg, environment: k.environment, public_key: k.public_key }));
const trusted = (keys, alg, env, signs) => keys.filter((k) => k.issuer === ISSUER && k.alg === alg && k.environment === env && k.signs?.some((s) => s.startsWith(signs)) && k.key_id === keyId(k));

function rootFrom(leaf, index, size, path) { // RFC 9162 2.1.3.2
  if (![index, size].every(Number.isInteger) || index < 0 || index >= size || !path.every((p) => HASH.test(p))) return null;
  let fn = index; let sn = size - 1; let r = buf(leaf);
  for (const p of path.map(buf)) {
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) { r = sha(Buffer.of(1), p, r); while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); } } else r = sha(Buffer.of(1), r, p);
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 ? r.toString('hex') : null;
}

function rootProblem(p, hash, env, when, keys) {
  const b = own(p?.root, 'body');
  if (!isObject(b) || Object.keys(b).sort().join() !== [...ROOT_FIELDS].sort().join()) return 'root_shape';
  if (b.schema_version !== 'frijolito-root/1' || b.issuer !== ISSUER || b.environment !== env || b.leaf_scheme !== 'sha256(0x00 || receipt_hash || salt16)' || b.tree_scheme !== 'rfc9162-sha256') return 'root_binding';
  if (shaHex(canonical(b)) !== p.root.root_hash) return 'root_hash';
  const t = Date.parse(when);
  if (!(b.window_start === null || t >= Date.parse(b.window_start)) || !(t < Date.parse(b.window_end))) return 'root_window';
  const need = ['Ed25519', 'SLH-DSA-SHA2-128s'];
  const sigs = p.root.signatures;
  if (b.signature_policy !== 'all_required' || !Array.isArray(b.signers) || !Array.isArray(sigs) || b.signers.length !== 2 || sigs.length !== 2 || need.some((a, i) => b.signers[i]?.alg !== a || sigs[i]?.alg !== a)) return 'root_signature_policy';
  for (const [i, alg] of need.entries()) {
    const k = trusted(keys, alg, env, 'roots').find((x) => x.key_id === b.signers[i].key_id && x.public_key === b.signers[i].public_key);
    if (!k || sigs[i].key_id !== k.key_id) return 'root_untrusted_key';
    if (!signed(alg, sigs[i].sig, p.root.root_hash, k.public_key)) return 'root_signature_invalid';
  }
  if (p.receipt_hash !== hash || typeof p.salt !== 'string' || !/^[0-9a-f]{32}$/.test(p.salt) || sha(Buffer.of(0), buf(hash), buf(p.salt)).toString('hex') !== p.leaf) return 'root_leaf';
  if (!Array.isArray(p.audit_path) || p.audit_path.length > 64 || rootFrom(p.leaf, p.leaf_index, b.leaf_count, p.audit_path) !== b.merkle_root) return 'root_inclusion';
  return null;
}

function read(bundle, keys) {
  const r = own(bundle, 'receipt'); const b = own(r, 'body'); const fj2 = bundle.kind === 'fj2';
  if (!isObject(b)) return { reason: 'shape' };
  const policy = own(POLICY, String(b.schema_version));
  if (!policy || (fj2 !== String(b.schema_version).startsWith('2'))) return { reason: 'unsupported_schema' };
  const env = fj2 ? b.environment : b.demo === true ? 'demo' : b.demo === false ? 'production' : null;
  if (!['production', 'demo'].includes(env) || (fj2 ? b.issuer !== ISSUER : !FJ1_FIELDS.every((f) => Object.hasOwn(b, f)))) return { reason: 'shape' };
  const hash = shaHex(canonical(b));
  if (hash !== (fj2 ? r.receipt_hash : r.body_hash)) return { reason: 'hash_mismatch' };
  const when = fj2 ? b.issued_at : b.created_at;
  if (Number.isNaN(Date.parse(when))) return { reason: 'shape' };
  const idOk = fj2 ? r.receipt_id === `FJ2-${hash}` : /^FJ-\d{8}-\d{3}-[0-9a-f]{12}$/.test(r.receipt_id) && r.receipt_id.slice(-12) === hash.slice(0, 12) && r.receipt_id.slice(3, 11) === String(when).slice(0, 10).replaceAll('-', '');
  if (!idOk) return { reason: 'id_binding' };
  const sigs = fj2 ? [r.signature, ...(r.pq_signature === undefined ? [] : [r.pq_signature])] : r.signatures;
  if (!Array.isArray(sigs) || sigs.length !== policy.length || sigs.some((s, i) => s?.signer !== ISSUER || s?.role !== 'notary' || s?.alg !== policy[i])) return { reason: 'signature_policy' };
  let kid;
  for (const [i, alg] of policy.entries()) {
    const named = fj2 ? (alg === 'Ed25519' ? b.issuer_key_id : b.issuer_pq_key_id) : sigs[i].key_id;
    const list = trusted(keys, alg, env, fj2 ? 'FJ2- receipts' : 'FJ- receipts').filter((k) => named === undefined ? alg === 'Ed25519' : k.key_id === named);
    if (!list.length) return { reason: 'no_trusted_key' };
    if (fj2 && sigs[i].key_id !== named) return { reason: 'signature_policy' };
    const k = list.find((x) => signed(alg, sigs[i].sig, hash, x.public_key));
    if (!k) return { reason: 'signature_invalid' };
    kid ??= k.key_id;
  }
  if (bundle.root_proof) { const e = rootProblem(bundle.root_proof, hash, env, when, keys); if (e) return { reason: e }; }
  return { reason: null, env, hash, when, body: b, id: r.receipt_id, kid, fj2, rooted: !!bundle.root_proof };
}

const WHY = {
  no_trusted_key: "It names a key that isn't one of Frijolito's published keys.", hash_mismatch: 'It was changed after signing.', signature_invalid: "The signature doesn't match.",
  id_binding: "The receipt number doesn't belong to this receipt.", signature_policy: 'A signature it must carry is missing or out of place.',
};

export function checkFrijolito(file, keys) {
  const out = { signature: 'refused', code: null, why: null, current: 'unknown', signer: null, statement: null, notes: [] };
  const bundle = own(file, 'bundle') ?? file;
  let r;
  try { r = own(bundle, 'bundle_version') === 'frijolito-bundle/1' && ['fj1', 'fj2'].includes(bundle.kind) ? read(bundle, keys) : { reason: 'bundle_shape' }; } catch { r = { reason: 'malformed' }; }
  if (r.reason) return { ...out, code: r.reason, signature: r.reason === 'no_trusted_key' ? 'unchecked' : 'refused', why: WHY[r.reason] ?? (r.reason.startsWith('root') ? "The daily record attached to it doesn't belong to it." : "It isn't a Frijolito receipt this checker can read.") };
  const b = r.body;
  const pointers = r.fj2 ? [] : [b.document_hash, ...(Array.isArray(b.evidence_pointers) ? b.evidence_pointers.slice(0, 16).map((p) => own(p, 'sha256')) : [])];
  return {
    ...out, id: r.hash, signature: 'verified', signer: { host: HOST, keys_at: HOST, via: 'keys that ship with this checker', read_at: null, named_inside: true, key: r.kid },
    statement: {
      draft: false, signer_named: true, id: r.hash, content: r.hash, host: HOST, key: r.kid, keys_at: HOST, demo: r.env === 'demo', type: 'notary record', time: Math.floor(Date.parse(r.when) / 1000),
      op_id: null, name: r.id, digest: null, facts: {}, supersedes: typeof b.supersedes === 'string' ? [{ host: HOST, name: b.supersedes }] : [], follows: [],
      about: [...new Set(pointers.map(digestHex).filter(Boolean))].map((id) => ({ id, soft: true })), basis: 'told', told_by: [], latest: null, not_understood: [],
    },
    notes: [
      r.fj2 ? "Frijolito's observer recorded this from the store's platform. It is not a separate witness from that platform." : 'Frijolito signed what an app reported to it. Frijolito did not see the event.',
      ...(r.rooted ? ["It is inside Frijolito's signed daily record."] : []), ...(r.env === 'demo' ? ['It is a demo receipt.'] : []),
    ],
  };
}
