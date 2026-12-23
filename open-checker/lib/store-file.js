// A receipt file in Frijolito's shape (frijolito-bundle/1) that another signer signed with its own key.
// Same rules as Frijolito's own: hash, ID, a version, and exactly the signatures that version calls for.
// The difference is the answer: a good signature is called good, and what's missing is named, with the fix.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { isObject, own } from './json.js';
import { digestHex } from './bytes.js';
import { hostOf } from './names.js';
import { pickKey, thumbprint, Refused } from './jws.js';
import { settle, UNCHECKED } from './receipt.js';
import { canonical, ISSUER, POLICY } from './frijolito.js';

const buf = (h) => Buffer.from(h, 'hex');
const HEXES = /^([0-9a-f]{2})+$/;
export const isStoreFile = (file) => {
  const b = own(file, 'bundle') ?? file; const body = own(own(b, 'receipt'), 'body');
  return own(b, 'bundle_version') === 'frijolito-bundle/1' && own(b, 'kind') === 'fj2' && isObject(body) && own(body, 'issuer') !== ISSUER && typeof own(body, 'iss') === 'string';
};

/**
 * keysFor   async (host) => { host, jwks, keys_at, via }, the same as for a JWS
 * secondKey (host, key_id) => the signer's ML-DSA-65 public key as hex, or undefined
 */
export async function checkStoreFile(file, { keysFor, secondKey = () => undefined, local } = {}) {
  const out = { signature: 'unchecked', code: null, why: null, current: 'unknown', signer: null, statement: null, notes: [] };
  try {
    const bundle = own(file, 'bundle') ?? file; const r = bundle.receipt; const body = r.body;
    let hash; try { hash = createHash('sha256').update(canonical(body)).digest('hex'); } catch { throw new Refused('malformed', "Its content can't be read exactly."); }
    out.id = hash;
    let host; try { host = hostOf(body.iss, local); } catch (e) { throw new Refused('bad_signer', `The signer it names is ${e.message}.`); }
    out.claims = host;
    if (own(r, 'receipt_hash') !== hash) throw new Refused('hash_mismatch', 'It was changed after signing.');
    const first = own(r, 'signature'); const second = own(r, 'pq_signature');
    if (!isObject(first) || first.alg !== 'Ed25519' || typeof first.key_id !== 'string' || typeof first.sig !== 'string' || !HEXES.test(first.sig) || first.sig.length !== 128) throw new Refused('signature_policy', "Its first signature is missing or can't be read.");
    if (first.signer !== undefined) { let named; try { named = hostOf(first.signer, local); } catch { named = null; } if (named !== host) throw new Refused('signer_mismatch', 'The file names one signer and the signed content names another.'); }

    const found = await keysFor(host);
    out.signer = { host: found.host, keys_at: found.keys_at, via: found.via, read_at: found.read_at ?? null, named_inside: true };
    if (found.host !== host) throw new Refused('signer_mismatch', `It names ${host} as the signer, but these keys belong to ${found.host}.`);
    const jwk = pickKey(found.jwks, { alg: 'EdDSA', kid: first.key_id });
    out.signer.key = await thumbprint(jwk);
    if (!verify(null, buf(hash), createPublicKey({ key: jwk, format: 'jwk' }), buf(first.sig))) throw new Refused('signature_invalid', "The signature doesn't match.");

    const version = own(body, 'schema_version'); const need = [];
    if (version !== undefined) {
      const must = typeof version === 'string' && version.startsWith('2') ? own(POLICY, version) : undefined;
      if (!must) throw new Refused('unsupported_schema', "This checker doesn't know that version.");
      if (must.join() !== [first, second].filter((s) => s !== undefined).map((s) => own(s, 'alg')).join()) throw new Refused('signature_policy', 'A signature it must carry is missing or out of place.');
      if (must.length > 1) {
        const pub = secondKey(host, second.key_id);
        if (!pub) throw new Refused('no_keys_here', "There's no key here for its second signature, so that one can't be checked.");
        let ok = false; try { ok = HEXES.test(second.sig) && ml_dsa65.verify(new Uint8Array(buf(second.sig)), new Uint8Array(buf(hash)), new Uint8Array(buf(pub))); } catch { /* not a signature */ }
        if (!ok) throw new Refused('signature_invalid', "Its second signature doesn't match.");
      }
    } else need.push(['version', `Missing: a version. Put "schema_version": "2.0" in the content before signing (2.0 means one Ed25519 signature). Without it, nobody can tell if a second signature was taken off.`]);

    const id = own(r, 'receipt_id');
    if (id !== `FJ2-${hash}`) {
      const inside = own(body, 'jti') ?? own(body, 'rid');
      if (typeof id !== 'string' || /^FJ2?-/i.test(id) || digestHex(id) || id !== inside) throw new Refused('id_binding', "The receipt number doesn't belong to this receipt.");
      need.push(['id', 'Missing: an ID made from the hash. Make receipt_id "FJ2-" plus the receipt_hash. An ID the signer makes up can sit on two different receipts.']);
    }
    out.signed = true; // from here on, whatever is wrong is this signer's own doing
    if (need.length) {
      out.missing = need.map(([k]) => k);
      out.notes.push(...need.map(([, t]) => t));
      throw new Refused('incomplete', `The signature is good and nothing was changed. But this file format needs ${need.length === 1 ? 'one more thing' : 'two more things'}, so it doesn't count yet.`);
    }
    settle(out, body, { id: hash, content: hash, found, named: true, local });
    if (own(bundle, 'root_proof')) out.notes.push("It carries a daily record. This checker can only check Frijolito's own.");
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    out.signature = UNCHECKED.has(e.code) ? 'unchecked' : 'refused'; out.code = e.code; out.why = e.message; out.statement = null;
  }
  return out;
}
