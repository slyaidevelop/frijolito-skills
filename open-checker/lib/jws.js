// Compact JWS (RFC 7515) with the two algorithms the receipts draft allows.
// The signature maths is the platform's own WebCrypto. Nothing here is home-made.
import { parseStrict, isObject, own, LIMITS } from './json.js';
import { fromB64u, toB64u, utf8, sha256, sha256Hex, hex } from './bytes.js';

const ALGS = {
  EdDSA: { kty: 'OKP', crv: 'Ed25519', size: 32, sig: 64, imp: { name: 'Ed25519' }, ver: { name: 'Ed25519' } },
  ES256: { kty: 'EC', crv: 'P-256', size: 32, sig: 64, imp: { name: 'ECDSA', namedCurve: 'P-256' }, ver: { name: 'ECDSA', hash: 'SHA-256' } },
};
// Ed25519 points that accept a signature for almost any message (top bit cleared), as listed in libsodium.
const WEAK = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
]);

export class Refused extends Error { constructor(code, text) { super(text); this.code = code; } }

export function readJws(text, detached) {
  if (typeof text !== 'string') throw new Refused('not_a_receipt', 'This is not a signed receipt.');
  const t = text.trim();
  if (t.length > LIMITS.bytes) throw new Refused('too_large', 'This receipt is larger than any real one should be.');
  const parts = t.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[2]) throw new Refused('not_a_receipt', 'This is not a signed receipt.');
  let body = parts[1];
  if (body && detached !== undefined) throw new Refused('two_bodies', 'This receipt already holds its content, so a second copy is refused.');
  if (!body) {
    if (detached === undefined) throw new Refused('body_missing', 'The signed content was sent separately and is not here, so there is nothing to check.');
    const bytes = typeof detached === 'string' ? utf8(detached) : detached;
    if (!(bytes instanceof Uint8Array)) throw new Refused('bad_payload', "The content sent separately can't be read.");
    if (bytes.length > LIMITS.bytes) throw new Refused('too_large', 'This receipt is larger than any real one should be.');
    body = toB64u(bytes);
  }
  let header, payload, signature;
  try { header = parseStrict(fromB64u(parts[0])); } catch (e) { throw new Refused('bad_header', `The top of the receipt can't be read (${e.message}).`); }
  try { signature = fromB64u(parts[2]); } catch { throw new Refused('bad_signature_text', "The signature can't be read."); }
  let payloadBytes;
  try { payloadBytes = fromB64u(body); payload = parseStrict(payloadBytes); } catch (e) { throw new Refused('bad_payload', `The content can't be read safely (${e.message}).`); }
  if (!isObject(header)) throw new Refused('bad_header', "The top of the receipt can't be read.");
  if (!isObject(payload)) throw new Refused('bad_payload', 'The content is not a record.');
  return { header, payload, payloadBytes, signature, input: utf8(`${parts[0]}.${body}`) };
}

// Checks the header's promises before any key is looked up.
export function checkHeader(header) {
  const alg = own(header, 'alg');
  if (typeof alg !== 'string' || !Object.hasOwn(ALGS, alg)) throw new Refused('algorithm', 'It uses a signing method the receipts draft does not allow.');
  for (const k of ['crit', 'zip', 'b64']) if (own(header, k) !== undefined) throw new Refused('header_extra', 'It asks for special handling this checker does not do, so it is refused.');
  const typ = own(header, 'typ');
  if (typ !== undefined && !(typeof typ === 'string' && /^(jose|jwt|(application\/)?[a-z0-9.+-]*receipt[a-z0-9.+-]*)$/i.test(typ))) throw new Refused('wrong_kind', 'It was signed as another kind of document, not a receipt.');
  const kid = own(header, 'kid');
  if (typeof kid !== 'string' || !kid || kid.length > 512) throw new Refused('no_key_name', 'It does not say which key signed it.');
  return { alg, kid, brought: ['jwk', 'jku', 'x5u', 'x5c'].filter((k) => own(header, k) !== undefined) };
}

// Picks the one published key the receipt names.
export function pickKey(jwks, { alg, kid }) {
  const list = own(jwks, 'keys');
  if (!Array.isArray(list) || list.length > 100) throw new Refused('bad_key_list', "The signer's key list can't be read.");
  const named = list.filter((k) => own(k, 'kid') === kid);
  if (!named.length) throw new Refused('key_not_listed', "The key it names isn't on the signer's list. It may be an old key, or it was never theirs.");
  if (named.length > 1) throw new Refused('key_ambiguous', "The signer's list has two keys under that name, so it can't be settled.");
  const k = named[0];
  const want = ALGS[alg];
  if (own(k, 'd') !== undefined) throw new Refused('key_leaked', "The signer's list shows this key's secret half, so anyone could have signed it.");
  if (own(k, 'kty') !== want.kty || own(k, 'crv') !== want.crv || (own(k, 'alg') !== undefined && ![alg, want.crv].includes(k.alg))) throw new Refused('key_mismatch', 'The receipt and the key do not use the same signing method.');
  if (own(k, 'use') !== undefined && k.use !== 'sig') throw new Refused('key_not_for_signing', 'That key is not listed for signing.');
  const ops = own(k, 'key_ops');
  if (ops !== undefined && !(Array.isArray(ops) && ops.includes('verify'))) throw new Refused('key_not_for_signing', 'That key is not listed for signing.');
  let x, y;
  try { x = fromB64u(k.x); if (want.kty === 'EC') y = fromB64u(k.y); } catch { throw new Refused('bad_key', "The signer's key can't be read."); }
  if (x.length !== want.size || (y && y.length !== want.size)) throw new Refused('bad_key', "The signer's key can't be read.");
  if (want.crv === 'Ed25519') {
    const m = x.slice(); m[31] &= 0x7f;
    if (WEAK.has(hex(m))) throw new Refused('key_weak', 'That key would accept a signature on almost anything, so it proves nothing.');
  }
  return want.kty === 'EC' ? { kty: 'EC', crv: 'P-256', x: k.x, y: k.y } : { kty: 'OKP', crv: 'Ed25519', x: k.x };
}

// RFC 7638 thumbprint: the same key always gets the same name, whatever the signer calls it.
export const thumbprint = async (jwk) => toB64u(await sha256(jwk.kty === 'EC'
  ? `{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`
  : `{"crv":"${jwk.crv}","kty":"OKP","x":"${jwk.x}"}`));

export async function verifyJws({ input, signature }, alg, jwk) {
  const a = ALGS[alg];
  if (signature.length !== a.sig) return false;
  let key;
  try { key = await crypto.subtle.importKey('jwk', jwk, a.imp, false, ['verify']); } catch (e) {
    if (e?.name === 'NotSupportedError') throw new Refused('device_cannot', "This device can't check that kind of signature.");
    throw new Refused('bad_key', "The signer's key can't be read.");
  }
  return crypto.subtle.verify(a.ver, key, signature, input);
}

// The receipt's own fingerprint: SHA-256 of what was signed, without the signature.
// An ES256 signature can be rewritten into a second valid one by anybody, so a
// fingerprint that covered it would give one receipt two names.
export const fingerprint = (jws) => sha256Hex(jws.input);
