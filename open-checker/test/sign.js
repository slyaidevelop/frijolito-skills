// Throwaway signers for tests and examples. Real cryptography, keys made on the spot and never saved.
import { toB64u, utf8 } from '../lib/bytes.js';
import { readJws, fingerprint } from '../lib/jws.js';
const S = crypto.subtle;
export async function signer(host, { alg = 'ES256', kid = `${host}-1` } = {}) {
  const pair = await S.generateKey(alg === 'ES256' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'Ed25519' }, true, ['sign', 'verify']);
  const { key_ops, ext, ...jwk } = await S.exportKey('jwk', pair.publicKey);
  delete jwk.alg;
  const me = { host, alg, kid, pair, jwk: { ...jwk, kid, use: 'sig' } };
  me.jwks = { keys: [me.jwk] };
  me.sign = (payload, header = {}) => signRaw(me, JSON.stringify({ alg, kid, ...header }), typeof payload === 'string' ? payload : JSON.stringify(payload));
  let n = 0;
  me.say = (type, iat, extra = {}) => me.sign({ iss: `https://${host}`, jti: `${type}-${n += 1}`, type, iat, ...extra });
  return me;
}
export async function signRaw(me, header, payload) {
  const input = `${toB64u(utf8(header))}.${toB64u(typeof payload === 'string' ? utf8(payload) : payload)}`;
  const sig = await S.sign(me.alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'Ed25519' }, me.pair.privateKey, utf8(input));
  return `${input}.${toB64u(sig)}`;
}
export const fp = async (jws) => `sha256:${await fingerprint(readJws(jws))}`;
export const T0 = 1798000000;
export const DIGEST = `sha256:${'ab'.repeat(32)}`;
export const draft = (o = {}) => ({ op_id: '1042', request_digest: DIGEST, scope: 'orders:write', subject: 'user-1', dpop_kid: 'thumb', iat: T0, ...o });
export const keysOf = (...s) => Object.fromEntries(s.map((x) => [x.host, x.jwks]));
