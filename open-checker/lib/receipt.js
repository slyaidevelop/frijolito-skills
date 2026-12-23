// One receipt, two separate answers:
//   signature: did this signer sign exactly this?      verified | refused | unchecked
//   current:   is it still the signer's latest word?   always "unknown" here. A signature
//              can't answer it. lib/event.js answers it from newer signed statements.
import { isObject, own } from './json.js';
import { digestHex, sha256Hex, show } from './bytes.js';
import { hostOf, isLocal } from './names.js';
import { readJws, checkHeader, pickKey, thumbprint, verifyJws, fingerprint, Refused } from './jws.js';

// The receipts draft (extension "receipts", version 1): these six, all required.
const DRAFT = ['op_id', 'request_digest', 'scope', 'subject', 'dpop_kid', 'iat'];
const BY_REQUEST = ['request_digest', 'dpop_kid'];
// Fields the draft doesn't have. iss, jti and iat are JWT's own (RFC 7519). The rest are this checker's proposal.
const OPEN = ['iss', 'jti', 'type', 'schema_version', 'facts', 'supersedes', 'follows', 'about', 'basis', 'told_by', 'latest'];
const FACTS = ['amount', 'max_amount', 'currency', 'item', 'status'];

// "Couldn't check" is about us. "Refused" is about the receipt. Never mix them up.
export const UNCHECKED = new Set(['signer_unknown', 'no_keys_here', 'keys_unreachable', 'no_receipt_keys', 'bad_key_list', 'key_not_listed', 'key_ambiguous', 'bad_key', 'body_missing', 'device_cannot', 'key_leaked', 'key_weak', 'stranger']);

const str = (v, max = 512) => typeof v === 'string' && v.length > 0 && v.length <= max;
const bad = (t) => { throw new Refused('bad_fields', t); };

// A signer may also call its own earlier receipt by the ID it gave it. That is weaker than a fingerprint, and the result says so.
const NAME = /^[\x21-\x7e]{4,200}$/;
const BROKEN_HASH = /^(sha256:|FJ2-)|^[0-9a-f]{56,72}$/i;
function readRef(v, { names, local } = {}) {
  if (typeof v === 'string') {
    const h = digestHex(v.startsWith('FJ2-') ? v.slice(4) : v); if (h) return { id: h };
    if (names && NAME.test(v) && !BROKEN_HASH.test(v)) return { name: v };
  }
  if (isObject(v) && Object.keys(v).length === 2 && str(v.iss) && str(v.op_id)) {
    try { return { host: hostOf(v.iss, local), op_id: v.op_id }; } catch { /* falls through */ }
  }
  return bad("A link to another receipt can't be read.");
}
const readRefs = (v, how) => {
  if (v === undefined) return [];
  const list = Array.isArray(v) ? v : [v];
  if (!list.length || list.length > 16) bad('It links to too many receipts, or to none.');
  return list.map((r) => readRef(r, how));
};

export function readStatement(p, { local } = {}) {
  const has = (k) => own(p, k) !== undefined;
  // A later receipt has no request behind it: the store refunded, or the bank transfer cleared. So one that names the
  // receipt before it may leave out the request's fingerprint and the agent's key. A first receipt may not.
  const missing = DRAFT.filter((k) => !has(k));
  const core = !missing.some((k) => !BY_REQUEST.includes(k));
  const next = has('supersedes') || has('follows');
  const draft = !missing.length || (core && next);
  if (!draft && !['iss', 'jti', 'type', 'iat'].every(has)) throw new Refused('not_receipt_fields', core ? `The signature is good, but a first receipt must also carry ${missing.join(' and ')}. Only a later one may leave that out, by naming the receipt before it.` : "The signature may be real, but the content isn't a receipt this checker knows.");
  if (typeof p.iat !== 'number' || p.iat < 0) bad('It has no usable time.');
  if (p.iat > 1e11) bad('Its time is written in milliseconds. The draft asks for seconds.');
  for (const k of [...DRAFT.slice(0, -1), 'iss', 'jti', 'rid', 'type']) if (has(k) && !str(p[k], 2048)) bad(`Its "${k}" can't be read.`);
  const digest = has('request_digest') ? digestHex(p.request_digest) : null;
  if (has('request_digest') && !digest) bad('Its request fingerprint is not a SHA-256.');

  const facts = {};
  if (has('facts')) {
    if (!isObject(p.facts)) bad("Its facts can't be read.");
    for (const [k, v] of Object.entries(p.facts)) if (!str(v)) bad(`Its "${show(k, 24)}" must be text, so two checkers read it the same way.`);
    for (const k of FACTS) if (own(p.facts, k) !== undefined) facts[k] = p.facts[k];
    for (const k of ['amount', 'max_amount']) if (facts[k] !== undefined && !/^\d{1,15}(\.\d{1,8})?$/.test(facts[k])) bad(`Its ${k.replace('_', ' ')} can't be read exactly.`);
    if (facts.currency !== undefined && !/^[A-Z][A-Z0-9]{2,9}$/.test(facts.currency)) bad("Its currency can't be read.");
    if ((facts.amount ?? facts.max_amount) !== undefined && !facts.currency) bad('It gives an amount with no currency.');
  }
  const mine = { names: true, local };
  const supersedes = readRefs(own(p, 'supersedes'), mine); const follows = readRefs(own(p, 'follows'), mine);
  if (supersedes.length > 1 || supersedes.some((r) => !r.id && !r.name)) bad('A correction must name exactly one earlier receipt, by its fingerprint or its ID.');
  if (has('basis') && !['saw', 'told'].includes(p.basis)) bad('It gives an unknown basis for what it says.');
  const latest = has('latest') ? (Array.isArray(p.latest) && p.latest.length <= 64 ? p.latest.map(digestHex) : [null]) : null;
  if (latest?.includes(null)) bad("Its list of latest receipts can't be read.");
  if (p.type === 'status' && (has('facts') || has('follows'))) bad('A status only lists latest receipts. It says nothing else.');
  if ((p.type === 'status') !== !!latest) bad('A status needs a list of latest receipts, and only a status may carry one.');

  // Its own word for what happened, when it gives no type. Shown, and never read as a yes or a no.
  const step = !has('type') && str(own(p, 'event'), 64) ? p.event : null;
  const name = own(p, 'jti') ?? own(p, 'rid') ?? null;
  return {
    draft, left_out: draft ? missing : [], step, signer_named: has('iss'), type: own(p, 'type') ?? 'operation', time: p.iat,
    op_id: own(p, 'op_id') ?? null, name, digest, facts,
    supersedes, follows, about: readRefs(own(p, 'about'), { local }),
    basis: own(p, 'basis') ?? null, told_by: readRefs(own(p, 'told_by'), { local }), latest,
    not_understood: [
      ...Object.keys(p).filter((k) => !DRAFT.includes(k) && !OPEN.includes(k) && !(k === 'event' && step) && !(k === 'rid' && !has('jti'))),
      ...(isObject(own(p, 'facts')) ? Object.keys(p.facts).filter((k) => !FACTS.includes(k)).map((k) => `facts.${k}`) : []),
    ].map((k) => show(k, 60)),
  };
}

// Turns what was signed into a statement by this signer, with a plain word on anything weaker than it should be.
export function settle(out, p, { id, content, found, named, local }) {
  const st = readStatement(p, { local }); const { host } = found; const own1 = (r) => (r.name !== undefined ? { ...r, host } : r);
  st.supersedes = st.supersedes.map(own1); st.follows = st.follows.map(own1);
  out.signature = 'verified';
  out.statement = { ...st, id, content, host, key: out.signer.key, keys_at: found.keys_at, demo: false };
  if (!named) out.notes.push(`It doesn't name its signer. ${host} is your word plus a matching key, and anyone can publish a copy of a public key.`);
  if (isLocal(host)) out.notes.push(`${host} is a test address on somebody's own computer, so it can't show who signed.`);
  if (found.keys_at !== host) out.notes.push(`${host} keeps its keys at ${found.keys_at}.`);
  if (st.left_out.length) out.notes.push(`A later receipt, so it carries no ${st.left_out.join(' or ')}. The draft's own text still asks for that on every receipt.`);
  if ([...st.supersedes, ...st.follows].some((r) => r.name !== undefined)) out.notes.push('It names the earlier receipt by an ID the signer made up, not by its hash. If that receipt were swapped and kept its ID, this link would not show it.');
  else if (own(p, 'rid') !== undefined && own(p, 'jti') === undefined && !digestHex(p.rid)) out.notes.push("Its ID is one the signer made up, not one made from its hash. Compare the content, not the ID.");
  const odd = st.not_understood;
  if (odd.length) out.notes.push(`Signed, but not understood by this checker: ${odd.slice(0, 4).join(', ')}${odd.length > 4 ? ` and ${odd.length - 4} more. Use --json to see them all` : ''}.`);
  return st;
}

/**
 * Checks one compact JWS receipt.
 * options.from    the address you say it came from (needed when the receipt names no signer)
 * options.keysFor async (host) => { host, jwks, keys_at, via, read_at }; throws Refused
 * options.request the exact request bytes, if you have them
 * options.body    the signed content, when it was sent separately
 * options.local   test addresses on a computer (localHost) that you hold keys for
 */
export async function checkReceipt(text, { from, keysFor, request, body, local } = {}) {
  const out = { signature: 'unchecked', code: null, why: null, current: 'unknown', signer: null, statement: null, notes: [] };
  try {
    const jws = readJws(text, body);
    out.id = await fingerprint(jws);
    const head = checkHeader(jws.header);
    if (head.brought.length) out.notes.push('It brought its own key along. That key was ignored.');

    const iss = own(jws.payload, 'iss');
    let named, asked;
    if (iss !== undefined) { try { named = hostOf(iss, local); } catch (e) { throw new Refused('bad_signer', `The signer it names is ${e.message}.`); } }
    if (from !== undefined) { try { asked = hostOf(from, local); } catch (e) { throw new Refused('signer_unknown', `The address you gave is ${e.message}.`); } }
    out.claims = named ?? asked ?? null;
    if (!named && !asked) throw new Refused('signer_unknown', "It doesn't say who signed it. Tell the checker which address it came from.");
    const found = await keysFor(asked ?? named);
    out.signer = { host: found.host, keys_at: found.keys_at, via: found.via, read_at: found.read_at ?? null, named_inside: !!named };
    if (named && named !== found.host) throw new Refused('signer_mismatch', `It names ${named} as the signer, but these keys belong to ${found.host}.`);

    const jwk = pickKey(found.jwks, head);
    out.signer.key = await thumbprint(jwk);
    if (!(await verifyJws(jws, head.alg, jwk))) throw new Refused('signature_wrong', "The signature doesn't match. It was changed after signing, or that key never signed it.");
    out.signed = true; // from here on, whatever is wrong is this signer's own doing
    if (request !== undefined) {
      const st = readStatement(jws.payload, { local });
      if (st.digest !== await sha256Hex(request)) throw new Refused('request_mismatch', 'The receipt is for a different request from the one you have.');
      out.notes.push('It matches the request you gave.');
    }
    settle(out, jws.payload, { id: out.id, content: await sha256Hex(jws.payloadBytes), found, named, local });
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    out.code = e.code; out.why = e.message; out.signature = UNCHECKED.has(e.code) ? 'unchecked' : 'refused';
  }
  return out;
}

// Keys you already hold: { "shop.example": { "keys": [...] } }. Nothing is fetched.
export const keysFromList = (list) => async (host) => {
  const jwks = own(list, host);
  if (!jwks) throw new Refused('no_keys_here', `There are no keys for ${host} here, so its signature can't be checked.`);
  return { host, jwks, keys_at: own(jwks, 'keys_at') ?? host, via: 'keys you supplied', read_at: own(jwks, 'read_at') ?? null };
};
export { Refused };
