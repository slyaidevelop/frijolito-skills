// x402 delivery-receipt verifier (draft v0.2.1, §7–§8, Appendix A.7).
//
// The draft: https://github.com/x402-foundation/x402/issues/3758
// Written from the spec text, separate from any issuer's code: it has its own
// JCS, its own SSE parser and its own lifecycle rules. It makes no network
// call. You hand it the receipt, the issuer's key directory and what your
// client saw, and it answers.
//
// verifyDeliveryReceipt() evaluates the five levels in order, integrity,
// authentic, trusted, settlement, delivery, on one path (session = ed25519,
// archival = ml-dsa-65), stops at the first level that does not pass, and
// returns the A.7 verdict shape. Any exception is a failing verdict, never a
// partially evaluated passing one (§8.1).

import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));

export type Level = 'integrity' | 'authentic' | 'trusted' | 'settlement' | 'delivery';
export type LevelResult = 'pass' | 'fail' | 'not-evaluated';
export type Path = 'session' | 'archival';

export type VerifyInputs = {
  receipt?: any;
  reference?: { receiptId: string; receiptUrl: string; digest: string };
  receiptDocument?: string;
  eventStream?: string;
  directory?: any;
  laterDirectories?: any[];
  pinnedGovernanceKeys?: Record<string, string>;
  directoryFetchedFrom?: string; // origin the directory was fetched from over TLS (trust basis tls)
  allowExtraDirectoryMembers?: boolean; // diagnostic only: §7.3 requires exactly the §7.2 members
  now?: number;
  settle?: any;
  requirements?: any;
  resourceUrl?: string;
  method?: string;
  paymentId?: string | null;
  responseBody?: string | Uint8Array;
  responseStatus?: number | null;
  recoveryWindow?: { until: number };
};

export type VerifyOptions = { path: Path; offline?: boolean; acceptedIssuers?: string[]; skewSeconds?: number };

export type Verdict = {
  path: Path;
  levels: Partial<Record<Level, LevelResult>>;
  valid: boolean;
  longTermEvidence: boolean;
  reason: null | { level: Level; code: string; detail?: string };
  trustBasis?: 'pinned' | 'tls' | null;
  chainedTo?: number | null;
  outcomes: {
    receiptValidity: 'valid' | 'invalid';
    receiptAvailability: 'receiptAvailableToVerifier' | 'not-evaluated';
    resultRecoverability: 'window-open' | 'expired' | 'not-evaluated';
    buyerObservedOutput: 'captured' | 'none';
  };
  automaticRepayment: false;
};

const LEVELS: Level[] = ['integrity', 'authentic', 'trusted', 'settlement', 'delivery'];
const PATH_ALG: Record<Path, string> = { session: 'ed25519', archival: 'ml-dsa-65' };
const SIZES: Record<string, { pub: number; sig: number }> = {
  'ed25519': { pub: 32, sig: 64 },
  'ml-dsa-65': { pub: 1952, sig: 3309 },
  'ml-dsa-87': { pub: 2592, sig: 4627 },
};
const HEX64 = /^[0-9a-f]{64}$/;
const enc = new TextEncoder();

class Fail extends Error {
  code: string;
  constructor(code: string, detail = '') { super(detail || code); this.code = code; }
}
const need = (ok: unknown, code: string, detail = '') => { if (!ok) throw new Fail(code, detail); };

// RFC 8785 for the subset the spec allows: no floats, no lone surrogates.
export function jcs(v: unknown): string {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') {
    need(Number.isSafeInteger(v), 'NON_INTEGER_NUMBER');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v as object).sort((a, b) => {
      const x = [...a].map(c => c.charCodeAt(0)), y = [...b].map(c => c.charCodeAt(0));
      // UTF-16 code unit order
      for (let i = 0; i < Math.min(a.length, b.length); i++) if (a.charCodeAt(i) !== b.charCodeAt(i)) return a.charCodeAt(i) - b.charCodeAt(i);
      return x.length - y.length;
    });
    return '{' + keys.map(k => JSON.stringify(k) + ':' + jcs((v as any)[k])).join(',') + '}';
  }
  throw new Fail('BAD_JSON_VALUE');
}

async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? enc.encode(data) : data;
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource)));
}
const hex = (b: Uint8Array) => Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');

function b64(text: unknown, code: string): Uint8Array {
  need(typeof text === 'string' && /^[A-Za-z0-9+/]*={0,2}$/.test(text as string) && (text as string).length % 4 === 0, code, 'not canonical base64');
  let bytes: Uint8Array;
  try { bytes = Uint8Array.from(atob(text as string), c => c.charCodeAt(0)); } catch { throw new Fail(code, 'not base64'); }
  let back = ''; for (const x of bytes) back += String.fromCharCode(x);
  need(btoa(back) === text, code, 'base64 does not re-encode to itself');
  return bytes;
}

function sigVerify(alg: string, pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (alg === 'ed25519') return ed.verify(sig, msg, pub, { zip215: false });
    if (alg === 'ml-dsa-65') return ml_dsa65.verify(sig, msg, pub);
    if (alg === 'ml-dsa-87') return ml_dsa87.verify(sig, msg, pub);
  } catch { return false; }
  return false;
}

// §6.1: an Ed25519 key in a directory must be a canonical encoding of a point that is not of small order.
function edKeyOk(pub: Uint8Array): boolean {
  try { return !ed.ExtendedPoint.fromHex(pub, false).isSmallOrder(); } catch { return false; }
}

const originOf = (u: string) => { try { const x = new URL(u); return `${x.protocol}//${x.host}`; } catch { return null; } };
const isInt = (x: unknown) => typeof x === 'number' && Number.isSafeInteger(x);
const isStr = (x: unknown) => typeof x === 'string';
const strOrNull = (x: unknown) => x === null || typeof x === 'string';
const intOrNull = (x: unknown) => x === null || isInt(x);

// ---------------------------------------------------------------------------
// SSE (§5.6): EventSource dispatch rules; frames exclude the terminal event.
// ---------------------------------------------------------------------------

type SseEvent = { type: string; data: string };
export function parseSse(text: string): SseEvent[] {
  const lines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const out: SseEvent[] = [];
  let data: string[] = [], type = '', pending = false;
  // The final split element is what follows the last LF: an unterminated line.
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const last = i === lines.length - 1;
    if (last) break; // unterminated line or trailing empty string: never completes an event
    if (line === '') {
      if (data.length) out.push({ type: type || 'message', data: data.join('\n') });
      data = []; type = ''; pending = false;
      continue;
    }
    if (line.startsWith(':')) continue;
    const at = line.indexOf(':');
    const field = at === -1 ? line : line.slice(0, at);
    let value = at === -1 ? '' : line.slice(at + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'data') { data.push(value); pending = true; }
    else if (field === 'event') type = value;
  }
  void pending; // an event still pending at the end is discarded (EventSource)
  return out;
}

export async function streamDigest(frames: string[]): Promise<string> {
  let d = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('x402-delivery-stream/1')));
  for (const f of frames) {
    const fb = enc.encode(f);
    const len = new Uint8Array(8);
    new DataView(len.buffer).setBigUint64(0, BigInt(fb.length));
    const buf = new Uint8Array(32 + 8 + fb.length);
    buf.set(d, 0); buf.set(len, 32); buf.set(fb, 40);
    d = new Uint8Array(await crypto.subtle.digest('SHA-256', buf as BufferSource));
  }
  return hex(d);
}

// ---------------------------------------------------------------------------
// Levels
// ---------------------------------------------------------------------------

const PAYLOAD_MEMBERS = ['version', 'issuer', 'resourceUrl', 'method', 'scheme', 'network', 'asset', 'payTo', 'amount', 'payer',
  'transaction', 'logIndex', 'paymentId', 'responseStatus', 'responseContentType', 'delivery', 'keyDirectoryEpoch',
  'keyDirectoryDigest', 'issuedAt'];

function checkPayload(p: any) {
  need(p && typeof p === 'object' && !Array.isArray(p), 'PAYLOAD_SHAPE');
  const keys = Object.keys(p).sort();
  need(keys.length === PAYLOAD_MEMBERS.length && PAYLOAD_MEMBERS.every(k => k in p), 'PAYLOAD_SHAPE', 'payload members');
  need(p.version === 1, 'PAYLOAD_SHAPE', 'version');
  need(isStr(p.issuer) && originOf(p.issuer) === p.issuer && p.issuer.startsWith('https://'), 'PAYLOAD_SHAPE', 'issuer');
  need(isStr(p.resourceUrl) && originOf(p.resourceUrl) !== null, 'PAYLOAD_SHAPE', 'resourceUrl');
  need(isStr(p.method) && p.method.length > 0 && p.method === p.method.toUpperCase(), 'PAYLOAD_SHAPE', 'method');
  for (const k of ['scheme', 'network', 'asset', 'payTo', 'payer']) need(isStr(p[k]) && p[k].length > 0, 'PAYLOAD_SHAPE', k);
  need(isStr(p.amount) && /^[0-9]+$/.test(p.amount), 'PAYLOAD_SHAPE', 'amount');
  need(isStr(p.transaction) && p.transaction.length > 0, 'PAYLOAD_SHAPE', 'transaction');
  need(intOrNull(p.logIndex) && (p.logIndex === null || p.logIndex >= 0), 'PAYLOAD_SHAPE', 'logIndex');
  need(strOrNull(p.paymentId), 'PAYLOAD_SHAPE', 'paymentId');
  need(p.responseStatus === null || (isInt(p.responseStatus) && p.responseStatus >= 100 && p.responseStatus <= 999), 'PAYLOAD_SHAPE', 'responseStatus');
  need(strOrNull(p.responseContentType), 'PAYLOAD_SHAPE', 'responseContentType');
  need(isInt(p.keyDirectoryEpoch) && p.keyDirectoryEpoch >= 1, 'PAYLOAD_SHAPE', 'keyDirectoryEpoch');
  need(isStr(p.keyDirectoryDigest) && HEX64.test(p.keyDirectoryDigest), 'PAYLOAD_SHAPE', 'keyDirectoryDigest');
  need(isInt(p.issuedAt) && p.issuedAt >= 0, 'PAYLOAD_SHAPE', 'issuedAt');
  const d = p.delivery;
  need(d && typeof d === 'object', 'DELIVERY_SHAPE');
  if (d.mode === 'body') {
    need(Object.keys(d).sort().join() === 'mode,sha256' && HEX64.test(d.sha256), 'DELIVERY_SHAPE', 'body delivery');
  } else if (d.mode === 'stream') {
    need(Object.keys(d).sort().join() === 'digest,frameCount,framing,mode', 'DELIVERY_SHAPE', 'stream delivery');
    need(d.framing === 'sse', 'DELIVERY_FRAMING', `framing ${String(d.framing)} is not registered`);
    need(isInt(d.frameCount) && d.frameCount >= 0 && HEX64.test(d.digest), 'DELIVERY_SHAPE', 'stream delivery');
  } else {
    throw new Fail('DELIVERY_SHAPE', 'mode');
  }
}

function checkSignatures(sigs: any) {
  need(Array.isArray(sigs) && sigs.length >= 2 && sigs.length <= 4, 'SIGNATURES_SHAPE', 'count');
  const algs = new Set<string>();
  for (const s of sigs) {
    need(s && typeof s === 'object' && Object.keys(s).sort().join() === 'alg,kid,signature', 'SIGNATURES_SHAPE', 'entry members');
    need(s.alg in SIZES, 'SIGNATURES_SHAPE', `alg ${s.alg} not registered`);
    need(!algs.has(s.alg), 'SIGNATURES_SHAPE', 'duplicate alg');
    algs.add(s.alg);
    need(isStr(s.kid) && /^[A-Za-z0-9._-]{1,64}$/.test(s.kid), 'SIGNATURES_SHAPE', 'kid');
    need(b64(s.signature, 'SIGNATURES_SHAPE').length === SIZES[s.alg].sig, 'SIGNATURES_SHAPE', `${s.alg} signature length`);
  }
  need(algs.has('ed25519') && algs.has('ml-dsa-65'), 'SIGNATURES_SHAPE', 'both baseline algorithms required');
}

// §7.3: one epoch, on the path's algorithm. Returns the trust basis.
async function verifyDirectory(dir: any, path: Path, expectIssuer: string, inputs: VerifyInputs): Promise<'pinned' | 'tls'> {
  need(dir && typeof dir === 'object', 'DIRECTORY_SHAPE');
  need(dir.spec === 'x402-receipt-key-directory/1', 'DIRECTORY_SHAPE', 'spec');
  const members = ['epoch', 'governanceKeys', 'issuer', 'keys', 'prevRoot', 'publishedAt', 'root', 'signatures', 'spec'];
  const extra = Object.keys(dir).filter(k => !members.includes(k));
  const missing = members.filter(k => !(k in dir));
  need(!missing.length, 'DIRECTORY_SHAPE', `missing members: ${missing.join(', ')}`);
  need(!extra.length || inputs.allowExtraDirectoryMembers, 'DIRECTORY_SHAPE',
    `members outside §7.2: ${extra.join(', ')} (§7.3 requires exactly the §7.2 members)`);
  need(isStr(dir.issuer) && isInt(dir.epoch) && dir.epoch >= 1 && isInt(dir.publishedAt) && dir.publishedAt >= 0, 'DIRECTORY_SHAPE', 'types');
  need(isStr(dir.prevRoot) && HEX64.test(dir.prevRoot) && (dir.epoch === 1) === (dir.prevRoot === '0'.repeat(64)), 'DIRECTORY_SHAPE', 'prevRoot');
  need(Array.isArray(dir.governanceKeys) && dir.governanceKeys.length >= 1 && dir.governanceKeys.length <= 4, 'DIRECTORY_SHAPE', 'governanceKeys');
  for (const g of dir.governanceKeys) {
    need(g && typeof g === 'object' && !Array.isArray(g) && Object.keys(g).sort().join() === 'alg,publicKey', 'DIRECTORY_SHAPE', 'governance key members');
    need(isStr(g.alg) && g.alg in SIZES, 'DIRECTORY_SHAPE', 'governance alg');
    const gp = b64(g.publicKey, 'DIRECTORY_SHAPE');
    need(gp.length === SIZES[g.alg].pub, 'DIRECTORY_SHAPE', 'governance key length');
    need(g.alg !== 'ed25519' || edKeyOk(gp), 'DIRECTORY_SHAPE', 'governance ed25519 key is not a canonical point of full order');
  }
  need(Array.isArray(dir.signatures) && dir.signatures.length >= 2 && dir.signatures.length <= 4, 'DIRECTORY_SHAPE', 'signatures');
  const sAlgs = new Set<string>();
  for (const x of dir.signatures) {
    need(x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).sort().join() === 'alg,signature', 'DIRECTORY_SHAPE', 'signature members');
    need(isStr(x.alg) && x.alg in SIZES && !sAlgs.has(x.alg), 'DIRECTORY_SHAPE', 'signature alg');
    sAlgs.add(x.alg);
    need(b64(x.signature, 'DIRECTORY_SHAPE').length === SIZES[x.alg].sig, 'DIRECTORY_SHAPE', 'signature length');
  }
  need(sAlgs.has('ed25519') && sAlgs.has('ml-dsa-65'), 'DIRECTORY_SHAPE', 'both baseline governance signatures required');
  const gAlgs = dir.governanceKeys.map((g: any) => g.alg);
  need([...sAlgs].every((a) => gAlgs.includes(a)), 'DIRECTORY_SHAPE', 'signature without a governance key');
  need(new Set(gAlgs).size === gAlgs.length && gAlgs.includes('ed25519') && gAlgs.includes('ml-dsa-65'), 'DIRECTORY_SHAPE', 'governance algs');
  need(Array.isArray(dir.keys) && dir.keys.length >= 1 && dir.keys.length <= 256, 'DIRECTORY_SHAPE', 'keys');
  const kids = new Set<string>();
  const kPubs = new Set<string>();
  const gPubs = new Set(dir.governanceKeys.map((g: any) => g.publicKey));
  for (const k of dir.keys) {
    need(k && typeof k === 'object' && !Array.isArray(k) && Object.keys(k).sort().join() === 'alg,kid,notAfter,notBefore,publicKey,revokedAt,status,use', 'DIRECTORY_SHAPE', 'key members');
    need(isStr(k.use) && [k.notBefore, k.notAfter, k.revokedAt].every((t) => t === null || (isInt(t) && t >= 0)), 'DIRECTORY_SHAPE', 'key types');
    need(isStr(k.kid) && /^[A-Za-z0-9._-]{1,64}$/.test(k.kid) && !kids.has(k.kid), 'DIRECTORY_SHAPE', 'kid');
    kids.add(k.kid);
    need(isStr(k.alg) && k.alg in SIZES, 'DIRECTORY_SHAPE', 'key alg');
    const kp = b64(k.publicKey, 'DIRECTORY_SHAPE');
    need(kp.length === SIZES[k.alg].pub, 'DIRECTORY_SHAPE', 'key');
    need(k.alg !== 'ed25519' || edKeyOk(kp), 'DIRECTORY_SHAPE', 'ed25519 key is not a canonical point of full order');
    need(['reserved', 'active', 'retiring', 'retired', 'revoked'].includes(k.status), 'DIRECTORY_SHAPE', 'status');
    need(!gPubs.has(k.publicKey), 'DIRECTORY_SHAPE', 'governance key reused as receipt key');
    need(!kPubs.has(k.publicKey), 'DIRECTORY_SHAPE', 'the same public key listed under two kids');
    kPubs.add(k.publicKey);
  }
  const sorted = (a: any[], f: string) => [...a].sort((x, y) => (x[f] < y[f] ? -1 : x[f] > y[f] ? 1 : 0));
  const root = await sha256Hex(jcs({
    spec: dir.spec, issuer: dir.issuer, epoch: dir.epoch, prevRoot: dir.prevRoot, publishedAt: dir.publishedAt,
    governanceKeys: sorted(dir.governanceKeys, 'alg'), keys: sorted(dir.keys, 'kid'),
  }));
  need(root === dir.root, 'DIRECTORY_ROOT_MISMATCH');
  const alg = PATH_ALG[path];
  const gov = dir.governanceKeys.find((g: any) => g.alg === alg);
  const sig = (dir.signatures || []).find((s: any) => s.alg === alg);
  need(gov && sig, 'DIRECTORY_SIGNATURE_MISSING', alg);
  need(sigVerify(alg, b64(gov.publicKey, 'DIRECTORY_SHAPE'), enc.encode(`x402-receipt-key-directory/1\n${dir.root}`), b64(sig.signature, 'DIRECTORY_SHAPE')),
    'DIRECTORY_SIGNATURE_INVALID', alg);
  need(dir.issuer === expectIssuer, 'DIRECTORY_ISSUER_MISMATCH');
  // Trust basis: the key whose signature was verified must itself be pinned.
  if (inputs.pinnedGovernanceKeys && inputs.pinnedGovernanceKeys[alg] === gov.publicKey) return 'pinned';
  if (inputs.directoryFetchedFrom && inputs.directoryFetchedFrom === dir.issuer) return 'tls';
  throw new Fail('GOVERNANCE_KEY_UNTRUSTED', 'neither pinned nor fetched over TLS from the issuer');
}

function keyAuthorizes(k: any, alg: string, T: number): boolean {
  if (!k || k.use !== 'x402-delivery-receipt' || k.alg !== alg) return false;
  if (k.status === 'active') return isInt(k.notBefore) && k.notBefore <= T && (k.notAfter === null || (isInt(k.notAfter) && T <= k.notAfter));
  if (k.status === 'retiring' || k.status === 'retired') return isInt(k.notBefore) && isInt(k.notAfter) && k.notBefore <= T && T <= k.notAfter;
  return false; // reserved, revoked
}

// ---------------------------------------------------------------------------

export async function verifyDeliveryReceipt(inputs: VerifyInputs, opts: VerifyOptions): Promise<Verdict> {
  const path = opts.path;
  const skew = opts.skewSeconds ?? 300;
  const levels: Partial<Record<Level, LevelResult>> = {};
  let reason: Verdict['reason'] = null;
  let trustBasis: Verdict['trustBasis'] = null;
  let chainedTo: number | null = null;
  let availability: Verdict['outcomes']['receiptAvailability'] = 'not-evaluated';
  const captured = inputs.responseBody !== undefined || inputs.eventStream !== undefined;

  let wire: any, p: any;
  let streamFrames: string[] | null = null;
  let terminal: any = null;
  let afterTerminal = false;

  const run = async (level: Level, fn: () => Promise<LevelResult | void> | LevelResult | void) => {
    if (reason) return;
    try {
      const r = (await fn()) || 'pass';
      levels[level] = r;
      // An offline third party (§8.1) checks settlement against the chain, not here.
      if (r !== 'pass' && !(opts.offline && level === 'settlement')) reason = { level, code: level === 'delivery' ? 'DELIVERY_UNCONFIRMED' : 'NOT_EVALUATED' };
    } catch (e) {
      levels[level] = 'fail';
      reason = { level, code: e instanceof Fail ? e.code : 'VERIFIER_ERROR', detail: String((e as Error)?.message || e).slice(0, 200) };
    }
  };

  await run('integrity', async () => {
    if (inputs.eventStream !== undefined) {
      const events = parseSse(inputs.eventStream);
      const at = events.findIndex(e => e.type === 'x402-delivery-receipt');
      need(at !== -1, 'NO_TERMINAL_EVENT');
      streamFrames = events.slice(0, at).filter(e => e.data.length > 0).map(e => e.data);
      afterTerminal = events.length > at + 1;
      try { terminal = JSON.parse(events[at].data); } catch { throw new Fail('TERMINAL_SHAPE', 'terminal data is not JSON'); }
      need(terminal && isInt(terminal.frameCount) && isStr(terminal.digest) && HEX64.test(terminal.digest), 'TERMINAL_SHAPE');
      if (terminal.receipt) wire = terminal.receipt;
      else {
        need(terminal.reference, 'TERMINAL_SHAPE', 'neither receipt nor reference');
        inputs = { ...inputs, reference: inputs.reference ?? terminal.reference };
      }
    }
    if (!wire && inputs.receipt) wire = inputs.receipt;
    if (!wire) {
      need(inputs.reference && isStr(inputs.receiptDocument), 'RECEIPT_MISSING');
      const ref = inputs.reference!;
      need(isStr(ref.receiptId) && HEX64.test(ref.receiptId) && isStr(ref.digest) && HEX64.test(ref.digest), 'REFERENCE_SHAPE');
      need(await sha256Hex(inputs.receiptDocument!) === ref.digest, 'REFERENCE_DIGEST_MISMATCH');
      availability = 'receiptAvailableToVerifier';
      try { wire = JSON.parse(inputs.receiptDocument!); } catch { throw new Fail('RECEIPT_SHAPE', 'document is not JSON'); }
      need(jcs(wire) === inputs.receiptDocument, 'RECEIPT_NOT_CANONICAL');
    }
    need(wire && typeof wire === 'object' && Object.keys(wire).sort().join() === 'payload,signatures', 'RECEIPT_SHAPE');
    p = wire.payload;
    checkPayload(p);
    checkSignatures(wire.signatures);
    const rid = await sha256Hex(jcs(p));
    if (inputs.reference) {
      const ref = inputs.reference;
      need(ref.receiptId === rid, 'REFERENCE_ID_MISMATCH');
      let u: URL; try { u = new URL(ref.receiptUrl); } catch { throw new Fail('REFERENCE_SHAPE', 'receiptUrl'); }
      need(u.protocol === 'https:' && !u.search && !u.hash && `${u.protocol}//${u.host}` === p.issuer && u.pathname.split('/').pop() === rid,
        'REFERENCE_SHAPE', 'receiptUrl must be https, same-origin with issuer, ending in receiptId');
    }
    if (terminal) {
      need(p.delivery.mode === 'stream', 'DELIVERY_SHAPE', 'stream terminal with a body receipt');
      need(terminal.frameCount === p.delivery.frameCount && terminal.digest === p.delivery.digest, 'TERMINAL_MISMATCH');
    }
  });

  let dirKey: any = null;
  await run('authentic', async () => {
    const dir = inputs.directory;
    need(dir && dir.epoch === p.keyDirectoryEpoch, 'DIRECTORY_EPOCH_UNAVAILABLE');
    const alg = PATH_ALG[path];
    const msg = enc.encode(`x402-delivery-receipt/1\n${await sha256Hex(jcs(p))}`);
    need(msg.length === 88, 'MESSAGE_LENGTH');
    // §6.1 "No split verdict": the archival path verifies every entry, the path's own algorithm first.
    const entries = path === 'archival'
      ? [...wire.signatures].sort((a: any, b: any) => Number(b.alg === alg) - Number(a.alg === alg))
      : wire.signatures.filter((s: any) => s.alg === alg);
    for (const sig of entries) {
      const key = (Array.isArray(dir.keys) ? dir.keys : []).find((k: any) => k && k.kid === sig.kid);
      need(key, 'KID_UNKNOWN', sig.alg);
      need(key.alg === sig.alg, 'KID_ALG_MISMATCH', sig.alg);
      if (sig.alg === alg) dirKey = key;
      need(sigVerify(sig.alg, b64(key.publicKey, 'SIGNATURES_SHAPE'), msg, b64(sig.signature, 'SIGNATURES_SHAPE')), 'SIGNATURE_INVALID', sig.alg);
    }
  });

  await run('trusted', async () => {
    const dir = inputs.directory;
    trustBasis = await verifyDirectory(dir, path, p.issuer, inputs);
    need(dir.root === p.keyDirectoryDigest, 'KEY_DIRECTORY_DIGEST_MISMATCH');
    const now = inputs.now ?? Math.floor(Date.now() / 1000);
    need(p.issuedAt <= now + skew, 'ISSUED_IN_FUTURE');
    need(dir.publishedAt <= p.issuedAt + skew, 'EPOCH_NOT_IN_FORCE');
    // §7.5 step 4: chain forward through every later epoch held.
    let prev = dir, latest = dir;
    for (const next of inputs.laterDirectories || []) {
      await verifyDirectory(next, path, p.issuer, inputs);
      need(next.epoch === prev.epoch + 1 && next.prevRoot === prev.root, 'CHAIN_BROKEN');
      need(jcs(next.governanceKeys) === jcs(prev.governanceKeys), 'CHAIN_GOVERNANCE_CHANGED');
      for (const k of prev.keys) {
        const n = next.keys.find((x: any) => x.kid === k.kid);
        need(n && n.alg === k.alg && n.publicKey === k.publicKey && n.use === k.use, 'CHAIN_NOT_APPEND_ONLY');
      }
      if (next.epoch === dir.epoch + 1) need(p.issuedAt <= next.publishedAt + skew, 'EPOCH_NOT_IN_FORCE');
      prev = next; latest = next;
    }
    chainedTo = latest.epoch;
    const alg = PATH_ALG[path];
    // Each verified signature needs its key's lifecycle (§7.4): every entry on the archival path.
    for (const sg of path === 'archival' ? wire.signatures : wire.signatures.filter((x: any) => x.alg === alg)) {
      need(keyAuthorizes(dir.keys.find((k: any) => k.kid === sg.kid), sg.alg, p.issuedAt), 'KEY_NOT_AUTHORIZED', sg.alg);
      need(keyAuthorizes(latest.keys.find((k: any) => k.kid === sg.kid), sg.alg, p.issuedAt), 'KEY_NOT_AUTHORIZED', `${sg.alg} in the latest chained epoch`);
    }
    const accepted = new Set([originOf(p.resourceUrl), ...(opts.acceptedIssuers || [])]);
    need(accepted.has(p.issuer), 'ISSUER_NOT_AUTHORIZED', 'issuer origin differs from resourceUrl origin');
  });

  await run('settlement', async () => {
    const s = inputs.settle, rq = inputs.requirements;
    if (!s) return 'not-evaluated';
    const same = (a: unknown, b: unknown) => typeof a === 'string' && typeof b === 'string' && a === b;
    const sameAddr = (a: unknown, b: unknown) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
    need(same(p.transaction, s.transaction) && same(p.network, s.network), 'SETTLEMENT_MISMATCH', 'transaction/network');
    need(sameAddr(p.payer, s.payer), 'SETTLEMENT_MISMATCH', 'payer');
    if (rq) {
      need(same(p.scheme, rq.scheme) && sameAddr(p.asset, rq.asset) && sameAddr(p.payTo, rq.payTo), 'SETTLEMENT_MISMATCH', 'requirements');
    }
    const amount = s.amount !== undefined ? s.amount : rq?.amount;
    need(same(p.amount, String(amount ?? '')) && (s.amount === undefined || typeof s.amount === 'string'), 'SETTLEMENT_MISMATCH', 'amount');
    if (inputs.resourceUrl !== undefined) need(same(p.resourceUrl, inputs.resourceUrl), 'SETTLEMENT_MISMATCH', 'resourceUrl');
    if (inputs.method !== undefined) need(same(p.method, String(inputs.method).toUpperCase()), 'SETTLEMENT_MISMATCH', 'method');
    if (inputs.paymentId !== undefined && inputs.paymentId !== null) need(same(p.paymentId, inputs.paymentId), 'SETTLEMENT_MISMATCH', 'paymentId');
    // §2.1: an offer-receipt receipt in the same SettleResponse must describe the same payment.
    const jws = s.extensions?.['offer-receipt']?.info?.receipt?.signature;
    if (typeof jws === 'string') {
      const part = jws.split('.')[1] || '';
      let o: any; try { o = JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((part.length + 3) % 4))); } catch { throw new Fail('OFFER_RECEIPT_MISMATCH', 'unreadable'); }
      need(same(o.network, p.network) && sameAddr(o.payer, p.payer) && same(o.transaction, p.transaction), 'OFFER_RECEIPT_MISMATCH');
    }
  });

  await run('delivery', async () => {
    if (p.delivery.mode === 'body') {
      if (inputs.responseBody === undefined) return 'not-evaluated';
      need(await sha256Hex(inputs.responseBody) === p.delivery.sha256, 'DELIVERY_MISMATCH');
    } else {
      if (!streamFrames) return 'not-evaluated';
      need(!afterTerminal, 'EVENTS_AFTER_TERMINAL');
      const frames = streamFrames as string[];
      need(frames.length === p.delivery.frameCount, 'DELIVERY_MISMATCH', 'frame count');
      need(await streamDigest(frames) === p.delivery.digest, 'DELIVERY_MISMATCH', 'stream digest');
    }
    if (inputs.responseStatus !== undefined && inputs.responseStatus !== null && p.responseStatus !== null) {
      need(inputs.responseStatus === p.responseStatus, 'RESPONSE_STATUS_MISMATCH');
    }
  });

  // Report up to and including the first level that did not pass.
  const listed: Partial<Record<Level, LevelResult>> = {};
  for (const l of LEVELS) { if (!(l in levels)) break; listed[l] = levels[l]; if (levels[l] !== 'pass' && !(opts.offline && l === 'settlement' && levels[l] === 'not-evaluated')) break; }
  const allPass = LEVELS.every(l => levels[l] === 'pass');
  const offlineOk = !!opts.offline && ['integrity', 'authentic', 'trusted', 'delivery'].every(l => levels[l as Level] === 'pass')
    && levels.settlement === 'not-evaluated';
  const now = inputs.now ?? Math.floor(Date.now() / 1000);
  return {
    path,
    levels: listed,
    valid: allPass || offlineOk,
    longTermEvidence: path === 'archival' && levels.authentic === 'pass' && levels.trusted === 'pass',
    reason: allPass || offlineOk ? null : reason,
    trustBasis,
    chainedTo,
    outcomes: {
      receiptValidity: ['integrity', 'authentic', 'trusted'].every(l => levels[l as Level] === 'pass') ? 'valid' : 'invalid',
      receiptAvailability: availability,
      resultRecoverability: inputs.recoveryWindow ? (now < inputs.recoveryWindow.until ? 'window-open' : 'expired') : 'not-evaluated',
      buyerObservedOutput: captured ? 'captured' : 'none',
    },
    automaticRepayment: false,
  };
}
