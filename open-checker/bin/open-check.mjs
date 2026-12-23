#!/usr/bin/env node
// open-check: reads receipts from any signer, and ties the witnesses of one event together.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseStrict, isObject, own } from '../lib/json.js';
import { checkReceipt, keysFromList, Refused } from '../lib/receipt.js';
import { checkEvent } from '../lib/event.js';
import { digestHex, show } from '../lib/bytes.js';
import { hostOf, isLocal, localHost } from '../lib/names.js';

const HELP = `open-check reads signed receipts from any signer. It only reads.

  open-check <receipt file>... [options]
  open-check FJ-20261212-011-f6b2c4234315      a Frijolito receipt number (uses Frijolito's own checker)

A receipt file is a compact JWS, a Frijolito receipt file, or a JSON file {"receipts": [...]}.

  --from <address>           who you got it from, for receipts that name no signer
  --expect <role>=<address>  who should have spoken about this event (repeat it)
  --as-of <time>             the moment you're asking about, such as 2026-12-23T18:00:00Z
  --fresh <minutes>          how old a signer's "this is my latest" may be (default 60)
  --event <fingerprint>      which event, when the receipts cover more than one
  --keys <file>              keys you already hold: {"shop.example": {"keys": [...]}}. A test address such as
                             localhost:8443 only counts when its keys are in here
  --request <file>           the exact request the receipt should be for
  --offline                  look nothing up
  --look-up-strangers        also look up signers you didn't expect. Their address then sees the visit
  --demo                     count Frijolito demo receipts too
  --json                     print the full result as JSON

Ends with 0 when it all holds, 1 when something is wrong or disagrees, 2 when it can't tell.`;

const fail = (m) => { console.error(m); process.exit(2); };
const MAX = 2 * 1024 * 1024;
const read = (f) => { let s; try { s = statSync(f); } catch { fail(`Can't open ${show(f, 200)}`); } if (!s.isFile() || s.size > MAX) fail(`${show(f, 200)} is not a receipt file, or is too large.`); return readFileSync(f); };

const args = process.argv.slice(2);
const opt = { expect: [], files: [] };
const takes = { '--from': 'from', '--as-of': 'asOf', '--fresh': 'fresh', '--event': 'event', '--keys': 'keys', '--request': 'request' };
for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  if (a === '--expect') { const v = args[i += 1] ?? ''; const at = v.indexOf('='); if (at < 1) fail('Write it as --expect shop=shop.example'); opt.expect.push({ role: v.slice(0, at), host: v.slice(at + 1) }); }
  else if (takes[a]) { opt[takes[a]] = args[i += 1]; if (opt[takes[a]] === undefined) fail(`${a} needs a value.`); }
  else if (['--offline', '--json', '--demo', '--look-up-strangers'].includes(a)) opt[a.slice(2)] = true;
  else if (a.startsWith('--')) fail(`Unknown option ${show(a)}. Try --help.`);
  else opt.files.push(a);
}
if (!opt.files.length) { console.log(HELP); process.exit(2); }

if (opt.files.some((f) => /^FJ2?-[0-9A-Fa-f-]+$/.test(f) && !existsSync(f))) {
  if (opt.files.length > 1 || args.length > 1) fail('Check a receipt number on its own, with no other options.');
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('../../verify/frijolito-verify.mjs', import.meta.url)), opt.files[0]], { stdio: 'inherit' });
  process.exit(r.status ?? 2);
}

const asOf = opt.asOf === undefined ? undefined : Math.floor(Date.parse(opt.asOf) / 1000);
if (Number.isNaN(asOf)) fail("--as-of isn't a time I can read.");
const freshFor = opt.fresh === undefined ? 3600 : Number(opt.fresh) * 60;
if (!(freshFor >= 0)) fail("--fresh isn't a number of minutes.");

const items = [];
const add = (v, note) => {
  if (typeof v === 'string') items.push({ jws: v, from: opt.from, note });
  else if (isObject(v) && typeof own(v, 'jws') === 'string') items.push({ jws: v.jws, from: opt.from ?? own(v, 'from'), body: own(v, 'body'), note });
  else if (isObject(v) && (own(v, 'bundle_version') || own(v, 'bundle'))) items.push({ bundle: v, note });
  else fail(`${show(note, 200)} holds something that isn't a receipt.`);
};
for (const f of opt.files) {
  const bytes = read(f);
  const text = bytes.toString('utf8').trim();
  if (!text.startsWith('{')) { for (const t of text.split(/\s+/).filter(Boolean)) add(t, f); continue; }
  let doc; try { doc = parseStrict(bytes, MAX); } catch (e) { fail(`${show(f, 200)} can't be read: ${e.message}.`); }
  if (Array.isArray(own(doc, 'receipts'))) doc.receipts.forEach((r) => add(r, f)); else add(doc, f);
}
if (!items.length) fail('There are no receipts in there.');
if (items.length > 500) fail('Too many receipts at once. The limit is 500.');

let held = {};
if (opt.keys) { try { held = parseStrict(read(opt.keys), MAX); } catch (e) { fail(`The key file can't be read: ${e.message}.`); } }
// Frijolito's key file shape works for a store's own keys too: {"issuer_keys": [{"issuer": "https://shop.example", ...}]}.
// An address on a test computer only counts because you handed over keys for it here.
const second = new Map(); const ring = Object.create(null); const local = [];
const place = (k) => { const h = localHost(k); if (h) { local.push(h); return h; } return k; };
for (const [k, v] of Object.entries(isObject(held) ? held : {})) if (k !== 'issuer_keys') ring[place(k)] = v;
if (Array.isArray(own(held, 'issuer_keys'))) for (const k of held.issuer_keys) {
  if (!isObject(k) || typeof k.issuer !== 'string' || typeof k.key_id !== 'string' || !/^([0-9a-f]{2})+$/.test(k.public_key ?? '') || k.issuer === 'frijolito-notary') continue;
  let h = place(k.issuer); if (!isLocal(h)) { try { h = hostOf(h); } catch { continue; } }
  if (k.alg === 'Ed25519') { ring[h] ??= { keys: [] }; if (Array.isArray(own(ring[h], 'keys'))) ring[h].keys.push({ kty: 'OKP', crv: 'Ed25519', kid: k.key_id, x: Buffer.from(k.public_key, 'hex').toString('base64url') }); }
  if (k.alg === 'ML-DSA-65') second.set(JSON.stringify([h, k.key_id]), k.public_key);
}
const fromFile = keysFromList(ring);
let fromAddress = fromFile; const visited = new Set(); let known;
try { known = new Set([...opt.expect.map((e) => e.host), ...(opt.from ? [opt.from] : [])].map((h) => hostOf(h, local))); } catch (e) { fail(`One of the addresses you gave is ${e.message}.`); }
if (!opt.offline) {
  const { keysFromAddresses } = await import('../lib/fetch.js');
  const look = keysFromAddresses({ log: (h) => visited.add(h) });
  // A receipt picks its own signer's address. With --expect, only the ones you named get a visit.
  fromAddress = async (h) => { if (known.size && !known.has(h) && !opt['look-up-strangers']) throw new Refused('stranger', `You didn't expect ${h}, so its keys weren't looked up.`); return look(h); };
}
const keysFor = async (h) => (own(ring, h) ? fromFile(h) : fromAddress(h));

const { checkFrijolito } = items.some((i) => i.bundle) ? await import('../lib/frijolito.js') : {};
const { checkStoreFile, isStoreFile } = checkFrijolito ? await import('../lib/store-file.js') : {};
const pinned = JSON.parse(readFileSync(new URL('../../verify/frijolito-keys.json', import.meta.url), 'utf8')).issuer_keys;
const request = opt.request ? read(opt.request) : undefined;
const results = await Promise.all(items.map((it) => (it.bundle && isStoreFile(it.bundle) ? checkStoreFile(it.bundle, { keysFor, secondKey: (h, id) => second.get(JSON.stringify([h, id])), local }) : it.bundle
  ? checkFrijolito(it.bundle, Array.isArray(own(held, 'issuer_keys')) ? held.issuer_keys : pinned)
  : checkReceipt(it.jws, { from: it.from, keysFor, body: it.body, request, local })))).catch((e) => fail(`This couldn't be checked: ${show(e.message, 200)}`));
const together = results.length > 1 || opt.expect.length > 0;
let event = null;
if (together) { try { event = checkEvent(results, { expected: opt.expect, asOf, freshFor, anchor: opt.event === undefined ? undefined : digestHex(opt.event) ?? fail("--event isn't a receipt fingerprint."), demo: opt.demo, local }); } catch (e) { fail(e.message); } }

const code = () => {
  if (results.some((r) => r.signature === 'refused')) return 1;
  if (event) return event.answer === 'agree' ? 0 : event.answer === 'disagree' ? 1 : 2;
  return results[0].signature === 'verified' ? 0 : 2;
};
if (opt.json) {
  const plain = JSON.stringify({ checker: 'frijolito-open-check/0.1', visited: [...visited], receipts: results, event }, null, 2);
  console.log(plain.replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)); process.exit(code());
}

const when = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');
const tell = (f) => [f.amount && `${f.amount} ${f.currency}`, f.max_amount && `up to ${f.max_amount} ${f.currency}`, f.item && show(f.item, 40), f.status && `status: ${show(f.status, 24)}`].filter(Boolean).map((x) => `  ${x}`).join('');
const MARK = { verified: 'SIGNED ', refused: 'REFUSED', unchecked: 'UNKNOWN' };
console.log('\nfrijolito. open receipt checker\n');
for (const r of results) {
  const s = r.statement;
  console.log(`${r.code === 'incomplete' ? 'SIGNED, NOT COMPLETE' : MARK[r.signature]}  ${r.signer?.host ?? 'signer not known'}${s ? `  ${show(s.step ?? s.type, 30)}${tell(s.facts)}  ${when(s.time)}` : ''}`);
  if (r.why) console.log(`         ${show(r.why, 300)}`);
  for (const n of r.notes) console.log(`         ${show(n, 300)}`);
}
if (!event) console.log('\nStill current: not known. A signature can\'t show whether a newer receipt replaced this one.');
else {
  const ANSWER = { agree: 'Everyone you expected has spoken, and they agree.', incomplete: 'Not everyone has spoken.', disagree: 'They disagree.', several: 'These receipts mix more than one event.', no_event: "These receipts don't tie to one event.", withdrawn: 'They agree that it was called off.', left_over: 'The ones below agree, but not every receipt here fits.', outdated: 'They agree on what is here, but a newer receipt is missing.', not_compared: 'Everyone has spoken and nothing clashes, but not everything could be compared.', refund_open: 'They agree on the sale. Money going back has only one side so far.', no_list: 'You didn\'t say who should speak, so nobody can be called missing.' };
  const STATE = { spoke: 'has spoken', fell: 'says it was called off', unclear: 'has spoken, but its status isn\'t clear', silent: 'no receipt here', maybe: 'has one that looks similar, but nothing signed ties it in', apart: 'has a receipt, about something else', problem: 'has a receipt that doesn\'t count', later: 'spoke only after that time', contradicts: 'contradicts itself', followed_up: 'signed a follow-up, but nothing about the sale itself' };
  const CUR = { confirmed: 'its latest word', stale: 'was its latest word at', outdated: 'lists a newer receipt that isn\'t part of this', unknown: 'not known if it\'s still current', split: 'has no single latest word' };
  console.log(`\n${ANSWER[event.answer]}  (as of ${when(event.as_of)})\n`);
  for (const w of event.witnesses) {
    console.log(`  ${show(w.role ?? w.host, 24)}: ${STATE[w.state]}${w.says ? ` (${show(w.says.step ?? w.says.type, 30)}${tell(w.says.facts).replaceAll('  ', ', ')})` : ''}${w.parts > 1 ? `, with ${w.also.map((x) => `${show(x.step ?? x.type, 30)}${tell(x.facts).replaceAll('  ', ', ')}`).join('; ')}` : ''}${w.replaced ? `, after ${w.replaced} earlier ${w.replaced === 1 ? 'receipt' : 'receipts'} it replaces` : ''}${w.current ? `, ${CUR[w.current.state]}${w.current.state === 'stale' ? ` ${when(w.current.at)}` : ''}` : ''}`);
    if (w.why) console.log(`      ${show(w.why, 300)}`);
    if (w.tie?.strength === 'one') console.log(`      Tied by: ${w.tie.links.map((l) => show(`${l.by} ${l.how}`, 80)).join('; ')}. Only one side signed that link.`);
    for (const f of w.later ?? []) console.log(`      then: ${show(f.step ?? f.type, 30)}${tell(f.facts).replaceAll('  ', ', ')}, ${when(f.time)}${f.withdrawn ? ', withdrawn' : ''}`);
  }
  for (const d of event.differ) console.log(`\n  Differs on ${d.about}: ${d.sides.map((x) => `${x.who.map((n) => show(n, 24)).join(' and ')}: ${show(x.says)}`).join(' / ')}`);
  if (event.left_over.length) console.log(`\n${event.left_over.map((x) => `  Not counted: ${show(x.who, 24)}, ${show(x.what, 60)}. Why: ${show(x.why, 200)}`).join('\n')}`);
  if (event.findings.length) console.log(`\n${event.findings.map((f) => `  Note: ${show(f.text, 300)}`).join('\n')}`);
  if (event.voices.spoke) console.log(`\n  ${event.voices.spoke} spoke. At most ${event.voices.separate_at_most} of them ${event.voices.separate_at_most === 1 ? 'is a separate voice' : 'are separate voices'}.${event.voices.why.map((x) => ` ${show(x, 200)}`).join('')}`);
}
if (visited.size) console.log(`\nLooked up keys at: ${[...visited].join(', ')}`);
console.log('\nSigned means unchanged and signed by that key. It never means the event happened.\n');
process.exit(code());
