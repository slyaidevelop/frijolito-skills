// Finds a signer's published keys the way the receipts draft says: poppy.json, then jwks_uri.
// Reads only. A request carries no part of a receipt. The address itself can come from one, though,
// so whoever wrote a receipt could learn that it was opened. bin/open-check.mjs limits that.
import { request } from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { parseStrict, isObject, own } from './json.js';
import { checkHost, hostOf } from './names.js';
import { Refused } from './jws.js';

const v4 = [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]];
const blocked4 = new BlockList(); for (const [a, n] of v4) blocked4.addSubnet(a, n, 'ipv4');
// IPv6: only 2000::/3 is public. Inside it, refuse the ranges that wrap an IPv4 address or are set aside.
const public6 = new BlockList(); public6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new BlockList(); for (const [a, n] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]) blocked6.addSubnet(a, n, 'ipv6');
export const isPublicIp = (ip) => { const f = isIP(ip); return f === 4 ? !blocked4.check(ip, 'ipv4') : f === 6 ? public6.check(ip, 'ipv6') && !blocked6.check(ip, 'ipv6') : false; };

export function safeUrl(text) {
  if (typeof text !== 'string' || text.length > 2048 || /[\s\\\u0000-\u001f]/.test(text)) throw new Error('not an address');
  const u = new URL(text);
  if (u.protocol !== 'https:') throw new Error('not an https address');
  if (u.username || u.password) throw new Error('an address with a name in front of it');
  if (u.port) throw new Error('an address with a port');
  checkHost(u.hostname);
  u.hash = '';
  return u;
}

/** One GET. The name is looked up once, every answer must be public, and the connection goes to that exact answer. */
async function getOnce(url, { maxBytes, signal, resolve, connect = {} }) {
  const answers = await resolve(url.hostname);
  signal.throwIfAborted();
  if (!answers.length || !answers.every((a) => isPublicIp(a.address) || connect.allowTestAddress === a.address)) throw new Error('it points somewhere private');
  const pick = answers[0];
  return new Promise((done, no) => {
    const req = request({
      host: url.hostname, servername: url.hostname, port: connect.port ?? 443, ca: connect.ca, path: url.pathname + url.search, method: 'GET', agent: false, signal,
      headers: { accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': 'open-receipt-checker' }, maxHeaderSize: 16384,
      lookup: (_h, o, cb) => (o.all ? cb(null, [{ address: pick.address, family: isIP(pick.address) }]) : cb(null, pick.address, isIP(pick.address))),
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400) { res.destroy(); return done({ redirect: String(res.headers.location ?? '') }); }
      if (res.statusCode !== 200) { res.destroy(); return no(new Error(`it answered ${res.statusCode}`)); }
      if ((res.headers['content-encoding'] ?? 'identity') !== 'identity') { res.destroy(); return no(new Error('it sent something packed')); }
      const parts = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > maxBytes) { res.destroy(); no(new Error('it sent far too much')); } else parts.push(c); });
      res.on('end', () => done({ bytes: Buffer.concat(parts) }));
      res.on('error', no);
      res.on('close', () => no(new Error('it stopped halfway')));
      return undefined;
    });
    req.on('error', (e) => no(e.name === 'AbortError' || e.name === 'TimeoutError' ? new Error('it took too long') : new Error("it couldn't be reached safely")));
    req.on('upgrade', (_r, socket) => { socket.destroy(); no(new Error('it answered with something else')); });
    req.on('close', () => no(new Error('it stopped halfway')));
    req.end();
  });
}

const WELL_KNOWN = '/.well-known/poppy.json';
/** keysFor() for the checker: looks each address up once and remembers the answer for this run. */
export function keysFromAddresses({ maxBytes = 64 * 1024, timeout = 10000, maxHosts = 20, resolve = (h) => dnsLookup(h, { all: true, verbatim: true }), connect, log = () => {} } = {}) {
  const seen = new Map();
  // One clock for everything a signer's address does. A slow server can't start it again.
  const find = async (asked) => {
    const stop = new AbortController(); let timer;
    const tooLong = new Promise((_, no) => { timer = setTimeout(() => { stop.abort(); no(new Refused('keys_unreachable', `The keys for ${asked} couldn't be read: it took too long.`)); }, timeout); });
    try { return await Promise.race([look(asked, async (url) => { log(url.hostname); return getOnce(url, { maxBytes, signal: stop.signal, resolve, connect }); }), tooLong]); } finally { clearTimeout(timer); stop.abort(); }
  };
  const look = async (asked, get) => {
    let url = safeUrl(`https://${asked}${WELL_KNOWN}`); let answer; let step = 'its poppy.json';
    try {
      for (let hop = 0; ; hop += 1) {
        answer = await get(url);
        if (answer.redirect === undefined) break;
        if (hop === 3) throw new Error('it kept sending the checker elsewhere');
        url = safeUrl(new URL(answer.redirect, url).href);
      }
      if (url.pathname !== WELL_KNOWN || url.search) throw new Error('it was sent to a page that may not speak for the signer');
      const doc = parseStrict(answer.bytes);
      const host = checkHost(url.hostname);
      if (own(own(doc, 'organization'), 'domain') !== host) throw new Error('it was written for another address');
      const ext = own(own(doc, 'extensions'), 'receipts');
      const entries = Array.isArray(ext) ? ext.filter((e) => own(e, 'version') === '1') : [];
      if (entries.length !== 1) throw new Refused('no_receipt_keys', `${host} doesn't publish receipt keys in the draft's way.`);
      step = 'its key list';
      const keysUrl = safeUrl(own(entries[0], 'jwks_uri'));
      const got = await get(keysUrl); // the draft doesn't mention redirects here, so none are followed
      if (got.redirect !== undefined) throw new Error('it sent the checker elsewhere');
      const jwks = parseStrict(got.bytes);
      if (!isObject(jwks)) throw new Error('it is not a key list');
      return { host, jwks, keys_at: checkHost(keysUrl.hostname), via: 'keys read from its address', read_at: new Date().toISOString() };
    } catch (e) {
      if (e instanceof Refused) throw e;
      throw new Refused('keys_unreachable', `The keys for ${asked} couldn't be read: ${step} failed because ${e.message}.`);
    }
  };
  return (host) => {
    const h = hostOf(host);
    if (!seen.has(h)) {
      if (seen.size >= maxHosts) throw new Refused('keys_unreachable', 'These receipts name too many signers to look up at once.');
      seen.set(h, find(h));
    }
    return seen.get(h);
  };
}
