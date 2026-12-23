import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keysFromAddresses, isPublicIp, safeUrl } from '../lib/fetch.js';
import { checkReceipt } from '../lib/receipt.js';
import { signer, draft } from './sign.js';

const dir = mkdtempSync(join(tmpdir(), 'orc-tls-'));
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '2', '-subj', '/CN=t', '-addext', 'subjectAltName=DNS:shop.example,DNS:www.shop.example,DNS:keys.example,DNS:evil.example,DNS:big.example'], { stdio: 'ignore' });
const pages = new Map(); const seen = [];
const server = createServer({ key: readFileSync(join(dir, 'k')), cert: readFileSync(join(dir, 'c')) }, (req, res) => {
  seen.push({ url: `${req.headers.host.split(':')[0]}${req.url}`, method: req.method, headers: req.headers });
  const p = pages.get(`${req.headers.host.split(':')[0]}${req.url}`);
  if (!p) { res.writeHead(404); return res.end(); }
  return p(res);
});
await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
after(() => server.close());
const send = (v) => (res) => { res.writeHead(200); res.end(typeof v === 'string' ? v : JSON.stringify(v)); };
const go = (to) => (res) => { res.writeHead(302, { location: to }); res.end(); };
const poppy = (domain, jwks_uri = `https://${domain}/keys`, extra = {}) => ({ organization: { domain }, extensions: { receipts: [{ version: '1', jwks_uri }] }, ...extra });
const W = '/.well-known/poppy.json';
const connect = { port: server.address().port, ca: readFileSync(join(dir, 'c')), allowTestAddress: '127.0.0.1' };
const local = async () => [{ address: '127.0.0.1', family: 4 }];
const make = (o = {}) => keysFromAddresses({ connect, resolve: local, timeout: 1500, ...o });
const no = (p, re) => assert.rejects(Promise.resolve().then(p), (e) => { assert.match(e.message, re); return true; });
const shop = await signer('shop.example');
pages.set(`shop.example${W}`, send(poppy('shop.example'))); pages.set('shop.example/keys', send(shop.jwks));

test("finds the keys the draft's way, once, and sends nothing about the receipt", async () => {
  const keysFor = make(); seen.length = 0;
  const secret = await shop.sign(draft({ subject: 'very-private-person', op_id: 'ORDER-77' }));
  for (let i = 0; i < 3; i += 1) assert.equal((await checkReceipt(secret, { from: 'shop.example', keysFor })).signature, 'verified');
  assert.deepEqual(seen.map((s) => `${s.method} ${s.url}`), [`GET shop.example${W}`, 'GET shop.example/keys']);
  assert.ok(!/very-private|ORDER-77|thumb|cookie|authorization|referer/i.test(JSON.stringify(seen)));
});
test('www may lead to the real address, and then the real address is the signer', async () => {
  pages.set(`www.shop.example${W}`, go(`https://shop.example${W}`));
  assert.equal((await make()('www.shop.example')).host, 'shop.example');
  const named = await shop.sign(draft({ iss: 'https://www.shop.example' }));
  assert.equal((await checkReceipt(named, { keysFor: make() })).code, 'signer_mismatch');
});
test('a redirect to an uploaded file, to http, to a private name, or forever', async () => {
  pages.set('evil.example/upload.json', send(poppy('shop.example')));
  for (const to of ['https://evil.example/upload.json', `https://evil.example${W}?x`, `http://shop.example${W}`, 'https://localhost/', 'https://127.0.0.1/', 'https://169.254.169.254/latest', `https://www.shop.example${W}`]) {
    pages.set(`www.shop.example${W}`, go(to)); await no(() => make()('www.shop.example'), /couldn't be read/);
  }
});
test('a poppy.json copied from somebody else does not speak for you', async () => { pages.set(`evil.example${W}`, send(poppy('shop.example'))); await no(() => make()('evil.example'), /written for another address/); });
test('keys on another address are allowed, and named', async () => {
  pages.set(`evil.example${W}`, send(poppy('evil.example', 'https://keys.example/k'))); pages.set('keys.example/k', send(shop.jwks));
  assert.equal((await make()('evil.example')).keys_at, 'keys.example');
});
test('key addresses that point somewhere private or odd are never opened', async () => {
  for (const u of ['http://keys.example/k', 'https://10.0.0.1/k', 'https://[::1]/k', 'https://localhost/k', 'file:///etc/passwd', 'https://u:p@keys.example/k', 'https://keys.example:8443/k', 'https://metadata.internal/k', 'https://2130706433/k', 'https://0x7f000001/k', null, {}, 'data:application/json,{}']) {
    pages.set(`evil.example${W}`, send(poppy('evil.example', u))); seen.length = 0;
    await no(() => make()('evil.example'), /key list failed/); assert.equal(seen.length, 1, String(u));
  }
});
test('a public name that resolves to a private address is refused, even if only one answer is private', async () => {
  for (const a of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '::1', 'fd00::1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', '2002:7f00:1::', 'fe80::1', '0.0.0.0', '100.64.0.1']) {
    await no(() => make({ connect: { ...connect, allowTestAddress: undefined }, resolve: async () => [{ address: '93.184.216.34' }, { address: a }] })('shop.example'), /somewhere private/);
    assert.equal(isPublicIp(a), false, a);
  }
  for (const a of ['93.184.216.34', '1.1.1.1', '2606:4700:4700::1111']) assert.equal(isPublicIp(a), true, a);
});
test('the name is looked up once, so a second answer can not swap the target', async () => {
  let n = 0; await make({ resolve: async (h) => { n += 1; assert.equal(h, 'shop.example'); return local(); } })('shop.example'); assert.equal(n, 2); // one per request, and the connection uses that answer
});
test('huge, slow, packed, broken and doubled answers', async () => {
  const set = (f) => pages.set(`big.example${W}`, f);
  set((res) => { res.writeHead(200); const t = setInterval(() => res.write('x'.repeat(65536)), 1); res.on('close', () => clearInterval(t)); }); await no(() => make()('big.example'), /far too much/);
  set((res) => { res.writeHead(200); res.write('{'); const t = setInterval(() => res.write(' '), 50); res.on('close', () => clearInterval(t)); }); await no(() => make({ timeout: 400 })('big.example'), /too long|safely/);
  set((res) => { res.writeHead(200, { 'content-encoding': 'gzip' }); res.end('x'); }); await no(() => make()('big.example'), /packed/);
  set(send('<html>')); await no(() => make()('big.example'), /not valid JSON/);
  set(send('{"organization":{"domain":"big.example","domain":"x"}}')); await no(() => make()('big.example'), /twice/);
  set(send({ organization: { domain: 'big.example' } })); await no(() => make()('big.example'), /doesn't publish receipt keys/);
  set((res) => res.destroy()); await no(() => make()('big.example'), /reached safely/);
  set((res) => { res.socket.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n'); }); await no(() => make()('big.example'), /something else|halfway|safely/);
  set((res) => { setTimeout(() => go(`https://big.example${W}`)(res), 250); }); const t0 = Date.now(); await no(() => make({ timeout: 600 })('big.example'), /too long/); assert.ok(Date.now() - t0 < 900);
  await no(() => make({ resolve: () => new Promise(() => {}), timeout: 200 })('big.example'), /too long/);
});
test('a key list that sends you elsewhere is not followed', async () => { pages.set(`big.example${W}`, send(poppy('big.example'))); pages.set('big.example/keys', go('https://keys.example/k')); await no(() => make()('big.example'), /elsewhere/); });
test('the wrong certificate is refused', async () => { await no(() => make()('other.example'), /reached safely/); });
test('a pile of signers can not turn it into a scanner', async () => {
  const keysFor = make({ maxHosts: 2 }); await keysFor('shop.example'); await keysFor('evil.example').catch(() => {}); await no(() => keysFor('big.example'), /too many signers/);
});
test('address rules', () => { for (const u of ['https://a.example:444/', 'https://a.example\\x', ' https://a.example', 'https://a.example/\n']) assert.throws(() => safeUrl(u)); });
