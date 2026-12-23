// A signer is whoever controls the key at an address. These rules keep one address from passing for another.
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const PRIVATE_ENDINGS = ['localhost', 'local', 'internal', 'intranet', 'lan', 'home', 'corp', 'private', 'onion', 'arpa', 'invalid', 'test'];

// A test store on somebody's own computer. Only ever accepted when you hand over keys for that exact address.
const LOCAL = /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/;
export const isLocal = (host) => LOCAL.test(host);
export function localHost(value) {
  if (typeof value !== 'string' || value.length > 300 || /[\s\\@\u0000-\u001f]/.test(value)) return null;
  try { const u = new URL(value.includes('://') ? value : `https://${value}`); return u.protocol === 'https:' && u.pathname === '/' && !u.search && !u.hash && isLocal(u.host) ? u.host : null; } catch { return null; }
}

// Returns the plain ASCII host, or throws. Takes "shop.example" or "https://shop.example".
// local: the test addresses you hold keys for, as localHost() writes them.
export function hostOf(value, local = []) {
  const mine = local.length ? localHost(value) : null;
  if (mine && local.includes(mine)) return mine;
  if (typeof value !== 'string' || value.length > 300 || /[\s\\\u0000-\u001f]/.test(value)) throw new Error('not an address');
  const text = value.includes('://') ? value : `https://${value}`;
  let u;
  try { u = new URL(text); } catch { throw new Error('not an address'); }
  if (u.protocol !== 'https:') throw new Error('not an https address');
  if (u.username || u.password || text.slice(8).split(/[/?#]/)[0].includes('@')) throw new Error('an address with a name in front of it');
  if (u.port) throw new Error('an address with a port');
  if (u.pathname !== '/' || u.search || u.hash) throw new Error('an address with a path');
  return checkHost(u.hostname);
}
export function checkHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  const labels = host.split('.');
  if (host.length > 253 || labels.length < 2 || !labels.every((l) => LABEL.test(l))) throw new Error('not a public address');
  if (/^\d+$/.test(labels.at(-1)) || /^0x/.test(labels.at(-1))) throw new Error('a number address, not a name');
  if (PRIVATE_ENDINGS.includes(labels.at(-1))) throw new Error('a private address');
  return host;
}

const FOLD = [[/rn/g, 'm'], [/vv/g, 'w'], [/cl/g, 'd'], [/0/g, 'o'], [/[1i|]/g, 'l'], [/5/g, 's'], [/3/g, 'e'], [/4/g, 'a'], [/8/g, 'b'], [/-/g, '']];
const fold = (s) => FOLD.reduce((t, [a, b]) => t.replace(a, b), s);
function near(a, b) { // edit distance of at most 1, counting a swap of two neighbours as one
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i += 1;
  const [x, y] = [a.slice(i), b.slice(i)];
  return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
}
// Why `host` could be mistaken for `real`. Null when it couldn't, by these rules. A hint, never proof.
export function lookalike(host, real) {
  if (host === real) return null;
  if (host.endsWith(`.${real}`) || real.endsWith(`.${host}`)) return null;
  if (host.startsWith(`${real}.`) || host.includes(`.${real}.`) || host.startsWith(`${real.replaceAll('.', '-')}`)) return 'puts the real address inside a longer one';
  const [a, b] = [host.split('.'), real.split('.')];
  const [an, bn] = [a.slice(0, -1).join('.'), b.slice(0, -1).join('.')];
  if (an === bn) return 'has the same name with a different ending';
  if (host.split('.').some((l) => l.startsWith('xn--'))) return 'uses letters from another alphabet';
  if (fold(an) === fold(bn) || (bn.length > 3 && near(an, bn))) return 'is spelled almost the same';
  return null;
}
// Two addresses with the same last two parts may have one owner. This errs toward "one owner":
// without the public suffix list it can't tell shop.co.uk from pay.co.uk.
export const parentOf = (host) => (isLocal(host) ? 'one computer' : host.split('.').slice(-2).join('.'));
