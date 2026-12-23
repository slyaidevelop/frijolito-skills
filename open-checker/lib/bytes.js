const enc = new TextEncoder();
export const utf8 = (s) => enc.encode(s);
export const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
export const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', typeof b === 'string' ? utf8(b) : b));
export const sha256Hex = async (b) => hex(await sha256(b));
export function toB64u(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
// base64url, one spelling only. A loose decoder lets two texts mean the same bytes.
export function fromB64u(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not base64url');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (toB64u(out) !== s) throw new Error('not base64url');
  return out;
}
const HEX64 = /^[0-9a-f]{64}$/;
// A SHA-256 as hex, "sha256:" hex, or base64url, always returned as hex. Null when it is none of these.
export function digestHex(v) {
  if (typeof v !== 'string') return null;
  const s = v.startsWith('sha256:') ? v.slice(7) : v;
  if (HEX64.test(s)) return s;
  if (s.length === 43) { try { return hex(fromB64u(s)); } catch { return null; } }
  return null;
}
// Text from a receipt is someone else's. Strip control and direction characters before showing it.
export const show = (v, max = 80) => {
  const s = String(v).replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu, '\ufffd');
  return s.length > max ? `${[...s].slice(0, max - 1).join('')}…` : s;
};
