// Strict JSON. Two parsers can read {"amount":"1","amount":"9"} differently, so
// a signed document with a repeated name is refused instead of guessed at.
export const LIMITS = { bytes: 64 * 1024, depth: 16 };
const STRING = /"(?:[^"\\]+|\\.)*"/y;
const NUMBER = /-?\d[\d.eE+-]*/y;

export function parseStrict(bytes, limit = LIMITS.bytes) {
  if (typeof bytes === 'string') bytes = new TextEncoder().encode(bytes);
  if (bytes.length > limit) throw new Error('too large');
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { throw new Error('not valid UTF-8'); }
  let value;
  try { value = JSON.parse(text); } catch { throw new Error('not valid JSON'); }
  const stack = [];
  for (let i = 0; i < text.length;) {
    const c = text[i];
    if (c === '"') {
      STRING.lastIndex = i;
      const raw = STRING.exec(text)[0];
      i += raw.length;
      const s = JSON.parse(raw);
      for (const ch of s) { const n = ch.codePointAt(0); if (n >= 0xd800 && n <= 0xdfff) throw new Error('broken text inside the JSON'); }
      const top = stack[stack.length - 1];
      if (top?.names && top.wantName) {
        if (s === '__proto__') throw new Error('a name that is not allowed');
        if (top.names.has(s)) throw new Error('the same name appears twice');
        top.names.add(s);
        top.wantName = false;
      }
      continue;
    }
    if (c === '{' || c === '[') {
      stack.push(c === '{' ? { names: new Set(), wantName: true } : {});
      if (stack.length > LIMITS.depth) throw new Error('nested too deep');
    } else if (c === '}' || c === ']') stack.pop();
    else if (c === ',') { const top = stack[stack.length - 1]; if (top?.names) top.wantName = true; }
    else if (c === '-' || (c >= '0' && c <= '9')) {
      NUMBER.lastIndex = i;
      const raw = NUMBER.exec(text)[0];
      const n = Number(raw);
      if (!Number.isFinite(n) || Math.abs(n) > Number.MAX_SAFE_INTEGER) throw new Error('a number too large to read exactly');
      i += raw.length;
      continue;
    }
    i += 1;
  }
  return value;
}

export const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export const own = (o, k) => (isObject(o) && Object.hasOwn(o, k) ? o[k] : undefined);
