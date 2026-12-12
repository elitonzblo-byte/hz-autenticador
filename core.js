// Núcleo do HZ Autenticador: TOTP/HOTP (RFC 4226/6238), leitura dos QR codes
// otpauth:// e otpauth-migration:// (exportação do Google Authenticator) e o
// cofre criptografado (PBKDF2-SHA256 + AES-256-GCM). Sem dependências: roda no
// navegador e no Node (para os testes).

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
export const KDF_ITERATIONS = 600000;

// ---------- Base32 / Base64 ----------

export function base32Decode(input) {
  const s = String(input ?? '').toUpperCase().replace(/[\s=-]/g, '');
  if (!s) throw new Error('A chave está vazia.');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error(`Caractere inválido na chave: "${ch}".`);
    value = ((value << 5) | i) & 0x1fff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (!out.length) throw new Error('A chave é curta demais.');
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function bytesToBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function base64ToBytes(b64) {
  let s = String(b64).replace(/\s/g, '+').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------- Códigos ----------

export async function hotp(secret, counter, { algorithm = 'SHA1', digits = 6 } = {}) {
  const hash = ALGS[algorithm];
  if (!hash) throw new Error(`Algoritmo não suportado: ${algorithm}.`);
  const keyBytes = typeof secret === 'string' ? base32Decode(secret) : secret;
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash }, false, ['sign']);
  const msg = new ArrayBuffer(8);
  new DataView(msg).setBigUint64(0, BigInt(counter));
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export function totpCounter(period = 30, now = Date.now()) {
  return Math.floor(now / 1000 / period);
}

export function totp(secret, { period = 30, now = Date.now(), ...opts } = {}) {
  return hotp(secret, totpCounter(period, now), opts);
}

// ---------- Contas ----------

export function normalizeAccount(a) {
  const type = String(a.type || 'totp').toLowerCase();
  if (type !== 'totp' && type !== 'hotp') throw new Error(`Tipo de conta não suportado: ${a.type}.`);
  const algorithm = String(a.algorithm || 'SHA1').toUpperCase().replace(/-/g, '');
  if (!ALGS[algorithm]) throw new Error(`Algoritmo não suportado: ${a.algorithm}.`);
  const digits = Number(a.digits || 6);
  if (![6, 7, 8].includes(digits)) throw new Error(`Quantidade de dígitos não suportada: ${a.digits}.`);
  const period = Number(a.period || 30);
  if (!Number.isInteger(period) || period < 1 || period > 300) throw new Error(`Período inválido: ${a.period}.`);
  const counter = Number(a.counter || 0);
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error('Contador inválido.');
  return {
    issuer: String(a.issuer || '').trim(),
    name: String(a.name || '').trim(),
    secret: base32Encode(base32Decode(a.secret)),
    type, algorithm, digits, period,
    counter: type === 'hotp' ? counter : 0,
  };
}

function splitLabel(label, issuer) {
  let name = label.trim();
  const idx = name.indexOf(':');
  if (idx >= 0) {
    const prefix = name.slice(0, idx).trim();
    if (!issuer || prefix === issuer) {
      issuer = issuer || prefix;
      name = name.slice(idx + 1).trim();
    }
  }
  return { issuer, name };
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

export function parseOtpauth(uri) {
  const m = /^otpauth:\/\/([a-z]+)\/([^?]*)(?:\?(.*))?$/i.exec(String(uri).trim());
  if (!m) throw new Error('Link otpauth:// inválido.');
  const params = new URLSearchParams(m[3] || '');
  const secret = params.get('secret');
  if (!secret) throw new Error('O link não contém a chave (secret).');
  const { issuer, name } = splitLabel(safeDecode(m[2]), (params.get('issuer') || '').trim());
  return normalizeAccount({
    type: m[1], issuer, name, secret,
    algorithm: params.get('algorithm') || 'SHA1',
    digits: params.get('digits') || 6,
    period: params.get('period') || 30,
    counter: params.get('counter') || 0,
  });
}

export function toOtpauth(a) {
  const label = a.issuer ? `${a.issuer}:${a.name}` : a.name;
  const q = new URLSearchParams({ secret: a.secret });
  if (a.issuer) q.set('issuer', a.issuer);
  q.set('algorithm', a.algorithm);
  q.set('digits', String(a.digits));
  if (a.type === 'hotp') q.set('counter', String(a.counter));
  else q.set('period', String(a.period));
  return `otpauth://${a.type}/${encodeURIComponent(label)}?${q.toString()}`;
}

// ---------- Exportação do Google Authenticator (protobuf mínimo) ----------

function readVarint(buf, pos) {
  let result = 0n, shift = 0n;
  for (;;) {
    if (pos >= buf.length) throw new Error('QR de exportação corrompido.');
    const b = buf[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return [result, pos];
    shift += 7n;
    if (shift > 63n) throw new Error('QR de exportação corrompido.');
  }
}

function parseFields(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    let key;
    [key, pos] = readVarint(buf, pos);
    const field = Number(key >> 3n), wire = Number(key & 7n);
    if (wire === 0) {
      let v;
      [v, pos] = readVarint(buf, pos);
      out.push({ field, value: v });
    } else if (wire === 2) {
      let len;
      [len, pos] = readVarint(buf, pos);
      const end = pos + Number(len);
      if (end > buf.length) throw new Error('QR de exportação corrompido.');
      out.push({ field, value: buf.subarray(pos, end) });
      pos = end;
    } else if (wire === 1) pos += 8;
    else if (wire === 5) pos += 4;
    else throw new Error('QR de exportação corrompido.');
  }
  return out;
}

const MIG_ALG = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' };
const MIG_DIGITS = { 0: 6, 1: 6, 2: 8 };
const MIG_TYPE = { 0: 'totp', 1: 'hotp', 2: 'totp' };

export function parseMigration(uri) {
  const m = /^otpauth-migration:\/\/offline\/?\?(.*)$/is.exec(String(uri).trim());
  if (!m) throw new Error('QR de exportação inválido.');
  const pair = m[1].split('&').map((p) => p.split('=')).find(([k]) => k === 'data');
  if (!pair) throw new Error('QR de exportação sem dados.');
  const bytes = base64ToBytes(safeDecode(pair.slice(1).join('=')));
  const dec = new TextDecoder();

  const result = { accounts: [], skipped: [], batchSize: 1, batchIndex: 0, batchId: null };
  for (const f of parseFields(bytes)) {
    if (f.field === 1 && f.value instanceof Uint8Array) {
      const p = { secret: new Uint8Array(0), name: '', issuer: '', alg: 0, digits: 0, type: 0, counter: 0n };
      for (const g of parseFields(f.value)) {
        if (g.field === 1) p.secret = g.value;
        else if (g.field === 2) p.name = dec.decode(g.value);
        else if (g.field === 3) p.issuer = dec.decode(g.value);
        else if (g.field === 4) p.alg = Number(g.value);
        else if (g.field === 5) p.digits = Number(g.value);
        else if (g.field === 6) p.type = Number(g.value);
        else if (g.field === 7) p.counter = g.value;
      }
      const { issuer, name } = splitLabel(p.name, p.issuer.trim());
      const label = issuer ? `${issuer} (${name})` : name;
      try {
        if (MIG_ALG[p.alg] === 'MD5') throw new Error('usa MD5, que não é suportado');
        result.accounts.push(normalizeAccount({
          issuer, name,
          secret: base32Encode(p.secret),
          algorithm: MIG_ALG[p.alg] || 'SHA1',
          digits: MIG_DIGITS[p.digits] || 6,
          type: MIG_TYPE[p.type] || 'totp',
          period: 30,
          counter: Number(p.counter),
        }));
      } catch (err) {
        result.skipped.push({ label, reason: err.message });
      }
    } else if (f.field === 3) result.batchSize = Number(f.value) || 1;
    else if (f.field === 4) result.batchIndex = Number(f.value) || 0;
    else if (f.field === 5) result.batchId = String(f.value);
  }
  return result;
}

// ---------- Cofre criptografado ----------

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export async function deriveKey(password, salt, iterations = KDF_ITERATIONS) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

const AAD = new TextEncoder().encode('hz-autenticador/v1');

export async function sealVault(data, key, salt, iterations) {
  const iv = randomBytes(12);
  const pt = new TextEncoder().encode(JSON.stringify(data));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, key, pt));
  return {
    format: 'hz-autenticador',
    v: 1,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations },
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(ct),
  };
}

export async function createVault(data, password) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt);
  return { key, salt, iterations: KDF_ITERATIONS, blob: await sealVault(data, key, salt, KDF_ITERATIONS) };
}

export function isVaultBlob(blob) {
  return !!blob && blob.format === 'hz-autenticador' && blob.v === 1 && blob.kdf?.name === 'PBKDF2'
    && typeof blob.salt === 'string' && typeof blob.iv === 'string' && typeof blob.ct === 'string';
}

export async function openVault(blob, password) {
  if (!isVaultBlob(blob)) throw new Error('Este arquivo não é um cofre do HZ Autenticador.');
  const salt = base64ToBytes(blob.salt);
  const iterations = Number(blob.kdf.iterations);
  const key = await deriveKey(password, salt, iterations);
  let pt;
  try {
    pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: base64ToBytes(blob.iv), additionalData: AAD }, key, base64ToBytes(blob.ct));
  } catch {
    throw new Error('Senha incorreta.');
  }
  return { key, salt, iterations, data: JSON.parse(new TextDecoder().decode(pt)) };
}
