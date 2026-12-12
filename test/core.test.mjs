// Testes do núcleo: node --test test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../core.js';

const ascii = (s) => new TextEncoder().encode(s);

test('HOTP — vetores da RFC 4226', async () => {
  const key = ascii('12345678901234567890');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  for (let i = 0; i < expected.length; i++) assert.equal(await core.hotp(key, i), expected[i]);
});

test('TOTP — vetores da RFC 6238', async () => {
  const keys = {
    SHA1: ascii('12345678901234567890'),
    SHA256: ascii('12345678901234567890123456789012'),
    SHA512: ascii('1234567890123456789012345678901234567890123456789012345678901234'),
  };
  const cases = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1111111111, '14050471', '67062674', '99943326'],
    [1234567890, '89005924', '91819424', '93441116'],
    [2000000000, '69279037', '90698825', '38618901'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  for (const [t, s1, s256, s512] of cases) {
    const now = t * 1000;
    assert.equal(await core.totp(keys.SHA1, { now, digits: 8, algorithm: 'SHA1' }), s1);
    assert.equal(await core.totp(keys.SHA256, { now, digits: 8, algorithm: 'SHA256' }), s256);
    assert.equal(await core.totp(keys.SHA512, { now, digits: 8, algorithm: 'SHA512' }), s512);
  }
});

test('Base32 ida e volta, com espaços e minúsculas', () => {
  const bytes = core.randomBytes(20);
  const b32 = core.base32Encode(bytes);
  assert.deepEqual(core.base32Decode(b32), bytes);
  assert.deepEqual(core.base32Decode(b32.toLowerCase().replace(/(.{4})/g, '$1 ')), bytes);
  assert.equal(core.base32Encode(ascii('Hello!')), 'JBSWY3DPEE');
  assert.throws(() => core.base32Decode('ABC1'), /inválido/);
});

test('otpauth:// — leitura e geração', () => {
  const a = core.parseOtpauth('otpauth://totp/ACME%20Co:joao%40exemplo.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&digits=8&period=60&algorithm=SHA256');
  assert.deepEqual(a, { issuer: 'ACME Co', name: 'joao@exemplo.com', secret: 'JBSWY3DPEHPK3PXP', type: 'totp', algorithm: 'SHA256', digits: 8, period: 60, counter: 0 });
  assert.deepEqual(core.parseOtpauth(core.toOtpauth(a)), a);
  const b = core.parseOtpauth('otpauth://totp/MRP:admin?secret=jbsw y3dp');
  assert.equal(b.issuer, 'MRP');
  assert.equal(b.name, 'admin');
  assert.equal(b.secret, 'JBSWY3DP');
  assert.throws(() => core.parseOtpauth('otpauth://totp/x'), /secret/);
});

// Monta um QR de exportação igual ao do Google Authenticator.
function varint(n) {
  n = BigInt(n);
  const out = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
}
const fieldVarint = (f, v) => [...varint((f << 3) | 0), ...varint(v)];
const fieldBytes = (f, bytes) => [...varint((f << 3) | 2), ...varint(bytes.length), ...bytes];
function otpParams({ secret, name, issuer, alg = 1, digits = 1, type = 2, counter }) {
  const out = [...fieldBytes(1, secret), ...fieldBytes(2, ascii(name)), ...fieldBytes(3, ascii(issuer)),
    ...fieldVarint(4, alg), ...fieldVarint(5, digits), ...fieldVarint(6, type)];
  if (counter !== undefined) out.push(...fieldVarint(7, counter));
  return out;
}
function migrationUri(params, { size = 1, index = 0, id = 12345 } = {}) {
  const payload = [];
  for (const p of params) payload.push(...fieldBytes(1, otpParams(p)));
  payload.push(...fieldVarint(2, 1), ...fieldVarint(3, size), ...fieldVarint(4, index), ...fieldVarint(5, id));
  return `otpauth-migration://offline?data=${encodeURIComponent(core.bytesToBase64(new Uint8Array(payload)))}`;
}

test('otpauth-migration:// — exportação do Google Authenticator', async () => {
  const s1 = core.randomBytes(20), s2 = core.randomBytes(10), s3 = core.randomBytes(16);
  const uri = migrationUri([
    { secret: s1, name: 'HZ MRP:eliton', issuer: 'HZ MRP' },
    { secret: s2, name: 'conta@exemplo.com', issuer: 'Exemplo', alg: 2, digits: 2 },
    { secret: s3, name: 'contador', issuer: '', type: 1, counter: 7 },
    { secret: s1, name: 'velha', issuer: 'MD5 Co', alg: 4 },
  ], { size: 2, index: 1 });
  const r = core.parseMigration(uri);
  assert.equal(r.batchSize, 2);
  assert.equal(r.batchIndex, 1);
  assert.equal(r.batchId, '12345');
  assert.equal(r.accounts.length, 3);
  assert.deepEqual(r.accounts[0], { issuer: 'HZ MRP', name: 'eliton', secret: core.base32Encode(s1), type: 'totp', algorithm: 'SHA1', digits: 6, period: 30, counter: 0 });
  assert.equal(r.accounts[1].algorithm, 'SHA256');
  assert.equal(r.accounts[1].digits, 8);
  assert.equal(r.accounts[2].type, 'hotp');
  assert.equal(r.accounts[2].counter, 7);
  assert.equal(r.skipped.length, 1);
  assert.match(r.skipped[0].reason, /MD5/);
  // O código gerado a partir da conta importada é o mesmo da chave original.
  assert.equal(await core.totp(r.accounts[0].secret, { now: 1e12 }), await core.totp(s1, { now: 1e12 }));
  // Variante com "+" virando espaço (comum ao colar o link).
  const spaced = uri.replace(/%2B/g, ' ');
  assert.equal(core.parseMigration(spaced).accounts.length, 3);
});

test('Cofre — criptografa, abre e rejeita senha errada', async () => {
  const data = { accounts: [{ issuer: 'X', secret: 'JBSWY3DP' }], settings: {} };
  const v = await core.createVault(data, 'senha-forte-123');
  assert.ok(!JSON.stringify(v.blob).includes('JBSWY3DP'));
  const opened = await core.openVault(v.blob, 'senha-forte-123');
  assert.deepEqual(opened.data, data);
  await assert.rejects(core.openVault(v.blob, 'errada'), /Senha incorreta/);
  const tampered = { ...v.blob, ct: core.bytesToBase64(core.randomBytes(40)) };
  await assert.rejects(core.openVault(tampered, 'senha-forte-123'), /Senha incorreta/);
});
