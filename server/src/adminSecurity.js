import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  createVerify,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';
import { writeAuditLog } from './auditService.js';

const scrypt = promisify(scryptCallback);
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1 };

export const ADMIN_COOKIE = 'beast_admin_session';
export const ADMIN_SESSION_HOURS = 8;
export const ADMIN_MAX_FAILED_LOGINS = 5;
export const ADMIN_LOCK_MINUTES = 15;
export const ADMIN_STEP_UP_MINUTES = 10;

export const ADMIN_ROLES = Object.freeze([
  'OWNER',
  'FINANCE',
  'COMPLIANCE',
  'SUPPORT',
  'DEVELOPER'
]);

export const ROLE_PERMS = Object.freeze({
  OWNER: Object.freeze(['*']),
  FINANCE: Object.freeze([
    'dashboard.view',
    'customers.view',
    'wallets.view',
    'treasury.view',
    'tx.view',
    'tx.export',
    'funding.view',
    'funding.request',
    'funding.approve_peer',
    'reversals.request',
    'reversals.approve_peer',
    'approvals.view'
  ]),
  COMPLIANCE: Object.freeze([
    'dashboard.view',
    'customers.view',
    'customers.restrict',
    'kyc.update',
    'wallets.view',
    'wallets.freeze',
    'tx.view',
    'shield.view',
    'shield.act',
    'audit.view',
    'alerts.view',
    'alerts.act',
    'approvals.view',
    'compliance.view'
  ]),
  SUPPORT: Object.freeze([
    'dashboard.view',
    'customers.view',
    'wallets.view',
    'tx.view',
    'support.view'
  ]),
  DEVELOPER: Object.freeze([
    'dashboard.view',
    'system.view',
    'health.view'
  ])
});

export function hasPermission(role, permission) {
  const perms = ROLE_PERMS[role];
  if (!perms) return false;
  if (perms.includes('*')) return true;
  return perms.includes(permission);
}

export function getAdminSecrets() {
  const totpKey = String(process.env.BEAST_ADMIN_TOTP_KEY || '');
  const ownerKeyPepper = String(process.env.BEAST_OWNER_KEY_PEPPER || '');
  const bootstrapSecret = String(process.env.BEAST_ADMIN_BOOTSTRAP_SECRET || '');

  if (totpKey.length < 32 || ownerKeyPepper.length < 32) {
    return null;
  }

  return {
    totpKey,
    aesKey: createHash('sha256').update(totpKey).digest(),
    ticketKey: createHash('sha256').update(`ticket:${totpKey}:${ownerKeyPepper}`).digest(),
    ownerKeyPepper,
    bootstrapSecret
  };
}

export function hashToken(token) {
  return createHash('sha256').update(String(token || '')).digest('hex');
}

export function readCookie(req, name) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return null;
}

export function isHttpsRequest(req) {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

export function getCookieSameSite() {
  const configured = String(process.env.COOKIE_SAME_SITE || 'Lax').trim();
  return configured === 'None' ? 'None' : 'Lax';
}

export function appendSetCookie(res, cookieLine) {
  const existing = res.getHeader('Set-Cookie');
  if (!existing) {
    res.setHeader('Set-Cookie', cookieLine);
  } else if (Array.isArray(existing)) {
    res.setHeader('Set-Cookie', [...existing, cookieLine]);
  } else {
    res.setHeader('Set-Cookie', [existing, cookieLine]);
  }
}

export function setAdminSessionCookie(req, res, token) {
  const sameSite = getCookieSameSite();
  const secure = process.env.NODE_ENV === 'production' || isHttpsRequest(req) || sameSite === 'None';
  appendSetCookie(
    res,
    `${ADMIN_COOKIE}=${token}; HttpOnly; Path=/; SameSite=${sameSite}; Max-Age=${ADMIN_SESSION_HOURS * 3600}${secure ? '; Secure' : ''}`
  );
}

export function clearAdminSessionCookie(req, res) {
  const sameSite = getCookieSameSite();
  const secure = process.env.NODE_ENV === 'production' || isHttpsRequest(req) || sameSite === 'None';
  appendSetCookie(
    res,
    `${ADMIN_COOKIE}=; HttpOnly; Path=/; SameSite=${sameSite}; Max-Age=0${secure ? '; Secure' : ''}`
  );
}

export function validateAdminPassphrase(passphrase) {
  const s = String(passphrase || '');
  if (s.length < 14 || s.length > 128) {
    return 'Admin passphrase must be 14–128 characters.';
  }
  let classes = 0;
  if (/[a-z]/.test(s)) classes += 1;
  if (/[A-Z]/.test(s)) classes += 1;
  if (/\d/.test(s)) classes += 1;
  if (/[^A-Za-z0-9]/.test(s)) classes += 1;
  if (classes < 3) {
    return 'Passphrase must include at least 3 character types (uppercase, lowercase, digit, symbol).';
  }
  return null;
}

export function validateOwnerKey(ownerKey) {
  const s = String(ownerKey || '');
  if (s.length < 12 || s.length > 128) {
    return 'Owner Security Key must be 12–128 characters.';
  }
  return null;
}

export async function hashSecretScrypt(secret) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(secret, salt, 64, SCRYPT_OPTIONS);
  return `scrypt$v1$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifySecretScrypt(secret, storedHash) {
  const parts = String(storedHash || '').split('$');
  let salt;
  let hexDigest;
  if (parts.length === 4 && parts[0] === 'scrypt' && parts[1] === 'v1') {
    salt = parts[2];
    hexDigest = parts[3];
  } else if (parts.length === 3 && parts[0] === 'scrypt') {
    salt = parts[1];
    hexDigest = parts[2];
  } else {
    return false;
  }
  const expected = Buffer.from(hexDigest, 'hex');
  if (!expected.length) return false;
  const actual = Buffer.from(await scrypt(secret, salt, expected.length, SCRYPT_OPTIONS));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export async function hashOwnerKey(ownerKey, pepper) {
  const salt = randomBytes(16).toString('hex');
  const keyed = createHmac('sha256', pepper).update(ownerKey).digest();
  const derived = await scrypt(keyed, salt, 64, SCRYPT_OPTIONS);
  return `hmac-scrypt$v1$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifyOwnerKey(ownerKey, storedHash, pepper) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'hmac-scrypt' || parts[1] !== 'v1') {
    return false;
  }
  const salt = parts[2];
  const expected = Buffer.from(parts[3], 'hex');
  if (!expected.length) return false;
  const keyed = createHmac('sha256', pepper).update(ownerKey).digest();
  const actual = Buffer.from(await scrypt(keyed, salt, expected.length, SCRYPT_OPTIONS));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function encryptTotpSecret(plainBase32, aesKey) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', aesKey, iv);
  const encrypted = Buffer.concat([cipher.update(plainBase32, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `aes256gcm$v1$${iv.toString('hex')}$${tag.toString('hex')}$${encrypted.toString('hex')}`;
}

export function decryptTotpSecret(storedEnc, aesKey) {
  const parts = String(storedEnc || '').split('$');
  if (parts.length !== 5 || parts[0] !== 'aes256gcm' || parts[1] !== 'v1') {
    return null;
  }
  try {
    const iv = Buffer.from(parts[2], 'hex');
    const tag = Buffer.from(parts[3], 'hex');
    const data = Buffer.from(parts[4], 'hex');
    const decipher = createDecipheriv('aes-256-gcm', aesKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function encodeBase32(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function decodeBase32(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret() {
  return encodeBase32(randomBytes(20));
}

export function buildOtpAuthUri({ email, secretBase32, issuer = 'BEAST Owner Platform' }) {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function computeTotpAtStep(secretBase32, stepCounter) {
  const key = decodeBase32(secretBase32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(stepCounter));
  const hmac = createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binCode % 1000000).padStart(6, '0');
}

export function verifyTotpCode(secretBase32, rawCode, lastUsedStep = 0, nowMs = Date.now()) {
  const code = String(rawCode || '').trim();
  if (!/^\d{6}$/.test(code)) return { ok: false, matchedStep: null };

  const currentStep = Math.floor(nowMs / 30000);
  const codeBuf = Buffer.from(code, 'utf8');

  for (const offset of [-1, 0, 1]) {
    const candidateStep = currentStep + offset;
    if (candidateStep <= Number(lastUsedStep || 0)) {
      continue;
    }
    const expected = computeTotpAtStep(secretBase32, candidateStep);
    const expBuf = Buffer.from(expected, 'utf8');
    if (expBuf.length === codeBuf.length && timingSafeEqual(expBuf, codeBuf)) {
      return { ok: true, matchedStep: candidateStep };
    }
  }
  return { ok: false, matchedStep: null };
}

export function signChallengeToken(payload, ticketKey, ttlSeconds = 300) {
  const body = {
    ...payload,
    jti: randomBytes(12).toString('hex'),
    exp: Math.floor(Date.now() / 1000) + ttlSeconds
  };
  const encoded = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = createHmac('sha256', ticketKey).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyChallengeToken(token, ticketKey, expectedPurpose = null) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = createHmac('sha256', ticketKey).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const data = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!data || typeof data !== 'object') return null;
    if (!data.exp || Number(data.exp) < Math.floor(Date.now() / 1000)) return null;
    if (expectedPurpose && data.purpose !== expectedPurpose) return null;
    return data;
  } catch {
    return null;
  }
}

export function getEffectiveRpId(req) {
  if (process.env.BEAST_RP_ID) {
    return String(process.env.BEAST_RP_ID).trim();
  }
  const host = String(req.headers.host || 'localhost').split(':')[0].trim();
  return host || 'localhost';
}

export function getAllowedWebAuthnOrigins(req) {
  const set = new Set([
    'https://beast-money-transfer-f0iy.onrender.com',
    'https://beast-customer.pages.dev'
  ]);
  if (process.env.NODE_ENV !== 'production') {
    set.add('http://localhost:3000');
    set.add('http://127.0.0.1:3000');
  }
  for (const extra of String(process.env.ALLOWED_ORIGINS || '').split(',')) {
    const clean = extra.trim();
    if (clean) set.add(clean);
  }
  const reqOrigin = req.headers.origin;
  if (reqOrigin && set.has(reqOrigin)) {
    return set;
  }
  const host = String(req.headers.host || '');
  if (host && process.env.BEAST_RP_ID && host.startsWith(process.env.BEAST_RP_ID)) {
    set.add(`${isHttpsRequest(req) ? 'https' : 'http'}://${host}`);
  }
  return set;
}

// Minimal deterministic CBOR decoder for WebAuthn attestationObject & COSE keys
export function decodeCbor(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  let offset = 0;

  function readUint(additional) {
    if (additional < 24) return additional;
    if (additional === 24) {
      const v = buf.readUInt8(offset);
      offset += 1;
      return v;
    }
    if (additional === 25) {
      const v = buf.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (additional === 26) {
      const v = buf.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (additional === 27) {
      const v = Number(buf.readBigUInt64BE(offset));
      offset += 8;
      return v;
    }
    throw new Error('Unsupported CBOR integer length');
  }

  function parseItem(depth = 0) {
    if (depth > 16) throw new Error('CBOR depth exceeded');
    if (offset >= buf.length) throw new Error('Unexpected end of CBOR');

    const initial = buf.readUInt8(offset);
    offset += 1;
    const major = initial >> 5;
    const add = initial & 0x1f;

    if (major === 0) return readUint(add);
    if (major === 1) return -1 - readUint(add);
    if (major === 2) {
      const len = readUint(add);
      const slice = buf.subarray(offset, offset + len);
      if (slice.length !== len) throw new Error('Truncated CBOR bytes');
      offset += len;
      return slice;
    }
    if (major === 3) {
      const len = readUint(add);
      const slice = buf.subarray(offset, offset + len);
      if (slice.length !== len) throw new Error('Truncated CBOR text');
      offset += len;
      return slice.toString('utf8');
    }
    if (major === 4) {
      const len = readUint(add);
      const arr = [];
      for (let i = 0; i < len; i += 1) arr.push(parseItem(depth + 1));
      return arr;
    }
    if (major === 5) {
      const len = readUint(add);
      const obj = new Map();
      for (let i = 0; i < len; i += 1) {
        const k = parseItem(depth + 1);
        const v = parseItem(depth + 1);
        obj.set(k, v);
      }
      return obj;
    }
    if (major === 6) {
      readUint(add);
      return parseItem(depth + 1);
    }
    if (major === 7) {
      if (add === 20) return false;
      if (add === 21) return true;
      if (add === 22) return null;
      if (add === 23) return undefined;
      throw new Error('Unsupported CBOR simple value');
    }
    throw new Error('Unsupported CBOR major type');
  }

  return parseItem(0);
}

function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  if (len < 256) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derWrap(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derPositiveInteger(buf) {
  let out = buf;
  while (out.length > 1 && out[0] === 0 && (out[1] & 0x80) === 0) {
    out = out.subarray(1);
  }
  if (out[0] & 0x80) {
    out = Buffer.concat([Buffer.from([0x00]), out]);
  }
  return derWrap(0x02, out);
}

export function coseKeyToSpkiPem(coseMap) {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  // EC2 P-256 (ES256, alg -7)
  if (kty === 2 && alg === -7 && coseMap.get(-1) === 1) {
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) {
      throw new Error('Invalid EC2 P-256 coordinates');
    }
    // SPKI header for P-256 uncompressed point (26 bytes) + 0x04 || x || y
    const header = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
    const uncompressed = Buffer.concat([Buffer.from([0x04]), x, y]);
    const spki = Buffer.concat([header, uncompressed]);
    const pem = createPublicKey({ key: spki, format: 'der', type: 'spki' }).export({
      type: 'spki',
      format: 'pem'
    });
    return { pem: String(pem), algorithm: -7 };
  }

  // RSA RS256 (alg -257)
  if (kty === 3 && alg === -257) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) {
      throw new Error('Invalid RSA COSE key');
    }
    const rsaPubSeq = derWrap(0x30, Buffer.concat([derPositiveInteger(n), derPositiveInteger(e)]));
    const bitString = derWrap(0x03, Buffer.concat([Buffer.from([0x00]), rsaPubSeq]));
    const algId = Buffer.from('300d06092a864886f70d0101010500', 'hex');
    const spki = derWrap(0x30, Buffer.concat([algId, bitString]));
    const pem = createPublicKey({ key: spki, format: 'der', type: 'spki' }).export({
      type: 'spki',
      format: 'pem'
    });
    return { pem: String(pem), algorithm: -257 };
  }

  throw new Error('Unsupported WebAuthn key algorithm (expected ES256 or RS256)');
}

export function verifyWebAuthnAttestation({ credential, expectedChallenge, rpId, allowedOrigins }) {
  if (!credential || !credential.response) {
    throw new Error('Invalid WebAuthn registration payload');
  }
  const clientDataRaw = Buffer.from(String(credential.response.clientDataJSON || ''), 'base64url');
  const clientData = JSON.parse(clientDataRaw.toString('utf8'));
  if (clientData.type !== 'webauthn.create') {
    throw new Error('Unexpected WebAuthn clientData type');
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error('WebAuthn challenge mismatch');
  }
  if (!allowedOrigins.has(clientData.origin)) {
    throw new Error('WebAuthn origin not allowed');
  }

  const attRaw = Buffer.from(String(credential.response.attestationObject || ''), 'base64url');
  const attObj = decodeCbor(attRaw);
  const authData = attObj instanceof Map ? attObj.get('authData') : null;
  if (!Buffer.isBuffer(authData) || authData.length < 55) {
    throw new Error('Invalid WebAuthn authData');
  }

  const expectedRpHash = createHash('sha256').update(rpId).digest();
  if (!timingSafeEqual(authData.subarray(0, 32), expectedRpHash)) {
    throw new Error('WebAuthn RP ID mismatch');
  }

  const flags = authData.readUInt8(32);
  const userPresent = Boolean(flags & 0x01);
  const attestedData = Boolean(flags & 0x40);
  if (!userPresent || !attestedData) {
    throw new Error('WebAuthn attestation flags missing UP/AT');
  }

  const signCount = authData.readUInt32BE(33);
  const credIdLen = authData.readUInt16BE(53);
  const credStart = 55;
  const credEnd = credStart + credIdLen;
  if (authData.length <= credEnd) {
    throw new Error('Missing WebAuthn credential public key');
  }
  const credentialIdBuf = authData.subarray(credStart, credEnd);
  const coseMap = decodeCbor(authData.subarray(credEnd));
  if (!(coseMap instanceof Map)) {
    throw new Error('Invalid COSE public key structure');
  }
  const { pem, algorithm } = coseKeyToSpkiPem(coseMap);

  return {
    credentialId: credentialIdBuf.toString('base64url'),
    publicKeySpki: pem,
    algorithm,
    signCount,
    transports: Array.isArray(credential.response.transports)
      ? credential.response.transports.map((t) => String(t).slice(0, 32)).slice(0, 8)
      : []
  };
}

export function verifyWebAuthnAssertion({
  assertion,
  storedCredential,
  expectedChallenge,
  rpId,
  allowedOrigins
}) {
  if (!assertion || !assertion.response) {
    throw new Error('Invalid WebAuthn assertion payload');
  }
  const clientDataRaw = Buffer.from(String(assertion.response.clientDataJSON || ''), 'base64url');
  const clientData = JSON.parse(clientDataRaw.toString('utf8'));
  if (clientData.type !== 'webauthn.get') {
    throw new Error('Unexpected WebAuthn assertion type');
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error('WebAuthn assertion challenge mismatch');
  }
  if (!allowedOrigins.has(clientData.origin)) {
    throw new Error('WebAuthn assertion origin not allowed');
  }

  const authData = Buffer.from(String(assertion.response.authenticatorData || ''), 'base64url');
  if (authData.length < 37) {
    throw new Error('Invalid authenticatorData length');
  }
  const expectedRpHash = createHash('sha256').update(rpId).digest();
  if (!timingSafeEqual(authData.subarray(0, 32), expectedRpHash)) {
    throw new Error('WebAuthn RP ID hash mismatch');
  }

  const flags = authData.readUInt8(32);
  if (!(flags & 0x01)) {
    throw new Error('WebAuthn user presence flag missing');
  }

  const newSignCount = authData.readUInt32BE(33);
  const prevSignCount = Number(storedCredential.sign_count || 0);
  if (prevSignCount > 0 && newSignCount > 0 && newSignCount <= prevSignCount) {
    throw new Error('WebAuthn sign count regression detected');
  }

  const clientDataHash = createHash('sha256').update(clientDataRaw).digest();
  const signedData = Buffer.concat([authData, clientDataHash]);
  const signature = Buffer.from(String(assertion.response.signature || ''), 'base64url');

  const verifier = createVerify('SHA256');
  verifier.update(signedData);
  verifier.end();

  const valid = verifier.verify(storedCredential.public_key_spki, signature);
  if (!valid) {
    throw new Error('WebAuthn signature verification failed');
  }

  return { newSignCount };
}

export function requireReason(value, minLength = 8) {
  const clean = String(value || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 400);
  return clean.length >= minLength ? clean : null;
}

export function createRequireAdminAuth(pool) {
  return async function requireAdminAuth(req, res, next) {
    try {
      const token = readCookie(req, ADMIN_COOKIE);
      if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
        return res.status(401).json({
          success: false,
          code: 'ADMIN_UNAUTHENTICATED',
          message: 'Administrator authentication is required.'
        });
      }

      const tokenHash = hashToken(token);
      const sessRes = await pool.query(
        `
        SELECT
          s.id AS session_id,
          s.step_up_until,
          s.expires_at,
          s.last_seen_at,
          a.id AS admin_id,
          a.user_id,
          a.admin_role,
          a.email,
          a.display_name,
          a.totp_enabled,
          (a.owner_key_hash IS NOT NULL) AS has_owner_key,
          a.is_active,
          a.revoked_at,
          u.status AS user_status,
          u.role AS user_role,
          COALESCE((SELECT admin_idle_minutes FROM security_settings WHERE id = 1), 5) AS admin_idle_minutes
        FROM admin_sessions s
        JOIN admin_users a ON a.id = s.admin_user_id
        JOIN users u ON u.id = a.user_id
        WHERE s.token_hash = $1
          AND s.revoked_at IS NULL
          AND s.expires_at > NOW()
        LIMIT 1
        `,
        [tokenHash]
      );

      if (!sessRes.rowCount) {
        clearAdminSessionCookie(req, res);
        return res.status(401).json({
          success: false,
          code: 'ADMIN_SESSION_EXPIRED',
          message: 'Administrator session expired or revoked.'
        });
      }

      const row = sessRes.rows[0];
      const allowedUserRoles = new Set(['owner', 'admin', 'staff']);
      if (!row.is_active || row.revoked_at || row.user_status !== 'active' || !allowedUserRoles.has(row.user_role)) {
        await pool.query(
          `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'account_revoked' WHERE id = $1`,
          [row.session_id]
        ).catch(() => {});
        clearAdminSessionCookie(req, res);
        return res.status(403).json({
          success: false,
          code: 'ADMIN_ACCESS_REVOKED',
          message: 'Administrator access has been revoked.'
        });
      }

      const idleMs = Math.max(2, Number(row.admin_idle_minutes || 5)) * 60 * 1000;
      if (row.last_seen_at && Date.now() - new Date(row.last_seen_at).getTime() > idleMs) {
        await pool.query(
          `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'idle_timeout' WHERE id = $1`,
          [row.session_id]
        ).catch(() => {});
        await writeAuditLog(pool, {
          actorAdminId: row.admin_id,
          actorUserId: row.user_id,
          actorRole: row.admin_role,
          action: 'admin.session_idle_expired',
          entityType: 'admin_session',
          entityId: row.session_id,
          targetRef: row.email,
          outcome: 'expired'
        }).catch(() => {});
        clearAdminSessionCookie(req, res);
        return res.status(401).json({
          success: false,
          code: 'ADMIN_IDLE_TIMEOUT',
          message: 'Administrator session timed out due to inactivity. Please log in again.'
        });
      }

      await pool.query(`UPDATE admin_sessions SET last_seen_at = NOW() WHERE id = $1`, [row.session_id]);

      const stepUpActive = Boolean(row.step_up_until && new Date(row.step_up_until) > new Date());
      req.admin = {
        id: row.admin_id,
        userId: row.user_id,
        adminRole: row.admin_role,
        email: row.email,
        displayName: row.display_name,
        totpEnabled: Boolean(row.totp_enabled),
        hasOwnerKey: Boolean(row.has_owner_key),
        sessionId: row.session_id,
        sessionHash: tokenHash,
        stepUpUntil: row.step_up_until,
        stepUpActive
      };
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function requirePermission(pool, permission) {
  return async function permissionMiddleware(req, res, next) {
    if (!req.admin) {
      return res.status(401).json({
        success: false,
        code: 'ADMIN_UNAUTHENTICATED',
        message: 'Administrator authentication is required.'
      });
    }
    if (!hasPermission(req.admin.adminRole, permission)) {
      await writeAuditLog(pool, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'admin.permission_denied',
        entityType: 'rbac',
        targetRef: permission,
        outcome: 'denied',
        details: { path: req.originalUrl, method: req.method, requiredPermission: permission }
      }).catch(() => {});
      return res.status(403).json({
        success: false,
        code: 'PERMISSION_DENIED',
        message: `Role ${req.admin.adminRole} is not authorized for ${permission}.`
      });
    }
    next();
  };
}

export function requireStepUp(req, res, next) {
  if (!req.admin || !req.admin.stepUpActive) {
    return res.status(428).json({
      success: false,
      code: 'STEP_UP_REQUIRED',
      message: 'Fresh step-up authentication (TOTP / Owner Key) is required for this sensitive action.'
    });
  }
  next();
}
