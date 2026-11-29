import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import {
  randomBytes,
  createHash,
  createHmac,
  scrypt as scryptCallback,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';
import { pool } from './db.js';
import { writeAuditLog, createSecurityAlert } from './auditService.js';
import { appendSetCookie, getCookieSameSite, isHttpsRequest, readCookie } from './adminSecurity.js';

const scrypt = promisify(scryptCallback);
const router = Router();

const COOKIE = 'beast_session';
const SESSION_DAYS = 30;
const MAX_PIN_ATTEMPTS = 5;
const PIN_LOCK_MINUTES = 15;
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1 };

const COUNTRY_RULES = {
  KE: { call: '254', phoneRe: /^0[17]\d{8}$/, idRe: /^\d{7,8}$/, idUppercase: false },
  TZ: { call: '255', phoneRe: /^0[67]\d{8}$/, idRe: /^\d{20}$/, idUppercase: false },
  UG: { call: '256', phoneRe: /^07\d{8}$/, idRe: /^[A-Z0-9]{14}$/, idUppercase: true },
  NG: { call: '234', phoneRe: /^0[789][01]\d{8}$/, idRe: /^\d{11}$/, idUppercase: false },
  ZM: { call: '260', phoneRe: /^0[79]\d{8}$/, idRe: /^\d{6}\/?\d{2}\/?\d$/, idUppercase: false },
  RW: { call: '250', phoneRe: /^07\d{8}$/, idRe: /^\d{16}$/, idUppercase: false },
  GH: { call: '233', phoneRe: /^0[235]\d{8}$/, idRe: /^[A-Z0-9-]{10,20}$/, idUppercase: true },
  ZA: { call: '27', phoneRe: /^0[6-8]\d{8}$/, idRe: /^\d{13}$/, idUppercase: false },
  US: { call: '1', nanp: true, phoneRe: /^\d{10}$/, idRe: /^[A-Z0-9-]{5,24}$/, idUppercase: true },
  GB: { call: '44', phoneRe: /^07\d{9}$/, idRe: /^[A-Z0-9-]{5,24}$/, idUppercase: true }
};

function getAuthSecrets() {
  const pinSecret = String(process.env.BEAST_PIN_SECRET || '');
  const idSecret = String(process.env.BEAST_ID_SECRET || '');
  if (pinSecret.length < 32 || idSecret.length < 32) {
    return null;
  }
  return { pinSecret, idSecret };
}

function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

function normalizePhone(value, countryCode) {
  const rule = COUNTRY_RULES[countryCode];
  if (!rule) return null;

  const raw = String(value || '').trim().replace(/[\s()-]/g, '');
  if (!raw || !/^\+?\d+$/.test(raw)) return null;

  if (rule.nanp) {
    let national;
    if (raw.startsWith('+')) {
      if (!raw.startsWith('+1')) return null;
      national = raw.slice(2);
    } else if (raw.length === 11 && raw.startsWith('1')) {
      national = raw.slice(1);
    } else {
      national = raw;
    }
    if (!rule.phoneRe.test(national)) return null;
    return '+1' + national;
  }

  const digits = raw.startsWith('+') ? raw.slice(1) : raw;
  let local;

  if (raw.startsWith('+')) {
    if (!digits.startsWith(rule.call)) return null;
    const subscriber = digits.slice(rule.call.length).replace(/^0/, '');
    local = '0' + subscriber;
  } else if (digits.startsWith(rule.call) && digits.length >= rule.call.length + 9) {
    const subscriber = digits.slice(rule.call.length).replace(/^0/, '');
    local = '0' + subscriber;
  } else {
    local = digits;
  }

  if (!rule.phoneRe.test(local)) return null;
  return '+' + rule.call + local.slice(1);
}

function normalizeNationalId(value, countryCode) {
  const rule = COUNTRY_RULES[countryCode];
  if (!rule) return null;
  let clean = String(value || '').trim();
  if (rule.idUppercase) clean = clean.toUpperCase();
  if (!rule.idRe.test(clean)) return null;
  return clean;
}

function computeIdHmac(countryCode, normalizedId, idSecret) {
  return createHmac('sha256', idSecret).update(`${countryCode}:${normalizedId}`).digest('hex');
}

function maskNationalId(normalizedId) {
  const s = String(normalizedId || '');
  if (!s) return null;
  if (s.length <= 4) return '•'.repeat(s.length);
  const tail = s.slice(-4);
  return '•'.repeat(Math.min(8, s.length - 4)) + tail;
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, 64, SCRYPT_OPTIONS);
  return `scrypt$v1$${salt}$${Buffer.from(derived).toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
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
  const actual = Buffer.from(await scrypt(password, salt, expected.length, SCRYPT_OPTIONS));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

async function hashPin(pin, pinSecret) {
  const salt = randomBytes(16).toString('hex');
  const keyedPin = createHmac('sha256', pinSecret).update(pin).digest();
  const derived = await scrypt(keyedPin, salt, 64, SCRYPT_OPTIONS);
  return `hmac-scrypt$v1$${salt}$${Buffer.from(derived).toString('hex')}`;
}

async function verifyPin(pin, storedHash, pinSecret) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'hmac-scrypt' || parts[1] !== 'v1') {
    return false;
  }
  const salt = parts[2];
  const expected = Buffer.from(parts[3], 'hex');
  if (!expected.length) return false;
  const keyedPin = createHmac('sha256', pinSecret).update(pin).digest();
  const actual = Buffer.from(await scrypt(keyedPin, salt, expected.length, SCRYPT_OPTIONS));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function setSessionCookie(req, res, token) {
  const sameSite = getCookieSameSite();
  const secure = process.env.NODE_ENV === 'production' || isHttpsRequest(req) || sameSite === 'None';
  appendSetCookie(
    res,
    `${COOKIE}=${token}; HttpOnly; Path=/; SameSite=${sameSite}; Max-Age=${SESSION_DAYS * 86400}${secure ? '; Secure' : ''}`
  );
}

function clearSessionCookie(req, res) {
  const sameSite = getCookieSameSite();
  const secure = process.env.NODE_ENV === 'production' || isHttpsRequest(req) || sameSite === 'None';
  appendSetCookie(
    res,
    `${COOKIE}=; HttpOnly; Path=/; SameSite=${sameSite}; Max-Age=0${secure ? '; Secure' : ''}`
  );
}

function formatWalletBalance(rawBalance, minorUnitExponent) {
  const exp = Number.isInteger(Number(minorUnitExponent))
    ? Math.max(0, Math.min(4, Number(minorUnitExponent)))
    : 2;
  const str = String(rawBalance ?? '0').trim();
  const negative = str.startsWith('-');
  const unsigned = negative ? str.slice(1) : str;
  const [intPartRaw, fracPartRaw = ''] = unsigned.split('.');
  const intPart = intPartRaw || '0';
  if (exp === 0) {
    const trimmedFrac = fracPartRaw.replace(/0+$/, '');
    if (!trimmedFrac) return (negative ? '-' : '') + intPart;
    return `${negative ? '-' : ''}${intPart}.${trimmedFrac}`;
  }
  const paddedFrac = fracPartRaw.padEnd(exp, '0').slice(0, exp);
  return `${negative ? '-' : ''}${intPart}.${paddedFrac}`;
}

function mapWallet(wallet) {
  const minorUnitExponent = Number.isInteger(Number(wallet.minor_unit_exponent))
    ? Number(wallet.minor_unit_exponent)
    : 2;
  return {
    id: wallet.id,
    currencyCode: wallet.currency_code,
    currencyName: wallet.currency_name,
    minorUnitExponent,
    balance: formatWalletBalance(wallet.balance, minorUnitExponent),
    status: wallet.status
  };
}

async function loadUserWallets(dbClient, userId) {
  const result = await dbClient.query(
    `
    SELECT w.id, w.currency_code, w.balance, w.status,
           c.currency_name, c.minor_unit_exponent
    FROM wallets w
    JOIN currencies c ON c.currency_code = w.currency_code
    WHERE w.user_id = $1
    ORDER BY w.created_at ASC, w.id ASC
    `,
    [userId]
  );
  return result.rows.map(mapWallet);
}

async function createSession(client, userId, req) {
  const token = randomBytes(32).toString('hex');
  const tokenHash = hashToken(token);
  await client.query(
    `
    INSERT INTO refresh_tokens (user_id, token_hash, expires_at, device_info)
    VALUES ($1, $2, NOW() + make_interval(days => $3), $4::jsonb)
    `,
    [
      userId,
      tokenHash,
      SESSION_DAYS,
      JSON.stringify({
        userAgent: String(req.headers['user-agent'] || '').slice(0, 300),
        ip: String(req.ip || '').slice(0, 64)
      })
    ]
  );
  return token;
}

function publicUser(user) {
  return {
    id: user.id,
    beastId: user.beast_number || null,
    fullName: user.full_name,
    phone: user.phone,
    countryCode: user.country_code,
    status: user.status,
    kycStatus: user.kyc_status || 'unverified',
    idMasked: user.id_number_masked || null,
    hasPin: Boolean(user.has_pin)
  };
}

router.use((req, res, next) => {
  if (!pool) {
    return res.status(503).json({
      success: false,
      code: 'DB_UNAVAILABLE',
      message: 'Database service is not configured.'
    });
  }
  next();
});

const registerLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { success: false, message: 'Too many registration attempts. Please wait 15 minutes before trying again.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { success: false, message: 'Too many login attempts. Please wait 15 minutes before trying again.' }
});

const sensitiveLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { success: false, message: 'Too many security verification attempts. Please try again later.' }
});

async function authenticate(req, res, next) {
  try {
    const token = readCookie(req, COOKIE);
    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return res.status(401).json({ success: false, message: 'Please log in to continue.' });
    }
    const tokenHash = hashToken(token);
    const result = await pool.query(
      `
      SELECT u.id, u.beast_number, u.full_name, u.phone, u.country_code,
             u.status, u.kyc_status, u.id_number_masked,
             (u.pin_hash IS NOT NULL) AS has_pin
      FROM refresh_tokens t
      JOIN users u ON u.id = t.user_id
      WHERE t.token_hash = $1
        AND t.revoked_at IS NULL
        AND t.expires_at > NOW()
        AND u.status = 'active'
        AND u.role = 'customer'
      LIMIT 1
      `,
      [tokenHash]
    );
    if (!result.rowCount) {
      clearSessionCookie(req, res);
      return res.status(401).json({ success: false, message: 'Your session has expired. Please log in again.' });
    }
    req.user = result.rows[0];
    req.sessionHash = tokenHash;
    next();
  } catch (error) {
    next(error);
  }
}

router.get('/countries', async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT c.country_code, c.country_name, c.currency_code, c.currency_name,
             COALESCE(cur.minor_unit_exponent, 2) AS minor_unit_exponent
      FROM countries c
      LEFT JOIN currencies cur ON cur.currency_code = c.currency_code
      WHERE c.active = TRUE
      ORDER BY c.country_name
    `);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, countries: result.rows });
  } catch (error) {
    next(error);
  }
});

router.post('/register', registerLimiter, async (req, res, next) => {
  const secrets = getAuthSecrets();
  if (!secrets) {
    return res.status(503).json({
      success: false,
      code: 'AUTH_CONFIG_UNAVAILABLE',
      message: 'Server security configuration is incomplete.'
    });
  }

  const fullName = String(req.body.fullName || '').trim().replace(/\s+/g, ' ');
  const countryCode = String(req.body.countryCode || '').trim().toUpperCase();
  const password = String(req.body.password || '');
  const pin = String(req.body.pin || '').trim();
  const termsAccepted = req.body.termsAccepted === true;
  const phone = normalizePhone(req.body.phone, countryCode);
  const nationalId = normalizeNationalId(req.body.nationalId, countryCode);

  if (!COUNTRY_RULES[countryCode]) {
    return res.status(400).json({ success: false, message: 'Select a supported country.' });
  }
  if (fullName.length < 3 || fullName.length > 120) {
    return res.status(400).json({ success: false, message: 'Enter your full name (3–120 characters).' });
  }
  if (!phone) {
    return res.status(400).json({ success: false, message: 'Enter a valid phone number for the selected country.' });
  }
  if (!nationalId) {
    return res.status(400).json({ success: false, message: 'Enter a valid identity document number for the selected country.' });
  }
  if (password.length < 10 || password.length > 128) {
    return res.status(400).json({ success: false, message: 'Password must contain 10–128 characters.' });
  }
  if (!/^\d{4,6}$/.test(pin)) {
    return res.status(400).json({ success: false, message: 'Transaction PIN must contain 4–6 digits.' });
  }
  if (!termsAccepted) {
    return res.status(400).json({ success: false, message: 'You must accept the terms and conditions to register.' });
  }

  const passwordHash = await hashPassword(password);
  const pinHash = await hashPin(pin, secrets.pinSecret);
  const idNumberHash = computeIdHmac(countryCode, nationalId, secrets.idSecret);
  const idNumberMasked = maskNationalId(nationalId);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const country = await client.query(
      `
      SELECT c.country_code, c.currency_code, c.currency_name,
             COALESCE(cur.minor_unit_exponent, 2) AS minor_unit_exponent
      FROM countries c
      LEFT JOIN currencies cur ON cur.currency_code = c.currency_code
      WHERE c.country_code = $1 AND c.active = TRUE
      FOR SHARE OF c
      `,
      [countryCode]
    );
    if (!country.rowCount) {
      await client.query('ROLLBACK');
      return res.status(400).json({ success: false, message: 'This country is not currently available.' });
    }

    const inserted = await client.query(
      `
      INSERT INTO users (
        beast_number, full_name, phone, password_hash, pin_hash,
        id_number_hash, id_number_masked, kyc_status, terms_accepted_at,
        country_code, role, status
      )
      VALUES (
        'BEAST-' || LPAD(nextval('public.beast_customer_number_seq')::TEXT, 6, '0'),
        $1, $2, $3, $4, $5, $6, 'unverified', NOW(), $7, 'customer', 'active'
      )
      RETURNING id, beast_number, full_name, phone, country_code, status,
                kyc_status, id_number_masked, (pin_hash IS NOT NULL) AS has_pin
      `,
      [fullName, phone, passwordHash, pinHash, idNumberHash, idNumberMasked, countryCode]
    );

    const user = inserted.rows[0];
    const currencyCode = country.rows[0].currency_code;
    const accountCode = 'CW-' + user.id.replace(/-/g, '').toUpperCase();

    const ledger = await client.query(
      `
      INSERT INTO ledger_accounts (account_code, account_type, user_id, currency_code, status)
      VALUES ($1, 'customer_wallet', $2, $3, 'active')
      RETURNING id
      `,
      [accountCode, user.id, currencyCode]
    );

    const walletRow = await client.query(
      `
      INSERT INTO wallets (user_id, currency_code, balance, status, ledger_account_id)
      VALUES ($1, $2, 0, 'active', $3)
      RETURNING id, currency_code, balance, status
      `,
      [user.id, currencyCode, ledger.rows[0].id]
    );

    const sessionToken = await createSession(client, user.id, req);

    await writeAuditLog(client, {
      actorUserId: user.id,
      actorRole: 'customer',
      action: 'customer.register',
      entityType: 'user',
      entityId: user.id,
      targetType: 'customer',
      targetRef: user.beast_number,
      details: {
        beastId: user.beast_number,
        countryCode,
        currencyCode,
        ip: String(req.ip || '').slice(0, 64)
      }
    });

    await client.query('COMMIT');
    setSessionCookie(req, res, sessionToken);

    const formattedWallet = mapWallet({
      ...walletRow.rows[0],
      currency_name: country.rows[0].currency_name,
      minor_unit_exponent: country.rows[0].minor_unit_exponent
    });

    res.setHeader('Cache-Control', 'no-store');
    res.status(201).json({
      success: true,
      message: 'Your BEAST customer account has been created.',
      user: publicUser(user),
      wallet: formattedWallet,
      wallets: [formattedWallet]
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    if (error.code === '23505') {
      const constraint = String(error.constraint || '');
      const message = constraint.includes('id_hash')
        ? 'An account with this identity document number already exists.'
        : 'An account with this phone number already exists.';
      return res.status(409).json({ success: false, message });
    }
    next(error);
  } finally {
    client.release();
  }
});

router.post('/login', loginLimiter, async (req, res, next) => {
  try {
    const countryCode = String(req.body.countryCode || '').trim().toUpperCase();
    const phone = normalizePhone(req.body.phone, countryCode);
    const password = String(req.body.password || '');

    if (!phone || !password || password.length > 128) {
      return res.status(401).json({ success: false, message: 'Invalid country, phone number, or password.' });
    }

    const result = await pool.query(
      `
      SELECT id, beast_number, full_name, phone, country_code,
             password_hash, status, role, kyc_status, id_number_masked,
             (pin_hash IS NOT NULL) AS has_pin
      FROM users
      WHERE phone = $1 AND country_code = $2
      LIMIT 1
      `,
      [phone, countryCode]
    );

    if (!result.rowCount) {
      return res.status(401).json({ success: false, message: 'Invalid country, phone number, or password.' });
    }

    const user = result.rows[0];
    if (user.role !== 'customer' || user.status !== 'active') {
      return res.status(403).json({ success: false, message: 'This account is not currently active.' });
    }

    const passwordValid = await verifyPassword(password, user.password_hash);
    if (!passwordValid) {
      const errClient = await pool.connect().catch(() => null);
      if (errClient) {
        try {
          await errClient.query('BEGIN');
          await writeAuditLog(errClient, {
            actorUserId: user.id,
            actorRole: 'customer',
            action: 'customer.login_failed',
            entityType: 'user',
            entityId: user.id,
            targetType: 'customer',
            targetRef: user.beast_number,
            outcome: 'denied',
            details: { countryCode, ip: String(req.ip || '').slice(0, 64) }
          });
          const recentFails = await errClient.query(
            `
            SELECT COUNT(*)::INT AS cnt
            FROM audit_logs
            WHERE actor_user_id = $1
              AND action = 'customer.login_failed'
              AND created_at > NOW() - INTERVAL '15 minutes'
            `,
            [user.id]
          );
          if (Number(recentFails.rows[0]?.cnt || 0) >= 5) {
            await createSecurityAlert(errClient, {
              severity: 'Medium',
              area: 'Auth',
              title: `Repeated failed customer login attempts (${user.beast_number})`,
              details: { beastId: user.beast_number, recentFailures: Number(recentFails.rows[0].cnt) },
              actorUserId: user.id,
              targetUserId: user.id
            });
          }
          await errClient.query('COMMIT');
        } catch {
          await errClient.query('ROLLBACK').catch(() => {});
        } finally {
          errClient.release();
        }
      }

      return res.status(401).json({ success: false, message: 'Invalid country, phone number, or password.' });
    }

    const client = await pool.connect();
    let sessionToken;
    let wallets;
    try {
      await client.query('BEGIN');
      sessionToken = await createSession(client, user.id, req);
      wallets = await loadUserWallets(client, user.id);

      await writeAuditLog(client, {
        actorUserId: user.id,
        actorRole: 'customer',
        action: 'customer.login',
        entityType: 'user',
        entityId: user.id,
        targetType: 'customer',
        targetRef: user.beast_number,
        details: { beastId: user.beast_number, countryCode, ip: String(req.ip || '').slice(0, 64) }
      });

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }

    setSessionCookie(req, res, sessionToken);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      message: 'Login successful.',
      user: publicUser(user),
      wallets
    });
  } catch (error) {
    next(error);
  }
});

router.get('/me', authenticate, async (req, res, next) => {
  try {
    const wallets = await loadUserWallets(pool, req.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, user: publicUser(req.user), wallets });
  } catch (error) {
    next(error);
  }
});

router.post('/verify-pin', authenticate, sensitiveLimiter, async (req, res, next) => {
  try {
    const secrets = getAuthSecrets();
    if (!secrets) {
      return res.status(503).json({ success: false, code: 'AUTH_CONFIG_UNAVAILABLE', message: 'Server security configuration is incomplete.' });
    }

    const pin = String(req.body.pin || '').trim();
    if (!/^\d{4,6}$/.test(pin)) {
      return res.status(400).json({ success: false, message: 'Enter a valid 4–6 digit PIN.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const rowRes = await client.query(
        `SELECT id, beast_number, pin_hash, pin_failed_attempts, pin_locked_until FROM users WHERE id = $1 FOR UPDATE`,
        [req.user.id]
      );
      const u = rowRes.rows[0];
      if (!u || !u.pin_hash) {
        await client.query('ROLLBACK');
        return res.status(400).json({ success: false, message: 'Transaction PIN is not configured for this account.' });
      }
      if (u.pin_locked_until && new Date(u.pin_locked_until) > new Date()) {
        await client.query('ROLLBACK');
        return res.status(423).json({
          success: false,
          message: 'Transaction PIN temporarily locked due to too many failed attempts. Try again later.'
        });
      }

      const ok = await verifyPin(pin, u.pin_hash, secrets.pinSecret);
      if (!ok) {
        const nextAttempts = Number(u.pin_failed_attempts || 0) + 1;
        const lock = nextAttempts >= MAX_PIN_ATTEMPTS;

        await client.query(
          `
          UPDATE users
          SET pin_failed_attempts = $2,
              pin_locked_until = CASE WHEN $3 THEN NOW() + make_interval(mins => $4) ELSE NULL END,
              updated_at = NOW()
          WHERE id = $1
          `,
          [req.user.id, nextAttempts, lock, PIN_LOCK_MINUTES]
        );

        await writeAuditLog(client, {
          actorUserId: req.user.id,
          actorRole: 'customer',
          action: 'customer.pin_verify_failed',
          entityType: 'user',
          entityId: req.user.id,
          targetRef: u.beast_number,
          outcome: 'denied',
          details: { attempts: nextAttempts, locked: lock }
        });

        if (lock || nextAttempts >= 3) {
          await createSecurityAlert(client, {
            severity: lock ? 'High' : 'Medium',
            area: 'Auth',
            title: lock ? `Customer PIN locked (${u.beast_number})` : `Repeated failed customer PIN attempts (${u.beast_number})`,
            details: { beastId: u.beast_number, attempts: nextAttempts, locked: lock },
            actorUserId: req.user.id,
            targetUserId: req.user.id
          });
        }

        await client.query('COMMIT');
        return res.status(lock ? 423 : 401).json({
          success: false,
          message: lock ? 'Transaction PIN locked for 15 minutes after repeated failed attempts.' : 'Incorrect transaction PIN.'
        });
      }

      await client.query(
        `UPDATE users SET pin_failed_attempts = 0, pin_locked_until = NULL, updated_at = NOW() WHERE id = $1`,
        [req.user.id]
      );

      await writeAuditLog(client, {
        actorUserId: req.user.id,
        actorRole: 'customer',
        action: 'customer.pin_verified',
        entityType: 'user',
        entityId: req.user.id,
        targetRef: u.beast_number
      });

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.json({ success: true, verified: true });
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    next(error);
  }
});

router.post('/change-pin', authenticate, sensitiveLimiter, async (req, res, next) => {
  try {
    const secrets = getAuthSecrets();
    if (!secrets) {
      return res.status(503).json({ success: false, code: 'AUTH_CONFIG_UNAVAILABLE', message: 'Server security configuration is incomplete.' });
    }

    const currentPin = String(req.body.currentPin || '').trim();
    const newPin = String(req.body.newPin || '').trim();
    if (!/^\d{4,6}$/.test(currentPin) || !/^\d{4,6}$/.test(newPin)) {
      return res.status(400).json({ success: false, message: 'Current and new PIN must each be 4–6 digits.' });
    }
    if (currentPin === newPin) {
      return res.status(400).json({ success: false, message: 'New PIN must be different from your current PIN.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const rowRes = await client.query(
        `SELECT id, beast_number, pin_hash, pin_failed_attempts, pin_locked_until FROM users WHERE id = $1 FOR UPDATE`,
        [req.user.id]
      );
      const u = rowRes.rows[0];
      if (!u || !u.pin_hash) {
        await client.query('ROLLBACK');
        return res.status(400).json({ success: false, message: 'Transaction PIN is not configured.' });
      }
      if (u.pin_locked_until && new Date(u.pin_locked_until) > new Date()) {
        await client.query('ROLLBACK');
        return res.status(423).json({ success: false, message: 'Transaction PIN temporarily locked. Try again later.' });
      }

      const ok = await verifyPin(currentPin, u.pin_hash, secrets.pinSecret);
      if (!ok) {
        const nextAttempts = Number(u.pin_failed_attempts || 0) + 1;
        const lock = nextAttempts >= MAX_PIN_ATTEMPTS;
        await client.query(
          `
          UPDATE users
          SET pin_failed_attempts = $2,
              pin_locked_until = CASE WHEN $3 THEN NOW() + make_interval(mins => $4) ELSE NULL END,
              updated_at = NOW()
          WHERE id = $1
          `,
          [req.user.id, nextAttempts, lock, PIN_LOCK_MINUTES]
        );
        await writeAuditLog(client, {
          actorUserId: req.user.id,
          actorRole: 'customer',
          action: 'customer.pin_change_failed',
          entityType: 'user',
          entityId: req.user.id,
          targetRef: u.beast_number,
          outcome: 'denied',
          details: { attempts: nextAttempts, locked: lock }
        });
        await client.query('COMMIT');
        return res.status(lock ? 423 : 401).json({
          success: false,
          message: lock ? 'Transaction PIN locked for 15 minutes after repeated failed attempts.' : 'Current PIN is incorrect.'
        });
      }

      const nextHash = await hashPin(newPin, secrets.pinSecret);
      await client.query(
        `UPDATE users SET pin_hash = $2, pin_failed_attempts = 0, pin_locked_until = NULL, updated_at = NOW() WHERE id = $1`,
        [req.user.id, nextHash]
      );

      await writeAuditLog(client, {
        actorUserId: req.user.id,
        actorRole: 'customer',
        action: 'customer.pin_changed',
        entityType: 'user',
        entityId: req.user.id,
        targetRef: u.beast_number
      });

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.json({ success: true, message: 'Transaction PIN updated.' });
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    next(error);
  }
});

router.post('/change-password', authenticate, sensitiveLimiter, async (req, res, next) => {
  try {
    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    if (!currentPassword || currentPassword.length > 128) {
      return res.status(400).json({ success: false, message: 'Enter your current password.' });
    }
    if (newPassword.length < 10 || newPassword.length > 128) {
      return res.status(400).json({ success: false, message: 'New password must contain 10–128 characters.' });
    }
    if (currentPassword === newPassword) {
      return res.status(400).json({ success: false, message: 'New password must be different from your current password.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const rowRes = await client.query(`SELECT id, beast_number, password_hash FROM users WHERE id = $1 FOR UPDATE`, [req.user.id]);
      const u = rowRes.rows[0];
      const ok = u && (await verifyPassword(currentPassword, u.password_hash));
      if (!ok) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Current password is incorrect.' });
      }

      const nextHash = await hashPassword(newPassword);
      await client.query(`UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, [req.user.id, nextHash]);
      await client.query(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND token_hash <> $2 AND revoked_at IS NULL`,
        [req.user.id, req.sessionHash]
      );

      await writeAuditLog(client, {
        actorUserId: req.user.id,
        actorRole: 'customer',
        action: 'customer.password_changed',
        entityType: 'user',
        entityId: req.user.id,
        targetRef: u.beast_number
      });

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.json({ success: true, message: 'Password updated successfully.' });
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    next(error);
  }
});

router.post('/logout', async (req, res, next) => {
  try {
    const token = readCookie(req, COOKIE);
    if (token && /^[a-f0-9]{64}$/i.test(token)) {
      const revoked = await pool.query(
        `
        UPDATE refresh_tokens t
        SET revoked_at = NOW()
        FROM users u
        WHERE t.user_id = u.id
          AND t.token_hash = $1
          AND t.revoked_at IS NULL
        RETURNING t.user_id, u.beast_number
        `,
        [hashToken(token)]
      );
      if (revoked.rowCount) {
        await writeAuditLog(pool, {
          actorUserId: revoked.rows[0].user_id,
          actorRole: 'customer',
          action: 'customer.logout',
          entityType: 'user',
          entityId: revoked.rows[0].user_id,
          targetRef: revoked.rows[0].beast_number
        }).catch(() => {});
      }
    }
    clearSessionCookie(req, res);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, message: 'Logged out.' });
  } catch (error) {
    next(error);
  }
});

export default router;
