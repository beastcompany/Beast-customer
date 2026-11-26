import { Router } from 'express';
import {
  randomBytes,
  randomUUID,
  createHash,
  scrypt as scryptCallback,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';
import { pool } from './db.js';

const scrypt = promisify(scryptCallback);
const router = Router();

const COOKIE = 'beast_session';
const SESSION_DAYS = 30;

const CALLING_CODES = {
  KE: '254', TZ: '255', UG: '256', NG: '234',
  ZM: '260', RW: '250', GH: '233', ZA: '27',
  US: '1', GB: '44'
};

function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

function normalizePhone(value, countryCode) {
  const input = String(value || '').trim();
  const digits = input.replace(/\D/g, '');

  if (!digits || !CALLING_CODES[countryCode]) return null;

  let international;

  if (input.startsWith('+')) {
    international = digits;
  } else if (digits.startsWith(CALLING_CODES[countryCode])) {
    international = digits;
  } else {
    international = CALLING_CODES[countryCode] + digits.replace(/^0+/, '');
  }

  if (international.length < 8 || international.length > 15) {
    return null;
  }

  return '+' + international;
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production';

  res.setHeader('Set-Cookie',
    `${COOKIE}=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure ? '; Secure' : ''}`
  );
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production';

  res.setHeader('Set-Cookie',
    `${COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`
  );
}

function readCookie(req, name) {
  const header = req.headers.cookie || '';

  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;

    if (part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }

  return null;
}

async function createSession(client, userId, req, res) {
  const token = randomBytes(32).toString('hex');
  const tokenHash = hashToken(token);

  await client.query(`
    INSERT INTO refresh_tokens
      (user_id, token_hash, expires_at, device_info)
    VALUES ($1, $2, NOW() + INTERVAL '${SESSION_DAYS} days', $3)
  `, [
    userId,
    tokenHash,
    JSON.stringify({
      userAgent: String(req.headers['user-agent'] || '').slice(0, 300)
    })
  ]);

  setSessionCookie(res, token);
}

function publicUser(user) {
  const uuid = String(user.id).replace(/-/g, '').toUpperCase();

  return {
    id: user.id,
    beastId: `BEAST-${uuid}`,
    fullName: user.full_name,
    phone: user.phone,
    countryCode: user.country_code,
    status: user.status
  };
}

async function authenticate(req, res, next) {
  try {
    const token = readCookie(req, COOKIE);

    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return res.status(401).json({
        success: false,
        message: 'Please log in to continue.'
      });
    }

    const result = await pool.query(`
      SELECT u.id, u.full_name, u.phone, u.country_code, u.status
      FROM refresh_tokens t
      JOIN users u ON u.id = t.user_id
      WHERE t.token_hash = $1
        AND t.revoked_at IS NULL
        AND t.expires_at > NOW()
        AND u.status = 'active'
        AND u.role = 'customer'
      LIMIT 1
    `, [hashToken(token)]);

    if (!result.rowCount) {
      clearSessionCookie(res);
      return res.status(401).json({
        success: false,
        message: 'Your session has expired. Please log in again.'
      });
    }

    req.user = result.rows[0];
    req.sessionHash = hashToken(token);
    next();
  } catch (error) {
    next(error);
  }
}

router.get('/countries', async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT country_code, country_name, currency_code, currency_name
      FROM countries
      WHERE active = TRUE
      ORDER BY country_name
    `);

    res.json({ success: true, countries: result.rows });
  } catch (error) {
    next(error);
  }
});

router.post('/register', async (req, res, next) => {
  const fullName = String(req.body.fullName || '').trim();
  const countryCode = String(req.body.countryCode || '').trim().toUpperCase();
  const password = String(req.body.password || '');
  const phone = normalizePhone(req.body.phone, countryCode);

  if (fullName.length < 3 || fullName.length > 120) {
    return res.status(400).json({
      success: false,
      message: 'Enter your full name (3–120 characters).'
    });
  }

  if (!phone) {
    return res.status(400).json({
      success: false,
      message: 'Enter a valid phone number for the selected country.'
    });
  }

  if (password.length < 10 || password.length > 128) {
    return res.status(400).json({
      success: false,
      message: 'Password must contain 10–128 characters.'
    });
  }

  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, 64);
  const passwordHash = `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const country = await client.query(`
      SELECT country_code, currency_code
      FROM countries
      WHERE country_code = $1 AND active = TRUE
      FOR SHARE
    `, [countryCode]);

    if (!country.rowCount) {
      await client.query('ROLLBACK');
      return res.status(400).json({
        success: false,
        message: 'This country is not currently available.'
      });
    }

    const inserted = await client.query(`
      INSERT INTO users
        (full_name, phone, password_hash, country_code, role, status)
      VALUES ($1, $2, $3, $4, 'customer', 'active')
      RETURNING id, full_name, phone, country_code, status
    `, [fullName, phone, passwordHash, countryCode]);

    const user = inserted.rows[0];
    const currencyCode = country.rows[0].currency_code;
    const accountCode = 'CW-' + user.id.replace(/-/g, '').toUpperCase();

    const ledger = await client.query(`
      INSERT INTO ledger_accounts
        (account_code, account_type, user_id, currency_code, status)
      VALUES ($1, 'customer_wallet', $2, $3, 'active')
      RETURNING id
    `, [accountCode, user.id, currencyCode]);

    await client.query(`
      INSERT INTO wallets
        (user_id, currency_code, balance, status, ledger_account_id)
      VALUES ($1, $2, 0, 'active', $3)
    `, [user.id, currencyCode, ledger.rows[0].id]);

    await createSession(client, user.id, req, res);

    await client.query('COMMIT');

    res.status(201).json({
      success: true,
      message: 'Your BEAST customer account has been created.',
      user: publicUser(user),
      wallet: {
        currencyCode,
        balance: '0.00'
      }
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});

    if (error.code === '23505') {
      return res.status(409).json({
        success: false,
        message: 'An account with this phone number already exists.'
      });
    }

    next(error);
  } finally {
    client.release();
  }
});

router.post('/login', async (req, res, next) => {
  try {
    const countryCode = String(req.body.countryCode || '').trim().toUpperCase();
    const phone = normalizePhone(req.body.phone, countryCode);
    const password = String(req.body.password || '');

    if (!phone || !password || password.length > 128) {
      return res.status(401).json({
        success: false,
        message: 'Invalid phone number or password.'
      });
    }

    const result = await pool.query(`
      SELECT id, full_name, phone, country_code,
             password_hash, status, role
      FROM users
      WHERE phone = $1 AND country_code = $2
      LIMIT 1
    `, [phone, countryCode]);

    if (!result.rowCount) {
      return res.status(401).json({
        success: false,
        message: 'Invalid phone number or password.'
      });
    }

    const user = result.rows[0];

    if (user.role !== 'customer' || user.status !== 'active') {
      return res.status(403).json({
        success: false,
        message: 'This account is not currently active.'
      });
    }

    const parts = String(user.password_hash).split('$');

    if (parts.length !== 3 || parts[0] !== 'scrypt') {
      return res.status(401).json({
        success: false,
        message: 'Invalid phone number or password.'
      });
    }

    const expected = Buffer.from(parts[2], 'hex');
    const actual = Buffer.from(
      await scrypt(password, parts[1], expected.length)
    );

    if (
      expected.length !== actual.length ||
      !timingSafeEqual(expected, actual)
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid phone number or password.'
      });
    }

    const client = await pool.connect();

    try {
      await client.query('BEGIN');
      await createSession(client, user.id, req, res);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }

    res.json({
      success: true,
      message: 'Login successful.',
      user: publicUser(user)
    });
  } catch (error) {
    next(error);
  }
});

router.get('/me', authenticate, async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT w.id, w.currency_code, w.balance, w.status,
             c.currency_name
      FROM wallets w
      JOIN currencies c ON c.currency_code = w.currency_code
      WHERE w.user_id = $1
      ORDER BY w.created_at
    `, [req.user.id]);

    res.setHeader('Cache-Control', 'no-store');

    res.json({
      success: true,
      user: publicUser(req.user),
      wallets: result.rows.map(wallet => ({
        id: wallet.id,
        currencyCode: wallet.currency_code,
        currencyName: wallet.currency_name,
        balance: String(wallet.balance),
        status: wallet.status
      }))
    });
  } catch (error) {
    next(error);
  }
});

router.post('/logout', async (req, res, next) => {
  try {
    const token = readCookie(req, COOKIE);

    if (token && /^[a-f0-9]{64}$/i.test(token)) {
      await pool.query(`
        UPDATE refresh_tokens
        SET revoked_at = NOW()
        WHERE token_hash = $1 AND revoked_at IS NULL
      `, [hashToken(token)]);
    }

    clearSessionCookie(res);
    res.json({ success: true, message: 'Logged out.' });
  } catch (error) {
    next(error);
  }
});

export default router;
