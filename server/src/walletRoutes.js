import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { pool } from './db.js';
import { readCookie, hashToken, appendSetCookie, getCookieSameSite, isHttpsRequest } from './adminSecurity.js';
import {
  AppError,
  dbNumericToMinor,
  executeSimulatedP2PTransfer,
  findActiveRecipient,
  formatMinorToMajor,
  getSecuritySettings,
  maskDisplayName
} from './ledger.js';

const router = Router();
const CUSTOMER_COOKIE = 'beast_session';

function clearCustomerCookie(req, res) {
  const sameSite = getCookieSameSite();
  const secure = process.env.NODE_ENV === 'production' || isHttpsRequest(req) || sameSite === 'None';
  appendSetCookie(
    res,
    `${CUSTOMER_COOKIE}=; HttpOnly; Path=/; SameSite=${sameSite}; Max-Age=0${secure ? '; Secure' : ''}`
  );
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

async function authenticateCustomer(req, res, next) {
  try {
    const token = readCookie(req, CUSTOMER_COOKIE);
    if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
      return res.status(401).json({
        success: false,
        code: 'UNAUTHENTICATED',
        message: 'Please log in to continue.'
      });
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
      clearCustomerCookie(req, res);
      return res.status(401).json({
        success: false,
        code: 'SESSION_EXPIRED',
        message: 'Your session has expired. Please log in again.'
      });
    }

    req.user = result.rows[0];
    next();
  } catch (err) {
    next(err);
  }
}

const lookupLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 40,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many recipient lookup requests. Please wait before trying again.'
  }
});

const transferLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many transfer attempts. Please wait before trying again.'
  }
});

async function fetchCustomerWallet(userId) {
  const res = await pool.query(
    `
    SELECT w.id, w.currency_code, w.balance, w.status,
           c.currency_name, c.minor_unit_exponent
    FROM wallets w
    JOIN currencies c ON c.currency_code = w.currency_code
    WHERE w.user_id = $1
    ORDER BY w.created_at ASC, w.id ASC
    LIMIT 1
    `,
    [userId]
  );
  if (!res.rowCount) return null;
  const w = res.rows[0];
  return {
    id: w.id,
    currencyCode: w.currency_code,
    currencyName: w.currency_name,
    minorUnitExponent: Number(w.minor_unit_exponent),
    balance: formatMinorToMajor(dbNumericToMinor(w.balance, w.minor_unit_exponent), w.minor_unit_exponent),
    status: w.status
  };
}

async function fetchCustomerActivity(userId, { type = 'all', limit = 30, offset = 0 } = {}) {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 30));
  const safeOffset = Math.max(0, Number(offset) || 0);

  const res = await pool.query(
    `
    SELECT * FROM (
      SELECT
        t.reference,
        CASE
          WHEN t.sender_user_id = $1 THEN 'transfer_out'
          ELSE 'transfer_in'
        END AS kind,
        CASE
          WHEN t.sender_user_id = $1 THEN 'debit'
          ELSE 'credit'
        END AS direction,
        t.amount::TEXT AS amount,
        t.fee::TEXT AS fee,
        t.currency_code AS currency_code,
        c.minor_unit_exponent,
        t.status,
        t.note,
        t.environment,
        su.beast_number AS sender_beast_id,
        su.full_name AS sender_full_name,
        ru.beast_number AS receiver_beast_id,
        ru.full_name AS receiver_full_name,
        t.created_at,
        t.completed_at
      FROM transfers t
      JOIN currencies c ON c.currency_code = t.currency_code
      LEFT JOIN users su ON su.id = t.sender_user_id
      LEFT JOIN users ru ON ru.id = t.receiver_user_id
      WHERE t.sender_user_id = $1 OR t.receiver_user_id = $1

      UNION ALL

      SELECT
        f.reference,
        'simulated_funding' AS kind,
        'credit' AS direction,
        (f.amount_minor / POWER(10::NUMERIC, c.minor_unit_exponent))::TEXT AS amount,
        '0' AS fee,
        f.currency_code,
        c.minor_unit_exponent,
        f.status,
        f.reason AS note,
        f.environment,
        'SIM-TREASURY' AS sender_beast_id,
        'BEAST Simulated Test Treasury' AS sender_full_name,
        u.beast_number AS receiver_beast_id,
        u.full_name AS receiver_full_name,
        f.created_at,
        f.created_at AS completed_at
      FROM funding_requests f
      JOIN currencies c ON c.currency_code = f.currency_code
      JOIN users u ON u.id = f.target_user_id
      WHERE f.target_user_id = $1
    ) combined
    WHERE ($2 = 'all'
      OR ($2 = 'sent' AND combined.direction = 'debit')
      OR ($2 = 'received' AND combined.direction = 'credit' AND combined.kind = 'transfer_in')
      OR ($2 = 'funding' AND combined.kind = 'simulated_funding'))
    ORDER BY combined.created_at DESC
    LIMIT $3 OFFSET $4
    `,
    [userId, type, safeLimit, safeOffset]
  );

  return res.rows.map((r) => {
    const exp = Number(r.minor_unit_exponent ?? 2);
    const minorAmt = dbNumericToMinor(r.amount, exp);
    const minorFee = dbNumericToMinor(r.fee, exp);
    const isOut = r.direction === 'debit';
    const counterpartyBeastId = isOut ? r.receiver_beast_id : r.sender_beast_id;
    const counterpartyName =
      r.kind === 'simulated_funding'
        ? 'BEAST Simulated Test Treasury'
        : maskDisplayName(isOut ? r.receiver_full_name : r.sender_full_name);

    return {
      reference: r.reference,
      kind: r.kind,
      direction: r.direction,
      amount: formatMinorToMajor(minorAmt, exp),
      fee: formatMinorToMajor(minorFee, exp),
      currencyCode: r.currency_code,
      minorUnitExponent: exp,
      status: r.status,
      note: r.note || null,
      counterpartyBeastId: counterpartyBeastId || null,
      counterpartyName,
      simulated: true,
      environment: r.environment || 'simulated_test',
      createdAt: r.created_at,
      completedAt: r.completed_at
    };
  });
}

router.get('/overview', authenticateCustomer, async (req, res, next) => {
  try {
    const [wallet, recentTransactions, settings] = await Promise.all([
      fetchCustomerWallet(req.user.id),
      fetchCustomerActivity(req.user.id, { type: 'all', limit: 15, offset: 0 }),
      getSecuritySettings(pool)
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      simulated: true,
      environment: 'simulated_test',
      controls: {
        pauseTransfers: Boolean(settings.pause_transfers || settings.emergency_lockdown),
        pauseFunding: Boolean(settings.pause_funding || settings.emergency_lockdown),
        emergencyLockdown: Boolean(settings.emergency_lockdown),
        p2pMaxSingleKesEq: Number(settings.p2p_max_single_kes_eq || 150000)
      },
      wallet,
      wallets: wallet ? [wallet] : [],
      recentTransactions
    });
  } catch (err) {
    next(err);
  }
});

router.get('/recipient', authenticateCustomer, lookupLimiter, async (req, res, next) => {
  try {
    const query = String(req.query.q || '').trim();
    if (!query || query.length > 64) {
      return res.status(400).json({
        success: false,
        message: 'Enter a recipient BEAST ID (e.g. BEAST-000002) or registered phone number.'
      });
    }

    const senderWallet = await fetchCustomerWallet(req.user.id);
    if (!senderWallet) {
      return res.status(404).json({ success: false, message: 'Sender wallet not found.' });
    }

    const recipient = await findActiveRecipient(pool, query, req.user.country_code);
    if (!recipient) {
      return res.status(404).json({
        success: false,
        code: 'RECIPIENT_NOT_FOUND',
        message: 'No active BEAST customer found for that BEAST ID or phone number.'
      });
    }

    if (recipient.user_id === req.user.id) {
      return res.status(400).json({
        success: false,
        code: 'SELF_TRANSFER_BLOCKED',
        message: 'You cannot send funds to your own account.'
      });
    }

    if (recipient.currency_code !== senderWallet.currencyCode) {
      return res.status(400).json({
        success: false,
        code: 'CURRENCY_MISMATCH',
        message: `Recipient wallet uses ${recipient.currency_code}. Controlled test supports same-currency (${senderWallet.currencyCode}) transfers only.`
      });
    }

    if (recipient.wallet_status !== 'active') {
      return res.status(409).json({
        success: false,
        code: 'RECIPIENT_WALLET_INACTIVE',
        message: 'Recipient wallet is currently frozen or inactive.'
      });
    }

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      recipient: {
        beastId: recipient.beast_number,
        displayName: maskDisplayName(recipient.full_name),
        countryCode: recipient.country_code,
        currencyCode: recipient.currency_code
      }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/transfer', authenticateCustomer, transferLimiter, async (req, res, next) => {
  try {
    const idempotencyKey = String(req.headers['idempotency-key'] || req.body.idempotencyKey || '').trim();
    const recipientQuery = String(req.body.recipientQuery || '').trim();
    const amountInput = req.body.amount;
    const pin = String(req.body.pin || '').trim();
    const note = String(req.body.note || '').trim();

    const result = await executeSimulatedP2PTransfer(pool, {
      senderUserId: req.user.id,
      recipientQuery,
      amountInput,
      pin,
      note,
      idempotencyKey,
      reqIp: req.ip || ''
    });

    res.setHeader('Cache-Control', 'no-store');
    res.status(result.status).json(result.body);
  } catch (err) {
    if (err instanceof AppError) {
      return res.status(err.status).json({
        success: false,
        code: err.code,
        message: err.message
      });
    }
    next(err);
  }
});

router.get('/transactions', authenticateCustomer, async (req, res, next) => {
  try {
    const type = ['all', 'sent', 'received', 'funding'].includes(String(req.query.type || ''))
      ? String(req.query.type)
      : 'all';
    const limit = Math.max(1, Math.min(100, Number(req.query.limit) || 40));
    const offset = Math.max(0, Number(req.query.offset) || 0);

    const transactions = await fetchCustomerActivity(req.user.id, { type, limit, offset });
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      simulated: true,
      environment: 'simulated_test',
      transactions
    });
  } catch (err) {
    next(err);
  }
});

router.get('/transactions/:reference', authenticateCustomer, async (req, res, next) => {
  try {
    const ref = String(req.params.reference || '').trim();
    if (!ref || ref.length > 60) {
      return res.status(400).json({ success: false, message: 'Invalid transaction reference.' });
    }

    const tRes = await pool.query(
      `
      SELECT
        t.reference, t.amount::TEXT AS amount, t.fee::TEXT AS fee, t.currency_code, t.status, t.note,
        t.environment, t.created_at, t.completed_at, t.sender_user_id, t.receiver_user_id,
        c.minor_unit_exponent,
        su.beast_number AS sender_beast_id, su.full_name AS sender_full_name,
        ru.beast_number AS receiver_beast_id, ru.full_name AS receiver_full_name
      FROM transfers t
      JOIN currencies c ON c.currency_code = t.currency_code
      LEFT JOIN users su ON su.id = t.sender_user_id
      LEFT JOIN users ru ON ru.id = t.receiver_user_id
      WHERE t.reference = $1
        AND (t.sender_user_id = $2 OR t.receiver_user_id = $2)
      LIMIT 1
      `,
      [ref, req.user.id]
    );

    if (tRes.rowCount) {
      const r = tRes.rows[0];
      const exp = Number(r.minor_unit_exponent ?? 2);
      const isOut = r.sender_user_id === req.user.id;
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        transaction: {
          reference: r.reference,
          kind: isOut ? 'transfer_out' : 'transfer_in',
          direction: isOut ? 'debit' : 'credit',
          amount: formatMinorToMajor(dbNumericToMinor(r.amount, exp), exp),
          fee: formatMinorToMajor(dbNumericToMinor(r.fee, exp), exp),
          currencyCode: r.currency_code,
          minorUnitExponent: exp,
          status: r.status,
          note: r.note || null,
          senderBeastId: r.sender_beast_id,
          senderName: isOut ? r.sender_full_name : maskDisplayName(r.sender_full_name),
          recipientBeastId: r.receiver_beast_id,
          recipientName: isOut ? maskDisplayName(r.receiver_full_name) : r.receiver_full_name,
          simulated: true,
          environment: r.environment || 'simulated_test',
          simulatedNotice: 'SIMULATED TEST FUNDS ONLY — NOT REAL MONEY',
          createdAt: r.created_at,
          completedAt: r.completed_at
        }
      });
    }

    const fRes = await pool.query(
      `
      SELECT f.reference, f.amount_minor, f.currency_code, f.reason, f.status, f.environment, f.created_at,
             c.minor_unit_exponent, u.beast_number, u.full_name
      FROM funding_requests f
      JOIN currencies c ON c.currency_code = f.currency_code
      JOIN users u ON u.id = f.target_user_id
      WHERE f.reference = $1 AND f.target_user_id = $2
      LIMIT 1
      `,
      [ref, req.user.id]
    );

    if (fRes.rowCount) {
      const f = fRes.rows[0];
      const exp = Number(f.minor_unit_exponent ?? 2);
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        transaction: {
          reference: f.reference,
          kind: 'simulated_funding',
          direction: 'credit',
          amount: formatMinorToMajor(Number(f.amount_minor), exp),
          fee: formatMinorToMajor(0, exp),
          currencyCode: f.currency_code,
          minorUnitExponent: exp,
          status: f.status,
          note: f.reason,
          senderBeastId: 'SIM-TREASURY',
          senderName: 'BEAST Simulated Test Treasury',
          recipientBeastId: f.beast_number,
          recipientName: f.full_name,
          simulated: true,
          environment: f.environment || 'simulated_test',
          simulatedNotice: 'SIMULATED TEST FUNDS ONLY — NOT REAL MONEY',
          createdAt: f.created_at,
          completedAt: f.created_at
        }
      });
    }

    return res.status(404).json({
      success: false,
      message: 'Transaction not found.'
    });
  } catch (err) {
    next(err);
  }
});

export default router;
