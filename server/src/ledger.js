import { createHash, createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { writeAuditLog, createSecurityAlert } from './auditService.js';

const scrypt = promisify(scryptCallback);
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1 };
const MAX_PIN_ATTEMPTS = 5;
const PIN_LOCK_MINUTES = 15;

// Indicative test-environment rates strictly for limit threshold checks (NOT live FX conversion).
export const INDICATIVE_UNITS_PER_KES = Object.freeze({
  KES: 1,
  TZS: 20,
  UGX: 28,
  NGN: 12,
  ZMW: 0.2,
  RWF: 10.5,
  GHS: 0.08,
  ZAR: 0.13,
  USD: 0.0077,
  GBP: 0.0057
});

export class AppError extends Error {
  constructor(status, message, code = 'APP_ERROR', details = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function getPinSecret() {
  const pinSecret = String(process.env.BEAST_PIN_SECRET || '');
  return pinSecret.length >= 32 ? pinSecret : null;
}

export async function verifyCustomerPin(pin, storedHash, pinSecret) {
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

/**
 * Parses a decimal string or number into exact integer minor units without floating-point drift.
 * Rejects extra fractional digits beyond `exponent` (e.g. rejects decimals for UGX/RWF where exponent = 0).
 */
export function parseMajorToMinor(amountInput, exponent = 2) {
  const exp = Number.isInteger(Number(exponent)) ? Math.max(0, Math.min(4, Number(exponent))) : 2;
  const raw = String(amountInput ?? '').trim();
  if (!raw || !/^\d+(\.\d+)?$/.test(raw)) {
    throw new AppError(400, 'Enter a valid positive amount.', 'INVALID_AMOUNT');
  }

  const [intStr, fracStr = ''] = raw.split('.');
  if (fracStr.length > exp) {
    if (exp === 0) {
      throw new AppError(400, 'This currency requires whole-unit amounts with no decimals.', 'INVALID_PRECISION');
    }
    throw new AppError(400, `Amount may not have more than ${exp} decimal place(s).`, 'INVALID_PRECISION');
  }

  const paddedFrac = fracStr.padEnd(exp, '0');
  const combined = intStr + paddedFrac;
  const minor = Number(combined);

  if (!Number.isSafeInteger(minor) || minor <= 0) {
    throw new AppError(400, 'Amount must be greater than zero and within safe numeric limits.', 'INVALID_AMOUNT');
  }

  return minor;
}

export function dbNumericToMinor(rawBalance, exponent = 2) {
  const exp = Number.isInteger(Number(exponent)) ? Math.max(0, Math.min(4, Number(exponent))) : 2;
  const str = String(rawBalance ?? '0').trim();
  if (!/^-?\d+(\.\d+)?$/.test(str)) return 0;
  const negative = str.startsWith('-');
  const unsigned = negative ? str.slice(1) : str;
  const [intStr, fracStr = ''] = unsigned.split('.');
  const padded = fracStr.padEnd(exp, '0').slice(0, exp);
  const val = Number(intStr + padded);
  return negative ? -val : val;
}

export function formatMinorToMajor(amountMinor, exponent = 2) {
  const exp = Number.isInteger(Number(exponent)) ? Math.max(0, Math.min(4, Number(exponent))) : 2;
  const n = Math.trunc(Number(amountMinor) || 0);
  const negative = n < 0;
  const absStr = String(Math.abs(n));
  if (exp === 0) return (negative ? '-' : '') + absStr;
  const padded = absStr.padStart(exp + 1, '0');
  const intPart = padded.slice(0, -exp);
  const fracPart = padded.slice(-exp);
  return `${negative ? '-' : ''}${intPart}.${fracPart}`;
}

export function toKesEquivalentMajor(amountMinor, currencyCode, exponent = 2) {
  const major = Number(formatMinorToMajor(amountMinor, exponent));
  const rate = INDICATIVE_UNITS_PER_KES[currencyCode] || 1;
  return major / rate;
}

export function genRef(prefix) {
  const ts = Date.now().toString(36).toUpperCase().slice(-6);
  const rnd = randomBytes(4).toString('hex').toUpperCase();
  return `${prefix}-${ts}-${rnd}`;
}

export function hashPayload(payload) {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export async function getSecuritySettings(dbClient) {
  const res = await dbClient.query(`
    SELECT environment_mode, pause_transfers, pause_funding, emergency_lockdown,
           test_funding_max_single_kes_eq, test_funding_daily_kes_eq,
           dual_approval_kes_eq, p2p_max_single_kes_eq, admin_idle_minutes, updated_at
    FROM security_settings
    WHERE id = 1
  `);
  if (!res.rowCount) {
    return {
      environment_mode: 'simulated_test',
      pause_transfers: false,
      pause_funding: false,
      emergency_lockdown: false,
      test_funding_max_single_kes_eq: Number(process.env.BEAST_TEST_FUNDING_MAX_SINGLE_KES_EQ || 100000),
      test_funding_daily_kes_eq: Number(process.env.BEAST_TEST_FUNDING_DAILY_KES_EQ || 500000),
      dual_approval_kes_eq: Number(process.env.BEAST_DUAL_APPROVAL_KES_EQ || 50000),
      p2p_max_single_kes_eq: 150000,
      admin_idle_minutes: 5
    };
  }
  return res.rows[0];
}

/**
 * Posts a balanced draft journal transaction.
 * Uses Migration 002's protected `post_journal_transaction(UUID)` as `beast_accounting_executor`
 * when present, with a deterministic ACID fallback if Migration 002 has not been applied yet.
 */
export async function postJournalWithIntegrity(client, journalId) {
  const fnCheck = await client.query(`
    SELECT
      to_regprocedure('public.post_journal_transaction(uuid)') IS NOT NULL AS has_fn,
      EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'beast_accounting_executor') AS has_role
  `);

  if (fnCheck.rows[0]?.has_fn && fnCheck.rows[0]?.has_role) {
    await client.query('SET LOCAL ROLE beast_accounting_executor');
    try {
      await client.query('SELECT public.post_journal_transaction($1)', [journalId]);
    } finally {
      await client.query('RESET ROLE');
    }
    return;
  }

  // Fallback ACID posting engine matching 002_accounting_integrity.sql invariants exactly
  const jRes = await client.query(
    `SELECT * FROM journal_transactions WHERE id = $1 FOR UPDATE`,
    [journalId]
  );
  if (!jRes.rowCount) throw new AppError(500, 'Journal transaction missing.', 'LEDGER_ERROR');
  const journal = jRes.rows[0];
  if (journal.status !== 'draft') throw new AppError(409, 'Journal is not a draft.', 'LEDGER_ERROR');

  const sumRes = await client.query(
    `
    SELECT
      COALESCE(SUM(amount_minor) FILTER (WHERE entry_side = 'debit'), 0)::BIGINT AS debits,
      COALESCE(SUM(amount_minor) FILTER (WHERE entry_side = 'credit'), 0)::BIGINT AS credits,
      COUNT(*)::INT AS cnt
    FROM journal_postings
    WHERE journal_transaction_id = $1
    `,
    [journalId]
  );
  const { debits, credits, cnt } = sumRes.rows[0];
  if (cnt < 2 || Number(debits) !== Number(credits)) {
    throw new AppError(500, 'Journal entries are not balanced.', 'UNBALANCED_JOURNAL');
  }

  const walletRows = await client.query(
    `
    SELECT DISTINCT w.id
    FROM journal_postings p
    JOIN ledger_accounts a ON a.id = p.ledger_account_id
    JOIN wallets w ON w.ledger_account_id = a.id
    WHERE p.journal_transaction_id = $1
    ORDER BY w.id
    `,
    [journalId]
  );
  for (const w of walletRows.rows) {
    await client.query(`SELECT 1 FROM wallets WHERE id = $1 FOR UPDATE`, [w.id]);
  }

  const deltas = await client.query(
    `
    SELECT
      w.id,
      SUM(CASE WHEN p.entry_side = 'credit' THEN p.amount_minor ELSE -p.amount_minor END)
        / POWER(10::NUMERIC, c.minor_unit_exponent) AS balance_change
    FROM journal_postings p
    JOIN ledger_accounts a ON a.id = p.ledger_account_id
    JOIN wallets w ON w.ledger_account_id = a.id
    JOIN currencies c ON c.currency_code = p.currency_code
    WHERE p.journal_transaction_id = $1
    GROUP BY w.id, c.minor_unit_exponent
    ORDER BY w.id
    `,
    [journalId]
  );

  for (const d of deltas.rows) {
    const upd = await client.query(
      `
      UPDATE wallets
      SET balance = balance + $2
      WHERE id = $1
        AND status = 'active'
        AND balance + $2 >= 0
      RETURNING id
      `,
      [d.id, d.balance_change]
    );
    if (!upd.rowCount) {
      throw new AppError(409, 'Wallet is frozen/inactive or has insufficient funds.', 'WALLET_CONFLICT');
    }
  }

  await client.query(
    `
    UPDATE journal_transactions
    SET status = 'posted', posted_at = NOW()
    WHERE id = $1
    `,
    [journalId]
  );
}

export async function runIdempotent(client, { userId, operation, idempotencyKey, requestPayload, handler }) {
  const cleanKey = String(idempotencyKey || '').trim();
  if (!/^[A-Za-z0-9_.:-]{8,120}$/.test(cleanKey)) {
    throw new AppError(400, 'A valid Idempotency-Key header (8–120 characters) is required.', 'INVALID_IDEMPOTENCY_KEY');
  }

  const requestHash = hashPayload(requestPayload);
  const insertRes = await client.query(
    `
    INSERT INTO idempotency_requests (user_id, operation, idempotency_key, request_hash)
    VALUES ($1, $2, $3, $4)
    ON CONFLICT (user_id, operation, idempotency_key) DO NOTHING
    RETURNING id
    `,
    [userId, operation, cleanKey, requestHash]
  );

  if (!insertRes.rowCount) {
    const existingRes = await client.query(
      `
      SELECT request_hash, response_status, response_body, completed_at
      FROM idempotency_requests
      WHERE user_id = $1 AND operation = $2 AND idempotency_key = $3
      FOR UPDATE
      `,
      [userId, operation, cleanKey]
    );
    const existing = existingRes.rows[0];
    if (!existing || existing.request_hash !== requestHash) {
      throw new AppError(
        409,
        'This idempotency key was already used with different request details.',
        'IDEMPOTENCY_CONFLICT'
      );
    }
    if (existing.completed_at && existing.response_body) {
      return {
        replayed: true,
        status: existing.response_status || 200,
        body: { ...existing.response_body, idempotentReplay: true }
      };
    }
    throw new AppError(409, 'Duplicate request is currently in progress.', 'IDEMPOTENCY_IN_PROGRESS');
  }

  const result = await handler();
  const status = result.status || 200;
  const body = result.body;

  await client.query(
    `
    UPDATE idempotency_requests
    SET response_status = $4,
        response_body = $5::jsonb,
        completed_at = NOW()
    WHERE user_id = $1 AND operation = $2 AND idempotency_key = $3
    `,
    [userId, operation, cleanKey, status, JSON.stringify(body)]
  );

  return { replayed: false, status, body };
}

/**
 * Credits a customer wallet exclusively from the simulated test treasury ledger account.
 */
export async function executeSimulatedFunding(
  client,
  {
    targetUserId,
    currencyCode,
    amountMinor,
    reason,
    initiatorAdminId,
    approverAdminId = null,
    approvalRequestId = null,
    idempotencyKey = null,
    actorRole = 'OWNER'
  }
) {
  const settings = await getSecuritySettings(client);
  if (settings.emergency_lockdown || settings.pause_funding) {
    throw new AppError(423, 'Simulated funding is currently paused by emergency controls.', 'EMERGENCY_PAUSED');
  }

  const userRes = await client.query(
    `
    SELECT u.id, u.beast_number, u.full_name, u.status, u.role,
           w.id AS wallet_id, w.balance, w.status AS wallet_status, w.ledger_account_id,
           c.minor_unit_exponent, c.currency_name
    FROM users u
    JOIN wallets w ON w.user_id = u.id AND w.currency_code = $2
    JOIN currencies c ON c.currency_code = w.currency_code
    WHERE u.id = $1
    FOR UPDATE OF u, w
    `,
    [targetUserId, currencyCode]
  );

  if (!userRes.rowCount) {
    throw new AppError(404, 'Customer wallet for the specified currency was not found.', 'WALLET_NOT_FOUND');
  }

  const row = userRes.rows[0];
  if (row.role !== 'customer' || row.status !== 'active') {
    throw new AppError(409, 'Customer account is not active and cannot receive funding.', 'ACCOUNT_INACTIVE');
  }
  if (row.wallet_status !== 'active' || !row.ledger_account_id) {
    throw new AppError(409, 'Customer wallet is frozen or inactive.', 'WALLET_INACTIVE');
  }

  const treasuryRes = await client.query(
    `
    SELECT id, account_code
    FROM ledger_accounts
    WHERE account_type = 'treasury'
      AND currency_code = $1
      AND user_id IS NULL
      AND status = 'active'
    ORDER BY (account_code LIKE 'SIM-TREASURY-%') DESC, created_at ASC
    LIMIT 1
    `,
    [currencyCode]
  );
  if (!treasuryRes.rowCount) {
    throw new AppError(500, `Simulated treasury account missing for ${currencyCode}.`, 'TREASURY_MISSING');
  }
  const treasury = treasuryRes.rows[0];

  const journalRef = genRef('JRN-SIMF');
  const fundingRef = genRef('SIM-FND');
  const majorStr = formatMinorToMajor(amountMinor, row.minor_unit_exponent);

  const journalRes = await client.query(
    `
    INSERT INTO journal_transactions (
      reference, transaction_type, currency_code, status, created_by, metadata
    )
    VALUES ($1, 'simulated_funding', $2, 'draft', NULL, $3::jsonb)
    RETURNING id
    `,
    [
      journalRef,
      currencyCode,
      JSON.stringify({
        simulated: true,
        environment: 'simulated_test',
        fundingReference: fundingRef,
        targetBeastId: row.beast_number,
        reason,
        initiatorAdminId,
        approverAdminId,
        approvalRequestId
      })
    ]
  );
  const journalId = journalRes.rows[0].id;

  const desc = `Simulated test funding (${fundingRef}): ${reason}`;
  await client.query(
    `
    INSERT INTO journal_postings (journal_transaction_id, ledger_account_id, entry_side, amount_minor, currency_code, description)
    VALUES
      ($1, $2, 'debit', $3, $4, $5),
      ($1, $6, 'credit', $3, $4, $5)
    `,
    [journalId, treasury.id, amountMinor, currencyCode, desc, row.ledger_account_id]
  );

  await postJournalWithIntegrity(client, journalId);

  const updatedWallet = await client.query(`SELECT balance FROM wallets WHERE id = $1`, [row.wallet_id]);

  await client.query(
    `
    INSERT INTO funding_requests (
      reference, target_user_id, target_wallet_id, currency_code, amount_minor,
      environment, reason, initiator_admin_id, approver_admin_id, approval_request_id,
      journal_transaction_id, idempotency_key, status
    )
    VALUES ($1, $2, $3, $4, $5, 'simulated_test', $6, $7, $8, $9, $10, $11, 'executed')
    `,
    [
      fundingRef,
      targetUserId,
      row.wallet_id,
      currencyCode,
      amountMinor,
      reason,
      initiatorAdminId,
      approverAdminId,
      approvalRequestId,
      journalId,
      idempotencyKey
    ]
  );

  await writeAuditLog(client, {
    actorAdminId: approverAdminId || initiatorAdminId,
    actorRole,
    action: 'simulated_funding.executed',
    entityType: 'wallet',
    entityId: row.wallet_id,
    targetType: 'customer',
    targetRef: row.beast_number,
    reason,
    approvalRequestId,
    details: {
      simulated: true,
      fundingRef,
      journalRef,
      currencyCode,
      amountMinor,
      amountMajor: majorStr,
      initiatorAdminId,
      approverAdminId
    }
  });

  return {
    fundingReference: fundingRef,
    journalReference: journalRef,
    journalId,
    targetBeastId: row.beast_number,
    currencyCode,
    amountMinor,
    amountMajor: majorStr,
    newBalance: formatMinorToMajor(dbNumericToMinor(updatedWallet.rows[0].balance, row.minor_unit_exponent), row.minor_unit_exponent),
    simulated: true
  };
}

/**
 * Executes a customer-to-customer simulated-money transfer with PIN check, lockout persistence,
 * deterministic wallet locking, double-entry journal posting, and anomaly detection.
 */
export async function executeSimulatedP2PTransfer(
  pool,
  { senderUserId, recipientQuery, amountInput, pin, note = '', idempotencyKey, reqIp = '' }
) {
  const pinSecret = getPinSecret();
  if (!pinSecret) {
    throw new AppError(503, 'Server security configuration is incomplete.', 'AUTH_CONFIG_UNAVAILABLE');
  }

  const cleanPin = String(pin || '').trim();
  if (!/^\d{4,6}$/.test(cleanPin)) {
    throw new AppError(400, 'Enter your 4–6 digit transaction PIN.', 'INVALID_PIN_FORMAT');
  }

  const cleanRecipient = String(recipientQuery || '').trim();
  if (!cleanRecipient) {
    throw new AppError(400, 'Enter a registered recipient BEAST ID or phone number.', 'INVALID_RECIPIENT');
  }

  // Step 1: Verify sender PIN & lockout outside the idempotency wrapper so wrong PINs ALWAYS persist attempt count
  const pinClient = await pool.connect();
  try {
    await pinClient.query('BEGIN');
    const sRes = await pinClient.query(
      `
      SELECT id, beast_number, status, role, pin_hash, pin_failed_attempts, pin_locked_until, country_code
      FROM users
      WHERE id = $1
      FOR UPDATE
      `,
      [senderUserId]
    );
    const sender = sRes.rows[0];
    if (!sender || sender.role !== 'customer' || sender.status !== 'active') {
      await pinClient.query('ROLLBACK');
      throw new AppError(403, 'Your account is restricted or inactive.', 'ACCOUNT_INACTIVE');
    }
    if (!sender.pin_hash) {
      await pinClient.query('ROLLBACK');
      throw new AppError(400, 'Transaction PIN is not configured.', 'PIN_MISSING');
    }
    if (sender.pin_locked_until && new Date(sender.pin_locked_until) > new Date()) {
      await pinClient.query('ROLLBACK');
      throw new AppError(423, 'Transaction PIN temporarily locked due to repeated failed attempts.', 'PIN_LOCKED');
    }

    const pinOk = await verifyCustomerPin(cleanPin, sender.pin_hash, pinSecret);
    if (!pinOk) {
      const nextAttempts = Number(sender.pin_failed_attempts || 0) + 1;
      const locked = nextAttempts >= MAX_PIN_ATTEMPTS;
      await pinClient.query(
        `
        UPDATE users
        SET pin_failed_attempts = $2,
            pin_locked_until = CASE WHEN $3 THEN NOW() + make_interval(mins => $4) ELSE NULL END,
            updated_at = NOW()
        WHERE id = $1
        `,
        [senderUserId, nextAttempts, locked, PIN_LOCK_MINUTES]
      );
      await writeAuditLog(pinClient, {
        actorUserId: senderUserId,
        actorRole: 'customer',
        action: 'customer.transfer_pin_failed',
        entityType: 'user',
        entityId: senderUserId,
        targetRef: sender.beast_number,
        outcome: 'denied',
        details: { attempts: nextAttempts, locked, ip: String(reqIp).slice(0, 64) }
      });
      if (locked || nextAttempts >= 3) {
        await createSecurityAlert(pinClient, {
          severity: locked ? 'High' : 'Medium',
          area: 'Auth',
          title: locked
            ? `Customer transaction PIN locked (${sender.beast_number})`
            : `Multiple failed transfer PIN attempts (${sender.beast_number})`,
          details: { beastId: sender.beast_number, attempts: nextAttempts, locked },
          actorUserId: senderUserId,
          targetUserId: senderUserId
        });
      }
      await pinClient.query('COMMIT');
      throw new AppError(
        locked ? 423 : 401,
        locked
          ? 'Transaction PIN locked for 15 minutes after repeated failed attempts.'
          : 'Incorrect transaction PIN.',
        locked ? 'PIN_LOCKED' : 'PIN_INVALID'
      );
    }

    await pinClient.query(
      `
      UPDATE users
      SET pin_failed_attempts = 0, pin_locked_until = NULL, updated_at = NOW()
      WHERE id = $1 AND (pin_failed_attempts > 0 OR pin_locked_until IS NOT NULL)
      `,
      [senderUserId]
    );
    await pinClient.query('COMMIT');
  } catch (err) {
    await pinClient.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    pinClient.release();
  }

  // Step 2: Atomic idempotent ledger transfer
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const settings = await getSecuritySettings(client);
    if (settings.emergency_lockdown || settings.pause_transfers) {
      throw new AppError(423, 'Simulated transfers are temporarily paused by platform safety controls.', 'EMERGENCY_PAUSED');
    }

    const cleanNote = String(note || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 140);

    const outcome = await runIdempotent(client, {
      userId: senderUserId,
      operation: 'simulated_p2p_transfer',
      idempotencyKey,
      requestPayload: { recipientQuery: cleanRecipient.toUpperCase(), amount: String(amountInput).trim(), note: cleanNote },
      handler: async () => {
        const senderWalletRes = await client.query(
          `
          SELECT w.id, w.user_id, w.currency_code, w.balance, w.status, w.ledger_account_id,
                 c.minor_unit_exponent, c.currency_name,
                 u.beast_number, u.full_name, u.country_code, u.status AS user_status
          FROM wallets w
          JOIN users u ON u.id = w.user_id
          JOIN currencies c ON c.currency_code = w.currency_code
          WHERE w.user_id = $1
          ORDER BY w.created_at ASC
          LIMIT 1
          `,
          [senderUserId]
        );
        if (!senderWalletRes.rowCount) {
          throw new AppError(404, 'Sender wallet not found.', 'WALLET_NOT_FOUND');
        }
        const sw = senderWalletRes.rows[0];
        if (sw.user_status !== 'active' || sw.status !== 'active' || !sw.ledger_account_id) {
          throw new AppError(403, 'Your wallet is currently frozen or inactive.', 'WALLET_INACTIVE');
        }

        const amountMinor = parseMajorToMinor(amountInput, sw.minor_unit_exponent);
        const kesEq = toKesEquivalentMajor(amountMinor, sw.currency_code, sw.minor_unit_exponent);
        if (kesEq > Number(settings.p2p_max_single_kes_eq || 150000)) {
          throw new AppError(
            400,
            `Amount exceeds the controlled-test single transfer limit (KES ${Number(settings.p2p_max_single_kes_eq).toLocaleString()} eq.).`,
            'TRANSFER_LIMIT_EXCEEDED'
          );
        }

        const recipient = await findActiveRecipient(client, cleanRecipient, sw.country_code);
        if (!recipient) {
          throw new AppError(404, 'No active BEAST customer matched that BEAST ID or phone number.', 'RECIPIENT_NOT_FOUND');
        }
        if (recipient.user_id === senderUserId) {
          throw new AppError(400, 'You cannot transfer funds to your own BEAST account.', 'SELF_TRANSFER_BLOCKED');
        }
        if (recipient.currency_code !== sw.currency_code) {
          throw new AppError(
            400,
            `Cross-currency transfers (${sw.currency_code} → ${recipient.currency_code}) are disabled in this test phase.`,
            'CURRENCY_MISMATCH'
          );
        }
        if (recipient.wallet_status !== 'active' || !recipient.ledger_account_id) {
          throw new AppError(409, 'Recipient wallet is currently frozen or inactive.', 'RECIPIENT_WALLET_INACTIVE');
        }

        // Lock both wallets in deterministic UUID order to prevent deadlocks
        const lockIds = [sw.id, recipient.wallet_id].sort();
        const lockedWallets = await client.query(
          `SELECT id, balance, status FROM wallets WHERE id = ANY($1::uuid[]) ORDER BY id FOR UPDATE`,
          [lockIds]
        );
        const lockedSender = lockedWallets.rows.find((w) => w.id === sw.id);
        const lockedReceiver = lockedWallets.rows.find((w) => w.id === recipient.wallet_id);

        if (!lockedSender || lockedSender.status !== 'active' || !lockedReceiver || lockedReceiver.status !== 'active') {
          throw new AppError(409, 'One of the wallets is no longer active.', 'WALLET_INACTIVE');
        }

        const senderMinorBal = dbNumericToMinor(lockedSender.balance, sw.minor_unit_exponent);
        if (senderMinorBal < amountMinor) {
          throw new AppError(400, 'Insufficient simulated wallet balance.', 'INSUFFICIENT_FUNDS');
        }

        const transferRef = genRef('BST-SIM');
        const journalRef = genRef('JRN-P2P');
        const majorStr = formatMinorToMajor(amountMinor, sw.minor_unit_exponent);

        const transferRes = await client.query(
          `
          INSERT INTO transfers (
            reference, sender_wallet_id, receiver_wallet_id, sender_user_id, receiver_user_id,
            amount, fee, currency_code, status, transfer_type, environment, idempotency_key, note
          )
          VALUES ($1, $2, $3, $4, $5, $6, 0, $7, 'processing', 'simulated_p2p', 'simulated_test', $8, $9)
          RETURNING id, created_at
          `,
          [
            transferRef,
            sw.id,
            recipient.wallet_id,
            senderUserId,
            recipient.user_id,
            majorStr,
            sw.currency_code,
            `p2p:${senderUserId}:${idempotencyKey}`,
            cleanNote || null
          ]
        );
        const transferId = transferRes.rows[0].id;

        const journalRes = await client.query(
          `
          INSERT INTO journal_transactions (
            reference, transaction_type, currency_code, status, source_transfer_id, created_by, metadata
          )
          VALUES ($1, 'simulated_p2p', $2, 'draft', $3, $4, $5::jsonb)
          RETURNING id
          `,
          [
            journalRef,
            sw.currency_code,
            transferId,
            senderUserId,
            JSON.stringify({
              simulated: true,
              environment: 'simulated_test',
              transferRef,
              senderBeastId: sw.beast_number,
              receiverBeastId: recipient.beast_number,
              note: cleanNote || null
            })
          ]
        );
        const journalId = journalRes.rows[0].id;

        const pDesc = `Simulated P2P transfer ${transferRef}: ${sw.beast_number} → ${recipient.beast_number}`;
        await client.query(
          `
          INSERT INTO journal_postings (journal_transaction_id, ledger_account_id, entry_side, amount_minor, currency_code, description)
          VALUES
            ($1, $2, 'debit', $3, $4, $5),
            ($1, $6, 'credit', $3, $4, $5)
          `,
          [journalId, sw.ledger_account_id, amountMinor, sw.currency_code, pDesc, recipient.ledger_account_id]
        );

        await postJournalWithIntegrity(client, journalId);

        await client.query(
          `
          UPDATE transfers
          SET status = 'completed',
              journal_transaction_id = $2,
              completed_at = NOW()
          WHERE id = $1
          `,
          [transferId, journalId]
        );

        await client.query(
          `
          INSERT INTO ledger_entries (transfer_id, wallet_id, entry_type, amount, currency_code, description)
          VALUES
            ($1, $2, 'debit', $3, $4, $5),
            ($1, $6, 'credit', $3, $4, $5)
          `,
          [transferId, sw.id, majorStr, sw.currency_code, pDesc, recipient.wallet_id]
        );

        const afterSender = await client.query(`SELECT balance FROM wallets WHERE id = $1`, [sw.id]);
        const newBal = formatMinorToMajor(dbNumericToMinor(afterSender.rows[0].balance, sw.minor_unit_exponent), sw.minor_unit_exponent);

        // Fraud / velocity monitoring (non-blocking alerts)
        const recentCount = await client.query(
          `
          SELECT COUNT(*)::INT AS cnt
          FROM transfers
          WHERE sender_user_id = $1 AND created_at > NOW() - INTERVAL '10 minutes'
          `,
          [senderUserId]
        );
        if (Number(recentCount.rows[0].cnt) >= 5 || kesEq >= Number(settings.dual_approval_kes_eq || 50000)) {
          await createSecurityAlert(client, {
            severity: Number(recentCount.rows[0].cnt) >= 5 ? 'High' : 'Medium',
            area: 'Payments',
            title: Number(recentCount.rows[0].cnt) >= 5
              ? `High transfer velocity (${sw.beast_number})`
              : `High-value simulated transfer (${sw.beast_number})`,
            details: {
              transferRef,
              currencyCode: sw.currency_code,
              amountMajor: majorStr,
              recentTransfers10m: Number(recentCount.rows[0].cnt)
            },
            actorUserId: senderUserId,
            targetUserId: recipient.user_id
          });
        }

        await writeAuditLog(client, {
          actorUserId: senderUserId,
          actorRole: 'customer',
          action: 'customer.transfer_completed',
          entityType: 'transfer',
          entityId: transferId,
          targetType: 'transfer',
          targetRef: transferRef,
          details: {
            simulated: true,
            transferRef,
            journalRef,
            senderBeastId: sw.beast_number,
            receiverBeastId: recipient.beast_number,
            currencyCode: sw.currency_code,
            amountMinor,
            amountMajor: majorStr
          }
        });

        return {
          status: 201,
          body: {
            success: true,
            message: 'Simulated transfer completed.',
            simulated: true,
            environment: 'simulated_test',
            receipt: {
              reference: transferRef,
              journalReference: journalRef,
              status: 'completed',
              currencyCode: sw.currency_code,
              minorUnitExponent: sw.minor_unit_exponent,
              amount: majorStr,
              fee: formatMinorToMajor(0, sw.minor_unit_exponent),
              totalDebited: majorStr,
              senderBeastId: sw.beast_number,
              senderName: sw.full_name,
              recipientBeastId: recipient.beast_number,
              recipientName: maskDisplayName(recipient.full_name),
              note: cleanNote || null,
              createdAt: transferRes.rows[0].created_at,
              simulatedNotice: 'SIMULATED TEST FUNDS ONLY — NOT REAL MONEY'
            },
            wallet: {
              id: sw.id,
              currencyCode: sw.currency_code,
              currencyName: sw.currency_name,
              minorUnitExponent: sw.minor_unit_exponent,
              balance: newBal,
              status: sw.status
            }
          }
        };
      }
    });

    await client.query('COMMIT');
    return outcome;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err && err.code === 'IDEMPOTENCY_CONFLICT') {
      const alertClient = await pool.connect().catch(() => null);
      if (alertClient) {
        try {
          await alertClient.query('BEGIN');
          await createSecurityAlert(alertClient, {
            severity: 'Medium',
            area: 'Payments',
            title: 'Conflicting idempotency key reuse on customer transfer',
            details: { senderUserId, ip: String(reqIp).slice(0, 64) },
            actorUserId: senderUserId
          });
          await alertClient.query('COMMIT');
        } catch {
          await alertClient.query('ROLLBACK').catch(() => {});
        } finally {
          alertClient.release();
        }
      }
    }
    throw err;
  } finally {
    client.release();
  }
}

export async function executeTransferReversal(
  client,
  { transferId, reason, initiatorAdminId, approverAdminId, approvalRequestId, actorRole = 'OWNER' }
) {
  if (!approverAdminId || approverAdminId === initiatorAdminId) {
    throw new AppError(403, 'Dual approval by a different administrator is required.', 'DUAL_APPROVAL_REQUIRED');
  }

  const settings = await getSecuritySettings(client);
  if (settings.emergency_lockdown) {
    throw new AppError(423, 'System is in emergency lockdown.', 'EMERGENCY_PAUSED');
  }

  const tRes = await client.query(
    `
    SELECT t.*, c.minor_unit_exponent,
           sw.ledger_account_id AS sender_ledger_account_id,
           rw.ledger_account_id AS receiver_ledger_account_id,
           su.beast_number AS sender_beast_id,
           ru.beast_number AS receiver_beast_id
    FROM transfers t
    JOIN currencies c ON c.currency_code = t.currency_code
    JOIN wallets sw ON sw.id = t.sender_wallet_id
    JOIN wallets rw ON rw.id = t.receiver_wallet_id
    JOIN users su ON su.id = sw.user_id
    JOIN users ru ON ru.id = rw.user_id
    WHERE t.id = $1
    FOR UPDATE OF t
    `,
    [transferId]
  );

  if (!tRes.rowCount) {
    throw new AppError(404, 'Transfer not found.', 'TRANSFER_NOT_FOUND');
  }
  const t = tRes.rows[0];
  if (t.status !== 'completed') {
    throw new AppError(409, `Transfer is in '${t.status}' status and cannot be reversed.`, 'INVALID_TRANSFER_STATE');
  }

  const lockIds = [t.sender_wallet_id, t.receiver_wallet_id].sort();
  const wRes = await client.query(
    `SELECT id, balance, status FROM wallets WHERE id = ANY($1::uuid[]) ORDER BY id FOR UPDATE`,
    [lockIds]
  );
  const receiverWal = wRes.rows.find((w) => w.id === t.receiver_wallet_id);
  const senderWal = wRes.rows.find((w) => w.id === t.sender_wallet_id);

  if (!receiverWal || receiverWal.status !== 'active' || !senderWal || senderWal.status !== 'active') {
    throw new AppError(409, 'Sender or receiver wallet is inactive/frozen.', 'WALLET_INACTIVE');
  }

  const amountMinor = dbNumericToMinor(t.amount, t.minor_unit_exponent);
  const receiverMinor = dbNumericToMinor(receiverWal.balance, t.minor_unit_exponent);
  if (receiverMinor < amountMinor) {
    throw new AppError(409, 'Receiver wallet does not have sufficient balance to reverse this transfer.', 'INSUFFICIENT_FUNDS');
  }

  const journalRef = genRef('JRN-REV');
  const journalRes = await client.query(
    `
    INSERT INTO journal_transactions (
      reference, transaction_type, currency_code, status, metadata
    )
    VALUES ($1, 'simulated_reversal', $2, 'draft', $3::jsonb)
    RETURNING id
    `,
    [
      journalRef,
      t.currency_code,
      JSON.stringify({
        simulated: true,
        environment: 'simulated_test',
        reversedTransferId: t.id,
        reversedTransferRef: t.reference,
        reason,
        initiatorAdminId,
        approverAdminId,
        approvalRequestId
      })
    ]
  );
  const journalId = journalRes.rows[0].id;

  const desc = `Simulated reversal of ${t.reference}: ${reason}`;
  await client.query(
    `
    INSERT INTO journal_postings (journal_transaction_id, ledger_account_id, entry_side, amount_minor, currency_code, description)
    VALUES
      ($1, $2, 'debit', $3, $4, $5),
      ($1, $6, 'credit', $3, $4, $5)
    `,
    [journalId, t.receiver_ledger_account_id, amountMinor, t.currency_code, desc, t.sender_ledger_account_id]
  );

  await postJournalWithIntegrity(client, journalId);

  await client.query(
    `
    UPDATE transfers
    SET status = 'reversed',
        reversed_by_journal_id = $2
    WHERE id = $1
    `,
    [t.id, journalId]
  );

  await client.query(
    `
    INSERT INTO ledger_entries (transfer_id, wallet_id, entry_type, amount, currency_code, description)
    VALUES
      ($1, $2, 'debit', $3, $4, $5),
      ($1, $6, 'credit', $3, $4, $5)
    `,
    [t.id, t.receiver_wallet_id, t.amount, t.currency_code, desc, t.sender_wallet_id]
  );

  await writeAuditLog(client, {
    actorAdminId: approverAdminId,
    actorRole,
    action: 'transaction.reversed',
    entityType: 'transfer',
    entityId: t.id,
    targetType: 'transfer',
    targetRef: t.reference,
    reason,
    approvalRequestId,
    details: {
      simulated: true,
      transferRef: t.reference,
      reversalJournalRef: journalRef,
      amount: String(t.amount),
      currencyCode: t.currency_code,
      initiatorAdminId,
      approverAdminId
    }
  });

  return {
    transferReference: t.reference,
    reversalJournalReference: journalRef,
    currencyCode: t.currency_code,
    amount: String(t.amount),
    status: 'reversed'
  };
}

export function maskDisplayName(fullName) {
  const parts = String(fullName || '').trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return 'BEAST Customer';
  if (parts.length === 1) return parts[0];
  return `${parts[0]} ${parts[parts.length - 1][0]}.`;
}

export async function findActiveRecipient(dbClient, query, fallbackCountryCode = 'KE') {
  const raw = String(query || '').trim();
  if (!raw) return null;

  if (/^BEAST-\d{1,12}$/i.test(raw)) {
    const res = await dbClient.query(
      `
      SELECT u.id AS user_id, u.beast_number, u.full_name, u.country_code, u.status AS user_status,
             w.id AS wallet_id, w.currency_code, w.status AS wallet_status, w.ledger_account_id
      FROM users u
      JOIN wallets w ON w.user_id = u.id
      WHERE UPPER(u.beast_number) = UPPER($1)
        AND u.role = 'customer'
        AND u.status = 'active'
      ORDER BY w.created_at ASC
      LIMIT 1
      `,
      [raw]
    );
    return res.rowCount ? res.rows[0] : null;
  }

  // Phone lookup: normalize against known calling codes or fallback country
  const cleanDigits = raw.replace(/[\s()-]/g, '');
  const CALLING = {
    KE: '254', TZ: '255', UG: '256', NG: '234', ZM: '260',
    RW: '250', GH: '233', ZA: '27', US: '1', GB: '44'
  };
  const candidates = new Set();
  if (/^\+\d{8,15}$/.test(cleanDigits)) {
    candidates.add(cleanDigits);
  } else if (/^\d{8,15}$/.test(cleanDigits)) {
    candidates.add('+' + cleanDigits);
    const fallbackDial = CALLING[fallbackCountryCode];
    if (fallbackDial) {
      if (fallbackCountryCode === 'US') {
        if (cleanDigits.length === 10) candidates.add('+1' + cleanDigits);
        if (cleanDigits.length === 11 && cleanDigits.startsWith('1')) candidates.add('+' + cleanDigits);
      } else {
        candidates.add('+' + fallbackDial + cleanDigits.replace(/^0+/, ''));
      }
    }
  }

  if (!candidates.size) return null;

  const res = await dbClient.query(
    `
    SELECT u.id AS user_id, u.beast_number, u.full_name, u.country_code, u.status AS user_status,
           w.id AS wallet_id, w.currency_code, w.status AS wallet_status, w.ledger_account_id
    FROM users u
    JOIN wallets w ON w.user_id = u.id
    WHERE u.phone = ANY($1::text[])
      AND u.role = 'customer'
      AND u.status = 'active'
    ORDER BY (u.country_code = $2) DESC, w.created_at ASC
    LIMIT 1
    `,
    [[...candidates], fallbackCountryCode]
  );

  return res.rowCount ? res.rows[0] : null;
}
