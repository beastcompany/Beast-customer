import { Router } from 'express';
import { pool } from './db.js';
import { writeAuditLog, verifyAuditChain, createSecurityAlert } from './auditService.js';
import {
  ADMIN_ROLES,
  createRequireAdminAuth,
  hasPermission,
  requirePermission,
  requireReason,
  requireStepUp
} from './adminSecurity.js';
import {
  AppError,
  dbNumericToMinor,
  executeSimulatedFunding,
  executeTransferReversal,
  formatMinorToMajor,
  genRef,
  getSecuritySettings,
  parseMajorToMinor,
  runIdempotent,
  toKesEquivalentMajor
} from './ledger.js';

const router = Router();
const requireAdminAuth = createRequireAdminAuth(pool);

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

router.use(requireAdminAuth);

function maskPhone(phone) {
  const s = String(phone || '');
  if (!s) return '—';
  if (s.length <= 6) return '••' + s.slice(-2);
  return s.slice(0, 4) + '••••' + s.slice(-4);
}

function escapeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

// 1. Role-filtered overview / dashboard summary
router.get('/overview', requirePermission(pool, 'dashboard.view'), async (req, res, next) => {
  try {
    const settings = await getSecuritySettings(pool);

    if (req.admin.adminRole === 'DEVELOPER') {
      const [auditCnt, alertCnt] = await Promise.all([
        pool.query(`SELECT COUNT(*)::INT AS cnt FROM audit_logs`),
        pool.query(`SELECT COUNT(*)::INT AS cnt FROM security_alerts WHERE status = 'open'`)
      ]);
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        roleScope: 'DEVELOPER',
        environmentMode: settings.environment_mode,
        notice: 'DEVELOPER role sees platform health & controls only. Customer PII, balances, and transactions are restricted.',
        metrics: {
          database: 'connected',
          auditEntries: Number(auditCnt.rows[0]?.cnt || 0),
          openAlerts: Number(alertCnt.rows[0]?.cnt || 0)
        },
        securitySettings: settings
      });
    }

    const canTreasury = hasPermission(req.admin.adminRole, 'treasury.view');
    const canApprovals = hasPermission(req.admin.adminRole, 'approvals.view');

    const [custStats, walletTotals, txStats, fundingStats, pendingApprovals, openAlerts, treasuryRows] = await Promise.all([
      pool.query(`
        SELECT
          COUNT(*)::INT AS total_customers,
          COUNT(*) FILTER (WHERE status = 'active')::INT AS active_customers,
          COUNT(*) FILTER (WHERE status = 'suspended')::INT AS suspended_customers,
          COUNT(*) FILTER (WHERE kyc_status = 'verified')::INT AS verified_customers
        FROM users
        WHERE role = 'customer'
      `),
      pool.query(`
        SELECT w.currency_code, c.minor_unit_exponent,
               COUNT(*)::INT AS wallet_count,
               SUM(w.balance)::TEXT AS total_balance
        FROM wallets w
        JOIN users u ON u.id = w.user_id
        JOIN currencies c ON c.currency_code = w.currency_code
        WHERE u.role = 'customer'
        GROUP BY w.currency_code, c.minor_unit_exponent
        ORDER BY w.currency_code
      `),
      pool.query(`
        SELECT
          COUNT(*)::INT AS total_transfers,
          COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::INT AS transfers_24h,
          COUNT(*) FILTER (WHERE status = 'reversed')::INT AS reversed_transfers
        FROM transfers
      `),
      pool.query(`
        SELECT
          COUNT(*)::INT AS total_fundings,
          COUNT(*) FILTER (WHERE created_at >= DATE_TRUNC('day', NOW()))::INT AS fundings_today
        FROM funding_requests
      `),
      canApprovals
        ? pool.query(`SELECT COUNT(*)::INT AS cnt FROM approval_requests WHERE status = 'pending' AND expires_at > NOW()`)
        : Promise.resolve({ rows: [{ cnt: 0 }] }),
      hasPermission(req.admin.adminRole, 'alerts.view')
        ? pool.query(`SELECT COUNT(*)::INT AS cnt FROM security_alerts WHERE status = 'open'`)
        : Promise.resolve({ rows: [{ cnt: 0 }] }),
      canTreasury
        ? pool.query(`
            SELECT
              la.currency_code,
              c.minor_unit_exponent,
              COALESCE(SUM(CASE WHEN jp.entry_side = 'credit' THEN jp.amount_minor ELSE -jp.amount_minor END), 0)::BIGINT AS net_minor,
              COALESCE(SUM(CASE WHEN jp.entry_side = 'debit' THEN jp.amount_minor ELSE 0 END), 0)::BIGINT AS issued_minor
            FROM ledger_accounts la
            JOIN currencies c ON c.currency_code = la.currency_code
            LEFT JOIN journal_postings jp ON jp.ledger_account_id = la.id
            WHERE la.account_type = 'treasury' AND la.user_id IS NULL
            GROUP BY la.currency_code, c.minor_unit_exponent
            ORDER BY la.currency_code
          `)
        : Promise.resolve({ rows: [] })
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      roleScope: req.admin.adminRole,
      environmentMode: settings.environment_mode,
      simulated: true,
      customers: custStats.rows[0],
      walletsByCurrency: walletTotals.rows.map((r) => ({
        currencyCode: r.currency_code,
        walletCount: r.wallet_count,
        totalBalance: formatMinorToMajor(dbNumericToMinor(r.total_balance, r.minor_unit_exponent), r.minor_unit_exponent)
      })),
      treasuryAccounts: treasuryRows.rows.map((t) => ({
        currencyCode: t.currency_code,
        netLedgerBalance: formatMinorToMajor(Number(t.net_minor), t.minor_unit_exponent),
        totalSimulatedIssued: formatMinorToMajor(Number(t.issued_minor), t.minor_unit_exponent)
      })),
      transfers: txStats.rows[0],
      funding: fundingStats.rows[0],
      pendingApprovals: Number(pendingApprovals.rows[0]?.cnt || 0),
      openAlerts: Number(openAlerts.rows[0]?.cnt || 0),
      securitySettings: settings
    });
  } catch (err) {
    next(err);
  }
});

// 2. Customer directory (masked PII by default)
router.get('/customers', requirePermission(pool, 'customers.view'), async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const status = String(req.query.status || '').trim();
    const kyc = String(req.query.kyc || '').trim();
    const limit = Math.max(1, Math.min(200, Number(req.query.limit) || 100));

    const resRows = await pool.query(
      `
      SELECT
        u.id, u.beast_number, u.full_name, u.phone, u.country_code,
        u.status, u.kyc_status, u.id_number_masked, u.created_at,
        w.id AS wallet_id, w.currency_code, w.balance, w.status AS wallet_status,
        c.minor_unit_exponent
      FROM users u
      LEFT JOIN wallets w ON w.user_id = u.id
      LEFT JOIN currencies c ON c.currency_code = w.currency_code
      WHERE u.role = 'customer'
        AND ($1 = '' OR u.beast_number ILIKE $2 OR u.full_name ILIKE $2 OR u.country_code ILIKE $2)
        AND ($3 = '' OR u.status = $3)
        AND ($4 = '' OR u.kyc_status = $4)
      ORDER BY u.created_at DESC
      LIMIT $5
      `,
      [q, `%${q}%`, status, kyc, limit]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      customers: resRows.rows.map((r) => ({
        id: r.id,
        beastId: r.beast_number,
        fullName: r.full_name,
        phoneMasked: maskPhone(r.phone),
        idMasked: r.id_number_masked || '—',
        countryCode: r.country_code,
        status: r.status,
        kycStatus: r.kyc_status,
        walletId: r.wallet_id,
        currencyCode: r.currency_code,
        walletStatus: r.wallet_status,
        balance: r.currency_code
          ? formatMinorToMajor(dbNumericToMinor(r.balance, r.minor_unit_exponent), r.minor_unit_exponent)
          : '0.00',
        createdAt: r.created_at
      }))
    });
  } catch (err) {
    next(err);
  }
});

// 3. Single customer detail
router.get('/customers/:beastId', requirePermission(pool, 'customers.view'), async (req, res, next) => {
  try {
    const beastId = String(req.params.beastId || '').trim().toUpperCase();
    const uRes = await pool.query(
      `
      SELECT u.id, u.beast_number, u.full_name, u.phone, u.country_code,
             u.status, u.kyc_status, u.id_number_masked, u.terms_accepted_at, u.created_at,
             w.id AS wallet_id, w.currency_code, w.balance, w.status AS wallet_status,
             c.currency_name, c.minor_unit_exponent
      FROM users u
      LEFT JOIN wallets w ON w.user_id = u.id
      LEFT JOIN currencies c ON c.currency_code = w.currency_code
      WHERE u.role = 'customer' AND UPPER(u.beast_number) = $1
      LIMIT 1
      `,
      [beastId]
    );
    if (!uRes.rowCount) {
      return res.status(404).json({ success: false, message: 'Customer not found.' });
    }
    const cRow = uRes.rows[0];
    const recentTx = await pool.query(
      `
      SELECT reference, amount::TEXT AS amount, currency_code, status, transfer_type, created_at
      FROM transfers
      WHERE sender_user_id = $1 OR receiver_user_id = $1
      ORDER BY created_at DESC
      LIMIT 15
      `,
      [cRow.id]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      customer: {
        id: cRow.id,
        beastId: cRow.beast_number,
        fullName: cRow.full_name,
        phoneMasked: maskPhone(cRow.phone),
        idMasked: cRow.id_number_masked || '—',
        countryCode: cRow.country_code,
        status: cRow.status,
        kycStatus: cRow.kyc_status,
        termsAcceptedAt: cRow.terms_accepted_at,
        createdAt: cRow.created_at,
        wallet: cRow.wallet_id
          ? {
              id: cRow.wallet_id,
              currencyCode: cRow.currency_code,
              currencyName: cRow.currency_name,
              minorUnitExponent: Number(cRow.minor_unit_exponent),
              balance: formatMinorToMajor(dbNumericToMinor(cRow.balance, cRow.minor_unit_exponent), cRow.minor_unit_exponent),
              status: cRow.wallet_status
            }
          : null,
        recentTransfers: recentTx.rows
      }
    });
  } catch (err) {
    next(err);
  }
});

// 4. Reveal customer phone PII (OWNER + step-up + reason + audit log)
router.post('/customers/:beastId/reveal-pii', requirePermission(pool, 'customers.reveal_pii'), requireStepUp, async (req, res, next) => {
  try {
    const beastId = String(req.params.beastId || '').trim().toUpperCase();
    const reason = requireReason(req.body.reason, 8);
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required to reveal PII.' });
    }
    const uRes = await pool.query(
      `SELECT id, beast_number, phone, id_number_masked FROM users WHERE role = 'customer' AND UPPER(beast_number) = $1 LIMIT 1`,
      [beastId]
    );
    if (!uRes.rowCount) {
      return res.status(404).json({ success: false, message: 'Customer not found.' });
    }
    const u = uRes.rows[0];
    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'customer.pii_revealed',
      entityType: 'user',
      entityId: u.id,
      targetType: 'customer',
      targetRef: u.beast_number,
      reason
    });
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      beastId: u.beast_number,
      phone: u.phone,
      idMasked: u.id_number_masked
    });
  } catch (err) {
    next(err);
  }
});

// 5. Suspend / reactivate customer account
router.post('/customers/:beastId/status', requirePermission(pool, 'customers.restrict'), requireStepUp, async (req, res, next) => {
  try {
    const beastId = String(req.params.beastId || '').trim().toUpperCase();
    const nextStatus = String(req.body.status || '').trim().toLowerCase();
    const reason = requireReason(req.body.reason, 8);

    if (!['active', 'suspended'].includes(nextStatus)) {
      return res.status(400).json({ success: false, message: 'Status must be active or suspended.' });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const uRes = await client.query(
        `SELECT id, beast_number, status FROM users WHERE role = 'customer' AND UPPER(beast_number) = $1 FOR UPDATE`,
        [beastId]
      );
      if (!uRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Customer not found.' });
      }
      const user = uRes.rows[0];
      await client.query(`UPDATE users SET status = $2, updated_at = NOW() WHERE id = $1`, [user.id, nextStatus]);
      if (nextStatus === 'suspended') {
        await client.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [user.id]);
        await createSecurityAlert(client, {
          severity: 'High',
          area: 'Compliance',
          title: `Customer account suspended (${user.beast_number})`,
          details: { beastId: user.beast_number, reason, actorEmail: req.admin.email },
          targetUserId: user.id
        });
      }
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'customer.status_changed',
        entityType: 'user',
        entityId: user.id,
        targetType: 'customer',
        targetRef: user.beast_number,
        reason,
        details: { previousStatus: user.status, nextStatus }
      });
      await client.query('COMMIT');
      res.json({ success: true, beastId: user.beast_number, status: nextStatus });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 6. Update customer KYC status
router.post('/customers/:beastId/kyc', requirePermission(pool, 'kyc.update'), requireStepUp, async (req, res, next) => {
  try {
    const beastId = String(req.params.beastId || '').trim().toUpperCase();
    const kycStatus = String(req.body.kycStatus || '').trim().toLowerCase();
    const reason = requireReason(req.body.reason, 8);
    if (!['unverified', 'pending_review', 'verified', 'rejected'].includes(kycStatus)) {
      return res.status(400).json({ success: false, message: 'Invalid KYC status.' });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required.' });
    }
    const upd = await pool.query(
      `
      UPDATE users
      SET kyc_status = $2, updated_at = NOW()
      WHERE role = 'customer' AND UPPER(beast_number) = $1
      RETURNING id, beast_number, kyc_status
      `,
      [beastId, kycStatus]
    );
    if (!upd.rowCount) {
      return res.status(404).json({ success: false, message: 'Customer not found.' });
    }
    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'customer.kyc_updated',
      entityType: 'user',
      entityId: upd.rows[0].id,
      targetType: 'customer',
      targetRef: upd.rows[0].beast_number,
      reason,
      details: { kycStatus }
    });
    res.json({ success: true, beastId: upd.rows[0].beast_number, kycStatus });
  } catch (err) {
    next(err);
  }
});

// 7. Customer wallets & simulated treasury inspection
router.get('/wallets', requirePermission(pool, 'wallets.view'), async (req, res, next) => {
  try {
    const canTreasury = hasPermission(req.admin.adminRole, 'treasury.view');
    const [walletsRes, treasuryRes] = await Promise.all([
      pool.query(`
        SELECT w.id, w.currency_code, w.balance, w.status, w.created_at,
               u.beast_number, u.full_name, u.country_code, u.status AS user_status,
               c.minor_unit_exponent
        FROM wallets w
        JOIN users u ON u.id = w.user_id
        JOIN currencies c ON c.currency_code = w.currency_code
        WHERE u.role = 'customer'
        ORDER BY w.created_at DESC
        LIMIT 200
      `),
      canTreasury
        ? pool.query(`
            SELECT la.id, la.account_code, la.currency_code, la.status, c.minor_unit_exponent,
                   COALESCE(SUM(CASE WHEN jp.entry_side = 'credit' THEN jp.amount_minor ELSE -jp.amount_minor END), 0)::BIGINT AS net_minor,
                   COALESCE(SUM(CASE WHEN jp.entry_side = 'debit' THEN jp.amount_minor ELSE 0 END), 0)::BIGINT AS issued_minor
            FROM ledger_accounts la
            JOIN currencies c ON c.currency_code = la.currency_code
            LEFT JOIN journal_postings jp ON jp.ledger_account_id = la.id
            WHERE la.account_type = 'treasury' AND la.user_id IS NULL
            GROUP BY la.id, la.account_code, la.currency_code, la.status, c.minor_unit_exponent
            ORDER BY la.currency_code
          `)
        : Promise.resolve({ rows: [] })
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      wallets: walletsRes.rows.map((w) => ({
        id: w.id,
        beastId: w.beast_number,
        fullName: w.full_name,
        countryCode: w.country_code,
        userStatus: w.user_status,
        currencyCode: w.currency_code,
        minorUnitExponent: Number(w.minor_unit_exponent),
        balance: formatMinorToMajor(dbNumericToMinor(w.balance, w.minor_unit_exponent), w.minor_unit_exponent),
        status: w.status,
        createdAt: w.created_at
      })),
      treasuryAccounts: treasuryRes.rows.map((t) => ({
        id: t.id,
        accountCode: t.account_code,
        currencyCode: t.currency_code,
        status: t.status,
        netLedgerBalance: formatMinorToMajor(Number(t.net_minor), t.minor_unit_exponent),
        totalSimulatedIssued: formatMinorToMajor(Number(t.issued_minor), t.minor_unit_exponent)
      }))
    });
  } catch (err) {
    next(err);
  }
});

// 8. Freeze / unfreeze wallet
router.post('/wallets/:walletId/freeze', requirePermission(pool, 'wallets.freeze'), requireStepUp, async (req, res, next) => {
  try {
    const walletId = String(req.params.walletId || '').trim();
    const nextStatus = String(req.body.status || '').trim().toLowerCase();
    const reason = requireReason(req.body.reason, 8);
    if (!['active', 'frozen'].includes(nextStatus)) {
      return res.status(400).json({ success: false, message: 'Wallet status must be active or frozen.' });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const wRes = await client.query(
        `
        SELECT w.id, w.ledger_account_id, w.currency_code, w.status, u.beast_number, u.id AS user_id
        FROM wallets w
        JOIN users u ON u.id = w.user_id
        WHERE w.id = $1
        FOR UPDATE OF w
        `,
        [walletId]
      );
      if (!wRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Wallet not found.' });
      }
      const w = wRes.rows[0];
      await client.query(`UPDATE wallets SET status = $2 WHERE id = $1`, [w.id, nextStatus]);
      if (w.ledger_account_id) {
        await client.query(`UPDATE ledger_accounts SET status = $2 WHERE id = $1`, [w.ledger_account_id, nextStatus]);
      }
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: nextStatus === 'frozen' ? 'wallet.frozen' : 'wallet.unfrozen',
        entityType: 'wallet',
        entityId: w.id,
        targetType: 'customer',
        targetRef: `${w.beast_number} (${w.currency_code})`,
        reason
      });
      await client.query('COMMIT');
      res.json({ success: true, walletId: w.id, status: nextStatus });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 9. Simulated funding history & requests
router.get('/funding', requirePermission(pool, 'funding.view'), async (req, res, next) => {
  try {
    const [settings, historyRes, pendingRes] = await Promise.all([
      getSecuritySettings(pool),
      pool.query(`
        SELECT f.reference, f.currency_code, f.amount_minor, f.reason, f.environment, f.status, f.created_at,
               c.minor_unit_exponent,
               u.beast_number AS target_beast_id, u.full_name AS target_name,
               ia.email AS initiator_email, aa.email AS approver_email
        FROM funding_requests f
        JOIN currencies c ON c.currency_code = f.currency_code
        JOIN users u ON u.id = f.target_user_id
        JOIN admin_users ia ON ia.id = f.initiator_admin_id
        LEFT JOIN admin_users aa ON aa.id = f.approver_admin_id
        ORDER BY f.created_at DESC
        LIMIT 100
      `),
      pool.query(`
        SELECT ar.id, ar.request_ref, ar.target_id, ar.currency_code, ar.amount_minor,
               ar.reason, ar.status, ar.created_at, ar.expires_at,
               c.minor_unit_exponent, ia.email AS initiator_email, ia.admin_role AS initiator_role
        FROM approval_requests ar
        LEFT JOIN currencies c ON c.currency_code = ar.currency_code
        JOIN admin_users ia ON ia.id = ar.initiator_admin_id
        WHERE ar.action_type = 'simulated_funding' AND ar.status = 'pending' AND ar.expires_at > NOW()
        ORDER BY ar.created_at DESC
      `)
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      simulated: true,
      environmentMode: settings.environment_mode,
      limits: {
        maxSingleKesEq: Number(settings.test_funding_max_single_kes_eq),
        dailyMaxKesEq: Number(settings.test_funding_daily_kes_eq),
        dualApprovalKesEq: Number(settings.dual_approval_kes_eq),
        pauseFunding: Boolean(settings.pause_funding || settings.emergency_lockdown)
      },
      history: historyRes.rows.map((h) => ({
        reference: h.reference,
        targetBeastId: h.target_beast_id,
        targetName: h.target_name,
        currencyCode: h.currency_code,
        amount: formatMinorToMajor(Number(h.amount_minor), h.minor_unit_exponent),
        reason: h.reason,
        environment: h.environment,
        status: h.status,
        initiatorEmail: h.initiator_email,
        approverEmail: h.approver_email,
        createdAt: h.created_at
      })),
      pendingRequests: pendingRes.rows.map((p) => ({
        id: p.id,
        requestRef: p.request_ref,
        targetBeastId: p.target_id,
        currencyCode: p.currency_code,
        amount: p.amount_minor ? formatMinorToMajor(Number(p.amount_minor), p.minor_unit_exponent ?? 2) : '0',
        reason: p.reason,
        status: p.status,
        initiatorEmail: p.initiator_email,
        initiatorRole: p.initiator_role,
        createdAt: p.created_at,
        expiresAt: p.expires_at
      }))
    });
  } catch (err) {
    next(err);
  }
});

// 10. Create simulated customer wallet funding (OWNER within threshold executes immediately; FINANCE or large requires dual approval)
router.post('/funding', requirePermission(pool, 'funding.request'), requireStepUp, async (req, res, next) => {
  try {
    const idempotencyKey = String(req.headers['idempotency-key'] || req.body.idempotencyKey || '').trim();
    const beastId = String(req.body.beastId || '').trim().toUpperCase();
    const amountInput = req.body.amount;
    const reason = requireReason(req.body.reason, 8);

    if (!/^BEAST-\d{6,}$/.test(beastId)) {
      return res.status(400).json({ success: false, message: 'Enter a valid BEAST customer ID (e.g. BEAST-000001).' });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A funding reason (minimum 8 characters) is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const settings = await getSecuritySettings(client);
      if (settings.emergency_lockdown || settings.pause_funding) {
        throw new AppError(423, 'Simulated funding is currently paused by emergency controls.', 'EMERGENCY_PAUSED');
      }

      const outcome = await runIdempotent(client, {
        userId: req.admin.userId,
        operation: 'admin_simulated_funding',
        idempotencyKey,
        requestPayload: { beastId, amount: String(amountInput).trim(), reason },
        handler: async () => {
          const custRes = await client.query(
            `
            SELECT u.id, u.beast_number, u.full_name, u.status, u.role,
                   w.id AS wallet_id, w.currency_code, w.status AS wallet_status,
                   c.minor_unit_exponent
            FROM users u
            JOIN wallets w ON w.user_id = u.id
            JOIN currencies c ON c.currency_code = w.currency_code
            WHERE UPPER(u.beast_number) = $1
            ORDER BY w.created_at ASC
            LIMIT 1
            `,
            [beastId]
          );
          if (!custRes.rowCount) {
            throw new AppError(404, 'Customer or wallet not found.', 'CUSTOMER_NOT_FOUND');
          }
          const cRow = custRes.rows[0];
          if (cRow.role !== 'customer' || cRow.status !== 'active' || cRow.wallet_status !== 'active') {
            throw new AppError(409, 'Target customer or wallet is suspended/frozen.', 'TARGET_INACTIVE');
          }

          const amountMinor = parseMajorToMinor(amountInput, cRow.minor_unit_exponent);
          const kesEq = toKesEquivalentMajor(amountMinor, cRow.currency_code, cRow.minor_unit_exponent);

          // Daily simulated funding volume check
          const dailyRes = await client.query(`
            SELECT f.currency_code, f.amount_minor, c.minor_unit_exponent
            FROM funding_requests f
            JOIN currencies c ON c.currency_code = f.currency_code
            WHERE f.created_at >= DATE_TRUNC('day', NOW()) AND f.status = 'executed'
          `);
          const dailyKesTotal = dailyRes.rows.reduce(
            (acc, r) => acc + toKesEquivalentMajor(Number(r.amount_minor), r.currency_code, r.minor_unit_exponent),
            0
          );

          const singleMax = Number(settings.test_funding_max_single_kes_eq || 100000);
          const dailyMax = Number(settings.test_funding_daily_kes_eq || 500000);
          const dualThresh = Number(settings.dual_approval_kes_eq || 50000);

          const requiresDualApproval =
            req.admin.adminRole !== 'OWNER' ||
            kesEq > singleMax ||
            kesEq > dualThresh ||
            dailyKesTotal + kesEq > dailyMax;

          if (!requiresDualApproval) {
            const fundingResult = await executeSimulatedFunding(client, {
              targetUserId: cRow.id,
              currencyCode: cRow.currency_code,
              amountMinor,
              reason,
              initiatorAdminId: req.admin.id,
              approverAdminId: null,
              approvalRequestId: null,
              idempotencyKey,
              actorRole: req.admin.adminRole
            });

            return {
              status: 201,
              body: {
                success: true,
                mode: 'executed',
                message: `Credited ${fundingResult.amountMajor} ${fundingResult.currencyCode} (simulated test funds) to ${fundingResult.targetBeastId}.`,
                funding: fundingResult
              }
            };
          }

          const reqRef = genRef('APR-FND');
          const ins = await client.query(
            `
            INSERT INTO approval_requests (
              request_ref, action_type, target_type, target_id, currency_code, amount_minor,
              payload, reason, initiator_admin_id, status, idempotency_key
            )
            VALUES ($1, 'simulated_funding', 'customer', $2, $3, $4, $5::jsonb, $6, $7, 'pending', $8)
            RETURNING id, request_ref, status, created_at, expires_at
            `,
            [
              reqRef,
              cRow.beast_number,
              cRow.currency_code,
              amountMinor,
              JSON.stringify({
                targetUserId: cRow.id,
                targetBeastId: cRow.beast_number,
                currencyCode: cRow.currency_code,
                amountMinor,
                kesEquivalent: Math.round(kesEq)
              }),
              reason,
              req.admin.id,
              idempotencyKey
            ]
          );

          await writeAuditLog(client, {
            actorAdminId: req.admin.id,
            actorUserId: req.admin.userId,
            actorRole: req.admin.adminRole,
            action: 'approval.funding_requested',
            entityType: 'approval_request',
            entityId: ins.rows[0].id,
            targetType: 'customer',
            targetRef: cRow.beast_number,
            reason,
            approvalRequestId: ins.rows[0].id,
            details: { requestRef: reqRef, currencyCode: cRow.currency_code, amountMinor }
          });

          return {
            status: 202,
            body: {
              success: true,
              mode: 'pending_approval',
              message: `Simulated funding request ${reqRef} queued for dual approval by a second authorized administrator.`,
              approvalRequest: ins.rows[0]
            }
          };
        }
      });

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.status(outcome.status).json(outcome.body);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err instanceof AppError) {
        return res.status(err.status).json({ success: false, code: err.code, message: err.message });
      }
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 11. Transactions ledger list & CSV export (CSV route MUST precede /:reference!)
router.get('/transactions', requirePermission(pool, 'tx.view'), async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const status = String(req.query.status || '').trim();
    const limit = Math.max(1, Math.min(200, Number(req.query.limit) || 100));

    const resRows = await pool.query(
      `
      SELECT * FROM (
        SELECT
          t.id, t.reference, 'simulated_p2p' AS kind, t.currency_code, c.minor_unit_exponent,
          t.amount::TEXT AS amount, t.fee::TEXT AS fee, t.status, t.environment, t.note,
          su.beast_number AS sender_beast_id, su.full_name AS sender_name,
          ru.beast_number AS receiver_beast_id, ru.full_name AS receiver_name,
          t.created_at, t.completed_at
        FROM transfers t
        JOIN currencies c ON c.currency_code = t.currency_code
        LEFT JOIN users su ON su.id = t.sender_user_id
        LEFT JOIN users ru ON ru.id = t.receiver_user_id

        UNION ALL

        SELECT
          f.id, f.reference, 'simulated_funding' AS kind, f.currency_code, c.minor_unit_exponent,
          (f.amount_minor / POWER(10::NUMERIC, c.minor_unit_exponent))::TEXT AS amount, '0' AS fee,
          f.status, f.environment, f.reason AS note,
          'SIM-TREASURY' AS sender_beast_id, 'BEAST Simulated Test Treasury' AS sender_name,
          u.beast_number AS receiver_beast_id, u.full_name AS receiver_name,
          f.created_at, f.created_at AS completed_at
        FROM funding_requests f
        JOIN currencies c ON c.currency_code = f.currency_code
        JOIN users u ON u.id = f.target_user_id
      ) all_tx
      WHERE ($1 = '' OR all_tx.reference ILIKE $2 OR all_tx.sender_beast_id ILIKE $2 OR all_tx.receiver_beast_id ILIKE $2)
        AND ($3 = '' OR all_tx.status = $3)
      ORDER BY all_tx.created_at DESC
      LIMIT $4
      `,
      [q, `%${q}%`, status, limit]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      simulated: true,
      transactions: resRows.rows.map((r) => ({
        id: r.id,
        reference: r.reference,
        kind: r.kind,
        currencyCode: r.currency_code,
        amount: formatMinorToMajor(dbNumericToMinor(r.amount, r.minor_unit_exponent), r.minor_unit_exponent),
        fee: formatMinorToMajor(dbNumericToMinor(r.fee, r.minor_unit_exponent), r.minor_unit_exponent),
        status: r.status,
        environment: r.environment,
        note: r.note,
        senderBeastId: r.sender_beast_id,
        senderName: r.sender_name,
        receiverBeastId: r.receiver_beast_id,
        receiverName: r.receiver_name,
        createdAt: r.created_at,
        completedAt: r.completed_at
      }))
    });
  } catch (err) {
    next(err);
  }
});

router.get('/transactions/export.csv', requirePermission(pool, 'tx.export'), requireStepUp, async (req, res, next) => {
  try {
    const resRows = await pool.query(`
      SELECT
        t.reference, t.transfer_type, t.currency_code, t.amount::TEXT AS amount, t.fee::TEXT AS fee,
        t.status, t.environment, su.beast_number AS sender_beast_id, ru.beast_number AS receiver_beast_id,
        t.note, t.created_at
      FROM transfers t
      LEFT JOIN users su ON su.id = t.sender_user_id
      LEFT JOIN users ru ON ru.id = t.receiver_user_id
      ORDER BY t.created_at DESC
      LIMIT 1000
    `);

    const header = ['Reference', 'Type', 'Currency', 'Amount', 'Fee', 'Status', 'Environment', 'Sender', 'Receiver', 'Note', 'CreatedAt'];
    const lines = [header.join(',')];
    for (const r of resRows.rows) {
      lines.push(
        [
          r.reference,
          r.transfer_type,
          r.currency_code,
          r.amount,
          r.fee,
          r.status,
          r.environment,
          r.sender_beast_id || '',
          r.receiver_beast_id || '',
          r.note || '',
          r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || '')
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    }

    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'transactions.exported_csv',
      entityType: 'export',
      targetRef: 'transactions.csv',
      details: { rowCount: resRows.rowCount }
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="beast-simulated-transactions.csv"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(lines.join('\r\n'));
  } catch (err) {
    next(err);
  }
});

router.get('/transactions/:reference', requirePermission(pool, 'tx.view'), async (req, res, next) => {
  try {
    const ref = String(req.params.reference || '').trim();
    const tRes = await pool.query(
      `
      SELECT t.*, c.minor_unit_exponent,
             su.beast_number AS sender_beast_id, su.full_name AS sender_name,
             ru.beast_number AS receiver_beast_id, ru.full_name AS receiver_name
      FROM transfers t
      JOIN currencies c ON c.currency_code = t.currency_code
      LEFT JOIN users su ON su.id = t.sender_user_id
      LEFT JOIN users ru ON ru.id = t.receiver_user_id
      WHERE t.reference = $1
      LIMIT 1
      `,
      [ref]
    );
    if (!tRes.rowCount) {
      return res.status(404).json({ success: false, message: 'Transfer not found.' });
    }
    const t = tRes.rows[0];
    const postings = t.journal_transaction_id
      ? await pool.query(
          `
          SELECT jp.entry_side, jp.amount_minor, jp.currency_code, jp.description,
                 la.account_code, la.account_type
          FROM journal_postings jp
          JOIN ledger_accounts la ON la.id = jp.ledger_account_id
          WHERE jp.journal_transaction_id = $1
          ORDER BY jp.entry_side DESC
          `,
          [t.journal_transaction_id]
        )
      : { rows: [] };

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      transfer: {
        id: t.id,
        reference: t.reference,
        currencyCode: t.currency_code,
        amount: formatMinorToMajor(dbNumericToMinor(t.amount, t.minor_unit_exponent), t.minor_unit_exponent),
        status: t.status,
        environment: t.environment,
        note: t.note,
        senderBeastId: t.sender_beast_id,
        senderName: t.sender_name,
        receiverBeastId: t.receiver_beast_id,
        receiverName: t.receiver_name,
        createdAt: t.created_at,
        completedAt: t.completed_at,
        postings: postings.rows
      }
    });
  } catch (err) {
    next(err);
  }
});

// 12. Request transfer reversal (ALWAYS dual-approval)
router.post('/transactions/:reference/reverse', requirePermission(pool, 'reversals.request'), requireStepUp, async (req, res, next) => {
  try {
    const ref = String(req.params.reference || '').trim();
    const reason = requireReason(req.body.reason, 8);
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A reversal reason (minimum 8 characters) is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const tRes = await client.query(
        `
        SELECT t.id, t.reference, t.amount, t.currency_code, t.status, c.minor_unit_exponent
        FROM transfers t
        JOIN currencies c ON c.currency_code = t.currency_code
        WHERE t.reference = $1
        FOR UPDATE OF t
        `,
        [ref]
      );
      if (!tRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Transfer not found.' });
      }
      const t = tRes.rows[0];
      if (t.status !== 'completed') {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: `Transfer status is '${t.status}' and cannot be reversed.` });
      }

      const dup = await client.query(
        `SELECT id FROM approval_requests WHERE action_type = 'transaction_reversal' AND target_id = $1 AND status = 'pending' AND expires_at > NOW()`,
        [t.id]
      );
      if (dup.rowCount) {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: 'A pending reversal approval request already exists for this transfer.' });
      }

      const reqRef = genRef('APR-REV');
      const amountMinor = dbNumericToMinor(t.amount, t.minor_unit_exponent);
      const ins = await client.query(
        `
        INSERT INTO approval_requests (
          request_ref, action_type, target_type, target_id, currency_code, amount_minor,
          payload, reason, initiator_admin_id, status
        )
        VALUES ($1, 'transaction_reversal', 'transfer', $2, $3, $4, $5::jsonb, $6, $7, 'pending')
        RETURNING id, request_ref, status, created_at, expires_at
        `,
        [
          reqRef,
          t.id,
          t.currency_code,
          amountMinor,
          JSON.stringify({ transferId: t.id, transferRef: t.reference, amount: String(t.amount) }),
          reason,
          req.admin.id
        ]
      );

      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'approval.reversal_requested',
        entityType: 'approval_request',
        entityId: ins.rows[0].id,
        targetType: 'transfer',
        targetRef: t.reference,
        reason,
        approvalRequestId: ins.rows[0].id
      });

      await client.query('COMMIT');
      res.status(202).json({
        success: true,
        message: `Reversal request ${reqRef} queued for dual approval by a second authorized administrator.`,
        approvalRequest: ins.rows[0]
      });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 13. Dual-approval queue
router.get('/approvals', requirePermission(pool, 'approvals.view'), async (req, res, next) => {
  try {
    const status = String(req.query.status || '').trim();
    const resRows = await pool.query(
      `
      SELECT ar.*, c.minor_unit_exponent,
             ia.email AS initiator_email, ia.display_name AS initiator_name, ia.admin_role AS initiator_role,
             aa.email AS approver_email, aa.display_name AS approver_name, aa.admin_role AS approver_role
      FROM approval_requests ar
      LEFT JOIN currencies c ON c.currency_code = ar.currency_code
      JOIN admin_users ia ON ia.id = ar.initiator_admin_id
      LEFT JOIN admin_users aa ON aa.id = ar.approver_admin_id
      WHERE ($1 = '' OR ar.status = $1)
      ORDER BY (ar.status = 'pending') DESC, ar.created_at DESC
      LIMIT 100
      `,
      [status]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      approvals: resRows.rows.map((r) => ({
        id: r.id,
        requestRef: r.request_ref,
        actionType: r.action_type,
        targetType: r.target_type,
        targetId: r.target_id,
        currencyCode: r.currency_code,
        amount: r.amount_minor ? formatMinorToMajor(Number(r.amount_minor), r.minor_unit_exponent ?? 2) : null,
        payload: r.payload,
        reason: r.reason,
        approvalReason: r.approval_reason,
        status: r.status,
        initiatorAdminId: r.initiator_admin_id,
        initiatorEmail: r.initiator_email,
        initiatorRole: r.initiator_role,
        approverEmail: r.approver_email,
        approverRole: r.approver_role,
        canSelfApprove: false,
        isOwnRequest: r.initiator_admin_id === req.admin.id,
        createdAt: r.created_at,
        decidedAt: r.decided_at,
        executedAt: r.executed_at,
        expiresAt: r.expires_at
      }))
    });
  } catch (err) {
    next(err);
  }
});

router.post('/approvals/:id/approve', requirePermission(pool, 'approvals.view'), requireStepUp, async (req, res, next) => {
  try {
    const id = String(req.params.id || '').trim();
    const approvalReason = requireReason(req.body.reason, 8);
    if (!approvalReason) {
      return res.status(400).json({ success: false, message: 'Approval reason (minimum 8 characters) is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const arRes = await client.query(`SELECT * FROM approval_requests WHERE id = $1 FOR UPDATE`, [id]);
      if (!arRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Approval request not found.' });
      }
      const ar = arRes.rows[0];
      if (ar.status !== 'pending') {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: `Request is already '${ar.status}'.` });
      }
      if (new Date(ar.expires_at) <= new Date()) {
        await client.query(`UPDATE approval_requests SET status = 'cancelled', decided_at = NOW() WHERE id = $1`, [ar.id]);
        await client.query('COMMIT');
        return res.status(410).json({ success: false, message: 'Approval request has expired.' });
      }

      if (ar.initiator_admin_id === req.admin.id) {
        await client.query('ROLLBACK');
        return res.status(403).json({
          success: false,
          code: 'SELF_APPROVAL_BLOCKED',
          message: 'Dual-approval policy prohibits approving your own request.'
        });
      }

      // Enforce role authority per action_type
      let authorized = false;
      if (req.admin.adminRole === 'OWNER') {
        authorized = true;
      } else if (ar.action_type === 'simulated_funding' && hasPermission(req.admin.adminRole, 'funding.approve_peer')) {
        const settings = await getSecuritySettings(client);
        const kesEq = Number(ar.payload?.kesEquivalent || 0);
        authorized = kesEq <= Number(settings.dual_approval_kes_eq || 50000);
      } else if (ar.action_type === 'transaction_reversal' && hasPermission(req.admin.adminRole, 'reversals.approve_peer')) {
        authorized = true;
      }

      if (!authorized) {
        await client.query('ROLLBACK');
        return res.status(403).json({
          success: false,
          code: 'APPROVER_ROLE_INSUFFICIENT',
          message: `Role ${req.admin.adminRole} is not authorized to approve '${ar.action_type}'.`
        });
      }

      let executionResult = null;
      let resultJournalId = null;

      if (ar.action_type === 'simulated_funding') {
        executionResult = await executeSimulatedFunding(client, {
          targetUserId: ar.payload.targetUserId,
          currencyCode: ar.currency_code,
          amountMinor: Number(ar.amount_minor),
          reason: `${ar.reason} [Approved: ${approvalReason}]`,
          initiatorAdminId: ar.initiator_admin_id,
          approverAdminId: req.admin.id,
          approvalRequestId: ar.id,
          idempotencyKey: ar.idempotency_key || ar.request_ref,
          actorRole: req.admin.adminRole
        });
        resultJournalId = executionResult.journalId;
      } else if (ar.action_type === 'transaction_reversal') {
        executionResult = await executeTransferReversal(client, {
          transferId: ar.payload.transferId,
          reason: `${ar.reason} [Approved: ${approvalReason}]`,
          initiatorAdminId: ar.initiator_admin_id,
          approverAdminId: req.admin.id,
          approvalRequestId: ar.id,
          actorRole: req.admin.adminRole
        });
      } else if (ar.action_type === 'admin_role_change') {
        const targetAdminId = ar.payload.targetAdminId;
        const newRole = ar.payload.newRole;
        const userRole = newRole === 'OWNER' ? 'owner' : (['FINANCE', 'COMPLIANCE'].includes(newRole) ? 'admin' : 'staff');
        const admUpd = await client.query(
          `UPDATE admin_users SET admin_role = $2, updated_at = NOW() WHERE id = $1 AND is_active = TRUE RETURNING user_id, email`,
          [targetAdminId, newRole]
        );
        if (!admUpd.rowCount) throw new AppError(404, 'Target admin not found or inactive.', 'TARGET_NOT_FOUND');
        await client.query(`UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1`, [admUpd.rows[0].user_id, userRole]);
        await client.query(
          `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'role_changed' WHERE admin_user_id = $1 AND revoked_at IS NULL`,
          [targetAdminId]
        );
        await writeAuditLog(client, {
          actorAdminId: req.admin.id,
          actorUserId: req.admin.userId,
          actorRole: req.admin.adminRole,
          action: 'admin.role_changed',
          entityType: 'admin_user',
          entityId: targetAdminId,
          targetRef: admUpd.rows[0].email,
          reason: approvalReason,
          approvalRequestId: ar.id,
          details: { newRole }
        });
        executionResult = { targetAdminId, newRole };
      } else if (ar.action_type === 'security_setting_change') {
        const p = ar.payload || {};
        await client.query(
          `
          UPDATE security_settings
          SET test_funding_max_single_kes_eq = COALESCE($1, test_funding_max_single_kes_eq),
              test_funding_daily_kes_eq = COALESCE($2, test_funding_daily_kes_eq),
              dual_approval_kes_eq = COALESCE($3, dual_approval_kes_eq),
              p2p_max_single_kes_eq = COALESCE($4, p2p_max_single_kes_eq),
              admin_idle_minutes = COALESCE($5, admin_idle_minutes),
              pause_transfers = COALESCE($6, pause_transfers),
              pause_funding = COALESCE($7, pause_funding),
              updated_by = $8,
              updated_at = NOW()
          WHERE id = 1
          `,
          [
            p.test_funding_max_single_kes_eq ?? null,
            p.test_funding_daily_kes_eq ?? null,
            p.dual_approval_kes_eq ?? null,
            p.p2p_max_single_kes_eq ?? null,
            p.admin_idle_minutes ?? null,
            typeof p.pause_transfers === 'boolean' ? p.pause_transfers : null,
            typeof p.pause_funding === 'boolean' ? p.pause_funding : null,
            req.admin.id
          ]
        );
        await writeAuditLog(client, {
          actorAdminId: req.admin.id,
          actorUserId: req.admin.userId,
          actorRole: req.admin.adminRole,
          action: 'security_settings.updated',
          entityType: 'security_settings',
          targetRef: 'singleton',
          reason: approvalReason,
          approvalRequestId: ar.id,
          details: p
        });
        executionResult = await getSecuritySettings(client);
      }

      await client.query(
        `
        UPDATE approval_requests
        SET status = 'executed',
            approver_admin_id = $2,
            approval_reason = $3,
            result_journal_id = $4,
            decided_at = NOW(),
            executed_at = NOW()
        WHERE id = $1
        `,
        [ar.id, req.admin.id, approvalReason, resultJournalId]
      );

      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'approval.executed',
        entityType: 'approval_request',
        entityId: ar.id,
        targetType: ar.target_type,
        targetRef: ar.request_ref,
        reason: approvalReason,
        approvalRequestId: ar.id
      });

      await client.query('COMMIT');
      res.json({
        success: true,
        message: `Request ${ar.request_ref} approved and executed.`,
        result: executionResult
      });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err instanceof AppError) {
        return res.status(err.status).json({ success: false, code: err.code, message: err.message });
      }
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

router.post('/approvals/:id/reject', requirePermission(pool, 'approvals.view'), requireStepUp, async (req, res, next) => {
  try {
    const id = String(req.params.id || '').trim();
    const approvalReason = requireReason(req.body.reason, 4);
    if (!approvalReason) {
      return res.status(400).json({ success: false, message: 'A rejection/cancellation reason is required.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const arRes = await client.query(`SELECT * FROM approval_requests WHERE id = $1 FOR UPDATE`, [id]);
      if (!arRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Approval request not found.' });
      }
      const ar = arRes.rows[0];
      if (ar.status !== 'pending') {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: `Request is already '${ar.status}'.` });
      }

      const isSelfCancel = ar.initiator_admin_id === req.admin.id;
      const nextStatus = isSelfCancel ? 'cancelled' : 'rejected';
      await client.query(
        `
        UPDATE approval_requests
        SET status = $2,
            approver_admin_id = $3,
            approval_reason = $4,
            decided_at = NOW()
        WHERE id = $1
        `,
        [ar.id, nextStatus, isSelfCancel ? null : req.admin.id, approvalReason]
      );

      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: isSelfCancel ? 'approval.cancelled' : 'approval.rejected',
        entityType: 'approval_request',
        entityId: ar.id,
        targetRef: ar.request_ref,
        reason: approvalReason,
        approvalRequestId: ar.id
      });

      await client.query('COMMIT');
      res.json({ success: true, status: nextStatus });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 14. Immutable hash-chained audit logs & verification
router.get('/audit', requirePermission(pool, 'audit.view'), async (req, res, next) => {
  try {
    const limit = Math.max(1, Math.min(250, Number(req.query.limit) || 100));
    const q = String(req.query.q || '').trim();
    const resRows = await pool.query(
      `
      SELECT a.id, a.chain_seq, a.prev_hash, a.entry_hash, a.actor_role, a.action,
             a.entity_type, a.target_type, a.target_ref, a.reason, a.outcome,
             a.details, a.created_at, adm.email AS actor_email
      FROM audit_logs a
      LEFT JOIN admin_users adm ON adm.id = a.actor_admin_id
      WHERE ($1 = '' OR a.action ILIKE $2 OR a.target_ref ILIKE $2 OR adm.email ILIKE $2)
      ORDER BY a.created_at DESC, a.chain_seq DESC NULLS LAST
      LIMIT $3
      `,
      [q, `%${q}%`, limit]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, logs: resRows.rows });
  } catch (err) {
    next(err);
  }
});

router.get('/audit/verify', requirePermission(pool, 'audit.view'), async (req, res, next) => {
  try {
    const result = await verifyAuditChain(pool, Number(req.query.limit) || 2000);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, verification: result });
  } catch (err) {
    next(err);
  }
});

// 15. Security alerts
router.get('/alerts', requirePermission(pool, 'alerts.view'), async (req, res, next) => {
  try {
    const resRows = await pool.query(`
      SELECT s.*, a.email AS resolved_by_email
      FROM security_alerts s
      LEFT JOIN admin_users a ON a.id = s.resolved_by
      ORDER BY (s.status = 'open') DESC, s.created_at DESC
      LIMIT 100
    `);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, alerts: resRows.rows });
  } catch (err) {
    next(err);
  }
});

router.post('/alerts/:id/status', requirePermission(pool, 'alerts.act'), requireStepUp, async (req, res, next) => {
  try {
    const id = String(req.params.id || '').trim();
    const status = String(req.body.status || '').trim().toLowerCase();
    const note = requireReason(req.body.note, 4);
    if (!['ack', 'resolved'].includes(status)) {
      return res.status(400).json({ success: false, message: 'Alert status must be ack or resolved.' });
    }
    if (!note) {
      return res.status(400).json({ success: false, message: 'Resolution note (min 4 chars) is required.' });
    }
    const upd = await pool.query(
      `
      UPDATE security_alerts
      SET status = $2,
          resolved_by = $3,
          resolution_note = $4,
          resolved_at = CASE WHEN $2 = 'resolved' THEN NOW() ELSE resolved_at END
      WHERE id = $1
      RETURNING id, alert_ref, status
      `,
      [id, status, req.admin.id, note]
    );
    if (!upd.rowCount) {
      return res.status(404).json({ success: false, message: 'Security alert not found.' });
    }
    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'alert.updated',
      entityType: 'security_alert',
      entityId: id,
      targetRef: upd.rows[0].alert_ref,
      reason: note,
      details: { status }
    });
    res.json({ success: true, alert: upd.rows[0] });
  } catch (err) {
    next(err);
  }
});

// 16. Staff & Permissions management (OWNER only)
router.get('/staff', requirePermission(pool, 'staff.manage'), async (req, res, next) => {
  try {
    const [staffRes, inviteRes] = await Promise.all([
      pool.query(`
        SELECT a.id, a.admin_role, a.email, a.display_name, a.totp_enabled,
               (a.owner_key_hash IS NOT NULL) AS has_owner_key,
               a.is_active, a.revoked_at, a.last_login_at, a.created_at,
               (SELECT COUNT(*)::INT FROM admin_sessions s WHERE s.admin_user_id = a.id AND s.revoked_at IS NULL AND s.expires_at > NOW()) AS active_sessions
        FROM admin_users a
        ORDER BY (a.admin_role = 'OWNER') DESC, a.created_at ASC
      `),
      pool.query(`
        SELECT id, email, display_name, admin_role, expires_at, claimed_at, created_at
        FROM admin_invites
        ORDER BY created_at DESC
        LIMIT 30
      `)
    ]);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, staff: staffRes.rows, invites: inviteRes.rows });
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/role', requirePermission(pool, 'staff.manage'), requireStepUp, async (req, res, next) => {
  try {
    const targetAdminId = String(req.params.id || '').trim();
    const newRole = String(req.body.adminRole || '').trim().toUpperCase();
    const reason = requireReason(req.body.reason, 8);

    if (!ADMIN_ROLES.includes(newRole)) {
      return res.status(400).json({ success: false, message: `Invalid role. Expected: ${ADMIN_ROLES.join(', ')}` });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required.' });
    }
    if (targetAdminId === req.admin.id) {
      return res.status(400).json({ success: false, message: 'Cannot change your own administrator role.' });
    }

    const targetRes = await pool.query(`SELECT id, email, admin_role, is_active FROM admin_users WHERE id = $1`, [targetAdminId]);
    if (!targetRes.rowCount || !targetRes.rows[0].is_active) {
      return res.status(404).json({ success: false, message: 'Active staff account not found.' });
    }
    const target = targetRes.rows[0];
    if (target.admin_role === newRole) {
      return res.status(400).json({ success: false, message: `Account already holds role ${newRole}.` });
    }

    const reqRef = genRef('APR-ROL');
    const ins = await pool.query(
      `
      INSERT INTO approval_requests (
        request_ref, action_type, target_type, target_id,
        payload, reason, initiator_admin_id, status
      )
      VALUES ($1, 'admin_role_change', 'admin_user', $2, $3::jsonb, $4, $5, 'pending')
      RETURNING id, request_ref, status, created_at
      `,
      [
        reqRef,
        target.id,
        JSON.stringify({ targetAdminId: target.id, targetEmail: target.email, oldRole: target.admin_role, newRole }),
        reason,
        req.admin.id
      ]
    );

    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'approval.role_change_requested',
      entityType: 'approval_request',
      entityId: ins.rows[0].id,
      targetRef: target.email,
      reason,
      approvalRequestId: ins.rows[0].id
    });

    res.status(202).json({
      success: true,
      message: `Role change request ${reqRef} created. Requires second OWNER approval.`,
      approvalRequest: ins.rows[0]
    });
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/revoke', requirePermission(pool, 'staff.manage'), requireStepUp, async (req, res, next) => {
  try {
    const targetAdminId = String(req.params.id || '').trim();
    const reason = requireReason(req.body.reason, 8);
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A revocation reason (min 8 chars) is required.' });
    }
    if (targetAdminId === req.admin.id) {
      return res.status(400).json({ success: false, message: 'You cannot revoke your own active OWNER session.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const targetRes = await client.query(`SELECT id, user_id, email, admin_role, is_active FROM admin_users WHERE id = $1 FOR UPDATE`, [targetAdminId]);
      if (!targetRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({ success: false, message: 'Staff account not found.' });
      }
      const t = targetRes.rows[0];
      if (!t.is_active) {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: 'Staff account is already revoked.' });
      }
      if (t.admin_role === 'OWNER') {
        const owners = await client.query(
          `SELECT COUNT(*)::INT AS cnt FROM admin_users WHERE admin_role = 'OWNER' AND is_active = TRUE AND revoked_at IS NULL`
        );
        if (Number(owners.rows[0]?.cnt || 0) <= 1) {
          await client.query('ROLLBACK');
          return res.status(409).json({ success: false, message: 'Cannot revoke the last active OWNER account.' });
        }
      }

      await client.query(
        `UPDATE admin_users SET is_active = FALSE, revoked_at = NOW(), revoked_by = $2, updated_at = NOW() WHERE id = $1`,
        [t.id, req.admin.id]
      );
      await client.query(`UPDATE users SET status = 'suspended', updated_at = NOW() WHERE id = $1`, [t.user_id]);
      await client.query(
        `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'staff_revoked' WHERE admin_user_id = $1 AND revoked_at IS NULL`,
        [t.id]
      );

      await createSecurityAlert(client, {
        severity: 'High',
        area: 'RBAC',
        title: `Staff administrator access revoked (${t.email})`,
        details: { revokedEmail: t.email, revokedRole: t.admin_role, reason },
        targetUserId: t.user_id
      });
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'admin.staff_revoked',
        entityType: 'admin_user',
        entityId: t.id,
        targetRef: t.email,
        reason
      });

      await client.query('COMMIT');
      res.json({ success: true, message: `Access revoked immediately for ${t.email}.` });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 17. Security settings & Emergency controls
router.get('/security-settings', requirePermission(pool, 'dashboard.view'), async (req, res, next) => {
  try {
    const settings = await getSecuritySettings(pool);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, securitySettings: settings });
  } catch (err) {
    next(err);
  }
});

router.post('/security-settings/request', requirePermission(pool, 'security.manage'), requireStepUp, async (req, res, next) => {
  try {
    const reason = requireReason(req.body.reason, 8);
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (min 8 chars) is required.' });
    }

    const payload = {};
    for (const field of [
      'test_funding_max_single_kes_eq',
      'test_funding_daily_kes_eq',
      'dual_approval_kes_eq',
      'p2p_max_single_kes_eq',
      'admin_idle_minutes'
    ]) {
      if (req.body[field] !== undefined && req.body[field] !== null && req.body[field] !== '') {
        const num = Math.trunc(Number(req.body[field]));
        if (!Number.isFinite(num) || num <= 0) {
          return res.status(400).json({ success: false, message: `Invalid numeric value for ${field}.` });
        }
        if (field === 'admin_idle_minutes' && (num < 2 || num > 30)) {
          return res.status(400).json({ success: false, message: 'admin_idle_minutes must be between 2 and 30.' });
        }
        payload[field] = num;
      }
    }
    if (typeof req.body.pause_transfers === 'boolean') payload.pause_transfers = req.body.pause_transfers;
    if (typeof req.body.pause_funding === 'boolean') payload.pause_funding = req.body.pause_funding;

    if (!Object.keys(payload).length) {
      return res.status(400).json({ success: false, message: 'Specify at least one setting change.' });
    }

    const reqRef = genRef('APR-SEC');
    const ins = await pool.query(
      `
      INSERT INTO approval_requests (
        request_ref, action_type, target_type, target_id,
        payload, reason, initiator_admin_id, status
      )
      VALUES ($1, 'security_setting_change', 'security_settings', '1', $2::jsonb, $3, $4, 'pending')
      RETURNING id, request_ref, status, created_at
      `,
      [reqRef, JSON.stringify(payload), reason, req.admin.id]
    );

    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'approval.security_setting_requested',
      entityType: 'approval_request',
      entityId: ins.rows[0].id,
      targetRef: reqRef,
      reason,
      approvalRequestId: ins.rows[0].id,
      details: payload
    });

    res.status(202).json({
      success: true,
      message: `Security setting change ${reqRef} queued for dual approval by a second OWNER.`,
      approvalRequest: ins.rows[0]
    });
  } catch (err) {
    next(err);
  }
});

router.post('/emergency', requirePermission(pool, 'emergency.control'), requireStepUp, async (req, res, next) => {
  try {
    const reason = requireReason(req.body.reason, 8);
    if (!reason) {
      return res.status(400).json({ success: false, message: 'An emergency justification reason (min 8 chars) is required.' });
    }

    const patch = {};
    if (typeof req.body.pauseTransfers === 'boolean') patch.pause_transfers = req.body.pauseTransfers;
    if (typeof req.body.pauseFunding === 'boolean') patch.pause_funding = req.body.pauseFunding;
    if (typeof req.body.emergencyLockdown === 'boolean') patch.emergency_lockdown = req.body.emergencyLockdown;

    if (!Object.keys(patch).length) {
      return res.status(400).json({ success: false, message: 'Specify an emergency control flag to update.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const upd = await client.query(
        `
        UPDATE security_settings
        SET pause_transfers = COALESCE($1, pause_transfers),
            pause_funding = COALESCE($2, pause_funding),
            emergency_lockdown = COALESCE($3, emergency_lockdown),
            updated_by = $4,
            updated_at = NOW()
        WHERE id = 1
        RETURNING *
        `,
        [
          typeof patch.pause_transfers === 'boolean' ? patch.pause_transfers : null,
          typeof patch.pause_funding === 'boolean' ? patch.pause_funding : null,
          typeof patch.emergency_lockdown === 'boolean' ? patch.emergency_lockdown : null,
          req.admin.id
        ]
      );

      await createSecurityAlert(client, {
        severity: 'Critical',
        area: 'Emergency',
        title: 'Emergency platform control state updated',
        details: { ...patch, actorEmail: req.admin.email, reason },
        actorUserId: req.admin.userId
      });
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'emergency.control_updated',
        entityType: 'security_settings',
        targetRef: 'singleton',
        reason,
        details: patch
      });

      await client.query('COMMIT');
      res.json({ success: true, securitySettings: upd.rows[0] });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

export default router;
