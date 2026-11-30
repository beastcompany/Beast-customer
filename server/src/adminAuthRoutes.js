import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { pool } from './db.js';
import { writeAuditLog, createSecurityAlert } from './auditService.js';
import {
  ADMIN_COOKIE,
  ADMIN_LOCK_MINUTES,
  ADMIN_MAX_FAILED_LOGINS,
  ADMIN_ROLES,
  ADMIN_SESSION_HOURS,
  ADMIN_STEP_UP_MINUTES,
  ROLE_PERMS,
  buildOtpAuthUri,
  clearAdminSessionCookie,
  createRequireAdminAuth,
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpSecret,
  getAdminSecrets,
  getAllowedWebAuthnOrigins,
  getEffectiveRpId,
  hashOwnerKey,
  hashSecretScrypt,
  hashToken,
  readCookie,
  requireReason,
  requireStepUp,
  setAdminSessionCookie,
  signChallengeToken,
  validateAdminPassphrase,
  validateOwnerKey,
  verifyChallengeToken,
  verifyOwnerKey,
  verifySecretScrypt,
  verifyTotpCode,
  verifyWebAuthnAssertion,
  verifyWebAuthnAttestation
} from './adminSecurity.js';
import { getSecuritySettings } from './ledger.js';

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

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many administrator authentication attempts. Please try again later.'
  }
});

function toUsersRole(adminRole) {
  if (adminRole === 'OWNER') return 'owner';
  if (adminRole === 'FINANCE' || adminRole === 'COMPLIANCE') return 'admin';
  return 'staff';
}

function normalizeEmail(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean) || clean.length > 200) return null;
  return clean;
}

async function createAdminSession(client, adminUserId, req, { grantStepUp = false } = {}) {
  const rawToken = randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const res = await client.query(
    `
    INSERT INTO admin_sessions (
      admin_user_id, token_hash, device_info, step_up_until, expires_at
    )
    VALUES (
      $1,
      $2,
      $3::jsonb,
      CASE WHEN $4 THEN NOW() + make_interval(mins => $5) ELSE NULL END,
      NOW() + make_interval(hours => $6)
    )
    RETURNING id, step_up_until, expires_at
    `,
    [
      adminUserId,
      tokenHash,
      JSON.stringify({
        userAgent: String(req.headers['user-agent'] || '').slice(0, 300),
        ip: String(req.ip || '').slice(0, 64)
      }),
      Boolean(grantStepUp),
      ADMIN_STEP_UP_MINUTES,
      ADMIN_SESSION_HOURS
    ]
  );
  return { rawToken, session: res.rows[0] };
}

function publicAdminProfile(row) {
  return {
    id: row.admin_id || row.id,
    userId: row.user_id,
    adminRole: row.admin_role,
    email: row.email,
    displayName: row.display_name,
    totpEnabled: Boolean(row.totp_enabled),
    hasOwnerKey: Boolean(row.has_owner_key ?? row.owner_key_hash),
    stepUpActive: Boolean(row.stepUpActive),
    stepUpUntil: row.step_up_until || null
  };
}

// 1. Bootstrap status (zero-OWNER initial setup only)
router.get('/bootstrap-status', async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    const countRes = await pool.query(`
      SELECT COUNT(*)::INT AS cnt
      FROM admin_users
      WHERE admin_role = 'OWNER' AND is_active = TRUE AND revoked_at IS NULL
    `);
    const ownerCount = Number(countRes.rows[0]?.cnt || 0);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      needsBootstrap: ownerCount === 0,
      secretsConfigured: Boolean(secrets),
      bootstrapConfigured: Boolean(secrets && secrets.bootstrapSecret && secrets.bootstrapSecret.length >= 24)
    });
  } catch (err) {
    next(err);
  }
});

// 2. Owner bootstrap step 1 (generates TOTP enrollment secret; gated by BEAST_ADMIN_BOOTSTRAP_SECRET)
router.post('/bootstrap/start', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets || !secrets.bootstrapSecret || secrets.bootstrapSecret.length < 24) {
      return res.status(503).json({
        success: false,
        code: 'BOOTSTRAP_DISABLED',
        message: 'Initial Owner bootstrap is disabled until BEAST_ADMIN_TOTP_KEY, BEAST_OWNER_KEY_PEPPER, and BEAST_ADMIN_BOOTSTRAP_SECRET are configured.'
      });
    }

    const ownerCheck = await pool.query(`
      SELECT COUNT(*)::INT AS cnt
      FROM admin_users
      WHERE admin_role = 'OWNER' AND is_active = TRUE AND revoked_at IS NULL
    `);
    if (Number(ownerCheck.rows[0]?.cnt || 0) > 0) {
      return res.status(409).json({
        success: false,
        code: 'BOOTSTRAP_ALREADY_COMPLETED',
        message: 'An active OWNER administrator already exists.'
      });
    }

    const providedSecret = String(req.body.bootstrapSecret || '');
    const aBuf = createHash('sha256').update(providedSecret).digest();
    const bBuf = createHash('sha256').update(secrets.bootstrapSecret).digest();
    if (!providedSecret || !timingSafeEqual(aBuf, bBuf)) {
      await writeAuditLog(pool, {
        actorRole: 'anonymous',
        action: 'admin.bootstrap_denied',
        entityType: 'admin_user',
        outcome: 'denied',
        details: { ip: String(req.ip || '').slice(0, 64) }
      }).catch(() => {});
      return res.status(403).json({
        success: false,
        message: 'Invalid server bootstrap secret.'
      });
    }

    const email = normalizeEmail(req.body.email);
    const displayName = String(req.body.displayName || '').trim().replace(/\s+/g, ' ');
    const passphrase = String(req.body.passphrase || '');
    const ownerKey = String(req.body.ownerKey || '');

    if (!email) {
      return res.status(400).json({ success: false, message: 'Enter a valid administrator email.' });
    }
    if (displayName.length < 3 || displayName.length > 120) {
      return res.status(400).json({ success: false, message: 'Display name must be 3–120 characters.' });
    }
    const passErr = validateAdminPassphrase(passphrase);
    if (passErr) return res.status(400).json({ success: false, message: passErr });

    const keyErr = validateOwnerKey(ownerKey);
    if (keyErr) return res.status(400).json({ success: false, message: keyErr });

    const [passphraseHash, ownerKeyHash] = await Promise.all([
      hashSecretScrypt(passphrase),
      hashOwnerKey(ownerKey, secrets.ownerKeyPepper)
    ]);

    const totpBase32 = generateTotpSecret();
    const totpSecretEnc = encryptTotpSecret(totpBase32, secrets.aesKey);
    const otpauthUri = buildOtpAuthUri({ email, secretBase32: totpBase32 });

    const bootstrapTicket = signChallengeToken(
      {
        purpose: 'admin_bootstrap',
        email,
        displayName,
        passphraseHash,
        ownerKeyHash,
        totpSecretEnc
      },
      secrets.ticketKey,
      600
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      bootstrapTicket,
      otpauthUri,
      manualSecret: totpBase32,
      email
    });
  } catch (err) {
    next(err);
  }
});

// 3. Owner bootstrap step 2 (verifies initial TOTP code & creates OWNER atomically)
router.post('/bootstrap/complete', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) {
      return res.status(503).json({
        success: false,
        code: 'AUTH_CONFIG_UNAVAILABLE',
        message: 'Server admin security secrets are not configured.'
      });
    }

    const ticket = verifyChallengeToken(req.body.bootstrapTicket, secrets.ticketKey, 'admin_bootstrap');
    if (!ticket) {
      return res.status(401).json({
        success: false,
        message: 'Bootstrap session expired. Restart initial Owner setup.'
      });
    }

    const totpSecret = decryptTotpSecret(ticket.totpSecretEnc, secrets.aesKey);
    if (!totpSecret) {
      return res.status(400).json({ success: false, message: 'Invalid TOTP enrollment state.' });
    }

    const totpCheck = verifyTotpCode(totpSecret, req.body.totpCode, 0);
    if (!totpCheck.ok) {
      return res.status(401).json({
        success: false,
        message: 'Invalid 6-digit authenticator code. Verify your device clock and try again.'
      });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(99881122)');

      const ownerCheck = await client.query(`
        SELECT COUNT(*)::INT AS cnt
        FROM admin_users
        WHERE admin_role = 'OWNER' AND is_active = TRUE AND revoked_at IS NULL
      `);
      if (Number(ownerCheck.rows[0]?.cnt || 0) > 0) {
        await client.query('ROLLBACK');
        return res.status(409).json({
          success: false,
          message: 'Initial OWNER account has already been created.'
        });
      }

      const synthPhone = `ADM-${randomBytes(8).toString('hex')}`;
      const uRes = await client.query(
        `
        INSERT INTO users (full_name, email, phone, password_hash, role, status)
        VALUES ($1, $2, $3, $4, 'owner', 'active')
        RETURNING id
        `,
        [ticket.displayName, ticket.email, synthPhone, ticket.passphraseHash]
      );
      const userId = uRes.rows[0].id;

      const aRes = await client.query(
        `
        INSERT INTO admin_users (
          user_id, admin_role, email, display_name,
          totp_secret_enc, totp_enabled, totp_last_step,
          owner_key_hash, owner_key_changed_at, last_login_at, last_login_ip
        )
        VALUES ($1, 'OWNER', $2, $3, $4, TRUE, $5, $6, NOW(), NOW(), $7)
        RETURNING id, user_id, admin_role, email, display_name, totp_enabled, owner_key_hash
        `,
        [
          userId,
          ticket.email,
          ticket.displayName,
          ticket.totpSecretEnc,
          totpCheck.matchedStep,
          ticket.ownerKeyHash,
          String(req.ip || '').slice(0, 64)
        ]
      );
      const adminRow = aRes.rows[0];

      const { rawToken, session } = await createAdminSession(client, adminRow.id, req, { grantStepUp: true });

      await writeAuditLog(client, {
        actorAdminId: adminRow.id,
        actorUserId: userId,
        actorRole: 'OWNER',
        action: 'admin.owner_bootstrapped',
        entityType: 'admin_user',
        entityId: adminRow.id,
        targetRef: adminRow.email,
        details: { adminRole: 'OWNER', ip: String(req.ip || '').slice(0, 64) }
      });

      await client.query('COMMIT');
      setAdminSessionCookie(req, res, rawToken);
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({
        success: true,
        message: 'Root OWNER account created and authenticated.',
        admin: publicAdminProfile({ ...adminRow, stepUpActive: true, step_up_until: session.step_up_until }),
        permissions: ROLE_PERMS.OWNER
      });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err.code === '23505') {
        return res.status(409).json({ success: false, message: 'That administrator email is already in use.' });
      }
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 4. Inspect staff onboarding invite
router.get('/invites/:token/info', async (req, res, next) => {
  try {
    const rawToken = String(req.params.token || '').trim();
    if (!rawToken || rawToken.length < 24) {
      return res.status(400).json({ success: false, message: 'Invalid invite token.' });
    }
    const tokenHash = hashToken(rawToken);
    const invRes = await pool.query(
      `
      SELECT email, display_name, admin_role, expires_at, claimed_at
      FROM admin_invites
      WHERE token_hash = $1
      LIMIT 1
      `,
      [tokenHash]
    );
    if (!invRes.rowCount) {
      return res.status(404).json({ success: false, message: 'Invite not found.' });
    }
    const inv = invRes.rows[0];
    if (inv.claimed_at) {
      return res.status(410).json({ success: false, message: 'This invite has already been claimed.' });
    }
    if (new Date(inv.expires_at) <= new Date()) {
      return res.status(410).json({ success: false, message: 'This invite has expired.' });
    }

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      invite: {
        email: inv.email,
        displayName: inv.display_name,
        adminRole: inv.admin_role,
        requiresOwnerKey: inv.admin_role === 'OWNER',
        expiresAt: inv.expires_at
      }
    });
  } catch (err) {
    next(err);
  }
});

// 5. Claim staff onboarding invite (2-step: credentials -> TOTP enrollment verification)
router.post('/invites/claim', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) {
      return res.status(503).json({
        success: false,
        code: 'AUTH_CONFIG_UNAVAILABLE',
        message: 'Server security secrets are not configured.'
      });
    }

    if (!req.body.claimTicket) {
      const rawToken = String(req.body.inviteToken || '').trim();
      const passphrase = String(req.body.passphrase || '');
      const ownerKey = String(req.body.ownerKey || '');
      if (!rawToken) {
        return res.status(400).json({ success: false, message: 'Invite token is required.' });
      }
      const tokenHash = hashToken(rawToken);
      const invRes = await pool.query(
        `
        SELECT id, email, display_name, admin_role, expires_at, claimed_at
        FROM admin_invites
        WHERE token_hash = $1
        LIMIT 1
        `,
        [tokenHash]
      );
      if (!invRes.rowCount || invRes.rows[0].claimed_at || new Date(invRes.rows[0].expires_at) <= new Date()) {
        return res.status(400).json({ success: false, message: 'Invite is invalid, expired, or already used.' });
      }
      const inv = invRes.rows[0];

      const passErr = validateAdminPassphrase(passphrase);
      if (passErr) return res.status(400).json({ success: false, message: passErr });

      let ownerKeyHash = null;
      if (inv.admin_role === 'OWNER') {
        const keyErr = validateOwnerKey(ownerKey);
        if (keyErr) return res.status(400).json({ success: false, message: keyErr });
        ownerKeyHash = await hashOwnerKey(ownerKey, secrets.ownerKeyPepper);
      }

      const passphraseHash = await hashSecretScrypt(passphrase);
      const totpBase32 = generateTotpSecret();
      const totpSecretEnc = encryptTotpSecret(totpBase32, secrets.aesKey);
      const otpauthUri = buildOtpAuthUri({ email: inv.email, secretBase32: totpBase32 });

      const claimTicket = signChallengeToken(
        {
          purpose: 'admin_invite_claim',
          inviteId: inv.id,
          passphraseHash,
          ownerKeyHash,
          totpSecretEnc
        },
        secrets.ticketKey,
        600
      );

      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        step: 'totp_setup',
        claimTicket,
        otpauthUri,
        manualSecret: totpBase32,
        email: inv.email,
        adminRole: inv.admin_role
      });
    }

    // Step 2: verify TOTP code and activate admin user
    const ticket = verifyChallengeToken(req.body.claimTicket, secrets.ticketKey, 'admin_invite_claim');
    if (!ticket) {
      return res.status(401).json({ success: false, message: 'Invite claim session expired. Restart activation.' });
    }
    const totpSecret = decryptTotpSecret(ticket.totpSecretEnc, secrets.aesKey);
    const totpCheck = verifyTotpCode(totpSecret, req.body.totpCode, 0);
    if (!totpCheck.ok) {
      return res.status(401).json({ success: false, message: 'Invalid 6-digit TOTP authenticator code.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const claimRes = await client.query(
        `
        UPDATE admin_invites
        SET claimed_at = NOW()
        WHERE id = $1 AND claimed_at IS NULL AND expires_at > NOW()
        RETURNING id, email, display_name, admin_role, invited_by
        `,
        [ticket.inviteId]
      );
      if (!claimRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(409).json({ success: false, message: 'Invite already claimed or expired.' });
      }
      const inv = claimRes.rows[0];

      const synthPhone = `ADM-${randomBytes(8).toString('hex')}`;
      const uRes = await client.query(
        `
        INSERT INTO users (full_name, email, phone, password_hash, role, status)
        VALUES ($1, $2, $3, $4, $5, 'active')
        RETURNING id
        `,
        [inv.display_name, inv.email, synthPhone, ticket.passphraseHash, toUsersRole(inv.admin_role)]
      );
      const userId = uRes.rows[0].id;

      const aRes = await client.query(
        `
        INSERT INTO admin_users (
          user_id, admin_role, email, display_name,
          totp_secret_enc, totp_enabled, totp_last_step,
          owner_key_hash, owner_key_changed_at, created_by, last_login_at, last_login_ip
        )
        VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7, CASE WHEN $7 IS NOT NULL THEN NOW() ELSE NULL END, $8, NOW(), $9)
        RETURNING id, user_id, admin_role, email, display_name, totp_enabled, owner_key_hash
        `,
        [
          userId,
          inv.admin_role,
          inv.email,
          inv.display_name,
          ticket.totpSecretEnc,
          totpCheck.matchedStep,
          ticket.ownerKeyHash,
          inv.invited_by,
          String(req.ip || '').slice(0, 64)
        ]
      );
      const adminRow = aRes.rows[0];
      const { rawToken, session } = await createAdminSession(client, adminRow.id, req, { grantStepUp: true });

      await writeAuditLog(client, {
        actorAdminId: adminRow.id,
        actorUserId: userId,
        actorRole: adminRow.admin_role,
        action: 'admin.invite_claimed',
        entityType: 'admin_user',
        entityId: adminRow.id,
        targetRef: adminRow.email,
        details: { adminRole: adminRow.admin_role, invitedBy: inv.invited_by }
      });

      await client.query('COMMIT');
      setAdminSessionCookie(req, res, rawToken);
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({
        success: true,
        message: 'Administrator account activated.',
        admin: publicAdminProfile({ ...adminRow, stepUpActive: true, step_up_until: session.step_up_until }),
        permissions: ROLE_PERMS[adminRow.admin_role] || []
      });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err.code === '23505') {
        return res.status(409).json({ success: false, message: 'Administrator email already registered.' });
      }
      throw err;
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 6. Admin login Step 1: Passphrase
router.post('/login/passphrase', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) {
      return res.status(503).json({
        success: false,
        code: 'AUTH_CONFIG_UNAVAILABLE',
        message: 'Server security configuration is incomplete.'
      });
    }

    const email = normalizeEmail(req.body.email);
    const passphrase = String(req.body.passphrase || '');
    if (!email || !passphrase || passphrase.length > 128) {
      return res.status(401).json({ success: false, message: 'Invalid administrator credentials.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const rowRes = await client.query(
        `
        SELECT a.id, a.user_id, a.admin_role, a.email, a.display_name, a.totp_enabled,
               a.failed_login_attempts, a.locked_until, a.is_active, a.revoked_at,
               u.password_hash, u.status AS user_status, u.role AS user_role
        FROM admin_users a
        JOIN users u ON u.id = a.user_id
        WHERE LOWER(a.email) = LOWER($1)
        FOR UPDATE OF a
        `,
        [email]
      );

      if (!rowRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Invalid administrator credentials.' });
      }
      const admin = rowRes.rows[0];

      if (!admin.is_active || admin.revoked_at || admin.user_status !== 'active') {
        await client.query('ROLLBACK');
        return res.status(403).json({ success: false, message: 'Administrator access is revoked or inactive.' });
      }

      if (admin.locked_until && new Date(admin.locked_until) > new Date()) {
        await client.query('ROLLBACK');
        return res.status(423).json({
          success: false,
          message: 'Administrator account is temporarily locked due to repeated failed attempts.'
        });
      }

      const ok = await verifySecretScrypt(passphrase, admin.password_hash);
      if (!ok) {
        const attempts = Number(admin.failed_login_attempts || 0) + 1;
        const lock = attempts >= ADMIN_MAX_FAILED_LOGINS;
        await client.query(
          `
          UPDATE admin_users
          SET failed_login_attempts = $2,
              locked_until = CASE WHEN $3 THEN NOW() + make_interval(mins => $4) ELSE NULL END,
              updated_at = NOW()
          WHERE id = $1
          `,
          [admin.id, attempts, lock, ADMIN_LOCK_MINUTES]
        );
        await writeAuditLog(client, {
          actorAdminId: admin.id,
          actorUserId: admin.user_id,
          actorRole: admin.admin_role,
          action: 'admin.login_passphrase_failed',
          entityType: 'admin_user',
          entityId: admin.id,
          targetRef: admin.email,
          outcome: 'denied',
          details: { attempts, locked: lock, ip: String(req.ip || '').slice(0, 64) }
        });
        if (attempts >= 3 || lock) {
          await createSecurityAlert(client, {
            severity: lock ? 'Critical' : 'High',
            area: 'Auth',
            title: lock
              ? `Admin account locked after failed logins (${admin.email})`
              : `Repeated failed admin login attempts (${admin.email})`,
            details: { email: admin.email, adminRole: admin.admin_role, attempts, locked: lock },
            targetUserId: admin.user_id
          });
        }
        await client.query('COMMIT');
        return res.status(lock ? 423 : 401).json({
          success: false,
          message: lock
            ? 'Account temporarily locked for 15 minutes due to failed attempts.'
            : 'Invalid administrator credentials.'
        });
      }

      await client.query(
        `UPDATE admin_users SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1`,
        [admin.id]
      );

      const loginTicket = signChallengeToken(
        { purpose: 'admin_login', adminId: admin.id, step: 'totp' },
        secrets.ticketKey,
        300
      );

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        success: true,
        nextStep: 'totp',
        loginTicket,
        adminRole: admin.admin_role,
        displayName: admin.display_name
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

async function finalizeAdminLogin(client, admin, req, res) {
  const { rawToken, session } = await createAdminSession(client, admin.id, req, { grantStepUp: true });
  await client.query(
    `UPDATE admin_users SET last_login_at = NOW(), last_login_ip = $2, updated_at = NOW() WHERE id = $1`,
    [admin.id, String(req.ip || '').slice(0, 64)]
  );
  await writeAuditLog(client, {
    actorAdminId: admin.id,
    actorUserId: admin.user_id,
    actorRole: admin.admin_role,
    action: 'admin.login',
    entityType: 'admin_session',
    entityId: session.id,
    targetRef: admin.email,
    details: { adminRole: admin.admin_role, ip: String(req.ip || '').slice(0, 64) }
  });
  await client.query('COMMIT');
  setAdminSessionCookie(req, res, rawToken);
  res.setHeader('Cache-Control', 'no-store');
  return res.json({
    success: true,
    nextStep: 'authenticated',
    admin: publicAdminProfile({ ...admin, stepUpActive: true, step_up_until: session.step_up_until }),
    permissions: ROLE_PERMS[admin.admin_role] || []
  });
}

// 7. Admin login Step 2: TOTP
router.post('/login/totp', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security configuration incomplete.' });

    const ticket = verifyChallengeToken(req.body.loginTicket, secrets.ticketKey, 'admin_login');
    if (!ticket || ticket.step !== 'totp') {
      return res.status(401).json({ success: false, message: 'Login challenge expired. Start again.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const aRes = await client.query(
        `
        SELECT a.*, u.status AS user_status
        FROM admin_users a
        JOIN users u ON u.id = a.user_id
        WHERE a.id = $1
        FOR UPDATE OF a
        `,
        [ticket.adminId]
      );
      const admin = aRes.rows[0];
      if (!admin || !admin.is_active || admin.revoked_at || admin.user_status !== 'active') {
        await client.query('ROLLBACK');
        return res.status(403).json({ success: false, message: 'Administrator account inactive.' });
      }

      const secretBase32 = decryptTotpSecret(admin.totp_secret_enc, secrets.aesKey);
      const check = secretBase32 ? verifyTotpCode(secretBase32, req.body.totpCode, admin.totp_last_step) : { ok: false };
      if (!check.ok) {
        await writeAuditLog(client, {
          actorAdminId: admin.id,
          actorUserId: admin.user_id,
          actorRole: admin.admin_role,
          action: 'admin.login_totp_failed',
          entityType: 'admin_user',
          entityId: admin.id,
          targetRef: admin.email,
          outcome: 'denied',
          details: { ip: String(req.ip || '').slice(0, 64) }
        });
        await client.query('COMMIT');
        return res.status(401).json({ success: false, message: 'Invalid or already used authenticator code.' });
      }

      await client.query(`UPDATE admin_users SET totp_last_step = $2 WHERE id = $1`, [admin.id, check.matchedStep]);

      if (admin.admin_role === 'OWNER' && admin.owner_key_hash) {
        const nextTicket = signChallengeToken(
          { purpose: 'admin_login', adminId: admin.id, step: 'owner_key' },
          secrets.ticketKey,
          300
        );
        await client.query('COMMIT');
        res.setHeader('Cache-Control', 'no-store');
        return res.json({
          success: true,
          nextStep: 'owner_key',
          loginTicket: nextTicket
        });
      }

      const creds = await client.query(
        `SELECT COUNT(*)::INT AS cnt FROM admin_webauthn_credentials WHERE admin_user_id = $1 AND revoked_at IS NULL`,
        [admin.id]
      );
      if (Number(creds.rows[0]?.cnt || 0) > 0) {
        const nextTicket = signChallengeToken(
          { purpose: 'admin_login', adminId: admin.id, step: 'webauthn' },
          secrets.ticketKey,
          300
        );
        await client.query('COMMIT');
        res.setHeader('Cache-Control', 'no-store');
        return res.json({
          success: true,
          nextStep: 'webauthn',
          loginTicket: nextTicket
        });
      }

      return await finalizeAdminLogin(client, admin, req, res);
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

// 8. Admin login Step 3: Owner Security Key
router.post('/login/owner-key', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security configuration incomplete.' });

    const ticket = verifyChallengeToken(req.body.loginTicket, secrets.ticketKey, 'admin_login');
    if (!ticket || ticket.step !== 'owner_key') {
      return res.status(401).json({ success: false, message: 'Login challenge expired. Start again.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const aRes = await client.query(
        `
        SELECT a.*, u.status AS user_status
        FROM admin_users a
        JOIN users u ON u.id = a.user_id
        WHERE a.id = $1
        FOR UPDATE OF a
        `,
        [ticket.adminId]
      );
      const admin = aRes.rows[0];
      if (!admin || !admin.is_active || admin.revoked_at || admin.user_status !== 'active') {
        await client.query('ROLLBACK');
        return res.status(403).json({ success: false, message: 'Administrator account inactive.' });
      }

      const keyOk = await verifyOwnerKey(String(req.body.ownerKey || ''), admin.owner_key_hash, secrets.ownerKeyPepper);
      if (!keyOk) {
        await writeAuditLog(client, {
          actorAdminId: admin.id,
          actorUserId: admin.user_id,
          actorRole: admin.admin_role,
          action: 'admin.login_owner_key_failed',
          entityType: 'admin_user',
          entityId: admin.id,
          targetRef: admin.email,
          outcome: 'denied',
          details: { ip: String(req.ip || '').slice(0, 64) }
        });
        await createSecurityAlert(client, {
          severity: 'Critical',
          area: 'Auth',
          title: `Failed Owner Security Key verification (${admin.email})`,
          details: { email: admin.email, ip: String(req.ip || '').slice(0, 64) },
          targetUserId: admin.user_id
        });
        await client.query('COMMIT');
        return res.status(401).json({ success: false, message: 'Invalid Owner Security Key.' });
      }

      const creds = await client.query(
        `SELECT COUNT(*)::INT AS cnt FROM admin_webauthn_credentials WHERE admin_user_id = $1 AND revoked_at IS NULL`,
        [admin.id]
      );
      if (Number(creds.rows[0]?.cnt || 0) > 0) {
        const nextTicket = signChallengeToken(
          { purpose: 'admin_login', adminId: admin.id, step: 'webauthn' },
          secrets.ticketKey,
          300
        );
        await client.query('COMMIT');
        res.setHeader('Cache-Control', 'no-store');
        return res.json({
          success: true,
          nextStep: 'webauthn',
          loginTicket: nextTicket
        });
      }

      return await finalizeAdminLogin(client, admin, req, res);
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

// 9. Admin login Step 4 (WebAuthn Passkey / Biometrics)
router.post('/login/webauthn-options', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security configuration incomplete.' });

    const ticket = verifyChallengeToken(req.body.loginTicket, secrets.ticketKey, 'admin_login');
    if (!ticket || ticket.step !== 'webauthn') {
      return res.status(401).json({ success: false, message: 'WebAuthn login challenge expired.' });
    }

    const creds = await pool.query(
      `SELECT credential_id, transports FROM admin_webauthn_credentials WHERE admin_user_id = $1 AND revoked_at IS NULL`,
      [ticket.adminId]
    );
    if (!creds.rowCount) {
      return res.status(400).json({ success: false, message: 'No active WebAuthn credentials enrolled.' });
    }

    const challenge = randomBytes(32).toString('base64url');
    await pool.query(
      `
      INSERT INTO webauthn_challenges (challenge, admin_user_id, purpose, expires_at)
      VALUES ($1, $2, 'admin_login', NOW() + INTERVAL '5 minutes')
      `,
      [challenge, ticket.adminId]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      publicKey: {
        challenge,
        timeout: 60000,
        rpId: getEffectiveRpId(req),
        allowCredentials: creds.rows.map((c) => ({
          id: c.credential_id,
          type: 'public-key',
          transports: c.transports || []
        })),
        userVerification: 'preferred'
      }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/login/webauthn', authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security configuration incomplete.' });

    const ticket = verifyChallengeToken(req.body.loginTicket, secrets.ticketKey, 'admin_login');
    if (!ticket || ticket.step !== 'webauthn') {
      return res.status(401).json({ success: false, message: 'WebAuthn login challenge expired.' });
    }

    const assertion = req.body.assertion;
    const credId = String(assertion?.id || assertion?.rawId || '');
    if (!credId) {
      return res.status(400).json({ success: false, message: 'Missing WebAuthn assertion credential ID.' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const aRes = await client.query(
        `
        SELECT a.*, u.status AS user_status
        FROM admin_users a
        JOIN users u ON u.id = a.user_id
        WHERE a.id = $1
        FOR UPDATE OF a
        `,
        [ticket.adminId]
      );
      const admin = aRes.rows[0];
      if (!admin || !admin.is_active || admin.revoked_at || admin.user_status !== 'active') {
        await client.query('ROLLBACK');
        return res.status(403).json({ success: false, message: 'Administrator account inactive.' });
      }

      const credRes = await client.query(
        `
        SELECT id, credential_id, public_key_spki, algorithm, sign_count
        FROM admin_webauthn_credentials
        WHERE admin_user_id = $1 AND credential_id = $2 AND revoked_at IS NULL
        FOR UPDATE
        `,
        [admin.id, credId]
      );
      if (!credRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Unrecognized WebAuthn security key.' });
      }
      const storedCred = credRes.rows[0];

      const clientData = JSON.parse(
        Buffer.from(String(assertion?.response?.clientDataJSON || ''), 'base64url').toString('utf8')
      );
      const chRes = await client.query(
        `
        UPDATE webauthn_challenges
        SET used_at = NOW()
        WHERE challenge = $1
          AND admin_user_id = $2
          AND purpose = 'admin_login'
          AND used_at IS NULL
          AND expires_at > NOW()
        RETURNING challenge
        `,
        [String(clientData.challenge || ''), admin.id]
      );
      if (!chRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'WebAuthn challenge expired or already consumed.' });
      }

      const { newSignCount } = verifyWebAuthnAssertion({
        assertion,
        storedCredential: storedCred,
        expectedChallenge: chRes.rows[0].challenge,
        rpId: getEffectiveRpId(req),
        allowedOrigins: getAllowedWebAuthnOrigins(req)
      });

      await client.query(
        `UPDATE admin_webauthn_credentials SET sign_count = $2, last_used_at = NOW() WHERE id = $1`,
        [storedCred.id, newSignCount]
      );

      return await finalizeAdminLogin(client, admin, req, res);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      return res.status(401).json({ success: false, message: err.message || 'WebAuthn verification failed.' });
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

// 10. Current session inspection
router.get('/me', requireAdminAuth, async (req, res, next) => {
  try {
    const [settings, creds] = await Promise.all([
      getSecuritySettings(pool),
      pool.query(
        `
        SELECT id, label, algorithm, transports, last_used_at, created_at
        FROM admin_webauthn_credentials
        WHERE admin_user_id = $1 AND revoked_at IS NULL
        ORDER BY created_at DESC
        `,
        [req.admin.id]
      )
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      admin: {
        id: req.admin.id,
        userId: req.admin.userId,
        adminRole: req.admin.adminRole,
        email: req.admin.email,
        displayName: req.admin.displayName,
        totpEnabled: req.admin.totpEnabled,
        hasOwnerKey: req.admin.hasOwnerKey,
        stepUpActive: req.admin.stepUpActive,
        stepUpUntil: req.admin.stepUpUntil
      },
      permissions: ROLE_PERMS[req.admin.adminRole] || [],
      securitySettings: settings,
      webauthnCredentials: creds.rows
    });
  } catch (err) {
    next(err);
  }
});

// 11. Fresh step-up authentication for sensitive actions
router.post('/step-up', requireAdminAuth, authLimiter, async (req, res, next) => {
  try {
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security config incomplete.' });

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const aRes = await client.query(
        `SELECT * FROM admin_users WHERE id = $1 FOR UPDATE`,
        [req.admin.id]
      );
      const admin = aRes.rows[0];
      const secretBase32 = decryptTotpSecret(admin.totp_secret_enc, secrets.aesKey);
      const totpCheck = secretBase32 ? verifyTotpCode(secretBase32, req.body.totpCode, admin.totp_last_step) : { ok: false };
      if (!totpCheck.ok) {
        await writeAuditLog(client, {
          actorAdminId: admin.id,
          actorUserId: admin.user_id,
          actorRole: admin.admin_role,
          action: 'admin.step_up_failed',
          entityType: 'admin_session',
          entityId: req.admin.sessionId,
          targetRef: admin.email,
          outcome: 'denied',
          details: { reason: 'invalid_totp' }
        });
        await client.query('COMMIT');
        return res.status(401).json({ success: false, message: 'Invalid 6-digit authenticator code.' });
      }

      if (admin.admin_role === 'OWNER' && admin.owner_key_hash) {
        const keyOk = await verifyOwnerKey(String(req.body.ownerKey || ''), admin.owner_key_hash, secrets.ownerKeyPepper);
        if (!keyOk) {
          await writeAuditLog(client, {
            actorAdminId: admin.id,
            actorUserId: admin.user_id,
            actorRole: admin.admin_role,
            action: 'admin.step_up_failed',
            entityType: 'admin_session',
            entityId: req.admin.sessionId,
            targetRef: admin.email,
            outcome: 'denied',
            details: { reason: 'invalid_owner_key' }
          });
          await client.query('COMMIT');
          return res.status(401).json({ success: false, message: 'Owner Security Key verification failed.' });
        }
      }

      await client.query(`UPDATE admin_users SET totp_last_step = $2 WHERE id = $1`, [admin.id, totpCheck.matchedStep]);
      const upd = await client.query(
        `
        UPDATE admin_sessions
        SET step_up_until = NOW() + make_interval(mins => $2)
        WHERE id = $1
        RETURNING step_up_until
        `,
        [req.admin.sessionId, ADMIN_STEP_UP_MINUTES]
      );

      await writeAuditLog(client, {
        actorAdminId: admin.id,
        actorUserId: admin.user_id,
        actorRole: admin.admin_role,
        action: 'admin.step_up',
        entityType: 'admin_session',
        entityId: req.admin.sessionId,
        targetRef: admin.email
      });

      await client.query('COMMIT');
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        success: true,
        stepUpActive: true,
        stepUpUntil: upd.rows[0].step_up_until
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

// 12. Logout
router.post('/logout', async (req, res, next) => {
  try {
    const token = readCookie(req, ADMIN_COOKIE);
    if (token && /^[a-f0-9]{64}$/i.test(token)) {
      const rev = await pool.query(
        `
        UPDATE admin_sessions s
        SET revoked_at = NOW(), revoked_reason = 'logout'
        FROM admin_users a
        WHERE s.admin_user_id = a.id
          AND s.token_hash = $1
          AND s.revoked_at IS NULL
        RETURNING s.id, a.id AS admin_id, a.user_id, a.admin_role, a.email
        `,
        [hashToken(token)]
      );
      if (rev.rowCount) {
        const r = rev.rows[0];
        await writeAuditLog(pool, {
          actorAdminId: r.admin_id,
          actorUserId: r.user_id,
          actorRole: r.admin_role,
          action: 'admin.logout',
          entityType: 'admin_session',
          entityId: r.id,
          targetRef: r.email
        }).catch(() => {});
      }
    }
    clearAdminSessionCookie(req, res);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, message: 'Administrator logged out.' });
  } catch (err) {
    next(err);
  }
});

// 13. Session listing & revocation
router.get('/sessions', requireAdminAuth, async (req, res, next) => {
  try {
    const sessions = await pool.query(
      `
      SELECT id, device_info, step_up_until, expires_at, revoked_at, revoked_reason, last_seen_at, created_at,
             (id = $2) AS is_current
      FROM admin_sessions
      WHERE admin_user_id = $1
      ORDER BY created_at DESC
      LIMIT 25
      `,
      [req.admin.id, req.admin.sessionId]
    );
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, sessions: sessions.rows });
  } catch (err) {
    next(err);
  }
});

router.post('/sessions/:id/revoke', requireAdminAuth, async (req, res, next) => {
  try {
    const targetId = String(req.params.id || '').trim();
    const isOwner = req.admin.adminRole === 'OWNER';
    const upd = await pool.query(
      `
      UPDATE admin_sessions
      SET revoked_at = NOW(), revoked_reason = 'manual_revoke'
      WHERE id = $1
        AND revoked_at IS NULL
        AND ($2 OR admin_user_id = $3)
      RETURNING id, admin_user_id
      `,
      [targetId, isOwner, req.admin.id]
    );
    if (!upd.rowCount) {
      return res.status(404).json({ success: false, message: 'Active session not found.' });
    }
    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'admin.session_revoked',
      entityType: 'admin_session',
      entityId: targetId
    });
    res.json({ success: true, message: 'Session revoked.' });
  } catch (err) {
    next(err);
  }
});

// 14. Passphrase & Owner Key rotation
router.post('/change-passphrase', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    const currentPassphrase = String(req.body.currentPassphrase || '');
    const newPassphrase = String(req.body.newPassphrase || '');
    const passErr = validateAdminPassphrase(newPassphrase);
    if (passErr) return res.status(400).json({ success: false, message: passErr });

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const uRes = await client.query(`SELECT password_hash FROM users WHERE id = $1 FOR UPDATE`, [req.admin.userId]);
      if (!uRes.rowCount || !(await verifySecretScrypt(currentPassphrase, uRes.rows[0].password_hash))) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Current passphrase is incorrect.' });
      }
      const nextHash = await hashSecretScrypt(newPassphrase);
      await client.query(`UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, [req.admin.userId, nextHash]);
      await client.query(`UPDATE admin_users SET passphrase_changed_at = NOW(), updated_at = NOW() WHERE id = $1`, [req.admin.id]);
      await client.query(
        `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'passphrase_changed' WHERE admin_user_id = $1 AND id <> $2 AND revoked_at IS NULL`,
        [req.admin.id, req.admin.sessionId]
      );
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'admin.passphrase_changed',
        entityType: 'admin_user',
        entityId: req.admin.id,
        targetRef: req.admin.email
      });
      await client.query('COMMIT');
      res.json({ success: true, message: 'Admin passphrase updated and other sessions revoked.' });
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

router.post('/change-owner-key', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    if (req.admin.adminRole !== 'OWNER') {
      return res.status(403).json({ success: false, message: 'Only OWNER accounts hold an Owner Security Key.' });
    }
    const secrets = getAdminSecrets();
    if (!secrets) return res.status(503).json({ success: false, message: 'Server security config incomplete.' });

    const currentOwnerKey = String(req.body.currentOwnerKey || '');
    const newOwnerKey = String(req.body.newOwnerKey || '');
    const keyErr = validateOwnerKey(newOwnerKey);
    if (keyErr) return res.status(400).json({ success: false, message: keyErr });

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const aRes = await client.query(`SELECT owner_key_hash FROM admin_users WHERE id = $1 FOR UPDATE`, [req.admin.id]);
      if (!aRes.rowCount || !(await verifyOwnerKey(currentOwnerKey, aRes.rows[0].owner_key_hash, secrets.ownerKeyPepper))) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Current Owner Security Key is incorrect.' });
      }
      const nextHash = await hashOwnerKey(newOwnerKey, secrets.ownerKeyPepper);
      await client.query(
        `UPDATE admin_users SET owner_key_hash = $2, owner_key_changed_at = NOW(), updated_at = NOW() WHERE id = $1`,
        [req.admin.id, nextHash]
      );
      await client.query(
        `UPDATE admin_sessions SET revoked_at = NOW(), revoked_reason = 'owner_key_changed' WHERE admin_user_id = $1 AND id <> $2 AND revoked_at IS NULL`,
        [req.admin.id, req.admin.sessionId]
      );
      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'admin.owner_key_changed',
        entityType: 'admin_user',
        entityId: req.admin.id,
        targetRef: req.admin.email
      });
      await client.query('COMMIT');
      res.json({ success: true, message: 'Owner Security Key updated and other sessions revoked.' });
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

// 15. WebAuthn enrollment (passkeys / hardware security keys)
router.post('/webauthn/register/options', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    const challenge = randomBytes(32).toString('base64url');
    await pool.query(
      `
      INSERT INTO webauthn_challenges (challenge, admin_user_id, purpose, expires_at)
      VALUES ($1, $2, 'admin_register', NOW() + INTERVAL '5 minutes')
      `,
      [challenge, req.admin.id]
    );
    const existing = await pool.query(
      `SELECT credential_id FROM admin_webauthn_credentials WHERE admin_user_id = $1 AND revoked_at IS NULL`,
      [req.admin.id]
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      success: true,
      publicKey: {
        challenge,
        rp: {
          name: process.env.BEAST_RP_NAME || 'BEAST Owner Platform',
          id: getEffectiveRpId(req)
        },
        user: {
          id: Buffer.from(String(req.admin.id), 'utf8').toString('base64url'),
          name: req.admin.email,
          displayName: req.admin.displayName
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 }
        ],
        timeout: 60000,
        attestation: 'none',
        excludeCredentials: existing.rows.map((r) => ({ id: r.credential_id, type: 'public-key' })),
        authenticatorSelection: {
          residentKey: 'preferred',
          userVerification: 'preferred'
        }
      }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/webauthn/register/verify', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    const credential = req.body.credential;
    const label = String(req.body.label || 'Security Key').trim().slice(0, 80) || 'Security Key';
    const clientData = JSON.parse(
      Buffer.from(String(credential?.response?.clientDataJSON || ''), 'base64url').toString('utf8')
    );

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const chRes = await client.query(
        `
        UPDATE webauthn_challenges
        SET used_at = NOW()
        WHERE challenge = $1
          AND admin_user_id = $2
          AND purpose = 'admin_register'
          AND used_at IS NULL
          AND expires_at > NOW()
        RETURNING challenge
        `,
        [String(clientData.challenge || ''), req.admin.id]
      );
      if (!chRes.rowCount) {
        await client.query('ROLLBACK');
        return res.status(401).json({ success: false, message: 'Registration challenge expired or invalid.' });
      }

      const verified = verifyWebAuthnAttestation({
        credential,
        expectedChallenge: chRes.rows[0].challenge,
        rpId: getEffectiveRpId(req),
        allowedOrigins: getAllowedWebAuthnOrigins(req)
      });

      const ins = await client.query(
        `
        INSERT INTO admin_webauthn_credentials (
          admin_user_id, credential_id, public_key_spki, algorithm, sign_count, transports, label
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING id, label, algorithm, created_at
        `,
        [
          req.admin.id,
          verified.credentialId,
          verified.publicKeySpki,
          verified.algorithm,
          verified.signCount,
          verified.transports,
          label
        ]
      );

      await writeAuditLog(client, {
        actorAdminId: req.admin.id,
        actorUserId: req.admin.userId,
        actorRole: req.admin.adminRole,
        action: 'admin.webauthn_enrolled',
        entityType: 'admin_webauthn',
        entityId: ins.rows[0].id,
        targetRef: label
      });

      await client.query('COMMIT');
      res.status(201).json({ success: true, credential: ins.rows[0] });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      return res.status(400).json({ success: false, message: err.message || 'WebAuthn registration failed.' });
    } finally {
      client.release();
    }
  } catch (err) {
    next(err);
  }
});

router.delete('/webauthn/:id', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    const credId = String(req.params.id || '').trim();
    const upd = await pool.query(
      `
      UPDATE admin_webauthn_credentials
      SET revoked_at = NOW()
      WHERE id = $1 AND admin_user_id = $2 AND revoked_at IS NULL
      RETURNING id, label
      `,
      [credId, req.admin.id]
    );
    if (!upd.rowCount) {
      return res.status(404).json({ success: false, message: 'Credential not found.' });
    }
    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'admin.webauthn_revoked',
      entityType: 'admin_webauthn',
      entityId: credId,
      targetRef: upd.rows[0].label
    });
    res.json({ success: true, message: 'Security key removed.' });
  } catch (err) {
    next(err);
  }
});

// 16. Staff Invite Creation (OWNER + step-up + reason)
router.post('/invites', requireAdminAuth, requireStepUp, async (req, res, next) => {
  try {
    if (req.admin.adminRole !== 'OWNER') {
      return res.status(403).json({ success: false, message: 'Only OWNER may create administrator invites.' });
    }

    const email = normalizeEmail(req.body.email);
    const displayName = String(req.body.displayName || '').trim().replace(/\s+/g, ' ');
    const adminRole = String(req.body.adminRole || '').trim().toUpperCase();
    const reason = requireReason(req.body.reason, 8);

    if (!email) return res.status(400).json({ success: false, message: 'Enter a valid invitee email.' });
    if (displayName.length < 3 || displayName.length > 120) {
      return res.status(400).json({ success: false, message: 'Display name must be 3–120 characters.' });
    }
    if (!ADMIN_ROLES.includes(adminRole)) {
      return res.status(400).json({ success: false, message: `Role must be one of: ${ADMIN_ROLES.join(', ')}.` });
    }
    if (!reason) {
      return res.status(400).json({ success: false, message: 'A justification reason (minimum 8 characters) is required.' });
    }

    const existing = await pool.query(`SELECT id FROM admin_users WHERE LOWER(email) = LOWER($1) AND revoked_at IS NULL`, [email]);
    if (existing.rowCount) {
      return res.status(409).json({ success: false, message: 'An active administrator with this email already exists.' });
    }

    const rawInviteToken = randomBytes(24).toString('hex');
    const tokenHash = hashToken(rawInviteToken);

    const ins = await pool.query(
      `
      INSERT INTO admin_invites (email, display_name, admin_role, token_hash, invited_by, expires_at)
      VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '48 hours')
      RETURNING id, email, display_name, admin_role, expires_at
      `,
      [email, displayName, adminRole, tokenHash, req.admin.id]
    );

    await writeAuditLog(pool, {
      actorAdminId: req.admin.id,
      actorUserId: req.admin.userId,
      actorRole: req.admin.adminRole,
      action: 'admin.invite_created',
      entityType: 'admin_invite',
      entityId: ins.rows[0].id,
      targetType: 'admin_invite',
      targetRef: `${email} (${adminRole})`,
      reason,
      details: { email, adminRole }
    });

    res.setHeader('Cache-Control', 'no-store');
    res.status(201).json({
      success: true,
      invite: ins.rows[0],
      inviteToken: rawInviteToken,
      inviteUrlPath: `/owner/?invite=${rawInviteToken}`
    });
  } catch (err) {
    next(err);
  }
});

export default router;
