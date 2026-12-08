import { createHash, randomBytes } from 'node:crypto';

const GENESIS_HASH = '0'.repeat(64);
const AUDIT_LOCK_KEY = 420091847;

const SENSITIVE_KEY_RE =
  /(pin|password|passphrase|secret|token|cookie|authorization|ownerkey|owner_key|totp|privatekey|spki|id_number|nationalid|national_id)/i;

export function redactDetails(value, depth = 0) {
  if (depth > 4) return '[REDACTED_DEPTH]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value.slice(0, 400);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => redactDetails(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactDetails(v, depth + 1);
      }
    }
    return out;
  }
  return String(value).slice(0, 120);
}

export function computeAuditEntryHash({
  chainSeq,
  prevHash,
  actorUserId,
  actorAdminId,
  actorRole,
  action,
  entityType,
  entityId,
  targetType,
  targetRef,
  reason,
  outcome,
  approvalRequestId,
  detailsJson
}) {
  const canonical = JSON.stringify([
    Number(chainSeq),
    String(prevHash || GENESIS_HASH),
    actorUserId || null,
    actorAdminId || null,
    actorRole || null,
    String(action || ''),
    entityType || null,
    entityId || null,
    targetType || null,
    targetRef || null,
    reason || null,
    String(outcome || 'ok'),
    approvalRequestId || null,
    detailsJson || '{}'
  ]);
  return createHash('sha256').update(canonical).digest('hex');
}

export async function writeAuditLog(
  dbClient,
  {
    actorUserId = null,
    actorAdminId = null,
    actorRole = null,
    action,
    entityType = 'system',
    entityId = null,
    targetType = null,
    targetRef = null,
    reason = null,
    outcome = 'ok',
    approvalRequestId = null,
    details = {}
  }
) {
  const safeDetails = redactDetails(details || {});
  const safeReason = reason
    ? String(reason).replace(/[\x00-\x1f]/g, ' ').trim().slice(0, 400)
    : null;
  const safeTargetRef = targetRef
    ? String(targetRef).slice(0, 120)
    : (entityId ? String(entityId).slice(0, 120) : null);

  // The database trigger owns sequence allocation and hash generation.
  // Return the exact values written by PostgreSQL, not locally calculated hashes.
  const result = await dbClient.query(
    `
      INSERT INTO audit_logs (
        actor_user_id,
        actor_admin_id,
        actor_role,
        action,
        entity_type,
        entity_id,
        target_type,
        target_ref,
        reason,
        outcome,
        approval_request_id,
        details
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
      RETURNING chain_seq, prev_hash, entry_hash
    `,
    [
      actorUserId,
      actorAdminId,
      actorRole,
      String(action || ''),
      entityType,
      entityId,
      targetType,
      safeTargetRef,
      safeReason,
      String(outcome || 'ok'),
      approvalRequestId,
      JSON.stringify(safeDetails)
    ]
  );

  const row = result.rows[0];
  if (!row) {
    throw new Error('Audit log insert did not return its database-generated chain values.');
  }

  return {
    chainSeq: Number(row.chain_seq),
    prevHash: row.prev_hash,
    entryHash: row.entry_hash
  };
}

export async function verifyAuditChain(dbClient, _limit = 2000) {
  // PostgreSQL verifies the complete immutable chain. The legacy limit argument
  // is accepted for API compatibility but is intentionally not used to truncate verification.
  const result = await dbClient.query(`
    SELECT
      public.verify_audit_log_chain() AS valid,
      COUNT(*)::int AS checked,
      (
        SELECT entry_hash
        FROM audit_logs
        WHERE chain_seq IS NOT NULL
        ORDER BY chain_seq DESC
        LIMIT 1
      ) AS "headHash"
    FROM audit_logs
  `);

  const row = result.rows[0] || {};
  const valid = row.valid === true;

  return {
    valid,
    checked: Number(row.checked || 0),
    headHash: row.headHash || null,
    brokenSeq: null,
    reason: valid ? null : 'Database audit-chain verification failed'
  };
}

export async function createSecurityAlert(
  dbClient,
  { severity = 'Medium', area = 'Security', title, details = {}, actorUserId = null, targetUserId = null }
) {
  const alertRef = 'ALT-' + randomBytes(4).toString('hex').toUpperCase();
  const safeDetails = redactDetails(details || {});
  const allowedSev = ['Low', 'Medium', 'High', 'Critical'].includes(severity) ? severity : 'Medium';

  const res = await dbClient.query(
    `
    INSERT INTO security_alerts (
      alert_ref, severity, area, title, details, actor_user_id, target_user_id, status
    )
    VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, 'open')
    RETURNING id, alert_ref, severity, area, title, status, created_at
    `,
    [
      alertRef,
      allowedSev,
      String(area || 'Security').slice(0, 40),
      String(title || 'Security event').slice(0, 200),
      JSON.stringify(safeDetails),
      actorUserId,
      targetUserId
    ]
  );

  return res.rows[0];
}
