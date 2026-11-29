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
  const detailsJson = JSON.stringify(safeDetails);
  const safeReason = reason ? String(reason).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 400) : null;
  const safeTargetRef = targetRef ? String(targetRef).slice(0, 120) : (entityId ? String(entityId).slice(0, 120) : null);

  await dbClient.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_KEY]);

  const prevRes = await dbClient.query(`
    SELECT entry_hash
    FROM audit_logs
    WHERE entry_hash IS NOT NULL
    ORDER BY chain_seq DESC NULLS LAST, created_at DESC
    LIMIT 1
  `);
  const prevHash = prevRes.rowCount ? prevRes.rows[0].entry_hash : GENESIS_HASH;

  const seqRes = await dbClient.query(`SELECT nextval('public.audit_chain_seq') AS seq`);
  const chainSeq = Number(seqRes.rows[0].seq);

  const entryHash = computeAuditEntryHash({
    chainSeq,
    prevHash,
    actorUserId,
    actorAdminId,
    actorRole,
    action,
    entityType,
    entityId,
    targetType: targetType || entityType,
    targetRef: safeTargetRef,
    reason: safeReason,
    outcome,
    approvalRequestId,
    detailsJson
  });

  await dbClient.query(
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
      details,
      chain_seq,
      prev_hash,
      entry_hash
    )
    VALUES (
      $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15
    )
    `,
    [
      actorUserId,
      actorAdminId,
      actorRole,
      String(action).slice(0, 100),
      entityType ? String(entityType).slice(0, 80) : null,
      entityId,
      targetType ? String(targetType).slice(0, 50) : (entityType ? String(entityType).slice(0, 50) : null),
      safeTargetRef,
      safeReason,
      String(outcome || 'ok').slice(0, 20),
      approvalRequestId,
      detailsJson,
      chainSeq,
      prevHash,
      entryHash
    ]
  );

  return { chainSeq, prevHash, entryHash };
}

export async function verifyAuditChain(dbClient, limit = 1000) {
  const safeLimit = Math.max(1, Math.min(5000, Number(limit) || 1000));
  const res = await dbClient.query(
    `
    SELECT id, actor_user_id, actor_admin_id, actor_role, action, entity_type, entity_id,
           target_type, target_ref, reason, outcome, approval_request_id, details,
           chain_seq, prev_hash, entry_hash, created_at
    FROM audit_logs
    WHERE chain_seq IS NOT NULL AND entry_hash IS NOT NULL
    ORDER BY chain_seq ASC
    LIMIT $1
    `,
    [safeLimit]
  );

  let expectedPrev = GENESIS_HASH;
  let checked = 0;

  for (const row of res.rows) {
    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        checked,
        brokenSeq: Number(row.chain_seq),
        reason: 'prev_hash link mismatch'
      };
    }
    const recomputed = computeAuditEntryHash({
      chainSeq: row.chain_seq,
      prevHash: row.prev_hash,
      actorUserId: row.actor_user_id,
      actorAdminId: row.actor_admin_id,
      actorRole: row.actor_role,
      action: row.action,
      entityType: row.entity_type,
      entityId: row.entity_id,
      targetType: row.target_type,
      targetRef: row.target_ref,
      reason: row.reason,
      outcome: row.outcome,
      approvalRequestId: row.approval_request_id,
      detailsJson: JSON.stringify(row.details || {})
    });
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        checked,
        brokenSeq: Number(row.chain_seq),
        reason: 'entry_hash digest mismatch'
      };
    }
    expectedPrev = row.entry_hash;
    checked += 1;
  }

  return {
    valid: true,
    checked,
    headHash: expectedPrev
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
