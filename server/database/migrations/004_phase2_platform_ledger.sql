-- BEAST MONEY TRANSFER — Migration 004: Phase 2 Controlled-Test Ledger, Admin RBAC, Dual Approval & Audit Chain
-- Target path in repository: server/database/migrations/004_phase2_platform_ledger.sql
-- Safety: Strictly additive and idempotent. Does NOT modify 001_financial_core.sql, 002_accounting_integrity.sql, or 003_customer_auth.sql.
-- Execution: Review on Neon PostgreSQL before running manually. Never auto-run blindly.

BEGIN;

-- 1. Preflight check: verify schema.sql, 001_financial_core.sql, and 003_customer_auth.sql prerequisites exist.
DO $$
DECLARE
    missing_tables TEXT[];
BEGIN
    SELECT ARRAY_AGG(t)
    INTO missing_tables
    FROM UNNEST(ARRAY[
        'countries',
        'users',
        'wallets',
        'transfers',
        'ledger_entries',
        'audit_logs',
        'schema_migrations',
        'currencies',
        'ledger_accounts',
        'journal_transactions',
        'journal_postings',
        'idempotency_requests',
        'refresh_tokens'
    ]) AS t
    WHERE to_regclass('public.' || t) IS NULL;

    IF missing_tables IS NOT NULL THEN
        RAISE EXCEPTION
            'Migration 004 aborted: missing prerequisite table(s): %. Apply schema.sql, 001_financial_core.sql, and 003_customer_auth.sql first.',
            ARRAY_TO_STRING(missing_tables, ', ');
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'users'
          AND column_name = 'beast_number'
    ) THEN
        RAISE EXCEPTION
            'Migration 004 aborted: users.beast_number is missing. Apply 003_customer_auth.sql first.';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'wallets'
          AND column_name = 'ledger_account_id'
    ) THEN
        RAISE EXCEPTION
            'Migration 004 aborted: wallets.ledger_account_id is missing. Apply 001_financial_core.sql first.';
    END IF;
END $$;

-- 2. Ensure every existing active customer wallet has a linked customer_wallet ledger_account.
INSERT INTO public.ledger_accounts (account_code, account_type, user_id, currency_code, status)
SELECT
    'WALLET-' || w.id::TEXT,
    'customer_wallet',
    w.user_id,
    w.currency_code,
    CASE WHEN w.status = 'closed' THEN 'closed' ELSE 'active' END
FROM public.wallets w
JOIN public.currencies c ON c.currency_code = w.currency_code
WHERE w.ledger_account_id IS NULL
ON CONFLICT (account_code) DO NOTHING;

UPDATE public.wallets w
SET ledger_account_id = a.id
FROM public.ledger_accounts a
WHERE a.account_code = 'WALLET-' || w.id::TEXT
  AND w.ledger_account_id IS NULL;

-- 3. Seed one simulated treasury ledger account per currency (non-customer account_type = 'treasury', user_id IS NULL).
INSERT INTO public.ledger_accounts (account_code, account_type, user_id, currency_code, status)
SELECT
    'SIM-TREASURY-' || c.currency_code,
    'treasury',
    NULL,
    c.currency_code,
    'active'
FROM public.currencies c
WHERE c.active = TRUE
ON CONFLICT (account_code) DO NOTHING;

-- 4. Additive metadata columns on public.transfers for simulated Phase 2 transfers & ledger linkage.
ALTER TABLE public.transfers
    ADD COLUMN IF NOT EXISTS sender_user_id UUID REFERENCES public.users(id),
    ADD COLUMN IF NOT EXISTS receiver_user_id UUID REFERENCES public.users(id),
    ADD COLUMN IF NOT EXISTS transfer_type VARCHAR(40) NOT NULL DEFAULT 'simulated_p2p',
    ADD COLUMN IF NOT EXISTS environment VARCHAR(30) NOT NULL DEFAULT 'simulated_test',
    ADD COLUMN IF NOT EXISTS journal_transaction_id UUID REFERENCES public.journal_transactions(id),
    ADD COLUMN IF NOT EXISTS reversed_by_journal_id UUID REFERENCES public.journal_transactions(id),
    ADD COLUMN IF NOT EXISTS initiated_by_admin_id UUID REFERENCES public.users(id),
    ADD COLUMN IF NOT EXISTS note VARCHAR(200);

CREATE INDEX IF NOT EXISTS idx_transfers_sender_user ON public.transfers (sender_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_receiver_user ON public.transfers (receiver_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON public.transfers (created_at DESC);

-- 5. Dedicated admin_users table (separates fine-grained Phase 2 RBAC roles from schema.sql's users.role check constraint).
CREATE TABLE IF NOT EXISTS public.admin_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID UNIQUE NOT NULL REFERENCES public.users(id),
    admin_role VARCHAR(20) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    display_name VARCHAR(150) NOT NULL,
    totp_secret_enc TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    owner_key_hash TEXT,
    passphrase_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    owner_key_changed_at TIMESTAMPTZ,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES public.admin_users(id),
    created_by UUID REFERENCES public.admin_users(id),
    last_login_at TIMESTAMPTZ,
    last_login_ip VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (admin_role IN ('OWNER', 'FINANCE', 'COMPLIANCE', 'SUPPORT', 'DEVELOPER')),
    CHECK (failed_login_attempts >= 0)
);

-- 6. Separate admin sessions table (never shared with customer refresh_tokens).
CREATE TABLE IF NOT EXISTS public.admin_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_user_id UUID NOT NULL REFERENCES public.admin_users(id),
    token_hash CHAR(64) UNIQUE NOT NULL,
    device_info JSONB NOT NULL DEFAULT '{}'::jsonb,
    step_up_until TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_reason VARCHAR(200),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON public.admin_sessions (admin_user_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON public.admin_sessions (expires_at);

-- 7. Hashed one-time staff onboarding invites (no hardcoded admin passwords).
CREATE TABLE IF NOT EXISTS public.admin_invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL,
    display_name VARCHAR(150) NOT NULL,
    admin_role VARCHAR(20) NOT NULL,
    token_hash CHAR(64) UNIQUE NOT NULL,
    invited_by UUID REFERENCES public.admin_users(id),
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (admin_role IN ('OWNER', 'FINANCE', 'COMPLIANCE', 'SUPPORT', 'DEVELOPER'))
);

-- 8. Server-backed WebAuthn credentials & short-lived challenges for hardware keys / platform biometrics.
CREATE TABLE IF NOT EXISTS public.admin_webauthn_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_user_id UUID NOT NULL REFERENCES public.admin_users(id),
    credential_id TEXT UNIQUE NOT NULL,
    public_key_spki TEXT NOT NULL,
    algorithm INTEGER NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    label VARCHAR(100) NOT NULL DEFAULT 'Security Key',
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.webauthn_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    challenge TEXT UNIQUE NOT NULL,
    admin_user_id UUID REFERENCES public.admin_users(id),
    purpose VARCHAR(40) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Dual-approval / maker-checker workflow table.
CREATE TABLE IF NOT EXISTS public.approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_ref VARCHAR(40) UNIQUE NOT NULL,
    action_type VARCHAR(50) NOT NULL,
    target_type VARCHAR(40) NOT NULL,
    target_id TEXT,
    currency_code CHAR(3) REFERENCES public.currencies(currency_code),
    amount_minor BIGINT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    reason TEXT NOT NULL,
    initiator_admin_id UUID NOT NULL REFERENCES public.admin_users(id),
    approver_admin_id UUID REFERENCES public.admin_users(id),
    approval_reason TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    idempotency_key VARCHAR(150),
    result_journal_id UUID REFERENCES public.journal_transactions(id),
    result_transfer_id UUID REFERENCES public.transfers(id),
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (action_type IN (
        'simulated_funding',
        'transaction_reversal',
        'admin_role_change',
        'security_setting_change',
        'emergency_control',
        'account_action'
    )),
    CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'cancelled', 'failed')),
    CHECK (amount_minor IS NULL OR amount_minor > 0),
    CHECK (approver_admin_id IS NULL OR approver_admin_id <> initiator_admin_id)
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON public.approval_requests (status, created_at DESC);

-- 10. Simulated funding history table (links customer wallet credit -> initiator/approver -> journal transaction).
CREATE TABLE IF NOT EXISTS public.funding_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference VARCHAR(40) UNIQUE NOT NULL,
    target_user_id UUID NOT NULL REFERENCES public.users(id),
    target_wallet_id UUID NOT NULL REFERENCES public.wallets(id),
    currency_code CHAR(3) NOT NULL REFERENCES public.currencies(currency_code),
    amount_minor BIGINT NOT NULL,
    environment VARCHAR(30) NOT NULL DEFAULT 'simulated_test',
    reason TEXT NOT NULL,
    initiator_admin_id UUID NOT NULL REFERENCES public.admin_users(id),
    approver_admin_id UUID REFERENCES public.admin_users(id),
    approval_request_id UUID REFERENCES public.approval_requests(id),
    journal_transaction_id UUID NOT NULL REFERENCES public.journal_transactions(id),
    idempotency_key VARCHAR(150),
    status VARCHAR(20) NOT NULL DEFAULT 'executed',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (amount_minor > 0),
    CHECK (environment = 'simulated_test'),
    CHECK (status IN ('executed', 'reversed'))
);

CREATE INDEX IF NOT EXISTS idx_funding_requests_user ON public.funding_requests (target_user_id, created_at DESC);

-- 11. Security & fraud alerts table.
CREATE TABLE IF NOT EXISTS public.security_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_ref VARCHAR(40) UNIQUE NOT NULL,
    severity VARCHAR(16) NOT NULL,
    area VARCHAR(40) NOT NULL,
    title VARCHAR(200) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    actor_user_id UUID REFERENCES public.users(id),
    target_user_id UUID REFERENCES public.users(id),
    status VARCHAR(20) NOT NULL DEFAULT 'open',
    resolved_by UUID REFERENCES public.admin_users(id),
    resolution_note TEXT,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    CHECK (status IN ('open', 'ack', 'resolved'))
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_status ON public.security_alerts (status, created_at DESC);

-- 12. Platform security & test-environment control settings (singleton row id = 1).
CREATE TABLE IF NOT EXISTS public.security_settings (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    environment_mode VARCHAR(30) NOT NULL DEFAULT 'simulated_test',
    pause_transfers BOOLEAN NOT NULL DEFAULT FALSE,
    pause_funding BOOLEAN NOT NULL DEFAULT FALSE,
    emergency_lockdown BOOLEAN NOT NULL DEFAULT FALSE,
    test_funding_max_single_kes_eq INTEGER NOT NULL DEFAULT 100000,
    test_funding_daily_kes_eq INTEGER NOT NULL DEFAULT 500000,
    dual_approval_kes_eq INTEGER NOT NULL DEFAULT 50000,
    p2p_max_single_kes_eq INTEGER NOT NULL DEFAULT 150000,
    admin_idle_minutes INTEGER NOT NULL DEFAULT 5,
    updated_by UUID REFERENCES public.admin_users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (id = 1),
    CHECK (environment_mode = 'simulated_test'),
    CHECK (test_funding_max_single_kes_eq >= 100),
    CHECK (test_funding_daily_kes_eq >= test_funding_max_single_kes_eq),
    CHECK (dual_approval_kes_eq >= 100),
    CHECK (p2p_max_single_kes_eq >= 100),
    CHECK (admin_idle_minutes BETWEEN 2 AND 30)
);

INSERT INTO public.security_settings (id) VALUES (1)
ON CONFLICT (id) DO NOTHING;

-- 13. Hash-chained, append-only immutability enhancements on public.audit_logs.
CREATE SEQUENCE IF NOT EXISTS public.audit_chain_seq
    AS BIGINT
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER TABLE public.audit_logs
    ADD COLUMN IF NOT EXISTS actor_admin_id UUID REFERENCES public.admin_users(id),
    ADD COLUMN IF NOT EXISTS actor_role VARCHAR(30),
    ADD COLUMN IF NOT EXISTS target_type VARCHAR(50),
    ADD COLUMN IF NOT EXISTS target_ref VARCHAR(120),
    ADD COLUMN IF NOT EXISTS reason TEXT,
    ADD COLUMN IF NOT EXISTS outcome VARCHAR(20) NOT NULL DEFAULT 'ok',
    ADD COLUMN IF NOT EXISTS approval_request_id UUID REFERENCES public.approval_requests(id),
    ADD COLUMN IF NOT EXISTS chain_seq BIGINT,
    ADD COLUMN IF NOT EXISTS prev_hash CHAR(64),
    ADD COLUMN IF NOT EXISTS entry_hash CHAR(64);

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_logs_chain_seq
    ON public.audit_logs (chain_seq)
    WHERE chain_seq IS NOT NULL;

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are append-only and immutable';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON public.audit_logs
FOR EACH ROW
EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- 14. Record migration completion.
INSERT INTO public.schema_migrations (migration_name)
VALUES ('004_phase2_platform_ledger.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
