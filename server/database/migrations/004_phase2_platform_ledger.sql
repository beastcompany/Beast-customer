-- BEAST MONEY TRANSFER — Migration 004: Phase 2 Controlled-Test Ledger, Admin RBAC, Dual Approval & Audit Chain
-- Target path in repository: server/database/migrations/004_phase2_platform_ledger.sql
-- Corrected review candidate. Additive to existing customer/financial records.
-- Requires 001, corrected 002, and corrected 003 to be applied and recorded first.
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
            'Migration 004 aborted: missing prerequisite table(s): %. Apply schema.sql and migrations 001, 002, and 003 first.',
            ARRAY_TO_STRING(missing_tables, ', ');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.schema_migrations WHERE migration_name = '002_accounting_integrity.sql') THEN
        RAISE EXCEPTION 'Migration 004 aborted: 002_accounting_integrity.sql is not recorded as applied.';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.schema_migrations WHERE migration_name = '003_customer_auth.sql') THEN
        RAISE EXCEPTION 'Migration 004 aborted: 003_customer_auth.sql is not recorded as applied.';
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

-- 2. Migration 002 owns wallet-ledger repair and NOT NULL enforcement.
-- Migration 004 only verifies that the invariant still holds; it does not
-- attempt a second backfill after the invariant has been made mandatory.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        LEFT JOIN public.ledger_accounts a ON a.id = w.ledger_account_id
        WHERE w.ledger_account_id IS NULL
           OR a.id IS NULL
           OR a.account_type <> 'customer_wallet'
           OR a.user_id IS DISTINCT FROM w.user_id
           OR a.currency_code IS DISTINCT FROM w.currency_code
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: wallet-ledger links are missing or mismatched after migration 002';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        LEFT JOIN public.currencies c ON c.currency_code = w.currency_code
        WHERE c.currency_code IS NULL
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: a wallet uses an unsupported currency';
    END IF;
END $$;

-- 3. Seed one simulated treasury ledger account per currency. Abort rather
-- than accepting an existing account_code with a different identity.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.currencies c
        JOIN public.ledger_accounts a
          ON a.account_code = 'SIM-TREASURY-' || c.currency_code
        WHERE a.account_type <> 'treasury'
           OR a.user_id IS NOT NULL
           OR a.currency_code IS DISTINCT FROM c.currency_code
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: simulated treasury account-code collision';
    END IF;
END $$;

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
    ADD COLUMN IF NOT EXISTS initiated_by_admin_id UUID,
    ADD COLUMN IF NOT EXISTS note VARCHAR(200);

-- Backfill actor identity from the authoritative wallet records.
UPDATE public.transfers t
SET sender_user_id = w.user_id
FROM public.wallets w
WHERE t.sender_wallet_id = w.id
  AND t.sender_user_id IS NULL;

UPDATE public.transfers t
SET receiver_user_id = w.user_id
FROM public.wallets w
WHERE t.receiver_wallet_id = w.id
  AND t.receiver_user_id IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.transfers t
        JOIN public.wallets sw ON sw.id = t.sender_wallet_id
        JOIN public.wallets rw ON rw.id = t.receiver_wallet_id
        WHERE (t.sender_user_id IS NOT NULL AND t.sender_user_id IS DISTINCT FROM sw.user_id)
           OR (t.receiver_user_id IS NOT NULL AND t.receiver_user_id IS DISTINCT FROM rw.user_id)
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: transfer user identity does not match its wallet';
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.transfers'::regclass
          AND conname = 'transfers_simulated_environment_only'
    ) THEN
        ALTER TABLE public.transfers
            ADD CONSTRAINT transfers_simulated_environment_only
            CHECK (environment = 'simulated_test');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_transfers_sender_user ON public.transfers (sender_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_receiver_user ON public.transfers (receiver_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON public.transfers (created_at DESC);

-- A transfer reversal must reference the exact completed transfer and its
-- original posted journal. The backend records reversedTransferId in metadata.
CREATE UNIQUE INDEX IF NOT EXISTS uq_transfers_reversed_by_journal
    ON public.transfers (reversed_by_journal_id)
    WHERE reversed_by_journal_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.validate_transfer_reversal_link()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_original_status VARCHAR(20);
    v_original_currency CHAR(3);
    v_reversal_status VARCHAR(20);
    v_reversal_type VARCHAR(40);
    v_reversal_currency CHAR(3);
    v_metadata JSONB;
    v_sender_ledger UUID;
    v_receiver_ledger UUID;
    v_original_sender_debit NUMERIC;
    v_original_receiver_credit NUMERIC;
    v_reversal_receiver_debit NUMERIC;
    v_reversal_sender_credit NUMERIC;
    v_reversal_total_debits NUMERIC;
    v_reversal_total_credits NUMERIC;
    v_original_journal UUID;
BEGIN
    IF NEW.status = 'reversed' OR NEW.reversed_by_journal_id IS NOT NULL THEN
        IF NEW.status <> 'reversed'
           OR NEW.reversed_by_journal_id IS NULL
           OR OLD.status <> 'completed'
           OR OLD.reversed_by_journal_id IS NOT NULL THEN
            RAISE EXCEPTION 'Transfer reversal must transition once from completed to reversed with a journal';
        END IF;

        IF OLD.journal_transaction_id IS NULL THEN
            RAISE EXCEPTION 'Transfer reversal requires the original transfer journal link';
        END IF;

        SELECT j.status, j.currency_code
          INTO v_original_status, v_original_currency
        FROM public.journal_transactions j
        WHERE j.id = OLD.journal_transaction_id
        FOR UPDATE;

        IF NOT FOUND OR v_original_status <> 'posted'
           OR v_original_currency IS DISTINCT FROM NEW.currency_code THEN
            RAISE EXCEPTION 'Original transfer journal is missing, unposted, or has a different currency';
        END IF;

        SELECT sw.ledger_account_id, rw.ledger_account_id
          INTO v_sender_ledger, v_receiver_ledger
        FROM public.wallets sw
        JOIN public.wallets rw ON rw.id = NEW.receiver_wallet_id
        WHERE sw.id = NEW.sender_wallet_id
        FOR UPDATE OF sw, rw;

        IF NOT FOUND OR v_sender_ledger IS NULL OR v_receiver_ledger IS NULL THEN
            RAISE EXCEPTION 'Transfer reversal wallet ledger accounts are missing';
        END IF;

        SELECT COALESCE(SUM(p.amount_minor) FILTER (
                   WHERE p.entry_side = 'debit' AND p.ledger_account_id = v_sender_ledger
               ), 0),
               COALESCE(SUM(p.amount_minor) FILTER (
                   WHERE p.entry_side = 'credit' AND p.ledger_account_id = v_receiver_ledger
               ), 0)
          INTO v_original_sender_debit, v_original_receiver_credit
        FROM public.journal_postings p
        WHERE p.journal_transaction_id = OLD.journal_transaction_id;

        -- Sender debit may include a separately posted transfer fee; the
        -- receiver credit is the principal amount that this backend reverses.
        IF v_original_receiver_credit <= 0
           OR v_original_sender_debit < v_original_receiver_credit THEN
            RAISE EXCEPTION 'Original journal does not contain the expected sender debit and receiver principal credit';
        END IF;

        SELECT j.status, j.transaction_type, j.currency_code, j.metadata
          INTO v_reversal_status, v_reversal_type, v_reversal_currency, v_metadata
        FROM public.journal_transactions j
        WHERE j.id = NEW.reversed_by_journal_id
        FOR UPDATE;

        IF NOT FOUND
           OR v_reversal_status <> 'posted'
           OR v_reversal_type <> 'simulated_reversal'
           OR v_reversal_currency IS DISTINCT FROM NEW.currency_code
           OR v_metadata->>'reversedTransferId' IS DISTINCT FROM NEW.id::TEXT
           OR v_metadata->>'reversedTransferRef' IS DISTINCT FROM NEW.reference THEN
            RAISE EXCEPTION 'Reversal journal does not identify this exact transfer or is not a posted simulated reversal';
        END IF;

        SELECT COALESCE(SUM(p.amount_minor) FILTER (
                   WHERE p.entry_side = 'debit' AND p.ledger_account_id = v_receiver_ledger
               ), 0),
               COALESCE(SUM(p.amount_minor) FILTER (
                   WHERE p.entry_side = 'credit' AND p.ledger_account_id = v_sender_ledger
               ), 0),
               COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'debit'), 0),
               COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'credit'), 0)
          INTO v_reversal_receiver_debit, v_reversal_sender_credit,
               v_reversal_total_debits, v_reversal_total_credits
        FROM public.journal_postings p
        WHERE p.journal_transaction_id = NEW.reversed_by_journal_id;

        IF v_reversal_receiver_debit <= 0
           OR v_reversal_receiver_debit IS DISTINCT FROM v_reversal_sender_credit
           OR v_reversal_receiver_debit IS DISTINCT FROM v_original_receiver_credit
           OR v_reversal_total_debits IS DISTINCT FROM v_reversal_receiver_debit
           OR v_reversal_total_credits IS DISTINCT FROM v_reversal_receiver_debit THEN
            RAISE EXCEPTION 'Reversal journal must exactly reverse the original transfer principal between its receiver and sender wallets';
        END IF;
    ELSIF OLD.status = 'reversed' AND NEW.status <> 'reversed' THEN
        RAISE EXCEPTION 'A reversed transfer cannot be reopened';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_transfer_reversal_link ON public.transfers;
CREATE TRIGGER trg_validate_transfer_reversal_link
BEFORE UPDATE OF status, reversed_by_journal_id ON public.transfers
FOR EACH ROW
EXECUTE FUNCTION public.validate_transfer_reversal_link();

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

-- initiated_by_admin_id identifies the dedicated admin_users primary key,
-- not the linked customer/staff users.id. If an earlier draft attached the
-- wrong FK, map its user_id values to admin_users.id before enforcing the FK.
DO $$
DECLARE
    r RECORD;
    v_attnum SMALLINT;
BEGIN
    SELECT attnum INTO v_attnum
    FROM pg_attribute
    WHERE attrelid = 'public.transfers'::regclass
      AND attname = 'initiated_by_admin_id'
      AND NOT attisdropped;

    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.transfers'::regclass
          AND contype = 'f'
          AND confrelid = 'public.users'::regclass
          AND v_attnum = ANY(conkey)
    LOOP
        EXECUTE format('ALTER TABLE public.transfers DROP CONSTRAINT %I', r.conname);
    END LOOP;
END $$;

UPDATE public.transfers t
SET initiated_by_admin_id = a.id
FROM public.admin_users a
WHERE t.initiated_by_admin_id = a.user_id
  AND NOT EXISTS (
      SELECT 1 FROM public.admin_users already
      WHERE already.id = t.initiated_by_admin_id
  );

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.transfers t
        LEFT JOIN public.admin_users a ON a.id = t.initiated_by_admin_id
        WHERE t.initiated_by_admin_id IS NOT NULL AND a.id IS NULL
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: transfer admin actor cannot be mapped to admin_users';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.transfers'::regclass
          AND conname = 'transfers_initiated_by_admin_fk'
    ) THEN
        ALTER TABLE public.transfers
            ADD CONSTRAINT transfers_initiated_by_admin_fk
            FOREIGN KEY (initiated_by_admin_id)
            REFERENCES public.admin_users(id);
    END IF;
END $$;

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
    reversed_by_journal_id UUID REFERENCES public.journal_transactions(id),
    idempotency_key VARCHAR(150),
    status VARCHAR(20) NOT NULL DEFAULT 'executed',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (amount_minor > 0),
    CHECK (environment = 'simulated_test'),
    CHECK (status IN ('executed', 'reversed'))
);

CREATE INDEX IF NOT EXISTS idx_funding_requests_user ON public.funding_requests (target_user_id, created_at DESC);

-- The backend supports direct OWNER funding below the dual-approval threshold.
-- CREATE TABLE IF NOT EXISTS does not alter an existing column's nullability.
ALTER TABLE public.funding_requests
    ALTER COLUMN approval_request_id DROP NOT NULL;

-- Refuse to create unique idempotency indexes over ambiguous legacy rows.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.approval_requests
        WHERE idempotency_key IS NOT NULL
        GROUP BY idempotency_key HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: duplicate approval idempotency keys exist';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.funding_requests
        WHERE idempotency_key IS NOT NULL
        GROUP BY idempotency_key HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: duplicate funding idempotency keys exist';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.funding_requests
        GROUP BY journal_transaction_id HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: a journal is already linked to multiple funding records';
    END IF;
END $$;

-- Idempotency keys must not be reusable within either workflow table.
CREATE UNIQUE INDEX IF NOT EXISTS uq_approval_requests_idempotency
    ON public.approval_requests (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_funding_requests_idempotency
    ON public.funding_requests (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_funding_requests_journal
    ON public.funding_requests (journal_transaction_id);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.funding_requests'::regclass
          AND conname = 'funding_requests_distinct_approver'
    ) THEN
        ALTER TABLE public.funding_requests
            ADD CONSTRAINT funding_requests_distinct_approver
            CHECK (approver_admin_id IS NULL OR approver_admin_id <> initiator_admin_id);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.validate_funding_request_links()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_wallet_user UUID;
    v_wallet_currency CHAR(3);
    v_wallet_ledger UUID;
    v_wallet_status VARCHAR(20);
    v_journal_currency CHAR(3);
    v_journal_status VARCHAR(20);
    v_approval_action VARCHAR(50);
    v_approval_status VARCHAR(20);
    v_approval_initiator UUID;
    v_approval_approver UUID;
    v_approval_currency CHAR(3);
    v_approval_amount BIGINT;
    v_approval_journal UUID;
    v_approval_target_id TEXT;
    v_approval_expires_at TIMESTAMPTZ;
    v_initiator_role VARCHAR(30);
    v_pause_funding BOOLEAN;
    v_emergency_lockdown BOOLEAN;
    v_debits NUMERIC;
    v_credits NUMERIC;
    v_wallet_credits NUMERIC;
    v_wallet_debits NUMERIC;
    v_treasury_debits NUMERIC;
    v_treasury_credits NUMERIC;
BEGIN
    SELECT user_id, currency_code, ledger_account_id, status
      INTO v_wallet_user, v_wallet_currency, v_wallet_ledger, v_wallet_status
    FROM public.wallets
    WHERE id = NEW.target_wallet_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Funding wallet does not exist';
    END IF;

    IF v_wallet_user IS DISTINCT FROM NEW.target_user_id
       OR v_wallet_currency IS DISTINCT FROM NEW.currency_code
       OR v_wallet_status <> 'active'
       OR v_wallet_ledger IS NULL THEN
        RAISE EXCEPTION 'Funding wallet, customer, currency, or wallet status is invalid';
    END IF;

    SELECT currency_code, status
      INTO v_journal_currency, v_journal_status
    FROM public.journal_transactions
    WHERE id = NEW.journal_transaction_id
    FOR UPDATE;

    IF NOT FOUND OR v_journal_status <> 'posted'
       OR v_journal_currency IS DISTINCT FROM NEW.currency_code THEN
        RAISE EXCEPTION 'Funding must reference a posted journal in the target wallet currency';
    END IF;

    IF NEW.approval_request_id IS NOT NULL THEN
        SELECT action_type, status, initiator_admin_id, approver_admin_id,
               currency_code, amount_minor, result_journal_id, target_id, expires_at
          INTO v_approval_action, v_approval_status, v_approval_initiator,
               v_approval_approver, v_approval_currency, v_approval_amount,
               v_approval_journal, v_approval_target_id, v_approval_expires_at
        FROM public.approval_requests
        WHERE id = NEW.approval_request_id
        FOR UPDATE;

        IF NOT FOUND
           OR v_approval_action IS DISTINCT FROM 'simulated_funding'
           OR v_approval_status NOT IN ('approved', 'executed')
           OR v_approval_initiator IS DISTINCT FROM NEW.initiator_admin_id
           OR v_approval_approver IS DISTINCT FROM NEW.approver_admin_id
           OR v_approval_currency IS DISTINCT FROM NEW.currency_code
           OR v_approval_amount IS DISTINCT FROM NEW.amount_minor
           OR (v_approval_target_id IS NOT NULL
               AND v_approval_target_id NOT IN (NEW.target_wallet_id::text, NEW.target_user_id::text))
           OR (v_approval_status = 'approved' AND v_approval_expires_at <= NOW())
           OR (v_approval_journal IS NOT NULL
               AND v_approval_journal IS DISTINCT FROM NEW.journal_transaction_id) THEN
            RAISE EXCEPTION 'Funding record does not match an approved simulated-funding request';
        END IF;

        IF NEW.approver_admin_id IS NULL
           OR NEW.approver_admin_id = NEW.initiator_admin_id THEN
            RAISE EXCEPTION 'Dual-approved funding requires a distinct approver';
        END IF;
    ELSE
        IF NEW.approver_admin_id IS NOT NULL THEN
            RAISE EXCEPTION 'Funding without an approval request cannot specify an approver';
        END IF;

        IF TG_OP = 'INSERT' THEN
            SELECT admin_role INTO v_initiator_role
            FROM public.admin_users
            WHERE id = NEW.initiator_admin_id
              AND is_active = TRUE
              AND revoked_at IS NULL
            FOR UPDATE;

            IF NOT FOUND OR v_initiator_role <> 'OWNER' THEN
                RAISE EXCEPTION 'Direct funding without dual approval is restricted to an active OWNER';
            END IF;
        END IF;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'executed' THEN
            RAISE EXCEPTION 'A funding request must be inserted only after its journal is posted';
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM public.admin_users
            WHERE id = NEW.initiator_admin_id
              AND is_active = TRUE
              AND revoked_at IS NULL
        ) THEN
            RAISE EXCEPTION 'Funding initiator is not an active administrator';
        END IF;

        IF NEW.approver_admin_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM public.admin_users
            WHERE id = NEW.approver_admin_id
              AND is_active = TRUE
              AND revoked_at IS NULL
        ) THEN
            RAISE EXCEPTION 'Funding approver is not an active administrator';
        END IF;

        SELECT pause_funding, emergency_lockdown
          INTO v_pause_funding, v_emergency_lockdown
        FROM public.security_settings
        WHERE id = 1
        FOR SHARE;

        IF NOT FOUND OR v_pause_funding OR v_emergency_lockdown THEN
            RAISE EXCEPTION 'Funding is paused or platform emergency lockdown is active';
        END IF;
    END IF;

    SELECT
        COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'debit'), 0),
        COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'credit'), 0),
        COALESCE(SUM(p.amount_minor) FILTER (
            WHERE p.entry_side = 'credit' AND p.ledger_account_id = v_wallet_ledger
        ), 0),
        COALESCE(SUM(p.amount_minor) FILTER (
            WHERE p.entry_side = 'debit' AND p.ledger_account_id = v_wallet_ledger
        ), 0),
        COALESCE(SUM(p.amount_minor) FILTER (
            WHERE p.entry_side = 'debit' AND a.account_type = 'treasury'
        ), 0),
        COALESCE(SUM(p.amount_minor) FILTER (
            WHERE p.entry_side = 'credit' AND a.account_type = 'treasury'
        ), 0)
    INTO v_debits, v_credits, v_wallet_credits, v_wallet_debits,
         v_treasury_debits, v_treasury_credits
    FROM public.journal_postings p
    JOIN public.ledger_accounts a ON a.id = p.ledger_account_id
    WHERE p.journal_transaction_id = NEW.journal_transaction_id;

    IF v_debits <> NEW.amount_minor
       OR v_credits <> NEW.amount_minor
       OR v_wallet_credits <> NEW.amount_minor
       OR v_wallet_debits <> 0
       OR v_treasury_debits <> NEW.amount_minor
       OR v_treasury_credits <> 0 THEN
        RAISE EXCEPTION 'Funding journal must debit simulated treasury and credit exactly the target wallet amount';
    END IF;

    IF NEW.status = 'executed' AND NEW.reversed_by_journal_id IS NOT NULL THEN
        RAISE EXCEPTION 'An executed funding record cannot already have a reversal journal';
    END IF;

    IF NEW.status = 'reversed' THEN
        IF NEW.reversed_by_journal_id IS NULL THEN
            RAISE EXCEPTION 'A reversed funding record requires a posted reversal journal';
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM public.journal_transactions j
            WHERE j.id = NEW.reversed_by_journal_id
              AND j.status = 'posted'
              AND j.currency_code = NEW.currency_code
        ) THEN
            RAISE EXCEPTION 'Funding reversal journal is missing, unposted, or in a different currency';
        END IF;

        SELECT
            COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'debit'), 0),
            COALESCE(SUM(p.amount_minor) FILTER (WHERE p.entry_side = 'credit'), 0),
            COALESCE(SUM(p.amount_minor) FILTER (
                WHERE p.entry_side = 'debit' AND p.ledger_account_id = v_wallet_ledger
            ), 0),
            COALESCE(SUM(p.amount_minor) FILTER (
                WHERE p.entry_side = 'credit' AND p.ledger_account_id = v_wallet_ledger
            ), 0),
            COALESCE(SUM(p.amount_minor) FILTER (
                WHERE p.entry_side = 'credit' AND a.account_type = 'treasury'
            ), 0),
            COALESCE(SUM(p.amount_minor) FILTER (
                WHERE p.entry_side = 'debit' AND a.account_type = 'treasury'
            ), 0)
        INTO v_debits, v_credits, v_wallet_debits, v_wallet_credits,
             v_treasury_credits, v_treasury_debits
        FROM public.journal_postings p
        JOIN public.ledger_accounts a ON a.id = p.ledger_account_id
        WHERE p.journal_transaction_id = NEW.reversed_by_journal_id;

        IF v_debits <> NEW.amount_minor
           OR v_credits <> NEW.amount_minor
           OR v_wallet_debits <> NEW.amount_minor
           OR v_wallet_credits <> 0
           OR v_treasury_credits <> NEW.amount_minor
           OR v_treasury_debits <> 0 THEN
            RAISE EXCEPTION 'Funding reversal journal must debit the target wallet and credit simulated treasury';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_funding_request_links ON public.funding_requests;
CREATE TRIGGER trg_validate_funding_request_links
BEFORE INSERT OR UPDATE ON public.funding_requests
FOR EACH ROW
EXECUTE FUNCTION public.validate_funding_request_links();

-- Keep the approval record synchronized with the funding journal in the same
-- transaction. A retry is safe because the journal and idempotency keys are unique.
CREATE OR REPLACE FUNCTION public.sync_funding_approval_result()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.status = 'executed' AND NEW.approval_request_id IS NOT NULL THEN
        UPDATE public.approval_requests
        SET result_journal_id = NEW.journal_transaction_id,
            status = 'executed',
            executed_at = COALESCE(executed_at, NOW())
        WHERE id = NEW.approval_request_id
          AND status IN ('approved', 'executed')
          AND (result_journal_id IS NULL OR result_journal_id = NEW.journal_transaction_id);

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Could not synchronize funding approval result';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sync_funding_approval_result ON public.funding_requests;
CREATE TRIGGER trg_sync_funding_approval_result
AFTER INSERT OR UPDATE OF status ON public.funding_requests
FOR EACH ROW
EXECUTE FUNCTION public.sync_funding_approval_result();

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

-- 13. Hash-chained, append-only audit log. Existing rows are backfilled in
-- deterministic order before mutation protection is installed.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SEQUENCE IF NOT EXISTS public.audit_chain_seq
    AS BIGINT START WITH 1 INCREMENT BY 1 NO MINVALUE NO MAXVALUE CACHE 1;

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

LOCK TABLE public.audit_logs IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    r RECORD;
    v_seq BIGINT := 0;
    v_prev TEXT := NULL;
    v_payload JSONB;
    v_hash TEXT;
    v_existing_chained BIGINT;
    v_existing_unchained BIGINT;
    v_sequence_last BIGINT;
    v_sequence_called BOOLEAN;
    v_max_chain BIGINT;
BEGIN
    SELECT COUNT(*) FILTER (WHERE chain_seq IS NOT NULL),
           COUNT(*) FILTER (WHERE chain_seq IS NULL)
      INTO v_existing_chained, v_existing_unchained
    FROM public.audit_logs;

    IF v_existing_chained > 0 AND v_existing_unchained > 0 THEN
        RAISE EXCEPTION 'Migration 004 aborted: audit log contains a partially initialized hash chain';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.audit_logs
        WHERE chain_seq IS NOT NULL
          AND (entry_hash IS NULL OR length(entry_hash) <> 64)
    ) THEN
        RAISE EXCEPTION 'Migration 004 aborted: existing audit chain has missing or invalid hashes';
    END IF;

    IF v_existing_chained = 0 THEN
        FOR r IN
            SELECT * FROM public.audit_logs
            ORDER BY created_at ASC, id ASC
        LOOP
            v_seq := v_seq + 1;
            r.chain_seq := v_seq;
            r.prev_hash := v_prev;
            r.entry_hash := NULL;
            v_payload := to_jsonb(r) - 'entry_hash';
            v_hash := encode(digest(convert_to(v_payload::TEXT, 'UTF8'), 'sha256'), 'hex');

            UPDATE public.audit_logs
            SET chain_seq = v_seq,
                prev_hash = v_prev,
                entry_hash = v_hash
            WHERE id = r.id;

            v_prev := v_hash;
        END LOOP;
    ELSE
        SELECT COALESCE(MAX(chain_seq), 0),
               (ARRAY_AGG(entry_hash ORDER BY chain_seq DESC))[1]
          INTO v_seq, v_prev
        FROM public.audit_logs;
    END IF;

    SELECT COALESCE(MAX(chain_seq), 0)
      INTO v_max_chain
    FROM public.audit_logs;

    SELECT last_value, is_called
      INTO v_sequence_last, v_sequence_called
    FROM public.audit_chain_seq;

    -- Sequence increments are not rolled back with transactions. Never move
    -- the sequence backwards; advance it only when the chain is ahead of it,
    -- or when nextval() would otherwise repeat the current maximum.
    IF v_sequence_last < v_max_chain
       OR (v_sequence_last = v_max_chain AND NOT v_sequence_called) THEN
        PERFORM setval('public.audit_chain_seq', GREATEST(v_max_chain, 1), TRUE);
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_logs_chain_seq
    ON public.audit_logs (chain_seq)
    WHERE chain_seq IS NOT NULL;

CREATE OR REPLACE FUNCTION public.append_audit_log_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_prev TEXT;
    v_payload JSONB;
BEGIN
    -- Serialize inserts so concurrent audit events cannot share a predecessor.
    PERFORM pg_advisory_xact_lock(741852, 4004);

    SELECT entry_hash INTO v_prev
    FROM public.audit_logs
    WHERE chain_seq IS NOT NULL
    ORDER BY chain_seq DESC
    LIMIT 1;

    NEW.chain_seq := nextval('public.audit_chain_seq');
    NEW.prev_hash := v_prev;
    NEW.entry_hash := NULL;
    v_payload := to_jsonb(NEW) - 'entry_hash';
    NEW.entry_hash := encode(digest(convert_to(v_payload::TEXT, 'UTF8'), 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.verify_audit_log_chain()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, public
AS $$
DECLARE
    r RECORD;
    v_prev TEXT := NULL;
    v_payload JSONB;
    v_expected TEXT;
BEGIN
    FOR r IN
        SELECT * FROM public.audit_logs
        ORDER BY chain_seq ASC
    LOOP
        IF r.chain_seq IS NULL OR r.prev_hash IS DISTINCT FROM v_prev THEN
            RETURN FALSE;
        END IF;

        v_payload := to_jsonb(r) - 'entry_hash';
        v_expected := encode(digest(convert_to(v_payload::TEXT, 'UTF8'), 'sha256'), 'hex');
        IF r.entry_hash IS DISTINCT FROM v_expected THEN
            RETURN FALSE;
        END IF;
        v_prev := r.entry_hash;
    END LOOP;
    RETURN TRUE;
END;
$$;

DO $$
BEGIN
    IF NOT public.verify_audit_log_chain() THEN
        RAISE EXCEPTION 'Migration 004 aborted: audit hash-chain verification failed after backfill';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are append-only and immutable';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_hash_chain
BEFORE INSERT ON public.audit_logs
FOR EACH ROW
EXECUTE FUNCTION public.append_audit_log_hash();

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON public.audit_logs
FOR EACH ROW
EXECUTE FUNCTION public.prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
BEFORE TRUNCATE ON public.audit_logs
FOR EACH STATEMENT
EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- 14. Record migration completion only after every preflight and integrity check passes.
INSERT INTO public.schema_migrations (migration_name)
VALUES ('004_phase2_platform_ledger.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
