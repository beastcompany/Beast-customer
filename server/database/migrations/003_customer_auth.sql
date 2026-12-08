-- BEAST MONEY TRANSFER
-- Corrected review candidate: reconstructed customer-auth migration 003
--
-- IMPORTANT:
-- This is a new reconstruction based on the supplied Phase 2 auth.js,
-- schema.sql, migrations 001/002/004, and PHASE2_MANIFEST.md.
-- It is NOT the missing original Phase 1 artifact.
--
-- Additive only: no existing customer rows, passwords, wallets, or ledger
-- records are deleted or overwritten. Legacy customers receive a sequential
-- BEAST number only. Unknown PINs, identity numbers, and consent are NOT
-- fabricated or backfilled.

BEGIN;

DO $$
BEGIN
    IF to_regclass('public.users') IS NULL THEN
        RAISE EXCEPTION
            'Migration 003 aborted: public.users is missing. Apply schema.sql first.';
    END IF;

    IF to_regclass('public.schema_migrations') IS NULL THEN
        RAISE EXCEPTION
            'Migration 003 aborted: public.schema_migrations is missing. Apply migration 001 first.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.schema_migrations
        WHERE migration_name = '001_financial_core.sql'
    ) THEN
        RAISE EXCEPTION
            'Migration 003 aborted: 001_financial_core.sql is not recorded as applied.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'users'
          AND column_name = 'id'
    ) OR NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'users'
          AND column_name = 'role'
    ) OR NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'users'
          AND column_name = 'created_at'
    ) THEN
        RAISE EXCEPTION
            'Migration 003 aborted: public.users does not match the expected base schema.';
    END IF;
END
$$;

LOCK TABLE public.users IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS beast_number VARCHAR(24),
    ADD COLUMN IF NOT EXISTS pin_hash TEXT,
    ADD COLUMN IF NOT EXISTS pin_failed_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pin_locked_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS id_number_hash CHAR(64),
    ADD COLUMN IF NOT EXISTS id_number_masked VARCHAR(32),
    ADD COLUMN IF NOT EXISTS kyc_status VARCHAR(30) NOT NULL DEFAULT 'unverified',
    ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;

-- Validate legacy identifiers and normalize their numeric suffixes to the
-- canonical minimum-six-digit form. Detect numeric collisions BEFORE changing
-- any row (for example BEAST-1 and BEAST-000001).
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.users
        WHERE beast_number IS NOT NULL
          AND beast_number !~ '^BEAST-[0-9]+$'
    ) THEN
        RAISE EXCEPTION 'Migration 003 aborted: existing beast_number contains an unsupported legacy format';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.users
        WHERE beast_number IS NOT NULL
          AND substring(beast_number FROM '^BEAST-([0-9]+)$')::NUMERIC
              NOT BETWEEN 1 AND 9223372036854775807::NUMERIC
    ) THEN
        RAISE EXCEPTION 'Migration 003 aborted: existing BEAST number is outside the supported positive BIGINT range';
    END IF;

    IF EXISTS (
        SELECT substring(beast_number FROM '^BEAST-([0-9]+)$')::NUMERIC
        FROM public.users
        WHERE beast_number IS NOT NULL
        GROUP BY substring(beast_number FROM '^BEAST-([0-9]+)$')::NUMERIC
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'Migration 003 aborted: different legacy BEAST identifiers resolve to the same numeric customer number';
    END IF;
END
$$;

-- Widen safely so the full positive BIGINT sequence range can be represented.
ALTER TABLE public.users
    ALTER COLUMN beast_number TYPE VARCHAR(32);

-- Normalize safe legacy forms such as BEAST-1 to BEAST-000001.
-- The preflight above guarantees this cannot merge two existing identities.
UPDATE public.users
SET beast_number = 'BEAST-' || LPAD(
    substring(beast_number FROM '^BEAST-([0-9]+)$'),
    GREATEST(6, LENGTH(substring(beast_number FROM '^BEAST-([0-9]+)$'))),
    '0'
)
WHERE beast_number IS NOT NULL
  AND beast_number ~ '^BEAST-[0-9]+$';

CREATE SEQUENCE IF NOT EXISTS public.beast_customer_number_seq
    AS BIGINT
    START WITH 1
    INCREMENT BY 1
    MINVALUE 1
    NO MAXVALUE
    CACHE 1;

-- Synchronize the sequence with any BEAST numbers that may already exist,
-- then assign numbers to legacy customer rows in stable creation order.
DO $$
DECLARE
    v_max_existing_numeric NUMERIC;
    v_max_existing BIGINT;
    v_sequence_last BIGINT;
    v_sequence_called BOOLEAN;
    v_next BIGINT;
    r RECORD;
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.users
        WHERE beast_number IS NOT NULL
        GROUP BY beast_number
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION
            'Migration 003 aborted: duplicate users.beast_number values already exist.';
    END IF;

    SELECT COALESCE(
        MAX(substring(beast_number FROM '^BEAST-([0-9]+)$')::NUMERIC),
        0
    )
    INTO v_max_existing_numeric
    FROM public.users
    WHERE beast_number ~ '^BEAST-[0-9]{6,}$';

    IF v_max_existing_numeric > 9223372036854775807::NUMERIC THEN
        RAISE EXCEPTION 'Migration 003 aborted: an existing BEAST number exceeds the supported sequence range';
    END IF;
    v_max_existing := v_max_existing_numeric::BIGINT;

    IF v_max_existing = 9223372036854775807::BIGINT
       AND EXISTS (
           SELECT 1 FROM public.users
           WHERE role = 'customer' AND beast_number IS NULL
       ) THEN
        RAISE EXCEPTION 'Migration 003 aborted: BEAST customer number sequence is exhausted';
    END IF;

    SELECT last_value, is_called
    INTO v_sequence_last, v_sequence_called
    FROM public.beast_customer_number_seq;

    -- Advance to the maximum existing number whenever the nextval() call
    -- could otherwise reuse it. In particular, handle last_value = max with
    -- is_called = false; the next nextval() would return that same value.
    IF v_max_existing > v_sequence_last
       OR (v_max_existing = v_sequence_last AND NOT v_sequence_called) THEN
        PERFORM setval(
            'public.beast_customer_number_seq',
            GREATEST(v_max_existing, 1),
            TRUE
        );
    END IF;

    FOR r IN
        SELECT id
        FROM public.users
        WHERE role = 'customer'
          AND beast_number IS NULL
        ORDER BY created_at ASC, id ASC
    LOOP
        v_next := nextval('public.beast_customer_number_seq');

        UPDATE public.users
        SET beast_number =
            'BEAST-' || LPAD(
                v_next::TEXT,
                GREATEST(6, LENGTH(v_next::TEXT)),
                '0'
            )
        WHERE id = r.id;
    END LOOP;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'public.users'::regclass
          AND conname = 'users_pin_failed_attempts_nonnegative'
    ) THEN
        ALTER TABLE public.users
            ADD CONSTRAINT users_pin_failed_attempts_nonnegative
            CHECK (pin_failed_attempts >= 0);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.users'::regclass
          AND conname = 'users_beast_number_format'
    ) THEN
        ALTER TABLE public.users
            ADD CONSTRAINT users_beast_number_format
            CHECK (beast_number IS NULL OR beast_number ~ '^BEAST-[0-9]{6,}$');
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_beast_number
    ON public.users (beast_number)
    WHERE beast_number IS NOT NULL;

-- The auth code HMACs country_code + normalized National ID, so one identity
-- hash should identify at most one account. NULL legacy values remain allowed.
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_id_hash
    ON public.users (id_number_hash)
    WHERE id_number_hash IS NOT NULL;

INSERT INTO public.schema_migrations (migration_name)
VALUES ('003_customer_auth.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
