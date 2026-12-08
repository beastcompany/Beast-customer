BEGIN;

-- Serialize the one-time repair against concurrent wallet/account writes.
LOCK TABLE public.ledger_accounts IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.wallets IN SHARE ROW EXCLUSIVE MODE;

-- Validate the applied foundation and existing identities before any repair.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.schema_migrations
        WHERE migration_name = '001_financial_core.sql'
    ) THEN
        RAISE EXCEPTION 'Migration 002 requires 001_financial_core.sql to be recorded as applied';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        LEFT JOIN public.currencies c ON c.currency_code = w.currency_code
        WHERE c.currency_code IS NULL
    ) THEN
        RAISE EXCEPTION 'Migration 002 aborted: one or more wallets use an unsupported currency';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        JOIN public.ledger_accounts a
          ON a.account_code = 'WALLET-' || w.id::text
        WHERE a.account_type <> 'customer_wallet'
           OR a.user_id IS DISTINCT FROM w.user_id
           OR a.currency_code IS DISTINCT FROM w.currency_code
    ) THEN
        RAISE EXCEPTION 'Migration 002 aborted: wallet account-code collision or ownership/currency mismatch';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        LEFT JOIN public.ledger_accounts a ON a.id = w.ledger_account_id
        WHERE w.ledger_account_id IS NOT NULL
          AND (a.id IS NULL OR a.account_type <> 'customer_wallet'
               OR a.user_id IS DISTINCT FROM w.user_id
               OR a.currency_code IS DISTINCT FROM w.currency_code)
    ) THEN
        RAISE EXCEPTION 'Migration 002 aborted: an existing wallet ledger_account_id is mismatched';
    END IF;

    IF EXISTS (
        SELECT ledger_account_id
        FROM public.wallets
        WHERE ledger_account_id IS NOT NULL
        GROUP BY ledger_account_id
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'Migration 002 aborted: multiple wallets reference the same ledger account';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'neondb_owner') THEN
        RAISE EXCEPTION 'Migration 002 requires the expected Neon role neondb_owner';
    END IF;
END
$$;

-- Repair only missing links. Never overwrite a non-NULL wallet link and never
-- adopt an account whose code, owner, type, or currency differs from the wallet.
INSERT INTO public.ledger_accounts
    (account_code, account_type, user_id, currency_code, status)
SELECT
    'WALLET-' || w.id::text,
    'customer_wallet',
    w.user_id,
    w.currency_code,
    CASE w.status
        WHEN 'frozen' THEN 'frozen'
        WHEN 'closed' THEN 'closed'
        ELSE 'active'
    END
FROM public.wallets w
JOIN public.currencies c ON c.currency_code = w.currency_code
WHERE w.ledger_account_id IS NULL
  AND NOT EXISTS (
      SELECT 1
      FROM public.ledger_accounts existing
      WHERE existing.account_type = 'customer_wallet'
        AND existing.user_id = w.user_id
        AND existing.currency_code = w.currency_code
  )
ON CONFLICT (account_code) DO NOTHING;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.wallets w
        LEFT JOIN public.ledger_accounts a
          ON a.account_type = 'customer_wallet'
         AND a.user_id = w.user_id
         AND a.currency_code = w.currency_code
        WHERE w.ledger_account_id IS NULL
        GROUP BY w.id
        HAVING COUNT(a.id) <> 1
    ) THEN
        RAISE EXCEPTION 'Migration 002 aborted: each unlinked wallet must have exactly one matching customer ledger account after the account-code repair';
    END IF;
END
$$;

-- Reuse the one existing customer-wallet account for this user/currency if it
-- already exists, even if its account_code predates the WALLET-<wallet UUID> convention.
UPDATE public.wallets w
SET ledger_account_id = a.id
FROM public.ledger_accounts a
WHERE w.ledger_account_id IS NULL
  AND a.account_type = 'customer_wallet'
  AND a.user_id = w.user_id
  AND a.currency_code = w.currency_code;

-- Synchronize restrictive wallet states without silently unfreezing accounts.
UPDATE public.ledger_accounts a
SET status = CASE w.status
    WHEN 'closed' THEN 'closed'
    WHEN 'frozen' THEN CASE WHEN a.status = 'closed' THEN 'closed' ELSE 'frozen' END
    ELSE a.status
END
FROM public.wallets w
WHERE w.ledger_account_id = a.id
  AND (w.status = 'closed' OR (w.status = 'frozen' AND a.status = 'active'));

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
        RAISE EXCEPTION 'Migration 002 aborted: wallet-ledger backfill did not produce complete matching links';
    END IF;
END
$$;

ALTER TABLE public.wallets
    ALTER COLUMN ledger_account_id SET NOT NULL;

-- Corrected review candidate: dedicated non-login accounting execution role.
-- Apply only after confirming Neon role-management privileges.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'beast_accounting_executor'
    ) THEN
        CREATE ROLE beast_accounting_executor NOLOGIN NOINHERIT;
    ELSE
        IF EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname = 'beast_accounting_executor'
              AND (rolcanlogin OR rolinherit)
        ) THEN
            RAISE EXCEPTION 'Existing beast_accounting_executor role must be NOLOGIN and NOINHERIT';
        END IF;
    END IF;
END
$$;

GRANT beast_accounting_executor TO neondb_owner;

GRANT USAGE, CREATE ON SCHEMA public
TO beast_accounting_executor;

GRANT SELECT ON
    public.wallets,
    public.ledger_accounts,
    public.currencies,
    public.journal_transactions,
    public.journal_postings
TO beast_accounting_executor;

-- Column-level UPDATE is deliberately narrower than table-level UPDATE.
GRANT UPDATE (balance) ON public.wallets
TO beast_accounting_executor;

GRANT UPDATE (status, posted_at) ON public.journal_transactions
TO beast_accounting_executor;


-- Validate wallet ownership and currency.
CREATE OR REPLACE FUNCTION public.validate_wallet_ledger_account()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user UUID;
    v_currency CHAR(3);
    v_type VARCHAR(30);
BEGIN
    IF NEW.ledger_account_id IS NULL THEN
        RAISE EXCEPTION 'A wallet must have a ledger account';
    END IF;

    SELECT user_id, currency_code, account_type
    INTO v_user, v_currency, v_type
    FROM public.ledger_accounts
    WHERE id = NEW.ledger_account_id
    FOR KEY SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Ledger account does not exist';
    END IF;

    IF v_type <> 'customer_wallet'
       OR v_user <> NEW.user_id
       OR v_currency <> NEW.currency_code THEN
        RAISE EXCEPTION 'Wallet and ledger account do not match';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_wallet_ledger_account
ON public.wallets;

CREATE TRIGGER trg_validate_wallet_ledger_account
BEFORE INSERT OR UPDATE OF ledger_account_id, user_id, currency_code
ON public.wallets
FOR EACH ROW
EXECUTE FUNCTION public.validate_wallet_ledger_account();


-- Prevent changing the identity of an account already in use.
CREATE OR REPLACE FUNCTION public.protect_ledger_account_identity()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.account_type IS DISTINCT FROM OLD.account_type
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.currency_code IS DISTINCT FROM OLD.currency_code THEN

        IF EXISTS (
            SELECT 1 FROM public.wallets
            WHERE ledger_account_id = OLD.id
        ) OR EXISTS (
            SELECT 1 FROM public.journal_postings
            WHERE ledger_account_id = OLD.id
        ) THEN
            RAISE EXCEPTION 'Cannot change an account already in use';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_ledger_account_identity
ON public.ledger_accounts;

CREATE TRIGGER trg_protect_ledger_account_identity
BEFORE UPDATE ON public.ledger_accounts
FOR EACH ROW
EXECUTE FUNCTION public.protect_ledger_account_identity();


-- Prevent changing a journal currency after entries exist.
CREATE OR REPLACE FUNCTION public.protect_journal_identity()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF OLD.status = 'posted' THEN
        RAISE EXCEPTION 'Posted journals are immutable';
    END IF;

    IF NEW.currency_code IS DISTINCT FROM OLD.currency_code
       AND EXISTS (
           SELECT 1 FROM public.journal_postings
           WHERE journal_transaction_id = OLD.id
       ) THEN
        RAISE EXCEPTION 'Cannot change journal currency after postings exist';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_immutable_journal
ON public.journal_transactions;

CREATE TRIGGER trg_immutable_journal
BEFORE UPDATE OR DELETE ON public.journal_transactions
FOR EACH ROW
EXECUTE FUNCTION public.prevent_posted_journal_changes();

-- The existing 001 trigger prevents changes to posted journals. This separate
-- trigger also prevents changing the currency of a draft journal after postings
-- have already been attached to it.
DROP TRIGGER IF EXISTS trg_protect_journal_identity
ON public.journal_transactions;

CREATE TRIGGER trg_protect_journal_identity
BEFORE UPDATE OF currency_code ON public.journal_transactions
FOR EACH ROW
EXECUTE FUNCTION public.protect_journal_identity();


-- Prevent editing, deleting or moving postings in posted journals.
CREATE OR REPLACE FUNCTION public.protect_journal_postings()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_status VARCHAR(20);
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.journal_transaction_id
           IS DISTINCT FROM OLD.journal_transaction_id THEN
        RAISE EXCEPTION 'A posting cannot be moved to another journal';
    END IF;

    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
        SELECT status INTO v_status
        FROM public.journal_transactions
        WHERE id = OLD.journal_transaction_id;

        IF v_status = 'posted' THEN
            RAISE EXCEPTION 'Posted journal entries are immutable';
        END IF;

        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;

        RETURN NEW;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_immutable_postings
ON public.journal_postings;

CREATE TRIGGER trg_immutable_postings
BEFORE UPDATE OR DELETE ON public.journal_postings
FOR EACH ROW
EXECUTE FUNCTION public.protect_journal_postings();


-- Validate new journal postings.
CREATE OR REPLACE FUNCTION public.validate_journal_posting()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_currency CHAR(3);
    v_status VARCHAR(20);
    v_account_currency CHAR(3);
    v_account_status VARCHAR(20);
BEGIN
    SELECT currency_code, status
    INTO v_currency, v_status
    FROM public.journal_transactions
    WHERE id = NEW.journal_transaction_id
    FOR UPDATE;

    IF NOT FOUND OR v_status <> 'draft' THEN
        RAISE EXCEPTION 'Only existing draft journals accept postings';
    END IF;

    SELECT currency_code, status
    INTO v_account_currency, v_account_status
    FROM public.ledger_accounts
    WHERE id = NEW.ledger_account_id
    FOR KEY SHARE;

    IF NOT FOUND OR v_account_status <> 'active' THEN
        RAISE EXCEPTION 'Ledger account missing or inactive';
    END IF;

    IF NEW.currency_code <> v_currency
       OR NEW.currency_code <> v_account_currency THEN
        RAISE EXCEPTION 'Posting currency mismatch';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_journal_posting
ON public.journal_postings;

CREATE TRIGGER trg_validate_journal_posting
BEFORE INSERT OR UPDATE ON public.journal_postings
FOR EACH ROW
EXECUTE FUNCTION public.validate_journal_posting();

-- Create protected posting function under the accounting role.
SET LOCAL ROLE beast_accounting_executor;

CREATE OR REPLACE FUNCTION public.post_journal_transaction(
    p_journal_id UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_journal public.journal_transactions%ROWTYPE;
    v_debits NUMERIC;
    v_credits NUMERIC;
    v_count BIGINT;
    v_wallet RECORD;
BEGIN
    SELECT *
    INTO v_journal
    FROM public.journal_transactions
    WHERE id = p_journal_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Journal not found';
    END IF;

    IF v_journal.status <> 'draft' THEN
        RAISE EXCEPTION 'Journal is not a draft';
    END IF;

    SELECT
        COALESCE(SUM(amount_minor)
            FILTER (WHERE entry_side = 'debit'), 0),
        COALESCE(SUM(amount_minor)
            FILTER (WHERE entry_side = 'credit'), 0),
        COUNT(*)
    INTO v_debits, v_credits, v_count
    FROM public.journal_postings
    WHERE journal_transaction_id = p_journal_id;

    IF v_count < 2 OR v_debits <> v_credits THEN
        RAISE EXCEPTION 'Journal is not balanced';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.journal_postings p
        JOIN public.ledger_accounts a
          ON a.id = p.ledger_account_id
        WHERE p.journal_transaction_id = p_journal_id
          AND (
              a.status <> 'active'
              OR a.currency_code <> v_journal.currency_code
              OR p.currency_code <> v_journal.currency_code
          )
    ) THEN
        RAISE EXCEPTION 'Journal contains an invalid account or currency';
    END IF;

    -- Lock affected wallets in deterministic order.
    FOR v_wallet IN
        SELECT DISTINCT w.id
        FROM public.journal_postings p
        JOIN public.ledger_accounts a
          ON a.id = p.ledger_account_id
        JOIN public.wallets w
          ON w.ledger_account_id = a.id
        WHERE p.journal_transaction_id = p_journal_id
        ORDER BY w.id
    LOOP
        PERFORM 1
        FROM public.wallets
        WHERE id = v_wallet.id
        FOR UPDATE;
    END LOOP;

    -- Apply net changes using exact currency precision.
    FOR v_wallet IN
        SELECT
            w.id,
            SUM(
                CASE
                    WHEN p.entry_side = 'credit'
                    THEN p.amount_minor
                    ELSE -p.amount_minor
                END
            ) / POWER(10::NUMERIC, c.minor_unit_exponent)
              AS balance_change
        FROM public.journal_postings p
        JOIN public.ledger_accounts a
          ON a.id = p.ledger_account_id
        JOIN public.wallets w
          ON w.ledger_account_id = a.id
        JOIN public.currencies c
          ON c.currency_code = p.currency_code
        WHERE p.journal_transaction_id = p_journal_id
        GROUP BY w.id, c.minor_unit_exponent
        ORDER BY w.id
    LOOP
        UPDATE public.wallets
        SET balance = balance + v_wallet.balance_change
        WHERE id = v_wallet.id
          AND status = 'active'
          AND balance + v_wallet.balance_change >= 0;

        IF NOT FOUND THEN
            RAISE EXCEPTION
                'Wallet % inactive or insufficient funds',
                v_wallet.id;
        END IF;
    END LOOP;

    UPDATE public.journal_transactions
    SET status = 'posted',
        posted_at = NOW()
    WHERE id = p_journal_id;
END;
$$;

REVOKE ALL ON FUNCTION public.post_journal_transaction(UUID)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.post_journal_transaction(UUID)
TO beast_accounting_executor;

RESET ROLE;

-- Runtime connects as neondb_owner. NOINHERIT means membership alone does not
-- inherit EXECUTE; grant this one narrowly-scoped SECURITY DEFINER function.
GRANT EXECUTE ON FUNCTION public.post_journal_transaction(UUID)
TO neondb_owner;

REVOKE CREATE ON SCHEMA public
FROM beast_accounting_executor;

INSERT INTO public.schema_migrations (migration_name)
VALUES ('002_accounting_integrity.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
