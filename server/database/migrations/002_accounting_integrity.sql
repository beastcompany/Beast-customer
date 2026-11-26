BEGIN;

-- Dedicated non-login accounting execution role.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'beast_accounting_executor'
    ) THEN
        CREATE ROLE beast_accounting_executor
        NOLOGIN NOINHERIT;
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

GRANT UPDATE ON
    public.wallets,
    public.journal_transactions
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
        RETURN NEW;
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

REVOKE CREATE ON SCHEMA public
FROM beast_accounting_executor;

INSERT INTO public.schema_migrations (migration_name)
VALUES ('002_accounting_integrity.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
