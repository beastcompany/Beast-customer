BEGIN;

-- Migration tracking
CREATE TABLE IF NOT EXISTS schema_migrations (
    migration_name VARCHAR(200) PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Currency precision
CREATE TABLE IF NOT EXISTS currencies (
    currency_code CHAR(3) PRIMARY KEY,
    currency_name VARCHAR(60) NOT NULL,
    minor_unit_exponent SMALLINT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    CHECK (minor_unit_exponent BETWEEN 0 AND 4)
);

INSERT INTO currencies
(currency_code, currency_name, minor_unit_exponent)
VALUES
('KES','Kenyan Shilling',2),
('TZS','Tanzanian Shilling',2),
('UGX','Ugandan Shilling',0),
('NGN','Nigerian Naira',2),
('ZMW','Zambian Kwacha',2),
('RWF','Rwandan Franc',0),
('GHS','Ghanaian Cedi',2),
('ZAR','South African Rand',2),
('USD','US Dollar',2),
('GBP','British Pound',2)
ON CONFLICT (currency_code) DO NOTHING;

-- Accounting accounts
CREATE TABLE IF NOT EXISTS ledger_accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_code VARCHAR(100) UNIQUE NOT NULL,
    account_type VARCHAR(30) NOT NULL,
    user_id UUID REFERENCES users(id),
    currency_code CHAR(3) NOT NULL REFERENCES currencies(currency_code),
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (account_type IN (
        'customer_wallet',
        'treasury',
        'fee_revenue',
        'settlement',
        'fx_clearing',
        'suspense'
    )),
    CHECK (status IN ('active','frozen','closed')),
    CHECK (
        (account_type = 'customer_wallet' AND user_id IS NOT NULL)
        OR
        (account_type <> 'customer_wallet' AND user_id IS NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS
idx_ledger_accounts_customer_currency
ON ledger_accounts(user_id, currency_code)
WHERE account_type = 'customer_wallet';

-- Link existing wallets to accounting accounts
ALTER TABLE wallets
ADD COLUMN IF NOT EXISTS ledger_account_id UUID;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'wallets_ledger_account_fk'
    ) THEN
        ALTER TABLE wallets
        ADD CONSTRAINT wallets_ledger_account_fk
        FOREIGN KEY (ledger_account_id)
        REFERENCES ledger_accounts(id);
    END IF;
END $$;

INSERT INTO ledger_accounts
(account_code, account_type, user_id, currency_code)
SELECT
    'WALLET-' || w.id::text,
    'customer_wallet',
    w.user_id,
    w.currency_code
FROM wallets w
JOIN currencies c ON c.currency_code = w.currency_code
ON CONFLICT (account_code) DO NOTHING;

UPDATE wallets w
SET ledger_account_id = a.id
FROM ledger_accounts a
WHERE a.account_code = 'WALLET-' || w.id::text
AND w.ledger_account_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS
idx_wallets_ledger_account
ON wallets(ledger_account_id)
WHERE ledger_account_id IS NOT NULL;

-- Accounting journal
CREATE TABLE IF NOT EXISTS journal_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference VARCHAR(60) UNIQUE NOT NULL,
    transaction_type VARCHAR(40) NOT NULL,
    currency_code CHAR(3) NOT NULL REFERENCES currencies(currency_code),
    status VARCHAR(20) NOT NULL DEFAULT 'draft',
    source_transfer_id UUID UNIQUE REFERENCES transfers(id),
    created_by UUID REFERENCES users(id),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    posted_at TIMESTAMPTZ,

    CHECK (status IN ('draft','posted','void'))
);

CREATE TABLE IF NOT EXISTS journal_postings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    journal_transaction_id UUID NOT NULL
        REFERENCES journal_transactions(id),
    ledger_account_id UUID NOT NULL
        REFERENCES ledger_accounts(id),
    entry_side VARCHAR(10) NOT NULL,
    amount_minor BIGINT NOT NULL,
    currency_code CHAR(3) NOT NULL REFERENCES currencies(currency_code),
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (entry_side IN ('debit','credit')),
    CHECK (amount_minor > 0)
);

CREATE INDEX IF NOT EXISTS
idx_journal_postings_transaction
ON journal_postings(journal_transaction_id);

CREATE INDEX IF NOT EXISTS
idx_journal_postings_account
ON journal_postings(ledger_account_id);

-- Each posting must match its journal and account currency.
CREATE OR REPLACE FUNCTION validate_journal_posting()
RETURNS TRIGGER AS $$
DECLARE
    journal_currency CHAR(3);
    journal_status VARCHAR(20);
    account_currency CHAR(3);
BEGIN
    SELECT currency_code, status
    INTO journal_currency, journal_status
    FROM journal_transactions
    WHERE id = NEW.journal_transaction_id;

    SELECT currency_code
    INTO account_currency
    FROM ledger_accounts
    WHERE id = NEW.ledger_account_id;

    IF journal_currency IS NULL OR account_currency IS NULL THEN
        RAISE EXCEPTION 'Journal or ledger account does not exist';
    END IF;

    IF journal_status <> 'draft' THEN
        RAISE EXCEPTION 'Postings can only be added to draft journals';
    END IF;

    IF NEW.currency_code <> journal_currency
       OR NEW.currency_code <> account_currency THEN
        RAISE EXCEPTION 'Posting currency does not match journal and account';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_journal_posting
ON journal_postings;

CREATE TRIGGER trg_validate_journal_posting
BEFORE INSERT OR UPDATE ON journal_postings
FOR EACH ROW EXECUTE FUNCTION validate_journal_posting();

-- A posted journal must have balanced debit and credit totals.
CREATE OR REPLACE FUNCTION assert_journal_balanced()
RETURNS TRIGGER AS $$
DECLARE
    debit_total NUMERIC;
    credit_total NUMERIC;
    posting_count INTEGER;
BEGIN
    IF NEW.status = 'posted' THEN
        SELECT
            COALESCE(SUM(amount_minor)
                FILTER (WHERE entry_side = 'debit'), 0),
            COALESCE(SUM(amount_minor)
                FILTER (WHERE entry_side = 'credit'), 0),
            COUNT(*)
        INTO debit_total, credit_total, posting_count
        FROM journal_postings
        WHERE journal_transaction_id = NEW.id;

        IF posting_count < 2 OR debit_total <> credit_total THEN
            RAISE EXCEPTION
                'Journal % cannot be posted: entries are not balanced',
                NEW.id;
        END IF;

        IF NEW.posted_at IS NULL THEN
            NEW.posted_at := NOW();
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_journal_balance
ON journal_transactions;

CREATE CONSTRAINT TRIGGER trg_journal_balance
AFTER INSERT OR UPDATE OF status ON journal_transactions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION assert_journal_balanced();

-- Posted journals and their postings cannot be edited or deleted.
CREATE OR REPLACE FUNCTION prevent_posted_journal_changes()
RETURNS TRIGGER AS $$
DECLARE
    journal_id UUID;
    journal_status VARCHAR(20);
BEGIN
    IF TG_TABLE_NAME = 'journal_transactions' THEN
        IF TG_OP = 'DELETE' THEN
            IF OLD.status = 'posted' THEN
                RAISE EXCEPTION 'Posted journals are immutable';
            END IF;
            RETURN OLD;
        END IF;

        IF OLD.status = 'posted' THEN
            RAISE EXCEPTION 'Posted journals are immutable';
        END IF;

        RETURN NEW;
    END IF;

    IF TG_OP = 'DELETE' THEN
        journal_id := OLD.journal_transaction_id;
    ELSE
        journal_id := OLD.journal_transaction_id;
    END IF;

    SELECT status INTO journal_status
    FROM journal_transactions
    WHERE id = journal_id;

    IF journal_status = 'posted' THEN
        RAISE EXCEPTION 'Postings in posted journals are immutable';
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_journal
ON journal_transactions;

CREATE TRIGGER trg_immutable_journal
BEFORE UPDATE OR DELETE ON journal_transactions
FOR EACH ROW EXECUTE FUNCTION prevent_posted_journal_changes();

DROP TRIGGER IF EXISTS trg_immutable_postings
ON journal_postings;

CREATE TRIGGER trg_immutable_postings
BEFORE UPDATE OR DELETE ON journal_postings
FOR EACH ROW EXECUTE FUNCTION prevent_posted_journal_changes();

-- Request idempotency
CREATE TABLE IF NOT EXISTS idempotency_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id),
    operation VARCHAR(100) NOT NULL,
    idempotency_key VARCHAR(150) NOT NULL,
    request_hash CHAR(64) NOT NULL,
    response_status INTEGER,
    response_body JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,

    UNIQUE(user_id, operation, idempotency_key)
);

-- Hashed refresh tokens; raw tokens must never be stored.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id),
    token_hash CHAR(64) UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    replaced_by_token_id UUID REFERENCES refresh_tokens(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    device_info JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS
idx_refresh_tokens_user
ON refresh_tokens(user_id);

CREATE INDEX IF NOT EXISTS
idx_refresh_tokens_expiry
ON refresh_tokens(expires_at);

INSERT INTO schema_migrations (migration_name)
VALUES ('001_financial_core.sql')
ON CONFLICT (migration_name) DO NOTHING;

COMMIT;
