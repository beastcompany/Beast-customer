CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Ten supported countries
CREATE TABLE IF NOT EXISTS countries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    country_code CHAR(2) UNIQUE NOT NULL,
    country_name VARCHAR(100) NOT NULL,
    currency_code CHAR(3) NOT NULL,
    currency_name VARCHAR(60) NOT NULL,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO countries
(country_code, country_name, currency_code, currency_name)
VALUES
('KE','Kenya','KES','Kenyan Shilling'),
('TZ','Tanzania','TZS','Tanzanian Shilling'),
('UG','Uganda','UGX','Ugandan Shilling'),
('NG','Nigeria','NGN','Nigerian Naira'),
('ZM','Zambia','ZMW','Zambian Kwacha'),
('RW','Rwanda','RWF','Rwandan Franc'),
('GH','Ghana','GHS','Ghanaian Cedi'),
('ZA','South Africa','ZAR','South African Rand'),
('US','United States','USD','US Dollar'),
('GB','United Kingdom','GBP','British Pound')
ON CONFLICT (country_code) DO NOTHING;

-- Customer and staff accounts
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(255) UNIQUE,
    phone VARCHAR(30) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    country_code CHAR(2) REFERENCES countries(country_code),
    role VARCHAR(30) NOT NULL DEFAULT 'customer',
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    CHECK (role IN ('customer','agent','merchant','staff','admin','owner')),
    CHECK (status IN ('pending','active','suspended','closed'))
);

-- Wallets
CREATE TABLE IF NOT EXISTS wallets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id),
    currency_code CHAR(3) NOT NULL,
    balance NUMERIC(20,2) NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(user_id, currency_code),
    CHECK (balance >= 0),
    CHECK (status IN ('active','frozen','closed'))
);

-- Transfer records
CREATE TABLE IF NOT EXISTS transfers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference VARCHAR(40) UNIQUE NOT NULL,
    sender_wallet_id UUID NOT NULL REFERENCES wallets(id),
    receiver_wallet_id UUID NOT NULL REFERENCES wallets(id),
    amount NUMERIC(20,2) NOT NULL,
    fee NUMERIC(20,2) NOT NULL DEFAULT 0,
    currency_code CHAR(3) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    idempotency_key VARCHAR(100) UNIQUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CHECK (amount > 0),
    CHECK (fee >= 0),
    CHECK (status IN ('pending','processing','completed','failed','reversed')),
    CHECK (sender_wallet_id <> receiver_wallet_id)
);

-- Immutable accounting entries
CREATE TABLE IF NOT EXISTS ledger_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    transfer_id UUID REFERENCES transfers(id),
    wallet_id UUID NOT NULL REFERENCES wallets(id),
    entry_type VARCHAR(10) NOT NULL,
    amount NUMERIC(20,2) NOT NULL,
    currency_code CHAR(3) NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    CHECK (entry_type IN ('debit','credit')),
    CHECK (amount > 0)
);

-- Administrative activity trail
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id UUID REFERENCES users(id),
    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(80),
    entity_id UUID,
    details JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_phone ON users(phone);
CREATE INDEX IF NOT EXISTS idx_wallets_user ON wallets(user_id);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender_wallet_id);
CREATE INDEX IF NOT EXISTS idx_transfers_receiver ON transfers(receiver_wallet_id);
CREATE INDEX IF NOT EXISTS idx_ledger_wallet ON ledger_entries(wallet_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
