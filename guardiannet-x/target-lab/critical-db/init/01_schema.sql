-- GuardianNet X — Critical DB Schema
-- Crown-jewel database: customer financial records
-- Intentional weak pg_hba trust auth configured via POSTGRES_HOST_AUTH_METHOD=trust

CREATE TABLE IF NOT EXISTS customer_financials (
    id              SERIAL PRIMARY KEY,
    customer_name   VARCHAR(100) NOT NULL,
    email           VARCHAR(150) NOT NULL,
    phone           VARCHAR(20),
    account_number  VARCHAR(20) UNIQUE NOT NULL,
    account_tier    VARCHAR(20) DEFAULT 'standard',
    balance         NUMERIC(12, 2) DEFAULT 0.00,
    ssn_last4       CHAR(4),
    credit_score    INTEGER,
    created_at      TIMESTAMP DEFAULT NOW(),
    updated_at      TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transactions (
    id              SERIAL PRIMARY KEY,
    customer_id     INTEGER REFERENCES customer_financials(id),
    amount          NUMERIC(12, 2) NOT NULL,
    tx_type         VARCHAR(20) NOT NULL,
    description     VARCHAR(255),
    tx_timestamp    TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
    id              SERIAL PRIMARY KEY,
    service_name    VARCHAR(100) NOT NULL,
    api_key         VARCHAR(255) NOT NULL,  -- intentional sensitive data in DB
    created_at      TIMESTAMP DEFAULT NOW(),
    active          BOOLEAN DEFAULT TRUE
);

-- Grant full access to dbadmin (weak permission model)
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO dbadmin;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO dbadmin;
