-- GuardianNet X — Crown-Jewel Database Schema & Seed
-- enterprise_vault / vault_admin

-- Table 1: Customer financial records (crown jewel data)
CREATE TABLE IF NOT EXISTS customer_financials (
    id           SERIAL PRIMARY KEY,
    customer_name TEXT NOT NULL,
    account_iban  TEXT NOT NULL UNIQUE,
    balance_usd   NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    ssn_fragment  CHAR(4),
    credit_tier   VARCHAR(20) DEFAULT 'standard',
    created_at    TIMESTAMP DEFAULT NOW()
);

-- Table 2: Internal API master keys
CREATE TABLE IF NOT EXISTS api_master_keys (
    id           SERIAL PRIMARY KEY,
    service_name TEXT NOT NULL,
    secret_key   TEXT NOT NULL,
    scope        TEXT DEFAULT 'read-write',
    created_at   TIMESTAMP DEFAULT NOW()
);

-- ── Seed: customer_financials ──────────────────────────────
INSERT INTO customer_financials (customer_name, account_iban, balance_usd, ssn_fragment, credit_tier) VALUES
  ('Alice Hartmann',    'GB29NWBK60161331926819', 1250430.00, '4821', 'enterprise'),
  ('Bob Okonkwo',       'DE89370400440532013000',   85200.50, '7734', 'premium'),
  ('Carol Lindqvist',   'FR7630006000011234567890189', 340000.00, '9012', 'enterprise'),
  ('David Nakamura',    'JP0001234567890',           18900.75, '3344', 'standard'),
  ('Eva Petrov',        'RU0401234567890123456',    980000.00, '5678', 'enterprise'),
  ('Frank Osei',        'GH0012345678901234',         7400.20, '2211', 'standard'),
  ('Grace Kim',         'KR0012345678901234567',   1200000.00, '6789', 'enterprise'),
  ('Henry Walsh',       'IE29AIBK93115212345678',    22100.00, '0193', 'premium'),
  ('Isabella Santos',   'BR9700360305000010009795493P1',  89500.00, '4567', 'premium'),
  ('James Oduya',       'NG0012345678901234567890',  11300.00, '8901', 'standard'),
  ('Karen Müller',      'AT611904300234573201',     156000.00, '2346', 'premium'),
  ('Liam Chen',         'CN0012345678901234567',    450000.00, '6790', 'enterprise'),
  ('Maria Ferreira',    'PT50000201231234567890154',   8900.50, '0124', 'standard'),
  ('Nathan Bishop',     'AU1234567890123456',        73200.00, '4568', 'premium'),
  ('Olivia Tremblay',   'CA0012345678901234',        29800.00, '8902', 'standard'),
  ('Peter Volkov',      'RU1234567890123456789',   2100000.00, '2347', 'enterprise'),
  ('Quinn Adebayo',     'NG9876543210987654321098',  14600.00, '6791', 'standard'),
  ('Rachel Nguyen',     'VN0012345678901234',        98700.00, '0125', 'premium'),
  ('Samuel Eriksson',   'SE3550000000054910000003',   6200.00, '4569', 'standard'),
  ('Tina Mwangi',       'KE0012345678901234567',    210000.00, '8903', 'premium');

-- ── Seed: api_master_keys ──────────────────────────────────
INSERT INTO api_master_keys (service_name, secret_key, scope) VALUES
  ('payment-gateway',   'pgw_live_sk_XXXXXXXXXXXXXXXXXXXXXXXXXXX', 'payments:write'),
  ('crm-integration',   'crm_sk_YYYYYYYYYYYYYYYYYYYYYY',           'crm:read-write'),
  ('analytics-service', 'anlyt_sk_ZZZZZZZZZZZZZZZZZZZZ',          'analytics:read'),
  ('fraud-detection',   'fraud_sk_AAAAAAAAAAAAAAAAAAAAA',         'fraud:write'),
  ('kyc-provider',      'kyc_live_BBBBBBBBBBBBBBBBBBBBB',          'kyc:full');
