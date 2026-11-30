-- GuardianNet X — Critical DB Seed Data
-- Simulated sensitive customer financial records (all fictional)

INSERT INTO customer_financials (customer_name, email, phone, account_number, account_tier, balance, ssn_last4, credit_score) VALUES
('Alice Johnson',      'alice.j@example.com',    '555-0101', 'ACC-00000001', 'premium',   125430.50, '4321', 780),
('Bob Martinez',       'bob.m@example.com',      '555-0102', 'ACC-00000002', 'standard',   18200.75, '5678', 650),
('Carol Williams',     'carol.w@example.com',    '555-0103', 'ACC-00000003', 'premium',   340000.00, '9012', 820),
('David Chen',         'david.c@example.com',    '555-0104', 'ACC-00000004', 'enterprise',980000.00, '3456', 900),
('Eva Rodriguez',      'eva.r@example.com',      '555-0105', 'ACC-00000005', 'standard',    5400.20, '7890', 590),
('Frank Thompson',     'frank.t@example.com',    '555-0106', 'ACC-00000006', 'premium',    67800.00, '2345', 755),
('Grace Kim',          'grace.k@example.com',    '555-0107', 'ACC-00000007', 'enterprise',1200000.00,'6789', 940),
('Henry Patel',        'henry.p@example.com',    '555-0108', 'ACC-00000008', 'standard',   22100.00, '0123', 620),
('Isabel Santos',      'isabel.s@example.com',   '555-0109', 'ACC-00000009', 'premium',    89500.00, '4567', 790),
('James Wilson',       'james.w@example.com',    '555-0110', 'ACC-00000010', 'standard',   11300.00, '8901', 640),
('Karen Lee',          'karen.l@example.com',    '555-0111', 'ACC-00000011', 'premium',   156000.00, '2346', 810),
('Liam Brown',         'liam.b@example.com',     '555-0112', 'ACC-00000012', 'enterprise', 450000.00,'6790', 880),
('Maria Garcia',       'maria.g@example.com',    '555-0113', 'ACC-00000013', 'standard',    8900.50, '0124', 560),
('Nathan Davis',       'nathan.d@example.com',   '555-0114', 'ACC-00000014', 'premium',    73200.00, '4568', 745),
('Olivia Taylor',      'olivia.t@example.com',   '555-0115', 'ACC-00000015', 'standard',   29800.00, '8902', 680),
('Peter Anderson',     'peter.a@example.com',    '555-0116', 'ACC-00000016', 'enterprise', 2100000.00,'2347',960),
('Quinn Jackson',      'quinn.j@example.com',    '555-0117', 'ACC-00000017', 'standard',   14600.00, '6791', 600),
('Rachel White',       'rachel.w@example.com',   '555-0118', 'ACC-00000018', 'premium',    98700.00, '0125', 800),
('Samuel Harris',      'samuel.h@example.com',   '555-0119', 'ACC-00000019', 'standard',    6200.00, '4569', 540),
('Tina Martin',        'tina.m@example.com',     '555-0120', 'ACC-00000020', 'premium',   210000.00, '8903', 835);

INSERT INTO transactions (customer_id, amount, tx_type, description) VALUES
(1, 5000.00, 'DEBIT',  'Wire transfer — international'),
(1, 1200.50, 'CREDIT', 'Payroll deposit'),
(4, 50000.00,'DEBIT',  'Investment account transfer'),
(7, 100000.00,'CREDIT','Dividend payment'),
(16,500000.00,'DEBIT', 'Real estate escrow');

INSERT INTO api_keys (service_name, api_key) VALUES
('payment-gateway',  'pk_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX'),
('crm-integration',  'crm_api_key_YYYYYYYYYYYYYYYY'),
('analytics-service','analytics_sk_ZZZZZZZZZZZZZZZZ');
