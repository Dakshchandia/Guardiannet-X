#!/bin/bash
# Weak pg_hba.conf configuration — trust auth for internal_net subnet
# This allows connections from internal_net (172.28.2.0/24) without a password.
# Intentional misconfiguration for lab scanning purposes.
cat >> "$PGDATA/pg_hba.conf" << 'EOF'
# GuardianNet Lab: trust auth for internal_net (intentionally weak)
host    all             all             172.28.2.0/24           trust
host    all             all             127.0.0.1/32            trust
EOF

echo "pg_hba.conf updated with trust auth for 172.28.2.0/24"
