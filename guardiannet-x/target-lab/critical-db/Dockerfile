# Tier 3: critical-db — CRITICAL_ASSET
# postgres:13-alpine with weak auth config
FROM postgres:13-alpine

LABEL guardiannet.managed="true"
LABEL guardiannet.role="CRITICAL_ASSET"
LABEL guardiannet.criticality="10"
LABEL guardiannet.zone="CROWN_JEWEL_DB"

# Weak auth: allow trust/md5 from internal_net subnet
COPY pg_hba.conf /etc/postgresql/pg_hba.conf

COPY init.sql /docker-entrypoint-initdb.d/01_init.sql

EXPOSE 5432
