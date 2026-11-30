"""GuardianNet X — Async database initialisation (SQLAlchemy 2.0 + Neo4j)."""
import logging
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession, create_async_engine, async_sessionmaker,
)
from sqlalchemy.orm import DeclarativeBase
from neo4j import AsyncGraphDatabase, AsyncDriver

from app.core.config import settings

log = logging.getLogger(__name__)


# ── PostgreSQL ────────────────────────────────────────────

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


class Base(DeclarativeBase):
    pass


async def init_db() -> None:
    """Create all tables and safely apply column migrations (called at startup)."""
    from app.models import db_models  # noqa: F401 — registers ORM models
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        migration_statements = [
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS zxcvbn_score INTEGER DEFAULT 0;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS crack_time_display VARCHAR(64) DEFAULT 'unknown';",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS zxcvbn_feedback JSONB DEFAULT '[]'::jsonb;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS breach_seen_count INTEGER DEFAULT 0;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS linked_infra_target VARCHAR(64);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS employee_code VARCHAR(32);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS role_title VARCHAR(64);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS manager_name VARCHAR(128) DEFAULT 'Vikram Mehta — VP Operations';",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS office_location VARCHAR(64) DEFAULT 'Bengaluru HQ';",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS phone_masked VARCHAR(32) DEFAULT '+91 98XXX-XX412';",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS is_flagged BOOLEAN DEFAULT FALSE;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS flag_reason VARCHAR(256);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS matched_rule VARCHAR(128);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS hibp_leaks INTEGER DEFAULT 0;",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS pivot_target VARCHAR(64);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS city VARCHAR(64);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS pet_name VARCHAR(64);",
            "ALTER TABLE employee_accounts ADD COLUMN IF NOT EXISTS hobby VARCHAR(64);",
            """
            CREATE TABLE IF NOT EXISTS uploaded_documents (
                id UUID PRIMARY KEY,
                uploaded_by_employee_id UUID REFERENCES employee_accounts(id) ON DELETE SET NULL,
                uploaded_by_username VARCHAR(64) NOT NULL DEFAULT 'unknown',
                employee_full_name VARCHAR(128),
                department VARCHAR(64) NOT NULL DEFAULT '',
                filename VARCHAR(255) NOT NULL,
                file_extension VARCHAR(16) NOT NULL DEFAULT '',
                file_size_bytes INTEGER NOT NULL DEFAULT 0,
                doc_category VARCHAR(64) NOT NULL DEFAULT 'GENERAL_DOCS',
                sensitivity_level VARCHAR(32) NOT NULL DEFAULT 'LOW',
                detected_indicators JSONB NOT NULL DEFAULT '[]'::jsonb,
                redacted_findings JSONB NOT NULL DEFAULT '[]'::jsonb,
                redacted_preview TEXT,
                exposure_status VARCHAR(32) NOT NULL DEFAULT 'PROTECTED',
                previous_exposure_status VARCHAR(32),
                exposure_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                review_status VARCHAR(32) NOT NULL DEFAULT 'SUBMITTED_TO_MANAGER',
                manager_note TEXT,
                reviewed_at TIMESTAMPTZ,
                uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """,
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS employee_full_name VARCHAR(128);",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS file_extension VARCHAR(16) DEFAULT '';",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS file_size_bytes INTEGER DEFAULT 0;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS redacted_preview TEXT;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS review_status VARCHAR(32) DEFAULT 'SUBMITTED_TO_MANAGER';",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS manager_note TEXT;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS previous_exposure_status VARCHAR(32);",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS exposure_risk_score DOUBLE PRECISION DEFAULT 0.0;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS employee_privacy_risk VARCHAR(32) DEFAULT 'LOW';",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS risk_flags JSONB DEFAULT '[]'::jsonb;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS manager_exposure_warning TEXT;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS redacted_excerpt TEXT;",
            "ALTER TABLE uploaded_documents ADD COLUMN IF NOT EXISTS popup_trigger BOOLEAN DEFAULT FALSE;",
        ]
        for stmt in migration_statements:
            try:
                await conn.execute(text(stmt))
            except Exception as e:
                log.warning("Safe migration notice: %s", e)
    log.info("PostgreSQL schema & migrations ready")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency — yields a scoped async session."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# ── Neo4j ─────────────────────────────────────────────────

_neo4j_driver: AsyncDriver | None = None


async def init_neo4j() -> None:
    global _neo4j_driver
    try:
        drv = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
        await drv.verify_connectivity()
        _neo4j_driver = drv
        log.info("Neo4j connected at %s", settings.NEO4J_URI)
    except Exception as exc:
        log.warning("Neo4j unavailable (%s) — graph sync disabled", exc)
        _neo4j_driver = None


async def close_neo4j() -> None:
    global _neo4j_driver
    if _neo4j_driver:
        await _neo4j_driver.close()
        _neo4j_driver = None


async def get_neo4j() -> AsyncDriver | None:
    return _neo4j_driver
