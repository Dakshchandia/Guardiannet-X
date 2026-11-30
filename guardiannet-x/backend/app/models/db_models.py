"""
GuardianNet X — SQLAlchemy ORM Models (all 7 tables)
Uses SQLAlchemy 2.0 declarative style with PostgreSQL-native types.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Enum as SAEnum,
    Float, ForeignKey, Integer, String, Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship

from app.core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── 1. ScanRun ────────────────────────────────────────────

class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    status = Column(
        SAEnum("RUNNING", "COMPLETED", "FAILED", name="scan_status"),
        nullable=False, default="RUNNING",
    )
    current_stage = Column(
        SAEnum("DISCOVER", "ASSESS", "CORRELATE", "PREDICT", "COMPLETED",
               name="scan_stage"),
        nullable=False, default="DISCOVER",
    )
    target_subnets  = Column(JSONB, nullable=False, default=list)
    started_at      = Column(DateTime(timezone=True), nullable=False, default=_now)
    completed_at    = Column(DateTime(timezone=True), nullable=True)
    error_message   = Column(Text, nullable=True)
    # Stores: assets_count, vuln_counts_by_severity, critical_assets_exposed,
    #         active_paths_count, verified_fixes_count, max_path_risk
    summary_metrics = Column(JSONB, nullable=True)

    assets      = relationship("Asset",          back_populates="scan_run", cascade="all, delete-orphan")
    paths       = relationship("AttackPath",     back_populates="scan_run", cascade="all, delete-orphan")
    verifications = relationship("VerificationReport", back_populates="scan_run", cascade="all, delete-orphan")


# ── 2. Asset ──────────────────────────────────────────────

class Asset(Base):
    __tablename__ = "assets"

    id             = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    scan_id        = Column(UUID(as_uuid=False), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False)
    container_id   = Column(String(64),  nullable=True)
    container_name = Column(String(128), nullable=True)
    image_name     = Column(String(256), nullable=True)
    hostname       = Column(String(128), nullable=True)
    ip_addresses   = Column(JSONB, nullable=False, default=list)   # list[str]
    network_zones  = Column(JSONB, nullable=False, default=list)   # list[str]
    role = Column(
        SAEnum("ENTRY_POINT", "PIVOT_SERVER", "CRITICAL_ASSET", "STANDARD",
               name="asset_role"),
        nullable=False, default="STANDARD",
    )
    criticality     = Column(Integer,  nullable=False, default=5)
    internet_exposed= Column(Boolean,  nullable=False, default=False)
    os_fingerprint  = Column(String(256), nullable=True)
    trust_targets   = Column(JSONB, nullable=False, default=list)   # list[str]
    risk_score      = Column(Float, nullable=False, default=0.0)

    scan_run       = relationship("ScanRun",    back_populates="assets")
    ports          = relationship("AssetPort",  back_populates="asset", cascade="all, delete-orphan")
    vulnerabilities= relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")


# ── 3. AssetPort ──────────────────────────────────────────

class AssetPort(Base):
    __tablename__ = "asset_ports"

    id           = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    asset_id     = Column(UUID(as_uuid=False), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    port         = Column(Integer,   nullable=False)
    protocol     = Column(String(16), nullable=False, default="tcp")
    state        = Column(String(16), nullable=False, default="open")
    service_name = Column(String(64), nullable=True)
    product      = Column(String(128), nullable=True)
    version      = Column(String(64),  nullable=True)
    cpe          = Column(String(256), nullable=True)

    asset = relationship("Asset", back_populates="ports")


# ── 4. Vulnerability ──────────────────────────────────────

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id               = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    asset_id         = Column(UUID(as_uuid=False), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    source = Column(
        SAEnum("TRIVY_CVE", "TRIVY_MISCONFIG", "WEB_DAST", name="vuln_source"),
        nullable=False,
    )
    vuln_id           = Column(String(64),  nullable=False)
    title             = Column(String(256), nullable=False, default="")
    description       = Column(Text,        nullable=False, default="")
    severity = Column(
        SAEnum("CRITICAL", "HIGH", "MEDIUM", "LOW", name="vuln_severity"),
        nullable=False, default="MEDIUM",
    )
    cvss_score        = Column(Float,       nullable=False, default=0.0)
    cvss_vector       = Column(String(128), nullable=True)
    attack_vector     = Column(String(32),  nullable=False, default="UNKNOWN")
    package_name      = Column(String(128), nullable=True)
    installed_version = Column(String(64),  nullable=True)
    fixed_version     = Column(String(64),  nullable=True)
    exploit_available = Column(Boolean,     nullable=False, default=False)

    asset = relationship("Asset", back_populates="vulnerabilities")


# ── 5. AttackPath ─────────────────────────────────────────

class AttackPath(Base):
    __tablename__ = "attack_paths"

    id              = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    scan_id         = Column(UUID(as_uuid=False), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False)
    rank            = Column(Integer, nullable=False, default=1)
    entry_asset_id  = Column(UUID(as_uuid=False), ForeignKey("assets.id"), nullable=False)
    target_asset_id = Column(UUID(as_uuid=False), ForeignKey("assets.id"), nullable=False)
    hop_asset_ids   = Column(JSONB, nullable=False, default=list)    # list[str]
    hop_hostnames   = Column(JSONB, nullable=False, default=list)    # list[str]
    # list[dict]: source, target, edge_type, ports, reason
    edge_details    = Column(JSONB, nullable=False, default=list)
    risk_score      = Column(Float, nullable=False, default=0.0)
    status = Column(
        SAEnum("REACHABLE", "BLOCKED", name="path_status"),
        nullable=False, default="REACHABLE",
    )
    ai_narrative             = Column(Text,  nullable=True)
    ai_likelihood_rationale  = Column(Text,  nullable=True)
    ai_kill_chain            = Column(JSONB, nullable=True)   # list[dict]
    ai_remediations          = Column(JSONB, nullable=True)   # list[dict]
    exposed_data_assets      = Column(JSONB, nullable=True, default=list)  # list[dict]

    scan_run      = relationship("ScanRun",  back_populates="paths")
    entry_asset   = relationship("Asset",    foreign_keys=[entry_asset_id])
    target_asset  = relationship("Asset",    foreign_keys=[target_asset_id])
    verifications = relationship("VerificationReport", back_populates="path", cascade="all, delete-orphan")


# ── 6. VerificationReport ─────────────────────────────────

class VerificationReport(Base):
    __tablename__ = "verification_reports"

    id                   = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    scan_id              = Column(UUID(as_uuid=False), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False)
    path_id              = Column(UUID(as_uuid=False), ForeignKey("attack_paths.id", ondelete="CASCADE"), nullable=False)
    action_type          = Column(String(64),  nullable=False)
    action_title         = Column(String(256), nullable=False, default="")
    target_hostname      = Column(String(128), nullable=False, default="")
    executed_at          = Column(DateTime(timezone=True), nullable=False, default=_now)
    before_status        = Column(String(32),  nullable=False, default="REACHABLE")
    after_status         = Column(String(32),  nullable=False, default="REACHABLE")
    before_risk_score    = Column(Float, nullable=False, default=0.0)
    after_risk_score     = Column(Float, nullable=False, default=0.0)
    risk_reduction_pct   = Column(Float, nullable=False, default=0.0)
    before_open_ports    = Column(JSONB, nullable=False, default=list)
    after_open_ports     = Column(JSONB, nullable=False, default=list)
    before_findings_count= Column(Integer, nullable=False, default=0)
    after_findings_count = Column(Integer, nullable=False, default=0)
    scanner_proof_logs   = Column(Text, nullable=True)
    verified             = Column(Boolean, nullable=False, default=False)

    scan_run = relationship("ScanRun",    back_populates="verifications")
    path     = relationship("AttackPath", back_populates="verifications")


# ── 7. NvdCache ───────────────────────────────────────────

class NvdCache(Base):
    __tablename__ = "nvd_cache"

    cve_id        = Column(String(32), primary_key=True)
    cvss_score    = Column(Float,       nullable=False, default=0.0)
    cvss_vector   = Column(String(128), nullable=True)
    attack_vector = Column(String(32),  nullable=False, default="UNKNOWN")
    description   = Column(Text,        nullable=False, default="")
    fetched_at    = Column(DateTime(timezone=True), nullable=False, default=_now)


# ── 8. EmployeeAccount ────────────────────────────────────

class EmployeeAccount(Base):
    __tablename__ = "employee_accounts"

    id               = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    username         = Column(String(64),  unique=True, index=True, nullable=False)
    email            = Column(String(128), unique=True, nullable=False)
    password_hash    = Column(String(256), nullable=False)   # NEVER expose in API responses
    role             = Column(String(20),  default="EMPLOYEE", nullable=False)
    full_name        = Column(String(128), nullable=False)
    dob              = Column(String(10),  nullable=True)   # YYYY-MM-DD string
    age              = Column(Integer,     nullable=True)
    department       = Column(String(64),  nullable=False, default="")
    job_title        = Column(String(64),  nullable=False, default="")
    hometown_or_city = Column(String(64),  nullable=True)
    city             = Column(String(64),  nullable=True)
    pet_or_nickname  = Column(String(64),  nullable=True)
    pet_name         = Column(String(64),  nullable=True)
    hobby_or_alias   = Column(String(64),  nullable=True)
    hobby            = Column(String(64),  nullable=True)
    favorite_number  = Column(String(16),  nullable=True)

    audit_status     = Column(String(32), default="UNAUDITED", nullable=False)
    is_flagged       = Column(Boolean,    nullable=False, default=False)
    flag_reason      = Column(String(256), nullable=True)
    risk_score             = Column(Float,       nullable=False, default=0.0)
    entropy_bits           = Column(Float,       nullable=False, default=0.0)
    matched_rule           = Column(String(128), nullable=True)
    matched_attack_rule    = Column(String(128), nullable=True)
    linked_profile_fields  = Column(JSONB,       nullable=False, default=list)
    masked_cracked_pattern = Column(String(64),  nullable=True)
    reset_required         = Column(Boolean,     nullable=False, default=False)
    last_audited_at        = Column(DateTime(timezone=True), nullable=True)

    # 4 Deep Credential & Correlation Engines fields
    zxcvbn_score           = Column(Integer,     nullable=False, default=0)
    crack_time_display     = Column(String(64),  nullable=False, default="unknown")
    zxcvbn_feedback        = Column(JSONB,       nullable=False, default=list)
    breach_seen_count      = Column(Integer,     nullable=False, default=0)
    hibp_leaks             = Column(Integer,     nullable=False, default=0)
    linked_infra_target    = Column(String(64),  nullable=True)
    pivot_target           = Column(String(64),  nullable=True)

    # HR & Corporate Directory Metadata
    employee_code          = Column(String(32),  unique=True, index=True, nullable=True) # e.g. NC-EMP-1042
    role_title             = Column(String(64),  nullable=True)                          # e.g. Senior Backend Engineer
    manager_name           = Column(String(128), nullable=True, default="Vikram Mehta — VP Operations")
    office_location        = Column(String(64),  nullable=True, default="Bengaluru HQ")
    phone_masked           = Column(String(32),  nullable=True, default="+91 98XXX-XX412")
    last_login_at          = Column(DateTime(timezone=True), nullable=True)

    created_at             = Column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at             = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)

    audit_logs = relationship("PasswordAuditLog", back_populates="employee", cascade="all, delete-orphan")


# ── 9. PasswordAuditLog ───────────────────────────────────

class PasswordAuditLog(Base):
    __tablename__ = "password_audit_logs"

    id               = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    employee_id      = Column(UUID(as_uuid=False), ForeignKey("employee_accounts.id", ondelete="CASCADE"), nullable=False)
    event_type       = Column(String(32), nullable=False)
    previous_status   = Column(String(64),  nullable=False, default="UNAUDITED")
    new_status        = Column(String(64),  nullable=False)
    previous_risk_score = Column(Float,     nullable=False, default=0.0)
    new_risk_score    = Column(Float,       nullable=False, default=0.0)
    candidates_tested = Column(Integer,     nullable=False, default=0)
    duration_ms       = Column(Integer,     nullable=False, default=0)
    matched_rule      = Column(String(128), nullable=True)
    linked_fields     = Column(JSONB,       nullable=False, default=list)
    recommendation    = Column(Text,        nullable=False, default="")
    executed_at       = Column(DateTime(timezone=True), nullable=False, default=_now)

    employee = relationship("EmployeeAccount", back_populates="audit_logs")


# ── 10. UploadedDocument ──────────────────────────────────

class UploadedDocument(Base):
    __tablename__ = "uploaded_documents"

    id                       = Column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    uploaded_by_employee_id  = Column(UUID(as_uuid=False), ForeignKey("employee_accounts.id", ondelete="SET NULL"), nullable=True)
    uploaded_by_username     = Column(String(64),  nullable=False, default="unknown")
    employee_full_name       = Column(String(128), nullable=True)
    department               = Column(String(64),  nullable=False, default="")
    filename                 = Column(String(255), nullable=False)
    file_extension           = Column(String(16),  nullable=False, default="")
    file_size_bytes          = Column(Integer,     nullable=False, default=0)
    doc_category             = Column(String(64),  nullable=False, default="GENERAL_DOCS")
    sensitivity_level        = Column(String(32),  nullable=False, default="LOW")
    detected_indicators      = Column(JSONB,       nullable=False, default=list)
    redacted_findings        = Column(JSONB,       nullable=False, default=list)
    redacted_preview         = Column(Text,        nullable=True)
    exposure_status          = Column(String(32),  nullable=False, default="PROTECTED")
    previous_exposure_status = Column(String(32),  nullable=True)
    exposure_risk_score      = Column(Float,       nullable=False, default=0.0)
    review_status            = Column(String(32),  nullable=False, default="SUBMITTED_TO_MANAGER") # SUBMITTED_TO_MANAGER, VERIFIED_BY_MANAGER, FLAGGED_FOR_SECURITY
    manager_note             = Column(Text,        nullable=True)
    reviewed_at              = Column(DateTime(timezone=True), nullable=True)
    uploaded_at              = Column(DateTime(timezone=True), nullable=False, default=_now)
    employee_privacy_risk    = Column(String(32),  nullable=False, default="LOW")
    risk_flags               = Column(JSONB,       nullable=False, default=list)
    manager_exposure_warning = Column(Text,        nullable=True)
    redacted_excerpt         = Column(Text,        nullable=True)
    popup_trigger            = Column(Boolean,     nullable=False, default=False)

    employee = relationship("EmployeeAccount", backref="uploaded_documents")

