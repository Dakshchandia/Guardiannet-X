"""
GuardianNet X — SQLAlchemy ORM Models
All tables use UUID primary keys and async-safe column types.
"""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean, Column, DateTime, Float, Integer,
    JSON, String, Text, ForeignKey, Enum as SAEnum, func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.core.database import Base

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _uuid() -> str:
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# ScanRun — top-level pipeline execution record
# ---------------------------------------------------------------------------

class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(String(36), primary_key=True, default=_uuid)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True)
    status = Column(
        SAEnum("RUNNING", "COMPLETED", "FAILED", name="scan_status"),
        default="RUNNING",
        nullable=False,
    )
    target_subnets = Column(String(255), nullable=False)
    stage = Column(String(50), default="DISCOVER", nullable=False)
    error_detail = Column(Text, nullable=True)

    assets = relationship("Asset", back_populates="scan_run", cascade="all, delete-orphan")
    attack_paths = relationship("AttackPath", back_populates="scan_run", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# Asset — discovered host
# ---------------------------------------------------------------------------

class Asset(Base):
    __tablename__ = "assets"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_run_id = Column(String(36), ForeignKey("scan_runs.id"), nullable=False)
    ip = Column(String(45), nullable=False)
    hostname = Column(String(255), nullable=True)
    mac = Column(String(17), nullable=True)
    os_info = Column(String(255), nullable=True)
    role = Column(
        SAEnum("ENTRY_POINT", "PIVOT_SERVER", "CRITICAL_ASSET", "UNKNOWN", name="asset_role"),
        default="UNKNOWN",
        nullable=False,
    )
    criticality = Column(Integer, default=5, nullable=False)   # 1-10
    network_zone = Column(String(50), nullable=True)            # dmz_net | internal_net
    internet_exposed = Column(Boolean, default=False, nullable=False)
    container_name = Column(String(255), nullable=True)
    container_image = Column(String(255), nullable=True)
    cve_count = Column(Integer, default=0, nullable=False)
    max_cvss = Column(Float, default=0.0, nullable=False)
    discovered_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan_run = relationship("ScanRun", back_populates="assets")
    ports = relationship("Port", back_populates="asset", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")
    zap_alerts = relationship("ZapAlert", back_populates="asset", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# Port — open port on an asset
# ---------------------------------------------------------------------------

class Port(Base):
    __tablename__ = "ports"

    id = Column(String(36), primary_key=True, default=_uuid)
    asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False)
    port = Column(Integer, nullable=False)
    protocol = Column(String(10), default="tcp", nullable=False)
    state = Column(String(20), default="open", nullable=False)
    service = Column(String(100), nullable=True)
    product = Column(String(255), nullable=True)
    version = Column(String(255), nullable=True)
    cpe = Column(Text, nullable=True)
    extra_info = Column(Text, nullable=True)

    asset = relationship("Asset", back_populates="ports")


# ---------------------------------------------------------------------------
# Vulnerability — CVE from Trivy or NVD
# ---------------------------------------------------------------------------

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String(36), primary_key=True, default=_uuid)
    asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False)
    cve_id = Column(String(50), nullable=False)
    source = Column(SAEnum("TRIVY", "NVD", "ZAP", name="vuln_source"), default="TRIVY")
    severity = Column(
        SAEnum("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", name="vuln_severity"),
        default="UNKNOWN",
    )
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    attack_vector = Column(String(50), nullable=True)   # NETWORK | ADJACENT | LOCAL | PHYSICAL
    exploitability_score = Column(Float, nullable=True)
    cwe_id = Column(String(50), nullable=True)
    pkg_name = Column(String(255), nullable=True)
    pkg_version = Column(String(100), nullable=True)
    fixed_version = Column(String(100), nullable=True)
    description = Column(Text, nullable=True)
    published_date = Column(DateTime, nullable=True)
    last_modified = Column(DateTime, nullable=True)
    nvd_enriched = Column(Boolean, default=False)

    asset = relationship("Asset", back_populates="vulnerabilities")


# ---------------------------------------------------------------------------
# ZapAlert — OWASP ZAP finding
# ---------------------------------------------------------------------------

class ZapAlert(Base):
    __tablename__ = "zap_alerts"

    id = Column(String(36), primary_key=True, default=_uuid)
    asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False)
    alert_type = Column(String(255), nullable=False)
    risk_level = Column(
        SAEnum("HIGH", "MEDIUM", "LOW", "INFORMATIONAL", name="zap_risk"),
        default="INFORMATIONAL",
    )
    confidence = Column(String(50), nullable=True)
    url = Column(Text, nullable=True)
    method = Column(String(10), nullable=True)
    evidence = Column(Text, nullable=True)
    solution = Column(Text, nullable=True)
    reference = Column(Text, nullable=True)
    cwe_id = Column(Integer, nullable=True)
    wasc_id = Column(Integer, nullable=True)
    plugin_id = Column(String(50), nullable=True)

    asset = relationship("Asset", back_populates="zap_alerts")


# ---------------------------------------------------------------------------
# NvdCache — cached NVD API responses to respect rate limits
# ---------------------------------------------------------------------------

class NvdCache(Base):
    __tablename__ = "nvd_cache"

    cve_id = Column(String(50), primary_key=True)
    response_json = Column(JSON, nullable=False)
    cached_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    attack_vector = Column(String(50), nullable=True)
    exploitability_score = Column(Float, nullable=True)
    cwe_id = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)


# ---------------------------------------------------------------------------
# AttackPath — computed attack path from ENTRY_POINT to CRITICAL_ASSET
# ---------------------------------------------------------------------------

class AttackPath(Base):
    __tablename__ = "attack_paths"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_run_id = Column(String(36), ForeignKey("scan_runs.id"), nullable=False)
    path_nodes = Column(JSON, nullable=False)   # ordered list of asset IDs
    path_edges = Column(JSON, nullable=False)   # list of {source, target, edge_type}
    entry_node_id = Column(String(36), nullable=False)
    target_node_id = Column(String(36), nullable=False)
    hop_count = Column(Integer, nullable=False)
    risk_score = Column(Float, nullable=False)   # 0–100
    max_cvss = Column(Float, nullable=True)
    status = Column(
        SAEnum("REACHABLE", "BLOCKED", "UNKNOWN", name="path_status"),
        default="REACHABLE",
    )
    rank = Column(Integer, default=1)
    computed_at = Column(DateTime, default=datetime.utcnow)
    gemini_analysis = Column(JSON, nullable=True)

    scan_run = relationship("ScanRun", back_populates="attack_paths")
    remediation_actions = relationship("RemediationAction", back_populates="attack_path", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# RemediationAction — a fix applied to the lab
# ---------------------------------------------------------------------------

class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id = Column(String(36), primary_key=True, default=_uuid)
    path_id = Column(String(36), ForeignKey("attack_paths.id"), nullable=False)
    action_type = Column(
        SAEnum(
            "ISOLATE_INTERNAL_ROUTE",
            "PATCH_WEB_HEADERS_AND_PORT",
            "RESTRICT_DB_ACCESS",
            name="action_type_enum",
        ),
        nullable=False,
    )
    status = Column(
        SAEnum("PENDING", "EXECUTING", "COMPLETED", "FAILED", name="action_status"),
        default="PENDING",
    )
    executed_at = Column(DateTime, nullable=True)
    error_detail = Column(Text, nullable=True)
    docker_actions_log = Column(JSON, nullable=True)

    attack_path = relationship("AttackPath", back_populates="remediation_actions")
    verification_report = relationship(
        "VerificationReport", back_populates="remediation_action", uselist=False,
        cascade="all, delete-orphan",
    )


# ---------------------------------------------------------------------------
# VerificationReport — before/after evidence from re-scan
# ---------------------------------------------------------------------------

class VerificationReport(Base):
    __tablename__ = "verification_reports"

    id = Column(String(36), primary_key=True, default=_uuid)
    action_id = Column(String(36), ForeignKey("remediation_actions.id"), nullable=False)
    before_state = Column(JSON, nullable=False)
    after_state = Column(JSON, nullable=False)
    before_risk_score = Column(Float, nullable=False)
    after_risk_score = Column(Float, nullable=False)
    risk_reduction_pct = Column(Float, nullable=False)
    path_status_before = Column(String(20), nullable=False)
    path_status_after = Column(String(20), nullable=False)
    nmap_before = Column(Text, nullable=True)
    nmap_after = Column(Text, nullable=True)
    trivy_before = Column(JSON, nullable=True)
    trivy_after = Column(JSON, nullable=True)
    zap_before = Column(JSON, nullable=True)
    zap_after = Column(JSON, nullable=True)
    verified_at = Column(DateTime, default=datetime.utcnow)

    remediation_action = relationship("RemediationAction", back_populates="verification_report")
