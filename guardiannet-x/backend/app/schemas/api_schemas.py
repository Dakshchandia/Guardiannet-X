"""
GuardianNet X — Pydantic v2 API Schemas
Strict DTOs for all request/response payloads.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


# ── Shared ────────────────────────────────────────────────

class OrmBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ── ScanRun ────────���──────────────────────────────────────

class ScanRunOut(OrmBase):
    id:              str
    status:          str
    current_stage:   str
    target_subnets:  List[str]
    started_at:      datetime
    completed_at:    Optional[datetime] = None
    error_message:   Optional[str]      = None
    summary_metrics: Optional[Dict[str, Any]] = None


# ── AssetPort ─────────────────────────────────────────────

class AssetPortOut(OrmBase):
    id:           str
    port:         int
    protocol:     str
    state:        str
    service_name: Optional[str] = None
    product:      Optional[str] = None
    version:      Optional[str] = None
    cpe:          Optional[str] = None


# ── Asset ─────────────────────────���───────────────────────

class AssetOut(OrmBase):
    id:               str
    scan_id:          str
    container_id:     Optional[str] = None
    container_name:   Optional[str] = None
    image_name:       Optional[str] = None
    hostname:         Optional[str] = None
    ip_addresses:     List[str]     = []
    network_zones:    List[str]     = []
    role:             str
    criticality:      int
    internet_exposed: bool
    os_fingerprint:   Optional[str] = None
    trust_targets:    List[str]     = []
    risk_score:       float
    ports:            List[AssetPortOut]    = []
    vulnerabilities:  List["VulnerabilityOut"] = []


# ── Vulnerability ─────────────────────────────────────────

class VulnerabilityOut(OrmBase):
    id:                str
    asset_id:          str
    source:            str
    vuln_id:           str
    title:             str
    description:       str
    severity:          str
    cvss_score:        float
    cvss_vector:       Optional[str] = None
    attack_vector:     str
    package_name:      Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version:     Optional[str] = None
    exploit_available: bool


# ── AttackPath ────────────────────────────────────────────

class AttackPathOut(OrmBase):
    id:              str
    scan_id:         str
    rank:            int
    entry_asset_id:  str
    target_asset_id: str
    hop_asset_ids:   List[str]
    hop_hostnames:   List[str]
    edge_details:    List[Dict[str, Any]]
    risk_score:      float
    status:          str
    ai_narrative:    Optional[str]              = None
    ai_likelihood_rationale: Optional[str]      = None
    ai_kill_chain:   Optional[List[Dict[str, Any]]] = None
    ai_remediations: Optional[List[Dict[str, Any]]] = None
    exposed_data_assets: List[Dict[str, Any]]   = []


# ── VerificationReport ────────────────────────────────────

class VerificationReportOut(OrmBase):
    id:                    str
    scan_id:               str
    path_id:               str
    action_type:           str
    action_title:          str
    target_hostname:       str
    executed_at:           datetime
    before_status:         str
    after_status:          str
    before_risk_score:     float
    after_risk_score:      float
    risk_reduction_pct:    float
    before_open_ports:     List[int]
    after_open_ports:      List[int]
    before_findings_count: int
    after_findings_count:  int
    scanner_proof_logs:    Optional[str] = None
    verified:              bool


# ── KPI / Posture ─────────────────────────────────────────

class VulnCountsBySeverity(BaseModel):
    CRITICAL: int = 0
    HIGH:     int = 0
    MEDIUM:   int = 0
    LOW:      int = 0


class PostureKpis(BaseModel):
    assets_discovered:      int
    vuln_counts_by_severity: VulnCountsBySeverity
    critical_assets_exposed: int
    active_paths_count:      int
    verified_fixes_count:    int
    max_path_risk:           float


# ── React Flow graph shapes ────────────────────────────────

class RFNodeData(BaseModel):
    label:            str
    hostname:         str
    ip_addresses:     List[str]
    network_zones:    List[str]
    role:             str
    criticality:      int
    internet_exposed: bool
    risk_score:       float
    cve_count:        int
    critical_cve_count: int
    simulation_state: Optional[str] = None   # ENTRY | COMPROMISED | AT_RISK | CONTAINED


class RFNode(BaseModel):
    id:       str
    type:     str = "securityAsset"
    position: Dict[str, float]
    data:     RFNodeData


class RFEdge(BaseModel):
    id:        str
    source:    str
    target:    str
    type:      str = "attackPath"
    data:      Dict[str, Any] = Field(default_factory=dict)
    animated:  bool = False


class GraphPayload(BaseModel):
    nodes: List[RFNode]
    edges: List[RFEdge]


# ── Dashboard state (GET /api/v1/scans/latest) ────────────

class DashboardStateResponse(BaseModel):
    scan_run:        Optional[ScanRunOut]            = None
    kpis:            Optional[PostureKpis]           = None
    assets:          List[AssetOut]                  = []
    vulnerabilities: List[VulnerabilityOut]          = []
    attack_paths:    List[AttackPathOut]             = []
    graph:           Optional[GraphPayload]          = None
    verifications:   List[VerificationReportOut]     = []
    active_profile:  Optional[str]                   = "FINTECH_3TIER"
    data_leakage:    Optional["DataLeakageSummary"]  = None


# ── Scan start ────────────────────────────────────────────

class StartScanResponse(BaseModel):
    scan_id: str


# ── What-If ───────────────────────────────────────────────

class WhatIfRequest(BaseModel):
    scan_id:              str
    compromised_node_id:  str
    blocked_edge_ids:     List[str] = []


class NodeState(BaseModel):
    node_id:   str
    hostname:  str
    state:     Literal["ENTRY", "COMPROMISED", "AT_RISK", "CONTAINED"]


class WhatIfResponse(BaseModel):
    node_states:          List[NodeState]
    blast_radius_pct:     float
    exposed_crown_jewels: List[str]
    simulated_paths:      List[str]
    exposed_data_assets:  List["ExposedDataAsset"] = []


# ── Data-Leakage ──────────────────────────────────────────

class ExposedDataAsset(BaseModel):
    asset_hostname: str
    leak_vector:    str
    data_class:     str    # PII | FINANCIAL | CREDENTIALS | CONFIG
    record_count:   int    # -1 = unknown
    redacted_proof: str    # masked sample, never raw PII
    severity:       str    # CRITICAL | HIGH | MEDIUM
    reachable:      bool


class DataLeakageSummary(BaseModel):
    total_exposures: int
    data_classes:    List[str]
    summary:         str
    severity:        str        # CRITICAL | HIGH | SAFE
    exposures:       List[ExposedDataAsset] = []


# ── Lab Profiles ──────────────────────────────────────────

class LabProfileOut(BaseModel):
    id:             str
    name:           str
    description:    str
    icon:           str
    risk_level:     str
    expected_paths: int
    active:         bool


class SwitchProfileRequest(BaseModel):
    profile_id: Literal[
        "FINTECH_3TIER",
        "API_KEY_LEAK_MICROSERVICE",
        "ZERO_TRUST_HARDENED",
    ]


class SwitchProfileResponse(BaseModel):
    profile_id:   str
    profile_name: str
    status:       str    # SWITCHED | PARTIAL | ERROR
    message:      str
    actions:      List[Dict[str, Any]] = []
    errors:       List[Dict[str, Any]] = []


# ── Remediation / Verify ──────────────────────────────────

class VerifyRemediationRequest(BaseModel):
    scan_id:     str
    path_id:     str
    action_type: Literal[
        "ISOLATE_DMZ_TO_INTERNAL",
        "PATCH_NGINX_AND_DISABLE_PROXY",
        "LOCK_DB_NETWORK_ACCESS",
    ]


# ── Lab reset ─────────────────────────────────────────────

class LabResetResponse(BaseModel):
    status:  str
    message: str
