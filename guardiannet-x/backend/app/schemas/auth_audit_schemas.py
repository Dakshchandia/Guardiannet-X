"""
GuardianNet X — Auth & Password Audit Pydantic v2 Schemas
"""
from __future__ import annotations
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator
from app.schemas.doc_audit_schemas import UploadedDocumentOut


# ── Registration / creation ───────────────────────────────

class EmployeeCreateRequest(BaseModel):
    username:         str = Field(min_length=3, max_length=64)
    email:            EmailStr
    password:         str = Field(min_length=4, max_length=128)
    role:             Literal["MANAGER", "EMPLOYEE"] = "EMPLOYEE"
    full_name:        str = Field(min_length=2, max_length=128)
    dob:              Optional[str]  = None   # YYYY-MM-DD
    age:              Optional[int]  = None
    department:       str = Field(default="", max_length=64)
    job_title:        str = Field(default="", max_length=64)
    role_title:       Optional[str]  = None
    employee_code:    Optional[str]  = None
    manager_name:     Optional[str]  = None
    office_location:  Optional[str]  = None
    phone_masked:     Optional[str]  = None
    hometown_or_city: Optional[str]  = None
    city:             Optional[str]  = None
    pet_or_nickname:  Optional[str]  = None
    pet_name:         Optional[str]  = None
    hobby_or_alias:   Optional[str]  = None
    hobby:            Optional[str]  = None
    favorite_number:  Optional[Union[str, int]] = None

    @field_validator("favorite_number", mode="before")
    @classmethod
    def _fav_num_str(cls, v: Any) -> Optional[str]:
        return str(v) if v is not None else None

    @field_validator("username", mode="before")
    @classmethod
    def _username_safe(cls, v: Any) -> str:
        import re
        if not v or not isinstance(v, str):
            raise ValueError("Username is required")
        # Normalize: trim, lowercase, replace spaces with dot
        cleaned = re.sub(r"\s+", ".", v.strip().lower())
        cleaned = re.sub(r"[^a-z0-9._\-]", "", cleaned)
        if len(cleaned) < 3:
            raise ValueError("Username must be at least 3 characters")
        return cleaned

    @field_validator("dob", mode="before")
    @classmethod
    def _dob_normalize(cls, v: Any) -> Optional[str]:
        if not v:
            return None
        v = str(v).strip()
        import re
        # If YYYY-MM-DD
        if re.match(r"^\d{4}-\d{2}-\d{2}$", v):
            return v
        # If DD-MM-YYYY or DD/MM/YYYY
        m = re.match(r"^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$", v)
        if m:
            d, m_val, y = m.groups()
            return f"{y}-{int(m_val):02d}-{int(d):02d}"
        return v


# ── Login ─────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


# ── Profile update ────────────────────────────────────────

class EmployeeProfileUpdate(BaseModel):
    full_name:        Optional[str] = None
    dob:              Optional[str] = None
    age:              Optional[int] = None
    department:       Optional[str] = None
    job_title:        Optional[str] = None
    role_title:       Optional[str] = None
    manager_name:     Optional[str] = None
    office_location:  Optional[str] = None
    phone_masked:     Optional[str] = None
    hometown_or_city: Optional[str] = None
    pet_or_nickname:  Optional[str] = None
    hobby_or_alias:   Optional[str] = None
    favorite_number:  Optional[str] = None


# ── Password change ───────────────────────────────────────

class PasswordChangeRequest(BaseModel):
    new_password: str = Field(min_length=4, max_length=128)


# ── Output schemas ────────────────────────────────────────

class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id:                 str
    employee_id:        str
    event_type:         str
    previous_status:    str
    new_status:         str
    previous_risk_score: float
    new_risk_score:     float
    candidates_tested:  int
    duration_ms:        int
    matched_rule:       Optional[str] = None
    linked_fields:      List[str] = []
    recommendation:     str
    executed_at:        datetime


class EmployeeProfileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id:               str
    username:         str
    email:            str
    role:             str
    full_name:        str
    dob:              Optional[str]  = None
    age:              Optional[int]  = None
    department:       str
    job_title:        str
    role_title:       Optional[str]  = None
    employee_code:    Optional[str]  = None
    manager_name:     Optional[str]  = None
    office_location:  Optional[str]  = None
    phone_masked:     Optional[str]  = None
    last_login_at:    Optional[datetime] = None
    hometown_or_city: Optional[str]  = None
    city:             Optional[str]  = None
    pet_or_nickname:  Optional[str]  = None
    pet_name:         Optional[str]  = None
    hobby_or_alias:   Optional[str]  = None
    hobby:            Optional[str]  = None
    favorite_number:  Optional[Union[str, int]] = None

    @field_validator("favorite_number", mode="before")
    @classmethod
    def _fav_num_str(cls, v: Any) -> Optional[str]:
        return str(v) if v is not None else None
    # password_hash deliberately excluded
    audit_status:          str
    is_flagged:            bool           = False
    flag_reason:           Optional[str]  = None
    risk_score:            float
    entropy_bits:          float
    matched_rule:          Optional[str]  = None
    matched_attack_rule:   Optional[str]  = None
    linked_profile_fields: List[str]      = []
    masked_cracked_pattern: Optional[str] = None
    reset_required:        bool
    last_audited_at:       Optional[datetime] = None
    # 4 Deep Analysis Engines telemetry
    zxcvbn_score:          int = 0
    crack_time_display:    str = "unknown"
    zxcvbn_feedback:       List[str] = []
    breach_seen_count:     int = 0
    hibp_leaks:            int = 0
    linked_infra_target:   Optional[str] = None
    pivot_target:          Optional[str] = None
    # Document Exposure Telemetry per employee
    uploaded_doc_count:    int = 0
    exposed_doc_count:     int = 0
    pending_review_count:  int = 0
    created_at:            datetime
    # Computed display fields
    warning_message:       Optional[str] = None

    @model_validator(mode="after")
    def _sync_aliases(self):
        if not self.city and self.hometown_or_city:
            self.city = self.hometown_or_city
        elif not self.hometown_or_city and self.city:
            self.hometown_or_city = self.city

        if not self.pet_name and self.pet_or_nickname:
            self.pet_name = self.pet_or_nickname
        elif not self.pet_or_nickname and self.pet_name:
            self.pet_or_nickname = self.pet_name

        if not self.hobby and self.hobby_or_alias:
            self.hobby = self.hobby_or_alias
        elif not self.hobby_or_alias and self.hobby:
            self.hobby_or_alias = self.hobby

        if not self.matched_rule and self.matched_attack_rule:
            self.matched_rule = self.matched_attack_rule
        elif not self.matched_attack_rule and self.matched_rule:
            self.matched_attack_rule = self.matched_rule

        if self.hibp_leaks == 0 and self.breach_seen_count > 0:
            self.hibp_leaks = self.breach_seen_count
        elif self.breach_seen_count == 0 and self.hibp_leaks > 0:
            self.breach_seen_count = self.hibp_leaks

        if not self.pivot_target and self.linked_infra_target:
            self.pivot_target = self.linked_infra_target
        elif not self.linked_infra_target and self.pivot_target:
            self.linked_infra_target = self.pivot_target

        status = (self.audit_status or "").upper()
        if status == "VERIFIED_SECURE":
            self.is_flagged = False
            self.flag_reason = None
            self.reset_required = False
            self.risk_score = 5.0
        elif not self.is_flagged:
            if status.startswith("CRACKED") or status in ("AT_RISK", "WEAK_POLICY") or self.risk_score >= 70:
                self.is_flagged = True
                if not self.flag_reason:
                    if status.startswith("CRACKED"):
                        self.flag_reason = f"CRACKED_HASH: {self.matched_rule or 'OSINT_PATTERN'}"
                    elif status == "WEAK_POLICY":
                        self.flag_reason = f"WEAK_PASSWORD_ZXCVBN: Score {self.zxcvbn_score}/4"
                    elif self.hibp_leaks > 0:
                        self.flag_reason = f"HIBP_BREACH_EXPOSURE: {self.hibp_leaks} leaks"
                    else:
                        self.flag_reason = "ELEVATED_CREDENTIAL_RISK"
        return self


class PasswordChangeVerificationOut(BaseModel):
    employee_id:        str
    username:           str
    before_status:      str
    after_status:       str
    before_risk_score:  float
    after_risk_score:   float
    risk_reduction_pct: float
    candidates_tested:  int
    duration_ms:        int
    matched_rule:       Optional[str] = None
    masked_pattern:     Optional[str] = None
    verified_secure:    bool
    recommendation:     str
    zxcvbn_score:        int = 0
    crack_time_display:  str = "unknown"
    zxcvbn_feedback:     List[str] = []
    breach_seen_count:   int = 0
    linked_infra_target: Optional[str] = None


# ── Manager dashboard ─────────────────────────────────────

class AuditKpis(BaseModel):
    total_employees:      int
    cracked_count:        int
    weak_policy_count:    int
    secure_count:         int
    unaudited_count:      int
    avg_credential_risk:  float
    crack_rate_pct:       float


class EmployeeListResponse(BaseModel):
    kpis:      AuditKpis
    employees: List[EmployeeProfileOut]
    recent_logs: List[AuditLogOut] = []


# ── Attack run ────────────────────────────────────────────

class AttackRunRequest(BaseModel):
    employee_id: Optional[str] = None   # None → attack all employees


class AttackRunResponse(BaseModel):
    message:                 str
    total_employees:         int
    total_candidates_tested: int
    cracked_accounts:        List[Dict[str, Any]]
    execution_time_ms:       int
    crack_rate_pct:          float


# ── Seed demo ─────────────────────────────────────────────

class SeedDemoResponse(BaseModel):
    seeded: List[Dict[str, Any]]
    message: str


# ── Portal Feed ───────────────────────────────────────────

class DepartmentRollup(BaseModel):
    department:      str
    total_employees: int
    avg_risk_score:  float
    cracked_count:   int
    secure_count:    int


class PortalFeedResponse(BaseModel):
    total_registered:     int
    active_alerts_count:  int
    department_rollups:   List[DepartmentRollup]
    recent_registrations: List[EmployeeProfileOut]
    recent_audit_logs:    List[AuditLogOut]
    active_alerts:        List[EmployeeProfileOut]


# ── Enterprise HR & Dossier Responses ──────────────────────

class EmployeeDossierResponse(BaseModel):
    employee:         EmployeeProfileOut
    documents:        List[UploadedDocumentOut] = Field(default_factory=list)
    security_summary: Dict[str, Any]            = Field(default_factory=dict)


class PortalEmployeeListResponse(BaseModel):
    total_employees: int
    total_docs:      int
    pending_reviews: int
    exposed_docs:    int
    employees:       List[EmployeeProfileOut]
