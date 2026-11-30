"""
GuardianNet X — Sensitive Document Audit & Compound Exposure Pydantic v2 Schemas
"""
from __future__ import annotations
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


DocCategory = Literal["BANK_STATEMENT", "PAYROLL_PII", "API_SECRETS", "GENERAL_DOCS"]
SensitivityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
ExposureStatus = Literal["EXPOSED_VIA_WEAK_AUTH", "AT_RISK_PATH", "PROTECTED"]


class UploadedDocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id:                       str
    uploaded_by_employee_id:  Optional[str] = None
    uploaded_by_username:     str = "unknown"
    employee_full_name:       Optional[str] = None
    department:               str = ""
    filename:                 str
    file_extension:           str = ""
    file_size_bytes:          int = 0
    doc_category:             str
    sensitivity_level:        str
    detected_indicators:      List[str] = Field(default_factory=list)
    redacted_findings:        List[str] = Field(default_factory=list)
    redacted_preview:         Optional[str] = None
    exposure_status:          str
    previous_exposure_status: Optional[str] = None
    exposure_risk_score:      float = 0.0
    review_status:            str = "SUBMITTED_TO_MANAGER"
    manager_note:             Optional[str] = None
    reviewed_at:              Optional[datetime] = None
    uploaded_at:              datetime
    employee_privacy_risk:    str = "LOW"
    risk_flags:               List[str] = Field(default_factory=list)
    manager_exposure_warning: Optional[str] = None
    redacted_excerpt:         Optional[str] = None
    popup_trigger:            bool = False


class DocReviewRequest(BaseModel):
    review_status: Literal["VERIFIED_BY_MANAGER", "FLAGGED_FOR_SECURITY", "SUBMITTED_TO_MANAGER"]
    manager_note:  Optional[str] = None


class DeptRiskItem(BaseModel):
    count:       int
    max_risk:    float
    exposed:     int
    at_risk:     int
    protected:   int


class DocAuditSummaryOut(BaseModel):
    total_docs:        int
    exposed_count:     int
    at_risk_count:     int
    protected_count:   int
    dept_risk_summary: Dict[str, DeptRiskItem] = Field(default_factory=dict)


class DocListResponse(BaseModel):
    documents: List[UploadedDocumentOut]
    summary:   DocAuditSummaryOut


class DocUploadResponse(BaseModel):
    document: UploadedDocumentOut
    message:  str
    warning:  Optional[str] = None


class DocReevaluateResponse(BaseModel):
    updated_count:    int
    transition_count: int
    summary:          DocAuditSummaryOut
    message:          str
