"""
GuardianNet X — Sensitive Document Audit & Compound Exposure API Routes
Mounted at /api/v1/docs
"""
from __future__ import annotations
from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.sync_broadcaster import sync_broadcaster
from app.doc_audit.doc_scanner_service import scan_employee_document_risk
from app.doc_audit.inspector import (
    calculate_doc_exposure_risk,
    check_active_internal_attack_paths,
    extract_text_safely,
    generate_redacted_preview,
    inspect_document_content,
    re_evaluate_all_documents,
)
from app.models.db_models import EmployeeAccount, UploadedDocument
from app.schemas.doc_audit_schemas import (
    DeptRiskItem,
    DocAuditSummaryOut,
    DocListResponse,
    DocReevaluateResponse,
    DocReviewRequest,
    DocUploadResponse,
    UploadedDocumentOut,
)

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/docs", tags=["Sensitive Document Audit"])

MAX_DOC_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB safe limit


def _build_doc_out(doc: UploadedDocument) -> UploadedDocumentOut:
    return UploadedDocumentOut(
        id=str(doc.id),
        uploaded_by_employee_id=str(doc.uploaded_by_employee_id) if doc.uploaded_by_employee_id else None,
        uploaded_by_username=doc.uploaded_by_username,
        employee_full_name=doc.employee_full_name,
        department=doc.department,
        filename=doc.filename,
        file_extension=doc.file_extension or "",
        file_size_bytes=doc.file_size_bytes or 0,
        doc_category=doc.doc_category,
        sensitivity_level=doc.sensitivity_level,
        detected_indicators=doc.detected_indicators or [],
        redacted_findings=doc.redacted_findings or [],
        redacted_preview=doc.redacted_preview,
        exposure_status=doc.exposure_status,
        previous_exposure_status=doc.previous_exposure_status,
        exposure_risk_score=doc.exposure_risk_score,
        review_status=doc.review_status or "SUBMITTED_TO_MANAGER",
        manager_note=doc.manager_note,
        reviewed_at=doc.reviewed_at,
        uploaded_at=doc.uploaded_at,
        employee_privacy_risk=getattr(doc, "employee_privacy_risk", "LOW") or "LOW",
        risk_flags=getattr(doc, "risk_flags", []) or [],
        manager_exposure_warning=getattr(doc, "manager_exposure_warning", None),
        redacted_excerpt=getattr(doc, "redacted_excerpt", None) or (doc.redacted_preview[:400] if doc.redacted_preview else None),
        popup_trigger=bool(getattr(doc, "popup_trigger", False)),
    )


# ── 1. POST /api/v1/docs/upload ────────────────────────────

@router.post("/upload", response_model=DocUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file:               UploadFile = File(...),
    department:         Optional[str] = Form(""),
    employee_username:  Optional[str] = Form(""),
    doc_category:       Optional[str] = Form(None),
    db:                 AsyncSession = Depends(get_db),
):
    """
    Upload and audit a sensitive file (financial statements, payroll sheets, API keys/configs).
    Extracts text, masks sensitive strings, and computes compound exposure risk score.
    """
    raw_bytes = await file.read(MAX_DOC_SIZE_BYTES + 1024)
    if len(raw_bytes) > MAX_DOC_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of 2 MB ({len(raw_bytes):,} bytes received).",
        )

    # Safe text extraction supporting PDF, DOCX, TXT, CSV, JSON, ENV, LOG, MD
    content_text = extract_text_safely(raw_bytes, file.filename or "unknown")

    # Run inspector
    inspection = inspect_document_content(content_text, file.filename or "unknown")

    # Override category if user explicitly chose one
    final_category = doc_category if doc_category in ["BANK_STATEMENT", "PAYROLL_PII", "API_SECRETS", "GENERAL_DOCS"] else inspection["doc_category"]

    # Match uploader employee account if specified
    uploader: Optional[EmployeeAccount] = None
    u_username = (employee_username or "").strip().lower()
    if u_username:
        res = await db.execute(
            select(EmployeeAccount).where(EmployeeAccount.username == u_username)
        )
        uploader = res.scalar_one_or_none()

    # Determine uploader department & credential audit status
    uploader_dept = (department or "").strip() or (uploader.department if uploader else "General") or "General"
    uploader_status = uploader.audit_status if uploader else "UNAUDITED"

    # Check infrastructure attack path correlation
    has_active_internal_path = await check_active_internal_attack_paths(db)

    # Compute compound exposure risk score
    risk_score, exposure_status_val = calculate_doc_exposure_risk(
        sensitivity_level=inspection["sensitivity_level"],
        indicators_count=len(inspection["detected_indicators"]),
        uploader_audit_status=uploader_status,
        has_active_internal_path=has_active_internal_path,
    )

    file_ext = Path(file.filename or "").suffix.lower().lstrip(".")
    redacted_preview_text = generate_redacted_preview(
        content_text,
        file.filename or "untitled",
        inspection["detected_indicators"],
        inspection["redacted_findings"],
    )

    # Run private-data risk scanner
    scan_risk = scan_employee_document_risk(
        content_text=content_text,
        filename=file.filename or "untitled.txt",
        uploader_username=uploader.username if uploader else (employee_username or "unknown"),
        department=uploader_dept,
        exposure_status=exposure_status_val,
        uploader_is_flagged=bool(uploader.is_flagged if uploader else False),
        pivot_target=uploader.pivot_target if uploader else None,
    )

    doc_id = str(uuid.uuid4())
    doc = UploadedDocument(
        id=doc_id,
        uploaded_by_employee_id=uploader.id if uploader else None,
        uploaded_by_username=uploader.username if uploader else (employee_username or "unknown"),
        employee_full_name=uploader.full_name if uploader else None,
        department=uploader_dept,
        filename=file.filename or "untitled.txt",
        file_extension=file_ext,
        file_size_bytes=len(raw_bytes),
        doc_category=final_category,
        sensitivity_level=inspection["sensitivity_level"],
        detected_indicators=inspection["detected_indicators"],
        redacted_findings=inspection["redacted_findings"],
        redacted_preview=redacted_preview_text,
        exposure_status=exposure_status_val,
        previous_exposure_status=None,
        exposure_risk_score=risk_score,
        review_status="SUBMITTED_TO_MANAGER",
        manager_note=None,
        reviewed_at=None,
        employee_privacy_risk=scan_risk["employee_privacy_risk"],
        risk_flags=scan_risk["risk_flags"],
        manager_exposure_warning=scan_risk["manager_exposure_warning"],
        redacted_excerpt=scan_risk["redacted_excerpt"],
        popup_trigger=scan_risk["popup_trigger"],
    )

    db.add(doc)
    await db.commit()
    await db.refresh(doc)

    doc_out = _build_doc_out(doc)

    # Real-Time SSE Broadcast to both :5173 and :3000
    try:
        await sync_broadcaster.broadcast(
            "document_scanned_popup",
            {
                "type": "document_scanned_popup",
                "document": doc_out.model_dump(mode="json"),
                "popup_trigger": doc.popup_trigger,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    except Exception as e:
        log.warning("SSE broadcast error on doc upload: %s", e)

    warning_msg: Optional[str] = None
    if exposure_status_val == "EXPOSED_VIA_WEAK_AUTH":
        warning_msg = (
            f"CRITICAL EXPOSURE: Uploaded document contains sensitive indicators and is linked to "
            f"account '{doc.uploaded_by_username}' which currently has a vulnerable or cracked password!"
        )
    elif exposure_status_val == "AT_RISK_PATH":
        warning_msg = (
            "WARNING: Document is correlated with an active reachable infrastructure attack path "
            "targeting internal enterprise services."
        )

    return DocUploadResponse(
        document=doc_out,
        message=f"Document '{doc.filename}' analyzed and ingested successfully.",
        warning=warning_msg,
    )


# ── 2. GET /api/v1/docs ────────────────────────────────────

@router.get("", response_model=DocListResponse)
async def list_documents(
    employee_id: Optional[str] = None,
    employee_username: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """Return all uploaded documents (optionally filtered by employee) and high-level exposure summary metrics."""
    query = select(UploadedDocument).order_by(UploadedDocument.uploaded_at.desc())
    if employee_id:
        query = query.where(UploadedDocument.uploaded_by_employee_id == employee_id)
    elif employee_username:
        query = query.where(UploadedDocument.uploaded_by_username == employee_username)

    res = await db.execute(query)
    docs = res.scalars().all()

    exposed_count   = 0
    at_risk_count   = 0
    protected_count = 0
    dept_map: dict[str, dict] = {}

    for d in docs:
        if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH":
            exposed_count += 1
        elif d.exposure_status == "AT_RISK_PATH":
            at_risk_count += 1
        else:
            protected_count += 1

        dept = d.department or "General"
        d_stat = dept_map.setdefault(dept, {
            "count": 0, "max_risk": 0.0, "exposed": 0, "at_risk": 0, "protected": 0,
        })
        d_stat["count"] += 1
        d_stat["max_risk"] = max(d_stat["max_risk"], d.exposure_risk_score)
        if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH":
            d_stat["exposed"] += 1
        elif d.exposure_status == "AT_RISK_PATH":
            d_stat["at_risk"] += 1
        else:
            d_stat["protected"] += 1

    summary = DocAuditSummaryOut(
        total_docs=len(docs),
        exposed_count=exposed_count,
        at_risk_count=at_risk_count,
        protected_count=protected_count,
        dept_risk_summary={k: DeptRiskItem(**v) for k, v in dept_map.items()},
    )

    return DocListResponse(
        documents=[_build_doc_out(d) for d in docs],
        summary=summary,
    )


# ── 3. POST /api/v1/docs/re-evaluate ───────────────────────

@router.post("/re-evaluate", response_model=DocReevaluateResponse)
async def trigger_doc_reevaluation(db: AsyncSession = Depends(get_db)):
    """Re-evaluate all documents against latest credential statuses and attack paths."""
    updated, transitions, dept_summary = await re_evaluate_all_documents(db)
    await db.commit()

    # Re-fetch summary
    res = await db.execute(select(UploadedDocument))
    docs = res.scalars().all()
    exposed   = sum(1 for d in docs if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH")
    at_risk   = sum(1 for d in docs if d.exposure_status == "AT_RISK_PATH")
    protected = sum(1 for d in docs if d.exposure_status == "PROTECTED")

    summary = DocAuditSummaryOut(
        total_docs=len(docs),
        exposed_count=exposed,
        at_risk_count=at_risk,
        protected_count=protected,
        dept_risk_summary={k: DeptRiskItem(**v) for k, v in dept_summary.items()},
    )

    return DocReevaluateResponse(
        updated_count=updated,
        transition_count=transitions,
        summary=summary,
        message=f"Re-evaluated {updated} documents. {transitions} exposure status transition(s) confirmed.",
    )


# ── 4. PATCH /api/v1/docs/{doc_id}/review ──────────────────

@router.patch("/{doc_id}/review", response_model=UploadedDocumentOut)
async def review_document(
    doc_id: str,
    payload: DocReviewRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Manager endpoint to review submitted sensitive documents:
    sets review_status (VERIFIED_BY_MANAGER or FLAGGED_FOR_SECURITY),
    records manager notes and reviewed_at timestamp.
    """
    res = await db.execute(select(UploadedDocument).where(UploadedDocument.id == doc_id))
    doc = res.scalar_one_or_none()
    if not doc:
        raise HTTPException(404, f"Document '{doc_id}' not found")

    doc.review_status = payload.review_status
    if payload.manager_note is not None:
        doc.manager_note = payload.manager_note
    doc.reviewed_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(doc)
    doc_out = _build_doc_out(doc)

    try:
        await sync_broadcaster.broadcast(
            "document_scanned_popup",
            {
                "type": "document_scanned_popup",
                "document": doc_out.model_dump(mode="json"),
                "popup_trigger": False,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
    except Exception:
        pass

    return doc_out


# ── 5. GET /api/v1/docs/{doc_id} ───────────────────────────

@router.get("/{doc_id}", response_model=UploadedDocumentOut)
async def get_document_details(
    doc_id: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Get complete scan report, employee privacy risk evaluation,
    and redacted excerpt for pop-out inspection.
    """
    from sqlalchemy import or_
    import uuid

    conditions = [
        UploadedDocument.filename == doc_id,
        UploadedDocument.uploaded_by_username == doc_id,
    ]
    try:
        u = uuid.UUID(doc_id)
        conditions.append(UploadedDocument.id == u)
    except (ValueError, AttributeError):
        pass
    try:
        conditions.append(UploadedDocument.id == doc_id)
    except Exception:
        pass

    res = await db.execute(select(UploadedDocument).where(or_(*conditions)))
    doc = res.scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found")

    return _build_doc_out(doc)

