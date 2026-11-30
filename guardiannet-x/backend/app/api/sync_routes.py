"""
GuardianNet X — Bi-Directional Real-Time Synchronization Endpoints & SSE Stream
Wires NovaCorp Employee Hub (:3000) and GUARDIANNET X SOC (:5173) to shared PostgreSQL + SSE.
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.sync_broadcaster import sync_broadcaster
from app.models.db_models import EmployeeAccount, UploadedDocument
from app.password_audit.security import (
    hash_password, compute_entropy_bits, analyze_password_with_zxcvbn, mask_secret,
)
from app.password_audit.hibp_checker import check_pwned_password_async
from app.password_audit.audit_runner import run_audit_for_employee
from app.schemas.auth_audit_schemas import (
    EmployeeCreateRequest, EmployeeProfileOut, EmployeeProfileUpdate,
    PortalEmployeeListResponse, EmployeeListResponse, AuditKpis,
)
from app.api.auth_audit_routes import _emp_out, _build_kpis

log = logging.getLogger(__name__)

sync_router = APIRouter(prefix="/api/v1/sync", tags=["Real-Time Synchronization"])
portal_router = APIRouter(prefix="/api/v1/portal", tags=["NovaCorp Employee Portal"])
audit_alias_router = APIRouter(prefix="/api/v1/audit", tags=["Audit Aliases"])


# ── 1. SSE Stream: /api/v1/sync/events ───────────────────────

@sync_router.get("/events")
@portal_router.get("/events/stream")
@sync_router.get("/stream")
async def sse_event_stream(request: Request):
    """
    Unified Server-Sent Events (SSE) stream for NovaCorp Hub (:3000) and GuardianNet X SOC (:5173).
    Emits employee_created, employee_updated, account_flagged, credential_cracked, account_unflagged.
    """
    queue = sync_broadcaster.subscribe()

    async def _event_generator():
        # Immediate connection acknowledgment
        init_evt = {
            "type": "connected",
            "message": "Connected to GuardianNet X live bi-directional sync stream",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        yield f"data: {json.dumps(init_evt)}\n\n"

        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    # Keep-alive heartbeat comment
                    yield ": keepalive\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            sync_broadcaster.unsubscribe(queue)

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ── 2. POST /api/v1/portal/employees (Registration / Creation) ─

@portal_router.post("/employees", response_model=EmployeeProfileOut, status_code=status.HTTP_201_CREATED)
async def create_portal_employee(
    req: EmployeeCreateRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Persist new employee from NovaCorp Hub (:3000), run baseline OSINT/HIBP/zxcvbn checks,
    and broadcast `employee_created` (and `account_flagged` if weak) across SSE.
    """
    # Verify username uniqueness
    res_user = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == req.username))
    if res_user.scalar_one_or_none():
        raise HTTPException(400, f"Username '@{req.username}' already registered.")

    # Verify email uniqueness
    res_email = await db.execute(select(EmployeeAccount).where(EmployeeAccount.email == req.email))
    if res_email.scalar_one_or_none():
        raise HTTPException(400, f"Email '{req.email}' already registered.")

    hashed = hash_password(req.password)
    entropy = compute_entropy_bits(req.password)

    age_val = req.age
    if age_val is None and req.dob and "-" in req.dob:
        try:
            b_year = int(req.dob.split("-")[0])
            age_val = max(0, datetime.now(timezone.utc).year - b_year)
        except Exception:
            pass

    city_val = req.city or req.hometown_or_city or "Bengaluru HQ"
    pet_val = req.pet_name or req.pet_or_nickname or "Rover"
    hobby_val = req.hobby or req.hobby_or_alias or "Cycling"
    code_val = req.employee_code or f"NC-EMP-{abs(hash(req.username)) % 9000 + 1000}"

    emp = EmployeeAccount(
        id=str(uuid.uuid4()),
        username=req.username,
        email=req.email,
        password_hash=hashed,
        role=req.role or "EMPLOYEE",
        full_name=req.full_name,
        dob=req.dob,
        age=age_val,
        department=req.department or "Engineering",
        job_title=req.job_title or req.role_title or "Software Engineer",
        role_title=req.role_title or req.job_title or "Software Engineer",
        employee_code=code_val,
        manager_name=req.manager_name or "Vikram Mehta — VP Operations",
        office_location=req.office_location or "Bengaluru HQ",
        phone_masked=req.phone_masked or "+91 98XXX-XX412",
        hometown_or_city=city_val,
        city=city_val,
        pet_or_nickname=pet_val,
        pet_name=pet_val,
        hobby_or_alias=hobby_val,
        hobby=hobby_val,
        favorite_number=str(req.favorite_number) if req.favorite_number is not None else "42",
        audit_status="UNAUDITED",
        risk_score=10.0,
        entropy_bits=entropy,
        is_flagged=False,
        flag_reason=None,
        linked_infra_target="internal-app" if "engineer" in (req.department or "").lower() else "exposed-web",
        pivot_target="internal-app" if "engineer" in (req.department or "").lower() else "exposed-web",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(emp)
    await db.flush()

    # Deep engine evaluations: zxcvbn & HIBP
    z_res = analyze_password_with_zxcvbn(req.password, emp)
    emp.zxcvbn_score = z_res["zxcvbn_score"]
    emp.crack_time_display = z_res["crack_time_display"]
    emp.zxcvbn_feedback = z_res["zxcvbn_feedback"]

    emp.breach_seen_count = await check_pwned_password_async(req.password)
    emp.hibp_leaks = emp.breach_seen_count

    # Run cryptographic audit against profile permutation dictionary
    await run_audit_for_employee(db, emp, event_type="PORTAL_REGISTRATION_AUDIT")

    # Evaluate flag condition
    is_compromised = (
        emp.audit_status.startswith("CRACKED")
        or emp.audit_status in ("WEAK_POLICY", "AT_RISK")
        or emp.risk_score >= 70.0
        or emp.zxcvbn_score <= 1
        or emp.breach_seen_count > 0
    )
    if is_compromised:
        emp.is_flagged = True
        if emp.audit_status.startswith("CRACKED"):
            emp.flag_reason = f"CRACKED_HASH: {emp.matched_attack_rule or 'OSINT_PATTERN'}"
        elif emp.breach_seen_count > 0:
            emp.flag_reason = f"HIBP_BREACH_EXPOSURE: {emp.breach_seen_count:,} public leaks"
        elif emp.zxcvbn_score <= 1:
            emp.flag_reason = f"WEAK_PASSWORD_ZXCVBN: Score {emp.zxcvbn_score}/4 ({emp.crack_time_display})"
        else:
            emp.flag_reason = "ELEVATED_CREDENTIAL_RISK"

    await db.commit()
    await db.refresh(emp)

    emp_data = _emp_out(emp).model_dump(mode="json")

    # Broadcast real-time SSE events
    await sync_broadcaster.broadcast("employee_created", {"employee": emp_data})
    if emp.is_flagged:
        await sync_broadcaster.broadcast("account_flagged", {"employee": emp_data})

    log.info(f"[Sync] Created employee: {emp.username} (flagged={emp.is_flagged})")
    return _emp_out(emp)


# ── 3. GET /api/v1/portal/employees (Directory list) ─────────

@portal_router.get("/employees", response_model=PortalEmployeeListResponse)
async def list_portal_employees(
    search: Optional[str] = None,
    department: Optional[str] = None,
    risk_filter: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """List portal employees with live synchronized security flags."""
    query = select(EmployeeAccount).order_by(EmployeeAccount.created_at.desc())
    if department and department != "ALL":
        query = query.where(EmployeeAccount.department == department)

    res = await db.execute(query)
    all_emps = res.scalars().all()

    if search and search.strip():
        q_lower = search.strip().lower()
        all_emps = [
            e for e in all_emps
            if q_lower in (e.full_name or "").lower()
            or q_lower in (e.username or "").lower()
            or q_lower in (e.email or "").lower()
            or q_lower in (e.department or "").lower()
            or q_lower in (e.employee_code or "").lower()
            or q_lower in (e.role_title or "").lower()
        ]

    doc_res = await db.execute(select(UploadedDocument))
    all_docs = doc_res.scalars().all()

    doc_stats: dict[str, dict[str, int]] = {}
    for d in all_docs:
        emp_id = str(d.uploaded_by_employee_id) if d.uploaded_by_employee_id else ""
        if not emp_id:
            continue
        st = doc_stats.setdefault(emp_id, {"total": 0, "exposed": 0, "pending": 0})
        st["total"] += 1
        if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH":
            st["exposed"] += 1
        if (d.review_status or "SUBMITTED_TO_MANAGER") == "SUBMITTED_TO_MANAGER":
            st["pending"] += 1

    emp_outs = [_emp_out(e, doc_stats) for e in all_emps]

    # Handle filter
    if risk_filter == "FLAGGED":
        emp_outs = [e for e in emp_outs if e.is_flagged]
    elif risk_filter == "CRACKED":
        emp_outs = [e for e in emp_outs if e.audit_status.startswith("CRACKED")]
    elif risk_filter == "WEAK_POLICY":
        emp_outs = [e for e in emp_outs if e.audit_status == "WEAK_POLICY"]
    elif risk_filter == "SECURE":
        emp_outs = [e for e in emp_outs if e.audit_status == "VERIFIED_SECURE"]

    total_docs = len(all_docs)
    pending_reviews = sum(1 for d in all_docs if (d.review_status or "SUBMITTED_TO_MANAGER") == "SUBMITTED_TO_MANAGER")
    exposed_docs = sum(1 for d in all_docs if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH")

    return PortalEmployeeListResponse(
        total_employees=len(emp_outs),
        total_docs=total_docs,
        pending_reviews=pending_reviews,
        exposed_docs=exposed_docs,
        employees=emp_outs,
    )


# ── 4. PATCH /api/v1/portal/employees/{employee_id} ──────────

@portal_router.patch("/employees/{employee_id}", response_model=EmployeeProfileOut)
async def update_portal_employee(
    employee_id: str,
    payload: Dict[str, Any],
    db: AsyncSession = Depends(get_db),
):
    """
    Update employee profile or password from NovaCorp Hub (:3000).
    Re-evaluates security flags, updates document exposure, and broadcasts `employee_updated`.
    """
    res = await db.execute(
        select(EmployeeAccount).where(
            (EmployeeAccount.id == employee_id)
            | (EmployeeAccount.employee_code == employee_id)
            | (EmployeeAccount.username == employee_id)
        )
    )
    emp = res.scalar_one_or_none()
    if not emp:
        raise HTTPException(404, f"Employee '{employee_id}' not found.")

    # Update profile fields if provided
    if "full_name" in payload and payload["full_name"]:
        emp.full_name = payload["full_name"]
    if "department" in payload and payload["department"]:
        emp.department = payload["department"]
    if "city" in payload and payload["city"]:
        emp.city = payload["city"]
        emp.hometown_or_city = payload["city"]
    if "hometown_or_city" in payload and payload["hometown_or_city"]:
        emp.city = payload["hometown_or_city"]
        emp.hometown_or_city = payload["hometown_or_city"]
    if "pet" in payload and payload["pet"]:
        emp.pet_name = payload["pet"]
        emp.pet_or_nickname = payload["pet"]
    if "pet_name" in payload and payload["pet_name"]:
        emp.pet_name = payload["pet_name"]
        emp.pet_or_nickname = payload["pet_name"]
    if "hobby" in payload and payload["hobby"]:
        emp.hobby = payload["hobby"]
        emp.hobby_or_alias = payload["hobby"]
    if "favorite_number" in payload and payload["favorite_number"] is not None:
        emp.favorite_number = str(payload["favorite_number"])

    # If password update is included
    new_pwd = payload.get("new_password") or payload.get("password")
    if new_pwd and isinstance(new_pwd, str) and len(new_pwd) >= 4:
        emp.password_hash = hash_password(new_pwd)
        emp.entropy_bits = compute_entropy_bits(new_pwd)

        z_res = analyze_password_with_zxcvbn(new_pwd, emp)
        emp.zxcvbn_score = z_res["zxcvbn_score"]
        emp.crack_time_display = z_res["crack_time_display"]
        emp.zxcvbn_feedback = z_res["zxcvbn_feedback"]

        emp.breach_seen_count = await check_pwned_password_async(new_pwd)
        emp.hibp_leaks = emp.breach_seen_count

        audit_res = await run_audit_for_employee(db, emp, event_type="PASSWORD_ROTATION")
        if audit_res["new_status"] == "VERIFIED_SECURE":
            emp.is_flagged = False
            emp.flag_reason = None
            emp.reset_required = False
            emp.audit_status = "VERIFIED_SECURE"
            emp.risk_score = 5.0
            emp.matched_attack_rule = None
            emp.matched_rule = None
            emp.masked_cracked_pattern = None

            # Recompute document exposure: restore documents to PROTECTED
            await db.execute(
                update(UploadedDocument)
                .where(
                    (UploadedDocument.uploaded_by_employee_id == emp.id)
                    | (UploadedDocument.uploaded_by_username == emp.username)
                )
                .values(exposure_status="PROTECTED", exposure_risk_score=10.0)
            )

    emp.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(emp)

    emp_data = _emp_out(emp).model_dump(mode="json")
    await sync_broadcaster.broadcast("employee_updated", {"employee": emp_data})
    if not emp.is_flagged:
        await sync_broadcaster.broadcast("account_unflagged", {"employee": emp_data})

    return _emp_out(emp)


from pydantic import BaseModel, Field

class ExecuteActionRequest(BaseModel):
    action_type: str = Field(..., description="Action to execute e.g. FORCE_PASSWORD_RESET, AUDIT_EXPOSED_DOCS")
    employee_id: Optional[str] = Field(None, description="Target employee ID or username, or omit for all flagged")
    reason: Optional[str] = Field(None, description="Manager rationale or note")


# ── 6. GET /api/v1/portal/ai-suggestions ────────────────────────

@portal_router.get("/ai-suggestions")
async def get_portal_ai_suggestions(db: AsyncSession = Depends(get_db)):
    """Organization-wide Gemini AI Security Advisor briefing and priority actions."""
    from app.ai_analyst.portal_ai_advisor import get_org_ai_suggestions
    return await get_org_ai_suggestions(db)


# ── 7. GET /api/v1/portal/employees/{employee_id}/ai-advice ────

@portal_router.get("/employees/{employee_id}/ai-advice")
async def get_employee_dossier_ai_advice(employee_id: str, db: AsyncSession = Depends(get_db)):
    """Per-employee tailored Gemini AI risk explanation, remediation playbook, and manager notice snippet."""
    from app.ai_analyst.portal_ai_advisor import get_employee_ai_advice
    try:
        return await get_employee_ai_advice(db, employee_id)
    except ValueError as e:
        raise HTTPException(404, str(e))


# ── 8. POST /api/v1/portal/ai-actions/execute ───────────────────

@portal_router.post("/ai-actions/execute")
async def execute_portal_action(req: ExecuteActionRequest, db: AsyncSession = Depends(get_db)):
    """Execute one-click manager action recommended by Gemini AI."""
    from app.ai_analyst.portal_ai_advisor import execute_portal_ai_action
    return await execute_portal_ai_action(db, req.action_type, req.employee_id, req.reason)


# ── 5. GET /api/v1/audit/accounts (Synchronized accounts alias) ──

@audit_alias_router.get("/accounts", response_model=EmployeeListResponse)
async def list_audit_accounts(db: AsyncSession = Depends(get_db)):
    """Canonical account list for GUARDIANNET X SOC (:5173)."""
    kpis = await _build_kpis(db)
    res = await db.execute(select(EmployeeAccount).order_by(EmployeeAccount.created_at.desc()))
    all_emps = res.scalars().all()
    return EmployeeListResponse(
        kpis=kpis,
        employees=[_emp_out(e) for e in all_emps],
    )
