"""
GuardianNet X — NovaCorp Portal Gemini AI Security Advisor
Backed by real PostgreSQL audit and document telemetry with google-genai + deterministic fallback.
"""
import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select, update, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.db_models import EmployeeAccount, UploadedDocument, PasswordAuditLog
from app.core.sync_broadcaster import sync_broadcaster

log = logging.getLogger(__name__)


# ── Gemini Client Helper ──────────────────────────────────────────────

def _call_gemini_json(prompt: str) -> Optional[Dict[str, Any]]:
    """Calls Gemini using google-genai SDK or REST, returning parsed JSON dict or None."""
    api_key = (settings.GEMINI_API_KEY or "").strip()
    if not api_key:
        return None

    # Try google.genai SDK
    models_to_try = [
        getattr(settings, "GEMINI_MODEL", None) or "gemini-2.0-flash",
        "gemini-1.5-flash",
        "gemini-2.0-flash",
    ]
    # Remove duplicates while preserving order
    seen = set()
    models = [m for m in models_to_try if m and not (m in seen or seen.add(m))]

    for model_name in models:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=api_key)
            resp = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.2,
                )
            )
            raw = (resp.text or "").strip()
            if raw.startswith("```"):
                lines = raw.splitlines()
                end = len(lines) - 1 if lines[-1].strip() == "```" else len(lines)
                raw = "\n".join(lines[1:end])
            return json.loads(raw)
        except Exception as e_sdk:
            log.info("google-genai SDK attempt (%s) notice: %s", model_name, e_sdk)

    # Fallback to REST endpoint
    import httpx
    for model_name in models:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
            }
            with httpx.Client(timeout=8.0) as client:
                res = client.post(
                    url,
                    json=payload,
                    headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                )
                if res.status_code == 200:
                    data = res.json()
                    parts = data.get("candidates", [])[0].get("content", {}).get("parts", [])
                    raw = parts[0].get("text", "")
                    if raw.startswith("```"):
                        lines = raw.splitlines()
                        end = len(lines) - 1 if lines[-1].strip() == "```" else len(lines)
                        raw = "\n".join(lines[1:end])
                    return json.loads(raw)
        except Exception as e_rest:
            log.info("REST Gemini attempt (%s) notice: %s", model_name, e_rest)

    return None


# ── 1. Organization-Wide AI Suggestions ───────────────────────────────

async def get_org_ai_suggestions(db: AsyncSession) -> Dict[str, Any]:
    """
    Queries live PostgreSQL accounts and uploaded documents to generate
    executive briefing and prioritized remediation actions for manager dashboard.
    """
    # Query all employees
    res = await db.execute(select(EmployeeAccount).order_by(EmployeeAccount.risk_score.desc()))
    all_emps = res.scalars().all()

    # Query all documents
    doc_res = await db.execute(select(UploadedDocument))
    all_docs = doc_res.scalars().all()

    total_emps = len(all_emps)
    flagged_emps = [
        e for e in all_emps
        if e.is_flagged
        or e.audit_status in ("CRACKED_PERSONAL_LINK", "CRACKED_COMMON_PATTERN", "WEAK_POLICY")
        or e.reset_required
        or e.risk_score >= 70.0
    ]
    cracked_emps = [e for e in all_emps if e.audit_status.startswith("CRACKED")]
    weak_emps = [e for e in all_emps if e.audit_status == "WEAK_POLICY"]
    secure_emps = [e for e in all_emps if e.audit_status == "VERIFIED_SECURE"]

    flagged_count = len(flagged_emps)
    cracked_count = len(cracked_emps)
    weak_count = len(weak_emps)
    secure_count = len(secure_emps)

    # Exposed documents count
    exposed_docs = [d for d in all_docs if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH"]
    exposed_docs_count = len(exposed_docs)

    # Department rollups
    dept_counts: Dict[str, int] = {}
    dept_flagged: Dict[str, int] = {}
    for e in all_emps:
        dept = e.department or "Unassigned"
        dept_counts[dept] = dept_counts.get(dept, 0) + 1
        if e in flagged_emps:
            dept_flagged[dept] = dept_flagged.get(dept, 0) + 1

    top_dept = max(dept_flagged.items(), key=lambda x: x[1])[0] if dept_flagged else "Engineering"

    # Top 3 highest risk employees (safely structured without plaintext secrets)
    top_risk_emps = flagged_emps[:3] if flagged_emps else all_emps[:3]

    highest_risk_list = []
    for e in top_risk_emps:
        highest_risk_list.append({
            "employee_id": e.id,
            "username": e.username,
            "full_name": e.full_name or e.username,
            "department": e.department or "Engineering",
            "role_title": e.role_title or e.job_title or "Employee",
            "risk_score": float(e.risk_score),
            "pivot_target": e.pivot_target or e.linked_infra_target or "exposed-web",
            "flag_reason": e.flag_reason or e.matched_attack_rule or "Elevated credential vulnerability",
            "ai_risk_rationale": (
                f"Holds valid session to {e.pivot_target or 'internal-app'}; credentials cracked or weak ({e.flag_reason or 'OSINT pattern'}) allowing direct lateral traversal."
            ),
        })

    # Prepare prompt for Gemini
    prompt = f"""
You are the Gemini AI Security Advisor embedded in the NovaCorp Enterprise Portal.
Analyze the following live PostgreSQL security telemetry and return strict JSON:

TELEMETRY CONTEXT:
- Total registered employees: {total_emps}
- Flagged / At Risk employees: {flagged_count} (Cracked: {cracked_count}, Weak Policy: {weak_count}, Verified Secure: {secure_count})
- Sensitive documents exposed via weak authentication: {exposed_docs_count}
- Highest risk department: {top_dept} ({dept_flagged.get(top_dept, 0)} flagged users)
- Top 3 compromised identities:
  {json.dumps([{'username': h['username'], 'role': h['role_title'], 'risk': h['risk_score'], 'reason': h['flag_reason'], 'pivot': h['pivot_target']} for h in highest_risk_list])}

RETURN EXACT JSON WITH THIS STRUCTURE:
{{
  "executive_summary": "Two sentences synthesizing the overall risk posture, specifically mentioning the {flagged_count} of {total_emps} accounts flagged and the {exposed_docs_count} exposed vault documents.",
  "priority_actions": [
    {{
      "id": "action-1",
      "severity": "CRITICAL",
      "title": "Action title",
      "affected_count": {cracked_count or flagged_count},
      "impact_explanation": "One concise sentence explaining blast radius",
      "recommended_action_type": "FORCE_PASSWORD_RESET"
    }},
    {{
      "id": "action-2",
      "severity": "HIGH",
      "title": "Action title",
      "affected_count": {exposed_docs_count},
      "impact_explanation": "One concise sentence explaining file risk",
      "recommended_action_type": "AUDIT_EXPOSED_DOCS"
    }},
    {{
      "id": "action-3",
      "severity": "MEDIUM",
      "title": "Action title",
      "affected_count": {flagged_count},
      "impact_explanation": "One concise sentence explaining prevention",
      "recommended_action_type": "ENFORCE_MFA"
    }}
  ]
}}
"""

    gemini_data = await asyncio.to_thread(_call_gemini_json, prompt)

    # Deterministic fallback if Gemini is offline/unauthenticated
    if not gemini_data or not gemini_data.get("executive_summary") or not gemini_data.get("priority_actions"):
        log.info("Using deterministic telemetry advisor fallback for org suggestions")
        exec_sum = (
            f"Automated audit telemetry indicates that {flagged_count} of {total_emps} employee identities are currently flagged "
            f"with elevated credential exposure, leaving {exposed_docs_count} confidential uploaded documents at risk. "
            f"The primary attack vector pivots from weak passwords in {top_dept} into internal service and production database networks."
        )
        actions = [
            {
                "id": "action-reset-cracked",
                "severity": "CRITICAL",
                "title": f"Force Immediate Password Rotation on {cracked_count} Compromised Accounts",
                "affected_count": cracked_count if cracked_count > 0 else flagged_count,
                "impact_explanation": "Passphrases matched common dictionary or OSINT patterns, enabling direct lateral SSRF traversal into backend microservices.",
                "recommended_action_type": "FORCE_PASSWORD_RESET",
            },
            {
                "id": "action-quarantine-docs",
                "severity": "HIGH",
                "title": f"Review & Quarantine {exposed_docs_count} Exposed Vault Documents",
                "affected_count": exposed_docs_count,
                "impact_explanation": "Confidential financial payroll sheets and environment secrets are currently readable through weakly authenticated employee accounts.",
                "recommended_action_type": "AUDIT_EXPOSED_DOCS",
            },
            {
                "id": "action-enforce-zero-entropy",
                "severity": "MEDIUM",
                "title": f"Enforce Zero-Entropy OSINT Rejection for {top_dept}",
                "affected_count": flagged_count,
                "impact_explanation": "Block passwords containing employee birth dates, hometowns, or pet names at registration to eliminate OSINT wordlist vulnerability.",
                "recommended_action_type": "ENFORCE_MFA",
            },
        ]
        source = "RULE_BASED_TELEMETRY"
    else:
        exec_sum = gemini_data.get("executive_summary")
        actions = gemini_data.get("priority_actions")
        source = "GEMINI_LIVE_ADVISOR"

    return {
        "executive_summary": exec_sum,
        "priority_actions": actions,
        "highest_risk_employees": highest_risk_list,
        "total_employees": total_emps,
        "flagged_count": flagged_count,
        "exposed_documents_count": exposed_docs_count,
        "top_department": top_dept,
        "live_telemetry_summary": {
            "total_employees": total_emps,
            "flagged_count": flagged_count,
            "cracked_count": cracked_count,
            "weak_count": weak_count,
            "secure_count": secure_count,
            "exposed_docs_count": exposed_docs_count,
            "top_risk_department": top_dept,
        },
        "source": source,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }


# ── 2. Per-Employee Dossier AI Playbook ───────────────────────────────

async def get_employee_ai_advice(db: AsyncSession, employee_id: str) -> Dict[str, Any]:
    """
    Returns role-tailored AI remediation steps, blast-radius explanation,
    and a ready-to-send manager security notice for an individual employee.
    """
    conditions = [
        EmployeeAccount.username == employee_id,
        EmployeeAccount.employee_code == employee_id,
    ]
    try:
        u = uuid.UUID(employee_id)
        conditions.append(EmployeeAccount.id == u)
    except (ValueError, AttributeError):
        pass

    res = await db.execute(select(EmployeeAccount).where(or_(*conditions)))
    emp = res.scalar_one_or_none()
    if not emp:
        # Case-insensitive fallback
        res2 = await db.execute(
            select(EmployeeAccount).where(
                or_(
                    func.lower(EmployeeAccount.username) == employee_id.lower(),
                    func.lower(EmployeeAccount.employee_code) == employee_id.lower(),
                )
            )
        )
        emp = res2.scalar_one_or_none()

    if not emp:
        raise ValueError(f"Employee '{employee_id}' not found")

    # Uploaded documents
    doc_res = await db.execute(
        select(UploadedDocument).where(
            (UploadedDocument.uploaded_by_employee_id == emp.id)
            | (UploadedDocument.uploaded_by_username == emp.username)
        )
    )
    docs = doc_res.scalars().all()
    exposed_docs = [d for d in docs if d.exposure_status == "EXPOSED_VIA_WEAK_AUTH"]

    is_flagged = emp.is_flagged or emp.audit_status in ("CRACKED_PERSONAL_LINK", "CRACKED_COMMON_PATTERN", "WEAK_POLICY") or emp.reset_required
    threat_level = "CRITICAL" if emp.audit_status.startswith("CRACKED") else ("HIGH" if is_flagged else "LOW")
    pivot = emp.pivot_target or emp.linked_infra_target or "exposed-web"

    prompt = f"""
You are the Gemini AI Security Advisor analyzing an individual employee account:
- Full Name: {emp.full_name}
- Username: @{emp.username}
- Role: {emp.role_title or emp.job_title or 'Employee'} ({emp.department})
- Audit Status: {emp.audit_status}
- Flag Reason: {emp.flag_reason or 'No active credential breach'}
- Risk Score: {emp.risk_score}/100
- Pivot Vector: Traverses into {pivot}
- Uploaded Files: {len(docs)} total, {len(exposed_docs)} exposed via weak auth (e.g. {[d.filename for d in exposed_docs[:3]]})

RETURN STRICT JSON:
{{
  "why_at_risk": "Two sentences explaining how their specific job role and credential vulnerability creates breach risk for {pivot} and exposed files.",
  "remediation_steps": [
    "Step 1 specific to their credentials",
    "Step 2 specific to their documents/privileges",
    "Step 3 preventative measure"
  ],
  "manager_notice_snippet": "A professional 2-sentence notice the manager can send directly to {emp.full_name}."
}}
"""

    gemini_data = await asyncio.to_thread(_call_gemini_json, prompt)

    if not gemini_data or not gemini_data.get("why_at_risk"):
        why_at_risk = (
            f"Account @{emp.username} ({emp.role_title or 'Personnel'}) holds elevated network pivot authority into {pivot}. "
            f"Current credential status ({emp.flag_reason or emp.audit_status}) exposes {len(exposed_docs)} sensitive workplace files "
            f"to unauthorized lateral extraction."
        )
        steps = [
            f"Enforce mandatory password reset to a zero-entropy passphrase not containing '{emp.hometown_or_city or 'city'}' or birth dates.",
            f"Quarantine and review {len(exposed_docs)} exposed document(s) uploaded under {emp.department} storage.",
            "Verify remediated credentials against the GuardianNet X password audit suite before restoring unrestricted access.",
        ]
        notice = (
            f"URGENT: NovaCorp Information Security has flagged your account (@{emp.username}) due to credential vulnerability "
            f"({emp.flag_reason or 'Weak authentication'}). Please log into the Employee Self-Service Portal immediately to rotate your "
            f"password and restore compliance."
        )
        source = "RULE_BASED_TELEMETRY"
    else:
        why_at_risk = gemini_data.get("why_at_risk")
        steps = gemini_data.get("remediation_steps", [])
        notice = gemini_data.get("manager_notice_snippet")
        source = "GEMINI_LIVE_ADVISOR"

    return {
        "employee_id": emp.id,
        "username": emp.username,
        "full_name": emp.full_name or emp.username,
        "department": emp.department or "Engineering",
        "role_title": emp.role_title or emp.job_title or "Employee",
        "risk_score": float(emp.risk_score),
        "threat_level": threat_level,
        "audit_status": emp.audit_status,
        "flag_reason": emp.flag_reason,
        "pivot_target": pivot,
        "total_documents": len(docs),
        "exposed_documents": len(exposed_docs),
        "why_at_risk": why_at_risk,
        "remediation_steps": steps,
        "manager_notice_snippet": notice,
        "recommended_action_type": "FORCE_PASSWORD_RESET" if is_flagged else "AUDIT_EXPOSED_DOCS",
        "source": source,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }


# ── 3. One-Click Manager Action Execution ─────────────────────────────

async def execute_portal_ai_action(
    db: AsyncSession,
    action_type: str,
    employee_id: Optional[str] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes an actionable AI security recommendation:
    - FORCE_PASSWORD_RESET
    - AUDIT_EXPOSED_DOCS / QUARANTINE_DOCS
    - RESTRICT_PORTAL_ACCESS / FLAG_SOC_CONTAINMENT / ENFORCE_MFA
    Updates PostgreSQL state and broadcasts live SSE event.
    """
    action_type = (action_type or "").strip().upper()
    affected_count = 0
    updated_records = []

    if action_type in ("FORCE_PASSWORD_RESET", "RESTRICT_PORTAL_ACCESS", "ENFORCE_MFA", "FLAG_SOC_CONTAINMENT"):
        query = select(EmployeeAccount)
        if employee_id:
            emp_conditions = [
                EmployeeAccount.username == employee_id,
                EmployeeAccount.employee_code == employee_id,
            ]
            try:
                u = uuid.UUID(employee_id)
                emp_conditions.append(EmployeeAccount.id == u)
            except (ValueError, AttributeError):
                pass
            query = query.where(or_(*emp_conditions))
        else:
            # Target all flagged or compromised accounts
            query = query.where(
                or_(
                    EmployeeAccount.is_flagged == True,
                    EmployeeAccount.audit_status.startswith("CRACKED"),
                    EmployeeAccount.audit_status == "WEAK_POLICY",
                    EmployeeAccount.reset_required == True,
                )
            )

        res = await db.execute(query)
        target_emps = res.scalars().all()
        affected_count = len(target_emps)

        for emp in target_emps:
            emp.reset_required = True
            emp.is_flagged = True
            emp.flag_reason = f"MANAGER_AI_ENFORCED_ACTION: {action_type} ({reason or 'Triggered via Gemini Security Advisor'})"
            emp.updated_at = datetime.now(timezone.utc)

            log_entry = PasswordAuditLog(
                id=str(uuid.uuid4()),
                employee_id=emp.id,
                event_type="AI_RECOMMENDED_CONTAINMENT",
                previous_status=emp.audit_status,
                new_status=emp.audit_status,
                previous_risk_score=emp.risk_score,
                new_risk_score=emp.risk_score,
                candidates_tested=0,
                duration_ms=0,
                matched_rule=action_type,
                linked_fields=[],
                recommendation=f"One-click action executed by manager: {action_type}",
                executed_at=datetime.now(timezone.utc),
            )
            db.add(log_entry)
            updated_records.append(emp.username)

        await db.commit()

        # Broadcast SSE updates
        for emp in target_emps:
            await db.refresh(emp)
            emp_dict = {
                "id": emp.id,
                "username": emp.username,
                "full_name": emp.full_name,
                "is_flagged": emp.is_flagged,
                "flag_reason": emp.flag_reason,
                "reset_required": emp.reset_required,
                "audit_status": emp.audit_status,
                "risk_score": emp.risk_score,
            }
            await sync_broadcaster.broadcast("account_flagged", {"employee": emp_dict})
            await sync_broadcaster.broadcast("employee_updated", {"employee": emp_dict})

        msg = f"Executed {action_type} on {affected_count} account(s): {', '.join(updated_records[:5])}"

    elif action_type in ("AUDIT_EXPOSED_DOCS", "QUARANTINE_DOCS"):
        doc_query = select(UploadedDocument)
        if employee_id:
            doc_query = doc_query.where(
                (UploadedDocument.uploaded_by_employee_id == employee_id)
                | (UploadedDocument.uploaded_by_username == employee_id)
            )
        else:
            doc_query = doc_query.where(UploadedDocument.exposure_status == "EXPOSED_VIA_WEAK_AUTH")

        doc_res = await db.execute(doc_query)
        target_docs = doc_res.scalars().all()
        affected_count = len(target_docs)

        for d in target_docs:
            d.review_status = "FLAGGED_FOR_SECURITY"
            d.manager_note = f"Quarantined by Manager via Gemini AI Advisor: {reason or 'Exposed via weak authentication'}"
            d.reviewed_at = datetime.now(timezone.utc)

        await db.commit()
        msg = f"Security quarantine and review enforced on {affected_count} sensitive document(s)."
        await sync_broadcaster.broadcast("document_quarantined", {"affected_count": affected_count})

    else:
        msg = f"Action '{action_type}' acknowledged."

    return {
        "status": "OK",
        "action_type": action_type,
        "affected_count": affected_count,
        "message": msg,
        "executed_at": datetime.now(timezone.utc).isoformat(),
    }
