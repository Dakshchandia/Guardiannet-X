"""
GuardianNet X — Sensitive Document Inspector & Compound Risk Correlator
Audits uploaded documents (financial statements, payroll, API keys, env configs)
and correlates exposure risk with employee credential posture and infrastructure paths.
"""
from __future__ import annotations
import io
import logging
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.db_models import AttackPath, EmployeeAccount, UploadedDocument

log = logging.getLogger(__name__)


# ── REGEX PATTERNS FOR INDICATOR DETECTION & REDACTION ─────

# API Secrets & Configs
RE_PRIVATE_KEY = re.compile(r"-----BEGIN\s+([A-Z0-9_-]+\s+)?PRIVATE\s+KEY-----", re.IGNORECASE)
RE_STRIPE_LIVE = re.compile(r"\bsk_live_([0-9a-zA-Z]{4})[0-9a-zA-Z]{16,}([0-9a-zA-Z]{4})\b")
RE_STRIPE_TEST = re.compile(r"\bsk_test_([0-9a-zA-Z]{4})[0-9a-zA-Z]{16,}([0-9a-zA-Z]{4})\b")
RE_AWS_KEY     = re.compile(r"\b(AKIA[0-9A-Z]{4})[0-9A-Z]{8}([0-9A-Z]{4})\b")
RE_AWS_SECRET  = re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\"]?([a-zA-Z0-9/+=]{40})['\"]?")
RE_GITHUB_PAT  = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9_]{24,}([A-Za-z0-9]{4})\b")
RE_GOOGLE_KEY  = re.compile(r"\b(AIza[0-9A-Za-z-_]{4})[0-9A-Za-z-_]{23,}([0-9A-Za-z-_]{4})\b")
RE_GENERIC_KEY = re.compile(r"(?i)\b(jwt_secret|secret_key|api_secret|auth_token|bearer_token|master_key)\s*[:=]\s*['\"]?([^'\"\s\n]{8,})['\"]?")
RE_DB_CONN     = re.compile(r"(?i)(postgres(?:ql)?|mysql|mongodb|redis):\/\/([a-zA-Z0-9_\-]+):([^@\s\n]+)@([a-zA-Z0-9_\.\-]+)")
RE_PASSWORD_KW = re.compile(r"(?i)\b(db_password|db_pass|database_password|app_password|secret_password)\s*[:=]\s*['\"]?([^'\"\s\n]{4,})['\"]?")

# Bank Statement & Accounting
RE_BANK_ACCOUNT = re.compile(r"(?i)\b(?:account|acct|acc|a\/c)(?:\s*(?:no|num|number)?[:\s\-#]*)(\d{4})\d{4,10}(\d{4})\b")
RE_ROUTING_ABA  = re.compile(r"(?i)\b(?:routing|aba|rtn)(?:\s*(?:no|num|number)?[:\s\-#]*)(\d{5})(\d{4})\b")
RE_IFSC_CODE    = re.compile(r"\b([A-Z]{4})0([A-Z0-9]{2})[A-Z0-9]{2}([A-Z0-9]{2})\b")
RE_BANK_TX_KW   = re.compile(r"(?i)\b(closing\s+balance|available\s+balance|ledger\s+balance|total\s+withdrawal|total\s+deposit|opening\s+balance|credit\s+limit|cheque\s+no|utr\s+number)\b")
RE_MONEY_AMOUNT = re.compile(r"(?i)(?:balance|deposit|withdrawal|credit|debit|transfer|paid|amount)[:\s]*[\$₹€£]?\s*(\d{1,3}(?:,\d{3})*(?:\.\d{2})?)")

# Payroll & Employee PII
RE_PAYROLL_KW   = re.compile(r"(?i)\b(gross\s+pay|net\s+pay|annual\s+ctc|basic\s+salary|monthly\s+pay|bonus\s+payout|provident\s+fund|pf\s+deduction|payroll\s+ledger|salary\s+slip|ctc\s+breakup)\b")
RE_PAN_CARD     = re.compile(r"\b([A-Z]{3})[A-Z]{2}[0-9]{4}([A-Z])\b")
RE_SSN_NUMBER   = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
RE_SALARY_ROW   = re.compile(r"(?i)(?:emp(?:loyee)?\s*id|staff\s*id)[:\s]*([A-Z0-9_\-]+).*?(?:salary|pay|ctc)[:\s]*[\$₹€£]?\s*(\d+)", re.DOTALL)


def extract_text_safely(raw_bytes: bytes, filename: str) -> str:
    """
    Safely extract readable text from various file formats (.txt, .csv, .json, .env, .log, .md, .pdf, .docx).
    Guarantees no crash on binary, encrypted, or corrupted files.
    """
    fn = filename.lower()

    # 1. DOCX Handling (ZIP of XML files)
    if fn.endswith(".docx") or fn.endswith(".doc"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as z:
                if "word/document.xml" in z.namelist():
                    xml_content = z.read("word/document.xml").decode("utf-8", errors="ignore")
                    paragraphs = re.findall(r"<w:t[^>]*>(.*?)</w:t>", xml_content)
                    if paragraphs:
                        return "\n".join(paragraphs)
                    cleaned = re.sub(r"<[^>]+>", " ", xml_content)
                    return re.sub(r"\s+", " ", cleaned).strip()
        except Exception:
            pass
        ascii_strings = re.findall(rb"[\x20-\x7E\t\r\n]{4,}", raw_bytes)
        return " ".join(s.decode("latin-1", errors="ignore") for s in ascii_strings)

    # 2. PDF Handling
    if fn.endswith(".pdf"):
        text_parts = []
        try:
            content = raw_bytes.decode("latin-1", errors="ignore")
            pdf_strings = re.findall(r"\(([A-Za-z0-9_\-\.\:\s\$,\/@]{3,})\)", content)
            if pdf_strings:
                text_parts.extend(pdf_strings[:500])
            bt_blocks = re.findall(r"BT(.*?)ET", content, re.DOTALL)
            for block in bt_blocks[:50]:
                clean_blk = re.findall(r"\(([^\)]+)\)", block)
                if clean_blk:
                    text_parts.extend(clean_blk)
        except Exception:
            pass
        if text_parts:
            return "\n".join(text_parts)
        ascii_strings = re.findall(rb"[\x20-\x7E\t\r\n]{4,}", raw_bytes)
        return "\n".join(s.decode("latin-1", errors="ignore") for s in ascii_strings[:200])

    # 3. Plaintext, JSON, CSV, ENV, Markdown, LOG, YAML
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace")


def generate_redacted_preview(text: str, filename: str, indicators: List[str], findings: List[str]) -> str:
    """
    Generate an authentic, safe redacted preview with all sensitive credentials, account numbers,
    and tokens permanently masked with XXXX / [REDACTED].
    """
    lines = text.splitlines()
    preview_lines = lines[:45]
    combined = "\n".join(preview_lines)

    # Apply permanent regex masking
    combined = RE_PRIVATE_KEY.sub("[REDACTED_RSA_PRIVATE_KEY_BLOCK]", combined)
    combined = RE_STRIPE_LIVE.sub(r"sk_live_\1****\2", combined)
    combined = RE_STRIPE_TEST.sub(r"sk_test_\1****\2", combined)
    combined = RE_AWS_KEY.sub(r"\1****\2", combined)
    combined = RE_AWS_SECRET.sub("aws_secret_access_key=[REDACTED_AWS_SECRET_KEY]", combined)
    combined = RE_GITHUB_PAT.sub(r"\1****\2", combined)
    combined = RE_GOOGLE_KEY.sub(r"\1****\2", combined)
    combined = RE_GENERIC_KEY.sub(r"\1=****[REDACTED_SECRET]", combined)
    combined = RE_DB_CONN.sub(r"\1://\2:[REDACTED_DB_PASSWORD]@\4", combined)
    combined = RE_PASSWORD_KW.sub(r"\1=[REDACTED_PASSWORD]", combined)
    combined = RE_BANK_ACCOUNT.sub(r"Account: XXXX-XXXX-\2", combined)
    combined = RE_ROUTING_ABA.sub(r"Routing: XXXXX\2", combined)
    combined = RE_IFSC_CODE.sub(r"\g<1>0***\g<3>", combined)
    combined = RE_PAN_CARD.sub(r"\1**\2", combined)
    combined = RE_SSN_NUMBER.sub(r"XXX-XX-\3", combined)

    header = (
        f"======================================================================\n"
        f"  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n"
        f"  FILE: {filename}\n"
        f"  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n"
        f"======================================================================\n\n"
    )
    footer = f"\n\n... [{len(lines) - 45} ADDITIONAL LINES REDACTED FOR COMPLIANCE] ..." if len(lines) > 45 else ""
    return header + combined + footer


def inspect_document_content(text: str, filename: str) -> Dict[str, Any]:
    """
    Inspect raw document text for sensitive financial, PII, and configuration secrets.
    Returns categorized findings with strictly masked/redacted snippets.
    """
    detected_indicators: List[str] = []
    redacted_findings:   List[str] = []

    # ── 1. Check API Secrets & Configs ────────────────────
    secrets_count = 0

    if RE_PRIVATE_KEY.search(text):
        detected_indicators.append("PRIVATE_KEY_BLOCK")
        redacted_findings.append("[REDACTED RSA/SSH PRIVATE KEY BLOCK]")
        secrets_count += 3

    for m in RE_STRIPE_LIVE.finditer(text):
        detected_indicators.append("LIVE_PAYMENT_API_KEY")
        redacted_findings.append(f"Stripe Key: sk_live_{m.group(1)}****{m.group(2)}")
        secrets_count += 2

    for m in RE_STRIPE_TEST.finditer(text):
        detected_indicators.append("TEST_PAYMENT_API_KEY")
        redacted_findings.append(f"Stripe Test Key: sk_test_{m.group(1)}****{m.group(2)}")
        secrets_count += 1

    for m in RE_AWS_KEY.finditer(text):
        detected_indicators.append("AWS_ACCESS_KEY_ID")
        redacted_findings.append(f"AWS Access Key: {m.group(1)}****{m.group(2)}")
        secrets_count += 2

    if RE_AWS_SECRET.search(text):
        detected_indicators.append("AWS_SECRET_ACCESS_KEY")
        redacted_findings.append("AWS Secret: [REDACTED 40-CHAR SECRET KEY]")
        secrets_count += 3

    for m in RE_GITHUB_PAT.finditer(text):
        detected_indicators.append("GITHUB_PERSONAL_ACCESS_TOKEN")
        redacted_findings.append(f"GitHub Token: {m.group(1)}****{m.group(2)}")
        secrets_count += 2

    for m in RE_GOOGLE_KEY.finditer(text):
        detected_indicators.append("GOOGLE_API_KEY")
        redacted_findings.append(f"Google Key: {m.group(1)}****{m.group(2)}")
        secrets_count += 2

    for m in RE_GENERIC_KEY.finditer(text):
        key_name = m.group(1)
        val = m.group(2)
        masked_val = f"****{val[-3:]}" if len(val) >= 4 else "****"
        detected_indicators.append(f"CONFIG_SECRET_{key_name.upper()}")
        redacted_findings.append(f"{key_name}: {masked_val}")
        secrets_count += 2

    for m in RE_DB_CONN.finditer(text):
        proto = m.group(1)
        user  = m.group(2)
        host  = m.group(4)
        detected_indicators.append("DATABASE_CONNECTION_URI")
        redacted_findings.append(f"{proto}://{user}:[REDACTED_PASSWORD]@{host}")
        secrets_count += 2

    for m in RE_PASSWORD_KW.finditer(text):
        kw = m.group(1)
        detected_indicators.append("HARDCODED_APPLICATION_PASSWORD")
        redacted_findings.append(f"{kw}: [REDACTED_PASSWORD]")
        secrets_count += 2

    # ── 2. Check Bank Statement & Accounting ──────────────
    bank_count = 0

    for m in RE_BANK_ACCOUNT.finditer(text):
        detected_indicators.append("BANK_ACCOUNT_NUMBER")
        redacted_findings.append(f"Bank Account: XXXX-XXXX-{m.group(2)}")
        bank_count += 2

    for m in RE_ROUTING_ABA.finditer(text):
        detected_indicators.append("ABA_ROUTING_TRANSIT_NUMBER")
        redacted_findings.append(f"Routing/ABA: XXXXX{m.group(2)}")
        bank_count += 2

    for m in RE_IFSC_CODE.finditer(text):
        detected_indicators.append("BANK_IFSC_CODE")
        redacted_findings.append(f"IFSC: {m.group(1)}0***{m.group(3)}")
        bank_count += 1

    for m in RE_BANK_TX_KW.finditer(text):
        kw = m.group(1).title()
        if f"TRANSACTION_{kw.upper().replace(' ', '_')}" not in detected_indicators:
            detected_indicators.append(f"TRANSACTION_{kw.upper().replace(' ', '_')}")
            redacted_findings.append(f"Banking Ledger Indicator: {kw}")
            bank_count += 1

    # ── 3. Check Payroll & Employee PII ───────────────────
    payroll_count = 0

    for m in RE_PAYROLL_KW.finditer(text):
        kw = m.group(1).title()
        if f"PAYROLL_{kw.upper().replace(' ', '_')}" not in detected_indicators:
            detected_indicators.append(f"PAYROLL_{kw.upper().replace(' ', '_')}")
            redacted_findings.append(f"Compensation Indicator: {kw}")
            payroll_count += 1

    for m in RE_PAN_CARD.finditer(text):
        detected_indicators.append("TAX_PAN_IDENTIFIER")
        redacted_findings.append(f"PAN: {m.group(1)}**{m.group(2)}")
        payroll_count += 2

    for m in RE_SSN_NUMBER.finditer(text):
        detected_indicators.append("GOVERNMENT_SSN_NUMBER")
        redacted_findings.append(f"SSN: XXX-XX-{m.group(3)}")
        payroll_count += 2

    # Deduplicate indicators & findings
    detected_indicators = list(dict.fromkeys(detected_indicators))
    redacted_findings   = list(dict.fromkeys(redacted_findings))

    # ── 4. Determine doc_category ─────────────────────────
    fn_lower = filename.lower()
    if secrets_count > 0 or any(k in fn_lower for k in [".env", "config", "secret", "token", "credential", "key"]):
        doc_category = "API_SECRETS"
    elif bank_count >= 2 or any(k in fn_lower for k in ["statement", "bank", "passbook", "ledger", "acct"]):
        doc_category = "BANK_STATEMENT"
    elif payroll_count > 0 or any(k in fn_lower for k in ["payroll", "salary", "payslip", "compensation", "tax", "w2", "form16"]):
        doc_category = "PAYROLL_PII"
    elif bank_count > 0:
        doc_category = "BANK_STATEMENT"
    else:
        doc_category = "GENERAL_DOCS"

    # ── 5. Determine sensitivity_level ────────────────────
    if (
        "PRIVATE_KEY_BLOCK" in detected_indicators or
        "LIVE_PAYMENT_API_KEY" in detected_indicators or
        "AWS_SECRET_ACCESS_KEY" in detected_indicators or
        "DATABASE_CONNECTION_URI" in detected_indicators or
        ("BANK_ACCOUNT_NUMBER" in detected_indicators and ("TAX_PAN_IDENTIFIER" in detected_indicators or "GOVERNMENT_SSN_NUMBER" in detected_indicators))
    ):
        sensitivity_level = "CRITICAL"
    elif (
        secrets_count > 0 or
        bank_count >= 2 or
        payroll_count >= 2 or
        "BANK_ACCOUNT_NUMBER" in detected_indicators or
        "GOVERNMENT_SSN_NUMBER" in detected_indicators or
        "TAX_PAN_IDENTIFIER" in detected_indicators
    ):
        sensitivity_level = "HIGH"
    elif len(detected_indicators) > 0:
        sensitivity_level = "MEDIUM"
    else:
        sensitivity_level = "LOW"

    return {
        "doc_category":        doc_category,
        "sensitivity_level":   sensitivity_level,
        "detected_indicators": detected_indicators,
        "redacted_findings":   redacted_findings[:20],  # cap to top 20 snippets
    }


def calculate_doc_exposure_risk(
    sensitivity_level: str,
    indicators_count: int,
    uploader_audit_status: str,
    has_active_internal_path: bool,
) -> Tuple[float, str]:
    """
    Compute compound exposure risk score (0.0-100.0) and exposure status.
    Rules:
      - Base score from sensitivity: CRITICAL=45, HIGH=32, MEDIUM=18, LOW=8
      - Indicator count bonus: min(indicators_count * 4, 20)
      - Credential modifier: CRACKED_*=+40, WEAK_POLICY=+22, VERIFIED_SECURE=-15, UNAUDITED=+10
      - Infrastructure modifier: REACHABLE path threatening internal tiers=+15, BLOCKED=0
      - Status:
        - EXPOSED_VIA_WEAK_AUTH: uploader cracked/weak and risk >= 55.0
        - AT_RISK_PATH: reachable infra path and risk >= 40.0
        - PROTECTED: otherwise
    """
    # 1. Base Score
    base_map = {
        "CRITICAL": 45.0,
        "HIGH":     32.0,
        "MEDIUM":   18.0,
        "LOW":       8.0,
    }
    score = base_map.get(sensitivity_level, 10.0)

    # 2. Indicator density bonus
    score += min(float(indicators_count) * 4.0, 20.0)

    # 3. Credential Modifier
    u_status = (uploader_audit_status or "UNAUDITED").upper()
    is_weak_auth = False
    if "CRACKED" in u_status:
        score += 40.0
        is_weak_auth = True
    elif u_status == "WEAK_POLICY":
        score += 22.0
        is_weak_auth = True
    elif u_status == "VERIFIED_SECURE":
        score -= 15.0
    else:  # UNAUDITED
        score += 10.0

    # 4. Infrastructure Modifier
    if has_active_internal_path:
        score += 15.0

    # Clamp 0.0 - 100.0
    final_score = round(max(0.0, min(100.0, score)), 1)

    # 5. Status Decision
    if is_weak_auth and final_score >= 55.0:
        status = "EXPOSED_VIA_WEAK_AUTH"
    elif has_active_internal_path and final_score >= 40.0:
        status = "AT_RISK_PATH"
    else:
        status = "PROTECTED"

    return final_score, status


async def check_active_internal_attack_paths(db: AsyncSession) -> bool:
    """Check if the latest scan has any REACHABLE attack path threatening internal-app or critical-db."""
    try:
        res = await db.execute(
            select(AttackPath).where(AttackPath.status == "REACHABLE")
        )
        paths = res.scalars().all()
        for p in paths:
            hops = [h.lower() for h in (p.hop_hostnames or [])]
            if any("internal" in h or "db" in h or "vault" in h for h in hops):
                return True
        return False
    except Exception as e:
        log.warning("Could not check active attack paths: %s", e)
        return False


async def re_evaluate_all_documents(db: AsyncSession) -> Tuple[int, int, Dict[str, Any]]:
    """
    Re-evaluate all uploaded documents against current employee credential states
    and latest infrastructure attack paths.
    Returns: (updated_count, transition_count, dept_summary)
    """
    has_active_internal_path = await check_active_internal_attack_paths(db)

    # Load all documents
    doc_res = await db.execute(select(UploadedDocument))
    docs = doc_res.scalars().all()
    if not docs:
        return 0, 0, {}

    # Load all employees mapped by ID and username
    emp_res = await db.execute(select(EmployeeAccount))
    all_emps = emp_res.scalars().all()
    emp_by_id = {e.id: e for e in all_emps}
    emp_by_username = {e.username.lower(): e for e in all_emps}

    updated_count = 0
    transition_count = 0
    dept_summary: Dict[str, Dict[str, Any]] = {}

    for doc in docs:
        uploader = emp_by_id.get(doc.uploaded_by_employee_id) or emp_by_username.get((doc.uploaded_by_username or "").lower())
        uploader_status = uploader.audit_status if uploader else "UNAUDITED"

        new_score, new_status = calculate_doc_exposure_risk(
            sensitivity_level=doc.sensitivity_level,
            indicators_count=len(doc.detected_indicators or []),
            uploader_audit_status=uploader_status,
            has_active_internal_path=has_active_internal_path,
        )

        old_status = doc.exposure_status
        if old_status != new_status:
            doc.previous_exposure_status = old_status
            doc.exposure_status = new_status
            transition_count += 1

        doc.exposure_risk_score = new_score
        updated_count += 1

        # Department aggregation
        dept = doc.department or (uploader.department if uploader else "General") or "General"
        d_stat = dept_summary.setdefault(dept, {
            "count": 0,
            "max_risk": 0.0,
            "exposed": 0,
            "at_risk": 0,
            "protected": 0,
        })
        d_stat["count"] += 1
        d_stat["max_risk"] = max(d_stat["max_risk"], new_score)
        if new_status == "EXPOSED_VIA_WEAK_AUTH":
            d_stat["exposed"] += 1
        elif new_status == "AT_RISK_PATH":
            d_stat["at_risk"] += 1
        else:
            d_stat["protected"] += 1

    await db.flush()
    return updated_count, transition_count, dept_summary
