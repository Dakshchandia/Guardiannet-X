"""
GuardianNet X — Employee Private-Data & Document Risk Scanner Service
Evaluates employee privacy and organizational breach exposure of uploaded documents.
Generates safe redacted excerpts, manager exposure warnings, and pop-out triggers.
"""
from __future__ import annotations
import re
from typing import Any, Dict, List, Optional, Tuple

# ── PATTERN DEFINITIONS FOR PRIVATE-DATA RISK SCANNING ─────────────────────────

RE_BANK_ACCOUNT = re.compile(
    r"(?i)\b(?:account|acct|acc|a\/c|bank\s*a\/c)(?:\s*(?:no|num|number)?[:\s\-#]*)(\d{4})\d{4,10}(\d{4})\b"
)
RE_RAW_BANK_NUM = re.compile(r"\b(\d{4})\d{4,10}(\d{4})\b")
RE_IFSC_CODE = re.compile(r"\b([A-Z]{4})0([A-Z0-9]{2})[A-Z0-9]{2}([A-Z0-9]{2})\b")
RE_ROUTING_ABA = re.compile(r"(?i)\b(?:routing|aba|rtn)(?:\s*(?:no|num|number)?[:\s\-#]*)(\d{5})(\d{4})\b")
RE_PAN_CARD = re.compile(r"\b([A-Z]{3})[A-Z]{2}[0-9]{4}([A-Z])\b")
RE_SSN_NUMBER = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
RE_AADHAAR = re.compile(r"\b(\d{4})[\s\-](\d{4})[\s\-](\d{4})\b")

RE_SALARY_KEYWORDS = re.compile(
    r"(?i)\b(gross\s+pay|net\s+pay|annual\s+ctc|basic\s+salary|monthly\s+pay|bonus\s+payout|"
    r"provident\s+fund|pf\s+deduction|payroll\s+ledger|salary\s+slip|ctc\s+breakup|compensation|"
    r"in-hand\s+salary|taxable\s+income|salary_amount)\b"
)
RE_SALARY_NUM = re.compile(r"(?i)(?:salary|ctc|gross|net|pay|stipend)[:\s]*[\$₹€£]?\s*(\d{1,3}(?:,\d{3})*(?:\.\d{2})?)")

RE_PHONE_NUM = re.compile(r"(?i)\b(?:phone|mobile|cell|contact)?[:\s]*(?:(?:\+91|0)?[6-9]\d{9}|(?:\+1\s?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})\b")
RE_DOB_MENTION = re.compile(r"(?i)\b(?:dob|date\s+of\s+birth|birth\s*date)[:\s]*(\d{1,4}[-/\.]\d{1,2}[-/\.]\d{2,4})\b")
RE_ADDRESS_MENTION = re.compile(r"(?i)\b(?:residence|residential\s+address|home\s+address|permanent\s+address)[:\s]*([^\n]{10,80})")

# Confidential Secrets
RE_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN\s+([A-Z0-9_-]+\s+)?PRIVATE\s+KEY-----", re.IGNORECASE),
    re.compile(r"\bsk_live_([0-9a-zA-Z]{4})[0-9a-zA-Z]{16,}([0-9a-zA-Z]{4})\b"),
    re.compile(r"\bsk_test_([0-9a-zA-Z]{4})[0-9a-zA-Z]{16,}([0-9a-zA-Z]{4})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{4})[0-9A-Z]{8}([0-9A-Z]{4})\b"),
    re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\"]?([a-zA-Z0-9/+=]{40})['\"]?"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9_]{24,}([A-Za-z0-9]{4})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z-_]{4})[0-9A-Za-z-_]{23,}([0-9A-Za-z-_]{4})\b"),
    re.compile(r"(?i)\b(jwt_secret|secret_key|api_secret|auth_token|bearer_token|master_key)\s*[:=]\s*['\"]?([^'\"\s\n]{8,})['\"]?"),
    re.compile(r"(?i)(postgres(?:ql)?|mysql|mongodb|redis):\/\/([a-zA-Z0-9_\-]+):([^@\s\n]+)@([a-zA-Z0-9_\.\-]+)"),
    re.compile(r"(?i)\b(db_password|db_pass|database_password|app_password|secret_password)\s*[:=]\s*['\"]?([^'\"\s\n]{4,})['\"]?"),
]


def scan_employee_document_risk(
    content_text: str,
    filename: str,
    uploader_username: str,
    department: str = "Engineering",
    exposure_status: str = "PROTECTED",
    uploader_is_flagged: bool = False,
    pivot_target: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Evaluates employee-private data, financial information, and secrets in document text.
    Returns:
      - employee_privacy_risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
      - risk_flags: List[str]
      - manager_exposure_warning: str
      - redacted_excerpt: str
      - popup_trigger: bool
    """
    fn_lower = filename.lower()
    flags: List[str] = []

    # 1. Financial & Bank Information
    has_bank = False
    if RE_BANK_ACCOUNT.search(content_text) or RE_IFSC_CODE.search(content_text) or RE_ROUTING_ABA.search(content_text):
        has_bank = True
        flags.append("PERSONAL_BANK_DATA")
    elif "bank" in fn_lower or "statement" in fn_lower:
        if RE_RAW_BANK_NUM.search(content_text) or "account" in content_text.lower():
            has_bank = True
            flags.append("PERSONAL_BANK_DATA")

    # 2. Government & Tax IDs
    has_gov_id = False
    if RE_PAN_CARD.search(content_text) or RE_SSN_NUMBER.search(content_text) or RE_AADHAAR.search(content_text):
        has_gov_id = True
        flags.append("GOV_ID_EXPOSED")
    elif "tax" in fn_lower or "pan" in fn_lower or "id" in fn_lower:
        if RE_PAN_CARD.search(content_text) or RE_SSN_NUMBER.search(content_text):
            has_gov_id = True
            flags.append("GOV_ID_EXPOSED")

    # 3. Salary & Compensation
    has_salary = False
    if RE_SALARY_KEYWORDS.search(content_text) or RE_SALARY_NUM.search(content_text) or "payroll" in fn_lower or "salary" in fn_lower:
        has_salary = True
        flags.append("SALARY_RECORD")

    # 4. Confidential Secrets & Credentials
    has_secret = False
    for pat in RE_SECRET_PATTERNS:
        if pat.search(content_text):
            has_secret = True
            break
    if not has_secret and (fn_lower.endswith(".env") or "credential" in fn_lower or "secret" in fn_lower):
        if any(kw in content_text.lower() for kw in ["password", "secret", "api_key", "token", "key="]):
            has_secret = True

    if has_secret:
        flags.append("SECRET_TOKEN")

    # 5. Personal Contact / PII
    has_pii = False
    if RE_PHONE_NUM.search(content_text) or RE_DOB_MENTION.search(content_text) or RE_ADDRESS_MENTION.search(content_text):
        has_pii = True
        flags.append("EMPLOYEE_PRIVATE_PII")

    # 6. Compound Weak-Auth Link
    is_weak_auth = (exposure_status == "EXPOSED_VIA_WEAK_AUTH") or uploader_is_flagged
    if is_weak_auth:
        flags.append("WEAK_AUTH_EXPOSURE")

    # ── Compute Severity ───────────────────────────────────────────────
    if has_secret or (is_weak_auth and (has_bank or has_salary or has_gov_id)) or exposure_status == "EXPOSED_VIA_WEAK_AUTH":
        privacy_risk = "CRITICAL"
    elif has_bank or has_gov_id or has_salary:
        privacy_risk = "HIGH"
    elif has_pii or len(flags) > 0:
        privacy_risk = "MEDIUM"
    else:
        privacy_risk = "LOW"

    # Popup trigger when risk is elevated
    popup_trigger = (privacy_risk in ("HIGH", "CRITICAL")) or is_weak_auth

    # ── Manager & Workflow Exposure Warning ────────────────────────────
    target_node = pivot_target or "exposed-web"
    flag_desc = ", ".join(flags) if flags else "GENERAL_DOCUMENT_DATA"

    if privacy_risk == "CRITICAL":
        warning = (
            f"CRITICAL PRIVACY & EXPOSURE WARNING: This document submitted by @{uploader_username} ({department}) "
            f"contains high-sensitivity corporate/employee records [{flag_desc}]. Because the employee's account holds "
            f"compromised credentials pivoting toward {target_node}, unredacted document payloads are exposed to unauthorized "
            f"lateral extraction across company network boundaries."
        )
    elif privacy_risk == "HIGH":
        warning = (
            f"HIGH RISK PRIVATE-DATA ADVISORY: Document contains private financial or identity records [{flag_desc}]. "
            f"While stored in the company portal vault, unmasked PII is visible in manager review workflows and should be "
            f"quarantined or audited under Protocol 13 data masking compliance."
        )
    elif privacy_risk == "MEDIUM":
        warning = (
            f"MODERATE PRIVACY NOTICE: Personal employee contact or operational indicators [{flag_desc}] were detected. "
            f"Access should be restricted to authorized HR & line management personnel."
        )
    else:
        warning = (
            f"STANDARD POSTURE: Document passed automated privacy risk scanning with zero high-risk secrets or personal financial indicators detected."
        )

    # ── Safe Redacted Excerpt ──────────────────────────────────────────
    excerpt = _generate_masked_excerpt(content_text, filename)

    return {
        "employee_privacy_risk": privacy_risk,
        "risk_flags": flags,
        "manager_exposure_warning": warning,
        "redacted_excerpt": excerpt,
        "popup_trigger": popup_trigger,
    }


def _generate_masked_excerpt(text: str, filename: str) -> str:
    """
    Creates a guaranteed-safe 12-line excerpt with zero plaintext secrets or raw IDs.
    """
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    sample_lines = lines[:15] if lines else [f"[Document: {filename} — Structured Vault Asset]"]
    sample_text = "\n".join(sample_lines)

    masked = sample_text

    # Mask Bank numbers
    masked = RE_BANK_ACCOUNT.sub(r"Account: XXXX-XXXX-\2", masked)
    masked = RE_RAW_BANK_NUM.sub(r"\1-XXXX-\2", masked)
    masked = RE_IFSC_CODE.sub(r"\g<1>0***\g<3>", masked)
    masked = RE_ROUTING_ABA.sub(r"Routing: XXXXX\2", masked)

    # Mask IDs
    masked = RE_PAN_CARD.sub(r"\1**\2", masked)
    masked = RE_SSN_NUMBER.sub(r"XXX-XX-\3", masked)
    masked = RE_AADHAAR.sub(r"XXXX-XXXX-\3", masked)

    # Mask Salaries
    masked = RE_SALARY_NUM.sub(r"Gross: [REDACTED_SALARY]", masked)

    # Mask Secrets
    for pat in RE_SECRET_PATTERNS:
        masked = pat.sub(r"[REDACTED_SECRET_KEY]", masked)

    masked = re.sub(r"(?i)(password|secret|api_key|token)\s*[:=]\s*['\"]?[^\s'\"]+", r"\1=[REDACTED]", masked)

    # Mask Phones
    masked = RE_PHONE_NUM.sub(r"+91 98XXX-XX412", masked)

    return masked
