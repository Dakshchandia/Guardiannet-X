"""
GuardianNet X — Password Security Utilities
Real bcrypt hashing with lab-calibrated rounds (4) so 2000+ candidates
verify in < 1.5 s per employee during audit simulation.
In production, use rounds=12+.
"""
import math
import re
from typing import Tuple

from passlib.context import CryptContext

# LAB mode: bcrypt rounds=4 for fast audit simulation
# Switch to rounds=12 for production deployment
_LAB_ROUNDS = 4

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=_LAB_ROUNDS,
)


# ── Hash / verify ─────────────────────────────────────────

def hash_password(plain: str) -> str:
    """Return bcrypt hash of a plaintext password. Truncates at 72 bytes (bcrypt limit)."""
    # bcrypt truncates at 72 bytes — enforce this explicitly to avoid ValueError
    truncated = plain.encode("utf-8")[:72].decode("utf-8", errors="ignore")
    return pwd_context.hash(truncated)


def verify_password(plain: str, hashed: str) -> bool:
    """Verify plain against stored hash. Returns True if matched."""
    try:
        truncated = plain.encode("utf-8")[:72].decode("utf-8", errors="ignore")
        return pwd_context.verify(truncated, hashed)
    except Exception:
        return False


# ── Entropy & policy strength ─────────────────────────────

def _charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password): size += 26
    if re.search(r"[A-Z]", password): size += 26
    if re.search(r"\d",    password): size += 10
    if re.search(r"[^a-zA-Z\d]", password): size += 32
    return max(size, 1)


def compute_entropy_bits(password: str) -> float:
    """Shannon entropy estimate based on length × log2(charset size)."""
    return round(len(password) * math.log2(_charset_size(password)), 2)


def password_policy_ok(password: str) -> Tuple[bool, str]:
    """
    Returns (passes_policy: bool, failure_reason: str).
    Policy: length ≥ 10, has uppercase, lowercase, digit, and special char.
    """
    if len(password) < 10:
        return False, f"Too short ({len(password)} chars — minimum 10)"
    if not re.search(r"[A-Z]", password):
        return False, "Missing uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Missing lowercase letter"
    if not re.search(r"\d",    password):
        return False, "Missing digit"
    if not re.search(r"[^a-zA-Z\d]", password):
        return False, "Missing special character"
    return True, ""


# ── Masked pattern ────────────────────────────────────────

def mask_secret(candidate: str) -> str:
    """
    Returns a masked hint: first 1 char + '****' + last 2 chars.
    E.g. 'Arjun@1998' → 'A****98'
    """
    if len(candidate) <= 3:
        return "****"
    return candidate[0] + "****" + candidate[-2:]


# ── Strength grade ────────────────────────────────────────

def entropy_grade(bits: float) -> str:
    if bits >= 72:  return "STRONG"
    if bits >= 50:  return "MODERATE"
    if bits >= 36:  return "FAIR"
    return "WEAK"


# ── Engine 1: zxcvbn Deep Pattern & Crack-Time Analyzer ──

def analyze_password_with_zxcvbn(password: str, employee: any = None) -> dict:
    """
    Evaluates password strength, crack time, and pattern leakage using zxcvbn.
    Dynamically injects personal profile tokens into the user dictionary.
    """
    user_inputs = []
    if employee:
        def _add(val):
            if val is not None:
                s = str(val).strip()
                if len(s) >= 2:
                    user_inputs.append(s.lower())
                    user_inputs.append(s)

        _add(getattr(employee, "username", None))
        email = getattr(employee, "email", None)
        if email and "@" in email:
            _add(email.split("@")[0])
        full_name = getattr(employee, "full_name", None)
        if full_name:
            _add(full_name)
            for part in full_name.split():
                _add(part)
        dob = getattr(employee, "dob", None)
        if dob:
            s_dob = str(dob)
            parts = s_dob.split("-")
            if len(parts) == 3:
                _add(parts[0])  # year
                _add(f"{parts[2]}{parts[1]}")  # DDMM
                _add(f"{parts[1]}{parts[2]}")  # MMDD
            _add(s_dob.replace("-", ""))
        _add(getattr(employee, "age", None))
        _add(getattr(employee, "department", None))
        _add(getattr(employee, "job_title", None))
        _add(getattr(employee, "hometown_or_city", None))
        _add(getattr(employee, "pet_or_nickname", None))
        _add(getattr(employee, "hobby_or_alias", None))
        _add(getattr(employee, "favorite_number", None))

    user_inputs.extend(["novacorp", "guardiannet", "guardianlab", "password", "admin"])
    # Deduplicate while preserving order
    dedup_inputs = list(dict.fromkeys(user_inputs))

    try:
        from zxcvbn import zxcvbn
        res = zxcvbn(password, user_inputs=dedup_inputs)
        score = int(res.get("score", 0))
        crack_times = res.get("crack_times_display", {})
        crack_time_display = crack_times.get(
            "offline_slow_hashing_1e4_per_second",
            crack_times.get("offline_fast_hashing_1e10_per_second", "instant")
        )

        feedback_list = []
        fb = res.get("feedback", {})
        if fb.get("warning"):
            feedback_list.append(fb["warning"])
        if fb.get("suggestions"):
            feedback_list.extend(fb["suggestions"])
        for seq in res.get("sequence", []):
            pattern = seq.get("pattern")
            if pattern and pattern not in ("bruteforce", "repeat"):
                label = f"Matched {pattern}"
                if seq.get("dictionary_name"):
                    label += f" ({seq['dictionary_name']})"
                if label not in feedback_list:
                    feedback_list.append(label)

        return {
            "zxcvbn_score": score,
            "crack_time_display": str(crack_time_display),
            "zxcvbn_feedback": feedback_list[:6],
            "calc_time_ms": res.get("calc_time", 0),
        }
    except Exception as exc:
        return {
            "zxcvbn_score": 1 if len(password) < 8 else 3,
            "crack_time_display": "unknown",
            "zxcvbn_feedback": [f"Analysis notice: {exc}"],
            "calc_time_ms": 0,
        }
