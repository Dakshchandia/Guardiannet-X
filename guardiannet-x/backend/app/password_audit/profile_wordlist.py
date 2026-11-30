"""
GuardianNet X — OSINT / Profile-Driven Candidate Generator
Generates targeted password guesses derived from an employee's real
profile attributes.  Every candidate is a 3-tuple:
  (candidate: str, rule_name: str, linked_fields: list[str])

No hardcoded "cracked" flags — the audit_runner verifies each candidate
against the real stored bcrypt hash.
"""
from __future__ import annotations

import itertools
from typing import Generator, List, Tuple

LEET_MAP = str.maketrans("aeiost", "@31057")
LEET_MAP_ALT = str.maketrans("aeiost", "43!057")

SEPARATORS = ["", "@", "_", "#", ".", "!", "-", "$", "*"]
TRAILING_SYMBOLS = ["", "!", "#", "@", "$", "*", "?", ".", "_", "1", "12", "123", "007", "!@#"]

COMMON_SUFFIXES = [
    "1", "12", "123", "1234", "12345",
    "@1", "@12", "@123", "#123", "!123",
    "@2024", "@2025", "@2026", "@2027",
    "2024!", "2025!", "2026!", "2027!",
    "007", "!", "#", "@", "$", "*",
    "!@#", "@!", "1!", "123!", "1234!",
]

Candidate = Tuple[str, str, List[str]]


def _normalise(token: str | None) -> List[str]:
    """Return lower / capitalised / upper variants of a non-empty token."""
    if not token or not str(token).strip():
        return []
    t = str(token).strip()
    # Remove spaces for compound tokens
    t_nospace = t.replace(" ", "")
    variants = set()
    for base in (t_nospace, t.replace(" ", ".")):
        variants.add(base.lower())
        variants.add(base.capitalize())
        variants.add(base.upper())
    return list(variants)


def _leet(token: str) -> List[str]:
    return list({token.translate(LEET_MAP), token.translate(LEET_MAP_ALT)})


def _dob_tokens(dob_str: str | None) -> List[Tuple[str, str]]:
    """Extract date format variants from YYYY-MM-DD or DD-MM-YYYY string.
    Returns list of (token_value, field_description)."""
    if not dob_str:
        return []
    import re
    s = str(dob_str).strip()
    m_iso = re.match(r"^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$", s)
    m_eu = re.match(r"^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$", s)
    if m_iso:
        yyyy, mm_int, dd_int = m_iso.groups()
        mm = f"{int(mm_int):02d}"
        dd = f"{int(dd_int):02d}"
    elif m_eu:
        dd_int, mm_int, yyyy = m_eu.groups()
        mm = f"{int(mm_int):02d}"
        dd = f"{int(dd_int):02d}"
    else:
        parts = s.split("-")
        if len(parts) != 3:
            return []
        yyyy, mm, dd = parts[0], parts[1], parts[2]
        if len(yyyy) != 4 and len(dd) == 4:
            yyyy, dd = dd, yyyy

    yy = yyyy[2:] if len(yyyy) >= 4 else yyyy
    tokens = []
    tokens.append((yyyy,           "birth_year"))
    tokens.append((yy,             "birth_year_short"))
    tokens.append((dd + mm,        "ddmm"))
    tokens.append((mm + dd,        "mmdd"))
    tokens.append((dd + mm + yyyy, "ddmmyyyy"))
    tokens.append((dd + "_" + mm,  "dd_mm"))
    tokens.append((dd + "@" + mm,  "dd@mm"))
    tokens.append((dd,             "birth_day"))
    tokens.append((mm,             "birth_month"))
    return tokens


def generate_candidates(employee) -> Generator[Candidate, None, None]:
    """
    Yield (candidate, rule_name, linked_fields) tuples derived from
    the employee's profile.  Deduplication is handled in audit_runner.
    """
    # ── 1. Name tokens ────────────────────────────────────
    name_parts = str(employee.full_name or "").split()
    first = name_parts[0] if name_parts else ""
    last  = name_parts[-1] if len(name_parts) > 1 else ""
    full_nospace = "".join(name_parts)

    name_tokens: List[Tuple[str, str]] = []  # (token, description)
    if first:
        for v in _normalise(first):
            name_tokens.append((v, "first_name"))
    if last:
        for v in _normalise(last):
            name_tokens.append((v, "last_name"))
    if first and last:
        for v in _normalise(first[0] + last):
            name_tokens.append((v, "initial_lastname"))
        for v in _normalise(full_nospace):
            name_tokens.append((v, "full_name_nospace"))

    # Also extract tokens from username
    u_raw = str(getattr(employee, "username", "") or "")
    for u_sub in u_raw.replace(".", " ").replace("_", " ").replace("-", " ").split():
        if len(u_sub) >= 2:
            for v in _normalise(u_sub):
                name_tokens.append((v, "username_part"))

    # Yield raw name tokens
    for tok, desc in name_tokens:
        yield (tok, f"NAME_TOKEN_{desc.upper()}", ["full_name"])

    # ── 2. DOB tokens ─────────────────────────────────────
    dob_raw_tokens = _dob_tokens(employee.dob)
    for tok, desc in dob_raw_tokens:
        yield (tok, f"DOB_TOKEN_{desc.upper()}", ["dob"])

    # ── 3. Secondary personal tokens ─────────────────────
    secondary: List[Tuple[str | None, str, str]] = [
        (str(employee.age) if employee.age else None, "AGE_TOKEN", "age"),
        (employee.hometown_or_city, "CITY_TOKEN", "hometown_or_city"),
        (employee.pet_or_nickname,  "PET_TOKEN",  "pet_or_nickname"),
        (employee.hobby_or_alias,   "HOBBY_TOKEN","hobby_or_alias"),
        (employee.favorite_number,  "FAV_NUM_TOKEN","favorite_number"),
        (employee.department,       "DEPT_TOKEN", "department"),
    ]
    sec_tokens: List[Tuple[str, str, str]] = []  # (token, rule, field)
    for raw, rule, field in secondary:
        for v in _normalise(raw):
            sec_tokens.append((v, rule, field))
            yield (v, rule, [field])

    # ── 4a. Secondary × secondary combos (pet×city, pet×hobby, city×hobby) ──
    secondary_cross = [(t, f) for t, _, f in sec_tokens
                       if f in ("pet_or_nickname", "hometown_or_city", "hobby_or_alias", "department")]
    for i, (t1, f1) in enumerate(secondary_cross):
        for t2, f2 in secondary_cross[i+1:]:
            if f1 == f2:
                continue
            for sep in ("", "@", "_", "#", "."):
                for trail in ("", "!", "#", "@", "123"):
                    rule = f"{f1.upper().split('_')[0]} + {f2.upper().split('_')[0]}"
                    if trail:
                        rule += "_SYM"
                    yield (t1 + sep + t2 + trail, rule, sorted({f1, f2}))
                    yield (t2 + sep + t1 + trail, rule + "_REV", sorted({f1, f2}))

    # ── 4b. Cross-attribute 2-field combos ─────────────────
    # name × (dob + secondary numbers)
    primary_tokens   = [(t, "full_name")  for t, _ in name_tokens]
    primary_tokens  += [(t, f) for t, _, f in sec_tokens
                        if f in ("pet_or_nickname", "hometown_or_city", "hobby_or_alias", "department")]

    date_num_tokens  = [(t, "dob") for t, _ in dob_raw_tokens]
    date_num_tokens += [(t, f) for t, _, f in sec_tokens
                        if f in ("age", "favorite_number")]

    for (pt, pf), (dt, df) in itertools.product(primary_tokens, date_num_tokens):
        for sep in ("", "@", "_", "#", "."):
            for trail in ("", "!", "#", "@", "123"):
                cand = pt + sep + dt + trail
                rule = f"{pf.upper().replace('_', '')} + {df.upper().replace('_', '')}"
                if trail:
                    rule += "_SYM"
                yield (cand, rule, sorted({pf, df}))

                if not trail or trail in ("!", "#", "@", "$", "123"):
                    cand2 = dt + sep + pt + trail
                    yield (cand2, rule + "_REV", sorted({pf, df}))

    # ── 4c. Primary (Name) × Secondary (Pet / City / Hobby / Dept / FavNum) ──
    for (pt, pf) in primary_tokens:
        for (st, _, sf) in sec_tokens:
            if sf in ("pet_or_nickname", "hometown_or_city", "hobby_or_alias", "department", "favorite_number"):
                for sep in ("", "@", "_", "#", "."):
                    for trail in ("", "!", "#", "@", "123"):
                        cand = pt + sep + st + trail
                        rule = f"{pf.upper().split('_')[0]} + {sf.upper().split('_')[0]}"
                        if trail:
                            rule += "_SYM"
                        yield (cand, rule, sorted({pf, sf}))

    # ── 5. Leetspeak mutations on top combos ─────────────
    for (pt, pf), (dt, df) in itertools.islice(
        itertools.product(primary_tokens[:4], date_num_tokens[:4]), 32
    ):
        base = pt + dt
        for lv in _leet(base):
            if lv != base:
                yield (lv, f"LEETSPEAK_{pf.upper()}+{df.upper()}", sorted({pf, df}))
        for sep in ("@", "_"):
            base2 = pt + sep + dt
            for lv in _leet(base2):
                if lv != base2:
                    yield (lv, "LEETSPEAK_PROFILE_MUTATION", sorted({pf, df}))

    # ── 6. Name/pet/city/hobby + common suffixes ─────────
    for tok, rule, field in [
        *[(t, "FIRST_NAME+SUFFIX", "full_name") for t, d in name_tokens if "first" in d],
        *[(t, "PET+SUFFIX",  "pet_or_nickname")  for t, _, f in sec_tokens if f == "pet_or_nickname"],
        *[(t, "CITY+SUFFIX", "hometown_or_city") for t, _, f in sec_tokens if f == "hometown_or_city"],
        *[(t, "HOBBY+SUFFIX","hobby_or_alias")   for t, _, f in sec_tokens if f == "hobby_or_alias"],
    ]:
        for sfx in COMMON_SUFFIXES:
            yield (tok + sfx, f"PROFILE_TOKEN+COMMON_SUFFIX_{rule}", [field])
