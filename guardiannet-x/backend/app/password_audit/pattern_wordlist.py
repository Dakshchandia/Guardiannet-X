"""
GuardianNet X — Common Pattern / Keyboard Walk Wordlist
Emits (candidate, rule_name, linked_fields=[]) for all common patterns.
No linked_fields because these are not derived from personal attributes.
"""
from typing import Generator, List, Tuple

Candidate = Tuple[str, str, List[str]]

# Keyboard walks, defaults, and weak corporate patterns
_STATIC_PATTERNS: List[Tuple[str, str]] = [
    # (password,              rule_name)
    ("password",              "COMMON_DEFAULT"),
    ("password1",             "COMMON_DEFAULT"),
    ("password123",           "COMMON_DEFAULT"),
    ("Password123",           "COMMON_DEFAULT"),
    ("Password@123",          "COMMON_DEFAULT"),
    ("P@ssword123",           "COMMON_DEFAULT"),
    ("qwerty",                "KEYBOARD_WALK"),
    ("qwerty123",             "KEYBOARD_WALK"),
    ("Qwerty123",             "KEYBOARD_WALK"),
    ("Qwerty@123",            "KEYBOARD_WALK"),
    ("qwertyuiop",            "KEYBOARD_WALK"),
    ("asdfghjkl",             "KEYBOARD_WALK"),
    ("zxcvbnm",               "KEYBOARD_WALK"),
    ("1qaz2wsx",              "KEYBOARD_WALK"),
    ("admin",                 "COMMON_DEFAULT"),
    ("admin123",              "COMMON_DEFAULT"),
    ("Admin123",              "COMMON_DEFAULT"),
    ("Admin@123",             "COMMON_DEFAULT"),
    ("admin@2025",            "CORPORATE_YEAR"),
    ("Admin@2026",            "CORPORATE_YEAR"),
    ("welcome",               "COMMON_DEFAULT"),
    ("welcome123",            "COMMON_DEFAULT"),
    ("Welcome@2025",          "CORPORATE_YEAR"),
    ("Welcome@2026",          "CORPORATE_YEAR"),
    ("letmein",               "COMMON_DEFAULT"),
    ("letmein123",            "COMMON_DEFAULT"),
    ("iloveyou",              "COMMON_DEFAULT"),
    ("iloveyou1",             "COMMON_DEFAULT"),
    ("abc12345",              "SEQUENTIAL"),
    ("12345678",              "SEQUENTIAL"),
    ("123456789",             "SEQUENTIAL"),
    ("1234567890",            "SEQUENTIAL"),
    ("11111111",              "REPETITIVE"),
    ("00000000",              "REPETITIVE"),
    ("99999999",              "REPETITIVE"),
    ("pass1234",              "COMMON_DEFAULT"),
    ("Pass@1234",             "COMMON_DEFAULT"),
    ("test123",               "COMMON_DEFAULT"),
    ("Test@123",              "COMMON_DEFAULT"),
    ("login123",              "COMMON_DEFAULT"),
    ("user123",               "COMMON_DEFAULT"),
    ("changeme",              "COMMON_DEFAULT"),
    ("changeme1",             "COMMON_DEFAULT"),
    ("trustno1",              "COMMON_DEFAULT"),
    ("sunshine",              "COMMON_DEFAULT"),
    ("princess",              "COMMON_DEFAULT"),
    ("dragon",                "COMMON_DEFAULT"),
    ("master",                "COMMON_DEFAULT"),
    ("monkey123",             "COMMON_DEFAULT"),
    ("shadow",                "COMMON_DEFAULT"),
    ("superman",              "COMMON_DEFAULT"),
    ("batman123",             "COMMON_DEFAULT"),
    ("company@2024",          "CORPORATE_YEAR"),
    ("company@2025",          "CORPORATE_YEAR"),
    ("company@2026",          "CORPORATE_YEAR"),
    ("Company@2026",          "CORPORATE_YEAR"),
    ("kccitm123",             "CORPORATE_SPECIFIC"),
    ("kcc@2026",              "CORPORATE_SPECIFIC"),
    ("guardian123",           "CORPORATE_SPECIFIC"),
    ("Guardian@123",          "CORPORATE_SPECIFIC"),
    ("guardian@2026",         "CORPORATE_SPECIFIC"),
    ("Secure@2026",           "CORPORATE_YEAR"),
    ("India@123",             "REGIONAL"),
    ("India@2026",            "REGIONAL"),
    ("Mumbai@123",            "REGIONAL"),
    ("Delhi@123",             "REGIONAL"),
    ("Bangalore@123",         "REGIONAL"),
    ("Summer@2024",           "SEASONAL"),
    ("Winter@2024",           "SEASONAL"),
    ("Summer@2026",           "SEASONAL"),
]

# Year-based suffixes to append to common bases
_YEAR_SUFFIXES = [str(y) for y in range(1990, 2027)]
_BASE_YEAR_TOKENS = ["password", "admin", "login", "user", "welcome", "secure"]


def generate_candidates() -> Generator[Candidate, None, None]:
    """Yield (candidate, rule_name, []) for all common patterns."""
    seen = set()
    for pwd, rule in _STATIC_PATTERNS:
        for trail in ("", "!", "#", "@", "123"):
            cand = pwd + trail
            if cand not in seen:
                seen.add(cand)
                yield (cand, rule if not trail else f"{rule}_SYM", [])

    # Base + year combos
    for base in _BASE_YEAR_TOKENS:
        for yr in _YEAR_SUFFIXES:
            for sep in ("", "@", "_", "#", "."):
                for trail in ("", "!", "#", "@"):
                    for b in (base, base.capitalize(), base.upper()):
                        cand = b + sep + yr + trail
                        if cand not in seen:
                            seen.add(cand)
                            yield (cand, "BASE_PLUS_YEAR", [])
