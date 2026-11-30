"""
GuardianNet X — Demo Employee Seeder
Upserts 4 realistic demo employees in UNAUDITED state.
Passwords are real bcrypt hashes — the attack engine will crack them live.
"""
import uuid
from datetime import datetime, timezone
from typing import List, Dict

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.db_models import EmployeeAccount
from app.password_audit.security import hash_password, compute_entropy_bits

DEMO_EMPLOYEES: List[Dict] = [
    # 1. Cracked by FIRST_NAME + BIRTH_YEAR (profile link)
    {
        "username":        "arjun.verma",
        "email":           "arjun.verma@guardianlab.internal",
        "plain_password":  "Arjun@1998",
        "role":            "EMPLOYEE",
        "full_name":       "Arjun Verma",
        "dob":             "1998-07-14",
        "age":             28,
        "department":      "Finance",
        "job_title":       "Financial Analyst",
        "role_title":      "Senior Treasury & Payroll Analyst",
        "employee_code":   "NC-EMP-1001",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Mumbai Financial District",
        "phone_masked":    "+91 98201-XX412",
        "hometown_or_city":"Jaipur",
        "pet_or_nickname": "Simba",
        "hobby_or_alias":  "Cricket",
        "favorite_number": "7",
    },
    # 2. Cracked by PET_NAME + CITY (profile link)
    {
        "username":        "sneha.kapoor",
        "email":           "sneha.kapoor@guardianlab.internal",
        "plain_password":  "bruno@delhi",
        "role":            "EMPLOYEE",
        "full_name":       "Sneha Kapoor",
        "dob":             "2001-11-22",
        "age":             25,
        "department":      "Engineering",
        "job_title":       "Software Engineer",
        "role_title":      "Senior Cloud Infrastructure Engineer",
        "employee_code":   "NC-EMP-1002",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Bengaluru Tech Park",
        "phone_masked":    "+91 98450-XX789",
        "hometown_or_city":"Delhi",
        "pet_or_nickname": "Bruno",
        "hobby_or_alias":  "Gaming",
        "favorite_number": "21",
    },
    # 3. Cracked by COMMON_KEYBOARD_PATTERN
    {
        "username":        "rohan.das",
        "email":           "rohan.das@guardianlab.internal",
        "plain_password":  "Qwerty@123",
        "role":            "EMPLOYEE",
        "full_name":       "Rohan Das",
        "dob":             "1996-03-09",
        "age":             30,
        "department":      "Operations",
        "job_title":       "Operations Manager",
        "role_title":      "Logistics & Vendor Manager",
        "employee_code":   "NC-EMP-1003",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Kolkata Hub",
        "phone_masked":    "+91 98311-XX120",
        "hometown_or_city":"Kolkata",
        "pet_or_nickname": "Max",
        "hobby_or_alias":  "Football",
        "favorite_number": "9",
    },
    # 4. VERIFIED_SECURE — survives all attacks
    {
        "username":        "meera.nair",
        "email":           "meera.nair@guardianlab.internal",
        "plain_password":  "V9#kL2!mP8$xQ4z",
        "role":            "EMPLOYEE",
        "full_name":       "Meera Nair",
        "dob":             "1995-09-18",
        "age":             31,
        "department":      "Security",
        "job_title":       "Security Engineer",
        "role_title":      "Staff Information Security Architect",
        "employee_code":   "NC-EMP-1004",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Bengaluru Tech Park",
        "phone_masked":    "+91 98480-XX551",
        "hometown_or_city":"Kochi",
        "pet_or_nickname": "Leo",
        "hobby_or_alias":  "Reading",
        "favorite_number": "42",
    },
    # 5. NovaCorp Manager account for company portal & dashboard access
    {
        "username":        "manager.novacorp",
        "email":           "manager@novacorp.internal",
        "plain_password":  "Manager@Nova2026!",
        "role":            "MANAGER",
        "full_name":       "NovaCorp Operations Manager",
        "dob":             "1988-04-12",
        "age":             38,
        "department":      "Operations",
        "job_title":       "VP of Operations",
        "role_title":      "Vice President of Global Operations",
        "employee_code":   "NC-MGR-0001",
        "manager_name":    "Board of Directors",
        "office_location": "Seattle HQ",
        "phone_masked":    "+1 206-XXX-4920",
        "hometown_or_city":"Seattle",
        "pet_or_nickname": "Atlas",
        "hobby_or_alias":  "Sailing",
        "favorite_number": "42",
    },
    # 6. Admin Manager account
    {
        "username":        "admin.manager",
        "email":           "manager@guardianlab.internal",
        "plain_password":  "Manager@GX2026!",
        "role":            "MANAGER",
        "full_name":       "Admin Manager",
        "dob":             "1990-01-01",
        "age":             36,
        "department":      "Security",
        "job_title":       "Security Manager",
        "role_title":      "Chief Information Security Officer",
        "employee_code":   "NC-MGR-0002",
        "manager_name":    "Board of Directors",
        "office_location": "Bengaluru Tech Park",
        "phone_masked":    "+91 98110-XX999",
        "hometown_or_city":"Mumbai",
        "pet_or_nickname": None,
        "hobby_or_alias":  None,
        "favorite_number": None,
    },
    # 7. Vanshika Singh - Cracked by FULLNAME + DOB_SYM (Vanshika@2007!)
    {
        "username":        "vanshika.singh",
        "email":           "vanshika.singh@guardianlab.internal",
        "plain_password":  "Vanshika@2007!",
        "role":            "EMPLOYEE",
        "full_name":       "vanshika singh",
        "dob":             "2007-07-25",
        "age":             19,
        "department":      "Cse",
        "job_title":       "frontend",
        "role_title":      "Frontend Security Associate",
        "employee_code":   "NC-EMP-1005",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Delhi NCR",
        "phone_masked":    "+91 98101-XX882",
        "hometown_or_city":"meerut",
        "pet_or_nickname": "abc",
        "hobby_or_alias":  "study",
        "favorite_number": "586",
    },
    # 8. Daksh Chandia - Secure
    {
        "username":        "daksh_chandia",
        "email":           "daksh.chandia@guardianlab.internal",
        "plain_password":  "D@ksh#99!XqZ2026",
        "role":            "EMPLOYEE",
        "full_name":       "Daksh Chandia",
        "dob":             "2005-07-25",
        "age":             21,
        "department":      "backend",
        "job_title":       "backend",
        "role_title":      "Senior Backend Platform Engineer",
        "employee_code":   "NC-EMP-1006",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Delhi NCR",
        "phone_masked":    "+91 98711-XX334",
        "hometown_or_city":"meerut",
        "pet_or_nickname": "daksh",
        "hobby_or_alias":  "coding",
        "favorite_number": "58",
    },
    # 9. Rahul Sharma - Weak policy
    {
        "username":        "rahul.test",
        "email":           "rahul.sharma@guardianlab.internal",
        "plain_password":  "pass1234",
        "role":            "EMPLOYEE",
        "full_name":       "Rahul Sharma",
        "dob":             "1999-05-10",
        "age":             27,
        "department":      "Engineering",
        "job_title":       "DevOps Specialist",
        "role_title":      "DevOps Specialist",
        "employee_code":   "NC-EMP-1007",
        "manager_name":    "Vikram Mehta — VP Operations",
        "office_location": "Pune Hub",
        "phone_masked":    "+91 98220-XX515",
        "hometown_or_city":"Pune",
        "pet_or_nickname": "Rocky",
        "hobby_or_alias":  "Cricket",
        "favorite_number": "1999",
    },
]


async def seed_demo_employees(db: AsyncSession) -> List[Dict]:
    """
    Upsert all demo employees in UNAUDITED state.
    Returns list of created/updated employee summaries.
    """
    created = []

    for emp_data in DEMO_EMPLOYEES:
        # Check if already exists
        res = await db.execute(
            select(EmployeeAccount).where(EmployeeAccount.username == emp_data["username"])
        )
        existing = res.scalar_one_or_none()

        plain = emp_data["plain_password"]
        hashed = hash_password(plain)
        entropy = compute_entropy_bits(plain)

        if existing:
            # Update password hash, profile and HR metadata
            existing.password_hash    = hashed
            existing.entropy_bits     = entropy
            existing.audit_status     = "UNAUDITED"
            existing.risk_score       = 0.0
            existing.reset_required   = False
            existing.matched_attack_rule    = None
            existing.linked_profile_fields  = []
            existing.masked_cracked_pattern = None
            existing.last_audited_at        = None
            existing.role_title       = emp_data.get("role_title")
            existing.employee_code    = emp_data.get("employee_code")
            existing.manager_name     = emp_data.get("manager_name")
            existing.office_location  = emp_data.get("office_location")
            existing.phone_masked     = emp_data.get("phone_masked")
            emp_obj = existing
        else:
            emp_obj = EmployeeAccount(
                id=str(uuid.uuid4()),
                username=emp_data["username"],
                email=emp_data["email"],
                password_hash=hashed,
                role=emp_data["role"],
                full_name=emp_data["full_name"],
                dob=emp_data.get("dob"),
                age=emp_data.get("age"),
                department=emp_data["department"],
                job_title=emp_data["job_title"],
                role_title=emp_data.get("role_title"),
                employee_code=emp_data.get("employee_code"),
                manager_name=emp_data.get("manager_name", "Vikram Mehta — VP Operations"),
                office_location=emp_data.get("office_location", "Bengaluru Tech Park"),
                phone_masked=emp_data.get("phone_masked", "+91 98XXX-XX412"),
                hometown_or_city=emp_data.get("hometown_or_city"),
                pet_or_nickname=emp_data.get("pet_or_nickname"),
                hobby_or_alias=emp_data.get("hobby_or_alias"),
                favorite_number=emp_data.get("favorite_number"),
                audit_status="UNAUDITED",
                risk_score=0.0,
                entropy_bits=entropy,
                linked_profile_fields=[],
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
            db.add(emp_obj)

        # Engine 1 & 2: zxcvbn pattern analysis + HIBP breach check
        from app.password_audit.security import analyze_password_with_zxcvbn
        from app.password_audit.hibp_checker import check_pwned_password_async

        z_res = analyze_password_with_zxcvbn(plain, emp_obj)
        emp_obj.zxcvbn_score       = z_res["zxcvbn_score"]
        emp_obj.crack_time_display = z_res["crack_time_display"]
        emp_obj.zxcvbn_feedback    = z_res["zxcvbn_feedback"]
        emp_obj.breach_seen_count  = await check_pwned_password_async(plain)

        dept = (emp_obj.department or "").strip().lower()
        role = (emp_obj.role or "").strip().upper()
        if dept in ("engineering", "security") or role in ("ADMIN", "MANAGER"):
            emp_obj.linked_infra_target = "internal-app"
        elif dept in ("finance", "operations"):
            emp_obj.linked_infra_target = "exposed-web"
        else:
            emp_obj.linked_infra_target = "exposed-web"

        created.append({
            "username":   emp_data["username"],
            "full_name":  emp_data["full_name"],
            "department": emp_data["department"],
            "role":       emp_data["role"],
            "action":     "updated" if existing else "created",
        })

    # Seed default sample uploaded documents if none exist
    from app.models.db_models import UploadedDocument
    doc_check = await db.execute(select(UploadedDocument).limit(1))
    if not doc_check.scalar_one_or_none():
        arjun_res = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == "arjun.verma"))
        arjun = arjun_res.scalar_one_or_none()
        sneha_res = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == "sneha.kapoor"))
        sneha = sneha_res.scalar_one_or_none()
        meera_res = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == "meera.nair"))
        meera = meera_res.scalar_one_or_none()
        vanshika_res = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == "vanshika.singh"))
        vanshika = vanshika_res.scalar_one_or_none()
        rohan_res = await db.execute(select(EmployeeAccount).where(EmployeeAccount.username == "rohan.das"))
        rohan = rohan_res.scalar_one_or_none()

        sample_docs = [
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=arjun.id if arjun else None,
                uploaded_by_username="arjun.verma",
                employee_full_name="Arjun Verma",
                department="Finance",
                filename="novacorp_treasury_oct_statement.csv",
                file_extension="csv",
                file_size_bytes=2480,
                doc_category="BANK_STATEMENT",
                sensitivity_level="CRITICAL",
                detected_indicators=["BANK_ACCOUNT_NUMBERS", "CLOSING_BALANCES"],
                redacted_findings=["Account: XXXX-XXXX-4821", "Routing: XXXXX4910", "Balance: $1,420,500.00"],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: novacorp_treasury_oct_statement.csv\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\nDate,Txn_Type,Description,Account,Routing,Amount,Balance\n2026-10-01,CREDIT,Enterprise Payroll Allocation,Account: XXXX-XXXX-4821,Routing: XXXXX4910,$450,000.00,$1,420,500.00\n2026-10-05,DEBIT,Vendor Cloud Invoicing,Account: XXXX-XXXX-4821,Routing: XXXXX4910,$82,410.00,$1,338,090.00",
                exposure_status="EXPOSED_VIA_WEAK_AUTH",
                exposure_risk_score=94.0,
                review_status="SUBMITTED_TO_MANAGER",
                uploaded_at=datetime.now(timezone.utc),
            ),
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=sneha.id if sneha else None,
                uploaded_by_username="sneha.kapoor",
                employee_full_name="Sneha Kapoor",
                department="Engineering",
                filename="staging_infrastructure_secrets.env",
                file_extension="env",
                file_size_bytes=1140,
                doc_category="API_SECRETS",
                sensitivity_level="CRITICAL",
                detected_indicators=["DATABASE_CREDENTIALS", "PAYMENT_GATEWAY_API_KEY"],
                redacted_findings=["postgres://app_user:[REDACTED_DB_PASSWORD]@internal-db:5432", "Stripe Key: sk_test_94fa****81bc"],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: staging_infrastructure_secrets.env\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\nDATABASE_URL=postgres://app_user:[REDACTED_DB_PASSWORD]@internal-db:5432/novacorp\nSTRIPE_SECRET_KEY=sk_test_94fa****81bc\nJWT_SECRET=****[REDACTED_SECRET]\nAWS_ACCESS_KEY_ID=AKIA****4891\nAWS_SECRET_ACCESS_KEY=aws_secret_access_key=[REDACTED_AWS_SECRET_KEY]",
                exposure_status="EXPOSED_VIA_WEAK_AUTH",
                exposure_risk_score=96.0,
                review_status="SUBMITTED_TO_MANAGER",
                uploaded_at=datetime.now(timezone.utc),
            ),
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=meera.id if meera else None,
                uploaded_by_username="meera.nair",
                employee_full_name="Meera Nair",
                department="Security",
                filename="corporate_infosec_standard_procedure.pdf",
                file_extension="pdf",
                file_size_bytes=18400,
                doc_category="GENERAL_DOCS",
                sensitivity_level="LOW",
                detected_indicators=[],
                redacted_findings=[],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: corporate_infosec_standard_procedure.pdf\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\n1. Purpose: Establish mandatory standards for corporate information security hygiene.\n2. Scope: Applies to all NovaCorp personnel, contractors, and internal infrastructure nodes.\n3. Access Controls: Mandatory multi-factor authentication and quarterly credential auditing.",
                exposure_status="PROTECTED",
                exposure_risk_score=8.0,
                review_status="VERIFIED_BY_MANAGER",
                manager_note="Compliance verified by SecOps Lead. Standard baseline documentation.",
                reviewed_at=datetime.now(timezone.utc),
                uploaded_at=datetime.now(timezone.utc),
            ),
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=vanshika.id if vanshika else None,
                uploaded_by_username="vanshika.singh",
                employee_full_name="vanshika singh",
                department="Cse",
                filename="novacorp_frontend_client_env.env",
                file_extension="env",
                file_size_bytes=1320,
                doc_category="API_SECRETS",
                sensitivity_level="CRITICAL",
                detected_indicators=["DATABASE_CREDENTIALS", "API_SECRETS"],
                redacted_findings=["VITE_API_SECRET=[REDACTED]", "DB_PASSWORD=********", "NEXTAUTH_SECRET=****[REDACTED]"],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: novacorp_frontend_client_env.env\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\nNEXT_PUBLIC_APP_ENV=production\nAPI_GATEWAY_URL=http://exposed-web:80\nDB_PASSWORD=********\nJWT_SIGNING_SECRET=****[REDACTED]\nAWS_S3_BUCKET=novacorp-client-vault",
                exposure_status="EXPOSED_VIA_WEAK_AUTH",
                exposure_risk_score=94.0,
                review_status="SUBMITTED_TO_MANAGER",
                uploaded_at=datetime.now(timezone.utc),
            ),
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=vanshika.id if vanshika else None,
                uploaded_by_username="vanshika.singh",
                employee_full_name="vanshika singh",
                department="Cse",
                filename="q4_payroll_frontend_distribution.xlsx",
                file_extension="xlsx",
                file_size_bytes=3400,
                doc_category="PAYROLL_PII",
                sensitivity_level="HIGH",
                detected_indicators=["BANK_ACCOUNT_NUMBERS", "PAN_NUMBERS"],
                redacted_findings=["Account: XXXX-XXXX-4821", "Tax ID: XXXX-XXXX-8821", "Gross Pay: [CONFIDENTIAL]"],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: q4_payroll_frontend_distribution.xlsx\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\nEmployee,Role,Bank_Account,Tax_ID,Net_Payout\nVanshika Singh,frontend,Account: XXXX-XXXX-4821,PAN: XXXX-XXXX-8821,[CONFIDENTIAL]\nDaksh Chandia,backend,Account: XXXX-XXXX-5512,PAN: XXXX-XXXX-9912,[CONFIDENTIAL]",
                exposure_status="EXPOSED_VIA_WEAK_AUTH",
                exposure_risk_score=92.0,
                review_status="SUBMITTED_TO_MANAGER",
                uploaded_at=datetime.now(timezone.utc),
            ),
            UploadedDocument(
                id=str(uuid.uuid4()),
                uploaded_by_employee_id=rohan.id if rohan else None,
                uploaded_by_username="rohan.das",
                employee_full_name="Rohan Das",
                department="Operations",
                filename="logistics_vendor_contracts.pdf",
                file_extension="pdf",
                file_size_bytes=9800,
                doc_category="GENERAL_DOCS",
                sensitivity_level="HIGH",
                detected_indicators=["TAX_IDENTIFIERS", "VENDOR_ACCOUNTS"],
                redacted_findings=["Tax ID: XX-XXXX981", "Wire Info: [REDACTED]", "Escrow: $340,000"],
                redacted_preview="======================================================================\n  NOVACORP COMPLIANCE AUDIT — REDACTED DOCUMENT PREVIEW\n  FILE: logistics_vendor_contracts.pdf\n  STATUS: SANITIZED PREVIEW (ALL PII & SECRETS AUTOMATICALLY MASKED)\n======================================================================\n\n1. Vendor Contract: Global Transit Logistics LLC\n2. Corporate Tax ID: XX-XXXX981\n3. Routing & Wire Accounts: [REDACTED]\n4. Authorized Representative: Rohan Das (Operations)",
                exposure_status="EXPOSED_VIA_WEAK_AUTH",
                exposure_risk_score=85.0,
                review_status="SUBMITTED_TO_MANAGER",
                uploaded_at=datetime.now(timezone.utc),
            ),
        ]
        db.add_all(sample_docs)

    await db.flush()
    return created
