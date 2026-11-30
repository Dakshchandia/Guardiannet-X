import httpx
client = httpx.Client(timeout=120.0)

# 1. Seed demo team
seed_res = client.post('http://localhost:8000/api/v1/auth-audit/seed-demo')
print('Seeded:', len(seed_res.json()['seeded']))

# 2. Run attack
atk_res = client.post('http://localhost:8000/api/v1/auth-audit/run-attack', json={'employee_id': None})
atk_data = atk_res.json()
print('Cracked accounts:', len(atk_data['cracked_accounts']))
print('Total tested:', atk_data['total_candidates_tested'])

# 3. Check employees
emps_res = client.get('http://localhost:8000/api/v1/auth-audit/employees')
emps = emps_res.json()['employees']
for e in emps:
    print(f"  {e['username']}: {e['audit_status']} (risk {e['risk_score']})")

# 4. Change Arjun's password to a secure one
arjun = [e for e in emps if 'arjun' in e['username']][0]
arjun_id = arjun['id']
chg_res = client.put(f"http://localhost:8000/api/v1/auth-audit/employees/{arjun_id}/password", json={'new_password': 'K#8xP!2mQ9$vL4z'})
chg_data = chg_res.json()
print('Arjun after change:')
print('  Before status:', chg_data['before_status'])
print('  After status:', chg_data['after_status'])
print('  Verified secure:', chg_data['verified_secure'])
print('  Risk reduction:', chg_data['risk_reduction_pct'], '%')
