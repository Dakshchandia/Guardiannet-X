# Tier 2: internal-app — PIVOT_SERVER
# python:3.9-slim-bullseye + outdated deps for Trivy CVE detection
FROM python:3.9-slim-bookworm

LABEL guardiannet.managed="true"
LABEL guardiannet.role="PIVOT_SERVER"
LABEL guardiannet.criticality="8"
LABEL guardiannet.zone="INTERNAL_APP"
LABEL guardiannet.trust_targets="critical-db"

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5000

CMD ["python", "app.py"]
