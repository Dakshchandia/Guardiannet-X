# Tier 1: exposed-web — ENTRY_POINT
# python:3.9-slim-bullseye base so Trivy detects real OS + pip CVEs
FROM python:3.9-slim-bookworm

LABEL guardiannet.managed="true"
LABEL guardiannet.role="ENTRY_POINT"
LABEL guardiannet.criticality="6"
LABEL guardiannet.zone="DMZ"
LABEL guardiannet.trust_targets="internal-app"

RUN apt-get update --fix-missing && \
    apt-get install -y --no-install-recommends --fix-missing \
        nginx \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY nginx.conf /etc/nginx/nginx.conf
COPY app.py .

EXPOSE 8080

# Start Gunicorn on 127.0.0.1:8001 behind Nginx on 0.0.0.0:8080
CMD nginx && gunicorn --bind 127.0.0.1:8001 --workers 2 --timeout 60 app:app
