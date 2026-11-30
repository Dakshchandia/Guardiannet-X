# GuardianNet X — Backend Scanner Engine
# python:3.11-slim-bookworm + nmap + trivy + docker CLI
FROM python:3.11-slim-bookworm

LABEL description="GuardianNet X backend: FastAPI + nmap + trivy + docker SDK"

# ── System tools ──────────────────────────────────────────
# Use --fix-missing for resilience against transient apt mirror issues
RUN apt-get update --fix-missing && \
    apt-get install -y --no-install-recommends --fix-missing \
        nmap \
        curl \
        wget \
        ca-certificates \
        gnupg \
        lsb-release \
        docker.io \
        iputils-ping \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# ── Trivy (official binary via GitHub releases — no apt needed) ───────────
RUN TRIVY_VERSION=$(curl -s https://api.github.com/repos/aquasecurity/trivy/releases/latest \
        | grep '"tag_name"' | cut -d'"' -f4 | tr -d 'v') && \
    curl -sL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
        | tar -xz -C /usr/local/bin trivy && \
    trivy --version

# ── Python deps ───────────────────────────────────────────
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# ── Sanity checks at build time ───────────────────────────
RUN nmap --version | head -1 \
 && trivy --version | head -1

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--log-level", "info", "--timeout-keep-alive", "75"]
