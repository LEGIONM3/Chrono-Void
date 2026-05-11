# testing-system/Dockerfile
# ============================================================
# Kali Linux base with full security testing toolkit
# Runs the FastAPI attack orchestration server on port 9001
# ============================================================

FROM kalilinux/kali-rolling:latest

# Install all security tools and runtime dependencies
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    nmap \
    masscan \
    hping3 \
    nikto \
    gobuster \
    ffuf \
    hydra \
    john \
    hashcat \
    redis-tools \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    netcat-traditional \
    openssl \
    tcpdump \
    curl \
    wget \
    jq \
    docker.io \
    dirb \
    wordlists \
    git \
    gcc \
    libffi-dev \
    libssl-dev \
    libpcap-dev \
    iproute2 \
    iputils-ping \
    dnsutils \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy (container vulnerability scanner)
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin v0.48.3

# Verify trivy installed
RUN trivy --version

# Create results directory before user switch
RUN mkdir -p /results /app/results

# Create non-root operator user (UID 1001)
RUN useradd -u 1001 -m -d /home/kali-operator -s /bin/bash kali-operator && \
    chown -R kali-operator:kali-operator /results /app

WORKDIR /app

# Copy requirements first for layer caching
COPY --chown=kali-operator:kali-operator requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy application source
COPY --chown=kali-operator:kali-operator . .

# Create necessary directories
RUN mkdir -p /app/results server attacks/network attacks/gateway \
    attacks/ratelimit attacks/session attacks/prompt_injection \
    attacks/crypto attacks/container attacks/redis attacks/rag \
    tools schemas && \
    touch attacks/__init__.py attacks/network/__init__.py \
    attacks/gateway/__init__.py attacks/ratelimit/__init__.py \
    attacks/session/__init__.py attacks/prompt_injection/__init__.py \
    attacks/crypto/__init__.py attacks/container/__init__.py \
    attacks/redis/__init__.py attacks/rag/__init__.py \
    tools/__init__.py schemas/__init__.py server/__init__.py

USER kali-operator

EXPOSE 9001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:9001/health || exit 1

CMD ["uvicorn", "server.api_server:app", "--host", "0.0.0.0", "--port", "9001", "--workers", "1"]
