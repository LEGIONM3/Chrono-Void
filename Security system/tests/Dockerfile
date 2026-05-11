# ============================================================
# tests/Dockerfile
# Test runner container connected to chrono-net
# Runs all pytest suites against live Docker services
# ============================================================

FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    bash \
    && rm -rf /var/lib/apt/lists/*

# Install test dependencies
RUN pip install --no-cache-dir \
    pytest==8.0.2 \
    pytest-asyncio==0.23.5 \
    httpx==0.26.0 \
    websockets==12.0 \
    pqcrypto==0.1.0 \
    pycryptodome==3.20.0 \
    structlog==24.1.0

# Copy test files and source
WORKDIR /tests
COPY . /tests/
COPY ../ai-pipeline /ai-pipeline/
COPY ../vector-vault /vector-vault/
COPY ../shared /shared/

ENV PYTHONPATH="/ai-pipeline:/vector-vault:/shared"
ENV PYTEST_TIMEOUT=120

CMD ["pytest", ".", "-v", "--tb=short", "--timeout=120"]
