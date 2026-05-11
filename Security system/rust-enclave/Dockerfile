# ============================================================
# rust-enclave/Dockerfile
# Multi-stage build: liboqs + Rust → minimal Debian runtime
# Stage 1 (builder): compiles liboqs and the Rust binary
# Stage 2 (runtime): minimal image with only the binary + libs
# ============================================================

# ── Stage 1: Builder ─────────────────────────────────────────
FROM rust:1.75-bookworm AS builder

# Install C build tools required for liboqs and rug/GMP
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    git \
    ninja-build \
    libssl-dev \
    libgmp-dev \
    curl \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# ── Build liboqs (Open Quantum Safe) ─────────────────────────
# Enables ML-KEM (Kyber) and Dilithium for the Rust oqs crate
WORKDIR /tmp/liboqs
RUN git clone --depth 1 --branch main \
    https://github.com/open-quantum-safe/liboqs.git . && \
    mkdir build && cd build && \
    cmake .. \
        -GNinja \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_ENABLE_KEM_kyber=ON \
        -DOQS_ENABLE_SIG_dilithium=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_USE_OPENSSL=ON && \
    ninja && ninja install && \
    ldconfig

# ── Build Rust binary ─────────────────────────────────────────
WORKDIR /workspace

# Cache dependency layer: copy manifests first
COPY Cargo.toml Cargo.lock ./

# Create stub src to satisfy cargo
RUN mkdir -p src/bin && \
    echo 'fn main() {}' > src/main.rs && \
    echo 'fn main() {}' > src/bin/keygen_subprocess.rs && \
    cargo build --release 2>/dev/null || true && \
    rm -rf src

# Copy actual source and build
COPY --chown=1000:1000 src ./src
ENV OQS_DIR=/usr/local
ENV LIBRARY_PATH=/usr/local/lib
ENV LD_LIBRARY_PATH=/usr/local/lib
RUN cargo build --release

# ── Stage 2: Runtime ──────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# Install minimal runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libgmp10 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy liboqs shared library from builder
COPY --from=builder /usr/local/lib/liboqs.so* /usr/local/lib/
RUN ldconfig

# Copy compiled binaries
COPY --from=builder /workspace/target/release/chrono-enclave /usr/local/bin/chrono-enclave
COPY --from=builder /workspace/target/release/keygen_subprocess /usr/local/bin/keygen_subprocess

# Create non-root user (UID 1000)
RUN useradd -u 1000 -m -s /sbin/nologin chrono && \
    chown chrono:chrono /usr/local/bin/chrono-enclave /usr/local/bin/keygen_subprocess

USER chrono
WORKDIR /home/chrono

EXPOSE 8400

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8400/health || exit 1

CMD ["chrono-enclave"]
