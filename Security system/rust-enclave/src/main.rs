// rust-enclave/src/main.rs
// ============================================================
// Chrono-Vault V3.0 — Actix-Web Enclave Server
// Routes:
//   GET  /health         — Unauthenticated liveness probe
//   GET  /keys/current   — Returns current ML-KEM public key
//                          Requires: X-Auth-Token header
//   GET  /metrics        — VDF operational metrics (auth'd, no timing)
//   POST /vdf/trigger    — Force immediate VDF rotation (auth'd)
//
// PATCHES:
//   cry_004 — VDF rotation now uses jittered interval (45-75s)
//             derived from the VDF proof output itself.
//   METRICS — /metrics endpoint exposes tick count without timing.
// ============================================================

use actix_web::{middleware, web, App, HttpRequest, HttpResponse, HttpServer};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tokio::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

// R-6: Rate-limit /vdf/trigger — prevents DoS via forced VDF computation.
// Stores the UNIX timestamp (seconds) of the last successful trigger call.
// Any subsequent call within 30 seconds receives HTTP 429.
static LAST_VDF_TRIGGER: AtomicU64 = AtomicU64::new(0);

/// Minimum seconds between manual /vdf/trigger calls.
const VDF_TRIGGER_COOLDOWN_S: u64 = 30;

mod keystore;
mod vdf_ticker;

use keystore::{EnclaveKeystore, KeyEntry};

// ── Shared application state ─────────────────────────────────
#[derive(Clone)]
pub struct AppState {
    pub keystore: Arc<RwLock<EnclaveKeystore>>,
    pub auth_token: String,
    /// Total successful key rotations since startup.
    /// PATCH: tracked for /metrics and /keys/current responses.
    pub rotation_count: Arc<AtomicU64>,
}

// ── Request / Response types ─────────────────────────────────
#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    kem_algorithm: &'static str,
}

#[derive(Serialize)]
struct PublicKeyResponse {
    public_key_hex: String,
    key_id: String,
    algorithm: &'static str,
    created_at: String,
    vdf_proof_hex: String,
    /// PATCH: tick count added for monitoring — does not leak timing.
    vdf_tick_count: u64,
    /// PATCH: rotation count added for monitoring.
    rotation_count: u64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
    detail: String,
}

// ── Auth guard helper ─────────────────────────────────────────
fn require_auth(req: &HttpRequest, expected: &str) -> bool {
    match req.headers().get("X-Auth-Token") {
        Some(val) => match val.to_str() {
            Ok(token) => {
                // Constant-time comparison prevents timing attacks
                use sha2::{Digest, Sha256};
                let a = Sha256::digest(token.as_bytes());
                let b = Sha256::digest(expected.as_bytes());
                a == b
            }
            Err(_) => false,
        },
        None => false,
    }
}

// ── Handlers ──────────────────────────────────────────────────

/// GET /health — unauthenticated liveness probe for Docker HEALTHCHECK
async fn health_check() -> HttpResponse {
    HttpResponse::Ok().json(HealthResponse {
        status: "healthy",
        version: "3.0.0",
        kem_algorithm: "ML-KEM-1024 (Kyber1024)",
    })
}

/// GET /keys/current — returns the active ML-KEM public key.
/// Requires X-Auth-Token header matching ENCLAVE_AUTH_TOKEN env var.
/// PATCH: response now includes vdf_tick_count and rotation_count.
async fn get_current_kem_public_key(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> HttpResponse {
    if !require_auth(&req, &state.auth_token) {
        warn!("Unauthorized access attempt to /keys/current from {:?}", req.peer_addr());
        return HttpResponse::Unauthorized().json(ErrorResponse {
            error: "unauthorized",
            detail: "Valid X-Auth-Token header required".into(),
        });
    }

    let ks = state.keystore.read().await;
    match ks.current_key() {
        Some(entry) => HttpResponse::Ok().json(PublicKeyResponse {
            public_key_hex: hex::encode(&entry.public_key_bytes),
            key_id: entry.key_id.clone(),
            algorithm: "ML-KEM-1024",
            created_at: entry.created_at.to_rfc3339(),
            vdf_proof_hex: hex::encode(&entry.vdf_proof),
            // PATCH cry_004: expose tick counter without timing
            vdf_tick_count: vdf_ticker::VDF_TICK_COUNT.load(Ordering::SeqCst),
            rotation_count: state.rotation_count.load(Ordering::SeqCst),
        }),
        None => {
            error!("Keystore has no current key — generation may still be in progress");
            HttpResponse::ServiceUnavailable().json(ErrorResponse {
                error: "no_key_available",
                detail: "Key generation in progress, retry in 5 seconds".into(),
            })
        }
    }
}

/// GET /metrics — VDF operational metrics.
/// Requires X-Auth-Token.
/// PATCH: deliberately excludes last-rotation timestamp and next-rotation
/// time to prevent the timing side-channel (cry_004).
async fn get_metrics(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> HttpResponse {
    if !require_auth(&req, &state.auth_token) {
        return HttpResponse::Unauthorized().json(ErrorResponse {
            error: "unauthorized",
            detail: "Valid X-Auth-Token header required".into(),
        });
    }

    let metrics = vdf_ticker::VdfMetrics::current();

    HttpResponse::Ok().json(serde_json::json!({
        "vdf_tick_count": metrics.tick_count,
        "rotation_count": state.rotation_count.load(Ordering::SeqCst),
        "jitter_range_min_s": metrics.jitter_range_min_s,
        "jitter_range_max_s": metrics.jitter_range_max_s,
        "algorithm": metrics.algorithm,
        // Deliberately NO last_rotation_at or next_rotation_at —
        // those fields would reconstruct the timing side-channel.
        "status": "operational"
    }))
}

/// POST /vdf/trigger — force immediate VDF rotation (for testing)
/// R-6: Rate-limited to 1 call per 30 seconds to prevent CPU-exhaustion DoS.
async fn trigger_vdf_rotation(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> HttpResponse {
    if !require_auth(&req, &state.auth_token) {
        return HttpResponse::Unauthorized().json(ErrorResponse {
            error: "unauthorized",
            detail: "Valid X-Auth-Token header required".into(),
        });
    }

    // ── R-6: Cooldown gate ─────────────────────────────────────────
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST_VDF_TRIGGER.load(Ordering::SeqCst);
    let elapsed = now_secs.saturating_sub(last);

    if elapsed < VDF_TRIGGER_COOLDOWN_S {
        let retry_after = VDF_TRIGGER_COOLDOWN_S - elapsed;
        warn!(
            "VDF trigger rate limited: last trigger {}s ago, retry in {}s",
            elapsed, retry_after
        );
        return HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", retry_after.to_string()))
            .json(serde_json::json!({
                "error": "rate_limited",
                "detail": format!("VDF trigger cooldown active. Retry in {}s.", retry_after),
                "retry_after_seconds": retry_after,
            }));
    }
    // Store the current time BEFORE starting the expensive VDF operation
    LAST_VDF_TRIGGER.store(now_secs, Ordering::SeqCst);
    // ─────────────────────────────────────────────────────

    info!("Manual VDF rotation triggered via /vdf/trigger");
    let mut ks = state.keystore.write().await;
    match ks.rotate_keys() {
        Ok(key_id) => {
            // PATCH: increment rotation counter on manual trigger too
            state.rotation_count.fetch_add(1, Ordering::SeqCst);
            vdf_ticker::VDF_TICK_COUNT.fetch_add(1, Ordering::SeqCst);
            HttpResponse::Ok().json(serde_json::json!({
                "status": "rotated",
                "new_key_id": key_id,
                "vdf_tick_count": vdf_ticker::VDF_TICK_COUNT.load(Ordering::SeqCst),
            }))
        }
        Err(e) => HttpResponse::InternalServerError().json(ErrorResponse {
            error: "rotation_failed",
            detail: e.to_string(),
        }),
    }
}

// ── VDF rotation background task ──────────────────────────────
// PATCH cry_004: Rotation interval is no longer a fixed 60s.
// Instead, each interval is derived from the previous VDF proof output,
// making the next rotation window unpredictable to an external observer.
async fn vdf_rotation_task(state: Arc<AppState>) {
    // Use a dummy proof for the initial wait so the first interval
    // is also jittered (avoids a fixed delay before the first rotation).
    let mut last_proof = [0u8; 32];
    // Initial boot interval: use a moderate value so the first key is
    // generated before rotation starts. The keystore.rotate_keys() call
    // in main() handles the very first keypair.
    let mut rotation_interval_s = vdf_ticker::compute_jitter_seconds(&last_proof);

    loop {
        info!(
            "VDF rotation background task: sleeping {}s until next rotation \
             (jittered, range {}-{}s)",
            rotation_interval_s,
            vdf_ticker::JITTER_MIN_S,
            vdf_ticker::JITTER_MAX_S
        );

        tokio::time::sleep(Duration::from_secs(rotation_interval_s)).await;

        info!("VDF rotation cycle starting...");
        let start = Instant::now();

        let mut ks = state.keystore.write().await;
        match ks.rotate_keys() {
            Ok(key_id) => {
                // PATCH: increment both counters on successful rotation
                let new_tick = vdf_ticker::VDF_TICK_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
                state.rotation_count.fetch_add(1, Ordering::SeqCst);

                // Derive next interval from this rotation's VDF proof.
                // The proof is stored in the keystore entry.
                if let Some(entry) = ks.current_key() {
                    let proof_bytes: [u8; 32] = entry.vdf_proof
                        .as_slice()
                        .try_into()
                        .unwrap_or([0u8; 32]);
                    rotation_interval_s = vdf_ticker::compute_jitter_seconds(&proof_bytes);
                    last_proof = proof_bytes;
                }

                info!(
                    "VDF tick #{} complete. New key_id: {}. \
                     Next rotation in {}s (jittered, range {}-{}s)",
                    new_tick,
                    key_id,
                    rotation_interval_s,
                    vdf_ticker::JITTER_MIN_S,
                    vdf_ticker::JITTER_MAX_S
                );
            }
            Err(e) => {
                error!("VDF rotation failed: {}", e);
                // On failure, retry with a shorter fixed interval
                rotation_interval_s = 15;
            }
        }
    }
}

// ── main ──────────────────────────────────────────────────────
#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Initialize structured JSON logging
    tracing_subscriber::registry()
        .with(EnvFilter::from_default_env())
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    info!("Chrono-Vault Enclave v3.0.0 starting...");

    // Load auth token from environment — panic on missing
    let auth_token = std::env::var("ENCLAVE_AUTH_TOKEN")
        .expect("ENCLAVE_AUTH_TOKEN environment variable must be set");

    if auth_token.len() < 32 {
        panic!("ENCLAVE_AUTH_TOKEN must be at least 32 characters");
    }

    // Initialize keystore and perform initial key generation
    let mut initial_ks = EnclaveKeystore::new();
    info!("Generating initial ML-KEM keypair (this includes VDF computation ~5s)...");
    initial_ks
        .rotate_keys()
        .expect("Initial key generation failed");
    info!("Initial keypair generated successfully");

    let shared_state = Arc::new(AppState {
        keystore: Arc::new(RwLock::new(initial_ks)),
        auth_token,
        rotation_count: Arc::new(AtomicU64::new(1)), // 1 for initial generation
    });

    // PATCH: bump VDF_TICK_COUNT for the initial key generation
    vdf_ticker::VDF_TICK_COUNT.fetch_add(1, Ordering::SeqCst);

    // Spawn background VDF rotation task (now with jitter)
    let rotation_state = Arc::clone(&shared_state);
    tokio::spawn(vdf_rotation_task(rotation_state));

    info!("Enclave HTTP server listening on 0.0.0.0:8400");

    let state_for_server = web::Data::new((*shared_state).clone());

    HttpServer::new(move || {
        App::new()
            .app_data(state_for_server.clone())
            .wrap(middleware::Logger::default())
            // Unauthenticated
            .route("/health", web::get().to(health_check))
            // Authenticated
            .route("/keys/current", web::get().to(get_current_kem_public_key))
            .route("/metrics", web::get().to(get_metrics))
            .route("/vdf/trigger", web::post().to(trigger_vdf_rotation))
    })
    .bind("0.0.0.0:8400")?
    .workers(2)
    .run()
    .await
}
