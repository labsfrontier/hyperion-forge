//! Async Axum 0.8 HTTP/JSON & Server-Sent Events (SSE) API daemon for
//! `hyperion-core`.
//!
//! Exposes all 12 `/api/v1/*` endpoints, runs CPU-intensive fuzzing and
//! universal decompilation pipelines on Tokio's blocking worker pool so
//! concurrent requests and SSE streams never stall, and emits
//! `HYPERION_FORGE_LISTEN=<addr>` on `stderr` immediately upon socket bind.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio_stream::wrappers::BroadcastStream;

use crate::error::{CoreError, CoreResult};
use crate::model::{
    DecompileAllResponse, DecompileCustomRequest, DecompileItemResponse,
    DecompileSampleRequest, DecompileSamplesResponse, FuzzCampaignRequest,
    FuzzCampaignResponse, FuzzCompareRequest, FuzzCompareResponse,
    FuzzTargetsResponse, HealthResponse, ResetResponse, ShowcaseReport,
    ShowcaseRequest, StreamEvent,
};
use crate::service::ForgeService;
use crate::vault::VaultVerificationReport;

/// Builds the Axum [`Router`] with all 12 Hyperion-Forge `/api/v1/*` routes.
#[must_use]
pub fn build_router(service: ForgeService) -> Router {
    Router::new()
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/fuzz/targets", get(handle_fuzz_targets))
        .route("/api/v1/fuzz/campaign", post(handle_fuzz_campaign))
        .route("/api/v1/fuzz/compare", post(handle_fuzz_compare))
        .route("/api/v1/decompile/samples", get(handle_decompile_samples))
        .route("/api/v1/decompile/sample", post(handle_decompile_sample))
        .route("/api/v1/decompile/all", post(handle_decompile_all))
        .route("/api/v1/decompile/custom", post(handle_decompile_custom))
        .route("/api/v1/showcase", post(handle_showcase))
        .route("/api/v1/vault/verify", get(handle_vault_verify))
        .route("/api/v1/reset", post(handle_reset))
        .route("/api/v1/stream", get(handle_stream))
        .with_state(service)
}

/// Binds a TCP listener on `bind_addr`, prints `HYPERION_FORGE_LISTEN=<addr>`
/// to `stderr` for IPC supervision (e.g. `hyperion-ctl`), and serves HTTP/SSE
/// until graceful shutdown (`Ctrl+C` or `SIGTERM`).
pub async fn serve(bind_addr: &str, service: ForgeService) -> CoreResult<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr: SocketAddr = listener.local_addr()?;
    eprintln!("HYPERION_FORGE_LISTEN={local_addr}");
    tracing::info!(addr = %local_addr, "hyperion-core HTTP/SSE daemon listening");

    let app = build_router(service);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

fn parse_optional_json<T: DeserializeOwned + Default>(bytes: &Bytes) -> CoreResult<T> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes).map_err(CoreError::from)
}

fn parse_required_json<T: DeserializeOwned>(bytes: &Bytes) -> CoreResult<T> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(CoreError::InvalidRequest("expected JSON request body".to_string()));
    }
    serde_json::from_slice(bytes).map_err(CoreError::from)
}

async fn run_blocking<F, T>(task: F) -> CoreResult<T>
where
    F: FnOnce() -> CoreResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|err| CoreError::TaskJoin(err.to_string()))?
}

async fn handle_health(State(service): State<ForgeService>) -> CoreResult<Json<HealthResponse>> {
    Ok(Json(service.health()?))
}

async fn handle_fuzz_targets(
    State(service): State<ForgeService>,
) -> CoreResult<Json<FuzzTargetsResponse>> {
    Ok(Json(service.list_fuzz_targets()?))
}

async fn handle_fuzz_campaign(
    State(service): State<ForgeService>,
    body: Bytes,
) -> CoreResult<Json<FuzzCampaignResponse>> {
    let req: FuzzCampaignRequest = parse_required_json(&body)?;
    let resp = run_blocking(move || service.run_fuzz_campaign(&req)).await?;
    Ok(Json(resp))
}

async fn handle_fuzz_compare(
    State(service): State<ForgeService>,
    body: Bytes,
) -> CoreResult<Json<FuzzCompareResponse>> {
    let req: FuzzCompareRequest = parse_optional_json(&body)?;
    let resp = run_blocking(move || service.run_fuzz_compare(&req)).await?;
    Ok(Json(resp))
}

async fn handle_decompile_samples(
    State(service): State<ForgeService>,
) -> CoreResult<Json<DecompileSamplesResponse>> {
    Ok(Json(service.list_decompile_samples()?))
}

async fn handle_decompile_sample(
    State(service): State<ForgeService>,
    body: Bytes,
) -> CoreResult<Json<DecompileItemResponse>> {
    let req: DecompileSampleRequest = parse_required_json(&body)?;
    let resp = run_blocking(move || service.decompile_sample(&req)).await?;
    Ok(Json(resp))
}

async fn handle_decompile_all(
    State(service): State<ForgeService>,
) -> CoreResult<Json<DecompileAllResponse>> {
    let resp = run_blocking(move || service.decompile_all_samples()).await?;
    Ok(Json(resp))
}

async fn handle_decompile_custom(
    State(service): State<ForgeService>,
    body: Bytes,
) -> CoreResult<Json<DecompileItemResponse>> {
    let req: DecompileCustomRequest = parse_required_json(&body)?;
    let resp = run_blocking(move || service.decompile_custom(&req)).await?;
    Ok(Json(resp))
}

async fn handle_showcase(
    State(service): State<ForgeService>,
    body: Bytes,
) -> CoreResult<Json<ShowcaseReport>> {
    let req: ShowcaseRequest = parse_optional_json(&body)?;
    let resp = run_blocking(move || service.run_showcase(&req)).await?;
    Ok(Json(resp))
}

async fn handle_vault_verify(
    State(service): State<ForgeService>,
) -> CoreResult<Json<VaultVerificationReport>> {
    Ok(Json(service.verify_vault()?))
}

async fn handle_reset(State(service): State<ForgeService>) -> CoreResult<Json<ResetResponse>> {
    Ok(Json(service.reset()?))
}

async fn handle_stream(
    State(service): State<ForgeService>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = service.subscribe();
    let initial = service.connected_event().ok();

    let initial_stream = stream::iter(initial.into_iter().map(encode_sse_event));
    let live_stream = BroadcastStream::new(rx).filter_map(|item| async move {
        match item {
            Ok(ev) => Some(encode_sse_event(ev)),
            Err(_) => None,
        }
    });

    let combined = initial_stream.chain(live_stream);
    Sse::new(combined).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

fn encode_sse_event(event: StreamEvent) -> Result<Event, Infallible> {
    let payload = serde_json::to_string(&event)
        .unwrap_or_else(|_| "{\"event_type\":\"vault\"}".to_string());
    Ok(Event::default().event(event.event_type).data(payload))
}
