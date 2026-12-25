use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::state::{
    ProveThresholdRequest, SendMessageRequest, SwitchModeRequest, UpdateFaultsRequest,
    WorkbenchState,
};

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_CSS: &str = include_str!("ui/app.css");
const APP_JS: &str = include_str!("ui/app.js");

const CSP_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Constructs the complete Axum router with strict security headers and 16 KiB body limit.
pub fn build_router(state: WorkbenchState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/app.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        .route("/api/state", get(get_state))
        .route("/api/send", post(post_send))
        .route("/api/faults", post(post_faults))
        .route("/api/prove-threshold", post(post_prove_threshold))
        .route("/api/mode", post(post_mode))
        .route("/api/health", post(post_health))
        .route("/api/reset", post(post_reset))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_api {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn serve_index() -> impl IntoResponse {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        INDEX_HTML,
    )
}

async fn serve_css() -> impl IntoResponse {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        )],
        APP_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        APP_JS,
    )
}

async fn get_state(State(state): State<WorkbenchState>) -> impl IntoResponse {
    Json(state.snapshot().await)
}

async fn post_send(
    State(state): State<WorkbenchState>,
    Json(payload): Json<SendMessageRequest>,
) -> Response {
    match state.send_message(payload).await {
        Ok(snapshot) => (StatusCode::OK, Json(snapshot)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_faults(
    State(state): State<WorkbenchState>,
    Json(payload): Json<UpdateFaultsRequest>,
) -> Response {
    match state.update_faults(payload).await {
        Ok(snapshot) => (StatusCode::OK, Json(snapshot)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_prove_threshold(
    State(state): State<WorkbenchState>,
    Json(payload): Json<ProveThresholdRequest>,
) -> Response {
    match state.prove_threshold(payload).await {
        Ok(proof) => (StatusCode::OK, Json(proof)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_mode(
    State(state): State<WorkbenchState>,
    Json(payload): Json<SwitchModeRequest>,
) -> Response {
    match state.switch_mode(payload.mode).await {
        Ok(snapshot) => (StatusCode::OK, Json(snapshot)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_health(State(state): State<WorkbenchState>) -> impl IntoResponse {
    Json(state.run_health_probe().await)
}

async fn post_reset(State(state): State<WorkbenchState>) -> Response {
    match state.reset().await {
        Ok(snapshot) => (StatusCode::OK, Json(snapshot)).into_response(),
        Err(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}
