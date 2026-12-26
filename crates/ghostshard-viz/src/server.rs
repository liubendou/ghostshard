use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN, REFERRER_POLICY,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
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
const I18N_JS: &str = include_str!("ui/i18n.js");
const APP_JS: &str = include_str!("ui/app.js");

const CSP_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Constructs the complete Axum router with strict security headers, CSRF/DNS-rebinding guards,
/// and a 16 KiB request body ceiling.
pub fn build_router(state: WorkbenchState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/app.css", get(serve_css))
        .route("/assets/i18n.js", get(serve_i18n))
        .route("/assets/app.js", get(serve_js))
        .route("/api/state", get(get_state))
        .route("/api/send", post(post_send))
        .route("/api/faults", post(post_faults))
        .route("/api/prove-threshold", post(post_prove_threshold))
        .route("/api/mode", post(post_mode))
        .route("/api/health", post(post_health))
        .route("/api/reset", post(post_reset))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(security_guard_middleware))
        .with_state(state)
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let bare = trimmed
        .rsplit_once(':')
        .filter(|(_, p)| p.parse::<u16>().is_ok())
        .map_or(trimmed, |(h, _)| h);
    bare == "127.0.0.1" || bare.eq_ignore_ascii_case("localhost")
}

fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .trim()
        .strip_prefix("http://")
        .or_else(|| origin.trim().strip_prefix("https://"))
    else {
        return false;
    };
    !rest.contains('/') && is_loopback_host(rest)
}

async fn security_guard_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");

    // 1. DNS Rebinding defense: reject non-loopback `Host` headers whenever present.
    if let Some(host_val) = req.headers().get(HOST) {
        let host_ok = host_val.to_str().is_ok_and(is_loopback_host);
        if !host_ok {
            return apply_security_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "forbidden host header" })),
                )
                    .into_response(),
                true,
            );
        }
    }

    // 2. Cross-origin CSRF defense for all state-mutating POST routes.
    if req.method() == Method::POST {
        if let Some(sfs) = req.headers().get("sec-fetch-site") {
            let allowed = sfs
                .to_str()
                .is_ok_and(|v| v == "same-origin" || v == "none");
            if !allowed {
                return apply_security_headers(
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "error": "cross-site request blocked" })),
                    )
                        .into_response(),
                    true,
                );
            }
        }
        if let Some(origin) = req.headers().get(ORIGIN)
            && !origin.to_str().is_ok_and(is_loopback_origin)
        {
            return apply_security_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "cross-origin request blocked" })),
                )
                    .into_response(),
                true,
            );
        }
        let is_json_ct = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
        if !is_json_ct {
            return apply_security_headers(
                (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Json(
                        json!({ "error": "POST requests require Content-Type: application/json" }),
                    ),
                )
                    .into_response(),
                true,
            );
        }
    }

    let response = next.run(req).await;
    apply_security_headers(response, is_api)
}

fn apply_security_headers(mut response: Response, is_api: bool) -> Response {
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

async fn serve_i18n() -> impl IntoResponse {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        I18N_JS,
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
