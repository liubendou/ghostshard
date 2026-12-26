use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN, REFERRER_POLICY,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::runtime::{AppRuntime, SendAppMessageRequest};
use crate::vault::VaultTransportConfig;

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_CSS: &str = include_str!("ui/app.css");
const I18N_JS: &str = include_str!("ui/i18n.js");
const APP_JS: &str = include_str!("ui/app.js");

const CSP_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Builds the local-only Axum router for `ghostshard-app` with strict CSP, mandatory `Host`
/// DNS-rebinding rejection, strict `Origin == Host` CSRF guards, read-only `GET`, and 512 KiB cap.
pub fn build_app_router(runtime: AppRuntime) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/app.css", get(serve_css))
        .route("/assets/i18n.js", get(serve_i18n))
        .route("/assets/app.js", get(serve_js))
        .route("/api/status", get(get_status))
        .route("/api/vault/unlock", post(post_unlock))
        .route("/api/vault/lock", post(post_lock))
        .route("/api/contacts/create", post(post_create_contact))
        .route("/api/contacts/join", post(post_join_contact))
        .route("/api/contacts/{id}/messages", get(get_contact_messages))
        .route("/api/contacts/{id}/read", post(post_mark_read))
        .route("/api/contacts/{id}/send", post(post_send_message))
        .route("/api/sync", post(post_sync))
        .route("/api/settings/transport", post(post_transport))
        .layer(DefaultBodyLimit::max(512 * 1024))
        .layer(middleware::from_fn(security_guard_middleware))
        .with_state(runtime)
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct UnlockRequest {
    passphrase: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct CreateContactRequest {
    name: String,
}

#[derive(Deserialize)]
struct JoinContactRequest {
    name: String,
    invite: String,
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

fn origin_matches_host(origin: &str, expected_host: &str) -> bool {
    let Some(rest) = origin
        .trim()
        .strip_prefix("http://")
        .or_else(|| origin.trim().strip_prefix("https://"))
    else {
        return false;
    };
    !rest.contains('/') && rest.eq_ignore_ascii_case(expected_host.trim())
}

async fn security_guard_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");

    // Require an explicit loopback Host header (blocks HTTP/1.0 Host omission AND DNS rebinding).
    let Some(host_str) = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| is_loopback_host(h))
        .map(str::to_string)
    else {
        return apply_headers(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "missing or forbidden host header" })),
            )
                .into_response(),
            true,
        );
    };

    if req.method() == Method::POST {
        if let Some(sfs) = req.headers().get("sec-fetch-site")
            && !sfs
                .to_str()
                .is_ok_and(|v| v == "same-origin" || v == "none")
        {
            return apply_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "cross-site request blocked" })),
                )
                    .into_response(),
                true,
            );
        }
        // Enforce strict exact Origin host:port == Host (blocks cross-port localhost CSRF too!).
        if let Some(origin) = req.headers().get(ORIGIN)
            && !origin
                .to_str()
                .is_ok_and(|o| origin_matches_host(o, &host_str))
        {
            return apply_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "cross-origin request blocked" })),
                )
                    .into_response(),
                true,
            );
        }
        let is_json = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
        if !is_json {
            return apply_headers(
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
    apply_headers(response, is_api)
}

fn apply_headers(mut response: Response, is_api: bool) -> Response {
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

async fn get_status(State(rt): State<AppRuntime>) -> impl IntoResponse {
    Json(rt.status().await)
}

async fn post_unlock(State(rt): State<AppRuntime>, Json(req): Json<UnlockRequest>) -> Response {
    match rt
        .unlock_or_create(req.passphrase.clone(), req.display_name.clone())
        .await
    {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(msg) => (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn post_lock(State(rt): State<AppRuntime>) -> impl IntoResponse {
    Json(rt.lock().await)
}

async fn post_create_contact(
    State(rt): State<AppRuntime>,
    Json(req): Json<CreateContactRequest>,
) -> Response {
    match rt.create_contact_invite(req.name).await {
        Ok(created) => (StatusCode::OK, Json(created)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_join_contact(
    State(rt): State<AppRuntime>,
    Json(req): Json<JoinContactRequest>,
) -> Response {
    match rt.join_contact_invite(req.name, req.invite).await {
        Ok(contact) => (StatusCode::OK, Json(contact)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_contact_messages(
    State(rt): State<AppRuntime>,
    Path(contact_id): Path<String>,
) -> Response {
    match rt.contact_messages(&contact_id).await {
        Ok(msgs) => (StatusCode::OK, Json(msgs)).into_response(),
        Err(msg) => (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn post_mark_read(State(rt): State<AppRuntime>, Path(contact_id): Path<String>) -> Response {
    match rt.mark_contact_read(&contact_id).await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(msg) => (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn post_send_message(
    State(rt): State<AppRuntime>,
    Path(contact_id): Path<String>,
    Json(req): Json<SendAppMessageRequest>,
) -> Response {
    match rt.send_message(&contact_id, req).await {
        Ok(msgs) => (StatusCode::OK, Json(msgs)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_sync(State(rt): State<AppRuntime>) -> Response {
    match rt.sync_now().await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_transport(
    State(rt): State<AppRuntime>,
    Json(cfg): Json<VaultTransportConfig>,
) -> Response {
    match rt.update_transport(cfg).await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(msg) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}
