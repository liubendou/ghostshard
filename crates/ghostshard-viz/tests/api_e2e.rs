#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ghostshard_viz::server::build_router;
use ghostshard_viz::state::WorkbenchState;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn workbench_security_headers_fault_survival_and_threshold_proof_e2e() {
    let state = WorkbenchState::new().unwrap();
    let app = build_router(state);

    // 1. Verify root HTML response carries strict CSP (no unsafe-inline) and framing protection.
    let index_res = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(index_res.status(), StatusCode::OK);
    let csp = index_res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    assert_eq!(index_res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        index_res.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );

    let i18n_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/i18n.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(i18n_res.status(), StatusCode::OK);

    // 2. Cut Carrier A completely offline + inject 35% active poisoning on Carrier B!
    let kill_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/faults")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "carrier": "a",
                        "offline": true,
                        "drop_rate": 0.0,
                        "poison_rate": 0.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(kill_a.status(), StatusCode::OK);

    let poison_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/faults")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "carrier": "b",
                        "offline": false,
                        "drop_rate": 0.0,
                        "poison_rate": 0.35
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poison_b.status(), StatusCode::OK);

    // 3. Send an XSS probe payload while Carrier A is 100% dead and Carrier B is poisoned.
    let xss_payload = "<img src=x onerror=alert(1)> GhostShard surviving blackout";
    let send_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/send")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "sender": "bob",
                        "text": xss_payload
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(send_res.status(), StatusCode::OK);
    assert_eq!(send_res.headers().get("cache-control").unwrap(), "no-store");
    let snap = read_json(send_res).await;
    let trace = &snap["latest_trace"];
    assert_eq!(trace["delivered"], true);
    assert_eq!(trace["stored_count"], 5);
    assert_eq!(trace["shards"].as_array().unwrap().len(), 9);
    // Every shard used for reconstruction must come exclusively from Carrier B (indices 4..=8)!
    let used = trace["used_shard_indices"].as_array().unwrap();
    assert_eq!(used.len(), 3);
    assert!(used.iter().all(|v| v.as_u64().unwrap() >= 4));
    assert_eq!(snap["messages"][0]["text"], xss_payload);

    // 4. Prove < k (2 shards) CANNOT reconstruct (0 bits recovered).
    let prove_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/prove-threshold")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "shard_indices": [0, 4]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prove_2.status(), StatusCode::OK);
    let p2 = read_json(prove_2).await;
    assert_eq!(p2["reconstructed"], false);
    assert_eq!(p2["verified_count"], 2);
    assert!(p2["recovered_text"].is_null());

    // 5. Prove 3 shards with 1 bit-flipped tamper FAILS cleanly, rejecting the tampered shard.
    let prove_tamper = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/prove-threshold")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "shard_indices": [4, 6, 8],
                        "tamper_shard_index": 6
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prove_tamper.status(), StatusCode::OK);
    let pt = read_json(prove_tamper).await;
    assert_eq!(pt["reconstructed"], false);
    assert_eq!(pt["verified_count"], 2);
    assert_eq!(pt["rejected_count"], 1);

    // 6. Prove ANY 3 intact parity shards ([4, 6, 8]) reconstruct 100% losslessly!
    let prove_3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/prove-threshold")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "shard_indices": [4, 6, 8]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prove_3.status(), StatusCode::OK);
    let p3 = read_json(prove_3).await;
    assert_eq!(p3["reconstructed"], true);
    assert_eq!(p3["verified_count"], 3);
    assert_eq!(p3["recovered_text"], xss_payload);

    // 6b. Prove 4 intact shards ([0, 4, 6, 8]) marks ALL 4 verified with ZERO false tamper alerts!
    let prove_4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/prove-threshold")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "shard_indices": [0, 4, 6, 8]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prove_4.status(), StatusCode::OK);
    let p4 = read_json(prove_4).await;
    assert_eq!(p4["reconstructed"], true);
    assert_eq!(p4["verified_count"], 4);
    assert_eq!(p4["rejected_count"], 0);

    // 7. DNS rebinding & cross-site CSRF guards block hostile Host / Sec-Fetch-Site / non-JSON POST.
    let rebind_req = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/state")
                .header("host", "evil.attacker.example:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rebind_req.status(), StatusCode::FORBIDDEN);

    let csrf_sfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/reset")
                .header("host", "127.0.0.1:8787")
                .header("sec-fetch-site", "cross-site")
                .header("content-type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_sfs.status(), StatusCode::FORBIDDEN);

    let csrf_form = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/reset")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_form.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 8. Reject invalid input (empty text).
    let bad_req = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/send")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "sender": "bob", "text": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_req.status(), StatusCode::UNPROCESSABLE_ENTITY);
}
