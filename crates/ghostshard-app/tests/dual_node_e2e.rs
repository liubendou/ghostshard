#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ghostshard_app::runtime::{AppRuntime, SendAppMessageRequest};
use ghostshard_app::vault::{
    DeliveryState, VaultCarrierMode, VaultTransportConfig, vault_file_path,
};
use ghostshard_core::ContentKind;
use ghostshard_courier::{CourierServerConfig, CourierStore, build_courier_router};

#[tokio::test]
async fn two_independent_vaults_pair_via_gs2_qr_exchange_chunked_text_image_and_offline_outbox() {
    // 1. Start a live zero-knowledge Blind Courier node on an ephemeral port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let courier_addr = listener.local_addr().unwrap();
    let courier_url = format!("http://{courier_addr}");
    let store = CourierStore::new(CourierServerConfig::default());
    let courier_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_courier_router(store)).await;
    });

    let transport = VaultTransportConfig {
        mode: VaultCarrierMode::Courier,
        courier_urls: vec![courier_url.clone()],
        relay_urls: Vec::new(),
    };

    // 2. Create TWO completely independent encrypted vaults on disk (Alice & Bob).
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();

    let alice = AppRuntime::new(alice_dir.path().to_path_buf(), transport.clone()).unwrap();
    let bob = AppRuntime::new(bob_dir.path().to_path_buf(), transport.clone()).unwrap();

    alice
        .unlock_or_create("alice-vault-pass".into(), Some("Alice".into()))
        .await
        .unwrap();
    bob.unlock_or_create("bob-vault-pass".into(), Some("Bob".into()))
        .await
        .unwrap();

    // Verify encrypted vault files exist on all platforms (and strict 0600 permissions on Unix!).
    assert!(vault_file_path(alice_dir.path()).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(vault_file_path(alice_dir.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. Alice generates a 12x compact `gs2:` invite + inline SVG QR code; Bob joins it.
    let created = alice.create_contact_invite("Bob".into()).await.unwrap();
    assert!(created.invite_gs2.starts_with("gs2:"));
    assert!(created.invite_gs2.len() <= 145);
    assert!(
        created
            .qr_data_uri
            .starts_with("data:image/svg+xml;base64,")
    );

    let bob_contact = bob
        .join_contact_invite("Alice".into(), created.invite_gs2.clone())
        .await
        .unwrap();
    assert_eq!(created.safety_fingerprint, bob_contact.safety_fingerprint);

    // 4. Bob sends a 4.5 KB multi-chunk Chinese article + a PNG image attachment!
    let long_article = "六本豆的零服务器后量子长文本透明分片消息测试！".repeat(80);
    let sent_msgs = bob
        .send_message(
            &bob_contact.id,
            SendAppMessageRequest {
                kind: ContentKind::Text,
                text: long_article.clone(),
                media_base64: None,
                filename: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(sent_msgs.len(), 1);
    assert_eq!(sent_msgs[0].delivery, DeliveryState::Delivered);
    assert!(sent_msgs[0].chunk_count >= 5);

    // Minimal valid 1x1 PNG bytes.
    let tiny_png: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let png_b64 = BASE64_STANDARD.encode(tiny_png);
    bob.send_message(
        &bob_contact.id,
        SendAppMessageRequest {
            kind: ContentKind::ImagePng,
            text: String::new(),
            media_base64: Some(png_b64.clone()),
            filename: Some("pixel.png".into()),
        },
    )
    .await
    .unwrap();

    // 5. Alice syncs and receives BOTH the full 4.5 KB chunked article AND the PNG image!
    let alice_st = alice.sync_now().await.unwrap();
    assert_eq!(alice_st.contacts[0].unread_count, 2);
    let alice_msgs = alice.contact_messages(&created.contact.id).await.unwrap();
    assert_eq!(alice_msgs.len(), 2);
    assert_eq!(alice_msgs[0].text, long_article);
    assert_eq!(alice_msgs[1].kind, ContentKind::ImagePng);
    assert_eq!(alice_msgs[1].filename.as_deref(), Some("pixel.png"));
    assert_eq!(
        alice_msgs[1].media_base64.as_deref(),
        Some(png_b64.as_str())
    );

    // 6. Test Offline Outbox Queuing & Automatic Recovery:
    //    Point Bob temporarily at an unreachable port, send a message -> must queue in Outbox!
    bob.update_transport(VaultTransportConfig {
        mode: VaultCarrierMode::Courier,
        courier_urls: vec!["http://127.0.0.1:1".into()],
        relay_urls: Vec::new(),
    })
    .await
    .unwrap();

    let queued_msgs = bob
        .send_message(
            &bob_contact.id,
            SendAppMessageRequest {
                kind: ContentKind::Text,
                text: "Offline queued message surviving outage!".into(),
                media_base64: None,
                filename: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(queued_msgs.last().unwrap().delivery, DeliveryState::Queued);
    assert_eq!(bob.status().await.contacts[0].queued_outbox_count, 1);

    // Restore Bob's working courier URL and sync -> outbox flushes automatically!
    bob.update_transport(transport.clone()).await.unwrap();
    let bob_synced = bob.sync_now().await.unwrap();
    assert_eq!(bob_synced.contacts[0].queued_outbox_count, 0);

    alice.sync_now().await.unwrap();
    let alice_msgs2 = alice.contact_messages(&created.contact.id).await.unwrap();
    assert_eq!(
        alice_msgs2.last().unwrap().text,
        "Offline queued message surviving outage!"
    );

    // 7. Lock & re-unlock Alice's vault from disk -> full history & PQ session survive cleanly!
    let locked = alice.lock().await;
    assert!(!locked.unlocked);
    assert!(
        alice
            .unlock_or_create("wrong-pass".into(), None)
            .await
            .is_err()
    );
    let reopened = alice
        .unlock_or_create("alice-vault-pass".into(), None)
        .await
        .unwrap();
    assert!(reopened.unlocked);
    assert_eq!(reopened.contacts.len(), 1);
    assert_eq!(reopened.contacts[0].message_count, 3);

    courier_srv.abort();
}

#[tokio::test]
async fn app_http_security_guards_block_dns_rebinding_csrf_and_serve_strict_csp() {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use ghostshard_app::server::build_app_router;
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let rt = AppRuntime::new(tmp.path().to_path_buf(), VaultTransportConfig::default()).unwrap();
    let app = build_app_router(rt);

    // 1. Root page returns 200 with strict CSP and frame-ancestors 'none'.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("host", "127.0.0.1:8790")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("img-src 'self' data:"));

    // 2. Multilingual i18n asset loads cleanly with zero CDN.
    let resp_i18n = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/i18n.js")
                .header("host", "127.0.0.1:8790")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_i18n.status(), StatusCode::OK);

    // 3. DNS-rebinding Host header is rejected with 403.
    let resp_rebind = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header("host", "evil.example:8790")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rebind.status(), StatusCode::FORBIDDEN);

    // 4. Cross-site POST (CSRF) is rejected with 403.
    let resp_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/vault/lock")
                .header("host", "127.0.0.1:8790")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Missing Host header (HTTP/1.0 bypass attempt) is rejected with 403.
    let resp_no_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_no_host.status(), StatusCode::FORBIDDEN);

    // 6. Cross-port localhost Origin mismatch is rejected with 403.
    let resp_cross_port = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/vault/lock")
                .header("host", "127.0.0.1:8790")
                .header("origin", "http://127.0.0.1:9999")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_port.status(), StatusCode::FORBIDDEN);
}
