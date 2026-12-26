#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use serde_json::Value;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ghostshard")
}

#[test]
fn cli_pair_init_join_inspect_wrong_passphrase_and_sim_lan_benchmarks() {
    let dir = tempfile::tempdir().unwrap();
    let alice_state = dir.path().join("alice.gs");
    let bob_state = dir.path().join("bob.gs");

    // 1. Pair Init (JSON)
    let init_out = Command::new(cli_bin())
        .args([
            "--json",
            "pair",
            "init",
            "--out",
            alice_state.to_str().unwrap(),
            "--passphrase",
            "secret-pass-1",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "pair init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let invite = init_json["invite"].as_str().unwrap();
    assert!(invite.starts_with("gs2:"));
    assert!(
        invite.len() <= 145,
        "compact gs2 invite should be ~134 chars, got {}",
        invite.len()
    );
    let alice_fp = init_json["safety_fingerprint"].as_str().unwrap();
    assert_eq!(alice_fp.len(), 35); // 6 groups of 5 digits separated by '-'

    // Verify Unix file permissions are strictly 0600!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&alice_state)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "state file must have 0600 permissions");
    }

    // 2. Pair Join
    let join_out = Command::new(cli_bin())
        .args([
            "--json",
            "pair",
            "join",
            "--invite",
            invite,
            "--out",
            bob_state.to_str().unwrap(),
            "--passphrase",
            "secret-pass-2",
        ])
        .output()
        .unwrap();
    assert!(
        join_out.status.success(),
        "pair join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );

    // 3. Inspect with correct passphrase succeeds; wrong passphrase fails!
    let insp_ok = Command::new(cli_bin())
        .args([
            "--json",
            "inspect",
            "--state",
            bob_state.to_str().unwrap(),
            "--passphrase",
            "secret-pass-2",
        ])
        .output()
        .unwrap();
    assert!(insp_ok.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_ok.stdout).unwrap();
    assert_eq!(insp_json["role"], "Responder");
    assert_eq!(insp_json["threshold_k"], 3);
    assert_eq!(insp_json["total_n"], 9);

    let insp_bad = Command::new(cli_bin())
        .args([
            "inspect",
            "--state",
            bob_state.to_str().unwrap(),
            "--passphrase",
            "wrong",
        ])
        .output()
        .unwrap();
    assert!(!insp_bad.status.success());

    // 4. Hostile simulation benchmark (kill carrier A completely + 35% active poison on carrier B!)
    let bench_sim = Command::new(cli_bin())
        .args([
            "--json",
            "bench",
            "--mode",
            "sim",
            "--rounds",
            "6",
            "--drop",
            "0.0",
            "--poison",
            "0.35",
            "--kill-carrier",
            "a",
        ])
        .output()
        .unwrap();
    assert!(
        bench_sim.status.success(),
        "bench sim failed: {}",
        String::from_utf8_lossy(&bench_sim.stderr)
    );
    let sim_json: Value = serde_json::from_slice(&bench_sim.stdout).unwrap();
    assert_eq!(sim_json["total_messages"], 12);
    assert_eq!(sim_json["delivered_messages"], 12);
    assert!(sim_json["rejected_poison_blobs"].as_u64().unwrap() > 0);
    assert!(sim_json["bob_tx_pq_epoch"].as_u64().unwrap() >= 2);

    // 5. Zero-internet LAN multicast benchmark
    let bench_lan = Command::new(cli_bin())
        .args(["--json", "bench", "--mode", "lan", "--rounds", "2"])
        .output()
        .unwrap();
    assert!(
        bench_lan.status.success(),
        "bench lan failed: {}",
        String::from_utf8_lossy(&bench_lan.stderr)
    );
    let lan_json: Value = serde_json::from_slice(&bench_lan.stdout).unwrap();
    assert_eq!(lan_json["delivered_messages"], 4);
}
